/**
 * One TCP connection.
 *
 * The client talks to two ports: the login server (:8510) and, after a redirect, a
 * channel server (:8520). Both speak the same framing, so one Session type serves both;
 * only the dispatch table differs (`role`).
 *
 * Wire state that must live with the connection rather than with the account:
 *
 *   crypto   per-socket cipher state. keyA is issued in Stage A and reused for every
 *            subsequent frame on this socket, so it cannot be a server-global value.
 *   rxBuf    partial frame buffer. TCP splits frames arbitrarily; peekFrameLength tells us
 *            when a whole frame has arrived.
 *   phase    the handshake gate. Stage A must complete before Stage B is accepted, and the
 *            same opcode numbers mean different things in different phases -- which is why
 *            dispatch switches on (role, phase) rather than on opcode alone.
 */
import type { Socket } from 'bun';
import { MAX_FRAME_BYTES } from '../wire/constants.ts';
import { CheckByteError, PacketCodecError } from '../wire/errors.ts';
import { parseFrame, peekFrameLength } from '../wire/frame.ts';
import type { DecodedPacket } from '../wire/frame.ts';
import { PacketWriter } from '../wire/packet.ts';
import { SocketCipherState } from '../wire/socket-state.ts';
import { normalizePeerIp } from './peer-ip.ts';

export type Role = 'login' | 'channel';

/**
 * Handshake phases, in order.
 *
 * `stage_a_connect`  the server has issued keyA and is waiting for the client's Stage B
 *                    client-hello (C->S 0).
 * `stage_b_normal`   login server, versions exchanged.
 * `channel_auth`     channel server, C->S 6 ticket not yet redeemed.
 * `lobby`            authenticated; the client is in stage 11.
 * `prepare`          stage 12, a room is open for this session.
 * `game`             stage 13, a round is running.
 */
/**
 * Stage the client is in on this socket.
 *
 * `game_loading` is a real stage, not a synonym for `game`: the client blocks on S->C 182/113
 * until the map is acked, and only then accepts S->C 135. Collapsing the two makes a match
 * start while every player is still staring at a loading screen.
 */
export type Phase =
  | 'stage_a_connect'
  | 'stage_b_normal'
  /**
   * The login leg is ready to take a world/channel choice (`emu_server.py:1714`).
   *
   * This is the reference's name for the window between Stage B and C->S 5, and it exists as its
   * own phase because two opcodes are gated on it: C->S 9 (`:1568`) and C->S 5 (`:1592`). TS used
   * to call this window `lobby`, which is a *channel-server* concept, and gated neither -- so an
   * unauthenticated socket could send C->S 5 and receive a redirect plus a redeemable ticket.
   */
  | 'select_channel'
  /** A world/channel was chosen and the redirect issued; this login leg is finished. */
  | 'channel_selected'
  | 'channel_auth'
  | 'lobby'
  | 'prepare'
  | 'game_loading'
  | 'game';

/** Modes the client uses, per direction. Fixed by sub_6999F0(3) after Stage A. */
export const S2C_MODE = 3;
export const C2S_MODE = 2;

/** Hard caps, matching the reference's guards. */
/**
 * Cap on bytes held waiting for frames to complete.
 *
 * Deliberately twice `MAX_FRAME_BYTES`: a peer may legally send a maximum-size frame followed
 * immediately by the header of the next one, and both sit in the buffer until the first is
 * yielded. A cap equal to one frame rejects that perfectly legal burst. The reference server
 * uses the same 2x rule for the same reason.
 */
export const MAX_RX_BUFFER = 2 * MAX_FRAME_BYTES;

/**
 * Outbound backlog watermarks, mirroring the Python server's WRITE_HIGH/LOW_WATER_BYTES.
 *
 * A client that stops reading cannot be fixed by buffering harder: the backlog would grow until
 * the process dies. Past the high mark the only useful response is to stop consuming input, which
 * stops producing replies, which lets the client's own TCP window do the throttling. Reads resume
 * once the backlog drains under the low mark, so the pause is not sticky.
 */
export const WRITE_HIGH_WATER_BYTES = 1 << 20;
export const WRITE_LOW_WATER_BYTES = 256 << 10;

/**
 * Backlog past which the peer is treated as gone rather than slow.
 *
 * Pausing reads stops us *producing* output, but it does nothing about output already owed: a
 * peer that keeps sending requests without ever draining responses grows the backlog until the
 * process runs out of memory. Eight MiB is the reference server's threshold for the same call,
 * and it is remote-triggerable -- one client can reach it alone.
 */
export const WRITE_ABORT_BYTES = 8 << 20;

/**
 * How long a partial frame may sit in the RX buffer before the peer is presumed stuck.
 *
 * TCP delivers a frame in arbitrarily many chunks, so "wait for the rest" is correct and must
 * not be turned into an error on the first short read. But a client that announces a large body
 * and then stops sending owns the connection's entire read path: `ingest` will not yield anything
 * after the incomplete frame, so every later packet -- including a legitimate one -- queues
 * behind it forever. A peer that has sent nothing for this long is either gone or not going to
 * finish, and closing it is cheaper than holding the buffer indefinitely.
 *
 * Sized well above the 30 s round deadline so a real stall (a paused client, a slow link) is
 * not mistaken for an attack.
 */
export const PARTIAL_FRAME_TIMEOUT_MS = 45_000;
export const MAX_SESSIONS = 512;

let nextSessionId = 1;

export class Session {
  readonly id: number;
  readonly role: Role;
  readonly peer: string;
  readonly crypto: SocketCipherState;
  readonly openedAt: number;

  rxBuf = new Uint8Array(0);
  /**
   * Set once S->C 76 (the channel2 table) has been delivered in full or the client has been
   * told to reuse its local copy. A later C->S 9 then answers with hasUpdate=0: S->C 10 has
   * already written the file to disk, and resending the whole smartstream would be wasted
   * bandwidth on every re-request.
   */
  channelPushed = false;
  phase: Phase = 'stage_a_connect';
  closed = false;

  /** When the last byte arrived; drives the partial-frame timeout. */
  lastRxAt = 0;

  /** True while input is paused because the peer is not draining our output. */
  readPaused = false;

  /**
   * Chat token bucket.
   *
   * A chat line fans out to every listener, so one unbounded sender costs O(listeners) per
   * packet: the reference notes that C->S 16 becomes N S->C 21 for N viewers, which is why the
   * rate limit is on the *sender* rather than the fan-out. Starts full.
   */
  chatTokens = 5;
  /** When `chatTokens` was last replenished; 0 means "not yet started". */
  chatTokensAt = 0;

  /** Bytes the sink refused and that are still waiting to go out. */
  get writeBacklogBytes(): number {
    return this.writeBacklog.length;
  }

  /** Bytes held back waiting for the rest of a frame. Zero means the stream is in sync. */
  get rxPending(): number {
    return this.rxBuf.length;
  }

  uid = 0;
  /** Revision of the account-wide cash inventory snapshot held by this session. */
  cashInventoryRevision = 0;
  account = '';
  /** Number of local accounts in the most recent C->S 31; web auth is one-player only. */
  loginAccountCount = 1;
  nick = '';
  /** A deferred S->C 182 is owed to this session (see GameChannels.flushLoadRequests). */
  loadRequestPending = false;
  /**
   * Profile as last read from SQLite; refreshed on login and after each round.
   *
   * `cashItems` is the account's paid-item inventory, keyed by type id. It is loaded here rather
   * than read from the database at round start because the round builder has no account handle,
   * and because the reference keeps exactly one copy on the session's profile
   * (`UserProfile.cash_items`) that the loadout mirrors at reset.
   */
  profile: {
    nick: string; grade: number; exp: number; lucci: number; wins: number;
    cashItems: Map<number, number>;
  } = {
    nick: '', grade: 1, exp: 0, lucci: 500, wins: 0, cashItems: new Map(),
  };
  world = 1;
  channel = 0;
  roomId: number | null = null;
  slot = -1;
  /**
   * Lobby-ready: `emu_server.py:238`. Set by C->S 64/80/296/301 and cleared on channel auth
   * (`:1780`) *and* on leaving a prepare room (`:2066`).
   *
   * Note this is **not** the same flag as `welcomeSent` below, even though one field used to do
   * both jobs here. They have different lifetimes: `lobby_ready` is about being present in the
   * lobby *right now* (it gates `_channel_users`, the S->C 82/85 broadcasts and the population
   * count), while `welcome_sent` is about having greeted this session on this channel *ever*.
   * Leaving a room clears the first and deliberately keeps the second.
   */
  lobbyReady = false;

  /**
   * Whether the stage-11 welcome line has been sent: `emu_server.py:262`.
   *
   * Separate from `lobbyReady` because the reference's `_mark_lobby_ready` (`:3964-3971`) tests
   * it independently: `lobby_ready` is cleared when a room is left, so the player re-enters the
   * lobby, but they must not be greeted a second time on the same channel. Using one flag for
   * both meant the greeting could never repeat *and* meant `lobbyReady` never went false again
   * after the first entry.
   */
  welcomeSent = false;
  udpAddr: { address: string; port: number } | null = null;

  /**
   * Source IP only, without the port or any brackets.
   *
   * The relay compares this against the source address of each UDP datagram, because a
   * player's TCP connection and its UDP endpoint have different ports and a NAT may rewrite
   * them independently -- so the IP is the only field that is stable across both.
   *
   * Chopping at the last colon is right for IPv4 and wrong for IPv6, and this server binds
   * `0.0.0.0` while the relay binds the same wildcard: a dual-stack listener reports peers as
   * `[::1]:port` / `[::ffff:127.0.0.1]:port`, so the chopped value kept its brackets and
   * matched no datagram. Attribution then failed on the very first step of every path, and the
   * whole relay went quiet for those peers -- no error, no drop log, just nothing
   * (`emu_server.py` compares `sockaddr[0]`, which the kernel already gives unbracketed, §137.6).
   */
  get peerIp(): string {
    return normalizePeerIp(this.peer);
  }

  /**
   * Where encoded bytes go. A function rather than the Bun socket so that tests can drive a
   * real session without a network, and so the socket dependency stays in one place.
   */
  private sink: ((bytes: Uint8Array) => number | void) | null = null;

  /** Bytes the sink accepted only partially; retried before the next write. */
  private writeBacklog: Uint8Array = new Uint8Array(0);

  /** Diagnostics for a rejected sink write; see `write`. */
  lastWriteError: string | null = null;
  writeFailures = 0;
  /** The live Bun socket, when the session came from a real connection. */
  private socket: Socket<Session> | null = null;

  constructor(role: Role, peer: string, openedAt = Date.now()) {
    this.id = nextSessionId++;
    this.role = role;
    this.peer = peer;
    this.openedAt = openedAt;
    this.crypto = new SocketCipherState(true);
  }

  attach(socket: Socket<Session>): void {
    this.socket = socket;
    // Bun's write() returns the byte count and may return less than asked under backpressure,
    // or -1 once the socket is shutting down. Reporting that through the sink is what lets
    // `write` hold the tail instead of dropping it: a dropped tail does not just lose one
    // packet, it desynchronises the cipher stream for every packet after it.
    this.attachSink((bytes) => socket.write(bytes));
  }

  /**
   * Attach a bare byte sink. Used by the TCP layer's tests and by the flow harness.
   *
   * The sink returns how many bytes it accepted; a sink that transmits everything can simply
   * return the array length. Returning fewer is treated as backpressure and the remainder is
   * retried on the next write or socket drain event.
   */
  attachSink(sink: (bytes: Uint8Array) => number | void): void {
    this.sink = sink;
  }

  /** Raw write. Returns false when the socket has gone away. */
  write(bytes: Uint8Array): boolean {
    if (this.closed || this.sink === null) return false;
    try {
      if (!this.flushBacklog()) { this.close(); return false; }
      // An earlier frame is still partly unwritten, so this one has to queue behind it. Writing
      // now would put the newer bytes on the wire ahead of the older tail and the peer would
      // resume mid-frame.
      if (this.writeBacklog.length > 0) {
        if (this.writeBacklog.length + bytes.length > WRITE_ABORT_BYTES) {
          this.lastWriteError = 'socket backlog exceeds limit';
          this.writeFailures += 1;
          this.close();
          return false;
        }
        this.appendBacklog(bytes);
        return true;
      }
      const accepted = this.sink(bytes);
      // `void` means "the sink transmits everything" -- the common case for tests.
      const took = accepted === undefined ? bytes.length : accepted;
      if (took < 0) {
        this.lastWriteError = 'socket closed';
        this.writeFailures += 1;
        this.close();
        return false;
      }
      if (took < bytes.length) {
        if (bytes.length - took > WRITE_ABORT_BYTES) {
          this.lastWriteError = 'socket backlog exceeds limit';
          this.writeFailures += 1;
          this.close();
          return false;
        }
        this.writeBacklog = bytes.slice(took);
      }
      return true;
    } catch (err) {
      // An exception does not establish how many bytes the peer received. A built frame has
      // already advanced cipher state, so later packets cannot safely continue on this socket.
      this.lastWriteError = err instanceof Error ? err.message : String(err);
      this.writeFailures += 1;
      this.close();
      return false;
    }
  }

  /** Retry a queued tail when Bun signals writable, even if no later packet is sent. */
  drain(): boolean {
    if (this.closed || this.sink === null) return false;
    try {
      return this.flushBacklog();
    } catch (err) {
      this.lastWriteError = err instanceof Error ? err.message : String(err);
      this.writeFailures += 1;
      return false;
    }
  }

  /**
   * Retry a previously truncated write.
   *
   * Called at the head of every `write` so ordering is preserved: whatever the sink refused last
   * time is offered again before the new frame rather than after it.
   */
  private flushBacklog(): boolean {
    if (this.writeBacklog.length === 0 || this.sink === null) return true;
    const pending = this.writeBacklog;
    const accepted = this.sink(pending);
    const took = accepted === undefined ? pending.length : accepted;
    if (took < 0) {
      this.lastWriteError = 'socket closed';
      this.writeFailures += 1;
      return false;
    }
    // `slice`, not `subarray`: the source may be a large frame buffer that must not be pinned.
    this.writeBacklog = took >= pending.length ? new Uint8Array(0) : pending.slice(took);
    return true;
  }

  /** Queue bytes behind an existing backlog, preserving order. */
  private appendBacklog(bytes: Uint8Array): void {
    if (bytes.length === 0) return;
    const merged = new Uint8Array(this.writeBacklog.length + bytes.length);
    merged.set(this.writeBacklog, 0);
    merged.set(bytes, this.writeBacklog.length);
    this.writeBacklog = merged;
  }

  /** Send one packet built by `writer`, honouring its own mode. */
  send(writer: PacketWriter, gap = 0): boolean {
    if (this.closed || this.sink === null) return false;
    return this.write(writer.build(this.crypto, gap));
  }

  /**
   * Append received bytes and yield every complete frame.
   *
   * A frame that fails to parse is fatal by design: a length field or CRC mismatch means
   * the cipher stream is no longer interpretable, so continuing would produce garbage
   * opcodes. A frame that parses but whose *payload* a handler rejects is not fatal --
   * that is handled by the dispatcher, which catches PacketCodecError per packet.
   */
  *ingest(chunk: Uint8Array): Generator<DecodedPacket> {
    if (chunk.length > 0) this.lastRxAt = Date.now();
    const merged = new Uint8Array(this.rxBuf.length + chunk.length);
    merged.set(this.rxBuf, 0);
    merged.set(chunk, this.rxBuf.length);
    this.rxBuf = merged;
    if (this.rxBuf.length > MAX_RX_BUFFER) {
      throw new PacketCodecError(`rx buffer ${this.rxBuf.length}B exceeds ${MAX_RX_BUFFER}B`);
    }
    for (;;) {
      const total = peekFrameLength(this.rxBuf, C2S_MODE, false);
      if (total === null || this.rxBuf.length < total) return;
      const frame = this.rxBuf.subarray(0, total);
      this.rxBuf = this.rxBuf.subarray(total);
      yield parseFrame(frame, C2S_MODE, this.crypto, false);
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.writeBacklog = new Uint8Array(0);
    try {
      this.socket?.end();
    } catch {
      /* already gone */
    }
    this.socket = null;
  }
}

/** Human-readable reason a parse failure ended the session. */
export function describeCodecFailure(err: unknown): string {
  if (err instanceof CheckByteError) return `check byte desync: ${err.message}`;
  if (err instanceof PacketCodecError) return `codec: ${err.message}`;
  return `unexpected: ${String(err)}`;
}
