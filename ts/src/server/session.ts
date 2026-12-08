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
import { CheckByteError, PacketCodecError } from '../wire/errors.ts';
import { parseFrame, peekFrameLength } from '../wire/frame.ts';
import type { DecodedPacket } from '../wire/frame.ts';
import { PacketWriter } from '../wire/packet.ts';
import { SocketCipherState } from '../wire/socket-state.ts';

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
  | 'channel_auth'
  | 'lobby'
  | 'prepare'
  | 'game_loading'
  | 'game';

/** Modes the client uses, per direction. Fixed by sub_6999F0(3) after Stage A. */
export const S2C_MODE = 3;
export const C2S_MODE = 2;

/** Hard caps, matching the reference's guards. */
export const MAX_RX_BUFFER = 1 << 20;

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
  phase: Phase = 'stage_a_connect';
  closed = false;

  /** When the last byte arrived; drives the partial-frame timeout. */
  lastRxAt = 0;

  /** Bytes held back waiting for the rest of a frame. Zero means the stream is in sync. */
  get rxPending(): number {
    return this.rxBuf.length;
  }

  uid = 0;
  account = '';
  nick = '';
  /** A deferred S->C 182 is owed to this session (see GameChannels.flushLoadRequests). */
  loadRequestPending = false;
  /** Profile as last read from SQLite; refreshed on login and after each round. */
  profile: { nick: string; grade: number; exp: number; lucci: number; wins: number } = {
    nick: '', grade: 1, exp: 0, lucci: 500, wins: 0,
  };
  charId = 0;
  world = 1;
  channel = 0;
  roomId: number | null = null;
  slot = -1;
  team = 0;
  ready = false;
  lobbyReady = false;
  udpAddr: { address: string; port: number } | null = null;

  /**
   * Source IP only, without the port.
   *
   * The relay must compare against an IP because a player's UDP endpoint uses a different
   * port than this TCP connection, and NAT may rewrite it again.
   */
  get peerIp(): string {
    const i = this.peer.lastIndexOf(':');
    return i < 0 ? this.peer : this.peer.slice(0, i);
  }

  /**
   * Where encoded bytes go. A function rather than the Bun socket so that tests can drive a
   * real session without a network, and so the socket dependency stays in one place.
   */
  private sink: ((bytes: Uint8Array) => void) | null = null;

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
    this.attachSink((bytes) => {
      socket.write(bytes);
    });
  }

  /** Attach a bare byte sink. Used by the TCP layer's tests and by the flow harness. */
  attachSink(sink: (bytes: Uint8Array) => void): void {
    this.sink = sink;
  }

  /** Raw write. Returns false when the socket has gone away. */
  write(bytes: Uint8Array): boolean {
    if (this.closed || this.sink === null) return false;
    try {
      this.sink(bytes);
      return true;
    } catch (err) {
      // A write failure is not necessarily fatal: the frame is already built and encrypted,
      // so a sink that rejects one write (backpressure, a half-closed peer) says nothing about
      // the integrity of the cipher stream. Closing the session here used to make a single
      // failed broadcast silently kill every later packet to that client.
      this.lastWriteError = err instanceof Error ? err.message : String(err);
      this.writeFailures += 1;
      return false;
    }
  }

  /** Send one packet built by `writer`, honouring its own mode. */
  send(writer: PacketWriter, gap = 0): boolean {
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
