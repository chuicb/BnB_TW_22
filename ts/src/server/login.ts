/**
 * Login server (:8510).
 *
 * Lifecycle, all VERIFIED against the reference implementation's traffic:
 *
 *   1. accept        -> send S->C 0 on the connect channel (mode 0) carrying keyA
 *   2. C->S 0        -> Stage B client hello: four u32 version hashes
 *                       reply 189, 2, 1, 53 in that exact order
 *   3. C->S 31       -> account list (encstrings), stored for the later ticket
 *   4. C->S 11       -> web-auth fallback; on success reply S->C 4 per account
 *   5. C->S 10       -> account availability / kick confirm -> S->C 5
 *   6. C->S 9        -> channel2 hash -> S->C 76 (+ channel status list)
 *   7. C->S 5        -> pick world/channel -> S->C 7 with redirect ip:port
 *
 * Opcode 0 is overloaded by phase: on the connect channel it is the server's Stage A, and
 * on the normal channel it is the client's Stage B hello. Dispatch therefore gates on
 * `session.phase`, not on the opcode alone.
 */
import { PacketReader, PacketWriter } from '../wire/packet.ts';
import { PacketCodecError } from '../wire/errors.ts';
import { encodeChannelList } from '../wire/channel-list.ts';
import { replyStageB, sendStageA } from './handshake.ts';
import { handleRegistration, isRegistrationOp } from './registration.ts';
import type { StageBResources } from './handshake.ts';
import { S2C_MODE } from './session.ts';
import type { Session } from './session.ts';
import { ipToWireU32 } from '../protocol/ip.ts';
import { resourceVersion } from '../wire/smartstream.ts';
import { CHANNEL_MODE_NORMAL } from './room.ts';
import type { Dispatcher } from './tcp.ts';

export interface LoginConfig {
  readonly resources: StageBResources;
  readonly forceResourceSync: boolean;
  readonly redirectIp: string;
  readonly redirectPort: number;
  /** Channels the client can be redirected to; index 0 is the operator-configured one. */
  readonly channels: readonly ChannelEntry[];
  readonly log?: (msg: string) => void;
  /**
   * Hand the channel server a one-shot ticket for this account. Called once S->C 7
   * succeeds -- the ticket is what C->S 6 on the other port redeems, and it carries the
   * world/channel the client was actually redirected to.
   */
  readonly issueTicket?: (
    account: string,
    uid: number,
    nick: string,
    world: number,
    channel: number,
  ) => void;
  readonly now?: () => number;
  readonly ticketTtlSec?: number;
  /**
   * Reserve the account row for a freshly registered id.
   *
   * The reference calls `profile_for(clean)` at this point so the id keeps one uid across the
   * later login. Without the equivalent, a registered account is only usable if some other
   * path happens to create it first -- the dialog reports success and then login fails.
   */
  readonly ensureAccount?: (account: string) => void;
  /** Resolve the same persistent identity the channel will load; not an authentication check. */
  readonly resolveIdentity?: (account: string) => { uid: number; nick: string };
  /**
   * Live count of logged-in, connected sessions in `(world, channel)`.
   *
   * Injected rather than computed here because the session roster lives on the server, not on the
   * login dispatcher, and the reference computes exactly this before each channel-list rebuild.
   * Omitted means "not tracked"; the roster's static `population` is used unchanged.
   */
  readonly populationOf?: (world: number, channel: number) => number;
  /** Unexpired in-flight redirects, excluding the same account/uid (replacement). */
  readonly reservationsOf?: (world: number, channel: number, account: string, uid: number) => number;
}

export interface ChannelEntry {
  readonly name: string;
  readonly world: number;
  readonly capacity: number;
  /**
   * Live population, or 0 when the owner does not track it.
   *
   * The reference recomputes this on every channel-list rebuild from logged-in, non-closed
   * sessions bucketed by `(world, channel)` and clamped to `capacity`
   * (emu_server.py:1205-1215). The number reaches the client in S->C 10 and is what makes the
   * server-select screen show a channel as busy rather than empty, so a constant 0 is a visible
   * defect rather than a harmless placeholder.
   */
  readonly population: number;
}

/**
 * Result codes for S->C 7 (`sub_56C0C8`); **anything not in this set means "redirect"**.
 *
 * Named, and transcribed from the spec rather than from memory: the previous literal was
 * `{0, 2, 3, 4, 5, 6}`, which was wrong in both directions.
 *
 *   missing  11 `ErrCheckingServer` -- a real code, so a client that sent it would have been
 *            handed a redirect it must not follow.
 *   extra    3 and 6 -- not codes at all, so those two "errors" would have suppressed the
 *            redirect payload for a *success* code.
 *
 * Neither showed up in behaviour only because this port emits just 0 and 1 (see `code` below),
 * which is exactly why the set was never exercised at its boundaries. Sources agree on the
 * value: `docs/BnB_TW_22_協定規格書.md:3255` and `:3640` (`if code not in {0,2,4,5,11}`),
 * `tools/re/consolidate.py:707`, and `emu_server.py:111` (`REDIRECT_ERRORS`).
 *
 * `3` and `6` are deliberately NOT kept "just in case": the whole question the set answers is
 * "did the server refuse?", and a success code must never enter it. A speculative member is
 * indistinguishable from a typo at the read site.
 */
export const REDIRECT_ERROR_CODES: ReadonlySet<number> = new Set([
  0,  // ErrCannotConnect
  2,  // PremiumRecommend
  4,  // ErrVersionMisMatch
  5,  // ErrServerNotActive
  11, // ErrCheckingServer
]);

export class LoginDispatcher implements Dispatcher {
  private readonly log: (msg: string) => void;
  /** Mutable: the channel listener may bind an OS-chosen port after this is constructed. */
  private redirectPort: number;

  constructor(private readonly cfg: LoginConfig) {
    this.log = cfg.log ?? (() => {});
    this.redirectPort = cfg.redirectPort;
  }

  /** Record the port the channel listener actually bound. */
  setRedirectPort(port: number): void {
    this.redirectPort = port;
  }

  onOpen(session: Session): void {
    // keyA is random per socket and 1..255: 0 would make the check byte keyless, and the
    // client treats a zero key as "not yet synced".
    const keyA = 1 + Math.floor(Math.random() * 255);
    sendStageA(session, keyA);
    session.phase = 'stage_b_normal';
  }

  dispatch(session: Session, opcode: number, payload: Uint8Array): void {
    const r = new PacketReader(payload, 2);
    switch (opcode) {
      case 0:
        if (session.phase === 'stage_b_normal') {
          const versions = [r.u32(), r.u32(), r.u32(), r.u32()];
          this.log(`[${session.peer}] Stage B versions=${versions.map((v) => `0x${v.toString(16)}`).join(',')}`);
          replyStageB(session, versions, this.cfg.resources, this.cfg.forceResourceSync);
          // `emu_server.py:1714` calls this window `select_channel`, not `lobby`: the login leg is
          // only ready to take a world/channel choice here, and it leaves the phase as soon as
          // one is made. Naming it `lobby` conflated "may choose a channel" with "is in the
          // lobby", which is a channel-server concept -- and it left C->S 5/9 with no gate at
          // all, so an unauthenticated socket could obtain a redirect and a second choice could
          // silently move an already-redirected session to another channel.
          session.phase = 'select_channel';
          return;
        }
        return;

      case 31: {
        // Account list: two encstrings (account + secret) per slot.
        const count = r.u8();
        if (count < 1 || count > 2) throw new PacketCodecError(`invalid account count ${count}`);
        const accounts: string[] = [];
        for (let i = 0; i < count; i++) {
          const account = decodeEncstring(r, 0x11223344).trim().slice(0, 32);
          const secret = decodeEncstring(r, 0x44332211);
          accounts.push(account);
          this.log(`[${session.peer}] C->S 31 account=${JSON.stringify(account)} secret_len=${secret.length}`);
        }
        // Client sub_5D893D sends entries in original order; the first is the primary.
        // Do not carry an earlier S->C 4 UID across a change of identity.
        if (session.account !== accounts[0]) { session.uid = 0; session.nick = ''; }
        session.account = accounts[0]!;
        session.loginAccountCount = count;
        return;
      }

      case 11: {
        // Web-auth fallback: gi blob, token, 16-byte mac, u32 flag.
        const gi = decodeEncstring(r, 0x11223344);
        const token = decodeEncstring(r, 0xaabbccdd);
        const mac = r.raw(16);
        const flag = r.u32();
        // Never log raw tokens or MACs -- credential hygiene.
        this.log(`[${session.peer}] C->S 11 web-auth gi=${gi.length} token=${token.length} mac=${mac.length} flag=${flag}`);
        // We have no trusted token-to-account resolver. Never turn a bearer token into an
        // account name, which would persist and echo credential material as identity data.
        if (session.account === '') {
          this.log(`[${session.peer}] web login refused: explicit account missing`);
          session.send(new PacketWriter(4, S2C_MODE).u8(1));
          return;
        }
        this.sendLoginSuccess(session);
        return;
      }

      case 3:
      case 4:
      case 12: {
        // Shapes and reply codes live in registration.ts: the reference dispatches these three
        // opcodes from *two* stages and both must answer identically. This is the login-stage
        // site (`select_channel`); channel.ts answers them on an unauthenticated channel socket.
        handleRegistration(
          {
            session,
            opcode: isRegistrationOp(opcode) ? opcode : 3,
            ensureAccount: this.cfg.ensureAccount,
            log: (m) => this.log(m),
          },
          r,
        );
        return;
      }

      case 10: {
        // Account availability / kick confirm. Both variants are answered with S->C 5
        // (CLoginStage::sub_567400), and the code is **0 = available / proceed**.
        //
        // This wrote 1, which is the *reverse* answer: the client blocks the whole login flow on
        // this reply, so "1" reads as "id taken" and the flow stops. Nothing caught it because
        // every suite sends C->S 10 only as a handshake step -- `await c.until(5)` -- and not one
        // of them reads the code byte back. The oracle's own test does, twice, with the reason
        // spelled out (`test_emu_server.py:2296`, `assertEqual(r5.u8(), 0, "0 = available")`).
        // The reference has no password store, so an id is never "taken" (`emu_server.py:1799`).
        //
        // The payload is consumed either way: the empty variant is the kick-duplicate confirm,
        // the string variant an availability probe. Both are logged, neither blocks.
        const probed = r.remaining > 0 ? r.string() : '';
        this.log(
          `[${session.peer}] C->S 10 ` +
            (probed === '' ? 'kick-dup confirm' : `check id (${probed.length} chars)`) +
            ' -> S->C 5 code=0',
        );
        session.send(new PacketWriter(5, S2C_MODE).u8(0));
        return;
      }

      case 9: {
        // Gated on the phase, exactly as `emu_server.py:1568` (`if op == 9 and
        // sess.phase == "select_channel"`). Accepting it at any time lets a client ask for the
        // resource table before the Stage B exchange; this phase is NOT proof of authentication.
        if (session.phase !== 'select_channel') {
          this.log(`[${session.peer}] C->S 9 ignored: phase=${session.phase}, not select_channel`);
          return;
        }
        // Channel2 hash echo. S->C 76 must return the client's own hash verbatim; +48140 is
        // only recomputed by sub_5D3BFC, not by S->C 10.
        const clientHash = r.u32();
        // Compare with the encoded SmartStream body version of the roster, not zero. `clientHash !== 0`
        // says "any client that has a hash at all is stale", which forces a full smartstream
        // download on every login and, worse, never lets an up-to-date client skip it.
        const payload = this.channelPayload();
        const channelVersion = resourceVersion(payload);
        if (session.channelPushed) {
          // A second C->S 9 (the client re-requesting after S->C 10) must not resend the table:
          // S->C 10 already wrote channel2_*.ssd to disk, so hasUpdate=0 tells the client to
          // reload its local cache. The reference tracks this on the session.
          const w = new PacketWriter(76, S2C_MODE).u32(clientHash).u8(0);
          session.send(w);
          this.sendChannelStatuses(session);
          return;
        }
        const need = clientHash !== channelVersion;
        const w = new PacketWriter(76, S2C_MODE).u32(clientHash).u8(need ? 1 : 0);
        if (need) w.smartstream(payload);
        session.send(w);
        this.sendChannelStatuses(session);
        // Set AFTER the list push, which is where the reference sets it (`send_channel_list_push`
        // at the tail of its C->S 9 handler). Setting it earlier makes this very reply report
        // hasUpdate=0 and the table is never delivered.
        session.channelPushed = true;
        return;
      }

      case 5: {
        // Gated on the phase, exactly as `emu_server.py:1592` (`if op == 5 and
        // sess.phase == "select_channel"`).
        //
        // Without the gate two things were possible that the reference forbids: a socket that had
        // never authenticated could send C->S 5 and receive a redirect *plus a redeemable ticket*
        // (the handler issues the ticket on the success path), and a session that had already
        // chosen a channel could choose again, silently moving to a second channel while holding
        // a ticket for the first.
        if (session.phase !== 'select_channel') {
          this.log(`[${session.peer}] C->S 5 ignored: phase=${session.phase}, not select_channel`);
          return;
        }
        // Pick world/channel: u8 world, u32 channel index within that world.
        const world = r.u8();
        const channel = r.u32();
        // `channel` is the index *within its world*, not into the flat roster
        // (emu_server.py:1593 "u32 channelIndexInWorld", resolved by `channel_entry` at
        // :1219-1227).
        //
        // Indexing the flat array here made every channel of world 2+ unreachable: with the
        // default roster (`[w1c0, w1c1, w2c0, w2c1]`), world 2 channel 0 looked up entry 0 --
        // a world-1 channel -- failed the `world` comparison and was refused with code 0. The
        // client reported "cannot connect" for the whole 自由頻道 group, so half the roster
        // could not be joined at all.
        const entry = this.channelEntry(world, channel);
        // Gate on the *live* count, not on `entry.population`.
        //
        // `entry.population` is the roster's static field and is 0 in every real configuration,
        // so this check could never fire: with `--channel-capacity 1` two players were both let
        // into the same channel, and the client was simultaneously shown a live population from
        // S->C 10 (`populationFor` below). Two different answers to "how full is this channel".
        //
        // `emu_server.py:1599-1601` reads `ch["population"]`, but there that field IS the live
        // count -- `_refresh_channels` recomputes it from `channel_sessions` before every C->S 5
        // (:1204-1216). This port keeps the static and live values separate, so the gate has to
        // ask the same question the display asks.
        const live = entry === undefined
          ? 0
          : this.populationFor(world, channel, entry.capacity, entry.population);
        // Reservations prevent two simultaneous redirects both consuming the last slot.
        // This is a simulator admission policy, not a recovered retail-server rule.
        const reserved = this.cfg.reservationsOf?.(world, channel, session.account, session.uid) ?? 0;
        // An empty name cannot be redeemed as a meaningful identity; in particular do not
        // issue an empty-account ticket after rejecting a token-only login. This is not auth.
        const ok = session.account !== '' && entry !== undefined && live + reserved < entry.capacity;
        // code 1 = success; anything outside REDIRECT_ERROR_CODES is treated as a success
        // code by the client, so the redirect fields must be appended only when it is one.
        const code = ok ? 1 : 0;
        const w = new PacketWriter(7, S2C_MODE).u8(code);
        if (!REDIRECT_ERROR_CODES.has(code)) {
          w.u8(world).u32(channel).u32(ipToWireU32(this.cfg.redirectIp)).u16(this.redirectPort);
          session.world = world;
          session.channel = channel;
          // The choice is made: the redirect is issued and this leg of the login is over, so the
          // phase moves on and a second C->S 5 is refused (`:1779` sets `lobby` here).
          session.phase = 'channel_selected';
          // Only issue the ticket once the redirect is actually being sent: a refused
          // channel must not leave a redeemable ticket behind.
          this.cfg.issueTicket?.(
            session.account,
            session.uid,
            session.nick || session.account,
            world,
            channel,
          );
        } else {
          this.log(`[${session.peer}] C->S 5 rejected code=${code} (world=${world} ch=${channel})`);
        }
        session.send(w);
        return;
      }

      default:
        this.log(`[${session.peer}] C->S ${opcode} not handled by the login stage`);
    }
  }

  private sendLoginSuccess(session: Session): void {
    // S->C 4 `Login_Result` (sub_566E08). The layout is fixed by spec L3582-3587; this used to
    // write `u8(1)` here -- code 1 is *wrong password*, so a web-auth fallback login told the
    // client its credentials were rejected and then never finished the handshake.
    // sub_5D85A0 only sends web-auth for one local player. A one-record success after a
    // two-account C->S 31 violates sub_566E08's count check; do not pretend it succeeded.
    if (session.loginAccountCount !== 1) {
      this.log(`[${session.peer}] web auth refused for ${session.loginAccountCount} local accounts`);
      session.send(new PacketWriter(4, S2C_MODE).u8(1));
      return;
    }
    if (this.cfg.resolveIdentity === undefined) {
      this.log(`[${session.peer}] login identity provider missing`);
      session.send(new PacketWriter(4, S2C_MODE).u8(1));
      return;
    }
    let identity: { uid: number; nick: string };
    try {
      identity = this.cfg.resolveIdentity(session.account);
    } catch (err) {
      this.log(`[${session.peer}] login identity unavailable: ${String(err)}`);
      session.send(new PacketWriter(4, S2C_MODE).u8(1));
      return;
    }
    session.uid = identity.uid;
    session.nick = identity.nick;
    const w = new PacketWriter(4, S2C_MODE);
    w.u8(0); // success
    w.u16(1); // loginKeyOrVer
    w.u8(1); // acctCount, must equal the count C->S 31 sent
    // One account slot. The tail fields are the TW client's fixed frame (`v26..v39` are unused by
    // this server, but they are part of the record: the client reads the record by stride, so a
    // short one makes every following field belong to the wrong account).
    w.u32(1) // v12
      .u32(ipToWireU32(this.cfg.redirectIp)) // v14: redirect IP, reading-order u32
      // v16: the LIVE port, not `cfg.redirectPort`. The listener is bound with the configured
      // value, which may be 0 (ephemeral -- every test uses it, and it is a valid CLI value);
      // `setRedirectPort(this.channel.port)` then replaces it with the port the OS actually
      // bound. S->C 7 below already reads the live field, so using the config here made the two
      // halves of one login advertise *different* ports: S->C 4 said 0 and S->C 7 said 41234.
      // The reference keeps a single mutable `self.redirect_port`, updated in
      // `start_listeners` (`emu_server.py:1304`) after the bind, and reads it in both places.
      .u32(this.redirectPort) // v16
      .u32(session.uid) // v18: real UID, echoed by C->S 6
      .string(session.account) // v19
      .u8(0) // v21
      .u32(1) // v23: MUST be non-zero or sub_5D941A clears the login state
      .string(session.nick) // v24
      .u32(0) // v26
      .u8(0) // v28
      .u16(0) // v30
      .u8(0) // v31
      .u8(0) // v33
      .u8(0) // v35
      .u32(0) // v37
      .u16(0); // v39
    // Channel-feature tail (`g72..g668`).
    w.u8(0).u8(0).u8(0).u8(0).u16(0).u8(0);
    // Feat(9)=T on TW: `u32 n, n * {u32 id, u16 group, u8 f13, str name, u8 f15}`. Zero entries
    // is the correct minimum -- the list is a promo/cash-shop catalogue, not login state.
    w.u32(0);
    session.send(w);
  }

  /** Build the current channel2 image independently of the Stage B multisvr resource. */
  channelPayload(): Uint8Array {
    const seenInWorld = new Map<number, number>();
    return encodeChannelList(
      this.cfg.channels.map((ch) => {
        const idx = seenInWorld.get(ch.world) ?? 0;
        seenInWorld.set(ch.world, idx + 1);
        return { ...ch, population: this.populationFor(ch.world, idx, ch.capacity, ch.population) };
      }),
    );
  }

  private sendChannelStatuses(session: Session): void {
    // S->C 10 `Channel_ListPush` (sub_5D42CF -> sub_5D3E91): `u8 hasUpdate`, then, when it is 1,
    // a smartstream carrying the *channel2 payload* -- the client reads it as
    // `channel2_%03d%s.ssd` and replaces its local cache with it.
    //
    // This used to write a flat per-channel list into op 10 (`u8 0, u16 count, then
    // {str name, u8 world, u16 capacity, u16 population} * n`) -- three separate mistakes:
    // the leading byte was 0 ("no update") while also carrying data, the record layout matched
    // neither `channel2` (eleven fields, see bnb_resources.py:228-243) nor anything else, and
    // the fields were big-endian while the payload is little-endian. A client that trusted the
    // leading 0 would keep its stale cache forever; one that read past it would misparse there.
    // `channel` is the index *within its world* -- the reference derives it with a per-world
    // counter (`world_seen`), not from the flat roster index, because a channel's identity in
    // the protocol is `(world, index-within-world)`.
    const payload = this.channelPayload();
    const w = new PacketWriter(10, S2C_MODE).u8(1);
    w.smartstream(payload);
    session.send(w);
    session.channelPushed = true;

    // S->C 12 (sub_5D4139 -> sub_5D4025): `u16 count` + `count * u16 mode`.
    //
    // This is not cosmetic. The low byte of each mode feeds sub_59DBD9, and 43..71 is what
    // enables sub_59DC29 -- the standard eight-slot prepare UI and the S->C 113 slot loop.
    // A client that never receives this packet builds no prepare stage, so the room looks
    // entered but the slots never appear. The reference warns about this in the same words.
    //
    // Sent only when the list push actually happened (C->S 9 here, or the forced push at
    // login); the reference does the same, so a cache-hit path stays silent.
    const s = new PacketWriter(12, S2C_MODE).u16(this.cfg.channels.length);
    for (let i = 0; i < this.cfg.channels.length; i += 1) s.u16(CHANNEL_MODE_NORMAL & 0xff);
    session.send(s);
  }

  /**
   * Resolve `(world, index-within-world)` to a roster entry.
   *
   * Mirrors `emu_server.py:1219-1227` (`channel_entry`). Deliberately the same walk as
   * `ChannelDispatcher.channelTitle`, because a roster where the two disagree would name a
   * channel one thing in S->C 16 and admit a different one in S->C 7.
   */
  private channelEntry(world: number, channel: number): ChannelEntry | undefined {
    let seen = 0;
    for (const entry of this.cfg.channels) {
      if (entry.world !== world) continue;
      if (seen === channel) return entry;
      seen += 1;
    }
    return undefined;
  }

  /**
   * Live population for one roster entry, or its static value when the owner does not track it.
   *
   * `population` is the *only* channel field whose value changes at runtime; the rest are
   * configuration. Clamped to capacity because the client renders `population/capacity`.
   */
  private populationFor(world: number, channel: number, capacity: number, fallback: number): number {
    const live = this.cfg.populationOf?.(world, channel);
    return live === undefined ? fallback : Math.min(capacity, live);
  }
}

/** Read an encstring: u16 length + rolling-XOR body, decoded as CP950. */
function decodeEncstring(r: PacketReader, seed: number): string {
  const bytes = r.encstringBytes(seed);
  return new TextDecoder('big5').decode(bytes);
}
