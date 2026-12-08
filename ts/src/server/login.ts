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
import { replyStageB, sendStageA } from './handshake.ts';
import type { StageBResources } from './handshake.ts';
import { S2C_MODE } from './session.ts';
import type { Session } from './session.ts';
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
}

export interface ChannelEntry {
  readonly name: string;
  readonly world: number;
  readonly capacity: number;
  readonly population: number;
}

/**
 * Encode an IPv4 address for S->C 7 so the client dials the right host.
 *
 * PacketWriter.u32 writes big-endian, so the *value* must be the address in reading order:
 * 10.20.30.40 -> 0x0A141E28, which goes on the wire as 0a 14 1e 28. Using the
 * little-endian dword from inet_aton (0x281E140A) would emit 28 1e 14 0a and the client
 * would dial 40.30.20.10. The wire bytes, not the numeric value, are what must match.
 */
export function ipToWireU32(ip: string): number {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    throw new Error(`invalid IPv4 address: ${ip}`);
  }
  const [a, b, c, d] = parts as [number, number, number, number];
  // The u32 is written big-endian by PacketWriter, so the *value* must be the address in
  // reading order: a<<24 | b<<16 | c<<8 | d. Writing the little-endian inet_aton dword
  // instead would put 10.20.30.40 on the wire as 28 1e 14 0a and the client would dial
  // 40.30.20.10.
  return ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
}

/** Result codes for S->C 7; anything not in this set means "redirect". */
const REDIRECT_ERROR_CODES = new Set([0, 2, 3, 4, 5, 6]);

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
          session.phase = 'lobby';
          return;
        }
        return;

      case 31: {
        // Account list: two encstrings (account + secret) per slot.
        const count = r.u8();
        for (let i = 0; i < Math.min(count, 2); i++) {
          const account = decodeEncstring(r, 0x11223344);
          const secret = decodeEncstring(r, 0x44332211);
          session.account = account.trim().slice(0, 32);
          this.log(`[${session.peer}] C->S 31 account=${JSON.stringify(session.account)} secret_len=${secret.length}`);
        }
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
        if (session.account === '') {
          const fallback = token.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 32);
          session.account = fallback || `webuser_${session.uid || 'anon'}`;
        }
        this.sendLoginSuccess(session);
        return;
      }

      case 10: {
        // Account availability / kick confirm. Both the string and the empty variant are
        // answered with S->C 5 (CLoginStage::sub_567400).
        session.send(new PacketWriter(5, S2C_MODE).u8(1));
        return;
      }

      case 9: {
        // Channel2 hash echo. S->C 76 must return the client's own hash verbatim; +48140 is
        // only recomputed by sub_5D3BFC, not by S->C 10.
        const clientHash = r.u32();
        const need = clientHash !== 0;
        const w = new PacketWriter(76, S2C_MODE).u32(clientHash).u8(need ? 1 : 0);
        if (need) {
          const payload = this.cfg.resources.payloads.get(1);
          if (payload !== undefined) w.smartstream(payload);
        }
        session.send(w);
        this.sendChannelStatuses(session);
        return;
      }

      case 5: {
        // Pick world/channel: u8 world, u32 channel index within that world.
        const world = r.u8();
        const channel = r.u32();
        const entry = this.cfg.channels[channel];
        const ok = entry !== undefined && entry.world === world && entry.population < entry.capacity;
        // code 1 = success; anything outside REDIRECT_ERROR_CODES is treated as a success
        // code by the client, so the redirect fields must be appended only when it is one.
        const code = ok ? 1 : 0;
        const w = new PacketWriter(7, S2C_MODE).u8(code);
        if (!REDIRECT_ERROR_CODES.has(code)) {
          w.u8(world).u32(channel).u32(ipToWireU32(this.cfg.redirectIp)).u16(this.redirectPort);
          session.world = world;
          session.channel = channel;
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
    // S->C 4 carries the per-account (uid, v19) pair the client echoes in C->S 6 later.
    session.uid = session.uid || 1001;
    const w = new PacketWriter(4, S2C_MODE);
    w.u8(1).u32(0).u32(session.uid).string(session.account).u8(0);
    session.send(w);
  }

  private sendChannelStatuses(session: Session): void {
    const w = new PacketWriter(10, S2C_MODE).u8(0).u16(this.cfg.channels.length);
    for (const ch of this.cfg.channels) {
      w.string(ch.name).u8(ch.world).u16(ch.capacity).u16(ch.population);
    }
    session.send(w);
  }
}

/** Read an encstring: u16 length + rolling-XOR body, decoded as CP950. */
function decodeEncstring(r: PacketReader, seed: number): string {
  const bytes = r.encstringBytes(seed);
  return new TextDecoder('big5').decode(bytes);
}
