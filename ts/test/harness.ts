/**
 * Shared socket harness for the end-to-end suites.
 *
 * A `Client` here is a real TCP connection speaking the real framing: it sends with mode 2
 * and reads with mode 3, learns keyA from the first server frame, and buffers partial frames
 * across reads. Re-implementing this per test file is how the two copies eventually disagree
 * about counters -- which looks exactly like a protocol bug.
 *
 * There is no polling: `next` resolves from the socket's data callback, so a dropped wakeup
 * shows up as a timeout rather than as a flake.
 */
import { parseFrame, peekFrameLength } from '../src/wire/frame.ts';
import type { DecodedPacket } from '../src/wire/frame.ts';
import { PacketWriter } from '../src/wire/packet.ts';
import { SocketCipherState } from '../src/wire/socket-state.ts';
import { layoutFor, overhead } from '../src/wire/layout.ts';
import { MAX_FRAME_BYTES, XOR_U16, XOR_U32 } from '../src/wire/constants.ts';

/** A client that speaks both directions with the correct modes and counters. */
export class Client {
  private buf = new Uint8Array(0);
  /** Total bytes skipped while resyncing; exposed so a test can assert it stayed at zero. */
  resyncDrops = 0;
  private wake: Array<() => void> = [];
  /** Every opcode received so far, in order. Lets a test assert an absence. */
  readonly seen: number[] = [];
  /** Every packet received so far, for tests that need the bytes rather than the number. */
  readonly received: DecodedPacket[] = [];
  readonly crypto = new SocketCipherState(false);
  private socket: import('bun').Socket<undefined> | null = null;

  static async connect(port: number): Promise<Client> {
    const c = new Client();
    c.socket = await Bun.connect({
      hostname: '127.0.0.1',
      port,
      socket: {
        data: (_s, chunk) => {
          const merged = new Uint8Array(c.buf.length + chunk.length);
          merged.set(c.buf, 0);
          merged.set(chunk, c.buf.length);
          c.buf = merged;
          for (const w of c.wake.splice(0)) w();
        },
      },
    });
    return c;
  }

  send(w: PacketWriter): void {
    this.socket!.write(w.build(this.crypto));
  }

  /**
   * Send a `u16 opcode, body` frame whose body is written one byte at a time.
   *
   * Needed to construct payloads a correct client would never send -- a string length past the
   * end, a truncated tail. It deliberately does NOT use `raw()`: `raw()` is the 4/2/1 block
   * transform, so bytes handed to it are regrouped and XOR'd as u32/u16 rather than emitted
   * verbatim, which is what the server would then decode. Writing each byte through `u8()` is
   * the only way to place an exact byte sequence on the wire.
   */
  sendRaw(opcode: number, body: Uint8Array): void {
    const w = new PacketWriter(opcode, 2);
    for (const b of body) w.u8(b);
    this.socket!.write(w.build(this.crypto));
  }

  /**
   * Skip bytes until the buffer starts on a plausible frame boundary, or 0 if it already does.
   *
   * A frame boundary is not something this harness can assume: frames arrive in bursts (a
   * player joining emits 93/102/104/85 back to back) and the reader only drains while a test is
   * awaiting, so a partially-consumed frame can leave the buffer starting mid-frame. Without
   * this, `peekFrameLength` reads a length out of payload bytes and either returns an absurd
   * size or a `null` that never resolves -- which looks exactly like "the packet never arrived".
   *
   * The test for "plausible" is cheap and specific: the decoded body length must be at least the
   * opcode size and the whole frame must fit the ceiling. A random offset almost never satisfies
   * both, so scanning a few bytes is enough in practice.
   */
  private resync(mode: number, isConnect: boolean): number {
    const lay = layoutFor(mode, isConnect);
    const opBytes = isConnect ? 1 : 2;
    const overheadBytes = overhead(lay);
    for (let skip = 0; skip < this.buf.length; skip += 1) {
      const view = this.buf.subarray(skip);
      let blen: number;
      try {
        if (view.length < lay.lenOff + lay.lenSize) return skip;
        if (mode === 0) blen = (view[lay.lenOff]! << 8) | view[lay.lenOff + 1]!;
        else if (mode === 1 || mode === 2) {
          blen = (((view[lay.lenOff]! << 8) | view[lay.lenOff + 1]!) ^ XOR_U16) & 0xffff;
        } else {
          blen = (((view[lay.lenOff]! << 24) | (view[lay.lenOff + 1]! << 16) |
                   (view[lay.lenOff + 2]! << 8) | view[lay.lenOff + 3]!) ^ XOR_U32) >>> 0;
        }
      } catch {
        return skip;
      }
      if (blen >= opBytes && overheadBytes + blen <= MAX_FRAME_BYTES) return skip;
    }
    return 0;
  }

  /**
   * Read the next frame of a given direction.
   *
   * The first server->client frame on a socket teaches keyA from its check byte, so mode 0
   * is read on the connect channel and mode 3 afterwards.
   */
  async next(mode: number, isConnect: boolean, timeoutMs = 2000): Promise<DecodedPacket> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const resynced = this.resync(mode, isConnect);
      if (resynced > 0) {
        // Bytes were discarded to reach a plausible frame boundary. This happens after a
        // short frame follows a burst: the reader stops calling `next`, the socket keeps
        // appending, and the next `peek` starts mid-frame.
        this.resyncDrops += resynced;
      }
      const total = peekFrameLength(this.buf, mode, isConnect);
      if (total !== null && this.buf.length >= total) {
        const frame = this.buf.subarray(0, total);
        this.buf = this.buf.subarray(total);
        const pkt = parseFrame(frame, mode, this.crypto, isConnect);
        this.seen.push(pkt.opcode);
        this.received.push(pkt);
        return pkt;
      }
      if (Date.now() > deadline) throw new Error(`timeout: ${mode}/${isConnect}`);
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          const i = this.wake.indexOf(fn);
          if (i >= 0) this.wake.splice(i, 1);
          resolve();
        }, Math.max(1, deadline - Date.now()));
        const fn = () => {
          clearTimeout(timer);
          resolve();
        };
        this.wake.push(fn);
      });
    }
  }

  /** Read frames until one has the wanted opcode; returns it and everything skipped. */
  async until(opcode: number, timeoutMs = 2000): Promise<{ pkt: DecodedPacket; skipped: number[] }> {
    const skipped: number[] = [];
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const pkt = await this.next(3, false, Math.max(1, deadline - Date.now()));
      if (pkt.opcode === opcode) return { pkt, skipped };
      skipped.push(pkt.opcode);
    }
  }

  /**
   * Wait for the `nth` (0-based) packet with `opcode` and return its payload.
   *
   * `until` returns the *first* match it sees and leaves earlier non-matching frames in
   * `received`, so a broadcast that emits the same opcode several times (one per member) cannot
   * be read back by calling `until(same)` repeatedly -- the second call just returns the first
   * packet again. This counts what has already arrived and keeps reading until the wanted
   * occurrence shows up.
   */
  async nthOpcode(opcode: number, nth = 0, timeoutMs = 2000): Promise<Uint8Array> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const matches = this.received.filter((p) => p.opcode === opcode);
      if (matches.length > nth) return matches[nth]!.payload;
      if (Date.now() > deadline) {
        throw new Error(
          `timeout waiting for ${opcode} #${nth}; saw ${this.seen.join(',') || '(nothing)'}`,
        );
      }
      await this.next(3, false, Math.max(1, deadline - Date.now()));
    }
  }

  /** Payload of the most recent packet with `opcode`, or undefined if none arrived. */
  lastBytes(opcode: number): Uint8Array | undefined {
    const last = this.received.filter((p) => p.opcode === opcode).at(-1);
    return last?.payload;
  }

  /** True when `opcode` has been received at any point on this connection. */
  has(opcode: number): boolean {
    return this.seen.includes(opcode);
  }

  end(): void {
    this.socket?.end();
  }
}

/** Drive a fresh connection through Stage A + Stage B on the login port. */
export async function stageAandB(loginPort: number): Promise<Client> {
  const c = await Client.connect(loginPort);
  await c.next(0, true);
  c.send(new PacketWriter(0, 2).u32(0).u32(0).u32(0).u32(0));
  for (let i = 0; i < 4; i++) await c.next(3, false);
  return c;
}

/** C->S 31 carries the account name and a throwaway credential pair. */
export function sendAccountName(c: Client, account: string): void {
  c.send(new PacketWriter(31, 2).u8(1).encstring(account, 0x11223344).encstring('secret', 0x44332211));
}

/**
 * Login on the login port and authenticate on the channel port, returning the channel client.
 *
 * C->S 6 echoes uid 0 because the client does not learn its real uid until the channel
 * answers, which is why the ticket is keyed by account *and* uid.
 */
export async function loginToChannel(
  ports: { loginPort: number; channelPort: number },
  account: string,
): Promise<Client> {
  const login = await stageAandB(ports.loginPort);
  sendAccountName(login, account);
  login.send(new PacketWriter(10, 2));
  await login.until(5);
  login.send(new PacketWriter(5, 2).u8(1).u32(0));
  await login.until(7);
  login.end();

  const ch = await Client.connect(ports.channelPort);
  await ch.next(0, true);
  ch.send(new PacketWriter(6, 2).u8(1).string(account).u32(0).u32(1).u8(0).u32(0).u32(0));
  await ch.until(16);
  return ch;
}
