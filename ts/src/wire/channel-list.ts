/**
 * `channel2_%03d%s.ssd` payload encoder -- the body of S->C 10's smartstream.
 *
 * Reference: `bnb_resources.py:228-243` / `encode_channel_list`. The client reads this as its
 * channel table (`sub_5D3BFC` / `sub_5D3D3F`), so the layout is not free-form:
 *
 *   u16 count
 *   count * {
 *     str  name        (<= 32 bytes, CP950)
 *     u16  f37900
 *     u32  f41996
 *     u32  capacity
 *     u16  world
 *     u32  f46092
 *     u32  population
 *     u8   f48144
 *     u8   f52240
 *     u16  f56336
 *     u16  f60432
 *   }
 *
 * Everything is little-endian, unlike the rest of the protocol, because this blob is a file
 * image the client maps rather than a field-encoded packet.
 *
 * The `f*` fields are named after the client-side offsets they land on; this server has no
 * meaning for them and writes zero, which is what the reference does for an absent value.
 */
import { decodeCp950, toCp950Bytes } from './packet.ts';

export interface ChannelRecord {
  readonly name: string;
  readonly world: number;
  readonly capacity: number;
  readonly population: number;
}

/** The client's channel arrays hold at most 64 entries (stride 0x400). */
export const MAX_CHANNELS = 64;

/** Longest channel name the client's 32-byte `_mbsncpy` buffer can hold. */
const MAX_CHANNEL_NAME_BYTES = 32;

class LEWriter {
  private buf = new Uint8Array(256);
  private len = 0;

  private ensure(n: number): void {
    if (this.len + n <= this.buf.length) return;
    let cap = this.buf.length;
    while (cap < this.len + n) cap *= 2;
    const next = new Uint8Array(cap);
    next.set(this.buf.subarray(0, this.len));
    this.buf = next;
  }

  u8(v: number): this {
    this.ensure(1);
    this.buf[this.len++] = v & 0xff;
    return this;
  }

  u16(v: number): this {
    this.ensure(2);
    this.buf[this.len++] = v & 0xff;
    this.buf[this.len++] = (v >>> 8) & 0xff;
    return this;
  }

  u32(v: number): this {
    this.ensure(4);
    this.buf[this.len++] = v & 0xff;
    this.buf[this.len++] = (v >>> 8) & 0xff;
    this.buf[this.len++] = (v >>> 16) & 0xff;
    this.buf[this.len++] = (v >>> 24) & 0xff;
    return this;
  }

  raw(b: Uint8Array): this {
    this.ensure(b.length);
    this.buf.set(b, this.len);
    this.len += b.length;
    return this;
  }

  /** `str`: u16 length followed by the CP950 bytes, both little-endian. */
  str(s: string): this {
    const b = toCp950Bytes(s, MAX_CHANNEL_NAME_BYTES);
    this.u16(b.length);
    return this.raw(b);
  }

  bytes(): Uint8Array {
    return this.buf.slice(0, this.len);
  }
}

/**
 * Encode a channel roster for S->C 10.
 *
 * The name is clamped to 32 *bytes* rather than 32 characters: the client's buffer is 32 bytes
 * and `toCp950Bytes` clamps on a character boundary, so a name of Chinese characters cannot end
 * mid-sequence. Exceeding the entry limit is refused rather than truncated -- a client that
 * receives 65 entries writes past its own array.
 */
export function encodeChannelList(channels: readonly ChannelRecord[]): Uint8Array {
  if (channels.length > MAX_CHANNELS) {
    throw new RangeError(`channel roster holds at most ${MAX_CHANNELS} entries, got ${channels.length}`);
  }
  const w = new LEWriter().u16(channels.length);
  for (const ch of channels) {
    w.str(ch.name);
    w.u16(0); // f37900
    w.u32(0); // f41996
    w.u32(ch.capacity);
    w.u16(ch.world);
    w.u32(0); // f46092
    w.u32(ch.population);
    w.u8(0); // f48144
    w.u8(0); // f52240
    w.u16(0); // f56336
    w.u16(0); // f60432
  }
  return w.bytes();
}

/**
 * Decode the `channel2` payload back into records.
 *
 * Written for the CLI tests, where the question is not "did a packet go out" but "did the
 * operator's flag reach the field the client actually reads". It lives here rather than in the
 * test so the encoder and decoder stay in one file: a field added to one and not the other is
 * the defect this pair is meant to make visible.
 */
export function decodeChannelList(payload: Uint8Array): ChannelRecord[] {
  let o = 0;
  const u8 = (): number => payload[o++]!;
  const u16 = (): number => {
    const v = payload[o]! | (payload[o + 1]! << 8);
    o += 2;
    return v;
  };
  const u32 = (): number => {
    const v = (payload[o]! | (payload[o + 1]! << 8) | (payload[o + 2]! << 16)) + payload[o + 3]! * 2 ** 24;
    o += 4;
    return v >>> 0;
  };
  const str = (): string => {
    const n = u16();
    const b = payload.slice(o, o + n);
    o += n;
    return decodeCp950(b);
  };
  const count = u16();
  const out: ChannelRecord[] = [];
  for (let i = 0; i < count; i++) {
    const name = str();
    u16(); // f37900
    u32(); // f41996
    const capacity = u32();
    const world = u16();
    u32(); // f46092
    const population = u32();
    u8(); // f48144
    u8(); // f52240
    u16(); // f56336
    u16(); // f60432
    out.push({ name, world, capacity, population });
  }
  return out;
}
