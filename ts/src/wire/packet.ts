/**
 * PacketWriter / PacketReader -- the mode-aware payload codec.
 *
 * Mirrors server/bnb_codec.py's classes of the same name, which in turn mirror CA.exe's
 * CSendPacket / CPacketReader virtual pairs:
 *
 *   write u8  sub_695FE0    read u8  sub_6974B0
 *   write u16 sub_696070    read u16 sub_6966B0
 *   write u32 sub_696100    read u32 sub_6966F0
 *   write u64 sub_696190    read u64 sub_6967D0
 *   write raw sub_696210    read raw sub_696770
 *
 * Two invariants are worth stating because the Python reference got them wrong at
 * different times:
 *
 *  1. The opcode is an ordinary typed field. It is written through the same u16 writer as
 *     any other field and therefore carries the scalar XOR in modes 1..3.
 *  2. `raw()` is the 4/2/1 block transform, NOT a byte copy, in modes 1..3. Reading bytes
 *     that a raw() wrote with individual u8() calls is a bug -- see rawblock.ts.
 */
import { MAX_STRING_BYTES } from './constants.ts';
import { PacketCodecError } from './errors.ts';
import {
  decodeU16,
  decodeU32,
  decodeU64,
  decodeU8,
  encodeU16,
  encodeU32,
  encodeU64,
  encodeU8,
} from './primitives.ts';
import { decodeRawBlock, encodeRawBlock } from './rawblock.ts';
import { rollingXorDecrypt, rollingXorEncrypt } from './rolling.ts';
import { smartstreamDecodeInner, smartstreamEncodePacket } from './smartstream.ts';
import type { SocketCipherState } from './socket-state.ts';
import { buildFrame } from './frame.ts';
import { cp950EncodeOverrides, cp950Records } from './cp950-table.ts';

/**
 * CP950 (Big5) text codec.
 *
 * The mapping table is generated from Python's cp950 codec by tools/gen_cp950.py, so the
 * TypeScript port and the Python oracle cannot drift. Unmappable input becomes '?' on
 * encode and U+FFFD on decode, matching `errors="replace"` on the Python side.
 */
const CP950_ENC = new Map<string, number>();
const CP950_DEC = new Map<number, string>();
let cp950Loaded = false;

function loadCp950(): void {
  if (cp950Loaded) return;
  cp950Loaded = true;
  for (const [pair, code] of cp950Records()) {
    const ch = String.fromCharCode(code);
    CP950_DEC.set(pair, ch);
    CP950_ENC.set(ch, pair);
  }
  for (const [codePoint, pair] of cp950EncodeOverrides()) {
    CP950_ENC.set(String.fromCodePoint(codePoint), pair);
  }
}

/** CP950 bytes -> string (errors="replace"). */
export function decodeCp950(b: Uint8Array): string {
  loadCp950();
  let out = '';
  for (let i = 0; i < b.length; i++) {
    const byte = b[i]!;
    if (byte < 0x80) {
      out += String.fromCharCode(byte);
      continue;
    }
    if (i + 1 < b.length) {
      const ch = CP950_DEC.get((byte << 8) | b[i + 1]!);
      if (ch !== undefined) {
        out += ch;
        i++;
        continue;
      }
    }
    out += '\ufffd';
  }
  return out;
}

/**
 * String -> CP950 bytes (errors="replace"), truncating at maxLen on a character
 * boundary so a trailing lead byte can never be emitted.
 */
export function toCp950Bytes(s: string | Uint8Array, maxLen = 0xffff): Uint8Array {
  if (s instanceof Uint8Array) return Uint8Array.from(s.subarray(0, maxLen));
  loadCp950();
  const out: number[] = [];
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp < 0x80) {
      if (out.length + 1 > maxLen) break;
      out.push(cp);
      continue;
    }
    const pair = CP950_ENC.get(ch);
    if (pair === undefined) {
      if (out.length + 1 > maxLen) break;
      out.push(0x3f);
      continue;
    }
    if (out.length + 2 > maxLen) break;
    out.push(pair >> 8, pair & 0xff);
  }
  return Uint8Array.from(out);
}

export class PacketWriter {
  readonly opcode: number;
  readonly mode: number;
  readonly isConnect: boolean;
  private parts: Uint8Array[] = [];

  constructor(opcode: number, mode = 2, isConnect = false) {
    this.opcode = opcode;
    this.mode = mode;
    this.isConnect = isConnect;
  }

  u8(v: number): this {
    this.parts.push(Uint8Array.of(encodeU8(v, this.mode)));
    return this;
  }

  u16(v: number): this {
    const e = encodeU16(v, this.mode);
    this.parts.push(Uint8Array.of((e >>> 8) & 0xff, e & 0xff));
    return this;
  }

  i16(v: number): this {
    return this.u16(v & 0xffff);
  }

  u32(v: number): this {
    const e = encodeU32(v, this.mode);
    this.parts.push(Uint8Array.of((e >>> 24) & 0xff, (e >>> 16) & 0xff, (e >>> 8) & 0xff, e & 0xff));
    return this;
  }

  u64(v: bigint): this {
    const e = encodeU64(v, this.mode);
    const out = new Uint8Array(8);
    for (let i = 7; i >= 0; i--) out[i] = Number((e >> BigInt(8 * (7 - i))) & 0xffn);
    this.parts.push(out);
    return this;
  }

  raw(b: Uint8Array): this {
    this.parts.push(encodeRawBlock(b, this.mode));
    return this;
  }

  string(s: string | Uint8Array): this {
    const b = toCp950Bytes(s, MAX_STRING_BYTES);
    const e = encodeU16(b.length, this.mode);
    this.parts.push(Uint8Array.of((e >>> 8) & 0xff, e & 0xff));
    this.parts.push(encodeRawBlock(b, this.mode));
    return this;
  }

  /** sub_6956E0: mode-aware u16 length + rolling-XOR body (not a raw block). */
  encstring(s: string | Uint8Array, seed: number): this {
    const b = toCp950Bytes(s, MAX_STRING_BYTES);
    const e = encodeU16(b.length, this.mode);
    this.parts.push(Uint8Array.of((e >>> 8) & 0xff, e & 0xff));
    this.parts.push(rollingXorEncrypt(b, seed));
    return this;
  }

  smartstream(payload: Uint8Array): this {
    this.parts.push(smartstreamEncodePacket(payload, this.mode));
    return this;
  }

  /** Concatenate opcode + fields. The opcode goes through the same writer as any u16/u8. */
  body(): Uint8Array {
    const head = this.isConnect
      ? Uint8Array.of(encodeU8(this.opcode & 0xff, this.mode))
      : (() => {
          const e = encodeU16(this.opcode & 0xffff, this.mode);
          return Uint8Array.of((e >>> 8) & 0xff, e & 0xff);
        })();
    let total = head.length;
    for (const p of this.parts) total += p.length;
    const out = new Uint8Array(total);
    out.set(head, 0);
    let off = head.length;
    for (const p of this.parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  }

  build(state: SocketCipherState, gapByte = 0): Uint8Array {
    return buildFrame(this.body(), this.mode, state, this.isConnect, gapByte);
  }
}

export class PacketReader {
  readonly data: Uint8Array;
  readonly mode: number;
  pos = 0;

  constructor(payload: Uint8Array, mode = 2) {
    this.data = payload;
    this.mode = mode;
  }

  get remaining(): number {
    return this.data.length - this.pos;
  }

  private take(n: number): Uint8Array {
    if (this.remaining < n) {
      throw new PacketCodecError(`Buffer underflow: need ${n}, have ${this.remaining}`);
    }
    const b = this.data.subarray(this.pos, this.pos + n);
    this.pos += n;
    return b;
  }

  u8(): number {
    return decodeU8(this.take(1)[0]!, this.mode);
  }

  u16(): number {
    const b = this.take(2);
    return decodeU16((b[0]! << 8) | b[1]!, this.mode);
  }

  i16(): number {
    const v = this.u16();
    return v & 0x8000 ? v - 0x10000 : v;
  }

  u32(): number {
    const b = this.take(4);
    const be = ((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8) | b[3]!) >>> 0;
    return decodeU32(be, this.mode);
  }

  u64(): bigint {
    const b = this.take(8);
    let v = 0n;
    for (const byte of b) v = (v << 8n) | BigInt(byte);
    return decodeU64(v, this.mode);
  }

  raw(n: number): Uint8Array {
    return decodeRawBlock(this.take(n), this.mode);
  }

  stringBytes(): Uint8Array {
    const n = this.u16();
    return this.raw(n);
  }

  string(): string {
    return decodeCp950(this.stringBytes());
  }

  encstringBytes(seed: number): Uint8Array {
    const n = this.u16();
    return rollingXorDecrypt(this.take(n), seed);
  }

  smartstream(): Uint8Array {
    if (this.mode === 0) {
      const { payload, consumed } = smartstreamDecodeInner(this.data.subarray(this.pos));
      this.pos += consumed;
      return payload;
    }
    const lenBytes = this.take(4);
    const be = ((lenBytes[0]! << 24) | (lenBytes[1]! << 16) | (lenBytes[2]! << 8) | lenBytes[3]!) >>> 0;
    // The outer u32 is an ordinary field, so it carries the scalar XOR.
    const innerLen = decodeU32(be, this.mode);
    const inner = this.take(innerLen);
    const { payload, consumed } = smartstreamDecodeInner(inner);
    if (consumed !== innerLen) throw new PacketCodecError('SmartStream inner length mismatch');
    return payload;
  }
}
