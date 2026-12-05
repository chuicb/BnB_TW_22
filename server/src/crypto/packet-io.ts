import { crc32BnB, crc8BnB } from "./crc.ts";
import {
  HEADER_SBOX_DEC_0,
  HEADER_SBOX_ENC_0,
  KEY_STR_SEEDS,
  scrambleRawBytes,
  streamDecrypt,
  streamEncrypt,
  unscrambleRawBytes,
} from "./cipher.ts";
import { decodeCp950, encodeCp950 } from "./cp950.ts";

export type EncryptDegree = 0 | 1 | 2 | 3;

/** Degrees 0–2 encode the frame payload size in an unsigned 16-bit field. */
export const MAX_U16_FRAME_PAYLOAD_BYTES = 0xffff;
/** Existing decoder limit for degree 3, not a claim about the original client. */
export const MAX_DEGREE_3_DECODE_PAYLOAD_BYTES = 0x40000;

/**
 * Exact CA.exe CSendPacket / CRecvPacket Serializer & Deserializer
 * Verified against 0x00669010..0x00669490 & 0x006955F0..0x00698350:
 *
 * When `degree` is `1`, `2`, or `3`:
 *  - `u8`:  `val ^ 0x5A`
 *  - `u16`: Big-Endian `(val ^ 0xA569)`
 *  - `u32`: Big-Endian `(val ^ 0x96CA5395)`
 *  - `u64`: High 32 bits Big-Endian plain, Low 32 bits Big-Endian `(low32 ^ 0x71B18589)`
 *  - `raw(N)`: `scrambleRawBytes` (`sub_6692F0` / `sub_669490`)
 *  - `str`: `writeU16(len) + scrambleRawBytes(cp950(str))`
 *  - `keyStr(str, seed32)`: `writeU16(len) + streamEncrypt(cp950(str), seed32)` (`sub_697AD0`)
 *  - `SmartStream`: `writeU32(container.len) + writeRaw(container)` (`sub_6962A0`)
 *
 * When `degree` is `0`:
 *  - All primitives & raw bytes are unscrambled Big-Endian, and `SmartStream` omits the outer `u32` length (`sub_6962A0` else branch).
 */

export const PERMANENT_VARIANT_TIME = 73050.0; // 2099-12-31 in OLE Automation DATE

/**
 * Convert Unix timestamp (seconds) to OLE Automation `DATE` (`VariantTime`, IEEE-754 f64 days since 1899-12-30).
 * Verified against `VariantTimeToSystemTime` in `sub_594ECF` (`0x00594ECF`) & `sub_58EBFE` (`0x0058EBFE`).
 */
export function unixSecToVariantTime(unixSec: number): number {
  if (!unixSec || unixSec <= 0) {
    return PERMANENT_VARIANT_TIME;
  }
  return unixSec / 86400 + 25569.0;
}

export class PacketWriter {
  private chunks: Uint8Array[] = [];
  private totalLen = 0;
  public readonly opcode: number;
  public readonly degree: EncryptDegree;

  constructor(opcodeU16?: number, degree: EncryptDegree = 3) {
    this.opcode = opcodeU16 ?? 0;
    this.degree = degree;
    if (opcodeU16 !== undefined) {
      this.writeU16(opcodeU16);
    }
  }

  get length(): number {
    return this.totalLen;
  }

  private get scrambled(): boolean {
    return this.degree >= 1 && this.degree <= 3;
  }

  writeU8(v: number): this {
    const b = new Uint8Array(1);
    b[0] = this.scrambled ? ((v ^ 0x5a) & 0xff) : (v & 0xff);
    this.chunks.push(b);
    this.totalLen += 1;
    return this;
  }

  writeI8(v: number): this {
    return this.writeU8(v & 0xff);
  }

  writeBool(v: boolean): this {
    return this.writeU8(v ? 1 : 0);
  }

  writeU16(v: number): this {
    const b = new Uint8Array(2);
    const out = this.scrambled ? ((v ^ 0xa569) & 0xffff) : (v & 0xffff);
    new DataView(b.buffer).setUint16(0, out, false);
    this.chunks.push(b);
    this.totalLen += 2;
    return this;
  }

  writeI16(v: number): this {
    return this.writeU16(v & 0xffff);
  }

  writeU32(v: number): this {
    const b = new Uint8Array(4);
    const out = this.scrambled ? (((v ^ 0x96ca5395) >>> 0)) : (v >>> 0);
    new DataView(b.buffer).setUint32(0, out, false);
    this.chunks.push(b);
    this.totalLen += 4;
    return this;
  }

  writeI32(v: number): this {
    return this.writeU32(v >>> 0);
  }

  writeU64(v: bigint): this {
    const b = new Uint8Array(8);
    const dv = new DataView(b.buffer);
    const hi = Number((v >> 32n) & 0xffffffffn) >>> 0;
    const loRaw = Number(v & 0xffffffffn) >>> 0;
    const lo = this.scrambled ? ((loRaw ^ 0x71b18589) >>> 0) : loRaw;
    dv.setUint32(0, hi, false);
    dv.setUint32(4, lo, false);
    this.chunks.push(b);
    this.totalLen += 8;
    return this;
  }

  writeRaw(bytes: Uint8Array): this {
    const out = this.scrambled ? scrambleRawBytes(bytes) : new Uint8Array(bytes);
    this.chunks.push(out);
    this.totalLen += out.length;
    return this;
  }

  writeZeros(count: number): this {
    if (count > 0) {
      this.writeRaw(new Uint8Array(count));
    }
    return this;
  }

  /**
   * Write 4-byte Little-Endian `u32` via `writeRaw(4)` (`sub_697640(..., 4u)` / `sub_436747` in `PTimebombServer` `S->C 183`).
   */
  writeU32LE(v: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v >>> 0, true);
    return this.writeRaw(b);
  }

  /**
   * Write 8-byte Little-Endian IEEE-754 OLE `VariantTime` (`sub_697640(..., 8u)`).
   */
  writeVariantTime(unixSec = 0): this {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setFloat64(0, unixSecToVariantTime(unixSec), true);
    return this.writeRaw(b);
  }

  writeStr(text: string): this {
    const raw = encodeCp950(text);
    if (raw.length > 0x7fff) {
      this.writeU16(0);
      return this;
    }
    this.writeU16(raw.length);
    if (raw.length > 0) {
      this.writeRaw(raw);
    }
    return this;
  }

  writeKeyStr(text: string, seed32: number = KEY_STR_SEEDS.LOGIN_ID): this {
    const raw = encodeCp950(text);
    if (raw.length > 0x7fff) {
      this.writeU16(0);
      return this;
    }
    this.writeU16(raw.length);
    if (raw.length > 0) {
      // sub_697AD0 writes streamEncrypt directly without scrambleRawBytes!
      const enc = streamEncrypt(raw, seed32);
      this.chunks.push(enc);
      this.totalLen += enc.length;
    }
    return this;
  }

  /**
   * sub_6962A0: In Degree 1..3, writes `[u32(container.length), raw(container)]`.
   * In Degree 0, writes `raw(container)` directly.
   */
  writeSmartStream(container: Uint8Array): this {
    if (this.scrambled) {
      this.writeU32(container.length);
    }
    this.writeRaw(container);
    return this;
  }

  toPayloadBytes(): Uint8Array {
    const out = new Uint8Array(this.totalLen);
    let pos = 0;
    for (const c of this.chunks) {
      out.set(c, pos);
      pos += c.length;
    }
    return out;
  }
}

export class PacketReader {
  private readonly view: DataView;
  private offset = 0;
  public readonly degree: EncryptDegree;

  constructor(private readonly buf: Uint8Array, degree: EncryptDegree = 2) {
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    this.degree = degree;
  }

  private get scrambled(): boolean {
    return this.degree >= 1 && this.degree <= 3;
  }

  get remaining(): number {
    return this.buf.byteLength - this.offset;
  }

  get position(): number {
    return this.offset;
  }

  seek(pos: number): void {
    this.offset = Math.max(0, Math.min(pos, this.buf.byteLength));
  }

  peekU8(): number {
    if (this.remaining < 1) return 0;
    const raw = this.view.getUint8(this.offset);
    return this.scrambled ? ((raw ^ 0x5a) & 0xff) : raw;
  }

  readU8(): number {
    if (this.remaining < 1) return 0;
    const raw = this.view.getUint8(this.offset);
    this.offset += 1;
    return this.scrambled ? ((raw ^ 0x5a) & 0xff) : raw;
  }

  readI8(): number {
    const u = this.readU8();
    return u >= 0x80 ? u - 0x100 : u;
  }

  readU16(): number {
    if (this.remaining < 2) return 0;
    const raw = this.view.getUint16(this.offset, false);
    this.offset += 2;
    return this.scrambled ? ((raw ^ 0xa569) & 0xffff) : raw;
  }

  readI16(): number {
    const u = this.readU16();
    return u >= 0x8000 ? u - 0x10000 : u;
  }

  readU32(): number {
    if (this.remaining < 4) return 0;
    const raw = this.view.getUint32(this.offset, false);
    this.offset += 4;
    return this.scrambled ? (((raw ^ 0x96ca5395) >>> 0)) : (raw >>> 0);
  }

  readI32(): number {
    return this.readU32() | 0;
  }

  readU64(): bigint {
    if (this.remaining < 8) return 0n;
    const hi = BigInt(this.view.getUint32(this.offset, false) >>> 0);
    const loRaw = this.view.getUint32(this.offset + 4, false) >>> 0;
    this.offset += 8;
    const lo = BigInt(this.scrambled ? ((loRaw ^ 0x71b18589) >>> 0) : loRaw);
    return (hi << 32n) | lo;
  }

  readRaw(len: number): Uint8Array {
    const n = Math.max(0, Math.min(len, this.remaining));
    const slice = this.buf.subarray(this.offset, this.offset + n);
    this.offset += n;
    const decoded = this.scrambled ? unscrambleRawBytes(slice) : new Uint8Array(slice);
    if (n < len) {
      const padded = new Uint8Array(len);
      padded.set(decoded);
      return padded;
    }
    return decoded;
  }

  readStr(): string {
    const len = this.readU16();
    if (len === 0 || len > this.remaining) return "";
    return decodeCp950(this.readRaw(len));
  }

  /**
   * Read 4-byte Little-Endian `u32` via `readRaw(4)` (`sub_697640(..., 4u)` / `sub_436747` in `PTimebombServer` `S->C 183`).
   */
  readU32LE(): number {
    if (this.remaining < 4) return 0;
    const raw = this.readRaw(4);
    return new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getUint32(0, true) >>> 0;
  }

  /**
   * Read 8-byte Little-Endian IEEE-754 OLE `VariantTime` (`sub_697640(..., 8u)`).
   */
  readVariantTime(): number {
    if (this.remaining < 8) return 0;
    const raw = this.readRaw(8);
    return new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getFloat64(0, true);
  }

  readKeyStr(seed32: number = KEY_STR_SEEDS.LOGIN_ID): string {
    const len = this.readU16();
    if (len === 0 || len > this.remaining) return "";
    const cipher = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return decodeCp950(streamDecrypt(cipher, seed32));
  }

  readSmartStreamContainer(): Uint8Array {
    if (this.scrambled) {
      if (this.remaining < 4) throw new RangeError("Truncated SmartStream length");
      const len = this.readU32();
      // Do not let an untrusted length reach readRaw's legacy zero-padding:
      // it can otherwise attempt to allocate up to 4 GiB for a short packet.
      if (len > this.remaining) throw new RangeError("Truncated SmartStream container");
      return this.readRaw(len);
    }
    return this.readRaw(this.remaining);
  }
}

/**
 * Compute CPacketSocket header byte `b0` (`0x00699AB0` / `0x00699B20`):
 *  - S->C (`direction === "S2C"`): `((keyIdx + 231) & 0xFF) ^ ((102 + seq) & 0xFF)`
 *  - C->S (`direction === "C2S"`): `((keyIdx + 231) & 0xFF) ^ ((192 + seq) & 0xFF)`
 */
export function computeSeqHeaderByte(
  keyIdx: number,
  seq: number,
  direction: "S2C" | "C2S"
): number {
  const dirConst = direction === "S2C" ? 102 : 192;
  return (((keyIdx + 231) & 0xff) ^ ((dirConst + seq) & 0xff)) & 0xff;
}

/**
 * Build initial S->C `CSendPacketConnect` handshake frame (`0x006969F0` + `0x005D86DD`):
 * Wire layout (`Degree 0`, `3 + payload.length` bytes):
 *  - `frame[0]`: `computeSeqHeaderByte(initKeyIdx, 40, "S2C")`
 *  - `frame[1..2]`: `u16_BE(payload.length)`
 *  - `frame[3..]`:
 *    - `u8(HEADER_SBOX_ENC_0[0])` (`connect_op = 0`)
 *    - `i16_BE(majorVer = 22)`
 *    - `i16_BE(minorVer = 0)`
 *    - `u32_BE(sessionKeyIdx = 0)` (`0..15`, assigned to `socket->keyIdx`!)
 *    - `str(serverIp)` (`[u16_BE len, ASCII/CP950]`)
 *    - `u8(subMode = 0)` (switches client `rxDegree` to `3`!)
 */
export function buildConnectHandshakeFrame(
  serverIp: string,
  majorVer = 22,
  minorVer = 22,
  keyIdx = 0,
  seq = 40
): Uint8Array {
  const w = new PacketWriter(undefined, 0);
  w.writeU8(0); // connect_op == 0
  w.writeI16(majorVer);
  w.writeI16(minorVer);
  w.writeU32(keyIdx);
  w.writeStr(serverIp);
  w.writeU8(0); // sub_mode == 0 -> sets client rxDegree = 3, keyIdx = v6

  const payload = w.toPayloadBytes();
  if (seq !== 0 && payload.length > 0) {
    // sub_6969F0: when seq != 0, byte 0 of Connect payload is S-Box encoded (0 -> 0x00)
    payload[0] = HEADER_SBOX_ENC_0[payload[0]!]!;
  }

  const frame = new Uint8Array(3 + payload.length);
  frame[0] = computeSeqHeaderByte(keyIdx, seq, "S2C");
  new DataView(frame.buffer).setUint16(1, payload.length, false);
  frame.set(payload, 3);
  return frame;
}

/**
 * Build standalone Shop TCP `CSendPacketConnect` frame (`0x005AC7A4`):
 * `[u8(0), u16_BE(22), u16_BE(22), u32_BE(keyIdx), str(serverIp)]` (no trailing subMode byte).
 */
export function buildShopConnectHandshakeFrame(
  serverIp: string,
  majorVer = 22,
  minorVer = 22,
  keyIdx = 0,
  seq = 40
): Uint8Array {
  const w = new PacketWriter(undefined, 0);
  w.writeU8(0);
  w.writeU16(majorVer);
  w.writeU16(minorVer);
  w.writeU32(keyIdx);
  w.writeStr(serverIp);

  const payload = w.toPayloadBytes();
  if (seq !== 0 && payload.length > 0) {
    payload[0] = HEADER_SBOX_ENC_0[payload[0]!]!;
  }

  const frame = new Uint8Array(3 + payload.length);
  frame[0] = computeSeqHeaderByte(keyIdx, seq, "S2C");
  new DataView(frame.buffer).setUint16(1, payload.length, false);
  frame.set(payload, 3);
  return frame;
}

/**
 * Parse S->C `CSendPacketConnect` frame (used by our automated E2E client emulator!).
 */
export function parseConnectHandshakeFrame(frame: Uint8Array, rxSeq = 40): {
  consumed: number;
  initKeyIdx: number;
  newKeyIdx: number;
  majorVer: number;
  minorVer: number;
  serverIp: string;
} | null {
  if (frame.length < 3) return null;
  const payloadLen = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint16(1, false);
  if (frame.length < 3 + payloadLen) return null;

  const b0 = frame[0]!;
  // sub_699AB0 initial key extraction:
  const initKeyIdx = (((b0 ^ ((102 + rxSeq) & 0xff)) - 231) & 0xff);
  const payload = new Uint8Array(frame.subarray(3, 3 + payloadLen));
  if (rxSeq !== 0 && payload.length > 0 && initKeyIdx === 0) {
    payload[0] = HEADER_SBOX_DEC_0[payload[0]!]!;
  }

  const r = new PacketReader(payload, 0);
  const op = r.readU8();
  if (op !== 0) {
    throw new Error(`Unexpected CSendPacketConnect opcode: ${op}`);
  }
  const majorVer = r.readI16();
  const minorVer = r.readI16();
  const newKeyIdx = r.readU32();
  const serverIp = r.readStr();
  if (r.remaining >= 1) {
    r.readU8(); // subMode (present on Main/Channel sockets, omitted on Shop socket)
  }
  return {
    consumed: 3 + payloadLen,
    initKeyIdx,
    newKeyIdx,
    majorVer,
    minorVer,
    serverIp,
  };
}

/**
 * Encode a post-handshake packet (`PacketWriter`) into an exact wire frame (`sub_695E20`):
 *  - Degree 0: `[b0, 0x00, u16_BE(len), payload]` (len + 4)
 *  - Degree 1: `[b0, 0x00, u16_BE(len ^ 0xA569), streamEncrypt(payload, seq), u32_BE(crc32(payload, seq))]` (len + 8)
 *  - Degree 2: `[b0, 0x00, u16_BE(len ^ 0xA569), streamEncrypt(payload, seq), crc8(payload, seq & 0xFF)]` (len + 5)
 *  - Degree 3: `[b0, 0x00, u32_BE(len ^ 0x96CA5395), streamEncrypt(payload, seq), crc8(payload, seq & 0xFF)]` (len + 7)
 */
export function encodePacketFrame(
  writer: PacketWriter,
  keyIdx: number,
  seq: number,
  direction: "S2C" | "C2S"
): Uint8Array {
  // Checking before materializing the payload also avoids allocating a copy
  // of data that cannot be represented by this frame's length field.
  if (writer.degree !== 3 && writer.length > MAX_U16_FRAME_PAYLOAD_BYTES) {
    throw new RangeError(`Degree ${writer.degree} payload exceeds 16-bit frame length: ${writer.length}`);
  }
  const payload = writer.toPayloadBytes();
  const len = payload.length;
  const b0 = computeSeqHeaderByte(keyIdx, seq, direction);

  if (writer.degree === 0) {
    const out = new Uint8Array(4 + len);
    out[0] = b0;
    out[1] = 0;
    new DataView(out.buffer).setUint16(2, len, false);
    out.set(payload, 4);
    if (seq !== 0 && len >= 2 && keyIdx === 0) {
      const hi = HEADER_SBOX_ENC_0[payload[0]!]!;
      const lo = HEADER_SBOX_ENC_0[payload[1]!]!;
      out[4] = lo;
      out[5] = hi;
    }
    return out;
  }

  if (writer.degree === 1) {
    const enc = streamEncrypt(payload, seq);
    const crc = crc32BnB(payload, seq >>> 0);
    const out = new Uint8Array(8 + len);
    const dv = new DataView(out.buffer);
    out[0] = b0;
    out[1] = 0;
    dv.setUint16(2, (len ^ 0xa569) & 0xffff, false);
    out.set(enc, 4);
    dv.setUint32(4 + len, crc >>> 0, false);
    return out;
  }

  if (writer.degree === 2) {
    const enc = streamEncrypt(payload, seq);
    const crc = crc8BnB(payload, seq & 0xff);
    const out = new Uint8Array(5 + len);
    const dv = new DataView(out.buffer);
    out[0] = b0;
    out[1] = 0;
    dv.setUint16(2, (len ^ 0xa569) & 0xffff, false);
    out.set(enc, 4);
    out[4 + len] = crc;
    return out;
  }

  // Degree 3 (S->C default!)
  const enc = streamEncrypt(payload, seq);
  const crc = crc8BnB(payload, seq & 0xff);
  const out = new Uint8Array(7 + len);
  const dv = new DataView(out.buffer);
  out[0] = b0;
  out[1] = 0;
  dv.setUint32(2, ((len ^ 0x96ca5395) >>> 0), false);
  out.set(enc, 6);
  out[6 + len] = crc;
  return out;
}

/**
 * Try to decode one complete post-handshake packet from `buffer` (`sub_6965C0` + `sub_6963B0`).
 * Returns `null` if more TCP bytes are needed.
 */
export function tryDecodePacketFrame(
  buffer: Uint8Array,
  degree: EncryptDegree,
  keyIdx: number,
  expectedSeq: number,
  direction: "S2C" | "C2S"
): { consumed: number; opcode: number; reader: PacketReader } | null {
  if (buffer.length < 4) return null;
  const expectedB0 = computeSeqHeaderByte(keyIdx, expectedSeq, direction);
  if (buffer[0] !== expectedB0) {
    throw new Error(
      `Invalid CPacketSocket seq header byte: got 0x${buffer[0]!.toString(16)}, expected 0x${expectedB0.toString(16)} (seq=${expectedSeq}, dir=${direction})`
    );
  }

  const dv = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);

  if (degree === 0) {
    const payloadLen = dv.getUint16(2, false);
    const total = 4 + payloadLen;
    if (buffer.length < total) return null;
    const payload = new Uint8Array(buffer.subarray(4, total));
    if (expectedSeq !== 0 && payloadLen >= 2 && keyIdx === 0) {
      const b0 = payload[0]!;
      const b1 = payload[1]!;
      // 0x006963B0 decodes the low wire byte into the high opcode byte,
      // and the high wire byte into the low opcode byte (sub_669020).
      payload[0] = HEADER_SBOX_DEC_0[b1]!;
      payload[1] = HEADER_SBOX_DEC_0[b0]!;
    }
    const reader = new PacketReader(payload, 0);
    const opcode = reader.readU16();
    return { consumed: total, opcode, reader };
  }

  if (degree === 1) {
    if (buffer.length < 8) return null;
    const payloadLen = (dv.getUint16(2, false) ^ 0xa569) & 0xffff;
    const total = 8 + payloadLen;
    if (buffer.length < total) return null;
    const expectedCrc = dv.getUint32(4 + payloadLen, false) >>> 0;
    const plain = streamDecrypt(buffer.subarray(4, 4 + payloadLen), expectedSeq);
    const calcCrc = crc32BnB(plain, expectedSeq >>> 0);
    if (calcCrc !== expectedCrc) {
      throw new Error(`Degree 1 CRC32 mismatch: 0x${calcCrc.toString(16)} != 0x${expectedCrc.toString(16)}`);
    }
    const reader = new PacketReader(plain, 1);
    const opcode = reader.readU16();
    return { consumed: total, opcode, reader };
  }

  if (degree === 2) {
    if (buffer.length < 5) return null;
    const payloadLen = (dv.getUint16(2, false) ^ 0xa569) & 0xffff;
    const total = 5 + payloadLen;
    if (buffer.length < total) return null;
    const expectedCrc = buffer[4 + payloadLen]!;
    const plain = streamDecrypt(buffer.subarray(4, 4 + payloadLen), expectedSeq);
    const calcCrc = crc8BnB(plain, expectedSeq & 0xff);
    if (calcCrc !== expectedCrc) {
      throw new Error(`Degree 2 CRC8 mismatch: 0x${calcCrc.toString(16)} != 0x${expectedCrc.toString(16)}`);
    }
    const reader = new PacketReader(plain, 2);
    const opcode = reader.readU16();
    return { consumed: total, opcode, reader };
  }

  // Degree 3
  if (buffer.length < 7) return null;
  const payloadLen = ((dv.getUint32(2, false) ^ 0x96ca5395) >>> 0);
  if (payloadLen > MAX_DEGREE_3_DECODE_PAYLOAD_BYTES) {
    throw new Error(`Degree 3 payload length out of bounds: ${payloadLen}`);
  }
  const total = 7 + payloadLen;
  if (buffer.length < total) return null;
  const expectedCrc = buffer[6 + payloadLen]!;
  const plain = streamDecrypt(buffer.subarray(6, 6 + payloadLen), expectedSeq);
  const calcCrc = crc8BnB(plain, expectedSeq & 0xff);
  if (calcCrc !== expectedCrc) {
    throw new Error(`Degree 3 CRC8 mismatch: 0x${calcCrc.toString(16)} != 0x${expectedCrc.toString(16)}`);
  }
  const reader = new PacketReader(plain, 3);
  const opcode = reader.readU16();
  return { consumed: total, opcode, reader };
}
