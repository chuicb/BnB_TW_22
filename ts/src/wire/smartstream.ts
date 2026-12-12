/**
 * COSmartStream -- sub_6985C0 (encode) / sub_6984C0 (decode).
 *
 * Inner layout, little-endian throughout because it is a plain memory dump:
 *
 *     [0x18][u32 LE bodyLen][body]
 *     body = [flag u8] [payload]                       when flag == 0 (stored)
 *     body = [flag u8][u32 LE rawLen][zlib stream]     when flag == 1 (deflate)
 *
 * The flag is chosen by whether compression actually helps: the original compares
 * `len(comp) + 4 < n`, so a payload that does not shrink at least 5 bytes is stored.
 *
 * Outer framing (sub_6966F0 / sub_6991E0): the inner block is preceded by a u32 equal to
 * len(inner), XOR'd with XOR_U32 in modes 1..3 -- i.e. it is just another u32 field, not a
 * special-case length. Mode 0 emits the inner block alone with no prefix.
 */
import { XOR_U32 } from './constants.ts';
import { usesScalarXor } from './primitives.ts';
import { PacketCodecError } from './errors.ts';
import * as zlib from 'node:zlib';

/** 16 MiB decompressed cap -- the zip-bomb guard the reference uses. */
export const MAX_SMARTSTREAM_RAW_BYTES = 16 << 20;

const MAGIC = 0x18;

/**
 * Bun.deflateSync emits *raw* deflate; CA.exe's sub_6985C0 stores a zlib stream
 * (0x78 header + Adler-32 trailer), matching Python's zlib.compress(level=9). This helper
 * adds the wrapper; decoding uses bounded Node-compatible zlib. Compressed bytes can differ.
 */
function zlibWrap(rawDeflate: Uint8Array, source: Uint8Array): Uint8Array {
  const out = new Uint8Array(rawDeflate.length + 6);
  out[0] = 0x78;
  out[1] = 0xda;
  out.set(rawDeflate, 2);
  const ad = adler32Bnb(1, source);
  const n = out.length;
  out[n - 4] = (ad >>> 24) & 0xff;
  out[n - 3] = (ad >>> 16) & 0xff;
  out[n - 2] = (ad >>> 8) & 0xff;
  out[n - 1] = ad & 0xff;
  return out;
}

function zlibUnwrap(stream: Uint8Array, rawLen: number): Uint8Array {
  // Use a bounded zlib decoder: stripping the wrapper and inflating raw deflate ignored the
  // Adler trailer, accepted garbage after the stream and allocated before enforcing rawLen.
  // Bun supports Node's info option at runtime; its bundled typings omit that overload.
  const result = zlib.inflateSync(stream, { maxOutputLength: Math.max(1, rawLen), info: true }) as unknown as {
    buffer: Uint8Array; engine: { bytesWritten: number };
  };
  if (result.engine.bytesWritten !== stream.length) throw new PacketCodecError('trailing zlib data');
  return new Uint8Array(result.buffer);
}

function u32le(b: Uint8Array, off: number): number {
  return (
    ((b[off]! | (b[off + 1]! << 8) | (b[off + 2]! << 16) | (b[off + 3]! << 24)) >>> 0)
  );
}

function pushU32le(out: number[], v: number): void {
  out.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
}

/** Build the inner [0x18][len][body] block without the outer length prefix. */
export function smartstreamEncodeInner(payload: Uint8Array): Uint8Array {
  const n = payload.length;
  let body: Uint8Array;
  if (n !== 0) {
    const comp = zlibWrap(Bun.deflateSync(new Uint8Array(payload), { level: 9 }), payload);
    if (comp.length + 4 < n) {
      const head = [1];
      pushU32le(head, n);
      body = new Uint8Array(head.length + comp.length);
      body.set(head, 0);
      body.set(comp, head.length);
    } else {
      body = new Uint8Array(1 + n);
      body[0] = 0;
      body.set(payload, 1);
    }
  } else {
    body = new Uint8Array([0]);
  }
  const out = new Uint8Array(5 + body.length);
  out[0] = MAGIC;
  out[1] = body.length & 0xff;
  out[2] = (body.length >>> 8) & 0xff;
  out[3] = (body.length >>> 16) & 0xff;
  out[4] = (body.length >>> 24) & 0xff;
  out.set(body, 5);
  return out;
}

/** Client cache version: Adler-32 of the encoded body, including its compression flag.
 * Hash the bytes generated for transmission, not the decompressed payload or ssi1 header.
 */
export function resourceVersion(payload: Uint8Array): number {
  return adler32Bnb(0, smartstreamEncodeInner(payload).subarray(5)) >>> 0;
}

/** Parse an inner block. Returns the payload and the number of bytes consumed. */
export function smartstreamDecodeInner(
  buf: Uint8Array,
  maxRawLen: number = MAX_SMARTSTREAM_RAW_BYTES,
): { payload: Uint8Array; consumed: number } {
  if (buf.length < 5 || buf[0] !== MAGIC) {
    throw new PacketCodecError('Invalid COSmartStream header (expected 0x18)');
  }
  const blen = u32le(buf, 1);
  if (blen === 0) throw new PacketCodecError('Empty COSmartStream body (blen=0)');
  if (blen > 0x100000 || buf.length < 5 + blen) {
    throw new PacketCodecError('Truncated or oversized COSmartStream');
  }
  const body = buf.subarray(5, 5 + blen);
  const flag = body[0]!;
  if (flag === 0) {
    if (blen - 1 > maxRawLen) throw new PacketCodecError('COSmartStream raw payload exceeds limit');
    return { payload: body.subarray(1), consumed: 5 + blen };
  }
  if (flag === 1) {
    if (blen < 5) throw new PacketCodecError('Truncated compressed COSmartStream header');
    const rawLen = u32le(body, 1);
    if (rawLen > maxRawLen) {
      throw new PacketCodecError(`COSmartStream rawLen ${rawLen} exceeds limit ${maxRawLen}`);
    }
    let raw: Uint8Array;
    try {
      raw = zlibUnwrap(new Uint8Array(body.subarray(5)), rawLen);
    } catch (exc) {
      throw new PacketCodecError(`COSmartStream zlib error: ${String(exc)}`);
    }
    if (raw.length !== rawLen) {
      throw new PacketCodecError('COSmartStream rawLen mismatch or trailing compressed data');
    }
    return { payload: raw, consumed: 5 + blen };
  }
  throw new PacketCodecError(`Unknown COSmartStream flag ${flag}`);
}

/** Wrap the inner block in the mode-aware outer u32 length field. */
export function smartstreamEncodePacket(payload: Uint8Array, mode: number): Uint8Array {
  const inner = smartstreamEncodeInner(payload);
  if (!usesScalarXor(mode)) return inner;
  const prefix = (((inner.length ^ XOR_U32) >>> 0));
  const out = new Uint8Array(4 + inner.length);
  out[0] = (prefix >>> 24) & 0xff;
  out[1] = (prefix >>> 16) & 0xff;
  out[2] = (prefix >>> 8) & 0xff;
  out[3] = prefix & 0xff;
  out.set(inner, 4);
  return out;
}

/**
 * Unwrap an ssi1 container: `ssi1`, u32LE Adler-32 of the stream, then the SmartStream itself.
 *
 * The checksum covers the *encoded* stream, not the decoded payload, so it is verified before
 * decompression. A mismatch means the file is corrupt or was swapped mid-write; returning the
 * payload anyway would bypass the encoded-stream corruption check and accept something
 * different from its contents.
 */
export function ssi1Decode(blob: Uint8Array, verify = true): Uint8Array {
  if (blob.length < 8) throw new Error('ssi1: too short');
  const magic = new TextDecoder().decode(blob.subarray(0, 4));
  if (magic !== 'ssi1') throw new Error(`ssi1: bad magic ${JSON.stringify(magic)}`);
  const expected = blob[4]! | (blob[5]! << 8) | (blob[6]! << 16) | (blob[7]! << 24);
  const ss = blob.subarray(8);
  if (verify && adler32Bnb(0, ss) !== (expected >>> 0)) {
    throw new Error('ssi1: Adler-32 mismatch');
  }
  return smartstreamDecodeInner(ss).payload;
}

/** ssi1 container used by the resource files (`ssi1` + Adler-32 + SmartStream). */
export function ssi1Encode(payload: Uint8Array): Uint8Array {
  const ss = smartstreamEncodeInner(payload);
  const crc = adler32Bnb(0, ss);
  const out = new Uint8Array(8 + ss.length);
  out.set(new TextEncoder().encode('ssi1'), 0);
  out[4] = crc & 0xff;
  out[5] = (crc >>> 8) & 0xff;
  out[6] = (crc >>> 16) & 0xff;
  out[7] = (crc >>> 24) & 0xff;
  out.set(ss, 8);
  return out;
}

/**
 * Adler-32 with a caller-supplied initial value (sub_658610); ssi1 passes seed=0.
 *
 * This is ordinary zlib Adler-32: a starts at 1 and the seed contributes to b, so a
 * seed of 0 is NOT the same as an empty accumulator. Verified against
 * zlib.adler32(b"abc", 0) == 0x024A0126.
 */
export function adler32Bnb(seed: number, data: Uint8Array): number {
  // zlib's adler32(data, seed) resumes with a = seed low half, b = seed high half, and
  // returns the seed unchanged for empty input (so adler32(b"", 0) is 0, while
  // adler32(b"") defaults to 1). Both facts were checked against CPython directly.
  if (data.length === 0) return seed >>> 0;
  let a = seed & 0xffff;
  let b = (seed >>> 16) & 0xffff;
  for (const byte of data) {
    a = (a + byte) % 65521;
    b = (b + a) % 65521;
  }
  return (((b << 16) | (a & 0xffff)) >>> 0);
}
