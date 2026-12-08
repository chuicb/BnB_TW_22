/**
 * Raw memory-block transform -- CA.exe's sub_6692F0 (encode) and sub_669490 (decode).
 *
 * These are NOT byte-at-a-time copies. Both routines walk the buffer in 4/2/1 byte
 * chunks and use a different scalar XOR for each chunk width:
 *
 *     n >= 4   -> sub_669250 / sub_6693E0, XOR_U32, big-endian on the wire
 *     n >= 2   -> sub_669230 / sub_6693C0, XOR_U16, big-endian on the wire
 *     n == 1   -> sub_669220 / sub_6693B0, XOR_U8
 *
 * The chunking is decided by the *remaining* length, so a 3-byte block goes out as one
 * u16 plus one u8. That asymmetry is why a 3-byte payload cannot simply be read back
 * with three u8 reads -- the client itself would get 0xF9/0x31 instead of 2/6.
 *
 * In CA.exe terms the same function serves both directions for the *same* chunk shape
 * because the XOR is its own inverse; what is NOT symmetric is chunk packing, hence
 * encodeRawBlock takes the plain (packed LE) form and emits the BE wire form, while
 * decodeRawBlock reverses exactly that.
 */
import { XOR_U8, XOR_U16, XOR_U32 } from './constants.ts';
import { usesScalarXor } from './primitives.ts';

/** plain bytes -> wire form (sub_6692F0). Verbatim in mode 0. */
export function encodeRawBlock(data: Uint8Array, mode: number): Uint8Array {
  if (!usesScalarXor(mode)) return Uint8Array.from(data);
  const out: number[] = [];
  const n = data.length;
  let i = 0;
  while (i + 4 <= n) {
    // sub_669250 takes the value the *caller* holds; the writer stores it big-endian.
    const v =
      ((data[i]! | (data[i + 1]! << 8) | (data[i + 2]! << 16) | (data[i + 3]! << 24)) >>> 0) ^
      XOR_U32;
    out.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
    i += 4;
  }
  if (i + 2 <= n) {
    const v = ((data[i]! | (data[i + 1]! << 8)) & 0xffff) ^ XOR_U16;
    out.push((v >>> 8) & 0xff, v & 0xff);
    i += 2;
  }
  if (i < n) out.push(data[i]! ^ XOR_U8);
  return Uint8Array.from(out);
}

/** wire form -> plain bytes (sub_669490), the exact inverse of encodeRawBlock. */
export function decodeRawBlock(data: Uint8Array, mode: number): Uint8Array {
  if (!usesScalarXor(mode)) return Uint8Array.from(data);
  const out: number[] = [];
  const n = data.length;
  let i = 0;
  while (i + 4 <= n) {
    const be =
      ((data[i]! << 24) | (data[i + 1]! << 16) | (data[i + 2]! << 8) | data[i + 3]!) >>> 0;
    const v = (be ^ XOR_U32) >>> 0;
    out.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
    i += 4;
  }
  if (i + 2 <= n) {
    const be = ((data[i]! << 8) | data[i + 1]!) & 0xffff;
    const v = be ^ XOR_U16;
    out.push(v & 0xff, (v >>> 8) & 0xff);
    i += 2;
  }
  if (i < n) out.push(data[i]! ^ XOR_U8);
  return Uint8Array.from(out);
}
