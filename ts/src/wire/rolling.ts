/**
 * COSmartStream body cipher -- sub_695B00 (encrypt) / sub_695BA0 (decrypt).
 *
 * The client treats the body as little-endian u32 words:
 *   word[0]     = plain[0] ^ s
 *   word[i]     = plain[i] ^ plain[i-1] ^ s   (s decremented by ROLL_STEP each step)
 * and encrypts the 0..3 byte tail byte-wise from the last plaintext word (or from `s`
 * when the body is shorter than 4 bytes).
 *
 * It is a chained XOR, so encrypt and decrypt are different functions. A round-trip test
 * is therefore NOT sufficient to prove the constants -- both sides would agree on a wrong
 * ROLL_STEP -- which is exactly how the 0x63C72463 typo survived. The constants are
 * pinned against the dump by value in constants.test.ts.
 */
import { MASK32, ROLL_INIT_XOR, ROLL_STEP } from './constants.ts';

function readU32LE(b: Uint8Array, off: number): number {
  return (b[off]! | (b[off + 1]! << 8) | (b[off + 2]! << 16) | (b[off + 3]! << 24)) >>> 0;
}

function writeU32LE(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
  b[off + 2] = (v >>> 16) & 0xff;
  b[off + 3] = (v >>> 24) & 0xff;
}

export function rollingXorEncrypt(plain: Uint8Array, seed: number): Uint8Array {
  const n = plain.length;
  if (n === 0) return new Uint8Array(0);
  const nwords = n >>> 2;
  const tail = n & 3;
  let s = ((seed ^ ROLL_INIT_XOR) >>> 0) >>> 0;
  const out = new Uint8Array(n);

  let lastWord = 0;
  if (nwords > 0) {
    const w0 = readU32LE(plain, 0);
    writeU32LE(out, 0, (w0 ^ s) >>> 0);
    let prev = w0;
    for (let i = 1; i < nwords; i++) {
      s = (s - ROLL_STEP) >>> 0;
      const wi = readU32LE(plain, i * 4);
      writeU32LE(out, i * 4, (wi ^ prev ^ s) >>> 0);
      prev = wi;
    }
    lastWord = prev;
  } else {
    lastWord = s;
  }

  const base = nwords * 4;
  for (let j = 0; j < tail; j++) {
    out[base + j] = plain[base + j]! ^ ((lastWord >>> (8 * j)) & 0xff);
  }
  return out;
}

export function rollingXorDecrypt(cipher: Uint8Array, seed: number): Uint8Array {
  const n = cipher.length;
  if (n === 0) return new Uint8Array(0);
  const nwords = n >>> 2;
  const tail = n & 3;
  let s = ((seed ^ ROLL_INIT_XOR) >>> 0) >>> 0;
  const out = new Uint8Array(n);

  let prevPlain = 0;
  if (nwords > 0) {
    const p0 = (readU32LE(cipher, 0) ^ s) >>> 0;
    writeU32LE(out, 0, p0);
    prevPlain = p0;
    for (let i = 1; i < nwords; i++) {
      s = (s - ROLL_STEP) >>> 0;
      const pi = (readU32LE(cipher, i * 4) ^ prevPlain ^ s) >>> 0;
      writeU32LE(out, i * 4, pi);
      prevPlain = pi;
    }
  } else {
    prevPlain = s;
  }

  const base = nwords * 4;
  for (let j = 0; j < tail; j++) {
    out[base + j] = cipher[base + j]! ^ ((prevPlain >>> (8 * j)) & 0xff);
  }
  return out;
}

export { MASK32 };
