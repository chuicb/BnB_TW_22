/**
 * Nexon CDataFile container primitives: the chained XOR cipher and a little-endian reader.
 *
 * Two constants matter and neither is guessable:
 *   * the cipher XORs every dword with a position-dependent polynomial *and* a fixed
 *     `CDAT_XOR_CONST`. Dropping the constant yields plausible-looking garbage rather than an
 *     error, which is exactly the failure mode that wastes hours.
 *   * the CRC is MSB-first (poly 0x04C11DB7, initial value = the entry key, no final XOR).
 *     That is *not* the reflected zlib CRC-32 used elsewhere in this project; the two produce
 *     different values for identical input.
 */
import { crc32Bnb } from '../wire/crc.ts';

export const CDAT_XOR_CONST = 0x9c6c95ce;

/**
 * The CData CRC is the *same* routine as the frame trailer's `sub_668E80` -- MSB-first, poly
 * 0x04C11DB7, initial value = the entry key, no final XOR -- so this module imports it rather
 * than carrying a second table and a second copy of the polynomial.
 *
 * It used to do both: a local `CRC32_MSB_TABLE` builder and a local `CRC32_POLY`. The two
 * tables were byte-identical over all 256 entries, but only by coincidence of the shift
 * arithmetic -- one builder masked `i << 24` with `>>> 0` and the other relied on
 * `Uint32Array` truncation on store. Two copies of one formula that agree on today's fixtures
 * are still two formulas: changing the polynomial in `wire/constants.ts` would have moved the
 * frame checksum and left the map crypt on the old one, and every test would still pass
 * because they are tested separately. §133.
 *
 * `CRC32_POLY` is re-exported so existing importers in tests keep working; it is the same
 * binding, not a copy.
 */
export { CRC32_POLY } from '../wire/constants.ts';

export class ResourceFormatError extends Error {}

/** sub_668E80: MSB-first CRC-32 with `seed` as the initial value and no final XOR. */
export function cdataCrc32(seed: number, data: Uint8Array): number {
  return crc32Bnb(seed, data);
}

/** `i*i*(i+966)*(i+2020)` as u32, the position polynomial of the cipher. */
function polyAt(i: number): number {
  if (i === 0) return 0;
  // Every multiply is truncated to 32 bits, matching the C source's unsigned arithmetic.
  const a = Math.imul(i, i) >>> 0;
  const b = Math.imul(a, (i + 966) >>> 0) >>> 0;
  return Math.imul(b, (i + 2020) >>> 0) >>> 0;
}

/**
 * sub_6731A0: decrypt a CData entry with `key`.
 *
 * `D[0] = key ^ S[0] ^ const`, `D[i] = D[i-1] ^ S[i] ^ poly(i) ^ const`: it is *chained*, so
 * the plaintext of one dword depends on the previous plaintext, not just on its own key.
 * Tail bytes (length not a multiple of 4) XOR against the low bytes of the last plaintext
 * dword -- note: plaintext, not ciphertext.
 */
export function cdataCrypt(raw: Uint8Array, key: number): Uint8Array {
  const n = Math.floor(raw.length / 4);
  const out = new Uint8Array(raw.length);
  const src = new DataView(raw.buffer, raw.byteOffset, n * 4);
  const dst = new DataView(out.buffer, 0, n * 4);
  let prev = key >>> 0;
  for (let i = 0; i < n; i++) {
    const s = src.getUint32(i * 4, true);
    prev = (prev ^ s ^ polyAt(i) ^ CDAT_XOR_CONST) >>> 0;
    dst.setUint32(i * 4, prev, true);
  }
  for (let j = 0; j < raw.length - n * 4; j++) {
    out[n * 4 + j] = raw[n * 4 + j]! ^ ((prev >>> (8 * j)) & 0xff);
  }
  return out;
}

/** Exact inverse of `cdataCrypt`, for repacking and round-trip tests. */
export function cdataEncrypt(plain: Uint8Array, key: number): Uint8Array {
  const n = Math.floor(plain.length / 4);
  const out = new Uint8Array(plain.length);
  const src = new DataView(plain.buffer, plain.byteOffset, n * 4);
  const dst = new DataView(out.buffer, 0, n * 4);
  let prev = key >>> 0;
  for (let i = 0; i < n; i++) {
    const p = src.getUint32(i * 4, true);
    dst.setUint32(i * 4, (prev ^ p ^ polyAt(i) ^ CDAT_XOR_CONST) >>> 0, true);
    prev = p;
  }
  for (let j = 0; j < plain.length - n * 4; j++) {
    out[n * 4 + j] = plain[n * 4 + j]! ^ ((prev >>> (8 * j)) & 0xff);
  }
  return out;
}

/** Little-endian cursor over a byte range. Throws `ResourceFormatError` on underflow. */
export class LEReader {
  pos = 0;

  constructor(private readonly data: Uint8Array) {}

  get remaining(): number {
    return this.data.length - this.pos;
  }

  take(n: number): Uint8Array {
    if (this.pos + n > this.data.length) {
      throw new ResourceFormatError(`underflow at ${this.pos}: need ${n}, have ${this.data.length - this.pos}`);
    }
    const out = this.data.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  u8(): number {
    return this.take(1)[0]!;
  }

  u16(): number {
    const b = this.take(2);
    return b[0]! | (b[1]! << 8);
  }

  u32(): number {
    const b = this.take(4);
    return (b[0]! | (b[1]! << 8) | (b[2]! << 16) | (b[3]! << 24)) >>> 0;
  }

  i32(): number {
    return this.u32() | 0;
  }

  /** Length-prefixed raw bytes (u32 count, then that many bytes). */
  rawStr(): Uint8Array {
    return this.take(this.u32());
  }
}
