/**
 * CRC routines used by the BnB frame trailers.
 *
 * Both are hand-rolled rather than borrowed from a library because the client uses
 * non-standard variants: the CRC-32 is NOT reflected and has no final XOR, and both are
 * seeded with the running frame counter so that two identical payloads produce different
 * trailers.
 */
import { CRC8_POLY, CRC32_POLY, MASK32 } from './constants.ts';

/**
 * sub_668E80: non-reflected CRC-32 (poly 0x04C11DB7), init = seed, no final XOR.
 *
 * This is the CCITT/MSB-first form, not zlib's reflected CRC-32 -- passing a zlib result
 * here would look plausible and fail every real frame.
 */
export function crc32Bnb(seed: number, data: Uint8Array): number {
  let crc = seed >>> 0;
  for (const b of data) {
    crc = (((crc << 8) >>> 0) ^ CRC32_MSB_TABLE[((crc >>> 24) ^ b) & 0xff]!) >>> 0;
  }
  return crc >>> 0;
}

const CRC32_MSB_TABLE: Uint32Array = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = (i << 24) >>> 0;
    for (let k = 0; k < 8; k++) {
      c = (c & 0x80000000) !== 0
        ? (((c << 1) >>> 0) ^ CRC32_POLY) >>> 0
        : ((c << 1) >>> 0);
    }
    t[i] = c >>> 0;
  }
  return t;
})();

/**
 * sub_668F90: CRC-8, poly 0x07, init = seed, no final XOR.
 * Used by mode 2/3 frame trailers and by the UDP datagram trailer.
 */
export function crc8Bnb(seed: number, data: Uint8Array): number {
  let crc = seed & 0xff;
  for (const b of data) {
    crc ^= b;
    for (let k = 0; k < 8; k++) {
      crc = (crc & 0x80) !== 0 ? ((crc << 1) ^ CRC8_POLY) & 0xff : (crc << 1) & 0xff;
    }
  }
  return crc & 0xff;
}

export { MASK32 };
