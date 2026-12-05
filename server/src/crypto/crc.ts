/**
 * Exact binary implementations of CA.exe checksum algorithms:
 *  - CCRC32 (0x006967D0): Reflected IEEE 802.3 CRC-32? NO — MSB-first non-reflected polynomial 0x04C11DB7!
 *  - CCRC8  (0x00696AC0): MSB-first CRC-8 polynomial 0x07
 *  - Adler32Zero (0x00658610): Modified Adler-32 starting with s1=0, s2=0 when adler=0 is passed!
 */

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = (i << 24) >>> 0;
    for (let b = 0; b < 8; b++) {
      c = (c & 0x80000000) !== 0 ? (((c << 1) ^ 0x04c11db7) >>> 0) : ((c << 1) >>> 0);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

const CRC8_TABLE = (() => {
  const table = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i & 0xff;
    for (let b = 0; b < 8; b++) {
      c = (c & 0x80) !== 0 ? (((c << 1) ^ 0x07) & 0xff) : ((c << 1) & 0xff);
    }
    table[i] = c;
  }
  return table;
})();

/**
 * CCRC32::GetCRC (0x006967D0)
 * Default initial state in CA.exe is 0 (for Pack v1.5 .idd verification and Degree 1) or custom seed.
 */
export function crc32BnB(data: Uint8Array, seed = 0): number {
  let crc = seed >>> 0;
  for (let i = 0; i < data.length; i++) {
    const idx = ((crc >>> 24) ^ data[i]!) & 0xff;
    crc = (((crc << 8) >>> 0) ^ CRC32_TABLE[idx]!) >>> 0;
  }
  return crc >>> 0;
}

/**
 * CCRC8::GetCRC (0x00696AC0)
 * Used in Degree 2/3 packet trailers and UDP echo headers.
 */
export function crc8BnB(data: Uint8Array, seed = 0): number {
  let crc = seed & 0xff;
  for (let i = 0; i < data.length; i++) {
    crc = CRC8_TABLE[(crc ^ data[i]!) & 0xff]!;
  }
  return crc & 0xff;
}

/**
 * sub_658610(adler, buf, len) @ 0x00658610
 * Crucial discovery: CA.exe passes `adler = 0` (`s1 = 0, s2 = 0`), NOT standard zlib `1`!
 */
export function adler32Zero(data: Uint8Array, initialAdler = 0): number {
  const MOD_ADLER = 65521;
  let s1 = (initialAdler & 0xffff) >>> 0;
  let s2 = ((initialAdler >>> 16) & 0xffff) >>> 0;
  let i = 0;
  const len = data.length;
  while (i < len) {
    const chunkEnd = Math.min(i + 5552, len);
    while (i < chunkEnd) {
      s1 = (s1 + data[i]!) >>> 0;
      s2 = (s2 + s1) >>> 0;
      i++;
    }
    s1 %= MOD_ADLER;
    s2 %= MOD_ADLER;
  }
  return (((s2 << 16) | s1) >>> 0);
}
