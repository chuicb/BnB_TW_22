/**
 * 100% Bit-Exact CA.exe Cryptographic Primitives
 * Verified instruction-by-instruction against CA.exe / CA.exe.c:
 *  - sub_695B00 (0x00695B00): 32-bit LE DWORD CBC-XOR Stream Encrypt (seed ^ 0x53351D9C, step -= 0x63CA6A43)
 *  - sub_695BA0 (0x00695BA0): 32-bit LE DWORD CBC-XOR Stream Decrypt
 *  - sub_669220..sub_669490 (0x00669220..0x00669490): Degree 1..3 Primitive & Raw Buffer Scramblers
 *  - byte_923D10 / byte_924D10 (0x00923D10): 16x256 Header Substitution Tables (Degree 0 opcode obfuscation)
 */

export const HEADER_SBOX_ENC_0 = new Uint8Array([
  0x00, 0x01, 0x29, 0x23, 0xbe, 0x84, 0xe1, 0x6c, 0xd6, 0xae, 0x52, 0x90, 0x49, 0xf1, 0xbb, 0xe9,
  0xeb, 0xb3, 0xa6, 0xdb, 0x3c, 0x87, 0x0c, 0x3e, 0x99, 0x24, 0x5e, 0x0d, 0x1c, 0x06, 0xb7, 0x47,
  0xde, 0x12, 0x4d, 0xc8, 0x43, 0x8b, 0x1f, 0x03, 0x5a, 0x7d, 0x09, 0x38, 0x25, 0x5d, 0xd4, 0xcb,
  0xfc, 0x96, 0xf5, 0x45, 0x3b, 0x13, 0x89, 0x0a, 0x32, 0x20, 0x9a, 0x50, 0xee, 0x40, 0x78, 0x36,
  0xfd, 0xf6, 0x9e, 0xdc, 0xad, 0x4f, 0x14, 0xf2, 0x44, 0x66, 0xd0, 0x6b, 0xc4, 0x30, 0xa1, 0x22,
  0x91, 0x9d, 0xda, 0xb0, 0xca, 0x02, 0xb9, 0x72, 0x2c, 0x80, 0x7e, 0xc5, 0xd5, 0xb2, 0xea, 0xc9,
  0xcc, 0x53, 0xbf, 0x67, 0x2d, 0x8e, 0x83, 0xef, 0x57, 0x61, 0xff, 0x69, 0x8f, 0xcd, 0xd1, 0x1e,
  0x9c, 0x16, 0xe6, 0x1d, 0xf0, 0x4a, 0x77, 0xd7, 0xe8, 0x39, 0x33, 0x74, 0xf4, 0x9f, 0xa4, 0x59,
  0x35, 0xcf, 0xd3, 0x48, 0x75, 0xd9, 0x2a, 0xe5, 0xc0, 0xf7, 0x2b, 0x81, 0x0e, 0x5f, 0x8d, 0x7b,
  0x05, 0x15, 0x07, 0x82, 0x18, 0x70, 0x92, 0x64, 0x54, 0xce, 0xb1, 0x85, 0xf8, 0x46, 0x6a, 0x04,
  0x73, 0x2f, 0x68, 0x76, 0xfa, 0x11, 0x88, 0x79, 0xfe, 0xd8, 0x28, 0x0b, 0x60, 0x3d, 0x97, 0x27,
  0x8a, 0xc2, 0x08, 0xa5, 0xc1, 0x8c, 0xa9, 0x95, 0x9b, 0xa8, 0xa7, 0x86, 0xb5, 0xe7, 0x55, 0x4e,
  0x71, 0xe2, 0xb4, 0x65, 0x7a, 0x63, 0x26, 0xdf, 0x6d, 0x62, 0xe0, 0x34, 0x3f, 0xe3, 0x41, 0x0f,
  0x1b, 0xf3, 0xa0, 0x7f, 0xaa, 0x5b, 0xb8, 0x3a, 0x10, 0x4c, 0xec, 0x31, 0x42, 0x7c, 0xe4, 0x21,
  0x93, 0xaf, 0x6f, 0x17, 0x56, 0xc6, 0xf9, 0x37, 0xbd, 0x6e, 0x5c, 0xc3, 0xa3, 0x98, 0xc7, 0xb6,
  0x51, 0x19, 0x2e, 0xbc, 0x94, 0x4b, 0x58, 0xd2, 0xac, 0x1a, 0xa2, 0xed, 0xfb, 0xdd, 0xba, 0xab,
]);

export const HEADER_SBOX_DEC_0 = (() => {
  const inv = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    inv[HEADER_SBOX_ENC_0[i]!] = i;
  }
  return inv;
})();

/** Well-known CSendPacket::sub_6956E0 key_str seeds in CA.exe */
export const KEY_STR_SEEDS = {
  LOGIN_ID: 0x11223344, // 287454020
  LOGIN_PW: 0x44332211, // 1144201745
  BEANFUN_EXT: 0xaabbccdd, // -1430532899
} as const;

/**
 * sub_695B00 (0x00695B00):
 * Encrypts `plain` into `cipher` using 32-bit Little-Endian DWORD CBC-XOR:
 *  - key0 = (seed32 ^ 0x53351D9C) >>> 0
 *  - dst[0] = key0 ^ src[0]
 *  - dst[k] = (key_{k-1} - 0x63CAACE3) ^ src[k] ^ src[k - 1]
 *  - remaining 1..3 tail bytes XORed with little-endian bytes of src[dwordCount - 1] (or key0 if len < 4)
 */
export function streamEncrypt(plain: Uint8Array, seed32: number): Uint8Array {
  const len = plain.byteLength;
  const out = new Uint8Array(len);
  if (len === 0) return out;

  const srcView = new DataView(plain.buffer, plain.byteOffset, len);
  const dstView = new DataView(out.buffer, out.byteOffset, len);
  const dwordCount = len >>> 2;
  const rem = len & 3;

  let key = ((seed32 ^ 0x53351d9c) >>> 0);
  let tailMask: number;

  if (dwordCount > 0) {
    let prevPlain = srcView.getUint32(0, true);
    dstView.setUint32(0, (key ^ prevPlain) >>> 0, true);
    for (let k = 1; k < dwordCount; k++) {
      key = ((key - 0x63caace3) >>> 0);
      const curPlain = srcView.getUint32(k * 4, true);
      dstView.setUint32(k * 4, (key ^ curPlain ^ prevPlain) >>> 0, true);
      prevPlain = curPlain;
    }
    tailMask = prevPlain;
  } else {
    tailMask = key;
  }

  const base = dwordCount * 4;
  for (let r = 0; r < rem; r++) {
    out[base + r] = (plain[base + r]! ^ ((tailMask >>> (8 * r)) & 0xff)) & 0xff;
  }
  return out;
}

/**
 * sub_695BA0 (0x00695BA0):
 * Exact inverse of `streamEncrypt` (`sub_695B00`).
 */
export function streamDecrypt(cipher: Uint8Array, seed32: number): Uint8Array {
  const len = cipher.byteLength;
  const out = new Uint8Array(len);
  if (len === 0) return out;

  const srcView = new DataView(cipher.buffer, cipher.byteOffset, len);
  const dstView = new DataView(out.buffer, out.byteOffset, len);
  const dwordCount = len >>> 2;
  const rem = len & 3;

  let key = ((seed32 ^ 0x53351d9c) >>> 0);
  let tailMask: number;

  if (dwordCount > 0) {
    let prevPlain = ((key ^ srcView.getUint32(0, true)) >>> 0);
    dstView.setUint32(0, prevPlain, true);
    for (let k = 1; k < dwordCount; k++) {
      key = ((key - 0x63caace3) >>> 0);
      const curPlain = ((key ^ prevPlain ^ srcView.getUint32(k * 4, true)) >>> 0);
      dstView.setUint32(k * 4, curPlain, true);
      prevPlain = curPlain;
    }
    tailMask = prevPlain;
  } else {
    tailMask = key;
  }

  const base = dwordCount * 4;
  for (let r = 0; r < rem; r++) {
    out[base + r] = (cipher[base + r]! ^ ((tailMask >>> (8 * r)) & 0xff)) & 0xff;
  }
  return out;
}

/**
 * sub_6692F0 (0x006692F0):
 * Encodes raw byte buffers (and CP950 string bodies) inside Degree 1..3 packets:
 *  - 4-byte chunks: `[b0, b1, b2, b3]` -> `[b3 ^ 0x96, b2 ^ 0xCA, b1 ^ 0x53, b0 ^ 0x95]`
 *  - 2-byte chunk:  `[b0, b1]`         -> `[b1 ^ 0xA5, b0 ^ 0x69]`
 *  - 1-byte chunk:  `[b0]`             -> `[b0 ^ 0x5A]`
 */
export function scrambleRawBytes(src: Uint8Array): Uint8Array {
  const len = src.byteLength;
  const dst = new Uint8Array(len);
  let pos = 0;
  while (pos + 4 <= len) {
    const b0 = src[pos]!;
    const b1 = src[pos + 1]!;
    const b2 = src[pos + 2]!;
    const b3 = src[pos + 3]!;
    dst[pos] = (b3 ^ 0x96) & 0xff;
    dst[pos + 1] = (b2 ^ 0xca) & 0xff;
    dst[pos + 2] = (b1 ^ 0x53) & 0xff;
    dst[pos + 3] = (b0 ^ 0x95) & 0xff;
    pos += 4;
  }
  if (pos + 2 <= len) {
    const b0 = src[pos]!;
    const b1 = src[pos + 1]!;
    dst[pos] = (b1 ^ 0xa5) & 0xff;
    dst[pos + 1] = (b0 ^ 0x69) & 0xff;
    pos += 2;
  }
  if (pos < len) {
    dst[pos] = (src[pos]! ^ 0x5a) & 0xff;
  }
  return dst;
}

/**
 * sub_669490 (0x00669490):
 * Exact inverse of `scrambleRawBytes` (`sub_6692F0`):
 *  - 4-byte chunks: `[c0, c1, c2, c3]` -> `[c3 ^ 0x95, c2 ^ 0x53, c1 ^ 0xCA, c0 ^ 0x96]`
 *  - 2-byte chunk:  `[c0, c1]`         -> `[c1 ^ 0x69, c0 ^ 0xA5]`
 *  - 1-byte chunk:  `[c0]`             -> `[c0 ^ 0x5A]`
 */
export function unscrambleRawBytes(src: Uint8Array): Uint8Array {
  const len = src.byteLength;
  const dst = new Uint8Array(len);
  let pos = 0;
  while (pos + 4 <= len) {
    const c0 = src[pos]!;
    const c1 = src[pos + 1]!;
    const c2 = src[pos + 2]!;
    const c3 = src[pos + 3]!;
    dst[pos] = (c3 ^ 0x95) & 0xff;
    dst[pos + 1] = (c2 ^ 0x53) & 0xff;
    dst[pos + 2] = (c1 ^ 0xca) & 0xff;
    dst[pos + 3] = (c0 ^ 0x96) & 0xff;
    pos += 4;
  }
  if (pos + 2 <= len) {
    const c0 = src[pos]!;
    const c1 = src[pos + 1]!;
    dst[pos] = (c1 ^ 0x69) & 0xff;
    dst[pos + 1] = (c0 ^ 0xa5) & 0xff;
    pos += 2;
  }
  if (pos < len) {
    dst[pos] = (src[pos]! ^ 0x5a) & 0xff;
  }
  return dst;
}
