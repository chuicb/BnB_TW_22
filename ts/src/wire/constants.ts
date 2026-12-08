/**
 * Wire constants, each pinned to the CA.exe routine that defines it.
 *
 * Every value here was read out of CA.exe.c (Hex-Rays dump, commit 7ce85f0) and is
 * asserted by value in test/constants.test.ts against the literal found in the dump.
 * None of these are derived from another: an earlier transcription assumed XOR_U16 was
 * (0x5A << 8) | 0x69 -- it is not, it is 0xA569. Five independent literals.
 */

/** sub_669220: `*a1 = a2 ^ 0x5A` */
export const XOR_U8 = 0x5a;
/** sub_669230: `*a1 = (a2 ^ 0xA569) >> 8 ...` */
export const XOR_U16 = 0xa569;
/** sub_669250: `*a1 = (a2 ^ 0x96CA5395) >> 24 ...` */
export const XOR_U32 = 0x96ca5395;
/** sub_669280: 64-bit sibling of the above */
export const XOR_U64 = 0x71b18589n;

/** sub_695B00 / sub_695BA0: `v7 = a4 ^ 0x53351D9C` seeds the rolling cipher. */
export const ROLL_INIT_XOR = 0x53351d9c;
/**
 * The per-word step, spelled `1674226915` in decimal in the binary (= 0x63CAACE3).
 * A previous transcription read it as 0x63C72463, off by 231552; every golden vector
 * still passed because they all encrypted a single word, where only ROLL_INIT_XOR
 * participates. Payloads of 8+ bytes diverged from byte 4 onward.
 */
export const ROLL_STEP = 1674226915;

/** sub_668E80: non-reflected CRC-32, poly 0x04C11DB7, init = frame counter, no final XOR. */
export const CRC32_POLY = 0x04c11db7;
/** sub_668F90: CRC-8 with polynomial 0x07. */
export const CRC8_POLY = 0x07;

/** sub_669030 writes a plain big-endian u32 (mode-1 trailer). */
export const MASK32 = 0xffffffff;

/** Refuse absurd frames before allocating. Guards a hostile length field. */
export const MAX_FRAME_BYTES = 0x100000;

/** sub_669020 / sub_669120: the string length prefix is u16 on the wire. */
export const MAX_STRING_BYTES = 0xffff;
