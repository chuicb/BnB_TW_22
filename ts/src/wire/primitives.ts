/**
 * Mode-aware scalar primitives.
 *
 * sub_669010..sub_669280 are big-endian writers; the XOR variants (sub_669220/230/250/280)
 * apply the scalar XOR *before* writing. Modes 1 and 2 XOR, modes 0 and 3 do not -- that is
 * `usesScalarXor` below, and it is the single place the rule lives.
 *
 * The opcode itself goes through the same path (sub_696070 / sub_696100), so it is XOR'd
 * too in modes 1..3, *before* the rolling cipher touches the body.
 *
 * RE: every typed writer/reader in CA.exe branches identically --
 *     v6 = mode; if (v6 != 0) { if ((unsigned) (v6 - 1) <= 2) <XOR>; else <plain>; } else <plain>;
 * so modes 1, 2 AND 3 XOR; only mode 0 is plain. Mode 3 differs from mode 2 only in the
 * 32-bit length field (sub_669250) and the body offset.
 */
import { XOR_U8, XOR_U16, XOR_U32, XOR_U64 } from './constants.ts';

export type Mode = 0 | 1 | 2 | 3;

export function usesScalarXor(mode: number): boolean {
  return mode === 1 || mode === 2 || mode === 3;
}

export function encodeU8(v: number, mode: number): number {
  return (usesScalarXor(mode) ? (v ^ XOR_U8) : v) & 0xff;
}

export function decodeU8(b: number, mode: number): number {
  return (usesScalarXor(mode) ? (b ^ XOR_U8) : b) & 0xff;
}

export function encodeU16(v: number, mode: number): number {
  return (usesScalarXor(mode) ? (v ^ XOR_U16) : v) & 0xffff;
}

export function decodeU16(v: number, mode: number): number {
  return (usesScalarXor(mode) ? (v ^ XOR_U16) : v) & 0xffff;
}

export function encodeU32(v: number, mode: number): number {
  return (usesScalarXor(mode) ? (v ^ XOR_U32) : v) >>> 0;
}

export function decodeU32(v: number, mode: number): number {
  return (usesScalarXor(mode) ? (v ^ XOR_U32) : v) >>> 0;
}

export function encodeU64(v: bigint, mode: number): bigint {
  const m = 0xffffffffffffffffn;
  return usesScalarXor(mode) ? (v ^ XOR_U64) & m : v & m;
}

export function decodeU64(v: bigint, mode: number): bigint {
  const m = 0xffffffffffffffffn;
  return usesScalarXor(mode) ? (v ^ XOR_U64) & m : v & m;
}

/** Big-endian writers, matching sub_669020 / sub_669030 / sub_669060. */
export function writeU16BE(out: Uint8Array, off: number, v: number): void {
  out[off] = (v >>> 8) & 0xff;
  out[off + 1] = v & 0xff;
}

export function writeU32BE(out: Uint8Array, off: number, v: number): void {
  out[off] = (v >>> 24) & 0xff;
  out[off + 1] = (v >>> 16) & 0xff;
  out[off + 2] = (v >>> 8) & 0xff;
  out[off + 3] = v & 0xff;
}

export function readU16BE(b: Uint8Array, off: number): number {
  return ((b[off]! << 8) | b[off + 1]!) & 0xffff;
}

export function readU32BE(b: Uint8Array, off: number): number {
  return ((b[off]! << 24) | (b[off + 1]! << 16) | (b[off + 2]! << 8) | b[off + 3]!) >>> 0;
}
