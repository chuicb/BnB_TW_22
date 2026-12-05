import { readFileSync } from "node:fs";
import { crc32BnB } from "../crypto/crc.ts";
import { decodeCp950 } from "../crypto/cp950.ts";

export interface PackEntry {
  index: number;
  relPath: string;
  normalizedPath: string;
  iddOffset: number;
  byteSize: number;
  maskId: number;
  crc32: number;
}

/**
 * Pack v1.5 (.idx / .idd) Decryption & Extraction Engine
 * Verified 100% against CA.exe 0x00673110 (.idx), 0x006731A0 (.idd), and 0x00674590 (CRC check)
 */
export class PackArchive {
  public readonly version: number;
  public readonly entries: PackEntry[] = [];
  private readonly byNormPath = new Map<string, PackEntry>();
  private iddBytes: Uint8Array | null = null;

  constructor(
    public readonly idxPath: string,
    public readonly iddPath: string,
    public readonly seed: number,
    preloadIdd = false
  ) {
    const rawIdx = new Uint8Array(readFileSync(idxPath));
    const plainIdx = decryptIdxBuffer(rawIdx, seed);
    const dv = new DataView(plainIdx.buffer, plainIdx.byteOffset, plainIdx.byteLength);

    const firstWord = dv.getUint32(0, true);
    let count: number;
    let pos: number;
    if (firstWord === 0) {
      this.version = dv.getUint32(4, true);
      count = dv.getUint32(8, true);
      pos = 12;
    } else {
      this.version = 0;
      count = firstWord;
      pos = 4;
    }

    for (let i = 0; i < count; i++) {
      const pathLen = dv.getUint32(pos, true);
      pos += 4;
      const relPath = decodeCp950(plainIdx.subarray(pos, pos + pathLen));
      pos += pathLen;
      const iddOffset = dv.getUint32(pos, true);
      const byteSize = dv.getUint32(pos + 4, true);
      const maskId = dv.getUint32(pos + 8, true);
      const crc32 = this.version === 15 ? dv.getUint32(pos + 12, true) : 0;
      pos += this.version === 15 ? 16 : 12;

      const normalizedPath = relPath.replace(/\\/g, "/").toLowerCase();
      const entry: PackEntry = {
        index: i,
        relPath,
        normalizedPath,
        iddOffset,
        byteSize,
        maskId,
        crc32,
      };
      this.entries.push(entry);
      this.byNormPath.set(normalizedPath, entry);
    }

    if (preloadIdd) {
      this.iddBytes = new Uint8Array(readFileSync(iddPath));
    }
  }

  private ensureIdd(): Uint8Array {
    if (!this.iddBytes) {
      this.iddBytes = new Uint8Array(readFileSync(this.iddPath));
    }
    return this.iddBytes;
  }

  find(relPath: string): PackEntry | undefined {
    const norm = relPath.replace(/\\/g, "/").toLowerCase();
    return this.byNormPath.get(norm) ?? this.byNormPath.get(norm.replace(/\.i16$/i, ""));
  }

  extract(entryOrPath: PackEntry | string, verifyCrc = true): Uint8Array {
    const entry = typeof entryOrPath === "string" ? this.find(entryOrPath) : entryOrPath;
    if (!entry) {
      throw new Error(`Pack entry not found: ${String(entryOrPath)}`);
    }
    const idd = this.ensureIdd();
    const rawSlice = idd.subarray(entry.iddOffset, entry.iddOffset + entry.byteSize);

    let plain: Uint8Array;
    if (entry.maskId === 0) {
      plain = new Uint8Array(rawSlice);
    } else {
      plain = decryptIddPayload(rawSlice, entry.maskId);
    }

    if (verifyCrc && entry.maskId !== 0 && entry.crc32 !== 0) {
      const calc = crc32BnB(plain, entry.maskId);
      if (entry.crc32 === 1) {
        if (calc > 1) {
          throw new Error(`Pack CRC32 special check failed for ${entry.relPath}`);
        }
      } else if (calc !== entry.crc32) {
        throw new Error(
          `Pack CRC32 mismatch for ${entry.relPath}: got 0x${calc.toString(16)}, expected 0x${entry.crc32.toString(16)}`
        );
      }
    }
    return plain;
  }
}

/**
 * sub_673110 (0x00673110): `.idx` 32-bit LE chained XOR decryption + 1..3 tail bytes
 */
export function decryptIdxBuffer(cipher: Uint8Array, seed: number): Uint8Array {
  const len = cipher.byteLength;
  const out = new Uint8Array(len);
  if (len === 0) return out;

  const wordCount = len >>> 2;
  const rem = len & 3;
  const srcDv = new DataView(cipher.buffer, cipher.byteOffset, len);
  const dstDv = new DataView(out.buffer, out.byteOffset, len);

  let lastPlain = seed >>> 0;
  if (wordCount > 0) {
    lastPlain = ((seed ^ srcDv.getUint32(0, true)) >>> 0);
    dstDv.setUint32(0, lastPlain, true);
    for (let i = 1; i < wordCount; i++) {
      lastPlain = ((lastPlain ^ srcDv.getUint32(i * 4, true)) >>> 0);
      dstDv.setUint32(i * 4, lastPlain, true);
    }
  }

  const base = wordCount * 4;
  for (let r = 0; r < rem; r++) {
    out[base + r] = (cipher[base + r]! ^ ((lastPlain >>> (8 * r)) & 0xff)) & 0xff;
  }
  return out;
}

/**
 * sub_6731A0 (0x006731A0): `.idd` quartic polynomial chained decryption + 1..3 tail bytes
 *  d[0] = maskId ^ s[0] ^ 0x9C6C95CE
 *  poly(i) = imul(imul(i, i), imul(i + 966, i + 2020)) >>> 0
 *  d[i] = d[i - 1] ^ s[i] ^ poly(i) ^ 0x9C6C95CE
 *  tail[r] = s_tail[r] ^ ((d[wordCount - 1] >>> (8 * r)) & 0xFF)
 */
export function decryptIddPayload(cipher: Uint8Array, maskId: number): Uint8Array {
  const len = cipher.byteLength;
  const out = new Uint8Array(len);
  if (len === 0) return out;

  const wordCount = len >>> 2;
  const rem = len & 3;
  const srcDv = new DataView(cipher.buffer, cipher.byteOffset, len);
  const dstDv = new DataView(out.buffer, out.byteOffset, len);

  let lastPlain = maskId >>> 0;
  if (wordCount > 0) {
    lastPlain = ((maskId ^ srcDv.getUint32(0, true) ^ 0x9c6c95ce) >>> 0);
    dstDv.setUint32(0, lastPlain, true);
    for (let i = 1; i < wordCount; i++) {
      const iSq = Math.imul(i, i);
      const factor = Math.imul(i + 966, i + 2020);
      const poly = Math.imul(iSq, factor) >>> 0;
      lastPlain = ((lastPlain ^ srcDv.getUint32(i * 4, true) ^ poly ^ 0x9c6c95ce) >>> 0);
      dstDv.setUint32(i * 4, lastPlain, true);
    }
  }

  const base = wordCount * 4;
  for (let r = 0; r < rem; r++) {
    out[base + r] = (cipher[base + r]! ^ ((lastPlain >>> (8 * r)) & 0xff)) & 0xff;
  }
  return out;
}
