import { decodeCp950 } from "../crypto/cp950.ts";
import type { PacketReader } from "../crypto/packet-io.ts";

export interface FullChannelHandoff {
  accounts: Array<{ nickname: string; uid: number; key: number }>;
  subMode: number;
  crcCombined: number;
  crcText: number;
}

/**
 * Parse only the selected 0x005D893D shape, starting immediately after the
 * count byte. No legacy shape is inferred and the reader position is restored
 * on both success and failure. This checks structure, not authentication.
 */
export function inspectFullChannelHandoff(r: PacketReader, count: number): FullChannelHandoff | null {
  if (count !== 1 && count !== 2) return null;
  const start = r.position;
  try {
    const accounts: FullChannelHandoff["accounts"] = [];
    for (let i = 0; i < count; i++) {
      if (r.remaining < 2) return null;
      const length = r.readU16();
      if (length === 0 || length > r.remaining - 8) return null;
      const nickname = decodeCp950(r.readRaw(length));
      if (!nickname) return null;
      const uid = r.readU32();
      const key = r.readU32();
      accounts.push({ nickname, uid, key });
    }
    if (r.remaining !== 9) return null;
    return { accounts, subMode: r.readU8(), crcCombined: r.readU32(), crcText: r.readU32() };
  } finally {
    r.seek(start);
  }
}

export interface ShortChannelHandoff {
  accounts: Array<{ userId: string; value: number }>;
  // The 0x005D8A3F form has one extra byte; its meaning is not yet verified.
  trailingByte: number | null;
}

/** Inspect only the observed short shapes; this is not authentication. */
export function inspectShortChannelHandoff(r: PacketReader, count: number): ShortChannelHandoff | null {
  if (count !== 1 && count !== 2) return null;
  const start = r.position;
  try {
    const accounts: ShortChannelHandoff["accounts"] = [];
    for (let i = 0; i < count; i++) {
      if (r.remaining < 2) return null;
      const length = r.readU16();
      if (length === 0 || length > r.remaining - 4) return null;
      const userId = decodeCp950(r.readRaw(length));
      if (!userId) return null;
      accounts.push({ userId, value: r.readU32() });
    }
    if (r.remaining > 1) return null;
    return { accounts, trailingByte: r.remaining === 1 ? r.readU8() : null };
  } finally {
    r.seek(start);
  }
}
