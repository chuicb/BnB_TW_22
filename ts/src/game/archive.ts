/**
 * Nexon `.idx` / `.idd` archive access.
 *
 * The `.idx` is a chained-XOR-encrypted entry table (`sub_673110`), the `.idd` is the payload
 * blob those entries point into, and each entry may itself be CData-encrypted with the key in
 * the table. The IV is a per-archive literal, not a value read from the file -- reading it
 * from `cipher[0]` "works" for the shipped archives only because they all happen to satisfy
 * `cipher[0] == IV`, which also makes the header check vacuous. Passing the literal is the
 * honest version.
 */
import { cdataCrc32, cdataCrypt, LEReader, ResourceFormatError } from './cdata.ts';

/** Per-archive IV literals from sub_6749C0. */
export const IDX_IV: Readonly<Record<string, number>> = {
  Fx: 0x719cab30,
  CharTE: 0x05b201fc,
  EmoTE: 0x05b201fc,
};

export interface IdxEntry {
  readonly name: string;
  /** Payload offset in the `.idd`. */
  readonly offset: number;
  /** Payload length in the `.idd`. */
  readonly size: number;
  /** CData XOR key; 0 means the payload is stored plain. */
  readonly key: number;
  /** Expected CData CRC (`sub_668E80` with `key` as seed), or 0/1 for "unchecked". */
  readonly flags: number;
}

/** sub_673110: chained LE-u32 XOR over the index blob. */
export function idxDecrypt(blob: Uint8Array, iv: number): Uint8Array {
  if (blob.length < 8) throw new ResourceFormatError('.idx too short');
  const n4 = Math.floor(blob.length / 4);
  const out = new Uint8Array(blob.length);
  const src = new DataView(blob.buffer, blob.byteOffset, n4 * 4);
  const dst = new DataView(out.buffer, 0, n4 * 4);
  let prev = iv >>> 0;
  for (let i = 0; i < n4; i++) {
    const w = (src.getUint32(i * 4, true) ^ prev) >>> 0;
    dst.setUint32(i * 4, w, true);
    prev = w;
  }
  for (let j = 0; j < blob.length - n4 * 4; j++) {
    out[n4 * 4 + j] = blob[n4 * 4 + j]! ^ ((prev >>> (8 * j)) & 0xff);
  }
  return out;
}

/**
 * sub_6749C0 entry table: `u32 0, u32 15, u32 count`, then per entry
 * `u32 nameLen (<0x80), name[nameLen], u32 offset, u32 size, u32 key, u32 flags`.
 */
export function decodeIdx(blob: Uint8Array, iv: number): IdxEntry[] {
  const data = idxDecrypt(blob, iv);
  const head = new DataView(data.buffer, data.byteOffset, 12);
  const w0 = head.getUint32(0, true);
  const w1 = head.getUint32(4, true);
  const count = head.getUint32(8, true);
  if (w0 !== 0 || w1 !== 15) {
    throw new ResourceFormatError(`unsupported .idx header (${w0.toString(16)}, ${w1.toString(16)})`);
  }
  const r = new LEReader(data);
  r.pos = 12;
  const entries: IdxEntry[] = [];
  const nameDecoder = new TextDecoder('big5', { fatal: false });
  for (let i = 0; i < count; i++) {
    const nlen = r.u32();
    if (nlen === 0 || nlen >= 0x80 || r.pos + nlen + 16 > data.length) {
      throw new ResourceFormatError(`invalid .idx name length ${nlen} at ${r.pos - 4}`);
    }
    const name = nameDecoder.decode(r.take(nlen));
    const offset = r.u32();
    const size = r.u32();
    const key = r.u32();
    const flags = r.u32();
    entries.push({ name, offset, size, key, flags });
  }
  if (r.remaining !== 0) throw new ResourceFormatError(`.idx trailing ${r.remaining} bytes`);
  return entries;
}

/**
 * A mounted archive: the entry table plus the payload blob.
 *
 * `payload` is passed in rather than read from disk here, so the same class works with a
 * `Uint8Array` slice from Bun (which can memory-map via `Bun.file().arrayBuffer()`), with a
 * test fixture, and with a partial blob.
 */
export class Archive {
  private readonly byName: Map<string, IdxEntry>;

  constructor(
    readonly name: string,
    readonly entries: readonly IdxEntry[],
    private readonly payload: Uint8Array,
  ) {
    this.byName = new Map(entries.map((e) => [e.name, e]));
  }

  static fromBytes(name: string, idxBytes: Uint8Array, iddBytes: Uint8Array): Archive {
    const iv = IDX_IV[name];
    if (iv === undefined) throw new ResourceFormatError(`no known IV for archive ${name}`);
    return new Archive(name, decodeIdx(idxBytes, iv), iddBytes);
  }

  has(name: string): boolean {
    return this.byName.has(name);
  }

  /** Read one entry, decrypting and verifying it. */
  readCdata(name: string, verifyCrc = true): Uint8Array {
    const ent = this.byName.get(name);
    if (ent === undefined) throw new ResourceFormatError(`entry ${name} not found in ${this.name}.idx`);
    if (ent.offset + ent.size > this.payload.length) {
      throw new ResourceFormatError(
        `${name}: slice [${ent.offset}:${ent.offset + ent.size}] outside ${this.name}.idd`,
      );
    }
    const raw = this.payload.subarray(ent.offset, ent.offset + ent.size);
    if (ent.key === 0) return raw;
    const plain = cdataCrypt(raw, ent.key);
    if (verifyCrc && ent.flags !== 0 && ent.flags !== 1) {
      const got = cdataCrc32(ent.key, plain);
      if (got !== ent.flags) {
        throw new ResourceFormatError(
          `${name}: CRC mismatch got=${got.toString(16)} expected=${ent.flags.toString(16)}`,
        );
      }
    }
    return plain;
  }

  /** Paths under `Map/`, in archive order, with the 4-byte prefix stripped. */
  mapEntryNames(): Array<{ path: string; name: string }> {
    const out: Array<{ path: string; name: string }> = [];
    for (const e of this.entries) {
      if (e.name.toLowerCase().startsWith('map/')) out.push({ path: e.name, name: e.name.slice(4) });
    }
    return out;
  }
}
