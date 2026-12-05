import { deflateSync, inflateSync } from "node:zlib";
import { adler32Zero } from "./crc.ts";
import { decodeCp950, encodeCp950 } from "./cp950.ts";
import { ipv4ToInAddrLE } from "../config.ts";

/**
 * CISmartStream / COSmartStream (0x006984C0 .. 0x006997B0)
 * IMPORTANT: Unlike Big-Endian CPacket, SmartStream inner payloads are 100% LITTLE-ENDIAN!
 *
 * Container layout (`0x006991E0` + `0x006984C0`, verified against `esfn.ssd`, `csysstr.ssd`, `filterstr.ssd`, `stringtable.ini`):
 *  - Header byte `container[0]` is ALWAYS `0x18` (`24`).
 *  - `container[1..4]` = `u32_LE(body.length)`
 *  - `body = container.subarray(5)`:
 *    - Uncompressed (`body[0] === 0x00`): `[0x00, ...inner]` (`body.length = inner.length + 1`)
 *    - Zlib-compressed (`body[0] === 0x01`): `[0x01, u32_LE(inner.length), ...zlib(inner)]` (`body.length = deflated.length + 5`)
 *
 * `.ssd` / `.ini` Disk File layout (`sub_699410` @ `0x00699410`):
 *  - `["ssi1" (4B), u32_LE(adler32Zero(container)), ...container]`
 *
 * `C->S 0` / Shop `.ini` Adler-32 Hash (`sub_6984B0` @ `0x006984B0`):
 *  - Computed over `body = container.subarray(5)` using `adler32Zero(body, 0)`!
 */

export class SmartStreamReader {
  private readonly view: DataView;
  private offset = 0;

  constructor(private readonly buf: Uint8Array) {
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  get remaining(): number {
    return this.buf.byteLength - this.offset;
  }

  get position(): number {
    return this.offset;
  }

  readU8(): number {
    const v = this.view.getUint8(this.offset);
    this.offset += 1;
    return v;
  }

  readI8(): number {
    const v = this.view.getInt8(this.offset);
    this.offset += 1;
    return v;
  }

  readU16LE(): number {
    const v = this.view.getUint16(this.offset, true);
    this.offset += 2;
    return v;
  }

  readI16LE(): number {
    const v = this.view.getInt16(this.offset, true);
    this.offset += 2;
    return v;
  }

  readU32LE(): number {
    const v = this.view.getUint32(this.offset, true);
    this.offset += 4;
    return v;
  }

  readI32LE(): number {
    const v = this.view.getInt32(this.offset, true);
    this.offset += 4;
    return v;
  }

  readF32LE(): number {
    const v = this.view.getFloat32(this.offset, true);
    this.offset += 4;
    return v;
  }

  readRaw(len: number): Uint8Array {
    const slice = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return slice;
  }

  /**
   * sub_6997B0: `[u32_LE byte_len, CP950 bytes]`
   */
  readStrLE(): string {
    const len = this.readU32LE();
    if (len === 0) return "";
    const raw = this.readRaw(len);
    return decodeCp950(raw);
  }
}

export class SmartStreamWriter {
  private chunks: Uint8Array[] = [];
  private totalLen = 0;

  writeU8(v: number): this {
    const b = new Uint8Array(1);
    b[0] = v & 0xff;
    this.chunks.push(b);
    this.totalLen += 1;
    return this;
  }

  writeU16LE(v: number): this {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, v & 0xffff, true);
    this.chunks.push(b);
    this.totalLen += 2;
    return this;
  }

  writeI16LE(v: number): this {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setInt16(0, v, true);
    this.chunks.push(b);
    this.totalLen += 2;
    return this;
  }

  writeU32LE(v: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v >>> 0, true);
    this.chunks.push(b);
    this.totalLen += 4;
    return this;
  }

  writeI32LE(v: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setInt32(0, v | 0, true);
    this.chunks.push(b);
    this.totalLen += 4;
    return this;
  }

  writeRaw(bytes: Uint8Array): this {
    const copy = new Uint8Array(bytes);
    this.chunks.push(copy);
    this.totalLen += copy.length;
    return this;
  }

  /**
   * sub_6997B0 counterpart: `[u32_LE byte_len, CP950 bytes]`
   */
  writeStrLE(text: string): this {
    const encoded = encodeCp950(text);
    this.writeU32LE(encoded.length);
    if (encoded.length > 0) {
      this.writeRaw(encoded);
    }
    return this;
  }

  toInnerBytes(): Uint8Array {
    const out = new Uint8Array(this.totalLen);
    let pos = 0;
    for (const c of this.chunks) {
      out.set(c, pos);
      pos += c.length;
    }
    return out;
  }

  /**
   * Wrap inner bytes into a SmartStream container (`0x006991E0` + `0x006984C0`):
   *  - Uncompressed: `[0x18, u32_LE(inner.length + 1), 0x00, ...inner]`
   *  - Compressed:   `[0x18, u32_LE(deflated.length + 5), 0x01, u32_LE(inner.length), ...deflated]`
   */
  toContainer(compress = false): Uint8Array {
    const inner = this.toInnerBytes();
    if (!compress) {
      const container = new Uint8Array(6 + inner.length);
      container[0] = 0x18;
      new DataView(container.buffer).setUint32(1, inner.length + 1, true);
      container[5] = 0x00;
      container.set(inner, 6);
      return container;
    }
    const deflated = new Uint8Array(deflateSync(inner));
    const container = new Uint8Array(10 + deflated.length);
    container[0] = 0x18;
    new DataView(container.buffer).setUint32(1, deflated.length + 5, true);
    container[5] = 0x01;
    new DataView(container.buffer).setUint32(6, inner.length, true);
    container.set(deflated, 10);
    return container;
  }

  /**
   * Wrap into `.ssd` file bytes (`"ssi1" + u32_LE(adler32Zero(container)) + container`).
   */
  toSsdFile(compress = false): Uint8Array {
    const container = this.toContainer(compress);
    const adler = adler32Zero(container, 0);
    const out = new Uint8Array(8 + container.length);
    out[0] = 0x73; // 's'
    out[1] = 0x73; // 's'
    out[2] = 0x69; // 'i'
    out[3] = 0x31; // '1'
    new DataView(out.buffer).setUint32(4, adler, true);
    out.set(container, 8);
    return out;
  }
}

export function unpackSmartStreamContainer(container: Uint8Array): {
  inner: Uint8Array;
  c2sHash: number;
} {
  if (container.length < 5) {
    throw new Error(`SmartStream container too short: ${container.length}`);
  }
  const hdr = container[0]!;
  if (hdr !== 0x18) {
    throw new Error(`Invalid SmartStream magic byte: 0x${hdr.toString(16)} (expected 0x18)`);
  }
  const view = new DataView(container.buffer, container.byteOffset, container.byteLength);
  const bodyLen = view.getUint32(1, true);
  if (bodyLen === 0) {
    return { inner: new Uint8Array(0), c2sHash: 0 };
  }
  const body = container.subarray(5, 5 + bodyLen);
  const c2sHash = adler32Zero(body, 0);

  const compMode = body[0]!;
  if (compMode === 0x00) {
    return { inner: body.subarray(1), c2sHash };
  }
  if (compMode === 0x01) {
    const bodyView = new DataView(body.buffer, body.byteOffset, body.byteLength);
    const expectedUncomp = bodyView.getUint32(1, true);
    const inflated = new Uint8Array(inflateSync(body.subarray(5)));
    if (inflated.length !== expectedUncomp) {
      throw new Error(`SmartStream uncompressed size mismatch: ${inflated.length} != ${expectedUncomp}`);
    }
    return { inner: inflated, c2sHash };
  }
  throw new Error(`Unsupported SmartStream compression flag: ${compMode}`);
}

export function parseSsdFile(ssdBytes: Uint8Array): {
  container: Uint8Array;
  inner: Uint8Array;
  fileAdler: number;
  c2sHash: number;
} {
  if (
    ssdBytes.length < 13 ||
    ssdBytes[0] !== 0x73 ||
    ssdBytes[1] !== 0x73 ||
    ssdBytes[2] !== 0x69 ||
    ssdBytes[3] !== 0x31
  ) {
    throw new Error("Invalid .ssd magic (expected 'ssi1')");
  }
  const view = new DataView(ssdBytes.buffer, ssdBytes.byteOffset, ssdBytes.byteLength);
  const fileAdler = view.getUint32(4, true);
  const container = ssdBytes.subarray(8);
  const calcAdler = adler32Zero(container, 0);
  if (calcAdler !== fileAdler) {
    throw new Error(`SSD Adler32 mismatch: 0x${calcAdler.toString(16)} != 0x${fileAdler.toString(16)}`);
  }
  const { inner, c2sHash } = unpackSmartStreamContainer(container);
  return { container, inner, fileAdler, c2sHash };
}

export interface MultiSvrGroup {
  name: string;
  desc: string;
  flag: number;
}

export interface MultiSvrEndpoint {
  ip: string;
  port: number;
  groupIndex: number;
}

/**
 * Exact `multisvr.ssd` inner layout (`0x005D782C`):
 *  - `u8 group_count`
 *  - `group_count × [str_LE group_name, str_LE group_desc, u32_LE group_flag]`
 *  - `u16_LE server_count`
 *  - `server_count × [u32_LE in_addr_ip, u16_LE port, u8 group_idx]`
 *  - `u8 default_group_idx`
 */
export function buildMultiSvrSmartStream(
  groups: MultiSvrGroup[],
  servers: MultiSvrEndpoint[],
  defaultGroupIdx = 0
): SmartStreamWriter {
  const w = new SmartStreamWriter();
  w.writeU8(groups.length);
  for (const g of groups) {
    w.writeStrLE(g.name);
    w.writeStrLE(g.desc);
    w.writeU32LE(g.flag);
  }
  w.writeU16LE(servers.length);
  for (const s of servers) {
    w.writeU32LE(ipv4ToInAddrLE(s.ip));
    w.writeU16LE(s.port);
    w.writeU8(s.groupIndex);
  }
  w.writeU8(defaultGroupIdx);
  return w;
}

export interface Channel2ConfigEntry {
  name: string; // <= 32 bytes in CP950!
  channelId: number;
  worldIdx: number;
  category: number; // 0=Free, 1=Rookie, 2=Master, 3=Guild
  maxUsers: number;
  minLevel: number;
  maxLevel: number;
  flagA: number;
  flagB: number;
  optU16A: number;
  optU16B: number;
}

/**
 * Exact `S->C 10` (`channel2`) inner layout (`0x005D3E91`):
 *  - `u16_LE count`
 *  - `count × [str_LE(<=32B) name, u16_LE id, u8 world, u8 cat, u16_LE maxUsers, u8 minLv, u8 maxLv, u8 flagA, u8 flagB, u16_LE optA, u16_LE optB]`
 */
export function buildChannel2SmartStream(channels: Channel2ConfigEntry[]): SmartStreamWriter {
  const w = new SmartStreamWriter();
  w.writeU16LE(channels.length);
  for (const ch of channels) {
    w.writeStrLE(ch.name);
    w.writeU16LE(ch.channelId);
    w.writeU8(ch.worldIdx);
    w.writeU8(ch.category);
    w.writeU16LE(ch.maxUsers);
    w.writeU8(ch.minLevel);
    w.writeU8(ch.maxLevel);
    w.writeU8(ch.flagA);
    w.writeU8(ch.flagB);
    w.writeU16LE(ch.optU16A);
    w.writeU16LE(ch.optU16B);
  }
  return w;
}

// ============================================================================
// Exact Shop Cache `.ini` SmartStreams (`fxstock.ini`, `stringtable.ini`, `packagemap.ini`)
// Verified byte-for-byte against `CA.exe.c` `0x00593FF6`, `0x00588ED2`, `0x00594136`, `0x0059426D`
// ============================================================================

export interface FxStockShopItem {
  shopItemId: number; // +8: u32_LE
  category: number; // +20: u8 (1=Hat, 2=Decor, 3=Balloon, 4=Effect, 9=SuperRoom, 16=Acc, 17=Needle, 100=Lucci)
  itemName: string; // +32: str_LE
  optW0?: number; // +80: u16_LE
  optW1?: number; // +92: u16_LE
  assetCodeId: number; // +104: u32_LE
  bonusOrCount: number; // +116: u32_LE
  description: string; // +128: str_LE
  priceCash: number; // +152: u32_LE
  priceLucci: number; // +164: u32_LE
  durationDays: number; // +176: u16_LE
  minLevel?: number; // +188: u8
  discountCash?: number; // +200: u16_LE
  discountLucci?: number; // +212: u16_LE
  giftMinLevel?: number; // +224: u16_LE
  stockRemain?: number; // +236: u32_LE
  saleBadge?: number; // +248: u8
  tabIndex?: number; // +260: u8
  stringTableId?: number; // +272: u32_LE
  sortOrder?: number; // +284: u16_LE
  flags?: number; // +296: u32_LE (bit 0 = 1 passes sub_588733 & sub_588833)
}

export function writeSingleShopItemLE(w: SmartStreamWriter, it: FxStockShopItem, idx = 0): void {
  w.writeU32LE(it.shopItemId); // +8
  w.writeU8(it.category); // +20
  w.writeStrLE(it.itemName); // +32
  w.writeU16LE(it.optW0 ?? 0); // +80
  w.writeU16LE(it.optW1 ?? 0); // +92
  w.writeU32LE(it.assetCodeId); // +104
  w.writeU32LE(it.bonusOrCount); // +116
  w.writeStrLE(it.description); // +128
  w.writeU32LE(it.priceCash); // +152
  w.writeU32LE(it.priceLucci); // +164
  w.writeU16LE(it.durationDays); // +176
  w.writeU8(it.minLevel ?? 1); // +188
  w.writeU16LE(it.discountCash ?? 0); // +200
  w.writeU16LE(it.discountLucci ?? 0); // +212
  w.writeU16LE(it.giftMinLevel ?? 1); // +224
  w.writeU32LE(it.stockRemain ?? 9999); // +236
  w.writeU8(it.saleBadge ?? 1); // +248
  w.writeU8(it.tabIndex ?? 0); // +260
  w.writeU32LE(it.stringTableId ?? 1); // +272
  w.writeU16LE(it.sortOrder ?? idx); // +284
  w.writeU32LE(it.flags ?? 1); // +296
}

/**
 * Single `ShopItem` SmartStream (`S->C 257` `CGachaponDlg` `0x005C23DB -> sub_5915C1 -> sub_588ED2`)
 * WITHOUT leading `u16_LE` count.
 */
export function buildSingleShopItemSmartStream(it: FxStockShopItem): SmartStreamWriter {
  const w = new SmartStreamWriter();
  writeSingleShopItemLE(w, it, 0);
  return w;
}

export function readSingleShopItemLE(r: SmartStreamReader): FxStockShopItem {
  return {
    shopItemId: r.readU32LE(),
    category: r.readU8(),
    itemName: r.readStrLE(),
    optW0: r.readU16LE(),
    optW1: r.readU16LE(),
    assetCodeId: r.readU32LE(),
    bonusOrCount: r.readU32LE(),
    description: r.readStrLE(),
    priceCash: r.readU32LE(),
    priceLucci: r.readU32LE(),
    durationDays: r.readU16LE(),
    minLevel: r.readU8(),
    discountCash: r.readU16LE(),
    discountLucci: r.readU16LE(),
    giftMinLevel: r.readU16LE(),
    stockRemain: r.readU32LE(),
    saleBadge: r.readU8(),
    tabIndex: r.readU8(),
    stringTableId: r.readU32LE(),
    sortOrder: r.readU16LE(),
    flags: r.readU32LE(),
  };
}

/**
 * Exact `fxstock.ini` (`S->C 193`, `0x00593FF6 -> sub_588ED2`) 21-field Little-Endian `ShopItem` builder.
 */
export function buildFxStockSmartStream(items: FxStockShopItem[]): SmartStreamWriter {
  const w = new SmartStreamWriter();
  w.writeU16LE(items.length);
  for (let idx = 0; idx < items.length; idx++) {
    writeSingleShopItemLE(w, items[idx]!, idx);
  }
  return w;
}

export function parseFxStockSmartStream(inner: Uint8Array): FxStockShopItem[] {
  const r = new SmartStreamReader(inner);
  const cnt = r.readU16LE();
  const items: FxStockShopItem[] = [];
  for (let i = 0; i < cnt; i++) {
    items.push(readSingleShopItemLE(r));
  }
  return items;
}

/**
 * Exact `stringtable.ini` (`S->C 200`, `0x00594136`): `[u16_LE cnt, cnt × [u32_LE id, str_LE text]]`.
 */
export function parseStringTableSmartStream(inner: Uint8Array): Map<number, string> {
  const r = new SmartStreamReader(inner);
  const cnt = r.readU16LE();
  const table = new Map<number, string>();
  for (let i = 0; i < cnt && r.remaining >= 8; i++) {
    const id = r.readU32LE();
    const text = r.readStrLE();
    table.set(id, text);
  }
  return table;
}

export function buildStringTableSmartStream(entries: ReadonlyMap<number, string>): SmartStreamWriter {
  const w = new SmartStreamWriter();
  w.writeU16LE(entries.size);
  for (const [id, text] of entries) {
    w.writeU32LE(id);
    w.writeStrLE(text);
  }
  return w;
}

export interface PackageMapEntry {
  packageId: number;
  subItemId: number;
  periodDays: number;
  count: number;
}

/**
 * Exact `packagemap.ini` (`S->C 210`, `0x0059426D -> sub_5886A9`): `[u16_LE cnt, cnt × [4 × u32_LE]]`.
 */
export function buildPackageMapSmartStream(entries: PackageMapEntry[]): SmartStreamWriter {
  const w = new SmartStreamWriter();
  w.writeU16LE(entries.length);
  for (const e of entries) {
    w.writeU32LE(e.packageId);
    w.writeU32LE(e.subItemId);
    w.writeU32LE(e.periodDays);
    w.writeU32LE(e.count);
  }
  return w;
}

export function parsePackageMapSmartStream(inner: Uint8Array): PackageMapEntry[] {
  const r = new SmartStreamReader(inner);
  const cnt = r.readU16LE();
  const out: PackageMapEntry[] = [];
  for (let i = 0; i < cnt && r.remaining >= 16; i++) {
    out.push({
      packageId: r.readU32LE(),
      subItemId: r.readU32LE(),
      periodDays: r.readU32LE(),
      count: r.readU32LE(),
    });
  }
  return out;
}
