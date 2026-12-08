/**
 * Nexon CDataFile (`.i16`) map decoding and the derived tile grid.
 *
 * The map file is the authority for everything the match does: which cells block walking,
 * which block a bomb blast, which are breakable and with how much HP, where players spawn,
 * and what items the box/ground drop table can produce. Getting a single grid predicate
 * wrong does not crash -- it makes players walk through walls or bombs pass through boxes,
 * so the predicates are kept separate and named after the RE sites that define them.
 *
 * The two layers are independent:
 *   * ground (`w[2i]`)  -- terrain: static blockers, conveyors, burnable plants.
 *   * object (`w[2i+1]`) -- things standing on the ground: static props, boxes, passable tiles.
 *
 * A cell coordinate for a multi-cell tile is its **bottom-left** corner; the footprint
 * extends right and *up* (`rows [r-h+1 .. r]`, `cols [c .. c+w-1]`). That asymmetry is easy
 * to get backwards and silently shifts every large prop one row down.
 */
import { LEReader } from './cdata.ts';

export const enum TileKind {
  Ground = 0,
  Static = 1,
  Box = 2,
  Passable = 3,
}

export class MapFormatError extends Error {}

/** Per-template tile behaviour from `TileInfo/TileInfoList`. */
export interface TileInfo {
  readonly name: string;
  readonly kind: number;
  readonly width: number;
  readonly height: number;
  readonly movable: boolean;
  readonly noWalk: boolean;
  /** Raw dwords; index 1/2/3 are the walk/slide/blast direction masks. */
  readonly data: readonly number[];
}

/** Box HP: `d[1]`, with 0 meaning 1 (sub_45D799 / sub_45D8DD). */
export function boxHp(info: TileInfo): number {
  if (info.kind !== TileKind.Box) return 0;
  const hp = info.data[1]!;
  return hp > 0 ? hp : 1;
}

/**
 * sub_4E1E69: whether a ground template is a permanent blocker.
 *
 * Note kind 0 qualifies here when `d[6] != 0` -- that is how IslandA / Cliff / Waterway block
 * despite being "ground" (the names carry a trailing wildcard in the tables). Treating
 * ground as always passable opens holes in the arena.
 */
export function hardBlock(info: TileInfo): boolean {
  return info.kind === TileKind.Static || info.kind === TileKind.Box || (info.kind === TileKind.Ground && (info.data[6] ?? 0) !== 0);
}

/** CGOTilePassable with `d[5] != 0`, i.e. has directional passability. */
export function directional(info: TileInfo): boolean {
  return info.kind === TileKind.Passable && (info.data[5] ?? 0) !== 0;
}

/** sub_4E6AB4: passable ground whose `d[5] == 0` burns away when flame reaches it. */
export function burnable(info: TileInfo): boolean {
  return info.kind === TileKind.Passable && (info.data[5] ?? 0) === 0;
}

/** Ground `d[3] == 2` (TileConv/*): [speed `d[4]`, direction `d[5]` with 0=L,1=U,2=R,3=D]. */
export function conveyor(info: TileInfo): [number, number] | null {
  if (info.kind !== TileKind.Ground || (info.data[3] ?? 0) !== 2) return null;
  return [(info.data[4] ?? 0) | 0, (info.data[5] ?? 0) | 0];
}

/** A 4-direction mask, ordered left, up, right, down (the byte order in the dword). */
export type DirMask = readonly [boolean, boolean, boolean, boolean];

const ALL_DIRS: DirMask = [true, true, true, true];

function dirBytes(info: TileInfo, word: number): DirMask {
  if (!directional(info)) return ALL_DIRS;
  const raw = (info.data[word] ?? 0) >>> 0;
  return [0, 1, 2, 3].map((i) => ((raw >>> (8 * i)) & 0xff) !== 0) as unknown as DirMask;
}

/** sub_45E7FC: `d[1]` gates player walking. */
export const walkDirs = (info: TileInfo): DirMask => dirBytes(info, 1);
/** sub_45E86E: `d[2]` gates bomb sliding/throwing. */
export const slideDirs = (info: TileInfo): DirMask => dirBytes(info, 2);
/** sub_45E8E0: `d[3]` gates flame rays. */
export const blastDirs = (info: TileInfo): DirMask => dirBytes(info, 3);

export interface ObjectTemplate {
  readonly tileId: number;
  readonly name: string;
  readonly resourceId: number;
  readonly tileInfo: TileInfo | null;
}

/** `(row, col)`, row-major. */
export type Cell = readonly [number, number];

export interface SpawnPoint {
  readonly col: number;
  readonly row: number;
}

export interface MapBox {
  readonly row: number;
  readonly col: number;
  readonly tileId: number;
  readonly name: string;
  readonly movable: boolean;
  /** Row-major index for movable boxes; -1 for fixed ones. */
  readonly objKey: number;
  readonly hp: number;
}

export interface ItemSpot {
  readonly itemName: string;
  readonly col: number;
  readonly row: number;
  /** 100 = deterministic spawn on an empty cell (sub_58605B). */
  readonly chance: number;
}

export interface MapPolygon {
  readonly points: ReadonlyArray<readonly [number, number]>;
}

export interface MapRegion {
  readonly name: string;
  readonly col: number;
  readonly row: number;
  readonly f0: number;
  readonly f1: number;
  readonly f2: number;
}

export interface MapData {
  readonly mapId: number;
  readonly name: string;
  readonly version: number;
  readonly playerHint: number;
  readonly mapMode: number;
  readonly width: number;
  readonly height: number;
  readonly timeBaseMs: number;
  readonly headerTail: readonly number[];
  readonly spawns: readonly SpawnPoint[];
  readonly groundLinks: ReadonlyArray<readonly [number, number, number, number]>;
  readonly groundIds: ReadonlyArray<readonly number[]>;
  readonly objectIds: ReadonlyArray<readonly number[]>;
  /** Ground `hardBlock` plus object kind 1, expanded over each footprint. Blocks walking. */
  readonly staticCells: ReadonlySet<string>;
  /** Object-layer kind 1 only. With unbroken boxes this is the square/ring blast blocker. */
  readonly objectStaticCells: ReadonlySet<string>;
  /** `d[3] != 0` markers (sub_4E2599). */
  readonly noWalkCells: ReadonlySet<string>;
  readonly boxes: ReadonlyMap<string, MapBox>;
  readonly movableBoxes: ReadonlyMap<string, MapBox>;
  readonly passableCells: ReadonlyMap<string, number>;
  readonly passableTiles: ReadonlyMap<string, TileInfo>;
  readonly burnableCells: ReadonlySet<string>;
  readonly conveyorCells: ReadonlyMap<string, readonly [number, number]>;
  readonly polygons: readonly MapPolygon[];
  readonly regions: readonly MapRegion[];
  readonly itemWeights: ReadonlyArray<readonly [string, number]>;
  readonly dropScale: number;
  readonly itemSpots: readonly ItemSpot[];
  readonly script: string;
}

/** Cell key for the sets above. A string keeps the structure inspectable and hashable. */
export const cellKey = (row: number, col: number): string => `${row},${col}`;

export const spawnPx = (s: SpawnPoint): readonly [number, number] => [40 * s.col, 40 * s.row + 39];

/**
 * Read one `.i16` payload into a `MapData`.
 *
 * The header comes in two shapes. Version `>= 1000` files carry player hint, map mode and
 * dimensions in dwords 1..5; older files start straight with width/height/spawn count and
 * hard-code player hint 8 / map mode 1. Both are live in the shipped data, so neither branch
 * is dead code.
 */
export function parseI16(
  plain: Uint8Array,
  init: { name: string; mapId: number; templates: readonly ObjectTemplate[] },
): MapData {
  if (plain.length < 64) throw new MapFormatError(`${init.name}: too short (${plain.length}B)`);
  const words = readI32Words(plain);
  const nw = words.length;

  let version: number;
  let playerHint: number;
  let mapMode: number;
  let width: number;
  let height: number;
  let nspawn: number;
  let timeBase: number;
  let headerTail: number[];
  let pos: number;

  if (words[0]! >= 1000) {
    if (nw < 19) throw new MapFormatError(`${init.name}: truncated v1000 header`);
    version = words[0]!;
    playerHint = words[1]!;
    mapMode = words[2]!;
    width = words[3]!;
    height = words[4]!;
    nspawn = words[5]!;
    timeBase = words[11]!;
    headerTail = [words[15]!, words[16]!, words[17]!, words[18]!];
    pos = 19;
  } else {
    width = words[0]!;
    height = words[1]!;
    nspawn = words[2]!;
    version = words[0]!;
    playerHint = 8;
    mapMode = 1;
    timeBase = words[8]!;
    headerTail = [words[12]!, words[13]!, words[14]!, words[15]!];
    pos = 16;
  }

  if (width < 1 || width > 64 || height < 1 || height > 64) {
    throw new MapFormatError(`${init.name}: bad dimensions ${width}x${height}`);
  }
  if (nspawn < 0 || nspawn > 64 || pos + 2 * nspawn > nw) {
    throw new MapFormatError(`${init.name}: bad spawn count ${nspawn}`);
  }

  const spawns: SpawnPoint[] = [];
  for (let k = 0; k < nspawn; k++) spawns.push({ col: words[pos + 2 * k]!, row: words[pos + 2 * k + 1]! });
  pos += 2 * nspawn;

  if (pos >= nw) throw new MapFormatError(`${init.name}: missing ground-link count`);
  const nlinks = words[pos]!;
  pos += 1;
  if (nlinks < 0 || pos + 4 * nlinks > nw) {
    throw new MapFormatError(`${init.name}: bad ground-link count ${nlinks}`);
  }
  const groundLinks: Array<readonly [number, number, number, number]> = [];
  for (let k = 0; k < nlinks; k++) {
    groundLinks.push([words[pos + 4 * k]!, words[pos + 4 * k + 1]!, words[pos + 4 * k + 2]!, words[pos + 4 * k + 3]!]);
  }
  pos += 4 * nlinks;

  const gridWords = 2 * width * height;
  if (pos + gridWords > nw) throw new MapFormatError(`${init.name}: truncated tile grid`);
  const groundIds: number[][] = [];
  const objectIds: number[][] = [];
  for (let r = 0; r < height; r++) {
    const base = pos + 2 * r * width;
    const ground: number[] = [];
    const object: number[] = [];
    for (let c = 0; c < width; c++) {
      ground.push(words[base + 2 * c]!);
      object.push(words[base + 2 * c + 1]!);
    }
    groundIds.push(ground);
    objectIds.push(object);
  }
  pos += gridWords;

  // Everything after the grid is byte-aligned: strings break u32 alignment, so the reader
  // restarts at a byte offset rather than continuing with the dword cursor.
  const r = new LEReader(plain.subarray(pos * 4));
  const readStr = (): string => {
    const n = r.u32();
    if (n > r.remaining) throw new MapFormatError(`${init.name}: string underflow (${n}B)`);
    const bytes = r.take(n);
    const nul = bytes.indexOf(0);
    return new TextDecoder('utf-8', { fatal: false }).decode(nul < 0 ? bytes : bytes.subarray(0, nul));
  };

  let itemWeights: Array<readonly [string, number]> = [];
  let dropScale = 0;
  const spots: ItemSpot[] = [];
  const polys: MapPolygon[] = [];
  const regions: MapRegion[] = [];
  let script = '';
  try {
    const nItems = r.u32();
    if (nItems > 4096) throw new MapFormatError(`${init.name}: bad item-weight count ${nItems}`);
    const weights: Array<readonly [string, number]> = [];
    for (let i = 0; i < nItems; i++) weights.push([readStr(), r.u32()]);
    itemWeights = weights;
    dropScale = r.u32();

    const nSpots = r.u32();
    if (nSpots > 4096) throw new MapFormatError(`${init.name}: bad item-spot count ${nSpots}`);
    for (let i = 0; i < nSpots; i++) {
      const itemName = readStr();
      const b = r.take(3);
      spots.push({ itemName, col: b[0]!, row: b[1]!, chance: b[2]! });
    }

    const nPolys = r.u32();
    if (nPolys > 4096) throw new MapFormatError(`${init.name}: bad polygon count ${nPolys}`);
    for (let i = 0; i < nPolys; i++) {
      const npts = r.u32();
      if (npts > 65536 || 8 * npts > r.remaining) throw new MapFormatError(`${init.name}: bad polygon point count ${npts}`);
      const pts: Array<readonly [number, number]> = [];
      for (let k = 0; k < npts; k++) pts.push([r.i32(), r.i32()]);
      polys.push({ points: pts });
    }

    const nRegions = r.u32();
    if (nRegions > 4096) throw new MapFormatError(`${init.name}: bad region count ${nRegions}`);
    for (let i = 0; i < nRegions; i++) {
      const name = readStr();
      const b = r.take(14);
      const dv = new DataView(b.buffer, b.byteOffset, 14);
      regions.push({
        name,
        col: b[0]!,
        row: b[1]!,
        f0: dv.getInt32(2, true),
        f1: dv.getInt32(6, true),
        f2: dv.getInt32(10, true),
      });
    }

    script = readStr();
  } catch (err) {
    if (err instanceof RangeError || err instanceof MapFormatError) {
      throw new MapFormatError(`${init.name}: post-grid underflow: ${(err as Error).message}`);
    }
    throw err;
  }
  if (r.remaining !== 0) throw new MapFormatError(`${init.name}: ${r.remaining} unparsed trailing bytes after map script`);

  const resolve = (tid: number): ObjectTemplate => {
    if (tid < 0 || tid >= init.templates.length) {
      throw new MapFormatError(`${init.name}: tileId ${tid} outside ObjectTable (${init.templates.length})`);
    }
    return init.templates[tid]!;
  };

  const staticCells = new Set<string>();
  const objectStaticCells = new Set<string>();
  const noWalkCells = new Set<string>();
  const conveyorCells = new Map<string, readonly [number, number]>();

  const expand = function* (rr: number, cc: number, info: TileInfo): Generator<Cell> {
    // Bottom-left origin: rows grow upward from rr - height + 1, columns rightward from cc.
    for (let r2 = rr - info.height + 1; r2 <= rr; r2++) {
      for (let c2 = cc; c2 < cc + info.width; c2++) {
        if (r2 >= 0 && r2 < height && c2 >= 0 && c2 < width) yield [r2, c2];
      }
    }
  };

  for (let rr = 0; rr < height; rr++) {
    for (let cc = 0; cc < width; cc++) {
      const gid = groundIds[rr]![cc]!;
      if (gid === -1) continue;
      const info = resolve(gid).tileInfo;
      if (info === null) continue; // decorative template with no TileInfo entry
      if (hardBlock(info)) for (const [r2, c2] of expand(rr, cc, info)) staticCells.add(cellKey(r2, c2));
      if (info.noWalk) for (const [r2, c2] of expand(rr, cc, info)) noWalkCells.add(cellKey(r2, c2));
      const conv = conveyor(info);
      if (conv !== null) for (const [r2, c2] of expand(rr, cc, info)) conveyorCells.set(cellKey(r2, c2), conv);
    }
  }

  const boxes = new Map<string, MapBox>();
  const movableBoxes = new Map<string, MapBox>();
  const passableCells = new Map<string, number>();
  const passableTiles = new Map<string, TileInfo>();
  const burnableCells = new Set<string>();
  let nextObjKey = 0;

  for (let rr = 0; rr < height; rr++) {
    for (let cc = 0; cc < width; cc++) {
      const oid = objectIds[rr]![cc]!;
      if (oid === -1) continue;
      const tpl = resolve(oid);
      const info = tpl.tileInfo;
      if (info === null) {
        throw new MapFormatError(`${init.name}: object ${tpl.name} (id=${oid}) missing from TileInfoList`);
      }
      if (info.kind === TileKind.Static) {
        for (const [r2, c2] of expand(rr, cc, info)) {
          staticCells.add(cellKey(r2, c2));
          objectStaticCells.add(cellKey(r2, c2));
          if (info.noWalk) noWalkCells.add(cellKey(r2, c2));
        }
      } else if (info.kind === TileKind.Box) {
        const key = info.movable ? nextObjKey++ : -1;
        const box: MapBox = {
          row: rr,
          col: cc,
          tileId: oid,
          name: tpl.name,
          movable: info.movable,
          objKey: key,
          hp: boxHp(info),
        };
        boxes.set(cellKey(rr, cc), box);
        if (info.movable) movableBoxes.set(cellKey(rr, cc), box);
      } else if (info.kind === TileKind.Passable) {
        passableCells.set(cellKey(rr, cc), oid);
        passableTiles.set(cellKey(rr, cc), info);
        if (burnable(info)) burnableCells.add(cellKey(rr, cc));
        if (info.noWalk) noWalkCells.add(cellKey(rr, cc));
      }
    }
  }

  return {
    mapId: init.mapId,
    name: init.name,
    version,
    playerHint,
    mapMode,
    width,
    height,
    timeBaseMs: timeBase,
    headerTail,
    spawns,
    groundLinks,
    groundIds,
    objectIds,
    staticCells,
    objectStaticCells,
    noWalkCells,
    boxes,
    movableBoxes,
    passableCells,
    passableTiles,
    burnableCells,
    conveyorCells,
    polygons: polys,
    regions,
    itemWeights,
    dropScale,
    itemSpots: spots,
    script,
  };
}

function readI32Words(plain: Uint8Array): Int32Array {
  const n = Math.floor(plain.length / 4);
  const out = new Int32Array(n);
  const dv = new DataView(plain.buffer, plain.byteOffset, n * 4);
  for (let i = 0; i < n; i++) out[i] = dv.getInt32(i * 4, true);
  return out;
}

// Re-exported so callers of the map layer do not have to know about cdata.ts.
export { cdataCrypt, cdataEncrypt } from './cdata.ts';

/**
 * `ObjectTable/ObjectTable`: `u32 count` then per entry a length-prefixed name and an `i32`
 * template resource id.
 *
 * Bytes after the last entry are template action bodies ("0 Default", "Bomb/Bomb00", ...)
 * addressed by `resource_id` as a *file offset*; they are not a directory and are left alone.
 */
export function decodeObjectTable(payload: Uint8Array): Array<{ name: string; resourceId: number }> {
  const r = new LEReader(payload);
  const count = r.u32();
  if (count > 0x10000) throw new MapFormatError(`implausible ObjectTable count ${count}`);
  const out: Array<{ name: string; resourceId: number }> = [];
  const dec = new TextDecoder('utf-8', { fatal: false });
  for (let i = 0; i < count; i++) {
    const raw = r.rawStr();
    const nul = raw.indexOf(0);
    out.push({ name: dec.decode(nul < 0 ? raw : raw.subarray(0, nul)), resourceId: r.i32() });
  }
  return out;
}

/**
 * `TileInfo/TileInfoList`: `u32 xmlLen` then that many bytes of UTF-8 XML.
 *
 * Each `<Tile>` carries a 52-byte `Data` blob of 13 little-endian i32s:
 *   `d0` kind, `d1`/`d2` width/height (ground and static only), `d3`..`d6` behaviour flags,
 *   `d7`..`d12` free.
 * Width/height apply **only** to `kind < 2`: boxes and passable tiles are always 1x1 even if
 * their Data says otherwise, because sub_4E1EFE / sub_4E1F1A branch on the kind first.
 */
export function decodeTileInfoList(payload: Uint8Array): Map<string, TileInfo> {
  const r = new LEReader(payload);
  const n = r.u32();
  if (n === 0 || n > r.remaining) throw new MapFormatError(`invalid TileInfoList XML length ${n}`);
  const xml = new TextDecoder('utf-8', { fatal: false }).decode(r.take(n));
  const out = new Map<string, TileInfo>();
  const tileRe = /<Tile\b([^>]*)>/g;
  for (let m = tileRe.exec(xml); m !== null; m = tileRe.exec(xml)) {
    const attrs = m[1]!;
    const name = /Name="([^"]*)"/.exec(attrs)?.[1] ?? '';
    const hexData = /Data="([^"]*)"/.exec(attrs)?.[1];
    if (hexData === undefined) throw new MapFormatError(`tile ${name} has no Data attribute`);
    const raw = hexToBytes(hexData, name);
    if (raw.length !== 52) throw new MapFormatError(`tile ${name} Data is ${raw.length}B (expected 52B)`);
    const d: number[] = [];
    for (let i = 0; i < 13; i++) {
      d.push(
        raw[i * 4]! | (raw[i * 4 + 1]! << 8) | (raw[i * 4 + 2]! << 16) | (raw[i * 4 + 3]! << 24),
      );
    }
    const kind = d[0]!;
    if (kind !== TileKind.Ground && kind !== TileKind.Static && kind !== TileKind.Box && kind !== TileKind.Passable) {
      throw new MapFormatError(`tile ${name} unknown kind ${kind}`);
    }
    let width = 1;
    let height = 1;
    if (kind < 2) {
      width = d[1]!;
      height = d[2]!;
      if (width <= 0 || height <= 0) {
        width = 1;
        height = 1;
      }
    }
    const movable = kind === TileKind.Box && d[2] !== 0;
    const noWalk = kind === TileKind.Static ? d[3] !== 0 : kind === TileKind.Passable ? d[6]! !== 0 : false;
    out.set(name.toLowerCase(), { name, kind, width, height, movable, noWalk, data: d });
  }
  return out;
}

function hexToBytes(hex: string, name: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) {
    throw new MapFormatError(`bad hex Data for tile ${name}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Build the full template list: one per ObjectTable row, joined to TileInfo by name. */
export function buildTemplates(objectTable: Uint8Array, tileInfoList: Uint8Array): ObjectTemplate[] {
  const objects = decodeObjectTable(objectTable);
  const infos = decodeTileInfoList(tileInfoList);
  return objects.map((o, i) => ({
    tileId: i,
    name: o.name,
    resourceId: o.resourceId,
    tileInfo: infos.get(o.name.toLowerCase()) ?? null,
  }));
}
