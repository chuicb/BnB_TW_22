/**
 * Game assets loaded once from `Fx.idd`.
 *
 * The item table, the character rows and every map come out of one archive, and all three are
 * expensive enough that re-reading them per round would dominate a match start. They are also
 * immutable, so a single eagerly-decoded snapshot is safe to share across rooms.
 *
 * Loading is eager for the tables and *lazy* for maps: there are 319 maps and a room needs
 * exactly one, so decoding all of them to serve the first match would cost about a second of
 * start-up for nothing.
 */
import { Archive } from '../game/archive.ts';
import { BomberCatalog, ItemCatalog } from '../game/items.ts';
import { buildTemplates, parseI16, type MapData } from '../game/map.ts';
import { parseMapGroups, type MapGroup } from '../game/mapgroup.ts';
import { readFileSync as nodeReadFileSync } from 'node:fs';

export interface GameAssetsInit {
  archive: Archive;
}

export class GameAssets {
  readonly items: ItemCatalog;
  readonly bombers: BomberCatalog;
  /** `Attr/MapGroup`: the table C->S 93's (groupIdx, subIdx) pair indexes into. */
  readonly mapGroups: readonly MapGroup[];
  /** `Map/<name>` entry names in archive order; index == map id. */
  private readonly mapNames: Array<{ path: string; name: string }>;
  private readonly templates;
  private readonly cache = new Map<string, MapData>();

  private constructor(private readonly archive: Archive) {
    this.items = ItemCatalog.fromCdata(archive.readCdata('Attr/ItemAttr'));
    this.bombers = BomberCatalog.fromCdata(archive.readCdata('Attr/BomberAttr'));
    this.mapGroups = parseMapGroups(archive.readCdata('Attr/MapGroup'));
    this.templates = buildTemplates(
      archive.readCdata('ObjectTable/ObjectTable'),
      archive.readCdata('TileInfo/TileInfoList'),
    );
    this.mapNames = archive.mapEntryNames();
  }

  /**
   * Open an archive from a directory containing `Fx.idd` and `Fx.idx`.
   *
   * Synchronous by design: the caller is a server bootstrap, and a partially constructed
   * asset set would be worse than a slow start.
   */
  static open(root: string): GameAssets {
    const idx = readFileSync(`${root}/Fx.idx`);
    const idd = readFileSync(`${root}/Fx.idd`);
    return new GameAssets(Archive.fromBytes('Fx', idx, idd));
  }

  static fromArchive(archive: Archive): GameAssets {
    return new GameAssets(archive);
  }

  get mapCount(): number {
    return this.mapNames.length;
  }

  /** Templates, exposed so callers can decode a map they loaded themselves. */
  get objectTemplates() {
    return this.templates;
  }

  /** Every map name, in archive order (index == map id). */
  names(): readonly string[] {
    return this.mapNames.map((m) => m.name);
  }

  /** Load by client-facing name (`Village00`, with or without `.i16`). */
  mapByName(name: string): MapData | null {
    const wanted = name.toLowerCase().replace(/\.i16$/, '');
    const idx = this.mapNames.findIndex((m) => m.name.toLowerCase().replace(/\.i16$/, '') === wanted);
    if (idx < 0) return null;
    return this.load(idx);
  }

  /** Load by map id, which is the index into the archive's `Map/` entries. */
  mapById(mapId: number): MapData | null {
    if (mapId < 0 || mapId >= this.mapNames.length) return null;
    return this.load(mapId);
  }

  private load(mapId: number): MapData | null {
    const meta = this.mapNames[mapId];
    if (meta === undefined) return null;
    const cached = this.cache.get(meta.name);
    if (cached !== undefined) return cached;
    try {
      const md = parseI16(this.archive.readCdata(meta.path), {
        name: meta.name.replace(/\.i16$/, ''),
        mapId,
        templates: this.templates,
      });
      this.cache.set(meta.name, md);
      return md;
    } catch {
      // A map that fails to decode must not take the server down: the room simply refuses to
      // start, which the caller reports.
      return null;
    }
  }
}

/** Synchronous read. `Bun.file().arrayBuffer()` is async, and bootstrap must not be. */
function readFileSync(path: string): Uint8Array {
  const bytes = nodeReadFileSync(path);
  if (bytes.length === 0) throw new Error(`asset file missing or empty: ${path}`);
  return new Uint8Array(bytes);
}
