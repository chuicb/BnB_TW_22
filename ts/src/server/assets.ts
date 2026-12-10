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
import { buildTemplates, parseI16, type MapData, type ObjectTemplate } from '../game/map.ts';
import { parseMapGroups, type MapGroup } from '../game/mapgroup.ts';
import {
  adler32Bnb, smartstreamDecodeInner, ssi1Decode,
} from '../wire/smartstream.ts';
import { existsSync, readFileSync as nodeReadFileSync } from 'node:fs';

export interface GameAssetsInit {
  archive: Archive;
}

/**
 * The three lobby resources the client pulls with C->S 276/278/281.
 *
 * Each entry is the decompressed SmartStream payload and the version dword the client is told
 * about in S->C 16. The version is the Adler-32 of the *decoded payload*, which is why it must
 * be computed rather than held as a constant: a client whose cached copy has a different version
 * is supposed to re-pull, and a hardcoded 0 tells every client it is already current.
 */
/** A minimal well-formed empty SmartStream table: u16 count = 0. */
export const EMPTY_U16_TABLE = new Uint8Array([0, 0]);

export interface LobbyResource {
  /** The decompressed SmartStream payload, sent verbatim inside S->C 193/200/210. */
  readonly payload: Uint8Array;
  /** Adler-32 of the decoded payload; the `+20` version dword carried by S->C 16. */
  readonly version: number;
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

  private constructor(private readonly archive: Archive, log: (msg: string) => void = () => {}) {
    // Each table is loaded independently and degrades to an empty one when absent, matching the
    // reference (`_load_item_catalog` / `_load_bomber_catalog` log a warning and return None;
    // `emu_server.py:1399-1417`). This used to be four unconditional reads in a constructor, so
    // a single missing `Attr/*` entry threw ResourceFormatError out of `GameAssets.open` and the
    // *server failed to start* -- while the reference would have run with drop pre-allocation
    // disabled. A partially populated server is strictly better than none: the lobby, chat and
    // room flow do not depend on any of these tables.
    const optional = <T>(name: string, build: (payload: Uint8Array) => T, fallback: T): T => {
      try {
        return build(archive.readCdata(name));
      } catch (err) {
        log(`[assets] ${name} unavailable (${(err as Error).message}); using an empty table`);
        return fallback;
      }
    };
    this.items = optional('Attr/ItemAttr', (p) => ItemCatalog.fromCdata(p), new ItemCatalog([]));
    this.bombers = optional('Attr/BomberAttr', (p) => BomberCatalog.fromCdata(p), new BomberCatalog([]));
    this.mapGroups = optional('Attr/MapGroup', (p) => parseMapGroups(p), [] as readonly MapGroup[]);
    // `buildTemplates` decodes both blobs, so it is wrapped as a whole: a missing *or*
    // malformed table must yield an empty template list, not an exception from the constructor.
    this.templates = (() => {
      try {
        return buildTemplates(
          archive.readCdata('ObjectTable/ObjectTable'),
          archive.readCdata('TileInfo/TileInfoList'),
        );
      } catch (err) {
        log(`[assets] object templates unavailable (${(err as Error).message}); maps load without them`);
        return [] as ObjectTemplate[];
      }
    })();
    this.mapNames = archive.mapEntryNames();
  }

  /**
   * Open an archive from a directory containing `Fx.idd` and `Fx.idx`.
   *
   * Synchronous by design: the caller is a server bootstrap, and a partially constructed
   * asset set would be worse than a slow start.
   */
  static open(root: string, log?: (msg: string) => void): GameAssets {
    const idx = readFileSync(`${root}/Fx.idx`);
    const idd = readFileSync(`${root}/Fx.idd`);
    const assets = new GameAssets(Archive.fromBytes('Fx', idx, idd), log);
    assets.lobbyResources = loadLobbyResources(root);
    return assets;
  }

  /**
   * The C->S 276/278/281 payloads, or the empty tables when the files are absent.
   *
   * Assigned after construction rather than inside it so `fromArchive` (used by tests that
   * already have an archive in memory) keeps working without a directory to read. Absent files
   * are not an error: this repository ships `stringtable.ini` but not `fxstock.ini` or
   * `packagemap.ini`, and the reference falls back to a minimal well-formed empty table for
   * exactly that case. Sending nothing at all would leave the client waiting on a pull it
   * asked for.
   */
  lobbyResources: { fxstock: LobbyResource; stringtable: LobbyResource; packagemap: LobbyResource } =
    {
      fxstock: { payload: EMPTY_U16_TABLE, version: 0 },
      stringtable: { payload: EMPTY_U16_TABLE, version: 0 },
      packagemap: { payload: EMPTY_U16_TABLE, version: 0 },
    };

  static fromArchive(archive: Archive, log?: (msg: string) => void): GameAssets {
    return new GameAssets(archive, log);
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

/**
 * Decode one resource file, or fall back to the empty table.
 *
 * Three container shapes, matching the reference's `load_local_payload`: `ssi1` (checksummed
 * SmartStream), a bare `0x18` SmartStream, or raw bytes. The version dword is always the
 * Adler-32 of the decoded payload, which is what the client compares against its own cached
 * copy -- so it is computed, never stored.
 */
/**
 * Decode one SmartStream container to its inner payload, or `null` when the file is missing.
 *
 * Exported because S->C 113 part 4 needs the same three-shape decode for `esfn.ssd`, which is a
 * different kind of resource from the three lobby tables but the identical container format
 * (`emu_server.py:1140` calls the same `load_local_payload`). Reimplementing the sniff here
 * would be a second copy of the format, which is exactly the kind of duplication that drifts.
 */
export function loadSsiPayload(root: string, name: string): Uint8Array | null {
  const path = `${root}/${name}`;
  if (!existsSync(path)) return null;
  const blob = new Uint8Array(readFileSync(path));
  if (blob.length >= 4 && blob[0] === 0x73 && blob[1] === 0x73 && blob[2] === 0x69 && blob[3] === 0x31) {
    return ssi1Decode(blob);
  }
  if (blob[0] === 0x18) return smartstreamDecodeInner(blob).payload;
  return blob;
}

function loadOneResource(root: string, name: string): LobbyResource {
  const path = `${root}/${name}`;
  if (!existsSync(path)) return { payload: EMPTY_U16_TABLE, version: 0 };
  const payload = loadSsiPayload(root, name)!;
  // The version dword is the Adler-32 of the *decoded* payload (sub_6984C0 caches it at +20).
  // It is NOT the checksum stored at offset 4 of an ssi1 file: that one covers the encoded
  // stream and differs. Measured on stringtable.ini: decoded-payload Adler-32 = 2120240403,
  // ssi1 header dword = 1147386057, and S->C 16 must carry the former.
  return { payload, version: adler32Bnb(0, payload) >>> 0 };
}

function loadLobbyResources(root: string): {
  fxstock: LobbyResource; stringtable: LobbyResource; packagemap: LobbyResource;
} {
  return {
    fxstock: loadOneResource(root, 'fxstock.ini'),
    stringtable: loadOneResource(root, 'stringtable.ini'),
    packagemap: loadOneResource(root, 'packagemap.ini'),
  };
}
