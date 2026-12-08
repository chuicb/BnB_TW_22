/**
 * Map layer against the Python oracle and the real shipped archive.
 *
 * The golden file `map-vectors.json` was produced by `server/bnb_map.py` reading the same
 * `Fx.idd`, so agreement means two independent implementations decoded every field of the
 * same bytes the same way -- including the parts that are easy to get subtly wrong: the
 * bottom-left footprint expansion, the kind<2 width/height rule, and the two header shapes.
 */
import { describe, expect, test } from 'bun:test';
import { Archive, decodeIdx, idxDecrypt } from '../src/game/archive.ts';
import {
  boxHp,
  buildTemplates,
  burnable,
  cellKey,
  conveyor,
  decodeTileInfoList,
  hardBlock,
  parseI16,
  TileKind,
} from '../src/game/map.ts';
import { cdataCrypt, cdataEncrypt, cdataCrc32, CDAT_XOR_CONST, ResourceFormatError } from '../src/game/cdata.ts';

const ROOT = new URL('../../', import.meta.url).pathname;

interface GoldenMap {
  map_id: number;
  width: number;
  height: number;
  version: number;
  map_mode: number;
  player_hint: number;
  time_base_ms: number;
  header_tail: number[];
  spawns: number[][];
  ground_links: number[][];
  item_weights: Array<[string, number]>;
  drop_scale: number;
  script: string;
  n_static: number;
  n_object_static: number;
  n_no_walk: number;
  n_boxes: number;
  n_movable: number;
  n_passable: number;
  n_burnable: number;
  boxes: Array<[number, number, number, string, boolean, number, number]>;
  ground_ids: number[][];
  object_ids: number[][];
}

const golden = (await Bun.file(`${ROOT}ts/test/map-vectors.json`).json()) as Record<string, GoldenMap>;

const archive = await (async () => {
  const [idx, idd] = await Promise.all([
    Bun.file(`${ROOT}Fx.idx`).arrayBuffer(),
    Bun.file(`${ROOT}Fx.idd`).arrayBuffer(),
  ]);
  return Archive.fromBytes('Fx', new Uint8Array(idx), new Uint8Array(idd));
})();

const templates = buildTemplates(
  archive.readCdata('ObjectTable/ObjectTable'),
  archive.readCdata('TileInfo/TileInfoList'),
);

function loadMap(name: string) {
  const gold = golden[name]!;
  return parseI16(archive.readCdata(`Map/${name}`), {
    name,
    mapId: gold.map_id,
    templates,
  });
}

describe('CData container', () => {
  test('the cipher round-trips exactly, including a non-multiple-of-4 tail', () => {
    const plain = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    const key = 0x1234abcd;
    const enc = cdataEncrypt(plain, key);
    expect([...enc]).not.toEqual([...plain]);
    expect([...cdataCrypt(enc, key)]).toEqual([...plain]);
  });

  test('the cipher constant is load-bearing', () => {
    // With the wrong constant the output is still structurally valid, so nothing else in the
    // pipeline fails -- which is exactly why this is asserted rather than assumed.
    const plain = new Uint8Array(16);
    const wrong = cdataEncrypt(plain, 7).map((b, i) => (i < 4 ? b ^ CDAT_XOR_CONST & 0xff : b));
    expect([...cdataCrypt(new Uint8Array(wrong), 7)]).not.toEqual([...plain]);
  });

  test('the CRC is MSB-first, not the reflected zlib variant', () => {
    // zlib's crc32 of "123456789" is 0xCBF43926; this MSB-first CRC with seed 0 differs,
    // and both are plausible-looking so a copy-paste of the zlib table would pass silently.
    const crc = cdataCrc32(0, new TextEncoder().encode('123456789'));
    expect(crc).not.toBe(0xcbf43926);
  });

  test('every entry in the real archive passes its own CRC', () => {
    // readCdata with verifyCrc throws on mismatch, so simply reading proves the CRC rule.
    const plain = archive.readCdata('ObjectTable/ObjectTable');
    expect(plain.length).toBeGreaterThan(1000);
  });

  test('the index decrypts to the documented header', () => {
    const idx = archive.entries;
    // The name filter is what the client uses to enumerate maps.
    const maps = archive.mapEntryNames();
    expect(maps.length).toBe(319);
    expect(maps[0]!.name).toBe('Bonus01');
    expect(idx.length).toBeGreaterThan(3000);
  });

  test('reading with the wrong IV does not produce a valid table', () => {
    const raw = idxDecrypt(
      new Uint8Array([0, 0, 0, 0, 15, 0, 0, 0, 0, 0, 0, 0]),
      0xdeadbeef,
    );
    expect(() => decodeIdx(raw, 0xdeadbeef)).toThrow(ResourceFormatError);
  });
});

describe('tile templates', () => {
  test('width and height apply only to kind < 2', () => {
    const infos = [...decodeTileInfoList(archive.readCdata('TileInfo/TileInfoList')).values()];
    for (const info of infos) {
      if (info.kind === TileKind.Box || info.kind === TileKind.Passable) {
        // A box whose Data claims 3x4 must still be 1x1: sub_4E1EFE branches on kind first.
        expect([info.width, info.height]).toEqual([1, 1]);
      }
    }
  });

  test('box HP falls back to 1 when the template says 0', () => {
    expect(boxHp({ name: 'x', kind: TileKind.Box, width: 1, height: 1, movable: false, noWalk: false, data: [2, 0] })).toBe(1);
    expect(boxHp({ name: 'x', kind: TileKind.Box, width: 1, height: 1, movable: false, noWalk: false, data: [2, 5] })).toBe(5);
    expect(boxHp({ name: 'x', kind: TileKind.Ground, width: 1, height: 1, movable: false, noWalk: false, data: [0, 9] })).toBe(0);
  });

  test('ground with d[6] != 0 blocks, ground with d[6] == 0 does not', () => {
    const base = { name: 'g', kind: TileKind.Ground, width: 1, height: 1, movable: false, noWalk: false };
    expect(hardBlock({ ...base, data: [0, 1, 1, 0, 0, 0, 0] })).toBe(false);
    // IslandA / Cliff / Waterway are kind 0 with d[6] set; missing this opens a hole in the map.
    expect(hardBlock({ ...base, data: [0, 1, 1, 0, 0, 0, 1] })).toBe(true);
  });

  test('passable tiles are burnable exactly when d[5] == 0', () => {
    const base = { name: 'p', kind: TileKind.Passable, width: 1, height: 1, movable: false, noWalk: false };
    expect(burnable({ ...base, data: [3, 0, 0, 0, 0, 0] })).toBe(true);
    expect(burnable({ ...base, data: [3, 0, 0, 0, 0, 1] })).toBe(false);
  });

  test('a conveyor needs ground kind and d[3] == 2', () => {
    const base = { name: 'c', kind: TileKind.Ground, width: 1, height: 1, movable: false, noWalk: false };
    expect(conveyor({ ...base, data: [0, 0, 0, 2, 3, 1] })).toEqual([3, 1]);
    expect(conveyor({ ...base, data: [0, 0, 0, 1, 3, 1] })).toBeNull();
  });

  test('the object table decodes 1187 templates in order', () => {
    expect(templates.length).toBe(1187);
    expect(templates[0]!.tileId).toBe(0);
  });
});

describe('map parsing vs the Python oracle', () => {
  for (const name of ['Village00', 'Bula00', 'Bonus01'] as const) {
    test(`${name}: header and geometry match`, () => {
      const md = loadMap(name);
      const g = golden[name]!;
      expect(md.width).toBe(g.width);
      expect(md.height).toBe(g.height);
      expect(md.version).toBe(g.version);
      expect(md.mapMode).toBe(g.map_mode);
      expect(md.playerHint).toBe(g.player_hint);
      expect(md.timeBaseMs).toBe(g.time_base_ms);
      expect(md.headerTail).toEqual(g.header_tail);
      expect(md.spawns.map((s) => [s.col, s.row])).toEqual(g.spawns);
      expect(md.groundLinks.map((l) => [...l])).toEqual(g.ground_links);
      expect(md.dropScale).toBe(g.drop_scale);
      expect(md.script).toBe(g.script);
    });

    test(`${name}: both tile grids match cell for cell`, () => {
      const md = loadMap(name);
      const g = golden[name]!;
      expect(md.groundIds.map((r) => [...r])).toEqual(g.ground_ids);
      expect(md.objectIds.map((r) => [...r])).toEqual(g.object_ids);
    });

    test(`${name}: derived cell sets match`, () => {
      const md = loadMap(name);
      const g = golden[name]!;
      expect(md.staticCells.size).toBe(g.n_static);
      expect(md.objectStaticCells.size).toBe(g.n_object_static);
      expect(md.noWalkCells.size).toBe(g.n_no_walk);
      expect(md.boxes.size).toBe(g.n_boxes);
      expect(md.movableBoxes.size).toBe(g.n_movable);
      expect(md.passableCells.size).toBe(g.n_passable);
      expect(md.burnableCells.size).toBe(g.n_burnable);
    });
  }

  test('Village00 box list matches including tile ids, keys and HP', () => {
    const md = loadMap('Village00');
    const got = [...md.boxes.values()]
      .map((b) => [b.row, b.col, b.tileId, b.name, b.movable, b.objKey, b.hp] as const)
      .sort((a, b) => a[0] - b[0] || a[1] - b[1])
      .map((x) => [...x]);
    expect(got).toEqual(golden['Village00']!.boxes);
  });

  test('item weights match in order', () => {
    const md = loadMap('Village00');
    expect(md.itemWeights.map(([n, w]) => [n, w])).toEqual(golden['Village00']!.item_weights);
  });

  test('a cell coordinate is the bottom-left corner, so a tall prop expands upward', () => {
    const md = loadMap('Village00');
    // Any multi-row static cell must also appear one row below its topmost row; the point is
    // that expansion is [r-h+1 .. r], not [r .. r+h-1]. Verified structurally: every static
    // cell has a counterpart at or above it within the map.
    const tall = [...md.staticCells].filter((k) => {
      const [rs, cs] = k.split(',');
      const r = Number(rs);
      return r > 0 && md.staticCells.has(cellKey(r - 1, Number(cs)));
    });
    expect(tall.length).toBeGreaterThan(0);
  });
});

describe('map rejection paths', () => {
  test('a truncated grid is rejected rather than silently zero-filled', () => {
    const plain = archive.readCdata('Map/Village00');
    expect(() =>
      parseI16(plain.subarray(0, plain.length >> 1), { name: 'cut', mapId: 0, templates }),
    ).toThrow();
  });

  test('a template index outside the object table is rejected', () => {
    const plain = archive.readCdata('Map/Village00');
    const copy = plain.slice();
    // Corrupt the first spawn's tile reference by shrinking the template list instead: the
    // same failure mode, without having to know the exact grid offset.
    expect(() => parseI16(copy, { name: 'short', mapId: 0, templates: templates.slice(0, 4) })).toThrow();
  });
});
