/**
 * Drop planning against the Python oracle.
 *
 * These assertions are the strictest in the suite: the LCG *final state* is compared, not
 * just the produced items. A single extra or missing `next15()` call changes every later
 * assignment, so the state check catches an off-by-one advance that a per-item comparison
 * could still mask on a map where the drifted entries happen to be fallback draws.
 */
import { describe, expect, test } from 'bun:test';
import { Archive } from '../src/game/archive.ts';
import { buildTemplates, parseI16 } from '../src/game/map.ts';
import {
  BomberCatalog,
  DEFAULT_BOMBER_ATTR,
  DROP_TABLE_SIZE,
  ItemCatalog,
  LCG_ADD,
  LCG_MUL,
  MAX_PREASSIGNED_INST,
  MsvcLcg,
  NO_DROP,
  SCANNER_TYPE_ID,
  buildDropTable,
  normalizeItemName,
  planMapDrops,
} from '../src/game/items.ts';

const ROOT = new URL('../../', import.meta.url).pathname;

interface DropVectors {
  pickup_chance: number;
  n_items: number;
  items: Array<[number, string, string, number, number[]]>;
  drop_table_filled: number;
  drop_table_head: number[];
  drop_table_runs: Array<[number, number, number]>;
  plans: Record<
    string,
    {
      next_inst: number;
      lcg_state: number;
      boxes: Array<[number, number, number, number]>;
      ground: Array<[number, number, number, number]>;
    }
  >;
}

const gold = (await Bun.file(`${ROOT}ts/test/drop-vectors.json`).json()) as DropVectors;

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
const catalog = ItemCatalog.fromCdata(archive.readCdata('Attr/ItemAttr'));

const map = (name: string) => parseI16(archive.readCdata(`Map/${name}`), { name, mapId: 0, templates });

describe('item catalogue', () => {
  test('every row decodes with its index as type id', () => {
    expect(catalog.size).toBe(gold.n_items);
    for (const [typeId, name, iconName, weight, fields] of gold.items) {
      const it = catalog.get(typeId)!;
      expect(it.name).toBe(name);
      expect(it.iconName).toBe(iconName);
      expect(it.weight).toBe(weight);
      expect([...it.fields]).toEqual(fields);
    }
  });

  test('the header pickup chance and ship table come through signed', () => {
    expect(catalog.pickupChance).toBe(gold.pickup_chance);
    // 12 ships in this build; a wrong field offset here shifts every item row after it.
    expect(catalog.ships.size).toBe(12);
  });

  test('name lookup strips the Item/Item prefix before the shorter one', () => {
    // Stripping `Item/` first would leave `itembomb` and the second lookup form would never
    // match, so the order is load-bearing rather than cosmetic.
    expect(normalizeItemName('Item/ItemBomb')).toBe('bomb');
    expect(normalizeItemName('Item/Bomb')).toBe('bomb');
    expect(normalizeItemName('Bomb')).toBe('bomb');
  });

  test('lookup is case insensitive and matches the icon name form', () => {
    const byFull = catalog.lookup('Item/ItemBomb');
    const byShort = catalog.lookup('Item/Bomb');
    expect(byFull).not.toBeNull();
    expect(byFull).toBe(byShort);
  });

  test('an unknown name returns null rather than throwing', () => {
    expect(catalog.lookup('Item/NoSuchItem')).toBeNull();
  });

  test('use-action dispatch maps 119 to the remote-bomb category 28', () => {
    // The category ids are RE-verified constants; 119/28 is the one the remote-bomb path uses.
    const ids = catalog.useActionTypeIds(28);
    expect(ids.has(119)).toBe(true);
  });

  test('an absent use-action falls back to the caller-supplied ids', () => {
    expect([...catalog.useActionTypeIds(9999, [1, 2])]).toEqual([1, 2]);
  });
});

describe('drop table', () => {
  const md = map('Village00');
  const { table, filled } = buildDropTable(md, catalog);

  test('the filled prefix matches the oracle', () => {
    expect(filled).toBe(gold.drop_table_filled);
  });

  test('the first entries match byte for byte', () => {
    expect([...table.subarray(0, gold.drop_table_head.length)]).toEqual(gold.drop_table_head);
  });

  test('every run boundary matches, which pins the cumulative arithmetic', () => {
    for (const [typeId, from, to] of gold.drop_table_runs) {
      expect(table[from]).toBe(typeId);
      expect(table[to]).toBe(typeId);
      if (from > 0) expect(table[from - 1]).not.toBe(typeId);
      if (to + 1 < filled) expect(table[to + 1]).not.toBe(typeId);
    }
  });

  test('the tail is 0xFF padding', () => {
    expect(table[DROP_TABLE_SIZE]).toBe(NO_DROP);
    expect(table[filled]).toBe(NO_DROP);
  });
});

describe('drop plan', () => {
  for (const [label, expected] of Object.entries(gold.plans)) {
    const [name, seedHex] = label.split(':') as [string, string];
    const seed = Number(seedHex);

    test(`${label}: box assignments match`, () => {
      const plan = planMapDrops(map(name), catalog, seed);
      const got = [...plan.boxItems]
        .map(([k, v]) => {
          const [r, c] = k.split(',').map(Number);
          return [r!, c!, v.instId, v.typeId] as [number, number, number, number];
        })
        .sort((a, b) => a[0] - b[0] || a[1] - b[1]);
      expect(got).toEqual(expected.boxes);
    });

    test(`${label}: ground spots match`, () => {
      const plan = planMapDrops(map(name), catalog, seed);
      const got = [...plan.groundItems]
        .map(([k, v]) => {
          const [r, c] = k.split(',').map(Number);
          return [r!, c!, v.instId, v.typeId] as [number, number, number, number];
        })
        .sort((a, b) => a[0] - b[0] || a[1] - b[1]);
      expect(got).toEqual(expected.ground);
    });

    test(`${label}: instance counter and final LCG state match`, () => {
      const plan = planMapDrops(map(name), catalog, seed);
      // The state comparison is the real guard: it catches an extra or missing draw even
      // when the visible assignments happen to coincide.
      expect(plan.lcgState).toBe(expected.lcg_state);
      expect(plan.nextInstId).toBe(expected.next_inst);
    });
  }

  test('the scanner flag is inert in this build, and that is asserted rather than assumed', () => {
    // Item/ItemScanner has weight 0, so it never enters the drop table and no draw can
    // produce it. I originally wrote the opposite assertion ("the flag must change some
    // plan"), it failed, and the reason is data rather than code -- so the honest test pins
    // the observed behaviour instead of the hoped-for one.
    const scanner = catalog.get(SCANNER_TYPE_ID)!;
    expect(scanner.name).toBe('Item/ItemScanner');
    expect(scanner.weight).toBe(0);

    const md = map('Village00');
    const { table, filled } = buildDropTable(md, catalog);
    expect([...table.subarray(0, filled)].includes(SCANNER_TYPE_ID)).toBe(false);

    for (let seed = 1; seed <= 50; seed++) {
      const a = planMapDrops(md, catalog, seed, false);
      const b = planMapDrops(md, catalog, seed, true);
      expect(b.lcgState).toBe(a.lcgState);
      expect(b.nextInstId).toBe(a.nextInstId);
    }
  });

  test('the instance cap is honoured', () => {
    const md = map('Village00');
    for (let seed = 1; seed <= 50; seed++) {
      expect(planMapDrops(md, catalog, seed).nextInstId).toBeLessThanOrEqual(MAX_PREASSIGNED_INST);
    }
  });

  test('the plan is deterministic for a given seed', () => {
    const md = map('Village00');
    const a = planMapDrops(md, catalog, 42);
    const b = planMapDrops(md, catalog, 42);
    expect([...a.boxItems.entries()]).toEqual([...b.boxItems.entries()]);
  });
});

describe('MSVC LCG', () => {
  test('advances with the documented multiplier and addend', () => {
    const rng = new MsvcLcg(1);
    // Recompute by hand to pin the constants rather than trusting the implementation.
    const state = (Math.imul(LCG_MUL, 1) + LCG_ADD) >>> 0;
    expect(rng.next15()).toBe((state >>> 16) & 0x7fff);
  });

  test('output stays within 15 bits', () => {
    const rng = new MsvcLcg(0xffffffff);
    for (let i = 0; i < 1000; i++) {
      const v = rng.next15();
      expect(v).toBeGreaterThanOrEqual(0);
      expect(v).toBeLessThanOrEqual(0x7fff);
    }
  });

  test('state wraps at 32 bits instead of growing', () => {
    const rng = new MsvcLcg(0xffffffff);
    for (let i = 0; i < 100; i++) rng.next15();
    expect(rng.state).toBeLessThan(2 ** 32);
    expect(Number.isInteger(rng.state)).toBe(true);
  });
});

describe('character attributes', () => {
  const bombers = BomberCatalog.fromCdata(archive.readCdata('Attr/BomberAttr'));

  test('rows decode in disk order, and charId indexes that order directly', () => {
    expect(bombers.size).toBeGreaterThan(0);
    // Row 6 is Character/C02 in the shipped data: the disk order is not C00..C10 sequential,
    // and the wire charId indexes rows as stored. Sorting by name would mis-assign every slot.
    expect(bombers.get(6).name).toBe('Character/C02');
    expect(bombers.get(6).initBombs).toBe(1);
    expect(bombers.get(6).initPower).toBe(2);
  });

  test('row 0 is C00 with the default starting loadout', () => {
    const row = bombers.get(0);
    expect(row.name).toBe('Character/C00');
    expect(row.initBombs).toBe(1);
    expect(row.initPower).toBe(1);
  });

  test('max bombs is clamped to [1, 10]', () => {
    for (const row of bombers.rows) {
      expect(row.maxBombs).toBeGreaterThanOrEqual(1);
      expect(row.maxBombs).toBeLessThanOrEqual(10);
      expect(row.maxPower).toBeGreaterThanOrEqual(1);
    }
  });

  test('out-of-range and negative char ids fall back to row 0', () => {
    expect(bombers.get(999).index).toBe(0);
    expect(bombers.get(-1).index).toBe(0);
    expect(bombers.isValidCharId(999)).toBe(false);
    expect(bombers.isValidCharId(0)).toBe(true);
  });

  test('the hard-coded fallback matches the real C00 row', () => {
    const row = bombers.get(0);
    expect(row.initBombs).toBe(DEFAULT_BOMBER_ATTR.initBombs);
    expect(row.initPower).toBe(DEFAULT_BOMBER_ATTR.initPower);
    expect(row.maxBombs).toBe(DEFAULT_BOMBER_ATTR.maxBombs);
    expect(row.extra).toEqual(DEFAULT_BOMBER_ATTR.extra);
  });
});
