/**
 * Item and character attribute tables, plus the deterministic drop planner.
 *
 * The drop system does not roll at pickup time. Everything a box or a ground spot can produce
 * is pre-assigned when the map loads (`sub_4E5845`), from a single MSVC LCG seeded by the
 * round seed. Reproducing it exactly matters for more than fidelity: the client is told the
 * pre-assigned instance ids, so a server that rolls differently desynchronises the moment a
 * box breaks.
 *
 * Three rules are easy to get wrong and all three change the outcome silently:
 *   * `buildDropTable` uses **signed** i32 arithmetic and a truncating division by 100.0,
 *     not `Math.floor` -- they disagree for negative weights.
 *   * the table is filled with the *cumulative* weight ranges; the RNG picks an index in
 *     `[0, 0x8000)` and the table maps it to a type id.
 *   * empty cells call `sub_58605B` only. Boxes call `sub_586B82`, which falls back to the
 *     global table when the per-cell chance produced nothing. Empty cells get no fallback.
 */
import { LEReader } from './cdata.ts';
import { MapFormatError } from './map.ts';
import type { MapData } from './map.ts';

/** Game directions indexed the way the client numbers them: 0=L, 1=U, 2=R, 3=D. */
export const GAME_DIRS: ReadonlyArray<readonly [number, number]> = [
  [0, -1],
  [-1, 0],
  [0, 1],
  [1, 0],
];
export const DIR_NAMES = ['Left', 'Up', 'Right', 'Down'] as const;

/**
 * Direction index (bits 0..3 of a movement/throw word) -> name, or `DIR_<n>` when out of range.
 *
 * `DIR_NAMES` was defined and never read for as long as it existed, so a wrong entry changed
 * nothing. This accessor is its reader: the dir/col/row diagnostics in the round code log
 * through it, which both makes the table load-bearing and makes those logs legible.
 */
export function dirName(dir: number): string {
  const i = Math.trunc(dir);
  return DIR_NAMES[i] ?? `DIR_${i}`;
}

export const LCG_MUL = 214013;
export const LCG_ADD = 2531011;
export const DROP_TABLE_SIZE = 0x7fff;
export const NO_DROP = 0xff;
/**
 * Ceiling on pre-assigned instance ids.
 *
 * `sub_585B7F` refuses an instance id at or above 125; the total pool is 250, so a round can
 * pre-assign 0..124 and still have room for ids minted during play. Source: bnb_sim.py:53
 * (`MAX_PREASSIGNED_INST = 125`) with the disassembly note at :22.
 */
export const MAX_PREASSIGNED_INST = 125;
/** `Item/ItemScanner`; suppressed when the round flag `j+7836 != 0`. */
export const SCANNER_TYPE_ID = 87;

/** CItemBoxOwner+8 RNG: `state = 214013*state + 2531011`, output `(state >> 16) & 0x7FFF`. */
export class MsvcLcg {
  state: number;

  constructor(seed: number) {
    this.state = seed >>> 0;
  }

  next15(): number {
    this.state = (Math.imul(LCG_MUL, this.state) + LCG_ADD) >>> 0;
    return (this.state >>> 16) & 0x7fff;
  }
}

export interface ItemAttr {
  readonly typeId: number;
  /** Entry name, e.g. `Item/ItemBomb`. */
  readonly name: string;
  /** Icon name, e.g. `Item/Bomb`. */
  readonly iconName: string;
  /** `fields[0]`: the drop-table weight. */
  readonly weight: number;
  /** All eight i32 fields; `[1]` and `[2]` drive the use-action dispatch. */
  readonly fields: readonly number[];
}

/**
 * sub_58667F name normalisation: lowercase, then strip an `Item/Item` or `Item/` prefix.
 *
 * The order matters: stripping `Item/` first would leave `itembomb`, and the second lookup
 * form would then never match.
 */
export function normalizeItemName(name: string): string {
  const low = name.toLowerCase();
  if (low.startsWith('item/item')) return low.slice(9);
  if (low.startsWith('item/')) return low.slice(5);
  return low;
}

export class ItemCatalog {
  readonly items: readonly ItemAttr[];
  /** Header u32 #0: global pickup/drop chance percent used by sub_586BC9. */
  readonly pickupChance: number;
  /** Ride stat table: ship id -> eight i32 fields. */
  readonly ships: ReadonlyMap<number, readonly number[]>;
  private readonly byId = new Map<number, ItemAttr>();
  private readonly entries: ReadonlyArray<readonly [number, string, string]>;
  private readonly cache = new Map<string, number | null>();
  private readonly byUseAction = new Map<number, Set<number>>();

  constructor(items: readonly ItemAttr[], pickupChance = 60, ships?: ReadonlyMap<number, readonly number[]>) {
    this.items = items;
    this.pickupChance = pickupChance;
    this.ships = ships ?? new Map();
    for (const it of items) this.byId.set(it.typeId, it);
    this.entries = items.map((it) => [it.typeId, it.name.toLowerCase(), normalizeItemName(it.name)] as const);
    for (const it of items) {
      const f1 = it.fields[1] ?? 0;
      const f2 = it.fields[2] ?? 0;
      if (f1 > 0 && f2 > 0) {
        let set = this.byUseAction.get(f2);
        if (set === undefined) {
          set = new Set();
          this.byUseAction.set(f2, set);
        }
        set.add(it.typeId);
      }
    }
  }

  get size(): number {
    return this.items.length;
  }

  get(typeId: number): ItemAttr | undefined {
    return this.byId.get(typeId);
  }

  /**
   * sub_58667F: first case-insensitive full match, then stripped-prefix match, in ascending
   * index order. Matching is *first hit wins*, not best match, so catalogue order decides.
   */
  lookup(name: string): number | null {
    const cached = this.cache.get(name);
    if (cached !== undefined) return cached;
    const low = name.toLowerCase();
    const stripped = normalizeItemName(name);
    let found: number | null = null;
    for (const [tid, full, short] of this.entries) {
      if (full === low || short === stripped) {
        found = tid;
        break;
      }
    }
    this.cache.set(name, found);
    return found;
  }

  /** Type ids whose active item (`fields[1] > 0`) dispatches to `fields[2] === useAction`. */
  useActionTypeIds(useAction: number, fallback: Iterable<number> = []): Set<number> {
    const found = this.byUseAction.get(useAction);
    return found !== undefined ? new Set(found) : new Set(fallback);
  }

  /**
   * `Attr/ItemAttr`: `u32 pickupChance, u32 unused, u32 nShips`, then per ship
   * `i32 id, u32 nameLen, name, 8 x i32`; then item rows until EOF, each
   * `u32 len, name1, u32 len, name2, 8 x i32`. A row's type id is its index.
   */
  static fromCdata(payload: Uint8Array): ItemCatalog {
    const r = new LEReader(payload);
    const f0 = r.u32();
    r.u32();
    const nShips = r.u32();
    if (nShips > 256) throw new MapFormatError(`ItemAttr: implausible ship count ${nShips}`);
    const ships = new Map<number, readonly number[]>();
    const dec = new TextDecoder('ascii', { fatal: false });
    const decNul = (b: Uint8Array): string => {
      const nul = b.indexOf(0);
      return dec.decode(nul < 0 ? b : b.subarray(0, nul));
    };
    for (let i = 0; i < nShips; i++) {
      const shipId = r.i32();
      r.rawStr();
      const fields: number[] = [];
      for (let k = 0; k < 8; k++) fields.push(r.i32());
      ships.set(shipId, fields);
    }
    const items: ItemAttr[] = [];
    while (r.remaining > 0) {
      const typeId = items.length;
      if (typeId >= 256) throw new MapFormatError('ItemAttr: more than 256 item entries');
      const name = decNul(r.rawStr());
      const iconName = decNul(r.rawStr());
      const fields: number[] = [];
      for (let k = 0; k < 8; k++) fields.push(r.i32());
      items.push({ typeId, name, iconName, weight: fields[0]!, fields });
    }
    // The header value is read as a signed 32-bit int in the client.
    const pickupChance = f0 >= 0x80000000 ? f0 - 0x100000000 : f0;
    return new ItemCatalog(items, pickupChance, ships);
  }
}

/**
 * One `Attr/BomberAttr` row (408-byte RAM stride).
 *
 * Disk row order is C00, C01, C03, C05, C04, C06, C02, C07..C10 and the wire `charId` indexes
 * rows *directly*, so `charId == 6` is `Character/C02` (1 bomb, power 2) -- not C06. Do not
 * "fix" this by sorting.
 */
export interface BomberAttr {
  readonly index: number;
  readonly name: string;
  readonly camp: number;
  readonly initSpeed: number;
  readonly maxSpeed: number;
  readonly initBombs: number;
  readonly maxBombs: number;
  readonly initPower: number;
  readonly maxPower: number;
  readonly extra: readonly [number, number, number];
}

export class BomberCatalog {
  readonly rows: readonly BomberAttr[];

  constructor(rows: readonly BomberAttr[]) {
    this.rows = rows;
  }

  get size(): number {
    return this.rows.length;
  }


  isValidCharId(charId: number): boolean {
    return charId >= 0 && charId < this.rows.length;
  }

  /** Out-of-range and hidden ids fall back to C00 rather than failing. */
  get(charId: number): BomberAttr {
    const row = this.rows[charId];
    if (row !== undefined) return row;
    const first = this.rows[0];
    if (first === undefined) throw new MapFormatError('BomberAttr is empty');
    return first;
  }

  static fromCdata(payload: Uint8Array): BomberCatalog {
    const r = new LEReader(payload);
    const dec = new TextDecoder('ascii', { fatal: false });
    const rows: BomberAttr[] = [];
    while (r.remaining > 0) {
      const raw = r.rawStr();
      const nul = raw.indexOf(0);
      const name = dec.decode(nul < 0 ? raw : raw.subarray(0, nul));
      const v: number[] = [];
      for (let k = 0; k < 10; k++) v.push(r.i32());
      rows.push({
        index: rows.length,
        name,
        camp: v[0]!,
        initSpeed: v[1]!,
        maxSpeed: v[2]!,
        initBombs: v[3]!,
        // The loader clamps maxBombs to [1, 10].
        maxBombs: Math.min(10, Math.max(1, v[4]!)),
        initPower: v[5]!,
        maxPower: Math.max(1, v[6]!),
        extra: [v[7]!, v[8]!, v[9]!],
      });
    }
    return new BomberCatalog(rows);
  }
}

/** Fallback C00 when `Attr/BomberAttr` is unavailable. */
export const DEFAULT_BOMBER_ATTR: BomberAttr = {
  index: 0,
  name: 'Character/C00',
  camp: 0,
  initSpeed: 5,
  maxSpeed: 7,
  initBombs: 1,
  maxBombs: 10,
  initPower: 1,
  maxPower: 7,
  extra: [10, 100, 9],
};

export interface PreAssignedItem {
  readonly instId: number;
  readonly typeId: number;
}

export interface DropPlan {
  /**
   * Every box cell's pre-assigned drop, at load time.
   *
   * Mutable on purpose: the planner produces it as a snapshot, but the round consumes entries
   * as boxes break and items are picked up, and that consumption *is* the world state.
   */
  readonly boxItems: Map<string, PreAssignedItem>;
  /** Empty cells that carry a deterministic/rolled ItemSpot. Mutability as above. */
  readonly groundItems: Map<string, PreAssignedItem>;
  readonly nextInstId: number;
  readonly lcgState: number;
  /** Length of the non-0xFF prefix of the 32,768-byte table. */
  readonly dropTableEntries: number;
}

const cellKey = (row: number, col: number): string => `${row},${col}`;

/**
 * sub_585F0F: build the 32,768-byte drop table plus the map's item-weight overrides.
 *
 * Each catalogue item occupies `weight * dropScale / 100` consecutive entries, using signed
 * i32 arithmetic and C truncation. Overrides replace the computed count for their type id.
 */
export function buildDropTable(md: MapData, catalog: ItemCatalog): { table: Uint8Array; filled: number } {
  const table = new Uint8Array(DROP_TABLE_SIZE + 1).fill(NO_DROP);
  const overrides = new Map<number, number>();
  for (const [name, weight] of md.itemWeights) {
    const tid = catalog.lookup(name);
    if (tid === null) continue;
    // sub_5868BD stores the u32 into signed int storage.
    const w = weight >>> 0;
    overrides.set(tid, w >= 0x80000000 ? w - 0x100000000 : w);
  }
  let pos = 0;
  for (const it of catalog.items) {
    const override = overrides.get(it.typeId);
    let count: number;
    if (override !== undefined) {
      count = override;
    } else {
      const prod = Math.imul(it.weight, md.dropScale) | 0;
      // C: (int)((double)(i32 weight * i32 scale) / 100.0) truncates toward zero.
      count = Math.trunc(prod / 100);
    }
    const next = pos + count;
    if (next > DROP_TABLE_SIZE) break;
    if (count > 0 && next > pos) table.fill(it.typeId & 0xff, pos, next);
    pos = Math.max(0, next);
  }
  return { table, filled: pos };
}

/**
 * sub_4E5845: pre-assign `(instId, typeId)` for every box and every initial ground spot.
 *
 * `scannerBlocked` mirrors the round flag `j+7836`: a scanner roll is discarded when it is
 * set, and the instance id is not consumed, so the remaining sequence shifts.
 *
 * Note that in this build the flag is **inert**: `Item/ItemScanner` has weight 0 and therefore
 * occupies no drop-table entry, so no draw can produce type 87. The parameter is kept because
 * it is part of the load path and a repacked `ItemAttr` would make it live again -- but it is
 * not a lever anyone should expect to change a plan today.
 */
export function planMapDrops(
  md: MapData,
  catalog: ItemCatalog,
  seed: number,
  scannerBlocked = false,
): DropPlan {
  const { table, filled } = buildDropTable(md, catalog);
  const rng = new MsvcLcg(seed);

  // An ItemSpot cell may list several candidate items with chances that sum to at most 100.
  const spotsByCell = new Map<string, Array<[number, number]>>();
  for (const sp of md.itemSpots) {
    const tid = catalog.lookup(sp.itemName);
    if (tid === null) continue;
    const key = cellKey(sp.row, sp.col);
    const list = spotsByCell.get(key) ?? [];
    list.push([tid, sp.chance]);
    spotsByCell.set(key, list);
  }

  const boxItems = new Map<string, PreAssignedItem>();
  const groundItems = new Map<string, PreAssignedItem>();
  let nextInst = 0;

  /** sub_585B7F, only reachable from sub_586B82 after sub_58605B returned nothing. */
  const allocFallback = (): PreAssignedItem | null => {
    if (nextInst >= MAX_PREASSIGNED_INST) return null;
    const tid = table[rng.next15()]!;
    if (tid === NO_DROP) return null;
    if (scannerBlocked && tid === SCANNER_TYPE_ID) return null;
    return { instId: nextInst++, typeId: tid };
  };

  /** Returns `[item, fromSpotOnly]`; `fromSpotOnly` false means the cell's chances were empty. */
  const allocCell = (row: number, col: number): [PreAssignedItem | null, boolean] => {
    if (nextInst >= MAX_PREASSIGNED_INST) return [null, false];
    const prob = new Uint8Array(100).fill(NO_DROP);
    let n100 = 0;
    let forced = NO_DROP;
    for (const [tid, chance] of spotsByCell.get(cellKey(row, col)) ?? []) {
      if (chance === 100) {
        n100 = 100;
        forced = tid;
        break;
      }
      if (chance >= 1 && chance <= 99) {
        const take = Math.min(chance, 100 - n100);
        if (take > 0) {
          prob.fill(tid & 0xff, n100, n100 + take);
          n100 += take;
        }
      } else {
        break; // sub_58605B: (chance - 1) > 0x62 aborts the remaining spots
      }
    }
    if (n100 <= 0) return [null, false];
    let chosen = forced;
    if (chosen === NO_DROP) {
      chosen = prob[rng.next15() % 100]!;
      if (chosen === NO_DROP) return [null, false];
    }
    return [{ instId: nextInst++, typeId: chosen }, true];
  };

  for (let row = 0; row < md.height; row++) {
    for (let col = 0; col < md.width; col++) {
      const key = cellKey(row, col);
      const isBox = md.boxes.has(key);
      const isEmpty = (md.objectIds[row]?.[col] ?? -1) === -1;
      if (!isBox && !isEmpty) continue;
      if (!isBox && !spotsByCell.has(key)) continue;
      const [item, fromSpot] = allocCell(row, col);
      let resolved = item;
      if (!fromSpot) {
        // Boxes fall back to the global table; empty cells do NOT (LABEL_58 in sub_4E5845).
        if (isBox) resolved = allocFallback();
      }
      if (resolved !== null) {
        if (isBox) boxItems.set(key, resolved);
        else groundItems.set(key, resolved);
      }
    }
  }

  return {
    boxItems,
    groundItems,
    nextInstId: nextInst,
    lcgState: rng.state,
    dropTableEntries: filled,
  };
}
