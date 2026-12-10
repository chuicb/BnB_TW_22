/**
 * Player loadout against the oracle.
 *
 * All 131 item records are applied to a fresh C00 loadout and compared field by field with
 * the Python result -- stats, held active item, mount state, abilities, flags, Lucci, and the
 * change list itself. Comparing the *change list* matters because a no-op that reports
 * "bombs=2" when the count was already 2 would still leave the final state correct while
 * spawning a spurious effect on the client.
 */
import { describe, expect, test } from 'bun:test';
import {
  EFFECT_STATUS,
  MAX_QMARK_RECORDS,
  MOUNT_ABILITY_BY_SELECTOR,
  NEGATIVE_STATUS,
  PlayerLoadout,
  STATUS_FRAME_MS,
  TYPE_ID_RESCUE_COIN,
  applyPickup,
  consumeActive,
  cureNegative,
  dismountRide,
  expireStatus,
  mountRide,
  releaseItem,
} from '../src/game/loadout.ts';
import type { PickupItem, ShipTable } from '../src/game/loadout.ts';

const ROOT = new URL('../../', import.meta.url).pathname;

interface Vectors {
  bombers: Array<[number, string, number, number, number, number, number, number, number, number[]]>;
  ships: Array<[number, number[]]>;
  pickups: Array<{
    tid: number;
    name: string;
    fields: number[];
    applied: boolean;
    changes: string[];
    greendevil: boolean;
    bombs: number;
    power: number;
    roller: number;
    shoe: boolean;
    punch: boolean;
    active_type: number;
    active_count: number;
    lucci: number;
    mount_type: number;
    mount_ship: number;
    mount_hp: number;
    abilities: string[];
    qmark: number;
    flags: string[];
  }>;
}

const v = (await Bun.file(`${ROOT}ts/test/loadout-vectors.json`).json()) as Vectors;

const ships: ShipTable = {
  get: (id: number) => v.ships.find(([k]) => k === id)?.[1],
};

/** Build a fresh C00 loadout the same way the oracle does. */
function freshC00(): PlayerLoadout {
  const row = v.bombers[0]!;
  return PlayerLoadout.fromBomber({
    index: row[0],
    maxSpeed: row[4],
    maxBombs: row[6],
    initBombs: row[5],
    maxPower: row[8],
    initPower: row[7],
  });
}

describe('bomber rows', () => {
  test('every row carries the expected cap and the loader clamp', () => {
    expect(v.bombers).toHaveLength(11);
    for (const row of v.bombers) {
      expect(row[6]).toBeGreaterThanOrEqual(1);
      expect(row[6]).toBeLessThanOrEqual(10);
    }
  });

  test('fromBomber starts the roller at 1, not at the character speed', () => {
    // The round-start reset (0x50A672) sets the roller to 1; max_speed only caps growth.
    // Starting at max_speed would hand every fast character free speed upgrades.
    const l = PlayerLoadout.fromBomber({
      index: 0,
      maxSpeed: 7,
      maxBombs: 10,
      initBombs: 3,
      maxPower: 7,
      initPower: 4,
    });
    expect(l.roller).toBe(1);
    expect(l.bombs).toBe(3);
    expect(l.power).toBe(4);
    expect(l.maxRoller).toBe(7);
  });

  test('initial stats are clamped into the max range', () => {
    const l = PlayerLoadout.fromBomber({
      index: 0,
      maxSpeed: 3,
      maxBombs: 2,
      initBombs: 9,
      maxPower: 2,
      initPower: 9,
    });
    expect(l.bombs).toBe(2);
    expect(l.power).toBe(2);
  });
});

describe('pickup application vs the oracle', () => {
  test('all 131 items produce the same result and the same change list', () => {
    const failures: string[] = [];
    for (const p of v.pickups) {
      const l = freshC00();
      const item: PickupItem = { typeId: p.tid, name: p.name, fields: p.fields };
      const r = applyPickup(l, item, { ships, now: 0 });
      const got = {
        applied: r.applied,
        changes: [...r.changes],
        greendevil: r.greendevilScatter,
        bombs: l.bombs,
        power: l.power,
        roller: l.roller,
        shoe: l.shoe,
        punch: l.punch,
        active_type: l.activeType,
        active_count: l.activeCount,
        lucci: l.lucci,
        mount_type: l.mountType,
        mount_ship: l.mountShip,
        mount_hp: l.mountHp,
        abilities: [...l.mountAbilities].sort(),
        qmark: l.qmarkCount,
        flags: [...l.flags].sort(),
      };
      const want = {
        applied: p.applied,
        changes: p.changes,
        greendevil: p.greendevil,
        bombs: p.bombs,
        power: p.power,
        roller: p.roller,
        shoe: p.shoe,
        punch: p.punch,
        active_type: p.active_type,
        active_count: p.active_count,
        lucci: p.lucci,
        mount_type: p.mount_type,
        mount_ship: p.mount_ship,
        mount_hp: p.mount_hp,
        abilities: p.abilities,
        qmark: p.qmark,
        flags: p.flags,
      };
      if (JSON.stringify(got) !== JSON.stringify(want)) {
        failures.push(`type ${p.tid} ${p.name}: ${JSON.stringify(got)} != ${JSON.stringify(want)}`);
      }
    }
    expect(failures).toEqual([]);
  });

  test('the corpus covers every category, not just stat items', () => {
    const cats = new Set(v.pickups.map((p) => (p.fields[1]! > 0 ? 'active' : p.fields[2])));
    // active, stat(1), ride(2), lucci(97/99), alphabet(98)
    expect(cats.has('active')).toBe(true);
    expect(cats.has(1)).toBe(true);
    expect(cats.has(2)).toBe(true);
    expect(cats.has(98)).toBe(true);
    expect([...cats].some((c) => c === 97 || c === 99)).toBe(true);
  });
});

describe('pickup rules stated directly', () => {
  const item = (typeId: number, name: string, fields: number[]): PickupItem => ({ typeId, name, fields });

  test('an active item replaces the held one rather than stacking', () => {
    const l = freshC00();
    applyPickup(l, item(84, 'Item/ItemDart', [0, 3, 21]), { ships });
    expect([l.activeType, l.activeCount]).toEqual([84, 3]);
    applyPickup(l, item(91, 'Item/ItemShield', [0, 1, 29]), { ships });
    // Two darts would otherwise survive into a shield slot.
    expect([l.activeType, l.activeCount]).toEqual([91, 1]);
  });

  test('a mounted player ignores a pickup entirely', () => {
    const l = freshC00();
    applyPickup(l, item(119, 'Item/ItemRemote', [0, 1, 28]), { ships });
    l.mountType = 200;
    const before = l.activeType;
    const r = applyPickup(l, item(84, 'Item/ItemDart', [0, 2, 21]), { ships });
    expect(r.applied).toBe(false);
    expect(r.changes).toEqual(['mounted_skip']);
    expect(l.activeType).toBe(before);
  });

  test('stat effects apply in order and four is not padding', () => {
    const l = freshC00();
    // RedDevil-shaped record: shoe, roller x3.
    applyPickup(l, item(112, 'Item/ItemRedDevil', [0, 0, 1, 4, 3, 3, 3]), { ships });
    expect(l.shoe).toBe(true);
    expect(l.roller).toBe(4);
  });

  test('the roller is capped by the character max, not a global one', () => {
    const slow = PlayerLoadout.fromBomber({ index: 0, maxSpeed: 2, maxBombs: 1, initBombs: 1, maxPower: 1, initPower: 1 });
    applyPickup(slow, item(101, 'Item/ItemRoller', [0, 0, 1, 3, 3, 3, 3]), { ships });
    expect(slow.roller).toBe(2);
  });

  test('skate jumps straight to the character max and is permanent', () => {
    const l = PlayerLoadout.fromBomber({ index: 0, maxSpeed: 7, maxBombs: 1, initBombs: 1, maxPower: 1, initPower: 1 });
    applyPickup(l, item(120, 'Item/ItemSkate', [0, 0, 1, 15]), { ships });
    expect(l.roller).toBe(7);
    // null frames means round-permanent: expiring at any time must not remove it.
    expect(l.statusUntil.has('skate')).toBe(false);
    expect(expireStatus(l, 1e9)).toEqual([]);
    expect(l.flags.has('skate')).toBe(true);
  });

  test('hollow and goggle clear each other', () => {
    const l = freshC00();
    applyPickup(l, item(1, 'Item/ItemGoggle', [0, 0, 1, 17]), { ships });
    expect(l.flags.has('goggle')).toBe(true);
    applyPickup(l, item(2, 'Item/ItemHollow', [0, 0, 1, 7]), { ships });
    expect(l.flags.has('hollow')).toBe(true);
    expect(l.flags.has('goggle')).toBe(false);
  });

  test('Lucci is scaled by the map multiplier and floored at zero', () => {
    const l = freshC00();
    l.lucci = 10;
    applyPickup(l, item(3, 'Item/LucciGold', [0, 0, 99, 5]), { ships, lucciMultiplier: 3 });
    expect(l.lucci).toBe(25);
    applyPickup(l, item(4, 'Item/LucciPenalty', [0, 0, 99, -100]), { ships, lucciMultiplier: 3 });
    expect(l.lucci).toBe(0);
  });

  test('the alphabet category counts without touching stats', () => {
    const l = freshC00();
    const before = [l.bombs, l.power, l.roller, l.lucci];
    const r = applyPickup(l, item(5, 'Item/ItemAlphabetA', [0, 0, 98]), { ships });
    expect(r.applied).toBe(true);
    expect([l.bombs, l.power, l.roller, l.lucci]).toEqual(before);
    expect(l.eventItems.get('Item/ItemAlphabetA')).toBe(1);
  });

  test('the question mark log stops at eight entries', () => {
    const l = freshC00();
    const qm = item(129, 'Item/ItemQuestionMark', [0, 0, 1, 21]);
    for (let i = 0; i < MAX_QMARK_RECORDS + 4; i++) applyPickup(l, qm, { ships });
    expect(l.qmarkCount).toBe(MAX_QMARK_RECORDS);
  });

  test('an unknown category is reported as not applied', () => {
    const r = applyPickup(freshC00(), item(999, 'Item/Unknown', [0, 0, 55]), { ships });
    expect(r.applied).toBe(false);
    expect(r.changes).toEqual([]);
  });
});

describe('mount handling', () => {
  const ride = (typeId: number, name: string, shipId: number): PickupItem => ({
    typeId,
    name,
    fields: [0, 0, 2, shipId],
  });

  test('a mount takes its HP and abilities from the ship row', () => {
    const l = freshC00();
    const first = v.ships[0]!;
    mountRide(l, ride(1000, 'Item/ItemTurtle0', first[0]), ships);
    expect(l.mountHp).toBe(Math.max(1, first[1][0]!));
    // The four selector fields are ship[3..6]; each maps to a named ability.
    const expectedAbilities = first[1].slice(3, 8).filter((s) => MOUNT_ABILITY_BY_SELECTOR.has(s)).length;
    expect(l.mountAbilities.size).toBe(expectedAbilities);
  });

  test('mounting a second ride dismounts the first, clearing its abilities', () => {
    const l = freshC00();
    const first = v.ships[0]!;
    mountRide(l, ride(1000, 'Item/ItemTurtle0', first[0]), ships);
    const hadAbilities = l.mountAbilities.size > 0;
    const second = v.ships[1]!;
    mountRide(l, ride(1001, 'Item/ItemOctopus0', second[0]), ships);
    if (hadAbilities && first[1].slice(3, 8).join() !== second[1].slice(3, 8).join()) {
      // The old mount's abilities must not survive into the new one.
      expect(l.mountShip).toBe(second[0]);
      for (let i = 0; i < 5; i++) {
        const sel = first[1][3 + i]!;
        const ability = MOUNT_ABILITY_BY_SELECTOR.get(sel);
        if (ability !== undefined && !second[1].slice(3, 8).includes(sel)) {
          expect(l.mountAbilities.has(ability)).toBe(false);
        }
      }
    }
  });

  test('auto-refill needs existing cash stock and never grants a free item', () => {
    const l = freshC00();
    // ItemKart maps to Nitro (127). Without stock, picking the ride must not enable refill.
    mountRide(l, ride(1200, 'Item/ItemKart', 0), ships);
    expect(l.autofillType).toBe(-1);
    const l2 = freshC00();
    l2.cashItems.set(127, 3);
    mountRide(l2, ride(1200, 'Item/ItemKart', 0), ships);
    expect(l2.autofillType).toBe(127);
  });

  test('dismount clears mount state and is idempotent', () => {
    const l = freshC00();
    const first = v.ships[0]!;
    mountRide(l, ride(1000, 'Item/ItemTurtle0', first[0]), ships);
    expect(dismountRide(l)).not.toEqual([]);
    expect([l.mountType, l.mountShip, l.mountHp, l.mountAbilities.size]).toEqual([-1, 0, 0, 0]);
    // A second dismount must be a no-op rather than reporting a phantom change.
    expect(dismountRide(l)).toEqual([]);
  });
});

describe('status and lifecycle', () => {
  test('a timed status expires at its frame count', () => {
    const l = freshC00();
    l.setStatus('skeleton0', 144, 0);
    expect(l.statusUntil.get('skeleton0')).toBe(144 * STATUS_FRAME_MS);
    expect(l.hasStatus('skeleton0', 1)).toBe(true);
    expect(l.hasStatus('skeleton0', 144 * STATUS_FRAME_MS)).toBe(false);
  });

  test('a potion cures exactly the negative states', () => {
    const l = freshC00();
    l.setStatus('skeleton0', 144, 0);
    l.setStatus('moonwalk', 144, 0);
    l.setStatus('superman', 144, 0);
    expect(cureNegative(l)).toEqual(['moonwalk', 'skeleton0']);
    // superman is a benefit, not a negative state; a potion must not remove it.
    expect(l.flags.has('superman')).toBe(true);
    expect([...NEGATIVE_STATUS].every((s) => ['skeleton0', 'skeleton1', 'moonwalk', 'slow'].includes(s))).toBe(true);
  });

  test('a revive restores stats and clears transients but keeps Lucci', () => {
    const l = freshC00();
    l.bombs = 9;
    l.power = 9;
    l.roller = 7;
    l.shoe = true;
    l.punch = true;
    l.lucci = 1234;
    l.setStatus('skeleton0', 144, 0);
    l.resetOnRevive();
    expect([l.bombs, l.power, l.roller, l.shoe, l.punch]).toEqual([l.initBombs, l.initPower, 1, false, false]);
    expect(l.flags.size).toBe(0);
    // Lucci is a session total, not round state.
    expect(l.lucci).toBe(1234);
  });

  test('scattering an item never touches the bomber (documented no-op)', () => {
    const l = freshC00();
    l.bombs = 4;
    const before = [l.bombs, l.power, l.roller, l.activeType, l.activeCount];
    releaseItem(l, { typeId: 1, name: 'Item/ItemBomb', fields: [0, 0, 1, 1] });
    expect([l.bombs, l.power, l.roller, l.activeType, l.activeCount]).toEqual(before);
  });
});

describe('active item consumption', () => {
  test('consuming more than is held fails without spending anything', () => {
    const l = freshC00();
    l.activeType = 84;
    l.activeCount = 1;
    expect(consumeActive(l, undefined, 2)).toBe(false);
    // A partial spend here would leave the item half-used on failure.
    expect(l.activeCount).toBe(1);
  });

  test('the last charge clears the slot', () => {
    const l = freshC00();
    l.activeType = 84;
    l.activeCount = 1;
    expect(consumeActive(l)).toBe(true);
    expect([l.activeType, l.activeCount]).toEqual([-1, 0]);
  });

  test('a disallowed type is refused', () => {
    const l = freshC00();
    l.activeType = 84;
    l.activeCount = 2;
    expect(consumeActive(l, new Set([91]))).toBe(false);
    expect(consumeActive(l, new Set([84]))).toBe(true);
    expect(l.activeCount).toBe(1);
  });

  test('rescue coin has its own type id, distinct from the needle families', () => {
    expect(TYPE_ID_RESCUE_COIN).toBe(106);
  });

  test('the effect table has no duplicate status names', () => {
    const names = [...EFFECT_STATUS.values()].map(([n]) => n);
    expect(new Set(names).size).toBe(names.length);
  });
});

describe('the id table matches the reference', () => {
  /**
   * `test_bnb_sim.py` has three invariants over this table and this port had two of the values
   * missing entirely (TYPE_ID_QUESTION_MARK and USE_ACTION_GROUND_TRAP). Neither is branched on
   * -- the code decides on the *effect* byte and on the use-action, never on those ids -- so no
   * behaviour test ever noticed. The table is still worth holding to the reference: a missing id
   * is a silent hole for the next rule that needs one.
   */
  test('every reference TYPE_ID is present with its own value', async () => {
    const L = await import('../src/game/loadout.ts');
    // Values straight from bnb_sim.py:269-279.
    expect(L.TYPE_ID_DART).toBe(84);
    expect(L.TYPE_ID_NIDDLE).toBe(86);
    expect(L.TYPE_ID_POTION).toBe(88);
    expect(L.TYPE_ID_SHIELD).toBe(91);
    expect(L.TYPE_ID_CP_NIDDLE).toBe(94);
    expect(L.TYPE_ID_RESCUE_COIN).toBe(106);
    expect(L.TYPE_ID_HOLLOW_BOMB).toBe(114);
    expect(L.TYPE_ID_SPRING).toBe(117);
    expect(L.TYPE_ID_DRILL).toBe(118);
    expect(L.TYPE_ID_REMOTE_BOMB).toBe(119);
    expect(L.TYPE_ID_QUESTION_MARK).toBe(129);
  });

  test('no two TYPE_IDs share a number, and QuestionMark is not the Dart action', async () => {
    const L = await import('../src/game/loadout.ts');
    const ids = [
      L.TYPE_ID_DART, L.TYPE_ID_NIDDLE, L.TYPE_ID_POTION, L.TYPE_ID_SHIELD,
      L.TYPE_ID_CP_NIDDLE, L.TYPE_ID_RESCUE_COIN, L.TYPE_ID_HOLLOW_BOMB, L.TYPE_ID_SPRING,
      L.TYPE_ID_DRILL, L.TYPE_ID_REMOTE_BOMB, L.TYPE_ID_QUESTION_MARK,
    ];
    expect(new Set(ids).size).toBe(ids.length);
    // test_bnb_sim.py:107. Effect 21 and use-action 21 are different tables sharing a number.
    expect(L.PICKUP_EFFECT_QUESTION_MARK).toBe(21);
    expect(L.USE_ACTION_DART).toBe(21);
    expect(L.TYPE_ID_QUESTION_MARK).not.toBe(L.TYPE_ID_DART);
  });

  test('the remote bomb pool cap is its own constant, not the hollow-bomb id', async () => {
    const R = await import('../src/game/round.ts');
    const L = await import('../src/game/loadout.ts');
    // Both are 114 in the reference (`emu_server.py:2677` vs `bnb_sim.py:275`), by coincidence.
    // Keeping them as separate names is the point: one is a count, one is an item id.
    expect(R.REMOTE_BOMB_POOL_CAP).toBe(114);
    expect(L.TYPE_ID_HOLLOW_BOMB).toBe(114);
  });
});
