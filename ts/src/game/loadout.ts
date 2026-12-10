/**
 * Per-player round state: the server-side mirror of `CGOBomber` + `CBombOwner`.
 *
 * This is what makes the server authoritative rather than a relay. Every stat the client can
 * change is mirrored here, and every item pickup mutates the mirror by the same rules the
 * client applies locally -- otherwise the two desynchronise the moment anything is picked up.
 *
 * The pickup rules are not uniform, and the categories are decided by `fields[2]`:
 *
 *   * `fields[1] > 0`  -- an *active* item (dart, shield, remote bomb). It replaces whatever
 *     is held; `fields[1]` is the charge count. Nothing else in the record is interpreted.
 *   * `fields[2] == 1` -- a stat item. `fields[3..6]` are up to four effect codes, all applied
 *     in order. Four effects is not padding: RedDevil is `[4,3,3,3]`.
 *   * `fields[2] == 2` -- a ride. Sets mount state and ability switches from the ship table;
 *     it does **not** grant items.
 *   * `fields[2] in (97, 99)` -- Lucci. `98` is the alphabet counter.
 *
 * Two anti-patterns that would look reasonable and are wrong:
 *   * applying pickup effects while mounted. A mounted player's pickup is assigned to the
 *     pool and returns without touching stats (`sub_587F30`).
 *   * "undoing" a stat when a carried item is scattered back onto the floor. The scatter
 *     paths only release pool ownership; they never deduct from the bomber. Implementing an
 *     inverse would desync against every real client.
 */

export type StatusFrames = number | null;

/**
 * Two frame counts dominate the tables, both read off the decompiled setters: the long effect
 * (~4 s at 60 Hz) and the short one (~2.4 s). Named so the *unit* is visible at each use -- these
 * are frames, not milliseconds, and mixing the two was this file's original bug.
 */
const LONG_FRAMES = 244; // sub_445DBB / sub_43841C / sub_445E51 / sub_447B95
const SHORT_FRAMES = 144; // sub_445DEE / sub_445E0F / sub_44B139 / sub_445EA5

/** The status effect table: effect code -> [name, duration in frames]; null = permanent. */
export const EFFECT_STATUS: ReadonlyMap<number, readonly [string, StatusFrames]> = new Map([
  [7, ['hollow', LONG_FRAMES]], // sub_445DBB; also clears goggle
  [8, ['skeleton0', SHORT_FRAMES]], // sub_445DEE
  [9, ['skeleton1', SHORT_FRAMES]], // sub_445E0F
  [10, ['moonwalk', SHORT_FRAMES]], // sub_44B139; reverses facing
  [11, ['superman', SHORT_FRAMES]], // sub_445EA5
  [12, ['greendevil', null]], // sub_4ED954: instant scatter, not a flag
  [15, ['skate', null]], // sub_447A3C: roller = max_speed, permanent
  [16, ['powershield', LONG_FRAMES]], // sub_43841C
  [17, ['goggle', LONG_FRAMES]], // sub_445E51; also clears hollow
  [19, ['camouflage', LONG_FRAMES]], // sub_447B95
]);

/**
 * Length of one status frame, in **milliseconds**.
 *
 * This started life as `0.06` with a `_SEC` name, added straight onto a millisecond clock: 244
 * frames produced a deadline 14 ms in the future instead of 14.6 s, so every timed status
 * expired on the next check. It went unnoticed because nothing advanced the round's clock, so
 * the `now` reaching the comparison was always 0.
 *
 * UNVERIFIED: neither the reference server nor the protocol spec states a frame duration, so
 * the value 60 is a reading of the client's "60.06 Hz" tick, not a measurement. It is kept as
 * milliseconds because that is what `statusUntil` compares against; see §35.3 of the audit doc.
 */
export const STATUS_FRAME_MS = 60;

/**
 * Seconds per animation frame -- a *read-only view* of `STATUS_FRAME_MS` for code that reasons
 * in seconds (§35.3 of the audit doc is about the opposite mistake: a seconds-named value that
 * is really milliseconds).
 *
 * This used to carry `@deprecated Kept for the existing tests`. There was no such test: the
 * name appeared exactly once in the tree, on its own definition line, which is how §131 found
 * it. A deprecation note is a claim about a consumer, and no consumer existed.
 *
 * It must NOT be used to compute milliseconds. `STATUS_FRAME_SEC * 1000` is 59.99999999999999,
 * not 60, so routing the integer frame arithmetic through it silently moved a status deadline
 * by a fraction of a millisecond -- enough to fail an exact-equality test and enough to make
 * two servers disagree about whether a status had expired. `secondsToMs` is the only reader,
 * and it is only for logging.
 */
export const STATUS_FRAME_SEC = STATUS_FRAME_MS / 1000;

/** Milliseconds for a frame count, for logs; `setStatus` keeps its own integer arithmetic. */
export function framesToSecondsLabel(frames: number): number {
  return frames * STATUS_FRAME_SEC;
}

/** States a potion cures (`sub_44B38F`), and that a mount or death clears. */
export const NEGATIVE_STATUS: ReadonlySet<string> = new Set(['skeleton0', 'skeleton1', 'moonwalk', 'slow']);

/** `sub_585800` selector -> mount ability flag. */
export const MOUNT_ABILITY_BY_SELECTOR: ReadonlyMap<number, string> = new Map([
  [1, 'hover'],
  [2, 'phase'],
  [3, 'ride_flag3'],
  [4, 'dash'],
  [5, 'cannon'],
]);

/** `sub_587178` case 21: the local question-mark log caps at eight entries. */
export const MAX_QMARK_RECORDS = 8;

export const PICKUP_EFFECT_QUESTION_MARK = 21;

/**
 * `ItemAttr.fields[2]` "use action" codes, from sub_586205's dispatch table.
 *
 * This is a *third* namespace: it shares numbers with the pickup-effect codes above and with
 * nothing else, which is why each is named after the table it belongs to. 21 means "dart" here
 * and "question mark" in the pickup table.
 */
/**
 * Ground trap (bnb_sim.py:252, `sub_44B89A`). Catalog entry only: the reference names it in
 * `USE_ACTION_NAMES` and never branches on it, and neither does the port. Kept so the id table
 * matches the reference's rather than silently omitting a documented value.
 */
export const USE_ACTION_GROUND_TRAP = 11;
export const USE_ACTION_DART = 21;
export const USE_ACTION_SELF_NEEDLE = 23;
export const USE_ACTION_POTION = 25;
export const USE_ACTION_SPRING = 26;
export const USE_ACTION_DRILL = 27;
export const USE_ACTION_REMOTE_BOMB = 28;
export const USE_ACTION_SHIELD = 29;
export const USE_ACTION_HOLLOW_BOMB = 33;
export const USE_ACTION_COUPLE_NEEDLE = 45;
export const USE_ACTION_SKIN_NEEDLE = 46;
export const USE_ACTION_RESCUE_COIN = 47;

/** Type ids the action handlers compare against, so a caller does not hard-code them. */
/** Skin-needle item ids (95..105): all pop the holder's own bubble on use. */
export const SKIN_NEEDLE_IDS: ReadonlySet<number> = new Set(Array.from({ length: 11 }, (_, i) => 95 + i));

export const TYPE_ID_DART = 84;
export const TYPE_ID_NIDDLE = 86;
export const TYPE_ID_POTION = 88;
export const TYPE_ID_SHIELD = 91;
export const TYPE_ID_CP_NIDDLE = 94;
export const TYPE_ID_RESCUE_COIN = 106;
export const TYPE_ID_HOLLOW_BOMB = 114;
export const TYPE_ID_SPRING = 117;
export const TYPE_ID_DRILL = 118;
export const TYPE_ID_REMOTE_BOMB = 119;
/**
 * The QuestionMark pickup item (bnb_sim.py:279). It grants no item and changes no stat: its
 * pickup effect (21) only appends to the local QMark log, capped at MAX_QMARK_RECORDS.
 *
 * Present for completeness of the id table, not because a rule compares against it: every
 * decision is made on the *effect* byte, which is why `PICKUP_EFFECT_QUESTION_MARK` below is the
 * constant that appears in code. 21 is *also* USE_ACTION_DART -- the reference calls that
 * collision out explicitly (`test_bnb_sim.py:107`), and nothing may ever compare across the two.
 */
export const TYPE_ID_QUESTION_MARK = 129;

/**
 * Reverse index over the two id tables above.
 *
 * These exist because the constants above were *declared but never read*: sixteen of them --
 * `USE_ACTION_COUPLE_NEEDLE`, `USE_ACTION_HOLLOW_BOMB`, `USE_ACTION_RESCUE_COIN`,
 * `USE_ACTION_SELF_NEEDLE`, `USE_ACTION_SKIN_NEEDLE`, `USE_ACTION_SPRING`,
 * `USE_ACTION_GROUND_TRAP`, `TYPE_ID_DART`, `TYPE_ID_POTION`, `TYPE_ID_QUESTION_MARK`,
 * `TYPE_ID_REMOTE_BOMB`, `TYPE_ID_SHIELD`, `TYPE_ID_SPRING`, plus `DIR_NAMES`,
 * `OPCODE_COUNT` and `STATUS_FRAME_SEC` -- appear exactly once in the tree, on their own
 * definition line. A wrong digit in any of them was unobservable: nothing read the value,
 * and `tsc` does not complain about an exported constant nobody imports.
 *
 * The reference solved this the same way and said so in the comment above its own table
 * (`bnb_sim.py:293-295`): keeping the constants and a mapping in one module means the names
 * are read by running code rather than declared for the reader's benefit, and a test can then
 * assert the mapping is total and injective. Its `test_bnb_sim.py:56-80` does exactly that,
 * and it is the check that would have caught a dead constant here years earlier.
 *
 * `itemTypeName` and `useActionName` are the accessors; both fall back to a stable
 * placeholder so an unknown id still logs legibly.
 */
export const ITEM_TYPE_IDS: ReadonlyMap<number, string> = new Map([
  [TYPE_ID_DART, 'DART'],
  [TYPE_ID_NIDDLE, 'NIDDLE'],
  [TYPE_ID_POTION, 'POTION'],
  [TYPE_ID_SHIELD, 'SHIELD'],
  [TYPE_ID_CP_NIDDLE, 'CP_NIDDLE'],
  [TYPE_ID_RESCUE_COIN, 'RESCUE_COIN'],
  [TYPE_ID_HOLLOW_BOMB, 'HOLLOW_BOMB'],
  [TYPE_ID_SPRING, 'SPRING'],
  [TYPE_ID_DRILL, 'DRILL'],
  [TYPE_ID_REMOTE_BOMB, 'REMOTE_BOMB'],
  [TYPE_ID_QUESTION_MARK, 'QUESTION_MARK'],
]);

export const USE_ACTIONS: ReadonlyMap<number, string> = new Map([
  [USE_ACTION_GROUND_TRAP, 'GROUND_TRAP'],
  [USE_ACTION_DART, 'DART'],
  [USE_ACTION_SELF_NEEDLE, 'SELF_NEEDLE'],
  [USE_ACTION_POTION, 'POTION'],
  [USE_ACTION_SPRING, 'SPRING'],
  [USE_ACTION_DRILL, 'DRILL'],
  [USE_ACTION_REMOTE_BOMB, 'REMOTE_BOMB'],
  [USE_ACTION_SHIELD, 'SHIELD'],
  [USE_ACTION_HOLLOW_BOMB, 'HOLLOW_BOMB'],
  [USE_ACTION_COUPLE_NEEDLE, 'COUPLE_NEEDLE'],
  [USE_ACTION_SKIN_NEEDLE, 'SKIN_NEEDLE'],
  [USE_ACTION_RESCUE_COIN, 'RESCUE_COIN'],
]);

/** Human name for a typeId, or a stable placeholder for ones the table does not cover. */
export function itemTypeName(typeId: number): string {
  return ITEM_TYPE_IDS.get(Math.trunc(typeId)) ?? `TYPE_${Math.trunc(typeId)}`;
}

/** Human name for a `fields[2]` use-action code; `ACT_<n>` when the table does not cover it. */
export function useActionName(action: number): string {
  return USE_ACTIONS.get(Math.trunc(action)) ?? `ACT_${Math.trunc(action)}`;
}

/** Item names that enable auto-refill, mapped to the cash item they refill from. */
export const RIDE_AUTOFILL_BY_NAME: ReadonlyMap<string, number> = new Map([
  ['item/itemturtle0', 110], // Item/ItemCan
  ['item/itemoctopus0', 110], // Item/ItemCan
  ['item/itemrailcar', 111], // Item/ItemMotor
  ['item/itemairshipbroken', 109], // Item/ItemSpanner
  ['item/itemkart', 127], // Nitro
  ['item/itemkart0', 127], // Nitro
  ['item/itemskeleton0', 88], // Item/ItemPotion
  ['item/itemskeleton1', 88], // Item/ItemPotion
]);

/** The fields of an item record this module reads. */
export interface PickupItem {
  readonly typeId: number;
  readonly name: string;
  readonly fields: readonly number[];
}

/** The ship/ride stat table lookup shape, kept structural so `ItemCatalog` satisfies it. */
export interface ShipTable {
  get(shipId: number): readonly number[] | undefined;
}

export class PlayerLoadout {
  charId = 0;
  bombs = 1;
  power = 1;
  roller = 1;
  maxBombs = 10;
  maxPower = 7;
  maxRoller = 7;
  initBombs = 1;
  initPower = 1;
  shoe = false;
  punch = false;
  mountType = -1;
  mountShip = 0;
  mountHp = 0;
  readonly mountAbilities = new Set<string>();
  activeType = -1;
  activeCount = 0;
  /** Cash-inventory stock (`sub_45962A`); empty unless provisioned. */
  readonly cashItems = new Map<number, number>();
  /** `+48772`, enabled by `sub_4490D0` only when the cash stock is non-zero. */
  autofillType = -1;
  lucci = 0;
  readonly flags = new Set<string>();
  readonly statusUntil = new Map<string, number>();
  readonly eventItems = new Map<string, number>();
  qmarkCount = 0;

  static fromBomber(attr: {
    index: number;
    maxBombs: number;
    maxPower: number;
    maxSpeed: number;
    initBombs: number;
    initPower: number;
  }, charId?: number): PlayerLoadout {
    const l = new PlayerLoadout();
    l.charId = charId ?? attr.index;
    l.maxBombs = Math.min(10, Math.max(1, attr.maxBombs));
    l.maxPower = Math.max(1, attr.maxPower);
    l.maxRoller = Math.max(1, attr.maxSpeed);
    l.bombs = Math.max(1, Math.min(l.maxBombs, attr.initBombs));
    l.power = Math.max(1, Math.min(l.maxPower, attr.initPower));
    // Round-start reset (0x50A672) always sets the roller back to 1, not to a per-character
    // starting speed -- the character's max_speed only caps how far it can grow.
    l.roller = 1;
    l.initBombs = l.bombs;
    l.initPower = l.power;
    return l;
  }

  /** Full revive: stats return to their starting values and every transient effect is gone. */
  resetOnRevive(): void {
    this.bombs = this.initBombs;
    this.power = this.initPower;
    this.roller = 1;
    this.shoe = false;
    this.punch = false;
    this.mountType = -1;
    this.mountShip = 0;
    this.mountHp = 0;
    this.mountAbilities.clear();
    this.autofillType = -1;
    this.flags.clear();
    this.statusUntil.clear();
  }

  setStatus(name: string, frames: StatusFrames, now = 0): void {
    this.flags.add(name);
    // Integer milliseconds. Routing this through STATUS_FRAME_SEC to give that constant a
    // reader was tried and reverted: `60 / 1000 * 1000` is 59.99999999999999, so a 244-frame
    // status armed at 15639.999999999998 ms instead of 15640. Making a constant load-bearing
    // must not change the arithmetic it is supposed to describe.
    if (frames !== null) this.statusUntil.set(name, now + frames * STATUS_FRAME_MS);
    else this.statusUntil.delete(name);
  }

  clearStatus(name: string): void {
    this.flags.delete(name);
    this.statusUntil.delete(name);
  }

  hasStatus(name: string, now?: number): boolean {
    if (now !== undefined) expireStatus(this, now);
    return this.flags.has(name);
  }
}

/** CGOBomber::sub_4503B5 -> sub_438210: drop every timed status whose deadline passed. */
export function expireStatus(loadout: PlayerLoadout, now: number): string[] {
  const expired = [...loadout.statusUntil.entries()]
    .filter(([, deadline]) => deadline <= now)
    .map(([k]) => k)
    .sort();
  for (const k of expired) loadout.clearStatus(k);
  return expired;
}

/** sub_44B38F (ItemPotion): clears the negative states. */
export function cureNegative(loadout: PlayerLoadout): string[] {
  const cured = [...NEGATIVE_STATUS].filter((k) => loadout.flags.has(k)).sort();
  for (const k of cured) loadout.clearStatus(k);
  return cured;
}

/**
 * sub_5879E3 cat==2 plus sub_4490D0: mount a ride.
 *
 * The ship table supplies the mount's HP and up to five ability selectors. Mounting a second
 * ride dismounts the first first -- otherwise the old abilities would leak into the new mount.
 */
export function mountRide(loadout: PlayerLoadout, item: PickupItem, ships?: ShipTable): string[] {
  const changes: string[] = [];
  if (loadout.mountType >= 0) dismountRide(loadout);
  loadout.mountType = item.typeId;
  loadout.mountShip = item.fields[3] ?? 0;
  const ship = ships?.get(loadout.mountShip);
  if (ship !== undefined) {
    loadout.mountHp = Math.max(1, ship[0] ?? 0);
    for (const sel of ship.slice(3, 8)) {
      const ability = MOUNT_ABILITY_BY_SELECTOR.get(sel!);
      if (ability !== undefined) {
        loadout.mountAbilities.add(ability);
        changes.push(`ride_${ability}=1`);
      }
    }
  }
  changes.push(`mount=${item.name}`);
  // sub_4490D0 -> sub_4489CD. Auto-refill never conjures a free item: it only becomes active
  // when the player's own cash inventory already holds the consumable.
  const tid = RIDE_AUTOFILL_BY_NAME.get(item.name.toLowerCase());
  if (tid !== undefined && (loadout.cashItems.get(tid) ?? 0) > 0) {
    loadout.autofillType = tid;
    changes.push(`autofill_enabled=${tid}`);
  }
  return changes;
}

/** sub_586DD8: clear the mount state and its ability switches. */
export function dismountRide(loadout: PlayerLoadout): string[] {
  if (loadout.mountType < 0 && loadout.mountShip === 0 && loadout.mountAbilities.size === 0) return [];
  const old = loadout.mountType;
  loadout.mountType = -1;
  loadout.mountShip = 0;
  loadout.mountHp = 0;
  loadout.mountAbilities.clear();
  loadout.autofillType = -1;
  return [`dismount=${old}`];
}

export interface PickupResult {
  readonly typeId: number;
  readonly applied: boolean;
  readonly changes: readonly string[];
  /** `eff == 12`: the client runs sub_4ED954 and queues C->S 142. */
  readonly greendevilScatter: boolean;
}

/**
 * sub_587F30 + sub_5879E3 + sub_587178: apply one pickup to the mirror.
 *
 * `lucciMultiplier` is the map's Lucci rate (`a6 * a3` in sub_447E6C); it is not a constant.
 */
export function applyPickup(
  loadout: PlayerLoadout,
  item: PickupItem,
  init: { ships?: ShipTable; now?: number; lucciMultiplier?: number } = {},
): PickupResult {
  const now = init.now ?? 0;
  const lucciMultiplier = init.lucciMultiplier ?? 1;

  // A mounted player's pickup is assigned to the pool and changes nothing (sub_587F30).
  if (loadout.mountType >= 0) {
    return { typeId: item.typeId, applied: false, changes: ['mounted_skip'], greendevilScatter: false };
  }

  const f = item.fields;
  const activeCharges = f[1] ?? 0;
  if (activeCharges > 0) {
    // An active item replaces whatever is held; the charge count is fields[1].
    loadout.activeType = item.typeId;
    loadout.activeCount = activeCharges;
    return { typeId: item.typeId, applied: true, changes: [`active=${item.name}x${activeCharges}`], greendevilScatter: false };
  }

  const cat = f[2] ?? 0;
  if (cat === 1) {
    const changes: string[] = [];
    let greendevil = false;
    for (const eff of f.slice(3, 7)) {
      if (eff === 0 || eff === undefined) continue;
      if (eff === 1) {
        const nv = Math.min(loadout.maxBombs, loadout.bombs + 1);
        if (nv !== loadout.bombs) {
          loadout.bombs = nv;
          changes.push(`bombs=${nv}`);
        }
      } else if (eff === 2) {
        const nv = Math.min(loadout.maxPower, loadout.power + 1);
        if (nv !== loadout.power) {
          loadout.power = nv;
          changes.push(`power=${nv}`);
        }
      } else if (eff === 3) {
        const nv = Math.min(loadout.maxRoller, loadout.roller + 1);
        if (nv !== loadout.roller) {
          loadout.roller = nv;
          changes.push(`roller=${nv}`);
        }
      } else if (eff === 4) {
        if (!loadout.shoe) {
          loadout.shoe = true;
          changes.push('shoe=1');
        }
      } else if (eff === 5) {
        if (!loadout.punch) {
          loadout.punch = true;
          changes.push('punch=1');
        }
      } else if (eff === 6) {
        if (loadout.power !== loadout.maxPower) {
          loadout.power = loadout.maxPower;
          changes.push(`power=${loadout.power}(max)`);
        }
      } else if (eff === 12) {
        greendevil = true;
        changes.push('greendevil_scatter');
      } else if (eff === 15) {
        if (loadout.roller !== loadout.maxRoller) {
          loadout.roller = loadout.maxRoller;
          changes.push(`roller=${loadout.roller}(skate)`);
        }
        loadout.setStatus('skate', null, now);
        changes.push('skate');
      } else if (EFFECT_STATUS.has(eff)) {
        const [name, frames] = EFFECT_STATUS.get(eff)!;
        // hollow and goggle are mutually exclusive: gaining one clears the other.
        if (eff === 7) loadout.clearStatus('goggle');
        else if (eff === 17) loadout.clearStatus('hollow');
        loadout.setStatus(name, frames, now);
        changes.push(frames === null ? name : `${name}(${frames}f)`);
        if (eff === 8 || eff === 9) {
          const tid = RIDE_AUTOFILL_BY_NAME.get(item.name.toLowerCase());
          if (tid !== undefined && (loadout.cashItems.get(tid) ?? 0) > 0) {
            loadout.autofillType = tid;
            changes.push(`autofill_enabled=${tid}`);
          }
        }
      } else if (eff === PICKUP_EFFECT_QUESTION_MARK) {
        // sub_587178 case 21: an event log entry only. It does not grant an item.
        if (loadout.qmarkCount < MAX_QMARK_RECORDS) loadout.qmarkCount++;
        changes.push(`qmark=${loadout.qmarkCount}`);
      } else if (eff === 22) {
        changes.push('basket_msg');
      } else if (eff === 99) {
        loadout.eventItems.set(item.name, (loadout.eventItems.get(item.name) ?? 0) + 1);
        changes.push(`event=${item.name}`);
      }
    }
    return { typeId: item.typeId, applied: changes.length > 0, changes, greendevilScatter: greendevil };
  }

  if (cat === 2) {
    return { typeId: item.typeId, applied: true, changes: mountRide(loadout, item, init.ships), greendevilScatter: false };
  }

  if (cat === 97 || cat === 99) {
    const delta = lucciMultiplier * (f[3] ?? 0);
    const nv = Math.max(0, loadout.lucci + delta);
    loadout.lucci = nv;
    return { typeId: item.typeId, applied: true, changes: [`lucci=${nv}(${delta >= 0 ? '+' : ''}${delta})`], greendevilScatter: false };
  }

  if (cat === 98) {
    // The alphabet counter: returns handled without touching stats.
    loadout.eventItems.set(item.name, (loadout.eventItems.get(item.name) ?? 0) + 1);
    return { typeId: item.typeId, applied: true, changes: [`alphabet=${item.name}`], greendevilScatter: false };
  }

  return { typeId: item.typeId, applied: false, changes: [], greendevilScatter: false };
}

/**
 * The scatter paths' server-side hook.
 *
 * Intentionally a no-op. `sub_586BC9` (death), `sub_586C9A` (GreenDevil) and `sub_4EACF6`
 * release *pool ownership* only; none of them deduct bombs/power/roller/shoe/punch/active
 * charges/mount/Lucci from the bomber. Kept as an explicit, documented function so a future
 * edit does not "restore symmetry" by inventing an inverse.
 */
export function releaseItem(_loadout: PlayerLoadout, _item: PickupItem): string[] {
  return [];
}

/**
 * sub_44E498: consume charges of the held active item, all or nothing.
 *
 * Partial consumption is the trap: returning true after spending half a request would let a
 * two-charge item be used as if it had one.
 */
export function consumeActive(
  loadout: PlayerLoadout,
  allowedTypes?: ReadonlySet<number>,
  count = 1,
): boolean {
  if (count <= 0 || loadout.activeType < 0 || loadout.activeCount < count) return false;
  if (allowedTypes !== undefined && !allowedTypes.has(loadout.activeType)) return false;
  loadout.activeCount -= count;
  if (loadout.activeCount <= 0) {
    loadout.activeType = -1;
    loadout.activeCount = 0;
  }
  return true;
}
