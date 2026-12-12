/**
 * Authoritative round state for one room.
 *
 * This is the piece that makes the server authoritative: the world lives here, and client
 * actions are requests to modify it. Everything is advanced by explicit calls rather than by
 * a timer, so a test can drive a whole match deterministically.
 *
 * The lifecycle the client actually follows is:
 *
 *   prepare --(all ready, chief starts)--> game_loading --(every player acks S->C 182)--> game
 *   game --(one side left / timer)--> prepare
 *
 * Skipping `game_loading` is not an option: the client will not enter the match until it has
 * received S->C 113 with the real map and then acked the load, and it will not start until
 * S->C 135 arrives. Sending 135 early leaves players on a blank loading screen.
 */
import {
  computeBlast,
  canStep,
  ALL_DIRS,
  cellKey,
  flameCells,
  GAME_DIRS,
  type BlastBomb,
  type BlastMap,
  type BlastTileDirections,
} from './blast.ts';
import {
  PlayerLoadout, applyPickup, consumeActive, expireStatus, USE_ACTION_REMOTE_BOMB,
  USE_ACTION_DRILL, TYPE_ID_DRILL, type PickupItem, type ShipTable,
} from './loadout.ts';
import { DIR_NAMES, dirName, planMapDrops, type DropPlan, type ItemCatalog, type PreAssignedItem } from './items.ts';
import {
  blastDirs as tileBlastDirs,
  directional as tileDirectional,
  slideDirs as tileSlideDirs,
  spawnPx,
  walkDirs as tileWalkDirs,
  type MapData,
} from './map.ts';
import type { BomberCatalog } from './items.ts';

/** A scattered item: the cell it landed on and the pool instance it is. */
export interface DropEntry {
  readonly row: number;
  readonly col: number;
  readonly instId: number;
}

/** What a death did: whether the slot really died, and which items landed where. */
export interface DeathResult {
  readonly ok: boolean;
  readonly landed: DropEntry[];
}

/**
 * Backstop fuse, in milliseconds -- NOT the bomb's real timer.
 *
 * The client owns the fuse: it sends C->S 109 with `delayMs == 0` when the bomb should go off,
 * and the server's only job is to make sure a bomb whose client went silent does not sit on the
 * board forever. The reference models exactly this with `--fuse-fallback` (3.5 s) and never
 * arms a 2.5 s fuse of its own.
 *
 * This value used to be 2500 and was relied on as *the* fuse, which made the server detonate
 * every bomb on a timer even when the client said otherwise. Spec search: the 11 occurrences of
 * `2500` are all the `Game/Ghost` pool stride (`8 x 2500B`), and there is no fuse-duration table
 * anywhere. 3500 matches the reference fallback.
 */
export const FUSE_FALLBACK_MS = 3500;

/**
 * Extra delay before a *thrown* bomb arms, so it lands before it can explode. Without this a
 * throw across the map detonates mid-air.
 *
 * Retained as a separate, longer backstop: a throw is airborne for part of its life, so the same
 * 3.5 s measured from the throw would arm it before it landed. The extra 500 ms is the flight
 * allowance; the reference has no separate constant because it does not arm throw fuses at all.
 */
export const THROWN_FUSE_MS = 4000;

/** How long a bubble waits before it kills on its own. See `expireBubbles` for the caveat. */
/**
 * Client tick rate, derived rather than assumed.
 *
 * The spec never states it. Three independent readings agree on 30 Hz:
 *
 *   1. `flag != 0 -> 30 ticks` (S->C 135) becomes precisely 1.000 s. A boolean flag selecting a
 *      default almost certainly picks one second, and 30/30 is the only division giving 1.0.
 *   2. The push-object debounce is "the same state for >5 frames" and the box cooldown is
 *      ">=0.15 s per box". 0.15 s is 4.5 frames at 30 Hz and 9 at 60 Hz; only the former is
 *      consistent with a >5-frame debounce (4.5 < 5 < 9).
 *   3. `200 tick` then becomes 6.667 s, which is below the reference's 7.5 s backstop -- the
 *      ordering the reference's own design implies.
 *
 * At 60 Hz the same constants give 0.5 s, 9 frames and 3.33 s, where the debounce reading
 * contradicts itself.
 */
export const CLIENT_TICK_HZ = 30;

/**
 * Bubble auto-pop timeout: `>= 200 tick` from the spec's trapped-state decision table.
 *
 * 200 / 30 = 6667 ms. This is NOT the reference server's `--bubble-timeout` 7.5 s: that flag is
 * a *server-side backstop* for a player who never reports `act=4` (AFK or disconnected), which
 * the spec describes separately. Using the backstop's value here made every trapped player die
 * 833 ms later than the client expects, i.e. after the client had already popped them.
 */
export const BUBBLE_TIMEOUT_MS = Math.round((200 / CLIENT_TICK_HZ) * 1000);

/**
 * The reference server's `--bubble-timeout` default (emu_server.py:1112, spec L1135).
 *
 * This is the *server-side* backstop, and it is a different thing from `BUBBLE_TIMEOUT_MS`
 * even though both end a bubble. `BUBBLE_TIMEOUT_MS` is the client's own `>=200 tick` rule,
 * which the server mirrors so its authoritative pop lands when the client expects it.
 * `BUBBLE_BACKSTOP_MS` is the reference's timer, armed when the bubble *starts*, for the case
 * the client never gets to report: AFK, or a socket that died between the trap and `act=4`
 * (`:3354-3371`, spec L1135 says exactly this).
 *
 * Earlier this port carried the number but wired nothing, on the theory that `expireBubbles`
 * already covered the AFK case. It does not: `expireBubbles` only runs while the *world tick*
 * is alive for that room, and the tick stops the moment the room is torn down -- so a player
 * whose socket dies mid-bubble stays trapped as far as every other peer is concerned. The
 * backstop is now available as `Round.bubbleBackstopMs` so both clocks can be compared.
 *
 * `0` disables it, matching `--bubble-timeout 0`.
 */
export const BUBBLE_BACKSTOP_MS = 7500;

/** The pool index ceiling for scattered items (0..249). */
export const MAX_POOL_IDX = 249;
/**
 * How many RemoteBombs one player may have in the air at once (`sub_44B7A3` pool cap).
 *
 * The reference writes this as a bare `114` at `emu_server.py:2677` with only a `# sub_44B7A3
 * pool cap` note, and its own log line spells the number out again ("remote pool full (114)").
 * Naming it here keeps the two apart from `TYPE_ID_HOLLOW_BOMB`, which happens to share the
 * value: one is a bomb count, the other an item id, and nothing may compare across them.
 */
export const REMOTE_BOMB_POOL_CAP = 114;

/**
 * The fixed screen grid the *coordinate translation* uses, 13 rows x 15 cols.
 *
 * These are not a second copy of the map dimensions and must not be "unified" with them. The
 * reference clamps `cell_of_px` (sub_44B432) against the constants `GRID_ROWS`/`GRID_COLS`
 * (emu_server.py:702-703) while the blast/slide simulation clamps against `md.width/height`
 * with these same constants only as a fallback (:2823-2824, :3093-3094). The two differ for
 * any map that is not 13x15, and the reference accepts widths/heights up to 64 (bnb_map.py:460).
 * Using the map dimensions here would make a 20x20 map place pixels in a different cell than
 * the reference does.
 */
export const GRID_ROWS = 13;
export const GRID_COLS = 15;

/** How long a granted use credit stays valid (ACTIVE_CREDIT_TTL in the reference). */
export const CREDIT_TTL_MS = 2000;

/**
 * `winner()` sentinel meaning "decided, but nobody won".
 *
 * A mutual wipeout (both players in a bubble when it pops) is a draw: the round is over, and no
 * team may be credited. Distinct from `null`, which means the round is still running. Negative
 * because every real winner is a slot number or a `team & 0x1F`, so it can never collide.
 */
export const DRAW = -1;

/**
 * How long an exploded bomb is kept so a late retransmit re-acks instead of cloning it.
 *
 * The reference's `prune_dead_bombs(grace=5.0)`: `sub_4E8AEF` re-flushes unacked predictions
 * every 200 ms, so a retransmit can arrive well after the bomb is gone.
 */
export const BOMB_ACK_GRACE_MS = 5000;

/**
 * Post-blast prune threshold: `emu_server.py:2887` (`if len(room.bombs) > 512`).
 *
 * Deliberately distinct from `STATUS_TICK_PRUNE_THRESHOLD` below -- the reference has both, at
 * different values and different sites, and collapsing them into one number loses the fact that
 * the blast path is the one that allocates in bulk.
 */
const BLAST_PRUNE_THRESHOLD = 512;

/** Status-tick prune threshold: `emu_server.py:4415` (`if room.bombs and len(room.bombs) > 1024`). */
const STATUS_TICK_PRUNE_THRESHOLD = 1024;

/**
 * How long a GreenDevil pickup keeps C->S 142 legal, in milliseconds.
 *
 * The reference grants `now + 10.0`. Each accepted scatter then *subtracts* 1.5 s from the
 * remaining window instead of resetting it, so a single pickup funds at most six scatters and
 * the window cannot be extended by using it.
 */
export const GREEN_DEVIL_WINDOW_MS = 10_000;

/** How much of the GreenDevil window one accepted scatter consumes. */
export const GREEN_DEVIL_SCATTER_COST_MS = 1500;

/**
 * An enemy pop is only credited within this Chebyshev distance, in pixels.
 *
 * The reference compares pixels: `max(abs(kp[0] - px), abs(kp[1] - py)) <= 96`. This used to be
 * 2 cells (80 px), which is *stricter* than the client: a legitimate pop between 81 and 96 px was
 * silently uncredited, so the killer saw no kill and the victim's report was discarded. Same
 * unit error as RESCUE_REACH_PX's 1.6-rounds-to-2, in the opposite direction and with the
 * opposite consequence.
 */
export const KILL_REACH_PX = 96;

/**
 * A teammate touch-rescue reaches this far, in pixels.
 *
 * The reference compares pixel positions directly (`max(abs(dx), abs(dy)) <= 64`) against the
 * rescuer's reported position. This used to be 2 *cells* with the comment "64 px / 40, rounded
 * up" -- but 64/40 is 1.6, and rounding it up to 2 widened the reach to 80 px. A quarter more
 * reach than the client believes it has is a rescue the client never offered.
 *
 * Kept in pixels so no conversion can round again; callers scale by CELL_SIZE_PX.
 */
export const RESCUE_REACH_PX = 64;

/** Cell size used to convert the pixel reach above. */
const CELL_SIZE_PX = 40;

/** A drill is one hit per this interval, matching the client's own animation gate. */
export const DRILL_INTERVAL_MS = 200;

/** A box may be pushed once per this interval (sub_4EE0B1 needs ~5 frames of walking). */
export const PUSH_INTERVAL_MS = 150;

/**
 * Size of the client's `CObjectInstanceMan` pool: 250 entries, 20 bytes each (`map+20016`).
 *
 * Every instId travels as a **u8**, so the wire can name 0..255 while the pool holds 250. Ids
 * 250..255 are therefore expressible but meaningless: the client has no 251st entry to point
 * at. The reference rejects them at all three entry points (spawn, box drop, pickup) instead of
 * letting a value the client cannot represent reach a lookup table.
 *
 * Without the bound a pickup for instId 251 would succeed against a drop the server happened to
 * file under that id, and the S->C 141 naming it would index off the end of every client's pool.
 * Note this is the *pool* cap, not the pre-assignment cap: `MAX_PREASSIGNED_INST` (125) is the
 * allocation limit within it, which is why the two numbers differ.
 */
export const MAX_INST_ID = 250;

/** A re-arm from C->S 109 is clamped here: the reference never lets a client park a live bomb. */
export const RE_FUSE_MAX_MS = 3000;

/** The kicker/sticker keeps 5 s of authority over a bomb it last touched. */
export const KICK_AUTHORITY_MS = 5000;

/** A dart throw keeps 5 s of authority, which is what lets the thrower pop someone else's bomb. */
export const DART_AUTHORITY_MS = 5000;

export interface PlacedBomb {
  readonly bombKey: number;
  readonly ownerSlot: number;
  row: number;
  col: number;
  readonly power: number;
  readonly shape: number;
  readonly lineDir: number;
  readonly solidSquare: boolean;
  readonly ringPower: number;
  readonly remote: boolean;
  /** Wall-clock deadline in ms, on the same timeline as `now`. */
  explodeAt: number;
  exploded: boolean;
  /** When it exploded, for the late-retransmit grace window; 0 while still live. */
  explodedAt: number;
  /** Set for a thrown bomb: the reference allows it to be repositioned freely by its reporter. */
  thrown: boolean;
  /**
   * A kicked bomb may be repositioned freely by its reporter, exactly like a thrown one.
   *
   * The reference tracks this as `sliding_dir != -1` and clears it on the first accepted
   * C->S 109. It is not cosmetic: a kick moves the bomb several cells to its rest position, so
   * the client's follow-up report names a cell far from where the bomb was *placed*. Without
   * the flag the distance test rejects that report and the bomb keeps its pre-kick cell, which
   * puts the explosion in the wrong place -- and the kick is the one action whose whole point
   * is to move the bomb.
   */
  sliding: boolean;
}

export interface BombPlacement {
  readonly bombKey: number;
  readonly ownerSlot: number;
  readonly row: number;
  readonly col: number;
  readonly power: number;
  readonly shape?: number;
  readonly lineDir?: number;
  readonly solidSquare?: boolean;
  readonly ringPower?: number;
  readonly remote?: boolean;
  readonly thrown?: boolean;
  /**
   * A thrown bomb's reported resting place and slide direction (C->S 107's 3-byte extension).
   *
   * The client does not send the destination as free text: it names the cell it believes the
   * bomb slid to and the direction it went, and the server checks that claim against its own
   * `slideDestination` before accepting it. Ignoring the extension -- which is what TS used to
   * do -- means a thrown bomb simply lands where it was placed, so a throw that crosses half the
   * map is either refused for being too far from the player or accepted at the wrong cell.
   */
  readonly throwTo?: { row: number; col: number; dir: number };
}

export interface RoundPlayer {
  readonly slot: number;
  readonly uid: number;
  readonly charId: number;
  readonly team: number;
  readonly loadout: PlayerLoadout;
  row: number;
  col: number;
  alive: boolean;
  /** In a bubble: cannot act, can still be rescued, dies only when the bubble is popped. */
  trapped: boolean;
  /** When the bubble started, for the timeout rule. 0 when not trapped. */
  trappedAt: number;
  /**
   * Whether `trappedAt` holds a real stamp.
   *
   * It used to be `trappedAt === 0` meaning "never stamped", which collides with a bubble that
   * forms at clock 0 -- reachable on the first tick of a round, and in every test that passes
   * `now = 0`. Such a bubble then never expired: `expireBubbles` skipped it on every pass, so
   * being trapped at t=0 was a safe hiding place that also stopped the round from ever being
   * decided. The stamp and its validity are two facts and are now stored as two fields.
   */
  trappedSince: boolean;
  /** Slot credited with the pop, or null for a timeout / NPC. */
  killedBy: number | null;
}

export class RoundError extends Error {}

/**
 * One match.
 *
 * The player cells are authoritative: a client's reported position is only ever used to
 * *validate* a request (is that bomb placement adjacent to you?), never as the source of
 * truth. Trusting a client position lets a player place bombs anywhere.
 */
export class Round {
  readonly players = new Map<number, RoundPlayer>();
  readonly bombs = new Map<number, PlacedBomb>();
  /** Drops pre-assigned at load time, keyed by cell. */
  drops!: DropPlan;
  readonly map: MapData;
  readonly itemSeed: number;
  /**
   * Pickup shuffle/dice stream, seeded as `item_seed ^ 0x9E3779B9`.
   *
   * The reference keeps this separate from the map-drop LCG: drops are planned once from
   * `item_seed`, while the scatter shuffle and the death-drop roll consume this stream as the
   * match runs. Sharing one generator would make the drop layout depend on how many scatters
   * had happened.
   *
   * `Math.random` rather than a reproducible LCG: the reference uses Python's `random.Random`,
   * whose Mersenne output is not something a client can predict anyway, and the authoritative
   * server is the only place the result is decided. `scatterCells` still takes an explicit rng
   * so tests can be deterministic.
   */
  private readonly pickupRngSeed: number;
  private pickupRngState: number;
  /** One uniform draw in [0, 1). Advances the stream, so the seed is load-bearing. */
  private pickupRng(): number {
    this.pickupRngState = (Math.imul(this.pickupRngState, 1664525) + 1013904223) >>> 0;
    return this.pickupRngState / 0x100000000;
  }
  /** Server-assigned keys start at 1 so that 0 stays usable as "none". */
  /**
   * `key` is a u16 on the wire and the client indexes its bomb table by it, so the counter has
   * to wrap rather than grow. Wrapping alone is not enough: the next key must also be free,
   * because a live bomb fifteen keys back would be silently overwritten in every client's table
   * the moment the counter came round again. The reference probes up to 0xFFFF times and gives
   * up loudly; so does this.
   */
  private allocBombKey(): number {
    for (let i = 0; i < 0xffff; i += 1) {
      const key = this.nextBombKey;
      this.nextBombKey = key >= 0xffff ? 1 : key + 1;
      const existing = this.bombs.get(key);
      if (existing === undefined || existing.exploded) return key;
    }
    throw new RoundError('bombKey space exhausted');
  }

  private nextBombKey = 1;

  /**
   * `CItemSpotOwner` ownership: instId -> owning slot, or absent when the item is on the ground.
   *
   * Spec L893 models the client's 250-entry pool (`map+20016`, 20 B per entry) whose `+4 ownerUid`
   * is compared before C->S 142 is honoured, with `0x80000000` meaning released. Tracking it here
   * is what stops a client scattering an item somebody else is holding -- without it any peer can
   * duplicate any pool item onto the floor.
   */
  private readonly pickedOwner = new Map<number, { slot: number; typeId: number }>();
  /**
   * `(slot, clientBombId)` -> the bomb it created, for idempotent retransmissions.
   *
   * Keyed by the *pair* because the client id is only unique within one client. The reference's
   * `predicted_bombs` is `Dict[Tuple[int,int], int]` for exactly this reason: keying by the id
   * alone lets two players who both start numbering at 1 collide, so the second player's first
   * bomb would be answered with the first player's -- a stale ack naming the wrong cell and
   * type, and no bomb of its own ever created.
   */
  private readonly bombsByRequest = new Map<string, PlacedBomb>();
  /** Box template that has been pushed away from its map position, keyed by its new cell. */
  /** Per-slot last push time, so a client cannot slide a box across the map in one batch. */
  private readonly lastPushAt = new Map<number, number>();
  /**
   * `slot` -> deadline until which C->S 142 is legal for that player.
   *
   * GreenDevil (`eff == 12`, sub_4ED954) is not a status: picking it up lets the client scatter
   * *carried* items for ten seconds and queues C->S 142 itself. The reference models the window
   * as `room.greendevil_allow[slot] = now + 10.0` and, crucially, spends 1.5 s of it per scatter
   * rather than resetting it (`allowed_until - 1.5`), so one pickup buys a bounded number of
   * scatters. Without the window any player could scatter any owned item at any time.
   */
  private readonly greenDevilUntil = new Map<number, number>();
  /** `(slot:useAction)` -> deadline for a granted use credit. */
  private readonly credits = new Map<string, number>();
  /** `(slot:typeId)` -> deadline for a request already deducted, so a retry is not double-charged. */
  private readonly preDeducted = new Map<string, number>();
  /** The round's own clock in ms, advanced by every state-changing call. */
  private clockMs = 0;
  /** Every unbroken box, keyed by cell. Lives here, not on the map: the map is shared. */
  private readonly liveBoxes = new Map<string, { row: number; col: number; name: string; hp: number }>();
  /** Per-slot last drill time, so a client cannot shred a StrongBox in one batch. */
  private readonly lastDrillAt = new Map<number, number>();
  /** Cached passable-tile direction table, built once because it never changes mid-round. */
  private readonly passable: Map<string, BlastTileDirections>;
  private readonly blastMap: BlastMap;

  /** Items, needed by the action handlers to resolve `fields[2]` use actions. */
  private readonly catalog: ItemCatalog;

  /**
   * Server-side fuse fallback, in ms (`--fuse-fallback`, default 3.5 s, `0` disables).
   *
   * Distinct from the client's own fuse: this is only what the server does when a bomb's owner
   * goes silent. See `FUSE_FALLBACK_MS`.
   */
  readonly fuseFallbackMs: number;

  /**
   * Server-side bubble backstop, in ms (`--bubble-timeout`, default 7.5 s, `0` disables).
   *
   * See `BUBBLE_BACKSTOP_MS` for why this is not the same clock as `BUBBLE_TIMEOUT_MS`.
   */
  readonly bubbleBackstopMs: number;

  constructor(init: {
    map: MapData;
    itemSeed: number;
    players: ReadonlyArray<{ slot: number; uid: number; charId: number; team: number; loadout: PlayerLoadout }>;
    catalog: ItemCatalog;
    fuseFallbackMs?: number;
    bubbleBackstopMs?: number;
  }) {
    this.fuseFallbackMs = init.fuseFallbackMs ?? FUSE_FALLBACK_MS;
    this.bubbleBackstopMs = init.bubbleBackstopMs ?? BUBBLE_BACKSTOP_MS;
    this.map = init.map;
    this.catalog = init.catalog;
    this.itemSeed = init.itemSeed >>> 0;
    this.pickupRngSeed = (this.itemSeed ^ 0x9e3779b9) >>> 0;
    this.pickupRngState = this.pickupRngSeed;
    for (const p of init.players) {
      const spawn = init.map.spawns[p.slot % Math.max(1, init.map.spawns.length)];
      const [px, py] = spawn === undefined ? [0, 0] : spawnPx(spawn);
      this.players.set(p.slot, {
        slot: p.slot,
        uid: p.uid,
        charId: p.charId,
        team: p.team,
        loadout: p.loadout,
        row: Math.floor(py / 40),
        col: Math.floor(px / 40),
        alive: true,
        trapped: false,
        trappedAt: 0,
        trappedSince: false,
        killedBy: null,
      });
    }
    this.passable = buildPassableTable(init.map);
    this.blastMap = {
      width: init.map.width,
      height: init.map.height,
      staticCells: init.map.staticCells,
      objectStaticCells: buildBlastBlockers(init.map),
    };
    this.drops = planMapDrops(init.map, init.catalog, this.itemSeed);
    // Every box on the map is live from the start; the drop plan only decides which of them
    // carry something. Seeding separately keeps "is there a box" and "does it drop" independent.
    for (const [key, box] of init.map.boxes) {
      this.liveBoxes.set(key, { row: box.row, col: box.col, name: box.name, hp: box.hp });
    }
  }

  get width(): number {
    return this.map.width;
  }

  get height(): number {
    return this.map.height;
  }

  /**
   * Cells that currently stop a blast: object statics plus every *unbroken* box.
   *
   * Driven by `liveBoxes`, not by `drops.boxItems`: a box with no pre-assigned drop is still a
   * box -- it blocks, it takes damage, and it breaks. Keying blocks off the drop table made
   * 49 of Camp01's 87 boxes pass-through geometry that no explosion could ever break.
   */
  private objectBlockers(): Set<string> {
    const out = new Set<string>(this.map.objectStaticCells);
    for (const key of this.liveBoxes.keys()) out.add(key);
    return out;
  }

  /**
   * Place a bomb on behalf of a player.
   *
   * Validation mirrors the client's own checks, in the order the reference applies them:
   * the requester must be alive and untrapped, the target cell must be in bounds and free of
   * blockers or other bombs, the player must be within one cell of the target, and the
   * player's live bomb count must be under their capacity. Skipping the last check is the
   * classic bug: a client can retransmit and exceed its own limit.
   */
  placeBomb(p: BombPlacement, now: number): PlacedBomb {
    const player = this.players.get(p.ownerSlot);
    if (player === undefined) throw new RoundError(`unknown slot ${p.ownerSlot}`);
    if (!player.alive) throw new RoundError('slot is dead');
    if (player.trapped) throw new RoundError('slot is trapped');
    if (p.row < 0 || p.row >= this.height || p.col < 0 || p.col >= this.width) {
      throw new RoundError('cell out of bounds');
    }
    // A duplicate request id is a retransmission: acknowledge the existing bomb, do not clone.
    //
    // `p.bombKey` here is the *client's* id (C->S 107's u32 bombId), used only for
    // de-duplication. It is not the wire key: sub_4EC331 assigns `bombKey` server-side and the
    // client patches its prediction (bombKey = -1) with whatever comes back in S->C 138. Reusing
    // the client's number would let two clients collide on a key, or let a crafted id collide
    // with an unrelated live bomb.
    const requestKey = `${p.ownerSlot}:${p.bombKey}`;
    const existing = this.bombsByRequest.get(requestKey);
    if (existing !== undefined) return existing;

    // A throw is the one placement that is *not* adjacent: the bomb leaves the player's hand and
    // the client reports where it came to rest. The reference splits the two paths at `is_throw`
    // and never applies the adjacency rule to the thrown destination.
    const throwTo = p.throwTo;
    if (throwTo !== undefined) {
      if (!player.loadout.punch && !player.loadout.hasStatus('superman', now)) {
        throw new RoundError('throw needs punch glove or superman');
      }
      if (throwTo.dir < 0 || throwTo.dir > 3) {
        // Name the value and the legal set. `dirName` is the reader DIR_NAMES never had:
        // without it the table was a declaration nothing consulted, and this message said only
        // "out of range" without saying of what -- the client's 3-byte extension is the one
        // place a direction arrives from outside, so it is the one place worth naming it.
        throw new RoundError(
          `throw direction out of range: got ${throwTo.dir} (${dirName(throwTo.dir)}), ` +
            `legal ${DIR_NAMES.map((n, i) => `${i}=${n}`).join(', ')}`,
        );
      }
      if (throwTo.row < 0 || throwTo.row >= this.height ||
          throwTo.col < 0 || throwTo.col >= this.width) {
        throw new RoundError('throw target out of bounds');
      }
      // The reported destination must be exactly where the server's own slide rules say a bomb
      // released from the placement cell would stop. Accepting the client's word would let it
      // teleport a bomb through a wall; refusing anything but the exact cell keeps the two
      // sides' physics identical without the client having to reimplement them perfectly.
      const rest = this.slideDestination(
        { row: p.row, col: p.col } as PlacedBomb, throwTo.dir,
      );
      if (rest.row !== throwTo.row || rest.col !== throwTo.col) {
        throw new RoundError(
          `throw target (${throwTo.row},${throwTo.col}) != slide rest (${rest.row},${rest.col})`,
        );
      }
      // A throw that does not leave the placement cell is not a throw: `slide_destination`
      // returns the origin when the very first step is blocked, and without this the client
      // could "throw" into a wall and get a placed bomb back -- the reference rejects exactly
      // this case (`(row2, col2) == (row, col)`) before it looks at the rest cell.
      if (throwTo.row === p.row && throwTo.col === p.col) {
        throw new RoundError('throw target did not leave the placement cell');
      }
      if (this.playersOn(throwTo.row, throwTo.col, p.ownerSlot)) {
        throw new RoundError('throw target has a player');
      }
    } else {
      const key = cellKey(p.row, p.col);
      if (this.map.staticCells.has(key)) throw new RoundError('cell is a static wall');
      if (this.bombsAt(p.row, p.col).length > 0) throw new RoundError('cell already has a bomb');
      if (Math.max(Math.abs(player.row - p.row), Math.abs(player.col - p.col)) > 1) {
        throw new RoundError('placement is not adjacent to the player');
      }
    }
    const dest = throwTo ?? { row: p.row, col: p.col };
    // A RemoteBomb (type 119) is sent as C->S 113 act=0 immediately followed, on the 200 ms flush,
    // by C->S 107|0x40. This *is* the credit's only consumer: without it the flag alone authorised
    // a remote bomb, so any client could send 107|0x40 forever without ever holding the item --
    // the charge was deducted but never checked, and the whole one-shot item was unlimited.
    // The reference consumes the credit before anything else (op107 L2675).
    if (p.remote === true && !this.consumeCredit(p.ownerSlot, USE_ACTION_REMOTE_BOMB, now)) {
      throw new RoundError('remote bomb needs an armed credit');
    }
    const live = this.liveBombCount(p.ownerSlot, p.remote === true);
    const cap = p.remote === true ? REMOTE_BOMB_POOL_CAP : player.loadout.bombs;
    if (live >= cap) throw new RoundError(`bomb pool full (${live}/${cap})`);

    const bomb: PlacedBomb = {
      bombKey: this.allocBombKey(),
      ownerSlot: p.ownerSlot,
      row: dest.row,
      col: dest.col,
      power: Math.max(1, Math.min(15, p.power)),
      shape: p.shape ?? 0,
      lineDir: p.lineDir ?? 0,
      solidSquare: p.solidSquare ?? false,
      ringPower: p.ringPower ?? 0,
      remote: p.remote === true,
      // `--fuse-fallback 0` (and `FUSE_FALLBACK_MS` set to 0) means "never fire on a timer", not
      // "fire on the next tick": `now + 0` made every silent bomb detonate the instant it was
      // placed, which is the opposite of disabling the fallback. `Infinity` is the value that
      // actually never comes due; a thrown bomb keeps its own arm delay.
      explodeAt: now + (p.thrown === true ? THROWN_FUSE_MS : (this.fuseFallbackMs > 0 ? this.fuseFallbackMs : Infinity)),
      exploded: false,
      explodedAt: 0,
      thrown: p.thrown === true,
      sliding: false,
    };
    this.bombs.set(bomb.bombKey, bomb);
    this.bombsByRequest.set(requestKey, bomb);
    return bomb;
  }

  liveBombCount(ownerSlot: number, remote = false): number {
    let n = 0;
    for (const b of this.bombs.values()) {
      if (b.ownerSlot === ownerSlot && !b.exploded && b.remote === remote) n++;
    }
    return n;
  }

  bombsAt(row: number, col: number): PlacedBomb[] {
    const out: PlacedBomb[] = [];
    for (const b of this.bombs.values()) {
      if (!b.exploded && b.row === row && b.col === col) out.push(b);
    }
    return out;
  }

  /**
   * Explode every bomb whose fuse has elapsed, chaining as the blast rules dictate.
   *
   * Returns the bombs that went off this tick, in ignition order, so the caller can broadcast
   * exactly one S->C per bomb rather than one per arm of the blast.
   */
  /**
   * Reap bombs that exploded longer ago than the retransmit grace window.
   *
   * The reference keeps a dead bomb for 5 s (`prune_dead_bombs(grace=5.0)`) so a late C->S 107
   * flush re-acks instead of allocating a duplicate. Without any pruning at all -- which is what
   * this used to do -- `bombs` grows for the whole round and `bombsByRequest` with it, and a
   * client that recycles an id after the bomb died would be answered with the corpse.
   */
  pruneDeadBombs(now: number): void {
    const stale: number[] = [];
    for (const [key, b] of this.bombs) {
      if (b.exploded && b.explodedAt > 0 && now - b.explodedAt >= BOMB_ACK_GRACE_MS) stale.push(key);
    }
    if (stale.length === 0) return;
    const gone = new Set(stale);
    for (const key of stale) this.bombs.delete(key);
    for (const [req, bomb] of this.bombsByRequest) {
      if (gone.has(bomb.bombKey)) this.bombsByRequest.delete(req);
    }
  }

  /**
   * The reference's periodic status sweep (`_on_status_tick`, emu_server.py:4400-4424).
   *
   * Every 0.25 s the reference drops timed statuses, dead bombs, expired use-credits and expired
   * pre-deductions, and prunes its predicted-bomb map. TS did the first two on every tick already
   * and handled the rest *lazily*: a credit or a pre-deduction was only reclaimed when the same
   * `(slot, key)` was next read, and `bombsByRequest` only when `bombs` exceeded 1024 entries. Lazy
   * reclamation is fine for correctness -- an expired entry behaves exactly like a missing one --
   * but it lets the maps grow with anything that is written once and never read again. `act=0`
   * writes a pre-deduction on every charged item use, so a long round accumulates one per use.
   *
   * This is a *sweep*, not a new authority: it deletes only entries whose deadline has already
   * passed, which is exactly what the lazy paths do on read.
   */
  statusTick(now: number): void {
    // The reference sweeps every player's timed statuses here (`expire_status` in the
    // `_on_status_tick` loop). The comment above used to claim this was already happening on
    // every tick; it was not -- `expireStatus` existed and was only ever reached lazily from
    // `hasStatus(name, now)`, so a status that expired while its owner was never queried stayed
    // in `flags` and `statusUntil` for the rest of the round. That is invisible on the wire
    // (nothing iterates `flags` to build a packet), so it is a state-hygiene fix, not a
    // behaviour one -- but the round is the authority for a player's status and it should not
    // hold a status that has already ended.
    for (const player of this.players.values()) expireStatus(player.loadout, now);
    for (const key of [...this.credits.keys()]) {
      const until = this.credits.get(key)!;
      if (until <= now) this.credits.delete(key);
    }
    for (const key of [...this.preDeducted.keys()]) {
      const until = this.preDeducted.get(key)!;
      if (until <= now) this.preDeducted.delete(key);
    }
    // The reference prunes its predicted-bomb map only past 1024 live bombs (emu_server.py:4415)
    // because the map exists to answer idempotent retransmits, and dropping entries early would
    // let a retransmit allocate a duplicate. Same threshold, same reason.
    if (this.bombs.size > STATUS_TICK_PRUNE_THRESHOLD) {
      for (const [key, bomb] of [...this.bombsByRequest]) {
        if (!this.bombs.has(bomb.bombKey)) this.bombsByRequest.delete(key);
      }
    }
  }

  tickExplosions(now: number): PlacedBomb[] {
    const due = [...this.bombs.values()].filter((b) => !b.exploded && b.explodeAt <= now);
    if (due.length === 0) return [];

    const seeds: BlastBomb[] = due.map((b) => ({
      bombKey: b.bombKey,
      row: b.row,
      col: b.col,
      power: b.power,
      shape: b.shape,
      lineDir: b.lineDir,
      solidSquare: b.solidSquare,
      ringPower: b.ringPower,
    }));
    const others = new Map<string, BlastBomb>();
    for (const b of this.bombs.values()) {
      if (b.exploded || due.includes(b)) continue;
      others.set(cellKey(b.row, b.col), {
        bombKey: b.bombKey,
        row: b.row,
        col: b.col,
        power: b.power,
        shape: b.shape,
        lineDir: b.lineDir,
        solidSquare: b.solidSquare,
        ringPower: b.ringPower,
      });
    }
    const result = computeBlast(seeds, others, { ...this.blastMap, objectStaticCells: this.objectBlockers() }, this.passable);

    const ignited: PlacedBomb[] = [];
    for (const key of result.ignitedKeys) {
      const bomb = this.bombs.get(key);
      if (bomb === undefined || bomb.exploded) continue;
      bomb.exploded = true;
      bomb.explodedAt = now;
      ignited.push(bomb);
    }
    // Apply kills and box damage only after every bomb has expanded: a box that is destroyed
    // mid-expansion would otherwise stop shielding a bomb behind it, which the reference does
    // not do (sub_4E6AB4 handles visited==2 last).
    this.applyFlames(flameCells(result), result, now);
    // The reference prunes here too, at a *lower* threshold than the status tick
    // (`len(room.bombs) > 512`, emu_server.py:2887) and only after a blast, because that is the
    // one path that can push the map past it in a single event. Its tick uses 1024. Two sites,
    // two thresholds -- the port had neither, so `bombsByRequest` could only be reclaimed on the
    // 20 Hz tick and never during a busy exchange. Keeping both matters: the blast path is the
    // one that actually allocates in bulk (a chain detonation allocates every ignited key at
    // once), and the tick is a backstop for everything else.
    if (this.bombs.size > BLAST_PRUNE_THRESHOLD) {
      this.pruneDeadBombs(now);
      for (const [req, bomb] of [...this.bombsByRequest]) {
        if (!this.bombs.has(bomb.bombKey)) this.bombsByRequest.delete(req);
      }
    }
    return ignited;
  }

  /**
   * Apply one flame wave: every hit blocker loses exactly 1 HP, players in flame die.
   *
   * `visited == 2` is a *set*, so a box touched by three arms of the same blast -- or by two
   * chained bombs in one wave -- still takes a single point. Applying damage per flame cell
   * instead would make a power-5 cross shred a StrongBox01 in one shot.
   *
   * Damage is dealt only after the whole expansion finished: a box destroyed mid-expansion
   * would stop shielding the bomb behind it, which the reference does not do.
   */
  private applyFlames(
    flames: ReadonlySet<string>,
    result: { visited: ReadonlyMap<string, number> },
    now: number,
  ): void {
    // Every state change advances the round's own clock, so the status and bubble timestamps
    // below are compared against the same time base the caller used.
    this.clockMs = now;
    for (const [key, value] of result.visited) {
      if (value !== 2) continue;
      this.damageBoxAt(key, 1);
    }
    for (const player of this.players.values()) {
      if (!player.alive) continue;
      if (!flames.has(cellKey(player.row, player.col))) continue;
      // A flame hit does not kill: it traps the player in a bubble, which is what gives them a
      // chance to be rescued. Only an un-rescued bubble (or an explicit enemy pop) becomes a
      // death, and that decision is made later by `popTrapped`.
      if (player.loadout.hasStatus('shield', this.clockMs)) {
        player.loadout.clearStatus('shield');
        continue;
      }
      player.trapped = true;
      player.trappedAt = this.clockMs;
      player.trappedSince = true;
    }
  }

  /**
   * sub_45DA62 / sub_45DB25: take HP off the box on a cell, breaking it at zero.
   *
   * The drop leaves only on the breaking hit, and the box stays in `boxItems` (and therefore in
   * the blocker set) until then -- that is the whole point of a strong box: it keeps shielding
   * the cell behind it for as many waves as it has HP.
   */
  private damageBoxAt(key: string, amount: number): boolean {
    const box = this.liveBoxes.get(key);
    if (box === undefined) return false;
    // `max(0, ...)` as `damage_box` does: the box is deleted on the breaking hit either way, so
    // a negative HP is unobservable today -- but `boxHpAt` reads this field and a future caller
    // with amount > 1 would report a negative "remaining HP" instead of 0.
    box.hp = Math.max(0, box.hp - Math.max(1, amount));
    if (box.hp > 0) return false;
    this.liveBoxes.delete(key);
    // The drop leaves only now, on the breaking hit: `break_box` (emu_server.py:675-683) pops the
    // box and then calls `spawn_item` with the pre-assigned pool entry. Deleting the entry without
    // spawning the item loses it -- the cell then holds nothing, `pickup` finds no `groundItems`
    // record and returns null, so the drop exists on the client (it mirrors it from `itemSeed`
    // when S->C 154 arrives) but can never be picked up or scattered server-side.
    const pre = this.drops.boxItems.get(key);
    this.drops.boxItems.delete(key);
    if (pre !== undefined) this.spawnBoxDrop(pre, key);
    return true;
  }

  /**
   * `spawn_item` (emu_server.py:657-667) for a box's pre-assigned drop.
   *
   * Both of the reference's rejections are kept, in its order: a pool id outside `0..MAX_INST_ID`
   * is not a real instance, and a cell that already holds an item keeps the old one -- the fresh
   * drop is *dropped on the floor*, not swapped in. The second case is unreachable on real data
   * because a live box makes `isSolid` true so nothing can be scattered onto its cell, but the
   * reference's order decides which item survives if that ever changes.
   */
  private spawnBoxDrop(pre: PreAssignedItem, key: string): void {
    if (pre.instId < 0 || pre.instId >= MAX_INST_ID) return;
    if (this.drops.groundItems.has(key)) return;
    this.drops.groundItems.set(key, { instId: pre.instId, typeId: pre.typeId });
  }

  /**
   * C->S 123: the drill damages an adjacent box by one point.
   *
   * Unlike a blast this is a direct hit, so it is a request that must be validated: the cell has
   * to hold a box, the player has to be next to it, and the direction nibble has to agree with
   * where the player actually stands.
   */
  /**
   * Every typeId the item table maps to `USE_ACTION_DRILL`, plus the literal 118.
   *
   * The reference asks the catalog (`use_action_type_ids(USE_ACTION_DRILL, {TYPE_ID_DRILL})`,
   * emu_server.py:3166-3167) rather than hardcoding one id, because a build can map the action to
   * more than one item row. The literal is the fallback when the catalog is absent, same as the
   * reference's `if catalog is not None else {TYPE_ID_DRILL}`.
   */
  private drillTypes(): ReadonlySet<number> {
    return this.catalog.useActionTypeIds(USE_ACTION_DRILL, [TYPE_ID_DRILL]);
  }

  drillBox(
    slot: number,
    req: { row: number; col: number; direction: number },
    now: number,
  ): { row: number; col: number; direction: number; destroyed: boolean; remainingHp: number } | null {
    const player = this.players.get(slot);
    if (player === undefined || !player.alive || player.trapped) return null;
    if (!this.inBounds(req.row, req.col)) throw new RoundError('drill out of bounds');
    if (!this.liveBoxes.has(cellKey(req.row, req.col))) throw new RoundError('no box on that cell');
    if (Math.abs(player.row - req.row) + Math.abs(player.col - req.col) > 1) {
      throw new RoundError('drill target is not adjacent');
    }
    if (req.direction < 0 || req.direction > 3) throw new RoundError('drill direction out of range');
    const last = this.lastDrillAt.get(slot);
    if (last !== undefined && now - last < DRILL_INTERVAL_MS) throw new RoundError('drilling too fast');

    // Charge the drill BEFORE the box is damaged, and record the pre-deduction.
    //
    // The client's own line for a drill is C->S 123 *then* 113 act=0 (sub_44B65D runs inside
    // sub_586205, which sends 123 immediately; sub_44E498 then sends act=0). So 123 must take the
    // charge and mark `preDeducted`, or the trailing act=0 charges the same drill a second time.
    // The reference does exactly this (emu_server.py:3166-3182): look for an existing
    // `(slot, drillTypeId)` pre-deduction and drop it if found (a retransmitted 123 must not
    // charge twice), otherwise consume one and record the key so the trailing act=0 is free.
    //
    // Without this the drill cost nothing: `preDeducted` was never written anywhere, so
    // `alreadyPre` in spendActive was always false.
    let droppedPre: string | null = null;
    for (const tid of this.drillTypes()) {
      const k = `${slot}:${tid}`;
      if ((this.preDeducted.get(k) ?? 0) > now) { droppedPre = k; break; }
    }
    if (droppedPre === null) {
      const before = player.loadout.activeType;
      if (!consumeActive(player.loadout, this.drillTypes(), 1)) {
        throw new RoundError('no Drill for this drill request');
      }
      // Key by the type actually consumed, so the trailing act=0 (t1 == used_type) matches.
      this.preDeducted.set(`${slot}:${before}`, now + CREDIT_TTL_MS);
    } else {
      this.preDeducted.delete(droppedPre);
    }
    this.lastDrillAt.set(slot, now);

    const key = cellKey(req.row, req.col);
    const destroyed = this.damageBoxAt(key, 1);
    // A surviving box has any stray ground item cleared: the client plays the "damaged" anim and
    // would otherwise leave an item floating on a cell it still treats as solid. This is
    // `emu_server.py:3185-3190` verbatim -- `item_cells.pop` on the `not destroyed` branch only,
    // because on the breaking hit `break_box` has just spawned the pre-assigned drop and the
    // client mirrors that same drop from `itemSeed` when S->C 154 arrives (:3186-3187, "never
    // delete that fresh drop!"). Clearing on the destroying path was the trap, not clearing here.
    if (!destroyed) this.drops.groundItems.delete(key);
    return {
      row: req.row,
      col: req.col,
      direction: req.direction,
      destroyed,
      remainingHp: destroyed ? 0 : (this.liveBoxes.get(key)?.hp ?? 0),
    };
  }

  /** Remaining HP of the box on a cell, or 0 when there is no box. */
  boxHpAt(row: number, col: number): number {
    return this.liveBoxes.get(cellKey(row, col))?.hp ?? 0;
  }

  /** Whether an unbroken box occupies a cell. */
  hasBox(row: number, col: number): boolean {
    return this.liveBoxes.has(cellKey(row, col));
  }

  /**
   * Pop a trapped player's bubble: this is the only path from "trapped" to "dead".
   *
   * `killer` is the slot credited with the pop and is null for a timeout or an NPC. The
   * reference validates that an enemy killer was genuinely close (<= 96 px) and genuinely an
   * enemy; anything else degrades to "timeout" rather than inventing a killer.
   *
   * Note that a *rejected* killer does not reject the death. The client reports act=4 and the
   * reference kills the victim either way, crediting nobody when the report does not hold up --
   * and it does so even for an untrapped victim, because the ghost-contact path reaches act=4
   * without ever passing through a bubble. Being strict here would leave those clients alive.
   */
  popTrapped(
    slot: number,
    killer: number | null,
    now: number,
    report?: readonly DropEntry[],
  ): DeathResult {
    const player = this.players.get(slot);
    if (player === undefined || !player.alive) return { ok: false, landed: [] };
    if (killer !== null && !player.trapped) return this.killUncredited(slot, now, report);
    if (killer !== null) {
      const k = this.players.get(killer);
      const valid =
        k !== undefined && k.alive && !k.trapped && killer !== slot &&
        this.effectiveTeam(killer) !== this.effectiveTeam(slot) &&
        Math.max(Math.abs(k.row - player.row), Math.abs(k.col - player.col)) * CELL_SIZE_PX
          <= KILL_REACH_PX;
      if (!valid) killer = null;
    }
    void now;
    player.trapped = false;
    player.alive = false;
    player.killedBy = killer;
    return this.finishDeath(player, report);
  }

  /**
   * Kill a player who was never in a bubble, with no killer credit.
   *
   * This is the ghost-contact and NPC-death shape: act=4 arrives naming a killer, but the victim
   * was never trapped, so the reference treats it as an uncredited death rather than trusting
   * the claim. Serves as the single place that decides "this slot is gone" for that case.
   */
  private killUncredited(
    slot: number,
    now: number,
    report?: readonly DropEntry[],
  ): DeathResult {
    const player = this.players.get(slot);
    if (player === undefined || !player.alive) return { ok: false, landed: [] };
    void now;
    player.trapped = false;
    player.alive = false;
    player.killedBy = null;
    return this.finishDeath(player, report);
  }

  /**
   * Scatter whatever the dead player carried, using the client's report when there is one.
   *
   * Two branches on purpose, exactly as `_pop_trapped_player` splits on `client_drops`:
   *  - a report means act=4, so the client already chose the cells and only the server's
   *    validation is needed (`deathDrops`);
   *  - no report means the bubble timed out server-side, and only then does the server roll
   *    `pickupChance` itself (`scatterOnDeath`).
   * Rolling the dice *as well as* honouring the report would drop items the client never
   * scattered, which every peer would then try to spawn.
   */
  private finishDeath(player: RoundPlayer, report?: readonly DropEntry[]): DeathResult {
    if (report !== undefined) {
      player.trapped = false;
      player.loadout.activeType = -1;
      player.loadout.activeCount = 0;
      return { ok: true, landed: this.deathDrops(player.slot, report) };
    }
    this.scatterOnDeath(player);
    return { ok: true, landed: [] };
  }

  /**
   * A bubble escaped alive: by the player's own needle, a teammate's touch, or a couple needle.
   *
   * The reference requires that a teammate rescue actually come from a living, untrapped
   * same-team player within 64 px -- a client cannot rescue itself by naming itself.
   */
  escapeTrapped(
    slot: number,
    init: { rescuer?: number | null; now: number },
  ): { ok: boolean; reason?: string } {
    const player = this.players.get(slot);
    if (player === undefined || !player.alive || !player.trapped) {
      return { ok: false, reason: 'not trapped' };
    }
    const rescuer = init.rescuer ?? null;
    if (rescuer !== null) {
      const r = this.players.get(rescuer);
      const valid =
        r !== undefined && r.alive && !r.trapped && rescuer !== slot &&
        this.effectiveTeam(rescuer) === this.effectiveTeam(slot) &&
        Math.max(Math.abs(r.row - player.row), Math.abs(r.col - player.col)) * CELL_SIZE_PX
          <= RESCUE_REACH_PX;
      if (!valid) return { ok: false, reason: 'rescuer is not a valid teammate in reach' };
    }
    player.trapped = false;
    player.trappedAt = 0;
    player.trappedSince = false;
    void init.now;
    return { ok: true };
  }

  /**
   * Grant a short-lived use credit for an action item.
   *
   * The client sends C->S 113 act=0 to *use* the item and then, on a 200 ms flush, the action it
   * enables (C->S 120 for a dart, C->S 107|0x40 for a remote bomb). The two arrive as separate
   * packets, so the server has to remember that this slot is allowed to do the second one.
   * Without the credit the later packet is indistinguishable from a client that never had the
   * item.
   */
  grantCredit(slot: number, useAction: number, now: number): void {
    this.credits.set(`${slot}:${useAction}`, now + CREDIT_TTL_MS);
  }

  /** Spend a credit, or report that the slot never had one. */
  consumeCredit(slot: number, useAction: number, now: number): boolean {
    const key = `${slot}:${useAction}`;
    const until = this.credits.get(key);
    if (until === undefined || until <= now) {
      this.credits.delete(key);
      return false;
    }
    this.credits.delete(key);
    return true;
  }

  /** Whether a credit is still live, without spending it. */
  hasCredit(slot: number, useAction: number, now: number): boolean {
    const until = this.credits.get(`${slot}:${useAction}`);
    return until !== undefined && until > now;
  }

  /**
   * C->S 113 act=0: consume the active or cash charges the client claims it spent.
   *
   * The reference is all-or-nothing: if the slot cannot pay for every requested charge, nothing
   * happens at all -- not a partial spend, and not a granted credit. A `pre_deducted` marker
   * covers the legitimate case where the same request is retransmitted.
   */
  spendActive(
    slot: number,
    req: { activeUsed: number; typeId: number; cashUsed: number },
    now: number,
    persistCash?: (remaining: number, previous: number) => void,
  ): { ok: boolean; reason?: string; useAction: number; shieldMs: number } {
    const player = this.players.get(slot);
    if (player === undefined || !player.alive) {
      return { ok: false, reason: 'no such live slot', useAction: -1, shieldMs: 2000 };
    }
    const preKey = `${slot}:${req.typeId}`;
    const alreadyPre = (this.preDeducted.get(preKey) ?? 0) > now;
    const item = this.catalog.get(req.typeId);
    const useAction = item?.fields[2] ?? -1;
    // `fields[3]` is the shield's duration in ms (sub_586205's f2=29 item). The reference reads
    // it here and stores it for act=10 to consume; a hardcoded 2000 would silently mis-time
    // every shield whose table row disagrees with the default.
    const shieldMs = item?.fields[3] ?? 2000;

    if (req.cashUsed > 0 && !alreadyPre) {
      const have = player.loadout.cashItems.get(req.typeId) ?? 0;
      if (have < req.cashUsed) {
        return { ok: false, reason: `cash ${have} < ${req.cashUsed}`, useAction, shieldMs };
      }
    }
    if (req.activeUsed > 0 && !alreadyPre &&
        (player.loadout.activeType < 0 || player.loadout.activeType !== req.typeId || player.loadout.activeCount < req.activeUsed)) {
      return { ok: false, reason: 'active charges insufficient', useAction, shieldMs };
    }
    // Persist only after all affordability checks, but before changing the loadout or the
    // pre-deduction marker. A failed SQLite write must not consume an item in memory while
    // granting no action and leaving the durable inventory untouched.
    if (req.cashUsed > 0) {
      const current = player.loadout.cashItems.get(req.typeId) ?? 0;
      persistCash?.(alreadyPre ? current : current - req.cashUsed, current);
    }
    if (req.activeUsed > 0 && !alreadyPre) {
      consumeActive(player.loadout, new Set([req.typeId]), req.activeUsed);
    }
    if (alreadyPre) this.preDeducted.delete(preKey);
    if (req.cashUsed > 0 && !alreadyPre) {
      player.loadout.cashItems.set(req.typeId, (player.loadout.cashItems.get(req.typeId) ?? 0) - req.cashUsed);
    }
    return { ok: true, useAction, shieldMs };
  }

  /**
   * Pop every bubble that has been waiting too long.
   *
   * A trapped player who is neither rescued nor popped still dies; without this a bubble is a
   * safe hiding place. The reference arms a timer when the bubble starts and kills on expiry
   * with no killer credit.
   *
   * The duration used to be the reference's 7.5 s backstop because the two looked like
   * competing readings of one constant. They are not: `200 tick` is the client's own timeout and
   * `--bubble-timeout` is the server's backstop for a player who never reports. Both are now
   * modelled -- this method applies the client timeout, `BUBBLE_BACKSTOP_MS` applies the rest.
   */
  expireBubbles(now: number): number[] {
    this.clockMs = now;
    const expired: number[] = [];
    // Two clocks, and they are not interchangeable.
    //
    // `BUBBLE_TIMEOUT_MS` is the client's `>=200 tick` rule: pop at the moment the client would.
    // `bubbleBackstopMs` is the reference's server-side timer for a player who never reports
    // (`--bubble-timeout`, :3354-3371, spec L1135). Whichever elapses first ends the bubble.
    //
    // The backstop cannot be shorter than the client rule in practice (7.5 s vs 6.667 s) but it
    // is NOT dead code: an operator who raises `--bubble-timeout` past 6.667 s still relies on
    // the client rule, and one who sets it *below* that gets a server pop the client has not
    // reached yet. Both are the operator's choice and both are honoured here. `0` disables the
    // backstop, leaving only the client rule.
    const backstop = this.bubbleBackstopMs;
    for (const [slot, p] of [...this.players].sort((a, b) => a[0] - b[0])) {
      if (!p.alive || !p.trapped) continue;
      if (!p.trappedSince) continue; // never stamped: not a real bubble
      const age = now - p.trappedAt;
      const byClient = age >= BUBBLE_TIMEOUT_MS;
      const byBackstop = backstop > 0 && age >= backstop;
      if (!byClient && !byBackstop) continue;
      expired.push(slot);
      this.popTrapped(slot, null, now);
    }
    return expired;
  }

  /**
   * Release every per-slot structure a departing player held.
   *
   * `leave_room` (emu_server.py L4752-4785) does this for exactly one reason, and it is the
   * reason a slot number is a dangerous key: every one of these maps is keyed by `slot`, so the
   * next player to occupy that slot *inherits* whatever the previous holder left behind. The
   * concrete harm is pool ownership -- `pickedOwner` grants C->S 142 permission by slot number,
   * so a newcomer to slot 3 could scatter an item the old slot 3 was carrying, and the real
   * owner can never reclaim it. Bombs are the other visible one: a live bomb still counts
   * against the pool and still explodes.
   *
   * Returns the pool instances that were released, so a caller can report them if it wants to.
   */
  releaseSlot(slot: number): number[] {
    this.players.delete(slot);
    const released: number[] = [];
    for (const [instId, owner] of [...this.pickedOwner]) {
      if (owner.slot === slot) {
        this.pickedOwner.delete(instId);
        released.push(instId);
      }
    }
    for (const [key, bomb] of [...this.bombs]) {
      if (bomb.ownerSlot === slot) this.bombs.delete(key);
    }
    for (const [requestKey, bomb] of [...this.bombsByRequest]) {
      if (bomb.ownerSlot === slot) this.bombsByRequest.delete(requestKey);
    }
    this.lastDrillAt.delete(slot);
    this.lastPushAt.delete(slot);
    this.greenDevilUntil.delete(slot);
    // Also keyed `"slot:useAction"`. The reference releases it (leave_room L4774-4776) so a
    // newcomer cannot spend the predecessor's armed Dart or RemoteBomb; the TTL alone would let
    // them within two seconds of a disconnect.
    for (const key of [...this.credits.keys()]) {
      if (key.startsWith(`${slot}:`)) this.credits.delete(key);
    }
    // Keyed `"slot:typeId"` rather than by slot, so it needs a prefix sweep.
    for (const key of [...this.preDeducted.keys()]) {
      if (key.startsWith(`${slot}:`)) this.preDeducted.delete(key);
    }
    return released;
  }

  /** Slots still alive, in slot order. The reference's `alive_slots()`. */
  aliveSlots(): number[] {
    return [...this.players.values()].filter((p) => p.alive).map((p) => p.slot).sort((a, b) => a - b);
  }

  /** Slots currently in a bubble, in slot order. */
  trappedSlots(): number[] {
    return [...this.players.values()].filter((p) => p.alive && p.trapped).map((p) => p.slot).sort((a, b) => a - b);
  }

  /** Move a player's reported position, clamped to the grid. */
  /**
   * sub_44B432: pixel space to grid space, `row = (py-15)//40`, `col = (px+20)//40`.
   *
   * Neither offset is a rounding detail -- the avatar sprite is not centred on its cell. Dropping
   * them (a plain `py/40`) shifts the cell by up to one in each axis for a large band of
   * coordinates, and every proximity rule reads the cell, so the error surfaces as a placement
   * or rescue that is refused where the client's own view says it should be allowed.
   *
   * The clamp is sub_44B432's own, kept here so a coordinate off the top or left edge cannot
   * index the grid from the wrong end.
   */
  cellOfPx(px: number, py: number): { row: number; col: number } {
    return {
      row: Math.max(0, Math.min(GRID_ROWS - 1, Math.floor((py - 15) / 40))),
      col: Math.max(0, Math.min(GRID_COLS - 1, Math.floor((px + 20) / 40))),
    };
  }

  /**
   * sub_44B432's companion predicate: is a live player standing on this cell?
   *
   * This is the port of the reference's `occupied_by_player` (`emu_server.py:706-712`), and it
   * is the *only* copy of the rule. Its three callers are exactly the reference's three:
   * op107's throw destination (`:2720`), op110's push destination (`:3017`) and the scatter
   * target (`:3391`). Two of them used to scan `players` inline instead, which is how a fix
   * applied to one silently misses the others -- the push path was additionally excluding the
   * pusher and the others were not, a difference nobody could see from either call site.
   *
   * `excludeSlot` is not a convenience -- the reference passes the acting player on the throw and
   * push sites, because a player is always standing on *some* cell and the target is checked
   * against everyone else. Scatter passes nothing: an item must not land under anyone, the
   * scatterer included. A dead player occupies nothing, and neither does a slot that is not in
   * the reference's `members` map -- both of those live in `alive`, since `Round.players` only
   * ever holds members of this round.
   *
   * The comparison is on `row`/`col`, which were produced by `cellOfPx` and therefore already
   * clamped: a player who reported an out-of-map pixel position occupies the edge cell, exactly
   * as the reference's clamped `cell_of_px` makes them.
   */
  playersOn(row: number, col: number, excludeSlot?: number): boolean {
    for (const p of this.players.values()) {
      if (p.slot === excludeSlot) continue;
      if (!p.alive) continue;
      if (p.row === row && p.col === col) return true;
    }
    return false;
  }

  setPosition(slot: number, row: number, col: number): void {
    const player = this.players.get(slot);
    if (player === undefined) return;
    player.row = Math.max(0, Math.min(this.height - 1, row));
    player.col = Math.max(0, Math.min(this.width - 1, col));
  }

  /**
   * sub_4E10A1: may a scattered item land on this cell?
   *
   * In bounds, not solid, no ground item, no bomb, and nobody standing there. Spec L893 requires
   * the target to satisfy every one of these; a scatter into a wall would place an item no client
   * can ever reach, and one onto a live player would drop it at their feet for a free pickup.
   */
  canScatterTo(row: number, col: number): boolean {
    // Bounds come from the *fixed* grid, not the map: the reference's `_valid_scatter_cell`
    // (emu_server.py:3383) tests `0 <= row < GRID_ROWS and 0 <= col < GRID_COLS`, the same
    // constants `cell_of_px` clamps with. `Room.spawn_item` (:660) uses them too. Every shipped
    // map is 15x13 so the two agree on real data, but a larger map would let an item scatter to
    // a cell the client's fixed grid does not have.
    if (row < 0 || col < 0 || row >= GRID_ROWS || col >= GRID_COLS) return false;
    if (this.isSolid(row, col)) return false;
    const key = cellKey(row, col);
    if (this.drops.groundItems.has(key)) return false;
    if (this.bombsAt(row, col).length > 0) return false;
    // sub_4E10A1 also runs `passable_entry_ok(row, col, mask="walk")`, i.e. the tile's walk
    // direction bytes: a directional tile whose four walk bits are all clear cannot be entered
    // from anywhere, so an item dropped there is stranded exactly as in a wall. Dropping still
    // goes through when the tile is not directional, which is almost every tile.
    const tile = this.passable.get(key);
    if (tile !== undefined && tile.directional && !(tile.walkDirs ?? ALL_DIRS).some(Boolean)) {
      return false;
    }
    if (this.playersOn(row, col)) return false;
    return true;
  }

  /**
   * sub_4E154E + sub_4E1377: the cells a scatter may pick from, col-major then shuffled.
   *
   * The shuffle is not decoration. Candidate cells are collected in col-major order, so without
   * it every scatter from the same cell would land in the same place and players would learn to
   * predict -- and camp -- the drop point. `rng` is injected so the order is reproducible in
   * tests.
   */
  scatterCells(centerRow: number, centerCol: number, limit: number, rng: () => number): { row: number; col: number }[] {
    if (limit <= 0) return [];
    const cands: { row: number; col: number }[] = [];
    // Col-major over the *fixed* grid, exactly as the reference enumerates CGameMap
    // (emu_server.py:3401-3402: `for cc in range(GRID_COLS): for rr in range(GRID_ROWS)`).
    // Using the map size here would enumerate cells the client's grid does not have.
    for (let c = 0; c < GRID_COLS; c++) {
      for (let r = 0; r < GRID_ROWS; r++) {
        if (r === centerRow && c === centerCol) continue;
        if (this.canScatterTo(r, c)) cands.push({ row: r, col: c });
      }
    }
    for (let i = 1; i < cands.length; i++) {
      const j = Math.floor(rng() * (i + 1));
      const t = cands[i]!;
      cands[i] = cands[j]!;
      cands[j] = t;
    }
    return cands.slice(0, limit);
  }

  /**
   * The longest legitimate dart throw, in pixels.
   *
   * The reference hardcodes `dist > 13 * 40` because its one known map was 13 rows; deriving it
   * from the map keeps bigger maps throwable and keeps the bound meaningful. A distance past the
   * far corner cannot be a real throw.
   */
  maxDartDistance(): number {
    return Math.max(this.map.width, this.map.height) * 40;
  }

  /**
   * Who owns pool instance `instId`, or null when it is on the ground / never held.
   *
   * Spec L893: C->S 142 is honoured only when `picked_owner[instId] == slot`. The check is the
   * whole defence against a client scattering a peer's item.
   */
  ownerOfPoolItem(instId: number): number | null {
    const entry = this.pickedOwner.get(instId);
    return entry === undefined ? null : entry.slot;
  }

  /**
   * The pool entry an instance resolves to, with its `f7` retention flag.
   *
   * Spec: `sub_586BC9`/`sub_586C9A` only ever release items whose `f7 == 0`. Equipment such as
   * RedDevil (112) or Lucci/Treasure is `f7 = 1` and must survive death, so a scatter naming one
   * has to be refused even when the sender really does own it.
   */
  /**
   * Open a GreenDevil scatter window for a slot, as `apply_pickup`'s `greendevil_scatter` does.
   *
   * Called on pickup, not on request: the window is what *authorises* C->S 142, so it has to be
   * granted by the item rather than asked for by the client.
   */
  grantGreenDevil(slot: number, now: number): void {
    this.greenDevilUntil.set(slot, now + GREEN_DEVIL_WINDOW_MS);
  }

  /** Whether a slot currently holds a live GreenDevil scatter window. */
  hasGreenDevil(slot: number, now: number): boolean {
    return (this.greenDevilUntil.get(slot) ?? 0) > now;
  }

  /**
   * Spend one scatter's worth of the window.
   *
   * Subtracted from the existing deadline rather than recomputed from `now`, so a scatter never
   * extends the window. The reference notes the same thing about its own rate limit: the earlier
   * `min(allowed_until, now + 1.5)` never throttled a fresh window and could extend an
   * almost-expired one, which is why it is `allowed_until - 1.5`.
   */
  spendGreenDevil(slot: number): void {
    const until = this.greenDevilUntil.get(slot);
    if (until === undefined) return;
    this.greenDevilUntil.set(slot, Math.max(0, until - GREEN_DEVIL_SCATTER_COST_MS));
  }

  scatterCandidate(instId: number, slot: number, catalog: ItemCatalog): { typeId: number } | null {
    const entry = this.pickedOwner.get(instId);
    if (entry === undefined || entry.slot !== slot) return null;
    const attr = catalog.get(entry.typeId);
    if (attr === undefined) return null;
    if ((attr.fields[7] ?? 0) !== 0) return null;
    return { typeId: entry.typeId };
  }

  /**
   * Put a held pool instance back on the ground, releasing ownership (the reference's
   * `spawn_item` + `sub_586BC9` pair). Returns false when the cell is unusable, leaving
   * ownership untouched so the caller can try elsewhere.
   *
   * Both scatter paths need this: a death drop and a C->S 142 GreenDevil scatter. Without it
   * ownership was released -- so the item could no longer be picked up by anyone -- but nothing
   * appeared on the ground, and the item left the match while every client was told it had been
   * scattered to a cell that stayed empty.
   */
  dropOnGround(instId: number, slot: number, row: number, col: number): boolean {
    const entry = this.pickedOwner.get(instId);
    if (entry === undefined || entry.slot !== slot) return false;
    // `_respawn_dropped_item` refuses `fields[7] != 0` before the cell test: sub_586BC9 only
    // ever releases droppable items, so equipment such as RedDevil never leaves its owner even
    // when the client asks. Without this an act=4 report could strip a RedDevil.
    if ((this.catalog.get(entry.typeId)?.fields[7] ?? 0) !== 0) return false;
    if (!this.canScatterTo(row, col)) return false;
    this.pickedOwner.delete(instId);
    this.drops.groundItems.set(cellKey(row, col), { instId, typeId: entry.typeId });
    return true;
  }

  /**
   * Release pool ownership without touching any stat (sub_586C9A writes `ownerUid = 0x80000000`).
   *
   * Returns false when the slot does not own the instance, so callers cannot silently release
   * somebody else's item.
   */
  releaseInstance(instId: number, slot: number): boolean {
    if (this.pickedOwner.get(instId)?.slot !== slot) return false;
    this.pickedOwner.delete(instId);
    return true;
  }

  /**
   * Drop everything the dying player was carrying, then clear the held active item.
   *
   * The reference's `_pop_trapped_player` walks every pool instance the victim owns and, for
   * each one that is scattershot-eligible (`fields[7] == 0`), rolls the item table's
   * `pickupChance` -- a 60% default -- and drops the survivors onto shuffled nearby cells.
   * Without this the pool entry stayed owned by a dead slot forever: it could never be picked
   * up again (nothing was on the ground) and never released, so the item simply vanished from
   * the match. `scatterCells` existed for exactly this purpose and had no caller.
   *
   * RedDevil (112) and Lucci/Treasure are `fields[7] == 1` and must survive death, so they are
   * never scattered -- that filter is `scatterCandidate`'s job, and it is the same one C->S 142
   * uses, so the two paths cannot disagree about what is droppable.
   */
  /**
   * The act=4 death drop: what the dying client reported, reconciled against the server's pool.
   *
   * The reference does not choose between "trust the client" and "roll the dice" -- the client's
   * report *is* the drop list (`_pop_trapped_player`'s `client_drops` branch), and the server only
   * falls back to rolling `pickupChance` when no report arrived at all (the bubble-timeout path).
   * So every entry the victim names is honoured -- they are the authority on where their own items
   * scattered, because their client already animated it -- but each entry is still checked:
   * the instance must really belong to the victim, its `fields[7]` must be 0, and the cell must
   * be droppable. A client naming a peer's item, a RedDevil, or a wall is refused.
   *
   * Entries whose cell fails are not lost: the reference keeps them `pending` and relocates them
   * with `_scatter_cells_near` server-side, because the item is already out of the victim's
   * inventory as far as every client is concerned.
   *
   * Returns the drops that actually landed, in the order the client listed them, which is exactly
   * what S->C 144 must echo -- the reference sends `respawned`, not the request.
   */
  deathDrops(victim: number, entries: readonly DropEntry[], rng?: () => number): DropEntry[] {
    const landed: DropEntry[] = [];
    const seen = new Set<number>();
    const pending: number[] = [];
    for (const e of entries) {
      if (seen.has(e.instId)) continue;
      seen.add(e.instId);
      if (this.dropOnGround(e.instId, victim, e.row, e.col)) {
        landed.push(e);
      } else if (this.pickedOwner.get(e.instId)?.slot === victim) {
        pending.push(e.instId);
      }
    }
    if (pending.length > 0) {
      const p = this.players.get(victim);
      if (p !== undefined) {
        const draw = rng ?? (() => this.pickupRng());
        const cells = this.scatterCells(p.row, p.col, pending.length, draw);
        for (let i = 0; i < pending.length && i < cells.length; i += 1) {
          const cell = cells[i]!;
          if (this.dropOnGround(pending[i]!, victim, cell.row, cell.col)) {
            landed.push({ row: cell.row, col: cell.col, instId: pending[i]! });
          }
        }
      }
    }
    return landed;
  }

  private scatterOnDeath(player: RoundPlayer, rng?: () => number): void {
    player.trapped = false;
    player.loadout.activeType = -1;
    player.loadout.activeCount = 0;
    const catalog = this.catalog;
    const owned = [...this.pickedOwner.entries()]
      .filter(([, entry]) => entry.slot === player.slot)
      .map(([instId]) => instId)
      .sort((a, b) => a - b);
    // Bound on purpose: a bare `this.pickupRng` passed as a value loses its receiver.
    const draw = rng ?? (() => this.pickupRng());
    const chance = catalog.pickupChance;
    const eligible = owned.filter((instId) => {
      if (this.scatterCandidate(instId, player.slot, catalog) === null) return false;
      return Math.floor(draw() * 100) < chance;
    });
    if (eligible.length === 0) return;
    const cells = this.scatterCells(player.row, player.col, eligible.length, draw);
    for (let i = 0; i < eligible.length && i < cells.length; i += 1) {
      const cell = cells[i]!;
      this.dropOnGround(eligible[i]!, player.slot, cell.row, cell.col);
    }
  }

  /** Remaining players on the winning side, or null while the match is undecided. */
  /**
   * The team that has won, or null if the round is not decided yet.
   *
   * Returns the *team* index, and -1 for a draw (nobody left). The decision is by surviving
   * teams in team mode and by surviving players in free-for-all, exactly as the reference's
   * `_check_round_outcome` puts it:
   *
   *     decided = (len(alive_teams) <= 1) if team_mode else (len(alive) <= 1)
   *
   * The previous version counted players in both modes, which meant a 2v2 that had wiped out
   * one side never finished: two allies were still "more than one alive", so `winner` stayed
   * null and the round ran until the deadline. Team mode is derived from the map's own declared
   * team count, not from a hint, because that is what the client was given slots for.
   */
  winner(): number | null {
    const alive = [...this.players.values()].filter((p) => p.alive);
    // Three outcomes, and the middle one is easy to lose: `null` means "not decided yet",
    // `DRAW` means "decided, nobody won". Returning null for a mutual wipeout leaves the round
    // running forever with no players in it; returning a team number invents a winner. -1 is
    // safe as a sentinel because `effective_team` is a slot or `team & 0x1F`, never negative.
    if (this.teamMode) {
      const teams = new Set(alive.map((p) => p.team));
      if (teams.size > 1) return null;
      if (teams.size === 0) return DRAW;
      return [...teams][0]!;
    }
    if (alive.length > 1) return null;
    if (alive.length === 0) return DRAW;
    return alive[0]!.team;
  }

  /** Whether the map declares more than one team (`Map/*` raw[2] > 1 in the reference). */
  get teamMode(): boolean {
    return Math.max(1, this.map.mapMode) > 1;
  }

  /**
   * The team this player actually competes as.
   *
   * On a team map the prepare-screen byte is a real team index (`team & 0x1F`). On a free-for-all
   * map that same byte is only the outfit colour (0..7), so two players who picked the same
   * colour would otherwise be treated as allies: one could touch-rescue the other, and a pop
   * would not be credited. The reference returns the slot instead, which makes every player its
   * own team.
   */
  effectiveTeam(slot: number): number {
    const p = this.players.get(slot);
    if (p === undefined) return -1;
    return this.teamMode ? p.team & 0x1f : slot;
  }

  /** Pick up whatever is on the player's cell, without checking what they claimed it was. */
  pickup(slot: number, catalog: ItemCatalog, ships: ShipTable, now: number): { item: PickupItem; changes: readonly string[] } | null {
    return this.pickupAt(slot, catalog, ships, now, null);
  }

  /**
   * C->S 111: the client names the slot, pool instId and typeId it believes it is standing on.
   *
   * The client does not apply anything locally -- it re-sends 111 every 200 ms until S->C 141
   * arrives -- so a mismatch here means the two sides disagree about what is on that cell, and
   * silently granting *something* would desync every client differently. A request whose
   * instId or typeId does not match the drop is therefore refused, not "repaired".
   *
   * `expected` of null means "take whatever is there", for internal callers such as box drops.
   */
  pickupAt(
    slot: number,
    catalog: ItemCatalog,
    ships: ShipTable,
    now: number,
    expected: { instId: number; typeId: number } | null,
  ): { item: PickupItem; changes: readonly string[]; instId: number; greendevilScatter: boolean } | null {
    const player = this.players.get(slot);
    if (player === undefined || !player.alive) return null;
    // The pool has 250 entries but the id travels as a u8, so 250..255 are nameable and
    // meaningless. Refuse them before they reach a map keyed by instId.
    if (expected !== null && (expected.instId < 0 || expected.instId >= MAX_INST_ID)) return null;
    const key = cellKey(player.row, player.col);
    const drop = this.drops.groundItems.get(key);
    if (drop === undefined) return null;
    if (expected !== null && (drop.instId !== expected.instId || drop.typeId !== expected.typeId)) {
      throw new RoundError(
        `pickup mismatch: cell holds inst ${drop.instId}/type ${drop.typeId}, client claimed ${expected.instId}/${expected.typeId}`,
      );
    }
    const attr = catalog.get(drop.typeId);
    if (attr === undefined) return null;
    // A mounted player owns the drop but applies nothing (sub_587F30), and the reference puts
    // the item *back* so a rider does not silently delete every item it rolls over.
    if (player.loadout.mountType >= 0) {
      return { item: attr, changes: ['mounted_skip'], instId: drop.instId, greendevilScatter: false };
    }
    this.drops.groundItems.delete(key);
    // The pool entry now belongs to this slot. Released again by `releaseInstance` when the item
    // is scattered or dropped; never by a stat change, because scattering must not deduct stats
    // (sub_586C9A only rewrites ownerUid).
    this.pickedOwner.set(drop.instId, { slot, typeId: drop.typeId });
    const r = applyPickup(player.loadout, attr, { ships, now });
    return { item: attr, changes: r.changes, instId: drop.instId, greendevilScatter: r.greendevilScatter };
  }

  /**
   * C->S 109: the client reports a bomb it thinks should explode, or should be re-fused.
   *
   * `delayMs` of 0 means "detonate now"; anything else is a dart prediction that re-arms the
   * fuse. The reference clamps the re-arm to 3000 ms so a client cannot park a bomb forever.
   *
   * Authority is deliberately narrow: the owner, whoever last touched (kicked/threw) it, or a
   * recent dart thrower. Anyone else letting a live bomb sit in a place they do not own is
   * exactly the griefing vector this closes.
   */
  requestDetonation(
    slot: number,
    req: { bombKey: number; row: number; col: number; delayMs: number },
    now: number,
    authority: { lastKicker?: number; lastTouchAt?: number; lastDartAt?: number } = {},
  ): PlacedBomb | null {
    const bomb = this.bombs.get(req.bombKey);
    if (bomb === undefined || bomb.exploded) return null;
    const player = this.players.get(slot);
    if (player === undefined || !player.alive) return null;

    const isOwner = bomb.ownerSlot === slot;
    const isKicker = authority.lastKicker === slot && now - (authority.lastTouchAt ?? -Infinity) <= KICK_AUTHORITY_MS;
    const isDart = authority.lastDartAt !== undefined && now - authority.lastDartAt <= DART_AUTHORITY_MS;
    if (!isOwner && !isKicker && !isDart) throw new RoundError('no authority over this bomb');

    // The client also reports where it believes the bomb came to rest. Only accept a cell that
    // is one Manhattan step away, unless the bomb is already sliding or was thrown.
    if (
      req.row >= 0 && req.row < this.height && req.col >= 0 && req.col < this.width &&
      !this.map.staticCells.has(cellKey(req.row, req.col)) &&
      !this.liveBoxes.has(cellKey(req.row, req.col)) &&
      this.bombsAt(req.row, req.col).every((b) => b === bomb) &&
      (bomb.sliding || bomb.thrown ||
        Math.abs(req.row - bomb.row) + Math.abs(req.col - bomb.col) <= 1)
    ) {
      bomb.row = req.row;
      bomb.col = req.col;
      // Only the first accepted report clears it, exactly as the reference does: a second
      // report from the same slide falls back to the adjacency rule.
      bomb.sliding = false;
    }

    if (req.delayMs === 0) {
      bomb.explodeAt = now;
      return bomb;
    }
    bomb.explodeAt = now + Math.min(RE_FUSE_MAX_MS, Math.max(0, req.delayMs));
    return bomb;
  }

  /**
   * C->S 110: push a movable box one cell.
   *
   * Movable is a *map* property (`d[2] != 0` on a box tile), not something the client gets to
   * assert, and the objKey in the request must be the box that is actually there -- the request
   * carries only one byte, so it is a cross-check rather than an identifier.
   *
   * The reference caps this at one push per 0.15 s (sub_4EE0B1 needs ~5 frames of walking into
   * the box), which is what stops a client from sliding a box across the map in one batch.
   */
  pushBox(
    slot: number,
    req: { objKey: number; fromRow: number; fromCol: number; toRow: number; toCol: number },
    now: number,
  ): { objKey: number; fromRow: number; fromCol: number; toRow: number; toCol: number } | null {
    const player = this.players.get(slot);
    if (player === undefined || !player.alive || player.trapped) return null;
    const last = this.lastPushAt.get(slot);
    if (last !== undefined && now - last < PUSH_INTERVAL_MS) throw new RoundError('pushing too fast');

    const { fromRow, fromCol, toRow, toCol } = req;
    if (!this.inBounds(fromRow, fromCol) || !this.inBounds(toRow, toCol)) {
      throw new RoundError('push out of bounds');
    }
    // Exactly one step, so a diagonal is not a push.
    if (Math.abs(toRow - fromRow) + Math.abs(toCol - fromCol) !== 1) {
      throw new RoundError('push target is not adjacent');
    }
    const dir = GAME_DIRS.findIndex(([dr, dc]) => fromRow + dr === toRow && fromCol + dc === toCol);
    if (dir < 0) throw new RoundError('push direction unknown');

    const fromKey = cellKey(fromRow, fromCol);
    const toKey = cellKey(toRow, toCol);
    const live = this.liveBoxes.get(fromKey);
    if (live === undefined) throw new RoundError('no box on that cell');
    const template = this.map.boxes.get(fromKey);
    if (template === undefined || !template.movable) throw new RoundError('box is not movable');
    if (template.objKey !== req.objKey) {
      throw new RoundError(`objKey mismatch: box is ${template.objKey}, client claimed ${req.objKey}`);
    }
    // The pusher has to be standing next to the box, not signalling it from across the map.
    if (Math.abs(player.row - fromRow) + Math.abs(player.col - fromCol) > 1) {
      throw new RoundError('player is not adjacent to the box');
    }
    if (this.isSolid(toRow, toCol)) throw new RoundError('push target is blocked');
    if (this.bombsAt(toRow, toCol).length > 0) throw new RoundError('push target has a bomb');
    // `playersOn` rather than an inline scan: this is the same predicate the reference calls
    // `occupied_by_player` from all three sites (op107 `:2720`, op110 `:3017`, scatter `:3391`),
    // and three hand-rolled copies is how one of them ends up skipping the dead check.
    if (this.playersOn(toRow, toCol, slot)) throw new RoundError('push target has a player');
    if (!this.canWalk(fromRow, fromCol, dir)) throw new RoundError('passable tile refuses the push');

    // The pre-assigned drop travels with the box, which is why it is keyed by cell and has to
    // be moved rather than looked up again on arrival.
    const drop = this.drops.boxItems.get(fromKey);
    if (drop !== undefined) {
      this.drops.boxItems.delete(fromKey);
      this.drops.boxItems.set(toKey, drop);
    }
    this.liveBoxes.delete(fromKey);
    this.liveBoxes.set(toKey, live);
    this.lastPushAt.set(slot, now);
    return { objKey: req.objKey, fromRow, fromCol, toRow, toCol };
  }

  /**
   * Last free cell a kicked or thrown bomb reaches along `direction` (sub_442948 / sub_4428F7).
   *
   * Sliding uses the `d[2]` mask, not the blast mask: a one-way tile stops a bomb even where a
   * flame would pass, and the *entry* direction is checked against the reverse bit of the tile
   * it moves onto.
   */
  slideDestination(bomb: PlacedBomb, direction: number): { row: number; col: number } {
    if (direction < 0 || direction > 3) return { row: bomb.row, col: bomb.col };
    const [dr, dc] = GAME_DIRS[direction]!;
    let row = bomb.row;
    let col = bomb.col;
    for (;;) {
      if (!this.canSlide(row, col, direction)) break;
      const nr = row + dr;
      const nc = col + dc;
      if (!this.inBounds(nr, nc)) break;
      if (this.isSolid(nr, nc)) break;
      if (!this.canSlideFrom(nr, nc, direction)) break;
      if (this.bombsAt(nr, nc).some((b) => b !== bomb)) break;
      row = nr;
      col = nc;
    }
    return { row, col };
  }

  private canSlide(row: number, col: number, direction: number): boolean {
    const tile = this.passable.get(cellKey(row, col));
    if (tile === undefined || !tile.directional) return true;
    return (tile.slideDirs ?? [true, true, true, true])[direction]!;
  }

  private canSlideFrom(row: number, col: number, direction: number): boolean {
    const tile = this.passable.get(cellKey(row, col));
    if (tile === undefined || !tile.directional) return true;
    return (tile.slideDirs ?? [true, true, true, true])[direction ^ 2]!;
  }

  /**
   * C->S 112: kick a bomb the player is standing next to.
   *
   * The client sends only the bomb's cell, not a direction: the reference infers it from the
   * offset between the player and the bomb (and from sub-cell pixels when they overlap). A kick
   * requires shoe or superman, and the cell the kick would push into must not be solid.
   */
  kickBomb(
    slot: number,
    req: { row: number; col: number },
    now: number,
  ): { direction: number; bomb: PlacedBomb; from: { row: number; col: number }; rest: { row: number; col: number } } | null {
    const player = this.players.get(slot);
    if (player === undefined || !player.alive || player.trapped) return null;
    // sub_447AAF / sub_586528: kicking needs shoe, superman or a ride ability, and is
    // refused while phased (a phased player is passing through objects, not touching them).
    if (!player.loadout.shoe && !player.loadout.hasStatus('superman', now)) return null;
    if (player.loadout.hasStatus('phase', now)) return null;
    const bombs = this.bombsAt(req.row, req.col);
    const bomb = bombs[0];
    if (bomb === undefined) return null;

    let dr = req.row - player.row;
    let dc = req.col - player.col;
    if (dr === 0 && dc === 0) return null;
    // Prefer the larger axis; ties go horizontal, matching the reference's comparison order.
    let direction: number;
    if (Math.abs(dc) >= Math.abs(dr) && dc !== 0) direction = dc > 0 ? 2 : 0;
    else direction = dr > 0 ? 3 : 1;

    const [sdr, sdc] = GAME_DIRS[direction]!;
    if (this.isSolid(req.row + sdr, req.col + sdc)) return null;

    const rest = this.slideDestination(bomb, direction);
    const from = { row: bomb.row, col: bomb.col };
    if (rest.row !== from.row || rest.col !== from.col) {
      // A bomb that actually slides gets a fresh fuse, which is why a kicked bomb cannot be
      // used to blow a hole immediately.
      bomb.explodeAt = now + (this.fuseFallbackMs > 0 ? this.fuseFallbackMs : Infinity);
    }
    bomb.row = rest.row;
    bomb.col = rest.col;
    // Set even when the bomb did not actually move: the reference assigns `sliding_dir =
    // direction` unconditionally after a kick, and only the *first* accepted C->S 109 clears it.
    bomb.sliding = true;
    return { direction, bomb, from, rest };
  }

  /**
   * The movable box currently on a cell; undefined if there is none.
   *
   * `liveBoxes` is the authority -- it is what the push, the damage and the drill all move and
   * shrink. This used to read a parallel `movedBoxes` map that the push updated and *nothing*
   * else did, so a box that took its last hit stayed visible here while `liveBoxes` had dropped
   * it. It went unnoticed because nothing calls this method: `objectBlockers()` already derives
   * the same set from `liveBoxes` for every solidity check, and `damageBoxAt` reads it directly.
   *
   * There is deliberately no guard test here. The stale-map version and this one cannot be told
   * apart through any public path -- which is the whole reason the bug survived -- so a test
   * would be asserting a difference that does not exist. The redundant map is gone; what remains
   * is one correct accessor over the one authority.
   */
  boxAt(row: number, col: number): { row: number; col: number; name: string; hp: number } | undefined {
    return this.liveBoxes.get(cellKey(row, col));
  }

  private inBounds(row: number, col: number): boolean {
    return row >= 0 && row < this.height && col >= 0 && col < this.width;
  }

  /**
   * Blocks movement, placement and sliding: a static wall, an unbroken box, or *off the grid*.
   *
   * The out-of-bounds case is the reference's, not a defensive extra: `is_solid` is defined as
   * `is_hard_blocked(...) or in boxes`, and `is_hard_blocked` answers `True` for any coordinate
   * outside the grid. Two of the four callers here pass a cell derived from a client-supplied
   * one -- the kick's `req.row + dr` and the scatter probe -- and neither has a bounds check of
   * its own, so without this a bomb on the last column could be kicked *into* column 15, where
   * `cellKey` would happily produce a key that no map cell ever equals. The bomb would slide
   * off the grid instead of stopping at the wall.
   */
  /**
   * Blocks movement, placement and sliding: a static wall, an unbroken box, or *outside the
   * fixed grid*.
   *
   * The reference's `is_hard_blocked` (emu_server.py:633-638) tests the grid constants FIRST
   * and returns True (blocked) outside them, then consults the loaded map -- so the grid is a
   * hard outer bound and the map an additional inner one. Deliberately *not* folded into
   * `inBounds`: `slide_destination` is handed the map's own `width`/`height` (:3093-3094) and
   * must travel to the map edge, which on a synthetic 5x5 fixture is col 4, not col 14. Two
   * bounds, two callers, two meanings.
   */
  private isSolid(row: number, col: number): boolean {
    if (row < 0 || row >= GRID_ROWS || col < 0 || col >= GRID_COLS) return true;
    if (!this.inBounds(row, col)) return true;
    const key = cellKey(row, col);
    return this.map.staticCells.has(key) || this.objectBlockers().has(key);
  }

  private canWalk(row: number, col: number, direction: number): boolean {
    return canStep(row, col, direction, { map: this.map, passable: this.passable, mask: 'walk' }) !== null;
  }

  /**
   * Move a player one cell, refusing walls, unbroken boxes and off-grid steps.
   *
   * The client predicts its own movement, so this is a *check*, not a source of truth: a
   * rejected move is corrected by the next position sync rather than by an explicit nack.
   */
  move(slot: number, toRow: number, toCol: number): boolean {
    const player = this.players.get(slot);
    if (player === undefined || !player.alive) return false;
    if (toRow < 0 || toRow >= this.height || toCol < 0 || toCol >= this.width) return false;
    const key = cellKey(toRow, toCol);
    if (this.map.staticCells.has(key)) return false;
    if (this.liveBoxes.has(key)) return false;
    if (this.bombsAt(toRow, toCol).length > 0) return false;
    player.row = toRow;
    player.col = toCol;
    return true;
  }
}

/**
 * The +98616 blocker layer: object statics plus every unbroken box.
 *
 * Boxes are *not* in the map's object-static set because they can break; the round owns that
 * dynamic part, which is why this is rebuilt rather than reused directly.
 */
function buildBlastBlockers(map: MapData): Set<string> {
  const out = new Set<string>(map.objectStaticCells);
  for (const key of map.boxes.keys()) out.add(key);
  return out;
}

/** Direction masks for the passable tiles on this map, in the shape the blast walker wants. */
function buildPassableTable(map: MapData): Map<string, BlastTileDirections> {
  const out = new Map<string, BlastTileDirections>();
  for (const [key, info] of map.passableTiles) {
    if (!tileDirectional(info)) continue;
    out.set(key, {
      directional: true,
      blastDirs: tileBlastDirs(info),
      walkDirs: tileWalkDirs(info),
      slideDirs: tileSlideDirs(info),
    });
  }
  return out;
}

/** Builder so a caller does not have to know how a loadout is derived from the row. */
export function makeLoadout(bombers: BomberCatalog, charId: number): PlayerLoadout {
  return PlayerLoadout.fromBomber(bombers.get(charId), charId);
}
