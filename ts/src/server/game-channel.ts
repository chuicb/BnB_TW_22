/**
 * Match lifecycle on the channel socket.
 *
 * This is the bridge between the reliable channel and the round: it decides *when* a room
 * moves from prepare to loading to playing, and turns the handful of stage-13 TCP opcodes that
 * matter into requests on the `Round`.
 *
 * The two-phase start is not optional. The client will not enter the match until it has
 * received S->C 113 with the real map and then acked the load (C->S 145 or 150), and it will
 * not begin until S->C 135 arrives. Sending 135 straight after "all ready" leaves every player
 * on a blank loading screen, which is the single most common way a private server looks broken
 * while every packet it sends is individually correct.
 *
 * A load timeout exists for the same reason: one frozen client would otherwise hold the whole
 * room on the loading screen forever.
 */
import { DEFAULT_BOMBER_ATTR, BomberCatalog, ItemCatalog } from '../game/items.ts';
import { LUCCI_MULTIPLIER_NORMAL } from '../db/accounts.ts';
import {
  DRAW,
  MAX_POOL_IDX,
  makeLoadout,
  Round,
  RoundError,
  type PlacedBomb,
} from '../game/round.ts';
import { PacketWriter } from '../wire/packet.ts';
import { S2C_MODE } from './session.ts';
import {
  SKIN_NEEDLE_IDS,
  STATUS_FRAME_MS,
  TYPE_ID_CP_NIDDLE,
  TYPE_ID_NIDDLE,
  TYPE_ID_RESCUE_COIN,
  USE_ACTION_DART,
  USE_ACTION_POTION,
  USE_ACTION_REMOTE_BOMB,
  USE_ACTION_SHIELD,
  consumeActive,
  cureNegative,
} from '../game/loadout.ts';
import type { MapData } from '../game/map.ts';
import {
  bombBatch,
  bombKicked,
  drillAck,
  bombPlaced,
  itemPickedUp,
  ghostDissolve,
  ghostSpawn,
  loadRequest,
  mapLoad,
  mapSelected,
  roundEnd,
  carriedItemScatter,
  dartSpawn,
  playerAction,
  playerDeath,
  playerLoadDone,
  pushedObject,
  roundStart,
  type SlotSpawn,
} from './packets.ts';
import type { Session } from './session.ts';
import type { PacketReader } from '../wire/packet.ts';
import type { Room, RoomMember } from './room.ts';

/**
 * Map modes exempt from the half-full start rule.
 *
 * The spec never explains what these four numbers mean, so the set is copied from the reference
 * rather than invented. What *is* checkable is its size: an earlier version of this port tested
 * only mode 1, which silently applied the half-full cap to 5, 6 and 7.
 */
export function isUncappedMapMode(mode: number): boolean {
  return mode === 1 || mode === 5 || mode === 6 || mode === 7;
}

/**
 * How long to wait for every load ack before dropping the stuck clients.
 *
 * No spec row states this number; it is a server policy timeout, so the reference server's
 * LOAD_TIMEOUT_SEC (20.0) is the only authority available and is matched here. Thirty seconds
 * was an invention of this port and left a stuck loader holding a round for half again as long
 * as the oracle would.
 */
export const LOAD_TIMEOUT_MS = 20_000;

/**
 * How long to wait before flushing S->C 182 after S->C 113.
 *
 * The reference ties this to the next C->S 14 timer tick with a time fallback. A short timer is
 * enough here: the requirement is only that 182 is not in the same write batch as 113, since
 * the client cannot handle it until it has switched to CGameStage at the end of that frame.
 */
export const LOAD_REQUEST_DELAY_MS = 50;
/** Round length in seconds, written into S->C 135 twice (timer1/timer2). */
export const ROUND_SECONDS = 180;

/**
 * Grace added to the advertised round length before the deadline fires.
 *
 * The reference schedules `round_seconds + 5.0`. Ending at exactly 180 s would cut off whatever
 * trade was still resolving at the moment the client's own countdown reached zero.
 */
export const ROUND_DEADLINE_GRACE_SEC = 5;

/**
 * How long the winner is known before S->C 153 is sent, in milliseconds.
 *
 * Spec L995/L6344: the reference's `round_end_delay`, default 4.0 s, so the death and victory
 * animations play out. The window is also what makes spec L1122's rule enforceable -- while the
 * round is decided the client keeps flushing in-flight reactions, and those packets must be
 * distinguished from a client spending items it no longer has.
 */
export const ROUND_END_DELAY_MS = 4000;

/**
 * The per-slot spawn tuple S->C 113 carries: `(slot, slot%nspawn, charId, team, 0, 0)`.
 *
 * The team field is the *effective* team, not the prepare-screen byte (spec L6344). On a
 * free-for-all map that byte is only the outfit colour 0..7, so sending it would tell the client
 * that same-coloured strangers are teammates and it would offer a rescue where sub_4F3D22 wants
 * a pop. On FFA the effective team is therefore the slot; on a team map it is the colour-clamped
 * team index.
 *
 * Extracted so the mapping is testable without decoding S->C 113: that body is a mode-3 encoded
 * stream with a variable-width per-slot block, and hand-parsing it to reach the spawn table is
 * exactly the kind of measurement this audit has already got wrong twice.
 */
export function spawnTuple(
  slot: number,
  charId: number,
  rawTeam: number,
  mapMode: number,
  spawnCount: number,
): SlotSpawn {
  return {
    slot,
    spawnIndex: slot % Math.max(1, spawnCount),
    charId,
    team: Math.max(1, mapMode) > 1 ? rawTeam & 0x1f : slot,
  };
}

/**
 * The acts spec L1122 drops once the round is decided.
 *
 * Each of these either spends an item or arms a new effect. Positions (act 8/9), ongoing bubble
 * and flame reactions (act 1/2/3/4/13) stay live: the client is mid-animation, not acting.
 */
const DROPPED_WHEN_ENDING: ReadonlySet<number> = new Set([0, 10, 12, 14, 15]);

/**
 * C->S opcodes spec L1122 drops once the round is decided.
 *
 * 109 re-arms or detonates a fuse, 110 pushes a box, 112 kicks a bomb, 107 places one, 120
 * throws a dart and 123 drills a box: every one of them changes the board, and the board is
 * already settled. Unlike the 113 acts these need no per-act split -- none of them has an
 * in-flight animation the client is still flushing -- so the dispatcher refuses the whole
 * opcode.
 */
export const ROUND_END_LOCKED_OPS: ReadonlySet<number> = new Set([107, 109, 110, 112, 120, 123]);

export interface GameDeps {
  /** Resolve a room's map by id/name, or null when the map cannot be loaded. */
  loadMap(room: Room): MapData | null;
  /**
   * The decoded `esfn.ssd` script, for S->C 113 part 4. `null` when the file is missing.
   *
   * Optional so the many hand-built `GameDeps` in tests keep compiling; omitting it means the
   * "no script" branch, which is exactly what every test exercised before because the port
   * could not produce the other branch at all.
   */
  readonly esfn?: Uint8Array | null;
  catalog: ItemCatalog;
  bombers: BomberCatalog;
  /**
   * Relay endpoint advertised in S->C 135, or null to tell clients to go peer-to-peer.
   *
   * **Two encodings of one address**, because S->C 135 carries both on purpose:
   *
   *   `ip`      reference writes `struct.unpack("<I", inet_aton(ip))`, i.e. the address bytes
   *             reversed; TS equivalent is `ipToNetworkU32`
   *   `peerIp`  reference writes `struct.unpack(">I", inet_aton(ip))`, i.e. the address bytes
   *             in order; TS equivalent is `ipToWireU32`
   *
   * The helper *names* in `protocol/ip.ts` describe the value's shape, not which field wants
   * it, and two rounds of comments in this project have attached them to the wrong fields.
   * The assignment above was settled by diffing emitted bytes for `10.20.30.40` against
   * `bnb_inspect.py:1355-1362` (which decodes the two fields as `<I` and `>I`), not by
   * reading a docstring. `ipToNetworkU32` previously had no production caller at all.
   */
  relay(): { ip: number; peerIp: number; port: number } | null;

  /**
   * Permit a one-player round and a single-populated-team round.
   *
   * This is the reference server's `--allow-solo` flag, and it is false by default there too.
   * A chief alone in a room is rejected with code 3 on a real server; the flag exists only so
   * that single-player testing is possible. Keeping it a flag rather than a default is what
   * makes the two-player and team paths actually exercised.
   */
  readonly allowSolo?: boolean;

  /**
   * Server-side fuse fallback in ms (`--fuse-fallback`; default 3500, `0` disables the timer).
   * See `Round.fuseFallbackMs`.
   */
  readonly fuseFallbackMs?: number;

  /**
   * Server-side bubble backstop in ms (`--bubble-timeout`; default 7500, `0` disables it).
   * See `Round.bubbleBackstopMs`.
   */
  readonly bubbleBackstopMs?: number;

  log: (msg: string) => void;
  now: () => number;
  /** Schedule `fn` after `ms`; returns a handle for cancellation. */
  schedule(fn: () => void, ms: number): { cancel(): void };
  /**
   * Rebuild a member's prepare screen after their round ended.
   *
   * Injected rather than reaching into the channel: the prepare packets and their coalescing
   * timer live on `ChannelDispatcher`, and `GameChannels` deliberately knows nothing about the
   * lobby beyond `Room`. Optional so the many tests that build a `GameDeps` by hand keep working.
   */
  requestPrepareSync?: (session: Session, clearEmpty?: boolean) => void;
  /** Tell the lobby directory the room's stage changed (S->C 83 mask 0x01 | 0x80). */
  broadcastRoomUpdate?: (room: Room, mask: number) => void;
  /**
   * Drop a member's relay endpoint and everything cached against it.
   *
   * The reference calls `prune_endpoint_state` for every member at round start
   * (`emu_server.py:4336-4341`) as well as on departure. Optional for the same reason as the
   * rest: hand-built test deps. When it is absent the room simply keeps its bindings, which is
   * what the pre-§137 code did everywhere.
   */
  pruneRelay?: (member: RoomMember) => void;
  /**
   * Persist a decided round's result.
   *
   * Spec L6344 gives the numbers (win: wins+1, exp+100, lucci+50*max(1,mult), and the grade
   * curve; loss: losses+1, exp+20) and `AccountStore.applyRound` implements them -- but nothing
   * ever called it, so every round ended with no result recorded and S->C 70 kept reporting the
   * same grade and exp forever. Optional, like the other callbacks, so hand-built test deps
   * keep compiling.
   */
  recordRoundResult?: (room: Room, round: Round, winner: number) => void;
  /**
   * Persist one cash item's remaining count after a spend.
   *
   * Separate from the loadout so `GameChannels` does not need a database handle: the spend
   * happens here and the storage lives one layer down. A no-op when omitted, which keeps the
   * hand-built `GameDeps` in tests working.
   */
  saveCashItem?: (session: Session, typeId: number, count: number) => void;
}

interface RoomGame {
  /** Per-slot state, parallel to `Room.members`. */
  readonly loadAcked: Set<number>;
  readonly loadRequested: Set<number>;
  round: Round | null;
  itemSeed: number;
  /** CK game-clock base for S->C 135. Distinct from `itemSeed` by design. */
  clockSeed: number;
  timeout: { cancel(): void } | null;
  /** Pending S->C 182 flush, cancelled when the round starts early or the room empties. */
  flush: { cancel(): void } | null;
  /** Per-bomb C->S 109 authority: who last kicked/threw it, and how recently anyone darted. */
  readonly bombAuthority: Map<number, { lastKicker: number; lastTouchAt: number; lastDartAt?: number }>;
  /**
   * The winner is known but S->C 153 has not gone out yet.
   *
   * Spec L995/L6344: the reference waits `round_end_delay` (4.0 s) so the death and victory
   * animations can play before the settle packet. During that window the client may still flush
   * in-flight bubble and flame reactions, but it must not consume items or arm new effects --
   * sub_44E498 only runs while the local match is live, so such packets are replayed or spoofed.
   */
  readonly roundEnding: { handle: { cancel(): void } | null };
  /**
   * The three-minute round cap, plus the reference's five-second grace.
   *
   * S->C 135 already advertises `roundSeconds` twice (timer1 and timer2) and the client counts
   * down with it, but nothing here enforced it: a match where nobody died ran forever, with the
   * client's own timer at zero. The reference schedules this at `round_seconds + 5.0` -- the
   * grace is what lets a final trade resolve instead of being cut off mid-animation.
   */
  deadline: { cancel(): void } | null;
  /**
   * How many players were in the room when the round *started*.
   *
   * Captured at start, not read live: the reference sets
   * `room.had_multiple_players = len(room.members) >= 2` once the round begins and gates
   * `_check_round_outcome` on it, so a round that began with one player can never be decided no
   * matter who joins or leaves later. Reading the live count instead would let a solo round
   * declare its occupant the winner.
   */
  starters: number;
}

/**
 * Per-room match state, keyed by room id.
 *
 * Kept beside the room rather than on it so the room model stays a lobby concern and this
 * class stays the only thing that knows about rounds.
 */
export class GameChannels {
  private readonly games = new Map<number, RoomGame>();

  constructor(private readonly deps: GameDeps) {}

  /**
   * Send the deferred S->C 182 load requests. Idempotent per slot: a second call after the
   * round has started, or for a slot that already got its request, does nothing.
   */
  private flushLoadRequests(room: Room): void {
    const g = this.games.get(room.roomId);
    if (g === undefined) return;
    g.flush = null;
    if (!room.started || room.roundStarted) return;
    for (const m of room.all()) {
      if (!m.session.loadRequestPending || g.loadRequested.has(m.slot)) continue;
      g.loadRequested.add(m.slot);
      m.session.loadRequestPending = false;
      loadRequest(m.session);
    }
  }

  /** Round in progress for a room, if any. */
  roundOf(room: Room): Round | null {
    return this.games.get(room.roomId)?.round ?? null;
  }

  private game(room: Room): RoomGame {
    let g = this.games.get(room.roomId);
    if (g === undefined) {
      g = {
        loadAcked: new Set(), loadRequested: new Set(), round: null, itemSeed: 0,
        clockSeed: 0, timeout: null, flush: null, bombAuthority: new Map(),
        roundEnding: { handle: null },
        deadline: null,
        starters: 0,
      };
      this.games.set(room.roomId, g);
    }
    return g;
  }

  /**
   * Begin the match if the room is actually eligible: the requester is the chief, the room is
   * not already started, and every occupied slot has pressed ready.
   *
   * Returns false without side effects when not eligible, so the caller can keep handling the
   * event as a normal prepare-stage packet.
   */
  tryStart(session: Session, room: Room, allowSmall = false): boolean {
    if (room.started) return false;
    // Codes are the client's own `sub_4D47D5` enum; it renders a specific message per value, so
    // sending a bare failure (or nothing) leaves the chief staring at a dead button.
    const reject = (code: number, why: string): false => {
      this.deps.log(`[room ${room.roomId}] start rejected code=${code} (${why})`);
      session.send(new PacketWriter(112, S2C_MODE).u8(code));
      return false;
    };
    if (room.chiefUid !== session.uid) return reject(2, 'not the chief');
    if (!room.allReady()) {
      const waiting = room
        .all()
        .filter((m) => m.uid !== room.chiefUid && !m.ready)
        .map((m) => m.session.nick);
      return reject(2, `AllMustReady (not ready: ${waiting.join(', ')})`);
    }
    // --- sub_4D47D5's remaining membership checks -------------------------------------------
    //
    // These mirror the reference exactly, including its `allow_solo` escape hatch. The hatch is
    // NOT a default: the reference's CLI defaults it to false, so a lone chief pressing start is
    // rejected with code 3. Tests that want a one-player round have to say so, which is the
    // point -- silently allowing it would leave the two-player and team paths unexercised.
    //
    // Order matters and is the reference's: 3 (SmallPlayerNo) is tested *before* 1
    // (CantDecideMap), because the map load is an expensive lookup that a one-player room has no
    // business triggering -- and because the player wants the actionable message ("you need
    // another player"), not "this map will not open".
    const memberCount = room.all().length;
    // `allowSmall` is the reference's per-call escape hatch, used only by C->S 96 (practice mode,
    // :2355). It is deliberately not a room setting: the chief pressing the practice button once
    // must not permanently relax the room. `allowSolo` stays the config-wide form.
    if (memberCount < 2 && !this.deps.allowSolo && !allowSmall) {
      return reject(3, `SmallPlayerNo (${memberCount} member)`);
    }
    const map = this.deps.loadMap(room);
    if (map === null) {
      // Starting without a map would send S->C 113 with no grid and the client would freeze.
      return reject(1, `CantDecideMap (${room.mapName})`);
    }
    // `mapMode` doubles as the team count: 1 is free-for-all, 2 or 4 are team games.
    const teamCount = Math.max(1, map.mapMode);
    const isTeamMap = teamCount > 1;
    // `max_players` is the spawn count, not the declared `playerHint`. The reference reads
    // raw[5] for this; a table whose hint disagrees with its spawns must follow the spawns,
    // because those are what the client is actually given slots for.
    const maxPlayers = map.spawns.length > 0 ? map.spawns.length : 8;
    if (!isTeamMap && !isUncappedMapMode(map.mapMode) && 2 * memberCount > maxPlayers) {
      // Limited-map rule: the half-full cap only applies to the "small" map modes, and never to
      // team maps (whose balance comes from SmallTeamNo instead).
      return reject(4, `SmallMapPlayer (${memberCount} > ${maxPlayers}//2, mapMode=${map.mapMode})`);
    }
    if (memberCount > maxPlayers) {
      return reject(4, `SmallMapPlayer (${memberCount} > ${maxPlayers})`);
    }
    if (isTeamMap) {
      const perTeam = new Array<number>(teamCount).fill(0);
      for (const m of room.all()) {
        if (m.team < 0 || m.team >= teamCount) {
          return reject(6, `TeamDoesntMatch (slot=${m.slot} team=${m.team} nteams=${teamCount})`);
        }
        perTeam[m.team] = (perTeam[m.team] ?? 0) + 1;
      }
      // One populated team is not a match. `allowSolo` covers this too, exactly as in the
      // reference, because a solo test on a team map would otherwise be unreachable.
      if (perTeam.filter((c) => c > 0).length < 2 && !this.deps.allowSolo && !allowSmall) {
        return reject(5, `SmallTeamNo (${perTeam.join(',')})`);
      }
      // The reference's second code-5 clause (:4301) only exists for `allow_small`:
      //   `if allow_small and len(set(team_counts)) > 1 and sum(c > 0) < 2: reject(5)`
      // With the first clause relaxed above, this is what keeps a practice start from creating a
      // one-team round on a team map. The `len(set(...)) > 1` term is copied rather than dropped:
      // it is the reference's way of saying "the split is uneven", and omitting a term from a
      // multi-term condition is exactly the defect §77 was about.
      const uneven = new Set(perTeam).size > 1;
      if (allowSmall && uneven && perTeam.filter((c) => c > 0).length < 2) {
        return reject(5, `SmallTeamNo (practice, ${perTeam.join(',')})`);
      }
      // Code 6 is NOT used for "unequal team sizes". The spec (L804-809, L3329) defines it as
      // 隊伍分配不符地圖隊數 -- a team byte outside the map's team count -- which is the check
      // above. The reference has exactly one code-6 site and it is that one. Rejecting a 3v2
      // here would refuse a match the reference happily starts, and the client has no dialog
      // text that describes it.
    }

    const g = this.game(room);
    g.loadAcked.clear();
    g.loadRequested.clear();
    // Drop every member's relay endpoint and its cached punches before the new match.
    // `reset_round_state` does this for the whole room (`emu_server.py:4336-4341`), here, at the
    // start of the load phase -- unlike `relayLinks`, which `send_round_start` clears later.
    // The two resets are at different points on purpose: the edges describe who has been *told*
    // to prefix traffic and are only meaningful once S->C 135 exists, while a stale endpoint is
    // already dangerous during loading, when new punches start arriving.
    //
    // TS pruned only on departure, which leaves exactly the rooms that never lose a player --
    // the normal case for a rematch among friends, which then runs a whole match with the
    // previous match's bindings.
    for (const m of room.all()) this.deps.pruneRelay?.(m);
    // A seed of 0 is legal for the LCG but reads as "unset" in the reference, which would
    // re-roll per client and desynchronise the drops.
    g.itemSeed = (Math.random() * 0x100000000) >>> 0 || 1;
    // Independent of the drop seed; the client uses it only to seed its clock, and sharing one
    // value across two meanings is how a later change to either silently breaks the other.
    g.clockSeed = (Math.random() * 0x100000000) >>> 0;
    room.started = true;
    room.roundStarted = false;
    // The directory has to learn the room is in a match, or it keeps advertising it as waiting and
    // players try to join something already begun. Mask 0x01 only: the reference sends the in-game
    // flag alone here (emu_server.py:4349), because everything else -- title, map, password -- is
    // unchanged and would only widen the packet. The 0x80 form is sent when membership changes.
    this.deps.broadcastRoomUpdate?.(room, 0x01);

    // Sanitise every character id before it reaches the wire, as the reference does at this
    // exact point (`_resolve_char_id(m.char_id) is None -> m.char_id = 0`).
    //
    // C->S 89 already validates what the client asks for, but nothing re-checks it here, and
    // the id does not only reach the loadout: `spawnTuple` puts it straight into S->C 113, where
    // sub_4F5263 indexes the character table with it. An id that got into `RoomMember` by any
    // other route -- a replayed 89 for a slot that has since changed hands, a table that
    // shrank between matches -- would be an out-of-range index on every client. The catalogue's
    // own `get()` falls back to row 0 for the *stats*, but the identity would still be invalid,
    // so the two would disagree about which character is on the field.
    const charCount = this.deps.bombers?.size ?? 11;
    for (const m of room.all()) {
      if (m.charId < 0 || m.charId >= charCount) {
        this.deps.log(`[room ${room.roomId}] slot ${m.slot} charId ${m.charId} out of range; using 0`);
        m.charId = 0;
      }
    }

    const slots: SlotSpawn[] = room.all().map((m) =>
      spawnTuple(m.slot, m.charId, m.team, map.mapMode, map.spawns.length));
    const profiles = new Map(
      room.all().map((m) => [m.slot, { ...m.session.profile, nick: m.session.nick || m.session.profile.nick }]),
    );

    for (const m of room.all()) {
      mapSelected(m.session, room.mapId, room.group);
      mapLoad(m.session, {
        slots,
        itemSeed: g.itemSeed,
        mapId: room.mapId,
        mapName: room.mapName,
        group: room.group,
        f2002: room.f2002,
        esfn: this.deps.esfn ?? null,
      }, profiles);
      m.session.phase = 'game_loading';
    }

    // S->C 182 must NOT share a write batch with S->C 113. sub_5AA68F dispatches by
    // `currentStage` (mgr+26), which is still CPrepareStage until the 113-bearing frame ends,
    // and only CGameStage::sub_4F672F answers 182 with C->S 145. Writing both back to back
    // makes the client silently drop the load request and sit on the loading screen forever.
    // The reference therefore flushes 182 on a short timer (or on the next C->S 14 tick).
    for (const m of room.all()) {
      m.session.loadRequestPending = true;
    }
    // Cancel any timer a previous round of this room left armed before re-arming. `tryStart` is
    // guarded on `room.started`, but `started` goes back to false when a round ends, so a rematch
    // reaches here again with the previous round's handles still in the field. The reference
    // cancels explicitly for the flush timer (emu_server.py:4352-4353); the same reasoning
    // applies to all three -- an uncancelled timer fires against a room whose state has moved on.
    // In practice the load timers have long since fired by the time a round ends, but that is a
    // timing accident, not a guarantee, and this costs nothing.
    for (const h of [g.timeout, g.deadline, g.flush]) h?.cancel();
    g.timeout = this.deps.schedule(() => this.onLoadTimeout(room), LOAD_TIMEOUT_MS);
    // Armed from the same place the 135 goes out, so the advertised timer and the enforced one
    // cannot drift apart. `+5` is the reference's grace, not a fudge: it lets the last trade of a
    // drawn-out match resolve rather than cutting the animation at exactly 180.
    g.deadline = this.deps.schedule(
      () => this.onRoundDeadline(room),
      (ROUND_SECONDS + ROUND_DEADLINE_GRACE_SEC) * 1000,
    );
    g.flush = this.deps.schedule(() => this.flushLoadRequests(room), LOAD_REQUEST_DELAY_MS);
    this.deps.log(`[room ${room.roomId}] match loading: ${slots.length} players, seed ${g.itemSeed.toString(16)}`);
    return true;
  }

  /** C->S 145 / 150: a client has the map. Ask for the ack on the first one, start on the last. */
  acknowledgeLoad(session: Session, room: Room, ack: boolean): void {
    const g = this.games.get(room.roomId);
    if (g === undefined || !room.started || room.roundStarted) return;
    // The ack is a *reply* to S->C 182, so a slot that was never sent one cannot legitimately be
    // answering (emu_server.py:2360-2362). Accepting it early is worse than a protocol nit: it
    // puts the slot into `loadAcked` before the client could have loaded, and `startRound` fires
    // on `every(...)` -- so a single forged 145 shortens the wait for everyone, and the round
    // begins while that client is still on the loading screen.
    if (!g.loadRequested.has(session.slot)) {
      this.deps.log(`[${session.peer}] C->S 145 before S->C 182 for slot ${session.slot}; ignored`);
      return;
    }
    if (!ack) {
      // A client that reports a load failure cannot be carried; drop it and let the rest go.
      this.deps.log(`[${session.peer}] load failed; removing from the match`);
      this.leave(room, session, session.slot);
      return;
    }
    const slot = session.slot;
    // `first_ack`, not "has the request been sent": the reference keys the S->C 136 broadcast on
    // `ack and not sess.load_ack` (per-slot first ack). Using `loadRequested` looked equivalent
    // but that set is filled by `flushLoadRequests` when S->C 182 goes out, so by the time any
    // ack can arrive the slot is always present and the broadcast never fires -- every client
    // then shows every peer as still loading.
    const firstAck = !g.loadAcked.has(slot);
    if (firstAck) {
      for (const m of room.all()) playerLoadDone(m.session, slot);
    }
    g.loadAcked.add(slot);
    if (room.all().every((m) => g.loadAcked.has(m.slot))) this.startRound(room);
  }

  /**
   * Every player is loaded: build the round and send S->C 135.
   *
   * The round's player cells come from the map spawns, not from anything the client said, so
   * a client cannot start a match already standing somewhere advantageous.
   */
  private startRound(room: Room): void {
    const g = this.games.get(room.roomId);
    if (g === undefined || room.roundStarted) return;
    const map = this.deps.loadMap(room);
    if (map === null) return;
    if (g.timeout !== null) {
      g.timeout.cancel();
      g.timeout = null;
    }
    // `box_reports` is part of reset_round_state (emu_server.py L597), so the dedup set is per
    // *round*, not per room. Left alone it is a permanent record of every C->S 125 the room ever
    // relayed: it only self-clears past 256 entries, so a slow room keeps a stale set forever,
    // and a retransmission in match 2 is suppressed by match 1's entry.
    this.boxReports.delete(room.roomId);
    // `send_round_start` clears the negotiated relay edges before S->C 135 (emu_server.py L4483),
    // not at end_round: the edges describe "who has already been told to prefix traffic", and the
    // 135 peer table is rebuilt from scratch every match. Keeping them meant match two never sent
    // the enabling S->C 125 -- `ensureRelayLink` saw the edge and returned early -- so the clients
    // that keep the same slot silently ran that match on raw UDP with no relay prefix.
    room.relayLinks.clear();
    // Per-round UDP health, and the reset is deliberately lopsided. `udp_timeouts` is cleared
    // here (`emu_server.py:4345`) but *not* at end_round (`:4585`); `udp_fallback` is cleared in
    // both places. So after a match ends the prepare room still knows how bad the last round
    // was, and only the next match's 135 forgets it. Treating the pair symmetrically would be
    // tidier and would throw away the one number that explains a relay fallback.
    for (const m of room.all()) {
      m.udpTimeouts = 0;
      m.udpFallback = false;
    }

    const players = room.all().map((m) => {
      const charId = m.charId;
      const loadout = makeLoadout(this.deps.bombers, charId);
      // The reference mirrors the account's paid-item inventory into the loadout at
      // reset_round_state (`cash_items = {k: v for k, v in profile.cash_items.items() if v > 0}`).
      // Without this the loadout holds an empty map, so every cash-item spend is refused for
      // want of stock and every ride autofill lookup finds nothing -- the player owns the item
      // and the server behaves as if they never bought it.
      for (const [typeId, count] of m.session.profile.cashItems) {
        if (count > 0) loadout.cashItems.set(typeId, count);
      }
      return {
        slot: m.slot,
        uid: m.session.uid,
        charId,
        team: m.team,
        loadout,
      };
    });
    let round: Round;
    try {
      round = new Round({
        map, itemSeed: g.itemSeed, players, catalog: this.deps.catalog,
        // `undefined` falls back to the module default inside Round; an explicit 0 is passed
        // through and means "disable", exactly like `--fuse-fallback 0` / `--bubble-timeout 0`.
        fuseFallbackMs: this.deps.fuseFallbackMs,
        bubbleBackstopMs: this.deps.bubbleBackstopMs,
      });
    } catch (err) {
      this.deps.log(`[room ${room.roomId}] round construction failed: ${(err as Error).message}`);
      room.started = false;
      return;
    }
    g.round = round;
    g.starters = room.all().length;
    room.roundStarted = true;

    const relay = this.deps.relay();
    const peers = new Map<number, Array<{ ip: number; port: number }>>();
    if (relay !== null) {
      for (const m of room.all()) peers.set(m.slot, [{ ip: relay.peerIp, port: relay.port }]);
    }
    // One "Game/Ghost" per occupied slot, spawned before any 135 so the objects exist when the
    // first C->S 126 contact report could arrive. Every member is told about every slot,
    // including its own: the ghost pool is indexed by slot, not by viewer.
    for (const m of room.all()) {
      // 4 B form: bit 7 of slotFlags says "spawn this ghost", and the two bytes that follow are
      // its cell. Sending the 2 B form would create the pool entry with no position.
      for (const p of players) {
        // Positions live on the round, not on the constructor argument.
        const rp = round.players.get(p.slot);
        if (rp === undefined) continue;
        ghostSpawn(m.session, p.slot, p.slot, { row: rp.row, col: rp.col });
      }
    }
    for (const m of room.all()) {
      m.session.phase = 'game';
      roundStart(m.session, {
        // The clock base is NOT the drop seed: CGameClock+20 is its own value (map+209188) and
        // reusing the item seed here would make two unrelated clocks move together.
        clockSeed: g.clockSeed,
        localSlot: m.slot,
        roundSeconds: ROUND_SECONDS,
        relayIp: relay?.ip ?? 0,
        relayPort: relay?.port ?? 0,
        peers,
      });
    }
    this.deps.log(`[room ${room.roomId}] round started with ${players.length} players`);
  }

  private onLoadTimeout(room: Room): void {
    const g = this.games.get(room.roomId);
    if (g === undefined || !room.started || room.roundStarted) return;
    const stuck = room.all().filter((m) => !g.loadAcked.has(m.slot));
    this.deps.log(`[room ${room.roomId}] load timeout; dropping slots ${stuck.map((m) => m.slot).join(',')}`);
    for (const m of stuck) this.leave(room, m.session, m.slot);
    // Whoever is left and loaded can still play; nobody loaded means the match is abandoned.
    const remaining = room.all();
    if (remaining.length > 0 && remaining.every((m) => g.loadAcked.has(m.slot))) this.startRound(room);
    else if (remaining.length === 0) this.abandon(room);
  }

  /**
   * A player left mid-match: end the round for the others rather than leaving them stuck.
   *
   * `slot` is passed in rather than read off `session`, because the lobby has already vacated
   * it by the time this runs -- `session.slot` is 0xFF, which is not a ghost slot.
   */
  leave(room: Room, session: Session, slot: number): void {
    const g = this.games.get(room.roomId);
    if (g === undefined) return;
    const round = g.round;
    if (round !== null) {
      // The departing player's ghost must be dissolved for everyone still in the room, and the
      // packet must reach them *before* the room state changes out from under them.
      for (const m of room.all()) {
        if (m.session === session) continue;
        ghostDissolve(m.session, slot);
      }
      // Not a bare `players.delete`: every per-slot structure is keyed by slot number, so the
      // next player to take this slot would inherit the departing one's pool ownership, live
      // bombs and cooldowns. `leave_room` releases all of them for that reason.
      round.releaseSlot(slot);
      for (const [key, auth] of [...g.bombAuthority]) {
        if (auth.lastKicker === slot) g.bombAuthority.delete(key);
      }
      // Two different things look like "the round is over" and the reference keeps them apart
      // (emu_server.py:4806 vs 2509). Not enough players left to continue is an *abandonment*,
      // not a win: the survivor never beat anyone. `allowSolo` suppresses the abandonment check
      // precisely so a dummy account cannot be dropped to farm wins.
      const survivors = room.all().length;
      if (survivors < 2 && !this.deps.allowSolo) {
        this.deps.log(`[room ${room.roomId}] round abandoned: only ${survivors} player(s) left`);
        this.finishRound(room, null);
        g.loadAcked.delete(slot);
        g.loadRequested.delete(slot);
        return;
      }
      const winner = round.winner();
      if (winner !== null) this.finishRound(room, winner);
    }
    g.loadAcked.delete(slot);
    g.loadRequested.delete(slot);
  }

  /**
   * Ends the match and returns the room to prepare.
   *
   * `winner` is the winning *team*, or null when nobody won (the round was abandoned because too
   * few players remained). The distinction matters for results: an abandoned round must not be
   * recorded as a win for whoever happened to still be standing.
   */
  finishRound(room: Room, winner: number | null): void {
    const g = this.games.get(room.roomId);
    if (g === undefined || g.round === null) return;
    // Already decided: the delay is running and a second trigger must not re-arm it.
    if (g.roundEnding.handle !== null) return;
    // Spec L995/L6344: the reference delays 153 by `round_end_delay` only when the round was
    // *decided* (`round_decided`), so the death and victory animations finish on the client's own
    // copy of the board. An abandoned round (`winner === null`, e.g. `players_left`) settles
    // immediately -- there are no animations to honour, and holding the survivors in a dead
    // match for four seconds is worse than the missing polish. This asymmetry is in the
    // reference too: end_round(players_left) is called directly, not through the delay.
    if (winner === null) {
      this.settleRound(room, null);
      return;
    }
    // `had_multiple_players`: the reference gates `_check_round_outcome` on it, and that function
    // is where profiles are written -- so a round that began with one player decides nothing and
    // credits nobody, while `end_round` (the teardown) still runs when the timer or a departure
    // asks for it. Putting the check here, at the recording site, keeps the two jobs apart: this
    // method decides, `settleRound` tears down. Crediting a solo occupant was a live bug until
    // §94 wired C->S 96 to `allowSmall` and made a one-player round startable.
    if (g.starters < 2 && !this.deps.allowSolo) {
      this.deps.log(`[room ${room.roomId}] round not credited: it began with ${g.starters} player(s)`);
      // Tear it down without the four-second result animation: there is no result to animate.
      this.settleRound(room, null);
      return;
    }
    // Results are recorded *now*, not in the settle callback.
    //
    // The reference writes every member's profile at the moment the round is decided
    // (`_check_round_outcome`, right where `round_ending` is set) and only then arms the
    // four-second `round_end_delay` that leads to end_round. Recording at settle instead loses
    // anyone who leaves during the window: both implementations drop a departing member from
    // the room, so a settle-time sweep no longer sees them, and a player who quit after the
    // match was already decided never takes the loss -- or, worse, the winner's win when they
    // are the one who quits to dodge a loss. Deciding and recording are one event.
    this.recordResult(room, winner);
    g.roundEnding.handle = this.deps.schedule(() => {
      g.roundEnding.handle = null;
      this.settleRound(room, winner);
    }, ROUND_END_DELAY_MS);
  }

  /**
   * True while the winner is known but S->C 153 has not gone out.
   *
   * Positions and in-flight bubble/flame reactions are still legitimate during this window --
   * the client is playing an animation, not acting. What must not happen is consuming an item
   * or arming a new effect (spec L1122: act 0/10/12/14/15 are dropped).
   */
  isRoundEnding(room: Room): boolean {
    return this.games.get(room.roomId)?.roundEnding.handle !== null;
  }

  /**
   * The round hit its advertised time limit.
   *
   * Spec/`_on_round_deadline`: if the round is already decided, leave it alone -- the pending
   * S->C 153 belongs to the delayed settle and ending now would skip the result animation the
   * client is in the middle of playing. Otherwise end it with no winner: a timeout is not
   * anybody's victory, so no profile takes a win.
   */
  onRoundDeadline(room: Room): void {
    const g = this.games.get(room.roomId);
    if (g === undefined || g.round === null) return;
    g.deadline = null;
    if (!room.started || !room.roundStarted) return;
    // Kept even though finishRound refuses a second trigger on its own: this is where the
    // reference puts the check, and the difference is the *log*. Reaching finishRound would be
    // silently absorbed there, leaving no record that the timer fired during a decided round --
    // which is exactly the diagnostic an operator would want when a match "ended early".
    if (g.roundEnding.handle !== null) {
      this.deps.log(`[room ${room.roomId}] round deadline ignored: round already decided`);
      return;
    }
    this.deps.log(`[room ${room.roomId}] round timer expired after ${ROUND_SECONDS}s`);
    this.finishRound(room, null);
  }

  /** Same question, asked from the dispatcher where only the session is in hand. */
  isSessionRoundEnding(session: Session): boolean {
    if (session.roomId === null) return false;
    return this.games.get(session.roomId)?.roundEnding.handle !== null;
  }

  /**
   * Write every current member's win/loss for a decided round.
   *
   * Separate from `settleRound` because the two happen at different times: the reference records
   * at decision and settles four seconds later. Keeping them in one place is what made a
   * mid-window departure skip its result.
   */
  private recordResult(room: Room, winner: number): void {
    if (this.deps.recordRoundResult === undefined) return;
    // `winner` is a *team* index, and in FFA `winner()` returns `alive[0].team` -- which on an
    // FFA map is only the outfit colour, not an identity. Handing that number to the profile
    // writer and testing `m.team === winner` therefore credits every player who happened to
    // pick the same colour. The reference splits the two modes explicitly:
    //     won = (effective_team(s) == winner_team) if team_mode else (s in alive)
    // so the FFA test has to be membership, not equality.
    const round = this.games.get(room.roomId)?.round ?? null;
    if (round === null) return;
    // The round is still alive here (settle happens four seconds later), so the callback can ask
    // it directly rather than being handed a number it has to reinterpret.
    try {
      this.deps.recordRoundResult(room, round, winner);
    } catch (error) {
      // A failed transaction awards nobody; do not strand players in a permanently decided
      // match. There is currently no durable retry queue, so make the lost result visible.
      this.deps.log(`[room ${room.roomId}] round result persistence failed: ${String(error)}`);
    }
  }

  private settleRound(room: Room, winner: number | null): void {
    const g = this.games.get(room.roomId);
    if (g === undefined || g.round === null) return;
    // This method is the reference's `end_round`: pure teardown, always runs. The
    // `had_multiple_players` gate lives in `finishRound`, on the deciding side, because that is
    // where profiles are written -- keeping the two apart is what stops a solo round from both
    // being credited *and* from wedging the room.
    // `winner === null` is an abandoned round: nobody is credited, which is what the reference's
    // end_round(players_left) path does too -- it never reaches the profile loop. A *decided*
    // round was already recorded by `finishRound` at decision time, before the delay; recording
    // again here would double-count every match.
    // Every handle, not just the deadline: this is the reference's `end_round` ->
    // `cancel_round_handles()`. In particular the four-second `roundEnding` timer closes over
    // this room, so leaving it armed lets a previous match's result delay tear down the next one.
    this.cancelRoundHandles(g);
    room.roundStarted = false;
    room.started = false;
    g.round = null;
    // The set is per round (reset_round_state L597). Clearing it only at the *next* round start
    // leaves a window: between settle and the next 135 the room holds match one's keys, and a
    // room that is never rematched keeps them until it is destroyed. Same reason as
    // `bombAuthority` below -- the state belongs to the match that just ended.
    this.boxReports.delete(room.roomId);
    // `end_round` clears these as well (emu_server.py L4573). Both sites exist in the reference,
    // so both are needed here: start clears them for the match about to begin, and settle clears
    // them for the match that just ended, so a room nobody rematches holds no stale edges.
    room.relayLinks.clear();
    // Bomb keys restart at 1 every match and `bombAuthority` is keyed by them, so a record left
    // here becomes inherited authority for a bomb that no longer exists. The map lives on the
    // game precisely so a recycled key cannot pick up stale authority -- that promise only holds
    // if the map is emptied between matches. KICK_AUTHORITY_MS (5 s) hides the bug for slow
    // rematches and nothing at all for fast ones.
    g.bombAuthority.clear();
    for (const m of room.all()) {
      m.session.phase = 'prepare';
      m.ready = false;
      // Only the *fallback flag* is cleared here; `udpTimeouts` deliberately survives, matching
      // `emu_server.py:4585`, which clears `udp_addr`/`udp_fallback` at end_round but leaves the
      // counter for the next `reset_round_state` to reset. See `startRound` for why the two
      // differ: one describes the round that just ended, the other gates the next one.
      m.udpFallback = false;
      // `end_round` prunes here too (`emu_server.py:4577-4580`), for the same reason as the
      // start boundary: the set of slots a cached punch was collected against dies with the
      // match. Dropping only the binding leaves the elimination memory behind.
      this.deps.pruneRelay?.(m);
      m.udpAddr = null;
      // The round-end signal has to reach the client, or it stays in CGameStage 13 rendering a
      // match the server has already forgotten. S->C 153 wipes all eight CUser objects and
      // rebuilds 0..2; the prepare packets that follow must be deferred until after it, which is
      // what `requestPrepareSync(..., clearEmpty = true)` is for.
      roundEnd(m.session, room);
      this.deps.requestPrepareSync?.(m.session, true);
    }
    // 0x01 (in-game flag) | 0x80 (full state): the room just left stage 13 for 12, and the
    // directory has to say so or the listing keeps advertising a match nobody is in.
    this.deps.broadcastRoomUpdate?.(room, 0x01 | 0x80);
    this.deps.log(
      winner === null
        ? `[room ${room.roomId}] round over, no winner`
        : winner === DRAW
          ? `[room ${room.roomId}] round over, draw (nobody survived)`
          : `[room ${room.roomId}] round over, winner team ${winner}`,
    );
  }

  /**
   * Cancel every timer this room has armed -- the reference's `Room.cancel_round_handles()`
   * (`emu_server.py:513-519`), which loops over `round_deadline_handle`, `round_end_handle`,
   * `load_deadline_handle`, `load_flush_handle` and `tick_handle`.
   *
   * This existed in the reference from the start and had **no counterpart here**: `settleRound`
   * cancelled only `deadline`, and `abandon` only `timeout`. The two that leak are `flush` and
   * `roundEnding.handle`, and the second one is a live defect rather than untidiness:
   *
   * `finishRound` arms the 4 s S->C 153 delay with a closure over the `Room` object. Nothing
   * cancelled it, so if the round settled by another route and the room started a *new* match
   * inside those four seconds, the old timer fired during match two and called
   * `settleRound(room, winner)` -- tearing down a round that had just begun: `round = null`,
   * `started = false`, every member back to `prepare`. Measured with a two-player room
   * (probe `/tmp/stale2.ts`): R1 decided -> handle armed -> forced settle -> R2 live ->
   * four seconds later "round = null, room.started = false". A player who wins and immediately
   * rematches loses that match to their previous one's timer.
   *
   * Called from `settleRound` (the teardown, i.e. the reference's `end_round`) and from
   * `abandon`, which is where the reference calls it: `end_round` does
   * `if not room.started: return` first, so every live round reaches `cancel_round_handles()`.
   */
  private cancelRoundHandles(g: RoomGame): void {
    // Written out one field at a time rather than looped over an array. The loop is shorter but
    // hides *which* handles are covered: a grep for `cancel` inside a loop reports the loop
    // variable and nothing else, and adding a fifth handle would join the array silently or --
    // worse -- not at all. Listed this way, the set is visible at the cancel site, and the
    // contract test in `match.test.ts` asserts every one of these fields is null after a settle.
    g.timeout?.cancel();
    g.timeout = null;
    g.deadline?.cancel();
    g.deadline = null;
    g.flush?.cancel();
    g.flush = null;
    g.roundEnding.handle?.cancel();
    g.roundEnding.handle = null;
  }

  private abandon(room: Room): void {
    const g = this.games.get(room.roomId);
    if (g !== undefined) this.cancelRoundHandles(g);
    this.games.delete(room.roomId);
    // The set is keyed by roomId and outlives the Game object; without this a room that is
    // created and destroyed 500 times leaves 500 orphaned sets behind.
    this.boxReports.delete(room.roomId);
    room.started = false;
    room.roundStarted = false;
  }

  /** Advance a room's world clock. Returns the bombs that detonated, for broadcasting. */
  tick(room: Room, now: number): PlacedBomb[] {
    const g = this.games.get(room.roomId);
    if (g?.round == null) return [];
    const fired = g.round.tickExplosions(now);
    // Reap bombs past their retransmit grace window. Doing it on the tick rather than at
    // explosion time is what keeps the ack path working: a retransmit arriving a second after
    // the blast still finds its bomb and is re-acked instead of allocating a duplicate.
    g.round.pruneDeadBombs(now);
    // The reference's own 0.25 s sweep (_on_status_tick, emu_server.py:4400-4424) drops expired
    // use-credits and pre-deductions here too. TS reclaimed them lazily on read, which is correct
    // but lets a write-once-never-read entry survive to the end of the round.
    g.round.statusTick(now);
    // A bubble left alone must still resolve: without this, being trapped is a safe hiding
    // place that also keeps the round from ever being decided.
    const expired = g.round.expireBubbles(now);
    for (const slot of expired) {
      for (const m of room.all()) {
        // Same shape as a client-reported pop: 144 act=4 to everyone, then 158.
        playerAction(m.session, {
          slot, px: 0, py: 0, tail: { act: 4, killerSlot: 255, entries: [] },
          isActor: false,
        });
        playerDeath(m.session, slot);
      }
    }
    if (fired.length > 0 || expired.length > 0) {
      const winner = g.round.winner();
      if (winner !== null) this.finishRound(room, winner);
    }
    return fired;
  }

  /**
   * C->S 107 bomb placement.
   *
   * The payload is the client's *prediction*; the server decides the authoritative bomb. On a
   * rejection the client keeps its local bomb until the next state sync, which is why this
   * returns the placed bomb (or null) rather than throwing into the dispatcher.
   */
  placeBomb(
    room: Room,
    session: Session,
    req: {
      bombKey: number;
      row: number;
      col: number;
      power: number;
      flags: number;
      bombType?: number;
      ext?: { row2: number; col2: number; moveVal: number };
      /** C->S 107's u16 after the throw extension; echoed verbatim in S->C 138. */
      extra10?: number;
      /**
       * The 3-byte throw extension, split out from `ext` so `placeBomb` gets the fields it
       * actually validates. `ext` keeps the raw triple only for the S->C 138 echo.
       */
      throwTo?: { row: number; col: number; dir: number };
    },
  ): PlacedBomb | null {
    const g = this.games.get(room.roomId);
    if (g?.round == null) return null;
    try {
      const placed = g.round.placeBomb(
        {
          bombKey: req.bombKey,
          ownerSlot: session.slot,
          row: req.row,
          col: req.col,
          power: req.power,
          remote: (req.flags & 0x40) !== 0,
          thrown: (req.flags & 0x20) !== 0,
          ...(req.throwTo !== undefined ? { throwTo: req.throwTo } : {}),
        },
        this.deps.now(),
      );
      // S->C 138 goes to *every* member including the sender, even when the placement was a
      // retransmission: the sender needs it to bind its locally predicted bomb (bombKey = -1)
      // to the authoritative key, and the others need it to create the bomb at all. Any slot
      // that skips this packet has a world that drifts from the server's.
      for (const m of room.all()) {
        bombPlaced(m.session, {
          slot: placed.ownerSlot,
          bombId: req.bombKey,
          row: placed.row,
          col: placed.col,
          bombType: req.bombType ?? 0,
          // The authoritative power, not the client's guess: the server caps it by loadout.
          flags: (req.flags & 0xf0) | (placed.power & 0x0f),
          ext: req.ext,
          bombKey: placed.bombKey,
          // 138 echoes the reported triple, not the resolved cell: the client matches it against
          // its own prediction to bind bombKey = -1. Recomputing it here from `placed` would
          // hand back a different triple whenever the slide disagreed, and the client would
          // leave the prediction unbound.
          ...(req.throwTo !== undefined
            ? { ext: { row2: req.throwTo.row, col2: req.throwTo.col, moveVal: req.throwTo.dir } }
            : {}),
          ...(req.extra10 !== undefined ? { extra10: req.extra10 } : {}),
        });
      }
      return placed;
    } catch (err) {
      if (err instanceof RoundError) {
        this.deps.log(`[${session.peer}] op107 rejected: ${err.message}`);
        return null;
      }
      throw err;
    }
  }

  /**
   * C->S 109: report a bomb hit (dart) or a stuck/slid bomb.
   *
   * A zero delay means "explode now", which the reference does by running the blast wave and
   * then telling everyone with S->C 137; a non-zero delay only re-arms the fuse, and needs no
   * packet at all because every client already has the bomb from S->C 138.
   */
  reportBombHit(
    room: Room,
    session: Session,
    req: { bombKey: number; row: number; col: number; delayMs: number },
  ): boolean {
    const g = this.games.get(room.roomId);
    if (g?.round == null) return false;
    const now = this.deps.now();
    let bomb;
    try {
      bomb = g.round.requestDetonation(session.slot, req, now, g.bombAuthority.get(req.bombKey));
    } catch (err) {
      if (err instanceof RoundError) {
        this.deps.log(`[${session.peer}] op109 rejected: ${err.message}`);
        return false;
      }
      throw err;
    }
    if (bomb === null) return false;
    if (req.delayMs !== 0) return true;

    // The blast has to actually run now, not on the next tick: the sender is waiting for the
    // room to agree on the outcome, and a delayed tick would let it fire a second report.
    const fired = g.round.tickExplosions(now);
    if (fired.length > 0) {
      for (const m of room.all()) {
        bombBatch(m.session, fired.map((b) => ({ bombKey: b.bombKey, kind: 1 })));
      }
      const winner = g.round.winner();
      if (winner !== null) this.finishRound(room, winner);
    }
    return true;
  }

  /**
   * C->S 111: authoritative pickup.
   *
   * S->C 141 goes to every member, not just the picker: the others remove the ground item by
   * `instId` and mirror the picker's stats. A picker whose claim does not match the cell is
   * refused silently -- it keeps retrying for 200 ms, which is exactly the recovery the client
   * already implements.
   */
  pickUpItem(room: Room, session: Session, req: { instId: number; typeId: number }): boolean {
    const g = this.games.get(room.roomId);
    if (g?.round == null) return false;
    let result;
    try {
      result = g.round.pickupAt(session.slot, this.deps.catalog, this.deps.catalog.ships, this.deps.now(), req);
    } catch (err) {
      if (err instanceof RoundError) {
        this.deps.log(`[${session.peer}] op111 rejected: ${err.message}`);
        return false;
      }
      throw err;
    }
    if (result === null) return false;
    // GreenDevil (eff==12) does not apply a status: it authorises the client to scatter carried
    // items and lets it queue C->S 142. The window is opened here, by the item, so a client
    // cannot ask for one. Until this was wired up the flag was produced and dropped, and 142 was
    // gated on `fields[7]` instead -- a different field, and no window at all.
    if (result.greendevilScatter) {
      g.round.grantGreenDevil(session.slot, this.deps.now());
    }
    // The two trailing bytes are read by the client whenever `fields[1] == 0` and the category
    // is Lucci (97) or Treasure (99). Alphabet (98) does not read them, so sending them there
    // would shift every following field.
    const f = result.item.fields;
    const award = (f[1] ?? 0) === 0 && ((f[2] ?? 0) === 97 || (f[2] ?? 0) === 99)
      ? { multiplier: LUCCI_MULTIPLIER_NORMAL, pcroom: 0 }
      : undefined;
    for (const m of room.all()) {
      itemPickedUp(m.session, {
        slot: session.slot,
        instId: result.instId,
        typeId: result.item.typeId,
        award,
      });
    }
    return true;
  }

  /**
   * C->S 112: kick a bomb. S->C 139 goes to everyone, the kicker included, because neither the
   * kicker nor its peers ran the slide locally.
   */
  kickBomb(room: Room, session: Session, req: { row: number; col: number }): boolean {
    const g = this.games.get(room.roomId);
    if (g?.round == null) return false;
    const now = this.deps.now();
    const kicked = g.round.kickBomb(session.slot, req, now);
    if (kicked === null) return false;
    // Kicking grants C->S 109 authority over that bomb for the next few seconds.
    this.noteBombTouch(room, kicked.bomb.bombKey, session.slot, now);
    for (const m of room.all()) {
      bombKicked(m.session, {
        slot: session.slot,
        act: kicked.direction,
        bombKey: kicked.bomb.bombKey,
        row: kicked.rest.row,
        col: kicked.rest.col,
      });
    }
    return true;
  }

  /**
   * C->S 113: the player-action family, re-packed as S->C 144 (and 158 for a real death).
   *
   * `act` in the high nibble of b0 selects the behaviour; the low nibble must be the sender's
   * own slot. Each act has its own tail, and two of them (12 and 15) are longer for the actor
   * than for the other members, so this cannot be a blanket broadcast.
   */
  playerAction(
    room: Room,
    session: Session,
    msg: { act: number; px: number; py: number; reader: PacketReader },
  ): void {
    const g = this.games.get(room.roomId);
    if (g?.round == null) return;
    const round = g.round;
    const now = this.deps.now();
    const slot = session.slot;

    // Spec L1122: once the round is decided the client keeps flushing in-flight bubble and
    // flame reactions, but it must not consume items or arm new effects -- sub_44E498 only runs
    // while the local match is live, so a act=0/10/12/14/15 arriving now is a replay or a spoof.
    // Dropped *before* the position sync below, so a dropped packet cannot even move the avatar.
    if (g.roundEnding.handle !== null && DROPPED_WHEN_ENDING.has(msg.act)) {
      this.deps.log(`[${session.peer}] op113 act=${msg.act} ignored: round already decided`);
      return;
    }

    // act 12 reports the *target's* pixel position in the header, not the sender's, so the
    // sender's own position must not be moved from it.
    if (msg.act !== 12) {
      // Pixel -> cell via `Round.cellOfPx`, the reference's `cell_of_px` (emu_server.py:700-704).
      // Not `Math.floor(py/40), Math.floor(px/40)`: that formula omits both of the reference's
      // offsets (`(py-15)/40`, `(px+20)/40`), so it disagrees with the oracle on 65% of the pixel
      // positions inside a cell and always on the "cell centre" pixels a client reports when it
      // has not walked to a cell edge. Every proximity rule downstream (op107 / op110 / op123
      // reach, pickup reach, `occupied_by_player`) is a comparison of *cells*, so a wrong cell
      // is not cosmetic -- it decides whether a placement or a push is legal.
      const cell = round.cellOfPx(msg.px, msg.py);
      round.setPosition(slot, cell.row, cell.col);
    }

    /**
     * Send one 144, choosing the actor-specific tail per recipient.
     *
     * The recipient set is *not* uniform across acts, and this is the detail the spec is explicit
     * about: act 4, act 12 and act 15 go to everyone including the sender, every other act goes
     * to the others only. The reason is visible in what each act means. The sender of act 8
     * already moved itself, the sender of act 0 already spent the item, the sender of act 3
     * already ran its own local escape -- echoing those back makes the client replay an effect
     * it has already applied. act 4 is the opposite: the dying client ran only its local item
     * scatter and has *not* yet been through `sub_44A253`, so it needs the broadcast too; act 12
     * names a third party whose bubble the sender has no local copy of; and act 15's actor is
     * the *only* recipient that reads the `v9`/`msgId` tail at all.
     */
    const broadcast = (
      tail: Parameters<typeof playerAction>[1]['tail'],
      toAll = false,
    ): void => {
      for (const m of room.all()) {
        const isActor = m.session === session;
        if (isActor && !toAll) continue;
        playerAction(m.session, { slot, px: msg.px, py: msg.py, tail, isActor });
      }
    };

    switch (msg.act) {
      case 1: {
        // Ride broken by flame. The client's case 1 reads nothing, so no tail is written.
        const player = round.players.get(slot);
        if (player === undefined || !player.alive || player.loadout.mountType < 0) return;
        player.loadout.mountType = -1;
        player.loadout.mountShip = 0;
        player.loadout.mountHp = 0;
        player.loadout.mountAbilities.clear();
        broadcast({ act: 1 });
        return;
      }
      case 2: {
        // Enter a bubble voluntarily (a ghost contact while mounted).
        const p = round.players.get(slot);
        if (p === undefined || !p.alive || p.trapped || p.loadout.mountType >= 0) return;
        p.trapped = true;
        p.trappedAt = now;
        broadcast({ act: 2 });
        return;
      }
      case 3: {
        // Escape a bubble alive. flag != 0 is the self-needle path (target must be 255);
        // flag == 0 names the rescuing teammate.
        const target = msg.reader.u8();
        const flag = msg.reader.u8();
        const p = round.players.get(slot);
        if (p === undefined || !p.alive || !p.trapped) return;
        if (flag !== 0) {
          if (target !== 255) return;
          if (!consumeActive(p.loadout, new Set([TYPE_ID_NIDDLE]))) return;
        } else if (!round.escapeTrapped(slot, { rescuer: target, now }).ok) {
          return;
        }
        if (flag !== 0 && !round.escapeTrapped(slot, { rescuer: null, now }).ok) return;
        broadcast({ act: 3, flag });
        return;
      }
      case 4: {
        // Death report: the dying client lists what it drops and who it thinks popped it.
        const killer = msg.reader.u8();
        const count = msg.reader.u8();
        // Same bound as the reference (cnt > 64), plus the body-length check it also does.
        // Without the length check a truncated packet throws from inside PacketReader instead
        // of being dropped; the throw is caught upstream, so the difference is only the log
        // line -- but the reference's behaviour is the one to match, and the bound is what
        // keeps a forged count from driving a 64-entry allocation off a 3-byte body.
        if (count > 64 || msg.reader.remaining < count * 3) return;
        const entries = Array.from({ length: count }, () => ({
          row: msg.reader.u8(),
          col: msg.reader.u8(),
          instId: msg.reader.u8(),
        }));
        const p = round.players.get(slot);
        if (p === undefined || !p.alive) return;
        // Only a genuinely trapped player can be popped; an untrapped client reporting its own
        // death is either the ghost-contact instant-death path or a forged packet, and the
        // reference lets both through with no killer credit.
        const credited = killer !== 255 ? killer : null;
        // The client's report *is* the drop list (`_pop_trapped_player`'s `client_drops`), so it
        // is handed to the pop rather than ignored. `popTrapped` returns what actually landed,
        // which is what S->C 144 must echo -- the reference sends `respawned`, not the request.
        const landed = round.popTrapped(slot, credited, now, entries).landed;
        broadcast({ act: 4, killerSlot: credited ?? 255, entries: landed }, true);
        for (const m of room.all()) playerDeath(m.session, slot);
        const winner = round.winner();
        if (winner !== null) this.finishRound(room, winner);
        return;
      }
      case 6: {
        // Winner pose: not a state change, but it is what tells the room the match is decided.
        const p = round.players.get(slot);
        if (p === undefined || !p.alive || p.trapped) return;
        broadcast({ act: 6 });
        const winner = round.winner();
        if (winner !== null) this.finishRound(room, winner);
        return;
      }
      case 5: {
        // Position sync for a group of slots. Pure relay: the tail is `u8 n` followed by
        // n*{u8 slot, u16 x, u16 y}, and the server does not arbitrate it.
        const n = msg.reader.u8();
        if (n > 8 || msg.reader.remaining < n * 5) return; // more slots than exist, or truncated
        const entries = Array.from({ length: n }, () => ({
          slot: msg.reader.u8(),
          x: msg.reader.u16(),
          y: msg.reader.u16(),
        }));
        broadcast({ act: 5, entries });
        return;
      }
      case 7:
      case 8: {
        // SetPos. The client's cases 7 and 8 read nothing, so the body is the bare header;
        // the sender has already applied its own move.
        const p = round.players.get(slot);
        if (p === undefined || !p.alive) return;
        broadcast({ act: msg.act });
        return;
      }
      case 9: {
        // SetPos + sub_4470E1, the same position-sync family as act=8. This branch used to
        // relay unconditionally, so a dead player could still drive its own position -- the
        // exact asymmetry act=8 already guards against. Death must freeze movement too.
        const p = round.players.get(slot);
        if (p === undefined || !p.alive) return;
        const b0 = msg.reader.u8();
        const b1 = msg.reader.u8();
        const b2 = msg.reader.u8();
        broadcast({ act: 9, b0, b1, b2 });
        return;
      }
      case 0: {
        // Use an active or cash item. All-or-nothing: an unpaid request grants nothing, in
        // particular no dart or remote-bomb credit.
        const activeUsed = msg.reader.u8();
        const typeId = msg.reader.u8();
        const cashUsed = msg.reader.u8();
        if (cashUsed > 0 && msg.reader.remaining >= 4) msg.reader.u32();
        const spent = round.spendActive(slot, { activeUsed, typeId, cashUsed }, now);
        if (!spent.ok) {
          this.deps.log(`[${session.peer}] op113 act=0 rejected: ${spent.reason}`);
          return;
        }
        if (activeUsed === 0 && cashUsed === 0) return; // pure echo, nothing consumed
        const player = round.players.get(slot);
        // The count that changed has to reach the account, or the spend is undone at the next
        // login: the loadout is rebuilt from the profile every round, and the profile is rebuilt
        // from the database every session. `spendActive` has already decremented the loadout.
        if (cashUsed > 0 && player !== undefined) {
          const left = player.loadout.cashItems.get(typeId) ?? 0;
          this.deps.saveCashItem?.(session, typeId, left);
          session.profile.cashItems.set(typeId, left);
        }
        if (player !== undefined) {
          if (spent.useAction === USE_ACTION_DART || spent.useAction === USE_ACTION_REMOTE_BOMB) {
            round.grantCredit(slot, spent.useAction, now);
          } else if (spent.useAction === USE_ACTION_POTION) {
            cureNegative(player.loadout);
          } else if (spent.useAction === USE_ACTION_SHIELD) {
            // act=0 only arms the shield; act=10 is what applies it.
            player.loadout.setStatus('shield_pending', 600, now);
            player.loadout.eventItems.set('shield_ms', spent.shieldMs);
          }
        }
        broadcast({ act: 0, activeUsed, typeId, cashUsed });
        return;
      }
      case 10: {
        const p = round.players.get(slot);
        if (p === undefined || !p.alive) return;
        if (p.loadout.hasStatus('shield_pending', now)) {
          p.loadout.clearStatus('shield_pending');
          const ms = p.loadout.eventItems.get('shield_ms') ?? 2000;
          // The status is expressed in frames of 60 ms each, so a duration in ms converts by
          // division -- and the result is in frames, not milliseconds.
          p.loadout.setStatus('shield', Math.max(1, Math.round(ms / STATUS_FRAME_MS)), now);
        } else if (!p.loadout.hasStatus('shield', now)) {
          return; // never used a shield: nothing to apply
        }
        broadcast({ act: 10 });
        return;
      }
      case 11: {
        // Shield absorbed one flame hit; consume it.
        const p = round.players.get(slot);
        if (p === undefined || !p.alive || !p.loadout.hasStatus('shield', now)) return;
        p.loadout.clearStatus('shield');
        broadcast({ act: 11 });
        return;
      }
      case 12: {
        // Couple needle: rescue a trapped same-team partner. The header carries the target's
        // position, which is why act 12 skips the sender's own position update above.
        const target = msg.reader.u8();
        const msgId = msg.reader.remaining >= 4 ? msg.reader.u32() : 0;
        const p = round.players.get(slot);
        const t = round.players.get(target);


        if (p === undefined || t === undefined) return;
        // `effectiveTeam`, not the raw team byte: on an FFA map (Map/* raw[2] == 1) the team
        // byte is only the outfit colour (sub_4D4434), so two same-coloured strangers would
        // rescue each other instead of popping each other. `effectiveTeam` returns the slot in
        // that mode, which is what sub_4F3D22 relies on.
        if (!p.alive || p.trapped || target === slot) return;
        if (round.effectiveTeam(target) !== round.effectiveTeam(slot)) return;
        if (!t.alive || !t.trapped) return;
        if (!consumeActive(p.loadout, new Set([TYPE_ID_CP_NIDDLE]))) return;
        // Same conversion as the sender's own position above: the act=12 header carries the
        // *target's* pixels (emu_server.py:3572, "sub_44E8A1 (act=12) writes the TARGET's px/py"),
        // and the reference stores them as pixels before any consumer maps them to a cell.
        const targetCell = round.cellOfPx(msg.px, msg.py);
        round.setPosition(target, targetCell.row, targetCell.col);
        round.escapeTrapped(target, { rescuer: null, now });
        broadcast({ act: 12, targetSlot: target, msgId }, true);
        return;
      }
      case 13: {
        const p = round.players.get(slot);
        if (p === undefined || !p.alive || !p.trapped) return;
        round.escapeTrapped(slot, { rescuer: null, now });
        broadcast({ act: 13 });
        return;
      }
      case 14: {
        // Skin needle: the trapped sender already popped its own bubble locally.
        const skinIdx = msg.reader.u8();
        const flag = msg.reader.u8();
        const p = round.players.get(slot);
        if (p === undefined || !p.alive || !p.trapped) return;
        // ids 95..105 are the skin needles, all sharing the same "pop your own bubble" effect.
        if (!consumeActive(p.loadout, SKIN_NEEDLE_IDS)) return;
        round.escapeTrapped(slot, { rescuer: null, now });
        broadcast({ act: 14, skinIdx, flag });
        return;
      }
      case 15: {
        // Rescue coin: spawns an effect for everyone; it does NOT revive the sender.
        const hasValRaw = msg.reader.u8();
        const typeId = msg.reader.u8();
        if (typeId !== TYPE_ID_RESCUE_COIN) return;
        const v9 = msg.reader.u8();
        let msgId = 0;
        if (v9 > 0 && msg.reader.remaining >= 4) {
          msgId = msg.reader.u32();
          if (msg.reader.remaining >= 1) {
            const localIdx = msg.reader.u8();
            if (localIdx !== 255 && msg.reader.remaining >= 2) msg.reader.string();
          }
        }
        const p = round.players.get(slot);
        if (p === undefined || !p.alive || p.trapped) return;
        if (room.f2002 !== 14) return; // the coin only exists in this room mode
        if (!consumeActive(p.loadout, new Set([TYPE_ID_RESCUE_COIN]))) return;
        // C->S sends [u8 remaining, u8 itemType, u8 v9, ...] and S->C echoes that third byte as
        // `hasVal` so the client can decide whether a msgId follows. The reference writes it
        // unclamped (`w.u8(v9 & 0xFF)`), and the msgId is present iff v9 > 0 -- clamping to 1
        // here would misreport the count for any v9 > 1.
        void hasValRaw;
        // `toAll` on purpose: the reference sends act 15 with no `exclude_slot`, and the tail
        // writer only gives the u8/u32 to `isActor` -- so excluding the sender would make those
        // bytes unreachable and the payer would never see the effect it just paid for.
        broadcast({ act: 15, hasVal: v9, msgId }, true);
        return;
      }
      default:
        this.deps.log(`[${session.peer}] op113 unhandled act=${msg.act} (logged only)`);
        return;
    }
  }

  /**
   * C->S 120: throw a dart. Re-broadcast as S->C 145 to the *other* members only.
   *
   * The thrower spawned the dart locally when it consumed the item in act=0, so echoing the
   * packet back gives them a duplicate. `flag == 1` is the control form and carries no body.
   */
  dartThrow(
    room: Room,
    session: Session,
    msg: { zero: number; x: number; y: number; dir: number; dist: number },
  ): void {
    const g = this.games.get(room.roomId);
    if (g?.round == null) return;
    const now = this.deps.now();
    // Every check below runs unconditionally. There is no bodyless variant of C->S 120 to skip
    // them for: the reference reads eight bytes, rejects `zero != 0`, and only then spends the
    // Dart credit. Shape first, credit second, so a malformed throw does not burn the item.
    if (msg.zero !== 0 || msg.dir >= 4) {
      this.deps.log(`[${session.peer}] op120 rejected: hdr=${msg.zero} dir=${msg.dir}`);
      return;
    }
    // The reference caps this at `13 * 40` because its map was 13 rows; derive it from the
    // map instead so a larger arena is not silently unthrowable.
    if (msg.dist > g.round.maxDartDistance()) {
      this.deps.log(`[${session.peer}] op120 distance out of range: ${msg.dist}`);
      return;
    }
    // The dart is only legitimate if this slot spent the item moments ago. Without the credit,
    // any client could spray darts.
    if (!g.round.consumeCredit(session.slot, USE_ACTION_DART, now)) {
      this.deps.log(`[${session.peer}] op120 without a dart credit; dropped`);
      return;
    }
    for (const m of room.all()) {
      if (m.session === session) continue;
      dartSpawn(m.session, { flag: 0, x: msg.x, y: msg.y, dir: msg.dir, dist: msg.dist });
    }
  }

  /**
   * C->S 142: the *holder* reports that a carried item was knocked out of them.
   *
   * Re-broadcast as S->C 181 so every client spawns the same falling item at the same cell. The
   * client names the pool index because it is the only side that knows which of the pool's items
   * it was carrying.
   */
  carriedItemScatter(
    room: Room,
    session: Session,
    msg: { slot: number; poolIdx: number; row: number; col: number },
  ): void {
    const g = this.games.get(room.roomId);
    if (g?.round == null) return;
    if (msg.slot !== (session.slot & 0x0f)) {
      this.deps.log(`[${session.peer}] op142 slot mismatch: got=${msg.slot} actual=${session.slot}`);
      return;
    }
    if (msg.poolIdx > MAX_POOL_IDX) {
      this.deps.log(`[${session.peer}] op142 pool index out of range: ${msg.poolIdx}`);
      return;
    }
    if (msg.row >= g.round.map.height || msg.col >= g.round.map.width) {
      this.deps.log(`[${session.peer}] op142 cell out of range: ${msg.row},${msg.col}`);
      return;
    }
    // The GreenDevil window comes first, matching the reference's order in op142: a slot with no
    // live window has no business scattering anything, whatever it happens to own. The window is
    // granted by picking the item up (eff==12) and spent 1.5 s per scatter rather than reset, so
    // it cannot be extended by using it.
    const now = this.deps.now();
    if (!g.round.hasGreenDevil(msg.slot, now)) {
      this.deps.log(`[${session.peer}] op142 no active GreenDevil scatter window for slot ${msg.slot}`);
      return;
    }
    // Ownership is the point of the packet (spec L893: `picked_owner[instId] == slot`). Without
    // this check any peer can name any pool index -- including one another player is carrying --
    // and every client would spawn a duplicate of an item that is still in somebody's hands.
    // `scatterCandidate` also enforces `f7 == 0`: RedDevil (112) and Lucci/Treasure are `f7 = 1`
    // and must survive death, so they are never scatters even when their owner asks.
    if (g.round.scatterCandidate(msg.poolIdx, msg.slot, this.deps.catalog) === null) {
      this.deps.log(`[${session.peer}] op142 not a scattershot owner of pool item ${msg.poolIdx}`);
      return;
    }
    // sub_4E10A1: the target must be reachable ground -- in bounds, not solid, and free of a
    // ground item, a bomb, or a live player. A scatter into a wall strands the item.
    if (!g.round.canScatterTo(msg.row, msg.col)) {
      this.deps.log(`[${session.peer}] op142 invalid scatter cell: ${msg.row},${msg.col}`);
      return;
    }
    // Released only after both checks pass, so a rejected scatter cannot free a peer's entry.
    // It must also land on the ground in the same step: releasing alone leaves the instance owned
    // by nobody and present nowhere, so the item disappears for the rest of the match even though
    // every client is told which cell it was scattered to.
    if (!g.round.dropOnGround(msg.poolIdx, msg.slot, msg.row, msg.col)) {
      g.round.releaseInstance(msg.poolIdx, msg.slot);
    }
    // Spent after acceptance, never before: a refused scatter must not cost the player part of
    // a window it never used.
    g.round.spendGreenDevil(msg.slot);
    for (const m of room.all()) {
      carriedItemScatter(m.session, {
        slot: msg.slot,
        instId: msg.poolIdx,
        row: msg.row,
        col: msg.col,
      });
    }
  }

  /**
   * C->S 125: box-interaction diagnostic. Recorded and deduplicated per room, never forwarded.
   *
   * The client sends this when its local box state disagrees with the map's; it is a desync
   * report, not a command. Deduplicating matters because retransmissions would otherwise fill
   * the log with the same line, and the room's set is capped so a hostile client cannot grow it
   * without bound.
   */
  boxDiag(
    room: Room,
    session: Session,
    msg: { a2: number; a3: number; slot: number; a4: number },
  ): void {
    // Guarded like every other game-channel entry point: a report that arrives before the round
    // exists has nothing to disagree with, and accepting it would let lobby traffic grow the
    // per-room set. The reference rejects game ops outside an active round for the same reason.
    if (this.games.get(room.roomId)?.round == null) return;
    const key = `${msg.slot & 0x0f}:${msg.a2}:${msg.a3}:${msg.a4}`;
    if (this.boxReports.get(room.roomId)?.has(key) === true) return;
    let set = this.boxReports.get(room.roomId);
    if (set === undefined) {
      set = new Set<string>();
      this.boxReports.set(room.roomId, set);
    }
    set.add(key);
    if (set.size > 256) set.clear();
    this.deps.log(
      `[${session.peer}] op125 box diag sender=${session.slot} payload=(${msg.a2},${msg.a3},${msg.slot},${msg.a4})`,
    );
  }

  /**
   * Enable the `from` -> `to` relay direction, once, via S->C 125.
   *
   * The wire form is just `u8 slot`: S->C 125 is the same packet the client uses for other
   * "look at slot N" purposes, and its op-125 handler calls `sub_5ECBF0(slot)`, which sets
   * `CUDPPeer[slot]+76 = 1`. That flag is what makes the client's own UDP send path additionally
   * copy each datagram to the relay with an 8-byte `[myUid][peerUid]` prefix.
   *
   * Returns false when the edge was already enabled. Sending the notification twice is not
   * harmful but hides bugs, and a caller that treats the return value as "did we just change
   * something" needs it to be honest.
   */
  ensureRelayLink(room: Room, from: RoomMember, to: RoomMember): boolean {
    const edge = from.slot * 16 + to.slot;
    if (room.relayLinks.has(edge)) return false;
    room.relayLinks.add(edge);
    // With no relay configured the client has nowhere to send the copy, so the flag would only
    // add 8 bytes per datagram for nothing. Record the edge anyway: the decision is made, and a
    // later retry should not repeat the log line.
    if (this.deps.relay() === null) return false;
    from.session.send(new PacketWriter(125, S2C_MODE).u8(to.slot & 0xff));
    return true;
  }

  /** Resolve a peer slot to a member of the sender's own started room. */
  /**
   * Validate a C->S 147/149 UDP-health report against the reporter's active game room.
   *
   * The reference's `_game_peer` (`emu_server.py:3937-3949`) refuses unless the *reporter* is in
   * `game_loading` or `game`, and this check was missing here. It is not decorative: a reporter
   * who leaves a started room gets `phase = "lobby"` while the survivors' match keeps running
   * (`channel.ts:1941`), so without the gate a player who has already left the match can still
   * switch a pair of active players onto the TCP relay by sending C->S 147. The reference drops
   * that frame; TS answered it with S->C 125 and a live relay edge.
   *
   * Only the reporter's phase is checked, matching the reference -- the *peer* may legitimately
   * still be loading while the reporter is already in game.
   */
  peerIn(room: Room, session: Session, peerSlot: number): RoomMember | null {
    if (session.phase !== 'game_loading' && session.phase !== 'game') return null;
    if (room.chiefUid === undefined && !room.started) return null;
    const peer = room.memberAt(peerSlot);
    if (peer === undefined || peer.session === session) return null;
    return peer;
  }

  /** Per-room C->S 125 dedup sets. */
  private readonly boxReports = new Map<number, Set<string>>();

  /**
   * C->S 126: an untrapped player touched a ghost.
   *
   * Validation and a log line, and nothing else. This one is easy to over-implement, so the
   * shape of the reference matters: the client has *already* reacted locally before sending
   * this, and it then sends the state change itself -- C->S 113 act=2 when mounted, act=4
   * (instant death, no bubble phase) when not. Applying either here as well would double it:
   * the bubble would be entered twice and the death reported twice.
   *
   * It is also one-way: `CGameStage::sub_4F672F` has no S->C 126 case at all, so there is no
   * acknowledgement to send and no target to name.
   */
  ghostContact(room: Room, session: Session, ghostSlot: number): void {
    const g = this.games.get(room.roomId);
    if (g?.round == null) return;
    const player = g.round.players.get(session.slot);
    if (player === undefined || !player.alive || player.trapped) return;
    if (ghostSlot >= 8) {
      this.deps.log(`[${session.peer}] op126 out-of-range ghostSlot=${ghostSlot} from slot=${session.slot}`);
      return;
    }
    this.deps.log(`[${session.peer}] op126 ghost contact slot=${session.slot} ghostSlot=${ghostSlot}`);
  }

  /**
   * C->S 123: drill an adjacent box.
   *
   * S->C 154 goes to every member including the sender (sub_4ECD11 runs the damage animation
   * and the local drop spawn on each client). There is deliberately no S->C 123: CGameStage has
   * no handler for it, and a client that received one would ignore it while the rest of the
   * room saw a box that never changed.
   */
  drillBox(room: Room, session: Session, req: { row: number; col: number; direction: number }): boolean {
    const g = this.games.get(room.roomId);
    if (g?.round == null) return false;
    let result;
    try {
      result = g.round.drillBox(session.slot, req, this.deps.now());
    } catch (err) {
      if (err instanceof RoundError) {
        this.deps.log(`[${session.peer}] op123 rejected: ${err.message}`);
        return false;
      }
      throw err;
    }
    if (result === null) return false;
    for (const m of room.all()) {
      drillAck(m.session, { row: result.row, col: result.col, slot: session.slot, direction: result.direction });
    }
    return true;
  }

  /**
   * C->S 110: push a movable box. S->C 140 goes to everyone, the pusher included, since the
   * client does not predict pushes.
   */
  pushBox(
    room: Room,
    session: Session,
    req: { objKey: number; fromRow: number; fromCol: number; toRow: number; toCol: number },
  ): boolean {
    const g = this.games.get(room.roomId);
    if (g?.round == null) return false;
    let pushed;
    try {
      pushed = g.round.pushBox(session.slot, req, this.deps.now());
    } catch (err) {
      if (err instanceof RoundError) {
        this.deps.log(`[${session.peer}] op110 rejected: ${err.message}`);
        return false;
      }
      throw err;
    }
    if (pushed === null) return false;
    for (const m of room.all()) pushedObject(m.session, { ...pushed, slot: session.slot });
    return true;
  }

  /**
   * Record the last player to touch a bomb, which is what grants C->S 109 authority.
   *
   * Kept on the game rather than the bomb so a recycled key cannot inherit stale authority.
   */
  noteBombTouch(room: Room, bombKey: number, slot: number, now: number): void {
    this.games.get(room.roomId)?.bombAuthority.set(bombKey, { lastKicker: slot, lastTouchAt: now });
  }

  /** Release all per-room state. */
  forget(room: Room): void {
    this.abandon(room);
  }
}

export { DEFAULT_BOMBER_ATTR };
