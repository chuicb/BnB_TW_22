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
import { makeLoadout, Round, RoundError, type PlacedBomb } from '../game/round.ts';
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
  playerLoadDone,
  pushedObject,
  roundStart,
  type SlotSpawn,
} from './packets.ts';
import type { Session } from './session.ts';
import type { Room } from './room.ts';

/** How long to wait for every load ack before dropping the stuck clients. */
export const LOAD_TIMEOUT_MS = 30_000;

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

export interface GameDeps {
  /** Resolve a room's map by id/name, or null when the map cannot be loaded. */
  loadMap(room: Room): MapData | null;
  catalog: ItemCatalog;
  bombers: BomberCatalog;
  /** Relay endpoint advertised in S->C 135, or null to tell clients to go peer-to-peer. */
  relay(): { ip: number; port: number } | null;
  log: (msg: string) => void;
  now: () => number;
  /** Schedule `fn` after `ms`; returns a handle for cancellation. */
  schedule(fn: () => void, ms: number): { cancel(): void };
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
      g = { loadAcked: new Set(), loadRequested: new Set(), round: null, itemSeed: 0, clockSeed: 0, timeout: null, flush: null, bombAuthority: new Map() };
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
  tryStart(session: Session, room: Room): boolean {
    if (room.started) return false;
    if (room.chiefUid !== session.uid) {
      this.deps.log(`[${session.peer}] start refused: not the chief`);
      return false;
    }
    if (!room.allReady()) {
      this.deps.log(`[${session.peer}] start refused: not all players are ready`);
      return false;
    }
    const map = this.deps.loadMap(room);
    if (map === null) {
      // Starting without a map would send S->C 113 with no grid and the client would freeze.
      this.deps.log(`[room ${room.roomId}] start refused: map ${room.mapName} could not be loaded`);
      return false;
    }

    const g = this.game(room);
    g.loadAcked.clear();
    g.loadRequested.clear();
    // A seed of 0 is legal for the LCG but reads as "unset" in the reference, which would
    // re-roll per client and desynchronise the drops.
    g.itemSeed = (Math.random() * 0x100000000) >>> 0 || 1;
    // Independent of the drop seed; the client uses it only to seed its clock, and sharing one
    // value across two meanings is how a later change to either silently breaks the other.
    g.clockSeed = (Math.random() * 0x100000000) >>> 0;
    room.started = true;
    room.roundStarted = false;

    const slots: SlotSpawn[] = room.all().map((m) => ({
      slot: m.slot,
      spawnIndex: m.slot % Math.max(1, map.spawns.length),
      charId: m.charId,
      team: m.team,
    }));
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
    g.timeout = this.deps.schedule(() => this.onLoadTimeout(room), LOAD_TIMEOUT_MS);
    g.flush = this.deps.schedule(() => this.flushLoadRequests(room), LOAD_REQUEST_DELAY_MS);
    this.deps.log(`[room ${room.roomId}] match loading: ${slots.length} players, seed ${g.itemSeed.toString(16)}`);
    return true;
  }

  /** C->S 145 / 150: a client has the map. Ask for the ack on the first one, start on the last. */
  acknowledgeLoad(session: Session, room: Room, ack: boolean): void {
    const g = this.games.get(room.roomId);
    if (g === undefined || !room.started || room.roundStarted) return;
    if (!ack) {
      // A client that reports a load failure cannot be carried; drop it and let the rest go.
      this.deps.log(`[${session.peer}] load failed; removing from the match`);
      this.leave(room, session, session.slot);
      return;
    }
    const slot = session.slot;
    if (!g.loadRequested.has(slot)) {
      g.loadRequested.add(slot);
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

    const players = room.all().map((m) => {
      const charId = m.charId;
      return {
        slot: m.slot,
        uid: m.session.uid,
        charId,
        team: m.team,
        loadout: makeLoadout(this.deps.bombers, charId),
      };
    });
    let round: Round;
    try {
      round = new Round({ map, itemSeed: g.itemSeed, players, catalog: this.deps.catalog });
    } catch (err) {
      this.deps.log(`[room ${room.roomId}] round construction failed: ${(err as Error).message}`);
      room.started = false;
      return;
    }
    g.round = round;
    room.roundStarted = true;

    const relay = this.deps.relay();
    const peers = new Map<number, Array<{ ip: number; port: number }>>();
    if (relay !== null) {
      for (const m of room.all()) peers.set(m.slot, [{ ip: relay.ip, port: relay.port }]);
    }
    // One "Game/Ghost" per occupied slot, spawned before any 135 so the objects exist when the
    // first C->S 126 contact report could arrive. Every member is told about every slot,
    // including its own: the ghost pool is indexed by slot, not by viewer.
    for (const m of room.all()) {
      for (const p of players) ghostSpawn(m.session, p.slot);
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
      round.players.delete(slot);
      const winner = round.winner();
      if (winner !== null) this.finishRound(room, winner);
    }
    g.loadAcked.delete(slot);
    g.loadRequested.delete(slot);
  }

  /** Ends the match and returns the room to prepare. */
  finishRound(room: Room, winner: number): void {
    const g = this.games.get(room.roomId);
    if (g === undefined || g.round === null) return;
    room.roundStarted = false;
    room.started = false;
    g.round = null;
    for (const m of room.all()) {
      m.session.phase = 'prepare';
      m.ready = false;
    }
    this.deps.log(`[room ${room.roomId}] round over, winner team ${winner}`);
  }

  private abandon(room: Room): void {
    const g = this.games.get(room.roomId);
    if (g?.timeout != null) g.timeout.cancel();
    this.games.delete(room.roomId);
    room.started = false;
    room.roundStarted = false;
  }

  /** Advance a room's world clock. Returns the bombs that detonated, for broadcasting. */
  tick(room: Room, now: number): PlacedBomb[] {
    const g = this.games.get(room.roomId);
    if (g?.round == null) return [];
    const fired = g.round.tickExplosions(now);
    if (fired.length > 0) {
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
    // The two trailing bytes are read by the client whenever `fields[1] == 0` and the category
    // is Lucci (97) or Treasure (99). Alphabet (98) does not read them, so sending them there
    // would shift every following field.
    const f = result.item.fields;
    const award = (f[1] ?? 0) === 0 && ((f[2] ?? 0) === 97 || (f[2] ?? 0) === 99)
      ? { multiplier: 1, pcroom: 0 }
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
