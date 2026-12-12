/**
 * Room and lobby model.
 *
 * A room is the stage-12 (prepare) / stage-13 (game) container. The invariants that the
 * wire protocol depends on:
 *
 *   - `roomNo` is a *per-channel* small index, not the room id. The lobby directory pages
 *     by roomNo and the client indexes its 180-byte-per-entry table by it (sub_4C1AC6).
 *     Two rooms in different channels may share a roomNo.
 *   - Slots are dense-but-not-contiguous: a player who leaves frees their slot and a later
 *     joiner takes it. The client renders exactly 8 slots regardless.
 *   - `chiefUid` is the room owner. It is transferred to the lowest occupied slot when the
 *     chief leaves (the reference's behaviour; the client cannot start a round without one).
 *   - team assignment is `slot % teamCount` for team maps and `slot & 7` for FFA. This is
 *     the *initial* team; in-round changes go through C->S 91/92 vote paths.
 */
import type { Session } from '../server/session.ts';

/** Hard cap, matching the reference: every create path funnels through one check. */
export const MAX_ROOMS = 500;
export const MAX_SLOTS = 8;
/** sub_59DBD9 low byte: 43 = standard 8-slot open channel. */
export const CHANNEL_MODE_NORMAL = 43;

export interface RoomMember {
  readonly session: Session;
  readonly slot: number;
  team: number;
  ready: boolean;
  charId: number;
  /** The UDP endpoint this player was last seen at, or null until the relay identifies it. */
  udpAddr: { ip: string; port: number } | null;
  /**
   * Consecutive "I cannot reach this peer" reports from the client this round (C->S 147).
   *
   * Cleared when a round starts, never when one ends -- the asymmetry is the reference's
   * (`emu_server.py:4345` vs `:4585`) and it is the diagnostic: after a round ends the counter
   * still tells you how bad the previous one was, because S->C 153 leaves you in the prepare
   * room with that history intact. Only `udpFallback` is cleared at the end of a round.
   */
  udpTimeouts: number;
  /** The client has asked to stop attempting direct UDP to this peer for this round. */
  udpFallback: boolean;
  /** Relay-facing uid. A getter, not a copy: two fields would eventually disagree. */
  readonly uid: number;
  /** Relay-facing source IP. */
  readonly peerIp: string;
}

export class Room {
  readonly roomId: number;
  readonly roomNo: number;
  title: string;
  chiefUid: number;
  password: string;
  mode: number;
  f2002: number;
  group: number;
  mapId: number;
  mapName: string;
  readonly world: number;
  readonly channel: number;
  readonly maxSlots = MAX_SLOTS;

  /** slot -> member. Sparse. */
  readonly members = new Map<number, RoomMember>();
  started = false;
  roundStarted = false;
  roundEnding = false;
  teamMode = false;
  teamCount = 1;
  /**
   * How many players this room's map actually seats, or MAX_SLOTS when it is not known yet.
   *
   * The reference's `max_players` is `min(max_slots, map.max_players)`, and `map.max_players`
   * is just the spawn count (`sub_4E7D30`: Map/* raw[5]). It is enforced at *join* as well as
   * at start, which matters because every map in this build has four spawns while a room has
   * eight slots: without it a fifth player is admitted, waits through the whole load, and is
   * then refused by start's code 4 -- after everybody else has already committed.
   */
  maxPlayers = MAX_SLOTS;
  /** Lobby list refresh counter, bumped on any membership/title change. */
  version = 0;

  constructor(init: {
    roomId: number;
    roomNo: number;
    title: string;
    chiefUid: number;
    password?: string;
    mode?: number;
    f2002?: number;
    group?: number;
    mapId: number;
    mapName: string;
    world: number;
    channel: number;
  }) {
    this.roomId = init.roomId;
    this.roomNo = init.roomNo;
    this.title = init.title;
    this.chiefUid = init.chiefUid;
    this.password = init.password ?? '';
    this.mode = init.mode ?? 0;
    this.f2002 = init.f2002 ?? 0;
    this.group = init.group ?? 0;
    this.mapId = init.mapId;
    this.mapName = init.mapName;
    this.world = init.world;
    this.channel = init.channel;
  }

  get size(): number {
    return this.members.size;
  }

  /** Lowest free slot, or -1 when the room is full. */
  freeSlot(): number {
    for (let s = 0; s < this.maxSlots; s++) {
      if (!this.members.has(s)) return s;
    }
    return -1;
  }

  /** Occupied slots in ascending order -- the order the client paints them. */
  occupiedSlots(): number[] {
    return [...this.members.keys()].sort((a, b) => a - b);
  }

  /**
   * Directed relay edges already negotiated, as `fromSlot * 16 + toSlot`.
   *
   * Directed, not undirected: S->C 125 tells one client to start prefixing traffic to one peer,
   * so enabling A->B says nothing about B->A. Storing an unordered pair would silently skip the
   * reverse notification and leave one direction on raw UDP.
   */
  readonly relayLinks = new Set<number>();

  memberAt(slot: number): RoomMember | undefined {
    return this.members.get(slot);
  }

  add(session: Session, slot: number, charId: number): RoomMember {
    const team = this.teamCount > 1 ? slot % this.teamCount : slot & 0x07;
    const member: RoomMember = {
      session,
      slot,
      team,
      ready: false,
      charId,
      udpAddr: null,
      udpTimeouts: 0,
      udpFallback: false,
      get uid() {
        return session.uid;
      },
      get peerIp() {
        return session.peerIp;
      },
    };
    this.members.set(slot, member);
    session.roomId = this.roomId;
    session.slot = slot;
    this.version++;
    return member;
  }

  remove(slot: number): RoomMember | undefined {
    const member = this.members.get(slot);
    if (member === undefined) return undefined;
    this.members.delete(slot);
    // Drop every negotiated relay edge touching this slot, in both directions. Slots are
    // reused: without this, a player who later inherits the slot is silently denied S->C 125
    // because `ensureRelayLink` sees the edge as already enabled and returns early -- their
    // traffic then never gets the relay prefix, and the pair quietly runs on raw UDP.
    for (const edge of [...this.relayLinks]) {
      if (Math.floor(edge / 16) === slot || edge % 16 === slot) this.relayLinks.delete(edge);
    }
    this.version++;
    return member;
  }

  /**
   * Hand the chief badge to the lowest occupied slot.
   *
   * Returns the new chief uid, or null when the room is now empty (the caller destroys it).
   * The reference does this on every leave path so a room can never be stuck without an
   * owner -- the client's start button is bound to chiefUid matching its own uid.
   */
  transferChief(): number | null {
    const slots = this.occupiedSlots();
    if (slots.length === 0) return null;
    const heir = this.members.get(slots[0]!)!;
    this.chiefUid = heir.session.uid;
    this.version++;
    return this.chiefUid;
  }

  /** Every member whose slot is occupied, ascending. */
  all(): RoomMember[] {
    return this.occupiedSlots().map((s) => this.members.get(s)!);
  }

  /**
   * True when every slot *except the chief's* has pressed ready.
   *
   * The chief's own button is "start the match", not "I am ready", so requiring the chief's
   * ready bit makes a room unstartable: the chief never sets it, and the room waits forever.
   * `sub_4D47D5` computes exactly this -- `[m for m in members if m.uid != chief_uid and not
   * m.ready]` -- and rejects with code 2 (AllMustReady) only when that list is non-empty.
   */
  allReady(): boolean {
    const all = this.all();
    if (all.length === 0) return false;
    return all.every((m) => m.uid === this.chiefUid || m.ready);
  }

  /** Members in a team, for the end-of-round survivor check. */
}

/**
 * Lobby directory.
 *
 * Owns room creation/destruction, roomNo allocation per (world, channel), and the paging
 * the client requests through C->S 64. Room numbers are allocated from the lowest free
 * index so that a busy channel's directory stays compact -- the client pages by index and
 * a sparse directory would show empty rows.
 */
export class Lobby {
  private readonly rooms = new Map<number, Room>();
  private nextRoomId = 1;

  /** Production can reserve durable wire IDs; isolated lobbies keep an in-memory sequence. */
  constructor(private readonly allocateRoomId?: () => number | null) {}

  /** (world<<8|channel) -> set of roomNos in use. */
  private readonly usedNos = new Map<number, Set<number>>();

  get roomCount(): number {
    return this.rooms.size;
  }

  /** Every live room, for the UDP relay. */
  all(): Room[] {
    return [...this.rooms.values()];
  }

  private channelKey(world: number, channel: number): number {
    return ((world & 0xff) << 8) | (channel & 0xff);
  }

  private allocRoomNo(world: number, channel: number): number {
    const key = this.channelKey(world, channel);
    let used = this.usedNos.get(key);
    if (used === undefined) {
      used = new Set<number>();
      this.usedNos.set(key, used);
    }
    for (let n = 0; n < 0xffff; n++) {
      if (!used.has(n)) {
        used.add(n);
        return n;
      }
    }
    throw new Error(`room number space exhausted on world ${world} channel ${channel}`);
  }

  private releaseRoomNo(world: number, channel: number, roomNo: number): void {
    this.usedNos.get(this.channelKey(world, channel))?.delete(roomNo);
  }

  /**
   * Create a room and seat `session` at slot 0.
   *
   * Returns null when the room cap is reached -- every create path (op75 dialog, op81
   * quick-create, auto-start) goes through here, so the cap cannot be bypassed.
   */
  create(init: {
    session: Session;
    title: string;
    password?: string;
    mode?: number;
    f2002?: number;
    group?: number;
    mapId: number;
    mapName: string;
    charId: number;
    world: number;
    channel: number;
    teamCount?: number;
    /** The chosen map's spawn count, which is its hard player cap. */
    mapSpawns?: number;
  }): Room | null {
    if (this.rooms.size >= MAX_ROOMS) return null;
    const roomId = this.allocateRoomId === undefined ? this.nextRoomId++ : this.allocateRoomId();
    // IDs are emitted as u32. Fail closed on exhaustion or a broken allocator, never wrap/reuse.
    if (roomId === null || !Number.isInteger(roomId) || roomId < 1 || roomId > 0xffffffff || this.rooms.has(roomId)) {
      return null;
    }
    const roomNo = this.allocRoomNo(init.world, init.channel);
    const room = new Room({
      roomId,
      roomNo,
      title: init.title,
      chiefUid: init.session.uid,
      password: init.password ?? '',
      mode: init.mode ?? 0,
      f2002: init.f2002 ?? 0,
      group: init.group ?? 0,
      mapId: init.mapId,
      mapName: init.mapName,
      world: init.world,
      channel: init.channel,
    });
    if (init.teamCount !== undefined && init.teamCount > 1) {
      room.teamMode = true;
      room.teamCount = init.teamCount;
    }
    if (init.mapSpawns !== undefined && init.mapSpawns > 0) {
      room.maxPlayers = Math.min(MAX_SLOTS, init.mapSpawns);
    }
    this.rooms.set(roomId, room);
    room.add(init.session, 0, init.charId);
    return room;
  }

  get(roomId: number): Room | undefined {
    return this.rooms.get(roomId);
  }

  /** Resolve a roomNo *within* a channel. Cross-channel lookups must not hit. */
  byRoomNo(roomNo: number, world: number, channel: number): Room | undefined {
    for (const room of this.rooms.values()) {
      if (room.world === world && room.channel === channel && room.roomNo === roomNo) return room;
    }
    return undefined;
  }

  /** Rooms in one channel, ordered by roomNo -- the directory order the client pages. */
  directory(world: number, channel: number): Room[] {
    return [...this.rooms.values()]
      .filter((r) => r.world === world && r.channel === channel)
      .sort((a, b) => a.roomNo - b.roomNo);
  }

  destroy(roomId: number): void {
    const room = this.rooms.get(roomId);
    if (room === undefined) return;
    this.releaseRoomNo(room.world, room.channel, room.roomNo);
    this.rooms.delete(roomId);
  }

  /**
   * Remove a session from whatever room it is in, transferring the chief badge or
   * destroying an empty room.
   *
   * Returns the room the session left (still alive) plus any transient state the caller
   * needs for the departure broadcast. When the room became empty it is destroyed and the
   * returned object reports `destroyed: true` with the pre-removal roster.
   */
  leave(session: Session): {
    room: Room | null;
    slot: number;
    destroyed: boolean;
    oldChiefUid: number;
    heirUid: number | null;
  } {
    if (session.roomId === null) {
      return { room: null, slot: -1, destroyed: false, oldChiefUid: 0, heirUid: null };
    }
    const room = this.rooms.get(session.roomId);
    const slot = session.slot;
    session.roomId = null;
    session.slot = -1;
    if (room === undefined) {
      return { room: null, slot, destroyed: false, oldChiefUid: 0, heirUid: null };
    }
    const oldChiefUid = room.chiefUid;
    room.remove(slot);
    if (room.size === 0) {
      this.destroy(room.roomId);
      return { room, slot, destroyed: true, oldChiefUid, heirUid: null };
    }
    let heirUid: number | null = null;
    if (oldChiefUid === session.uid) {
      heirUid = room.transferChief();
    }
    return { room, slot, destroyed: false, oldChiefUid, heirUid };
  }
}
