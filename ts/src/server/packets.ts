/**
 * Server->client packet builders.
 *
 * Each function corresponds to one client-side parser, cited in the doc comment. The point
 * of keeping them in one file is that the field order and the `raw[3]` slot bitfield are
 * the only things the client is strict about, and getting one field wrong produces a
 * silently blank slot in the prepare room rather than an error.
 *
 * The clients reads every field through the mode-aware typed readers, so these builders
 * must go through PacketWriter's typed methods -- never through raw byte packing -- unless
 * the original really is a raw block (the slot bits are).
 */
import { PacketWriter } from '../wire/packet.ts';
import { S2C_MODE } from './session.ts';
import type { Session } from './session.ts';
import type { Room, RoomMember } from './room.ts';

/** Text that goes on the wire must never contain control characters. */
export function sanitizeText(text: string, maxChars: number): string {
  // Three steps, matching `sanitize_chat_text` (emu_server.py:189-199) in its own order:
  //   1. drop control characters, 2. trim the ends, 3. defuse a leading '/'.
  //
  // Step 3 is not cosmetic. S->C 21 (`chatLine`) writes a SECOND string when the first starts
  // with `//`, which is how the client renders system messages; a normal chat packet carries no
  // such second string. C->S 97 passes the body straight through as the *line* (no nick prefix),
  // so without this a client could send `//evil` and make every listener's client try to read a
  // string that is not there -- a packet desync, not just ugly text. Prefixing one space keeps
  // the text readable and the line unambiguous.
  let out = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    // Exactly the reference's rule: `ch >= " " and ch != "\x7f"` (emu_server.py:196). That is
    // `< 0x20 || == 0x7f` and nothing more. The C1 block (0x80..0x9F) is NOT excluded here
    // because CP950 cannot produce it -- verified by sweeping the whole 94^2 pair space, where
    // zero decoded code points land in 0x7F..0x9F. Filtering all C1 would therefore look
    // equivalent on that input path but would change the helper's behavior for other callers;
    // the direct sanitizer test covers that distinction.
    if (cp < 0x20 || cp === 0x7f) continue;
    out += ch;
  }
  out = out.trim();
  if (out.startsWith('/')) out = ` ${out}`;
  // Truncation is by code point so a surrogate pair is never split, and happens last so the
  // one-space prefix cannot push a max-length line over the limit.
  return [...out].slice(0, maxChars).join('');
}

/**
 * The 3-byte slot bitfield, read by sub_4D9D08 / sub_4CCE53 / sub_4D9F8A:
 *   byte0 bit0 = ready, bit2 = chief
 *   byte1 & 0x3F = charId
 *   byte2 & 0x1F = colour / team
 *
 * This really is a raw block in the original (three bytes XOR'd as u16+u8), so it goes
 * through raw() and must be read back with raw(3) -- not with three u8 reads.
 */
export function slotBits(member: RoomMember, room: Room): Uint8Array {
  const chief = member.session.uid === room.chiefUid;
  const b0 = (member.ready ? 1 : 0) | (chief ? 0x04 : 0);
  const b1 = member.charId & 0x3f;
  const b2 = member.team & 0x1f;
  return Uint8Array.of(b0, b1, b2);
}

/** S->C 21 chat line (sub_4B070C). A leading "//" means a two-string form. */
export function chatLine(session: Session, line: string, message?: string, gold = false): void {
  const w = new PacketWriter(21, S2C_MODE).string(line);
  if (line.startsWith('//') && message !== undefined) w.string(message);
  w.u8(gold ? 1 : 0);
  session.send(w);
}

/** S->C 79 room-create result (sub_4C3F09 case 0 -> sub_4CCE53). */
export function roomCreateResult(session: Session, room: Room): void {
  session.send(
    new PacketWriter(79, S2C_MODE)
      .u8(0)
      .u16(room.roomNo)
      .u32(room.roomId)
      .u8(room.mode)
      .u8(room.f2002)
      .u8(0),
  );
}

/** S->C 79 error: 3 = CantCreateRoom. */
export function roomCreateError(session: Session, code: number): void {
  session.send(new PacketWriter(79, S2C_MODE).u8(code));
}

/** S->C 80 join result (sub_4C77C2): 0 ok, 1 wrong password, 2 cannot join. */
export function roomJoinResult(session: Session, code: number): void {
  session.send(new PacketWriter(80, S2C_MODE).u8(code));
}

/** S->C 93 room info (CPrepareStage::sub_4D6BC2). */
export function roomInfo(session: Session, room: Room): void {
  session.send(
    new PacketWriter(93, S2C_MODE)
      .string(room.title)
      .string(room.password)
      .u8(room.mode)
      .u8(room.f2002),
  );
}

/** Player profile fields as they appear in S->C 70 / 102. */
export interface ProfileWire {
  readonly nick: string;
  readonly grade: number;
  readonly exp: number;
  readonly lucci: number;
  readonly wins: number;
}

/**
 * CUser summary, read by sub_4A42E8 and shared by S->C 102 and 113.
 *
 * The offsets in the comments are the client's field offsets, not wire offsets; they are
 * carried over so a future reverification can match them against the struct.
 */
export function writeCuserSummary(w: PacketWriter, p: ProfileWire): void {
  w.string(sanitizeText(p.nick, 32));      // +8  nick
  w.u8(Math.max(1, Math.min(255, p.grade))); // +36 grade
  w.u8(0);                                  // +48
  w.u32(Math.max(0, p.exp) >>> 0);          // +60 exp
  w.u16(0);                                 // +84
  w.u32(Math.max(0, p.lucci) >>> 0);        // +96 lucci
  w.u32(0);                                 // +120
  w.u32(0);                                 // +108
  w.u32(0);                                 // +72
  w.u8(0);                                  // +144
  w.u16(p.wins & 0xffff);                   // discarded u16 (win count)
  w.u16(0);                                 // +192
  w.u16(0);                                 // +204
  w.u16(0);                                 // +216
}

/**
 * CSlotAccessoryPacket (0x437484) with every count zero.
 *
 * Ten bytes, not seven: n1, n2, three reserved bytes, a u32, and n3 -- all six zero counts are
 * simply written as zero bytes. Verified by decoding S->C 113 back to its exact end.
 */
function writeEmptyAccessories(w: PacketWriter): void {
  w.u8(0);
  w.u8(0);
  w.u8(0).u8(0).u8(0);
  w.u32(0);
  w.u8(0);
}

/** S->C 102 set-player (sub_4B89E4 -> CSetPlayerOnPreparePacket 0x4376E4). */
export function prepareMember(session: Session, member: RoomMember, room: Room): void {
  const w = new PacketWriter(102, S2C_MODE);
  w.u8(member.slot);          // +8  slot
  w.u32(member.session.uid);  // +12 uid
  w.u8(0);                    // +16 f16
  w.u8(0);                    // +20
  w.u8(0);                    // +36
  w.u8(0);                    // discarded
  w.raw(slotBits(member, room)); // +24 raw[3]
  writeCuserSummary(w, member.session.profile);
  w.u32(0);                   // sub_4A43F7, S->C 102 only
  w.u8(0);                    // +40
  w.string('');               // CUser+228
  w.u32(0);                   // CUser+252
  writeEmptyAccessories(w);
  session.send(w);
}

/** S->C 104 member flags (CPrepareStage::sub_4D9D08). */
export function memberFlags(session: Session, member: RoomMember, room: Room): void {
  session.send(
    new PacketWriter(104, S2C_MODE)
      .u8(member.slot & 0xff)
      .raw(slotBits(member, room))
      .u8(chiefSlot(room)),
  );
}

/**
 * S->C 105 team/outfit-colour result (sub_4D4434), replying to C->S 88.
 *
 * `u8 (slot<<4)|color`, `u8 chief`, `u8 (slot2<<4)|color2`. The third byte's high nibble is 15
 * when there is no second slot, which is why the "no partner" value is 0xF0 and not 0.
 */
export function teamColorResult(
  session: Session,
  init: { slot: number; color: number; chief: number; slot2: number; color2: number },
): void {
  session.send(
    new PacketWriter(105, S2C_MODE)
      .u8(((init.slot & 0x0f) << 4) | (init.color & 0x0f))
      .u8(init.chief & 0xff)
      .u8(((init.slot2 & 0x0f) << 4) | (init.color2 & 0x0f)),
  );
}

/**
 * S->C 106 character/slot result (sub_4D35DA), replying to C->S 89.
 *
 * `charId` is the *resolved* id, not the requested value: the client may ask for 12 ("random")
 * and the server has to turn that into one concrete row 0..10, because every other client has
 * to show the same character.
 */
export function slotCharResult(
  session: Session,
  init: { slot: number; charId: number; extra?: number },
): void {
  session.send(
    new PacketWriter(106, S2C_MODE)
      .u8(init.slot & 0xff)
      .u8(init.charId & 0xff)
      .u8(init.extra ?? 0),
  );
}

/**
 * S->C 107 ready result (sub_4D2888), replying to C->S 90.
 *
 * Note the opcode collision: C->S 107 is bomb placement. S->C 107 is this, one byte, and it is
 * re-packed from the server's own state so a client cannot set another slot's ready bit.
 */
export function readyResult(session: Session, slot: number, ready: boolean): boolean {
  return session.send(
    new PacketWriter(107, S2C_MODE).u8(((slot & 0x0f) << 4) | (ready ? 1 : 0)),
  );
}

/** S->C 103 slot clear / leave notice (sub_4D4154 / sub_4B789B). */
export function slotClear(session: Session, slot: number, leaveUid = 0): void {
  session.send(
    new PacketWriter(103, S2C_MODE)
      .u8(0xff)
      .u32(leaveUid)
      .u8(0)
      .u16(0)
      .u8(0x80 | (slot & 0x0f)),
  );
}

export function chiefSlot(room: Room): number {
  for (const m of room.members.values()) {
    if (m.session.uid === room.chiefUid) return m.slot;
  }
  return 0;
}

/**
 * Full prepare-room refresh for one viewer.
 *
 * Order matters: 93 (room info) first, then one 102 per occupied slot, then one 104 per
 * occupied slot, and -- only after a 153 wipe -- one 103 per empty slot so the client's
 * slots 3..7 stop showing stale characters.
 */
/** S->C 82 room upsert, used when a viewer pages the directory (see roomPage). */
export function roomUpsert(session: Session, room: Room): void {
  // Field order and count come from sub_4C1B1B (spec L4094+). The previous version wrote seven
  // fields with an invented `u8 1` right after roomId and stopped before mapId -- so the client
  // read `mode` as `mapId`'s high byte, never learned the map at all, and the listing showed a
  // wrong player count. The 12 fields below are the whole packet: there is no length prefix and
  // no trailing padding, so anything missing shifts every remaining field.
  session.send(
    new PacketWriter(82, S2C_MODE)
      .u16(room.roomNo)
      .u32(room.roomId)
      .string(room.title)
      .u8(room.password !== '' ? 1 : 0)   // hasPassword
      .u8(0)                              // f20/f21, always 0 in this build
      .u8(room.started ? 1 : 0)
      .u16(room.mapId & 0xffff)
      .u8(room.mode & 0xff)
      .u8(room.f2002 & 0xff)
      .u8(room.members.size & 0xff)
      .u32(room.group >>> 0)
      .u8(0),                             // f39
  );
}

/** Directory page: every room in the viewer's channel whose roomNo is in [start, start+size). */
export function roomPage(session: Session, rooms: Room[], startRoomNo = 0, pageSize = 50): void {
  for (const room of rooms) {
    if (room.roomNo >= startRoomNo && room.roomNo < startRoomNo + pageSize) {
      roomUpsert(session, room);
    }
  }
}

/**
 * S->C 85 masked room update (sub_4C3ED0 -> sub_4C32E4).
 *
 * The mask decides which fields follow, and the serialisation order is NOT bit order:
 * 0x20 (has password) is written before 0x10 (title). Player count only travels inside
 * the 0x80 block.
 */
export const ROOM_MASK = {
  inGame: 0x01,
  map: 0x02,
  mode: 0x04,
  f2002: 0x08,
  title: 0x10,
  hasPassword: 0x20,
  f39: 0x40,
  full: 0x80,
} as const;

export function roomUpdate(session: Session, room: Room, mask: number): void {
  const w = new PacketWriter(85, S2C_MODE).u16(room.roomNo).u32(room.roomId).u8(mask & 0xff);
  if (mask & ROOM_MASK.inGame) w.u8(room.started ? 1 : 0);
  if (mask & ROOM_MASK.map) w.u16(room.mapId).u32(room.group);
  if (mask & ROOM_MASK.mode) w.u8(room.mode & 0xff);
  if (mask & ROOM_MASK.f2002) w.u8(room.f2002 & 0xff);
  if (mask & ROOM_MASK.hasPassword) w.u8(room.password !== '' ? 1 : 0);
  if (mask & ROOM_MASK.title) w.string(room.title);
  if (mask & ROOM_MASK.f39) w.u8(0);
  if (mask & ROOM_MASK.full) {
    w.string(room.title).u8(room.password !== '' ? 1 : 0).u8(room.members.size & 0xff).u8(0);
  }
  session.send(w);
}

/** S->C 86 room removed from the directory (sub_4C2722). */
export function roomRemove(session: Session, roomNo: number, roomId: number): void {
  session.send(new PacketWriter(86, S2C_MODE).u16(roomNo).u32(roomId));
}

/** S->C 78 lobby user list entry, read by sub_5935DC. */
export interface LobbyUser {
  readonly uid: number;
  readonly nick: string;
  readonly grade: number;
  readonly exp: number;
  readonly lucci: number;
  readonly wins: number;
}

/**
 * Lobby occupant list (S->C 78, tail of S->C 16).
 *
 * Paged: the client asks for a start index through C->S 80 and expects at most one page.
 * Sorted by uid so every viewer sees the same order -- sorting per receiver made the
 * reference O(N^2 log N).
 */
/**
 * The lobby occupant page width: `emu_server.py:165` `LOBBY_USER_PAGE_SIZE = 12`
 * (`sub_5935DC / sub_4B990D fixed 12 x 28B client entry vector`).
 *
 * It was three bare `12`s here -- the default `pageSize`, the `count` clamp and the `pageSlot`
 * modulus -- so the packet's three separate uses of one protocol number had no shared name. They
 * must agree: the client's vector is 12 entries, so a `pageSlot` of 12+ writes past its array,
 * and a `count` above 12 does the same. Naming it is what makes "these three numbers are the
 * same number" a fact the compiler holds rather than something a reader has to notice.
 *
 * Not to be confused with `LOBBY_ROOM_PAGE_SIZE` (50) in `channel.ts`: the room directory and
 * the occupant list are separately sized vectors in the client, and the reference has a
 * different constant for each.
 */
export const LOBBY_USER_PAGE_SIZE = 12;

export function writeLobbyUserList(
  w: PacketWriter,
  users: LobbyUser[],
  startIdx = 0,
  pageSize = LOBBY_USER_PAGE_SIZE,
): void {
  // Wire format (spec L3305, matched by the reference's _write_lobby_page):
  //   u32 count, count * { u8 pageSlot, u32 uid, str nick }
  //
  // The client allocates a fixed LOBBY_USER_PAGE_SIZE-entry x 28B vector, so pageSlot must stay
  // in 0..LOBBY_USER_PAGE_SIZE-1 and count must stay <= LOBBY_USER_PAGE_SIZE -- beyond either the
  // client writes past its own array.
  //
  // An earlier version of this port wrote a different shape entirely (u16 startIdx, u8 count,
  // then uid/nick/grade/exp/lucci/wins per entry). It was self-consistent, and the reference's
  // own test only ever asserted the opcode, so nothing caught it. The profile fields belong to
  // S->C 16's separate user-info block, not to this occupant vector.
  const sorted = [...users].sort((a, b) => a.uid - b.uid);
  const start = Math.max(0, startIdx);
  const page = start < sorted.length ? sorted.slice(start, start + pageSize) : [];
  const count = Math.min(page.length, LOBBY_USER_PAGE_SIZE);
  w.u32(count);
  for (let i = 0; i < count; i += 1) {
    const u = page[i]!;
    w.u8(i % LOBBY_USER_PAGE_SIZE);
    w.u32(u.uid >>> 0);
    w.string(sanitizeText(u.nick, 32));
  }
}

/** S->C 78 Lobby_UserList: the answer to C->S 80, and the push after a lobby change. */
export function lobbyUserList(session: Session, users: LobbyUser[], startIdx = 0): void {
  const w = new PacketWriter(78, S2C_MODE);
  writeLobbyUserList(w, users, startIdx);
  session.send(w);
}

/**
 * S->C 16 Lobby_EnterInfo: who you are, and the channel occupant vector.
 *
 * The reference sends this then S->C 13 in the same batch; S->C 13 (sub_4C99DC) is what takes
 * the client out of CSelectServerSt
 * age::sub_56A9DA -> CStage::sub_4B96B1 and switches to stage 11. Both are
 * dispatched in stage 10, then OnEnter fires and the client pulls the directory with
 * C->S 64 / 80 / 301.
 */
export function lobbyEnterInfo(
  session: Session,
  init: {
    world: number;
    channelTitle: string;
    fxVersion: number;
    stringTableVersion: number;
    packageMapVersion: number;
    users: LobbyUser[];
  },
): void {
  const w = new PacketWriter(16, S2C_MODE);
  w.u8(init.world & 0xff).u8(0);
  w.u32(0).u32(0);
  w.u32(init.fxVersion >>> 0);
  w.u32(init.stringTableVersion >>> 0);
  w.u32(init.packageMapVersion >>> 0);
  w.string(init.channelTitle);
  writeLobbyUserList(w, init.users);
  session.send(w);
  session.send(new PacketWriter(13, S2C_MODE).u8(0));
}

/** Fixed candidate-slot count in S->C 135: the client loops `k = 141..150`, i.e. ten slots. */
export const ROUND_START_CANDIDATES = 10;

export interface RoundStartInit {
  /** CK game-clock base written to CGameClock+20. Not an RNG seed. */
  clockSeed: number;
  /** The recipient's own slot, so the client knows which peer entry is itself. */
  localSlot: number;
  /** Round length in seconds; the client multiplies by 1000. Sent twice for timer1/timer2. */
  roundSeconds: number;
  /**
   * Relay address. The reference writes `struct.unpack("<I", inet_aton(ip))` here, so the four
   * address bytes land on the wire **reversed** (10.20.30.40 -> `281e140a`). Build it with
   * `ipToNetworkU32`, which produces exactly that value.
   *
   * The helpers in `protocol/ip.ts` are named for the *value* they return, not for the field
   * that wants them, and this comment previously claimed the other helper -- which is the
   * mistake it now warns about. Settle any doubt by diffing emitted bytes against
   * `bnb_inspect.py:1355`, which decodes this field as `<I` and the candidates as `>I`.
   */
  relayIp: number;
  /** Relay port, or 0 to tell the client match traffic is peer-to-peer only. */
  relayPort: number;
  /**
   * Slot -> candidate endpoints. Missing or empty means the slot is not advertised.
   *
   * `ip` is the plain network-order value -- `struct.unpack(">I", inet_aton(ip))`, the address
   * bytes in order (10.20.30.40 -> `0a141e28`, which `ipToWireU32` produces). The reference
   * passes the candidates straight to sub_693B50 with no htonl, while the relay address above
   * goes through htonl. Sending the same encoding in both places makes the client punch the
   * wrong host.
   */
  peers: ReadonlyMap<number, ReadonlyArray<{ ip: number; port: number }>>;
}

/**
 * S->C 135 round start (sub_4F2065).
 *
 * The peer table is always ten entries regardless of how many slots the room has: the
 * client iterates a fixed range, so emitting only occupied slots would desynchronise every
 * field after the table.
 */
export function roundStart(session: Session, init: RoundStartInit): void {
  const w = new PacketWriter(135, S2C_MODE);
  w.u32(init.clockSeed >>> 0).u32(init.localSlot >>> 0).u32(init.roundSeconds).u32(init.roundSeconds);
  w.u32(0).u8(0);
  w.u32(init.relayIp >>> 0).u16(init.relayPort).u8(init.relayPort !== 0 ? 1 : 0);
  for (let k = 0; k < ROUND_START_CANDIDATES; k++) {
    const cands = init.relayPort !== 0 ? init.peers.get(k) : undefined;
    if (cands === undefined || cands.length === 0) {
      w.u8(0);
      continue;
    }
    w.u8(1);
    // Three NAT candidates per peer: the client tries all three, which is what makes hole
    // punching survive a symmetric NAT on one side.
    //
    // The reference emits the *same* address three times (`emu_server.py:4526-4528`: one
    // `cand_ip_net`/`relay_port` in a `for _ in range(3)`), because it only ever knows the one
    // address the relay is reachable at. Repeating the last entry to fill the list would look
    // equivalent today and would silently diverge the moment a caller supplies two real
    // candidates: the client would get candidate 2 three times and never see candidate 3.
    if (cands.length === 1) {
      const only = cands[0]!;
      for (let i = 0; i < 3; i++) w.u32(only.ip >>> 0).u16(only.port & 0xffff);
      continue;
    }
    for (let i = 0; i < 3; i++) {
      const cand = cands[i];
      if (cand === undefined) break; // never pad -- see above
      w.u32(cand.ip >>> 0).u16(cand.port & 0xffff);
    }
  }
  session.send(w);
}

/**
 * S->C 109 map select ack (sub_4D24E7): `u16 mapId, u32 group`.
 *
 * Sent right before the load request; the client uses the group to pick the map's rule set
 * (team count, item behaviour).
 */
export function mapSelected(session: Session, mapId: number, group: number): void {
  session.send(new PacketWriter(109, S2C_MODE).u16(mapId & 0xffff).u32(group >>> 0));
}

/** S->C 182 load request: empty body; the client replies with C->S 145/150. */
export function loadRequest(session: Session): void {
  session.send(new PacketWriter(182, S2C_MODE));
}

/** S->C 136 player load done: `u8 slot`, so other clients can show the progress tick. */
export function playerLoadDone(session: Session, slot: number): void {
  session.send(new PacketWriter(136, S2C_MODE).u8(slot & 0xff));
}

export interface SlotSpawn {
  readonly slot: number;
  /** `0xFF` marks an empty slot; sub_4D2A35 requires the "empty" sentinel for absent players. */
  readonly spawnIndex: number;
  readonly charId: number;
  readonly team: number;
}

export interface MapLoadInit {
  readonly slots: ReadonlyArray<SlotSpawn>;
  /** CItemBoxOwner+8 seed for every box pre-assignment; server picks it. */
  readonly itemSeed: number;
  readonly mapId: number;
  readonly mapName: string;
  readonly group: number;
  readonly f2002: number;
  /**
   * The ESFN script stream, `esfn.ssd` decoded -- `emu_server.py:1140` `esfn_payload`.
   *
   * Part 4 of S->C 113: `u8 1` + smartstream when present, `u8 0` alone when absent. This port
   * always wrote `u8 0`, so the client never received the script at all; the reference's own
   * wire test asserts `has_esfn == 1` (emu_server.py:5634), which this side had no counterpart
   * to. `esfn.ssd` is checked into the repo, so "absent" was never the situation.
   */
  readonly esfn: Uint8Array | null;
}

/** Empty-slot sentinel used in the S->C 113 slot table. */
export const SLOT_EMPTY = 0xff;

/**
 * S->C 113 map load (sub_4D1F55 and friends).
 *
 * Three parts, in order: a per-slot block, the item seed and map identity, then spawn/team
 * indices. Two details are load-bearing:
 *
 *   * the slot block always covers eight slots. An empty slot writes `u8 1` followed by a raw
 *     three-byte block, while an occupied slot writes `u8 0` and a full CUser summary -- the
 *     client branches on that first byte, so a short block desynchronises everything after it.
 *   * the spawn table also covers eight slots, and an empty slot must carry `0xFF` in the
 *     spawn and char fields *and* `0xFFFFFFFF` in the trailing u32: sub_4D2A35 checks
 *     `f489 != -1` to decide occupied-vs-empty.
 *
 * `itemSeed` is chosen by the server so that the server and every client pre-compute the same
 * box contents; the client never picks it.
 */
export function mapLoad(session: Session, init: MapLoadInit, profiles: ReadonlyMap<number, ProfileWire>): void {
  const w = new PacketWriter(113, S2C_MODE);

  // 1) Slot table: exactly eight entries.
  for (let s = 0; s < 8; s++) {
    const slot = init.slots.find((x) => x.slot === s);
    if (slot === undefined) {
      w.u8(1); // non-zero: the client reads only the following raw block
      w.raw(new Uint8Array([0, 0, 0]));
      continue;
    }
    const profile = profiles.get(s);
    if (profile === undefined) throw new Error(`S->C 113: slot ${s} has no profile`);
    w.u8(0);
    w.u32(0); // uid is written by the caller's CUser copy; kept zero here like the reference
    writeCuserSummary(w, profile);
    w.raw(slotBitsOf(slot));
    w.u8(0);
    w.string('');
    w.u32(0);
    writeEmptyAccessories(w);
  }

  // 2) Item seed and map identity.
  w.u32(init.itemSeed >>> 0);
  w.u16(init.mapId & 0xffff);
  w.string(init.mapName);

  // 3) Map group and per-slot spawn/team indices.
  w.u32(init.group >>> 0);
  w.u8(init.f2002 & 0xff);
  w.u8(0);
  w.u8(8); // spawn count: emit all eight slots so sub_4D2A35 sees a complete table
  for (let s = 0; s < 8; s++) {
    const slot = init.slots.find((x) => x.slot === s);
    if (slot === undefined) {
      w.u8(s).u8(SLOT_EMPTY).u8(SLOT_EMPTY).u8(SLOT_EMPTY).u8(0).u32(0xffffffff);
    } else {
      w.u8(s)
        .u8(slot.spawnIndex & 0xff)
        .u8(slot.charId & 0xff)
        .u8(slot.team & 0xff)
        .u8(0)
        .u32(0);
    }
  }

  // 4) ESFN script (esfn.ssd -> sub_5CA65A, emu_server.py:4471-4474).
  //
  // A present script is `u8 1` followed by the smartstream; an absent one is a single `u8 0`
  // and no stream at all. Both are load-bearing: the client reads the flag first and only then
  // knows whether a stream follows, so writing the flag wrongly desynchronises the frame tail.
  // This used to be an unconditional `u8(0)` -- the script was never loaded, so the branch that
  // sends it could not be reached, and the "absent" case was the only one this port had.
  if (init.esfn === null) {
    w.u8(0);
  } else {
    w.u8(1).smartstream(init.esfn);
  }
  session.send(w);
}

/** The three-byte slot bitfield used inside S->C 113, built from a `SlotSpawn`. */
function slotBitsOf(slot: SlotSpawn): Uint8Array {
  // bit 0 of byte 0 is "ready/chief" and is always clear here: a loading player is neither.
  // Keeping the same layout as S->C 102 avoids a second, subtly different encoding.
  const out = new Uint8Array(3);
  out[1] = slot.charId & 0x3f;
  out[2] = slot.team & 0x1f;
  return out;
}

/**
 * S->C 153 as `end_round` sends it (sub_4F2D1A -> stage 12).
 *
 * Different payload from `returnToPrepare`: this form destroys all eight CUser objects and
 * rebuilds slots 0..2 from three fixed entries, so it is the *round end* signal rather than a
 * single occupant leaving. Layout: `u8 0 (n3 != 3 -> stage 12), u8 0, then 3 * {u8 1,
 * raw 3-byte slotBits}`. The leading 1 per entry means "read raw[3] only, keep the existing
 * CUser" -- writing 0 here would tell the client to rebuild the user from scratch.
 */
export function roundEnd(session: Session, room: Room): void {
  const w = new PacketWriter(153, S2C_MODE).u8(0).u8(0);
  for (let slot = 0; slot < 3; slot += 1) {
    const member = room.memberAt(slot);
    w.u8(1);
    // An empty slot inside the fixed three still needs three bytes, and they must be zero:
    // a non-zero chief bit on a vacant slot would promote nobody.
    w.raw(member === undefined ? new Uint8Array(3) : slotBits(member, room));
  }
  session.send(w);
}

// `returnToPrepare` used to live here: a S->C 153 variant with the *departure* layout
// (`u8 0xff, u32 leaveUid, u8, u16, u8`). It had no caller, and the layout was wrong for its
// name -- spec L3371's round-settle form is `u8 resultKind, u8 f93, up to 3 * {u8 empty,
// [raw[3] slotBits]}`, which `roundEnd` above already sends correctly. A dead function with the
// wrong layout is worse than no function: the next person to want "return to prepare" would have
// found the name they were looking for and shipped a packet the client reads as a departure.

/**
 * S->C 138 bomb placement (sub_4EC331).
 *
 * Payload layout: 22 bytes plain, +3 for a thrown (0x20) placement, +1 when `sub` is 1 or 2.
 * `bombKey` is what the client binds its predicted local bomb to, so it must be the key the
 * server actually stored, not the `bombId` the client guessed -- those are separate numbers and
 * conflating them makes C->S 109 match no bomb at all.
 */
export function bombPlaced(
  session: Session,
  init: {
    slot: number;
    bombId: number;
    row: number;
    col: number;
    bombType: number;
    /** low4 power, 0x80 pierce, 0x40 remote, 0x20 thrown. */
    flags: number;
    /** row2, col2, moveVal for a thrown placement. */
    ext?: { row2: number; col2: number; moveVal: number };
    bombKey: number;
    extra10?: number;
    /**
     * v13[11]. This is a value, not a flag: 0 for a plain placement, and 1 or 2 additionally
     * append `subVal`. Writing 0 here and appending the value instead was a misreading of
     * "u8 sub, [if sub==1|2: u8 subVal]".
     */
    sub?: number;
    /** Only written when `sub` is 1 or 2. */
    subVal?: number;
  },
): void {
  const w = new PacketWriter(138, S2C_MODE);
  w.u8(init.slot & 0xff)
    .u32(init.bombId >>> 0)
    .u32(0)
    .u32(0)
    .u8(init.row & 0xff)
    .u8(init.col & 0xff)
    .u8(init.bombType & 0xff)
    .u8(init.flags & 0xff);
  if (init.ext !== undefined) {
    w.u8(init.ext.row2 & 0xff).u8(init.ext.col2 & 0xff).u8(init.ext.moveVal & 0xff);
  }
  const sub = init.sub ?? 0;
  w.u16(init.bombKey & 0xffff).u16((init.extra10 ?? 0) & 0xffff).u8(sub & 0xff);
  if (sub === 1 || sub === 2) w.u8((init.subVal ?? 0) & 0xff);
  session.send(w);
}

/**
 * S->C 137 bomb batch update (sub_4EC8CB): `u8 count, count * {u16 bombKey, u8 kind[, u32 val]}`.
 *
 * kind 1 means "detonate now" (sub_442387(bomb, -1)); kind 0 carries a u32 and goes through
 * sub_4E6AB4's brick-breaking path. The reference writes batches of at most 255 because the
 * count is a single byte.
 */
export const BOMB_BATCH_MAX = 255;

export function bombBatch(
  session: Session,
  entries: ReadonlyArray<{ bombKey: number; kind: number; val?: number }>,
): void {
  for (let start = 0; start < entries.length; start += BOMB_BATCH_MAX) {
    const chunk = entries.slice(start, start + BOMB_BATCH_MAX);
    const w = new PacketWriter(137, S2C_MODE);
    w.u8(chunk.length & 0xff);
    for (const e of chunk) {
      w.u16(e.bombKey & 0xffff).u8(e.kind & 0xff);
      if (e.kind === 0) w.u32((e.val ?? 0) >>> 0);
    }
    session.send(w);
  }
}

/**
 * S->C 141 authoritative pickup (sub_4ECAAA): `u8 slot, u8 instId, u8 typeId`.
 *
 * Two extra bytes follow when the item is a Lucci/Treasure award (`fields[1] == 0` and
 * `fields[2]` is 97 or 99): `(multiplier, pcroomFlag)`. The client *always* reads them on that
 * path, so sending (0, 0) there multiplies the award by zero -- the multiplier must be at least
 * 1. Alphabet (98) does not read the tail at all, which is why this is conditional on the
 * category rather than on the item being "monetary".
 */
export function itemPickedUp(
  session: Session,
  init: { slot: number; instId: number; typeId: number; award?: { multiplier: number; pcroom: number } },
): void {
  const w = new PacketWriter(141, S2C_MODE)
    .u8(init.slot & 0xff)
    .u8(init.instId & 0xff)
    .u8(init.typeId & 0xff);
  if (init.award !== undefined) {
    w.u8(Math.max(1, init.award.multiplier) & 0xff).u8(init.award.pcroom & 0xff);
  }
  session.send(w);
}

/**
 * S->C 139 bomb kick/throw (sub_4EC6AE): `u8 slot|(act<<4), u16 bombKey, u8 row, u8 col`.
 *
 * `act` 0..3 is the kick direction (sub_4425CF); 4 and above is the thrown/punch path
 * (sub_442542 with `act - 4`). `row`/`col` are where the bomb is *now*, so a client that
 * predicted a different rest cell corrects it from this packet.
 */
export function bombKicked(
  session: Session,
  init: { slot: number; act: number; bombKey: number; row: number; col: number },
): void {
  session.send(
    new PacketWriter(139, S2C_MODE)
      .u8(((init.act & 0x0f) << 4) | (init.slot & 0x0f))
      .u16(init.bombKey & 0xffff)
      .u8(init.row & 0xff)
      .u8(init.col & 0xff),
  );
}

/**
 * S->C 140 pushed ground object (sub_4EC806): six u8 fields.
 *
 * The sender is included because C->S 110 is *not* executed locally -- unlike bomb placement,
 * there is no client prediction of a push, so a packet that skipped the sender would leave its
 * own box in the old cell.
 */
export function pushedObject(
  session: Session,
  init: { objKey: number; fromRow: number; fromCol: number; toRow: number; toCol: number; slot: number },
): void {
  session.send(
    new PacketWriter(140, S2C_MODE)
      .u8(init.objKey & 0xff)
      .u8(init.fromRow & 0xff)
      .u8(init.fromCol & 0xff)
      .u8(init.toRow & 0xff)
      .u8(init.toCol & 0xff)
      .u8(init.slot & 0xff),
  );
}

/**
 * S->C 154 drill result (CGameStage::sub_4F672F case 154 -> sub_4ECD11): three single bytes.
 *
 * These must be written with three separate `u8` calls. The client reads three consecutive
 * single-byte values; writing them through `raw()` packs the first two into one 0xA569-XOR'd
 * u16, which the client's byte reader then returns as two unrelated numbers.
 *
 * `slotDir` puts the slot in the high nibble and the direction in the low two bits; bits 2-3
 * are reserved and must be zero.
 */
export function drillAck(
  session: Session,
  init: { row: number; col: number; slot: number; direction: number },
): void {
  session.send(
    new PacketWriter(154, S2C_MODE)
      .u8(init.row & 0xff)
      .u8(init.col & 0xff)
      .u8(((init.slot & 0x0f) << 4) | (init.direction & 0x03)),
  );
}

/**
 * S->C 145 dart spawn (sub_4EA9CC): `u8 flag`, then for `flag == 0` `u16 x, u16 y, u8 dir,
 * u16 dist` -- 8 bytes total.
 *
 * `flag == 1` is the 1-byte control form the client also expects before a round, which is why
 * the encoder takes an optional body rather than always writing 8 bytes.
 *
 * Sent to the other members only: the thrower already spawned the dart locally, and echoing it
 * back makes them see two.
 */
export function dartSpawn(
  session: Session,
  init: { flag: number } | { flag: 0; x: number; y: number; dir: number; dist: number },
): void {
  const w = new PacketWriter(145, S2C_MODE).u8(init.flag & 0xff);
  if (init.flag === 0) {
    const body = init as { x: number; y: number; dir: number; dist: number };
    w.u16(body.x & 0xffff).u16(body.y & 0xffff).u8(body.dir & 0xff).u16(body.dist & 0xffff);
  }
  session.send(w);
}

/**
 * S->C 181 carried-item scatter (sub_4EEC85 -> sub_4E2234): `u8 slot, u8 instId, u8 row, u8 col`.
 *
 * `instId` is the *pool index* (0..249), not an item type. This is the reply to C->S 142 and it
 * is emphatically not a pickup.
 *
 * It must never be sent for an ordinary box drop: those are generated locally from the round's
 * item seed, and an extra 181 makes the client spawn a second copy of an item that already
 * exists.
 */
export function carriedItemScatter(
  session: Session,
  init: { slot: number; instId: number; row: number; col: number },
): void {
  session.send(
    new PacketWriter(181, S2C_MODE)
      .u8(init.slot & 0xff)
      .u8(init.instId & 0xff)
      .u8(init.row & 0xff)
      .u8(init.col & 0xff),
  );
}

/**
 * S->C 144 player action broadcast (sub_4F267E): `u8 slot|act<<4, u16 px, u16 py`, then a tail
 * whose shape depends on `act` -- and in two cases on whether the recipient is the actor.
 *
 * The tails, all verified against the sender functions:
 *   act 0  -> u8 activeUsed, u8 typeId, u8 cashUsed             (3B, everyone)
 *   act 1  -> nothing (the client's case 1 does not read the reader)
 *   act 2  -> nothing
 *   act 3  -> u8 flag                                            (1B)
 *   act 4  -> u8 killerSlot, u8 n, n*{u8 row, u8 col, u8 instId}
 *   act 5  -> u8 n, n*{u8 slot, u16 x, u16 y}
 *   act 6/7/8/10/11/13 -> nothing
 *   act 9  -> u8 b0, u8 b1, u8 b2                                (3B)
 *   act 12 -> u8 targetSlot, and *only the actor* also reads u32 msgId
 *   act 14 -> u8 skinIdx, u8 flag
 *   act 15 -> nothing on peers; the actor reads u8 v9 and, iff v9 > 0, u32 msgId
 *
 * Getting a tail wrong shifts every following field, and the two "actor only" cases mean the
 * same broadcast is legitimately longer for one recipient than for the others.
 */
export type PlayerActionTail =
  | { act: 0; activeUsed: number; typeId: number; cashUsed: number }
  | { act: 1 | 2 | 6 | 7 | 8 | 10 | 11 | 13 }
  | { act: 3; flag: number }
  | { act: 4; killerSlot: number; entries: ReadonlyArray<{ row: number; col: number; instId: number }> }
  | { act: 5; entries: ReadonlyArray<{ slot: number; x: number; y: number }> }
  | { act: 9; b0: number; b1: number; b2: number }
  | { act: 12; targetSlot: number; msgId?: number }
  | { act: 14; skinIdx: number; flag: number }
  | { act: 15; hasVal?: number; msgId?: number };

export function playerAction(
  session: Session,
  init: { slot: number; px: number; py: number; tail: PlayerActionTail; isActor: boolean },
): void {
  const { tail } = init;
  const w = new PacketWriter(144, S2C_MODE);
  w.u8(((tail.act & 0x0f) << 4) | (init.slot & 0x0f)).u16(init.px & 0xffff).u16(init.py & 0xffff);
  switch (tail.act) {
    case 0:
      w.u8(tail.activeUsed & 0xff).u8(tail.typeId & 0xff).u8(tail.cashUsed & 0xff);
      break;
    case 3:
      w.u8(tail.flag & 0xff);
      break;
    case 4:
      w.u8(tail.killerSlot & 0xff).u8(tail.entries.length & 0xff);
      for (const e of tail.entries) w.u8(e.row & 0xff).u8(e.col & 0xff).u8(e.instId & 0xff);
      break;
    case 5:
      w.u8(tail.entries.length & 0xff);
      for (const e of tail.entries) w.u8(e.slot & 0xff).u16(e.x & 0xffff).u16(e.y & 0xffff);
      break;
    case 9:
      w.u8(tail.b0 & 0xff).u8(tail.b1 & 0xff).u8(tail.b2 & 0xff);
      break;
    case 12:
      w.u8(tail.targetSlot & 0xff);
      // Only sub_446195 (the actor) reads the message id; peers must not see these four bytes.
      if (init.isActor) w.u32((tail.msgId ?? 0) >>> 0);
      break;
    case 14:
      w.u8(tail.skinIdx & 0xff).u8(tail.flag & 0xff);
      break;
    case 15:
      // The actor-only tail is [u8 v9] and, *only when v9 > 0*, u32 msgId (emu_server.py L3857).
      // v9 is echoed verbatim: the reference writes `v9 & 0xFF` with no clamp, so clamping it here
      // would tell the client a different remaining count than the one it sent. Peers get no tail
      // at all -- the effect itself reaches everyone through the base packet.
      if (init.isActor) {
        const hasVal = tail.hasVal ?? 0;
        w.u8(hasVal & 0xff);
        if (hasVal > 0) w.u32((tail.msgId ?? 0) >>> 0);
      }
      break;
    default:
      // act 1/2/6/7/8/10/11/13 carry no tail at all.
      break;
  }
  session.send(w);
}

/** S->C 158 real death (sub_4F13F5): `u8 slot`. The only packet that sets the death flag. */
export function playerDeath(session: Session, slot: number): void {
  session.send(new PacketWriter(158, S2C_MODE).u8(slot & 0xff));
}

/**
 * S->C 156 ghost slot sync (sub_4ECDDB -> sub_456811("Game/Ghost")): 2 B or 4 B.
 *
 * `u8 ghostSlot, i8 slotFlags`, where the low nibble is the owner slot and **bit 7 means "spawn
 * this ghost"**. When bit 7 is set the client reads two more bytes, `u8 row, u8 col` (row first;
 * `px = 40*col`, `py = 40*row + 39`).
 *
 * This used to send the slot alone -- a 1-byte packet where the client expects at least two.
 * The client would have taken the *next* frame's first byte as `slotFlags`, desynchronising the
 * stream, and no ghost would ever have been spawned because no bit 7 was ever set.
 *
 * The ghosts are the targets C->S 126 reports contact with, and S->C 157 sets anim=17 to
 * dissolve them. They are not player actors: the real player is driven over UDP.
 */
export function ghostSpawn(
  session: Session,
  ghostSlot: number,
  ownerSlot: number,
  at?: { row: number; col: number },
): void {
  const flags = (at === undefined ? 0 : 0x80) | (ownerSlot & 0x0f);
  const w = new PacketWriter(156, S2C_MODE).u8(ghostSlot & 0xff).u8(flags);
  if (at !== undefined) w.u8(at.row & 0xff).u8(at.col & 0xff);
  session.send(w);
}

/**
 * S->C 157 ghost dissolve (sub_4ECEF0): `u8 ghostSlot`.
 *
 * Sent for every *other* member when a player leaves or disconnects mid-round. The old name
 * here was `midGameSync` and it sent S->C 93 room info, which is a different packet entirely
 * -- the client would have read the first byte of a CP950 title as a ghost slot.
 *
 * The client also clears its UDP peer mapping for `ownerSlot` unless sub_4567CE says the ghost
 * is an orphan, which is why the slot number is the whole message.
 */
export function ghostDissolve(session: Session, ghostSlot: number): void {
  session.send(new PacketWriter(157, S2C_MODE).u8(ghostSlot & 0xff));
}

/**
 * S->C 70 `PUserInfoResult` (sub_4368BF): the player-info window.
 *
 * A FIXED 52-field sequence, not a packed struct -- the client reads it positionally, so a
 * single missing field shifts everything after it and the window shows garbage. Two branches
 * that would add fields are dead in this TW build (`sub_5CDBF2(4)` and `sub_5CEA88(9)`): both
 * read the feature-table pointer at 0x974D78, whose only writer has no callers, so the pointer
 * stays NULL and neither serialises a byte. That is why the sequence below has no +77 string
 * and no extra block.
 */
export function userInfoResult(
  session: Session,
  p: {
    readonly uid: number;
    readonly nick: string;
    readonly grade: number;
    readonly exp: number;
    readonly lucci: number;
    readonly wins: number;
    readonly losses: number;
  },
): void {
  const grade = Math.max(1, p.grade);
  const exp = Math.max(0, p.exp);
  const lucci = Math.max(0, p.lucci);
  const games = p.wins + p.losses;
  const w = new PacketWriter(70, S2C_MODE)
    .u32(1) // record present; 0 means "no such user" and the panel stays empty
    .u32(p.uid)
    .u32(1) // == 1 -> emit the +8 byte
    .u8(0)
    .string(p.nick)
    .u8(0)
    .string('')
    .string('')
    .u8(0)
    // sub_5CDBF2(4) == 0 in this build -> the +77 string is never written
    .u32(grade)
    .u32(exp)
    .u32(lucci)
    .u32(0)
    .u32(0)
    .u8(0)
    .u32(games)
    .string('')
    .u16(0)
    .string('')
    .u32(p.wins)
    .u8(0)
    .u32(p.losses)
    .u32(0)
    .u32(0)
    .u32(0)
    .u32(0)
    .u32(0)
    .u32(0)
    .u32(0)
    .u32(0)
    .string('')
    .u16(0)
    .string('')
    .string('')
    .string('')
    .u32(0)
    .u32(0)
    .u32(0)
    .u32(0)
    .u8(0)
    .u32(0) // guild/clan id; 0 -> the next four are skipped
    .u32(0)
    .u32(0)
    .u8(0)
    .string('')
    .u32(0)
    .string('')
    .string('');
  session.send(w);
}

/**
 * S->C 70 in its "no such user" form: a single `u32 0`.
 *
 * The client reads +9 == 0 and stops, leaving the result panel empty. Sending a full record
 * instead would show a fabricated player; sending nothing leaves the window open forever.
 */
export function userInfoAbsent(session: Session): void {
  session.send(new PacketWriter(70, S2C_MODE).u32(0));
}

/**
 * S->C 71 `WhereIs` (sub_4ACB63).
 *
 * `u8 found` and, when found: `str nick, u8 state (10 = in channel), u32 world,
 * str channelTitle, i16 where, str extra`.
 *
 * `where` is the value that actually tells the client where someone is: -1 lobby waiting room,
 * -2 in a running game, >= 0 a room number. Reporting -1 for someone mid-match sends the
 * requester to an empty lobby, which looks like the player left.
 */
export function whereIs(
  session: Session,
  found: {
    readonly nick: string;
    readonly world: number;
    readonly channelTitle: string;
    readonly where: number;
  } | null,
): void {
  const w = new PacketWriter(71, S2C_MODE);
  if (found === null) {
    session.send(w.u8(0));
    return;
  }
  session.send(
    w
      .u8(1)
      .string(found.nick)
      .u8(10) // in channel
      .u32(found.world)
      .string(found.channelTitle)
      .i16(found.where)
      .string(''),
  );
}

/**
 * S->C 25 `Room_InviteNotify` (u16 roomNo, u32 roomId, str nick, u8, str title, u8).
 *
 * The invitee's client pops a dialog and needs all three of those to answer it: without the
 * roomId a same-numbered room in another channel is ambiguous, and without the title the
 * dialog cannot say what they are being invited to.
 */
export function roomInviteNotify(
  session: Session,
  invite: { readonly roomNo: number; readonly roomId: number; readonly nick: string; readonly title: string },
): void {
  session.send(
    new PacketWriter(25, S2C_MODE)
      .u16(invite.roomNo)
      .u32(invite.roomId)
      .string(invite.nick)
      .u8(1)
      .string(invite.title)
      .u8(0),
  );
}
