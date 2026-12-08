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
  // Strip C0/C1 controls, then truncate. Truncation is by code point so a surrogate pair
  // is never split.
  let out = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) continue;
    out += ch;
    if ([...out].length >= maxChars) break;
  }
  return out;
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
function writeCuserSummary(w: PacketWriter, p: ProfileWire): void {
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

/** CSlotAccessoryPacket (0x437484) with every count zero -> exactly 7 bytes. */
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
export function prepareState(session: Session, room: Room, clearEmpty = false): void {
  roomInfo(session, room);
  for (const m of room.all()) prepareMember(session, m, room);
  for (const m of room.all()) memberFlags(session, m, room);
  if (clearEmpty) {
    for (let s = 0; s < room.maxSlots; s++) {
      if (!room.members.has(s)) slotClear(session, s);
    }
  }
}

/** S->C 82 room upsert, used when a viewer pages the directory (see roomPage). */
export function roomUpsert(session: Session, room: Room): void {
  session.send(
    new PacketWriter(82, S2C_MODE)
      .u16(room.roomNo)
      .u32(room.roomId)
      .u8(1)
      .string(room.title)
      .u8(1)
      .u8(room.members.size & 0xff)
      .u8(room.started ? 1 : 0),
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
export function writeLobbyUserList(w: PacketWriter, users: LobbyUser[], startIdx = 0, pageSize = 12): void {
  const sorted = [...users].sort((a, b) => a.uid - b.uid);
  const page = sorted.slice(startIdx, startIdx + pageSize);
  w.u16(startIdx);
  w.u8(page.length);
  for (const u of page) {
    w.u32(u.uid);
    w.string(sanitizeText(u.nick, 32));
    w.u8(Math.max(1, Math.min(255, u.grade)));
    w.u32(Math.max(0, u.exp) >>> 0);
    w.u32(Math.max(0, u.lucci) >>> 0);
    w.u16(u.wins & 0xffff);
  }
}

/** S->C 78 standalone user list. */
export function lobbyUserList(session: Session, users: LobbyUser[], startIdx = 0): void {
  const w = new PacketWriter(78, S2C_MODE);
  writeLobbyUserList(w, users, startIdx);
  session.send(w);
}

/**
 * S->C 16 lobby entry info (sub_4BB82A) followed by S->C 13.
 *
 * S->C 16 alone does NOT leave stage 10; S->C 13 calls vtbl+192 ->
 * CSelectServerStage::sub_56A9DA -> CStage::sub_4B96B1 and switches to stage 11. Both are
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
   * Relay address, in `ipToWireU32` form -- i.e. the dotted-quad read in order, the same
   * encoding S->C 7 uses. NOT the same as the candidate IPs below.
   */
  relayIp: number;
  /** Relay port, or 0 to tell the client match traffic is peer-to-peer only. */
  relayPort: number;
  /**
   * Slot -> candidate endpoints. Missing or empty means the slot is not advertised.
   *
   * `ip` is a big-endian network-order u32 (127.0.0.1 -> 0x7f000001), which is a *different*
   * convention from `relayIp`: the candidates are passed straight to sub_693B50 with no
   * htonl, while the relay address above is byte-swapped. Sending the same encoding in both
   * places makes the client punch the wrong address and the match never starts.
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
    // Three NAT candidates per peer: the client tries all three, which is what makes
    // hole punching survive a symmetric NAT on one side.
    for (let i = 0; i < 3; i++) {
      const cand = cands[i] ?? cands[cands.length - 1]!;
      w.u32(cand.ip >>> 0).u16(cand.port);
    }
  }
  session.send(w);
}
