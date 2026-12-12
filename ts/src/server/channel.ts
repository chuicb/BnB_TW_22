/**
 * Channel server (:8520).
 *
 * This is the port the client is redirected to after C->S 5 succeeds. It carries three
 * stages in one socket, and the stage is what decides what an opcode means:
 *
 *   channel_auth  C->S 6 redeems the login ticket and enters the lobby
 *   lobby         stage 11: chat, room directory, create/join
 *   prepare       stage 12: slot/ready/map/team management inside a room
 *   game          stage 13: authoritative gameplay (see game.ts)
 *
 * The ticket is one-shot: popping it on redeem is what stops a captured C->S 6 from being
 * replayed, and a mismatch closes the socket rather than falling back to "guest" -- a
 * silent guest login is how a player ends up in someone else's account.
 */
import { PacketCodecError } from '../wire/errors.ts';
import { resourceVersion } from '../wire/smartstream.ts';
import { PacketReader, PacketWriter } from '../wire/packet.ts';
import { AccountStore } from '../db/accounts.ts';
import type { Database } from 'bun:sqlite';
import {
  chatLine,
  chiefSlot,
  lobbyEnterInfo,
  lobbyUserList,
  memberFlags,
  prepareMember,
  roomCreateError,
  roomCreateResult,
  roomInfo,
  roomInviteNotify,
  userInfoAbsent,
  whereIs,
  userInfoResult,
  roomJoinResult,
  roomPage,
  roomRemove,
  roomUpsert,
  roomUpdate,
  readyResult,
  ROOM_MASK,
  sanitizeText,
  slotClear,
  slotCharResult,
  teamColorResult,
} from './packets.ts';
import type { LobbyUser } from './packets.ts';
import { CHANNEL_MODE_NORMAL, Lobby, MAX_SLOTS } from './room.ts';
import { ROUND_END_LOCKED_OPS, type GameChannels } from './game-channel.ts';
import type { Room, RoomMember } from './room.ts';
import type { BomberCatalog } from '../game/items.ts';
import type { MapGroup } from '../game/mapgroup.ts';
import { GRID_COLS, GRID_ROWS } from '../game/round.ts';
import { S2C_MODE } from './session.ts';
import { handleRegistration, isRegistrationOp } from './registration.ts';
import type { Session } from './session.ts';
import type { Dispatcher } from './tcp.ts';

/** Login -> channel transfer ticket, consumed by C->S 6. */
export interface Ticket {
  readonly account: string;
  readonly uid: number;
  readonly nick: string;
  world: number;
  channel: number;
  readonly issuedAt: number;
}

/** Seconds a ticket stays redeemable; the reference uses 60. */
export const TICKET_TTL_SEC = 60;

/** Lobby directory page size (rooms per S->C 82 batch). */
export const LOBBY_ROOM_PAGE_SIZE = 50;

/**
 * C->S opcodes that can only be sent from the prepare room.
 *
 * Every one of them is proof the client has finished switching to stage 12, which is exactly the
 * condition under which a deferred 93/102/104 baseline must be flushed before the action applies.
 * The set is the reference's own list (emu_server.py:2129) -- it matters that it is these ten and
 * not "everything": flushing on a heartbeat is harmless, but flushing on a *lobby* action would
 * deliver prepare packets to a session that is not in a prepare room.
 */
const PREPARE_SYNC_TRIGGER_OPS: ReadonlySet<number> = new Set([75, 81, 86, 87, 88, 89, 90, 93, 94, 96]);

/**
 * Chat flood guard: `CHAT_BURST` messages may be sent back to back, after which one token is
 * replenished every `CHAT_REFILL_SEC`.
 *
 * On the sender, not the fan-out: one C->S 16 becomes one S->C 21 per listener, so an unbounded
 * sender costs O(listeners) per packet. Shared with C->S 20 (whisper), which is a single
 * delivery and would otherwise be a free way around the limit.
 */
export const CHAT_BURST = 5;
export const CHAT_REFILL_SEC = 0.4;
/**
 * Chat body limit, in characters.
 *
 * 160 is an emulator policy matching Python's `MAX_CHAT_CHARS`, not a proven client limit.
 * The limiting path is subtle and lives in `sanitizeText`: a leading
 * `/` is padded with one space *before* truncation, so a 160-character command does not become
 * 161 after the pad is added.
 */
export const MAX_CHAT_CHARS = 160;

/** Room titles are shorter than chat lines: the prepare dialog caps them at 40. */
export const MAX_ROOM_TITLE_CHARS = 40;

export interface ChannelConfig {
  readonly redirectIp: string;
  readonly redirectPort: number;
  readonly channels: readonly { name: string; world: number; capacity: number }[];
  readonly defaultMapId: number;
  readonly defaultMapName: string;
  /**
   * Start a room automatically once every non-chief member is ready (the reference's
   * `--auto-start`, emu_server.py:1076 / 4309-4317).
   *
   * Default false, matching the reference CLI: there the room does **not** self-start, and the
   * chief starts it with C->S 93 (`Room_GameStart`). TS used to start unconditionally on every
   * ready broadcast, which is why `case 93`'s own comment says the opposite of what
   * `broadcastReady` did. Tests that only send C->S 86 now pass `autoStart: true`.
   */
  readonly autoStart?: boolean;
  /**
   * How many maps the archive holds. S->C 50 publishes one entry per map so the chief's
   * map-select dialog is populated; a count is enough because the ids are the archive's
   * `Map/` indices 0..n-1.
   */
  readonly mapCount?: number;
  readonly tickets: Map<string, Ticket>;
  readonly db: Database;
  /** Current channel2 image shared with the login dispatcher. */
  readonly channelPayload: () => Uint8Array;
  readonly log?: (msg: string) => void;
  /**
   * Defer a callback, returning its cancel handle.
   *
   * Prepare-room state cannot be flushed inline on the packet that changed it: S->C 153 makes
   * the client switch stage 13 -> 12, but the stage only changes between recv batches, so
   * 93/102/104 written in the same batch as 153 are dispatched under the OLD stage and dropped.
   * The reference defers them and flushes on the client's next C->S 14 (the reliable point,
   * because that runs after nextStage is applied) with a timer as the fallback for a client
   * that sends no heartbeat.
   */
  readonly schedule?: (fn: () => void, delayMs: number) => () => void;
  /**
   * Character table, when the asset archive is available.
   *
   * Needed to validate C->S 89: the client may request charId 12 ("random") and every other
   * client has to end up showing the *same* concrete character, so the mapping has to happen
   * here. Without the archive the range check falls back to the 11 known rows.
   */
  readonly bombers?: BomberCatalog;
  /**
   * Map metadata for the room's chosen map, when available.
   *
   * C->S 88 allows `color < team_count` on a team map but 0..7 on an FFA map, so the limit
   * depends on the map rather than on the room.
   */
  readonly mapByName?: (
    name: string,
  ) => { isTeam: boolean; teamCount: number; spawns: number } | undefined;
  /**
   * Called once for each room that actually opens (not for a refused create).
   *
   * The `rooms` table in `schema.ts` declares that a row is written when a room opens and
   * closed when it is destroyed, and until §134 nothing wrote either. This is the create half.
   * Optional, like `mapByName`, because the dispatcher must stay usable without a database --
   * the reference has no persistence at all, and a test that does not care about the audit
   * table should not have to provide one.
   */
  readonly onRoomOpened?: (room: Room) => void;
  /** Reserve a durable u32 ID; null rejects creation without consuming a room slot. */
  readonly allocateRoomId?: () => number | null;
  /** The close half. Both destroy paths call `broadcastRoomRemove`, so this fires exactly once. */
  readonly onRoomClosed?: (roomId: number) => void;
  /**
   * Per-channel status words for S->C 12, indexed by channel.
   *
   * Only the low byte is compared (sub_59DBD9). 128 is special: the client then writes an extra
   * u8 into C->S 76 before the password. There is no `channel2_*.ssd` in this build, so absent
   * entries fall back to CHANNEL_MODE_NORMAL exactly as the reference does.
   */
  readonly channelStatuses?: readonly number[];
  /**
   * The lobby resource pulls: C->S 276/278/281 map to these payloads, and S->C 16 advertises
   * their versions. Omitted when the asset archive is not loaded, in which case S->C 16 still
   * has to carry three dwords and the pulls are answered with an empty table rather than
   * silence -- the client blocks on a resource it asked for.
   */
  readonly lobbyResources?: {
    fxstock: { payload: Uint8Array; version: number };
    stringtable: { payload: Uint8Array; version: number };
    packagemap: { payload: Uint8Array; version: number };
  };
  /**
   * Client-facing map name for a map id, when the archive is loaded.
   *
   * C->S 87 names the map by *id*, but `mapByName` keys on the name, so the team-count lookup
   * needs this bridge. Without it a team-map switch cannot tell that the new map has fewer teams
   * than the colours the members are currently wearing.
   */
  readonly mapNameById?: (mapId: number) => string | undefined;
  /**
   * Archive id for a client-facing map name, when the archive is loaded.
   *
   * C->S 93 names the map by (groupIdx, subIdx) and resolves to a name, but S->C 113 carries the
   * id as well -- the client keys its on-disk map cache on it. Leaving the old id in place makes
   * the packet say "id 0 is called Camp08".
   */
  readonly mapIdByName?: (name: string) => number | undefined;
  /**
   * Parsed `Attr/MapGroup`.
   *
   * C->S 93 names the map as a (group, sub) pair of indices into this table, so without it the
   * chief's choice cannot be honoured and the round starts on whatever the room last showed.
   */
  readonly mapGroups?: readonly MapGroup[];
  /**
   * Reserve an account row for a freshly registered id.
   *
   * C->S 3/4/12 are answered on an unauthenticated channel socket as well as on the login leg
   * (`emu_server.py:1805`), and the reference's `profile_for(clean)` there is what gives the new
   * id a uid. Without the hook the dialog reports success and the first login then fails.
   */
  readonly ensureAccount?: (account: string) => void;
}

/** Fallback delay for the deferred prepare-room flush; mirrors PREPARE_SYNC_DELAY_SEC. */
export const PREPARE_SYNC_DELAY_MS = 250;

export class ChannelDispatcher implements Dispatcher {
  readonly lobby: Lobby;
  private readonly store: AccountStore;
  private readonly sessions = new Set<Session>();
  private readonly log: (msg: string) => void;

  /** Match lifecycle for started rooms; set by the composition root. */
  games: GameChannels | null = null;

  /** Sessions with a prepare-room flush pending, and the timer that will fire it. */
  private readonly prepareSync = new Map<
    Session,
    { cancel: () => void; clearEmpty: boolean }
  >();

  constructor(private readonly cfg: ChannelConfig) {
    this.lobby = new Lobby(cfg.allocateRoomId);
    this.store = new AccountStore(cfg.db);
    this.log = cfg.log ?? (() => {});
  }

  /** Called by the login server when S->C 7 redirects a client here. */
  static ticketKey(account: string, uid: number): string {
    return `${account}\u0000${uid}`;
  }

  /**
   * Count of authenticated, connected sessions in `(world, channel)`.
   *
   * The reference computes exactly this before each channel-list rebuild and clamps it to the
   * channel's capacity (emu_server.py:1224-1237). Phase leaves channel_auth only after C->S 6
   * redeems a ticket. `lobbyReady` controls lobby-list visibility and is false immediately after
   * auth and after room leave, so it is not a proxy for logged-in occupancy.
   */
  populationOf(world: number, channel: number): number {
    let n = 0;
    for (const s of this.sessions) {
      if (!s.closed && s.phase !== 'channel_auth' && s.world === world && s.channel === channel) n += 1;
    }
    return n;
  }

  onOpen(session: Session): void {
    this.sessions.add(session);
    // Stage A is sent by the shared handshake path; the channel role starts in
    // channel_auth so C->S 6 is the only thing accepted before authentication.
    session.phase = 'channel_auth';
  }

  onClose(session: Session): void {
    this.sessions.delete(session);
    // The match layer has to hear about this *before* the room is torn down: a departure
    // mid-round dissolves that player's ghost for everyone else (S->C 157) and can decide the
    // round. Without this, a disconnected player's ghost stayed in the world forever and the
    // survivors never got a winner.
    const leavingRoom = this.roomOf(session);
    const leavingSlot = session.slot;
    // A crashed or dropped client never sends a leave frame, so this is the *only* path most
    // departures take. Prune the relay endpoint before the room is torn down: `lobby.leave`
    // repacks slots, and a stale `boundByAddr` entry keeps pointing at the member object that
    // used to own that slot -- so the next player to inherit the slot is silently dropped as a
    // slot spoof, or worse, has their traffic forwarded to the departed member's ghost.
    if (leavingRoom !== null) this.pruneRelayMember(leavingRoom.roomId, session.uid);
    const { room, slot, destroyed, heirUid } = this.lobby.leave(session);
    if (leavingRoom !== null && this.games !== null) {
      this.games.leave(leavingRoom, session, leavingSlot);
    }
    if (room !== null && !destroyed) {
      // Tell the survivors. A departure is a slot clear plus, when the chief left, a
      // normal 104 re-assertion of the new chief.
      for (const m of room.all()) {
        slotClear(m.session, slot, session.uid);
      }
      if (heirUid !== null) {
        for (const m of room.all()) {
          prepareMember(m.session, m, room);
          memberFlags(m.session, m, room);
        }
        this.broadcastRoomUpdate(room, ROOM_MASK.full);
      } else {
        this.broadcastRoomUpdate(room, ROOM_MASK.full);
      }
    } else if (destroyed && room !== null) {
      this.broadcastRoomRemove(room.roomNo, room.roomId);
    }
    this.broadcastLobbyUsers(session);
  }

  dispatch(session: Session, opcode: number, payload: Uint8Array): void {
    const r = new PacketReader(payload, 2);

    if (!session.lobbyReady && session.phase === 'channel_auth') {
      this.dispatchAuth(session, opcode, r);
      return;
    }
    if (session.phase === 'channel_auth') {
      this.dispatchAuth(session, opcode, r);
      return;
    }
    this.dispatchLobby(session, opcode, r);
  }

  // ------------------------------------------------------------------
  // Authentication (C->S 6)
  // ------------------------------------------------------------------

  private dispatchAuth(session: Session, opcode: number, r: PacketReader): void {
    if (opcode === 10) {
      // Login_CheckIdOrKick, two variants on one opcode:
      //   str account -> "is this id free?"  -> S->C 5 code 0
      //   empty       -> "confirm the duplicate-session kick" -> S->C 5 code 0
      // The client blocks until S->C 5 arrives, so dropping this silently leaves it stuck on
      // the disconnect notice. There is no duplicate-session table to consult, so 0 (free/ok)
      // is the honest answer in both cases -- the same conclusion the reference reaches.
      const account = r.remaining > 0 ? safeCp950(r.stringBytes()).trim().slice(0, 32) : '';
      this.log(
        account === ''
          ? `[${session.peer}] C->S 10 kick-dup confirm -> S->C 5 code=0`
          : `[${session.peer}] C->S 10 check id '${account}' -> S->C 5 code=0`,
      );
      // S->C replies use the server mode, not the client one: writing C2S's 2 here would
      // encrypt the reply with the wrong stream and the client could not decode it.
      session.send(new PacketWriter(5, S2C_MODE).u8(0));
      return;
    }
    if (isRegistrationOp(opcode)) {
      // The reference answers the new-user registration dialog from *this* window too
      // (`emu_server.py:1805`, inside `if not sess.logged_in` and before `assert logged_in`).
      // The port only ever wired it into the login dispatcher, so a client that opens the
      // "create account" dialog on a freshly accepted channel socket -- which is where the
      // server-select screen puts it -- was told the opcode was ignored and blocked forever.
      handleRegistration(
        { session, opcode, ensureAccount: this.cfg.ensureAccount, log: (m) => this.log(m) },
        r,
      );
      return;
    }
    if (opcode !== 6) {
      this.log(`[${session.peer}] channel op ${opcode} before C->S 6 auth; ignored`);
      return;
    }
    // sub_5D893D: u8 n * { str account, u32 uid, u32 v23 }, u8 flag, u32 sk1, u32 sk2
    const n = r.u8();
    const accounts: Array<{ account: string; uid: number; v23: number }> = [];
    for (let i = 0; i < Math.min(n, 2); i++) {
      const account = safeCp950(r.stringBytes());
      accounts.push({ account, uid: r.u32(), v23: r.u32() });
    }
    const flag = r.remaining > 0 ? r.u8() : 0;

    const primary = accounts[0];
    const key = primary === undefined ? '' : ChannelDispatcher.ticketKey(primary.account, primary.uid);
    const ticket = key === '' ? undefined : this.cfg.tickets.get(key);
    // The ticket is single-use and time-limited: the spec gives C->S 6 60 seconds to redeem it.
    // An unexpired-but-stale ticket would let a client that sat on a redirect for minutes still
    // transfer in, which is exactly the replay window the one-shot rule is meant to close.
    const expired =
      ticket !== undefined && Date.now() - ticket.issuedAt > TICKET_TTL_SEC * 1000;
    const valid =
      ticket !== undefined &&
      primary !== undefined &&
      !expired &&
      primary.account === ticket.account &&
      primary.uid === ticket.uid &&
      primary.v23 !== 0;
    if (!valid || ticket === undefined) {
      this.log(
        `[${session.peer}] C->S 6 rejected: ` +
          (expired
            ? `ticket expired after ${TICKET_TTL_SEC}s (age ${Math.round((Date.now() - ticket!.issuedAt) / 1000)}s)`
            : `missing/mismatched ticket (account=${JSON.stringify(primary?.account)} uid=${primary?.uid ?? 0})`),
      );
      session.close();
      return;
    }
    // One-shot: remove before doing anything else so a replay cannot succeed.
    this.cfg.tickets.delete(key);

    // A nonzero UID came from S->C 4. Do not silently replace it with a new row if an
    // operator deleted/recreated the account while the transfer was in flight. UID 0 is the
    // legacy no-S->C-4 simulator path and has no persistent identity to compare yet.
    if (ticket.uid !== 0 && this.store.get(ticket.account)?.uid !== ticket.uid) {
      this.log(`[${session.peer}] C->S 6 rejected: persistent identity changed during transfer`);
      session.close();
      return;
    }
    const row = this.store.ensure(ticket.account, ticket.nick, Date.now());
    if (ticket.uid !== 0 && row.uid !== ticket.uid) {
      this.log(`[${session.peer}] C->S 6 rejected: persistent identity changed during transfer`);
      session.close();
      return;
    }
    session.uid = row.uid;
    session.account = row.account;
    session.nick = row.nick;
    const cash = this.store.cashSnapshot(ticket.account);
    session.cashInventoryRevision = cash.revision;
    session.profile = {
      nick: row.nick,
      grade: row.grade,
      exp: row.exp,
      lucci: row.lucci,
      wins: row.wins,
      // The paid-item inventory lives on the profile so the round builder -- which has no
      // database handle -- can mirror it into the loadout. Loading it anywhere later would be
      // too late: `makeLoadout` builds an empty `cashItems` map, and the spend path only ever
      // *decrements* what is already there.
      cashItems: cash.items,
    };
    session.world = ticket.world;
    session.channel = ticket.channel;
    session.phase = 'lobby';
    session.lobbyReady = false;
    session.welcomeSent = false;
    this.log(`[${session.peer}] C->S 6 accepted account=${row.account} uid=${row.uid} flag=${flag}`);
    this.dropStaleSessions(session);
    this.sendLobbyEnterInfo(session);
    this.broadcastLobbyUsers(session);
  }

  // ------------------------------------------------------------------
  // Lobby + prepare
  // ------------------------------------------------------------------

  private dispatchLobby(session: Session, opcode: number, r: PacketReader): void {
    // Spec L1122 round-end lock: once the round is decided, replayed board mutations are
    // dropped. The acts (113) are filtered inside `playerAction` because they share a packet
    // with reactions that must still flow; the board-mutating opcodes have no such split, so
    // they are refused here, before any of them parses its body.
    if (this.games !== null && this.games.isSessionRoundEnding(session)) {
      if (ROUND_END_LOCKED_OPS.has(opcode)) {
        this.log(`[${session.peer}] C->S ${opcode} ignored: round already decided`);
        return;
      }
    }
    // Any prepare-stage action proves the client has already switched into stage 12, so the
    // deferred 93/102/104 baseline must be delivered *before* that action is applied
    // (emu_server.py:2128-2130). Relying on C->S 14 alone was not enough: a client that enters
    // the prepare room and immediately presses a button can act before its next heartbeat, and
    // the action then applies against state the client was never told about -- the deferred
    // rebuild lands afterwards and silently overwrites what the user just saw happen.
    if (this.prepareSync.has(session) && PREPARE_SYNC_TRIGGER_OPS.has(opcode)) {
      this.flushPrepareSync(session);
    }
    switch (opcode) {
      case 9: {
        // Channel_HashQuery: `u32 localChannelAdler32` for the client's cached
        // `channel2_%03d%s.ssd`. Answered with S->C 76 (the hash echoed plus a hasUpdate flag)
        // and then S->C 12 (the per-channel mode list).
        //
        // The spec puts this in the *channel* stage -- the client sends it at the tail of
        // S->C 4 or on receiving S->C 75 -- but the same opcode is also documented as a
        // ping challenge answered by C->S 8. Both readings are honoured: the hash reply is
        // harmless when the client meant a ping, and skipping it leaves a client that meant
        // a hash query with no prepare UI at all.
        const clientHash = r.remaining >= 4 ? r.u32() : 0;
        const payload = this.cfg.channelPayload();
        // Compare against the hash of the encoded SmartStream body, not against zero.
        // `clientHash !== 0` said "stale" to every client that had any hash at all, so a client
        // whose cache was current still downloaded the whole table on every login.
        const channelVersion = resourceVersion(payload);
        if (session.channelPushed) {
          // The table already went out (or S->C 10 wrote it to disk); answer "reuse your local
          // copy" rather than re-sending the smartstream on every re-request.
          session.send(new PacketWriter(76, S2C_MODE).u32(clientHash).u8(0));
          this.sendChannelStatuses(session);
          return;
        }
        const need = clientHash !== channelVersion;
        const w = new PacketWriter(76, S2C_MODE).u32(clientHash).u8(need ? 1 : 0);
        if (need) w.smartstream(payload);
        session.send(w);
        this.sendChannelStatuses(session);
        session.channelPushed = true;
        return;
      }
      case 8: {
        // Channel_PongReply: the client's answer to a server-initiated S->C 9 ping challenge.
        // Two variants on one opcode (spec table, both attributed to CStage):
        //   hasBlob=1 -> u8 hasBlob, u32 len, raw[len]
        //   hasBlob=0 -> u8 hasBlob, u32 len
        //
        // Nothing is applied and nothing is sent back: S->C 9 carries a plain u32 nonce and the
        // challenge has no state on this side, so a pong is evidence of liveness only. This
        // server never *initiates* S->C 9 either (neither does the reference -- its only
        // PacketWriter(9, 2) is in its own test driver), so in practice this arrives only from a
        // client replaying a probe. Parsing it still matters on two counts: the previous
        // `default:` branch logged the opcode but not the payload, and a length field that
        // disagrees with the bytes actually present is a desync worth naming rather than
        // swallowing.
        const hasBlob = r.remaining > 0 ? r.u8() : 0;
        const blobLen = r.remaining >= 4 ? r.u32() : 0;
        if (hasBlob !== 0 && blobLen > 0) {
          if (r.remaining < blobLen) {
            this.log(
              `[${session.peer}] C->S 8 truncated blob: declared ${blobLen}B, have ${r.remaining}B`,
            );
            return;
          }
          r.raw(blobLen);
        }
        this.log(
          `[${session.peer}] C->S 8 pong hasBlob=${hasBlob} len=${blobLen} (no reply, no state)`,
        );
        return;
      }
      case 14: {
        // Heartbeat. Advances nothing, but it is the reliable flush point for a deferred
        // prepare-room rebuild: the client applies stage changes between recv batches, so this
        // packet proves the previous batch has been consumed and stage 12 is now current.
        if (this.prepareSync.has(session)) this.flushPrepareSync(session);
        return;
      }
      case 7: {
        // CrashInfo_Or_ServerReq: `str` carrying a client crash report or a server request.
        // Not a channel select -- the reference calls this out explicitly because op 7 sits
        // next to the lobby opcodes and is easy to misread. Nothing is applied; the payload is
        // consumed so the frame is not left ambiguous and the length is logged.
        const info = r.remaining > 0 ? r.string() : '';
        this.log(`[${session.peer}] C->S 7 client report len=${info.length}`);
        return;
      }
      case 40: {
        // Map unlock request -> S->C 50 + S->C 20 ranking. Note: op40 runs in stage 10,
        // so it must NOT mark the session lobby-ready (that is C->S 64/80/301).
        //
        // S->C 50 is read to EOF as `{u32 mapId, u8 flags[15]}` and it is what fills the chief's
        // map-select dialog. Publishing only the default map leaves that dialog with exactly one
        // choice, so the whole table goes out; flags[0] = 1 marks the map itself selectable.
        const total = Math.max(1, this.cfg.mapCount ?? 1);
        const w50 = new PacketWriter(50, S2C_MODE);
        const flags = new Uint8Array(15);
        flags[0] = 1;
        for (let mapId = 0; mapId < total; mapId += 1) {
          w50.u32(mapId).raw(flags);
        }
        session.send(w50);
        // S->C 20 Ranking_Top10 (sub_4B9D2B): `u8 n, n * {u32 score, u16 uid}`, capped at 10.
        // An empty list is a valid answer, but sending one unconditionally means the board stays
        // blank forever even as profiles accumulate experience.
        const top = this.topProfiles(10);
        const w20 = new PacketWriter(20, S2C_MODE).u8(top.length);
        for (const p of top) w20.u32(Math.max(0, p.exp) >>> 0).u16(p.uid & 0xffff);
        session.send(w20);
        return;
      }
      case 64: {
        // Lobby room page. This is the OnEnter pull that proves the client reached stage 11.
        const startNo = r.remaining >= 2 ? r.u16() : 0;
        this.markLobbyReady(session);
        roomPage(session, this.lobby.directory(session.world, session.channel), startNo, LOBBY_ROOM_PAGE_SIZE);
        return;
      }
      case 80: {
        const startIdx = r.remaining >= 2 ? r.u16() : 0;
        this.markLobbyReady(session);
        lobbyUserList(session, this.channelUsers(session), startIdx);
        return;
      }
      case 296:
      case 301: {
        this.markLobbyReady(session);
        return;
      }
      case 276:
      case 278:
      case 281: {
        // Lobby resource pulls (empty payload): C->S 276 -> S->C 193, 278 -> 200, 281 -> 210,
        // each a bare SmartStream with no hasUpdate byte. The client requests these when it
        // enters stage 11 and will sit waiting for the reply -- answering with an empty table
        // is correct when a file is absent, answering with nothing is not.
        const res = this.lobbyResourceFor(opcode);
        const out = opcode === 276 ? 193 : opcode === 278 ? 200 : 210;
        session.send(new PacketWriter(out, S2C_MODE).smartstream(res));
        return;
      }
      case 71: {
        // WhereIs: u8 localAccountIdx -> S->C 71. Only index 0 (the primary account) can be
        // resolved against live sessions; anything else falls back to the requester himself,
        // which matches the reference and avoids inventing a stranger's location.
        // The index byte is read and then ignored, on purpose. emu_server.py's own scope note
        // says why: op31 carries a *one-account-per-session* index, so any value resolves to the
        // same single account, and the reference falls back to the session's own nick for
        // out-of-range indices. Cross-session whereis is not implemented on either side.
        //
        // This used to be `qtype === 0 ? session.nick : session.nick`, which read as a branch and
        // was not one. Reading the byte keeps the payload position right; naming it would imply a
        // distinction the protocol does not have.
        if (r.remaining > 0) r.u8();
        const target = this.findChannelUser(session, session.nick);
        if (target === null) {
          whereIs(session, null);
          return;
        }
        const targetRoom = this.roomOf(target);
        let where = -1; // lobby waiting room
        if (targetRoom !== null) {
          // -2 while the match is running; otherwise the room number so the requester can
          // actually follow them into that room.
          where = targetRoom.started ? -2 : Math.min(0x7fff, targetRoom.roomNo);
        }
        whereIs(session, {
          nick: target.nick,
          world: target.world,
          // Per-world, like `channelTitle` below: `target.channel` is an index within
          // `target.world`, so indexing the flat roster names the wrong channel for every
          // world but the first.
          channelTitle: this.channelTitle(target.world, target.channel),
          where,
        });
        return;
      }
      case 70: {
        // UserInfo_Request: u8 type (0 = self, 2 = by nick/account), str key.
        // The profile window blocks until S->C 70 arrives, so "not found" must still be
        // answered -- with the u32 0 form, not with silence.
        const qtype = r.remaining > 0 ? r.u8() : 0;
        const key = r.remaining > 0 ? sanitizeText(r.string(), 32) : '';
        const target =
          qtype !== 0 || key !== '' ? this.findChannelUser(session, key) : session;
        if (target === null || target === undefined) {
          userInfoAbsent(session);
          return;
        }
        const row = this.store.get(target.account);
        if (row === null) {
          userInfoAbsent(session);
          return;
        }
        userInfoResult(session, {
          uid: row.uid,
          nick: row.nick,
          grade: row.grade,
          exp: row.exp,
          lucci: row.lucci,
          wins: row.wins,
          losses: row.losses,
        });
        return;
      }
      case 13: {
        // Leave channel: the client disconnects itself right after.
        this.log(`[${session.peer}] C->S 13 leave channel`);
        session.close();
        return;
      }
      case 78: {
        this.leaveRoom(session);
        return;
      }
      case 75: {
        this.handleCreateDialog(session, r);
        return;
      }
      case 81: {
        this.handleQuickCreate(session, r);
        return;
      }
      case 76:
      case 67: {
        this.handleJoin(session, opcode, r);
        return;
      }
      case 87: {
        this.handleMapSelect(session, r);
        return;
      }
      case 95: {
        this.handleSlotUpdate(session, r);
        return;
      }
      case 86: {
        // Non-chief pressing the main button: u8 flag, u32 mapGroupCookie. The flag is
        // "set ready" when it is 0 or 1 and "toggle" for anything else, which is what the
        // reference does -- it is not a plain boolean.
        const flag = r.remaining > 0 ? r.u8() : 1;
        const cookie = r.remaining >= 4 ? r.u32() : 0;
        const room = this.roomOf(session);
        if (room === null) {
          this.log(`[${session.peer}] C->S 86 ignored: sender is not in a room`);
          return;
        }
        if (room.started) {
          this.log(`[${session.peer}] C->S 86 ignored: the match has already started`);
          return;
        }
        if (room.chiefUid === session.uid) {
          this.log(`[${session.peer}] C->S 86 ignored: the chief starts the match with this button`);
          return;
        }
        const member = room.memberAt(session.slot);
        if (member === undefined) return;
        member.ready = flag === 0 || flag === 1 ? (flag & 1) !== 0 : !member.ready;
        this.log(`[${session.peer}] C->S 86 button flag=${flag} cookie=${cookie} -> ready=${member.ready}`);
        this.broadcastReady(room);
        return;
      }
      case 88: {
        // Team colour: u8 (slot<<4)|color. The slot nibble must be the sender's own, and the
        // colour has to fit the *map*: a team map allows colour < teamCount, an FFA map
        // allows 0..7 as an outfit colour.
        const b = r.remaining > 0 ? r.u8() : 0;
        const room = this.roomOf(session);
        // These three rejections are separated because they mean different things to an
        // operator, and collapsing them into one "slot mismatch" line actively misleads: a
        // client that never joined a room has slot -1, and reporting that as a slot mismatch
        // sends whoever reads the log looking for a spoofing attempt that is not there.
        if (room === null) {
          this.log(`[${session.peer}] C->S 88 ignored: sender is not in a room`);
          return;
        }
        if (room.started) {
          this.log(`[${session.peer}] C->S 88 ignored: the match has already started`);
          return;
        }
        if ((b >> 4) !== (session.slot & 0x0f)) {
          this.log(`[${session.peer}] C->S 88 rejected: slot ${b >> 4} is not ${session.slot}`);
          return;
        }
        const color = b & 0x0f;
        const meta = this.cfg.mapByName?.(room.mapName);
        // No metadata means the archive is not loaded; 8 is the FFA ceiling and therefore the
        // permissive choice. That is a deliberate fallback, not a guess at a team count.
        const limit = meta === undefined ? 8 : meta.isTeam ? meta.teamCount : 8;
        if (color >= limit) {
          this.log(`[${session.peer}] C->S 88 rejected: colour ${color} >= ${limit} on ${room.mapName}`);
          return;
        }
        const member = room.memberAt(session.slot);
        if (member === undefined) return;
        member.team = color;
        // S->C 105 names the second slot in the pair; with no partner its high nibble is 15.
        const partner = room.all().find((m) => m.slot !== member.slot && m.team === color);
        for (const m of room.all()) {
          teamColorResult(m.session, {
            slot: member.slot,
            color,
            chief: chiefSlot(room),
            slot2: partner?.slot ?? 0x0f,
            color2: partner?.team ?? 0,
          });
        }
        this.broadcastRoomUpdate(room, ROOM_MASK.full);
        return;
      }
      case 89: {
        // Slot/character: u8 slot, u8 charId. charId 12 means "random" and must be resolved
        // here, once, so every client shows the same concrete character.
        const slot = r.remaining > 0 ? r.u8() : 0;
        const requested = r.remaining > 0 ? r.u8() : 0;
        const room = this.roomOf(session);
        if (room === null) {
          this.log(`[${session.peer}] C->S 89 ignored: sender is not in a room`);
          return;
        }
        if (room.started) {
          this.log(`[${session.peer}] C->S 89 ignored: the match has already started`);
          return;
        }
        if (slot !== (session.slot & 0x0f)) {
          this.log(`[${session.peer}] C->S 89 rejected: slot ${slot} is not ${session.slot}`);
          return;
        }
        const resolved = this.resolveCharId(requested);
        if (resolved === null) {
          this.log(`[${session.peer}] C->S 89 rejected: charId ${requested} out of range`);
          return;
        }
        const member = room.memberAt(session.slot);
        if (member === undefined) return;
        member.charId = resolved;
        for (const m of room.all()) slotCharResult(m.session, { slot: member.slot, charId: resolved });
        for (const m of room.all()) {
          prepareMember(m.session, member, room);
          memberFlags(m.session, member, room);
        }
        return;
      }
      case 90: {
        // Ready toggle: u8 (slot<<4)|ready. Re-packed from server state so a client cannot set
        // another slot's bit. The chief is excluded: their button starts the match.
        const b = r.remaining > 0 ? r.u8() : 0;
        const room = this.roomOf(session);
        if (room === null) {
          this.log(`[${session.peer}] C->S 90 ignored: sender is not in a room`);
          return;
        }
        if (room.started) {
          this.log(`[${session.peer}] C->S 90 ignored: the match has already started`);
          return;
        }
        // The chief's button starts the match rather than toggling their own ready bit.
        if (session.uid === room.chiefUid) {
          this.log(`[${session.peer}] C->S 90 ignored: the chief starts the match with this button`);
          return;
        }
        if ((b >> 4) !== (session.slot & 0x0f)) {
          this.log(`[${session.peer}] C->S 90 rejected: slot ${b >> 4} (self ${session.slot})`);
          return;
        }
        const member = room.memberAt(session.slot);
        if (member === undefined) return;
        member.ready = (b & 1) !== 0;
        this.log(`[${session.peer}] C->S 90 ready=${member.ready} slot=${session.slot}`);
        this.broadcastReady(room);
        return;
      }
      case 91:
      case 92: {
        // Ban vote start (91) / cast (92): u32 targetUid, u8 verdict.
        //
        // No vote UI is modelled, so nothing is tallied and nobody is removed. What the client
        // DOES need is a system line: its SureToBan / BanAgree dialog blocks until it gets one,
        // so staying silent leaves a modal open forever. The reply is an S->C 21 whose line
        // starts with "//", which takes a second string for the body.
        const targetUid = r.remaining >= 4 ? r.u32() : 0;
        const verdict = r.remaining > 0 ? r.u8() : 0;
        const room = this.roomOf(session);
        const target = room === null ? undefined : room.all().find((m) => m.uid === targetUid);
        this.log(
          `[${session.peer}] C->S ${opcode} ban vote target_uid=${targetUid} verdict=${verdict} ` +
            `found=${target !== undefined}`,
        );
        const label = opcode === 91 ? 'BanVoteStarted' : 'BanVoteCast';
        const body = `${label} target=${targetUid} verdict=${verdict}`;
        for (const peer of this.chatAudience(session)) {
          chatLine(peer, `//${sanitizeText(session.nick, 32)}`, body);
        }
        return;
      }
      case 93: {
        // The chief's "start game" button. This is the normal way a real client starts a match:
        // the room is not expected to self-start just because everyone is ready.
        //
        // The payload re-states the chosen map as a (groupIdx, subIdx) pair, and it is
        // authoritative -- a chief who picked a custom map sends indices that can differ from
        // whatever C->S 87 last set. Starting on the room's old map would put the clients on a
        // map the server is not simulating, so the hint is applied first.
        const wantGroup = r.remaining >= 4 ? r.u32() : null;
        const wantSub = r.remaining >= 4 ? r.u32() : null;
        if (r.remaining >= 1) r.u8(); // always 0
        const curGroup = r.remaining >= 4 ? r.u32() : 0;
        if (r.remaining >= 1) r.u8(); // teamFlag, not needed to resolve the map
        if (r.remaining >= 1) {
          const crcKind = r.u8();
          if (crcKind === 0 && r.remaining >= 4) r.u32(); // mapAdler32, an integrity hint only
        }
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        if (wantGroup !== null && wantSub !== null) {
          this.adoptStartMap(session, room, wantGroup, wantSub, curGroup);
        }
        this.games.tryStart(session, room);
        return;
      }
      case 94: {
        // Room title (chief only). InvalidRoomName / curse warnings are the client's own; the
        // server's job is to sanitise, store, and tell everyone.
        const title = sanitizeText(r.remaining > 0 ? r.string() : '', MAX_ROOM_TITLE_CHARS);
        const room = this.roomOf(session);
        if (room === null) return;
        if (room.started || room.chiefUid !== session.uid) return;
        room.title = title;
        for (const m of room.all()) roomInfo(m.session, room);
        // S->C 85 mask 0x10 is the title-only update (`broadcast_lobby_room_update(room,
        // mask=0x10)` at emu_server.py:2404). Sending the full mask instead makes the packet
        // carry the 0x80 block as well -- title, password flag, player count and f21 -- which
        // tells every viewer the occupancy changed when nothing but the title did.
        this.broadcastRoomUpdate(room, ROOM_MASK.title);
        return;
      }
      case 79: {
        // Full room settings (chief only): str title, u8 mode, u8 count + count*{u8 0x0C},
        // u8 f2002, u32 group.
        const title = sanitizeText(r.remaining > 0 ? r.string() : '', MAX_ROOM_TITLE_CHARS);
        const mode = r.remaining > 0 ? r.u8() : 0;
        const markerCount = r.remaining > 0 ? r.u8() : 0;
        // The markers are a fixed 0x0C each; on this protocol they carry no state the room
        // keeps, so they are consumed to keep the cursor correct and then discarded.
        for (let i = 0; i < Math.min(markerCount, 16); i += 1) if (r.remaining > 0) r.u8();
        const f2002 = r.remaining > 0 ? r.u8() : 0;
        const group = r.remaining >= 4 ? r.u32() : 0;
        const room = this.roomOf(session);
        if (room === null) return;
        if (room.started || room.chiefUid !== session.uid) return;
        // An empty title is "no change", not "clear the title": the client always sends the
        // current name, and treating a blank as a set would erase a room's name on a mode edit.
        if (title !== '') room.title = title;
        room.mode = mode & 0xff;
        room.f2002 = f2002 & 0xff;
        room.group = group;
        for (const m of room.all()) roomInfo(m.session, room);
        // The reference calls `broadcast_lobby_room_upsert` here too (emu_server.py:1873): the
        // title/password/mode/count row in the directory is replaced outright, not patched.
        this.broadcastRoomUpsert(room);
        return;
      }
      case 97: {
        // Second chat tab: same fan-out as C->S 16, the client just renders it separately.
        const text = sanitizeText(safeCp950(r.stringBytes()), MAX_CHAT_CHARS);
        // C->S 97 draws from the same bucket as C->S 16 (emu_server.py:1956 `if msg97 and
        // chat_rate_allow(sess)`). It was missing here, and that made the second tab a free
        // bypass of the flood guard: the cost being limited is the fan-out, and op97 fans out to
        // exactly the same audience as op16. The reference also drops an *empty* body before the
        // rate check, so an empty 97 costs nothing either way.
        if (text === '') return;
        if (!this.takeChatToken(session)) {
          this.log(`[${session.peer}] C->S 97 chat#2 dropped: sender over ${CHAT_BURST} burst`);
          return;
        }
        const audience = this.chatAudience(session);
        for (const peer of audience) chatLine(peer, text);
        this.log(`[${session.peer}] C->S 97 chat#2 (${text.length} chars -> ${audience.length})`);
        return;
      }
      case 96: {
        // C->S 96 `Practice_StartOrSlotCfg` (CPrepareStagePractice::sub_4D0627): u8 idx, u8
        // isRandom. Spec L1215/L2069-2078; the reference at emu_server.py:2342-2356. It is the
        // practice room's start button, and it is CHIEF ONLY -- the reference rejects a non-chief
        // with S->C 112 code 2 and starts nothing.
        //
        // This handler used to be a ready toggle: `u8 slot, u8 ready` written into
        // `member.ready` for ANY slot the sender named. That was wrong three ways. It let a
        // guest set another player's ready bit, it let any member start the room regardless of
        // the chief, and it left the real practice start unimplemented. Ready has exactly two
        // legitimate entry points -- C->S 86 (non-chief main button) and C->S 90 (slot-scoped
        // toggle, sender's own slot only) -- and this is neither of them.
        const idx = r.remaining > 0 ? r.u8() : 0;
        const flag = r.remaining > 0 ? r.u8() : 0;
        const room = this.roomOf(session);
        this.log(`[${session.peer}] C->S 96 practice start idx=${idx} flag=${flag}`);
        if (room === null) return;
        if (room.chiefUid !== session.uid) {
          // The reference's own wording and its own code (`:2350-2353`): a non-chief gets code 2
          // and the room is untouched.
          this.log(`[${session.peer}] C->S 96 rejected: not the chief (${room.chiefUid})`);
          session.send(new PacketWriter(112, S2C_MODE).u8(2));
          return;
        }
        if (this.games !== null) {
          // `allowSmall`: practice mode is the one caller allowed to start below two players
          // (`:2355`).
          this.games.tryStart(session, room, true);
        }
        return;
      }

      case 148: {
        // Client-side desync / validation report: u8 targetSlot (255 = self), u32 uid, u8 code.
        // Recorded only. S->C 148 is an UNRELATED kill/result UI, so echoing or broadcasting this
        // would show players a fabricated kill screen -- the single most damaging thing to do
        // with this opcode.
        const targetSlot = r.remaining > 0 ? r.u8() : 0xff;
        const targetUid = r.remaining >= 4 ? r.u32() : 0;
        const code = r.remaining > 0 ? r.u8() : 0;
        this.log(
          `[${session.peer}] C->S 148 sync-error report from slot=${session.slot}: ` +
            `targetSlot=${targetSlot} uid=${targetUid} code=${code}`,
        );
        return;
      }
      case 147: {
        // UDP peer timeout, "state 3" flavour: u8 peerSlot, u32 elapsedMs, u8 udpMode. The client
        // reports that it has seen no UDP traffic from this peer for 1000*udpMode ms.
        //
        // Unlike C->S 149, the reporting client did NOT already switch itself over, so BOTH
        // directions have to be enabled here -- the reporter also needs the reverse link.
        const peerSlot = r.remaining > 0 ? r.u8() : 0xff;
        const elapsed = r.remaining >= 4 ? r.u32() : 0;
        const udpMode = r.remaining > 0 ? r.u8() : 0;
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        const peer = this.games.peerIn(room, session, peerSlot);
        if (peer === null) {
          this.log(
            `[${session.peer}] C->S 147 invalid peerSlot=${peerSlot} ` +
              `(slot=${session.slot} started=${room.started}); ignored`,
          );
          return;
        }
        const self = room.memberAt(session.slot);
        if (self === undefined) return;
        // Counted on the *reporter*, exactly as the reference does (`emu_server.py:2447-2448`).
        // The counter is never read on the wire; it exists so a round can be summarised after
        // the fact, which is the only way to tell "UDP worked badly" from "UDP never worked".
        self.udpTimeouts += 1;
        self.udpFallback = true;
        this.log(
          `[${session.peer}] C->S 147 UDP timeout slot=${session.slot} -> peerSlot=${peer.slot} ` +
            `elapsed=${elapsed}ms mode=${udpMode} (count=${self.udpTimeouts})`,
        );
        // A timed-out peer link is the one case where a one-way switch is definitely wrong:
        // if only the reporter moved to the relay, the peer's traffic would still never arrive.
        const fwd = this.games.ensureRelayLink(room, self, peer);
        const rev = this.games.ensureRelayLink(room, peer, self);
        if (fwd || rev) {
          this.log(
            `[room ${room.roomId}] relay fallback enabled: slot ${session.slot} <-> ${peer.slot} (C->S 147)`,
          );
        }
        return;
      }
      case 149: {
        // UDP punch failure: u8 peerSlot (255 = none). The reporter has ALREADY switched itself
        // to the relay locally (`sub_5ECBF0`), so only the reverse direction is needed here.
        // Doing both would send a redundant, harmless-but-misleading 125.
        const peerSlot = r.remaining > 0 ? r.u8() : 0xff;
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        const peer = this.games.peerIn(room, session, peerSlot);
        if (peer === null) {
          this.log(`[${session.peer}] C->S 149 invalid peerSlot=${peerSlot}; ignored`);
          return;
        }
        const self = room.memberAt(session.slot);
        if (self === undefined) return;
        self.udpFallback = true;
        this.log(`[${session.peer}] C->S 149 UDP punch timeout slot=${session.slot} -> ${peer.slot}`);
        if (this.games.ensureRelayLink(room, peer, self)) {
          this.log(
            `[room ${room.roomId}] relay fallback enabled: slot ${session.slot} <-> ${peer.slot} (C->S 149)`,
          );
        }
        return;
      }
      case 108:
      case 134: {
        // Slot-event queues. 108 is `u8 slot|a<<4, u16 b, 4*u8, u16 c` (9B) and 134 is
        // `u8 slot|a<<4, 5*u8, u16 b` (8B). The exact sizes matter: an earlier reference
        // version demanded >=10 and >=9, so a well-formed packet was never decoded at all.
        // Recorded only -- the same-number S->C packet is a different structure entirely.
        const head = r.remaining > 0 ? r.u8() : 0;
        const slot = head & 0x0f;
        const a = head >> 4;
        if (opcode === 108) {
          const b = r.remaining >= 2 ? r.u16() : 0;
          const v: number[] = [];
          for (let i = 0; i < 4; i += 1) if (r.remaining > 0) v.push(r.u8());
          const c = r.remaining >= 2 ? r.u16() : 0;
          this.log(`[${session.peer}] C->S 108 slot=${slot} a=${a} b=${b} v=${v.join(',')} c=${c}`);
        } else {
          const v: number[] = [];
          for (let i = 0; i < 5; i += 1) if (r.remaining > 0) v.push(r.u8());
          const b = r.remaining >= 2 ? r.u16() : 0;
          this.log(`[${session.peer}] C->S 134 slot=${slot} a=${a} v=${v.join(',')} b=${b}`);
        }
        return;
      }
      case 129:
      case 130: {
        // Bonus/stage-change acknowledgements: u8 ack, always 1. They confirm the client
        // rebuilt CGameContext after S->C 166. Nothing to apply and no reply exists.
        const ack = r.remaining > 0 ? r.u8() : 0;
        this.log(`[${session.peer}] C->S ${opcode} stage-change ack=${ack} phase=${session.phase}`);
        return;
      }
      case 131: {
        // Trap/trapped-cell sync list: u8 count, count * {u8 slot, u8 y, u8 x}.
        // The server is authoritative on trapping, so this is corroboration, not input.
        const n = r.remaining > 0 ? r.u8() : 0;
        const cells: string[] = [];
        for (let i = 0; i < Math.min(n, Math.floor(r.remaining / 3)); i += 1) {
          cells.push(`${r.u8()},${r.u8()},${r.u8()}`);
        }
        this.log(`[${session.peer}] C->S 131 trap sync (slot,y,x)=[${cells.join(' ')}]`);
        return;
      }
      case 138: {
        // C->S 138 Game_SlotPairBatch: `u8 slot, u8 count, count * {u8 a, u8 b}`.
        //
        // S->C 138 is Game_BombPlaceAck -- a completely different packet that binds a bombId to
        // a bombKey. Echoing this one would tell every client that a bomb was placed, with the
        // pair bytes read as a kind and an id. This is the single most damaging opcode to mirror
        // by accident, so it is parsed and dropped.
        const slot = r.remaining > 0 ? r.u8() : 0;
        const n = r.remaining > 0 ? r.u8() : 0;
        const pairs: string[] = [];
        for (let i = 0; i < Math.min(n, Math.floor(r.remaining / 2)); i += 1) {
          pairs.push(`${r.u8()}/${r.u8()}`);
        }
        this.log(`[${session.peer}] C->S 138 slot pair batch slot=${slot} [${pairs.join(' ')}]`);
        return;
      }
      case 136:
      case 137:
      case 141:
      case 143: {
        // Stage-13 script/entity events. Every same-number S->C opcode means something
        // different (136 load-done, 137 bomb batch, 141 item pickup, 143 macro chat), so
        // echoing these would fabricate game state. Parse, log, drop.
        if (opcode === 137) {
          const objId = r.remaining >= 2 ? r.u16() : 0;
          const nParam = r.remaining >= 4 ? r.u32() : 0;
          this.log(`[${session.peer}] C->S 137 obj destroy objId=${objId} n=${nParam}`);
        } else if (opcode === 141) {
          const a1 = r.remaining > 0 ? r.u8() : 0;
          const a2 = r.remaining > 0 ? r.u8() : 0;
          const a3 = r.remaining > 0 ? r.u8() : 0;
          this.log(`[${session.peer}] C->S 141 obj grid sync (${a1},${a2},${a3})`);
        } else if (opcode === 143) {
          const text = r.remaining > 0 ? r.string() : '';
          const kind = r.remaining > 0 ? r.u8() : 0;
          const emoticon = r.remaining > 0 ? r.u8() : 0;
          this.log(
            `[${session.peer}] C->S 143 macro slot=${session.slot} kind=${kind} emoticon=${emoticon} ${JSON.stringify(text)}`,
          );
        } else {
          const actionType = r.remaining >= 2 ? r.u16() : 0;
          const head = r.remaining > 0 ? r.u8() : 0;
          this.log(`[${session.peer}] C->S 136 map action type=${actionType} first=${head}`);
        }
        return;
      }
      case 329: {
        // UserMarket_ExchangeLucci: u8 type, u32 amount. There is no marketplace inventory, so
        // lucci cannot actually be converted. No S->C 329 exists in the protocol -- the dialog
        // resolves locally -- so sending a reply would be inventing one.
        const mtype = r.remaining > 0 ? r.u8() : 0;
        const amount = r.remaining >= 4 ? r.u32() : 0;
        const row = this.store.get(session.account);
        this.log(
          `[${session.peer}] C->S 329 market exchange type=${mtype} amount=${amount} ` +
            `lucci=${row?.lucci ?? 0} (not hosted)`,
        );
        return;
      }
      case 320:
      case 333: {
        // Replies to the server-initiated challenges S->C 265 / S->C 284. This server never
        // issues them, so a client can only get here by replaying old traffic. Log and drop:
        // no reply is defined, and inventing one would look like a successful challenge answer.
        if (opcode === 320) {
          const a = r.remaining >= 4 ? r.u32() : 0;
          const s2 = r.remaining > 0 ? r.string() : '';
          const b = r.remaining >= 4 ? r.u32() : 0;
          this.log(`[${session.peer}] C->S 320 challenge265 reply a=${a} s=${JSON.stringify(s2)} b=${b}`);
        } else {
          const a = r.remaining >= 4 ? r.u32() : 0;
          this.log(`[${session.peer}] C->S 333 challenge284 reply a=${a}`);
        }
        return;
      }
      case 146: {
        // C->S 146 PTimebombClient (`u8 cmd, ...`, six variants in the spec's layout table).
        //
        // Nothing is applied and **nothing is sent back**, because there is no reply to send:
        // S->C 146 is `Game_MapObjectState` (`u8 slot|flags, u8 row, u8 col`) -- a completely
        // different packet, and the reference does not answer this opcode either.
        //
        // The comment here used to end "...so the reply is C->S 146's own 2-byte form", which
        // described an acknowledgement that no code path emits. That is worse than no comment:
        // the two neighbouring unhosted events (C->S 329 marketplace, C->S 320/333 challenges)
        // each say in as many words that no reply exists and inventing one would fake a success,
        // so a reader comparing the three would reasonably conclude 146 *does* reply and go
        // looking for the missing packet -- or add one.
        //
        // §128 kept the behaviour identical to the reference and corrected the claim.
        const cmd = r.remaining > 0 ? r.u8() : 0;
        this.log(`[${session.peer}] C->S 146 timebomb cmd=${cmd} (event not hosted, no reply)`);
        return;
      }
      case 145:
      case 150: {
        // C->S 145 = map load ack, 150 = post-transition ack. Either proves the map is loaded.
        const ack = r.remaining > 0 ? r.u8() !== 0 : true;
        const room = this.roomOf(session);
        if (room !== null && this.games !== null) this.games.acknowledgeLoad(session, room, ack);
        return;
      }
      case 107: {
        // Bomb placement: u8 slot, u32 bombId, u8 row, u8 col, u8 type, u8 flags [, 3 + u16].
        const reqSlot = r.u8();
        const bombKey = r.u32();
        const row = r.u8();
        const col = r.u8();
        const rawBombType = r.u8();
        const flags = r.u8();
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        if (reqSlot !== session.slot) {
          this.log(`[${session.peer}] op107 slot spoof req=${reqSlot} actual=${session.slot}`);
          return;
        }
        const bombType = rawBombType;
        // A thrown placement carries a 3-byte extension (row2, col2, dir) and then a u16 that is
        // echoed back in S->C 138. The extension is present exactly when 0x20 is set, so a
        // packet that claims a throw without the bytes is truncated, not a throw with defaults.
        let throwTo: { row: number; col: number; dir: number } | undefined;
        let extra10 = 0;
        if ((flags & 0x20) !== 0) {
          if (r.remaining < 5) {
            this.log(`[${session.peer}] op107 throw extension truncated (${r.remaining}B)`);
            return;
          }
          throwTo = { row: r.u8(), col: r.u8(), dir: r.u8() };
          extra10 = r.u16();
        }
        this.games.placeBomb(room, session, {
          bombKey, row, col, power: flags & 0x0f, flags, bombType,
          ...(throwTo !== undefined ? { throwTo } : {}),
          extra10,
        });
        return;
      }
      case 109: {
        // Bomb hit/stuck (sub_443339): u16 bombKey, u8 row, u8 col, u16 delayMs.
        // There is no slot in this payload -- authority is decided by the bomb's owner and by
        // who last touched it, not by a number the sender gets to choose.
        const bombKey = r.u16();
        const row = r.u8();
        const col = r.u8();
        const delayMs = r.u16();
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        this.games.reportBombHit(room, session, { bombKey, row, col, delayMs });
        return;
      }
      case 111: {
        // Ground pickup request: u8 slot, u8 instId (pool index), u8 typeId (ItemAttr index).
        const reqSlot = r.u8();
        const instId = r.u8();
        const typeId = r.u8();
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        if (reqSlot !== session.slot) {
          this.log(`[${session.peer}] op111 slot spoof req=${reqSlot} actual=${session.slot}`);
          return;
        }
        this.games.pickUpItem(room, session, { instId, typeId });
        return;
      }
      case 110: {
        // Push a ground object: u8 objKey, u8 fromRow, u8 fromCol, u8 toRow, u8 toCol, u8 slot.
        const objKey = r.u8();
        const fromRow = r.u8();
        const fromCol = r.u8();
        const toRow = r.u8();
        const toCol = r.u8();
        const reqSlot = r.u8();
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        if (reqSlot !== session.slot) {
          this.log(`[${session.peer}] op110 slot spoof req=${reqSlot} actual=${session.slot}`);
          return;
        }
        this.games.pushBox(room, session, { objKey, fromRow, fromCol, toRow, toCol });
        return;
      }
      case 112: {
        // Kick a bomb: u8 slot, u8 row, u8 col. Row comes before col (sub_4E8C5B).
        const reqSlot = r.u8();
        const row = r.u8();
        const col = r.u8();
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        if (reqSlot !== session.slot) {
          this.log(`[${session.peer}] op112 slot spoof req=${reqSlot} actual=${session.slot}`);
          return;
        }
        this.games.kickBomb(room, session, { row, col });
        return;
      }
      case 123: {
        // Drill a box: u8 row, u8 col, u8 (slot<<4 | dir). Bits 2-3 are reserved and must be
        // clear, which is also how a malformed packet is rejected.
        const row = r.u8();
        const col = r.u8();
        const packed = r.u8();
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        if ((packed >> 4) !== (session.slot & 0x0f) || (packed & 0x0c) !== 0) {
          this.log(`[${session.peer}] op123 slot/dir nibble rejected: packed=${packed} actual=${session.slot}`);
          return;
        }
        this.games.drillBox(room, session, { row, col, direction: packed & 0x03 });
        return;
      }
      case 125: {
        // Box-interaction diagnostic: u8 a2, u8 a3, u8 slot, u8 a4. Recorded only.
        if (r.remaining < 4) return;
        const a2 = r.u8();
        const a3 = r.u8();
        const slot = r.u8();
        const a4 = r.u8();
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        this.games.boxDiag(room, session, { a2, a3, slot, a4 });
        return;
      }
      case 126: {
        // Ghost contact: u8 ghostSlot, one-way (there is no S->C 126).
        const ghostSlot = r.u8();
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        this.games.ghostContact(room, session, ghostSlot);
        return;
      }
      case 120: {
        // Dart throw: `u8 zero, u16 x, u16 y, u8 dirOrVal, u16 dist` -- always eight bytes
        // (spec L2398-2406, sub_4E8CCC via sub_4E8A2B; the spec lists exactly one send site and
        // one variant). This used to accept `u8 flag` with "flag == 1 means bodyless" and, on
        // that path, skipped every shape check below: one byte was enough to place a dart at
        // (0,0) and burn a credit. There is no such variant -- the header byte is a constant 0
        // and the remainder is always present.
        if (r.remaining < 7) return; // truncated body: drop rather than read past the end
        const zero = r.u8();
        const x = r.u16();
        const y = r.u16();
        const dir = r.u8();
        const dist = r.u16();
        // No x/y bound here on purpose. The reference (sub_4E8CCC) validates only the header,
        // the direction and `dist`; it never range-checks the coordinate. The old
        // `x >= 640 || y >= 520` was an invented screen size -- the spec's only 640 is
        // `g_Game+64032` (localSlot) -- and real maps are 640x560, so every throw into the
        // bottom row was silently dropped. Direction and distance are bounded in `dartThrow`.
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        this.games.dartThrow(room, session, { zero, x, y, dir, dist });
        return;
      }
      case 142: {
        // Carried-item scatter: u8 slot, u8 poolIdx, u8 row, u8 col.
        const slot = r.u8();
        const poolIdx = r.u8();
        const row = r.u8();
        const col = r.u8();
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        this.games.carriedItemScatter(room, session, { slot, poolIdx, row, col });
        return;
      }
      case 113: {
        // Player action: u8 (act<<4)|slot, u16 px, u16 py, then an act-specific tail. The slot
        // nibble must be the sender's own, exactly as for 110/112/123; without that check a
        // client could drive another player's avatar.
        const head = r.u8();
        const act = head >> 4;
        const slot = head & 0x0f;
        const px = r.u16();
        const py = r.u16();
        const room = this.roomOf(session);
        if (room === null || this.games === null) return;
        if (slot !== (session.slot & 0x0f)) {
          this.log(`[${session.peer}] op113 slot nibble rejected: got=${slot} actual=${session.slot}`);
          return;
        }
        // Pixel space, bounded by the *fixed* grid (13 rows x 15 cols), not by the map's own
        // dimensions: the reference compares against the constants `GRID_COLS * 40 + 40` and
        // `GRID_ROWS * 40 + 40` (emu_server.py:3567), the same constants `cell_of_px` clamps
        // with (:702-703). One cell of slack past the last cell. Using the map size here would
        // disagree with the reference on any map that is not 15x13, and would also disagree
        // with `Round.cellOfPx`, which is the function that consumes the raw pixel pair.
        const maxPx = GRID_COLS * 40 + 40;
        const maxPy = GRID_ROWS * 40 + 40;
        if (px >= maxPx || py >= maxPy) {
          this.log(`[${session.peer}] op113 position out of range: ${px},${py} (max ${maxPx}x${maxPy})`);
          return;
        }
        this.games.playerAction(room, session, { act, px, py, reader: r });
        return;
      }
      case 16: {
        this.handleChat(session, r);
        return;
      }
      case 20: {
        // Chat_Whisper: str targetNick, str msg. Delivered only to the target, and the reply on
        // failure is S->C 24 so the sender learns the message did not arrive instead of
        // assuming it did.
        const target = r.remaining > 0 ? sanitizeText(r.string(), 32) : '';
        const msg = r.remaining > 0 ? sanitizeText(r.string(), MAX_CHAT_CHARS) : '';
        // Whisper draws from the same bucket: it is a single delivery, so without this it would
        // be a free way to bypass the chat limit entirely.
        if (!this.takeChatToken(session)) {
          this.log(`[${session.peer}] C->S 20 whisper dropped: sender over ${CHAT_BURST} burst`);
          return;
        }
        const dst = target === '' ? null : this.findChannelUser(session, target);
        if (dst !== null && dst !== session && msg !== '') {
          chatLine(dst, `${sanitizeText(session.nick, 32)} -> ${sanitizeText(dst.nick, 32)} : ${msg}`);
        } else {
          // NotInSameChannel: u8 code 0 + the nick that could not be reached.
          session.send(new PacketWriter(24, S2C_MODE).u8(0).string(target));
        }
        return;
      }
      case 21: {
        // Room_Invite: u16 roomNo, u32 roomId, str targetNick [, u8 flag] -> S->C 25.
        //
        // The roomId is authoritative when present; roomNo is a per-channel small index and two
        // channels can both have a room 3, so resolving by number alone can invite someone to
        // the wrong room.
        const roomNo = r.remaining >= 2 ? r.u16() : 0;
        const roomId = r.remaining >= 4 ? r.u32() : 0;
        const targetNick = r.remaining > 0 ? sanitizeText(r.string(), 32) : '';
        let inviteRoom = roomId !== 0 ? this.lobby.get(roomId) : undefined;
        if (inviteRoom === undefined) {
          inviteRoom = this.lobby
            .directory(session.world, session.channel)
            .find((x) => x.roomNo === roomNo);
        }
        const dst = targetNick === '' ? null : this.findChannelUser(session, targetNick);
        this.log(
          `[${session.peer}] C->S 21 invite target=${JSON.stringify(targetNick)} ` +
            `roomId=${roomId} found=${dst !== null}`,
        );
        if (dst === null || dst === session || inviteRoom === undefined) return;
        roomInviteNotify(dst, {
          roomNo: inviteRoom.roomNo,
          roomId: inviteRoom.roomId,
          nick: sanitizeText(session.nick, 32),
          title: inviteRoom.title,
        });
        return;
      }
      case 72: {
        this.handleMegaphone(session, r);
        return;
      }
      default:
        this.log(`[${session.peer}] C->S ${opcode} not handled by the channel dispatcher`);
    }
  }

  // ------------------------------------------------------------------
  // Room operations
  // ------------------------------------------------------------------

  private handleCreateDialog(session: Session, r: PacketReader): void {
    // C->S 75 (sub_4CD379): str title, str password, u8 mode, u8 nLocal,
    //                       nLocal * u8 charOr12, u8 f2002, u32 group
    const title = r.remaining > 0 ? r.string() : `${session.nick} 的房間`;
    const password = r.remaining > 0 ? r.string() : '';
    const mode = r.remaining > 0 ? r.u8() : 0;
    const nLocal = r.remaining > 0 ? r.u8() : 1;
    const chars: number[] = [];
    for (let i = 0; i < Math.min(nLocal, 2) && r.remaining > 0; i++) chars.push(r.u8());
    const f2002 = r.remaining > 0 ? r.u8() : 0;
    const group = r.remaining >= 4 ? r.u32() : 0;
    const cleanTitle = sanitizeText(title, 40).trim() || `${session.nick} 的房間`;
    this.createRoom(session, {
      title: cleanTitle,
      password: password.slice(0, 16),
      mode,
      f2002,
      group,
      charId: chars[0] ?? 0,
    });
  }

  private handleQuickCreate(session: Session, r: PacketReader): void {
    // C->S 81 (sub_4CCCE2): u8 nPlayers * u8 charOr12, u32 createFlags
    const nPlayers = r.remaining > 0 ? r.u8() : 1;
    const chars: number[] = [];
    for (let i = 0; i < Math.min(nPlayers, 2) && r.remaining > 0; i++) chars.push(r.u8());
    const flags = r.remaining >= 4 ? r.u32() : 0;
    this.createRoom(session, { title: '', password: '', mode: flags & 0xff, f2002: 0, group: 0, charId: chars[0] ?? 0 });
  }

  private createRoom(
    session: Session,
    init: { title: string; password: string; mode: number; f2002: number; group: number; charId: number },
  ): Room | null {
    this.leaveRoom(session);
    // The spawned map's seat count becomes the room's cap from the moment it opens, so a room
    // that defaulted to an eight-seat assumption never admits more than the map can hold.
    const meta = this.cfg.mapByName?.(this.cfg.defaultMapName);
    const room = this.lobby.create({
      session,
      title: init.title || `${session.nick} 的房間`,
      password: init.password,
      mode: init.mode,
      f2002: init.f2002,
      group: init.group,
      mapId: this.cfg.defaultMapId,
      mapName: this.cfg.defaultMapName,
      charId: init.charId,
      world: session.world,
      channel: session.channel,
      ...(meta !== undefined ? { mapSpawns: meta.spawns } : {}),
    });
    if (room === null) {
      roomCreateError(session, 3); // CantCreateRoom
      return null;
    }
    session.phase = 'prepare';
    // Audit trail only: the lobby directory is rebuilt in memory at startup and never reads this
    // back, so a failure here must not stop the room from opening.
    try {
      this.cfg.onRoomOpened?.(room);
    } catch (error) {
      this.log(`[room] audit open failed for ${room.roomId}: ${String(error)}`);
    }
    this.log(`[${session.peer}] created room id=${room.roomId} roomNo=${room.roomNo}`);
    roomCreateResult(session, room);
    // S->C 82 (the upsert) is what *adds* the row to every other lobby user's directory. The
    // reference does this and only this at create time (`broadcast_lobby_room_upsert`); a
    // following 85 would update a row nobody has. Sending 85 here instead meant every other
    // client was told an unknown room changed, so the room never appeared in their list until
    // they re-paged the directory.
    this.broadcastRoomUpsert(room);
    // 93/102/104 come after a deferral, not inline: the client has just been told to enter
    // stage 12 and will not have switched until its next recv batch.
    this.requestPrepareSync(session);
    return room;
  }

  private handleJoin(session: Session, opcode: number, r: PacketReader): void {
    // C->S 76 (sub_4C4D93): u16 roomNo, u32 roomId, [u8 1 if channel mode 128], str password, u8 nAcc
    // C->S 67 (sub_4C50C4): u16 roomNo, u32 roomId  (quick join)
    const roomNo = r.u16();
    const roomId = r.remaining >= 4 ? r.u32() : 0;
    let password = '';
    if (opcode === 76) {
      // sub_4C4D93: when the channel's status byte is 128, the client writes u8(1) *before* the
      // password (sub_59DBD9() == 128 gates it). Reading it as part of the password would take
      // the flag byte as the length prefix and shift every following field, so the password
      // compare and the account list would both read garbage.
      if (this.channelModeOf(session.channel) === 128 && r.remaining >= 1) r.u8();
      if (r.remaining >= 2) password = r.string();
      if (r.remaining >= 1) {
        const nAcc = r.u8();
        if (r.remaining >= nAcc) r.raw(nAcc);
      }
    }
    let room = roomId !== 0 ? this.lobby.get(roomId) : undefined;
    if (room !== undefined && (room.world !== session.world || room.channel !== session.channel)) {
      room = undefined;
    }
    if (room === undefined && roomId === 0) {
      room = this.lobby.byRoomNo(roomNo, session.world, session.channel);
    }
    if (room === undefined && opcode === 67) {
      room = this.lobby
        .directory(session.world, session.channel)
        .find((rm) => !rm.started && rm.password === '' && rm.freeSlot() >= 0);
    }
    this.joinRoom(session, room, password);
  }

  private joinRoom(session: Session, room: Room | undefined, password: string): void {
    if (room === undefined || room.started) {
      roomJoinResult(session, 2); // CantJoinRoom
      return;
    }
    const slot = room.freeSlot();
    if (slot < 0) {
      roomJoinResult(session, 2); // full
      return;
    }
    // `freeSlot()` alone only knows the eight room slots. The map seats far fewer -- every map
    // in this build has four spawns -- and the reference refuses a ninth-or-fifth arrival here
    // rather than at start, so a player who cannot possibly be seated never gets as far as the
    // load screen.
    if (room.size >= room.maxPlayers) {
      roomJoinResult(session, 2); // map is full
      return;
    }
    if (room.password !== '' && password !== room.password) {
      roomJoinResult(session, 1); // WrongPassword
      return;
    }
    this.leaveRoom(session);
    room.add(session, slot, 0);
    session.phase = 'prepare';
    this.log(`[${session.peer}] joined room ${room.roomId} slot ${slot}`);
    roomJoinResult(session, 0);
    this.broadcastRoomUpdate(room, ROOM_MASK.full);
    // Everyone in the room gets a full rebuild, not just the newcomer: the reference's flush
    // emits 93, one 102 per occupant and one 104 per occupant to each session, so an existing
    // member sees the new arrival in a list it knows the length of. Sending only the delta to
    // existing members and the whole list to the newcomer made the two disagree about the room.
    for (const m of room.all()) this.requestPrepareSync(m.session);
  }

  private handleMapSelect(session: Session, r: PacketReader): void {
    // C->S 87 (sub_4D1E59): u16 mapId, u32 group. The client locks its map button until
    // S->C 109 arrives, so 109 must ALWAYS be sent.
    const mapId = r.remaining >= 2 ? r.u16() : 0;
    const group = r.remaining >= 4 ? r.u32() : 0;
    const room = this.roomOf(session);
    if (room === null) return;
    if (room.chiefUid === session.uid && !room.started) {
      // Two conditions the reference applies before the map is adopted (emu_server.py:2211,
      // 2215-2217): the id must name a map the server has, and the room must still fit on it. A
      // rejected selection is silent on the C->S side -- the room keeps its map -- but the S->C 109
      // below still goes out, because the client has locked its map button on the old map and only
      // 109 unlocks it. Echoing an unvalidated id would leave the room pointing at a map id that
      // does not exist, so the unvalidated case must not touch `room` at all.
      const resolveName = this.cfg.mapNameById;
      const name = resolveName?.(mapId);
      const known = resolveName === undefined || name !== undefined;
      const meta = name === undefined ? undefined : this.cfg.mapByName?.(name);
      // No metadata (assets absent) means the cap is unknown, not that the map is unusable.
      const fits = meta === undefined || room.size <= meta.spawns;
      if (known && fits) {
        room.mapId = mapId;
        room.group = group;
        if (name !== undefined) room.mapName = name;
        // The clamp runs *before* the S->C 109 below unlocks the map button, so the member flags
        // carrying the new colour are already on the wire when the client redraws.
        this.clampTeamsToMap(room);
        this.refreshPlayerCap(room);
        this.broadcastRoomUpdate(room, ROOM_MASK.map);
      } else {
        this.log(`[${session.peer}] op87 rejected map=${mapId}: ${known ? 'over cap' : 'unknown id'}`);
      }
    } else {
      // Not the chief, or the round already started: the room is unchanged, but 109 still replies.
    }
    for (const m of room.all()) {
      m.session.send(new PacketWriter(109, S2C_MODE).u16(room.mapId).u32(room.group));
    }
  }

  /**
   * Clamp every member's colour into the room's current map.
   *
   * Both ways a room's map can change -- C->S 87 and C->S 93 -- end here, so the rule cannot drift
   * between them. That is exactly what happened before: the clamp was added to 87 and the start
   * path kept handing the client a colour index the map had no team for.
   *
   * Keep a colour that still fits; reassign round-robin otherwise. Clamping everything to 0 would
   * put the whole room on one team and make the match unplayable. Affected members get S->C 104,
   * and 87 relies on it arriving before its S->C 109 (emu_server.py:2228-2236).
   *
   * The round-robin counter runs over `room.all()` (slot order). The reference iterates
   * `room.members.values()`, which is *insertion* order, and a slot that is vacated and retaken is
   * re-appended at the end -- so for a room where slot 0 rejoined after slots 1 and 2, its counter
   * visits 1, 2, 0 while this visits 0, 1, 2. Concretely, moving from an 8-colour FFA room to a
   * 2-team map with slots {0,1,2} and slot 2 out of range puts slot 2 on team 1 there and team 0
   * here. Neither is specified: the spec only requires that colours end up in range, and both do.
   * Slot order is kept because it is deterministic and matches how the initial colour was assigned
   * (`slot % teams`), so a clamp never moves a player off the team their slot implies.
   */
  /**
   * Refresh the room's player cap from the map it is now on.
   *
   * `max_players` is the map's spawn count (`sub_4E7D30`), not the room's slot count, and it
   * changes the moment the chief picks a different map. The reference recomputes it on demand
   * (`min(max_slots, map_data.max_players)`); TS caches it on the room because join does not
   * carry a map object, so every map-change path has to refresh the cache or the room keeps
   * admitting players the new map cannot seat.
   *
   * Lowering the cap below the current headcount does not evict anyone: the reference's join
   * check only refuses *new* arrivals, and start's code 4 rejects the start if the room is
   * genuinely over-full -- the chief then has to decide, rather than the server silently
   * dropping someone who is already sitting there.
   */
  private refreshPlayerCap(room: Room): void {
    const meta = this.cfg.mapByName?.(room.mapName);
    if (meta === undefined || meta.spawns <= 0) return;
    room.maxPlayers = Math.min(MAX_SLOTS, meta.spawns);
  }

  private clampTeamsToMap(room: Room): void {
    const meta = this.cfg.mapByName?.(room.mapName);
    if (meta === undefined || !meta.isTeam) return;
    const teams = Math.max(1, meta.teamCount);
    let idx = 0;
    for (const m of room.all()) {
      const next = m.team < teams ? m.team : idx % teams;
      if (m.team !== next) {
        m.team = next;
        for (const peer of room.all()) memberFlags(peer.session, m, room);
      }
      idx += 1;
    }
  }

  /**
   * Apply the map the chief named in C->S 93, before the start checks run.
   *
   * The wire carries indices, not a name: `mapGroupIdx` selects a group from `Attr/MapGroup` and
   * `mapSubIdx` selects a map inside it. A bad index is not fatal -- the room keeps its existing
   * map and the reason is logged, because silently substituting a different map is worse than
   * starting on the one the room already showed.
   *
   * Note that a map outside every group is legitimate (`Camp01` is loadable and in no group), so
   * "not found in MapGroup" must fall back to the room's own map rather than being an error.
   */
  private adoptStartMap(
    session: Session,
    room: Room,
    groupIdx: number,
    subIdx: number,
    curGroup: number,
  ): void {
    if (room.started) return;
    const groups = this.mapGroups;
    if (groups.length === 0) return; // no archive: nothing to resolve against
    if (groupIdx >= groups.length) {
      this.log(
        `[${session.peer}] C->S 93 mapGroupIdx ${groupIdx} out of range (have ${groups.length}); ` +
          `keeping ${room.mapName}`,
      );
      return;
    }
    const group = groups[groupIdx]!;
    if (subIdx >= group.mapNames.length) {
      this.log(
        `[${session.peer}] C->S 93 mapSubIdx ${subIdx} out of range for ${group.name} ` +
          `(${group.mapNames.length} maps); keeping ${room.mapName}`,
      );
      return;
    }
    const name = group.mapNames[subIdx]!;
    // A group entry is not proof the map exists. `ReBirthMapGroup` is exactly that case: both of
    // its entries are `Tomb?` / `Cemetery?`, which have no `Map/` archive member, and adopting
    // either leaves the room naming a map that cannot be loaded -- the start then dies at
    // CantDecideMap with the client showing a map it never received. The reference guards this
    // with `map_repo.get_by_name(name)` (emu_server.py:1373-1380) and keeps the old map when it
    // comes back empty, which is what this does.
    if (this.cfg.mapByName !== undefined && this.cfg.mapByName(name) === undefined) {
      this.log(
        `[${session.peer}] C->S 93 mapSubIdx ${subIdx} of ${group.name} is ${name}, which has no ` +
          `map data; keeping ${room.mapName}`,
      );
      return;
    }
    if (name === room.mapName) return;
    this.log(
      `[room ${room.roomId}] C->S 93 chief chose ${name} (group ${group.name} #${subIdx}) -> ` +
        `was ${room.mapName} (curGroup=${curGroup})`,
    );
    room.mapName = name;
    // Keep the id in step. `loadMap` resolves by name first, so a stale id never breaks the
    // simulation -- but S->C 113 writes both fields, and a client that trusts the id would load
    // the wrong map from its cache.
    const resolvedId = this.cfg.mapIdByName?.(name);
    if (resolvedId !== undefined) room.mapId = resolvedId;
    // Same clamp as C->S 87. This is the path the real start button takes, so leaving it out
    // would cover only the branch nobody uses.
    this.clampTeamsToMap(room);
    this.refreshPlayerCap(room);
  }

  /** Parsed `Attr/MapGroup`, or empty when the archive is not loaded. */
  private get mapGroups(): readonly MapGroup[] {
    return this.cfg.mapGroups ?? [];
  }

  /**
   * Repack the room's authoritative ready bits, then start it if it is now ready.
   *
   * Both ready paths (C->S 86 and C->S 90) end here so they cannot drift apart, and so the
   * start condition is evaluated in exactly one place.
   */
  private broadcastReady(room: Room): void {
    // Every member needs the *whole* room's ready state, not just its own: the prepare screen
    // shows a ready tick per slot, so a client that only learns about itself leaves every other
    // player looking un-ready. Cross the recipients with the members.
    for (const recipient of room.all()) {
      for (const member of room.all()) readyResult(recipient.session, member.slot, member.ready);
    }
    for (const recipient of room.all()) {
      for (const member of room.all()) memberFlags(recipient.session, member, room);
    }
    this.broadcastRoomUpdate(room, ROOM_MASK.full);
    // `--auto-start` only. The reference gates this on the flag (emu_server.py:4310: `if not
    // self.auto_start or room.started: return`) and additionally requires `allow_solo` for a
    // one-player room (:4312). Without the gate the room self-starts for every operator, which
    // is the opposite of the reference default and makes C->S 93's manual start unreachable.
    if (this.cfg.autoStart !== true) return;
    if (this.games === null || !room.allReady()) return;
    const chief = room.all().find((m) => m.uid === room.chiefUid);
    // The chief is the only one allowed to start, and `tryStart` enforces that itself. A room
    // without a reachable chief simply does not start here rather than being force-started.
    if (chief === undefined) return;
    this.games.tryStart(chief.session, room);
  }

  /**
   * Turn a requested character id into one concrete row, or null when it cannot be.
   *
   * 12 is the client's "random character" sentinel (sub_5C6BA5). Resolving it here rather than
   * letting each client pick is the whole point: sub_4F5263 indexes the character table with
   * whatever id it is given, so every client must receive the same concrete row. Without the
   * asset archive there is no table to pick from, so the range falls back to the 11 known rows
   * and a random request is refused rather than resolved to a value that may not exist.
   */
  private resolveCharId(requested: number): number | null {
    const bombers = this.cfg.bombers;
    const count = bombers?.size ?? 11;
    if (requested === 12) {
      if (bombers === undefined) {
        this.log('C->S 89 random charId refused: no bomber catalog loaded');
        return null;
      }
      return Math.floor(Math.random() * count);
    }
    if (requested < 0 || requested >= count) return null;
    return bombers === undefined || bombers.isValidCharId(requested) ? requested : null;
  }

  private handleSlotUpdate(session: Session, r: PacketReader): void {
    // C->S 95 `Prepare_SlotGridAction` (CPrepareStageGuild::sub_4D2716): `u8 slot, u8 a3,
    // u8 a4, u16 a5` -- six bytes of grid input whose meaning is the client's own. The reference
    // records nothing from it and only echoes authoritative slot state (emu_server.py:1916-1930).
    //
    // This handler used to read `u8 slot, u8 charId, u8 team` and write both straight into the
    // member. Three bytes of a six-byte packet is a different layout, so the "charId" was the
    // grid's a3 and the "team" was a4 -- a colour byte from 0..255 masked to 0..31 that then
    // reached spawn effectiveTeam and the S->C 104 colour without ever passing C->S 88's team-count
    // limit. C->S 88 and C->S 89 are the only packets that may change a member's colour and
    // character; 95 is not one of them.
    const slot = r.remaining > 0 ? r.u8() : 0;
    if (r.remaining > 0) r.u8(); // a3
    if (r.remaining > 0) r.u8(); // a4
    if (r.remaining >= 2) r.u16(); // a5
    const room = this.roomOf(session);
    if (room === null) return;
    // Prepare stage only: after start, S->C 104 means something else entirely and the client
    // drops it, so echoing mid-round would be worse than staying silent (the reference's own
    // note at :1923-1924). The slot must also name an occupied slot -- an echo for an empty one
    // would paint a member that is not there.
    if (room.started) return;
    // No separate slot-range check: `memberAt` returns undefined for anything outside 0..7, so a
    // `slot >= 8` guard here is unreachable and would only look like it was doing work.
    const member = room.memberAt(slot);
    if (member === undefined) return;
    for (const peer of room.all()) memberFlags(peer.session, member, room);
  }

  // ------------------------------------------------------------------
  // Chat
  // ------------------------------------------------------------------

  private handleChat(session: Session, r: PacketReader): void {
    const raw = safeCp950(r.stringBytes());
    const text = sanitizeText(raw, MAX_CHAT_CHARS);
    // An empty body is not broadcast (emu_server.py:2074-2075). Without this a client can send a
    // bare `str` and make every peer render an empty line, which is at best noise and at worst a
    // way to push real messages out of the visible pane.
    if (text === '') return;
    // Checked before the fan-out, not after: the cost being guarded is the fan-out itself.
    if (!this.takeChatToken(session)) {
      this.log(`[${session.peer}] C->S 16 chat dropped: sender over ${CHAT_BURST} burst`);
      return;
    }
    // The line is `"<nick> : <msg>"`, not the bare body (emu_server.py:2081-2083). Sending the
    // body alone made every public message anonymous: the client renders S->C 21 verbatim, so
    // there is no sender field for it to fill in from anywhere else.
    const line = `${sanitizeText(session.nick, 32)} : ${text}`;
    const audience = this.chatAudience(session);
    for (const peer of audience) chatLine(peer, line);
    this.log(`[${session.peer}] C->S 16 chat (${text.length} chars -> ${audience.length})`);
  }

  /**
   * C->S 72 Chat_MegaphoneColor (sub_4A3E36): u8 speakerKind, u8 itemType, str msg.
   *
   * Rendered as a *gold* S->C 21 line. The reference has no inventory model for the megaphone
   * item, so the speakerKind/itemType pair is read and discarded -- the send is allowed for
   * anyone. What is *not* free is the fan-out: emu_server.py:1818 guards it with
   * `if msg72 and chat_rate_allow(sess)`, the same bucket as op16/op20.
   *
   * `coloured` used to be a parameter with a `false` branch for C->S 20. The only call site passed
   * `opcode === 72`, which is always true inside `case 72`, so the branch was unreachable and the
   * whisper path never came through here anyway (it has its own handler with its own token check).
   */
  private handleMegaphone(session: Session, r: PacketReader): void {
    if (r.remaining > 0) r.u8();
    if (r.remaining > 0) r.u8();
    const clean = sanitizeText(r.remaining > 0 ? r.string() : '', MAX_CHAT_CHARS);
    // An empty body costs nothing and is never broadcast (emu_server.py:1819 `if msg72 and ...`).
    if (clean === '') return;
    if (!this.takeChatToken(session)) {
      this.log(`[${session.peer}] C->S 72 megaphone dropped: sender over ${CHAT_BURST} burst`);
      return;
    }
    for (const peer of this.chatAudience(session)) chatLine(peer, clean, undefined, true);
  }

  // ------------------------------------------------------------------
  // Helpers
  // ------------------------------------------------------------------

  private roomOf(session: Session): Room | null {
    if (session.roomId === null) return null;
    return this.lobby.get(session.roomId) ?? null;
  }

  private leaveRoom(session: Session): void {
    this.cancelPrepareSync(session);
    // Cleared FIRST and unconditionally, matching `emu_server.py:4730` at the top of
    // `leave_room`. The reference's comment says why it must be first: leaving can synchronously
    // end a round and broadcast lobby state, and this session is no longer inside the lobby stage
    // until it sends C->S 40/64/80 again.
    //
    // This used to be missing entirely. It is NOT what makes the player reappear in the lobby --
    // that is `roomId`, which `lobby.leave` clears -- but `lobbyReady` is the flag the reference
    // clears here and the next C->S 64/80 restores. `welcomeSent` is deliberately untouched
    // (`:2066` changes only `lobby_ready`), so backing out of a room does not re-greet the player.
    session.lobbyReady = false;
    // Capture these before `lobby.leave` repacks slots: the match layer needs the room the
    // player was *in* and the slot they *held*, both of which are gone afterwards.
    const leavingRoom = this.roomOf(session);
    const leavingSlot = session.slot;
    const { room, slot, destroyed, heirUid } = this.lobby.leave(session);
    if (leavingRoom !== null) this.pruneRelayMember(leavingRoom.roomId, session.uid);
    // The match layer must hear about an explicit leave exactly as it hears about a dropped
    // connection (see `onClose`). Without this, C->S 78 skipped the ghost dissolve, the
    // survivors never saw S->C 157, and a mid-round departure could leave the round running
    // with a player who had already left the room -- the disconnect path did the work and the
    // deliberate path did not.
    const wasStarted = leavingRoom !== null && leavingRoom.started;
    if (leavingRoom !== null && this.games !== null) {
      this.games.leave(leavingRoom, session, leavingSlot);
    }
    if (room === null) return;
    if (destroyed) {
      this.broadcastRoomRemove(room.roomNo, room.roomId);
      return;
    }
    if (wasStarted) {
      // A mid-game departure was already announced with S->C 157 by `games.leave`. The
      // prepare-stage packets must NOT follow: S->C 103/104 carry different meanings in
      // stage 13 (spec L790 is explicit), so sending them here tells every client that
      // somebody left the *preparation room* while the match is still on screen. The room
      // flag is the only thing the survivors' stage-12 rebuild reads, so it is all that
      // changes.
      this.broadcastRoomUpdate(room, ROOM_MASK.full);
      session.phase = 'lobby';
      return;
    }
    for (const m of room.all()) slotClear(m.session, slot, session.uid);
    if (heirUid !== null) {
      for (const m of room.all()) {
        prepareMember(m.session, m, room);
        memberFlags(m.session, m, room);
      }
    }
    this.broadcastRoomUpdate(room, ROOM_MASK.full);
    session.phase = 'lobby';
  }

  /** Rooms with a live match, for the UDP relay. */
  relayRooms(): Room[] {
    return this.lobby.all();
  }

  /**
   * Apply a position the relay decoded from a UDP action frame.
   *
   * The reference keeps one `player_pos` map fed from both transports; TCP 113 and UDP 0/1/2
   * both write it, and the proximity rules never learn which one moved the player. Routing the
   * UDP copy here keeps that property: `Round.setPosition` stays the single writer.
   *
   * Unlike the TCP path there is **no coordinate bound here, and that is the reference's own
   * behaviour, not an omission.** `_track_position`'s UDP branch (`emu_server.py:1022-1031`)
   * writes `px`/`py` straight into `room.player_pos` with no check, while the TCP 113 handler
   * rejects `px >= GRID_COLS*40+40 or py >= GRID_ROWS*40+40` first (`emu_server.py:3563`, mirrored
   * in `channel.ts`'s op113 case). The asymmetry is
   * real and it is observable: `cell_of_px` clamps, so UDP `py=1000` on a 13-row map still
   * *occupies* cell row 12 -- and `occupied_by_player` is what rejects an op107 throw, an op110
   * push and a spawn placement. Bounding this path (the obvious "safety" fix, and what this
   * method used to do) makes a malformed datagram the difference between "a player is standing
   * on the far corner" and "nobody is", which is a gameplay decision this layer has no business
   * making. The clamp in `cellOfPx` is what keeps the grid index in range.
   */
  applyRelayPosition(room: Room, slot: number, px: number, py: number): void {
    // roomNo is only a channel-local directory index, never the global lobby key.
    // Check object identity too, so a delayed callback cannot update a replacement room.
    if (this.lobby.get(room.roomId) !== room) return;
    const round = this.games?.roundOf(room) ?? null;
    if (round === null) return;
    const cell = round.cellOfPx(px, py);
    round.setPosition(slot, cell.row, cell.col);
  }

  /** Drop a departed player's relay endpoint. Wired to the relay by the composition root. */
  pruneRelayMember(roomId: number, uid: number): void {
    const room = this.lobby.get(roomId);
    if (room === undefined) return;
    for (const member of room.all()) if (member.uid === uid) this.relayPruner?.(member);
  }

  /** Set by BnbServer once the relay exists. */
  relayPruner?: (member: RoomMember) => void;

  /**
   * Resolve a nick or account name to a session in the same world/channel.
   *
   * Returns null rather than falling back to the caller: a "look up that player" request that
   * silently answers with the requester's own profile is worse than an empty result, because
   * the window looks like it worked.
   */
  private findChannelUser(session: Session, key: string): Session | null {
    if (key === '') return session;
    const want = key.toLowerCase();
    for (const s of this.sessions) {
      if (s.closed || s.phase === 'channel_auth') continue;
      if (s.world !== session.world || s.channel !== session.channel) continue;
      if (s.nick.toLowerCase() === want || s.account.toLowerCase() === want) return s;
    }
    return null;
  }

  /**
   * Who hears a chat line: the reference's `_chat_audience` (`emu_server.py:4839-4845`).
   *
   * Two branches, and both were wrong here:
   *
   * - **In a room**, the audience is `room.members.values()` -- and the reference does *not*
   *   filter the sender out. Sending the line back to the sender is deliberate: the client
   *   echoes nothing locally, so without the round trip the sender's own chat pane stays empty.
   *   This used to filter `s !== session` (a sensible-looking guard that made the speaker's own
   *   line invisible in the lobby and in every room) and, worse, the megaphone and ban-vote
   *   paths never consulted the room at all -- they always used this channel-wide list, so a
   *   megaphone sent from inside a room went to the whole channel *except* the room's other
   *   members, who should have been the only recipients.
   * - **In the lobby**, the list is filtered on `s.room_id is None and s.lobby_ready` -- a
   *   player who has authenticated to the channel but has not entered the lobby stage (C->S 64)
   *   must not receive lobby chat. `lobbyReady` is the port's name for that flag
   *   (`session.ts:198`, `emu_server.py:238`).
   *
   * Callers must not re-filter. Every chat fan-out in the reference -- 16, 20's success line is
   * separate, 72, 91/92, 97 -- goes through this one function.
   */
  private chatAudience(session: Session): Session[] {
    const room = this.roomOf(session);
    if (room !== null) return room.all().map((m) => m.session);
    return [...this.sessions].filter(
      (s) =>
        s.roomId === null &&
        s.lobbyReady &&
        !s.closed &&
        s.phase !== 'channel_auth' &&
        s.world === session.world &&
        s.channel === session.channel,
    );
  }

  private channelUsers(session: Session): LobbyUser[] {
    return [...this.sessions]
      .filter(
        (s) =>
          !s.closed &&
          s.phase !== 'channel_auth' &&
          s.roomId === null &&
          s.lobbyReady &&
          s.world === session.world &&
          s.channel === session.channel,
      )
      .map((s) => ({
        uid: s.uid,
        nick: s.nick,
        grade: s.profile.grade,
        exp: s.profile.exp,
        lucci: s.profile.lucci,
        wins: s.profile.wins,
      }));
  }

  private broadcastLobbyUsers(exclude?: Session): void {
    for (const s of this.sessions) {
      if (s === exclude || s.closed || !s.lobbyReady || s.roomId !== null) continue;
      lobbyUserList(s, this.channelUsers(s));
    }
  }

  /** Public entry for the match layer: a finished round changes the room's stage. */
  announceRoomChanged(room: Room, mask: number): void {
    this.broadcastRoomUpdate(room, mask);
  }

  private broadcastRoomUpdate(room: Room, mask: number): void {
    for (const s of this.sessions) {
      if (s.closed || !s.lobbyReady) continue;
      if (s.world !== room.world || s.channel !== room.channel) continue;
      // `_lobby_viewers` requires `room_id is None`: S->C 85 updates a row of the *lobby
      // directory*, and a client seated in any room is not displaying that directory. The old
      // check skipped only this room's own members, so a player in room B received "room A
      // changed" for a row it cannot see -- traffic into a stage whose 85 handler does
      // something else entirely, growing with the number of rooms.
      if (s.roomId !== null) continue;
      roomUpdate(s, room, mask);
    }
  }

  /**
   * S->C 82 to every lobby viewer: insert or replace one row of the directory.
   *
   * Same audience as `broadcastRoomUpdate` / `broadcastRoomRemove` (`_lobby_viewers`: seated
   * players are not showing the directory, so they are not recipients).
   */
  private broadcastRoomUpsert(room: Room): void {
    for (const s of this.sessions) {
      if (s.closed || !s.lobbyReady) continue;
      if (s.world !== room.world || s.channel !== room.channel) continue;
      if (s.roomId !== null) continue;
      roomUpsert(s, room);
    }
  }

  private broadcastRoomRemove(roomNo: number, roomId: number): void {
    // Both destroy paths funnel through here, so this is the one place that has to mark the
    // audit row closed. It runs before the viewer loop so a throw in the loop cannot leave the
    // row saying the room is still open.
    try {
      this.cfg.onRoomClosed?.(roomId);
    } catch (error) {
      this.log(`[room] audit close failed for ${roomId}: ${String(error)}`);
    }
    for (const s of this.sessions) {
      if (s.closed || !s.lobbyReady) continue;
      // Lobby viewers only, exactly like `broadcastRoomUpdate`: a player already seated in a room
      // is not displaying the directory, and the reference's `_lobby_viewers` requires
      // `room_id is None`. Sending it anyway means the client gets a "clear roomNo N" for a slot
      // it is not showing.
      if (s.roomId !== null) continue;
      roomRemove(s, roomNo, roomId);
    }
  }

  /**
   * S->C 12 (sub_5D4139 -> sub_5D4025): `u16 count` + `count * u16 mode`.
   *
   * Not cosmetic: the low byte feeds sub_59DBD9, and 43..71 is what enables sub_59DC29 -- the
   * standard eight-slot prepare UI and the S->C 113 slot loop. Without it the client builds no
   * prepare stage, so a room looks entered but its slots never appear.
   */
  /**
   * The `u16` mode word S->C 12 published for this session's channel.
   *
   * Only the low byte is ever compared (sub_59DBD9 reads `u8`), and this build has no
   * `channel2_*.ssd` to read real statuses from, so every channel is CHANNEL_MODE_NORMAL --
   * the same synthetic default the reference uses. The accessor exists so the join path and
   * the status push cannot drift apart: if a real status source ever appears, both move.
   */
  private channelModeOf(channelIndex: number): number {
    const mode = this.cfg.channelStatuses?.[channelIndex];
    return (mode ?? CHANNEL_MODE_NORMAL) & 0xff;
  }

  private sendChannelStatuses(session: Session): void {
    const w = new PacketWriter(12, S2C_MODE).u16(this.cfg.channels.length);
    for (let i = 0; i < this.cfg.channels.length; i += 1) w.u16(this.channelModeOf(i));
    session.send(w);
  }

  /**
   * Close any earlier channel session for the same account.
   *
   * A client that disconnects uncleanly never sends a leave, so the old socket can still be in
   * `sessions` when the player reconnects. Keeping both would show the player twice in the lobby
   * list, let one account occupy two room slots, and leave the stale socket receiving
   * broadcasts it will never answer. The reference replaces the old session the same way, and
   * leaves its room first so the slot is freed rather than orphaned.
   *
   * Matching on uid alone is not enough: the uid comes from the account store, so two different
   * accounts cannot share one, but the *same* account reconnecting always gets the same uid.
   */
  private dropStaleSessions(session: Session): void {
    for (const old of [...this.sessions]) {
      if (old === session || old.closed) continue;
      if (old.uid !== session.uid) continue;
      this.log(`[${old.peer}] closing: superseded by ${session.peer} (uid ${session.uid})`);
      // Free the room slot before dropping the socket, otherwise the room keeps a member that
      // can never be removed by that client.
      this.leaveRoom(old);
      old.close();
    }
  }

  /**
   * Defer a full prepare-room rebuild for one session.
   *
   * Coalesced per session: a 12-player room toggling ready would otherwise queue one timer per
   * toggle, each pinning the session. Re-arming keeps the last `clearEmpty` value so a post-153
   * wipe can never be downgraded to a plain sync by a later, smaller change.
   */
  private requestPrepareSync(session: Session, clearEmpty = false): void {
    const existing = this.prepareSync.get(session);
    if (existing !== undefined) existing.cancel();
    const schedule = this.cfg.schedule;
    const cancel =
      schedule === undefined
        ? () => {}
        : schedule(() => this.flushPrepareSync(session), PREPARE_SYNC_DELAY_MS);
    this.prepareSync.set(session, {
      cancel,
      clearEmpty: clearEmpty || existing?.clearEmpty === true,
    });
  }

  /**
   * Discard tickets past their TTL. Returns how many were dropped.
   *
   * A ticket is only removed when it is redeemed. A client that logs in and never follows the
   * redirect therefore leaves its ticket behind forever, so without this the map grows by one
   * entry per abandoned login. The reference sweeps the same way.
   */
  sweepExpiredTickets(now = Date.now()): number {
    let dropped = 0;
    for (const [key, ticket] of this.cfg.tickets) {
      if (now - ticket.issuedAt > TICKET_TTL_SEC * 1000) {
        this.cfg.tickets.delete(key);
        dropped += 1;
      }
    }
    return dropped;
  }

  /**
   * The ten highest-experience sessions, for S->C 20.
   *
   * Only connected sessions have a profile in this build, so the board reflects who is online --
   * the reference keeps profiles for the server lifetime, which is a persistence question rather
   * than a protocol one. Ties break on uid so the order is stable between two calls; without that
   * the board would reshuffle on every request for players with equal experience.
   */
  private topProfiles(limit: number): Array<{ uid: number; exp: number }> {
    const out: Array<{ uid: number; exp: number }> = [];
    for (const s of this.sessions) {
      if (s.closed) continue;
      out.push({ uid: s.uid, exp: s.profile.exp });
    }
    out.sort((a, b) => b.exp - a.exp || a.uid - b.uid);
    return out.slice(0, limit);
  }

  /**
   * Rebuild a member's prepare screen. Called by the match layer when a round ends, because the
   * client only leaves CGameStage 13 when it is told to -- see `GameChannels.finishRound`.
   */
  requestPrepareSyncFor(session: Session, clearEmpty = false): void {
    this.requestPrepareSync(session, clearEmpty);
  }

  /** Drop a pending flush; called on leave and on disconnect. */
  private cancelPrepareSync(session: Session): void {
    const pending = this.prepareSync.get(session);
    if (pending !== undefined) pending.cancel();
    this.prepareSync.delete(session);
  }

  /**
   * Emit the full 8-slot prepare state: room info, then one 102 per occupant, then one 104 per
   * occupant.
   *
   * Order matters. The reference's S->C 153 destroys all eight CUser objects and only restores
   * slots 0..2, so a client that receives 102 before 93 has nowhere to put the members.
   */
  private flushPrepareSync(session: Session): void {
    const pending = this.prepareSync.get(session);
    this.prepareSync.delete(session);
    if (session.closed || session.roomId === null) return;
    const room = this.roomOf(session);
    if (room === null || room.started) return;
    session.phase = 'prepare';
    roomInfo(session, room);
    for (const m of room.all()) prepareMember(session, m, room);
    for (const m of room.all()) memberFlags(session, m, room);
    if (pending?.clearEmpty === true) this.clearEmptySlots(session, room);
  }

  /** Post-153 only: slots 3..7 were wiped without a CUser rebuild, so clear them explicitly. */
  private clearEmptySlots(session: Session, room: Room): void {
    for (let slot = 0; slot < room.maxSlots; slot += 1) {
      if (room.memberAt(slot) !== undefined) continue;
      session.send(
        new PacketWriter(103, S2C_MODE)
          .u8(0xff)
          .u32(0)
          .u8(0)
          .u16(0)
          .u8(0x80 | (slot & 0x0f)),
      );
    }
    const chief = room.all().find((m) => m.uid === room.chiefUid);
    if (chief !== undefined) memberFlags(session, chief, room);
    session.send(new PacketWriter(109, S2C_MODE).u16(room.mapId).u32(room.group));
  }

  /**
   * Token bucket for chat fan-out. Returns false when the sender is flooding.
   *
   * Replenishment is capped at `CHAT_BURST` so an idle client cannot bank credit and then burst
   * through a whole window.
   */
  private takeChatToken(session: Session, now = Date.now()): boolean {
    if (session.chatTokensAt === 0) {
      session.chatTokensAt = now;
    } else {
      const refillMs = CHAT_REFILL_SEC * 1000;
      session.chatTokens = Math.min(
        CHAT_BURST,
        session.chatTokens + (now - session.chatTokensAt) / refillMs,
      );
      session.chatTokensAt = now;
    }
    if (session.chatTokens < 1) return false;
    session.chatTokens -= 1;
    return true;
  }

  private markLobbyReady(session: Session): void {
    // The reference refuses to mark a session lobby-ready unless it is authenticated, still
    // connected, and *not already in a room* (emu_server.py:3963-3965). The room test is not
    // cosmetic: a member who walks back out of a prepare room is in stage 11 again but still
    // holds a slot, and marking them ready there would put them in the lobby user list twice.
    if (session.closed || session.roomId !== null) return;
    session.lobbyReady = true;
    session.phase = session.phase === 'channel_auth' ? 'lobby' : session.phase;
    // The greeting is gated by `welcomeSent`, NOT by `lobbyReady`. The reference keeps them
    // apart (`:3964-3971`): `lobby_ready` goes false again whenever a prepare room is left
    // (`:2066`), so a guard on it would greet the player every time they back out of a room.
    // `welcome_sent` stays true for the whole channel stay, which is what "once per channel
    // entry" means. One flag doing both jobs could only ever be right for one of the two.
    if (session.welcomeSent) return;
    session.welcomeSent = true;
    // This is the only feedback the client gets that its channel select took effect --
    // everything else in stage 11 is a silent list refresh -- so a session that never receives it
    // sits on an empty-looking lobby.
    chatLine(session, '//System', `歡迎來到 ${this.channelTitle(session.world, session.channel)}，${session.nick}！`, true);
  }

  /**
   * Channel display name for the welcome line.
   *
   * `channel` is the index *within its world* -- the same identity S->C 10 uses -- so the lookup
   * walks the roster counting matches rather than indexing it flat. Falling back to a stable
   * label keeps the line well-formed for a world/channel pair the roster does not describe.
   */
  private channelTitle(world: number, channel: number): string {
    let seen = 0;
    for (const entry of this.cfg.channels) {
      if (entry.world !== world) continue;
      if (seen === channel) return entry.name;
      seen += 1;
    }
    return `World ${world} Ch ${channel}`;
  }

  /** The payload for one of C->S 276/278/281, or a well-formed empty table. */
  private lobbyResourceFor(opcode: number): Uint8Array {
    const r = this.cfg.lobbyResources;
    const empty = new Uint8Array([0, 0]);
    if (r === undefined) return empty;
    if (opcode === 276) return r.fxstock.payload;
    if (opcode === 278) return r.stringtable.payload;
    return r.packagemap.payload;
  }

  private sendLobbyEnterInfo(session: Session): void {
    // `session.channel` is an index *within* `session.world` (C->S 5's `channelIndexInWorld`),
    // so this must go through the per-world walk. Indexing the flat roster told a player who
    // had just entered 自由頻道 2 that they were in 新手頻道 2 -- a channel on the other world.
    lobbyEnterInfo(session, {
      world: session.world,
      channelTitle: this.channelTitle(session.world, session.channel),
      fxVersion: this.cfg.lobbyResources?.fxstock.version ?? 0,
      stringTableVersion: this.cfg.lobbyResources?.stringtable.version ?? 0,
      packageMapVersion: this.cfg.lobbyResources?.packagemap.version ?? 0,
      users: this.channelUsers(session),
    });
  }
}

/** Decode CP950 bytes without the packet module's map machinery, for logging only. */
function safeCp950(bytes: Uint8Array): string {
  try {
    return new TextDecoder('big5').decode(bytes);
  } catch {
    return '';
  }
}

export { PacketCodecError };
