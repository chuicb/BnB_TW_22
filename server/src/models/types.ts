import { PacketWriter } from "../crypto/packet-io.ts";
import { SmartStreamWriter } from "../crypto/smart-stream.ts";

export const enum StageId {
  Login = 1,
  SelectServer = 10,
  Lobby = 11,
  Prepare = 12,
  Game = 13,
  ChannelEntry = 14,
  Shop = 16,
  Exchange = 17,
  Chat = 18,
  Practice = 19,
  UserMarket = 20,
  Chatting = 21,
}

export interface UserItem {
  itemUid: number;
  category: number;
  itemCode: string;
  count: number;
  expireUnix: number;
  attrFlag: number;
  memo: string;
  durability: number;
  equippedSlot: number; // 0 = unequipped, 1..12 = equipped slot + 1
}

export interface AccountModel {
  uid: number;
  loginId: string;
  nickname: string;
  passwordHash: string;
  sex: number; // 0 = male, 1 = female
  level: number;
  grade: number;
  exp: number;
  lucci: number;
  cash: number;
  bonusPt: number;
  wins: number;
  draws: number;
  losses: number;
  ladderPoint: number;
  defaultBomber: number;
  vipFlag: number;
  guildId: number;
  guildName: string;
  guildMark: number;
  couplePartnerUid: number;
  couplePartnerName: string;
  coupleRingType: number;
  bannedUntil: number;
  bioText?: string;
}

export interface CouponRecord {
  code: string;
  rewardShopItemId: number;
  rewardQty: number;
  rewardLucci: number;
  validDays: number;
  maxUses: number;
  usedCount: number;
  memo: string;
  createdAt: number;
}

export interface FriendModel {
  friendUid: number;
  friendName: string;
  groupName: string;
  online: boolean;
  channelId: number;
}

export interface GuildModel {
  id: number;
  name: string;
  description: string;
  notice: string;
  masterUid: number;
  masterName: string;
  mark: number;
  points: number;
  createdAt: number;
}

export interface MailModel {
  id: number;
  senderName: string;
  receiverUid: number;
  message: string;
  createdAt: number;
  isRead: boolean;
}

export interface ShopCatalogItem {
  shopItemId: number;
  itemCode: string;
  displayName: string;
  category: number; // equip slot category (1..12 or 20=consumable)
  priceLucci: number;
  priceCash: number;
  durationDays: number;
  defaultCount: number;
}

export interface MarketListing {
  listingUid: number;
  sellerUid: number;
  sellerName: string;
  itemUid: number;
  itemCode: string;
  count: number;
  priceLucci: number;
  sold: boolean;
  settled: boolean;
  buyerUid: number;
  createdAt: number;
}

export interface RoomSlotState {
  slotIdx: number; // 0..7 (or 0..11 in 12-seat CChattingStage)
  open: boolean;
  sessionId: number | null; // connected PlayerSession id
  localPlayerIdx: number; // 0 = 1P, 1 = 2P
  user: AccountModel | null;
  equippedItems: UserItem[];
  bomberId: number; // 0..10, or 12 = random
  team: number; // 0 = none/FFA, 1 = Red, 2 = Blue, ...
  ready: boolean;
  isHost: boolean;
  isCaptain?: boolean; // Captain Flag (`sub_4B7272` `0x004B7272` for `CCaptainComponent` `gameMode === 12`)
  isAiBot?: boolean; // AI Computer Opponent (`n2_3 === 2` `"AIName"` in `S->C 148` `0x004F2F8B`)
  handicap?: number; // Practice Mode Handicap Level `1..31` (`CPrepareStagePractice` `0x004D05C1 / 0x004D0980 / 0x004D0B76`)
  seatX?: number; // Café table/seat X (`CChattingStage` `C->S 95` / `S->C 115` `0x004B17D9`)
  seatY?: number; // Café table/seat Y
  poseId?: number; // Café emote/pose u16
}

export interface ActiveBomb {
  bombUid: number;
  ownerSlot: number;
  ownerUid: number;
  tileX: number;
  tileY: number;
  power: number;
  flags: number;
  placedAtMs: number;
  explodeAtMs: number;
}

export interface ActiveFieldDrop {
  dropUid: number;
  tileX: number;
  tileY: number;
  itemTypeId: number;
}

export interface ActiveObstacleTrap {
  ownerSlot: number;
  tileX: number;
  tileY: number;
  flagsOrType: number;
  placedAtMs: number;
}

export interface MatchSlotRuntime {
  slotIdx: number;
  uid: number;
  bomberId: number;
  team: number;
  alive: boolean;
  trapped: boolean;
  trappedSinceMs: number;
  trappedBySlot: number;
  pixelX: number;
  pixelY: number;
  facingDir: number;
  curBombsPlaced: number;
  bmbStat: number;
  pwrStat: number;
  spdStat: number;
  mountType: number; // 0 = none, 1 = Owl, 2 = Turtle, 3 = UFO
  dartCnt: number;
  needleCnt: number;
  respawnAtMs: number;
  kills: number;
  saves: number;
  deaths: number;
  killStreak: number;
  remainLives: number;
  isCaptain?: boolean;
  isAiBot?: boolean;
  isHedgehog?: boolean; // `CHedgehogComponent` (`gameMode === 11`, `0x004FFB32` + `CGOHedgehog` `0x005005D5`)
  shieldUntilMs?: number; // `S->C 144` `0x3` (`ItemShield` / Needle Guard) -> `0xD`
  isGhost?: boolean; // `CGOGhost` (`S->C 158` `0x004F13F5` `"RebirthToGhost"`)
  kartLap?: number; // `CKartComponent` (`0x005016B5`) completed laps
  kartNextCheckpoint?: number; // `CGOTileLap` next checkpoint `1..4` (`TileInfo #616..#623`)
  eventGiftCount?: number; // `CEvent2004Component` (`0x004FF169` `S->C 131`) collected event boxes
  clientReadyAck?: boolean; // `C->S 111 / 112`
  statTelemetry?: number[]; // `C->S 135` (`0x004EA8FA` `5 × u32`)
  nextAiTickMs?: number;
}

export interface ActiveMonster {
  monsterUid: number;
  npcCode: string;
  tileX: number;
  tileY: number;
  hp: number;
  alive: boolean;
}

export interface ActiveMatchState {
  matchId: number;
  mapId: number;
  mapFileName: string;
  width: number;
  height: number;
  rngSeed: number;
  startedAtMs: number;
  durationSec: number;
  suddenDeathSec: number;
  suddenDeathIndex: number;
  nextBombUid: number;
  nextDropUid: number;
  blockGrid: Uint32Array;
  bombs: Map<number, ActiveBomb>;
  drops: Map<string, ActiveFieldDrop>; // key = `${x},${y}`
  traps: Map<string, ActiveObstacleTrap>; // key = `${x},${y}` (`S->C 146` / `S->C 181` Glue/Trap/Banana/Pin)
  monsters: Map<number, ActiveMonster>;
  players: Map<number, MatchSlotRuntime>; // slotIdx -> runtime
  rabbitCarrierSlot: number; // 0..7 or 0xFFFF = dropped
  rabbitDropPxX: number;
  rabbitDropPxY: number;
  rabbitTeamScores: Map<number, number>;
  lastRabbitTickSec: number;
  /** `CTimebombComponent` (`gameMode === 13`, `0x00509CA8` & `PTimebombServer` `0x004379BA`): 0=Nondetermined, 1=Determining, 2=RouletteStopping, 3=Determined */
  timebombState: 0 | 1 | 2 | 3;
  timebombHolderSlot: number; // 0..7 or -1 = none
  timebombNextTransitionMs: number;
  timebombLastPassMs: number;
  /** `CBulaComponent` (`gameMode === 2`, `0x004F9765` `S->C 178 / 179`): `"x,y" -> ownerSlot` */
  bulaTerritory: Map<string, number>;
  stageNo: number;
  /** `S->C 166` (`0x004F59E4`) Multi-Stage & Bonus-Stage Transition Engine (`C->S 129 / 130`) */
  inBonusStage?: boolean;
  bonusReturnMapId?: number;
  bonusStageAckSlots?: Set<number>;
  nextStageAckSlots?: Set<number>;
  /** `CKartComponent` (`0x005016B5` `CGOTileLap` `#616..#623`): `"x,y" -> checkpoint 1..4` */
  kartCheckpointTiles?: Map<string, number>;
  targetLaps?: number;
  /** `S->C 169` (`0x004F65C3` `"Game/AirPlane1"`) Airplane Supply Drops */
  airplaneDropCount?: number;
  nextAirplaneDropMs?: number;
  /** `CStageClearComponent` (`S->C 150` `0x0050EA21` -> `C->S 114`) Stage Object Sync Snapshot */
  lastStageSyncSnapshot?: {
    slotIdx: number;
    p1: number;
    p2: number;
    objects: Array<{ id: number; state: number }>;
  };
  lastPetTrigger?: { slotIdx: number; code: string; arg: number };
  lastResultAck?: { slotIdx: number; uid: number; subCode: number };
  settledAtMs?: number;
  returnedToPrepareSent?: boolean;
  finished: boolean;
  winnerTeamOrSlot: number;
}

export interface ExchangeOfferItem {
  rawId: number;
  itemUid: number;
  sysTime: Uint8Array; // 16-byte Win32 SYSTEMTIME (`CStockInfo`)
}

export interface ExchangeRoomState {
  unlockedSlots: Set<number>;
  confirmedSlots: Set<number>;
  offers: Map<number, { lucci: number; items: ExchangeOfferItem[] }>;
}

export interface TradeLogRecord {
  tradeId: number;
  traderAUid: number;
  traderANick: string;
  traderBUid: number;
  traderBNick: string;
  lucciFromA: number;
  lucciFromB: number;
  taxLucci: number;
  itemsFromACount: number;
  itemsFromBCount: number;
  createdUnix: number;
}

export interface VoteKickState {
  targetUid: number;
  targetSlot: number;
  targetNick: string;
  initiatorUid: number;
  yesVoters: Set<number>;
  noVoters: Set<number>;
  requiredVotes: number;
  startedAtMs: number;
}

export interface RoomModel {
  roomNo: number; // 1-based room index
  roomUid: number;
  channelId: number;
  channelCategory?: number; // `77` = `CLobbyStageGuild` (`sub_4BF37C`), `128` = Café `CChattingStage`
  title: string;
  password: string;
  gameMode: number; // 0=Normal/Team, 1=Rebirth, 2=Treasure, 3=Monster, 15=Practice, 99=Exchange
  subRule: number;
  mapId: number;
  mapFileName: string;
  maxPlayers: number;
  inGame: boolean;
  hostSlot: number;
  slots: RoomSlotState[];
  observerSessionIds: Set<number>;
  match: ActiveMatchState | null;
  isExchange?: boolean;
  isChatRoom?: boolean; // 12-seat Café Chatting Room (`Stage 17` `CChattingStage` `0x004B6418`)
  isGuildWar?: boolean; // Guild War Settlement (`CGOGameResultGuild` `0x00455E65` / `CGOGameResultGuildSurvival` `0x00507DE4`)
  maxStages?: number; // Multi-stage cooperative progression (`S->C 166` `0x004F59E4` `CGOStageChangeGlyph`)
  ghostMode?: boolean; // Eliminated players transform into `CGOGhost` (`S->C 158` `0x004F13F5` `"RebirthToGhost"`)
  airplaneEvent?: boolean; // Periodic Airplane Supply Drop (`S->C 169` `0x004F65C3` `"Game/AirPlane1"`)
  targetLaps?: number; // `CKartComponent` (`0x005016B5` `CGOTileLap`) target lap count (default 3)
  activeEvents?: Array<{ eventId: number; eventCode: string }>; // `CEventManager::sub_5CA65A` (`0x005CA65A`) trailing block in `S->C 113`
  ladderQueued?: boolean; // `S->C 118` (`0x004D36EA` `"LadderWait"`) queued in automatic 2-room Ladder Matchmaking
  isSuperRoom?: boolean; // `S->C 134` (`CSessionStage::sub_4B7DF2` `0x004B7DF2` -> `j[2014]`) Super Room crown badge (`this + 8814`)
  exchangeState?: ExchangeRoomState;
  activeVoteKick?: VoteKickState;
}

// ============================================================================
// Canonical CA.exe `sub_4F8260` (`0x004F8260`) Game Mode Classifiers
// ============================================================================

/** `CKartComponent` (`0x005016B5` 卡丁車競速模式): `1` in `CA.exe` `sub_4F8260` (`subRule === 1` or `kart*` map) or `6`. */
export function isKartGameMode(gameMode: number, subRule = 0, mapFileName = ""): boolean {
  if (gameMode === 6) return true;
  return gameMode === 1 && (subRule === 1 || mapFileName.toLowerCase().startsWith("kart"));
}

/** `CSurvivalComponent` (`0x00507451`): `10` in `CA.exe` `sub_4F8260` (+ legacy `1` when not Kart). */
export function isSurvivalGameMode(gameMode: number, subRule = 0, mapFileName = ""): boolean {
  if (gameMode === 10) return true;
  if (gameMode === 1 && !isKartGameMode(gameMode, subRule, mapFileName)) return true;
  return false;
}

/** Canonical `CSurvivalComponent` (`gameMode === 10`, `CGOGameResultSurvival::sub_5088C4` `0x005088C4`). */
export function isCanonicalSurvivalGameMode(gameMode: number): boolean {
  return gameMode === 10;
}

/** `CEvent2004Component` (`0x004FE9BA` + `CGOGameResultEvent2004` `0x004FF9C4`): `3` in `CA.exe` `sub_4F8260` when `subRule === 3` or `Event*` map. */
export function isEvent2004GameMode(gameMode: number, subRule = 0, mapFileName = ""): boolean {
  return gameMode === 3 && (subRule === 3 || mapFileName.toLowerCase().startsWith("event"));
}

/** `CHedgehogComponent` (`0x004FFB32` + `CGOHedgehog` `0x005005D5` 刺蝟變身模式): `11` in `CA.exe` `sub_4F8260`. */
export function isHedgehogGameMode(gameMode: number): boolean {
  return gameMode === 11;
}

/** `CRabbitCatchComponent` (`0x00523C6A`): `4` in `CA.exe` `sub_4F8260` (+ legacy `2` when not Bula). */
export function isRabbitGameMode(gameMode: number, subRule = 0, mapFileName = ""): boolean {
  if (gameMode === 4) return true;
  if (gameMode === 2 && subRule !== 2 && !mapFileName.toLowerCase().startsWith("bula")) return true;
  return false;
}

/** `CBulaComponent` (`0x004F9765` `S->C 178 / 179`): `2` in `CA.exe` `sub_4F8260` with `subRule === 2` or `bula*` map. */
export function isBulaGameMode(gameMode: number, subRule = 0, mapFileName = ""): boolean {
  return gameMode === 2 && (subRule === 2 || mapFileName.toLowerCase().startsWith("bula"));
}

/** `CCaptainComponent` (`0x004FDCF0` 隊長擒王模式): `12` in `CA.exe` `sub_4F8260`. */
export function isCaptainGameMode(gameMode: number): boolean {
  return gameMode === 12;
}

/** `CTimebombComponent` (`0x00509CA8` 定時炸彈輪盤傳遞模式): `13` in `CA.exe` `sub_4F8260`. */
export function isTimebombGameMode(gameMode: number): boolean {
  return gameMode === 13;
}

/** `CStageClearComponent` (`0x0050F105` 合作闖關怪物模式): `14` in `CA.exe` `sub_4F8260` (+ legacy `3` when not Event2004). */
export function isStageClearGameMode(gameMode: number, subRule = 0, mapFileName = ""): boolean {
  if (gameMode === 14) return true;
  if (gameMode === 3 && !isEvent2004GameMode(gameMode, subRule, mapFileName)) return true;
  return false;
}

/**
 * Determine whether `room` qualifies as an official Guild War (`CGOGameResultGuild` `0x00455E65` /
 * `CGOGameResultGuildSurvival` `0x00507DE4` via `S->C 148` byte 2 `isGuildWarResult = 1`):
 * True when explicitly toggled (`room.isGuildWar === true`) OR when 2+ distinct teams exist and
 * every combatant on each team belongs to the same non-empty guild (`guildId > 0`), with distinct guilds across teams.
 */
export function detectRoomGuildWar(room: RoomModel): { isGuildWar: boolean; guildByTeam: Map<number, number> } {
  const guildByTeam = new Map<number, number>();
  const combatants = room.slots.filter(
    (s) =>
      s.user !== null &&
      !s.isAiBot &&
      s.team !== 8 &&
      (s.sessionId === null || !room.observerSessionIds.has(s.sessionId)),
  );
  let allHaveDistinctTeamGuilds = combatants.length >= 2;
  for (const sl of combatants) {
    const u = sl.user!;
    const tk = sl.team > 0 ? sl.team : sl.slotIdx + 10;
    if (u.guildId <= 0) {
      allHaveDistinctTeamGuilds = false;
      continue;
    }
    const existing = guildByTeam.get(tk);
    if (existing !== undefined && existing !== u.guildId) {
      allHaveDistinctTeamGuilds = false;
    } else {
      guildByTeam.set(tk, u.guildId);
    }
  }
  const uniqueGuilds = new Set(guildByTeam.values());
  if (guildByTeam.size < 2 || uniqueGuilds.size !== guildByTeam.size) {
    allHaveDistinctTeamGuilds = false;
  }
  return {
    isGuildWar: !!room.isGuildWar || allHaveDistinctTeamGuilds,
    guildByTeam,
  };
}

/**
 * Recompute `slot.isCaptain` (`sub_4B7272` `0x004B7272`) for `CCaptainComponent` (`gameMode === 12`).
 * Returns a map `slotIdx -> newIsCaptain` for slots whose `isCaptain` changed.
 */
export function recomputeRoomCaptains(room: RoomModel): Map<number, boolean> {
  const changed = new Map<number, boolean>();
  const seenTeams = new Set<number>();
  for (const sl of room.slots) {
    let nextCap = false;
    if (
      isCaptainGameMode(room.gameMode) &&
      sl.user !== null &&
      sl.team !== 8 &&
      (sl.sessionId === null || !room.observerSessionIds.has(sl.sessionId))
    ) {
      if (sl.team === 0) {
        nextCap = true;
      } else if (!seenTeams.has(sl.team)) {
        seenTeams.add(sl.team);
        nextCap = true;
      }
    }
    const prevCap = !!sl.isCaptain;
    sl.isCaptain = nextCap;
    if (prevCap !== nextCap) {
      changed.set(sl.slotIdx, nextCap);
    }
  }
  return changed;
}

// ============================================================================
// Exact Wire Serializers verified against CA.exe.c (Taiwan v22 CNation = 8)
// ============================================================================

/**
 * Pack 3-byte slot state `raw(3)` verified against 0x4D9D08 & 0x4D9F8A:
 *  - byte[0]: bit 0 = closed (1 = closed/empty-locked, 0 = open)
 *  - byte[1]: bomberId & 0x3F
 *  - byte[2]: team & 0x1F
 */
export function packSlotStateBytes(slot: RoomSlotState): Uint8Array {
  const b0 = slot.open ? 0 : 1;
  const b1 = slot.bomberId & 0x3f;
  const b2 = slot.team & 0x1f;
  return new Uint8Array([b0, b1, b2]);
}

/**
 * UserItem wire format verified against `sub_597611` (`0x00597611`):
 * Note: In TW (`CNation = 8`), `perm(28) == 0`, so NO trailing `u8` at `this+156`.
 */
export function writeUserItem(w: PacketWriter, item: UserItem): void {
  w.writeU32(item.itemUid);
  w.writeU8(item.category);
  w.writeStr(item.itemCode);
  w.writeU32(item.count);
  w.writeU32(item.expireUnix);
  w.writeU32(item.attrFlag);
  w.writeStr(item.memo);
  w.writeU16(item.durability);
  w.writeU8(item.equippedSlot);
}

/**
 * CUser wire format verified against `sub_4A42E8` (`0x004A42E8`, 14 fields after `uid`):
 * `[str userId, u8 sex, u8 level, u32 exp, u16 grade, u32 win, u32 draw, u32 lose, u32 lucci, u8 vip, u16 pad0, u16 a, u16 b, u16 c]`
 */
export function writeCUserCore(w: PacketWriter, u: AccountModel): void {
  w.writeStr(u.nickname);
  w.writeU8(u.sex);
  w.writeU8(u.level);
  w.writeU32(u.exp);
  w.writeU16(u.grade);
  w.writeU32(u.wins);
  w.writeU32(u.draws);
  w.writeU32(u.losses);
  w.writeU32(u.lucci);
  w.writeU8(u.vipFlag);
  w.writeU16(u.ladderPoint);
  w.writeU16(0);
  w.writeU16(0);
  w.writeU16(0);
}

/**
 * Lobby user entry verified against `sub_4A4FBD` (`0x004A4FBD`, used by `S->C 66, 69, 240, 256`):
 * `[str id, u8 sex, u8 lv, u32 exp, u16 grade, u32 guildMark, u32 coupleMark, u32 uid, u32 flag, u8 vip, u16 winLow, u16 a, u16 b, u16 c]`
 */
export function writeLobbyUserEntry(w: PacketWriter, u: AccountModel): void {
  w.writeStr(u.nickname);
  w.writeU8(u.sex);
  w.writeU8(u.level);
  w.writeU32(u.exp);
  w.writeU16(u.grade);
  w.writeU32(u.guildMark);
  w.writeU32(u.coupleRingType);
  w.writeU32(u.uid);
  w.writeU32(0);
  w.writeU8(u.vipFlag);
  w.writeU16(u.ladderPoint);
  w.writeU16(u.wins & 0xffff);
  w.writeU16(u.draws & 0xffff);
  w.writeU16(u.losses & 0xffff);
}

/**
 * CSlotAccessoryPacket verified against `0x00437484`:
 *  - `u8 cnt1`, if `cnt1 != 0`: `[u8 pad, cnt1 × [u8 slot, u16 val]]`
 *  - `u8 cnt2`, if `cnt2 != 0`: `[u8 pad, cnt2 × [u32 itemUid, u32 itemCodeNum, u32 attr]]`
 *  - `u8 b29, u8 b30, u8 b31, u32 u33`
 *  - `u8 cnt3`, if `cnt3 != 0`: `cnt3 × [u32 a, u32 b, u32 c]` (NO pad byte!)
 */
export function writeSlotAccessoryPacket(w: PacketWriter, equipped: UserItem[]): void {
  w.writeU8(0); // cnt1 = 0
  w.writeU8(0); // cnt2 = 0
  w.writeU8(0); // b29
  w.writeU8(0); // b30
  w.writeU8(0); // b31
  w.writeU32(0); // u33
  if (equipped.length === 0) {
    w.writeU8(0); // cnt3 = 0
  } else {
    const capped = equipped.slice(0, 12);
    w.writeU8(capped.length);
    for (const item of capped) {
      const numericCode = Number.parseInt(item.itemCode.replace(/\D+/g, ""), 10) || item.itemUid;
      const slotLayer = Math.max(0, Math.min(11, (item.equippedSlot || 1) - 1));
      w.writeU32(numericCode);
      w.writeU32(slotLayer);
      w.writeU32(Math.max(1, item.count));
    }
  }
}

/**
 * RoomListEntry verified against `sub_4C1B1B` (`0x004C1B1B`, `S->C 82` in `CLobbyStage` `0x004C1E57`)
 * and `sub_4C1C0A` (`0x004C1C0A`, `S->C 84` for `CChattingStage` Café Chat Rooms):
 * - Normal / Practice Room (`S->C 82`):
 *   `[u16 displayIdx, u32 roomUid, str title, u8 curPlayers, u8 maxPlayers, u8 inGameFlag, u16 roomNo, u8 hasPw, u8 gameMode, u8 subRule, u32 mapId, u8 allowWatch]`
 * - Café Chat Room (`S->C 84`, `room.isChatRoom === true`):
 *   `[u16 displayIdx, u32 roomUid, str title, u8 curPlayers, u8 maxPlayers, u8 cafeSceneId, u8 state, u8 hasPw, u32 flags, u8 subRule]`
 */
export function writeRoomListEntryPacket(displayIdx: number, room: RoomModel): PacketWriter {
  const curPlayers = room.slots.filter((s) => s.user !== null).length;
  if (room.isChatRoom) {
    const w84 = new PacketWriter(84); // S->C 84 (`sub_4C1C0A`)
    w84.writeU16(displayIdx);
    w84.writeU32(room.roomUid);
    w84.writeStr(room.title);
    w84.writeU8(curPlayers);
    w84.writeU8(room.maxPlayers);
    w84.writeU8(room.subRule & 0xff);
    w84.writeU8(room.inGame ? 1 : 0);
    w84.writeU8(room.password.length > 0 ? 1 : 0);
    w84.writeU32(room.mapId >>> 0);
    w84.writeU8(room.subRule & 0xff);
    return w84;
  }
  const w = new PacketWriter(82); // S->C 82 (`sub_4C1B1B`)
  w.writeU16(displayIdx);
  w.writeU32(room.roomUid);
  w.writeStr(room.title);
  w.writeU8(curPlayers);
  w.writeU8(room.maxPlayers);
  w.writeU8(room.inGame ? 1 : 0);
  w.writeU16(room.roomNo);
  w.writeU8(room.password.length > 0 ? 1 : 0);
  w.writeU8(room.gameMode);
  w.writeU8(room.subRule);
  w.writeU32(room.mapId);
  w.writeU8(1);
  if (room.channelCategory === 77) {
    appendGuildSessionTailS2C(w, room);
  }
  return w;
}

/**
 * CSetPlayerPacket (`S->C 102`, `0x00437337` via `0x004B71EE`):
 * Notifies CPrepareStage that a player occupies `slot`.
 */
export function buildSetPlayerPacket(slot: RoomSlotState, isLocal: boolean): PacketWriter {
  const u = slot.user!;
  const w = new PacketWriter(102);
  w.writeU8(slot.slotIdx);
  w.writeU32(u.uid);
  w.writeU8(isLocal ? 1 : 0);
  w.writeU8(slot.isHost ? 1 : 0);
  // Verified against `CSetPlayerPacket` (`0x00437337` + `CSessionStage::sub_4B72C6` `L182410`):
  // `*(this + 36)` sets `sub_4B7272(::j, slotIdx, val)` (`CaptainFlag` in Captain Mode, or ready state)!
  w.writeU8(slot.isCaptain || slot.ready ? 1 : 0);
  w.writeU8(0); // pad
  if (isLocal) {
    w.writeU8(slot.localPlayerIdx);
  }
  w.writeRaw(packSlotStateBytes(slot));
  writeCUserCore(w, u);
  w.writeU32(u.ladderPoint);
  w.writeU8(slot.isCaptain ? 1 : 0);
  // TW perm(15) == 1: [str guildName, u32 guildMark]
  w.writeStr(u.guildName);
  w.writeU32(u.guildMark);
  // CPrepareStage S->C 102 (`CSlotStage::sub_4B89E4` -> `CSlotAccessoryPacket` `0x004376E4`):
  writeSlotAccessoryPacket(w, slot.equippedItems);
  return w;
}

/**
 * Build `S->C 83` (`CLobbyStage::sub_4C3DEB` `0x004C3DEB` -> `CNormalLobbyStrategy::sub_4CD139` `0x004CD139`
 * & `CExchangeLobbyStrategy::sub_4CAE5C` `0x004CAE5C` `CRoomDetailInfoDialog` popup):
 *  - Invalid/closed room: `[u8(0)]` (`"NotValidRoomInfo"`, unlocks Lobby UI `(*this)[63](this, 0)`)
 *  - Valid room: `[u8(1), N × (u8(0) | [u8(1), u8 bomberId, str nick, u16 level, u8 sex, u8 team]), u32 mapId]`
 */
export function buildRoomDetailPacketS2C83(
  room: RoomModel | undefined,
  slotCountOverride?: number,
): PacketWriter {
  const w = new PacketWriter(83);
  if (!room || room.isExchange) {
    w.writeU8(0);
    return w;
  }
  w.writeU8(1);
  const slotCount = slotCountOverride ?? (room.isChatRoom ? 12 : 8);
  for (let i = 0; i < slotCount; i++) {
    const sl = room.slots[i];
    if (!sl || !sl.user) {
      w.writeU8(0);
    } else {
      w.writeU8(1);
      w.writeU8(sl.bomberId & 0x3f);
      w.writeStr(sl.user.nickname);
      w.writeU16(sl.user.level & 0xffff);
      w.writeU8(sl.user.sex & 0xff);
      w.writeU8(sl.team & 0xff);
    }
  }
  w.writeU32(room.mapId >>> 0);
  return w;
}

/**
 * Build `PTimebombServer` (`S->C 183`, verified byte-for-byte against `0x004379BA` & `0x00436747` -> `sub_697640`):
 * Uses 4-byte Little-Endian `u32LE`:
 *  - `subOp === 1` (`Start Roulette`, `CTimebombState::sub_50BE5B`): `[u32LE(1)]`
 *  - `subOp === 2` (`Stop Roulette on Slot`, `CTimebombDetermining::sub_50BAB2`): `[u32LE(2), u32LE(holderSlot)]`
 *  - `subOp === 3` (`Pass Timebomb to Slot`, `CTimebombDetermined::sub_50B8CD`): `[u32LE(3), u32LE(newHolderSlot)]`
 */
export function buildTimebombPacketS2C183(subOp: 1 | 2 | 3, targetSlot = -1): PacketWriter {
  const w = new PacketWriter(183);
  w.writeU32LE(subOp);
  if (subOp === 2 || subOp === 3) {
    w.writeU32LE(targetSlot >>> 0);
  }
  return w;
}

/**
 * Build `S->C 71` (`CChatStage::sub_4ACB63` `0x004ACB63` Find User `/where` response):
 *  - Not registered (`existsFlag = 0`): `[u8(0)]` -> `"NotRegisteredId"`
 *  - Registered (`existsFlag = 1`):
 *    `[u8(1), str nickname, u8 state(0=NotLogged2 | 1=LoginSvr | 11=Shop | 10=Channel), u32(0), str channelName, i16 roomState(-1=Lobby | -2=InGame | roomNo), str roomTitle]`
 */
export function buildFindUserPacketS2C71(
  target: AccountModel | null,
  loc?: {
    online: boolean;
    inLoginStage?: boolean;
    inShop?: boolean;
    inGame?: boolean;
    channelName?: string;
    roomNo?: number;
    roomTitle?: string;
  },
): PacketWriter {
  const w = new PacketWriter(71);
  if (!target) {
    w.writeU8(0);
    return w;
  }
  w.writeU8(1);
  w.writeStr(target.nickname);
  const state = !loc?.online
    ? 0
    : loc.inLoginStage
      ? 1
      : loc.inShop
        ? 11
        : 10;
  w.writeU8(state);
  w.writeU32(0);
  w.writeStr(loc?.channelName ?? "");
  const roomState = !loc?.online
    ? -1
    : loc.inGame
      ? -2
      : loc.roomNo && loc.roomNo > 0
        ? loc.roomNo
        : -1;
  w.writeI16(roomState);
  w.writeStr(loc?.roomTitle ?? "");
  return w;
}

/**
 * Build `PUserInfoResult` (`S->C 70`, verified byte-for-byte against `0x004368BF` in `CA.exe`):
 * Responds to `C->S 68 [str targetNickname]` user profile popup query.
 */
export function buildUserInfoResultPacketS2C70(
  target: AccountModel | null,
  onlineInfo?: { online: boolean; channelId: number; roomNo: number; inShop: boolean },
): PacketWriter {
  const w = new PacketWriter(70);
  if (!target) {
    w.writeU32(0); // this + 9 == 0 -> user not found
    return w;
  }

  w.writeU32(target.uid); // this + 9 != 0
  const locCode = !onlineInfo?.online ? 0 : onlineInfo.inShop ? 2 : onlineInfo.roomNo > 0 ? 1 : 0;
  w.writeU32(locCode); // this + 7
  if (locCode === 1) {
    w.writeU8(1); // this + 8: room state byte
  }
  w.writeStr(target.nickname); // this + 17
  w.writeU8(target.sex); // this + 35
  w.writeStr(target.guildName); // this + 107
  w.writeStr(target.guildId > 0 ? "公會成員" : ""); // this + 101
  w.writeU8(target.guildId > 0 ? 1 : 0); // this + 100
  // sub_5CDBF2(4) (`CNation != 4`) == true in TW (`CNation = 8`)!
  w.writeStr(`Lv.${target.level} 台灣爆爆王玩家`); // this + 77

  w.writeU32(target.level); // this + 36
  w.writeU32(target.exp); // this + 37
  w.writeU32(target.ladderPoint); // this + 38
  w.writeU32(target.wins); // this + 41
  w.writeU32(target.draws); // this + 42
  w.writeU8(target.vipFlag); // (char*)this + 341

  w.writeU32(target.couplePartnerUid > 0 ? 1 : 0); // this + 86
  w.writeStr(target.couplePartnerName); // this + 87
  w.writeU16(target.coupleRingType); // this + 93
  w.writeStr(target.couplePartnerUid > 0 ? "甜蜜情侶" : ""); // this + 94

  w.writeU32(target.losses); // this + 45
  w.writeU8(target.defaultBomber); // this + 46
  for (let i = 0; i < 7; i++) {
    w.writeU32(0); // this + 47 .. this + 53
  }

  // TW perm(9) == 1 (`sub_5CEA88(9) != 0`): 10 × [u32, u8, u32]
  for (let m = 0; m < 10; m++) {
    w.writeU32(m === 0 ? target.wins : 0);
    w.writeU8(0);
    w.writeU32(m === 0 ? target.losses : 0);
  }

  w.writeU32(0); // this + 39
  w.writeU32(target.lucci); // this + 40
  w.writeStr(""); // this + 113
  w.writeU16(target.grade); // this + 119
  w.writeStr(""); // this + 11
  w.writeStr(""); // this + 23
  w.writeStr(""); // this + 29
  w.writeU32(0); // this + 43
  w.writeU32(0); // this + 44
  w.writeU32(0); // this + 83
  w.writeU32(0); // this + 84
  w.writeU8(0); // this + 85
  w.writeU32(0); // this + 120 == 0 (no extra 4×u32 block)

  w.writeU32(onlineInfo?.channelId ?? 0); // this + 10
  w.writeU32(onlineInfo?.roomNo ?? 0); // this + 125
  w.writeU8(onlineInfo?.online ? 1 : 0); // this + 126
  w.writeStr(""); // this + 127
  w.writeU32(target.guildMark); // this + 133
  w.writeStr(""); // this + 134
  w.writeStr(""); // this + 140
  return w;
}

/**
 * Build `channel2` SmartStream container for `S->C 10` (`0x005D3E91`):
 * Inner LE stream: `[u16 chCnt, chCnt × [str name, u16 id, u8 flagA, u8 category, u16 maxUsers, u8 minLv, u8 maxLv, u8 b1, u8 b2, u16 w1, u16 w2]]`
 */
export function buildChannel2SmartStream(
  channels: Array<{ id: number; name: string; category: number; maxUsers: number; minLv: number; maxLv: number }>,
): Uint8Array {
  const sw = new SmartStreamWriter();
  sw.writeU16LE(channels.length);
  for (const ch of channels) {
    sw.writeStrLE(ch.name);
    sw.writeU16LE(ch.id);
    sw.writeU8(1);
    sw.writeU8(ch.category);
    sw.writeU16LE(ch.maxUsers);
    sw.writeU8(ch.minLv);
    sw.writeU8(ch.maxLv);
    sw.writeU8(0);
    sw.writeU8(0);
    sw.writeU16LE(0);
    sw.writeU16LE(0);
  }
  return sw.toContainer(false);
}

/**
 * Build `S->C 166` (`CGameStage::sub_4F59E4` `0x004F59E4`) Multi-Stage & Bonus-Stage Transition Packet:
 *  - `mode === 0` (`Return from Bonus Stage`, `sub_4F439E`): `[u8(0), u32 newRngSeed]`
 *  - `mode === 1` (`Enter Bonus Coin Stage`, `CGOBonusGlyph` `0x004F588D` -> triggers `C->S 129 [u8(1)]`):
 *    `[u8(1), u32 newRngSeed, u16 bonusMapId, 8 × u8 slotSpawnFlags]`
 *  - `mode === 2..5` (`Advance Multi-Stage PvE`, `CGOStageChangeGlyph` `0x004F574C` -> triggers `C->S 130 [u8(1)]`):
 *    `[u8(mode), u32 newRngSeed, u16 nextMapId, u8 nextStageNo]`
 */
export function buildStageTransitionPacketS2C166(
  mode: 0 | 1 | 2 | 3 | 4 | 5,
  newRngSeed: number,
  targetMapId = 0,
  slotFlagsOrStageNo: number[] | number = 2,
): PacketWriter {
  const w = new PacketWriter(166);
  w.writeU8(mode & 0xff);
  w.writeU32(newRngSeed >>> 0);
  if (mode === 1) {
    w.writeU16(targetMapId & 0xffff);
    const flags = Array.isArray(slotFlagsOrStageNo) ? slotFlagsOrStageNo : [];
    for (let i = 0; i < 8; i++) {
      w.writeU8((flags[i] ?? 0) & 0xff);
    }
  } else if (mode >= 2 && mode <= 5) {
    w.writeU16(targetMapId & 0xffff);
    const nextStageNo = typeof slotFlagsOrStageNo === "number" ? slotFlagsOrStageNo : 2;
    w.writeU8(nextStageNo & 0xff);
  }
  return w;
}

/**
 * Build `S->C 256` (`CStage::sub_4B96F3` `0x004B96F3` -> `sub_4A527F` `0x004A527F` -> `sub_4A4FBD` `0x004A4FBD`
 * `CCoupleInfo` Partner Card Sync for 1P & optional 2P):
 * Loops `lp = 0 .. localAccounts.length - 1`:
 *  - No partner: `[u8(0)]`
 *  - Partner exists: `[u8(1), CUserCore(partner), u32 ringType, u8 partnerOnline]`
 */
export function buildCouplePartnerCardPacketS2C256(
  entries: Array<{ partner: AccountModel | null; ringType: number; online: boolean }>,
): PacketWriter {
  const w = new PacketWriter(256);
  for (const entry of entries) {
    if (!entry.partner) {
      w.writeU8(0);
    } else {
      const p = entry.partner;
      w.writeU8(1);
      w.writeStr(p.nickname);
      w.writeU8(p.sex & 0xff);
      w.writeU8(p.level & 0xff);
      w.writeU32(p.exp >>> 0);
      w.writeU16(p.grade & 0xffff);
      w.writeU32(p.wins >>> 0);
      w.writeU32(p.draws >>> 0);
      w.writeU32(p.losses >>> 0);
      w.writeU32(p.lucci >>> 0);
      w.writeU8(p.vipFlag & 0xff);
      w.writeU16(p.ladderPoint & 0xffff);
      w.writeU16(0);
      w.writeU16(0);
      w.writeU16(0);
      w.writeU32(Math.max(1, Math.min(6, entry.ringType || 1)) >>> 0);
      w.writeU8(entry.online ? 1 : 0);
    }
  }
  return w;
}

/**
 * Build `S->C 241` (`CLobbyStage::sub_4C5FB4` `0x004C5FB4` `"GradeNotice_InformGradeUp"` / `"GradeNotice_InformLadderRank"`):
 * `[str title, u32 newGradeOrLevel, u32 prevGradeOrLevel, u32 totalExp, i32 gradeDelta, u32 ladderPoint, i32 ladderDelta, u32 bonusLucci]`
 */
export function buildGradeNoticePacketS2C241(
  title: string,
  newGradeOrLevel: number,
  prevGradeOrLevel: number,
  totalExp: number,
  gradeDelta: number,
  ladderPoint: number,
  ladderDelta: number,
  bonusLucci = 0,
): PacketWriter {
  const w = new PacketWriter(241);
  w.writeStr(title);
  w.writeU32(newGradeOrLevel >>> 0);
  w.writeU32(prevGradeOrLevel >>> 0);
  w.writeU32(totalExp >>> 0);
  w.writeU32(gradeDelta >>> 0);
  w.writeU32(ladderPoint >>> 0);
  w.writeU32(ladderDelta >>> 0);
  w.writeU32(bonusLucci >>> 0);
  return w;
}

/**
 * Append `CGuildSession::sub_4BF37C` (`0x004BF37C`) Guild Member Roster Tail for `CLobbyStageGuild`
 * (`category === 77`, vtable `+340/+344/+348` -> `0x004BF7E1 / 0x004BF831 / 0x004BF881` on `S->C 82 / 84 / 85`):
 * `[u32 guildCnt(0..7), guildCnt × [u32 memberCnt(0..7), memberCnt × u32 guildMarkOrSlot]]`
 */
export function appendGuildSessionTailS2C(w: PacketWriter, room: RoomModel): void {
  const byGuild = new Map<number, number[]>();
  for (const sl of room.slots) {
    if (!sl.user || sl.isAiBot) continue;
    const key = sl.user.guildId > 0 ? sl.user.guildId : 10000 + sl.slotIdx;
    const arr = byGuild.get(key) ?? [];
    if (arr.length < 7) {
      arr.push((sl.user.guildMark || sl.user.guildId || sl.slotIdx + 1) >>> 0);
    }
    if (byGuild.size < 7 || byGuild.has(key)) {
      byGuild.set(key, arr);
    }
  }
  const groups = Array.from(byGuild.values()).slice(0, 7);
  w.writeU32(groups.length >>> 0);
  for (const members of groups) {
    w.writeU32(members.length >>> 0);
    for (const val of members) {
      w.writeU32(val >>> 0);
    }
  }
}

/**
 * Build `S->C 169` (`CGameStage::sub_4F65C3` `0x004F65C3` -> `sub_458FED` `0x00458FED` `"Game/AirPlane1"`):
 * `[u8 planeIdx, u32 dropTickMs, u8 cnt(1..15), cnt × [u8 colX, u8 rowY, u8 subType, u8 itemTypeId]]`
 */
export function buildAirplaneSupplyDropPacketS2C169(
  planeIdx: number,
  dropTickMs: number,
  drops: Array<{ colX: number; rowY: number; subType?: number; itemTypeId: number }>,
): PacketWriter {
  const capped = drops.slice(0, 15);
  const w = new PacketWriter(169);
  w.writeU8(planeIdx & 0xff);
  w.writeU32(dropTickMs >>> 0);
  w.writeU8(capped.length & 0xff);
  for (const d of capped) {
    w.writeU8(d.colX & 0xff);
    w.writeU8(d.rowY & 0xff);
    w.writeU8((d.subType ?? 0) & 0xff);
    w.writeU8(d.itemTypeId & 0xff);
  }
  return w;
}

/**
 * Build `S->C 249` (`CChatStage::sub_4A743C` `0x004A743C`) Full-RGB Colored Chat / Server Notice:
 * `[str message, u32 fgRgb, u32 bgRgb]`
 */
export function buildColoredNoticePacketS2C249(
  message: string,
  fgRgb = 0x00ffff00,
  bgRgb = 0x00102040,
): PacketWriter {
  const w = new PacketWriter(249);
  w.writeStr(message);
  w.writeU32(fgRgb >>> 0);
  w.writeU32(bgRgb >>> 0);
  return w;
}

/**
 * Build `S->C 278` (`CLobbyStage::sub_4C5863` `0x004C5863` `"UMItemExpired1"` / `"UMItemExpired2"`):
 * `[str sellerNick, u32 cnt, cnt × u32 shopItemId]`
 */
export function buildMarketExpiredNoticePacketS2C278(
  sellerNick: string,
  expiredShopItemIds: number[],
): PacketWriter {
  const w = new PacketWriter(278);
  w.writeStr(sellerNick);
  w.writeU32(expiredShopItemIds.length >>> 0);
  for (const id of expiredShopItemIds) {
    w.writeU32(id >>> 0);
  }
  return w;
}

/**
 * Build `S->C 267` (`CGameIdListDlg::sub_465521` `0x00465521`) Player Nickname Search Result:
 * `[u8 ok, (if ok: u32 cnt, (if cnt > 0: str queryTitle, cnt × str nick))]`
 */
export function buildGameIdListPacketS2C267(
  ok: boolean,
  queryTitle: string,
  nicknames: string[],
): PacketWriter {
  const w = new PacketWriter(267);
  w.writeU8(ok ? 1 : 0);
  if (ok) {
    w.writeU32(nicknames.length >>> 0);
    if (nicknames.length > 0) {
      w.writeStr(queryTitle);
      for (const n of nicknames) {
        w.writeStr(n);
      }
    }
  }
  return w;
}

/**
 * Build `S->C 226` (`CChatStage::sub_4A7C9F` `0x004A7C9F` `"Zzang"` VIP/Champion Badge Notification):
 * `[u8 popupFlag, str nickname, u32 markType]`
 */
export function buildZzangBadgePacketS2C226(
  popupFlag: number,
  nickname: string,
  markType: number,
): PacketWriter {
  const w = new PacketWriter(226);
  w.writeU8(popupFlag & 0xff);
  w.writeStr(nickname);
  w.writeU32(markType >>> 0);
  return w;
}

/**
 * Build `S->C 234` (`CChatStage::sub_4A8CBB` `0x004A8CBB`) Live Room Badge / Mark Update:
 * `[str nickname, u32 markType]`
 */
export function buildZzangRoomUpdatePacketS2C234(nickname: string, markType: number): PacketWriter {
  const w = new PacketWriter(234);
  w.writeStr(nickname);
  w.writeU32(markType >>> 0);
  return w;
}

/**
 * Build `S->C 65` (`CStage::sub_4B976C` -> `CGuild::sub_49F066` `0x0049F066`) Guild Cache Info Reply:
 * `[u32 guildId, str guildName, u16 guildMark]`
 */
export function buildGuildCacheInfoPacketS2C65(
  guildId: number,
  guildName: string,
  guildMark: number,
): PacketWriter {
  const w = new PacketWriter(65);
  w.writeU32(guildId >>> 0);
  w.writeStr(guildName);
  w.writeU16(guildMark & 0xffff);
  return w;
}

/**
 * Build `S->C 153` (`CGameStage::sub_4F2D1A` `0x004F2D1A`) Post-Match Return to Prepare / Practice Stage:
 * `[u8 stageBranch(3=Stage19 Practice, 0=Stage12 Prepare), u8 gameMode, (if category===77: 3 × [u8(1), raw(3) slotState])]`
 */
export function buildReturnToPreparePacketS2C153(room: RoomModel): PacketWriter {
  const w = new PacketWriter(153);
  w.writeU8(room.gameMode === 15 ? 3 : 0);
  w.writeU8(room.gameMode & 0xff);
  if (room.channelCategory === 77) {
    for (let i = 0; i < 3; i++) {
      const sl = room.slots[i];
      w.writeU8(1);
      w.writeRaw(sl ? packSlotStateBytes(sl) : new Uint8Array([1, 0, 0]));
    }
  }
  return w;
}

/**
 * Build `S->C 164` (`CKartComponent` / `CGameStage::sub_4EE5E6` `0x004EE5E6`) 17-Byte Live Kart Standings & Lap HUD:
 * `[u8 activeFlag(1), 8 × [u8 rank(1..8 or 0), u8 completedLaps]]`
 * Note: Client computes `remainingLaps = mapTotalLaps - completedLaps`; when `rank === 1 && remainingLaps === 1`,
 * `CA.exe` triggers `"MP3/Kartfast"` and spawns `CGOHurryUpGlyph`!
 */
export function buildKartStandingsPacketS2C164(
  room: RoomModel,
  match: ActiveMatchState,
): PacketWriter {
  const activeRacers = [...match.players.values()].filter((p) => p.alive);
  activeRacers.sort((a, b) => {
    const scoreA = (a.kartLap ?? 0) * 10 + ((a.kartNextCheckpoint ?? 1) - 1);
    const scoreB = (b.kartLap ?? 0) * 10 + ((b.kartNextCheckpoint ?? 1) - 1);
    return scoreB - scoreA || a.slotIdx - b.slotIdx;
  });
  const rankBySlot = new Map<number, number>();
  activeRacers.forEach((p, idx) => rankBySlot.set(p.slotIdx, idx + 1));

  const w = new PacketWriter(164);
  w.writeU8(1);
  for (let slotIdx = 0; slotIdx < 8; slotIdx++) {
    const sl = room.slots[slotIdx];
    const rt = match.players.get(slotIdx);
    if (!sl?.user || !rt) {
      w.writeU8(0);
      w.writeU8(0);
    } else {
      w.writeU8((rankBySlot.get(slotIdx) ?? 1) & 0xff);
      w.writeU8(Math.max(0, rt.kartLap ?? 0) & 0xff);
    }
  }
  return w;
}

/**
 * Build `S->C 78` (`CStage::sub_4B990D` `0x004B990D`) or `S->C 262` (`CMyRoom::sub_54466F` `0x0054466F`):
 * Both call `sub_5935DC` (`0x005935DC`), which IMMEDIATELY reads `u32 equippedCount` (NO leading `u8 localSlot`!):
 * `[u32 equippedCount, equippedCount × [u8 zeroBasedSlot(0..11), u32 itemUid, str itemCode]]`
 */
export function buildEquippedSlotsPacketS2C78or262(
  opcode: 78 | 262,
  equipped: UserItem[],
): PacketWriter {
  const w = new PacketWriter(opcode);
  w.writeU32(equipped.length);
  for (const eq of equipped) {
    w.writeU8(Math.max(0, Math.min(11, eq.equippedSlot - 1)));
    w.writeU32(eq.itemUid);
    w.writeStr(eq.itemCode);
  }
  return w;
}

/**
 * Build `S->C 29` (`CLobbyStage::sub_4C5EB3` `0x004C5EB3` `CEventNoticeDlg`):
 * `[str title, str body, u16 flag, 8 × u16 rewardShopIds]`
 */
export function buildEventNoticePopupPacketS2C29(
  title: string,
  body: string,
  flag = 1,
  rewardShopIds: number[] = [],
): PacketWriter {
  const w = new PacketWriter(29);
  w.writeStr(title);
  w.writeStr(body);
  w.writeU16(flag & 0xffff);
  for (let i = 0; i < 8; i++) {
    w.writeU16((rewardShopIds[i] ?? 0) & 0xffff);
  }
  return w;
}

/**
 * Build `S->C 116` (`CPrepareStage::sub_4D573D` `0x004D573D` / `CChattingStage::sub_4B359C` / `CExchangeStage::sub_5599DA`):
 * AFK Host Auto-Kick Countdown Warning (`0` = `"BanChiefWarning"`, `1` = `"BanChiefOddSlotWarning"`, flashes taskbar via `FlashWindowEx`):
 * `[u8 warnType(0|1), u16 remainSeconds]`
 */
export function buildHostAfkWarningPacketS2C116(
  warnType = 0,
  remainSeconds = 10,
): PacketWriter {
  const w = new PacketWriter(116);
  w.writeU8(warnType & 0xff);
  w.writeU16(remainSeconds & 0xffff);
  return w;
}

/** Build `S->C 118` (`CPrepareStage::sub_4D62E7` `0x004D62E7` `"LadderWait"`, sets `*(this + 1988) = 7`). */
export function buildLadderWaitPacketS2C118(): PacketWriter {
  return new PacketWriter(118);
}

/** Build `S->C 119` (`CPrepareStage::sub_4D639F` `0x004D639F` `"LadderCancel"`, clears `*(this + 1988) == 7`). */
export function buildLadderCancelPacketS2C119(): PacketWriter {
  return new PacketWriter(119);
}

/** Build `S->C 124` (`CPrepareStage::sub_4D645F` `0x004D645F` `"InvalidTMItem"` `[u8 errCode]`). */
export function buildItemRestrictPacketS2C124(errCode = 3): PacketWriter {
  const w = new PacketWriter(124);
  w.writeU8(errCode & 0xff);
  return w;
}

/** Build `S->C 136` (`CGameStage::sub_4EA206` `0x004EA206` `[u8 slotIdx]` marks `*(this + slotIdx + 16024) = 1`). */
export function buildStageLoadedReadyPacketS2C136(slotIdx: number): PacketWriter {
  const w = new PacketWriter(136);
  w.writeU8(slotIdx & 0x07);
  return w;
}

/**
 * Build `S->C 151` (`CGameStage::sub_4F24A6` `0x004F24A6`) Multi-Item Cluster Drop:
 * `[u16 srcPx, u16 srcPy, u8 groupCnt, groupCnt × [u8 itemCnt, u16 itemAttrCode, itemCnt × [u8 dropUid, u8 rowY, u8 colX]]]`
 */
export function buildClusterDropPacketS2C151(
  srcPx: number,
  srcPy: number,
  itemAttrCode: number,
  drops: Array<{ dropUid: number; rowY: number; colX: number }>,
): PacketWriter {
  const w = new PacketWriter(151);
  w.writeU16(srcPx & 0xffff);
  w.writeU16(srcPy & 0xffff);
  if (drops.length === 0) {
    w.writeU8(0);
    return w;
  }
  w.writeU8(1);
  w.writeU8(Math.min(32, drops.length));
  w.writeU16(itemAttrCode & 0xffff);
  for (const d of drops.slice(0, 32)) {
    w.writeU8(Math.min(249, d.dropUid & 0xff));
    w.writeU8(d.rowY & 0xff);
    w.writeU8(d.colX & 0xff);
  }
  return w;
}

/**
 * Build `S->C 167` (`CGameStage::sub_4EE4DF` `0x004EE4DF`) Authentic Bonus Coin Stage Start:
 * Plays `"Mp3/Bonus"`, sets `*(this + 64372) = 2`, activates `CGOBonusGlyph` (`sub_4511D4`):
 * `[u32 rngSeed, u8 count(<=8), count × u8 bonusCoinSpec]`
 */
export function buildBonusCoinStagePacketS2C167(
  rngSeed: number,
  coinSpecs: number[] = [10, 10, 50, 100],
): PacketWriter {
  const w = new PacketWriter(167);
  w.writeU32(rngSeed >>> 0);
  const capped = coinSpecs.slice(0, 8);
  w.writeU8(capped.length);
  for (const c of capped) {
    w.writeU8(c & 0xff);
  }
  return w;
}

/**
 * Build `S->C 168` (`CGameStage::sub_4F4461` `0x004F4461`) Authentic Multi-Stage Next-Stage Transition:
 * Sets `*(this + 64376) = 5`, updates `stageNo` & `mapId`, resets bombs/items, grants `"Item/Shield"`,
 * and activates `CGOStageChangeGlyph`:
 * `[u32 rngSeed, u32 nextStageNo, u32 nextMapId, u8 flag(1)]`
 */
export function buildNextStageTransitionPacketS2C168(
  rngSeed: number,
  nextStageNo: number,
  nextMapId: number,
): PacketWriter {
  const w = new PacketWriter(168);
  w.writeU32(rngSeed >>> 0);
  w.writeU32(nextStageNo >>> 0);
  w.writeU32(nextMapId >>> 0);
  w.writeU8(1);
  return w;
}

/**
 * Build `S->C 173` (`CGameStage::sub_4EE764` `0x004EE764`) Floor RLE Layout Sync (`<= 100` cells):
 * `[u32 width, u32 height, u8 theme, u8 runCnt, runCnt × [u8 tileType, u8 runLen]]`
 */
export function buildFloorRleSyncPacketS2C173(
  width: number,
  height: number,
  theme: number,
  runs: Array<{ tileType: number; runLen: number }>,
): PacketWriter {
  const w = new PacketWriter(173);
  w.writeU32(width >>> 0);
  w.writeU32(height >>> 0);
  w.writeU8(theme & 0xff);
  const capped = runs.slice(0, 32);
  w.writeU8(capped.length);
  for (const r of capped) {
    w.writeU8(r.tileType & 0xff);
    w.writeU8(Math.max(1, r.runLen) & 0xff);
  }
  return w;
}

/** Build `S->C 174` (`CGameStage::sub_4EA592` `0x004EA592` `[u16 remainSeconds]`). */
export function buildMatchTimerSyncPacketS2C174(remainSeconds: number): PacketWriter {
  const w = new PacketWriter(174);
  w.writeU16(Math.max(0, remainSeconds) & 0xffff);
  return w;
}

/**
 * Build `S->C 185` (`CStage::sub_4BC508` `0x004BC508` / `CChattingStage::sub_4B4041`):
 * Official Account Restriction / Mute Notice (`"UserRestrict%d"` or `"UserRestrictEternal%d"` when `days === 0`):
 * `[u16 reasonCode(1021..1024), u8 days(0=eternal, 1/3/7)]`
 */
export function buildUserRestrictNoticePacketS2C185(
  reasonCode: number,
  days: number,
): PacketWriter {
  const w = new PacketWriter(185);
  w.writeU16(reasonCode & 0xffff);
  w.writeU8(days & 0xff);
  return w;
}

/**
 * Build `S->C 206` (`CQuestManager::sub_5180A6` `0x005180A6`) Dynamic Quest Catalog `[SmartStream]`:
 * Inner LE stream: `[u16LE count, count × [u32LE questId, u32LE targetVal, u32LE rewardCode, strLE title]]`
 */
export function buildDynamicQuestCatalogPacketS2C206(
  quests: Array<{ questId: number; targetVal: number; rewardCode: number; title: string }>,
): PacketWriter {
  const sw = new SmartStreamWriter();
  sw.writeU16LE(quests.length);
  for (const q of quests) {
    sw.writeU32LE(q.questId);
    sw.writeU32LE(q.targetVal);
    sw.writeU32LE(q.rewardCode);
    sw.writeStrLE(q.title);
  }
  const w = new PacketWriter(206);
  w.writeSmartStream(sw.toContainer(true));
  return w;
}

/**
 * Build `S->C 207` (`CStage::sub_4BCABF` `0x004BCABF`) Channel & `CHighLevelMacroDetector` Config:
 * `[u8 chFlag, u32 mapCfg, u8 macroLevel, u16 thresholdA, u32 thresholdB, u8 count, count × u8 modeId]`
 */
export function buildChannelMacroConfigPacketS2C207(
  macroLevel = 1,
  mapCfg = 0,
  modeIds: number[] = [0, 1, 2, 3],
): PacketWriter {
  const w = new PacketWriter(207);
  w.writeU8(1);
  w.writeU32(mapCfg >>> 0);
  w.writeU8(macroLevel & 0xff);
  w.writeU16(100);
  w.writeU32(1000);
  const capped = modeIds.slice(0, 16);
  w.writeU8(capped.length);
  for (const m of capped) {
    w.writeU8(m & 0xff);
  }
  return w;
}

/**
 * Build `S->C 213` (`CStage::sub_4BC337` `0x004BC337` `"NXClubHasChanged"`):
 * `[u8 ok(1), u8 localPlayerIdx, str clubName]`
 */
export function buildClubChangedPacketS2C213(
  localPlayerIdx: number,
  clubName: string,
): PacketWriter {
  const w = new PacketWriter(213);
  w.writeU8(1);
  w.writeU8(localPlayerIdx & 0xff);
  w.writeStr(clubName);
  return w;
}

/**
 * Build `S->C 104` Slot State Sync across all three Room Stage classes:
 *  - `CChattingStage` (`room.isChatRoom === true`, `0x004B2BF3`):
 *    4 bytes `[u8 seatIdx, 3B packSlotStateBytes]`
 *  - `CPrepareStagePractice` (`room.gameMode === 15`, `0x004D0980`):
 *    `[u8 slotIdx, 3B packSlotStateBytes, u8 hasPracticeBot, (if hasPracticeBot: u16 handicap)]`
 *  - `CPrepareStage` (Normal/Team/Guild, `0x004D36BD`):
 *    5 bytes `[u8 slotIdx, 3B packSlotStateBytes, u8 isCaptain]`
 */
export function buildRoomSlotSyncPacketS2C104(
  room: RoomModel,
  slot: RoomSlotState,
): PacketWriter {
  const w = new PacketWriter(104);
  w.writeU8(slot.slotIdx & 0xff);
  w.writeRaw(packSlotStateBytes(slot));
  if (room.isChatRoom) {
    return w;
  }
  if (room.gameMode === 15) {
    const hasBot = slot.isAiBot ? 1 : 0;
    w.writeU8(hasBot);
    if (hasBot) {
      w.writeU16(Math.max(1, Math.min(31, slot.handicap ?? 1)));
    }
    return w;
  }
  w.writeU8(slot.isCaptain ? 1 : 0);
  return w;
}

/**
 * Build `S->C 107` Slot Open/Close Toggle ACK (`C->S 86 [u8 slotIdx]`):
 * Note: `packSlotStateBytes` `b0` bit 0 is `closedBit = slot.open ? 0 : 1` (`0 = open`, `1 = closed`)!
 *  - `CPrepareStagePractice` (`room.gameMode === 15`, `0x004D0B76`):
 *    `[u8 ((slotIdx << 4) | closedBit), (if closedBit === 0 [open = Practice Bot active]: u16 handicap(1..31))]`
 *  - `CPrepareStage` / `CChattingStage` (`0x004D3C3A` / `0x004B22AE`):
 *    `[u8 ((slotIdx << 4) | closedBit)]` (unlocks `*(this + 1988/1983) == 2 -> 0`)
 */
export function buildRoomSlotOpenTogglePacketS2C107(
  room: RoomModel,
  slot: RoomSlotState,
): PacketWriter {
  const w = new PacketWriter(107);
  const closedBit = slot.open ? 0 : 1;
  w.writeU8(((slot.slotIdx & 0x0f) << 4) | closedBit);
  if (room.gameMode === 15 && closedBit === 0) {
    w.writeU16(Math.max(1, Math.min(31, slot.handicap ?? 1)));
  }
  return w;
}

/**
 * Build `S->C 108` (`CPrepareStagePractice::sub_4D05C1` `0x004D05C1`) Practice Bot Level ACK (`C->S 96`):
 * `[u8 slotIdx, u16 handicap(1..31)]` (unlocks `*(this + 1988) == 8 -> 0`)
 */
export function buildPracticeHandicapPacketS2C108(
  slotIdx: number,
  handicap: number,
): PacketWriter {
  const w = new PacketWriter(108);
  w.writeU8(slotIdx & 0xff);
  w.writeU16(Math.max(1, Math.min(31, handicap)) & 0xffff);
  return w;
}

/**
 * Build `S->C 237` (`CStage::sub_4BA3ED` `0x004BA3ED`, sets `*((_DWORD *)::j + 2015) = 1`):
 * `[u16 count, count × [u16 shopItemId, u16 flagA, u16 flagB, u16 flagC]]`
 */
export function buildShopFlagTablePacketS2C237(
  entries: Array<{ shopItemId: number; flagA: number; flagB: number; flagC: number }>,
): PacketWriter {
  const w = new PacketWriter(237);
  w.writeU16(entries.length);
  for (const e of entries) {
    w.writeU16(e.shopItemId & 0xffff);
    w.writeU16(e.flagA & 0xffff);
    w.writeU16(e.flagB & 0xffff);
    w.writeU16(e.flagC & 0xffff);
  }
  return w;
}

// ============================================================================
// Wave 13 Verified CA.exe.c S->C Builders (33 Opcodes: 15, 19, 20, 22, 26, 27,
// 28, 33, 34, 48, 49, 57, 58, 67, 123, 129, 133, 186, 187, 188, 211, 220, 227,
// 228, 229, 230, 233, 240, 260, 265, 268, 283, 289)
// ============================================================================

/**
 * Build `S->C 15` (`CLobbyStage::sub_4C5DE7` `0x004C5DE7` / `CSelectServerStage::sub_56C786` `0x0056C786`):
 * `0` bytes -> pops `"GuildUserOnly"` notice.
 */
export function buildGuildUserOnlyPopupPacketS2C15(): PacketWriter {
  return new PacketWriter(15);
}

/**
 * Build `S->C 19` (`CStage::sub_4BA3BA` `0x004BA3BA` -> `sub_5ED779` `0x005ED779`):
 * Full Local Player Profile Refresh:
 * `[u8 lpCnt, lpCnt × [u16 grade, u8 flagA, u32 valB, u8 flagC, u8 sex, u32 lucci, u32 exp, u8 level, u32 ladderPt, u8 bomber, u16 wins, u8 draws, u8 losses, str nick, u8 vip, u8 extra]]`
 */
export function buildLocalPlayerProfileSyncPacketS2C19(accounts: AccountModel[]): PacketWriter {
  const w = new PacketWriter(19);
  const capped = accounts.slice(0, 2);
  w.writeU8(capped.length);
  for (const a of capped) {
    w.writeU16(Math.max(1, a.level) & 0xffff);
    w.writeU8(0);
    w.writeU32(a.uid >>> 0);
    w.writeU8(0);
    w.writeU8(a.sex & 0xff);
    w.writeU32(a.lucci >>> 0);
    w.writeU32(a.exp >>> 0);
    w.writeU8(a.level & 0xff);
    w.writeU32(a.ladderPoint >>> 0);
    w.writeU8(a.defaultBomber & 0xff);
    w.writeU16(Math.min(0xffff, a.wins));
    w.writeU8(Math.min(0xff, a.draws));
    w.writeU8(Math.min(0xff, a.losses));
    w.writeStr(a.nickname);
    w.writeU8(a.vipFlag & 0xff);
    w.writeU8(0);
  }
  return w;
}

/**
 * Build `S->C 20` (`CStage::sub_4B9D2B` `0x004B9D2B`):
 * Top-10 Guild Emblem Cache (`dword_92A1BC`):
 * `[u8 cnt(0..10), cnt × [u32 guildId, u16 guildMark]]`
 */
export function buildTopGuildEmblemCachePacketS2C20(
  guilds: Array<{ id: number; mark: number }>,
): PacketWriter {
  const w = new PacketWriter(20);
  const capped = guilds.slice(0, 10);
  w.writeU8(capped.length);
  for (const g of capped) {
    w.writeU32(g.id >>> 0);
    w.writeU16(g.mark & 0xffff);
  }
  return w;
}

/**
 * Build `S->C 22` (`CStage::sub_4BB98F` `0x004BB98F` `"AlertLosingChannelConnection_Ladder"`):
 *  - `mode === 1`: `[u8(1), u32 penaltyPts]`
 *  - `mode === 0`: `[u8(0), str customAlert]`
 */
export function buildLadderDisconnectAlertPacketS2C22(
  mode: 0 | 1,
  penaltyPtsOrMsg: number | string,
): PacketWriter {
  const w = new PacketWriter(22);
  w.writeU8(mode);
  if (mode === 1) {
    w.writeU32((typeof penaltyPtsOrMsg === "number" ? penaltyPtsOrMsg : 10) >>> 0);
  } else {
    w.writeStr(String(penaltyPtsOrMsg));
  }
  return w;
}

/**
 * Build `S->C 26` (`CChatStage::sub_4AC937` `0x004AC937`):
 * `[str msgOrStringTableKey, u8 isStringTableKey]`
 */
export function buildChatStageKeyedNoticePacketS2C26(
  msgOrKey: string,
  isStringTableKey = false,
): PacketWriter {
  const w = new PacketWriter(26);
  w.writeStr(msgOrKey);
  w.writeU8(isStringTableKey ? 1 : 0);
  return w;
}

/**
 * Build `S->C 27` (`CChatStage::sub_4AC9BE` `0x004AC9BE` `"eventGoldFlag"`):
 * `[u8 eventType(21 = "eventGoldFlag"), str winnerNick]`
 */
export function buildChatGoldFlagNoticePacketS2C27(
  winnerNick: string,
  eventType = 21,
): PacketWriter {
  const w = new PacketWriter(27);
  w.writeU8(eventType & 0xff);
  w.writeStr(winnerNick);
  return w;
}

/**
 * Build `S->C 28` (`CChatStage::sub_4AA81D` `0x004AA81D`):
 * `[str chatConsoleLine]`
 */
export function buildChatConsoleLinePacketS2C28(line: string): PacketWriter {
  const w = new PacketWriter(28);
  w.writeStr(line);
  return w;
}

/**
 * Build `S->C 33` (`CStage::sub_4B8D5F` `0x004B8D5F` -> `sub_59D0D4` Dynamic Banner/Resource Blob):
 * `[u32 resourceId, u16 resourceType, u32 byteLen, raw(byteLen)]`
 */
export function buildDynamicResourceBlobPacketS2C33(
  resourceId: number,
  resourceType: number,
  payload: Uint8Array,
): PacketWriter {
  const w = new PacketWriter(33);
  w.writeU32(resourceId >>> 0);
  w.writeU16(resourceType & 0xffff);
  w.writeU32(payload.byteLength >>> 0);
  w.writeRaw(payload);
  return w;
}

/**
 * Build `S->C 34` (`CExchangeStage::sub_55B6DB` `0x0055B6DB` 1-on-1 Trade Error Notice):
 * `[u8 errCode(1..7)]` (`7 = "NCFailed"`)
 */
export function buildExchangeErrorNoticePacketS2C34(errCode = 7): PacketWriter {
  const w = new PacketWriter(34);
  w.writeU8(Math.max(1, Math.min(7, errCode)) & 0xff);
  return w;
}

/**
 * Build `S->C 48` (`CPrepareStage::sub_4D1878` `0x004D1878` / `CChattingStage::sub_4B1331` / `CLobbyStage::sub_4C1314`):
 * `0` bytes -> clears `*(this + 1988) == 9 -> 0` and re-enables Room UI after closing Shop/MyRoom/UserMarket!
 */
export function buildRoomUiUnlockPacketS2C48(): PacketWriter {
  return new PacketWriter(48);
}

/**
 * Build `S->C 49` (`CChatStage::sub_4ABB7B` `0x004ABB7B`):
 * `[str systemOrWhisperLine]`
 */
export function buildWhisperEchoLinePacketS2C49(line: string): PacketWriter {
  const w = new PacketWriter(49);
  w.writeStr(line);
  return w;
}

/**
 * Build `S->C 57` (`CChatStage::sub_4A9D9E` `0x004A9D9E` Server Schedule Status Report):
 * `14 × i32`:
 * `[openH, openM, closeH, closeM, rankStartH, rankStartM, rankEndH, rankEndM, frozeH, frozeM, releaseH, releaseM, serverH, serverM]`
 */
export function buildServerScheduleReportPacketS2C57(
  now = new Date(),
  openHour = 0,
  openMin = 0,
  closeHour = 23,
  closeMin = 59,
): PacketWriter {
  const w = new PacketWriter(57);
  const fields = [
    openHour,
    openMin,
    closeHour,
    closeMin,
    4,
    0, // RANKGEN START 04:00
    4,
    30, // RANKGEN FINISH 04:30
    -1,
    -1, // SERVER FROZE
    -1,
    -1, // SERVER RELEASE
    now.getUTCHours(),
    now.getUTCMinutes(),
  ];
  for (const val of fields) {
    w.writeU32(val >>> 0);
  }
  return w;
}

/**
 * Build `S->C 58` (`CChatStage::sub_4A8537` `0x004A8537` `"GachaponItemPrize%d"` / `"BasketItemPrize%d"`):
 * `[u32 gachaOrBasketShopId, u32 prizeShopItemId, str winnerNick, str extraDesc]`
 */
export function buildGachaponJackpotBroadcastPacketS2C58(
  gachaOrBasketShopId: number,
  prizeShopItemId: number,
  winnerNick: string,
  extraDesc = "",
): PacketWriter {
  const w = new PacketWriter(58);
  w.writeU32(gachaOrBasketShopId >>> 0);
  w.writeU32(prizeShopItemId >>> 0);
  w.writeStr(winnerNick);
  w.writeStr(extraDesc);
  return w;
}

/**
 * Build `S->C 67` (`CLobbyStage::sub_4C192A` `0x004C192A`):
 * `0` bytes -> clears `*(dword_929D6C + 128) = 0` and unlocks Lobby Shop/Market button `this + 2743`.
 */
export function buildLobbyBusyUnlockPacketS2C67(): PacketWriter {
  return new PacketWriter(67);
}

/**
 * Build `S->C 123` (`CStage::sub_4B956B` `0x004B956B` -> `sub_5ED2DC`):
 * `[u8 cnt, cnt × [u8 lpIdx, u8 statusVal]]`
 */
export function buildLocalPlayerFlagSyncPacketS2C123(
  entries: Array<{ lpIdx: number; statusVal: number }>,
): PacketWriter {
  const w = new PacketWriter(123);
  w.writeU8(entries.length & 0xff);
  for (const e of entries) {
    w.writeU8(e.lpIdx & 0xff);
    w.writeU8(e.statusVal & 0xff);
  }
  return w;
}

/**
 * Build `S->C 129` (`CExchangeStage::sub_55AA90` `0x0055AA90`):
 * `2 × CSlotAccessoryPacket` refreshing both traders' paperdoll avatars inside 1-on-1 Trade Stage (`Stage 18`).
 */
export function buildExchangeAccessoriesPacketS2C129(room: RoomModel): PacketWriter {
  const w = new PacketWriter(129);
  for (let j = 0; j < 2; j++) {
    writeSlotAccessoryPacket(w, room.slots[j]?.equippedItems ?? []);
  }
  return w;
}

/**
 * Build `S->C 133` (`CSessionStage::sub_4B722D` `0x004B722D`):
 * `8 × [u8 statA, u8 statB]` (`16` bytes fixed)
 */
export function buildSessionSlotStatsPacketS2C133(room: RoomModel): PacketWriter {
  const w = new PacketWriter(133);
  for (let j = 0; j < 8; j++) {
    const sl = room.slots[j];
    const winsMod = sl?.user ? sl.user.wins & 0xff : 0;
    const levelMod = sl?.user ? sl.user.level & 0xff : 0;
    w.writeU8(winsMod);
    w.writeU8(levelMod);
  }
  return w;
}

/**
 * Build `S->C 186` (`CStage::sub_4B93FD` `0x004B93FD` -> `sub_5ED36F`):
 * `[u32 localPlayerIdx, u32 pointValue]`
 */
export function buildLocalPlayerPointSyncPacketS2C186(
  localPlayerIdx: number,
  pointValue: number,
): PacketWriter {
  const w = new PacketWriter(186);
  w.writeU32(localPlayerIdx >>> 0);
  w.writeU32(pointValue >>> 0);
  return w;
}

/**
 * Build `S->C 187` (`CSessionStage::sub_4B72A9` `0x004B72A9` -> `sub_4B7272(::j, slotIdx, 1)`):
 * `[u8 captainSlotIdx]`
 */
export function buildCaptainSlotAssignPacketS2C187(captainSlotIdx: number): PacketWriter {
  const w = new PacketWriter(187);
  w.writeU8(captainSlotIdx & 0xff);
  return w;
}

/**
 * Build `S->C 188` (`CStage::sub_4B9DAB` `0x004B9DAB` -> `sub_5953FE` `0x005953FE` + `sub_594ECF`):
 * Avatar / Gift Storage Box Sync:
 * `[u8 lpCnt, lpCnt × [u32 itemCnt, itemCnt × [u32 itemUid, u8 state, u32 shopId, str senderOrCode, f64 expireVariantTime, u32 count, u8 flag]]]`
 */
export function buildAvatarStorageSyncPacketS2C188(
  perLocalPlayerItems: Array<
    Array<{
      itemUid: number;
      state?: number;
      shopItemId: number;
      senderOrCode: string;
      expireUnix: number;
      count: number;
      flag?: number;
    }>
  >,
): PacketWriter {
  const w = new PacketWriter(188);
  const capped = perLocalPlayerItems.slice(0, 2);
  w.writeU8(capped.length);
  for (const list of capped) {
    w.writeU32(list.length >>> 0);
    for (const it of list) {
      w.writeU32(it.itemUid >>> 0);
      w.writeU8((it.state ?? 1) & 0xff);
      w.writeU32(it.shopItemId >>> 0);
      w.writeStr(it.senderOrCode);
      w.writeVariantTime(it.expireUnix);
      w.writeU32(it.count >>> 0);
      w.writeU8((it.flag ?? 0) & 0xff);
    }
  }
  return w;
}

/**
 * Build `S->C 211` (`CStage::sub_4B987B` `0x004B987B` -> `2 × sub_55D805` `0x0055D805`):
 * Dual Limited-Stock Catalog Sync (`2 × [u32 catalogVer, u8 cnt, cnt × [u32 shopItemId, raw(16) SYSTEMTIME]]`).
 */
export function buildDualStockCatalogPacketS2C211(
  primaryCatalog: Array<{ shopItemId: number }>,
  secondaryCatalog: Array<{ shopItemId: number }> = [],
  catalogVer = 1,
): PacketWriter {
  const w = new PacketWriter(211);
  const sysTime = new Uint8Array(16);
  const dv = new DataView(sysTime.buffer);
  dv.setUint16(0, 2026, true); // wYear
  dv.setUint16(2, 12, true); // wMonth
  dv.setUint16(6, 31, true); // wDay
  dv.setUint16(8, 23, true); // wHour
  dv.setUint16(10, 59, true); // wMinute
  for (const list of [primaryCatalog, secondaryCatalog]) {
    const capped = list.slice(0, 32);
    w.writeU32(catalogVer >>> 0);
    w.writeU8(capped.length);
    for (const item of capped) {
      w.writeU32(item.shopItemId >>> 0);
      w.writeRaw(sysTime);
    }
  }
  return w;
}

/**
 * Build `S->C 220` (`CUserPageDialog::sub_544049` `0x00544049` -> `sub_49D0A6`):
 * Live 73×155 Paperdoll Avatar Renderer inside `CUserPageDialog` (`CMyPageDialogBase` opened via `C->S 289`):
 * `[u8(2), u8(0), u16 bomber, u8(1), u16 sex, u16 level, u8 hasCouple, u16 equipCnt, equipCnt × u32 shopItemId, u16(0)]`
 */
export function buildUserPagePaperdollPacketS2C220(
  acct: AccountModel,
  equippedShopIds: number[],
): PacketWriter {
  const w = new PacketWriter(220);
  w.writeU8(2);
  w.writeU8(0);
  w.writeU16(acct.defaultBomber & 0xffff);
  w.writeU8(1);
  w.writeU16(acct.sex & 0xffff);
  w.writeU16(acct.level & 0xffff);
  w.writeU8(acct.couplePartnerUid > 0 ? 1 : 0);
  w.writeU16(equippedShopIds.length & 0xffff);
  for (const shopId of equippedShopIds) {
    w.writeU32(shopId >>> 0);
  }
  w.writeU16(0);
  return w;
}

/**
 * Build `S->C 227` (`CChatStage::sub_4A7C9F` `0x004A7C9F` `"CantChangeZzangId"`):
 * `[u8 errFlag]`
 */
export function buildZzangChangeErrorPacketS2C227(errFlag = 1): PacketWriter {
  const w = new PacketWriter(227);
  w.writeU8(errFlag & 0xff);
  return w;
}

/**
 * Build `S->C 228 / 229 / 230` (`0x004A7DA0` `"PmChangedOngameNet"`, `0x004A7F72` `"PmChangedNormalFromZzang"`,
 * `0x004A8144` `"PmChangedNormal"`):
 * `[u8 errFlag(0=ok,1=err), str targetNick]`
 */
export function buildZzangModeResultPacketS2C228to230(
  opcode: 228 | 229 | 230,
  errFlag: number,
  targetNick: string,
): PacketWriter {
  const w = new PacketWriter(opcode);
  w.writeU8(errFlag & 0xff);
  w.writeStr(targetNick);
  return w;
}

/**
 * Build `S->C 233` (`CChatStage::sub_4A8CBB` `0x004A8CBB` `"SchoolZzang*"`):
 * `[str targetNick, u8 resultCode, u8 gradeCode]`
 */
export function buildSchoolZzangResultPacketS2C233(
  targetNick: string,
  resultCode = 2,
  gradeCode = 1,
): PacketWriter {
  const w = new PacketWriter(233);
  w.writeStr(targetNick);
  w.writeU8(resultCode & 0xff);
  w.writeU8(gradeCode & 0xff);
  return w;
}

/**
 * Build `S->C 240` (`CStage::sub_4A522B` `0x004A522B` -> `sub_4A4FBD` `0x004A4FBD`):
 * Top-3 Best-Friend / Zzang `UserSimpleInfo` Cards (`this + 8124`):
 * `[u8 cnt(0..3), cnt × [str nick, u8 sex, u8 bomber, u32 level, u16 grade, u32 guildId, u32 guildMark, u32 wins, u32 drawsAndLosses, u8 vipFlag, u16 rA, u16 rB, u16 rC, u16 rD]]`
 */
export function buildBestFriendCardsPacketS2C240(friends: AccountModel[]): PacketWriter {
  const w = new PacketWriter(240);
  const capped = friends.slice(0, 3);
  w.writeU8(capped.length);
  for (const f of capped) {
    w.writeStr(f.nickname);
    w.writeU8(f.sex & 0xff);
    w.writeU8(f.defaultBomber & 0xff);
    w.writeU32(f.level >>> 0);
    w.writeU16(Math.max(1, f.level) & 0xffff);
    w.writeU32(f.guildId >>> 0);
    w.writeU32(f.guildMark >>> 0);
    w.writeU32(f.wins >>> 0);
    w.writeU32((f.draws + f.losses) >>> 0);
    w.writeU8(f.vipFlag & 0xff);
    w.writeU16(1);
    w.writeU16(0);
    w.writeU16(0);
    w.writeU16(0);
  }
  return w;
}

/**
 * Build `S->C 260` (`CStage::sub_4BDBF5` `VSLOT+300` -> `CPrepareStage::sub_4D2D9E` `0x004D2D9E`):
 * `[u8 localPlayerIdx]` -> refreshes local player bomber in `CPrepareStage` and triggers `C->S 150`!
 */
export function buildStageLocalRefreshPacketS2C260(localPlayerIdx = 0): PacketWriter {
  const w = new PacketWriter(260);
  w.writeU8(localPlayerIdx & 0xff);
  return w;
}

/**
 * Build `S->C 265` (`CStage::sub_4BB408` `0x004BB408`):
 * `[u32 tokenA, str challengeLabel, u32 tokenB]` -> client automatically echoes `C->S 320 [u32 tokenA, str challengeLabel, u32 tokenB]`!
 */
export function buildSecurityEchoChallengePacketS2C265(
  tokenA: number,
  challengeLabel: string,
  tokenB: number,
): PacketWriter {
  const w = new PacketWriter(265);
  w.writeU32(tokenA >>> 0);
  w.writeStr(challengeLabel);
  w.writeU32(tokenB >>> 0);
  return w;
}

/**
 * Build `S->C 268` (`CStage::sub_4B9E20` `0x004B9E20` -> `sub_5832DB` `0x005832DB` `CPet` List Sync):
 * `[u8 lpCnt, lpCnt × [u32 petCnt, petCnt × [u32 petItemUid, u32 petShopId, u32 petExpOrLevel]]]`
 */
export function buildPetInventorySyncPacketS2C268(
  perLocalPlayerPets: Array<Array<{ petItemUid: number; petShopId: number; petExpOrLevel: number }>>,
): PacketWriter {
  const w = new PacketWriter(268);
  const capped = perLocalPlayerPets.slice(0, 2);
  w.writeU8(capped.length);
  for (const pets of capped) {
    w.writeU32(pets.length >>> 0);
    for (const p of pets) {
      w.writeU32(p.petItemUid >>> 0);
      w.writeU32(p.petShopId >>> 0);
      w.writeU32(p.petExpOrLevel >>> 0);
    }
  }
  return w;
}

/**
 * Build `S->C 283` (`CStage::sub_4BDA18` `0x004BDA18` Dynamic `this_4` Virtual Memory Check Engine):
 * `[u16 regionCnt, regionCnt × u32 addr, regionCnt × u32 byteLen, u32 vmSeed]`
 */
export function buildDynamicVmProbePacketS2C283(
  regions: Array<{ addr: number; byteLen: number }> = [],
  vmSeed = 0x20261203,
): PacketWriter {
  const w = new PacketWriter(283);
  w.writeU16(regions.length & 0xffff);
  for (const r of regions) {
    w.writeU32(r.addr >>> 0);
  }
  for (const r of regions) {
    w.writeU32(r.byteLen >>> 0);
  }
  w.writeU32(vmSeed >>> 0);
  return w;
}

/**
 * Build `S->C 289` (`CStage::sub_4BDBF5` `case 289` -> `sub_55F830(dword_92E704, stateFlag)`):
 * `[u8 stateFlag]`
 */
export function buildNexonModuleStatePacketS2C289(stateFlag = 1): PacketWriter {
  const w = new PacketWriter(289);
  w.writeU8(stateFlag & 0xff);
  return w;
}

// ============================================================================
// Wave 14 `CA.exe.c`-Verified Packet Builders
// (`S->C 5, 6, 11, 50, 52, 59, 61, 62, 125, 149, 175, 215, 264, 286` + `CUserItemMan` `S->C 63`)
// ============================================================================

/**
 * Build `S->C 5` (`CLoginStage::sub_566975` `0x00566975` Duplicate Login-ID Check Result for `C->S 3`):
 * In Taiwan (`CNation == 8`, `sub_5CDBF2(2) == 0`):
 *  - `status === 0`: sets `*(dword_92AF14 + 4600) = 1` (ID available in `CNewUserDlg`)
 *  - `status === 1`: `"ErrAlreadyId"`
 *  - `status === 2`: `"ErrInCheckingId"`
 */
export function buildCheckLoginIdResultPacketS2C5(status: 0 | 1 | 2): PacketWriter {
  const w = new PacketWriter(5);
  w.writeU8(status & 0xff);
  return w;
}

/**
 * Build `S->C 6` (`CLoginStage::sub_5690F0` `0x005690F0` Account Registration Result for `C->S 4`):
 * In Taiwan (`CNation == 8`, `sub_5CDBF2(2) == 0`):
 *  - `status === 0`: closes `CNewUserDlg` and opens `CNewUserSuccessDlg`
 *  - `status === 1`: `"ErrAlreadyId"`
 *  - `status === 2`: `"ErrInRegisteringId"`
 */
export function buildRegisterAccountResultPacketS2C6(status: 0 | 1 | 2): PacketWriter {
  const w = new PacketWriter(6);
  w.writeU8(status & 0xff);
  return w;
}

/**
 * Build `S->C 11` (`CLoginStage::sub_567B0F` `0x00567B0F` Extended Login Server Info & Notice Table):
 * Taiwan `perm(17) == 1` (`sub_5CEA88(17) != 0`):
 * `[str serverName, u16 valA, u16 valB, u16 valC, u8 perm17Mode(0), u16 noticeCnt, noticeCnt × [u8 colA, u8 noticeType, str text], u16 tailVal]`
 */
export function buildLoginServerInfoPacketS2C11(
  serverName: string,
  notices: Array<{ colA?: number; noticeType?: number; text: string }> = [],
  valA = 1,
  valB = 22,
  valC = 0,
): PacketWriter {
  const w = new PacketWriter(11);
  w.writeStr(serverName);
  w.writeU16(valA & 0xffff);
  w.writeU16(valB & 0xffff);
  w.writeU16(valC & 0xffff);
  // TW `perm(17) == 1` (`sub_5CEA88(17) != 0`): `n2 = 0` (no extra URLs/port needed)
  w.writeU8(0);
  w.writeU16(notices.length & 0xffff);
  for (const n of notices) {
    w.writeU8((n.colA ?? 0) & 0xff);
    w.writeU8((n.noticeType ?? 1) & 0xff);
    w.writeStr(n.text);
  }
  w.writeU16(0);
  return w;
}

/**
 * Build `S->C 50` (`CStage::sub_4BDBF5` `case 50` -> `sub_4A27CB(dword_92DB70)` `0x004A27CB` `CPermissionMan` Sync):
 * Loops until packet end reading `19`-byte records: `[u32 permGroupId, 15 × u8 permFlags]`.
 */
export function buildPermissionManSyncPacketS2C50(
  groups: Array<{ permGroupId: number; flags?: number[] }> = [{ permGroupId: 1 }],
): PacketWriter {
  const w = new PacketWriter(50);
  for (const g of groups) {
    w.writeU32(g.permGroupId >>> 0);
    for (let i = 0; i < 15; i++) {
      w.writeU8((g.flags?.[i] ?? 1) & 0xff);
    }
  }
  return w;
}

/**
 * Build `S->C 52` (`CSelectServerStage::sub_4B9D05` `0x004B9D05` Secondary Bonus Point Sync):
 * `[u32 localPlayerIdx, u32 bonusPt]`
 */
export function buildSelectServerBonusSyncPacketS2C52(
  localPlayerIdx: number,
  bonusPt: number,
): PacketWriter {
  const w = new PacketWriter(52);
  w.writeU32(localPlayerIdx >>> 0);
  w.writeU32(bonusPt >>> 0);
  return w;
}

/**
 * Build `S->C 59` (`CLoginStage::sub_565F02` `0x00565F02` Sub-Account / Password Reset Dialog Notice):
 * `[u8 status, str sysStrKeyOrMessage]`
 */
export function buildLoginAccountDialogNoticePacketS2C59(
  status: number,
  sysStrKeyOrMessage: string,
): PacketWriter {
  const w = new PacketWriter(59);
  w.writeU8(status & 0xff);
  w.writeStr(sysStrKeyOrMessage);
  return w;
}

/**
 * Build `S->C 61` (`CLoginStage::sub_567CCD` `0x00567CCD` Credential Recovery / Verify Result):
 *  - `status === 0` (`"ShowPasswd"`): `[u8(0), str loginId, str passwordOrHint]`
 *  - `status === 1`: `"NCNotExistUser"` `[u8(1)]`
 *  - `status === 2`: `"NCPWNotMatch"` `[u8(2)]`
 *  - `status === 7`: `"NCFailed"` `[u8(7)]`
 */
export function buildLoginFindPasswordResultPacketS2C61(
  status: 0 | 1 | 2 | 7,
  loginId = "",
  passwordOrHint = "",
): PacketWriter {
  const w = new PacketWriter(61);
  w.writeU8(status & 0xff);
  if (status === 0) {
    w.writeStr(loginId);
    w.writeStr(passwordOrHint);
  }
  return w;
}

/**
 * Build `S->C 62` (`CNewUserDlg::sub_494079` `0x00494079` SSN / Registration Pre-Check Result):
 * `[u8 status]` (`0` = valid, non-zero = `"ErrorCheckSSN"`).
 */
export function buildCheckSsnResultPacketS2C62(status = 0): PacketWriter {
  const w = new PacketWriter(62);
  w.writeU8(status & 0xff);
  return w;
}

/**
 * Build `S->C 63` (`CDownloadResourceStage::sub_5B2B2D` / `0x00598BEC` `dword_929C70` `CUserItemMan` Registry):
 * Populates `CUserItemMan` (`dword_929C70`) with BOTH the full Shop Catalog (`assetCodeId = shopItemId`)
 * AND all player-owned `UserItem`s so `sub_597E6F(dword_929C70, shopItemId)` resolves every unowned
 * shop thumbnail & paperdoll sprite (`sub_5890CC` / `sub_5971F6`)!
 */
export function buildCatalogAndInventoryUserItemManPacketS2C63(
  catalog: ShopCatalogItem[],
  ownedItems: UserItem[],
): PacketWriter {
  const w = new PacketWriter(63);
  const seenIds = new Set<number>();
  const merged: UserItem[] = [];

  for (const it of ownedItems) {
    seenIds.add(it.itemUid);
    merged.push(it);
  }
  for (const cat of catalog) {
    if (seenIds.has(cat.shopItemId)) continue;
    seenIds.add(cat.shopItemId);
    merged.push({
      itemUid: cat.shopItemId,
      itemCode: cat.itemCode,
      category: cat.category,
      count: Math.max(1, cat.defaultCount),
      expireUnix: 0,
      attrFlag: 1,
      memo: cat.displayName,
      durability: Math.max(0, cat.durationDays),
      equippedSlot: 0,
    });
  }

  w.writeU16(merged.length & 0xffff);
  for (const item of merged) {
    writeUserItem(w, item);
  }
  return w;
}

/**
 * Build `S->C 125` (`CGameStage` -> `sub_5ECBF0` `0x005ECBF0` Per-Slot Alive / Ready Timestamp Sync):
 * `[u8 slotIdx(0..11)]`
 */
export function buildGameSlotHeartbeatPacketS2C125(slotIdx: number): PacketWriter {
  const w = new PacketWriter(125);
  w.writeU8(Math.max(0, Math.min(11, slotIdx)) & 0xff);
  return w;
}

/**
 * Build `S->C 149` (`CGameStage::sub_4EB0BB` `0x004EB0BB` `CComponent` Dynamic Script Event Router):
 *  - This builder emits type 14 as `[u16(14), u8 triggerIdx, u8 stateCode]`.
 *    The stage-clear client finds an object, invokes its virtual parser, then
 *    peeks the saved byte. It also has branches for 2 and 3; object-specific
 *    payload requirements and actual reachability are not verified here.
 *  - This builder emits type 4 as `[u16(4), u16 triggerIdx, u16 stateCode]`.
 *    If the resolved object uses the rabbit parser and stateCode=4, that
 *    parser reads two more u16 and one u32. The short builder does not emit
 *    those fields; do not assume every type 4 object follows the same parser.
 */
export function buildGameComponentScriptPacketS2C149(
  componentTypeId: 4 | 14,
  triggerIdx: number,
  stateCode = 4,
): PacketWriter {
  const w = new PacketWriter(149);
  w.writeU16(componentTypeId);
  if (componentTypeId === 4) {
    w.writeU16(triggerIdx & 0xffff);
    w.writeU16(stateCode & 0xffff);
  } else {
    w.writeU8(triggerIdx & 0xff);
    w.writeU8(stateCode & 0xff);
  }
  return w;
}

/**
 * Build `S->C 175` (`CNetSyncMan::sub_57B430` `0x0057B430` -> `sub_57BC89` `0x0057BC89` Spawn Synced Game Object):
 *  - `classTypeId`: `1 = CGOInnerSoul`, `2 = CGOOuterSoul`, `3..5 = CScriptObject`
 *  - Wire layout: `[u16 objId, u8 ownerSlotIdx(0..11), u16 classTypeId, raw(20) initialState]` (`25` bytes)
 */
export function buildNetSyncSpawnObjectPacketS2C175(
  objId: number,
  ownerSlotIdx: number,
  classTypeId = 1,
  pixelX = 280,
  pixelY = 240,
): PacketWriter {
  const w = new PacketWriter(175);
  w.writeU16(objId & 0xffff);
  w.writeU8(Math.max(0, Math.min(11, ownerSlotIdx)) & 0xff);
  w.writeU16(classTypeId & 0xffff);
  const state20B = new Uint8Array(20);
  const dv = new DataView(state20B.buffer);
  dv.setUint16(0, pixelX & 0xffff, true);
  dv.setUint16(2, pixelY & 0xffff, true);
  dv.setUint32(4, 1, true);
  w.writeRaw(state20B);
  return w;
}

/**
 * Build `S->C 215` (`CShopStageNew::sub_53C550` `0x0053C550` -> `sub_58225F` `0x0058225F` Pet Delete Sync):
 * `[u32 petItemUid]` -> erases the `12`-byte `CPet` entry from `CShopStageNew` (`this + 69948`).
 */
export function buildPetDeleteSyncPacketS2C215(petItemUid: number): PacketWriter {
  const w = new PacketWriter(215);
  w.writeU32(petItemUid >>> 0);
  return w;
}

/**
 * Build `S->C 264` (`CChatStage::sub_4B0A63` `0x004B0FA0` -> `sub_5ED411` + `sub_4AC937` Bonus Gauge & Notice):
 * `[u8 localPlayerIdx, u8 gaugePercent(0..100), str msgOrSysKey, u8 useSysStrTable(0=rawText, 1=csysstr)]`
 */
export function buildChatBonusGaugeNoticePacketS2C264(
  localPlayerIdx: number,
  gaugePercent: number,
  msgOrSysKey: string,
  useSysStrTable = 0,
): PacketWriter {
  const w = new PacketWriter(264);
  w.writeU8(localPlayerIdx & 0xff);
  w.writeU8(Math.max(0, Math.min(100, gaugePercent)) & 0xff);
  w.writeStr(msgOrSysKey);
  w.writeU8(useSysStrTable & 0xff);
  return w;
}

/**
 * Build `S->C 134` (`CSessionStage::sub_4B7DF2` `0x004B7DF2` -> `j[2014]` Super Room Flag):
 * `[u8 superRoomFlag(0 | 1)]` -> toggles the Super Room crown/VIP badge (`this + 8814`) in `CPrepareStage`.
 */
export function buildSuperRoomFlagPacketS2C134(superRoomFlag: number): PacketWriter {
  const w = new PacketWriter(134);
  w.writeU8(superRoomFlag ? 1 : 0);
  return w;
}

/**
 * Build `S->C 149` (`CGameStage::sub_4EB0BB` `0x004EB0BB` -> `CRabbitCatchComponent::sub_523BE5` `0x00523BE5`
 * -> `CGORabbit::sub_522E6C` `0x00522E6C` Hopping Rabbit NPC Script Event):
 *  - `subOp === 1` (Hop Pattern `0..2`): `[u16(4), u16 rabbitObjId, u16(1), u16 colX, u16 rowY, u16 pattern]`
 *  - `subOp === 2 | 3 | 5` (Idle Land / Flee / Respawn): `[u16(4), u16 rabbitObjId, u16(subOp), u16 colX, u16 rowY]`
 *  - `subOp === 4` (Rabbit Caught + `CMapScriptRabbitCatch` callback): `[u16(4), u16 rabbitObjId, u16(4), u16 colX, u16 rowY, u32 catcherArg]`
 *  - `subOp === 6 | 7` (Reset Idle / Despawn from `CNetSyncMan`): `[u16(4), u16 rabbitObjId, u16(subOp)]`
 */
export function buildRabbitNpcScriptPacketS2C149(
  rabbitObjId: number,
  subOp: 1 | 2 | 3 | 4 | 5 | 6 | 7,
  colX = 0,
  rowY = 0,
  extraArg = 0,
): PacketWriter {
  const w = new PacketWriter(149);
  w.writeU16(4);
  w.writeU16(rabbitObjId & 0xffff);
  w.writeU16(subOp);
  if (subOp === 1) {
    w.writeU16(colX & 0xffff);
    w.writeU16(rowY & 0xffff);
    w.writeU16(extraArg & 0xffff);
  } else if (subOp === 2 || subOp === 3 || subOp === 5) {
    w.writeU16(colX & 0xffff);
    w.writeU16(rowY & 0xffff);
  } else if (subOp === 4) {
    w.writeU16(colX & 0xffff);
    w.writeU16(rowY & 0xffff);
    w.writeU32(extraArg >>> 0);
  }
  return w;
}

/**
 * Build `S->C 286` (`CChatStage::sub_4B0A63` `0x004B0EE0` -> `sub_5D9F21(dword_9299F0)` + `sub_4A9B50` `0B` Channel Greeting Refresh):
 * `[]` (`0` bytes).
 */
export function buildChatChannelGreetingPacketS2C286(): PacketWriter {
  return new PacketWriter(286);
}

// ============================================================================
// Wave 16 — Final CA.exe Closed-Set S->C Opcodes (14, 40..46, 55, 201, 287,
// 33 Guild-Emblem I16Dyn) reaching 242 / 242 (100%) implemented.
// ============================================================================

/**
 * Build a default Guild Emblem `CDataI16Dyn` (`0x0059A5AD`) 16×16 RGB565 payload
 * (`560` bytes exactly: frameCount=1, reserved=0, width=16, height=16, 28B rect,
 * pixelByteLen=512, 512B 16-bit pixels). The optional `pattern` tints the icon.
 */
export function buildGuildEmblemI16DynPayload(
  pattern: "blue" | "red" | "gold" | "green" = "blue",
): Uint8Array {
  const W = 16;
  const H = 16;
  const pixelByteLen = W * H * 2; // 512
  // CA.exe `CDataI16Dyn::sub_59A5AD` stream layout (560 bytes exactly):
  //  [u32LE frameCount(1)] @0 + [u32LE reserved(0)] @4 + [u32LE width(16)] @8 + [u32LE height(16)] @12
  //  + [28B LE rect(0,0,16,16,0,0,0)] @16..43 + [u32LE pixelByteLen(512)] @44 + [512B 16-bit pixels] @48..559
  const buf = new Uint8Array(560);
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  dv.setUint32(0, 1, true); // frameCount
  dv.setUint32(4, 0, true); // reserved
  dv.setUint32(8, W, true); // width
  dv.setUint32(12, H, true); // height
  // 28B rect (0,0,16,16,0,0,0) already zeroed at @16..43.
  dv.setUint32(44, pixelByteLen, true); // pixelByteLen
  const palettes: Record<string, [number, number, number]> = {
    blue: [16, 64, 200],
    red: [220, 32, 32],
    gold: [230, 190, 40],
    green: [32, 180, 70],
  };
  const [r8, g8, b8] = palettes[pattern] ?? palettes.blue!;
  for (let y = 0; y < H; y++) {
    for (let x = 0; x < W; x++) {
      // Simple radial emblem: brighter center, darker border corners.
      const dx = x - 7.5;
      const dy = y - 7.5;
      const dist = Math.sqrt(dx * dx + dy * dy) / 10.6;
      const k = 1 - Math.min(1, dist) * 0.75;
      const pr = Math.max(0, Math.min(255, (r8 * k) | 0));
      const pg = Math.max(0, Math.min(255, (g8 * k) | 0));
      const pb = Math.max(0, Math.min(255, (b8 * k) | 0));
      const r5 = (pr >> 3) & 0x1f;
      const g6 = (pg >> 2) & 0x3f;
      const b5 = (pb >> 3) & 0x1f;
      const rgb565 = (r5 << 11) | (g6 << 5) | b5;
      dv.setUint16(48 + (y * W + x) * 2, rgb565, true);
    }
  }
  return buf;
}

/**
 * Build `S->C 33` Guild Emblem (`CStage::sub_4B8D5F` `0x004B8D5F`):
 * `[u32 guildId, u16 markVer, u32 byteLen, CDataI16DynBytes]` where `CDataI16DynBytes`
 * is the `560B` uncompressed `CDataI16Dyn::sub_59A5AD` texture stream.
 */
export function buildGuildEmblemDynI16PacketS2C33(
  guildId: number,
  markVer: number,
  i16Payload: Uint8Array = buildGuildEmblemI16DynPayload(),
): PacketWriter {
  const w = new PacketWriter(33);
  w.writeU32(guildId >>> 0);
  w.writeU16(markVer & 0xffff);
  w.writeU32(i16Payload.byteLength >>> 0);
  w.writeRaw(i16Payload);
  return w;
}

/**
 * Build `S->C 14` / `S->C 55` no-op acks (`CStage::sub_4BDBF5` `0x004BDBF5` `0B`):
 * Both opcodes are bare ACKs the client expects after some `C->S` flows.
 */
export function buildNoopAckPacketS2C14(): PacketWriter {
  return new PacketWriter(14);
}
export function buildNoopAckPacketS2C55(): PacketWriter {
  return new PacketWriter(55);
}

/**
 * Build `S->C 40` (`0x005643A0` Maintenance / Notice):
 * `[zlib CISmartStream(str noticeMsg)]` — a compressed SmartStream container wrapping the notice text.
 */
export function buildMaintenanceNoticePacketS2C40(noticeMsg: string): PacketWriter {
  const w = new PacketWriter(40);
  const sw = new SmartStreamWriter();
  sw.writeStrLE(noticeMsg);
  w.writeRaw(sw.toContainer(true));
  return w;
}

export interface EKeyChallengeEntry {
  modeFlag: number; // 0 = OTP, 1 = password, 2 = both
  challengeSeed: number; // u32 LE challenge nonce echoed back by the client
}

/**
 * Build `S->C 41` (`0x0055FB0B` `CEKeyDlg` OTP Challenge ⇄ `C->S 32`):
 * `[u8 count, count × { u8 modeFlag, u32 challengeSeed }]`.
 */
export function buildEKeyChallengePacketS2C41(challenges: EKeyChallengeEntry[]): PacketWriter {
  const w = new PacketWriter(41);
  const count = Math.max(0, Math.min(255, challenges.length));
  w.writeU8(count);
  for (let i = 0; i < count; i++) {
    w.writeU8(challenges[i]!.modeFlag & 0xff);
    w.writeU32(challenges[i]!.challengeSeed >>> 0);
  }
  return w;
}

/**
 * Build `S->C 42` (`0x00561394` `CEKeyDlg` Verify Result ⇄ `C->S 33`):
 * `[u8 count, u16 code(0|1024|1025), if code==1024|1025: count × u8 needOtp]`.
 *  - `code === 0` : success
 *  - `code === 1024` : OTP required (each entry `needOtp` 0/1)
 *  - `code === 1025` : OTP + password required
 */
export function buildEKeyVerifyResultPacketS2C42(
  code: 0 | 1024 | 1025,
  needsOtp: number[] = [],
): PacketWriter {
  const w = new PacketWriter(42);
  const count = Math.max(0, Math.min(255, needsOtp.length));
  w.writeU8(count);
  w.writeU16(code & 0xffff);
  if (code === 1024 || code === 1025) {
    for (let i = 0; i < count; i++) {
      w.writeU8(needsOtp[i]! ? 1 : 0);
    }
  }
  return w;
}

/**
 * Build `S->C 43` (`0x00561689` `CEKeyDlg` Error):
 * `[u8 errCode]` (0 = ok, 1 = wrong OTP, 2 = wrong password, 3 = locked).
 */
export function buildEKeyErrorPacketS2C43(errCode = 0): PacketWriter {
  const w = new PacketWriter(43);
  w.writeU8(errCode & 0xff);
  return w;
}

/**
 * Build `S->C 44` (`0x00562D42` `CCheckSSN2Dlg` ID Check):
 * `[u8 status]` (0 = OK, 1 = ErrAlreadyId, 2 = ErrInCheckingId).
 */
export function buildIdCheckStatusPacketS2C44(status = 0): PacketWriter {
  const w = new PacketWriter(44);
  w.writeU8(status & 0xff);
  return w;
}

/**
 * Build `S->C 45` (`0x00562F8E` `CCheckSSN3Dlg` Register):
 * `[u8 status]` (0 = OK->CNewUserSuccessDlg, 1 = ErrAlreadyId, 2 = ErrInRegisteringId, 4 = ErrorAddSSN).
 */
export function buildRegisterStatusPacketS2C45(status = 0): PacketWriter {
  const w = new PacketWriter(45);
  w.writeU8(status & 0xff);
  return w;
}

/**
 * Build `S->C 46` (`0x00563359` `CCheckSSN4Dlg` Recover):
 * `[u8 status, if status==3: str verifyPw, str arg1, str arg2]`.
 *  - `status === 1` : ErrAlreadyId
 *  - `status === 2` : ErrInRegisteringId
 *  - `status === 3` : Success (carries recovered credentials)
 */
export function buildCredentialRecoveryResultPacketS2C46(
  status: number,
  verifyPw = "",
  arg1 = "",
  arg2 = "",
): PacketWriter {
  const w = new PacketWriter(46);
  w.writeU8(status & 0xff);
  if (status === 3) {
    w.writeStr(verifyPw);
    w.writeStr(arg1);
    w.writeStr(arg2);
  }
  return w;
}

/**
 * Build `S->C 201` (`0x0058C8EA` Billing Browser) — OPT-IN ONLY, NEVER emitted unsolicited:
 * `[str url]` opens the external billing / payment browser window.
 */
export function buildBillingBrowserPacketS2C201(url: string): PacketWriter {
  const w = new PacketWriter(201);
  w.writeStr(url);
  return w;
}

/**
 * Build `S->C 287` (`0x004B0A63` `CNexonClubDlg`) — OPT-IN ONLY, NEVER emitted unsolicited:
 * `[u8 mode]` opens the Nexon Club modal dialog (`0` = main, `1` = point history, `2` = recharge).
 */
export function buildNexonClubModalPacketS2C287(mode = 0): PacketWriter {
  const w = new PacketWriter(287);
  w.writeU8(mode & 0xff);
  return w;
}
