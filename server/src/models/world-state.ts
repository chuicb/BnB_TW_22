import type { ServerConfig } from "../config.ts";
import type { AssetManager } from "../assets/asset-manager.ts";
import type { GameDatabase } from "../db/database.ts";
import { PacketWriter } from "../crypto/packet-io.ts";
import { ServerPacketCodec } from "../net/tcp-framing.ts";
import type { MtUdpRelayServer } from "../net/udp-server.ts";
import {
  type AccountModel,
  type ActiveBomb,
  type ActiveMatchState,
  type ActiveMonster,
  type MatchSlotRuntime,
  type RoomModel,
  type RoomSlotState,
  StageId,
  buildAirplaneSupplyDropPacketS2C169,
  buildBonusCoinStagePacketS2C167,
  buildCaptainSlotAssignPacketS2C187,
  buildChannel2SmartStream,
  buildClusterDropPacketS2C151,
  buildColoredNoticePacketS2C249,
  buildFloorRleSyncPacketS2C173,
  buildGameComponentScriptPacketS2C149,
  buildKartStandingsPacketS2C164,
  buildLadderCancelPacketS2C119,
  buildLadderDisconnectAlertPacketS2C22,
  buildLadderWaitPacketS2C118,
  buildMarketExpiredNoticePacketS2C278,
  buildMatchTimerSyncPacketS2C174,
  buildNetSyncSpawnObjectPacketS2C175,
  buildNextStageTransitionPacketS2C168,
  buildReturnToPreparePacketS2C153,
  buildSessionSlotStatsPacketS2C133,
  buildSetPlayerPacket,
  buildStageTransitionPacketS2C166,
  buildSuperRoomFlagPacketS2C134,
  buildTimebombPacketS2C183,
  detectRoomGuildWar,
  isBulaGameMode,
  isCanonicalSurvivalGameMode,
  isCaptainGameMode,
  isEvent2004GameMode,
  isHedgehogGameMode,
  isKartGameMode,
  isRabbitGameMode,
  isStageClearGameMode,
  isSurvivalGameMode,
  isTimebombGameMode,
  recomputeRoomCaptains,
  writeRoomListEntryPacket,
} from "./types.ts";

export type ServerRole = "login" | "channel" | "shop";

export interface PacketLogEntry {
  ts: number;
  dir: "C->S" | "S->C";
  sessionId: number;
  role: ServerRole;
  opcode: number;
  len: number;
  user: string;
}

export class PlayerSession {
  public readonly sessionId: number;
  public readonly role: ServerRole;
  public readonly remoteIp: string;
  public readonly codec: ServerPacketCodec;
  public readonly connectedAtMs = Date.now();
  public lastActiveMs = Date.now();

  public accounts: AccountModel[] = []; // [0] = 1P, [1] = optional 2P
  public stageId: StageId = StageId.Login;
  public channelId = 0;
  public roomNo = 0;
  public shopTunnelOpen = false;
  public pendingMarketItemUid = 0;
  public pendingCoupleTargetUid = 0;
  public pendingCoupleRingType = 1;
  public giftNoticeAcked = false;
  public lastGachaponPreview: { itemIdx: number; slot: number } | null = null;
  public lastStageTelemetryAtMs = 0;
  public pendingGradeNotice: {
    title: string;
    newGrade: number;
    prevGrade: number;
    totalExp: number;
    gradeDelta: number;
    ladderPoint: number;
    ladderDelta: number;
    bonusLucci: number;
  } | null = null;
  public clientRegionCode = 0;
  public lastSecurityHash = 0;
  public lastSecurityEcho: { tokenA: number; label: string; tokenB: number } | null = null;
  public lastGamePongAtMs = 0;
  public packetsIn = 0;
  public packetsOut = 0;
  /** Set synchronously before requesting socket shutdown. */
  public disconnectRequested = false;

  private sendRawFn: (bytes: Uint8Array) => void;
  private closeFn: () => void;
  private onPacketSentLog?: (opcode: number, len: number) => void;

  constructor(
    sessionId: number,
    role: ServerRole,
    remoteIp: string,
    keyIndex: number,
    sendRawFn: (bytes: Uint8Array) => void,
    closeFn: () => void,
    onPacketSentLog?: (opcode: number, len: number) => void,
  ) {
    this.sessionId = sessionId;
    this.role = role;
    this.remoteIp = remoteIp;
    this.codec = new ServerPacketCodec();
    this.codec.keyIdx = keyIndex & 0x0f;
    this.sendRawFn = sendRawFn;
    this.closeFn = closeFn;
    this.onPacketSentLog = onPacketSentLog;
  }

  public get primaryAccount(): AccountModel | null {
    return this.accounts[0] ?? null;
  }

  public sendHandshake(publicIp: string): void {
    const frame = this.codec.createHandshake(publicIp, this.role === "shop" ? "shop" : "main");
    this.packetsOut++;
    this.onPacketSentLog?.(0, frame.length);
    this.sendRawFn(frame);
  }

  public sendPacket(writer: PacketWriter): void {
    const frame = this.codec.encodeS2C(writer);
    this.packetsOut++;
    this.onPacketSentLog?.(writer.opcode, frame.length);
    this.sendRawFn(frame);
  }

  /**
   * Send a Shop S->C packet (`17, 193, 194, 196, 197, 199, 200, 201, 203, 210, 224, 232, 235, 238`).
   * Verified in `CA.exe.c` (`0x004C86A2` + `0x005AA68F`): `S->C 263` is ONLY `[u8 directShopFlag, u32 fxstockHash]`;
   * all Shop S->C packets are dispatched directly on `CStage` / `CShopStageNew` without any outer tunnel wrapper!
   */
  public sendShopPacket(innerWriter: PacketWriter): void {
    this.sendPacket(innerWriter);
  }

  public disconnect(): void {
    if (this.disconnectRequested) return;
    this.disconnectRequested = true;
    this.closeFn();
  }
}

export interface SessionTokenRecord {
  uid: number;
  loginId: string;
  token: number;
  targetChannelId: number;
  issuedAtMs: number;
  /** Session that received S2C 4; not proof of channel authentication. */
  issuingSessionId: number | null;
  /** Issuance batch and ordered local accounts from one S2C 4 response. */
  batchId: number | null;
  batchUids: readonly number[] | null;
}

export class WorldState {
  public readonly config: ServerConfig;
  public readonly assets: AssetManager;
  public readonly db: GameDatabase;
  public loginUdp: MtUdpRelayServer | null = null;
  public channelUdp: MtUdpRelayServer | null = null;

  public readonly sessions = new Map<number, PlayerSession>();
  public readonly sessionsByUid = new Map<number, PlayerSession>();
  public readonly authTokensByLoginId = new Map<string, SessionTokenRecord>();
  public readonly roomsByChannel = new Map<number, Map<number, RoomModel>>();
  /** Pending 1-on-1 Exchange invites: `targetUid -> requesterUid` (`C->S 70` / `S->C 73` `"AskExYesOrNo"`). */
  public readonly pendingTradeInvites = new Map<number, number>();
  public readonly channel2Stream: Uint8Array;
  public serverNotice = "歡迎來到爆爆王台灣版 v22 伺服器！";
  public readonly packetLogs: PacketLogEntry[] = [];
  public readonly recentMegaphones: Array<{ ts: number; sender: string; message: string; megType: number }> = [];

  private nextSessionId = 1;
  private nextHandoffBatchId = 1;
  private nextRoomUid = 10001;
  private nextMatchId = 1;
  private tickTimer: ReturnType<typeof setInterval> | null = null;

  constructor(config: ServerConfig, assets: AssetManager, db: GameDatabase) {
    this.config = config;
    this.assets = assets;
    this.db = db;

    for (const ch of config.channels) {
      this.roomsByChannel.set(ch.id, new Map());
    }
    this.channel2Stream = buildChannel2SmartStream(config.channels);
    this.refreshShopCachesFromDb();
  }

  public refreshShopCachesFromDb(): void {
    const catalog = this.db.getShopCatalog();
    this.assets.rebuildShopCaches(
      catalog.map((it, idx) => ({
        shopItemId: it.shopItemId,
        category: it.category,
        itemName: it.itemCode, // +32: asset/item code string (`sub_588ED2`)
        assetCodeId: it.shopItemId, // +104: numeric asset/shop ref (`sub_594ECF` +24)
        bonusOrCount: Math.max(1, it.defaultCount),
        description: it.displayName, // +128: localized Traditional Chinese display name/desc
        priceCash: it.priceCash,
        priceLucci: it.priceLucci,
        durationDays: it.durationDays,
        minLevel: 1,
        stockRemain: 9999,
        saleBadge: 1,
        tabIndex: 0,
        stringTableId: 1,
        sortOrder: idx,
        flags: 1,
      })),
    );
  }

  public startTickLoop(): void {
    if (this.tickTimer) return;
    this.tickTimer = setInterval(() => {
      this.tickMatches(Date.now());
    }, 50);
  }

  public stopTickLoop(): void {
    if (this.tickTimer) {
      clearInterval(this.tickTimer);
      this.tickTimer = null;
    }
  }

  public logPacket(dir: "C->S" | "S->C", session: PlayerSession, opcode: number, len: number): void {
    this.packetLogs.push({
      ts: Date.now(),
      dir,
      sessionId: session.sessionId,
      role: session.role,
      opcode,
      len,
      user: session.primaryAccount?.nickname ?? "-",
    });
    if (this.packetLogs.length > 250) {
      this.packetLogs.splice(0, this.packetLogs.length - 250);
    }
  }

  public allocateSessionId(): number {
    return this.nextSessionId++;
  }

  public issueSessionToken(
    account: AccountModel, targetChannelId = 1, issuingSessionId: number | null = null,
    batch: { id: number; uids: readonly number[] } | null = null,
  ): number {
    // Protocol permits only a 32-bit field. A cryptographic generator avoids
    // Math.random's predictability, but this size, absent rate limits, expiry,
    // and one-time consumption are still insufficient for secure credentials.
    const random = new Uint32Array(1);
    do { crypto.getRandomValues(random); } while (random[0] === 0);
    const token = random[0]!;
    this.authTokensByLoginId.set(account.loginId.toLowerCase(), {
      uid: account.uid,
      loginId: account.loginId,
      token,
      targetChannelId,
      issuedAtMs: Date.now(),
      issuingSessionId,
      batchId: batch?.id ?? null,
      batchUids: batch ? [...batch.uids] : null,
    });
    return token;
  }

  /** Issue one batch for the ordered local accounts in a single S2C 4. */
  public issueSessionTokenBatch(accounts: AccountModel[], issuingSessionId: number): number[] {
    const batch = { id: this.nextHandoffBatchId++, uids: accounts.map((account) => account.uid) };
    return accounts.map((account) => this.issueSessionToken(account, 1, issuingSessionId, batch));
  }

  /** Exact comparison only; this does not expire or consume the record. */
  public verifySessionToken(loginId: string, token: number): SessionTokenRecord | null {
    const rec = this.authTokensByLoginId.get(loginId.toLowerCase());
    if (!rec || token === 0 || rec.token !== token) return null;
    return rec;
  }

  public getChannelSessions(channelId: number): PlayerSession[] {
    const res: PlayerSession[] = [];
    for (const s of this.sessions.values()) {
      if (s.channelId === channelId && s.primaryAccount) {
        res.push(s);
      }
    }
    return res;
  }

  public getLobbySessions(channelId: number): PlayerSession[] {
    return this.getChannelSessions(channelId).filter((s) => s.stageId === StageId.Lobby && s.roomNo === 0);
  }

  public getChannelUserCounts(): number[] {
    return this.config.channels.map((ch) => this.getChannelSessions(ch.id).length);
  }

  public broadcastLobby(channelId: number, writer: PacketWriter, excludeSessionId?: number): void {
    for (const s of this.getLobbySessions(channelId)) {
      if (s.sessionId !== excludeSessionId) {
        s.sendPacket(writer);
      }
    }
  }

  public broadcastRoom(room: RoomModel, writer: PacketWriter, excludeSessionId?: number): void {
    const notified = new Set<number>();
    for (const slot of room.slots) {
      if (slot.sessionId !== null && slot.sessionId !== excludeSessionId && !notified.has(slot.sessionId)) {
        notified.add(slot.sessionId);
        this.sessions.get(slot.sessionId)?.sendPacket(writer);
      }
    }
    for (const obsSid of room.observerSessionIds) {
      if (obsSid !== excludeSessionId && !notified.has(obsSid)) {
        notified.add(obsSid);
        this.sessions.get(obsSid)?.sendPacket(writer);
      }
    }
  }

  public applyUdpMovementSync(
    senderUid: number,
    slotIdx: number,
    pixelX: number,
    pixelY: number,
  ): void {
    const sess = this.sessionsByUid.get(senderUid);
    if (!sess || sess.channelId === 0 || sess.roomNo === 0) return;
    const room = this.roomsByChannel.get(sess.channelId)?.get(sess.roomNo);
    const match = room?.match;
    if (!match || match.finished) return;
    const rt = match.players.get(slotIdx);
    if (rt && rt.uid === senderUid) {
      rt.pixelX = Math.max(0, Math.min(match.width * 40, pixelX));
      rt.pixelY = Math.max(0, Math.min(match.height * 40, pixelY));
      this.checkKartCheckpointProgress(room, rt);
    }
  }

  public broadcastServerNotice(message: string): number {
    this.serverNotice = message;
    let delivered = 0;
    for (const s of this.sessions.values()) {
      if (!s.primaryAccount) continue;
      if (s.stageId === StageId.Lobby) {
        // CLobbyStage::sub_4C5CD4 (`[u8(0), u16(0), u8(0), str msg]`)
        const p32 = new PacketWriter(32);
        p32.writeU8(0);
        p32.writeU16(0);
        p32.writeU8(0);
        p32.writeStr(message);
        s.sendPacket(p32);

        const p21 = new PacketWriter(21);
        p21.writeStr(`[系統公告] : ${message}`);
        p21.writeU8(1);
        s.sendPacket(p21);
      } else if (s.stageId !== StageId.Login) {
        // CStage::sub_4BBAE1 (`[u8(0), str msg]`)
        const p32 = new PacketWriter(32);
        p32.writeU8(0);
        p32.writeStr(message);
        s.sendPacket(p32);
      }
      delivered++;
    }
    return delivered;
  }

  /**
   * Full-RGB Colored Chat / Server Notice (`CChatStage::sub_4A743C` `0x004A743C` `S->C 249`):
   * `[str message, u32 fgRgb, u32 bgRgb]`
   */
  public broadcastColoredNotice(message: string, fgRgb = 0x00ffff00, bgRgb = 0x00102040): number {
    const clean = message.trim();
    if (!clean) return 0;
    const pkt = buildColoredNoticePacketS2C249(clean, fgRgb, bgRgb);
    let delivered = 0;
    for (const s of this.sessions.values()) {
      if (s.stageId !== StageId.Login) {
        s.sendPacket(pkt);
        delivered++;
      }
    }
    return delivered;
  }

  /**
   * Reclaim expired UserMarket listings and send `S->C 278` (`CLobbyStage::sub_4C5863` `0x004C5863`
   * `"UMItemExpired1"` / `"UMItemExpired2"`) to online sellers.
   */
  public reclaimExpiredMarketListingsAndNotify(olderThanUnix: number, specificListingUid?: number): number {
    const reclaimed = this.db.expireMarketListings(olderThanUnix, specificListingUid);
    if (reclaimed.length === 0) return 0;
    const bySeller = new Map<number, { nick: string; shopItemIds: number[] }>();
    for (const entry of reclaimed) {
      const grp = bySeller.get(entry.sellerUid) ?? { nick: entry.sellerName, shopItemIds: [] };
      grp.shopItemIds.push(entry.shopItemId);
      bySeller.set(entry.sellerUid, grp);
    }
    for (const [sellerUid, grp] of bySeller.entries()) {
      const sellerSess = this.sessionsByUid.get(sellerUid);
      if (sellerSess && sellerSess.stageId !== StageId.Login) {
        sellerSess.sendPacket(buildMarketExpiredNoticePacketS2C278(grp.nick, grp.shopItemIds));
      }
    }
    return reclaimed.length;
  }

  /**
   * Cross-Channel Loudspeaker / Megaphone Broadcast (`S->C 77`, `0x004A9245` in `CChatStage`):
   * `[u8 megType, str formattedText]` (`"公告 : [${senderNick}] ${message}"` when `megType === 0`, or `"${senderNick} : ${message}"`).
   */
  public broadcastMegaphone(senderNick: string, message: string, megType = 1): number {
    const clean = message.trim();
    if (!clean) return 0;
    this.recentMegaphones.unshift({
      ts: Math.floor(Date.now() / 1000),
      sender: senderNick,
      message: clean,
      megType,
    });
    if (this.recentMegaphones.length > 30) {
      this.recentMegaphones.length = 30;
    }

    const formatted = megType === 0 ? `公告 : ${clean}` : `${senderNick} : ${clean}`;
    let delivered = 0;
    for (const s of this.sessions.values()) {
      if (!s.primaryAccount || s.stageId === StageId.Login) continue;
      const p77 = new PacketWriter(77);
      p77.writeU8(megType & 0xff);
      p77.writeStr(formatted);
      s.sendPacket(p77);
      delivered++;
    }
    return delivered;
  }

  public getRoomPeerUids(uid: number): number[] {
    const session = this.sessionsByUid.get(uid);
    if (!session || session.channelId === 0 || session.roomNo === 0) return [];
    const room = this.roomsByChannel.get(session.channelId)?.get(session.roomNo);
    if (!room) return [];
    const uids: number[] = [];
    for (const sl of room.slots) {
      if (sl.user) uids.push(sl.user.uid);
    }
    return uids;
  }

  public createRoom(
    hostSession: PlayerSession,
    title: string,
    password: string,
    gameMode: number,
    slotOpenFlags: number[],
    subRule: number,
    requestedMapId: number,
    isChatRoom = false,
  ): RoomModel | null {
    const channelRooms = this.roomsByChannel.get(hostSession.channelId);
    if (!channelRooms || !hostSession.primaryAccount) return null;

    let roomNo = 1;
    while (channelRooms.has(roomNo)) roomNo++;

    const mapData = this.assets.getMapById(requestedMapId) ?? this.assets.getDefaultMap();
    const totalSlots = isChatRoom ? 12 : 8;
    const slots: RoomSlotState[] = [];
    let maxPlayers = 0;
    for (let i = 0; i < totalSlots; i++) {
      const openFlag = slotOpenFlags[i] ?? 0;
      const isOpen = openFlag === 0 || i === 0;
      if (isOpen) maxPlayers++;
      slots.push({
        slotIdx: i,
        open: isOpen,
        sessionId: null,
        localPlayerIdx: 0,
        user: null,
        equippedItems: [],
        bomberId: 0,
        team: isChatRoom ? 0 : (i % 2) + 1,
        ready: false,
        isHost: false,
        isCaptain: false,
      });
    }

    // Place 1P (and optional 2P) into first open slots
    for (let lp = 0; lp < hostSession.accounts.length; lp++) {
      const acct = hostSession.accounts[lp]!;
      const targetSlot = slots.find((s) => s.open && s.user === null);
      if (!targetSlot) break;
      targetSlot.sessionId = hostSession.sessionId;
      targetSlot.localPlayerIdx = lp;
      targetSlot.user = acct;
      targetSlot.equippedItems = this.db.getEquippedItems(acct.uid);
      targetSlot.bomberId = acct.defaultBomber;
      targetSlot.team = isChatRoom ? 0 : (targetSlot.slotIdx % 2) + 1;
      targetSlot.isHost = lp === 0;
      targetSlot.ready = lp === 0; // Host is always ready
    }

    const chDef = this.config.channels.find((c) => c.id === hostSession.channelId);
    const channelCategory = chDef?.category ?? 0;
    const hostItems = this.db.getUserItems(hostSession.primaryAccount.uid);
    const isSuperRoom =
      hostSession.primaryAccount.vipFlag >= 2 ||
      hostItems.some((it) => {
        const c = it.itemCode.toLowerCase();
        return c.includes("superroom") || c.includes("super_room");
      });

    const room: RoomModel = {
      roomNo,
      roomUid: this.nextRoomUid++,
      channelId: hostSession.channelId,
      channelCategory,
      title: title || `${hostSession.primaryAccount.nickname} 的房間`,
      password,
      gameMode,
      subRule,
      mapId: isChatRoom ? requestedMapId : mapData.mapId,
      mapFileName: isChatRoom ? `CafeTheme_${requestedMapId}` : mapData.fileName,
      maxPlayers: Math.max(2, maxPlayers),
      inGame: false,
      hostSlot: 0,
      slots,
      observerSessionIds: new Set(),
      match: null,
      isChatRoom,
      isGuildWar: channelCategory === 77 ? true : undefined,
      isSuperRoom,
    };

    if (isCaptainGameMode(room.gameMode)) {
      recomputeRoomCaptains(room);
    }

    channelRooms.set(roomNo, room);
    const displayIdx = Math.max(0, roomNo - 1);

    // Notify ALL lobby sessions (including hostSession BEFORE stage transition so CLobbyStage::sub_4C1AC6(dispIdx) succeeds!)
    const entryPkt = writeRoomListEntryPacket(displayIdx, room);
    this.broadcastLobby(room.channelId, entryPkt);
    if (hostSession.stageId !== StageId.Lobby || hostSession.roomNo !== 0) {
      hostSession.sendPacket(entryPkt);
    }

    hostSession.roomNo = roomNo;
    hostSession.stageId = isChatRoom
      ? StageId.Chatting
      : gameMode === 15
        ? StageId.Practice
        : StageId.Prepare;
    for (const acct of hostSession.accounts) {
      this.channelUdp?.bindPlayerRoom(acct.uid, `${room.channelId}:${room.roomNo}`);
    }

    return room;
  }

  /**
   * Allocate a dedicated 2-slot 1-on-1 Item & Lucci Exchange Room (`CExchangeStage` `0x0055C714`):
   * Triggered when `responderSession` accepts `requesterSession`'s `C->S 70 [u8(0)]` trade invite.
   */
  public createExchangeRoom(
    requesterSession: PlayerSession,
    responderSession: PlayerSession,
  ): RoomModel | null {
    const channelRooms = this.roomsByChannel.get(requesterSession.channelId);
    if (!channelRooms || !requesterSession.primaryAccount || !responderSession.primaryAccount) {
      return null;
    }

    let roomNo = 1;
    while (channelRooms.has(roomNo)) roomNo++;

    const defaultMap = this.assets.getDefaultMap();
    const slots: RoomSlotState[] = [];
    for (let i = 0; i < 8; i++) {
      slots.push({
        slotIdx: i,
        open: i < 2,
        sessionId: null,
        localPlayerIdx: 0,
        user: null,
        equippedItems: [],
        bomberId: 0,
        team: i + 1,
        ready: false,
        isHost: false,
      });
    }

    const acctA = requesterSession.primaryAccount;
    slots[0]!.sessionId = requesterSession.sessionId;
    slots[0]!.user = acctA;
    slots[0]!.equippedItems = this.db.getEquippedItems(acctA.uid);
    slots[0]!.bomberId = acctA.defaultBomber;
    slots[0]!.isHost = true;
    slots[0]!.ready = true;

    const acctB = responderSession.primaryAccount;
    slots[1]!.sessionId = responderSession.sessionId;
    slots[1]!.user = acctB;
    slots[1]!.equippedItems = this.db.getEquippedItems(acctB.uid);
    slots[1]!.bomberId = acctB.defaultBomber;
    slots[1]!.isHost = false;
    slots[1]!.ready = false;

    const room: RoomModel = {
      roomNo,
      roomUid: this.nextRoomUid++,
      channelId: requesterSession.channelId,
      title: `${acctA.nickname} 與 ${acctB.nickname} 的交換室`,
      password: "",
      gameMode: 99,
      subRule: 0,
      mapId: defaultMap.mapId,
      mapFileName: defaultMap.fileName,
      maxPlayers: 2,
      inGame: false,
      hostSlot: 0,
      slots,
      observerSessionIds: new Set(),
      match: null,
      isExchange: true,
      exchangeState: {
        unlockedSlots: new Set(),
        confirmedSlots: new Set(),
        offers: new Map([
          [0, { lucci: 0, items: [] }],
          [1, { lucci: 0, items: [] }],
        ]),
      },
    };

    channelRooms.set(roomNo, room);
    requesterSession.roomNo = roomNo;
    requesterSession.stageId = StageId.Exchange;
    responderSession.roomNo = roomNo;
    responderSession.stageId = StageId.Exchange;
    return room;
  }

  public removeSessionFromRoom(
    session: PlayerSession,
    reason = 0,
    options: { settleMatchOnLeave?: boolean } = {},
  ): void {
    if (session.channelId === 0 || session.roomNo === 0) return;
    const channelRooms = this.roomsByChannel.get(session.channelId);
    const room = channelRooms?.get(session.roomNo);
    session.roomNo = 0;
    for (const acct of session.accounts) {
      this.channelUdp?.bindPlayerRoom(acct.uid, null);
    }
    if (!room || !channelRooms) return;

    room.observerSessionIds.delete(session.sessionId);

    const vacatedSlots: number[] = [];
    for (const sl of room.slots) {
      if (sl.sessionId === session.sessionId) {
        if (room.match) {
          const rt = room.match.players.get(sl.slotIdx);
          if (rt) {
            rt.alive = false;
            rt.trapped = false;
            rt.respawnAtMs = 0;
          }
        }
        sl.sessionId = null;
        sl.user = null;
        sl.equippedItems = [];
        sl.ready = false;
        sl.isHost = false;
        vacatedSlots.push(sl.slotIdx);
      }
    }

    if (room.isExchange) {
      // Verified in CA.exe.c (`0x00559DCC` case 11 `"ExLeaved"`): notify partner and close exchange room if empty
      if (room.exchangeState) {
        room.exchangeState.confirmedSlots.clear();
      }
      const remainingExchange = room.slots.filter((s) => s.user !== null);
      if (remainingExchange.length === 0) {
        channelRooms.delete(room.roomNo);
      } else {
        const p127 = new PacketWriter(127);
        p127.writeU8(11); // "ExLeaved"
        this.broadcastRoom(room, p127);
      }
      return;
    }

    const remainingHuman = room.slots.filter((s) => s.user !== null && !s.isAiBot);
    const remainingOccupied = room.slots.filter((s) => s.user !== null);
    if (remainingHuman.length === 0 || remainingOccupied.length === 0) {
      room.ladderQueued = false;
      channelRooms.delete(room.roomNo);
      // S->C 86 (`0x004C2722` -> `sub_4C20E9`): Room removed from lobby `[u16 dispIdx, u32 roomUid]`
      const rmPkt = new PacketWriter(86);
      rmPkt.writeU16(Math.max(0, room.roomNo - 1));
      rmPkt.writeU32(room.roomUid);
      this.broadcastLobby(room.channelId, rmPkt);
      return;
    }

    // Host migration if host left (or close 12-seat Café room via S->C 117 `0x004B609B` `"ChatRoomMasterExit"`)
    if (!room.slots.some((s) => s.isHost && s.user !== null)) {
      if (room.isChatRoom) {
        // Notify remaining Café guests via S->C 117 [] (`"ChatRoomMasterExit"`) and return them to Lobby
        this.broadcastRoom(room, new PacketWriter(117));
        for (const sl of room.slots) {
          if (sl.sessionId !== null) {
            const remSess = this.sessions.get(sl.sessionId);
            if (remSess) {
              remSess.roomNo = 0;
              remSess.stageId = StageId.Lobby;
            }
          }
        }
        channelRooms.delete(room.roomNo);
        const rmPkt = new PacketWriter(86);
        rmPkt.writeU16(Math.max(0, room.roomNo - 1));
        rmPkt.writeU32(room.roomUid);
        this.broadcastLobby(room.channelId, rmPkt);
        return;
      }
      const nextHost = remainingHuman[0] ?? remainingOccupied[0]!;
      nextHost.isHost = true;
      nextHost.ready = true;
      room.hostSlot = nextHost.slotIdx;
      const nextHostItems = nextHost.user ? this.db.getUserItems(nextHost.user.uid) : [];
      room.isSuperRoom =
        (nextHost.user?.vipFlag ?? 0) >= 2 ||
        nextHostItems.some((it) => {
          const c = it.itemCode.toLowerCase();
          return c.includes("superroom") || c.includes("super_room");
        });
      this.broadcastRoom(room, buildSuperRoomFlagPacketS2C134(room.isSuperRoom ? 1 : 0));
    }
    if (isCaptainGameMode(room.gameMode)) {
      recomputeRoomCaptains(room);
      for (const sl of room.slots) {
        if (sl.isCaptain && sl.user) {
          this.broadcastRoom(room, buildCaptainSlotAssignPacketS2C187(sl.slotIdx));
        }
      }
    }
    const newHostUid = room.slots[room.hostSlot]?.user?.uid ?? remainingHuman[0]!.user!.uid;

    // Broadcast S->C 103 (`[u8 vacatedSlot, u32 newHostUid, u8 reason]`) to room
    for (const vSlot of vacatedSlots) {
      const leavePkt = new PacketWriter(103);
      leavePkt.writeU8(vSlot);
      leavePkt.writeU32(newHostUid);
      leavePkt.writeU8(reason);
      this.broadcastRoom(room, leavePkt);
    }

    // If a Ladder-matched combatant disconnected mid-game (`S->C 22` `0x004BB98F` `"AlertLosingChannelConnection_Ladder"`):
    if (room.inGame && (room.ladderQueued || reason === 2)) {
      this.broadcastRoom(room, buildLadderDisconnectAlertPacketS2C22(1, 15));
    }

    // If an active match was running, re-check win condition immediately
    if (options.settleMatchOnLeave !== false && room.inGame && room.match && !room.match.finished) {
      this.checkMatchCompletion(room, Date.now());
    }
  }

  public removeSession(session: PlayerSession, options: { settleMatchOnLeave?: boolean } = {}): void {
    this.removeSessionFromRoom(session, 0, options);
    for (const acct of session.accounts) {
      if (this.sessionsByUid.get(acct.uid)?.sessionId === session.sessionId) {
        this.sessionsByUid.delete(acct.uid);
      }
    }
    this.sessions.delete(session.sessionId);
    for (const acct of session.accounts) {
      // A UID can be present in more than one TCP session (e.g. shop).
      // Keep its UDP endpoint until the last known session has gone away.
      const stillConnected = [...this.sessions.values()].some(other =>
        other.accounts.some(account => account.uid === acct.uid),
      );
      if (!stillConnected) {
        this.loginUdp?.removePeer(acct.uid);
        this.channelUdp?.removePeer(acct.uid);
      }
    }
  }

  public allocateMatchId(): number {
    return this.nextMatchId++;
  }

  /**
   * Authoritatively detonate one or more active water-bombs (4-way cross raycast, chain explosions,
   * soft-brick powerup drops, PvE monster damage + Boss Lucci bonus, Mount Blast Shield `S->C 142`,
   * and unmounted player water-bubble trapping `S->C 144` sub_op=2).
   * Shared by 20Hz fuse expiration (`tickMatches`) and `CGODart` (`S->C 145`) flying dart piercing!
   */
  public detonateBombsImmediate(room: RoomModel, initialBombs: ActiveBomb[], nowMs: number): void {
    const match = room.match;
    if (!match || match.finished || initialBombs.length === 0) return;

    const queue = [...initialBombs];
    const visitedBombIds = new Set<number>(queue.map((b) => b.bombUid));

    while (queue.length > 0) {
      const bomb = queue.shift()!;
      if (!match.bombs.has(bomb.bombUid)) continue;
      match.bombs.delete(bomb.bombUid);
      const ownerRt = match.players.get(bomb.ownerSlot);
      if (ownerRt && ownerRt.curBombsPlaced > 0) {
        ownerRt.curBombsPlaced--;
      }

      // Collect affected tiles (center + 4 cardinal directions clamped by hard/soft blocks)
      const flameTiles: Array<{ x: number; y: number }> = [{ x: bomb.tileX, y: bomb.tileY }];
      const dirs: Array<[number, number]> = [
        [0, -1],
        [0, 1],
        [-1, 0],
        [1, 0],
      ];
      for (const [dx, dy] of dirs) {
        for (let step = 1; step <= bomb.power; step++) {
          const nx = bomb.tileX + dx * step;
          const ny = bomb.tileY + dy * step;
          if (nx < 0 || ny < 0 || nx >= match.width || ny >= match.height) break;

          // Chain-detonate any other bomb on this ray!
          for (const other of match.bombs.values()) {
            if (other.tileX === nx && other.tileY === ny && !visitedBombIds.has(other.bombUid)) {
              visitedBombIds.add(other.bombUid);
              queue.push(other);
            }
          }

          const cellIdx = ny * match.width + nx;
          const blockVal = match.blockGrid[cellIdx] ?? 0xffffffff;
          const collision = this.assets.getTileCollisionType(blockVal);
          if (collision.kind === "hard") {
            break;
          }
          if (collision.kind === "soft") {
            // Soft destructible brick (`tileType === 2`): clear cell to 0xFFFFFFFF and stop ray propagation
            match.blockGrid[cellIdx] = 0xffffffff;
            // Deterministically spawn power-ups (`0=Bomb, 1=Potion, 2=Skate, 5=Dart, 6=OwlMount, 7=TurtleMount`)
            const hash = Math.imul(match.rngSeed ^ (cellIdx * 0x9e3779b1), 0x85ebca6b) >>> 0;
            if (hash % 100 < 58) {
              const roll = (hash >>> 8) % 100;
              const itemTypeId =
                roll < 28
                  ? 0 // Bomb
                  : roll < 54
                    ? 1 // Potion
                    : roll < 76
                      ? 2 // Skate
                      : roll < 88
                        ? 5 // Dart (`CGODart`)
                        : roll < 95
                          ? 6 // Owl Mount
                          : 7; // Turtle Mount
              match.drops.set(`${nx},${ny}`, {
                dropUid: cellIdx,
                tileX: nx,
                tileY: ny,
                itemTypeId,
              });
            }
            break;
          }
          if (collision.kind === "bush") {
            // Passable bush (`tileType === 3`, e.g. Plant02/Plant03): burn bush away and let flame pass through!
            match.blockGrid[cellIdx] = 0xffffffff;
          }
          // Destroy any exposed field item sitting on an open flame tile
          match.drops.delete(`${nx},${ny}`);
          flameTiles.push({ x: nx, y: ny });
        }
      }

      // Authoritatively damage any PvE monster standing on a flame tile!
      if (match.monsters.size > 0) {
        for (const mon of match.monsters.values()) {
          if (!mon.alive) continue;
          if (flameTiles.some((ft) => ft.x === mon.tileX && ft.y === mon.tileY)) {
            this.applyMonsterDamage(room, mon, 1, ownerRt);
            if (match.finished) return;
          }
        }
      }

      // Authoritatively hit any live untrapped player standing on a flame tile!
      for (const rt of match.players.values()) {
        if (!rt.alive || rt.trapped) continue;
        const pTileX = Math.floor(rt.pixelX / 40);
        const pTileY = Math.floor(rt.pixelY / 40);
        if (flameTiles.some((ft) => ft.x === pTileX && ft.y === pTileY)) {
          // Mount Blast Shield (`CA.exe` `0x004EB01C` `S->C 142`):
          // Riding an Owl/Turtle/UFO absorbs ONE bomb explosion, dismounts the player, and keeps them untrapped!
          if (rt.mountType > 0) {
            rt.mountType = 0;
            rt.spdStat = Math.max(5, rt.spdStat - 1);
            const p142 = new PacketWriter(142);
            p142.writeU8(rt.slotIdx & 0x0f);
            p142.writeU8(pTileX & 0xff);
            p142.writeU8(pTileY & 0xff);
            this.broadcastRoom(room, p142);
            continue;
          }

          // Active `ItemShield` / Needle Guard (`S->C 144` `0x3` -> `0xD` `0x004F267E` `case 0xDu`) absorbs ONE blast!
          if ((rt.shieldUntilMs ?? 0) > nowMs) {
            rt.shieldUntilMs = 0;
            const shieldOffPkt = new PacketWriter(144);
            shieldOffPkt.writeU8((0xd << 4) | (rt.slotIdx & 0x0f));
            shieldOffPkt.writeU16(rt.pixelX);
            shieldOffPkt.writeU16(rt.pixelY);
            this.broadcastRoom(room, shieldOffPkt);
            continue;
          }

          rt.trapped = true;
          rt.trappedSinceMs = nowMs;
          rt.trappedBySlot = bomb.ownerSlot;
          const trapPkt = new PacketWriter(144);
          trapPkt.writeU8((0x2 << 4) | (rt.slotIdx & 0x0f));
          trapPkt.writeU16(rt.pixelX);
          trapPkt.writeU16(rt.pixelY);
          trapPkt.writeU32(bomb.ownerSlot);
          trapPkt.writeU32(4500);
          this.broadcastRoom(room, trapPkt);

          // If the trapped player was carrying the Rabbit/Crown (`gameMode === 4 | 2`), transfer or drop it (`S->C 155`)!
          this.updateRabbitOnStateChange(room, rt.slotIdx, true, bomb.ownerSlot);
        }
      }

      // CBulaComponent (`0x004F9765` -> `sub_4F93D6` `S->C 179`): capture flame tiles for bomb owner!
      if (isBulaGameMode(room.gameMode, room.subRule, room.mapFileName) && flameTiles.length > 0) {
        const captured: Array<{ x: number; y: number }> = [];
        for (const ft of flameTiles) {
          const key = `${ft.x},${ft.y}`;
          if (match.bulaTerritory.get(key) !== bomb.ownerSlot) {
            match.bulaTerritory.set(key, bomb.ownerSlot);
            captured.push(ft);
          }
        }
        if (captured.length > 0) {
          const capped = captured.slice(0, 32);
          const p179 = new PacketWriter(179);
          p179.writeU8(bomb.ownerSlot & 0x0f);
          p179.writeU8(capped.length);
          for (const c of capped) {
            p179.writeU8(c.x & 0xff);
            p179.writeU8(c.y & 0xff);
          }
          p179.writeU8(10); // points per tile (`v6 = cnt * pts`)
          p179.writeU8(0); // bonus drop count
          this.broadcastRoom(room, p179);
        }
      }
    }
  }

  /**
   * Verified against `CSurvivalComponent::sub_507451` (`0x00507072` `S->C 152` & `0x0050676D` `S->C 159`):
   * Updates victim deaths/remainLives + killer killStreak, and in `CSurvivalComponent` (`gameMode === 10 | 1`) broadcasts
   * `S->C 152 [u8 victimSlot, u8 killerSlot, u8 victimDeaths, u8 killerKills, u8 killerStreak]`
   * and `S->C 159 [u8 victimSlot, u8 remainLives, u32 respawnDelayMs]`.
   */
  public emitSurvivalKillAndLives(
    room: RoomModel,
    victimRt: MatchSlotRuntime,
    killerRt: MatchSlotRuntime | undefined,
    respawnDelayMs: number,
  ): void {
    victimRt.deaths++;
    victimRt.killStreak = 0;
    if (victimRt.remainLives > 0) {
      victimRt.remainLives--;
    }
    if (killerRt && killerRt.slotIdx !== victimRt.slotIdx) {
      killerRt.killStreak++;
    }

    if (isSurvivalGameMode(room.gameMode)) {
      const kSlot = killerRt && killerRt.slotIdx !== victimRt.slotIdx ? killerRt.slotIdx & 0xff : 0xff;
      const p152 = new PacketWriter(152);
      p152.writeU8(victimRt.slotIdx & 0xff);
      p152.writeU8(kSlot);
      p152.writeU8(Math.min(255, victimRt.deaths));
      p152.writeU8(Math.min(99, killerRt ? killerRt.kills : 0));
      p152.writeU8(Math.min(99, killerRt ? killerRt.killStreak : 0));
      this.broadcastRoom(room, p152);

      const p159 = new PacketWriter(159);
      p159.writeU8(victimRt.slotIdx & 0xff);
      p159.writeU8(Math.min(255, victimRt.remainLives));
      p159.writeU32(Math.max(0, respawnDelayMs));
      this.broadcastRoom(room, p159);
    }
  }

  /**
   * Verified against `CRabbitCatchComponent::sub_523C6A` (`0x00523C6A` `S->C 155` `"Mp3/Rabbit_HurryUp"`):
   * `[u16 carrierSlot(0..7 | 0xFFFF=dropped), u16 dropPxY, u16 dropPxX, u16 scoreTeamIdx, u16 teamRabbitScore]`.
   */
  public updateRabbitOnStateChange(
    room: RoomModel,
    slotIdx: number,
    isTrappedOrDead: boolean,
    killerSlot?: number,
  ): void {
    const match = room.match;
    if (!match || match.finished || !isRabbitGameMode(room.gameMode, room.subRule, room.mapFileName)) return;
    const rt = match.players.get(slotIdx);
    if (!rt) return;

    if (isTrappedOrDead && match.rabbitCarrierSlot === slotIdx) {
      let nextCarrier = 0xffff;
      if (killerSlot !== undefined && killerSlot < 8 && killerSlot !== slotIdx) {
        const kRt = match.players.get(killerSlot);
        if (kRt && kRt.alive && !kRt.trapped) {
          nextCarrier = killerSlot;
        }
      }
      match.rabbitCarrierSlot = nextCarrier;
      match.rabbitDropPxX = rt.pixelX;
      match.rabbitDropPxY = rt.pixelY;

      const refRt = nextCarrier < 8 ? match.players.get(nextCarrier)! : rt;
      const teamKey = refRt.team > 0 ? refRt.team : refRt.slotIdx + 10;
      const uiTeamIdx = refRt.team > 0 ? Math.max(0, refRt.team - 1) : refRt.slotIdx;
      const curScore = match.rabbitTeamScores.get(teamKey) ?? 0;

      const p155 = new PacketWriter(155);
      p155.writeU16(nextCarrier);
      p155.writeU16(match.rabbitDropPxY);
      p155.writeU16(match.rabbitDropPxX);
      p155.writeU16(uiTeamIdx);
      p155.writeU16(curScore);
      this.broadcastRoom(room, p155);
      // This short type=4/state=4 packet omits the fields read by the rabbit
      // object's state=4 parser. Whether this ID resolves to that object and
      // path in the real client remains unverified; see the opcode catalog.
      this.broadcastRoom(
        room,
        buildGameComponentScriptPacketS2C149(4, nextCarrier < 8 ? nextCarrier : 0, 4),
      );
    } else if (!isTrappedOrDead && match.rabbitCarrierSlot === 0xffff && rt.alive && !rt.trapped) {
      if (
        Math.abs(rt.pixelX - match.rabbitDropPxX) <= 40 &&
        Math.abs(rt.pixelY - match.rabbitDropPxY) <= 40
      ) {
        match.rabbitCarrierSlot = slotIdx;
        const teamKey = rt.team > 0 ? rt.team : rt.slotIdx + 10;
        const uiTeamIdx = rt.team > 0 ? Math.max(0, rt.team - 1) : rt.slotIdx;
        const curScore = match.rabbitTeamScores.get(teamKey) ?? 0;

        const p155 = new PacketWriter(155);
        p155.writeU16(slotIdx);
        p155.writeU16(rt.pixelY);
        p155.writeU16(rt.pixelX);
        p155.writeU16(uiTeamIdx);
        p155.writeU16(curScore);
        this.broadcastRoom(room, p155);
        this.broadcastRoom(room, buildGameComponentScriptPacketS2C149(4, slotIdx, 4));
      }
    }
  }

  public applyMonsterDamage(
    room: RoomModel,
    mon: ActiveMonster,
    dmg: number,
    attackerRt?: MatchSlotRuntime,
  ): void {
    const match = room.match;
    if (!match || match.finished || !mon.alive) return;
    mon.hp = Math.max(0, mon.hp - Math.max(1, dmg));
    if (mon.hp === 0) {
      mon.alive = false;
      if (attackerRt) {
        attackerRt.kills++;
        const bonusLucci = mon.npcCode.toLowerCase().includes("boss") ? 500 : 150;
        const updatedAcct = this.db.addCurrency(attackerRt.uid, bonusLucci, 0, 0);
        if (updatedAcct) {
          const killerSess = this.sessionsByUid.get(attackerRt.uid);
          if (killerSess) {
            const idx = killerSess.accounts.findIndex((a) => a.uid === attackerRt.uid);
            if (idx >= 0) killerSess.accounts[idx] = updatedAcct;
          }
        }
        // Verified in CA.exe.c (`0x004AA868` case 8 `"BossKillLucciBonus"`):
        // `[u8(8), u16 lucciBonus, u8 killerSlotIdx, str monsterName]`
        const p120 = new PacketWriter(120);
        p120.writeU8(8);
        p120.writeU16(bonusLucci);
        p120.writeU8(attackerRt.slotIdx & 0x0f);
        p120.writeStr(mon.npcCode);
        this.broadcastRoom(room, p120);
      }
    }

    const anyAliveMonster = [...match.monsters.values()].some((m) => m.alive);
    if (!anyAliveMonster && !match.finished) {
      const p160 = new PacketWriter(160);
      p160.writeU8(match.stageNo);
      p160.writeU8(0); // S-Rank
      p160.writeU32(5000);
      this.broadcastRoom(room, p160);

      for (const rt of match.players.values()) {
        const p161 = new PacketWriter(161);
        p161.writeU8(rt.slotIdx);
        p161.writeU8(1);
        p161.writeU16(1004);
        p161.writeU16(0);
        p161.writeU32(300);
        this.broadcastRoom(room, p161);
      }
      const firstRt = attackerRt ?? [...match.players.values()][0];
      const winKey = firstRt ? (firstRt.team > 0 ? firstRt.team : firstRt.slotIdx + 10) : 1;
      this.settleMatch(room, winKey);
    }
  }

  private getSpiralCellCoord(width: number, height: number, index: number): { x: number; y: number } {
    let left = 0;
    let right = width - 1;
    let top = 0;
    let bottom = height - 1;
    let rem = index;
    while (left <= right && top <= bottom) {
      const topLen = right - left + 1;
      if (rem < topLen) return { x: left + rem, y: top };
      rem -= topLen;
      top++;
      if (top > bottom) break;

      const rightLen = bottom - top + 1;
      if (rem < rightLen) return { x: right, y: top + rem };
      rem -= rightLen;
      right--;
      if (left > right) break;

      const botLen = right - left + 1;
      if (rem < botLen) return { x: right - rem, y: bottom };
      rem -= botLen;
      bottom--;
      if (top > bottom) break;

      const leftLen = bottom - top + 1;
      if (rem < leftLen) return { x: left, y: bottom - rem };
      rem -= leftLen;
      left++;
    }
    return { x: Math.floor(width / 2), y: Math.floor(height / 2) };
  }

  // ==========================================================================
  // `CTimebombComponent` (`gameMode === 13`, `0x00509CA8` & `PTimebombServer` `S->C 183` `0x004379BA`)
  // ==========================================================================
  public startTimebombRoulette(room: RoomModel, nowMs = Date.now()): void {
    const match = room.match;
    if (!match || match.finished || !isTimebombGameMode(room.gameMode)) return;
    const living = [...match.players.values()].filter((p) => p.alive);
    if (living.length === 0) return;

    match.timebombState = 1; // Determining
    match.timebombHolderSlot = -1;
    match.timebombNextTransitionMs = nowMs + 2500;
    this.broadcastRoom(room, buildTimebombPacketS2C183(1));
  }

  public stopTimebombRoulette(room: RoomModel, nowMs = Date.now(), preferredSlot?: number): number {
    const match = room.match;
    if (!match || match.finished || !isTimebombGameMode(room.gameMode)) return -1;
    const living = [...match.players.values()].filter((p) => p.alive);
    if (living.length === 0) return -1;

    let chosen =
      preferredSlot !== undefined ? living.find((p) => p.slotIdx === preferredSlot) : undefined;
    if (!chosen) {
      const idx = ((match.rngSeed ^ (nowMs & 0xffff)) >>> 0) % living.length;
      chosen = living[idx]!;
    }

    match.timebombState = 3; // Determined
    match.timebombHolderSlot = chosen.slotIdx;
    match.timebombNextTransitionMs = nowMs + 12000; // 12s hot-potato fuse
    match.timebombLastPassMs = nowMs;
    this.broadcastRoom(room, buildTimebombPacketS2C183(2, chosen.slotIdx));
    return chosen.slotIdx;
  }

  public passTimebomb(room: RoomModel, newHolderSlot: number, nowMs = Date.now()): boolean {
    const match = room.match;
    if (!match || match.finished || !isTimebombGameMode(room.gameMode)) return false;
    if (nowMs - match.timebombLastPassMs < 150) return false;
    const targetRt = match.players.get(newHolderSlot);
    if (!targetRt || !targetRt.alive) return false;

    match.timebombState = 3;
    match.timebombHolderSlot = newHolderSlot;
    match.timebombLastPassMs = nowMs;
    this.broadcastRoom(room, buildTimebombPacketS2C183(3, newHolderSlot));
    return true;
  }

  public detonateTimebombHolder(room: RoomModel, nowMs = Date.now()): void {
    const match = room.match;
    if (!match || match.finished || !isTimebombGameMode(room.gameMode)) return;

    const holderSlot = match.timebombHolderSlot;
    match.timebombHolderSlot = -1;
    match.timebombState = 0;

    if (holderSlot >= 0) {
      const holderRt = match.players.get(holderSlot);
      if (holderRt && holderRt.alive) {
        holderRt.alive = false;
        holderRt.trapped = false;
        holderRt.mountType = 0;
        holderRt.deaths++;

        const diePkt = new PacketWriter(144);
        diePkt.writeU8((0x0 << 4) | (holderRt.slotIdx & 0x0f));
        diePkt.writeU16(holderRt.pixelX);
        diePkt.writeU16(holderRt.pixelY);
        diePkt.writeU8(0xff);
        diePkt.writeU8(2); // Timebomb explosion cause
        diePkt.writeU8(0);
        this.broadcastRoom(room, diePkt);
      }
    }

    this.checkMatchCompletion(room, nowMs);
    if (!match.finished) {
      const living = [...match.players.values()].filter((p) => p.alive);
      if (living.length >= 2) {
        this.startTimebombRoulette(room, nowMs);
      }
    }
  }

  // ==========================================================================
  // AI Computer Bots (`n2_3 === 2` `"AIName"`) & `S->C 166` Multi/Bonus Stage
  // ==========================================================================
  public addAiBotToRoom(room: RoomModel, preferredTeam?: number): RoomSlotState | null {
    if (room.inGame || room.isChatRoom || room.isExchange) return null;
    const targetSlot = room.slots.find((s) => s.open && s.user === null);
    if (!targetSlot) return null;

    const botUid = 900000 + room.roomUid * 10 + targetSlot.slotIdx;
    const botAcct: AccountModel = {
      uid: botUid,
      loginId: `aibot_${botUid}`,
      nickname: `AI電腦${targetSlot.slotIdx + 1}`,
      passwordHash: "",
      sex: targetSlot.slotIdx % 2,
      level: 10,
      grade: 5,
      exp: 1200,
      lucci: 5000,
      cash: 0,
      bonusPt: 0,
      wins: 10,
      draws: 2,
      losses: 5,
      ladderPoint: 1000,
      defaultBomber: (targetSlot.slotIdx + 2) % 8,
      vipFlag: 0,
      guildId: 0,
      guildName: "",
      guildMark: 0,
      couplePartnerUid: 0,
      couplePartnerName: "",
      coupleRingType: 0,
      bannedUntil: 0,
    };

    targetSlot.sessionId = null;
    targetSlot.localPlayerIdx = 0;
    targetSlot.user = botAcct;
    targetSlot.equippedItems = [];
    targetSlot.bomberId = botAcct.defaultBomber;
    targetSlot.team =
      preferredTeam !== undefined ? preferredTeam & 0x0f : (targetSlot.slotIdx % 2) + 1;
    targetSlot.ready = true;
    targetSlot.isHost = false;
    targetSlot.isAiBot = true;

    if (isCaptainGameMode(room.gameMode)) {
      recomputeRoomCaptains(room);
    }

    this.broadcastRoom(room, buildSetPlayerPacket(targetSlot, false));
    this.broadcastLobby(
      room.channelId,
      writeRoomListEntryPacket(Math.max(0, room.roomNo - 1), room),
    );
    return targetSlot;
  }

  /**
   * Enter Bonus Coin Stage (`S->C 166` Mode `1`, `CGameStage::sub_4F59E4` -> `CGOBonusGlyph` `0x004F588D`):
   * Client displays `"BONUS STAGE"` banner, loads `bonusMapId`, and replies `C->S 129 [u8(1)]`.
   */
  public triggerBonusStage(room: RoomModel, requestedBonusMapId?: number): boolean {
    const match = room.match;
    if (!room.inGame || !match || match.finished) return false;

    const bonusMap =
      (requestedBonusMapId ? this.assets.getMapById(requestedBonusMapId) : undefined) ??
      this.assets.getMapById(match.mapId) ??
      this.assets.getDefaultMap();

    match.inBonusStage = true;
    match.bonusReturnMapId = match.mapId;
    match.bonusStageAckSlots = new Set();
    match.rngSeed = ((match.rngSeed ^ 0x5bd1e995) >>> 0) || 0x13572468;

    const slotFlags: number[] = [];
    for (let i = 0; i < 8; i++) {
      const rt = match.players.get(i);
      slotFlags.push(rt && rt.alive ? 1 : 0);
    }

    this.broadcastRoom(
      room,
      buildStageTransitionPacketS2C166(1, match.rngSeed, bonusMap.mapId, slotFlags),
    );
    // Also broadcast authentic `S->C 167` (`CGameStage::sub_4EE4DF` `0x004EE4DF` `"Mp3/Bonus"` + `CGOBonusGlyph`)!
    this.broadcastRoom(
      room,
      buildBonusCoinStagePacketS2C167(match.rngSeed, [10, 50, 100]),
    );

    // Spawn 3 bonus Lucci Coin Bags (`CGOTileStaticLucci` `S->C 170` `0x004EAA9C`) in Bonus Stage!
    const midX = Math.max(1, Math.min(match.width - 2, Math.floor(match.width / 2)));
    const midY = Math.max(1, Math.min(match.height - 2, Math.floor(match.height / 2)));
    const coinCoords: Array<[number, number]> = [
      [Math.max(1, midX - 1), midY],
      [midX, midY],
      [Math.min(match.width - 2, midX + 1), midY],
    ];
    for (const [cx, cy] of coinCoords) {
      const dropUid = match.nextDropUid++;
      match.drops.set(`${cx},${cy}`, {
        dropUid,
        tileX: cx,
        tileY: cy,
        itemTypeId: 30, // Lucci Coin Bag
      });
      const p170 = new PacketWriter(170);
      p170.writeU8(1); // coin bag type
      p170.writeU8(0xf9); // world spawn
      p170.writeU32(dropUid);
      p170.writeU32(500); // 500 Lucci
      p170.writeU8(cx & 0xff);
      p170.writeU8(cy & 0xff);
      this.broadcastRoom(room, p170);
    }

    return true;
  }

  /**
   * Return from Bonus Coin Stage back to Main Stage (`S->C 166` Mode `0`, `sub_4F439E`).
   */
  public returnFromBonusStage(room: RoomModel): boolean {
    const match = room.match;
    if (!room.inGame || !match || match.finished || !match.inBonusStage) return false;
    match.inBonusStage = false;
    if (match.bonusReturnMapId !== undefined) {
      match.mapId = match.bonusReturnMapId;
    }
    match.rngSeed = ((match.rngSeed + 0x9e3779b9) >>> 0) || 0x24681357;
    this.broadcastRoom(room, buildStageTransitionPacketS2C166(0, match.rngSeed));
    return true;
  }

  /**
   * Advance Multi-Stage Cooperative Match to Stage `stageNo + 1`
   * (`S->C 166` Mode `2`, `CGameStage::sub_4F59E4` -> `CGOStageChangeGlyph` `0x004F574C` -> `C->S 130 [u8(1)]`).
   */
  public advanceNextStage(room: RoomModel, requestedNextMapId?: number): boolean {
    const match = room.match;
    if (!room.inGame || !match || match.finished) return false;

    const nextMap =
      (requestedNextMapId ? this.assets.getMapById(requestedNextMapId) : undefined) ??
      this.assets.getMapById(match.mapId) ??
      this.assets.getDefaultMap();

    match.inBonusStage = false;
    match.stageNo = Math.min(99, match.stageNo + 1);
    match.nextStageAckSlots = new Set();
    match.mapId = nextMap.mapId;
    match.mapFileName = nextMap.fileName;
    match.width = nextMap.width;
    match.height = nextMap.height;
    match.blockGrid = new Uint32Array(nextMap.blockGrid);
    match.bombs.clear();
    match.drops.clear();
    match.traps.clear();
    match.rngSeed = ((match.rngSeed ^ (match.stageNo * 0x85ebca6b)) >>> 0) || 0x11223344;

    // Respawn cooperative PvE monsters scaled to `match.stageNo`
    match.monsters.clear();
    if (isStageClearGameMode(room.gameMode, room.subRule, room.mapFileName)) {
      const monCount = Math.min(6, 1 + match.stageNo);
      for (let m = 1; m <= monCount; m++) {
        match.monsters.set(m, {
          monsterUid: m,
          npcCode: m === monCount ? `boss_stage_${match.stageNo}` : `mob_${m}`,
          tileX: Math.min(match.width - 2, 2 + m * 2),
          tileY: Math.min(match.height - 2, 2 + (m % 3) * 2),
          hp: m === monCount ? 2 + match.stageNo : 1,
          alive: true,
        });
      }
    }

    this.broadcastRoom(
      room,
      buildStageTransitionPacketS2C166(2, match.rngSeed, nextMap.mapId, match.stageNo),
    );
    // Also broadcast authentic `S->C 168` (`CGameStage::sub_4F4461` `0x004F4461` `CGOStageChangeGlyph` + `"Item/Shield"`)
    // and resync remaining match timer via `S->C 174` (`0x004EA592`)!
    this.broadcastRoom(
      room,
      buildNextStageTransitionPacketS2C168(match.rngSeed, match.stageNo, nextMap.mapId),
    );
    this.syncMatchTimer(room);
    return true;
  }

  /**
   * Resync remaining match clock via `S->C 174` (`CGameStage::sub_4EA592` `0x004EA592` `[u16 remainSeconds]`).
   */
  public syncMatchTimer(room: RoomModel, overrideSeconds?: number): boolean {
    const match = room.match;
    if (!room.inGame || !match || match.finished) return false;
    const elapsedSec = Math.floor((Date.now() - match.startedAtMs) / 1000);
    const remainSec =
      overrideSeconds !== undefined
        ? Math.max(0, Math.floor(overrideSeconds))
        : Math.max(0, match.durationSec - elapsedSec);
    if (overrideSeconds !== undefined) {
      match.durationSec = Math.max(1, elapsedSec + remainSec);
    }
    this.broadcastRoom(room, buildMatchTimerSyncPacketS2C174(remainSec));
    return true;
  }

  /**
   * Broadcast `S->C 173` (`CGameStage::sub_4EE764` `0x004EE764`) Floor RLE Layout Sync (`<= 100` cells).
   */
  public syncFloorRle(room: RoomModel, theme = 0): boolean {
    const match = room.match;
    if (!room.inGame || !match || match.finished) return false;
    const maxCells = Math.min(100, match.width * match.height);
    const kindToCode = (idx: number): number => {
      const k = this.assets.getTileCollisionType(match.blockGrid[idx] ?? 0xffffffff).kind;
      return k === "empty" ? 0 : k === "soft" ? 1 : k === "hard" ? 2 : 3;
    };
    const runs: Array<{ tileType: number; runLen: number }> = [];
    let idx = 0;
    while (idx < maxCells && runs.length < 32) {
      const col = kindToCode(idx);
      let len = 1;
      while (idx + len < maxCells && len < 255 && kindToCode(idx + len) === col) {
        len++;
      }
      runs.push({ tileType: col, runLen: len });
      idx += len;
    }
    this.broadcastRoom(room, buildFloorRleSyncPacketS2C173(match.width, match.height, theme, runs));
    return true;
  }

  /**
   * Trigger a Multi-Item Cluster Drop (`S->C 151` `CGameStage::sub_4F24A6` `0x004F24A6`) from map center / boss defeat.
   */
  public triggerClusterDrop(room: RoomModel, requestedCount = 3, itemAttrCode = 1): number {
    const match = room.match;
    if (!room.inGame || !match || match.finished) return 0;

    const candidates: Array<{ x: number; y: number }> = [];
    for (let y = 1; y < match.height - 1; y++) {
      for (let x = 1; x < match.width - 1; x++) {
        const idx = y * match.width + x;
        const col = this.assets.getTileCollisionType(match.blockGrid[idx] ?? 0xffffffff);
        if (col.kind === "empty" && !match.drops.has(`${x},${y}`)) {
          candidates.push({ x, y });
        }
      }
    }
    if (candidates.length === 0) return 0;

    const count = Math.max(1, Math.min(8, requestedCount, candidates.length));
    const spawned: Array<{ dropUid: number; rowY: number; colX: number }> = [];
    for (let i = 0; i < count; i++) {
      const pickIdx = (match.rngSeed + i * 13) % candidates.length;
      const cell = candidates.splice(pickIdx, 1)[0]!;
      const dropUid = Math.min(249, match.nextDropUid++);
      match.drops.set(`${cell.x},${cell.y}`, {
        dropUid,
        tileX: cell.x,
        tileY: cell.y,
        itemTypeId: itemAttrCode,
      });
      spawned.push({ dropUid, rowY: cell.y, colX: cell.x });
    }

    const srcPx = Math.floor((match.width * 40) / 2);
    const srcPy = Math.floor((match.height * 40) / 2);
    this.broadcastRoom(room, buildClusterDropPacketS2C151(srcPx, srcPy, itemAttrCode, spawned));
    return spawned.length;
  }

  /**
   * Transform an eliminated player into `CGOGhost` (`S->C 158` `0x004F13F5` `"RebirthToGhost"` `[u8 slotIdx]`)
   * when `room.ghostMode` is active.
   */
  public emitGhostRebirthIfEnabled(room: RoomModel, victimRt: MatchSlotRuntime): boolean {
    if (!room.ghostMode || victimRt.isGhost) return false;
    victimRt.isGhost = true;
    const p158 = new PacketWriter(158);
    p158.writeU8(victimRt.slotIdx & 0x0f);
    this.broadcastRoom(room, p158);
    // Also spawn `CGOInnerSoul` (`S->C 175` `0x0057B430` `classTypeId = 1`, `25` bytes)
    this.spawnNetSyncObjectS2C175(room, victimRt.slotIdx, 1, victimRt.pixelX, victimRt.pixelY);
    return true;
  }

  /**
   * Spawn a `CNetSyncMan` Synced Game Object (`S->C 175` `0x0057B430` -> `sub_57BC89` `0x0057BC89`):
   * `classTypeId`: `1 = CGOInnerSoul`, `2 = CGOOuterSoul`, `3..5 = CScriptObject`.
   */
  public spawnNetSyncObjectS2C175(
    room: RoomModel,
    ownerSlotIdx = 0,
    classTypeId = 1,
    pixelX = 280,
    pixelY = 240,
  ): boolean {
    if (!room.inGame || !room.match || room.match.finished) return false;
    const objId = (200 + (ownerSlotIdx & 0x0f) + room.match.players.size) & 0xffff;
    this.broadcastRoom(
      room,
      buildNetSyncSpawnObjectPacketS2C175(objId, ownerSlotIdx, classTypeId, pixelX, pixelY),
    );
    return true;
  }

  /**
   * Trigger an Airplane Supply Drop (`S->C 169` `CGameStage::sub_4F65C3` `0x004F65C3` -> `sub_458FED` `"Game/AirPlane1"`):
   * Finds empty passable tiles on `match`, spawns `ActiveFieldDrop`s, and broadcasts
   * `[u8 planeIdx, u32 dropTickMs, u8 cnt(1..15), cnt × [u8 colX, u8 rowY, u8 subType, u8 itemTypeId]]`.
   */
  public triggerAirplaneSupplyDrop(room: RoomModel, requestedCount = 4): number {
    const match = room.match;
    if (!room.inGame || !match || match.finished) return 0;

    const candidates: Array<{ x: number; y: number }> = [];
    for (let y = 1; y < match.height - 1; y++) {
      for (let x = 1; x < match.width - 1; x++) {
        const idx = y * match.width + x;
        const col = this.assets.getTileCollisionType(match.blockGrid[idx] ?? 0xffffffff);
        if (col.kind === "empty" && !match.drops.has(`${x},${y}`)) {
          candidates.push({ x, y });
        }
      }
    }
    if (candidates.length === 0) return 0;

    const event2004 = isEvent2004GameMode(room.gameMode, room.subRule, room.mapFileName);
    const pool = event2004 ? [24, 0, 1, 2, 24] : [0, 1, 2, 3, 5, 9];
    const targetCnt = Math.max(1, Math.min(15, Math.min(requestedCount, candidates.length)));
    const dropsOut: Array<{ colX: number; rowY: number; subType: number; itemTypeId: number }> = [];
    const step = Math.max(1, Math.floor(candidates.length / targetCnt));

    for (let i = 0; i < targetCnt; i++) {
      const pick = candidates[(i * step + ((match.airplaneDropCount ?? 0) * 3)) % candidates.length]!;
      const itemTypeId = pool[(i + (match.airplaneDropCount ?? 0)) % pool.length]!;
      const cellIdx = pick.y * match.width + pick.x;
      match.drops.set(`${pick.x},${pick.y}`, {
        dropUid: cellIdx,
        tileX: pick.x,
        tileY: pick.y,
        itemTypeId,
      });
      dropsOut.push({
        colX: pick.x,
        rowY: pick.y,
        subType: 0,
        itemTypeId,
      });
    }

    const planeIdx = (match.airplaneDropCount ?? 0) % 2;
    match.airplaneDropCount = (match.airplaneDropCount ?? 0) + 1;
    const dropTickMs = Math.max(0, Date.now() - match.startedAtMs) >>> 0;
    this.broadcastRoom(room, buildAirplaneSupplyDropPacketS2C169(planeIdx, dropTickMs, dropsOut));
    return dropsOut.length;
  }

  /**
   * `CKartComponent` (`0x005016B5`) + `CGOTileLap` (`TileInfo #616..#623` `LapTile01..04`) Lap Progression:
   * Advances `rt.kartNextCheckpoint` (`1 -> 2 -> 3 -> 4`), increments `rt.kartLap` on completing checkpoint 4,
   * and settles the race (`S->C 148`) when `rt.kartLap >= match.targetLaps`.
   */
  public checkKartCheckpointProgress(room: RoomModel, rt: MatchSlotRuntime): boolean {
    const match = room.match;
    if (!room.inGame || !match || match.finished || !rt.alive || rt.trapped) return false;
    if (!match.kartCheckpointTiles || match.kartCheckpointTiles.size === 0) return false;
    if (!isKartGameMode(room.gameMode, room.subRule, room.mapFileName)) return false;

    const colX = Math.max(0, Math.min(match.width - 1, Math.floor(rt.pixelX / 40)));
    const rowY = Math.max(0, Math.min(match.height - 1, Math.floor(rt.pixelY / 40)));
    const cp = match.kartCheckpointTiles.get(`${colX},${rowY}`);
    const expected = rt.kartNextCheckpoint ?? 1;
    if (cp !== expected) return false;

    if (cp < 4) {
      rt.kartNextCheckpoint = cp + 1;
      this.broadcastKartStandingsS2C164(room);
      return false;
    }

    // Completed all 4 checkpoints -> 1 full lap!
    rt.kartNextCheckpoint = 1;
    rt.kartLap = (rt.kartLap ?? 0) + 1;
    this.broadcastKartStandingsS2C164(room);
    const targetLaps = Math.max(1, match.targetLaps ?? room.targetLaps ?? 3);
    const racerNick = room.slots[rt.slotIdx]?.user?.nickname ?? `Slot#${rt.slotIdx + 1}`;
    const pLapChat = new PacketWriter(31);
    pLapChat.writeU8(0xff);
    pLapChat.writeU8(6);
    pLapChat.writeStr(`[競速] ${racerNick} 完成第 ${rt.kartLap}/${targetLaps} 圈！`);
    this.broadcastRoom(room, pLapChat);

    if (rt.kartLap >= targetLaps) {
      const winKey = rt.team > 0 ? rt.team : rt.slotIdx + 10;
      this.settleMatch(room, winKey);
      return true;
    }
    return false;
  }

  /**
   * Broadcast `S->C 164` (`0x004EE5E6` `17B` Live Kart Standings & Remaining-Lap HUD).
   */
  public broadcastKartStandingsS2C164(room: RoomModel): void {
    if (!room.match) return;
    this.broadcastRoom(room, buildKartStandingsPacketS2C164(room, room.match));
  }

  /**
   * Broadcast `S->C 153` (`0x004F2D1A`) to return players from `Stage 13: CGameStage`
   * back to `Stage 12: CPrepareStage` (or `Stage 19` Practice) after `S->C 148` settlement.
   */
  public sendReturnToPrepareS2C153(room: RoomModel): boolean {
    const match = room.match;
    if (!match || !match.finished || match.returnedToPrepareSent) return false;
    match.returnedToPrepareSent = true;
    for (const sl of room.slots) {
      if (sl.user) {
        sl.ready = sl.isHost || !!sl.isAiBot;
      }
      if (sl.sessionId !== null) {
        const sess = this.sessions.get(sl.sessionId);
        if (sess) sess.stageId = StageId.Prepare;
      }
    }
    this.broadcastRoom(room, buildReturnToPreparePacketS2C153(room));
    this.broadcastLobby(
      room.channelId,
      writeRoomListEntryPacket(Math.max(0, room.roomNo - 1), room),
    );
    return true;
  }

  /**
   * Resolve a NAT client's `uid` when a bare `MTUDPBase` movement datagram (`inner = [0x01, slotIdx, ...]`)
   * arrives before an explicit 8-byte Relay Header.
   */
  public resolveUdpSenderUidByAddrAndSlot(remoteAddr: string, senderSlot: number): number {
    for (const channelRooms of this.roomsByChannel.values()) {
      for (const room of channelRooms.values()) {
        if (!room.inGame || !room.match || room.match.finished) continue;
        const sl = room.slots[senderSlot];
        if (!sl?.user || sl.sessionId === null) continue;
        const sess = this.sessions.get(sl.sessionId);
        if (
          sess &&
          (sess.remoteIp === remoteAddr ||
            remoteAddr === "127.0.0.1" ||
            sess.remoteIp === "127.0.0.1")
        ) {
          return sl.user.uid;
        }
      }
    }
    return 0;
  }

  /**
   * `CStageClearComponent` (`0x0050F105` -> `sub_50EA21` `0x0050EA21`):
   * Broadcasts `S->C 150 []`; the reviewed stage-clear client may reply with
   * C->S 114 pairs of u8, while the current server parses pairs of u32. The
   * client data is not established to be authoritative. See opcode catalog.
   */
  public sendStageSyncProbeS2C150(room: RoomModel): boolean {
    if (!room.inGame || !room.match || room.match.finished) return false;
    const p150 = new PacketWriter(150);
    this.broadcastRoom(room, p150);
    return true;
  }

  /**
   * Live Match Network / Anti-Cheat Eviction (`S->C 190` `0x004EB8F8` `"BadNetwork"` & `S->C 191` `0x004EB97F` `"BannedByHack2"`).
   */
  public kickMatchPlayerByAntiCheatOrNetwork(
    room: RoomModel,
    targetSlotIdx: number,
    mode: "bad_network" | "hack",
  ): boolean {
    const sl = room.slots[targetSlotIdx];
    if (!sl || !sl.user) return false;
    if (mode === "bad_network") {
      if (sl.sessionId !== null) {
        const sess = this.sessions.get(sl.sessionId);
        if (sess) {
          sess.sendPacket(new PacketWriter(190));
        }
      }
    } else {
      const p191 = new PacketWriter(191);
      p191.writeU8(targetSlotIdx & 0x0f);
      this.broadcastRoom(room, p191);
    }
    if (room.match && !room.match.finished) {
      const rt = room.match.players.get(targetSlotIdx);
      if (rt && rt.alive) {
        rt.alive = false;
        rt.trapped = false;
        this.checkMatchCompletion(room, Date.now());
      }
    }
    return true;
  }

  // ==========================================================================
  // Authoritative 20Hz Match Simulation & Settlement (`S->C 144` / `S->C 148`)
  // ==========================================================================
  private tickMatches(nowMs: number): void {
    for (const channelRooms of this.roomsByChannel.values()) {
      for (const room of channelRooms.values()) {
        if (
          room.match?.finished &&
          !room.match.returnedToPrepareSent &&
          room.match.settledAtMs &&
          nowMs - room.match.settledAtMs >= 4500
        ) {
          this.sendReturnToPrepareS2C153(room);
        }
        if (!room.inGame || !room.match || room.match.finished) continue;
        const match = room.match;

        // 1. Authoritative Water-Bomb Fuse Expiration
        const dueBombs = [...match.bombs.values()].filter((b) => nowMs >= b.explodeAtMs);
        if (dueBombs.length > 0) {
          this.detonateBombsImmediate(room, dueBombs, nowMs);
          if (match.finished) continue;
        }

        const survivalMode = isSurvivalGameMode(room.gameMode, room.subRule, room.mapFileName);
        const rabbitMode = isRabbitGameMode(room.gameMode, room.subRule, room.mapFileName);
        const hedgehogMode = isHedgehogGameMode(room.gameMode);

        // 1b. AI Computer Bot Autonomous Step & Water-Bomb Placement (`rt.isAiBot`)
        for (const botRt of match.players.values()) {
          if (!botRt.isAiBot || !botRt.alive || botRt.trapped) continue;
          if (nowMs < (botRt.nextAiTickMs ?? 0)) continue;
          botRt.nextAiTickMs = nowMs + 850;

          const botTeamKey = botRt.team > 0 ? botRt.team : botRt.slotIdx + 10;
          const enemy = [...match.players.values()].find(
            (p) => p.alive && (p.team > 0 ? p.team : p.slotIdx + 10) !== botTeamKey,
          );
          if (!enemy) continue;

          const curTx = Math.max(1, Math.min(match.width - 2, Math.floor(botRt.pixelX / 40)));
          const curTy = Math.max(1, Math.min(match.height - 2, Math.floor(botRt.pixelY / 40)));
          const enTx = Math.floor(enemy.pixelX / 40);
          const enTy = Math.floor(enemy.pixelY / 40);
          const dx = Math.sign(enTx - curTx);
          const dy = Math.sign(enTy - curTy);

          let nextTx = curTx;
          let nextTy = curTy;
          if (dx !== 0) {
            const candIdx = curTy * match.width + (curTx + dx);
            if (this.assets.getTileCollisionType(match.blockGrid[candIdx] ?? 0xffffffff).kind === "empty") {
              nextTx = curTx + dx;
            }
          } else if (dy !== 0) {
            const candIdx = (curTy + dy) * match.width + curTx;
            if (this.assets.getTileCollisionType(match.blockGrid[candIdx] ?? 0xffffffff).kind === "empty") {
              nextTy = curTy + dy;
            }
          }
          botRt.pixelX = nextTx * 40 + 20;
          botRt.pixelY = nextTy * 40 + 20;

          const movePkt = new PacketWriter(144);
          movePkt.writeU8((0x1 << 4) | (botRt.slotIdx & 0x0f));
          movePkt.writeU16(botRt.pixelX);
          movePkt.writeU16(botRt.pixelY);
          movePkt.writeU8(dx < 0 ? 2 : dx > 0 ? 3 : dy < 0 ? 0 : 1);
          this.broadcastRoom(room, movePkt);

          const dist = Math.abs(enTx - nextTx) + Math.abs(enTy - nextTy);
          if (dist <= 2 && botRt.curBombsPlaced === 0) {
            const occupiedBomb = [...match.bombs.values()].some(
              (b) => b.tileX === nextTx && b.tileY === nextTy,
            );
            if (!occupiedBomb) {
              const bombUid = match.nextBombUid++;
              botRt.curBombsPlaced++;
              match.bombs.set(bombUid, {
                bombUid,
                ownerSlot: botRt.slotIdx,
                ownerUid: botRt.uid,
                tileX: nextTx,
                tileY: nextTy,
                power: botRt.pwrStat,
                flags: 0,
                placedAtMs: nowMs,
                explodeAtMs: nowMs + 2700,
              });
              const p138 = new PacketWriter(138);
              p138.writeU8(botRt.slotIdx);
              p138.writeU32(bombUid);
              p138.writeU32(botRt.uid);
              p138.writeU32((nowMs - match.startedAtMs) >>> 0);
              p138.writeU8(nextTx);
              p138.writeU8(nextTy);
              p138.writeU8(botRt.pwrStat);
              p138.writeU8(0);
              p138.writeU16(2700);
              p138.writeU16(0);
              p138.writeU8(0);
              this.broadcastRoom(room, p138);
            }
          }
        }

        // 2. Water-bubble suffocation timeout (4500 ms) -> authoritative PlayerDie (`S->C 144` sub_op=0)
        for (const rt of match.players.values()) {
          if (hedgehogMode && rt.alive && rt.trapped && !rt.isHedgehog) {
            // `CHedgehogComponent` (`gameMode === 11`, `0x004FFB32` + `CGOHedgehog` `0x005005D5`):
            // Mark player as Hedgehog-transformed while trapped!
            rt.isHedgehog = true;
          }
          if (rt.alive && rt.trapped && nowMs - rt.trappedSinceMs >= 4500) {
            rt.alive = false;
            rt.trapped = false;
            rt.mountType = 0;
            const killerRt = match.players.get(rt.trappedBySlot);
            if (killerRt && killerRt.slotIdx !== rt.slotIdx) {
              killerRt.kills++;
            }
            const diePkt = new PacketWriter(144);
            diePkt.writeU8((0x0 << 4) | (rt.slotIdx & 0x0f));
            diePkt.writeU16(rt.pixelX);
            diePkt.writeU16(rt.pixelY);
            diePkt.writeU8(rt.trappedBySlot & 0xff);
            diePkt.writeU8(0); // natural bubble pop cause
            diePkt.writeU8(0); // drop_cnt = 0
            this.broadcastRoom(room, diePkt);

            this.emitSurvivalKillAndLives(room, rt, killerRt, survivalMode ? 2500 : 0);
            this.updateRabbitOnStateChange(room, rt.slotIdx, true, rt.trappedBySlot);

            // Rebirth Mode (`gameMode === 10 | 1` 復活戰) & Rabbit-Catch Mode (`gameMode === 4 | 2` 抓兔皇冠戰): schedule respawn!
            if (survivalMode) {
              if (killerRt && killerRt.kills >= 5) {
                const winKey = killerRt.team > 0 ? killerRt.team : killerRt.slotIdx + 10;
                this.settleMatch(room, winKey);
                break;
              }
              rt.respawnAtMs = nowMs + 2500;
            } else if (rabbitMode) {
              rt.respawnAtMs = nowMs + 2500;
            } else {
              this.emitGhostRebirthIfEnabled(room, rt);
            }
          } else if (
            !rt.alive &&
            (survivalMode || rabbitMode) &&
            rt.respawnAtMs > 0 &&
            nowMs >= rt.respawnAtMs
          ) {
            // Execute Rebirth / Rabbit-Catch Mode Respawn (`S->C 156` `0x004ECDDB` + `S->C 157` `0x004ECEF0`)
            rt.alive = true;
            rt.trapped = false;
            rt.respawnAtMs = 0;
            const spawnIdx = rt.slotIdx & 0x07;
            const cornerX = spawnIdx % 2 === 0 ? 1 : Math.max(1, match.width - 2);
            const cornerY = spawnIdx < 2 ? 1 : Math.max(1, match.height - 2);
            rt.pixelX = cornerX * 40 + 20;
            rt.pixelY = cornerY * 40 + 20;

            const p156 = new PacketWriter(156);
            p156.writeU8(spawnIdx);
            p156.writeU8(rt.slotIdx & 0x0f);
            this.broadcastRoom(room, p156);

            const p157 = new PacketWriter(157);
            p157.writeU8(rt.slotIdx & 0x0f);
            this.broadcastRoom(room, p157);
          }
        }
        if (match.finished) continue;

        // 2a. Periodic Airplane Supply Drop (`S->C 169` `"Game/AirPlane1"`) when `room.airplaneEvent` is enabled
        if (
          room.airplaneEvent &&
          (match.nextAirplaneDropMs ?? 0) > 0 &&
          nowMs >= (match.nextAirplaneDropMs ?? 0)
        ) {
          this.triggerAirplaneSupplyDrop(room, 4);
          match.nextAirplaneDropMs = nowMs + 20000;
        }

        // 2b. Rabbit-Catch / Crown Mode (`gameMode === 4 | 2`, `CRabbitCatchComponent::sub_523C6A` `S->C 155`):
        // Accumulate carrier team score (`+25` pts/sec -> `100` pts wins match, triggering `"Mp3/Rabbit_HurryUp"`)!
        if (rabbitMode && match.rabbitCarrierSlot < 8) {
          const wholeSec = Math.floor((nowMs - match.startedAtMs) / 1000);
          if (wholeSec > match.lastRabbitTickSec) {
            match.lastRabbitTickSec = wholeSec;
            const carrierRt = match.players.get(match.rabbitCarrierSlot);
            if (carrierRt && carrierRt.alive && !carrierRt.trapped) {
              const teamKey = carrierRt.team > 0 ? carrierRt.team : carrierRt.slotIdx + 10;
              const uiTeamIdx = carrierRt.team > 0 ? Math.max(0, carrierRt.team - 1) : carrierRt.slotIdx;
              const newScore = (match.rabbitTeamScores.get(teamKey) ?? 0) + 25;
              match.rabbitTeamScores.set(teamKey, newScore);

              const p155 = new PacketWriter(155);
              p155.writeU16(match.rabbitCarrierSlot);
              p155.writeU16(carrierRt.pixelY);
              p155.writeU16(carrierRt.pixelX);
              p155.writeU16(uiTeamIdx);
              p155.writeU16(newScore);
              this.broadcastRoom(room, p155);

              if (newScore >= 100) {
                this.settleMatch(room, teamKey);
                continue;
              }
            }
          }
        }

        // 2c. Hot-Potato Timebomb Mode (`gameMode === 13`, `CTimebombComponent` `S->C 183`):
        if (isTimebombGameMode(room.gameMode) && match.timebombNextTransitionMs > 0 && nowMs >= match.timebombNextTransitionMs) {
          if (match.timebombState === 0) {
            this.startTimebombRoulette(room, nowMs);
          } else if (match.timebombState === 1 || match.timebombState === 2) {
            this.stopTimebombRoulette(room, nowMs);
          } else if (match.timebombState === 3) {
            this.detonateTimebombHolder(room, nowMs);
          }
          if (match.finished) continue;
        }

        // 3. Sudden Death Spiral Falling Blocks (`S->C 154` `0x004ECD11`: `[u8 colX, u8 rowY, u8 nibbles]`)
        const elapsedSec = (nowMs - match.startedAtMs) / 1000;
        if (elapsedSec >= match.suddenDeathSec && elapsedSec < match.durationSec) {
          const totalCells = match.width * match.height;
          const desiredBlocks = Math.min(
            Math.max(0, totalCells - 25),
            Math.floor((elapsedSec - match.suddenDeathSec) * 3) + 1,
          );
          while (match.suddenDeathIndex < desiredBlocks) {
            const { x: sx, y: sy } = this.getSpiralCellCoord(
              match.width,
              match.height,
              match.suddenDeathIndex++,
            );
            const cellIdx = sy * match.width + sx;
            match.blockGrid[cellIdx] = 3; // Indestructible Sudden-Death HardWall (`tileInfos[3].tileType === 1`)
            match.drops.delete(`${sx},${sy}`);

            const p154 = new PacketWriter(154);
            p154.writeU8(sx & 0xff);
            p154.writeU8(sy & 0xff);
            p154.writeU8(0x11);
            this.broadcastRoom(room, p154);

            for (const rt of match.players.values()) {
              if (!rt.alive) continue;
              if (Math.floor(rt.pixelX / 40) === sx && Math.floor(rt.pixelY / 40) === sy) {
                rt.alive = false;
                rt.trapped = false;
                const diePkt = new PacketWriter(144);
                diePkt.writeU8((0x0 << 4) | (rt.slotIdx & 0x0f));
                diePkt.writeU16(rt.pixelX);
                diePkt.writeU16(rt.pixelY);
                diePkt.writeU8(0xff);
                diePkt.writeU8(1);
                diePkt.writeU8(0);
                this.broadcastRoom(room, diePkt);
              }
            }
          }
        }

        // 4. Match timeout or team elimination check
        if (elapsedSec >= match.durationSec) {
          if (survivalMode) {
            // Rebirth Mode timeout: team/player with highest kills wins!
            let bestKills = 0;
            let bestTeam = 0;
            const killsByTeam = new Map<number, number>();
            for (const p of match.players.values()) {
              const tk = p.team > 0 ? p.team : p.slotIdx + 10;
              const sum = (killsByTeam.get(tk) ?? 0) + p.kills;
              killsByTeam.set(tk, sum);
              if (sum > bestKills) {
                bestKills = sum;
                bestTeam = tk;
              } else if (sum === bestKills) {
                bestTeam = 0;
              }
            }
            this.settleMatch(room, bestTeam);
          } else {
            this.settleMatch(room, 0); // Draw on timeout
          }
        } else {
          this.checkMatchCompletion(room, nowMs);
        }
      }
    }
  }

  public checkMatchCompletion(room: RoomModel, _nowMs: number): void {
    const match = room.match;
    if (!match || match.finished) return;

    // Practice mode or PvE Cooperative Monster mode (all humans on same team)
    if (isStageClearGameMode(room.gameMode) && match.monsters.size > 0) {
      const alivePlayers = [...match.players.values()].filter((p) => p.alive);
      if (alivePlayers.length === 0) {
        this.settleMatch(room, 0); // All players wiped out by monsters
      }
      return;
    }

    // Practice mode (1 player solo) only ends when player dies or exits
    if (match.players.size === 1) {
      const sole = [...match.players.values()][0]!;
      if (!sole.alive) {
        this.settleMatch(room, 0);
      }
      return;
    }

    // Captain Mode (`CCaptainComponent` `gameMode === 12` 隊長擒王模式):
    // Even if enemy minions remain alive, popping the enemy team's Captain immediately ends the match!
    if (isCaptainGameMode(room.gameMode)) {
      const aliveCaptainTeams = new Set<number>();
      for (const p of match.players.values()) {
        if (p.alive && p.isCaptain) {
          aliveCaptainTeams.add(p.team > 0 ? p.team : p.slotIdx + 10);
        }
      }
      if (aliveCaptainTeams.size === 0) {
        this.settleMatch(room, 0);
        return;
      }
      if (aliveCaptainTeams.size === 1) {
        this.settleMatch(room, [...aliveCaptainTeams][0]!);
        return;
      }
    }

    const respawnMode =
      isSurvivalGameMode(room.gameMode) || isRabbitGameMode(room.gameMode, room.subRule, room.mapFileName);
    const alivePlayers = [...match.players.values()].filter(
      (p) => p.alive || (respawnMode && p.respawnAtMs > 0),
    );
    if (alivePlayers.length === 0) {
      this.settleMatch(room, 0); // Draw
      return;
    }

    const aliveTeams = new Set<number>();
    for (const p of alivePlayers) {
      // Team 0 = FFA: treat slotIdx + 10 as unique team
      aliveTeams.add(p.team > 0 ? p.team : p.slotIdx + 10);
    }

    if (aliveTeams.size === 1) {
      const winTeam = [...aliveTeams][0]!;
      this.settleMatch(room, winTeam);
    }
  }

  /**
   * Authoritative match settlement & S->C 148 (`0x004F2F8B`) broadcast:
   * Updates SQLite wins/draws/losses/EXP/Lucci/Ladder and transitions room back to Prepare.
   */
  public settleMatch(room: RoomModel, winningTeamKey: number): void {
    const match = room.match;
    if (!match || match.finished) return;
    match.finished = true;
    match.settledAtMs = Date.now();
    match.winnerTeamOrSlot = winningTeamKey;
    room.inGame = false;

    const durationMs = Math.max(1, Date.now() - match.startedAtMs);
    this.db.recordMatchHistory(
      room.roomNo,
      room.mapId,
      room.mapFileName,
      room.gameMode,
      winningTeamKey,
      durationMs,
    );

    // Detect Official Guild War (`CGOGameResultGuild` `0x00455E65` / `CGOGameResultGuildSurvival` `0x00507DE4`)
    const { isGuildWar, guildByTeam } = detectRoomGuildWar(room);
    if (isGuildWar && winningTeamKey > 0) {
      const winGuildId = guildByTeam.get(winningTeamKey) ?? 0;
      if (winGuildId > 0) {
        this.db.addGuildPoints(winGuildId, 30);
      }
    }

    // Build S->C 148 verified against CGameStage::sub_4F2F8B (L234378..234558) + PE `.rdata` vtables (+164):
    // [u8 isMvpEnabled(0), u8 winTeamByte, u8 guildResultFlag(0|1), u8 bannerType, u8 pad(0), 8 × SlotResult]
    const w = new PacketWriter(148);
    w.writeU8(0); // v96
    w.writeU8(winningTeamKey & 0xff); // v87
    w.writeU8(isGuildWar ? 1 : 0); // 1 = CGOGameResultGuild / CGOGameResultGuildSurvival (`0x004F2F8B` L234385)
    w.writeU8(winningTeamKey === 0 ? 2 : 1); // v14 banner
    w.writeU8(0); // pad

    const captainMode = isCaptainGameMode(room.gameMode);
    const canonicalSurvivalMode = isCanonicalSurvivalGameMode(room.gameMode);

    // Precompute 1-based Survival ranking by kills desc, deaths asc (`CGOGameResultSurvival::sub_5088C4`)
    const survivalRanks = new Map<number, number>();
    if (canonicalSurvivalMode) {
      const sorted = [...match.players.values()].sort(
        (a, b) => b.kills - a.kills || a.deaths - b.deaths || a.slotIdx - b.slotIdx,
      );
      sorted.forEach((p, idx) => survivalRanks.set(p.slotIdx, idx + 1));
    }

    for (let slotIdx = 0; slotIdx < 8; slotIdx++) {
      const sl = room.slots[slotIdx]!;
      const rt: MatchSlotRuntime | undefined = match.players.get(slotIdx);
      if (!sl.user || !rt) {
        w.writeU8(0); // n2_3 = 0 -> empty slot
        continue;
      }

      const pTeamKey = rt.team > 0 ? rt.team : rt.slotIdx + 10;
      let outcome: "win" | "draw" | "loss";
      let resultCode: number; // 0 = win, 1 = win/bonus, 2 = draw, 3 = lose
      if (winningTeamKey === 0) {
        outcome = "draw";
        resultCode = 2;
      } else if (pTeamKey === winningTeamKey) {
        outcome = "win";
        resultCode = 0;
      } else {
        outcome = "loss";
        resultCode = 3;
      }

      // AI Computer Opponent Slot (`n2_3 == 2`, `0x004F2F8B` L234469..234492 `"AIName"`):
      // Reads `[u8(2), u8 resultCode, u8 kills, u8 saves, u16 bonus]` with NO `v5 == 1` subclass tail!
      if (sl.isAiBot || rt.isAiBot) {
        w.writeU8(2);
        w.writeU8(resultCode & 0xff);
        w.writeU8(rt.kills & 0xff);
        w.writeU8(rt.saves & 0xff);
        w.writeU16(0);
        continue;
      }

      const expDelta = outcome === "win" ? 120 + rt.kills * 30 : outcome === "draw" ? 50 : 30;
      const lucciDelta = outcome === "win" ? 250 + rt.kills * 50 : outcome === "draw" ? 80 : 40;
      const ladderDelta = outcome === "win" ? 15 : outcome === "draw" ? 0 : -8;

      const prevLevel = sl.user.level;
      const prevGrade = sl.user.grade;
      const updated = this.db.updateMatchStats(sl.user.uid, outcome, expDelta, lucciDelta, ladderDelta);
      if (updated) {
        sl.user = updated;
        const sess = this.sessionsByUid.get(updated.uid);
        if (sess) {
          const idx = sess.accounts.findIndex((a) => a.uid === updated.uid);
          if (idx >= 0) sess.accounts[idx] = updated;
          if (updated.level !== prevLevel || updated.grade !== prevGrade || ladderDelta !== 0) {
            sess.pendingGradeNotice = {
              title: updated.guildName || updated.nickname,
              newGrade: updated.level,
              prevGrade,
              totalExp: updated.exp,
              gradeDelta: updated.level - prevLevel || (outcome === "win" ? 1 : -1),
              ladderPoint: updated.ladderPoint,
              ladderDelta,
              bonusLucci: lucciDelta,
            };
          }
        }
      }
      const u = sl.user;

      // Non-AI player entry (`n2_3 == 1`, L234495..234512):
      w.writeU8(1); // n2_3 = 1 (human player)
      w.writeU32(u.uid); // v88
      w.writeU8(resultCode); // n2 (<=1 = win)
      w.writeU8(rt.kills);
      w.writeU8(rt.saves);
      w.writeU8(0);
      w.writeU32(u.exp); // v95 -> new total exp
      w.writeU8(u.level); // v92 -> new level
      w.writeU32(expDelta);
      w.writeU16(lucciDelta);
      w.writeU16(0);
      w.writeU16(u.grade); // v91 -> new grade
      w.writeU8(0);
      // TW perm(9) == 1: extra u8 (`L234507: if (sub_5CEA88(9) != 0) sub_6974B0`)
      w.writeU8(0);
      w.writeU16(lucciDelta); // v20
      w.writeU16(expDelta); // v89
      w.writeU32(u.lucci); // v21 -> new total lucci

      // Verified against PE `.rdata` `CGOGameResult*` vtable `+164`:
      //  1) `gameMode === 10` (`CGOGameResultSurvival::sub_5088C4` `0x005088C4` &
      //     `CGOGameResultGuildSurvival::sub_507DE4` `0x00507DE4`): appends `[u8 survivalRank, u8 comboCount]`!
      //  2) `gameMode === 12` when `!isGuildWar` (`CGOGameResultCaptain::sub_4FE874` `0x004FE874`):
      //     appends `[u8 isCaptain, u32 bonusMarker]` (`CGOGameResultGuild` uses base `+164`, no extra bytes!).
      if (canonicalSurvivalMode) {
        w.writeU8((survivalRanks.get(slotIdx) ?? 1) & 0xff);
        w.writeU8(Math.min(255, rt.killStreak || rt.kills) & 0xff);
      } else if (!isGuildWar && captainMode) {
        w.writeU8(rt.isCaptain ? 1 : 0);
        w.writeU32(outcome === "win" && rt.isCaptain ? 1 : 0xffffffff);
      }
    }

    // Reset ready state for non-hosts (AI Bots remain ready!)
    room.ladderQueued = false;
    for (const sl of room.slots) {
      if (sl.user) {
        sl.ready = sl.isHost || !!sl.isAiBot;
      }
      if (sl.sessionId !== null) {
        const sess = this.sessions.get(sl.sessionId);
        if (sess) sess.stageId = StageId.Prepare;
      }
    }

    this.broadcastRoom(room, w);
  }

  /**
   * Real-time 2-Room Automatic Ladder Matchmaking (`S->C 118` `"LadderWait"` -> Merge & `S->C 119` -> Auto-Start!):
   * Queues `room` for Ladder matchmaking; if another compatible waiting room is already queued in the channel,
   * merges the challenger room's combatants onto Team 2 (Blue) against the waiting room's Team 1 (Red) and returns
   * `{ paired: true, hostRoom, mergedRoomNo }` so the caller launches `startRoomMatch(hostRoom, world)`!
   */
  public enqueueLadderRoom(room: RoomModel): {
    paired: boolean;
    hostRoom: RoomModel;
    mergedRoomNo?: number;
  } {
    if (room.inGame || room.isChatRoom || room.isExchange) {
      return { paired: false, hostRoom: room };
    }
    room.ladderQueued = true;
    this.broadcastRoom(room, buildLadderWaitPacketS2C118());

    const channelRooms = this.roomsByChannel.get(room.channelId);
    if (!channelRooms) {
      return { paired: false, hostRoom: room };
    }

    const myHumans = room.slots.filter((s) => s.user !== null && !s.isAiBot);
    if (myHumans.length === 0) {
      return { paired: false, hostRoom: room };
    }

    let partnerRoom: RoomModel | undefined;
    for (const cand of channelRooms.values()) {
      if (
        cand.roomNo !== room.roomNo &&
        !cand.inGame &&
        !cand.isChatRoom &&
        !cand.isExchange &&
        cand.ladderQueued
      ) {
        const candHumans = cand.slots.filter((s) => s.user !== null && !s.isAiBot);
        if (candHumans.length > 0 && candHumans.length + myHumans.length <= 8) {
          partnerRoom = cand;
          break;
        }
      }
    }

    if (!partnerRoom) {
      return { paired: false, hostRoom: room };
    }

    // Pair `partnerRoom` (Host / Red Team 1) vs `room` (Challenger / Blue Team 2)!
    const hostRoom = partnerRoom;
    const challengerRoom = room;
    const mergedRoomNo = challengerRoom.roomNo;

    // Clear "LadderWait" (`S->C 119`) on both rooms before merging
    this.broadcastRoom(hostRoom, buildLadderCancelPacketS2C119());
    this.broadcastRoom(challengerRoom, buildLadderCancelPacketS2C119());

    // Place Host Room combatants on Team 1 (Red) and mark ready
    for (const sl of hostRoom.slots) {
      if (sl.user && !sl.isAiBot) {
        sl.team = 1;
        sl.ready = true;
      }
    }

    // Transfer Challenger Room sessions/slots into Host Room on Team 2 (Blue)
    const transferredSessions = new Set<number>();
    for (const chSlot of challengerRoom.slots) {
      if (!chSlot.user || chSlot.isAiBot || chSlot.sessionId === null) continue;
      const freeSlot = hostRoom.slots.find((s) => s.user === null);
      if (!freeSlot) break;
      freeSlot.open = true;
      freeSlot.sessionId = chSlot.sessionId;
      freeSlot.localPlayerIdx = chSlot.localPlayerIdx;
      freeSlot.user = chSlot.user;
      freeSlot.equippedItems = chSlot.equippedItems;
      freeSlot.bomberId = chSlot.bomberId;
      freeSlot.team = 2;
      freeSlot.ready = true;
      freeSlot.isHost = false;
      transferredSessions.add(chSlot.sessionId);

      chSlot.sessionId = null;
      chSlot.user = null;
      chSlot.equippedItems = [];
      chSlot.ready = false;
      chSlot.isHost = false;
    }

    // Delete merged challenger room and notify Lobby (`S->C 86`)
    challengerRoom.ladderQueued = false;
    channelRooms.delete(mergedRoomNo);
    const rmPkt = new PacketWriter(86);
    rmPkt.writeU16(Math.max(0, mergedRoomNo - 1));
    rmPkt.writeU32(challengerRoom.roomUid);
    this.broadcastLobby(hostRoom.channelId, rmPkt);

    // Update transferred sessions' `roomNo` and send Room Join + Slot State + `S->C 133` stats
    const dispIdx = Math.max(0, hostRoom.roomNo - 1);
    for (const sessId of transferredSessions) {
      const sess = this.sessions.get(sessId);
      if (!sess) continue;
      sess.roomNo = hostRoom.roomNo;
      sess.stageId = StageId.Prepare;
      const ok79 = new PacketWriter(79);
      ok79.writeU8(0);
      ok79.writeU16(dispIdx);
      ok79.writeU32(hostRoom.roomUid);
      ok79.writeU8(0);
      ok79.writeU8(hostRoom.gameMode & 0xff);
      ok79.writeU8(0);
      sess.sendPacket(ok79);

      const p109 = new PacketWriter(109);
      p109.writeU16(hostRoom.mapId);
      p109.writeU32(0);
      sess.sendPacket(p109);

      const p114 = new PacketWriter(114);
      p114.writeStr(hostRoom.title);
      sess.sendPacket(p114);
    }

    // Sync all occupied slots (`S->C 102`) + 8-slot stats (`S->C 133`) across all combatants in `hostRoom`
    for (const recipientSlot of hostRoom.slots) {
      if (recipientSlot.sessionId === null) continue;
      const recipient = this.sessions.get(recipientSlot.sessionId);
      if (!recipient) continue;
      for (const sl of hostRoom.slots) {
        if (sl.user && !sl.isAiBot) {
          recipient.sendPacket(buildSetPlayerPacket(sl, sl.sessionId === recipient.sessionId));
        }
      }
    }
    this.broadcastRoom(hostRoom, buildSessionSlotStatsPacketS2C133(hostRoom));
    this.broadcastLobby(hostRoom.channelId, writeRoomListEntryPacket(dispIdx, hostRoom));

    // Keep `hostRoom.ladderQueued = true` while `hostRoom.inGame === true` so mid-match disconnect emits `S->C 22`!
    hostRoom.ladderQueued = true;
    return { paired: true, hostRoom, mergedRoomNo };
  }

  public cancelLadderRoom(room: RoomModel): void {
    room.ladderQueued = false;
    if (!room.inGame) {
      this.broadcastRoom(room, buildLadderCancelPacketS2C119());
    }
  }
}
