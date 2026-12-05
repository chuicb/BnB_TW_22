import { PacketReader, PacketWriter } from "../crypto/packet-io.ts";
import {
  type AccountModel,
  type RoomModel,
  StageId,
  appendGuildSessionTailS2C,
  buildCaptainSlotAssignPacketS2C187,
  buildChannelMacroConfigPacketS2C207,
  buildChatConsoleLinePacketS2C28,
  buildChatGoldFlagNoticePacketS2C27,
  buildChatStageKeyedNoticePacketS2C26,
  buildDynamicQuestCatalogPacketS2C206,
  buildDynamicResourceBlobPacketS2C33,
  buildDynamicVmProbePacketS2C283,
  buildEventNoticePopupPacketS2C29,
  buildExchangeAccessoriesPacketS2C129,
  buildFindUserPacketS2C71,
  buildGameIdListPacketS2C267,
  buildGuildCacheInfoPacketS2C65,
  buildGuildUserOnlyPopupPacketS2C15,
  buildLocalPlayerFlagSyncPacketS2C123,
  buildNexonModuleStatePacketS2C289,
  buildRoomDetailPacketS2C83,
  buildRoomSlotSyncPacketS2C104,
  buildSchoolZzangResultPacketS2C233,
  buildSecurityEchoChallengePacketS2C265,
  buildServerScheduleReportPacketS2C57,
  buildSessionSlotStatsPacketS2C133,
  buildSetPlayerPacket,
  buildShopFlagTablePacketS2C237,
  buildSuperRoomFlagPacketS2C134,
  buildUserInfoResultPacketS2C70,
  buildUserRestrictNoticePacketS2C185,
  buildWhisperEchoLinePacketS2C49,
  buildZzangChangeErrorPacketS2C227,
  buildZzangModeResultPacketS2C228to230,
  isCaptainGameMode,
  packSlotStateBytes,
  recomputeRoomCaptains,
  writeLobbyUserEntry,
  writeRoomListEntryPacket,
} from "../models/types.ts";
import type { PlayerSession, WorldState } from "../models/world-state.ts";
import { enterChannelLobby, sendChannelListAndCounts } from "./auth-handler.ts";
import { startRoomMatch } from "./room-handler.ts";

/**
 * Build `S->C 87` (`CPrepareStageGuild::sub_4CF9D8` `0x004CF9D8` via `sub_4CFA4F`):
 * `[u32 count, count × [u32 slotIdx, u32 guildRank, u32 guildBadge]]`
 * Sent in `CPrepareStage` (not `CChattingStage`) when 1+ room occupants belong to a guild.
 */
export function buildPrepareStageGuildPacketS2C87(room: RoomModel): PacketWriter | null {
  if (room.isChatRoom || room.isExchange) return null;
  const guildSlots = room.slots.filter((s) => s.user && s.user.guildName.length > 0);
  if (guildSlots.length === 0) return null;

  const w = new PacketWriter(87);
  w.writeU32(guildSlots.length);
  for (const sl of guildSlots) {
    const u = sl.user!;
    w.writeU32(sl.slotIdx >>> 0);
    w.writeU32(Math.max(1, u.grade & 0xff) >>> 0);
    w.writeU32((u.guildMark & 0xff) >>> 0);
  }
  return w;
}

function tryHandleSlashCommand(session: PlayerSession, rawMsg: string, world: WorldState): boolean {
  if (!rawMsg.startsWith("/") || !session.primaryAccount) return false;
  const parts = rawMsg.trim().split(/\s+/);
  const cmd = (parts[0] ?? "").toLowerCase();
  if (cmd === "/w" || cmd === "/whisper") return false;

  const sendSystemReply = (text: string): void => {
    // Verified in CA.exe.c: BOTH Lobby/Prepare (`0x004B070C`) and In-Game (`0x004F4D49` + `0x004F45E8`)
    // parse ONE formatted string `"${sender} : ${message}"` (splitting on `" : "`) + ONE `u8` style/scope byte!
    const p21 = new PacketWriter(21);
    p21.writeStr(`[GM指令] : ${text}`);
    p21.writeU8(1); // 1 = golden-yellow system notice color RGB(255,216,0) in Lobby/Prepare
    session.sendPacket(p21);
  };

  switch (cmd) {
    case "/help": {
      sendSystemReply("部分管理指令已停用；其他測試指令仍不具安全授權，僅供隔離環境使用。");
      return true;
    }
    // These diagnostic commands used to grant assets, control matches, or
    // broadcast without any trustworthy role check. Keep them disabled even
    // for room hosts until a real authorization model is established.
    case "/notice":
    case "/lucci":
    case "/cash":
    case "/item":
    case "/win":
    case "/megaphone":
    case "/loud":
    case "/map":
    case "/heal":
    case "/bonus":
    case "/returnstage":
    case "/nextstage":
    case "/addbot":
    case "/guildwar":
    case "/superroom":
    case "/airplane":
    case "/ghost":
    case "/rgbnotice":
    case "/zzang":
    case "/clusterdrop":
    case "/timersync":
    case "/floorrle":
    case "/jackpot": {
      sendSystemReply("此管理指令已停用。");
      return true;
    }
    case "/searchid": {
      const prefix = (parts[1] ?? "").trim();
      const matched = world.db.searchNicknamesByPrefix(prefix, 20);
      session.sendPacket(
        buildGameIdListPacketS2C267(true, prefix ? `搜尋：${prefix}` : "玩家名單", matched),
      );
      return true;
    }
    case "/pm": {
      const target = (parts[1] || session.primaryAccount.nickname).trim();
      // Promote-Mode (ZZANG) result broadcast (`S->C 228..230`) to the named target.
      session.sendPacket(buildZzangModeResultPacketS2C228to230(228, 0, target));
      sendSystemReply(`已對「${target}」發送 ZZANG 推廣模式結果 (S->C 228)！`);
      return true;
    }
    case "/ladder": {
      const room = world.roomsByChannel.get(session.channelId)?.get(session.roomNo);
      if (room && !room.inGame) {
        if (!room.slots.some((slot) => slot.sessionId === session.sessionId && slot.isHost && slot.user)) {
          sendSystemReply("只有房主可以使用天梯配對。");
          return true;
        }
        const res = world.enqueueLadderRoom(room);
        if (res.paired) {
          startRoomMatch(res.hostRoom, world);
        } else {
          sendSystemReply("已進入天梯配對等待狀態 (S->C 118 LadderWait)！輸入 /laddercancel 可取消。");
        }
      }
      return true;
    }
    case "/laddercancel": {
      const room = world.roomsByChannel.get(session.channelId)?.get(session.roomNo);
      if (room && !room.inGame) {
        if (!room.slots.some((slot) => slot.sessionId === session.sessionId && slot.isHost && slot.user)) {
          sendSystemReply("只有房主可以取消天梯配對。");
          return true;
        }
        world.cancelLadderRoom(room);
        sendSystemReply("已取消天梯配對等待狀態 (S->C 119 LadderCancel)！");
      }
      return true;
    }
    case "/event": {
      const title = parts[1] || "爆爆王活動公告";
      const body = parts.slice(2).join(" ").trim() || "恭喜參與台灣爆爆王 v22 活動，獎勵已開放領取！";
      session.sendPacket(buildEventNoticePopupPacketS2C29(title, body, 1, [1, 2]));
      return true;
    }
    case "/quest": {
      session.sendPacket(
        buildDynamicQuestCatalogPacketS2C206([
          { questId: 101, targetVal: 5, rewardCode: 1, title: "水球達人挑戰" },
          { questId: 102, targetVal: 3, rewardCode: 2, title: "怪物討伐任務" },
        ]),
      );
      sendSystemReply("已同步動態任務清單 (S->C 206 CQuestManager)！");
      return true;
    }
    case "/macrocfg": {
      session.sendPacket(buildChannelMacroConfigPacketS2C207(Number(parts[1] || 1), 0, [0, 1, 2, 3]));
      return true;
    }
    case "/shopflags": {
      session.sendPacket(
        buildShopFlagTablePacketS2C237([
          { shopItemId: 1, flagA: 1, flagB: 0, flagC: 0 },
          { shopItemId: 2, flagA: 1, flagB: 1, flagC: 0 },
        ]),
      );
      return true;
    }
    case "/restrict": {
      const reason = Number(parts[1] || 1021);
      const days = Number(parts[2] ?? 1);
      session.sendPacket(buildUserRestrictNoticePacketS2C185(reason, days));
      return true;
    }
    case "/servertime": {
      session.sendPacket(buildServerScheduleReportPacketS2C57());
      return true;
    }
    case "/goldflag": {
      const winner = parts[1] || session.primaryAccount.nickname;
      session.sendPacket(buildChatGoldFlagNoticePacketS2C27(winner, 21));
      return true;
    }
    case "/zzangmode": {
      const mode = (parts[1] || "ongame").toLowerCase();
      const target = parts[2] || session.primaryAccount.nickname;
      if (mode === "err") {
        session.sendPacket(buildZzangChangeErrorPacketS2C227(1));
      } else if (mode === "fromzzang") {
        session.sendPacket(buildZzangModeResultPacketS2C228to230(229, 0, target));
      } else if (mode === "normal") {
        session.sendPacket(buildZzangModeResultPacketS2C228to230(230, 0, target));
      } else if (mode === "school") {
        session.sendPacket(buildSchoolZzangResultPacketS2C233(target, 2, 1));
      } else {
        session.sendPacket(buildZzangModeResultPacketS2C228to230(228, 0, target));
      }
      return true;
    }
    case "/chatline": {
      const msg = parts.slice(1).join(" ").trim() || "[系統公告] 歡迎體驗台灣爆爆王 v22！";
      session.sendPacket(buildChatConsoleLinePacketS2C28(msg));
      return true;
    }
    case "/chatkey": {
      const key = parts[1] || "WaitPlease";
      session.sendPacket(buildChatStageKeyedNoticePacketS2C26(key, true));
      return true;
    }
    case "/whisperline": {
      const line = parts.slice(1).join(" ").trim() || `[悄悄話] ${session.primaryAccount.nickname} -> 系統`;
      session.sendPacket(buildWhisperEchoLinePacketS2C49(line));
      return true;
    }
    case "/guildonly": {
      session.sendPacket(buildGuildUserOnlyPopupPacketS2C15());
      return true;
    }
    case "/dynres": {
      const resId = Number(parts[1] || 1);
      const blob = new TextEncoder().encode(parts[2] || "BNB_TW_V22_BANNER");
      session.sendPacket(buildDynamicResourceBlobPacketS2C33(resId, 1, blob));
      return true;
    }
    case "/flag123": {
      const val = Number(parts[1] || 1);
      session.sendPacket(buildLocalPlayerFlagSyncPacketS2C123([{ lpIdx: 0, statusVal: val }]));
      return true;
    }
    case "/vmprobe": {
      session.sendPacket(buildSecurityEchoChallengePacketS2C265(0x12345678, "TW_V22_ECHO", 0x9abcdef0));
      session.sendPacket(buildDynamicVmProbePacketS2C283([], 0x20261203));
      session.sendPacket(buildNexonModuleStatePacketS2C289(1));
      return true;
    }
    default:
      return false;
  }
}

export function sendFullRoomStateToJoiner(session: PlayerSession, room: RoomModel): void {
  // 1. S->C 109:
  //    - `CChattingStage::sub_4B20F6` (`0x004B20F6` Stage 17 Café): 2-byte `[u16 themeId]`!
  //    - `CPrepareStage::sub_4D27E4` (`0x004D27E4` Stage 12): 6-byte `[u16 mapId, u32 subOpt]`!
  const p109 = new PacketWriter(109);
  if (room.isChatRoom) {
    p109.writeU16(room.subRule > 0 ? room.subRule : room.mapId);
  } else {
    p109.writeU16(room.mapId);
    p109.writeU32(0);
  }
  session.sendPacket(p109);

  // 2. S->C 114 (`0x004D56AA` / `0x004B1FF5`): Room Title `[str title]`
  const p114 = new PacketWriter(114);
  p114.writeStr(room.title);
  session.sendPacket(p114);

  // 3. S->C 102 (`CSetPlayerPacket`) for human-occupied slots, S->C 104 (`buildRoomSlotSyncPacketS2C104`) for closed / Practice AI Bot slots
  for (const slot of room.slots) {
    if (slot.user && !(room.gameMode === 15 && slot.isAiBot)) {
      session.sendPacket(buildSetPlayerPacket(slot, slot.sessionId === session.sessionId));
      if (room.isChatRoom && ((slot.seatX ?? 0) > 0 || (slot.seatY ?? 0) > 0 || (slot.poseId ?? 0) > 0)) {
        const p115 = new PacketWriter(115);
        p115.writeU8(slot.slotIdx & 0xff);
        p115.writeU8((slot.seatX ?? 0) & 0xff);
        p115.writeU8(1);
        p115.writeU8((slot.seatY ?? 0) & 0xff);
        p115.writeU16((slot.poseId ?? 0) & 0xffff);
        session.sendPacket(p115);
      }
    } else if (!slot.open || (room.gameMode === 15 && slot.isAiBot)) {
      session.sendPacket(buildRoomSlotSyncPacketS2C104(room, slot));
    }
  }

  // 4. `CPrepareStageGuild` (`S->C 87` `0x004CF9D8`) if 1+ room members belong to a guild
  const guildPkt = buildPrepareStageGuildPacketS2C87(room);
  if (guildPkt) {
    session.sendPacket(guildPkt);
  }

  // 5. `CSessionStage` 8-Slot Stats (`S->C 133` `0x004B722D`), Super Room Badge (`S->C 134` `0x004B7DF2`), & Captain Badge (`S->C 187` `0x004B72A9`)
  if (!room.isChatRoom && !room.isExchange) {
    session.sendPacket(buildSessionSlotStatsPacketS2C133(room));
    session.sendPacket(buildSuperRoomFlagPacketS2C134(room.isSuperRoom ? 1 : 0));
    if (isCaptainGameMode(room.gameMode)) {
      for (const sl of room.slots) {
        if (sl.isCaptain && sl.user) {
          session.sendPacket(buildCaptainSlotAssignPacketS2C187(sl.slotIdx));
        }
      }
    }
  }
}

export function joinRoomAndNotify(
  session: PlayerSession,
  room: RoomModel,
  passwordAttempt: string,
  world: WorldState,
  bomberPrefs: number[] = [],
): boolean {
  // Central choke point for every room-entry path (quick join, C->S 76):
  // a socket without attached accounts must never be seated, receive room
  // state, or get session.roomNo set (which room/game handlers trust).
  if (!session.primaryAccount) return false;
  if (room.inGame) {
    const err = new PacketWriter(80);
    err.writeU8(3); // In-game cannot join
    session.sendPacket(err);
    return false;
  }
  if (room.password.length > 0 && room.password !== passwordAttempt) {
    const err = new PacketWriter(80);
    err.writeU8(2); // Wrong password
    session.sendPacket(err);
    return false;
  }

  const neededSlots = session.accounts.length;
  const freeOpenSlots = room.slots.filter((s) => s.open && s.user === null);
  if (freeOpenSlots.length < neededSlots) {
    const err = new PacketWriter(80);
    err.writeU8(1); // Room full
    session.sendPacket(err);
    return false;
  }

  const assignedSlots: number[] = [];
  for (let lp = 0; lp < neededSlots; lp++) {
    const acct = session.accounts[lp]!;
    const target = freeOpenSlots[lp]!;
    target.sessionId = session.sessionId;
    target.localPlayerIdx = lp;
    target.user = acct;
    target.equippedItems = world.db.getEquippedItems(acct.uid);
    target.bomberId = bomberPrefs[lp] !== undefined && bomberPrefs[lp]! <= 12 ? bomberPrefs[lp]! : acct.defaultBomber;
    target.team = room.isChatRoom ? 0 : (target.slotIdx % 2) + 1;
    target.ready = false;
    target.isHost = false;
    if (room.isChatRoom) {
      target.seatX = (target.slotIdx % 4) * 3 + 2;
      target.seatY = Math.floor(target.slotIdx / 4) * 3 + 3;
      target.poseId = 0;
    }
    assignedSlots.push(target.slotIdx);
  }
  if (isCaptainGameMode(room.gameMode)) {
    recomputeRoomCaptains(room);
  }

  const dispIdx = Math.max(0, room.roomNo - 1);

  // Ensure joiner's CLobbyStage room slot at dispIdx is populated before S->C 80 lookup (`sub_4C1AC6`)!
  session.sendPacket(writeRoomListEntryPacket(dispIdx, room));

  session.roomNo = room.roomNo;
  session.stageId = room.isChatRoom ? StageId.Chatting : StageId.Prepare;
  for (const acct of session.accounts) {
    world.channelUdp?.bindPlayerRoom(acct.uid, `${room.channelId}:${room.roomNo}`);
  }

  // S->C 80 (`0x004C77C2` -> `sub_4CCBF9` / `sub_4CAAEC` + `sub_4C455D`):
  // `[u8(0), u8 slotOrIsChatRoom, u16 dispIdx, u8 flag(0)]`
  const p80 = new PacketWriter(80);
  p80.writeU8(0);
  p80.writeU8(room.isChatRoom ? Math.max(1, assignedSlots[0] ?? 1) : (assignedSlots[0] ?? 0));
  p80.writeU16(dispIdx);
  p80.writeU8(0);
  session.sendPacket(p80);

  // Send complete room state to joiner
  sendFullRoomStateToJoiner(session, room);

  // Broadcast S->C 102 (`CSetPlayerPacket`) for newly joined slots to existing room occupants
  for (const sIdx of assignedSlots) {
    const sl = room.slots[sIdx]!;
    world.broadcastRoom(room, buildSetPlayerPacket(sl, false), session.sessionId);
  }

  const guildPkt = buildPrepareStageGuildPacketS2C87(room);
  if (guildPkt) {
    world.broadcastRoom(room, guildPkt, session.sessionId);
  }

  // Update room card in lobby (`S->C 82`)
  world.broadcastLobby(room.channelId, writeRoomListEntryPacket(dispIdx, room));

  return true;
}

function performQuickJoin(
  session: PlayerSession,
  world: WorldState,
  bomberPrefs: number[] = [],
  modeFilter = 0xff,
): void {
  if (!session.primaryAccount) return;
  const channelRooms = world.roomsByChannel.get(session.channelId);
  if (channelRooms) {
    for (const room of channelRooms.values()) {
      if (room.isExchange) continue;
      if (modeFilter !== 0xff && modeFilter !== 0 && room.gameMode !== modeFilter) continue;
      const openFree = room.slots.filter((s) => s.open && s.user === null).length;
      if (!room.inGame && room.password.length === 0 && openFree >= session.accounts.length) {
        joinRoomAndNotify(session, room, "", world, bomberPrefs);
        return;
      }
    }
  }
  const chCfg = world.config.channels.find((c) => c.id === session.channelId);
  const isCafeChannel = chCfg?.category === 128;
  const resolvedMode = modeFilter !== 0xff ? modeFilter : 0;
  const autoRoom = world.createRoom(
    session,
    `${session.primaryAccount?.nickname ?? "玩家"} 的快速對戰`,
    "",
    resolvedMode,
    isCafeChannel ? Array(12).fill(0) : [0, 0, 0, 0, 0, 0, 0, 0],
    0,
    world.assets.getDefaultMap().mapId,
    isCafeChannel,
  );
  if (autoRoom) {
    const dispIdx = Math.max(0, autoRoom.roomNo - 1);
    const ok79 = new PacketWriter(79);
    ok79.writeU8(0);
    if (isCafeChannel) {
      ok79.writeU8(1);
      ok79.writeU16(dispIdx);
      ok79.writeU32(autoRoom.roomUid);
    } else {
      ok79.writeU16(dispIdx);
      ok79.writeU32(autoRoom.roomUid);
      ok79.writeU8(0);
      ok79.writeU8(autoRoom.gameMode & 0xff);
      ok79.writeU8(0);
    }
    session.sendPacket(ok79);
    sendFullRoomStateToJoiner(session, autoRoom);
  }
}

export function handleLobbyPacket(
  session: PlayerSession,
  opcode: number,
  r: PacketReader,
  world: WorldState,
): boolean {
  switch (opcode) {
    // C->S 21: Chat Message (Lobby / Room / In-Game)
    case 21: {
      if (!session.primaryAccount) return true;
      /* bubbleColor */ r.readU16();
      /* textAttr */ r.readU32();
      const rawMsg = r.readStr();
      const scope = r.remaining >= 1 ? r.readU8() : 0;

      if (tryHandleSlashCommand(session, rawMsg, world)) {
        return true;
      }

      const formattedChat = `${session.primaryAccount.nickname} : ${rawMsg}`;

      if (session.stageId === StageId.Game && session.roomNo > 0) {
        // S->C 21 in CGameStage (`0x004F4D49` + `0x004F45E8`): `[str "${nick} : ${msg}", u8 scopeFlags]`
        const room = world.roomsByChannel.get(session.channelId)?.get(session.roomNo);
        if (room) {
          const mySlot = room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ?? 0;
          const p21 = new PacketWriter(21);
          p21.writeStr(formattedChat);
          p21.writeU8(((scope & 0x0f) << 4) | (mySlot & 0x0f));
          world.broadcastRoom(room, p21);
        }
        return true;
      }

      // S->C 21 in Lobby / Prepare (`0x004B070C`): `[str "${nick} : ${msg}", u8 style(0=chat+bubble, 1=yellowSys)]`
      const p21 = new PacketWriter(21);
      p21.writeStr(formattedChat);
      p21.writeU8(0);

      if (session.roomNo > 0) {
        const room = world.roomsByChannel.get(session.channelId)?.get(session.roomNo);
        if (room) world.broadcastRoom(room, p21);
      } else if (session.channelId > 0) {
        for (const s of world.getLobbySessions(session.channelId)) {
          s.sendPacket(p21);
        }
      }
      return true;
    }

    // C->S 22: Emotion Bubble Broadcast (`[u8 slot, str emoCode]`) -> S->C 122 (`0x004BB3AE`)
    case 22: {
      const slotIdx = r.readU8();
      const emoCode = r.readStr();
      const uid = session.primaryAccount?.uid ?? 0;
      // Verified in CA.exe.c (`0x004BB3AE`): Emotion bubble is S->C 122 `[u8 slotIdx, u32 uid, str emoCode]`!
      // (`S->C 22` at `0x004BB98F` is "AlertLosingChannelConnection_Ladder"!)
      const p122 = new PacketWriter(122);
      p122.writeU8(slotIdx);
      p122.writeU32(uid);
      p122.writeStr(emoCode);
      if (session.roomNo > 0) {
        const room = world.roomsByChannel.get(session.channelId)?.get(session.roomNo);
        if (room) world.broadcastRoom(room, p122);
      } else if (session.channelId > 0) {
        world.broadcastLobby(session.channelId, p122);
      }
      return true;
    }

    // C->S 67:
    //  - When `roomUid > 0` (`0x004C2B10` -> `S->C 83` `0x004C3DEB` `CRoomDetailInfoDialog` popup):
    //    `[u16 dispIdx, u32 roomUid]` -> `buildRoomDetailPacketS2C83` (`8` slots or `12` Café slots)
    //  - When `roomUid === 0` (Lobby page refresh): `[u16 pageIdx, u32(0)]` -> `S->C 66 + S->C 82`
    case 67: {
      if (!session.primaryAccount) return true; // room detail / lobby list reads: established sessions only
      const pageOrDispIdx = r.remaining >= 2 ? r.readU16() : 0;
      const roomUid = r.remaining >= 4 ? r.readU32() : 0;
      const channelRooms = world.roomsByChannel.get(session.channelId);

      if (roomUid > 0) {
        const room =
          (channelRooms
            ? [...channelRooms.values()].find((rm) => rm.roomUid === roomUid)
            : undefined) ??
          (channelRooms?.get(pageOrDispIdx + 1)?.roomUid === roomUid
            ? channelRooms.get(pageOrDispIdx + 1)
            : undefined);
        const chCfg = world.config.channels.find((c) => c.id === session.channelId);
        const slotCount = room?.isChatRoom || chCfg?.category === 128 ? 12 : 8;
        session.sendPacket(buildRoomDetailPacketS2C83(room, slotCount));
        return true;
      }

      const lobbyUsers = world
        .getChannelSessions(session.channelId)
        .map((s) => s.primaryAccount)
        .filter((u): u is AccountModel => u !== null)
        .slice(pageOrDispIdx * 11, (pageOrDispIdx + 1) * 11);
      const p66 = new PacketWriter(66);
      p66.writeU16(pageOrDispIdx);
      p66.writeU8(lobbyUsers.length);
      for (const u of lobbyUsers) {
        writeLobbyUserEntry(p66, u);
      }
      session.sendPacket(p66);

      if (channelRooms) {
        for (const room of channelRooms.values()) {
          if (room.isExchange) continue;
          session.sendPacket(writeRoomListEntryPacket(Math.max(0, room.roomNo - 1), room));
        }
      }
      return true;
    }

    // C->S 75: Create Room (`0x004CC28E` / `0x004CB60D` / `0x004CAC9F` 12-seat Café)
    case 75: {
      if (!session.primaryAccount || session.channelId === 0) return true;
      const chCfg = world.config.channels.find((c) => c.id === session.channelId);
      const isCafeChannel = chCfg?.category === 128;

      let title = "";
      let password = "";
      let gameMode = 0;
      const slotOpenFlags: number[] = [];
      let subRule = 0;
      let mapId = world.assets.getDefaultMap().mapId;
      let isChatRoom = isCafeChannel;

      if (isCafeChannel) {
        // Verified against `CExchangeLobbyStrategy::sub_4CAC9F` (`0x004CAC9F`):
        // `[u8 hasPw, str title, (if hasPw!=0: str pw), u8 localCnt, localCnt × u8 bomberPref, (opt u8 theme)]`
        const hasPw = r.remaining >= 1 ? r.readU8() : 0;
        title = r.readStr();
        if (hasPw !== 0) {
          password = r.readStr();
        }
        const localCnt = r.remaining >= 1 ? Math.min(12, r.readU8()) : 1;
        for (let i = 0; i < localCnt && r.remaining >= 1; i++) {
          slotOpenFlags.push(r.readU8());
        }
        if (r.remaining >= 1) {
          subRule = r.readU8();
        }
      } else {
        // Standard `CNormalLobbyStrategy` `[str title, str pw, u8 mode, u8 slotCnt, ...]`
        // (Also supports `slotCnt === 12` to create a 12-seat Café room on any channel!)
        title = r.readStr();
        password = r.readStr();
        gameMode = r.remaining >= 1 ? r.readU8() : 0;
        const rawSlotCnt = r.remaining >= 1 ? r.readU8() : 8;
        if (rawSlotCnt === 12) {
          isChatRoom = true;
        }
        const slotCnt = Math.min(isChatRoom ? 12 : 8, rawSlotCnt);
        for (let i = 0; i < slotCnt && r.remaining >= 1; i++) {
          slotOpenFlags.push(r.readU8());
        }
        if (r.remaining === 5) {
          subRule = r.readU8();
          const optMap = r.readU32();
          if (optMap > 0 && world.assets.getMapById(optMap)) mapId = optMap;
        } else if (r.remaining >= 4) {
          const optMap = r.readU32();
          if (optMap > 0 && world.assets.getMapById(optMap)) mapId = optMap;
        }
      }

      const room = world.createRoom(
        session,
        title,
        password,
        gameMode,
        slotOpenFlags,
        subRule,
        mapId,
        isChatRoom,
      );
      if (!room) {
        const fail = new PacketWriter(79);
        fail.writeU8(1);
        session.sendPacket(fail);
        return true;
      }

      const dispIdx = Math.max(0, room.roomNo - 1);
      // S->C 79 (`0x004C3F09`):
      //  - `CExchangeLobbyStrategy::sub_4CABE3` (`0x004CABE3`, `category === 128`):
      //    `[u8(0), u8(1=Stage17 Chatting), u16 dispIdx, u32 roomUid]`
      //  - `CNormalLobbyStrategy::sub_4CCE53` (`0x004CCE53`):
      //    `[u8(0), u16 dispIdx, u32 roomUid, u8 hasPw, u8 gameMode, u8 assignedSlot(0)]`
      const ok79 = new PacketWriter(79);
      ok79.writeU8(0);
      if (isCafeChannel) {
        ok79.writeU8(1);
        ok79.writeU16(dispIdx);
        ok79.writeU32(room.roomUid);
      } else {
        ok79.writeU16(dispIdx);
        ok79.writeU32(room.roomUid);
        ok79.writeU8(room.password.length > 0 ? 1 : 0);
        ok79.writeU8(room.gameMode & 0xff);
        ok79.writeU8(0);
      }
      session.sendPacket(ok79);

      sendFullRoomStateToJoiner(session, room);
      return true;
    }

    // C->S 76: Join Room (`0x004C4D93` / `0x004C7D37`: `[u16 dispIdxOrRoomNo, u32 roomUid, u8 hasPw, ...]`)
    case 76: {
      if (!session.primaryAccount) return true; // join specific room: established sessions only
      const dispIdxOrRoomNo = r.readU16();
      const roomUid = r.readU32();
      const hasPw = r.readU8();
      const pw = hasPw !== 0 ? r.readStr() : "";
      const localCnt = r.remaining >= 1 ? r.readU8() : 1;
      const prefs: number[] = [];
      for (let i = 0; i < localCnt && r.remaining >= 1; i++) {
        prefs.push(r.readU8());
      }

      const channelRooms = world.roomsByChannel.get(session.channelId);
      const room =
        (roomUid > 0 && channelRooms
          ? [...channelRooms.values()].find((rm) => rm.roomUid === roomUid)
          : undefined) ??
        channelRooms?.get(dispIdxOrRoomNo) ??
        channelRooms?.get(dispIdxOrRoomNo + 1);
      if (!room || room.isExchange) {
        const err = new PacketWriter(80);
        err.writeU8(4); // Room does not exist
        session.sendPacket(err);
        return true;
      }
      joinRoomAndNotify(session, room, pw, world, prefs);
      return true;
    }

    // C->S 79 (`0x004C070B` `CCreateGuildSessionDialog::sub_4C070B` in `CLobbyStageGuild` OR legacy QuickStart):
    //  - Guild War Room Create (`r.remaining >= 8` or `channel.category === 77`):
    //    `[str title, u8 is4v4Flag, u8 localCnt, localCnt × u8 bomberId, u8 gameMode, u32 mapId]`
    //    -> Rejects with `S->C 88 [u8(8)]` (`0x004C4B28` `"DontHaveTMItemCreate"`) if user has no Guild on a Guild channel;
    //       otherwise creates an Official Guild War room (`isGuildWar = true`) and replies `S->C 79` + `sendFullRoomStateToJoiner`!
    case 79: {
      const chDef = world.config.channels.find((c) => c.id === session.channelId);
      const isGuildChannel = chDef?.category === 77;
      if (isGuildChannel || r.remaining >= 8) {
        if (isGuildChannel && (!session.primaryAccount || session.primaryAccount.guildId <= 0)) {
          session.sendPacket(buildGuildUserOnlyPopupPacketS2C15());
          const err88 = new PacketWriter(88);
          err88.writeU8(8); // `"DontHaveTMItemCreate"` / Guild requirement error
          session.sendPacket(err88);
          return true;
        }
        const gTitle = r.remaining >= 2 ? r.readStr() : `${session.primaryAccount?.guildName || "公會"} 公會戰`;
        const is4v4Flag = r.remaining >= 1 ? r.readU8() : 1;
        const localCnt = r.remaining >= 1 ? Math.min(2, r.readU8()) : session.accounts.length;
        const bomberPrefs: number[] = [];
        for (let i = 0; i < localCnt && r.remaining >= 1; i++) {
          bomberPrefs.push(r.readU8());
        }
        const gMode = r.remaining >= 1 ? r.readU8() : 0;
        const gMapId = r.remaining >= 4 ? r.readU32() : world.assets.getDefaultMap().mapId;
        const slotOpenFlags = is4v4Flag ? [0, 0, 0, 0, 0, 0, 0, 0] : [0, 0, 0, 0, 0, 0, 12, 12];
        const guildRoom = world.createRoom(
          session,
          gTitle,
          "",
          gMode,
          slotOpenFlags,
          0,
          gMapId,
          false,
        );
        if (!guildRoom) {
          const err88 = new PacketWriter(88);
          err88.writeU8(2);
          session.sendPacket(err88);
          return true;
        }
        guildRoom.isGuildWar = true;
        for (let lp = 0; lp < bomberPrefs.length; lp++) {
          const sl = guildRoom.slots.find(
            (s) => s.sessionId === session.sessionId && s.localPlayerIdx === lp,
          );
          if (sl && bomberPrefs[lp]! <= 12) sl.bomberId = bomberPrefs[lp]!;
        }
        const dispIdx = Math.max(0, guildRoom.roomNo - 1);
        const ok79 = new PacketWriter(79);
        ok79.writeU8(0);
        ok79.writeU16(dispIdx);
        ok79.writeU32(guildRoom.roomUid);
        ok79.writeU8(0);
        ok79.writeU8(guildRoom.gameMode & 0xff);
        ok79.writeU8(0);
        session.sendPacket(ok79);
        sendFullRoomStateToJoiner(session, guildRoom);
        return true;
      }
      // Fallthrough to QuickStart when `r.remaining < 8` on non-Guild channel
    }

    // C->S 78 (`0x005AA580` `sub_5AA580`):
    //  - Real `CA.exe` (`CPrepareStage::sub_4D1F0F`, `CChattingStage::sub_4B1576`, `CExchangeStage::sub_5579C1`,
    //    `CGameStage::sub_4EAFC2`, `CUserMarketStage::sub_57271B`, `CShopStageNew::sub_536E2E`):
    //    Leaves current Room / Match / Café / Exchange / Shop / UserMarket and returns to `Stage 11: CLobbyStage`!
    //  - Legacy Lobby fallback (when already in `StageId.Lobby` with `roomNo === 0`): Quick Join.
    case 78: {
      if (!session.primaryAccount) return true; // lobby entry / quick join: established sessions only
      if (
        session.roomNo > 0 ||
        (session.stageId !== StageId.Lobby && session.stageId !== StageId.SelectServer)
      ) {
        const chId = session.channelId || 1;
        if (session.roomNo > 0) {
          world.removeSessionFromRoom(session, 0);
        }
        session.shopTunnelOpen = false;
        session.stageId = StageId.Lobby;
        enterChannelLobby(session, world, chId);
        return true;
      }
      performQuickJoin(session, world);
      return true;
    }

    // C->S 81: Practice Mode Room (`0x004CCCE2` -> `sub_4CCC2D` Stage 19)
    case 81: {
      const practiceNames = world.assets.mapGroups.get("PraticeMapGroup") ?? [];
      const pMap =
        (practiceNames[0] ? world.assets.getMapByStem(practiceNames[0]) : undefined) ??
        world.assets.getDefaultMap();
      const room = world.createRoom(
        session,
        "單人練習場",
        "",
        15,
        [0, 12, 12, 12, 12, 12, 12, 12],
        0,
        pMap.mapId,
      );
      if (room) {
        // Verified in CA.exe.c (`0x004C4635`): byte 0 == 0 is SUCCESS (`!= 0` is error 2..6),
        // followed by `[u16 dispIdx, u32 roomUid, u8 mode]`!
        const p81 = new PacketWriter(81);
        p81.writeU8(0);
        p81.writeU16(Math.max(0, room.roomNo - 1));
        p81.writeU32(room.roomUid);
        p81.writeU8(15);
        session.sendPacket(p81);
        sendFullRoomStateToJoiner(session, room);
      }
      return true;
    }

    // C->S 70 (`0x004ABBDE` & `0x004AF840`): 1-on-1 Item & Lucci Exchange Invite / Accept / Decline (`S->C 73` `"AskExYesOrNo"`)
    case 70: {
      if (!session.primaryAccount) return true;
      const cmdType = r.readU8();
      const targetName = r.readStr();
      const msg = r.remaining >= 2 ? r.readStr() : "";
      const targetAcct = world.db.getAccountByNickname(targetName) ?? world.db.getAccountByLoginId(targetName);
      const targetSess = targetAcct ? world.sessionsByUid.get(targetAcct.uid) : undefined;

      // Legacy whisper fallback if a 2nd string payload was provided
      if (cmdType === 0 && msg.length > 0) {
        if (targetSess) {
          const p23 = new PacketWriter(23);
          p23.writeStr(`${session.primaryAccount.nickname} : ${msg}`);
          targetSess.sendPacket(p23);
          session.sendPacket(p23);
        } else {
          const p24 = new PacketWriter(24);
          p24.writeU8(0);
          p24.writeStr(targetName);
          session.sendPacket(p24);
        }
        return true;
      }

      if (cmdType === 0) {
        // 0 = Send Trade Invite -> `S->C 73` (`0x004AF840`)
        if (session.accounts.length > 1 || (targetSess && targetSess.accounts.length > 1)) {
          const p73 = new PacketWriter(73);
          p73.writeU8(9); // "AskEx2PUser"
          p73.writeStr(targetName);
          session.sendPacket(p73);
          return true;
        }
        if (!targetAcct || !targetSess || targetAcct.uid === session.primaryAccount.uid) {
          const p73 = new PacketWriter(73);
          p73.writeU8(5); // "AskExNoUser"
          p73.writeStr(targetName);
          session.sendPacket(p73);
          return true;
        }
        if (
          targetSess.channelId !== session.channelId ||
          targetSess.stageId !== StageId.Lobby ||
          targetSess.roomNo !== 0
        ) {
          const p73 = new PacketWriter(73);
          p73.writeU8(8); // "AskExBusy"
          p73.writeStr(targetAcct.nickname);
          session.sendPacket(p73);
          return true;
        }

        world.pendingTradeInvites.set(targetAcct.uid, session.primaryAccount.uid);
        // S->C 73 case 0: `[u8(0), str requesterNick, u8(0)]` -> pops `"AskExYesOrNo"` on target!
        const p73 = new PacketWriter(73);
        p73.writeU8(0);
        p73.writeStr(session.primaryAccount.nickname);
        p73.writeU8(0);
        targetSess.sendPacket(p73);
        return true;
      }

      if (cmdType === 2) {
        // 2 = Decline Trade Invite -> `S->C 73` case 2 `"AskExAnswerNo"`
        world.pendingTradeInvites.delete(session.primaryAccount.uid);
        if (targetSess) {
          const p73 = new PacketWriter(73);
          p73.writeU8(2);
          p73.writeStr(session.primaryAccount.nickname);
          targetSess.sendPacket(p73);
        }
        return true;
      }

      if (cmdType === 1) {
        // 1 = Accept Trade Invite -> Create 2-slot `CExchangeStage` room & send `S->C 73` case 3!
        const expectedRequesterUid = world.pendingTradeInvites.get(session.primaryAccount.uid);
        world.pendingTradeInvites.delete(session.primaryAccount.uid);
        if (
          !targetAcct ||
          !targetSess ||
          (expectedRequesterUid !== undefined && expectedRequesterUid !== targetAcct.uid) ||
          targetSess.roomNo !== 0 ||
          session.roomNo !== 0
        ) {
          const p73Err = new PacketWriter(73);
          p73Err.writeU8(7); // "AskExCantEnter"
          session.sendPacket(p73Err);
          return true;
        }

        const pYes = new PacketWriter(73);
        pYes.writeU8(1); // "AskExAnswerYes"
        pYes.writeStr(session.primaryAccount.nickname);
        targetSess.sendPacket(pYes);

        const exRoom = world.createExchangeRoom(targetSess, session);
        if (!exRoom) {
          const pFull = new PacketWriter(73);
          pFull.writeU8(4); // "NoAvailableExchangeSlot"
          session.sendPacket(pFull);
          targetSess.sendPacket(pFull);
          return true;
        }

        // Verified in CA.exe.c (`0x004AF840` case 3): `[u8(3), u16 roomNo, u32 roomUid]` -> enters `CExchangeStage`!
        const makeEnterEx = (): PacketWriter => {
          const w = new PacketWriter(73);
          w.writeU8(3);
          w.writeU16(exRoom.roomNo);
          w.writeU32(exRoom.roomUid);
          return w;
        };
        targetSess.sendPacket(makeEnterEx());
        session.sendPacket(makeEnterEx());

        // Populate both slots (`S->C 102`) + `"ExJoined"` (`S->C 127 [u8(12)]`)
        for (const recipient of [targetSess, session]) {
          for (let sIdx = 0; sIdx < 2; sIdx++) {
            const sl = exRoom.slots[sIdx]!;
            if (sl.user) {
              recipient.sendPacket(buildSetPlayerPacket(sl, sl.sessionId === recipient.sessionId));
            }
          }
          const pJoined = new PacketWriter(127);
          pJoined.writeU8(12); // "ExJoined"
          recipient.sendPacket(pJoined);
          // Sync both traders' live paperdolls (`S->C 129` `0x0055AA90` `2 × CSlotAccessoryPacket`)
          recipient.sendPacket(buildExchangeAccessoriesPacketS2C129(exRoom));
        }
        return true;
      }

      return true;
    }

    // C->S 68 (`0x0054ABB7` `CUserInfoDlg` -> `S->C 70` `0x004368BF` & `0x004AEB10` `CChatStage` -> `S->C 71` `0x004ACB63`):
    case 68: {
      const targetName = r.remaining >= 2 ? r.readStr() : session.primaryAccount?.nickname ?? "";
      const targetAcct = world.db.getAccountByNickname(targetName) ?? world.db.getAccountByLoginId(targetName);
      const targetSess = targetAcct ? world.sessionsByUid.get(targetAcct.uid) : undefined;
      const inShop = targetSess?.stageId === StageId.Shop || !!targetSess?.shopTunnelOpen;
      const p70 = buildUserInfoResultPacketS2C70(targetAcct, {
        online: !!targetSess,
        channelId: targetSess?.channelId ?? 0,
        roomNo: targetSess?.roomNo ?? 0,
        inShop,
      });
      session.sendPacket(p70);

      // Also emit `S->C 71` (`0x004ACB63`) so `CChatStage::sub_4AEB10` clears `*(this + 1558) = 0` (`"WaitPlease"`)!
      const chObj = targetSess
        ? world.config.channels.find((c) => c.id === targetSess.channelId)
        : undefined;
      const targetRoom =
        targetSess && targetSess.roomNo > 0
          ? world.roomsByChannel.get(targetSess.channelId)?.get(targetSess.roomNo)
          : undefined;
      session.sendPacket(
        buildFindUserPacketS2C71(targetAcct ?? null, {
          online: !!targetSess,
          inLoginStage: targetSess ? targetSess.channelId === 0 : false,
          inShop,
          inGame: !!targetRoom?.inGame,
          channelName: chObj?.name ?? "",
          roomNo: targetSess?.roomNo ?? 0,
          roomTitle: targetRoom?.title ?? "",
        }),
      );
      return true;
    }

    // C->S 69:
    //  - Real `CA.exe` `0x004A0321` (`4B` `[u32 guildId]`): Query uncached Guild Name & Mark -> `S->C 65` (`0x0049F066`)!
    //  - Legacy `<= 2B` (`[u16 pageIdx]`): Query Waiting Lobby Players -> `S->C 69` (`0x004A5114`)
    case 69: {
      if (!session.primaryAccount) return true; // guild cache / lobby waiting list: established sessions only
      if (r.remaining >= 4) {
        const guildId = r.readU32();
        const guild = world.db.getGuildById(guildId);
        session.sendPacket(
          buildGuildCacheInfoPacketS2C65(
            guildId,
            guild?.name ?? "",
            guild?.mark ?? 1,
          ),
        );
        return true;
      }
      const pageIdx = r.remaining >= 2 ? r.readU16() : 0;
      const waitingUsers = world
        .getLobbySessions(session.channelId || 1)
        .map((s) => s.primaryAccount)
        .filter((u): u is AccountModel => u !== null)
        .slice(pageIdx * 11, (pageIdx + 1) * 11);
      const p69 = new PacketWriter(69);
      p69.writeU16(pageIdx);
      p69.writeU8(waitingUsers.length);
      for (const u of waitingUsers) {
        writeLobbyUserEntry(p69, u);
      }
      session.sendPacket(p69);
      return true;
    }

    // C->S 71: Invite Lobby Player to Current Room -> Send S->C 25 (`0x004C7D37`) to Target
    case 71: {
      const targetName = r.remaining >= 2 ? r.readStr() : "";
      const inviteMsg = r.remaining >= 2 ? r.readStr() : "一起來玩爆爆王吧！";
      const room = world.roomsByChannel.get(session.channelId)?.get(session.roomNo);
      const targetAcct = world.db.getAccountByNickname(targetName);
      const targetSess = targetAcct ? world.sessionsByUid.get(targetAcct.uid) : undefined;
      if (room && targetSess && targetSess.stageId === StageId.Lobby) {
        const p25 = new PacketWriter(25);
        p25.writeU16(room.roomNo);
        p25.writeU32(room.roomUid);
        p25.writeStr(session.primaryAccount?.nickname ?? "房主");
        p25.writeU8(room.password.length > 0 ? 1 : 0);
        p25.writeStr(room.password);
        p25.writeU8(1);
        p25.writeStr(inviteMsg);
        targetSess.sendPacket(p25);
      }
      return true;
    }

    // C->S 80 (`0x004A496F` `[u16 pageIdx]`):
    //  1) Emits `S->C 66 [u16 pageIdx, u8 cnt, cnt × UserSimpleInfo]` (`0x004A51B5`) to unlock `*(this + 2030) = 0`!
    //  2) Also emits `S->C 85` (`0x004C3ED0`) if a room exists at `pageIdx` for Room Card preview!
    case 80: {
      if (!session.primaryAccount) return true; // lobby user list / room card reads: established sessions only
      const dispIdx = r.remaining >= 2 ? r.readU16() : 0;
      const lobbyUsers = world
        .getChannelSessions(session.channelId || 1)
        .map((s) => s.primaryAccount)
        .filter((u): u is AccountModel => u !== null)
        .slice(dispIdx * 11, (dispIdx + 1) * 11);
      const p66 = new PacketWriter(66);
      p66.writeU16(dispIdx);
      p66.writeU8(lobbyUsers.length);
      for (const u of lobbyUsers) {
        writeLobbyUserEntry(p66, u);
      }
      session.sendPacket(p66);

      const channelRooms = world.roomsByChannel.get(session.channelId);
      const room = channelRooms?.get(dispIdx + 1) ?? (channelRooms ? [...channelRooms.values()][dispIdx] : undefined);
      if (room) {
        const curPlayers = room.slots.filter((s) => s.user !== null).length;
        const resolvedDispIdx = Math.max(0, room.roomNo - 1);
        const p85 = new PacketWriter(85);
        p85.writeU16(resolvedDispIdx);
        p85.writeU32(room.roomUid);
        p85.writeU8(0x1f);
        p85.writeU8(curPlayers);
        p85.writeU16(room.roomNo);
        p85.writeU32(room.mapId);
        p85.writeU8(room.maxPlayers);
        p85.writeU8(room.inGame ? 1 : 0);
        p85.writeStr(room.title);
        if (room.channelCategory === 77) {
          appendGuildSessionTailS2C(p85, room);
        }
        session.sendPacket(p85);
      }
      return true;
    }

    // C->S 65 (`0x00547FE0` `CMyPageDialog` `L311554`):
    //  - Real client 10-field payload:
    //    `[u8 lpIdx, str realName, str birth, u8 showFlag, str school, u8 sex, str region, u16(0), str bio, u8 openFlag]`
    //  - Legacy 1-field payload: `[str bioText]`
    case 65: {
      if (session.primaryAccount && r.remaining >= 2) {
        const startPos = r.position;
        const totalLen = r.remaining;
        const firstU16 = r.readU16();
        r.seek(startPos);

        let lpIdx = 0;
        let bio = "";
        if (2 + firstU16 === totalLen) {
          bio = r.readStr();
        } else if (totalLen >= 16 && r.peekU8() <= 1) {
          lpIdx = r.readU8();
          /* realName */ r.readStr();
          /* birth */ r.readStr();
          if (r.remaining >= 1) r.readU8(); // showFlag
          /* school */ r.readStr();
          if (r.remaining >= 1) r.readU8(); // sex
          /* region */ r.readStr();
          if (r.remaining >= 2) r.readU16(); // reserved u16(0)
          bio = r.remaining >= 2 ? r.readStr() : "";
          if (r.remaining >= 1) r.readU8(); // openFlag
        } else {
          bio = r.readStr();
        }
        const targetAcct = session.accounts[lpIdx] ?? session.primaryAccount;
        const updated = world.db.updateAccountBio(targetAcct.uid, bio);
        if (updated) {
          if (session.accounts[lpIdx]) {
            session.accounts[lpIdx] = updated;
          } else {
            session.accounts[0] = updated;
          }
        }
      }
      return true;
    }

    // C->S 64 (`0x004A48F2` `[u16 pageIdx]`): Waiting Lobby Players Pagination -> `S->C 69` (`0x004A5114`, unlocks `*(this + 1016) = 0`)
    case 64: {
      const hadPageArg = r.remaining >= 2;
      const pageIdx = hadPageArg ? r.readU16() : 0;
      const waitingUsers = world
        .getLobbySessions(session.channelId || 1)
        .map((s) => s.primaryAccount)
        .filter((u): u is AccountModel => u !== null)
        .slice(pageIdx * 11, (pageIdx + 1) * 11);
      const p69 = new PacketWriter(69);
      p69.writeU16(pageIdx);
      p69.writeU8(waitingUsers.length);
      for (const u of waitingUsers) {
        writeLobbyUserEntry(p69, u);
      }
      session.sendPacket(p69);
      if (!hadPageArg) {
        sendChannelListAndCounts(session, world);
      }
      return true;
    }

    // C->S 73 (`0x0054728B`): Persist Default Bomber Character Preferences `[u8 localCnt, localCnt × u8 bomberId]`
    case 73: {
      if (!session.primaryAccount || r.remaining < 1) return true;
      const cnt = Math.min(2, r.readU8());
      for (let lp = 0; lp < cnt && r.remaining >= 1; lp++) {
        const bomberId = r.readU8();
        const acct = session.accounts[lp];
        if (acct) {
          const updated = world.db.setDefaultBomber(acct.uid, bomberId);
          if (updated) session.accounts[lp] = updated;
        }
      }
      return true;
    }

    // C->S 74 (`0x005ED25A` `[u8 lpIdx, u8 queryType]`): Query Local Player Ladder Score -> `S->C 89` (`0x004B992F`)
    case 74: {
      if (!session.primaryAccount) return true; // ladder score query: established sessions only
      const lpIdx = r.remaining >= 1 ? r.readU8() : 0;
      if (r.remaining >= 1) r.readU8();
      const acct = session.accounts[lpIdx] ?? session.primaryAccount;
      const p89 = new PacketWriter(89);
      p89.writeU8(lpIdx & 0xff);
      p89.writeU32((acct?.ladderPoint ?? 1000) >>> 0);
      session.sendPacket(p89);
      return true;
    }

    // C->S 77 (`0x004C83BA` `CLobbyStage` Real Quick Join `[u8 localCnt, localCnt × u8 bomberPref, u8 modeFilter]`):
    case 77: {
      if (!session.primaryAccount) return true; // quick join: established sessions only
      const localCnt = r.remaining >= 1 ? Math.min(2, r.readU8()) : 1;
      const prefs: number[] = [];
      for (let i = 0; i < localCnt && r.remaining >= 1; i++) {
        prefs.push(r.readU8());
      }
      const modeFilter = r.remaining >= 1 ? r.readU8() : 0xff;
      performQuickJoin(session, world, prefs, modeFilter);
      return true;
    }

    default:
      return false;
  }
}
