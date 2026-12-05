import { ipv4ToHostLongBE } from "../config.ts";
import { PacketReader, PacketWriter } from "../crypto/packet-io.ts";
import {
  type AccountModel,
  type ActiveMatchState,
  type ActiveMonster,
  type ExchangeOfferItem,
  type MatchSlotRuntime,
  type RoomModel,
  StageId,
  buildCaptainSlotAssignPacketS2C187,
  buildEquippedSlotsPacketS2C78or262,
  buildExchangeAccessoriesPacketS2C129,
  buildGuildEmblemDynI16PacketS2C33,
  buildExchangeErrorNoticePacketS2C34,
  buildPracticeHandicapPacketS2C108,
  buildRoomSlotOpenTogglePacketS2C107,
  buildRoomSlotSyncPacketS2C104,
  buildSessionSlotStatsPacketS2C133,
  isBulaGameMode,
  isCaptainGameMode,
  isKartGameMode,
  isRabbitGameMode,
  isStageClearGameMode,
  isSurvivalGameMode,
  isTimebombGameMode,
  packSlotStateBytes,
  recomputeRoomCaptains,
  writeCUserCore,
  writeRoomListEntryPacket,
  writeSlotAccessoryPacket,
  writeUserItem,
} from "../models/types.ts";
import type { PlayerSession, WorldState } from "../models/world-state.ts";
import { ServerExchangeAction } from "../protocol/catalog.ts";
import { enterChannelLobby } from "./auth-handler.ts";

export function buildStartMatchPacketS2C113(room: RoomModel, match: ActiveMatchState): PacketWriter {
  const w = new PacketWriter(113);

  // 8 slots (`0..7`) verified against `sub_4D9F8A` (`0x004D9F8A`)
  for (let i = 0; i < 8; i++) {
    const slot = room.slots[i]!;
    if (!slot.user) {
      w.writeU8(1); // non-zero = empty slot
      w.writeRaw(packSlotStateBytes(slot));
    } else {
      const u = slot.user;
      w.writeU8(0); // 0 = occupied slot
      w.writeU32(u.uid);
      writeCUserCore(w, u);
      w.writeRaw(packSlotStateBytes(slot));
      w.writeU8(slot.isHost ? 1 : 0); // `sub_4B728C(j, slot, v9)`
      // TW perm(15) == 1: [str guildName, u32 guildMark]
      w.writeStr(u.guildName);
      w.writeU32(u.guildMark);
      writeSlotAccessoryPacket(w, slot.equippedItems);
    }
  }

  w.writeU32(match.rngSeed);
  w.writeU16(match.mapId);
  w.writeStr(match.mapFileName);
  w.writeU32(0); // dynamic map id (0 for standard Fx.idx maps)
  w.writeU8(room.gameMode);
  w.writeU8(room.subRule);

  const activePlayers = [...match.players.values()];
  w.writeU8(activePlayers.length);
  for (const rt of activePlayers) {
    const u = room.slots[rt.slotIdx]?.user;
    w.writeU8(rt.slotIdx);
    w.writeU8(rt.bmbStat);
    w.writeU8(rt.pwrStat);
    w.writeU8(rt.spdStat);
    w.writeU8(0);
    w.writeU32(u?.lucci ?? 0);
  }

  // Trailing `CEventManager::sub_5CA65A` (`0x005CA65A` `hasActiveEvents`):
  //  - `0` -> `[u8(0)]`
  //  - `1` -> `[u8(1), u8 eventCnt, eventCnt × [u8(1), u32 eventId, str eventCode]]`
  if (room.activeEvents && room.activeEvents.length > 0) {
    w.writeU8(1);
    const evs = room.activeEvents.slice(0, 16);
    w.writeU8(evs.length & 0xff);
    for (const ev of evs) {
      w.writeU8(1);
      w.writeU32(ev.eventId >>> 0);
      w.writeStr(ev.eventCode);
    }
  } else {
    w.writeU8(0);
  }
  return w;
}

export function buildGameInitPacketS2C135(match: ActiveMatchState, world: WorldState): PacketWriter {
  // Verified against `sub_4F2065` (`0x004F2065`)
  const w = new PacketWriter(135);
  w.writeU32(match.rngSeed);
  w.writeU32(match.matchId);
  w.writeU32(match.durationSec); // client multiplies by 1000 (`L233636`)
  w.writeU32(match.suddenDeathSec); // client multiplies by 1000 (`L233637`)
  w.writeU32(0);
  w.writeU8(0); // use ItemAttr base speed unit (60)
  w.writeU32(ipv4ToHostLongBE(world.config.publicIp));
  w.writeU16(world.channelUdp?.boundPort ?? world.config.channelUdpPort);
  w.writeU8(0);
  // 10 slot flags (`k = 141..150`, `L233718`): 0 = reuse existing CUser
  for (let k = 0; k < 10; k++) {
    w.writeU8(0);
  }
  return w;
}

export function startRoomMatch(room: RoomModel, world: WorldState): boolean {
  if (room.isChatRoom) return false;
  const occupied = room.slots.filter((s) => s.user !== null);
  const combatants = occupied.filter(
    (s) => s.team !== 8 && (s.sessionId === null || !room.observerSessionIds.has(s.sessionId)),
  );
  if (combatants.length === 0) return false;

  // Verify non-host combatant players are ready (except solo practice)
  if (combatants.length > 1 && combatants.some((s) => !s.isHost && !s.ready)) {
    const notReadyPkt = new PacketWriter(112);
    notReadyPkt.writeU8(2); // Not all players ready
    world.broadcastRoom(room, notReadyPkt);
    return false;
  }

  if (isCaptainGameMode(room.gameMode)) {
    recomputeRoomCaptains(room);
    for (const sl of room.slots) {
      if (sl.isCaptain && sl.user) {
        world.broadcastRoom(room, buildCaptainSlotAssignPacketS2C187(sl.slotIdx));
      }
    }
  }
  world.broadcastRoom(room, buildSessionSlotStatsPacketS2C133(room));

  // Resolve random map (`mapId < 0` or `0xffffffff`) if needed
  const randomPool = world.assets.maps;
  const mapData =
    room.mapId === 0xffffffff || room.mapId < 0
      ? (randomPool[Math.floor(Math.random() * Math.max(1, randomPool.length))] ??
        world.assets.getDefaultMap())
      : (world.assets.getMapById(room.mapId) ?? world.assets.getDefaultMap());
  room.mapId = mapData.mapId;
  room.mapFileName = mapData.fileName;
  room.activeVoteKick = undefined;

  const rngSeed = ((Math.random() * 0x7fffffff) | 0x01010101) >>> 0;
  const matchId = world.allocateMatchId();
  const spawnPts = mapData.spawns[0] ?? [];
  const players = new Map<number, MatchSlotRuntime>();
  const bulaTerritory = new Map<string, number>();

  for (const obsSlot of occupied) {
    if (obsSlot.sessionId !== null) {
      const obsSess = world.sessions.get(obsSlot.sessionId);
      if (obsSess) obsSess.stageId = StageId.Game;
    }
  }

  const stageClear = isStageClearGameMode(room.gameMode, room.subRule, room.mapFileName);
  const survival = isSurvivalGameMode(room.gameMode, room.subRule, room.mapFileName);
  const bula = isBulaGameMode(room.gameMode, room.subRule, room.mapFileName);
  const kart = isKartGameMode(room.gameMode, room.subRule, room.mapFileName);

  // Extract `CGOTileLap` checkpoints (`LapTile01..LapTile04`, `#616..#623`) from `mapData.floorGrid` for `CKartComponent`
  const kartCheckpointTiles = new Map<string, number>();
  if (kart || mapData.fileName.toLowerCase().startsWith("kart")) {
    for (let y = 0; y < mapData.height; y++) {
      for (let x = 0; x < mapData.width; x++) {
        const floorVal = mapData.floorGrid[y * mapData.width + x] ?? 0xffffffff;
        if (floorVal === 0xffffffff) continue;
        let cp = 0;
        const spName = world.assets.getObjectTileName(floorVal);
        const m = /LapTile0?([1-4])/i.exec(spName);
        if (m) {
          cp = Number(m[1]);
        } else if (world.assets.objectTableNames.length === 0) {
          if (floorVal === 616 || floorVal === 620) cp = 1;
          else if (floorVal === 617 || floorVal === 621) cp = 2;
          else if (floorVal === 618 || floorVal === 622) cp = 3;
          else if (floorVal === 619 || floorVal === 623) cp = 4;
        }
        if (cp >= 1 && cp <= 4) {
          kartCheckpointTiles.set(`${x},${y}`, cp);
        }
      }
    }
  }

  for (let idx = 0; idx < combatants.length; idx++) {
    const sl = combatants[idx]!;
    const resolvedBomberId =
      sl.bomberId >= world.assets.bombers.length
        ? (rngSeed + sl.slotIdx) % Math.max(1, world.assets.bombers.length)
        : sl.bomberId;
    const bomberAttr = world.assets.bombers[resolvedBomberId] ?? {
      bmbMin: 1,
      bmbMax: 10,
      pwrMin: 1,
      pwrMax: 7,
      spdMin: 5,
      spdMax: 7,
    };
    const sp = spawnPts[sl.slotIdx % Math.max(1, spawnPts.length)] ?? {
      x: 1 + (idx % 2) * (mapData.width - 3),
      y: 1 + Math.floor(idx / 2) * 3,
    };

    const ownedItems = sl.isAiBot ? [] : world.db.getUserItems(sl.user!.uid);
    const needleItem = ownedItems.find((it) => it.itemCode.toLowerCase().includes("needle"));
    const dartItem = ownedItems.find((it) => it.itemCode.toLowerCase().includes("dart"));

    players.set(sl.slotIdx, {
      slotIdx: sl.slotIdx,
      uid: sl.user!.uid,
      bomberId: resolvedBomberId,
      team: sl.team,
      isCaptain: !!sl.isCaptain,
      isAiBot: !!sl.isAiBot,
      isHedgehog: false,
      shieldUntilMs: 0,
      isGhost: false,
      kartLap: 0,
      kartNextCheckpoint: 1,
      eventGiftCount: 0,
      alive: true,
      trapped: false,
      trappedSinceMs: 0,
      trappedBySlot: 0xff,
      pixelX: sp.x * 40 + 20,
      pixelY: sp.y * 40 + 20,
      facingDir: 2,
      curBombsPlaced: 0,
      bmbStat: bomberAttr.bmbMin,
      pwrStat: bomberAttr.pwrMin,
      spdStat: bomberAttr.spdMin,
      mountType: 0,
      dartCnt: dartItem ? Math.min(9, dartItem.count) : 0,
      needleCnt: needleItem ? Math.min(9, needleItem.count) : 0,
      respawnAtMs: 0,
      kills: 0,
      saves: 0,
      deaths: 0,
      killStreak: 0,
      remainLives: survival || stageClear ? 5 : 1,
    });

    if (bula) {
      bulaTerritory.set(`${sp.x},${sp.y}`, sl.slotIdx);
    }

    if (sl.sessionId !== null) {
      const sess = world.sessions.get(sl.sessionId);
      if (sess) sess.stageId = StageId.Game;
    }
  }

  const monsters = new Map<number, ActiveMonster>();
  if (mapData.monsterSpawns.length > 0 && (stageClear || mapData.stem.toLowerCase().startsWith("bula"))) {
    let mUid = 1;
    for (const ms of mapData.monsterSpawns) {
      monsters.set(mUid, {
        monsterUid: mUid,
        npcCode: ms.monsterType,
        tileX: ms.x,
        tileY: ms.y,
        hp: Math.max(1, ms.hp),
        alive: true,
      });
      mUid++;
    }
  } else if (stageClear) {
    const candidateCoords: Array<[number, number]> = [
      [Math.floor(mapData.width / 2), Math.floor(mapData.height / 2)],
      [Math.max(1, mapData.width - 3), Math.max(1, mapData.height - 3)],
      [Math.floor(mapData.width / 2), Math.max(1, mapData.height - 2)],
    ];
    let mUid = 1;
    for (const [mx, my] of candidateCoords) {
      monsters.set(mUid, {
        monsterUid: mUid,
        npcCode: mUid === 3 ? "BossOctopus" : "MiniMob",
        tileX: mx,
        tileY: my,
        hp: mUid === 3 ? 2 : 1,
        alive: true,
      });
      mUid++;
    }
  }

  const initialDrops = new Map<
    string,
    { dropUid: number; tileX: number; tileY: number; itemTypeId: number }
  >();
  for (const fd of mapData.fixedDrops) {
    if (fd.prob >= 100 || ((rngSeed ^ (fd.y * 31 + fd.x)) >>> 0) % 100 < fd.prob) {
      const cellIdx = fd.y * mapData.width + fd.x;
      initialDrops.set(`${fd.x},${fd.y}`, {
        dropUid: cellIdx,
        tileX: fd.x,
        tileY: fd.y,
        itemTypeId: fd.itemTypeId,
      });
    }
  }

  const nowMs = Date.now();
  const match: ActiveMatchState = {
    matchId,
    mapId: mapData.mapId,
    mapFileName: mapData.fileName,
    width: mapData.width,
    height: mapData.height,
    rngSeed,
    startedAtMs: nowMs,
    durationSec: 180,
    suddenDeathSec: 140,
    suddenDeathIndex: 0,
    nextBombUid: 1,
    nextDropUid: 1,
    blockGrid: new Uint32Array(mapData.blockGrid),
    bombs: new Map(),
    drops: initialDrops,
    traps: new Map(),
    monsters,
    players,
    rabbitCarrierSlot: 0xffff,
    rabbitDropPxX: Math.floor(mapData.width / 2) * 40 + 20,
    rabbitDropPxY: Math.floor(mapData.height / 2) * 40 + 20,
    rabbitTeamScores: new Map(),
    lastRabbitTickSec: 0,
    stageNo: 1,
    kartCheckpointTiles,
    targetLaps: Math.max(1, room.targetLaps ?? 3),
    airplaneDropCount: 0,
    nextAirplaneDropMs: room.airplaneEvent ? nowMs + 15000 : 0,
    timebombState: 0,
    timebombHolderSlot: -1,
    timebombNextTransitionMs: isTimebombGameMode(room.gameMode) ? nowMs + 1500 : 0,
    timebombLastPassMs: 0,
    bulaTerritory,
    finished: false,
    winnerTeamOrSlot: 0,
  };

  room.inGame = true;
  room.match = match;

  // Broadcast S->C 113 (`0x004D9F8A`) -> transitions all clients to Stage 13: CGameStage!
  const p113 = buildStartMatchPacketS2C113(room, match);
  world.broadcastRoom(room, p113);

  // In Rabbit-Catch / Crown Mode (`gameMode === 4 | 2`, `CRabbitCatchComponent::sub_523C6A`), spawn initial Rabbit at map center (`S->C 155`)!
  if (isRabbitGameMode(room.gameMode, room.subRule, room.mapFileName)) {
    const p155 = new PacketWriter(155);
    p155.writeU16(0xffff); // dropped on ground
    p155.writeU16(match.rabbitDropPxY);
    p155.writeU16(match.rabbitDropPxX);
    p155.writeU16(0);
    p155.writeU16(0);
    world.broadcastRoom(room, p155);
  }

  // In Bula Territory Capture Mode (`CBulaComponent::sub_4F9765` -> `sub_4F934D` `S->C 178`), seed initial spawn territory!
  if (bula && bulaTerritory.size > 0) {
    const entries = [...bulaTerritory.entries()].slice(0, 64);
    const p178 = new PacketWriter(178);
    p178.writeU8(entries.length);
    for (const [coord, ownerSlot] of entries) {
      const [xs, ys] = coord.split(",");
      p178.writeU8(Number(xs) & 0xff);
      p178.writeU8(Number(ys) & 0xff);
      p178.writeU8(ownerSlot & 0x0f);
    }
    world.broadcastRoom(room, p178);
  }

  // Also update lobby room card (`inGame = 1`)
  const channelRooms = world.roomsByChannel.get(room.channelId);
  if (channelRooms) {
    world.broadcastLobby(
      room.channelId,
      writeRoomListEntryPacket(Math.max(0, room.roomNo - 1), room),
    );
  }

  return true;
}

export function handleRoomPacket(
  session: PlayerSession,
  opcode: number,
  r: PacketReader,
  world: WorldState,
): boolean {
  const room =
    session.channelId > 0 && session.roomNo > 0
      ? world.roomsByChannel.get(session.channelId)?.get(session.roomNo)
      : undefined;

  switch (opcode) {
    // C->S 83 / 150: Leave Room -> Return to Channel Lobby (or Return from Result to Prepare)
    case 83:
    case 150: {
      if (opcode === 150 && room) {
        session.stageId = StageId.Prepare;
        if (room.match?.finished) {
          world.sendReturnToPrepareS2C153(room);
        }
        return true;
      }
      if (session.roomNo > 0) {
        const wasExchange = !!room?.isExchange;
        const chId = session.channelId;
        world.removeSessionFromRoom(session, 0);
        if (wasExchange) {
          const p99 = new PacketWriter(99);
          p99.writeU16(11);
          session.sendPacket(p99);
        }
        enterChannelLobby(session, world, chId);
      } else if (session.stageId === StageId.Shop || session.stageId === StageId.UserMarket) {
        enterChannelLobby(session, world, session.channelId || 1);
      }
      return true;
    }

    // C->S 84 (`CRoomOptionDialog` `0x004D688D` / `0x004D696C`):
    //  - Normal Channel (`0x004D688D`): `[str title, str pw, u8 gameMode, u8 subOpt]` -> `S->C 93` (`0x004D6BC2`)
    //  - Guild Channel  (`0x004D696C`): `[str title, str pw]` -> `S->C 93` (`0x004D6A35`)
    case 84: {
      if (!room) return true;
      const mySlot = room.slots.find((s) => s.sessionId === session.sessionId && s.isHost);
      if (!mySlot) return true;
      const newTitle = r.readStr();
      const newPw = r.remaining >= 2 ? r.readStr() : room.password;
      const pwChanged = newPw !== room.password;
      if (newTitle) room.title = newTitle;
      room.password = newPw;
      if (room.channelCategory !== 77 && r.remaining >= 1) {
        room.gameMode = r.readU8();
        if (r.remaining >= 1) {
          room.subRule = r.readU8();
        }
        if (isCaptainGameMode(room.gameMode)) {
          recomputeRoomCaptains(room);
          for (const sl of room.slots) {
            if (sl.isCaptain && sl.user) {
              world.broadcastRoom(room, buildCaptainSlotAssignPacketS2C187(sl.slotIdx));
            }
          }
        }
      }

      // Broadcast `S->C 93` (`0x004DA6E0` -> `0x004D6BC2` / `0x004D6A35` `"RoomInfoChanged"`)!
      const p93 = new PacketWriter(93);
      p93.writeStr(room.title);
      p93.writeStr(room.password);
      if (room.channelCategory !== 77) {
        p93.writeU8(room.gameMode & 0xff);
        p93.writeU8(room.subRule & 0xff);
      }
      world.broadcastRoom(room, p93);

      // Verified in CA.exe.c (`0x004D56AA`): S->C 114 `[str title]` updates `j + 99`!
      // (`S->C 110` at `0x004D54B1` is Vote-Kick `"BanAgree"`, NOT Room Title!)
      const p114 = new PacketWriter(114);
      p114.writeStr(room.title);
      world.broadcastRoom(room, p114);

      if (pwChanged) {
        const p231 = new PacketWriter(231);
        p231.writeU8(1); // "PwdChangedSuccess" (`0x004D3FD6`)
        session.sendPacket(p231);
      }

      const channelRooms = world.roomsByChannel.get(room.channelId);
      if (channelRooms) {
        world.broadcastLobby(
          room.channelId,
          writeRoomListEntryPacket(Math.max(0, room.roomNo - 1), room),
        );
      }
      return true;
    }

    // C->S 86: Dual-purpose in CA.exe:
    //  - 5 bytes (`0x004D5B2F`): `[u8 startFlags, u32 mapCrc]` -> HOST START MATCH!
    //  - 1 byte  (`0x004B2350`): `[u8 slotIdx]` -> Toggle open/close slot or kick occupant!
    case 86: {
      if (!room) return true;
      const hostSlot = room.slots.find((s) => s.sessionId === session.sessionId && s.isHost);
      if (!hostSlot) return true;

      if (r.remaining >= 5) {
        /* startFlags */ r.readU8();
        /* mapCrc */ r.readU32();
        startRoomMatch(room, world);
        return true;
      }

      const targetIdx = r.readU8();
      const targetSlot = room.slots[targetIdx];
      if (!targetSlot || targetSlot.isHost) return true;

      if (room.gameMode === 15) {
        // `CPrepareStagePractice` (`Stage 19`, `0x004D0B76` & `0x004D0980`):
        // Toggling a non-host slot toggles Practice AI Bot (`open === true` = Bot active with `handicap 1..31`)!
        targetSlot.open = !targetSlot.open;
        if (targetSlot.open) {
          const botUid = 900000 + room.roomUid * 10 + targetSlot.slotIdx;
          const handicapLv = Math.max(1, Math.min(31, targetSlot.handicap ?? 1));
          const botAcct: AccountModel = {
            uid: botUid,
            loginId: `aibot_${botUid}`,
            nickname: `AI電腦${targetSlot.slotIdx + 1}`,
            passwordHash: "",
            sex: targetSlot.slotIdx % 2,
            level: handicapLv,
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
          targetSlot.team = (targetSlot.slotIdx % 2) + 1;
          targetSlot.ready = true;
          targetSlot.isAiBot = true;
          targetSlot.handicap = handicapLv;
        } else {
          targetSlot.user = null;
          targetSlot.isAiBot = false;
          targetSlot.ready = false;
        }
        room.maxPlayers = Math.max(2, room.slots.filter((s) => s.open).length);
        world.broadcastRoom(room, buildRoomSlotOpenTogglePacketS2C107(room, targetSlot));
        world.broadcastRoom(room, buildRoomSlotSyncPacketS2C104(room, targetSlot));
      } else if (targetSlot.user && targetSlot.isAiBot) {
        targetSlot.user = null;
        targetSlot.isAiBot = false;
        targetSlot.ready = false;
        if (isCaptainGameMode(room.gameMode)) {
          recomputeRoomCaptains(room);
        }
        const hostUid = room.slots[room.hostSlot]?.user?.uid ?? 0;
        const leavePkt = new PacketWriter(103);
        leavePkt.writeU8(targetSlot.slotIdx);
        leavePkt.writeU32(hostUid);
        leavePkt.writeU8(1);
        world.broadcastRoom(room, leavePkt);
        world.broadcastLobby(
          room.channelId,
          writeRoomListEntryPacket(Math.max(0, room.roomNo - 1), room),
        );
      } else if (targetSlot.user && targetSlot.sessionId !== null) {
        // Kick occupant back to lobby (`S->C 99 [u16(11)]` `0x004B9D81` forces client to Stage 11 Lobby)
        const kickedSess = world.sessions.get(targetSlot.sessionId);
        if (kickedSess) {
          const chId = kickedSess.channelId;
          world.removeSessionFromRoom(kickedSess, 1);
          const p99 = new PacketWriter(99);
          p99.writeU16(11);
          kickedSess.sendPacket(p99);
          enterChannelLobby(kickedSess, world, chId);
        }
      } else {
        targetSlot.open = !targetSlot.open;
        room.maxPlayers = Math.max(2, room.slots.filter((s) => s.open).length);
        if (room.isChatRoom) {
          world.broadcastRoom(room, buildRoomSlotOpenTogglePacketS2C107(room, targetSlot));
        }
        world.broadcastRoom(room, buildRoomSlotSyncPacketS2C104(room, targetSlot));
      }
      return true;
    }

    // C->S 87:
    //  - `CChattingStage::sub_4B24..` (`Stage 17` 12-seat Café): `[u16 themeId]` -> 2-byte `S->C 109 [u16 themeId]` (`0x004B20F6`)!
    //  - `CPrepareStage::sub_4D1E59` (`Stage 12`): `[u16 mapId, (u32 subOpt)]` -> 6-byte `S->C 109 [u16 mapId, u32 subOpt]` (`0x004D27E4`)!
    case 87: {
      if (!room) return true;
      const hostSlot = room.slots.find((s) => s.sessionId === session.sessionId && s.isHost);
      if (!hostSlot) return true;
      const reqMapId = r.readU16();
      if (room.isChatRoom) {
        room.subRule = reqMapId & 0xff;
        room.mapId = reqMapId;
        const p109 = new PacketWriter(109);
        p109.writeU16(reqMapId);
        world.broadcastRoom(room, p109);
        return true;
      }

      const subOpt = r.remaining >= 4 ? r.readU32() : 0;
      const mapData = world.assets.getMapById(reqMapId) ?? world.assets.getDefaultMap();
      room.mapId = mapData.mapId;
      room.mapFileName = mapData.fileName;

      const p109 = new PacketWriter(109);
      p109.writeU16(room.mapId);
      p109.writeU32(subOpt);
      world.broadcastRoom(room, p109);
      return true;
    }

    // C->S 88: Change Team Color (`[u8 ((localIdx << 4) | teamColor)]`, `0x004D2A67`)
    case 88: {
      if (!room) return true;
      const b0 = r.readU8();
      let localIdx = (b0 >>> 4) & 0x0f;
      let newTeam = b0 & 0x0f;
      if (r.remaining >= 1) {
        localIdx = b0 & 0x0f;
        newTeam = r.readU8() & 0x0f;
      }
      const slot =
        room.slots.find((s) => s.sessionId === session.sessionId && s.localPlayerIdx === localIdx) ??
        room.slots.find((s) => s.sessionId === session.sessionId);
      if (!slot) return true;
      slot.team = newTeam;
      if (!slot.isHost) {
        slot.ready = false;
      }

      const captainMode = isCaptainGameMode(room.gameMode);
      let otherCaptainByte = 0xf0;
      if (captainMode) {
        const changed = recomputeRoomCaptains(room);
        for (const [otherIdx, otherCap] of changed.entries()) {
          if (otherIdx !== slot.slotIdx) {
            otherCaptainByte = ((otherIdx & 0x0f) << 4) | (otherCap ? 1 : 0);
            break;
          }
        }
      }

      // Verified in CA.exe.c (`0x004D4434`):
      // `[u8 ((slotIdx << 4) | (newTeam & 0x0F)), u8 captainOrReadyFlag, u8 secondSlotByte(0xF0 = none)]`
      // Unlocks `*(this + 1988) == 6` (`0x00` as 3rd byte would overwrite slot 0's Captain/ready state!)
      const p105 = new PacketWriter(105);
      p105.writeU8(((slot.slotIdx & 0x0f) << 4) | (slot.team & 0x0f));
      p105.writeU8(captainMode ? (slot.isCaptain ? 1 : 0) : (slot.ready ? 1 : 0));
      p105.writeU8(otherCaptainByte);
      world.broadcastRoom(room, p105);
      return true;
    }

    // C->S 89: Change Bomber Character (`[u8 localIdx, u8 bomberId]`, `0x004D2AFD`)
    case 89: {
      if (!room) return true;
      const hadTwoBytes = r.remaining >= 2;
      const b0 = r.readU8();
      const bomberId = hadTwoBytes ? r.readU8() : b0;
      const localIdx = hadTwoBytes ? b0 : 0;
      const slot =
        room.slots.find((s) => s.sessionId === session.sessionId && s.localPlayerIdx === localIdx) ??
        room.slots.find((s) => s.sessionId === session.sessionId);
      if (!slot) return true;
      slot.bomberId = Math.min(12, bomberId);

      // S->C 106 (`0x004D35DA`): `[u8 slotIdx, u8 bomberId, u8 0]` (unlocks `*(this + 1988) == 5`)
      const p106 = new PacketWriter(106);
      p106.writeU8(slot.slotIdx);
      p106.writeU8(slot.bomberId);
      p106.writeU8(0);
      world.broadcastRoom(room, p106);
      return true;
    }

    // C->S 90: Toggle Ready State (`[u8 ((slotOrLocal << 4) | readyFlag)]`, `0x004D2BB8`)
    case 90: {
      if (!room) return true;
      const packed = r.readU8();
      const hi = (packed >>> 4) & 0x0f;
      const slot =
        room.slots.find((s) => s.sessionId === session.sessionId && s.slotIdx === hi) ??
        room.slots.find((s) => s.sessionId === session.sessionId && s.localPlayerIdx === hi) ??
        room.slots.find((s) => s.sessionId === session.sessionId);
      if (!slot) return true;

      if (slot.isHost) {
        startRoomMatch(room, world);
        return true;
      }

      slot.ready = !slot.ready;
      // Verified in CA.exe.c (`CPrepareStage::sub_4D2888` `0x004D2888`):
      // S->C 107 `[u8 ((slotIdx << 4) | (ready ? 1 : 0))]` toggles ready bit AND unlocks `*(this + 1988) == 2`!
      // Practice receiver 0x004D0B76 additionally reads u16 when the low
      // nibble is 0. This one-byte broadcast may be too short if received in
      // that stage; reachability and the proper response remain unverified.
      const p107 = new PacketWriter(107);
      p107.writeU8(((slot.slotIdx & 0x0f) << 4) | (slot.ready ? 1 : 0));
      world.broadcastRoom(room, p107);

      // Also broadcast S->C 104 (`0x004D9D08` / `0x004B2BF3`) slot-state sync
      if (room.isChatRoom || room.gameMode === 15) {
        world.broadcastRoom(room, buildRoomSlotSyncPacketS2C104(room, slot));
      } else {
        const p104 = new PacketWriter(104);
        p104.writeU8(slot.slotIdx);
        p104.writeRaw(packSlotStateBytes(slot));
        p104.writeU8(isCaptainGameMode(room.gameMode) ? (slot.isCaptain ? 1 : 0) : (slot.ready ? 1 : 0));
        world.broadcastRoom(room, p104);
      }
      return true;
    }

    // C->S 99: Update Equipped Avatar/Accessory Items (`[u8 localSlot, u16 cnt, cnt × [u32 itemUid, u32 itemId, u32 slotFlag]]`)
    case 99: {
      if (!session.primaryAccount) return true;
      const localSlot = r.readU8();
      const acct = session.accounts[localSlot] ?? session.primaryAccount;
      const cnt = r.readU16();
      const updates: Array<{ itemUid: number; equippedSlot: number }> = [];
      for (let i = 0; i < cnt && r.remaining >= 12; i++) {
        const itemUid = r.readU32();
        /* itemId */ r.readU32();
        const slotFlag = r.readU32();
        updates.push({ itemUid, equippedSlot: Math.max(1, Math.min(12, slotFlag || (i + 1))) });
      }
      const equipped = world.db.setEquipState(acct.uid, updates);

      // Verified in CA.exe.c (`0x004B990D` -> `sub_5935DC`):
      // S->C 78 reads `u32 equippedCount` IMMEDIATELY (NO leading `u8 localSlot`!):
      session.sendPacket(buildEquippedSlotsPacketS2C78or262(78, equipped));

      if (room) {
        const sl = room.slots.find((s) => s.sessionId === session.sessionId && s.user?.uid === acct.uid);
        if (sl) {
          sl.equippedItems = equipped;
          // Verified in CA.exe.c (`0x004B4780` + `sub_4B4722`):
          // S->C 121 `[u8 slotIdx, u16 cnt, cnt × [u32 slotCategory, u32 itemUid, u32 shopItemId]]`
          // where the 3rd u32 (`p_i[1]`) MUST be a valid `fxstock.ini` `shopItemId` (`sub_597E6F != 0`)!
          const p121 = new PacketWriter(121);
          p121.writeU8(sl.slotIdx);
          p121.writeU16(equipped.length);
          for (const eq of equipped) {
            const shopItemId = world.assets.resolveShopItemId(eq.itemCode);
            const slotCat = eq.equippedSlot >= 1 && eq.equippedSlot <= 12 ? eq.equippedSlot : eq.category;
            p121.writeU32(slotCat);
            p121.writeU32(eq.itemUid);
            p121.writeU32(shopItemId);
          }
          world.broadcastRoom(room, p121);
        }
      }
      return true;
    }

    // C->S 28: Dual-meaning opcode (`0x0059B5A2`):
    //  - `6B [u32 itemUid, u16 equipSlot]` with a *real* inventory item => Single Equip/Unequip (`S->C 78`/`262`)
    //  - `6B [u32 guildId, u16 markVer]` for a *non-inventory* guild id => Guild Emblem request -> `S->C 33`
    case 28: {
      if (!session.primaryAccount) return true;
      const itemUid = r.readU32();
      const equipSlot = r.readU16();
      const ownsItem = world.db
        .getUserItems(session.primaryAccount.uid)
        .some((it) => it.itemUid === itemUid);
      if (!ownsItem && world.db.getGuildById(itemUid)) {
        const guild = world.db.getGuildById(itemUid)!;
        session.sendPacket(buildGuildEmblemDynI16PacketS2C33(guild.id, guild.mark));
        return true;
      }
      const current = world.db.getEquippedItems(session.primaryAccount.uid);
      const filtered = current
        .filter((it) => it.itemUid !== itemUid && it.equippedSlot !== equipSlot)
        .map((it) => ({ itemUid: it.itemUid, equippedSlot: it.equippedSlot }));
      if (equipSlot > 0) {
        filtered.push({ itemUid, equippedSlot: equipSlot });
      }
      const equipped = world.db.setEquipState(session.primaryAccount.uid, filtered);
      session.sendPacket(buildEquippedSlotsPacketS2C78or262(78, equipped));
      session.sendPacket(buildEquippedSlotsPacketS2C78or262(262, equipped));
      return true;
    }

    // C->S 91 (`0x004B3370`): Kick / Vote-Ban Player (`[u32 targetUid, u8 initiatorSlotOrFlag]`)
    case 91: {
      if (!room || !session.primaryAccount || r.remaining < 4) return true;
      const targetUid = r.readU32();
      const banFlag = r.remaining >= 1 ? r.readU8() : 0;
      const isHost = room.slots.some((s) => s.sessionId === session.sessionId && s.isHost);
      const targetSlot = room.slots.find((s) => s.user?.uid === targetUid && !s.isHost);
      if (!targetSlot || !targetSlot.user || targetSlot.sessionId === null) return true;

      if (isHost && banFlag === 0) {
        room.activeVoteKick = undefined;
        const kickedSess = world.sessions.get(targetSlot.sessionId);
        if (kickedSess) {
          const chId = kickedSess.channelId;
          world.removeSessionFromRoom(kickedSess, 1);
          const p99 = new PacketWriter(99);
          p99.writeU16(11);
          kickedSess.sendPacket(p99);
          enterChannelLobby(kickedSess, world, chId);
        }
        return true;
      }

      // Democratic Multi-Player Vote-Kick (`0x004D54B1` `"BanAgree"` + `0x004DCA51` `"SendBanMsg"` / `"ProcessBanMsg"`):
      const nowMs = Date.now();
      if (room.activeVoteKick && nowMs - room.activeVoteKick.startedAtMs < 30_000) {
        const pBusy = new PacketWriter(111);
        pBusy.writeU8(1); // "ProcessBanMsg"
        session.sendPacket(pBusy);
        return true;
      }

      const eligibleVoters = room.slots.filter(
        (s) => s.user !== null && s.user.uid !== targetUid && s.sessionId !== null,
      );
      const requiredVotes = Math.max(1, Math.min(eligibleVoters.length, Math.max(2, Math.ceil((eligibleVoters.length + 1) / 2))));

      room.activeVoteKick = {
        targetUid,
        targetSlot: targetSlot.slotIdx,
        targetNick: targetSlot.user.nickname,
        initiatorUid: session.primaryAccount.uid,
        yesVoters: new Set([session.primaryAccount.uid]),
        noVoters: new Set(),
        requiredVotes,
        startedAtMs: nowMs,
      };

      // Send `S->C 111 [u8(0)]` (`"SendBanMsg"`) to initiator
      const pSent = new PacketWriter(111);
      pSent.writeU8(0);
      session.sendPacket(pSent);

      // If only 1 eligible voter exists (2P room), wait for host/second or resolve immediately if requiredVotes == 1
      if (room.activeVoteKick.yesVoters.size >= room.activeVoteKick.requiredVotes) {
        const targetNick = room.activeVoteKick.targetNick;
        room.activeVoteKick = undefined;
        const pBan = new PacketWriter(111);
        pBan.writeU8(2); // "BanUser"
        pBan.writeStr(targetNick);
        world.broadcastRoom(room, pBan);

        const kickedSess = world.sessions.get(targetSlot.sessionId);
        if (kickedSess) {
          const chId = kickedSess.channelId;
          world.removeSessionFromRoom(kickedSess, 1);
          const p99 = new PacketWriter(99);
          p99.writeU16(11);
          kickedSess.sendPacket(p99);
          enterChannelLobby(kickedSess, world, chId);
        }
        return true;
      }

      // Broadcast `S->C 110 [u32 targetUid, str targetNick]` (`0x004D54B1` `"BanAgree"`) to other eligible voters!
      const p110 = new PacketWriter(110);
      p110.writeU32(targetUid);
      p110.writeStr(targetSlot.user.nickname);
      const notified = new Set<number>([session.sessionId, targetSlot.sessionId]);
      for (const s of eligibleVoters) {
        if (s.sessionId !== null && !notified.has(s.sessionId)) {
          notified.add(s.sessionId);
          world.sessions.get(s.sessionId)?.sendPacket(p110);
        }
      }
      return true;
    }

    // C->S 93 (`0x004D5DB1` + `sub_4DF2EC` `0x004DF2EC`):
    // Host Start Match (`[]` or `[u32 resolvedMapId, u32 subIdx, u8(0), u32 selectedMapId, u8 isConcrete, ...]`)
    case 93: {
      if (!room) return true;
      const hostSlot = room.slots.find((s) => s.sessionId === session.sessionId && s.isHost);
      if (hostSlot) {
        if (r.remaining >= 4) {
          const resolvedMapId = r.readI32();
          if (resolvedMapId >= 0 && world.assets.getMapById(resolvedMapId)) {
            room.mapId = resolvedMapId;
          }
        }
        const started = startRoomMatch(room, world);
        if (!started && !room.inGame) {
          // Ensure `*(this + 1988) == 3` is unlocked via `S->C 112` (`0x004D9F26`) if not already sent
          const p112 = new PacketWriter(112);
          p112.writeU8(2);
          session.sendPacket(p112);
        }
      }
      return true;
    }

    // C->S 94: Host In-Room Title Edit (`[str newTitle]`) -> S->C 114 (`0x004D56AA` / `0x00559947`) + Lobby S->C 82
    case 94: {
      if (!room) return true;
      const hostSlot = room.slots.find((s) => s.sessionId === session.sessionId && (s.isHost || room.isExchange));
      if (!hostSlot) return true;
      const newTitle = r.readStr();
      if (newTitle) {
        room.title = newTitle;
      }
      const p114 = new PacketWriter(114);
      p114.writeStr(room.title);
      world.broadcastRoom(room, p114);
      if (!room.isExchange) {
        world.broadcastLobby(
          room.channelId,
          writeRoomListEntryPacket(Math.max(0, room.roomNo - 1), room),
        );
      }
      return true;
    }

    // C->S 95:
    //  - `CChattingStage::sub_4B1A..` (`Stage 17` 12-seat Café): `[u8 slotIdx, u8 seatX, u8 seatY, u16 poseId]`
    //    -> 6-byte `S->C 115 [u8 slotIdx, u8 seatX, u8 subAct(1), u8 seatY, u16 poseId]` (`0x004B17D9`)!
    //  - `CPrepareStage`: Practice Mode AI Bot Config (`[u8 slotIdx, u8 enabled, u8 team, u16 aiCode]`) -> 7-byte `S->C 115` (`0x004D2190`)
    case 95: {
      if (!room || r.remaining < 3) return true;
      if (room.isChatRoom) {
        const reqSlot = r.readU8();
        const seatX = r.readU8();
        const seatY = r.readU8();
        const poseId = r.remaining >= 2 ? r.readU16() : 0;
        const sl =
          room.slots.find((s) => s.sessionId === session.sessionId && s.slotIdx === reqSlot) ??
          room.slots.find((s) => s.sessionId === session.sessionId);
        if (!sl) return true;
        sl.seatX = seatX;
        sl.seatY = seatY;
        sl.poseId = poseId;
        const p115 = new PacketWriter(115);
        p115.writeU8(sl.slotIdx & 0xff);
        p115.writeU8(seatX & 0xff);
        p115.writeU8(1);
        p115.writeU8(seatY & 0xff);
        p115.writeU16(poseId & 0xffff);
        world.broadcastRoom(room, p115);
        return true;
      }

      const botSlot = r.readU8() & 0x07;
      const botEnabled = r.readU8();
      const botTeam = r.readU8();
      const aiCode = r.remaining >= 2 ? r.readU16() : 1;
      const bomberId = botSlot % Math.max(1, world.assets.bombers.length);
      const p115 = new PacketWriter(115);
      p115.writeU8(botSlot);
      p115.writeU8(botEnabled);
      p115.writeU8(botTeam);
      p115.writeU8(bomberId);
      p115.writeU16(aiCode);
      p115.writeU8(1);
      world.broadcastRoom(room, p115);
      return true;
    }

    // C->S 97: Host In-Room Password Edit (`[str newPassword]`) -> S->C 231 (`0x004D3FD6` `"PwdChangedSuccess"`) + S->C 82
    case 97: {
      if (!room) return true;
      const hostSlot = room.slots.find((s) => s.sessionId === session.sessionId && s.isHost);
      if (!hostSlot) return true;
      room.password = r.remaining >= 2 ? r.readStr() : "";
      const p231 = new PacketWriter(231);
      p231.writeU8(1);
      session.sendPacket(p231);
      world.broadcastLobby(
        room.channelId,
        writeRoomListEntryPacket(Math.max(0, room.roomNo - 1), room),
      );
      return true;
    }

    // C->S 103: MyRoom Set Default Bomber (`[u8 localIdx, u8 bomberId]`) -> S->C 198 (`0x00546BE3`)
    case 103: {
      if (!session.primaryAccount) return true;
      const hadTwoBytes = r.remaining >= 2;
      const b0 = r.remaining >= 1 ? r.readU8() : 0;
      const bomberId = hadTwoBytes ? r.readU8() : b0;
      const localIdx = hadTwoBytes ? b0 : 0;
      const acct = session.accounts[localIdx] ?? session.primaryAccount;
      const updated = world.db.setDefaultBomber(acct.uid, bomberId);
      if (updated) {
        session.accounts[localIdx] = updated;
      }
      // Verified in CA.exe.c (`0x00546BE3`): `[u32 bomberId, u8(0)]` (TW `sub_5CDBF2(4)` == true)
      const p198 = new PacketWriter(198);
      p198.writeU32(Math.max(0, Math.min(12, bomberId)));
      p198.writeU8(0);
      session.sendPacket(p198);
      return true;
    }

    // C->S 117: server macro-chat interpretation outside Game; client compatibility
    // and applicability to every non-game stage have not been established.
    case 117: {
      if (session.stageId === StageId.Game) return false;
      if (!room || !session.primaryAccount) return true;
      /* macroIdx */ if (r.remaining >= 2) r.readU16();
      /* zero */ if (r.remaining >= 2) r.readU16();
      const macroText = r.remaining >= 2 ? r.readStr() : "";
      if (macroText) {
        const p21 = new PacketWriter(21);
        p21.writeStr(`${session.primaryAccount.nickname} : ${macroText}`);
        p21.writeU8(0);
        world.broadcastRoom(room, p21);
      }
      return true;
    }

    // C->S 101 (`0x0055B5A0` in `CExchangeStage`): Trade Security Unlock (`[str ssnOrPw]`) -> S->C 130 (`0x0055B611`) + S->C 127 [1]
    case 101: {
      if (!room || !room.isExchange || !room.exchangeState || !session.primaryAccount) return true;
      /* ssnOrPassword */ if (r.remaining >= 2) r.readStr();
      const mySlot = room.slots.find((s) => s.sessionId === session.sessionId);
      if (!mySlot) return true;

      room.exchangeState.unlockedSlots.add(mySlot.slotIdx);
      // S->C 130 (`0x0055B611`): `u8(1)` = SSN/Password matched (`u8(0)` shows `"SSNMismatched"`)
      const p130 = new PacketWriter(130);
      p130.writeU8(1);
      session.sendPacket(p130);

      // S->C 127 (`0x00559DCC` case 1 `"ExUnlocked"`): `[u8(1), str actorNick]`
      const p127 = new PacketWriter(127);
      p127.writeU8(1);
      p127.writeStr(session.primaryAccount.nickname);
      world.broadcastRoom(room, p127);
      return true;
    }

    // C->S 100 (`0x00558250` in `CExchangeStage`): Trade Offer / Reset / Confirm (`[u8 action, ...]`)
    case 100: {
      if (!room || !room.isExchange || !room.exchangeState || !session.primaryAccount || r.remaining < 1) {
        return true;
      }
      const exState = room.exchangeState;
      const mySlot = room.slots.find((s) => s.sessionId === session.sessionId);
      if (!mySlot) return true;
      const mySlotIdx = mySlot.slotIdx;
      const otherSlotIdx = mySlotIdx === 0 ? 1 : 0;
      const otherSlot = room.slots[otherSlotIdx];
      const otherSess =
        otherSlot && otherSlot.sessionId !== null ? world.sessions.get(otherSlot.sessionId) : undefined;

      const action = r.readU8();
      // Client dialog can also send action 5; this handler has no dedicated
      // action 5 branch. Do not infer its behavior from the action 2 branch.

      // Action 3 (`0x0055CF70`): Set Offered Lucci & CStockInfo Items (`[u32 lucci, u8 cnt, cnt × [u32 id, raw(16) sysTime]]`)
      if (action === ServerExchangeAction.SUBMIT_OFFER) {
        const offeredLucci = r.remaining >= 4 ? r.readU32() : 0;
        const itemCnt = r.remaining >= 1 ? r.readU8() : 0;

        if (itemCnt > 6) {
          const pErr = new PacketWriter(127);
          pErr.writeU8(15); // "ExExceededLimit"
          session.sendPacket(pErr);
          return true;
        }

        const freshAcct = world.db.getAccountByUid(session.primaryAccount.uid);
        if (!freshAcct || offeredLucci > freshAcct.lucci) {
          const pErr = new PacketWriter(127);
          pErr.writeU8(17); // "ExIllegalLucci"
          session.sendPacket(pErr);
          return true;
        }

        const ownedItems = world.db.getUserItems(freshAcct.uid);
        const shopIdByCode = new Map<string, number>();
        for (const c of world.db.getShopCatalog()) {
          shopIdByCode.set(c.itemCode, c.shopItemId);
        }

        const usedUids = new Set<number>();
        const parsedOffers: ExchangeOfferItem[] = [];
        for (let i = 0; i < itemCnt && r.remaining >= 4; i++) {
          const rawId = r.readU32();
          const sysTime = r.remaining >= 16 ? r.readRaw(16) : new Uint8Array(16);
          const matched = ownedItems.find(
            (it) =>
              !usedUids.has(it.itemUid) &&
              (it.itemUid === rawId || (shopIdByCode.get(it.itemCode) ?? 0) === rawId),
          );
          if (!matched) {
            const pErr = new PacketWriter(127);
            pErr.writeU8(13); // "ExResetOnError"
            world.broadcastRoom(room, pErr);
            return true;
          }
          usedUids.add(matched.itemUid);
          parsedOffers.push({ rawId, itemUid: matched.itemUid, sysTime });
        }

        exState.offers.set(mySlotIdx, { lucci: offeredLucci, items: parsedOffers });
        exState.confirmedSlots.clear();

        // S->C 128 (`0x005578FF` + `0x0055D805`): `[u8 slotIdx, u32 lucci, u8 cnt, cnt × [u32 rawId, raw(16) sysTime]]`
        const p128 = new PacketWriter(128);
        p128.writeU8(mySlotIdx);
        p128.writeU32(offeredLucci);
        p128.writeU8(parsedOffers.length);
        for (const off of parsedOffers) {
          p128.writeU32(off.rawId);
          p128.writeRaw(off.sysTime);
        }
        world.broadcastRoom(room, p128);

        // S->C 126 (`0x0055C14B` -> `sub_559DCC` case 4 `"ExConfirm"`): `[u8 slotIdx, u8(4), str actorNick]`
        const p126 = new PacketWriter(126);
        p126.writeU8(mySlotIdx);
        p126.writeU8(4);
        p126.writeStr(freshAcct.nickname);
        world.broadcastRoom(room, p126);
        return true;
      }

      // Action 0 / 1: Reset / Cancel Trade Lock
      if (action === ServerExchangeAction.RESET || action === ServerExchangeAction.CANCEL_LOCK) {
        exState.confirmedSlots.clear();
        exState.offers.set(mySlotIdx, { lucci: 0, items: [] });

        const p128 = new PacketWriter(128);
        p128.writeU8(mySlotIdx);
        p128.writeU32(0);
        p128.writeU8(0);
        world.broadcastRoom(room, p128);

        const p127 = new PacketWriter(127);
        p127.writeU8(7); // "ExReset"
        p127.writeStr(session.primaryAccount.nickname);
        world.broadcastRoom(room, p127);
        return true;
      }

      // Action 2: Press "Exchange" Final Confirmation!
      if (action === ServerExchangeAction.CONFIRM) {
        if (!otherSlot?.user || !otherSess?.primaryAccount) {
          const pErr = new PacketWriter(127);
          pErr.writeU8(13);
          session.sendPacket(pErr);
          return true;
        }

        exState.confirmedSlots.add(mySlotIdx);

        if (!exState.confirmedSlots.has(otherSlotIdx)) {
          // Wait for partner (`case 9` `"ExWaitExchange"` to self, `case 8` `"ExExchangePressed"` to partner)
          const pSelf = new PacketWriter(127);
          pSelf.writeU8(9);
          session.sendPacket(pSelf);

          const pPartner = new PacketWriter(127);
          pPartner.writeU8(8);
          pPartner.writeStr(session.primaryAccount.nickname);
          otherSess.sendPacket(pPartner);
          return true;
        }

        // BOTH traders pressed Exchange -> Execute Atomic SQLite Swap!
        const offer0 = exState.offers.get(0) ?? { lucci: 0, items: [] };
        const offer1 = exState.offers.get(1) ?? { lucci: 0, items: [] };
        const sess0 = room.slots[0]?.sessionId !== null ? world.sessions.get(room.slots[0]!.sessionId!) : undefined;
        const sess1 = room.slots[1]?.sessionId !== null ? world.sessions.get(room.slots[1]!.sessionId!) : undefined;
        const uid0 = room.slots[0]?.user?.uid ?? 0;
        const uid1 = room.slots[1]?.user?.uid ?? 0;

        const txRes = world.db.executePlayerTrade(
          uid0,
          uid1,
          offer0.lucci,
          offer1.lucci,
          offer0.items.map((x) => x.itemUid),
          offer1.items.map((x) => x.itemUid),
        );

        exState.confirmedSlots.clear();
        exState.offers.set(0, { lucci: 0, items: [] });
        exState.offers.set(1, { lucci: 0, items: [] });

        if (!txRes.ok) {
          const pErr = new PacketWriter(127);
          pErr.writeU8(txRes.errCode ?? 13);
          world.broadcastRoom(room, pErr);
          world.broadcastRoom(room, buildExchangeErrorNoticePacketS2C34(7));
          return true;
        }

        // Clear both visual trade trays (`S->C 128`)
        for (const sIdx of [0, 1]) {
          const pClear = new PacketWriter(128);
          pClear.writeU8(sIdx);
          pClear.writeU32(0);
          pClear.writeU8(0);
          world.broadcastRoom(room, pClear);
        }

        // Refresh account + inventory + Lucci (`S->C 16` + `S->C 197`) and send `S->C 127` case 14 `"ExLucciTax"`!
        const syncTrader = (
          traderSess: PlayerSession | undefined,
          slotIdx: number,
          partnerNick: string,
          netLucci: number,
          taxLucci: number,
        ): void => {
          if (!traderSess || !traderSess.primaryAccount) return;
          const updated = world.db.getAccountByUid(traderSess.primaryAccount.uid);
          if (!updated) return;
          traderSess.accounts[0] = updated;
          if (room.slots[slotIdx]) {
            room.slots[slotIdx]!.user = updated;
            room.slots[slotIdx]!.equippedItems = world.db.getEquippedItems(updated.uid);
          }

          // S->C 127 (`0x00559DCC` case 14 `"ExLucciTax"`): `[u8(14), str partnerNick, u32 netLucci, u32 taxLucci]`
          // Client subtracts the second u32 from the first; since netLucci is
          // already post-tax this may display double tax. Wire semantics unverified.
          const pDone = new PacketWriter(127);
          pDone.writeU8(14);
          pDone.writeStr(partnerNick);
          pDone.writeU32(netLucci);
          pDone.writeU32(taxLucci);
          traderSess.sendPacket(pDone);

          // S->C 16: Sync Lucci & Equipped
          const eq = world.db.getEquippedItems(updated.uid);
          const p16 = new PacketWriter(16);
          p16.writeU8(0);
          p16.writeU8(updated.level);
          p16.writeU32(updated.exp);
          p16.writeU32(updated.lucci);
          p16.writeU32(world.assets.fxstockIni.c2sHash);
          p16.writeU32(world.assets.stringtableIni.c2sHash);
          p16.writeU32(world.assets.packagemapIni.c2sHash);
          p16.writeStr(world.serverNotice);
          p16.writeU32(eq.length);
          for (const it of eq) {
            p16.writeU8(it.category);
            p16.writeU32(it.itemUid);
            p16.writeStr(it.itemCode);
          }
          traderSess.sendPacket(p16);

          // S->C 197: Sync Inventory
          const allItems = world.db.getUserItems(updated.uid);
          const p197 = new PacketWriter(197);
          p197.writeU16(allItems.length);
          for (const it of allItems) writeUserItem(p197, it);
          traderSess.sendPacket(p197);
        };

        const nick0 = sess0?.primaryAccount?.nickname ?? "玩家A";
        const nick1 = sess1?.primaryAccount?.nickname ?? "玩家B";
        syncTrader(sess0, 0, nick1, txRes.netToA ?? 0, txRes.taxFromB ?? 0);
        syncTrader(sess1, 1, nick0, txRes.netToB ?? 0, txRes.taxFromA ?? 0);
        world.broadcastRoom(room, buildExchangeAccessoriesPacketS2C129(room));
      } else if (action === ServerExchangeAction.ERROR_NOTICE) {
        const errCode = r.remaining >= 1 ? r.readU8() : 7;
        session.sendPacket(buildExchangeErrorNoticePacketS2C34(errCode));
      }
      return true;
    }

    // C->S 106 (`0x0049DC68`): Leave Exchange Room -> Return to Lobby
    case 106: {
      if (session.roomNo > 0) {
        const chId = session.channelId;
        world.removeSessionFromRoom(session, 0);
        const p99 = new PacketWriter(99);
        p99.writeU16(11);
        session.sendPacket(p99);
        enterChannelLobby(session, world, chId);
      }
      return true;
    }

    // C->S 92 (`0x004D54B1` `"BanAgree"` Ballot Reply `[u32 targetUid, u8 agreeFlag]`) -> `S->C 111` (`0x004DCA51`)
    case 92: {
      if (!room || !room.activeVoteKick || !session.primaryAccount || r.remaining < 4) return true;
      const votedTargetUid = r.readU32();
      const agreeFlag = r.remaining >= 1 ? r.readU8() : 0;
      const vk = room.activeVoteKick;

      if (votedTargetUid !== vk.targetUid || session.primaryAccount.uid === vk.targetUid) {
        return true;
      }

      if (agreeFlag !== 0) {
        vk.yesVoters.add(session.primaryAccount.uid);
        vk.noVoters.delete(session.primaryAccount.uid);
      } else {
        vk.noVoters.add(session.primaryAccount.uid);
        vk.yesVoters.delete(session.primaryAccount.uid);
      }

      const eligibleCnt = room.slots.filter(
        (s) => s.user !== null && s.user.uid !== vk.targetUid && s.sessionId !== null,
      ).length;

      if (vk.yesVoters.size >= vk.requiredVotes) {
        room.activeVoteKick = undefined;
        const targetSlot = room.slots.find((s) => s.user?.uid === vk.targetUid);
        // Broadcast `S->C 111 [u8(2), str targetNick]` (`"BanUser"` `0x004DCA51`)!
        const pBan = new PacketWriter(111);
        pBan.writeU8(2);
        pBan.writeStr(vk.targetNick);
        world.broadcastRoom(room, pBan, targetSlot?.sessionId ?? undefined);

        if (targetSlot && targetSlot.sessionId !== null) {
          const kickedSess = world.sessions.get(targetSlot.sessionId);
          if (kickedSess) {
            const chId = kickedSess.channelId;
            world.removeSessionFromRoom(kickedSess, 1);
            const p99 = new PacketWriter(99);
            p99.writeU16(11);
            kickedSess.sendPacket(p99);
            enterChannelLobby(kickedSess, world, chId);
          }
        }
      } else if (eligibleCnt - vk.noVoters.size < vk.requiredVotes) {
        room.activeVoteKick = undefined;
        // Broadcast `S->C 111 [u8(3), str targetNick]` (`"CannotBan"` `0x004DCA51`)!
        const pFail = new PacketWriter(111);
        pFail.writeU8(3);
        pFail.writeStr(vk.targetNick);
        world.broadcastRoom(room, pFail);
      }
      return true;
    }

    // C->S 98 (`0x004B8E2C`): Toggle Observer / Spectator Mode (`[u8 observerFlag]`)
    case 98: {
      if (!room) return true;
      const obsFlag = r.remaining >= 1 ? r.readU8() : 1;
      const mySlot = room.slots.find((s) => s.sessionId === session.sessionId);
      if (!mySlot) return true;

      if (obsFlag !== 0) {
        mySlot.team = 8; // Team 8 = Spectator / Observer
        room.observerSessionIds.add(session.sessionId);
      } else {
        mySlot.team = 0;
        room.observerSessionIds.delete(session.sessionId);
      }

      const p105 = new PacketWriter(105);
      p105.writeU8(((mySlot.slotIdx & 0x0f) << 4) | (mySlot.team & 0x0f));
      p105.writeU8(mySlot.ready ? 1 : 0);
      p105.writeU8(0xf0);
      world.broadcastRoom(room, p105);

      world.broadcastRoom(room, buildRoomSlotSyncPacketS2C104(room, mySlot));
      return true;
    }

    // C->S 96 (`0x004D0627` `[u8 slotIdx, u8 isPlus]` in `CPrepareStagePractice`, or `[u8 slotIdx, u8 opt]`):
    // Sets `*(this + 1988) = 8` on client; MUST broadcast `S->C 108 [u8 slotIdx, u16 val]` (`0x004D05C1`) to unlock!
    case 96: {
      if (!room) return true;
      let slotIdx = room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ?? 0;
      let val = 0;
      if (r.remaining >= 2) {
        slotIdx = r.readU8() & 0x07;
        val = r.readU8();
      } else if (r.remaining === 1) {
        val = r.readU8();
      }
      if (room.gameMode === 15) {
        const targetSlot = room.slots[slotIdx];
        if (targetSlot) {
          const prevLv = Math.max(1, Math.min(31, targetSlot.handicap ?? 1));
          const nextLv =
            val > 1
              ? Math.max(1, Math.min(31, val))
              : Math.max(1, Math.min(31, prevLv + (val !== 0 ? 1 : -1)));
          targetSlot.handicap = nextLv;
          if (targetSlot.user && targetSlot.isAiBot) {
            targetSlot.user.level = nextLv;
          }
          world.broadcastRoom(room, buildPracticeHandicapPacketS2C108(slotIdx, nextLv));
          return true;
        }
      }
      room.subRule = val;
      const p108 = new PacketWriter(108);
      p108.writeU8(slotIdx & 0xff);
      p108.writeU16(val & 0xffff);
      world.broadcastRoom(room, p108);
      return true;
    }

    // C->S 105 (`0x00476AD6` Player Report / Sanction Dialog):
    // `[str targetNick, u16 sanctionCode(1021..1024), u8 periodDays(1/3/7/0), str reason]`
    case 105: {
      if (!session.primaryAccount) return true; // player reports require an established session (uid was otherwise 0)
      if (r.remaining >= 5) {
        const targetNick = r.readStr();
        const sanctionCode = r.remaining >= 2 ? r.readU16() : 1021;
        const periodDays = r.remaining >= 1 ? r.readU8() : 1;
        const reason = r.remaining >= 2 ? r.readStr() : "";
        world.db.recordPlayerReport(
          session.primaryAccount?.uid ?? 0,
          targetNick,
          sanctionCode,
          periodDays,
          reason,
        );
        const pAck = new PacketWriter(21);
        pAck.writeStr(`[系統] : 已記錄對 ${targetNick} 的檢舉單 (${sanctionCode})`);
        pAck.writeU8(1);
        session.sendPacket(pAck);
      }
      return true;
    }

    // C->S 104 previously executed room-moderation commands with no
    // trustworthy GM authorization. Reject every form until a role model and
    // the client semantics are verified. Legitimate moderation is disabled.
    case 104:
      return true;

    default:
      return false;
  }
}
