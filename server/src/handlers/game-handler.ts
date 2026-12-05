import { PacketReader, PacketWriter } from "../crypto/packet-io.ts";
import {
  type ActiveMatchState,
  type RoomModel,
  StageId,
  buildGameComponentScriptPacketS2C149,
  buildGameSlotHeartbeatPacketS2C125,
  buildNetSyncSpawnObjectPacketS2C175,
  buildRabbitNpcScriptPacketS2C149,
  buildStageLoadedReadyPacketS2C136,
  isBulaGameMode,
  isEvent2004GameMode,
  isHedgehogGameMode,
  isKartGameMode,
  isRabbitGameMode,
  isSurvivalGameMode,
} from "../models/types.ts";
import type { PlayerSession, WorldState } from "../models/world-state.ts";
import { enterChannelLobby } from "./auth-handler.ts";
import { buildGameInitPacketS2C135 } from "./room-handler.ts";

/**
 * Trace a flying `CGODart` (`S->C 145` `0x004EA9CC`) along `dir` (`0=Up, 1=Down, 2=Left, 3=Right`)
 * from `(startTileX, startTileY)` and immediately detonate the first `ActiveBomb` pierced on that ray!
 */
function fireDartRayAndDetonate(
  room: RoomModel,
  match: ActiveMatchState,
  startTileX: number,
  startTileY: number,
  dir: number,
  world: WorldState,
): void {
  const dxy: Array<[number, number]> = [
    [0, -1], // 0 = Up
    [0, 1], // 1 = Down
    [-1, 0], // 2 = Left
    [1, 0], // 3 = Right
  ];
  const [dx, dy] = dxy[dir & 0x03] ?? [0, 1];
  let cx = startTileX;
  let cy = startTileY;
  const maxSteps = Math.max(match.width, match.height);
  for (let step = 1; step <= maxSteps; step++) {
    cx += dx;
    cy += dy;
    if (cx < 0 || cy < 0 || cx >= match.width || cy >= match.height) break;

    const hitBomb = [...match.bombs.values()].find((b) => b.tileX === cx && b.tileY === cy);
    if (hitBomb) {
      world.detonateBombsImmediate(room, [hitBomb], Date.now());
      return;
    }

    const blockVal = match.blockGrid[cy * match.width + cx] ?? 0xffffffff;
    const col = world.assets.getTileCollisionType(blockVal);
    if (col.kind === "hard" || col.kind === "soft") {
      break;
    }
  }
}

/**
 * Shared authoritative Field Item Pickup & Powerup Stat Applicator for:
 *  - `C->S 111` (`CGameMsgCache::sub_4E8BEA` `0x004E8BEA`: `[u8 slotIdx, u8 dropUid, u8 itemTypeId]`)
 *  - `C->S 141` (`0x00585895`: `[u8 slotIdx, u8 cellIdx, u8 itemTypeId]`)
 * Emits `S->C 141` (`CGameStage::sub_4ECAAA` `0x004ECAAA`), which clears `CGameMsgCache + 12058` via `sub_4E92BB`.
 */
function applyFieldItemPickupAndBroadcastS2C141(
  room: RoomModel,
  match: ActiveMatchState,
  slotIdx: number,
  dropUidOrCellIdx: number,
  itemTypeId: number,
  world: WorldState,
): void {
  let colX = dropUidOrCellIdx % match.width;
  let rowY = Math.floor(dropUidOrCellIdx / match.width);
  if (!match.drops.delete(`${colX},${rowY}`)) {
    for (const [key, drop] of match.drops.entries()) {
      if ((drop.dropUid & 0xff) === (dropUidOrCellIdx & 0xff)) {
        colX = drop.tileX;
        rowY = drop.tileY;
        match.drops.delete(key);
        break;
      }
    }
  }

  const rt = match.players.get(slotIdx);
  if (rt) {
    const bomberAttr = world.assets.bombers[rt.bomberId];
    if (itemTypeId === 0) rt.bmbStat = Math.min(bomberAttr?.bmbMax ?? 10, rt.bmbStat + 1);
    else if (itemTypeId === 1) rt.pwrStat = Math.min(bomberAttr?.pwrMax ?? 7, rt.pwrStat + 1);
    else if (itemTypeId === 2) rt.spdStat = Math.min(bomberAttr?.spdMax ?? 7, rt.spdStat + 1);
    else if (itemTypeId === 3) rt.pwrStat = bomberAttr?.pwrMax ?? 7;
    else if (itemTypeId === 5 || itemTypeId === 84) rt.dartCnt = Math.min(9, rt.dartCnt + 2);
    else if (itemTypeId >= 6 && itemTypeId <= 8) {
      // Mount pickup (`6=Owl, 7=Turtle, 8=UFO`) -> equips blast-shield mount & emits S->C 142 (`0x004EB01C`)!
      rt.mountType = itemTypeId - 5;
      rt.spdStat = itemTypeId === 7 ? 5 : bomberAttr?.spdMax ?? 7;
      const p142 = new PacketWriter(142);
      p142.writeU8(slotIdx & 0x0f);
      p142.writeU8(colX & 0xff);
      p142.writeU8(rowY & 0xff);
      world.broadcastRoom(room, p142);
    } else if (itemTypeId === 9 || itemTypeId === 86 || (itemTypeId >= 95 && itemTypeId <= 105)) {
      rt.needleCnt = Math.min(9, rt.needleCnt + 1);
    } else if (itemTypeId === 91) {
      // `#91` `ItemShield` -> grants 5s blast protection (`S->C 144` `0x3`)!
      rt.shieldUntilMs = Date.now() + 5000;
      const pShield = new PacketWriter(144);
      pShield.writeU8((0x3 << 4) | (slotIdx & 0x0f));
      pShield.writeU16(rt.pixelX);
      pShield.writeU16(rt.pixelY);
      pShield.writeU8(1);
      world.broadcastRoom(room, pShield);
    } else if (itemTypeId === 93) {
      // `#93` `ItemSOSAirplane` -> calls Airplane Supply Drop (`S->C 169` `"Game/AirPlane1"`)!
      world.triggerAirplaneSupplyDrop(room, 4);
    }

    // `CEvent2004Component` (`0x004FE9BA` -> `sub_4FF169` `0x004FF169` `S->C 131 [str winnerNick]`):
    if (
      isEvent2004GameMode(room.gameMode, room.subRule, room.mapFileName) &&
      (itemTypeId === 24 || (itemTypeId >= 12 && itemTypeId <= 45))
    ) {
      rt.eventGiftCount = (rt.eventGiftCount ?? 0) + 1;
      const winnerNick = room.slots[slotIdx]?.user?.nickname ?? "";
      if (winnerNick) {
        const p131 = new PacketWriter(131);
        p131.writeStr(winnerNick);
        world.broadcastRoom(room, p131);
      }
    }
  }

  const p141 = new PacketWriter(141);
  p141.writeU8(slotIdx & 0xff);
  p141.writeU8(dropUidOrCellIdx & 0xff);
  p141.writeU8(itemTypeId & 0xff);
  world.broadcastRoom(room, p141);
}

export function handleGamePacket(
  session: PlayerSession,
  opcode: number,
  r: PacketReader,
  world: WorldState,
): boolean {
  if (opcode < 107 || opcode > 153) return false;

  const room =
    session.channelId > 0 && session.roomNo > 0
      ? world.roomsByChannel.get(session.channelId)?.get(session.roomNo)
      : undefined;
  const match = room?.match;

  switch (opcode) {
    // C->S 108:
    //  - `CGameMsgCache::sub_4E8DC1` (`0x004E8DC1` <- `sub_4EE238` `0x004EE238`, `9` bytes):
    //    Shoe Bomb Kick `[u8 (((dir+4)<<4)|(slotIdx&0xF)), u16 bombUid, u8 srcColX, u8 srcRowY, u8 dstColX, u8 dstRowY, u16 durationMs]`
    //    -> Updates bomb coordinates & broadcasts `S->C 139` (`0x004EC6AE`: `[u8 tagByte, u16 bombUid, u8 dstColX, u8 dstRowY]`)!
    //  - Server-only fallback: any payload shorter than 9 bytes (including a
    //    truncated movement packet) is treated as ready. A matching client
    //    short-packet sender and readiness semantics have not been verified.
    case 108: {
      if (!room || !match) return true;
      if (r.remaining >= 9) {
        if (match.finished) return true;
        const tagByte = r.readU8();
        const bombUid = r.readU16();
        const srcColX = r.readU8();
        const srcRowY = r.readU8();
        const dstColX = r.readU8();
        const dstRowY = r.readU8();
        /* durationMs */ r.readU16();
        const bomb =
          match.bombs.get(bombUid) ??
          [...match.bombs.values()].find((b) => b.tileX === srcColX && b.tileY === srcRowY);
        if (bomb && dstColX < match.width && dstRowY < match.height) {
          bomb.tileX = dstColX;
          bomb.tileY = dstRowY;
        }
        const p139 = new PacketWriter(139);
        p139.writeU8(tagByte & 0xff);
        p139.writeU16((bomb?.bombUid ?? bombUid) & 0xffff);
        p139.writeU8(dstColX & 0xff);
        p139.writeU8(dstRowY & 0xff);
        world.broadcastRoom(room, p139);
        return true;
      }
      session.sendPacket(buildGameInitPacketS2C135(match, world));
      for (const sl of room.slots) {
        if (sl.sessionId === session.sessionId) {
          world.broadcastRoom(room, buildStageLoadedReadyPacketS2C136(sl.slotIdx));
        }
      }
      return true;
    }

    // C->S 107 (`0x004E8AEF`): Place Water Bomb -> Validate & Broadcast S->C 138 (`0x004EC331`)
    case 107: {
      if (!room || !match || match.finished) return true;
      const slotIdx = r.readU8();
      const playerUid = r.readU32();
      const tileX = r.readU8();
      const tileY = r.readU8();
      const rawPower = r.readU8();
      const bombFlags = r.readU8();
      let extA = 0;
      let extB = 0;
      let extC = 0;
      let customFuseMs = 2700;
      if ((bombFlags & 0x20) !== 0 && r.remaining >= 5) {
        extA = r.readU8();
        extB = r.readU8();
        extC = r.readU8();
        customFuseMs = r.readU16();
      }

      const rt = match.players.get(slotIdx);
      if (!rt || !rt.alive || rt.trapped) return true;
      if (tileX >= match.width || tileY >= match.height) return true;

      const bomberAttr = world.assets.bombers[rt.bomberId];
      const maxBombs = bomberAttr?.bmbMax ?? 10;
      const maxPower = bomberAttr?.pwrMax ?? 10;
      if (rt.curBombsPlaced >= maxBombs) return true;

      for (const b of match.bombs.values()) {
        if (b.tileX === tileX && b.tileY === tileY) return true;
      }

      const clampedPower = Math.max(1, Math.min(maxPower, rawPower));
      const nowMs = Date.now();
      const bombUid = match.nextBombUid++;
      rt.curBombsPlaced++;

      match.bombs.set(bombUid, {
        bombUid,
        ownerSlot: slotIdx,
        ownerUid: playerUid || rt.uid,
        tileX,
        tileY,
        power: clampedPower,
        flags: bombFlags,
        placedAtMs: nowMs,
        explodeAtMs: nowMs + customFuseMs,
      });

      const p138 = new PacketWriter(138);
      p138.writeU8(slotIdx);
      p138.writeU32(bombUid);
      p138.writeU32(rt.uid);
      p138.writeU32((nowMs - match.startedAtMs) >>> 0);
      p138.writeU8(tileX);
      p138.writeU8(tileY);
      p138.writeU8(clampedPower);
      p138.writeU8(bombFlags);
      if ((bombFlags & 0x20) !== 0) {
        p138.writeU8(extA);
        p138.writeU8(extB);
        p138.writeU8(extC);
      }
      p138.writeU16(customFuseMs);
      p138.writeU16(0);
      p138.writeU8(0);
      world.broadcastRoom(room, p138);
      return true;
    }

    // C->S 109 (`CGOBomb::sub_443339` `0x00443339`):
    // Observed clients send [u16, u8, u8, u16]; the last value may be 0,
    // 300 or calculated. Its full semantics are not established. The server
    // currently branches on zero/nonzero, and defaults a missing u16 to zero.
    // -> Emits `S->C 137` (`0x004EC8CB`) + `S->C 139` (`0x004EC6AE`)!
    case 109: {
      if (!room || !match || match.finished) return true;
      const bombUid = r.readU16();
      const x = r.readU8();
      const y = r.readU8();
      const action = r.remaining >= 2 ? r.readU16() : 0;

      const bomb = match.bombs.get(bombUid);
      const actorSlot =
        bomb?.ownerSlot ??
        room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ??
        0;

      if (action === 0) {
        // `S->C 137` (`0x004EC8CB`): `[u8 cnt(1), u16 bombUid, u8 subType(0=detonate), u32 flameMask]`
        const p137 = new PacketWriter(137);
        p137.writeU8(1);
        p137.writeU16(bombUid);
        p137.writeU8(0);
        p137.writeU32(0x0f0f0f0f);
        world.broadcastRoom(room, p137);

        if (bomb) {
          world.detonateBombsImmediate(room, [bomb], Date.now());
        }
      } else {
        if (bomb) {
          bomb.tileX = x;
          bomb.tileY = y;
        }
        const p137 = new PacketWriter(137);
        p137.writeU8(1);
        p137.writeU16(bombUid);
        p137.writeU8(1); // 1 = snap/re-arm landed bomb
        world.broadcastRoom(room, p137);
      }

      // Server packs the low nibble of the C->S tail into S->C 139; the
      // client reads the high nibble as a mode, but this mapping is unverified.
      const p139 = new PacketWriter(139);
      p139.writeU8(((action & 0x0f) << 4) | (actorSlot & 0x0f));
      p139.writeU16(bombUid);
      p139.writeU8(x);
      p139.writeU8(y);
      world.broadcastRoom(room, p139);
      return true;
    }

    // C->S 118 (`0x004EA340`..`0x004EA4E1`): CGameStage Bomb Sub-Operations (`subOp = 1, 2, 3, 4`)
    case 118: {
      if (!room || !match || match.finished || r.remaining < 5) return true;
      const slotIdx = r.readU8() & 0x0f;
      const subOp = r.readU8();
      const rt = match.players.get(slotIdx);
      if (!rt || !rt.alive || rt.trapped) return true;

      if (subOp === 1 || subOp === 3) {
        let tileX = 0;
        let tileY = 0;
        let rawPower = rt.pwrStat;
        let bombFlags = 0;
        let extA = 0;
        let extB = 0;
        let extC = 0;
        let fuseMs = 2700;

        if (subOp === 1) {
          // sub_4EA340: [slotIdx, 1, rowY, colX, power, bombFlags]
          tileY = r.readU8();
          tileX = r.readU8();
          rawPower = r.remaining >= 1 ? r.readU8() : rt.pwrStat;
          bombFlags = r.remaining >= 1 ? r.readU8() : 0;
        } else {
          // sub_4EA4E1: [slotIdx, 3, (power|0x20), extA, extB, extC, u16 fuseMs, rowY, colX]
          const pByte = r.readU8();
          rawPower = pByte & 0x1f;
          bombFlags = 0x20;
          extA = r.remaining >= 1 ? r.readU8() : 0;
          extB = r.remaining >= 1 ? r.readU8() : 0;
          extC = r.remaining >= 1 ? r.readU8() : 0;
          fuseMs = r.remaining >= 2 ? r.readU16() : 2000;
          tileY = r.remaining >= 1 ? r.readU8() : 0;
          tileX = r.remaining >= 1 ? r.readU8() : 0;
        }

        if (tileX >= match.width || tileY >= match.height) return true;
        const bomberAttr = world.assets.bombers[rt.bomberId];
        const maxBombs = bomberAttr?.bmbMax ?? 10;
        const maxPower = bomberAttr?.pwrMax ?? 10;
        if (rt.curBombsPlaced >= maxBombs) return true;
        for (const b of match.bombs.values()) {
          if (b.tileX === tileX && b.tileY === tileY) return true;
        }

        const clampedPower = Math.max(1, Math.min(maxPower, rawPower));
        const nowMs = Date.now();
        const bombUid = match.nextBombUid++;
        rt.curBombsPlaced++;
        match.bombs.set(bombUid, {
          bombUid,
          ownerSlot: slotIdx,
          ownerUid: rt.uid,
          tileX,
          tileY,
          power: clampedPower,
          flags: bombFlags,
          placedAtMs: nowMs,
          explodeAtMs: nowMs + fuseMs,
        });

        const p138 = new PacketWriter(138);
        p138.writeU8(slotIdx);
        p138.writeU32(bombUid);
        p138.writeU32(rt.uid);
        p138.writeU32((nowMs - match.startedAtMs) >>> 0);
        p138.writeU8(tileX);
        p138.writeU8(tileY);
        p138.writeU8(clampedPower);
        p138.writeU8(bombFlags);
        if ((bombFlags & 0x20) !== 0) {
          p138.writeU8(extA);
          p138.writeU8(extB);
          p138.writeU8(extC);
        }
        p138.writeU16(fuseMs);
        p138.writeU16(0);
        p138.writeU8(0);
        world.broadcastRoom(room, p138);
        return true;
      }

      // subOp === 2 or 4: Bomb Slide / Throw (`[slotIdx, 2|4, a, b, c]`) OR `sub_4EA457` (`0x004EA457`: `[owner, 2, itemType, rowY, colX]` -> `S->C 181` / `180`)
      const bA = r.readU8();
      const bB = r.readU8();
      const bC = r.remaining >= 1 ? r.readU8() : 0;
      const bomb = bC > 0 ? match.bombs.get(bC) : undefined;
      if (bomb && bA < match.width && bB < match.height) {
        bomb.tileX = bA;
        bomb.tileY = bB;
        const p139 = new PacketWriter(139);
        p139.writeU8(((subOp & 0x0f) << 4) | (slotIdx & 0x0f));
        p139.writeU16(bomb.bombUid);
        p139.writeU8(bA);
        p139.writeU8(bB);
        world.broadcastRoom(room, p139);
      } else if (subOp === 2 && bC < match.width && bB < match.height) {
        // `sub_4EA457` (`0x004EA457` -> `S->C 181` `0x004EEC85`): `[u8 slotIdx, u8 itemTypeId, u8 rowY, u8 colX]`
        match.traps.set(`${bC},${bB}`, {
          ownerSlot: slotIdx,
          tileX: bC,
          tileY: bB,
          flagsOrType: bA,
          placedAtMs: Date.now(),
        });
        const p181 = new PacketWriter(181);
        p181.writeU8(slotIdx & 0x0f);
        p181.writeU8(bA & 0xff);
        p181.writeU8(bB & 0xff);
        p181.writeU8(bC & 0xff);
        world.broadcastRoom(room, p181);
      } else if (subOp === 4 && bC < match.width && bB < match.height) {
        // `S->C 180` (`[u8 slotIdx, u8 arg, u8 rowY, u8 colX]`)
        const p180 = new PacketWriter(180);
        p180.writeU8(slotIdx & 0x0f);
        p180.writeU8(bA & 0xff);
        p180.writeU8(bB & 0xff);
        p180.writeU8(bC & 0xff);
        world.broadcastRoom(room, p180);
      }
      return true;
    }

    // C->S 110:
    //  - `CGameMsgCache::sub_4E8D41` (`0x004E8D41` <- `sub_4EE0B1` `0x004EE0B1`, `6` bytes):
    //    Pushable Block (`PushBox`) Slide `[u8 blockSubType, u8 srcRowY, u8 srcColX, u8 dstRowY, u8 dstColX, u8 slotIdx]`
    //    -> Moves block in `match.blockGrid` & broadcasts `S->C 140` (`0x004EC806` `6` bytes)!
    //  - Legacy `0`-byte Leave Match Early -> Return to Lobby
    case 110: {
      if (r.remaining >= 6) {
        if (!room || !match || match.finished) return true;
        const blockSubType = r.readU8();
        const srcRowY = r.readU8();
        const srcColX = r.readU8();
        const dstRowY = r.readU8();
        const dstColX = r.readU8();
        const slotIdx = r.readU8();
        if (
          srcRowY < match.height &&
          srcColX < match.width &&
          dstRowY < match.height &&
          dstColX < match.width
        ) {
          const srcIdx = srcRowY * match.width + srcColX;
          const dstIdx = dstRowY * match.width + dstColX;
          const srcTile = match.blockGrid[srcIdx] ?? 0xffffffff;
          const dstCollision = world.assets.getTileCollisionType(match.blockGrid[dstIdx] ?? 0xffffffff);
          if (srcTile !== 0xffffffff && dstCollision.kind === "empty") {
            match.blockGrid[srcIdx] = 0xffffffff;
            match.blockGrid[dstIdx] = srcTile;
          }
          const p140 = new PacketWriter(140);
          p140.writeU8(blockSubType & 0xff);
          p140.writeU8(srcRowY & 0xff);
          p140.writeU8(srcColX & 0xff);
          p140.writeU8(dstRowY & 0xff);
          p140.writeU8(dstColX & 0xff);
          p140.writeU8(slotIdx & 0xff);
          world.broadcastRoom(room, p140);
        }
        return true;
      }
      if (session.roomNo > 0) {
        const chId = session.channelId;
        world.removeSessionFromRoom(session, 0);
        enterChannelLobby(session, world, chId);
      }
      return true;
    }

    // C->S 111 / 112:
    //  - `C->S 111` (`CGameMsgCache::sub_4E8BEA` `0x004E8BEA`, `3` bytes): `[u8 slotIdx, u8 dropUid, u8 itemTypeId]`
    //    -> Field Item Pickup -> `S->C 141` (`0x004ECAAA`, clears `CGameMsgCache + 12058` via `sub_4E92BB`)!
    //  - `C->S 112` (`CGameMsgCache::sub_4E8C5B` `0x004E8C5B`, `3` bytes): `[u8 slotIdx, u8 rowY, u8 colX]`
    //    -> Tile-Coord Trap / Ground Item Trigger -> `S->C 142` (`0x004EB01C`, clears `CGameMsgCache + 12378` via `sub_4E9326`)!
    //  - `0`-byte Heartbeat Ping -> Broadcasts `S->C 125 [u8 slotIdx]` (`0x005ECBF0`)
    case 111:
    case 112: {
      session.lastGamePongAtMs = Date.now();
      if (room && match) {
        if (opcode === 111 && r.remaining >= 3 && !match.finished) {
          const slotIdx = r.readU8() & 0x0f;
          const dropUid = r.readU8();
          const itemTypeId = r.readU8();
          applyFieldItemPickupAndBroadcastS2C141(room, match, slotIdx, dropUid, itemTypeId, world);
          return true;
        }
        if (opcode === 112 && r.remaining >= 3 && !match.finished) {
          const slotIdx = r.readU8() & 0x0f;
          const rowY = r.readU8();
          const colX = r.readU8();
          match.traps.delete(`${colX},${rowY}`);
          const p142 = new PacketWriter(142);
          p142.writeU8(slotIdx & 0xff);
          p142.writeU8(rowY & 0xff);
          p142.writeU8(colX & 0xff);
          world.broadcastRoom(room, p142);
          return true;
        }
        const mySlot = room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx;
        if (mySlot !== undefined) {
          const rt = match.players.get(mySlot);
          if (rt) rt.clientReadyAck = true;
          world.broadcastRoom(room, buildGameSlotHeartbeatPacketS2C125(mySlot));
        }
      }
      return true;
    }

    // C->S 135 (`0x004EA8FA`): Client 5 × u32 Stat Telemetry Summary (`[5 × u32]`)
    case 135: {
      const stats: number[] = [];
      for (let i = 0; i < 5 && r.remaining >= 4; i++) {
        stats.push(r.readU32());
      }
      if (room && match) {
        const mySlot = room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx;
        const rt = mySlot !== undefined ? match.players.get(mySlot) : undefined;
        if (rt) rt.statTelemetry = stats;
      }
      return true;
    }

    // C->S 113: Multiplexed Player Core Action (All 16 sub-ops `0x0..0xF`, mirrors `S->C 144`!)
    case 113: {
      if (!room || !match || match.finished || r.remaining < 5) return true;
      const tagByte = r.readU8();
      const subOp = (tagByte >>> 4) & 0x0f;
      const slotIdx = tagByte & 0x0f;
      const px = r.readU16();
      const py = r.readU16();

      const rt = match.players.get(slotIdx);
      if (rt) {
        rt.pixelX = px;
        rt.pixelY = py;
        if (rt.alive && !rt.trapped && subOp !== 0x0 && subOp !== 0x2 && subOp !== 0x4) {
          world.updateRabbitOnStateChange(room, slotIdx, false);
          if (world.checkKartCheckpointProgress(room, rt)) {
            return true;
          }
        }
        // `CHedgehogComponent` (`gameMode === 11`, `0x004FFB32` + `CGOHedgehog` `0x005005D5`):
        // Hedgehog prick interaction: when a transformed Hedgehog (or active player in mode 11) touches a trapped bubble!
        if (isHedgehogGameMode(room.gameMode) && rt.alive && subOp !== 0x0 && subOp !== 0x4) {
          if (rt.trapped) rt.isHedgehog = true;
          for (const other of match.players.values()) {
            if (other.slotIdx === slotIdx || !other.alive || !other.trapped) continue;
            if (Math.abs(other.pixelX - px) <= 32 && Math.abs(other.pixelY - py) <= 32) {
              const sameTeam = rt.team > 0 && rt.team === other.team;
              if (sameTeam) {
                other.trapped = false;
                other.isHedgehog = false;
                rt.saves++;
                const revPkt = new PacketWriter(144);
                revPkt.writeU8((0x7 << 4) | (other.slotIdx & 0x0f));
                revPkt.writeU16(other.pixelX);
                revPkt.writeU16(other.pixelY);
                world.broadcastRoom(room, revPkt);
              } else if (rt.isHedgehog || !rt.trapped) {
                other.alive = false;
                other.trapped = false;
                other.isHedgehog = false;
                other.deaths++;
                rt.kills++;
                const popPkt = new PacketWriter(144);
                popPkt.writeU8((0x0 << 4) | (other.slotIdx & 0x0f));
                popPkt.writeU16(other.pixelX);
                popPkt.writeU16(other.pixelY);
                popPkt.writeU8(slotIdx & 0xff);
                popPkt.writeU8(1);
                popPkt.writeU8(0);
                world.broadcastRoom(room, popPkt);
                world.emitGhostRebirthIfEnabled(room, other);
                world.checkMatchCompletion(room, Date.now());
              }
            }
          }
        }
      }

      const out = new PacketWriter(144);
      out.writeU8(tagByte);
      out.writeU16(px);
      out.writeU16(py);

      switch (subOp) {
        // 0x0: PlayerDie (`0x0044E498` -> `0x004F267E` case 0u): `[u8 killerSlot, u8 cause, u8 dropCnt, (dropCnt>0 ? u32 seed : none)]`
        case 0x0: {
          const killerSlot = r.remaining >= 1 ? r.readU8() : 0xff;
          const cause = r.remaining >= 1 ? r.readU8() : 0;
          const dropCnt = r.remaining >= 1 ? r.readU8() : 0;
          out.writeU8(killerSlot);
          out.writeU8(cause);
          out.writeU8(dropCnt);
          if (dropCnt > 0 && r.remaining >= 4) {
            out.writeU32(r.readU32());
          }
          world.broadcastRoom(room, out);
          if (rt && rt.alive) {
            rt.alive = false;
            rt.trapped = false;
            const killerRt = match.players.get(killerSlot);
            if (killerRt && killerRt.slotIdx !== slotIdx) killerRt.kills++;
            const survival = isSurvivalGameMode(room.gameMode, room.subRule, room.mapFileName);
            world.emitSurvivalKillAndLives(room, rt, killerRt, survival ? 2500 : 0);
            world.updateRabbitOnStateChange(room, slotIdx, true, killerSlot);
            if (survival || isRabbitGameMode(room.gameMode, room.subRule, room.mapFileName)) {
              rt.respawnAtMs = Date.now() + 2500;
            } else if (!world.emitGhostRebirthIfEnabled(room, rt)) {
              // Spawn `CGOInnerSoul` (`S->C 175` `0x0057B430` `classTypeId = 1`, `25` bytes) on player death!
              world.broadcastRoom(
                room,
                buildNetSyncSpawnObjectPacketS2C175(100 + slotIdx, slotIdx, 1, px, py),
              );
            }
          }
          world.checkMatchCompletion(room, Date.now());
          return true;
        }

        // 0x1: Sync / TrappedUpdate
        case 0x1: {
          if (r.remaining >= 8) {
            const mask = r.readU32();
            const dur = r.readU32();
            out.writeU32(mask);
            out.writeU32(dur);
          } else {
            while (r.remaining > 0) out.writeU8(r.readU8());
          }
          world.broadcastRoom(room, out);
          return true;
        }

        // 0x2: PlayerTrapped `[u32 bombOwnerSlot, u32 trapDurationMs]`
        case 0x2: {
          const ownerSlot = r.remaining >= 4 ? r.readU32() : 0xff;
          const dur = r.remaining >= 4 ? r.readU32() : 4500;
          if (rt && rt.alive) {
            rt.trapped = true;
            rt.trappedSinceMs = Date.now();
            rt.trappedBySlot = ownerSlot & 0xff;
          }
          out.writeU32(ownerSlot);
          out.writeU32(dur);
          world.broadcastRoom(room, out);
          world.updateRabbitOnStateChange(room, slotIdx, true, ownerSlot & 0xff);
          return true;
        }

        // 0x3: `ItemShield` Activate / Rescue (`0x004F3C7B` / `0x004F3D22` send `[u8 rescuerOr255, u8 shieldFlag]`,
        //       but `S->C 144` `0x004F267E` case 3u echoes only `[u8 shieldFlag]` — exactly 1 byte).
        //       Legacy clients send a single `u8 shieldFlag`; both forms are accepted.
        case 0x3: {
          let rescuerSlot = slotIdx;
          let shieldFlag = 0;
          if (r.remaining === 1) {
            shieldFlag = r.readU8(); // legacy 1-byte shield flag
          } else if (r.remaining >= 2) {
            rescuerSlot = r.readU8();
            shieldFlag = r.readU8();
          }
          if (rt && rt.alive) {
            rt.trapped = false;
            rt.shieldUntilMs = shieldFlag ? Date.now() + 3000 : 0;
            const savior = match.players.get(rescuerSlot);
            if (savior && savior.slotIdx !== slotIdx) savior.saves++;
          }
          out.writeU8(shieldFlag);
          world.broadcastRoom(room, out);
          return true;
        }

        // 0x6: Forced Bubble Pop / Sudden-Death Elimination (`CGameStage::sub_4EDF1F` `0x004EDF1F`
        //       -> `S->C 144` `0x004F267E` case 6u -> `sub_44D9BC` `0x0044D9BC`).
        //       `C->S 113` carries `[u8(0x60|slot), u16 px, u16 py]` with NO extra payload bytes; the
        //       trapped/struck player is immediately eliminated and match completion is re-evaluated.
        case 0x6: {
          if (rt && rt.alive) {
            rt.alive = false;
            rt.trapped = false;
            rt.mountType = 0;
            rt.deaths++;
            world.updateRabbitOnStateChange(room, slotIdx, true, slotIdx);
            const survival = isSurvivalGameMode(room.gameMode, room.subRule, room.mapFileName);
            const rabbit = isRabbitGameMode(room.gameMode, room.subRule, room.mapFileName);
            if (survival || rabbit) {
              rt.respawnAtMs = Date.now() + 2500;
            } else {
              world.emitGhostRebirthIfEnabled(room, rt);
            }
          }
          world.broadcastRoom(room, out);
          world.checkMatchCompletion(room, Date.now());
          return true;
        }

        // 0x4: BubblePoppedKill + Powerup Scatter (`0x004F267E` case 4u: `[u8 killerSlot, u8 scatterCnt, scatterCnt × [u8 colX, u8 rowY, u8 itemType]]`)
        case 0x4: {
          const killerSlot = r.remaining >= 1 ? r.readU8() : 0xff;
          out.writeU8(killerSlot);
          if (r.remaining >= 1) {
            const scatterCnt = r.readU8();
            out.writeU8(scatterCnt);
            for (let i = 0; i < scatterCnt && r.remaining >= 3; i++) {
              const sx = r.readU8();
              const sy = r.readU8();
              const sType = r.readU8();
              out.writeU8(sx);
              out.writeU8(sy);
              out.writeU8(sType);
              if (sx < match.width && sy < match.height) {
                match.drops.set(`${sx},${sy}`, {
                  dropUid: sy * match.width + sx,
                  tileX: sx,
                  tileY: sy,
                  itemTypeId: sType,
                });
              }
            }
            while (r.remaining > 0) out.writeU8(r.readU8());
          }
          world.broadcastRoom(room, out);
          if (rt && rt.alive) {
            rt.alive = false;
            rt.trapped = false;
            rt.mountType = 0;
            const killer = match.players.get(killerSlot);
            if (killer && killer.slotIdx !== slotIdx) killer.kills++;
            const survival = isSurvivalGameMode(room.gameMode, room.subRule, room.mapFileName);
            world.emitSurvivalKillAndLives(room, rt, killer, survival ? 2500 : 0);
            world.updateRabbitOnStateChange(room, slotIdx, true, killerSlot);
            if (survival) {
              if (killer && killer.kills >= 5) {
                const winKey = killer.team > 0 ? killer.team : killer.slotIdx + 10;
                world.settleMatch(room, winKey);
                return true;
              }
              rt.respawnAtMs = Date.now() + 2500;
            } else if (isRabbitGameMode(room.gameMode, room.subRule, room.mapFileName)) {
              rt.respawnAtMs = Date.now() + 2500;
            } else {
              world.emitGhostRebirthIfEnabled(room, rt);
            }
          }
          world.checkMatchCompletion(room, Date.now());
          return true;
        }

        // 0x5: Throw Dart (`CGODart` + `S->C 145`)
        case 0x5: {
          const dir = r.remaining >= 1 ? r.readU8() : 1;
          const dartType = r.remaining >= 1 ? r.readU8() : 0;
          const speed = r.remaining >= 2 ? r.readU16() : 400;
          const extra = r.remaining >= 2 ? r.readU16() : 0;
          if (rt && rt.dartCnt > 0) rt.dartCnt--;
          out.writeU8(dir);
          out.writeU8(dartType);
          out.writeU16(speed);
          out.writeU16(extra);
          world.broadcastRoom(room, out);

          // Also emit S->C 145 (`0x004EA9CC` `CGODart`) & pierce first bomb on ray!
          const p145 = new PacketWriter(145);
          p145.writeU8(0);
          p145.writeU16(px);
          p145.writeU16(py);
          p145.writeU8(dir & 0x03);
          p145.writeU16(slotIdx);
          world.broadcastRoom(room, p145);
          fireDartRayAndDetonate(room, match, Math.floor(px / 40), Math.floor(py / 40), dir, world);
          return true;
        }

        // 0x7: Teammate / Pet Bubble Rescue (`0x00449DEF` -> `0x004F267E` case 7u)
        // 0x8: `ItemNiddle` (#86) Self-Pop (`0x004F267E` case 8u)
        case 0x7:
        case 0x8: {
          if (rt && rt.alive) {
            rt.trapped = false;
            if (rt.needleCnt > 0) rt.needleCnt--;
          }
          world.broadcastRoom(room, out);
          return true;
        }

        // 0x9: `Spring` (#117) Warp Jump (`0x0044B432` -> `0x004F267E` case 9u: `[u8 dstRowY, u8 dstColX, u8 ((dist<<4)|dir)]`)
        case 0x9: {
          const dstRowY = r.remaining >= 1 ? r.readU8() : 0;
          const dstColX = r.remaining >= 1 ? r.readU8() : 0;
          const packedDistDir = r.remaining >= 1 ? r.readU8() : 0x10;
          if (rt && rt.alive && dstColX < match.width && dstRowY < match.height) {
            rt.pixelX = dstColX * 40 + 20;
            rt.pixelY = dstRowY * 40 + 20;
          }
          out.writeU8(dstRowY);
          out.writeU8(dstColX);
          out.writeU8(packedDistDir);
          world.broadcastRoom(room, out);
          if (rt) {
            world.checkKartCheckpointProgress(room, rt);
          }
          return true;
        }

        // 0xA: `ItemGreenDevil` Curse (`0x00448372` -> `0x004EDB76` -> `0x004F267E` case 0xAu)
        // 0xB: `ItemPotion` Cure (`0x004483E9` -> `0x004EDB76` -> `0x004F267E` case 0xBu)
        case 0xa:
        case 0xb: {
          world.broadcastRoom(room, out);
          return true;
        }

        // 0xC: `ItemCpNiddle` (#94) Couple Ring Heart-Beam Rescue (`0x0044E8A1` -> `0x004F267E` case 0xCu: `[u8 partnerSlot, u32 itemUid]`)
        case 0xc: {
          const tgt = r.remaining >= 1 ? r.readU8() : 0;
          const param = r.remaining >= 4 ? r.readU32() : 0;
          const tgtRt = match.players.get(tgt);
          if (tgtRt && tgtRt.alive) {
            tgtRt.trapped = false;
            tgtRt.shieldUntilMs = Date.now() + 2500;
            if (rt && rt.slotIdx !== tgt) rt.saves++;
          }
          out.writeU8(tgt);
          out.writeU32(param);
          world.broadcastRoom(room, out);
          return true;
        }

        // 0xD: `ItemShield` Expire (`0x004F267E` case 0xDu: 0 extra bytes in `CA.exe`)
        case 0xd: {
          if (rt) rt.shieldUntilMs = 0;
          while (r.remaining > 0) out.writeU8(r.readU8());
          world.broadcastRoom(room, out);
          return true;
        }

        // 0xE: `ItemSJNeedle*` (#95..#105) Special Character Needle (`0x00449AAA` -> `0x004F267E` case 0xEu: `[u8 sfxIdx, u8 shieldFlag]`)
        case 0xe: {
          const sfxIdx = r.remaining >= 1 ? r.readU8() : 0;
          const shieldFlag = r.remaining >= 1 ? r.readU8() : 1;
          if (rt && rt.alive) {
            rt.trapped = false;
            if (rt.needleCnt > 0) rt.needleCnt--;
            if (shieldFlag) rt.shieldUntilMs = Date.now() + 2500;
          }
          out.writeU8(sfxIdx);
          out.writeU8(shieldFlag);
          world.broadcastRoom(room, out);
          return true;
        }

        // 0xF: `ItemRescueCoin` (#106) `CGORescueCoinEffect` (`0x0044EB32` -> `0x004F267E` case 0xFu):
        //  - `C->S 113` (`0x0044EB32`): `[u8 freeUsed, u8 reason, u8 consumeCoin, (if consumeCoin > 0: u32 itemUid, ...)]` (or compact `[u8 consumeCoin, (u32 itemUid)]`)
        //  - `S->C 144` (`0x004F267E` case 0xFu): `[u8 consumeCoin, (if consumeCoin != 0: u32 itemUid)]` — REVIVES & UNTRAPS player!
        case 0xf: {
          let consumeCoin = 0;
          let coinItemUid = 0;
          if (r.remaining === 1 || r.remaining === 5) {
            consumeCoin = r.readU8();
            if (consumeCoin > 0 && r.remaining >= 4) coinItemUid = r.readU32();
          } else if (r.remaining >= 3) {
            /* freeUsed */ r.readU8();
            /* reason */ r.readU8();
            consumeCoin = r.readU8();
            if (consumeCoin > 0 && r.remaining >= 4) coinItemUid = r.readU32();
          }
          if (rt) {
            rt.alive = true;
            rt.trapped = false;
            rt.respawnAtMs = 0;
            rt.shieldUntilMs = Date.now() + 2500;
          }
          out.writeU8(consumeCoin ? 1 : 0);
          if (consumeCoin) {
            out.writeU32(coinItemUid >>> 0);
          }
          world.broadcastRoom(room, out);
          return true;
        }

        default: {
          while (r.remaining > 0) out.writeU8(r.readU8());
          world.broadcastRoom(room, out);
          return true;
        }
      }
    }

    // C->S 119 (`CGORabbit` `0x00522107..0x005223AF` Hopping Rabbit NPC in Rabbit-Catch Mode, `u16 subOp = 0..4`):
    // Paired with `S->C 149` (`0x004EB0BB` `type = 4`) -> `CRabbitCatchComponent::sub_523BE5` (`0x00523BE5`) -> `CGORabbit::sub_522E6C` (`0x00522E6C`)!
    case 119: {
      if (!room || !match || match.finished || r.remaining < 2) return true;
      const rabSubOp = r.readU16();
      switch (rabSubOp) {
        case 0: {
          // `0x005223AF` Catch Rabbit: `[u16(0), u16(1), u32 rabbitObjId, u32 catcherArg, u16 colX, u16 rowY]`
          /* flag1 */ if (r.remaining >= 2) r.readU16();
          const rabbitObjId = r.remaining >= 4 ? r.readU32() : 1;
          const catcherArg = r.remaining >= 4 ? r.readU32() : 0;
          const colX = r.remaining >= 2 ? r.readU16() : Math.floor(match.rabbitDropPxX / 40);
          const rowY = r.remaining >= 2 ? r.readU16() : Math.floor(match.rabbitDropPxY / 40);
          const catcherRt =
            match.players.get(catcherArg & 0x0f) ??
            [...match.players.values()].find((p) => p.uid === catcherArg) ??
            match.players.get(room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ?? 0);
          const catcherSlot = catcherRt?.slotIdx ?? (catcherArg & 0x07);
          const teamIdx =
            catcherRt && catcherRt.team >= 1 && catcherRt.team <= 2
              ? catcherRt.team - 1
              : catcherSlot & 0x07;
          const nextScore = (match.rabbitTeamScores.get(teamIdx) ?? 0) + 1;
          match.rabbitTeamScores.set(teamIdx, nextScore);
          match.rabbitDropPxX = colX * 40 + 20;
          match.rabbitDropPxY = rowY * 40 + 20;

          // Emit `S->C 149` `CGORabbit::sub_522E6C` `subOp = 4` (`[u16(4), u16 rabbitObjId, u16(4), u16 colX, u16 rowY, u32 catcherArg]`)
          world.broadcastRoom(
            room,
            buildRabbitNpcScriptPacketS2C149(rabbitObjId, 4, colX, rowY, catcherArg),
          );

          // Also sync `CRabbitCatchComponent::sub_523C6A` (`S->C 155`) live HUD counter!
          const p155 = new PacketWriter(155);
          p155.writeU16(catcherSlot & 0xffff);
          p155.writeU16(match.rabbitDropPxY & 0xffff);
          p155.writeU16(match.rabbitDropPxX & 0xffff);
          p155.writeU16(teamIdx & 0xffff);
          p155.writeU16(nextScore & 0xffff);
          world.broadcastRoom(room, p155);
          break;
        }
        case 1: {
          // `0x005222B5` Rabbit Idle Land: `[u16(1), u32 rabbitObjId, u16 colX, u16 rowY]` -> `sub_522E6C` `subOp = 2`
          const rabbitObjId = r.remaining >= 4 ? r.readU32() : 1;
          const colX = r.remaining >= 2 ? r.readU16() : 0;
          const rowY = r.remaining >= 2 ? r.readU16() : 0;
          match.rabbitDropPxX = colX * 40 + 20;
          match.rabbitDropPxY = rowY * 40 + 20;
          world.broadcastRoom(room, buildRabbitNpcScriptPacketS2C149(rabbitObjId, 2, colX, rowY));
          break;
        }
        case 2: {
          // `0x0052230E` Rabbit Despawn: `[u16(2), u16 rabbitObjId]` -> `sub_522E6C` `subOp = 7`
          const rabbitObjId = r.remaining >= 2 ? r.readU16() : 1;
          world.broadcastRoom(room, buildRabbitNpcScriptPacketS2C149(rabbitObjId, 7));
          break;
        }
        case 3: {
          // `0x00522107` Rabbit Hop Pattern `0..2`: `[u16(3), u16 pattern, u32 rabbitObjId, u16 colX, u16 rowY]` -> `sub_522E6C` `subOp = 1`
          const pattern = r.remaining >= 2 ? r.readU16() : 0;
          const rabbitObjId = r.remaining >= 4 ? r.readU32() : 1;
          const colX = r.remaining >= 2 ? r.readU16() : 0;
          const rowY = r.remaining >= 2 ? r.readU16() : 0;
          match.rabbitDropPxX = colX * 40 + 20;
          match.rabbitDropPxY = rowY * 40 + 20;
          world.broadcastRoom(
            room,
            buildRabbitNpcScriptPacketS2C149(rabbitObjId, 1, colX, rowY, pattern),
          );
          break;
        }
        case 4: {
          // `0x00522252` Rabbit Alert / Flee: `[u16(4), u32 rabbitObjId, u16 colX, u16 rowY]` -> `sub_522E6C` `subOp = 3`
          const rabbitObjId = r.remaining >= 4 ? r.readU32() : 1;
          const colX = r.remaining >= 2 ? r.readU16() : 0;
          const rowY = r.remaining >= 2 ? r.readU16() : 0;
          match.rabbitDropPxX = colX * 40 + 20;
          match.rabbitDropPxY = rowY * 40 + 20;
          world.broadcastRoom(room, buildRabbitNpcScriptPacketS2C149(rabbitObjId, 3, colX, rowY));
          break;
        }
        default:
          break;
      }
      return true;
    }

    // C->S 120:
    //  - `CGameMsgCache::sub_4E8CCC` (`0x004E8CCC`, `8` bytes): `[u8(0), u16 px, u16 py, u8 dir, u16 slotIdx]`
    //    -> Real `CA.exe` `CGODart` Throw -> Broadcasts `S->C 145` (`0x004EA9CC`) & pierces first bomb on ray!
    //  - `0..1`-byte Time-Up / Draw Sync Request -> Settles match!
    case 120: {
      if (room && match && !match.finished) {
        if (r.remaining >= 8) {
          /* subType */ r.readU8();
          const px = r.readU16();
          const py = r.readU16();
          const dir = r.readU8() & 0x03;
          const slotIdx = r.readU16() & 0x0f;
          const rt = match.players.get(slotIdx);
          if (rt && rt.dartCnt > 0) rt.dartCnt--;

          const p145 = new PacketWriter(145);
          p145.writeU8(0);
          p145.writeU16(px);
          p145.writeU16(py);
          p145.writeU8(dir);
          p145.writeU16(slotIdx);
          world.broadcastRoom(room, p145);
          fireDartRayAndDetonate(room, match, Math.floor(px / 40), Math.floor(py / 40), dir, world);
          return true;
        }
        world.settleMatch(room, 0);
      }
      return true;
    }

    // C->S 121: Push Movable Box (`0x0044B9...` `[u8 packedDirAndFlag, u8 srcRowY, u8 srcColX]`)
    // -> Broadcasts S->C 140 (`0x004EC806` -> `sub_4E7716`: `[u8 slotIdx, u8 srcRowY, u8 srcColX, u8 dstRowY, u8 dstColX, u8 flag]`)!
    // (Also supports legacy 3-byte field-item pickup fallback if target cell is not a pushable block)
    case 121: {
      if (!room || !match || match.finished) return true;
      const b0 = r.readU8();
      const b1 = r.readU8();
      const b2 = r.remaining >= 1 ? r.readU8() : 0;

      // Check if b1=srcRowY, b2=srcColX points to a movable box (`tileType === 2 && pushable`)
      if (b1 < match.height && b2 < match.width) {
        const srcIdx = b1 * match.width + b2;
        const srcTile = match.blockGrid[srcIdx] ?? 0xffffffff;
        const colInfo = world.assets.getTileCollisionType(srcTile);
        if (colInfo.pushable) {
          const dir = b0 & 0x03; // 0=Up, 1=Down, 2=Left, 3=Right
          const flag = (b0 & 0x40) !== 0 ? 1 : 0;
          const dxy: Array<[number, number]> = [
            [0, -1],
            [0, 1],
            [-1, 0],
            [1, 0],
          ];
          const [dx, dy] = dxy[dir] ?? [0, 0];
          const dstColX = b2 + dx;
          const dstRowY = b1 + dy;
          if (dstColX >= 0 && dstColX < match.width && dstRowY >= 0 && dstRowY < match.height) {
            const dstIdx = dstRowY * match.width + dstColX;
            const dstCollision = world.assets.getTileCollisionType(
              match.blockGrid[dstIdx] ?? 0xffffffff,
            );
            if (dstCollision.kind === "empty") {
              match.blockGrid[srcIdx] = 0xffffffff;
              match.blockGrid[dstIdx] = srcTile;
              const pusherSlot =
                room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ?? (b0 & 0x07);
              const p140 = new PacketWriter(140);
              p140.writeU8(pusherSlot);
              p140.writeU8(b1); // srcRowY
              p140.writeU8(b2); // srcColX
              p140.writeU8(dstRowY);
              p140.writeU8(dstColX);
              p140.writeU8(flag);
              world.broadcastRoom(room, p140);
              return true;
            }
          }
          return true;
        }
      }

      // `0x0044B89A` Obstacle Trap Placement (`ItemBond` Glue / `ItemTrap` / `Banana` / `Pin`, `(b0 & 0xC0) !== 0`):
      // Broadcasts `S->C 146 [u8 flags, u8 rowY, u8 colX]` (`0x004EEB75` `CGOObstacleTrap`)!
      if ((b0 & 0xc0) !== 0 && b1 < match.height && b2 < match.width) {
        const placerSlot =
          room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ?? (b0 & 0x07);
        match.traps.set(`${b2},${b1}`, {
          ownerSlot: placerSlot,
          tileX: b2,
          tileY: b1,
          flagsOrType: b0,
          placedAtMs: Date.now(),
        });
        const p146 = new PacketWriter(146);
        p146.writeU8(b0 & 0xff);
        p146.writeU8(b1 & 0xff);
        p146.writeU8(b2 & 0xff);
        world.broadcastRoom(room, p146);
        return true;
      }

      // Fallback field-item pickup (`[u8 slotIdx, u8 cellIdx, u8 itemTypeId]`)
      const rt = match.players.get(b0);
      if (rt) {
        const bomberAttr = world.assets.bombers[rt.bomberId];
        if (b2 === 0) rt.bmbStat = Math.min(bomberAttr?.bmbMax ?? 10, rt.bmbStat + 1);
        else if (b2 === 1) rt.pwrStat = Math.min(bomberAttr?.pwrMax ?? 7, rt.pwrStat + 1);
        else if (b2 === 2) rt.spdStat = Math.min(bomberAttr?.spdMax ?? 7, rt.spdStat + 1);
        else if (b2 === 3) rt.pwrStat = bomberAttr?.pwrMax ?? 7;
      }
      const p141 = new PacketWriter(141);
      p141.writeU8(b0);
      p141.writeU8(b1);
      p141.writeU8(b2);
      world.broadcastRoom(room, p141);
      return true;
    }

    // C->S 122 (`0x0044E4...`): In-Game Emotion Bubble `[u8 slotIdx, str emoCode]` -> Broadcast S->C 122 (`0x004BB3AE`)
    case 122: {
      if (!room) return true;
      const slotIdx = r.readU8();
      const emoCode = r.remaining >= 2 ? r.readStr() : "";
      const uid = room.slots[slotIdx]?.user?.uid ?? session.primaryAccount?.uid ?? 0;
      const p122 = new PacketWriter(122);
      p122.writeU8(slotIdx);
      p122.writeU32(uid);
      p122.writeStr(emoCode);
      world.broadcastRoom(room, p122);
      return true;
    }

    // C->S 123: Kick Bomb (`0x0044B7...`: `[u8 rowY, u8 colX, u8 ((slotIdx << 4) | dir)]`) OR Mount Ride (`S->C 142`)
    case 123: {
      if (!room || !match) return true;
      const b0 = r.readU8();
      const b1 = r.readU8();
      const b2 = r.readU8();

      // Check if a bomb sits at `(colX = b1, rowY = b0)` -> Kick Bomb (`S->C 139`)!
      const kickedBomb = [...match.bombs.values()].find((b) => b.tileX === b1 && b.tileY === b0);
      if (kickedBomb && !match.finished) {
        const kickerSlot = (b2 >>> 4) & 0x0f;
        const dir = b2 & 0x03;
        const dxy: Array<[number, number]> = [
          [0, -1],
          [0, 1],
          [-1, 0],
          [1, 0],
        ];
        const [dx, dy] = dxy[dir] ?? [0, 0];
        let nx = kickedBomb.tileX;
        let ny = kickedBomb.tileY;
        while (dx !== 0 || dy !== 0) {
          const tx = nx + dx;
          const ty = ny + dy;
          if (tx < 0 || ty < 0 || tx >= match.width || ty >= match.height) break;
          const col = world.assets.getTileCollisionType(
            match.blockGrid[ty * match.width + tx] ?? 0xffffffff,
          );
          if (col.kind === "hard" || col.kind === "soft") break;
          if ([...match.bombs.values()].some((ob) => ob.tileX === tx && ob.tileY === ty)) break;
          nx = tx;
          ny = ty;
        }
        kickedBomb.tileX = nx;
        kickedBomb.tileY = ny;
        const p139 = new PacketWriter(139);
        p139.writeU8((1 << 4) | (kickerSlot & 0x0f));
        p139.writeU16(kickedBomb.bombUid);
        p139.writeU8(nx);
        p139.writeU8(ny);
        world.broadcastRoom(room, p139);
        return true;
      }

      const p142 = new PacketWriter(142);
      p142.writeU8(b0);
      p142.writeU8(b1);
      p142.writeU8(b2);
      world.broadcastRoom(room, p142);
      return true;
    }

    // C->S 124: Spawn Flying Dart (`CGODart` -> S->C 145 `0x004EA9CC`: `[u8(0), u16 px, u16 py, u8 dir, u16 slotIdx]`)
    case 124: {
      if (!room || !match || match.finished) return true;
      const mySlot = room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ?? 0;
      const rt = match.players.get(mySlot);
      const px = r.remaining >= 2 ? r.readU16() : rt?.pixelX ?? 60;
      const py = r.remaining >= 2 ? r.readU16() : rt?.pixelY ?? 60;
      const dir = r.remaining >= 1 ? r.readU8() & 0x03 : rt?.facingDir ?? 1;
      const ownerSlot = r.remaining >= 2 ? r.readU16() : mySlot;
      const ownerRt = match.players.get(ownerSlot) ?? rt;
      if (ownerRt && ownerRt.dartCnt > 0) ownerRt.dartCnt--;

      const p145 = new PacketWriter(145);
      p145.writeU8(0);
      p145.writeU16(px);
      p145.writeU16(py);
      p145.writeU8(dir);
      p145.writeU16(ownerSlot);
      world.broadcastRoom(room, p145);

      fireDartRayAndDetonate(room, match, Math.floor(px / 40), Math.floor(py / 40), dir, world);
      return true;
    }

    // C->S 125 (`0x004EE3C0`): Rebirth Mode Spawn Request (`[u8 colX, u8 rowY, u8 spawnIdx, u8 slotIdx]`)
    // -> Broadcasts S->C 156 (`0x004ECDDB`) + S->C 157 (`0x004ECEF0`)
    case 125: {
      if (!room || !match || match.finished || r.remaining < 4) return true;
      const colX = r.readU8();
      const rowY = r.readU8();
      const spawnIdx = r.readU8();
      const slotIdx = r.readU8() & 0x0f;
      const rt = match.players.get(slotIdx);
      if (rt) {
        rt.alive = true;
        rt.trapped = false;
        rt.respawnAtMs = 0;
        if (colX < match.width && rowY < match.height) {
          rt.pixelX = colX * 40 + 20;
          rt.pixelY = rowY * 40 + 20;
        }
      }
      const p156 = new PacketWriter(156);
      p156.writeU8(spawnIdx);
      p156.writeU8(slotIdx);
      world.broadcastRoom(room, p156);

      const p157 = new PacketWriter(157);
      p157.writeU8(slotIdx);
      world.broadcastRoom(room, p157);
      return true;
    }

    // C->S 126: Rebirth Mode Respawn (`[u8 slotIdx]`) -> S->C 157 (`0x004ECEF0`)
    case 126: {
      if (!room || !match || match.finished) return true;
      const slotIdx = r.readU8();
      const rt = match.players.get(slotIdx);
      if (rt) {
        rt.alive = true;
        rt.trapped = false;
        rt.respawnAtMs = 0;
      }
      const p157 = new PacketWriter(157);
      p157.writeU8(slotIdx);
      world.broadcastRoom(room, p157);
      return true;
    }

    // C->S 127:
    //  - `CKartComponent` (`0x004EA2F2` `[u8 slotIdx]`): Kart Finish Line Crossed -> emits `S->C 164` & settles race!
    //  - Practice Mode (`Stage 19`): End Practice Stage (`[u8 flag]`) -> returns to Lobby
    case 127: {
      if (room && match && !match.finished && isKartGameMode(room.gameMode, room.subRule, room.mapFileName)) {
        const slotIdx = r.remaining >= 1
          ? (r.readU8() & 0x07)
          : (room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ?? 0);
        const rt = match.players.get(slotIdx);
        const targetLaps = Math.max(1, match.targetLaps ?? room.targetLaps ?? 3);
        if (rt && rt.alive) {
          rt.kartLap = targetLaps;
          rt.kartNextCheckpoint = 1;
          world.broadcastKartStandingsS2C164(room);
          const winKey = rt.team > 0 ? rt.team : rt.slotIdx + 10;
          world.settleMatch(room, winKey);
        }
        return true;
      }
      if (room) {
        const chId = session.channelId;
        world.removeSessionFromRoom(session, 0);
        enterChannelLobby(session, world, chId);
      }
      return true;
    }

    // C->S 128:
    //  - `CKartComponent` (`0x0044F803` `[u8 slotIdx, u8 completedLaps, u8 nextCheckpoint]`):
    //    Updates Kart lap/checkpoint progress & broadcasts `S->C 164` (`0x004EE5E6` `17B` HUD + `"MP3/Kartfast"`)!
    //  - Non-Kart Mount Ride / Dismount State Sync (`[u8 slotIdx, u8 colXOrState, u8 mountCodePlus1]`):
    //    Updates `rt.mountType` & broadcasts `S->C 142` (`0x004EB01C`: `[u8 slotIdx, u8 colX, u8 rowY]`)
    case 128: {
      if (!room || !match || match.finished || r.remaining < 3) return true;
      const slotIdx = r.readU8() & 0x0f;
      const b1 = r.readU8();
      const b2 = r.readU8();
      const rt = match.players.get(slotIdx);
      if (isKartGameMode(room.gameMode, room.subRule, room.mapFileName)) {
        if (rt && rt.alive) {
          rt.kartLap = b1;
          rt.kartNextCheckpoint = Math.max(1, b2);
          world.broadcastKartStandingsS2C164(room);
          const targetLaps = Math.max(1, match.targetLaps ?? room.targetLaps ?? 3);
          if (rt.kartLap >= targetLaps) {
            const winKey = rt.team > 0 ? rt.team : rt.slotIdx + 10;
            world.settleMatch(room, winKey);
          }
        }
        return true;
      }
      const colX = rt ? Math.floor(rt.pixelX / 40) : b1;
      const rowY = rt ? Math.floor(rt.pixelY / 40) : b2;
      if (rt) {
        rt.mountType = b2 > 0 ? b2 : 0;
      }
      const p142 = new PacketWriter(142);
      p142.writeU8(slotIdx);
      p142.writeU8(colX & 0xff);
      p142.writeU8(rowY & 0xff);
      world.broadcastRoom(room, p142);
      return true;
    }

    // The reviewed Game-stage 117 client senders use the second u16 as a
    // script event, not an attacker slot. Do not interpret them as damage;
    // actual Game-stage event handling remains unimplemented.
    case 117:
      return true;

    // C->S 115/116 remain a simplified, unverified damage interpretation.
    // Require the exact claimed slot to belong to this session, including
    // either local player in a 2P session, and to exist in the match. This
    // prevents crediting another session but does not establish that the hit
    // occurred: a client can still fabricate hits using its own slot.
    case 115:
    case 116: {
      if (session.stageId !== StageId.Game || !room || !match || match.finished) return true;
      if (r.remaining < (opcode === 116 ? 3 : 4)) return true;
      const monUid = opcode === 116 ? r.readU8() : r.readU16();
      const attackerSlot = r.readU16();
      if (!room.slots.some((slot) => slot.sessionId === session.sessionId && slot.slotIdx === attackerSlot)) return true;
      const attackerRt = match.players.get(attackerSlot);
      if (!attackerRt) return true;
      const mon = match.monsters.get(monUid);
      if (mon && mon.alive) {
        world.applyMonsterDamage(room, mon, 1, attackerRt);
      }
      return true;
    }

    // C->S 131 (`0x00458...`): Client-Reported Soft Block Destruction & Deterministic Item Spawns
    // Verified in CA.exe.c: `[u8 cnt, cnt × [u8 itemType, u8 colX, u8 rowY]]`
    // Note: Clients already spawn soft-block items locally via shared `rngSeed`; NEVER emit `S->C 140` here (`140` is push-box)!
    case 131: {
      if (!room || !match || match.finished) return true;
      const cnt = r.readU8();
      for (let i = 0; i < cnt && r.remaining >= 3; i++) {
        const itemType = r.readU8();
        const colX = r.readU8();
        const rowY = r.readU8();
        if (colX < match.width && rowY < match.height) {
          const cellIdx = rowY * match.width + colX;
          match.blockGrid[cellIdx] = 0xffffffff;
          if (itemType !== 0xff) {
            match.drops.set(`${colX},${rowY}`, {
              dropUid: cellIdx,
              tileX: colX,
              tileY: rowY,
              itemTypeId: itemType,
            });
          }
        }
      }
      return true;
    }

    // C->S 132 (`0x004F1600`): Scatter Picked-Up Items onto Map on Death
    // `[u8 itemCnt, u16 px, u16 py, u8 slotIdx, u16 seed, itemCnt × [u8 dstRowY, u8 dstColX]]`
    // -> Broadcasts S->C 171 (`0x004EC561`: `[u8 slotIdx, u8 itemTypeId, u8 srcRowY, u8 srcColX, u8 dstRowY, u8 dstColX]`)!
    case 132: {
      if (!room || !match || match.finished || r.remaining < 8) return true;
      const itemCnt = Math.min(16, r.readU8());
      const px = r.readU16();
      const py = r.readU16();
      const deadSlotIdx = r.readU8();
      const seed = r.readU16();
      const srcColX = Math.max(0, Math.min(match.width - 1, Math.floor(px / 40)));
      const srcRowY = Math.max(0, Math.min(match.height - 1, Math.floor(py / 40)));
      for (let i = 0; i < itemCnt && r.remaining >= 2; i++) {
        const dstRowY = r.readU8();
        const dstColX = r.readU8();
        if (dstColX < match.width && dstRowY < match.height) {
          const cellIdx = dstRowY * match.width + dstColX;
          const itemType = (seed + i) % 3; // 0=Bomb, 1=Potion, 2=Skate
          match.drops.set(`${dstColX},${dstRowY}`, {
            dropUid: cellIdx,
            tileX: dstColX,
            tileY: dstRowY,
            itemTypeId: itemType,
          });
          const p171 = new PacketWriter(171);
          p171.writeU8(deadSlotIdx);
          p171.writeU8(itemType);
          p171.writeU8(srcRowY);
          p171.writeU8(srcColX);
          p171.writeU8(dstRowY);
          p171.writeU8(dstColX);
          world.broadcastRoom(room, p171);
        }
      }
      return true;
    }

    // C->S 134 (`CGameMsgCache::sub_4E8E54` `0x004E8E54` <- `sub_4EDA3C` `0x004EDA3C`, `8` bytes):
    // Mount / Obstacle Item-or-Bomb Throw `[u8 ((dir<<4)|(slotIdx&0xF)), u8 itemTypeId, u8 srcRowY, u8 srcColX, u8 dstRowY, u8 dstColX, u16 bounceSteps]`
    // -> Broadcasts `S->C 171` (`0x004EC561`: `[u8 ((dir<<4)|(slotIdx&0xF)), u8 itemTypeId, u8 srcRowY, u8 srcColX, u8 dstRowY, u8 dstColX]`, `6` bytes)!
    case 134: {
      if (!room || !match || match.finished || r.remaining < 6) return true;
      const packedDirSlot = r.readU8();
      const slotIdx = packedDirSlot & 0x0f;
      const itemTypeId = r.readU8();
      const srcRowY = r.readU8();
      const srcColX = r.readU8();
      const dstRowY = r.readU8();
      const dstColX = r.readU8();
      /* bounceSteps */ if (r.remaining >= 2) r.readU16();

      const rt = match.players.get(slotIdx);
      if (rt) {
        rt.mountType = 0;
      }
      if (dstColX < match.width && dstRowY < match.height) {
        match.drops.set(`${dstColX},${dstRowY}`, {
          dropUid: dstRowY * match.width + dstColX,
          tileX: dstColX,
          tileY: dstRowY,
          itemTypeId,
        });
      }
      const p171 = new PacketWriter(171);
      p171.writeU8(packedDirSlot & 0xff);
      p171.writeU8(itemTypeId & 0xff);
      p171.writeU8(srcRowY & 0xff);
      p171.writeU8(srcColX & 0xff);
      p171.writeU8(dstRowY & 0xff);
      p171.writeU8(dstColX & 0xff);
      world.broadcastRoom(room, p171);
      return true;
    }

    // C->S 141 (`0x00585895` Field Item Pickup `[u8 slotIdx(0..7), u8 cellIdx, u8 itemTypeId]`
    //           OR `0x0058585E` Monster Soul/Egg Drop `[u8 (itemTypeId|0x80 or >=16), u8 rowY, u8 colX]`):
    case 141: {
      if (!room || !match || match.finished || r.remaining < 3) return true;
      const b0 = r.readU8();
      const b1 = r.readU8();
      const b2 = r.readU8();

      // `0x0058585E` (`CGOInnerSoul` / `CGOOuterSoul` / `CGONpcMonEgg` item drop): `b0 >= 16` (`!match.players.has(b0)`)
      if (b0 >= 16 && !match.players.has(b0) && b1 < match.height && b2 < match.width) {
        const dropType = b0 & 0x7f;
        const cellIdx = b1 * match.width + b2;
        match.drops.set(`${b2},${b1}`, {
          dropUid: cellIdx,
          tileX: b2,
          tileY: b1,
          itemTypeId: dropType,
        });
        const p181 = new PacketWriter(181);
        p181.writeU8(0);
        p181.writeU8(dropType);
        p181.writeU8(b1 & 0xff);
        p181.writeU8(b2 & 0xff);
        world.broadcastRoom(room, p181);
        return true;
      }

      applyFieldItemPickupAndBroadcastS2C141(room, match, b0, b1, b2, world);
      return true;
    }

    // C->S 142 (`CGameMsgCache::sub_4E8A8A` `0x004E8A8A` <- `sub_4ED954` `0x004ED954` & `CGOHedgehog::sub_500BC9` `0x00500BC9`, `4` bytes):
    // Mount Dismount / `CGOHedgehog` Mount Eject to Tile `[u8 slotIdx, u8 mountItemTypeId, u8 dstRowY, u8 dstColX]`
    // -> Clears `rt.mountType` & `rt.isHedgehog`, drops mount item onto `(dstColX, dstRowY)`, and broadcasts `S->C 181` (`0x004EEC85`, `4` bytes)!
    case 142: {
      if (!room || !match || match.finished || r.remaining < 4) return true;
      const slotIdx = r.readU8() & 0x0f;
      const mountItemTypeId = r.readU8();
      const dstRowY = r.readU8();
      const dstColX = r.readU8();
      const rt = match.players.get(slotIdx);
      if (rt) {
        rt.mountType = 0;
        rt.isHedgehog = false;
      }
      if (dstColX < match.width && dstRowY < match.height) {
        match.drops.set(`${dstColX},${dstRowY}`, {
          dropUid: dstRowY * match.width + dstColX,
          tileX: dstColX,
          tileY: dstRowY,
          itemTypeId: mountItemTypeId,
        });
      }
      const p181 = new PacketWriter(181);
      p181.writeU8(slotIdx & 0xff);
      p181.writeU8(mountItemTypeId & 0xff);
      p181.writeU8(dstRowY & 0xff);
      p181.writeU8(dstColX & 0xff);
      world.broadcastRoom(room, p181);
      return true;
    }

    // C->S 133 (`0x0050CC90`): Bonus Lucci Bag / Airplane Supply Pickup
    // `[u8 randByte, u32 px, u32 py, ...coords]` -> Grants Lucci & Broadcasts S->C 165 (`0x004EAC12`)!
    case 133: {
      if (!room || !match || match.finished) return true;
      /* randByte */ if (r.remaining >= 1) r.readU8();
      /* px */ if (r.remaining >= 4) r.readU32();
      /* py */ if (r.remaining >= 4) r.readU32();
      const mySlot = room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ?? 0;
      const bonusLucci = 150;
      let newTotalBonus = bonusLucci;
      if (session.primaryAccount) {
        const updated = world.db.addCurrency(session.primaryAccount.uid, bonusLucci, 0, 0);
        if (updated) {
          session.accounts[0] = updated;
          newTotalBonus = updated.lucci & 0xffff;
        }
      }
      // S->C 165 (`0x004EAC12`): `[u8 slotIdx, u16 gainedAmount, u16 subBonus]`
      const p165 = new PacketWriter(165);
      p165.writeU8(mySlot);
      p165.writeU16(bonusLucci);
      p165.writeU16(newTotalBonus);
      world.broadcastRoom(room, p165);

      // S->C 214 (`0x005396F0` QMark Lucci Notification): `[u32(2), u32 gainedLucci, u32(0)]`
      const p214 = new PacketWriter(214);
      p214.writeU32(2);
      p214.writeU32(bonusLucci);
      p214.writeU32(0);
      session.sendPacket(p214);
      return true;
    }

    // C->S 144 (`0x00506A9B` `CSurvivalComponent` / `0x0050E5BE` `CStageClearComponent`):
    // Request Immediate Resurrection `[u8 slotIdx]` -> Respawns player & broadcasts `S->C 156 + 157 (+ 159)`!
    case 144: {
      if (!room || !match || match.finished) return true;
      const slotIdx = (r.remaining >= 1 ? r.readU8() : 0) & 0x0f;
      const rt = match.players.get(slotIdx);
      if (rt) {
        rt.alive = true;
        rt.trapped = false;
        rt.respawnAtMs = 0;
        const spawnIdx = slotIdx & 0x07;
        const cornerX = spawnIdx % 2 === 0 ? 1 : Math.max(1, match.width - 2);
        const cornerY = spawnIdx < 2 ? 1 : Math.max(1, match.height - 2);
        rt.pixelX = cornerX * 40 + 20;
        rt.pixelY = cornerY * 40 + 20;

        const p156 = new PacketWriter(156);
        p156.writeU8(spawnIdx);
        p156.writeU8(slotIdx);
        world.broadcastRoom(room, p156);

        const p157 = new PacketWriter(157);
        p157.writeU8(slotIdx);
        world.broadcastRoom(room, p157);

        if (isSurvivalGameMode(room.gameMode)) {
          const p159 = new PacketWriter(159);
          p159.writeU8(slotIdx);
          p159.writeU8(Math.min(255, rt.remainLives));
          p159.writeU32(0);
          world.broadcastRoom(room, p159);
        }
      }
      return true;
    }

    // C->S 145 (`0x004EA141` `CGameStage`): In-Game Heartbeat Pong (`[u8(1)]`) in reply to `S->C 182 []`
    case 145: {
      /* pongByte */ if (r.remaining >= 1) r.readU8();
      session.lastGamePongAtMs = Date.now();
      return true;
    }

    // C->S 136..140: `CNetSyncMan` 22B Telemetry (`0x00578D66`), `CBulaComponent` Territory Capture (`139 -> 179`), OR PvE Monster Damage
    case 136:
    case 137:
    case 138:
    case 139:
    case 140: {
      // Verified in CA.exe.c (`0x00578D66`): 22-byte `C->S 136 [u16, raw(20)]` is `CNetSyncMan` telemetry, NOT monster hit!
      if (opcode === 136 && r.remaining >= 20) {
        return true;
      }
      if (!room || !match || match.finished) return true;

      const bulaMode = isBulaGameMode(room.gameMode, room.subRule, room.mapFileName);

      // `CBulaComponent` (`0x004E9C99` `C->S 138 [u8 slotIdx, u8 cnt, cnt × [u8 x, u8 y]]` -> `S->C 178` `0x004F88AD`)
      if (opcode === 138 && bulaMode && r.remaining >= 2) {
        const slotIdx = r.readU8() & 0x0f;
        const cnt = Math.min(64, r.readU8());
        const pts: Array<{ a: number; b: number }> = [];
        for (let i = 0; i < cnt && r.remaining >= 2; i++) {
          const a = r.readU8();
          const b = r.readU8();
          if (a < match.width && b < match.height) {
            match.bulaTerritory.set(`${a},${b}`, slotIdx);
          }
          pts.push({ a, b });
        }
        if (pts.length > 0) {
          const p178 = new PacketWriter(178);
          p178.writeU8(pts.length);
          for (const pt of pts) {
            p178.writeU8(pt.a & 0xff);
            p178.writeU8(pt.b & 0xff);
            p178.writeU8(slotIdx & 0x0f);
          }
          world.broadcastRoom(room, p178);
        }
        return true;
      }

      // `CBulaComponent` (`0x004FAF56` `C->S 139` -> `S->C 179` `0x004F93D6`)
      if (opcode === 139 && bulaMode && r.remaining >= 4) {
        const slotIdx = r.readU8() & 0x0f;
        const cnt = Math.min(64, r.readU8());
        const captured: Array<{ x: number; y: number }> = [];
        for (let i = 0; i < cnt && r.remaining >= 2; i++) {
          const colX = r.readU8();
          const rowY = r.readU8();
          if (colX < match.width && rowY < match.height) {
            match.bulaTerritory.set(`${colX},${rowY}`, slotIdx);
            captured.push({ x: colX, y: rowY });
          } else {
            captured.push({ x: colX, y: rowY });
          }
        }
        const bonusDrops: Array<{ itemType: number; rowY: number; colX: number }> = [];
        if (r.remaining >= 1) {
          const dropCnt = Math.min(16, r.readU8());
          for (let j = 0; j < dropCnt && r.remaining >= 3; j++) {
            bonusDrops.push({
              itemType: r.readU8(),
              rowY: r.readU8(),
              colX: r.readU8(),
            });
          }
        }
        if (captured.length > 0) {
          const p179 = new PacketWriter(179);
          p179.writeU8(slotIdx);
          p179.writeU8(captured.length);
          for (const c of captured) {
            p179.writeU8(c.x & 0xff);
            p179.writeU8(c.y & 0xff);
          }
          p179.writeU8(10); // pts per tile
          p179.writeU8(bonusDrops.length);
          for (const bd of bonusDrops) {
            p179.writeU8(bd.itemType & 0xff);
            p179.writeU8(bd.rowY & 0xff);
            p179.writeU8(bd.colX & 0xff);
          }
          world.broadcastRoom(room, p179);
        }
        return true;
      }

      // `CBulaComponent` (`0x004FB764` `C->S 140 [u8(0)]`): Bula Territory Full / Final Tally Settlement
      if (opcode === 140 && bulaMode) {
        if (r.remaining >= 1) r.readU8();
        const scoreByTeam = new Map<number, number>();
        for (const ownerSlot of match.bulaTerritory.values()) {
          const rt = match.players.get(ownerSlot);
          const teamKey = rt ? (rt.team > 0 ? rt.team : rt.slotIdx + 10) : ownerSlot + 10;
          scoreByTeam.set(teamKey, (scoreByTeam.get(teamKey) ?? 0) + 1);
        }
        let bestKey = 0;
        let bestScore = 0;
        for (const [k, sc] of scoreByTeam.entries()) {
          if (sc > bestScore) {
            bestScore = sc;
            bestKey = k;
          }
        }
        world.settleMatch(room, bestKey);
        return true;
      }

      const monsterUid = r.remaining >= 2 ? r.readU16() : r.remaining >= 1 ? r.readU8() : 1;
      const mon = match.monsters.get(monsterUid) ?? [...match.monsters.values()].find((m) => m.alive);
      if (mon && mon.alive) {
        mon.hp = Math.max(0, mon.hp - 1);
        if (mon.hp === 0) {
          mon.alive = false;
          const mySlot = room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ?? 0;
          const rt = match.players.get(mySlot);
          if (rt) rt.kills++;
        }
      }
      if (match.monsters.size > 0 && ![...match.monsters.values()].some((m) => m.alive)) {
        const p160 = new PacketWriter(160);
        p160.writeU8(match.stageNo);
        p160.writeU8(0); // S-Rank
        p160.writeU32(5000);
        world.broadcastRoom(room, p160);

        for (const rt of match.players.values()) {
          const p161 = new PacketWriter(161);
          p161.writeU8(rt.slotIdx);
          p161.writeU8(1);
          p161.writeU16(1004);
          p161.writeU16(0);
          p161.writeU32(300);
          world.broadcastRoom(room, p161);
        }

        if ((room.maxStages ?? 1) > match.stageNo) {
          world.advanceNextStage(room);
        } else {
          const p266 = new PacketWriter(266);
          world.broadcastRoom(room, p266);
        }
      }
      return true;
    }

    // C->S 129 (`0x004F588D` `CGOBonusGlyph`): Bonus Coin Stage Loaded Ready Ack (`[u8(1)]`)
    case 129: {
      /* flag */ if (r.remaining >= 1) r.readU8();
      if (room && match) {
        const mySlot = room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ?? 0;
        if (!match.bonusStageAckSlots) match.bonusStageAckSlots = new Set();
        match.bonusStageAckSlots.add(mySlot);
      }
      return true;
    }

    // C->S 130 (`0x004F574C` `CGOStageChangeGlyph`): Multi-Stage Transition Loaded Ready Ack (`[u8(1)]`)
    case 130: {
      /* flag */ if (r.remaining >= 1) r.readU8();
      if (room && match) {
        const mySlot = room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ?? 0;
        if (!match.nextStageAckSlots) match.nextStageAckSlots = new Set();
        match.nextStageAckSlots.add(mySlot);
      }
      return true;
    }

    // C->S 143 (`0x00587967`): Pet Skill / Quick-Box Item Trigger (`[str petOrItemCode, u8 slotIdx, u8 arg]`)
    case 143: {
      if (!room || !match || match.finished) return true;
      const code = r.remaining >= 2 ? r.readStr() : "";
      const slotIdx = r.remaining >= 1 ? (r.readU8() & 0x0f) : 0;
      const arg = r.remaining >= 1 ? r.readU8() : 0;
      match.lastPetTrigger = { slotIdx, code, arg };

      const rt = match.players.get(slotIdx);
      if (rt && rt.alive) {
        const lower = code.toLowerCase();
        if (rt.trapped) {
          // Pet / Quick-Box Needle Rescue -> `S->C 144` sub-op `0x7` (`PlayerRevive`)!
          rt.trapped = false;
          rt.isHedgehog = false;
          rt.saves++;
          const revPkt = new PacketWriter(144);
          revPkt.writeU8((0x7 << 4) | (slotIdx & 0x0f));
          revPkt.writeU16(rt.pixelX);
          revPkt.writeU16(rt.pixelY);
          world.broadcastRoom(room, revPkt);
        } else if (lower.includes("shield") || lower.includes("guard") || lower.includes("pet")) {
          // Grant temporary Blast Shield protection (`rt.mountType = 1` absorbs next bomb flame via `S->C 142`)!
          if (rt.mountType === 0) {
            rt.mountType = 1;
          }
        }
      }
      return true;
    }

    // C->S 148 (`0x004EAB99`): In-Game / Guild Result Relay Ack (`[u8 slotOrNeg1, u32 uid, u8 subCode]`)
    // -> Triggers `S->C 153` (`0x004F2D1A`) post-match return to `Stage 12: CPrepareStage`!
    case 148: {
      const slotByte = r.remaining >= 1 ? r.readU8() : 0xff;
      const uid = r.remaining >= 4 ? r.readU32() : 0;
      const subCode = r.remaining >= 1 ? r.readU8() : 0;
      if (match) {
        match.lastResultAck = {
          slotIdx: slotByte === 0xff ? -1 : slotByte,
          uid,
          subCode,
        };
        if (room && match.finished) {
          world.sendReturnToPrepareS2C153(room);
        }
      }
      return true;
    }

    // C->S 114: selected client 0x0050EA21 writes [u16, u16, u16 count,
    // count × (u8, u8)]. This server instead reads each entry as two u32.
    // Reject payloads shorter than the observed header instead of treating
    // them as a settlement request. The remaining parser and response are
    // not verified client compatibility or a security boundary.
    case 114: {
      if (room && match) {
        if (r.remaining >= 6) {
          const p1 = r.readU16();
          const p2 = r.readU16();
          const cnt = Math.min(64, r.readU16());
          const objects: Array<{ id: number; state: number }> = [];
          for (let i = 0; i < cnt && r.remaining >= 8; i++) {
            objects.push({ id: r.readU32(), state: r.readU32() });
          }
          const mySlot = room.slots.find((s) => s.sessionId === session.sessionId)?.slotIdx ?? 0;
          match.lastStageSyncSnapshot = { slotIdx: mySlot, p1, p2, objects };
          const aliveMons = [...match.monsters.values()].some((m) => m.alive);
          // `S->C 149` (`CStageClearComponent::sub_50E3F0` `0x0050E3F0` `type=14` `[u16(14), u8 triggerIdx, u8 stateCode]`)
          world.broadcastRoom(
            room,
            buildGameComponentScriptPacketS2C149(14, 0, aliveMons ? 1 : 4),
          );
          return true;
        }
      }
      return true;
    }

    // C->S 153 (`0x0050E735` `CStageClearComponent` `[u8 slotIdx, u8 stageCount, u8 clearGrade]`): Stage Clear Summary Ack
    case 153: {
      // The reviewed client form has three bytes. Reject truncated payloads;
      // a complete packet can still trigger settlement without sufficient
      // authority or game-state validation, so this is not a security fix.
      if (r.remaining < 3) return true;
      const slotIdx = r.readU8() & 0x07;
      r.readU8(); // stageCount
      r.readU8(); // clearGrade
      if (room && match && !match.finished) {
        const chosenRt =
          (slotIdx >= 0 ? match.players.get(slotIdx) : undefined) ??
          [...match.players.values()][0];
        const winKey = chosenRt ? (chosenRt.team > 0 ? chosenRt.team : chosenRt.slotIdx + 10) : 1;
        world.settleMatch(room, winKey);
      }
      return true;
    }

    // C->S 147 / 149 (`0x0057BEB0` `CNetSyncMan`): P2P RTT Report & UDP Relay Fallback Request
    case 147: {
      const peerSlot = r.remaining >= 1 ? r.readU8() : 0;
      const rttMs = r.remaining >= 4 ? r.readU32() : 15;
      // S->C 177 (`0x0057B430`): `[u16 peerSlot, u32 rttMs]`
      const p177 = new PacketWriter(177);
      p177.writeU16(peerSlot);
      p177.writeU32(rttMs);
      session.sendPacket(p177);
      return true;
    }

    case 149: {
      const peerSlot = r.remaining >= 1 ? r.readU8() : 0;
      // S->C 176 (`0x0057B430`): `[u16 peerSlot, u8 relayActive(1)]`
      const p176 = new PacketWriter(176);
      p176.writeU16(peerSlot);
      p176.writeU8(1);
      session.sendPacket(p176);
      return true;
    }

    // C->S 146 (`0x00509CA8` `CTimebombComponent` sub-ops 1..6 ⇄ `PTimebombServer` `S->C 183` `0x004379BA` 4B LE `u32LE`!)
    case 146: {
      if (!room || !match || match.finished || r.remaining < 1) return true;
      const subOp = r.readU8();
      const nowMs = Date.now();
      switch (subOp) {
        case 1: {
          // `CTimebombState` Start Roulette -> `S->C 183 [u32LE(1)]`
          world.startTimebombRoulette(room, nowMs);
          break;
        }
        case 2: {
          // `CTimebombDetermining` (`0x0050BA30`) Stop Roulette -> `S->C 183 [u32LE(2), u32LE(holderSlot)]`
          world.stopTimebombRoulette(room, nowMs);
          break;
        }
        case 3: {
          // `CTimebombDetermining` Explicit Slot Sync `[u8 slotIdx]`
          const prefSlot = r.remaining >= 1 ? r.readU8() : undefined;
          if (match.timebombState !== 3) {
            world.stopTimebombRoulette(room, nowMs, prefSlot);
          }
          break;
        }
        case 4: {
          // `CTimebombDetermined` Fuse Expired -> Detonate holder (`S->C 144` die + win/next round)
          world.detonateTimebombHolder(room, nowMs);
          break;
        }
        case 5: {
          // `CTimebombDetermined` (`0x0050B796`) Collision Pass `[u32BE newHolderSlot]` -> `S->C 183 [u32LE(3), u32LE(newHolderSlot)]`
          const newHolder = r.remaining >= 4 ? r.readU32() : r.remaining >= 1 ? r.readU8() : 0;
          world.passTimebomb(room, newHolder, nowMs);
          break;
        }
        case 6: {
          /* fxTag */ if (r.remaining >= 2) r.readStr();
          break;
        }
        default:
          break;
      }
      return true;
    }

    // Other in-game auxiliary sync packets (`114..153`)
    default: {
      // Only a session actually occupying a room may be pushed into Game
      // stage by an unhandled in-range opcode (e.g. C->S 151/152, which no
      // case lists): unbound sockets have roomNo = 0 and must not spoof stage.
      if (room) session.stageId = StageId.Game;
      return true;
    }
  }
}
