import type { PlayerSession } from "../models/world-state.ts";
import { PacketWriter } from "../crypto/packet-io.ts";
import { enterChannelLobby } from "../handlers/auth-handler.ts";
import { startRoomMatch } from "../handlers/room-handler.ts";
import {
  buildGameComponentScriptPacketS2C149,
  buildHostAfkWarningPacketS2C116,
  buildItemRestrictPacketS2C124,
  buildLadderDisconnectAlertPacketS2C22,
  buildRoomUiUnlockPacketS2C48,
  buildStageLocalRefreshPacketS2C260,
  writeRoomListEntryPacket,
} from "../models/types.ts";
import type { AdminContext, CorsHeaders } from "./context.ts";
import { handleGlobalControl } from "./global-control.ts";
import type { RoomControlBody } from "./room-control-types.ts";

/** Handles the legacy room-control action surface; input and output are unchanged. */
export async function handleRoomControl(
  req: Request,
  server: Pick<AdminContext, "db" | "world">,
  corsHeaders: CorsHeaders,
): Promise<Response> {
  try {
    const body = (await req.json()) as RoomControlBody;
    const action = body.action ?? "admin_room_msg";

    const globalResponse = handleGlobalControl(action, body, server, corsHeaders);
    if (globalResponse) return globalResponse;

    const channelId = Number(body.channelId ?? 1);
    const roomNo = Number(body.roomNo ?? 1);
    const room = server.world.roomsByChannel.get(channelId)?.get(roomNo);
    if (!room) {
      return Response.json(
        { ok: false, error: `找不到房間: CH${channelId} #${roomNo}` },
        { status: 404, headers: corsHeaders },
      );
    }

    if (action === "admin_room_msg") {
      const code = Math.max(0, Math.min(255, Number(body.code ?? 1)));
      // S->C 184 [u8 code] (`"AdminControlRoom%d"` in `CGameStage` / `CPrepareStage`)
      const p184 = new PacketWriter(184);
      p184.writeU8(code);
      server.world.broadcastRoom(room, p184);
      return Response.json(
        { ok: true, action, channelId, roomNo, code },
        { headers: corsHeaders },
      );
    }

    if (action === "game_ping") {
      // S->C 182 [] (`CGameStage` Heartbeat Ping -> triggers client `C->S 145 [u8(1)]` `0x004EA141`)
      server.world.broadcastRoom(room, new PacketWriter(182));
      return Response.json(
        { ok: true, action, channelId, roomNo },
        { headers: corsHeaders },
      );
    }

    if (action === "bonus_stage") {
      const ok = server.world.triggerBonusStage(
        room,
        body.mapId !== undefined ? Number(body.mapId) : undefined,
      );
      if (!ok) {
        return Response.json(
          { ok: false, error: "房間目前不在對戰中，無法觸發獎勵關卡 (S->C 166 Mode 1)" },
          { status: 400, headers: corsHeaders },
        );
      }
      return Response.json(
        { ok: true, action, channelId, roomNo, inBonusStage: true },
        { headers: corsHeaders },
      );
    }

    if (action === "return_stage") {
      const ok = server.world.returnFromBonusStage(room);
      if (!ok) {
        return Response.json(
          { ok: false, error: "房間目前不在獎勵關卡中" },
          { status: 400, headers: corsHeaders },
        );
      }
      return Response.json(
        { ok: true, action, channelId, roomNo, inBonusStage: false },
        { headers: corsHeaders },
      );
    }

    if (action === "next_stage") {
      const ok = server.world.advanceNextStage(
        room,
        body.mapId !== undefined ? Number(body.mapId) : undefined,
      );
      if (!ok) {
        return Response.json(
          { ok: false, error: "房間目前不在對戰中，無法推進下一關 (S->C 166 Mode 2)" },
          { status: 400, headers: corsHeaders },
        );
      }
      return Response.json(
        { ok: true, action, channelId, roomNo, stageNo: room.match?.stageNo ?? 2 },
        { headers: corsHeaders },
      );
    }

    if (action === "component_script") {
      if (!room.inGame || !room.match || room.match.finished) {
        return Response.json(
          { ok: false, error: "房間目前不在對戰中，無法觸發關卡腳本事件 (S->C 149)" },
          { status: 400, headers: corsHeaders },
        );
      }
      const compType: 4 | 14 = Number(body.componentTypeId) === 4 ? 4 : 14;
      const triggerIdx = Number(body.triggerIdx ?? 0);
      const stateCode = Number(body.stateCode ?? 4);
      server.world.broadcastRoom(
        room,
        buildGameComponentScriptPacketS2C149(compType, triggerIdx, stateCode),
      );
      return Response.json(
        { ok: true, action, channelId, roomNo, componentTypeId: compType, triggerIdx, stateCode },
        { headers: corsHeaders },
      );
    }

    if (action === "spawn_sync_obj") {
      const slotIdx = Number(body.slotIdx ?? 0);
      const classTypeId = Number(body.classTypeId ?? 1);
      const ok = server.world.spawnNetSyncObjectS2C175(room, slotIdx, classTypeId);
      if (!ok) {
        return Response.json(
          { ok: false, error: "房間目前不在對戰中，無法生成同步靈魂物件 (S->C 175)" },
          { status: 400, headers: corsHeaders },
        );
      }
      return Response.json(
        { ok: true, action, channelId, roomNo, slotIdx, classTypeId },
        { headers: corsHeaders },
      );
    }

    if (action === "add_bot") {
      const slot = server.world.addAiBotToRoom(
        room,
        body.team !== undefined ? Number(body.team) : undefined,
      );
      if (!slot) {
        return Response.json(
          { ok: false, error: "備戰室沒有開放空位或房間已在對戰中" },
          { status: 400, headers: corsHeaders },
        );
      }
      return Response.json(
        {
          ok: true,
          action,
          channelId,
          roomNo,
          slotIdx: slot.slotIdx,
          botNick: slot.user?.nickname ?? "",
          team: slot.team,
        },
        { headers: corsHeaders },
      );
    }

    if (action === "toggle_guild_war") {
      room.isGuildWar = !room.isGuildWar;
      return Response.json(
        { ok: true, action, channelId, roomNo, isGuildWar: !!room.isGuildWar },
        { headers: corsHeaders },
      );
    }

    if (action === "airplane_drop") {
      if (room.inGame && room.match && !room.match.finished) {
        const droppedCount = server.world.triggerAirplaneSupplyDrop(
          room,
          Number(body.count ?? 4),
        );
        return Response.json(
          { ok: true, action, channelId, roomNo, droppedCount },
          { headers: corsHeaders },
        );
      }
      room.airplaneEvent = !room.airplaneEvent;
      return Response.json(
        { ok: true, action, channelId, roomNo, airplaneEvent: !!room.airplaneEvent },
        { headers: corsHeaders },
      );
    }

    if (action === "toggle_ghost") {
      room.ghostMode = !room.ghostMode;
      return Response.json(
        { ok: true, action, channelId, roomNo, ghostMode: !!room.ghostMode },
        { headers: corsHeaders },
      );
    }

    if (action === "stage_sync_probe") {
      const ok = server.world.sendStageSyncProbeS2C150(room);
      return Response.json(
        { ok: true, action, channelId, roomNo, probed: ok },
        { headers: corsHeaders },
      );
    }

    if (action === "kick_bad_network" || action === "kick_hack") {
      const slotIdx = Math.max(0, Math.min(7, Number(body.slotIdx ?? 0)));
      const ok = server.world.kickMatchPlayerByAntiCheatOrNetwork(
        room,
        slotIdx,
        action === "kick_hack" ? "hack" : "bad_network",
      );
      return Response.json(
        { ok: ok, action, channelId, roomNo, slotIdx },
        { status: ok ? 200 : 400, headers: corsHeaders },
      );
    }

    if (action === "afk_warn") {
      const remainSec = Math.max(1, Math.min(300, Number(body.seconds ?? 10)));
      server.world.broadcastRoom(room, buildHostAfkWarningPacketS2C116(0, remainSec));
      return Response.json(
        { ok: true, action, channelId, roomNo, remainSec },
        { headers: corsHeaders },
      );
    }

    if (action === "item_restrict") {
      const errCode = Math.max(0, Math.min(255, Number(body.code ?? 3)));
      server.world.broadcastRoom(room, buildItemRestrictPacketS2C124(errCode));
      return Response.json(
        { ok: true, action, channelId, roomNo, errCode },
        { headers: corsHeaders },
      );
    }

    if (action === "cluster_drop") {
      const droppedCount = server.world.triggerClusterDrop(room, Number(body.count ?? 3), 1);
      return Response.json(
        { ok: droppedCount > 0, action, channelId, roomNo, droppedCount },
        { status: droppedCount > 0 ? 200 : 400, headers: corsHeaders },
      );
    }

    if (action === "timer_sync") {
      const ok = server.world.syncMatchTimer(
        room,
        body.seconds !== undefined ? Number(body.seconds) : undefined,
      );
      return Response.json(
        { ok, action, channelId, roomNo },
        { status: ok ? 200 : 400, headers: corsHeaders },
      );
    }

    if (action === "floor_rle") {
      const ok = server.world.syncFloorRle(room, Number(body.code ?? 0));
      return Response.json(
        { ok, action, channelId, roomNo },
        { status: ok ? 200 : 400, headers: corsHeaders },
      );
    }

    if (action === "reset_title") {
      room.title = room.isChatRoom ? "一般聊天室" : "一般對戰房";
      room.password = "";
      const p114 = new PacketWriter(114);
      p114.writeStr(room.title);
      server.world.broadcastRoom(room, p114);
      server.world.broadcastLobby(
        room.channelId,
        writeRoomListEntryPacket(Math.max(0, room.roomNo - 1), room),
      );
      return Response.json(
        { ok: true, action, channelId, roomNo, title: room.title },
        { headers: corsHeaders },
      );
    }

    if (action === "ladder_queue") {
      const res = server.world.enqueueLadderRoom(room);
      let started = false;
      if (res.paired) {
        started = startRoomMatch(res.hostRoom, server.world);
      }
      return Response.json(
        {
          ok: true,
          action,
          channelId,
          roomNo: res.hostRoom.roomNo,
          paired: res.paired,
          mergedRoomNo: res.mergedRoomNo ?? null,
          started,
        },
        { headers: corsHeaders },
      );
    }

    if (action === "ladder_cancel") {
      server.world.cancelLadderRoom(room);
      return Response.json(
        { ok: true, action, channelId, roomNo },
        { headers: corsHeaders },
      );
    }

    if (action === "ladder_alert") {
      const pts = Math.max(1, Number(body.code ?? 15));
      server.world.broadcastRoom(room, buildLadderDisconnectAlertPacketS2C22(1, pts));
      return Response.json(
        { ok: true, action, channelId, roomNo, penaltyPts: pts },
        { headers: corsHeaders },
      );
    }

    if (action === "unlock_room_ui") {
      server.world.broadcastRoom(room, buildRoomUiUnlockPacketS2C48());
      server.world.broadcastRoom(room, buildStageLocalRefreshPacketS2C260(0));
      return Response.json(
        { ok: true, action, channelId, roomNo },
        { headers: corsHeaders },
      );
    }

    if (action === "close_room") {
      const p184 = new PacketWriter(184);
      p184.writeU8(1);
      server.world.broadcastRoom(room, p184);

      const occupantSessions = new Set<PlayerSession>();
      for (const sl of room.slots) {
        if (sl.sessionId !== null) {
          const sess = server.world.sessions.get(sl.sessionId);
          if (sess) occupantSessions.add(sess);
        }
      }
      for (const sess of occupantSessions) {
        const chId = sess.channelId;
        server.world.removeSessionFromRoom(sess, 1);
        const p99 = new PacketWriter(99);
        p99.writeU16(11);
        sess.sendPacket(p99);
        enterChannelLobby(sess, server.world, chId);
      }
      return Response.json(
        { ok: true, action, channelId, roomNo, closedCount: occupantSessions.size },
        { headers: corsHeaders },
      );
    }

    return Response.json({ ok: false, error: `未知操作: ${action}` }, { status: 400, headers: corsHeaders });
  } catch (err) {
    return Response.json(
      { ok: false, error: err instanceof Error ? err.message : String(err) },
      { status: 400, headers: corsHeaders },
    );
  }
}
