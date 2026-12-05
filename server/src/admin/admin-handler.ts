import { TW_CONSTANTS, validatePort, validatePublicIpv4 } from "../config.ts";
import { buildDefaultMultisvrSsdBytes } from "../crypto/multisvr-builder.ts";
import { PacketWriter } from "../crypto/packet-io.ts";
import { renderDashboardHtml } from "../dashboard-html.ts";
import {
  buildSuperRoomFlagPacketS2C134,
  writeUserItem,
} from "../models/types.ts";
import { runLiveTwoPlayerBotMatch } from "../net/client-simulator.ts";
import { ADMIN_CORS_HEADERS, type AdminContext } from "./context.ts";
import { handleProtocolRequest } from "./protocol-routes.ts";
import { handleRoomControl } from "./room-control.ts";

/** Internal admin API: unauthenticated; keep on an isolated network. */
export async function handleAdminRequest(
  req: Request,
  server: AdminContext,
  startedAtMs: () => number,
): Promise<Response> {
  const url = new URL(req.url);
  const corsHeaders = ADMIN_CORS_HEADERS;
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (url.pathname === "/" || url.pathname === "/index.html") {
    return new Response(renderDashboardHtml(), {
      headers: {
        ...corsHeaders,
        "Content-Type": "text/html; charset=utf-8",
      },
    });
  }

  if (url.pathname === "/api/status") {
    const activeRooms: Array<Record<string, unknown>> = [];
    let activeMatches = 0;
    for (const chMap of server.world.roomsByChannel.values()) {
      for (const rm of chMap.values()) {
        if (rm.inGame && rm.match && !rm.match.finished) activeMatches++;
        activeRooms.push({
          channelId: rm.channelId,
          roomNo: rm.roomNo,
          roomUid: rm.roomUid,
          title: rm.title,
          gameMode: rm.gameMode,
          subRule: rm.subRule,
          mapId: rm.mapId,
          mapFileName: rm.mapFileName,
          players: rm.slots.filter((s) => s.user !== null).length,
          maxPlayers: rm.maxPlayers,
          slotCount: rm.slots.length,
          inGame: rm.inGame,
          isExchange: !!rm.isExchange,
          isChatRoom: !!rm.isChatRoom,
          isGuildWar: !!rm.isGuildWar,
          ghostMode: !!rm.ghostMode,
          airplaneEvent: !!rm.airplaneEvent,
          airplaneDrops: rm.match?.airplaneDropCount ?? 0,
          traps: rm.match?.traps.size ?? 0,
          targetLaps: rm.match?.targetLaps ?? rm.targetLaps ?? 3,
          aiBots: rm.slots.filter((s) => s.isAiBot && s.user !== null).length,
          stageNo: rm.match?.stageNo ?? 1,
          inBonusStage: !!rm.match?.inBonusStage,
          captains: rm.slots.filter((s) => s.isCaptain && s.user !== null).map((s) => s.slotIdx),
          timebombHolderSlot: rm.match?.timebombHolderSlot ?? -1,
          bulaTiles: rm.match?.bulaTerritory.size ?? 0,
        });
      }
    }

    let shopTunnelOpenCount = 0;
    let regionVerifiedCount = 0;
    let securityVerifiedCount = 0;
    let gamePongCount = 0;
    for (const sess of server.world.sessions.values()) {
      if (sess.shopTunnelOpen) shopTunnelOpenCount++;
      if (sess.clientRegionCode > 0) regionVerifiedCount++;
      if (sess.lastSecurityHash !== 0) securityVerifiedCount++;
      if (sess.lastGamePongAtMs > 0) gamePongCount++;
    }

    const chCounts = server.world.getChannelUserCounts();

    return Response.json(
      {
        ok: true,
        version: TW_CONSTANTS.CLIENT_VERSION,
        publicIp: server.config.publicIp,
        uptimeSec: (Date.now() - startedAtMs()) / 1000,
        ports: {
          loginTcp: server.loginTcp?.port ?? 0,
          loginUdp: server.loginUdp?.boundPort ?? 0,
          channelTcp: server.channelTcp?.port ?? 0,
          channelUdp: server.channelUdp?.boundPort ?? 0,
          shopTcp: server.shopTcp?.port ?? 0,
          http: server.httpServer?.port ?? 0,
        },
        onlineSessions: server.world.sessions.size,
        securityStats: {
          shopTunnelOpenCount,
          regionVerifiedCount,
          securityVerifiedCount,
          gamePongCount,
        },
        totalPacketsHandled: server.router.totalPacketsHandled,
        packetDispatchErrors: Object.fromEntries(server.router.failedOpcodes),
        unhandledOpcodes: Object.fromEntries(server.router.unhandledOpcodes),
        udpRelayed:
          (server.loginUdp?.totalPacketsOut ?? 0) + (server.channelUdp?.totalPacketsOut ?? 0),
        channels: server.config.channels.map((ch, idx) => ({
          channelId: ch.id,
          channelName: ch.name,
          maxUsers: ch.maxUsers,
          population: chCounts[idx] ?? 0,
        })),
        activeRooms,
        activeMatches,
        assets: {
          maps: server.assets.maps.length,
          bombers: server.assets.bombers.length,
          mounts: server.assets.mounts.length,
          fieldItems: server.assets.fieldItems.length,
          shopItems: server.db.getShopCatalog().length,
        },
        leaderboard: server.db.getLeaderboard(10).map((u) => ({
          uid: u.uid,
          nickname: u.nickname,
          level: u.level,
          grade: u.grade,
          wins: u.wins,
          draws: u.draws,
          losses: u.losses,
          ladderPoint: u.ladderPoint,
          lucci: u.lucci,
        })),
        recentMatches: server.db.getRecentMatchHistory(10),
        recentTrades: server.db.getRecentTrades(10),
        recentReports: server.db.getRecentPlayerReports(10),
        marketListings: server.db.getRecentMarketListings(12),
        coupons: server.db.listCoupons(),
        couponStats: server.db.getCouponStats(),
        recentMegaphones: server.world.recentMegaphones.slice(0, 10),
        recentPackets: server.world.packetLogs.slice(-25).reverse(),
        dbStats: server.db.getStatsSummary(),
      },
      { headers: corsHeaders },
    );
  }

  if (url.pathname === "/api/coupons") {
    if (req.method === "GET") {
      return Response.json(
        {
          ok: true,
          coupons: server.db.listCoupons(),
          stats: server.db.getCouponStats(),
        },
        { headers: corsHeaders },
      );
    }
    if (req.method === "POST") {
      try {
        const body = (await req.json()) as {
          code?: string;
          rewardShopItemId?: number;
          rewardQty?: number;
          rewardLucci?: number;
          validDays?: number;
          maxUses?: number;
          memo?: string;
        };
        const code = (body.code ?? "").trim().toUpperCase();
        if (!code) {
          return Response.json(
            { ok: false, error: "請輸入優惠序號代碼 (code)" },
            { status: 400, headers: corsHeaders },
          );
        }
        const created = server.db.upsertCoupon(
          code,
          Number(body.rewardShopItemId ?? 1003),
          Number(body.rewardQty ?? 1),
          Number(body.rewardLucci ?? 10000),
          Number(body.validDays ?? 30),
          Number(body.maxUses ?? 100),
          String(body.memo ?? "GM 建立專屬優惠序號"),
        );
        return Response.json({ ok: true, coupon: created }, { headers: corsHeaders });
      } catch (err) {
        return Response.json(
          { ok: false, error: String(err) },
          { status: 400, headers: corsHeaders },
        );
      }
    }
  }

  if (url.pathname === "/api/room-control" && req.method === "POST") {
    return handleRoomControl(req, server, corsHeaders);
  }

  if (url.pathname === "/api/megaphone" && req.method === "POST") {
    try {
      const body = (await req.json()) as { sender?: string; message?: string; megType?: number };
      const sender = (body.sender ?? "GM大聲公").trim() || "GM大聲公";
      const msg = (body.message ?? "").trim() || "台灣爆爆王自由市場與樂爆轉蛋火熱開放中！";
      const megType = typeof body.megType === "number" ? body.megType : 0;
      const delivered = server.world.broadcastMegaphone(sender, msg, megType);
      return Response.json({ ok: true, delivered, sender, message: msg }, { headers: corsHeaders });
    } catch (err) {
      return Response.json(
        { ok: false, error: err instanceof Error ? err.message : String(err) },
        { status: 400, headers: corsHeaders },
      );
    }
  }

  if (url.pathname === "/api/broadcast" && req.method === "POST") {
    try {
      const body = (await req.json()) as { message?: string };
      const msg = (body.message ?? "").trim() || "歡迎來到台灣爆爆王 v22 伺服器！";
      const delivered = server.world.broadcastServerNotice(msg);
      return Response.json({ ok: true, delivered, message: msg }, { headers: corsHeaders });
    } catch (err) {
      return Response.json(
        { ok: false, error: err instanceof Error ? err.message : String(err) },
        { status: 400, headers: corsHeaders },
      );
    }
  }

  if (url.pathname === "/api/grant" && req.method === "POST") {
    try {
      const body = (await req.json()) as {
        nickname?: string;
        lucci?: number;
        cash?: number;
        itemCode?: string;
        count?: number;
      };
      const name = (body.nickname ?? "").trim();
      const acct = server.db.getAccountByNickname(name) ?? server.db.getAccountByLoginId(name);
      if (!acct) {
        return Response.json(
          { ok: false, error: `找不到玩家帳號: ${name}` },
          { status: 404, headers: corsHeaders },
        );
      }
      const lucciDelta = Math.max(0, Math.min(9_999_999, Number(body.lucci ?? 0) || 0));
      const cashDelta = Math.max(0, Math.min(9_999_999, Number(body.cash ?? 0) || 0));
      let updated = acct;
      if (lucciDelta > 0 || cashDelta > 0) {
        updated = server.db.addCurrency(acct.uid, lucciDelta, cashDelta) ?? acct;
      }
      if (body.itemCode && body.itemCode.trim()) {
        const code = body.itemCode.trim();
        const cnt = Math.max(1, Math.min(999, Number(body.count ?? 1) || 1));
        const cat = code === "needle" || code === "shield" ? 20 : 1;
        server.db.grantUserItem(acct.uid, cat, code, cnt, 0, "控制台發放", 0);
      }
      const onlineSess = server.world.sessionsByUid.get(acct.uid);
      if (onlineSess) {
        onlineSess.accounts[0] = updated;
        const eq = server.db.getEquippedItems(acct.uid);
        const p16 = new PacketWriter(16);
        p16.writeU8(0);
        p16.writeU8(updated.level);
        p16.writeU32(updated.exp);
        p16.writeU32(updated.lucci);
        p16.writeU32(server.assets.fxstockIni.c2sHash);
        p16.writeU32(server.assets.stringtableIni.c2sHash);
        p16.writeU32(server.assets.packagemapIni.c2sHash);
        p16.writeStr(server.world.serverNotice);
        p16.writeU32(eq.length);
        for (const it of eq) {
          p16.writeU8(it.category);
          p16.writeU32(it.itemUid);
          p16.writeStr(it.itemCode);
        }
        onlineSess.sendPacket(p16);

        const p232 = new PacketWriter(232);
        p232.writeU32(0);
        p232.writeU32(updated.cash);
        onlineSess.sendPacket(p232);

        const items = server.db.getUserItems(acct.uid);
        const p197 = new PacketWriter(197);
        p197.writeU16(items.length);
        for (const it of items) writeUserItem(p197, it);
        onlineSess.sendPacket(p197);
      }
      return Response.json(
        {
          ok: true,
          account: {
            uid: updated.uid,
            nickname: updated.nickname,
            lucci: updated.lucci,
            cash: updated.cash,
          },
        },
        { headers: corsHeaders },
      );
    } catch (err) {
      return Response.json(
        { ok: false, error: err instanceof Error ? err.message : String(err) },
        { status: 400, headers: corsHeaders },
      );
    }
  }

  if (url.pathname === "/api/multisvr.ssd") {
    try {
      const ip = validatePublicIpv4(url.searchParams.get("ip") || server.config.publicIp);
      const rawPort = url.searchParams.get("port");
      if (rawPort && !/^\d+$/.test(rawPort)) throw new Error("port must be an integer");
      const port = validatePort(rawPort ? Number(rawPort) : server.config.gatewayTcpPort, "port");
      const ssd = buildDefaultMultisvrSsdBytes(ip, port);
      return new Response(ssd as unknown as BodyInit, {
        headers: {
          ...corsHeaders,
          "Content-Type": "application/octet-stream",
          "Content-Disposition": 'attachment; filename="multisvr.ssd"',
        },
      });
    } catch (err) {
      return Response.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, { status: 400, headers: corsHeaders });
    }
  }

  const protocolResponse = handleProtocolRequest(req, url, corsHeaders);
  if (protocolResponse) return protocolResponse;

  if (url.pathname === "/api/gm/super-room" && req.method === "POST") {
    try {
      const body = (await req.json()) as {
        channelId?: number;
        roomNo?: number;
        enabled?: boolean;
      };
      const chId = Number(body.channelId ?? 1);
      const rmNo = Number(body.roomNo ?? 1);
      const room = server.world.roomsByChannel.get(chId)?.get(rmNo);
      if (!room) {
        return Response.json(
          { ok: false, error: `找不到頻道 ${chId} 房間 #${rmNo}` },
          { status: 404, headers: corsHeaders },
        );
      }
      room.isSuperRoom = body.enabled !== undefined ? Boolean(body.enabled) : !room.isSuperRoom;
      server.world.broadcastRoom(room, buildSuperRoomFlagPacketS2C134(room.isSuperRoom ? 1 : 0));
      return Response.json(
        { ok: true, channelId: chId, roomNo: rmNo, isSuperRoom: room.isSuperRoom },
        { headers: corsHeaders },
      );
    } catch (err) {
      return Response.json(
        { ok: false, error: err instanceof Error ? err.message : String(err) },
        { status: 400, headers: corsHeaders },
      );
    }
  }

  if (url.pathname === "/api/simulate-match" && req.method === "POST") {
    try {
      const sim = await runLiveTwoPlayerBotMatch(
        "127.0.0.1",
        server.loginTcp!.port,
        server.channelTcp!.port,
        {
          dynImg: server.assets.fxdynimginfoSsd.c2sHash,
          csysstr: server.assets.csysstrSsd.c2sHash,
          multisvr: server.assets.multisvrSsd.c2sHash,
          filterstr: server.assets.filterstrSsd.c2sHash,
        },
      );
      return Response.json(sim, { headers: corsHeaders });
    } catch (err) {
      return Response.json(
        { ok: false, error: err instanceof Error ? err.message : String(err) },
        { status: 500, headers: corsHeaders },
      );
    }
  }

  return new Response("Not Found", { status: 404, headers: corsHeaders });

}
