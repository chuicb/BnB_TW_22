import type { PlayerSession } from "../models/world-state.ts";
import { PacketWriter } from "../crypto/packet-io.ts";
import {
  StageId,
  buildChatBonusGaugeNoticePacketS2C264,
  buildChatChannelGreetingPacketS2C286,
  buildChatGoldFlagNoticePacketS2C27,
  buildDynamicVmProbePacketS2C283,
  buildEventNoticePopupPacketS2C29,
  buildGachaponJackpotBroadcastPacketS2C58,
  buildNexonModuleStatePacketS2C289,
  buildPermissionManSyncPacketS2C50,
  buildSecurityEchoChallengePacketS2C265,
  buildServerScheduleReportPacketS2C57,
  buildUserRestrictNoticePacketS2C185,
  buildZzangBadgePacketS2C226,
  buildZzangRoomUpdatePacketS2C234,
} from "../models/types.ts";
import type { AdminContext, CorsHeaders } from "./context.ts";
import type { RoomControlBody } from "./room-control-types.ts";

/** Global actions are evaluated before room lookup, matching the existing API. */
export function handleGlobalControl(
  action: string,
  body: RoomControlBody,
  server: Pick<AdminContext, "db" | "world">,
  corsHeaders: CorsHeaders,
): Response | null {
  if (action === "event_popup") {
    const title = (body.title ?? "爆爆王活動公告").trim() || "爆爆王活動公告";
    const msg = (body.message ?? "歡迎參與台灣爆爆王 v22 伺服器活動！").trim() || "歡迎參與台灣爆爆王 v22 伺服器活動！";
    const pkt29 = buildEventNoticePopupPacketS2C29(title, msg, 1, [1, 2]);
    let delivered = 0;
    for (const s of server.world.sessions.values()) {
      if (s.primaryAccount) {
        s.sendPacket(pkt29);
        delivered++;
      }
    }
    return Response.json({ ok: true, action, delivered, title, message: msg }, { headers: corsHeaders });
  }

  if (action === "user_restrict") {
    const nick = (body.nickname ?? "").trim();
    const acct = nick
      ? (server.db.getAccountByNickname(nick) ?? server.db.getAccountByLoginId(nick))
      : undefined;
    if (!acct) {
      return Response.json({ ok: false, error: "找不到指定玩家" }, { status: 404, headers: corsHeaders });
    }
    const reasonCode = Number(body.reasonCode ?? 1021);
    const days = Math.max(0, Math.min(255, Number(body.days ?? 1)));
    const sess = server.world.sessionsByUid.get(acct.uid);
    if (sess) {
      sess.sendPacket(buildUserRestrictNoticePacketS2C185(reasonCode, days));
    }
    return Response.json(
      { ok: true, action, nickname: acct.nickname, reasonCode, days, online: !!sess },
      { headers: corsHeaders },
    );
  }

  if (action === "expire_market") {
    const expiredCount = server.world.reclaimExpiredMarketListingsAndNotify(
      Math.floor(Date.now() / 1000) + 1,
      body.listingUid !== undefined ? Number(body.listingUid) : undefined,
    );
    return Response.json({ ok: true, action, expiredCount }, { headers: corsHeaders });
  }

  if (action === "rgb_notice") {
    const msg = (body.message ?? "").trim() || "GM 彩色全服公告！";
    const fgRgb = body.fgRgb !== undefined ? Number(body.fgRgb) >>> 0 : 0x00ffff00;
    const bgRgb = body.bgRgb !== undefined ? Number(body.bgRgb) >>> 0 : 0x00102040;
    const delivered = server.world.broadcastColoredNotice(msg, fgRgb, bgRgb);
    return Response.json(
      { ok: true, action, delivered, message: msg, fgRgb, bgRgb },
      { headers: corsHeaders },
    );
  }

  if (action === "toggle_unlimited") {
    const nick = (body.nickname ?? "").trim();
    const targets: PlayerSession[] = [];
    if (nick) {
      const acct = server.db.getAccountByNickname(nick) ?? server.db.getAccountByLoginId(nick);
      const sess = acct ? server.world.sessionsByUid.get(acct.uid) : undefined;
      if (sess) targets.push(sess);
    } else {
      targets.push(...server.world.sessions.values());
    }
    for (const s of targets) {
      s.sendPacket(new PacketWriter(288)); // `"ToggleItemUnlimited"`
    }
    return Response.json(
      { ok: true, action, delivered: targets.length },
      { headers: corsHeaders },
    );
  }

  if (action === "zzang_badge") {
    const nick = (body.nickname ?? "").trim();
    const acct = nick
      ? (server.db.getAccountByNickname(nick) ?? server.db.getAccountByLoginId(nick))
      : undefined;
    if (!acct) {
      return Response.json({ ok: false, error: "找不到指定玩家" }, { status: 404, headers: corsHeaders });
    }
    const markType = Math.max(1, Number(body.markType ?? 1));
    const sess = server.world.sessionsByUid.get(acct.uid);
    if (sess) {
      sess.sendPacket(buildZzangBadgePacketS2C226(1, acct.nickname, markType));
      const rm = server.world.roomsByChannel.get(sess.channelId)?.get(sess.roomNo);
      if (rm) {
        server.world.broadcastRoom(rm, buildZzangRoomUpdatePacketS2C234(acct.nickname, markType));
      }
    }
    return Response.json(
      { ok: true, action, nickname: acct.nickname, markType, online: !!sess },
      { headers: corsHeaders },
    );
  }

  if (action === "security_probe") {
    const nick = (body.nickname ?? "").trim();
    const targets: PlayerSession[] = [];
    if (nick) {
      const acct = server.db.getAccountByNickname(nick) ?? server.db.getAccountByLoginId(nick);
      const sess = acct ? server.world.sessionsByUid.get(acct.uid) : undefined;
      if (sess) targets.push(sess);
    } else {
      targets.push(...server.world.sessions.values());
    }
    const nonce = ((Date.now() & 0x7fffffff) ^ 0x22082026) >>> 0;
    for (const s of targets) {
      // S->C 281 [] -> triggers client C->S 332 [u32BE(4)] Region Probe
      s.sendPacket(new PacketWriter(281));
      // S->C 284 [u32BE nonce] -> triggers client C->S 333 [u32BE] Anti-Cheat Probe
      const p284 = new PacketWriter(284);
      p284.writeU32(nonce);
      s.sendPacket(p284);
    }
    return Response.json(
      { ok: true, action, probedSessions: targets.length, nonce },
      { headers: corsHeaders },
    );
  }

  if (action === "gacha_jackpot") {
    const catalog = server.db.getShopCatalog();
    const gachaId = Number(body.shopId ?? catalog[0]?.shopItemId ?? 1001);
    const prizeId = Number(body.prizeId ?? catalog[1]?.shopItemId ?? gachaId);
    const winner = (body.nickname ?? "").trim() || "爆爆王幸運星";
    const pkt = buildGachaponJackpotBroadcastPacketS2C58(
      gachaId,
      prizeId,
      winner,
      "樂爆轉蛋大獎",
    );
    let delivered = 0;
    for (const s of server.world.sessions.values()) {
      if (s.primaryAccount && s.stageId !== StageId.Login) {
        s.sendPacket(pkt);
        delivered++;
      }
    }
    return Response.json(
      { ok: true, action, delivered, winner, gachaId, prizeId },
      { headers: corsHeaders },
    );
  }

  if (action === "server_schedule") {
    const pkt = buildServerScheduleReportPacketS2C57();
    let delivered = 0;
    for (const s of server.world.sessions.values()) {
      if (s.primaryAccount && s.stageId !== StageId.Login) {
        s.sendPacket(pkt);
        delivered++;
      }
    }
    return Response.json(
      { ok: true, action, delivered },
      { headers: corsHeaders },
    );
  }

  if (action === "gold_flag") {
    const winner = (body.nickname ?? "").trim() || "黃金旗幟得主";
    const pkt = buildChatGoldFlagNoticePacketS2C27(winner, 21);
    let delivered = 0;
    for (const s of server.world.sessions.values()) {
      if (s.primaryAccount && s.stageId !== StageId.Login) {
        s.sendPacket(pkt);
        delivered++;
      }
    }
    return Response.json(
      { ok: true, action, delivered, winner },
      { headers: corsHeaders },
    );
  }

  if (action === "permission_sync") {
    const pkt = buildPermissionManSyncPacketS2C50([
      { permGroupId: Number(body.permGroupId ?? 1) },
    ]);
    let delivered = 0;
    for (const s of server.world.sessions.values()) {
      if (s.role !== "shop") {
        s.sendPacket(pkt);
        delivered++;
      }
    }
    return Response.json(
      { ok: true, action, delivered },
      { headers: corsHeaders },
    );
  }

  if (action === "bonus_gauge") {
    const gauge = Math.max(0, Math.min(100, Number(body.gauge ?? 88)));
    const msg = (body.message ?? "GM 紅利氣條加成活動已啟動！").trim();
    const pkt = buildChatBonusGaugeNoticePacketS2C264(0, gauge, msg, 0);
    let delivered = 0;
    for (const s of server.world.sessions.values()) {
      if (s.stageId === StageId.Lobby || s.stageId === StageId.Prepare) {
        s.sendPacket(pkt);
        delivered++;
      }
    }
    return Response.json(
      { ok: true, action, delivered, gauge, msg },
      { headers: corsHeaders },
    );
  }

  if (action === "channel_greeting") {
    const pkt = buildChatChannelGreetingPacketS2C286();
    let delivered = 0;
    for (const s of server.world.sessions.values()) {
      if (s.stageId === StageId.Lobby || s.stageId === StageId.Prepare) {
        s.sendPacket(pkt);
        delivered++;
      }
    }
    return Response.json(
      { ok: true, action, delivered },
      { headers: corsHeaders },
    );
  }

  if (action === "vm_probe") {
    let probed = 0;
    for (const s of server.world.sessions.values()) {
      if (s.stageId !== StageId.Login) {
        s.sendPacket(buildSecurityEchoChallengePacketS2C265(0x12345678, "TW_V22_ECHO", 0x9abcdef0));
        s.sendPacket(buildDynamicVmProbePacketS2C283([], 0x20261203));
        s.sendPacket(buildNexonModuleStatePacketS2C289(1));
        probed++;
      }
    }
    return Response.json(
      { ok: true, action, probed },
      { headers: corsHeaders },
    );
  }
  return null;
}
