import { TW_CONSTANTS, ipv4ToHostLongBE } from "../config.ts";
import { KEY_STR_SEEDS } from "../crypto/cipher.ts";
import { PacketReader, PacketWriter } from "../crypto/packet-io.ts";
import {
  type AccountModel,
  StageId,
  buildAvatarStorageSyncPacketS2C188,
  buildBestFriendCardsPacketS2C240,
  buildCatalogAndInventoryUserItemManPacketS2C63,
  buildChannelMacroConfigPacketS2C207,
  buildChatBonusGaugeNoticePacketS2C264,
  buildGuildEmblemDynI16PacketS2C33,
  buildChatChannelGreetingPacketS2C286,
  buildCheckLoginIdResultPacketS2C5,
  buildCheckSsnResultPacketS2C62,
  buildCouplePartnerCardPacketS2C256,
  buildDualStockCatalogPacketS2C211,
  buildDynamicQuestCatalogPacketS2C206,
  buildLocalPlayerPointSyncPacketS2C186,
  buildLoginAccountDialogNoticePacketS2C59,
  buildLoginFindPasswordResultPacketS2C61,
  buildLoginServerInfoPacketS2C11,
  buildPermissionManSyncPacketS2C50,
  buildPetInventorySyncPacketS2C268,
  buildRegisterAccountResultPacketS2C6,
  buildSelectServerBonusSyncPacketS2C52,
  buildShopFlagTablePacketS2C237,
  buildTopGuildEmblemCachePacketS2C20,
  writeLobbyUserEntry,
  writeRoomListEntryPacket,
} from "../models/types.ts";
import type { PlayerSession, WorldState } from "../models/world-state.ts";
import { inspectFullChannelHandoff, inspectShortChannelHandoff } from "../protocol/channel-handoff.ts";
import { consumeStrictChannelHandoff } from "../protocol/strict-channel-handoff.ts";
import { sendQuestLogPacketS2C248 } from "./shop-social-handler.ts";

export function sendChannelListAndCounts(session: PlayerSession, world: WorldState): void {
  // S->C 10: [u8(1), SmartStream(channel2)]
  const p10 = new PacketWriter(10);
  p10.writeU8(1);
  p10.writeSmartStream(world.channel2Stream);
  session.sendPacket(p10);

  // S->C 12: [u16 chCnt, chCnt × u16 userCount]
  const counts = world.getChannelUserCounts();
  const p12 = new PacketWriter(12);
  p12.writeU16(counts.length);
  for (const c of counts) {
    p12.writeU16(c);
  }
  session.sendPacket(p12);
}

export function sendLoginSuccessS2C4(session: PlayerSession, world: WorldState): void {
  const w = new PacketWriter(4);
  w.writeU8(0); // result_code = 0 (Success)
  w.writeU16(1); // auth_mask != 0 (required by 0x566E08)
  w.writeU8(session.accounts.length);
  const keys = world.issueSessionTokenBatch(session.accounts, session.sessionId);
  for (const [index, acct] of session.accounts.entries()) {
    const skey = keys[index]!;
    w.writeU32(acct.wins);
    w.writeU32(acct.draws);
    w.writeU32(acct.losses);
    w.writeU32(acct.uid);
    w.writeStr(acct.nickname);
    w.writeU8(acct.sex);
    w.writeU32(skey); // session_key != 0
    w.writeStr(acct.guildName);
    w.writeU32(acct.exp);
    w.writeU8(acct.level);
    w.writeU16(acct.grade);
    w.writeU8(acct.vipFlag);
    w.writeU8(0); // badge_flag
    w.writeU8(acct.defaultBomber);
    w.writeU32(acct.lucci);
    w.writeU16(acct.ladderPoint);
  }
  w.writeU8(0); // world_flag
  w.writeU8(0); // opt_a
  w.writeU8(0); // opt_b
  w.writeU8(0); // opt_c
  w.writeU16(22); // server_ver_ext
  w.writeU8(0); // tutor_flag
  // TW perm(9) == 1: trailing u32 notice_or_item_cnt = 0 -> triggers automatic C->S 9!
  w.writeU32(0);
  session.stageId = StageId.SelectServer;
  session.sendPacket(w);

  // `S->C 52` (`CSelectServerStage::sub_4B9D05` `0x004B9D05`): Secondary Bonus Point Sync per local player
  for (let lp = 0; lp < session.accounts.length; lp++) {
    session.sendPacket(buildSelectServerBonusSyncPacketS2C52(lp, session.accounts[lp]!.bonusPt));
  }
}

/**
 * Bind `uid` to `session` for an authenticated attach. If a different live
 * session already holds the index, the newer binding wins and that session
 * is disconnected: the reviewed client closes its gateway socket
 * (`sub_5AA9A8` -> `sub_5D8157`) before the channel handoff, so only one
 * live owner is expected — kicking instead of rejecting also tolerates the
 * FIN/handoff race between that close and a fast C->S 6. `removeSession`
 * deletes index entries conditionally, so the kicked session's close cleanup
 * can never unbind the newer owner.
 */
function bindAccountSession(world: WorldState, uid: number, session: PlayerSession): void {
  const existing = world.sessionsByUid.get(uid);
  if (existing && existing.sessionId !== session.sessionId) existing.disconnect();
  world.sessionsByUid.set(uid, session);
}

/**
 * Replace the session's account list with `next`, releasing any UID held in
 * `previous` but absent from `next` (only while this session still owns its
 * index) before rebinding. Without the release, a same-connection re-login
 * would leave the index pointing at a session whose `removeSession` no longer
 * walks those accounts — a permanent stale entry until that UID logs in
 * elsewhere.
 */
function rebindAccountSessions(
  world: WorldState,
  session: PlayerSession,
  previous: AccountModel[],
  next: AccountModel[],
): void {
  const nextUids = new Set(next.map((acct) => acct.uid));
  for (const acct of previous) {
    if (nextUids.has(acct.uid)) continue;
    if (world.sessionsByUid.get(acct.uid) === session) {
      world.sessionsByUid.delete(acct.uid);
    }
    // A same-connection re-login swaps the account list without ever
    // disconnecting, so removeSession never walks the released UID: drop its
    // UDP endpoints here or the old addr:port entry keeps authenticating as
    // that uid (`uidByAddrKey`) until server stop. Mirrors removeSession —
    // another live session holding the UID (e.g. shop) keeps its endpoints.
    const stillConnected = [...world.sessions.values()].some((other) =>
      other.accounts.some((a) => a.uid === acct.uid),
    );
    if (!stillConnected) {
      world.loginUdp?.removePeer(acct.uid);
      world.channelUdp?.removePeer(acct.uid);
    }
  }
  for (const acct of next) bindAccountSession(world, acct.uid, session);
}

export function enterChannelLobby(session: PlayerSession, world: WorldState, channelId: number): void {
  // Central choke point: only an established session (accounts attached via
  // C->S 6) may enter the lobby — unbound sockets must not receive the entry
  // welcome, S->C 263 shop flag or the S->C 66 online-user list.
  if (!session.primaryAccount) return;
  const targetCh = world.config.channels.find((c) => c.id === channelId) ? channelId : 1;
  session.channelId = targetCh;
  session.roomNo = 0;

  // 1. S->C 16 (`0x004BB82A`): Channel Entry Welcome + Shop `.ini` Cache Hashes + Equipped Items (`sub_5935DC`)
  for (let lp = 0; lp < session.accounts.length; lp++) {
    const acct = session.accounts[lp]!;
    const equipped = world.db.getEquippedItems(acct.uid);
    const p16 = new PacketWriter(16);
    p16.writeU8(lp); // local player slot (0=1P, 1=2P)
    p16.writeU8(acct.level);
    p16.writeU32(acct.exp);
    p16.writeU32(acct.lucci);
    p16.writeU32(world.assets.fxstockIni.c2sHash);
    p16.writeU32(world.assets.stringtableIni.c2sHash);
    p16.writeU32(world.assets.packagemapIni.c2sHash);
    p16.writeStr(`歡迎來到爆爆王台灣版 v22 - 頻道 ${targetCh}`);
    // TW perm(23) == 0 -> directly into sub_5935DC:
    p16.writeU32(equipped.length);
    for (const eq of equipped) {
      p16.writeU8(Math.max(0, Math.min(11, eq.equippedSlot - 1)));
      p16.writeU32(eq.itemUid);
      p16.writeStr(eq.itemCode);
    }
    session.sendPacket(p16);

    // S->C 232 (`0x004B9423` Cash) & S->C 235 (`0x004B9D05` Bonus/Mileage)
    const p232 = new PacketWriter(232);
    p232.writeU32(lp);
    p232.writeU32(acct.cash);
    session.sendPacket(p232);

    const p235 = new PacketWriter(235);
    p235.writeU32(lp);
    p235.writeU32(acct.bonusPt);
    session.sendPacket(p235);
  }

  // 2. S->C 63 (`0x00598BEC` `dword_929C70` `CUserItemMan` Registry):
  // Populates `CUserItemMan` with BOTH the full Shop Catalog (`shopItemId` -> sprite path) AND owned `UserItem`s!
  if (session.primaryAccount) {
    const allItems = world.db.getUserItems(session.primaryAccount.uid);
    const catalog = world.db.getShopCatalog();
    session.sendPacket(buildCatalogAndInventoryUserItemManPacketS2C63(catalog, allItems));
  }

  // 3. S->C 13 (`0x004B96B1`): `[u8(0)]` -> Formal transition to Stage 11: CLobbyStage!
  session.stageId = StageId.Lobby;
  const p13 = new PacketWriter(13);
  p13.writeU8(0);
  session.sendPacket(p13);

  // 3b. S->C 263 (`0x004C86A2` in CLobbyStage): Enable Direct Channel-Socket Shop Mode (`*(dword_929D6C + 228) = 1`) + `fxstock.ini` hash
  const p263 = new PacketWriter(263);
  p263.writeU8(1);
  p263.writeU32(world.assets.fxstockIni.c2sHash);
  session.sendPacket(p263);

  // 4. S->C 66 (`0x004A51B5`): Lobby User List Page (up to 11 entries per page)
  const lobbyUsers = world
    .getChannelSessions(targetCh)
    .map((s) => s.primaryAccount)
    .filter((u): u is AccountModel => u !== null)
    .slice(0, 11);
  const p66 = new PacketWriter(66);
  p66.writeU16(0); // page 0
  p66.writeU8(lobbyUsers.length);
  for (const u of lobbyUsers) {
    writeLobbyUserEntry(p66, u);
  }
  session.sendPacket(p66);

  // 5. S->C 82 (`0x004C1E57`): Active Room List in this Channel
  const channelRooms = world.roomsByChannel.get(targetCh);
  if (channelRooms) {
    for (const room of channelRooms.values()) {
      if (room.isExchange) continue;
      session.sendPacket(writeRoomListEntryPacket(Math.max(0, room.roomNo - 1), room));
    }
  }

  // 6. S->C 246 (`0x005E369D`): Notify unread Messenger mails (`"NM/Dlg_NM-ListBt_MailNew"`)
  if (session.primaryAccount && world.db.hasUnreadMails(session.primaryAccount.uid)) {
    const p246 = new PacketWriter(246);
    p246.writeU8(1);
    session.sendPacket(p246);
  }

  // 7. S->C 256 (`0x004B96F3` -> `sub_4A527F` `CCoupleInfo` Partner Card Sync) if any local player has a couple partner
  if (session.accounts.some((a) => a.couplePartnerUid > 0)) {
    session.sendPacket(
      buildCouplePartnerCardPacketS2C256(
        session.accounts.map((a) => {
          const partner =
            a.couplePartnerUid > 0 ? world.db.getAccountByUid(a.couplePartnerUid) : null;
          return {
            partner,
            ringType: a.coupleRingType || 1,
            online: partner ? world.sessionsByUid.has(partner.uid) : false,
          };
        }),
      ),
    );
  }

  // 8. `CLobbyStageGuild` (`category === 77`, `0x004C0C22` -> `sub_4C12AD` `0x004C12AD`):
  //    Send `S->C 239 []` setting `*(this + 6499) = 1` so `CCreateGuildSessionDialog` (`0x004C09BF`) is unlocked!
  const enteredChDef = world.config.channels.find((c) => c.id === targetCh);
  if (enteredChDef?.category === 77) {
    session.sendPacket(new PacketWriter(239));
  }

  // 9. `CLobbyStage` (`0x004C5863` `S->C 278` `"UMItemExpired1/2"`): reclaim any 7-day-expired UserMarket listings
  world.reclaimExpiredMarketListingsAndNotify(Math.floor(Date.now() / 1000) - 7 * 86400);

  // 10. Channel & `CHighLevelMacroDetector` Config (`S->C 207` `0x004BCABF`), Shop Flag Table (`S->C 237` `0x004BA3ED`),
  //     and Dynamic Quest Catalog (`S->C 206` `0x005180A6` `CQuestManager`)
  session.sendPacket(buildChannelMacroConfigPacketS2C207(1, 0, [0, 1, 2, 3]));
  session.sendPacket(
    buildShopFlagTablePacketS2C237([
      { shopItemId: 1, flagA: 1, flagB: 0, flagC: 0 },
      { shopItemId: 2, flagA: 1, flagB: 1, flagC: 0 },
    ]),
  );
  session.sendPacket(
    buildDynamicQuestCatalogPacketS2C206([
      { questId: 101, targetVal: 5, rewardCode: 1, title: "水球達人挑戰" },
      { questId: 102, targetVal: 3, rewardCode: 2, title: "怪物討伐任務" },
    ]),
  );

  // 11. Wave 13 Verified Channel Entry Caches (`S->C 20`, `S->C 240`, `S->C 268`, `S->C 211`, `S->C 188`):
  const topGuilds = world.db.listTopGuilds(10);
  session.sendPacket(buildTopGuildEmblemCachePacketS2C20(topGuilds));

  if (session.primaryAccount) {
    const topFriends = world.db.getTopFriendAccounts(session.primaryAccount.uid, 3);
    session.sendPacket(buildBestFriendCardsPacketS2C240(topFriends));
  }

  const perLpPets = session.accounts.map((acct) => {
    const items = world.db.getUserItems(acct.uid);
    return items
      .filter((it) => it.category === 11 || it.itemCode.toLowerCase().includes("pet"))
      .map((it) => ({
        petItemUid: it.itemUid,
        petShopId: world.assets.resolveShopItemId(it.itemCode),
        petExpOrLevel: Math.max(1, acct.level),
      }));
  });
  session.sendPacket(buildPetInventorySyncPacketS2C268(perLpPets));

  const shopCatalog = world.db.getShopCatalog();
  session.sendPacket(
    buildDualStockCatalogPacketS2C211(shopCatalog.slice(0, 4), shopCatalog.slice(4, 8)),
  );

  const perLpStorage = session.accounts.map((acct) => {
    const items = world.db.getUserItems(acct.uid).slice(0, 8);
    return items.map((it) => ({
      itemUid: it.itemUid,
      state: it.category,
      shopItemId: world.assets.resolveShopItemId(it.itemCode),
      senderOrCode: it.itemCode,
      expireUnix: it.expireUnix,
      count: it.count,
      flag: it.attrFlag,
    }));
  });
  session.sendPacket(buildAvatarStorageSyncPacketS2C188(perLpStorage));

  // `S->C 286` (`CChatStage::sub_4B0A63` `0x004B0EE0` `0B` Channel Greeting Refresh) &
  // `S->C 264` (`0x004B0FA0` Bonus Gauge Sync `[u8 lp, u8 gaugePct, str msg, u8 useSysStr]`)
  session.sendPacket(buildChatChannelGreetingPacketS2C286());
  for (let lp = 0; lp < session.accounts.length; lp++) {
    const acct = session.accounts[lp]!;
    const gaugePct = Math.min(100, acct.bonusPt % 101);
    session.sendPacket(buildChatBonusGaugeNoticePacketS2C264(lp, gaugePct, "", 0));
  }
}

export function handleAuthPacket(
  session: PlayerSession,
  opcode: number,
  r: PacketReader,
  world: WorldState,
): boolean {
  switch (opcode) {
    // C->S 0: SyncInit 4 × u32 Adler-32 cache hashes
    case 0: {
      const hDynImg = r.remaining >= 4 ? r.readU32() : 0;
      const hCsys = r.remaining >= 4 ? r.readU32() : 0;
      const hMultiSvr = r.remaining >= 4 ? r.readU32() : 0;
      const hFilter = r.remaining >= 4 ? r.readU32() : 0;

      // S->C 189: fxdynimginfo.ssd
      const p189 = new PacketWriter(189);
      if (hDynImg === world.assets.fxdynimginfoSsd.c2sHash && hDynImg !== 0) {
        p189.writeU8(0);
      } else {
        p189.writeU8(1);
        p189.writeSmartStream(world.assets.fxdynimginfoSsd.container);
      }
      session.sendPacket(p189);

      // S->C 2: csysstr.ssd
      const p2 = new PacketWriter(2);
      if (hCsys === world.assets.csysstrSsd.c2sHash) {
        p2.writeU8(0);
      } else {
        p2.writeU8(1);
        p2.writeSmartStream(world.assets.csysstrSsd.container);
      }
      session.sendPacket(p2);

      // S->C 1: multisvr.ssd (TW CNation=8 has ONLY 1 u8!)
      const p1 = new PacketWriter(1);
      if (hMultiSvr === world.assets.multisvrSsd.c2sHash && hMultiSvr !== 0) {
        p1.writeU8(0);
      } else {
        p1.writeU8(1);
        p1.writeSmartStream(world.assets.multisvrSsd.container);
      }
      session.sendPacket(p1);

      // S->C 53: filterstr.ssd
      const p53 = new PacketWriter(53);
      if (hFilter === world.assets.filterstrSsd.c2sHash) {
        p53.writeU8(0);
      } else {
        p53.writeU8(1);
        p53.writeSmartStream(world.assets.filterstrSsd.container);
      }
      session.sendPacket(p53);
      return true;
    }

    // C->S 282: Dynamic map info cache check -> S->C 205 [SmartStream] (NO leading u8!)
    case 282: {
      const p205 = new PacketWriter(205);
      p205.writeSmartStream(world.assets.fxdynmapinfoSsd.container);
      session.sendPacket(p205);
      return true;
    }

    // C->S 2: Classic 1P/2P Password Login (`0x005D8BD8`)
    case 2: {
      // Login-connection only. The client builds this packet exclusively from
      // login-stage code (`CLoginStageChina` region, `sub_5645E8` /
      // `sub_568075` login dialogs) through the shared facade send
      // (`sub_5D842A` on `dword_92E2E8`), and the builder itself requires
      // facade route state `+20 == -1` — the login route `sub_5D828F(1, -1,
      // ...)` resolves to structurally, while channel routes resolve to a
      // table index. Without this gate, any password holder on a channel or
      // shop socket could replace a live session's accounts, reset it to
      // SelectServer, and overwrite `sessionsByUid`.
      if (session.role !== "login") return true;
      const acctCnt = Math.max(1, Math.min(2, r.readU8()));
      const starterAvatars = [...world.assets.validAvatarAssets].slice(0, 3);
      const authed: AccountModel[] = [];

      for (let i = 0; i < acctCnt; i++) {
        const loginId = r.readKeyStr(KEY_STR_SEEDS.LOGIN_ID);
        const pw = r.readKeyStr(KEY_STR_SEEDS.LOGIN_PW);
        const auth = world.db.authenticateOrAutoCreate(
          loginId,
          pw,
          world.config.autoRegister,
          ["needle", "shield", starterAvatars[0] ?? "h0001"],
        );
        if (auth.status !== 0 || !auth.account) {
          const fail = new PacketWriter(4);
          fail.writeU8(auth.status || 1);
          session.sendPacket(fail);
          return true;
        }
        authed.push(auth.account);
      }
      // Consume trailing raw(16) HWID + u32 exeCrc if present
      if (r.remaining >= 16) r.readRaw(16);
      if (r.remaining >= 4) r.readU32();

      const previousAccounts = session.accounts;
      session.accounts = authed;
      rebindAccountSessions(world, session, previousAccounts, authed);
      sendLoginSuccessS2C4(session, world);
      return true;
    }

    // C->S 11: Taiwan Beanfun Web OTP Login (`GI=...`, `0x005D85A0`)
    case 11: {
      // Login-connection only: built by the Beanfun launch/login flow
      // (`sub_5AA522` callers) with the same `facade+20 == -1` login-route
      // guard as C->S 2; see the C->S 2 case for details.
      if (session.role !== "login") return true;
      const rawServiceId = r.readKeyStr(KEY_STR_SEEDS.LOGIN_ID);
      const otpToken = r.readKeyStr(KEY_STR_SEEDS.BEANFUN_EXT);
      if (r.remaining >= 16) r.readRaw(16);
      if (r.remaining >= 4) r.readU32();

      const loginId = rawServiceId.replace(/^GI=/i, "").trim() || "BeanfunPlayer";
      const starterAvatars = [...world.assets.validAvatarAssets].slice(0, 3);
      const auth = world.db.authenticateOrAutoCreate(
        loginId,
        otpToken || "beanfun_otp",
        world.config.autoRegister,
        ["needle", "shield", starterAvatars[0] ?? "h0001"],
      );
      if (auth.status !== 0 || !auth.account) {
        const fail = new PacketWriter(4);
        fail.writeU8(auth.status || 1);
        session.sendPacket(fail);
        return true;
      }
      const previousAccounts = session.accounts;
      session.accounts = [auth.account];
      rebindAccountSessions(world, session, previousAccounts, session.accounts);
      sendLoginSuccessS2C4(session, world);
      return true;
    }

    // C->S 31: Add 2P sub-account login (`0x005D8494`, "同機多帳號憑證提交")
    // NOTE: unlike C->S 2/11/33 this one has NO socket-role gate. The client
    // builder carries the same `facade+20 == -1` login-route guard, but no
    // call site for `sub_5D8494` exists in the reviewed decompile and our E2E
    // models a lobby (channel-socket) 2P add — the real send context is
    // unresolved, so gating could break an unknown-but-legit flow. It stays
    // password-gated (authenticateOrAutoCreate, incl. active-ban check) and
    // append-only (`accounts.length < 2`); see
    // `tests/cross-role-auth-observations.test.ts`.
    case 31: {
      const cnt = Math.max(1, Math.min(2, r.readU8()));
      for (let i = 0; i < cnt; i++) {
        const id = r.readKeyStr(KEY_STR_SEEDS.LOGIN_ID);
        const pw = r.readKeyStr(KEY_STR_SEEDS.LOGIN_PW);
        const auth = world.db.authenticateOrAutoCreate(id, pw, world.config.autoRegister);
        // Skip UIDs already attached (same credential twice in one packet, or
        // re-submitting the C->S 6 account): a duplicate would seat the same
        // uid into two room slots via joinRoomAndNotify's neededSlots loop.
        const alreadyAttached =
          auth.account !== undefined &&
          session.accounts.some((acct) => acct.uid === auth.account!.uid);
        if (
          auth.status === 0 &&
          auth.account &&
          session.accounts.length < 2 &&
          !alreadyAttached
        ) {
          const lp = session.accounts.length;
          session.accounts.push(auth.account);
          bindAccountSession(world, auth.account.uid, session);

          // Hydrate 2P local slot (`lp = 1`) via S->C 16 + S->C 232 + S->C 235
          const equipped = world.db.getEquippedItems(auth.account.uid);
          const p16 = new PacketWriter(16);
          p16.writeU8(lp);
          p16.writeU8(auth.account.level);
          p16.writeU32(auth.account.exp);
          p16.writeU32(auth.account.lucci);
          p16.writeU32(world.assets.fxstockIni.c2sHash);
          p16.writeU32(world.assets.stringtableIni.c2sHash);
          p16.writeU32(world.assets.packagemapIni.c2sHash);
          p16.writeStr(`2P 玩家 ${auth.account.nickname} 已加入同機雙人模式！`);
          p16.writeU32(equipped.length);
          for (const eq of equipped) {
            p16.writeU8(Math.max(0, Math.min(11, eq.equippedSlot - 1)));
            p16.writeU32(eq.itemUid);
            p16.writeStr(eq.itemCode);
          }
          session.sendPacket(p16);

          const p232 = new PacketWriter(232);
          p232.writeU32(lp);
          p232.writeU32(auth.account.cash);
          session.sendPacket(p232);

          const p235 = new PacketWriter(235);
          p235.writeU32(lp);
          p235.writeU32(auth.account.bonusPt);
          session.sendPacket(p235);
        }
      }
      return true;
    }

    // C->S 33: In-Client Secondary Login / Registration Dialog (`0x00495...`)
    // `[u8 cnt, u8 randByte, cnt × [keyStr(id, 0x11223344), keyStr(pw, 0x44332211), ...]]`
    case 33: {
      // Login-connection only: the packet is constructed inside
      // `CEKeyClientHandler` (`0x00561394`) while `CLoginStageChina`
      // dispatches an eKey challenge — channel-stage code never builds it;
      // see the C->S 2 case for the shared rationale.
      if (session.role !== "login") return true;
      const cnt = Math.max(1, Math.min(2, r.readU8()));
      /* randByte */ if (r.remaining >= 1) r.readU8();
      const authed: AccountModel[] = [];
      for (let i = 0; i < cnt && r.remaining >= 4; i++) {
        const id = r.readKeyStr(KEY_STR_SEEDS.LOGIN_ID);
        const pw = r.readKeyStr(KEY_STR_SEEDS.LOGIN_PW);
        const auth = world.db.authenticateOrAutoCreate(id, pw, world.config.autoRegister);
        if (auth.status === 0 && auth.account) {
          authed.push(auth.account);
        }
      }
      if (authed.length > 0) {
        const previousAccounts = session.accounts;
        session.accounts = authed;
        rebindAccountSessions(world, session, previousAccounts, authed);
        sendLoginSuccessS2C4(session, world);
      } else {
        const fail = new PacketWriter(4);
        fail.writeU8(1);
        session.sendPacket(fail);
      }
      return true;
    }

    // C->S 14: 5-Second PE `.text` Anti-Cheat Heartbeat (`0x005AA9C8`) -> Reply S->C 18 (`0x004BDBF5`)!
    // Client sends `[u32 clientTimeMs, u32 peTextCrc]` and expects `S->C 18 [u32 clientTimeMs, u32 serverTimeMs]`.
    case 14: {
      const clientTimeMs = r.remaining >= 4 ? r.readU32() : 0;
      const peTextCrc = r.remaining >= 4 ? r.readU32() : TW_CONSTANTS.PE_CRC_TEXT_DISK;
      if (
        world.config.strictPeCrc &&
        peTextCrc !== TW_CONSTANTS.PE_CRC_TEXT_DISK &&
        peTextCrc !== 0x1f00d138
      ) {
        session.disconnect();
        return true;
      }
      const p18 = new PacketWriter(18);
      p18.writeU32(clientTimeMs);
      p18.writeU32(Date.now() >>> 0);
      session.sendPacket(p18);
      return true;
    }

    // C->S 9: Request Channel2 List & User Counts (`0x004B94A6` optionally passes `[u32 sessionKey]` -> `S->C 76` `0x004B945F`)
    case 9: {
      const skey = r.remaining >= 4 ? r.readU32() : 0;
      sendChannelListAndCounts(session, world);
      if (skey !== 0) {
        // S->C 76 (`0x004B945F` -> `sub_5D42CF`): `[u32 sessionKey, u8 hasStream(1), SmartStream(channel2)]`
        const p76 = new PacketWriter(76);
        p76.writeU32(skey);
        p76.writeU8(1);
        p76.writeSmartStream(world.channel2Stream);
        session.sendPacket(p76);
      }
      return true;
    }

    // C->S 10 / 13 / 15:
    //  - `C->S 13 []` (`0x004C1944` `CLobbyStage` / `0x004BF661` `CLobbyStageGuild` with `0` bytes):
    //    Return from Lobby to `Stage 10: CSelectChannelStage` -> emits `S->C 75 [u32(0)]` (`0x004B94A6`)!
    //  - `C->S 10 / 13 / 15` (with channel index): Select Channel -> `S->C 7` Redirect to ChannelServer TCP
    case 10:
    case 13:
    case 15: {
      if (opcode === 13 && r.remaining === 0) {
        if (session.roomNo > 0) {
          world.removeSessionFromRoom(session, 0);
        }
        session.channelId = 0;
        session.stageId = StageId.SelectServer;
        // S->C 75 (`0x004B94A6` -> `sub_5D9F0B` / `sub_5C578E`): `[u32 expiredItemCnt(0)]`
        const p75 = new PacketWriter(75);
        p75.writeU32(0);
        session.sendPacket(p75);
        sendChannelListAndCounts(session, world);
        return true;
      }

      let targetChannelIdx = 0;
      if (r.remaining >= 4) {
        targetChannelIdx = r.readU32();
      } else if (r.remaining >= 2) {
        targetChannelIdx = r.readU16();
      } else if (r.remaining >= 1) {
        targetChannelIdx = r.readU8();
      }
      const chId = Math.max(1, Math.min(world.config.channels.length, targetChannelIdx + 1));

      // S2C 7 does not transmit a replacement key. Update the target only for
      // records actually issued to this session, and only if all local-player
      // records still match; an older session must not change a newer login's
      // record. Channel-session re-entry is not yet authenticated or resolved.
      const records = session.accounts.map((acct) => world.authTokensByLoginId.get(acct.loginId.toLowerCase()));
      if (records.length > 0 && records.every((rec, i) =>
        rec?.uid === session.accounts[i]!.uid && rec.issuingSessionId === session.sessionId,
      )) {
        for (const rec of records) rec!.targetChannelId = chId;
      }

      // S->C 7 (`0x0056C0C8` / `0x004C55BA`):
      // [u8 status(1=OK!), u8 worldId(0), u32 channelIdx, u32_BE ipv4HostLong, u16 targetPort]
      const p7 = new PacketWriter(7);
      p7.writeU8(1); // 1 = allow redirect (0 = ErrCannotConnect!)
      p7.writeU8(0); // worldId
      p7.writeU32(chId - 1);
      p7.writeU32(ipv4ToHostLongBE(world.config.publicIp));
      p7.writeU16(world.config.channelTcpPort);
      session.sendPacket(p7);
      return true;
    }

    // C->S 6: ChannelServer Entry Handshake + PE Section CRC Verification (`0x005D893D` / `0x005D8879`)
    case 6: {
      if (world.config.strictChannelHandoff) {
        // This experimental mode protects this packet only. Same-connection
        // re-entry is deliberately unsupported rather than replaying a key.
        if (session.accounts.length > 0) return true;
        if (session.role !== "channel" || session.stageId !== StageId.Login || session.roomNo !== 0 || r.remaining < 1) {
          session.disconnect();
          return true;
        }
        const count = r.readU8();
        const full = inspectFullChannelHandoff(r, count);
        if (!full || (world.config.strictPeCrc &&
          (full.crcCombined !== TW_CONSTANTS.PE_CRC_SECTIONS_DISK || full.crcText !== TW_CONSTANTS.PE_CRC_TEXT_DISK))) {
          session.disconnect();
          return true;
        }
        const accepted = consumeStrictChannelHandoff(world, full);
        if (!accepted) {
          session.disconnect();
          return true;
        }
        session.accounts = accepted.accounts;
        for (const account of accepted.accounts) bindAccountSession(world, account.uid, session);
        enterChannelLobby(session, world, accepted.channelId);
        return true;
      }

      const reentry = session.accounts.length > 0;
      // Re-entry on the same channel connection is only expected after
      // returning to server selection. Ignore it elsewhere, especially while
      // in a room, so it cannot overwrite accounts or bypass room cleanup.
      if (reentry && (session.role !== "channel" || session.stageId !== StageId.SelectServer || session.roomNo !== 0 ||
        session.accounts.some((account) => world.sessionsByUid.get(account.uid) !== session))) {
        return true;
      }
      // The initial handoff is only ever sent on a fresh channel connection.
      // Every client send point runs after the old socket is closed
      // (sub_5AA9A8/sub_5D8157), the route is re-resolved from the channel
      // table (sub_5D828F -> sub_5D409A on dword_92E6EC) and a fresh connect
      // to the channel address succeeds (sub_5AC031 -> sub_5D847C ->
      // sub_5D82E1) — the builders themselves only fire behind a non-null
      // socket check: inline build at 0x004C55BA, sub_5D893D via 0x0056C0C8,
      // sub_5D8A3F via 0x004B3BF9/0x004B7B3E; sub_5D8879 has no call sites.
      // A real client therefore never sends C->S 6 on the login or shop
      // connection, nor from a non-login channel stage (first entry is
      // immediate; re-entry carries accounts and is the branch above).
      if (!reentry && (session.role !== "channel" || session.stageId !== StageId.Login)) return true;
      const requestedCount = r.readU8();
      const cnt = Math.max(1, Math.min(2, requestedCount));
      const authedAccounts: AccountModel[] = [];
      let targetChId = 1;

      // Only a structurally exact 0x005D893D form is considered for this
      // routing hint. Match nickname, uid and key to the same account and
      // require all local players to agree on the target channel. This does
      // NOT authenticate the handoff: the legacy account fallback below
      // still admits invalid and short forms, so keep this server isolated.
      const full = inspectFullChannelHandoff(r, requestedCount);
      const is5D893DFormat = full !== null;
      if (full) {
        const records = full.accounts.map(({ nickname, uid, key }) => {
          const account = world.db.getAccountByNickname(nickname);
          if (!account || account.uid !== uid) return null;
          const rec = world.verifySessionToken(account.loginId, key);
          return rec?.uid === uid ? rec : null;
        });
        const first = records[0];
        if (first && records.every((rec) => rec && rec.targetChannelId === first.targetChannelId)
          && new Set(full.accounts.map((acct) => acct.uid)).size === full.accounts.length
          && world.config.channels.some((channel) => channel.id === first.targetChannelId)) {
          targetChId = first.targetChannelId;
        }
      } else {
        // The short forms are ambiguous and still accepted by the fallback.
        // Only exact observed shapes can suggest a route, and all local
        // accounts must match distinct records with a common valid target.
        const short = inspectShortChannelHandoff(r, requestedCount);
        if (short) {
          const matches = short.accounts.map(({ userId, value }) => {
            const acct = world.db.getAccountByNickname(userId) ?? world.db.getAccountByLoginId(userId);
            const rec = world.verifySessionToken(userId, value);
            return acct && rec?.uid === acct.uid ? rec : null;
          });
          const first = matches[0];
          if (first && matches.every((rec) => rec && rec.targetChannelId === first.targetChannelId)
            && new Set(matches.map((rec) => rec!.uid)).size === matches.length
            && world.config.channels.some((channel) => channel.id === first.targetChannelId)) {
            targetChId = first.targetChannelId;
          }
        }
      }

      // Read all input and check the optional PE fields before account lookup
      // can auto-create anything. PacketReader is intentionally permissive; this
      // does not by itself establish that an ambiguous legacy packet is valid.
      const userIds: string[] = [];
      for (let i = 0; i < cnt; i++) {
        // Unlike PacketReader's permissive defaults, do not turn a missing
        // entry or u32 into a partial login or an automatic account creation.
        if (r.remaining < 2) {
          if (!reentry) session.disconnect();
          return true;
        }
        const userId = r.readStr();
        if (!userId || r.remaining < 4) {
          if (!reentry) session.disconnect();
          return true;
        }
        userIds.push(userId);
        r.readU32();
        if (is5D893DFormat) r.readU32(); // full inspection guarantees this field
      }

      // Optional PE Anti-Cheat CRC check (`0x5D893D`)
      if (r.remaining >= 9) {
        r.readU8(); // subMode
        const crcCombined = r.readU32();
        const crcText = r.readU32();
        if (
          world.config.strictPeCrc &&
          (crcCombined !== TW_CONSTANTS.PE_CRC_SECTIONS_DISK || crcText !== TW_CONSTANTS.PE_CRC_TEXT_DISK)
        ) {
          session.disconnect();
          return true;
        }
      }

      if (reentry) {
        // Keep the exact ordered set of local accounts on this connection.
        // Do not create accounts or accept partial/mismatched sets here. This
        // is a state-consistency guard, not proof of handoff authentication.
        if (requestedCount !== session.accounts.length || userIds.length !== session.accounts.length) return true;
        for (let i = 0; i < userIds.length; i++) {
          const userId = userIds[i]!;
          const acct = world.db.getAccountByNickname(userId) ?? world.db.getAccountByLoginId(userId);
          if (!acct || acct.uid !== session.accounts[i]!.uid || acct.bannedUntil > Math.floor(Date.now() / 1000)) return true;
          authedAccounts.push(acct);
        }
      } else {
        // All account lookups and optional creations must succeed together.
        // The database transaction rolls back newly created accounts and
        // starter items on missing, banned or duplicate accounts. This is not auth.
        const resolved = world.db.resolveChannelHandoffAccounts(userIds, world.config.autoRegister);
        if (resolved) authedAccounts.push(...resolved);
      }

      if (authedAccounts.length === 0) {
        session.disconnect();
        return true;
      }

      session.accounts = authedAccounts;
      for (const acct of authedAccounts) bindAccountSession(world, acct.uid, session);

      enterChannelLobby(session, world, targetChId);
      return true;
    }

    // C->S 37: Request Standalone Shop Endpoint (`0x00529AFB -> S->C 36 @ 0x00529E8D`)
    case 37: {
      const p36 = new PacketWriter(36);
      p36.writeU8(1);
      p36.writeU8(0);
      p36.writeU32(0);
      p36.writeU32(ipv4ToHostLongBE(world.config.publicIp));
      p36.writeU16(world.config.guildTcpPort);
      session.sendPacket(p36);
      return true;
    }

    // C->S 261 (`0x004C99DC` / `0x0052A129`): Shop Server Availability Handshake (`LB_Bt_Shop`)
    // Verified in `CA.exe.c` (`sub_52A129` `0x0052A129`): `u8(0)` shows `"CannotConnectToShopServer"`,
    // whereas `u8(1)` unlocks `*(this + 12) == 2` and transitions `CA.exe` into `CShopStageNew`!
    case 261: {
      // Shop availability handshake also unlocks the Shop stage + tunnel
      // flag: same established-session requirement as C->S 269/316.
      if (!session.primaryAccount) return true;
      session.shopTunnelOpen = true;
      session.stageId = StageId.Shop;
      const p261 = new PacketWriter(261);
      p261.writeU8(1);
      session.sendPacket(p261);
      return true;
    }

    // C->S 332 (`0x004B8F3F` <- `S->C 281`): Client Nation Region Code Report (`sub_4B8B1B`: TW `CNation=8` -> `4`)
    case 332: {
      if (r.remaining >= 4) {
        session.clientRegionCode = r.readU32();
      }
      return true;
    }

    // C->S 333 (`0x004BAE58` <- `S->C 284`): Client Anti-Cheat Memory Checksum Report (`[u32 hash]`)
    case 333: {
      if (r.remaining >= 4) {
        session.lastSecurityHash = r.readU32();
      }
      return true;
    }

    // C->S 3 (`0x00496754` `CNewUserDlg`): Duplicate Login-ID Check `[str loginId]` -> `S->C 5` (`0x00566975`)
    case 3: {
      const candidateId = r.remaining >= 2 ? r.readStr().trim() : "";
      if (!candidateId) {
        session.sendPacket(buildCheckLoginIdResultPacketS2C5(2));
        return true;
      }
      const exists =
        !!world.db.getAccountByLoginId(candidateId) ||
        !!world.db.getAccountByNickname(candidateId);
      session.sendPacket(buildCheckLoginIdResultPacketS2C5(exists ? 1 : 0));
      return true;
    }

    // C->S 4 (`0x00496901` `CNewUserDlg`): Account Registration -> `S->C 6` (`0x005690F0`)
    case 4: {
      const loginId = r.remaining >= 2 ? r.readStr().trim() : "";
      const password = r.remaining >= 2 ? r.readStr() : "bnb1234";
      const nickname = r.remaining >= 2 ? r.readStr().trim() : loginId;
      /* realName */ if (r.remaining >= 2) r.readStr();
      const sex = r.remaining >= 1 ? r.readU8() : 0;
      const reg = world.db.registerNewAccount(
        loginId,
        password || "bnb1234",
        nickname || loginId,
        sex,
      );
      session.sendPacket(buildRegisterAccountResultPacketS2C6(reg.status));
      return true;
    }

    // C->S 5: Login Server Notice & Extended Version Info -> `S->C 11` (`0x00567B0F`, TW `perm(17) == 1`)
    case 5: {
      const serverName = r.remaining >= 2 ? r.readStr().trim() || "爆爆王台灣版 v22" : "爆爆王台灣版 v22";
      session.sendPacket(
        buildLoginServerInfoPacketS2C11(serverName, [
          { colA: 0, noticeType: 1, text: "歡迎來到爆爆王台灣版 v22 權威伺服器！" },
          { colA: 1, noticeType: 1, text: "全商店道具、任務、情侶與轉蛋機已完整開放！" },
        ]),
      );
      return true;
    }

    // C->S 27 (`0x0059CE8B` `CFxImageLib` / `0x00565BB5`): Dual-meaning opcode.
    //  - `6B [u32 guildId, u16 markVer]` => Guild Emblem `CDataI16Dyn` request -> `S->C 33` (`0x004B8D5F`)
    //  - `1B [u8 regionCode]` => Client Locale / Region Code Report (legacy, preserved)
    case 27: {
      if (r.remaining >= 6) {
        const guildId = r.readU32();
        const markVer = r.readU16();
        session.sendPacket(buildGuildEmblemDynI16PacketS2C33(guildId, markVer));
        return true;
      }
      if (r.remaining >= 1) {
        session.clientRegionCode = r.readU8();
      }
      return true;
    }

    // C->S 29 (`0x0046C7E1`) & C->S 46 (`0x0046BC6F` `CFindPasswdDlg`): Credential Recovery -> `S->C 61` (`0x00567CCD`)
    case 29:
    case 46: {
      const loginId = r.remaining >= 2 ? r.readStr().trim() : "";
      /* realNameOrSsn */ if (r.remaining >= 2) r.readStr();
      /* emailOrAnswer */ if (r.remaining >= 2) r.readStr();
      const acct = loginId
        ? (world.db.getAccountByLoginId(loginId) ?? world.db.getAccountByNickname(loginId))
        : null;
      if (!acct) {
        session.sendPacket(buildLoginFindPasswordResultPacketS2C61(1));
      } else {
        session.sendPacket(
          buildLoginFindPasswordResultPacketS2C61(0, acct.loginId, "請使用密碼重設功能或原登入密碼"),
        );
      }
      return true;
    }

    // C->S 32 (`0x004967CC` `CNewUserDlg`): Registration SSN / Pre-Check -> `S->C 62` (`0x00494079`)
    case 32: {
      /* realName */ if (r.remaining >= 2) r.readStr();
      const ssn = r.remaining >= 2 ? r.readStr().trim() : "";
      const invalid = ssn.toLowerCase() === "invalid";
      session.sendPacket(buildCheckSsnResultPacketS2C62(invalid ? 1 : 0));
      return true;
    }

    // C->S 47 (`0x00493A3F` `CCheckSSNDlg`): Real-Name / Serial Verification -> `S->C 62` (`0x00494079`)
    case 47: {
      const realName = r.remaining >= 2 ? r.readStr().trim() : "";
      const serialNo = r.remaining >= 2 ? r.readStr().trim() : "";
      // `0` = verified OK, `1` = mismatched/invalid. Only a literal "invalid" serial fails.
      const invalid = serialNo.toLowerCase() === "invalid" || realName.toLowerCase() === "invalid";
      session.sendPacket(buildCheckSsnResultPacketS2C62(invalid ? 1 : 0));
      return true;
    }

    // C->S 36 client fields/meaning are not established. The previous server
    // implementation changed arbitrary passwords without authentication. Fail
    // closed until an authenticated, verified password-change flow exists.
    case 36: {
      session.sendPacket(buildLoginAccountDialogNoticePacketS2C59(1, "密碼變更功能尚未開放"));
      return true;
    }

    // C->S 34 / 35: legacy server interpretation; client layouts differ.
    case 34:
    case 35: {
      const targetId = r.remaining >= 2 ? r.readStr().trim() : "";
      if (r.remaining >= 2) r.readStr();
      if (r.remaining >= 2) r.readStr();
      const exists = targetId
        ? !!(world.db.getAccountByLoginId(targetId) ?? world.db.getAccountByNickname(targetId))
        : true;
      session.sendPacket(
        buildLoginAccountDialogNoticePacketS2C59(
          exists ? 0 : 1,
          exists ? "帳號狀態驗證完成！" : "查無此帳號！",
        ),
      );
      return true;
    }

    // C->S 40 (`0x00422405` `CAccountMan` Init): `[u8(0)]` -> `S->C 50` (`0x004A27CB` `CPermissionMan` Sync)
    case 40: {
      if (r.remaining >= 1) r.readU8();
      session.sendPacket(
        buildPermissionManSyncPacketS2C50([
          { permGroupId: 1, flags: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1] },
        ]),
      );
      return true;
    }

    // C->S 44 (`0x0055297E` `CQuestDlg` Claim / Select Quest): `[u8 lpIdx, u32 questId, u32 slot]` -> `claimQuestReward` + `S->C 248`!
    case 44: {
      const lpIdx = r.remaining >= 1 ? r.readU8() : 0;
      const questId = r.remaining >= 4 ? r.readU32() : 101;
      /* rewardSlot */ if (r.remaining >= 4) r.readU32();
      const acct = session.accounts[lpIdx] ?? session.primaryAccount;
      if (acct) {
        const claim = world.db.claimQuestReward(acct.uid, questId);
        if (claim.ok && claim.account) {
          const idx = session.accounts.findIndex((a) => a.uid === acct.uid);
          if (idx >= 0) session.accounts[idx] = claim.account;
          session.sendPacket(
            buildLocalPlayerPointSyncPacketS2C186(lpIdx, claim.account.lucci),
          );
        }
      }
      sendQuestLogPacketS2C248(session, lpIdx, world);
      return true;
    }

    // Heartbeat / Keepalive / Logout / System Collector
    case 1:
    case 7:
    case 8:
    case 12:
    case 18:
    case 255: {
      if (opcode === 8) {
        const pong = new PacketWriter(9);
        pong.writeU32(Math.floor(Date.now() / 1000));
        session.sendPacket(pong);
      } else if (opcode === 12 && r.remaining >= 1) {
        // `0x004C667A` (`CUserSystemInfoCollector`): `[u8 hasInfo, (if 1: 5 × str, u32 hash, u32 elapsedMs)]`
        const hasInfo = r.readU8();
        if (hasInfo !== 0) {
          for (let i = 0; i < 5 && r.remaining >= 2; i++) r.readStr();
          if (r.remaining >= 4) r.readU32();
          if (r.remaining >= 4) r.readU32();
        }
      }
      return true;
    }

    default:
      return false;
  }
}
