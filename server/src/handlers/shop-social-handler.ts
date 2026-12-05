import { PacketReader, PacketWriter } from "../crypto/packet-io.ts";
import { buildSingleShopItemSmartStream, type FxStockShopItem } from "../crypto/smart-stream.ts";
import {
  type AccountModel,
  type MarketListing,
  StageId,
  buildChatBonusGaugeNoticePacketS2C264,
  buildClubChangedPacketS2C213,
  buildCouplePartnerCardPacketS2C256,
  buildEquippedSlotsPacketS2C78or262,
  buildExchangeAccessoriesPacketS2C129,
  buildFindUserPacketS2C71,
  buildGachaponJackpotBroadcastPacketS2C58,
  buildGradeNoticePacketS2C241,
  buildLobbyBusyUnlockPacketS2C67,
  buildLocalPlayerPointSyncPacketS2C186,
  buildLocalPlayerProfileSyncPacketS2C19,
  buildPetDeleteSyncPacketS2C215,
  buildPetInventorySyncPacketS2C268,
  buildRoomUiUnlockPacketS2C48,
  buildStageLocalRefreshPacketS2C260,
  buildUserInfoResultPacketS2C70,
  buildUserPagePaperdollPacketS2C220,
  writeLobbyUserEntry,
  writeUserItem,
} from "../models/types.ts";
import type { PlayerSession, WorldState } from "../models/world-state.ts";
import { enterChannelLobby } from "./auth-handler.ts";
import { sendFullRoomStateToJoiner } from "./lobby-handler.ts";

function sendToSessionAndMainChannel(
  session: PlayerSession,
  world: WorldState,
  pkt: PacketWriter,
): void {
  session.sendPacket(pkt);
  if (session.role === "shop" && session.primaryAccount) {
    const mainSess = world.sessionsByUid.get(session.primaryAccount.uid);
    if (mainSess && mainSess !== session) {
      mainSess.sendPacket(pkt);
    }
  }
}

function sendFriendRosterS2C66(session: PlayerSession, world: WorldState, pageIdx = 0): void {
  if (!session.primaryAccount) return;
  const friends = world.db.getFriends(session.primaryAccount.uid, (uid) => {
    const s = world.sessionsByUid.get(uid);
    return { online: !!s, channelId: s?.channelId ?? 0 };
  });
  const friendAccounts = friends
    .map((f) => world.db.getAccountByUid(f.friendUid))
    .filter((a): a is AccountModel => a !== null)
    .slice(pageIdx * 11, (pageIdx + 1) * 11);

  // Verified in CA.exe.c (`0x004A51B5`): `[u16 pageIdx, u8 count(<=11), count × sub_4A4FBD]`
  const p66 = new PacketWriter(66);
  p66.writeU16(pageIdx);
  p66.writeU8(friendAccounts.length);
  for (const acc of friendAccounts) {
    writeLobbyUserEntry(p66, acc);
  }
  session.sendPacket(p66);
}

function sendCouplePartnerCardSyncS2C256(session: PlayerSession, world: WorldState): void {
  if (session.accounts.length === 0) return;
  session.sendPacket(
    buildCouplePartnerCardPacketS2C256(
      session.accounts.map((a) => {
        const partner = a.couplePartnerUid > 0 ? world.db.getAccountByUid(a.couplePartnerUid) : null;
        return {
          partner,
          ringType: a.coupleRingType || 1,
          online: partner ? world.sessionsByUid.has(partner.uid) : false,
        };
      }),
    ),
  );
}

export function sendQuestLogPacketS2C248(
  session: PlayerSession,
  localPlayerIdx: number,
  world: WorldState,
): void {
  const targetAcct = session.accounts[localPlayerIdx] ?? session.primaryAccount;
  if (!targetAcct) return;

  const quests = [...world.db.ensureUserQuests(targetAcct.uid)].sort(
    (a, b) => b.questId - a.questId,
  );
  const activeQuest = quests.find((q) => !q.claimed) ?? quests[0];

  const p248 = new PacketWriter(248);
  p248.writeU8(localPlayerIdx & 0xff);
  p248.writeU32(activeQuest?.questId ?? 101);
  p248.writeU32(quests.length);
  for (let i = 0; i < quests.length; i++) {
    const q = quests[i]!;
    const rec = new Uint8Array(28);
    const dv = new DataView(rec.buffer);
    dv.setUint32(0, q.questId, true); // +0: questId (sorted desc by sub_5C58AA!)
    dv.setUint32(4, q.claimed ? q.target : q.progress, true); // +4: Log1 (progress)
    dv.setUint32(8, q.target, true); // +8: Log2 (target)
    dv.setUint32(12, q.rewardLucci, true); // +12: Log3 (rewardLucci)
    dv.setUint32(16, q.rewardExp, true); // +16: Log4 (rewardExp)
    dv.setUint32(20, q.claimed ? 1 : 0, true); // +20: Log5 (claimed flag)
    dv.setUint32(24, i + 1, true); // +24: GlobalSerialNo
    p248.writeRaw(rec);
  }
  session.sendPacket(p248);
}

/**
 * Exact `S->C 272` (`0x00570D2A`) & `S->C 275` (`0x00570E5B`) listing array writer:
 * `[u16 count, count × [u32 listingUid, u32 shopItemId, str sellerName, u32 priceLucci, u16 remainHours]]`
 */
function writeMarketEntries(w: PacketWriter, listings: MarketListing[], world: WorldState): void {
  const nowSec = Math.floor(Date.now() / 1000);
  w.writeU16(listings.length);
  for (const ls of listings) {
    const elapsedHours = Math.max(0, Math.floor((nowSec - ls.createdAt) / 3600));
    const remainHours = Math.max(1, 72 - elapsedHours);
    w.writeU32(ls.listingUid);
    w.writeU32(world.assets.resolveShopItemId(ls.itemCode));
    w.writeStr(ls.sellerName || ls.itemCode);
    w.writeU32(ls.priceLucci);
    w.writeU16(remainHours);
  }
}

/**
 * `S->C 224` (`0x005493B7 -> sub_546C6B`): Shop Login Result + 3 Shop `.ini` Cache Hashes + Notice + Equipped
 */
function sendShopLoginResultS2C224(session: PlayerSession, world: WorldState): void {
  const acct = session.primaryAccount;
  const equipped = acct ? world.db.getEquippedItems(acct.uid) : [];
  const p224 = new PacketWriter(224);
  p224.writeU8(1); // 1 = Shop Auth OK (`sub_546C6B` runs when flag != 0)
  p224.writeU32(world.assets.fxstockIni.c2sHash);
  p224.writeU32(world.assets.stringtableIni.c2sHash);
  p224.writeU32(world.assets.packagemapIni.c2sHash);
  p224.writeStr(world.serverNotice || "歡迎光臨台灣爆爆王商城！");
  // TW `sub_5CDCD3() == 0` -> directly into `sub_5935DC`:
  p224.writeU32(equipped.length);
  for (const eq of equipped) {
    p224.writeU8(Math.max(0, Math.min(11, eq.equippedSlot - 1)));
    p224.writeU32(eq.itemUid);
    p224.writeStr(eq.itemCode);
  }
  session.sendShopPacket(p224);
}

/**
 * Full `CA.exe`-verified Shop Inventory (`S->C 194`), Equipped 8-Slots (`S->C 196`),
 * Gift Box (`S->C 203`), Main Inventory (`S->C 197`), and Balances (`S->C 232`, `S->C 235`, `S->C 16`).
 */
function sendBalanceAndInventorySync(session: PlayerSession, world: WorldState): void {
  if (!session.primaryAccount) return;
  for (let lp = 0; lp < session.accounts.length; lp++) {
    const fresh = world.db.getAccountByUid(session.accounts[lp]!.uid);
    if (fresh) session.accounts[lp] = fresh;
  }

  const catalog = world.db.getShopCatalog();
  const shopIdByCode = new Map<string, number>();
  for (const c of catalog) {
    shopIdByCode.set(c.itemCode, c.shopItemId);
  }

  const pCnt = Math.max(1, Math.min(2, session.accounts.length));

  // 1. S->C 194 (`0x004B963E -> sub_595272 -> sub_594ECF`): Shop Inventory List (with 8B VariantTime!)
  const p194 = new PacketWriter(194);
  p194.writeU8(pCnt);
  for (let lp = 0; lp < pCnt; lp++) {
    const acct = session.accounts[lp]!;
    const items = world.db.getUserItems(acct.uid);
    p194.writeU32(items.length);
    for (const it of items) {
      p194.writeU32(it.itemUid);
      p194.writeU8(it.category);
      p194.writeU32(shopIdByCode.get(it.itemCode) ?? 1001);
      p194.writeStr(it.itemCode);
      p194.writeVariantTime(it.expireUnix);
      p194.writeU32(it.count);
      p194.writeU8(it.attrFlag);
    }
  }
  session.sendShopPacket(p194);

  // 2. S->C 196 (`0x004B9649 -> sub_597040`): Fixed 8 Equipped Avatar Slots per Local Player
  const p196 = new PacketWriter(196);
  p196.writeU8(pCnt);
  for (let lp = 0; lp < pCnt; lp++) {
    const acct = session.accounts[lp]!;
    const equipped = world.db.getEquippedItems(acct.uid);
    const bySlot = new Map<number, { itemUid: number; itemCode: string }>();
    for (const eq of equipped) {
      const zeroSlot = eq.equippedSlot - 1;
      if (zeroSlot >= 0 && zeroSlot < 8) {
        bySlot.set(zeroSlot, { itemUid: eq.itemUid, itemCode: eq.itemCode });
      }
    }
    for (let s = 0; s < 8; s++) {
      const slotItem = bySlot.get(s);
      p196.writeU32(slotItem?.itemUid ?? 0);
      p196.writeStr(slotItem?.itemCode ?? "");
    }
  }
  session.sendShopPacket(p196);

  // 3. S->C 203 (`0x004B965F -> sub_5954D2`): Pending Shop Gift Box
  const p203 = new PacketWriter(203);
  p203.writeU8(pCnt);
  for (let lp = 0; lp < pCnt; lp++) {
    p203.writeU8(0); // 0 pending unclaimed gifts (gifts are delivered directly to inventory)
  }
  session.sendShopPacket(p203);

  // 4. S->C 232 (`Cash`), S->C 235 (`Bonus/Mileage`), and S->C 16 (`Lucci` + Equipped)
  for (let lp = 0; lp < pCnt; lp++) {
    const acct = session.accounts[lp]!;
    const p232 = new PacketWriter(232);
    p232.writeU32(lp);
    p232.writeU32(acct.cash);
    session.sendShopPacket(p232);

    const p235 = new PacketWriter(235);
    p235.writeU32(lp);
    p235.writeU32(acct.bonusPt);
    session.sendShopPacket(p235);

    const equipped = world.db.getEquippedItems(acct.uid);
    const p16 = new PacketWriter(16);
    p16.writeU8(lp);
    p16.writeU8(acct.level);
    p16.writeU32(acct.exp);
    p16.writeU32(acct.lucci);
    p16.writeU32(world.assets.fxstockIni.c2sHash);
    p16.writeU32(world.assets.stringtableIni.c2sHash);
    p16.writeU32(world.assets.packagemapIni.c2sHash);
    p16.writeStr(world.serverNotice || "");
    p16.writeU32(equipped.length);
    for (const eq of equipped) {
      p16.writeU8(Math.max(0, Math.min(11, eq.equippedSlot - 1)));
      p16.writeU32(eq.itemUid);
      p16.writeStr(eq.itemCode);
    }
    sendToSessionAndMainChannel(session, world, p16);
  }

  // 5. S->C 197 (`0x00598BEC`): Full UserItem[] inventory update
  const primaryItems = world.db.getUserItems(session.primaryAccount.uid);
  const p197 = new PacketWriter(197);
  p197.writeU16(primaryItems.length);
  for (const it of primaryItems) {
    writeUserItem(p197, it);
  }
  sendToSessionAndMainChannel(session, world, p197);

  // 6. Wave 13 Verified Profile (`S->C 19`), Point (`S->C 186`), & `CPet` (`S->C 268`) Sync
  sendToSessionAndMainChannel(session, world, buildLocalPlayerProfileSyncPacketS2C19(session.accounts));
  for (let lp = 0; lp < pCnt; lp++) {
    const acct = session.accounts[lp]!;
    sendToSessionAndMainChannel(session, world, buildLocalPlayerPointSyncPacketS2C186(lp, acct.lucci));
  }
  const perLpPets = session.accounts.map((acct) =>
    world.db
      .getUserItems(acct.uid)
      .filter((it) => it.category === 11 || it.itemCode.toLowerCase().includes("pet"))
      .map((it) => ({
        petItemUid: it.itemUid,
        petShopId: world.assets.resolveShopItemId(it.itemCode),
        petExpOrLevel: Math.max(1, acct.level),
      })),
  );
  sendToSessionAndMainChannel(session, world, buildPetInventorySyncPacketS2C268(perLpPets));
}

export function handleInnerShopPacket(
  session: PlayerSession,
  opcode: number,
  r: PacketReader,
  world: WorldState,
): boolean {
  switch (opcode) {
    // C->S 38 (`0x00529D8E`): Shop Session Auth Handshake
    case 38: {
      /* mode */ if (r.remaining >= 1) r.readU8();
      const cnt = r.remaining >= 1 ? r.readU8() : 0;
      for (let i = 0; i < cnt && r.remaining >= 2; i++) {
        r.readStr();
        // The trailing u32 is a client-supplied hint: the only reviewed
        // builder (`sub_529D8E`) writes the public per-account UID (player
        // table offset 95, the slot S->C 4 fills) — never a secret, never
        // server-verified evidence.
        if (r.remaining >= 4) r.readU32();
      }

      // Fail closed: C->S 38 must never BIND an account by a client-supplied
      // nickname/loginId. Before this guard, any TCP role (login gateway,
      // channel, standalone shop) could attach an arbitrary existing account
      // just by naming it — bypassing C->S 6 / BNB_STRICT_CHANNEL_HANDOFF and
      // operating on that account's assets from an unauthenticated socket.
      // Shop entry now requires accounts already attached by an established
      // channel handoff (C->S 6) on this same session. The standalone `:3850`
      // port has no verified handoff path, so it stays unusable until a real
      // token-echo flow is proven from the client; in-band C->S 316/318
      // (direct shop mode, S->C 263 flag 1) is the supported shop path.
      if (!session.primaryAccount) return true;

      session.stageId = StageId.Shop;
      world.refreshShopCachesFromDb();

      // 1. S->C 17 (`0x004B96E5`): Transition client into Stage 16: CShopStageNew
      const p17 = new PacketWriter(17);
      sendToSessionAndMainChannel(session, world, p17);

      // 2. S->C 224 (`0x005493B7`): Shop Login Result + 3 `.ini` Cache Hashes (`fxstock`, `stringtable`, `packagemap`)
      sendShopLoginResultS2C224(session, world);

      // 3. Push full Shop Inventory (`194`), Equipped (`196`), GiftBox (`203`), Balances (`232/235`), and `197`
      sendBalanceAndInventorySync(session, world);
      return true;
    }

    // C->S 276 (`0x00594378`): Request `fxstock.ini` Shop Catalog -> Reply `S->C 193 [SmartStream]` (`0x004B95B0`)
    case 276: {
      world.refreshShopCachesFromDb();
      const p193 = new PacketWriter(193);
      p193.writeSmartStream(world.assets.fxstockIni.container);
      session.sendShopPacket(p193);
      return true;
    }

    // C->S 278 (`0x005943B2`): Request `stringtable.ini` -> Reply `S->C 200 [SmartStream]` (`0x004B95F7`)
    case 278: {
      const p200 = new PacketWriter(200);
      p200.writeSmartStream(world.assets.stringtableIni.container);
      session.sendShopPacket(p200);
      return true;
    }

    // C->S 281 (`0x005943EC`): Request `packagemap.ini` -> Reply `S->C 210 [SmartStream]` (`0x004B966A`)
    case 281: {
      const p210 = new PacketWriter(210);
      p210.writeSmartStream(world.assets.packagemapIni.container);
      session.sendShopPacket(p210);
      return true;
    }

    // C->S 269 (`0x00589DB9`): Re-enter / Refresh Shop Stage
    case 269: {
      if (!session.primaryAccount) return true; // stage lifecycle, see C->S 316
      session.stageId = StageId.Shop;
      sendToSessionAndMainChannel(session, world, new PacketWriter(17));
      sendShopLoginResultS2C224(session, world);
      sendBalanceAndInventorySync(session, world);
      return true;
    }

    // C->S 277 / 295: Refresh Shop Inventory & Balances
    case 277:
    case 295: {
      sendBalanceAndInventorySync(session, world);
      return true;
    }

    // C->S 285 (`0x005B76C2` `CExchangeCouponDlg` `"Shop/S_BtStart"` & `0x00536DF0` `CShopStageNew`):
    // Question-Mark Coupon Roulette Spin -> Awards Lucci Coin Pocket (`100 | 200 | 500`) & emits `S->C 214` (`0x005396F0` / `0x005B7A7B`)!
    case 285: {
      if (session.primaryAccount) {
        const coinTiers = [100, 200, 500] as const;
        const coinAmount = coinTiers[(session.primaryAccount.lucci + session.packetsIn) % coinTiers.length]!;
        const updated = world.db.addCurrency(session.primaryAccount.uid, coinAmount, 0, 10);
        if (updated) {
          session.accounts[0] = updated;
        }
        const newLucci = (updated ?? session.primaryAccount).lucci;
        const p214 = new PacketWriter(214);
        p214.writeU32(2); // 2 = Lucci Coin Pocket (`100` Bronze, `200` Silver, `500` Gold)
        p214.writeU32(coinAmount);
        p214.writeU32(newLucci);
        session.sendShopPacket(p214);

        const mainSess =
          session.role === "shop"
            ? (world.sessionsByUid.get(session.primaryAccount.uid) ?? session)
            : session;
        if (mainSess.stageId === StageId.Lobby || mainSess.stageId === StageId.Prepare) {
          const gaugePct = Math.min(100, (updated ?? session.primaryAccount).bonusPt % 101);
          mainSess.sendPacket(
            buildChatBonusGaugeNoticePacketS2C264(0, gaugePct, `恭喜獲得問號禮券金幣袋 +${coinAmount} Lucci！`, 0),
          );
        }
      }
      sendBalanceAndInventorySync(session, world);
      return true;
    }

    // C->S 274 (`0x00594F84`): Equip / Unequip Shop Avatar Slot `[u8 lp, u8 slotIdx(0..7), u32 itemUid, str code]`
    case 274: {
      const lp = r.remaining >= 1 ? r.readU8() : 0;
      const slotIdx = r.remaining >= 1 ? r.readU8() : 0;
      const itemUid = r.remaining >= 4 ? r.readU32() : 0;
      /* itemCode */ if (r.remaining >= 2) r.readStr();

      const acct = session.accounts[lp] ?? session.primaryAccount;
      if (acct) {
        const equipped = world.db.setSingleEquipSlot(acct.uid, slotIdx, itemUid);
        // Push S->C 78 (`0x004B990D`) + S->C 262 (`CMyRoom::sub_54466F` `0x0054466F`) + S->C 196 (`0x00597040`)
        sendToSessionAndMainChannel(session, world, buildEquippedSlotsPacketS2C78or262(78, equipped));
        sendToSessionAndMainChannel(session, world, buildEquippedSlotsPacketS2C78or262(262, equipped));
        sendBalanceAndInventorySync(session, world);
      }
      return true;
    }

    // C->S 273 (`sub_5816F4` `0x005816F4`):
    // `[u8 subOp(0=Basket/Gacha, 1=LeaveShop, 2=ApplyEquip, 4=CloseMyRoom), u8 lp, u16 dirtyCnt, dirtyCnt × [u8 equipSlot1Based(0=unequip, 1..12=slot), u32 itemUid], (if subOp==1||4: u8 localCnt, u8 flag)]`
    case 273: {
      // Equip sync + close-tunnel stage transitions (subOp 1/4 sets
      // Lobby/Prepare): established sessions only; an unbound socket must
      // not spoof stage (empty payloads default to subOp 1).
      if (!session.primaryAccount) return true;
      const subOp = r.remaining >= 1 ? r.readU8() : 1;
      const lp = r.remaining >= 1 ? r.readU8() : 0;
      const dirtyCnt = r.remaining >= 2 ? r.readU16() : 0;
      const dirtyChanges: Array<{ itemUid: number; equippedSlot: number }> = [];
      for (let i = 0; i < dirtyCnt && r.remaining >= 5; i++) {
        const equippedSlot = r.readU8();
        const itemUid = r.readU32();
        dirtyChanges.push({ itemUid, equippedSlot });
      }
      if (r.remaining >= 1) r.readU8(); // optional localCnt (`subOp == 1 || 4`)
      if (r.remaining >= 1) r.readU8(); // optional flag

      const acct = session.accounts[lp] ?? session.primaryAccount;
      const mainSess =
        session.role === "shop" && session.primaryAccount
          ? (world.sessionsByUid.get(session.primaryAccount.uid) ?? session)
          : session;

      if (acct && dirtyChanges.length > 0) {
        const equipped = world.db.applyDirtyEquipBatch(acct.uid, dirtyChanges);
        sendToSessionAndMainChannel(session, world, buildEquippedSlotsPacketS2C78or262(78, equipped));
        sendToSessionAndMainChannel(session, world, buildEquippedSlotsPacketS2C78or262(262, equipped));
        sendBalanceAndInventorySync(session, world);

        // If player (or main channel session) is currently seated in a Room, sync `S->C 121` (`0x004B4780`) + `S->C 129` (`CExchangeStage`)!
        if (mainSess.channelId > 0 && mainSess.roomNo > 0) {
          const room = world.roomsByChannel.get(mainSess.channelId)?.get(mainSess.roomNo);
          const sl = room?.slots.find((s) => s.user?.uid === acct.uid);
          if (room && sl) {
            sl.equippedItems = equipped;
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
            if (room.isExchange) {
              world.broadcastRoom(room, buildExchangeAccessoriesPacketS2C129(room));
            }
          }
        }
      }

      if (subOp === 1 || subOp === 4) {
        if (subOp === 1) {
          session.shopTunnelOpen = false;
          mainSess.shopTunnelOpen = false;
        }
        if (mainSess.roomNo > 0) {
          // Verified in `CA.exe.c` (`0x004D1878` & `0x004D2D9E`):
          // Opening Shop (`C->S 316`) or MyRoom inside `CPrepareStage` sets `*(this + 1988) = 9` (disabling Room UI).
          // Emitting `S->C 48 []` clears `*(this + 1988) = 0`, and `S->C 260 [u8 lp]` refreshes bomber & triggers `C->S 150`!
          mainSess.stageId = StageId.Prepare;
          mainSess.sendPacket(buildRoomUiUnlockPacketS2C48());
          mainSess.sendPacket(buildStageLocalRefreshPacketS2C260(lp));
          if (session !== mainSess) {
            session.sendPacket(buildRoomUiUnlockPacketS2C48());
          }
        } else if (subOp === 1) {
          session.stageId = StageId.Lobby;
          mainSess.stageId = StageId.Lobby;
          const p13 = new PacketWriter(13);
          p13.writeU8(0);
          session.sendPacket(p13);
          mainSess.sendPacket(buildLobbyBusyUnlockPacketS2C67());
        }
      }
      return true;
    }

    // C->S 280 (`0x00492CD9` -> `0x0053A6F1` `"UseItemCoupon"`):
    // Redeem Shop Coupon Code `[str code, str extra]` -> `S->C 204` (`[u8 status(1=ok,0=err), u32 cnt, VariantTime(now), cnt × [u32 shopItemId, u32 qty, u32 validDays, u32 extra]]`)
    // NOTE: `S->C 201` (`0x0058C8EA`) is Web Top-Up `ShellExecuteA` — NEVER emit `201` on coupon redeem!
    case 280: {
      if (!session.primaryAccount) return true;
      const couponCode = r.remaining >= 2 ? r.readStr().trim() : "";
      if (r.remaining >= 2) {
        /* extraMemo */ r.readStr();
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const res = world.db.redeemCoupon(session.primaryAccount.uid, couponCode);
      const p204 = new PacketWriter(204);
      if (res.ok && res.coupon) {
        p204.writeU8(1); // 1 = "UseItemCoupon" success!
        p204.writeU32(1); // 1 reward entry
        p204.writeVariantTime(nowSec);
        p204.writeU32(res.coupon.rewardShopItemId);
        p204.writeU32(res.coupon.rewardQty);
        p204.writeU32(res.coupon.validDays);
        p204.writeU32(0);
        session.sendShopPacket(p204);
        sendBalanceAndInventorySync(session, world);
      } else {
        p204.writeU8(0); // 0 = invalid / already redeemed / exhausted
        p204.writeU32(0);
        p204.writeVariantTime(nowSec);
        session.sendShopPacket(p204);
      }
      return true;
    }

    // C->S 270 (`0x0058EAEF` Single Shop Buy `[u32 shopItemId, u32 tierIdx]`) &
    // C->S 309 (`0x0058B871` Package / Duration Renew `[str nexonPass, u32 shopItemId, u32 tierIdx]`):
    // -> `S->C 199` (`0x0058EBFE`: `[u8(0), raw(8) VariantTime]` ok | `[u8(1)]` fail)
    case 270:
    case 309: {
      if (!session.primaryAccount) return true;
      if (opcode === 309 && r.remaining >= 10) {
        /* nexonPass */ r.readStr();
      }
      if (r.remaining < 4) return true;
      const shopItemId = r.readU32();
      let payType = 0;
      if (r.remaining >= 4) {
        payType = r.readU32();
      } else if (r.remaining >= 1) {
        payType = r.readU8();
      }
      const useCash = payType === 1 || payType === 2;
      const res = world.db.purchaseShopItems(
        session.primaryAccount.uid,
        useCash,
        [{ shopItemId, quantity: 1 }],
      );

      const p199 = new PacketWriter(199);
      if (res.ok && res.granted.length > 0) {
        p199.writeU8(0);
        p199.writeVariantTime(res.granted[0]!.expireUnix);
      } else {
        p199.writeU8(1);
      }
      session.sendShopPacket(p199);
      sendBalanceAndInventorySync(session, world);
      return true;
    }

    // C->S 271 (`0x0058013E` `"SureToDelete"` Inventory Item Deletion `[u32 itemUid, u32 slotIdx]` -> `S->C 202` `0x00547038`)
    // Also preserves backward compatibility if `firstU32` is a `shop_catalog` ID not owned as `item_uid`.
    case 271: {
      if (!session.primaryAccount || r.remaining < 4) return true;
      const firstU32 = r.readU32();
      const ownedItem = world.db.getUserItemByUid(firstU32);
      const isCatalogId = world.db.getShopCatalog().some((c) => c.shopItemId === firstU32);

      if ((ownedItem && ownedItem.ownerUid === session.primaryAccount.uid) || !isCatalogId) {
        // Real `CA.exe` `0x0058013E` `"SureToDelete"` -> `S->C 202 [u8(2), u32 deletedUid, u32(0)]` (`0x00547038`)
        const delRes = world.db.deleteUserItem(session.primaryAccount.uid, firstU32);
        const p202 = new PacketWriter(202);
        if (delRes.ok) {
          p202.writeU8(2); // 2 = Delete Success in `0x00547038`!
          p202.writeU32(firstU32);
          p202.writeU32(0);
          session.sendShopPacket(p202);
          sendBalanceAndInventorySync(session, world);
        } else {
          p202.writeU8(0); // 0 = Delete Error
          session.sendShopPacket(p202);
        }
        return true;
      }

      let payType = 0; // 0 = Lucci, 1/2 = Cash
      if (r.remaining === 4) {
        payType = r.readU32();
      } else if (r.remaining === 1) {
        payType = r.readU8();
      } else if (r.remaining > 4) {
        r.readStr();
        if (r.remaining >= 4) payType = r.readU32();
      }
      const useCash = payType === 1 || payType === 2;

      const res = world.db.purchaseShopItems(
        session.primaryAccount.uid,
        useCash,
        [{ shopItemId: firstU32, quantity: 1 }],
      );

      const p199 = new PacketWriter(199);
      if (res.ok && res.granted && res.granted.length > 0) {
        p199.writeU8(0);
        p199.writeVariantTime(res.granted[0]!.expireUnix);
      } else {
        p199.writeU8(1);
      }
      session.sendShopPacket(p199);

      sendBalanceAndInventorySync(session, world);
      return true;
    }

    // C->S 283 (`0x0058BFE0` `"SureToSellThis"`): Resell Owned Item for 50% Lucci `[u32 itemUid, u32 localPlayerIdx]`
    // -> `S->C 212` (`0x00546D3F`: `[u8(0), str itemName, u32 deletedUid, u32(0), u32 refundLucci]` | `[u8(1)]`)
    case 283: {
      if (!session.primaryAccount || r.remaining < 4) return true;
      const itemUid = r.readU32();
      /* localPlayerIdx */ if (r.remaining >= 4) r.readU32();

      const targetItem = world.db
        .getUserItems(session.primaryAccount.uid)
        .find((it) => it.itemUid === itemUid);
      const isPetItem =
        !!targetItem && (targetItem.category === 11 || targetItem.itemCode.toLowerCase().includes("pet"));

      const sellRes = world.db.resellUserItem(session.primaryAccount.uid, itemUid);
      const p212 = new PacketWriter(212);
      if (sellRes.ok) {
        if (sellRes.account) session.accounts[0] = sellRes.account;
        p212.writeU8(0); // 0 = Resell Success!
        p212.writeStr(sellRes.itemName);
        p212.writeU32(itemUid);
        p212.writeU32(0);
        p212.writeU32(sellRes.refundLucci);
        session.sendShopPacket(p212);
        if (isPetItem) {
          // `S->C 215` (`0x0053C550` -> `sub_58225F` `0x0058225F`): erase 12B `CPet` record from `this + 69948`!
          session.sendShopPacket(buildPetDeleteSyncPacketS2C215(itemUid));
        }
        sendBalanceAndInventorySync(session, world);
      } else {
        p212.writeU8(1); // 1 = Resell Error
        session.sendShopPacket(p212);
      }
      return true;
    }

    // C->S 275 (`0x0048ED44` `CShopTextDlg`): Custom Speech-Balloon Text Engraving
    // `[u8 localPlayerIdx, u8 cnt, cnt × [u32 itemUid, str customText]]`
    case 275: {
      if (!session.primaryAccount || r.remaining < 2) return true;
      /* localPlayerIdx */ r.readU8();
      const cnt = Math.min(20, r.readU8());
      let anyUpdated = false;
      for (let i = 0; i < cnt && r.remaining >= 6; i++) {
        const itemUid = r.readU32();
        const customText = r.readStr();
        if (world.db.updateUserItemMemo(session.primaryAccount.uid, itemUid, customText)) {
          anyUpdated = true;
        }
      }
      if (anyUpdated) {
        sendBalanceAndInventorySync(session, world);
      }
      return true;
    }

    // C->S 279 (`0x0052C5A2`): Gift Shop Item `[u32 shopItemId, str targetId, str msg, ...]`
    case 279: {
      if (!session.primaryAccount) return true;
      const shopItemId = r.readU32();
      const targetName = r.readStr();
      const giftMsg = r.remaining >= 2 ? r.readStr() : "送你的禮物！";
      const targetAcct = world.db.getAccountByNickname(targetName);
      const nowSec = Math.floor(Date.now() / 1000);

      // Binary-verified `S->C 238` (`0x00537B1C` -> `sub_58EBFE`):
      // `[str targetNameOrMsg, u32 shopItemId, raw(8) serverNowVariantTime, u8 resultCode(0=ok,23=userNotFound,1=err), (if 0: raw(8) expireVariantTime)]`
      const p238 = new PacketWriter(238);
      if (!targetAcct) {
        p238.writeStr(targetName);
        p238.writeU32(shopItemId);
        p238.writeVariantTime(nowSec);
        p238.writeU8(23); // 23 = `"ErrorBuying2"` / target user not found in `sub_58EBFE`
        session.sendShopPacket(p238);
        return true;
      }

      const res = world.db.purchaseShopItems(
        session.primaryAccount.uid,
        false,
        [{ shopItemId, quantity: 1 }],
        targetAcct.uid,
        `${session.primaryAccount.nickname}: ${giftMsg}`,
      );
      if (res.ok && res.granted && res.granted.length > 0) {
        world.db.sendMail(session.primaryAccount.nickname, targetAcct.uid, `[商城禮物] ${giftMsg}`);
        p238.writeStr(targetName);
        p238.writeU32(shopItemId);
        p238.writeVariantTime(nowSec);
        p238.writeU8(0); // 0 = Gift Purchase Success (`sub_58EBFE` returns 1 -> displays dialog!)
        p238.writeVariantTime(res.granted[0]!.expireUnix);

        const recSess = world.sessionsByUid.get(targetAcct.uid);
        if (recSess) {
          sendBalanceAndInventorySync(recSess, world);
        }
      } else {
        p238.writeStr(targetName);
        p238.writeU32(shopItemId);
        p238.writeVariantTime(nowSec);
        p238.writeU8(1); // 1 = `"ErrorBuying"`
      }
      session.sendShopPacket(p238);
      sendBalanceAndInventorySync(session, world);
      return true;
    }

    // C->S 288 (`0x0053809C`): Cart Multi-Item Checkout
    // `CA.exe` writes `[u32 localPlayerIdxOrPayMode, u32 cnt, cnt × [u32 shopItemId, u32 tierIdx, u32 payCurrencyFlag]]`
    case 288: {
      if (!session.primaryAccount) return true;
      const payMode = r.readU32();
      const cnt = Math.min(20, r.readU32());
      const lucciOrders: Array<{ shopItemId: number; quantity: number }> = [];
      const cashOrders: Array<{ shopItemId: number; quantity: number }> = [];
      for (let i = 0; i < cnt && r.remaining >= 12; i++) {
        const shopItemId = r.readU32();
        /* tier */ r.readU32();
        const thirdField = r.readU32();
        // In `0x0053809C`, `thirdField` is `payCurrencyFlag` (`0` = Lucci, `1` = Cash); if `> 1`, treat as quantity
        const useCashItem = payMode === 1 || payMode === 2 || thirdField === 1;
        const qty = thirdField > 1 ? thirdField : 1;
        if (useCashItem) {
          cashOrders.push({ shopItemId, quantity: qty });
        } else {
          lucciOrders.push({ shopItemId, quantity: qty });
        }
      }

      let ok = true;
      let firstExpire = 0;
      if (lucciOrders.length > 0) {
        const rLucci = world.db.purchaseShopItems(session.primaryAccount.uid, false, lucciOrders);
        if (!rLucci.ok) ok = false;
        else if (rLucci.granted[0]) firstExpire = rLucci.granted[0].expireUnix;
      }
      if (ok && cashOrders.length > 0) {
        const rCash = world.db.purchaseShopItems(session.primaryAccount.uid, true, cashOrders);
        if (!rCash.ok) ok = false;
        else if (!firstExpire && rCash.granted[0]) firstExpire = rCash.granted[0].expireUnix;
      }

      const p199 = new PacketWriter(199);
      if (ok && (lucciOrders.length > 0 || cashOrders.length > 0)) {
        p199.writeU8(0);
        p199.writeVariantTime(firstExpire);
      } else {
        p199.writeU8(1);
      }
      session.sendShopPacket(p199);
      sendBalanceAndInventorySync(session, world);
      return true;
    }

    // C->S 307 (`0x005C3330` `"RollingGachaponCard%d"`): Roll Ticket Prize Card `[u32 ticketItemUid]`
    // -> `S->C 255` (`0x0053BBD8`: `[u8(1), u32 ticketItemUid, str msg, SmartStream(ShopItem), 4 × [u32 shopItemId, u32 qty]]`)
    case 307: {
      if (!session.primaryAccount) return true;
      const ticketItemUid = r.remaining >= 4 ? r.readU32() : 0;
      const catalog = world.db.getShopCatalog();
      const acct = world.db.getAccountByUid(session.primaryAccount.uid);
      if (!acct || catalog.length === 0) {
        const pErr = new PacketWriter(255);
        pErr.writeU8(0);
        session.sendShopPacket(pErr);
        return true;
      }

      const owned = world.db.getUserItemByUid(ticketItemUid);
      if (owned && owned.ownerUid === acct.uid) {
        world.db.consumeUserItem(acct.uid, ticketItemUid, 1);
      } else if (acct.lucci >= 1500) {
        world.db.addCurrency(acct.uid, -1500, 0, 30);
      } else {
        const pErr = new PacketWriter(255);
        pErr.writeU8(0);
        session.sendShopPacket(pErr);
        return true;
      }

      const prizeIdx = (acct.uid + ticketItemUid + Math.floor(Date.now() / 11)) % catalog.length;
      const prizeDef = catalog[prizeIdx]!;
      const expireUnix =
        prizeDef.durationDays > 0 ? Math.floor(Date.now() / 1000) + prizeDef.durationDays * 86400 : 0;
      world.db.grantUserItem(
        acct.uid,
        prizeDef.category,
        prizeDef.itemCode,
        prizeDef.defaultCount,
        expireUnix,
        `幸運抽獎卡【${prizeDef.displayName}】`,
        0,
      );

      const singleShopItem: FxStockShopItem = {
        shopItemId: prizeDef.shopItemId,
        category: prizeDef.category,
        itemName: prizeDef.itemCode,
        assetCodeId: prizeDef.shopItemId,
        bonusOrCount: prizeDef.defaultCount,
        description: prizeDef.displayName,
        priceCash: prizeDef.priceCash,
        priceLucci: prizeDef.priceLucci,
        durationDays: prizeDef.durationDays,
        flags: 1,
      };
      const itemContainer = buildSingleShopItemSmartStream(singleShopItem).toContainer(false);

      // Verified in `0x0053BBD8`: `[u8(1), u32 ticketUid, str msg, SmartStream(ShopItem), 4 × [u32 shopItemId, u32 qty]]`
      const p255 = new PacketWriter(255);
      p255.writeU8(1);
      p255.writeU32(ticketItemUid || prizeDef.shopItemId);
      p255.writeStr(`恭喜翻開幸運卡獲得【${prizeDef.displayName}】！`);
      p255.writeSmartStream(itemContainer);
      for (let k = 0; k < 4; k++) {
        const poolItem = catalog[(prizeIdx + k) % catalog.length]!;
        p255.writeU32(poolItem.shopItemId);
        p255.writeU32(poolItem.defaultCount);
      }
      session.sendShopPacket(p255);
      sendBalanceAndInventorySync(session, world);
      return true;
    }

    // C->S 308 (`0x005BF559` / `0x005C2A43`): Close Rolling Card / Gachapon Dialog `[]` (`CDialogWnd::EndDialog(1)`)
    case 308: {
      session.lastGachaponPreview = null;
      return true;
    }

    default:
      return false;
  }
}

export function handleShopAndSocialPacket(
  session: PlayerSession,
  opcode: number,
  r: PacketReader,
  world: WorldState,
): boolean {
  // Both standalone Shop socket (`3850`) AND Channel socket (`*(dword_929D6C + 228) == 1` via `S->C 263`)
  // send Shop C->S opcodes (`38, 269..295`) directly!
  if (handleInnerShopPacket(session, opcode, r, world)) {
    return true;
  }

  switch (opcode) {
    // C->S 316 (`0x00529AFB`): Enter Channel-Multiplexed TW Shop (`*(dword_929D6C + 228) == 1`) -> Reply S->C 0 (u8 == 11!)
    case 316: {
      // Shop/market stage lifecycle (269, 316, 317, 319, 321, 324, 325, 328)
      // fail-closed on an established session, mirroring the C->S 38 guard:
      // the client only reaches this UI after C->S 6 attached accounts, and an
      // unbound socket must not open the tunnel or spoof Shop/UserMarket
      // stage (affects find-user status and room-exit routing).
      if (!session.primaryAccount) return true;
      /* entryStageId */ if (r.remaining >= 1) r.readU8();
      session.shopTunnelOpen = true;
      const p0 = new PacketWriter(0);
      p0.writeU16(22);
      p0.writeU16(22);
      p0.writeU32(0);
      p0.writeStr("");
      p0.writeU8(11); // Magic confirmation byte checked by `0x52A23C` -> triggers `C->S 38`!
      session.sendPacket(p0);
      return true;
    }

    // C->S 317 (`0x00529A40`): Close TW Shop Session (`[u8 closeFlag]`)
    case 317: {
      if (!session.primaryAccount) return true; // stage lifecycle, see C->S 316
      /* closeFlag */ if (r.remaining >= 1) r.readU8();
      session.shopTunnelOpen = false;
      if (session.roomNo > 0) {
        session.stageId = StageId.Prepare;
        session.sendPacket(buildRoomUiUnlockPacketS2C48());
      } else {
        session.stageId = StageId.Lobby;
        session.sendPacket(buildLobbyBusyUnlockPacketS2C67());
      }
      return true;
    }

    // C->S 318 (`0x00529D8E` / `0x005AA68F`): Shop Tunnel Wrapper (delegates to both inner shop & social handlers!)
    case 318: {
      if (r.remaining >= 6) {
        const innerLen = r.readU32();
        if (innerLen >= 2 && r.remaining >= innerLen) {
          const innerBytes = r.readRaw(innerLen);
          const innerReader = new PacketReader(innerBytes, 2);
          const innerOpcode = innerReader.readU16();
          if (!handleInnerShopPacket(session, innerOpcode, innerReader, world) && innerOpcode !== 318) {
            handleShopAndSocialPacket(session, innerOpcode, innerReader, world);
          }
        }
      }
      return true;
    }

    // ========================================================================
    // User Market (`CUserMarketStage`, `0x00574380`, `C->S 320..330` ⇄ `S->C 270..282`)
    // ========================================================================
    // Verified in `CA.exe.c`:
    //  - `S->C 270` (`0x005725C0`): `[u32 remainSellSlots]`
    //  - `S->C 271` (`0x005725A4`): `[u32 unsettledProceedsLucci]`
    //  - `S->C 272` (`0x00570D2A` Browse) & `S->C 275` (`0x00570E5B` Search/MyItems):
    //      `[u16 cnt, cnt × [u32 listingUid, u32 shopItemId, str sellerName, u32 priceLucci, u16 remainHours]]`
    //  - `S->C 273` (`0x005734F0` `"UMSuccessRegisterItemToMarket"`): `[u16 errCode, u32 itemUid]`
    //  - `S->C 274` (`0x005736F5` `"UMSuccessStopSelling"`): `[u16 errCode, u32 listingUid]`
    //  - `S->C 276` (`0x0057388F` `"UMSuccessChageLucci"`): `[u16 errCode, u32 newLucci, u32 remainProceeds]`
    //  - `S->C 277` (`0x00573991` Buy / Restore Item): `[u16 errCode, u32 shopItemId, u32 newLucci, raw(8) VariantTime]`
    //  - `S->C 278` (`0x00539A17` `"UMItemExpired1"`): `[str sellerName, u32 cnt, cnt × u32 shopItemId]`
    //  - `S->C 279` (`0x00539C8B` `"UMItemSold1"`): `[str sellerName, u32 cnt, cnt × [u32 shopItemId, u32 netProceeds]]`
    //  - `S->C 280` (`0x00572277` Delist IDs): `[u32 cnt, cnt × u32 listingUid]`
    //  - `S->C 282` (`0x004BAD83` Unsettled Summary): `[u16 cnt, cnt × u32 shopItemId, u32 totalNetLucci]`
    case 321:
    case 324: {
      if (!session.primaryAccount) return true; // stage lifecycle, see C->S 316
      if (opcode === 321) {
        if (r.remaining >= 1) r.readU8(); // maxSlots
        if (r.remaining >= 1) r.readU8(); // localIdx
      } else if (r.remaining >= 1) {
        r.readU8(); // localIdx
      }
      session.stageId = StageId.UserMarket;

      if (session.primaryAccount) {
        const activeCnt = world.db.getActiveSellerListingCount(session.primaryAccount.uid);
        const unsettled = world.db.getUnsettledMarketSales(session.primaryAccount.uid);

        const p270 = new PacketWriter(270);
        p270.writeU32(Math.max(0, 10 - activeCnt));
        session.sendPacket(p270);

        const p271 = new PacketWriter(271);
        p271.writeU32(unsettled.totalNetLucci);
        session.sendPacket(p271);
      }

      const listings = world.db.searchMarketListings("");
      const p272 = new PacketWriter(272);
      writeMarketEntries(p272, listings, world);
      session.sendPacket(p272);
      return true;
    }

    // C->S 325 (`0x005713F1`): Browse Category / Sort Page `[u8 mainCat, u8 subCat, u16 page, u8 sortMode]` -> S->C 272
    case 325: {
      if (!session.primaryAccount) return true; // stage lifecycle, see C->S 316
      const mainCat = r.remaining >= 1 ? r.readU8() : 0;
      /* subCat */ if (r.remaining >= 1) r.readU8();
      const page = r.remaining >= 2 ? r.readU16() : 0;
      const sortMode = r.remaining >= 1 ? r.readU8() : 0;
      session.stageId = StageId.UserMarket;

      let listings = world.db.searchMarketListings("");
      if (mainCat === 3 && session.primaryAccount) {
        // Tab 3 = My Registered Items
        listings = listings.filter((l) => l.sellerUid === session.primaryAccount!.uid);
      }
      if (sortMode === 1) {
        listings = [...listings].sort((a, b) => a.priceLucci - b.priceLucci);
      } else if (sortMode === 2) {
        listings = [...listings].sort((a, b) => b.priceLucci - a.priceLucci);
      }
      const paged = listings.slice(page * 20, (page + 1) * 20);
      const p272 = new PacketWriter(272);
      writeMarketEntries(p272, paged, world);
      session.sendPacket(p272);
      return true;
    }

    // C->S 328 (`0x0056EF5B`): Search User Market `[str keyword, u16 page, u8 searchMode]` -> S->C 275 (`0` = `"UMItemNotFound"`)
    case 328: {
      if (!session.primaryAccount) return true; // stage lifecycle, see C->S 316
      const keyword = r.remaining >= 2 ? r.readStr() : "";
      const page = r.remaining >= 2 ? r.readU16() : 0;
      const searchMode = r.remaining >= 1 ? r.readU8() : 0;
      session.stageId = StageId.UserMarket;

      const listings = world.db.searchMarketListings(keyword, searchMode).slice(page * 20, (page + 1) * 20);
      const p275 = new PacketWriter(275);
      writeMarketEntries(p275, listings, world);
      session.sendPacket(p275);
      return true;
    }

    // C->S 82 (`0x00536E2E` `CShopStageNew` & `0x0057271B` `CUserMarketStage`):
    // Return from Shop / UserMarket directly to an occupied Room (`[u16 dispIdx, u32 roomUid]`)
    case 82: {
      const dispIdx = r.remaining >= 2 ? r.readU16() : 0;
      const uidOrRoomUid = r.remaining >= 4 ? r.readU32() : 0;
      if (uidOrRoomUid > 0) {
        session.pendingMarketItemUid = uidOrRoomUid;
      }
      const channelRooms = world.roomsByChannel.get(session.channelId);
      const room =
        (session.roomNo > 0 ? channelRooms?.get(session.roomNo) : undefined) ??
        (channelRooms
          ? [...channelRooms.values()].find(
              (rm) =>
                (rm.roomUid === uidOrRoomUid || rm.roomNo === dispIdx + 1) &&
                rm.slots.some((s) => s.sessionId === session.sessionId),
            )
          : undefined);
      if (room) {
        session.roomNo = room.roomNo;
        session.shopTunnelOpen = false;
        session.stageId = room.isChatRoom ? StageId.Chatting : StageId.Prepare;
        sendFullRoomStateToJoiner(session, room);
      }
      return true;
    }

    // C->S 320 (`0x004BB408` `S->C 265` Security Echo `[u32 tokenA, str label, u32 tokenB]` OR `[u32 itemUid, str code, u32 sellPrice]`)
    // & C->S 326 (`CRegisterItemDlg` `0x00573C8B`: `[u32 itemUid, u32 sellPrice]`):
    case 320:
    case 326: {
      if (!session.primaryAccount) return true;
      const itemUid = r.remaining >= 4 ? r.readU32() : 0;
      let labelOrCode = "";
      if (opcode === 320 && r.remaining >= 2) {
        labelOrCode = r.readStr();
      }
      const sellPrice = r.remaining >= 4 ? r.readU32() : 1000;
      if (
        opcode === 320 &&
        session.stageId !== StageId.UserMarket &&
        !world.db.getUserItems(session.primaryAccount.uid).some((it) => it.itemUid === itemUid)
      ) {
        session.lastSecurityEcho = { tokenA: itemUid, label: labelOrCode, tokenB: sellPrice };
        return true;
      }
      const activeCnt = world.db.getActiveSellerListingCount(session.primaryAccount.uid);
      const created =
        activeCnt < 10 ? world.db.listMarketItem(session.primaryAccount.uid, itemUid, sellPrice) : null;

      const p273 = new PacketWriter(273);
      p273.writeU16(created ? 0 : 1);
      p273.writeU32(itemUid);
      session.sendPacket(p273);

      if (created) {
        const p270 = new PacketWriter(270);
        p270.writeU32(Math.max(0, 10 - (activeCnt + 1)));
        session.sendPacket(p270);
        sendBalanceAndInventorySync(session, world);
      }
      return true;
    }

    // C->S 329 (`CChangeLucciDlg` `0x00573F64`): Claim Sold Market Proceeds `[u8 localIdx, u32 requestedLucci]`
    // -> `S->C 276 [u16 errCode, u32 newLucci, u32 remainProceeds]` (`"UMSuccessChageLucci"` `0x0057388F`)
    case 329: {
      if (!session.primaryAccount) return true;
      /* localIdx */ if (r.remaining >= 1) r.readU8();
      const requestedLucci = r.remaining >= 4 ? r.readU32() : 0;

      const claimRes = world.db.claimMarketProceeds(session.primaryAccount.uid, requestedLucci);
      if (claimRes.ok) {
        const fresh = world.db.getAccountByUid(session.primaryAccount.uid);
        if (fresh) session.accounts[0] = fresh;
      }

      const p276 = new PacketWriter(276);
      p276.writeU16(claimRes.ok ? 0 : 1);
      p276.writeU32(claimRes.newLucci);
      p276.writeU32(claimRes.remainProceeds);
      session.sendPacket(p276);

      const p271 = new PacketWriter(271);
      p271.writeU32(claimRes.remainProceeds);
      session.sendPacket(p271);

      if (claimRes.ok) {
        sendBalanceAndInventorySync(session, world);
      }
      return true;
    }

    // C->S 330 (`0x0057408A`): Purchase Market Listing `[u32 listingUid]`
    // -> Buyer `S->C 277` (`0x00573991`) + `S->C 280`; Seller `S->C 279` (`"UMItemSold1"` `0x00539C8B`) + `S->C 271`
    case 330: {
      if (!session.primaryAccount) return true;
      const listingUid = r.remaining >= 4 ? r.readU32() : 0;
      const buyRes = world.db.buyMarketListing(session.primaryAccount.uid, listingUid);

      const shopItemId = buyRes.itemCode ? world.assets.resolveShopItemId(buyRes.itemCode) : 1001;
      const p277 = new PacketWriter(277);
      p277.writeU16(buyRes.ok ? 0 : 1);
      p277.writeU32(shopItemId);
      p277.writeU32(buyRes.buyerNewLucci ?? session.primaryAccount.lucci);
      p277.writeVariantTime(buyRes.item?.expireUnix ?? 0);
      session.sendPacket(p277);

      if (buyRes.ok) {
        const p280 = new PacketWriter(280);
        p280.writeU32(1);
        p280.writeU32(listingUid);
        session.sendPacket(p280);

        sendBalanceAndInventorySync(session, world);

        // Notify online seller in real time (`S->C 279` `"UMItemSold1"` + `S->C 271` unsettled proceeds!)
        if (buyRes.sellerUid) {
          const sellerSess = world.sessionsByUid.get(buyRes.sellerUid);
          if (sellerSess) {
            const p279 = new PacketWriter(279);
            p279.writeStr(buyRes.sellerName ?? "");
            p279.writeU32(1);
            p279.writeU32(shopItemId);
            p279.writeU32(buyRes.netProceeds ?? 0);
            sellerSess.sendPacket(p279);

            const unsettled = world.db.getUnsettledMarketSales(buyRes.sellerUid);
            const p271 = new PacketWriter(271);
            p271.writeU32(unsettled.totalNetLucci);
            sellerSess.sendPacket(p271);
          }
        }
      }
      return true;
    }

    // C->S 327 (`0x0056EE80`): Stop Selling / Cancel Active Listing `[u32 listingUid]` (or `[u32 cnt, cnt × u32 uid]`)
    // -> `S->C 274` (`"UMSuccessStopSelling"` `0x005736F5`) + `S->C 277` (inventory restore) + `S->C 280`
    case 327: {
      if (!session.primaryAccount) return true;
      const firstVal = r.remaining >= 4 ? r.readU32() : 0;
      const toCancel: number[] = [];
      if (firstVal > 0 && firstVal <= 10 && r.remaining >= firstVal * 4) {
        for (let i = 0; i < firstVal; i++) toCancel.push(r.readU32());
      } else if (firstVal > 0) {
        toCancel.push(firstVal);
      }

      const canceledIds: number[] = [];
      let lastRestoredCode = "";
      let lastExpire = 0;
      for (const lid of toCancel) {
        const res = world.db.cancelMarketListing(session.primaryAccount.uid, lid);
        if (res.ok) {
          canceledIds.push(lid);
          if (res.restoredItem) {
            lastRestoredCode = res.restoredItem.itemCode;
            lastExpire = res.restoredItem.expireUnix;
          }
        }
      }

      const p274 = new PacketWriter(274);
      p274.writeU16(canceledIds.length > 0 ? 0 : 1);
      p274.writeU32(canceledIds[0] ?? firstVal);
      session.sendPacket(p274);

      if (canceledIds.length > 0 && lastRestoredCode) {
        const p277 = new PacketWriter(277);
        p277.writeU16(0);
        p277.writeU32(world.assets.resolveShopItemId(lastRestoredCode));
        p277.writeU32(session.primaryAccount.lucci);
        p277.writeVariantTime(lastExpire);
        session.sendPacket(p277);
      }

      const p280 = new PacketWriter(280);
      p280.writeU32(canceledIds.length);
      for (const lid of canceledIds) {
        p280.writeU32(lid);
      }
      session.sendPacket(p280);

      if (canceledIds.length > 0) {
        const activeCnt = world.db.getActiveSellerListingCount(session.primaryAccount.uid);
        const p270 = new PacketWriter(270);
        p270.writeU32(Math.max(0, 10 - activeCnt));
        session.sendPacket(p270);
        sendBalanceAndInventorySync(session, world);
      }
      return true;
    }

    // C->S 322 (`0x004A3D82` Club Name Change `[str nick, str clubName]` -> `S->C 213` `0x004BC337` `"NXClubHasChanged"`,
    // or 0B Market Unsettled Proceeds Summary -> `S->C 282` `0x004BAD83`):
    case 322: {
      if (!session.primaryAccount) return true;
      if (r.remaining >= 4) {
        const nick = r.readStr();
        const clubName = r.remaining >= 2 ? r.readStr() : "";
        let lpIdx = session.accounts.findIndex((a) => a.nickname === nick);
        if (lpIdx < 0) lpIdx = 0;
        session.sendPacket(buildClubChangedPacketS2C213(lpIdx, clubName));
        return true;
      }
      const unsettled = world.db.getUnsettledMarketSales(session.primaryAccount.uid);
      const p282 = new PacketWriter(282);
      p282.writeU16(unsettled.items.length);
      for (const s of unsettled.items) {
        p282.writeU32(world.assets.resolveShopItemId(s.itemCode));
      }
      p282.writeU32(unsettled.totalNetLucci);
      session.sendPacket(p282);
      return true;
    }

    // C->S 323 (`CLobbyStage::sub_4C7B10` `0x004C7B10` Enter User Market -> `S->C 269 [u8(1)]` `Stage 20`,
    // plus `S->C 282` `0x004BAD83` Unsettled Market Proceeds Summary `[u16 cnt, cnt × u32 shopItemId, u32 totalNetLucci]`):
    case 323: {
      if (!session.primaryAccount) return true;
      while (r.remaining >= 1) r.readU8();
      session.stageId = StageId.UserMarket;
      const p269 = new PacketWriter(269);
      p269.writeU8(1);
      session.sendPacket(p269);

      const unsettled = world.db.getUnsettledMarketSales(session.primaryAccount.uid);
      const p282 = new PacketWriter(282);
      p282.writeU16(unsettled.items.length);
      for (const s of unsettled.items) {
        p282.writeU32(world.assets.resolveShopItemId(s.itemCode));
      }
      p282.writeU32(unsettled.totalNetLucci);
      session.sendPacket(p282);
      return true;
    }

    // ========================================================================
    // Friends (`C->S 16, 20, 66, 72`), Messenger Mail & Guild (`C->S 297..300`), Couple (`302..306`), Mail (`296`), Rank (`311`)
    // ========================================================================
    case 72: {
      if (!session.primaryAccount) return true;
      const op = r.readU8(); // 0/1 = add, >=2 = remove
      const groupIdx = r.readU8();
      const friendName = r.readStr();
      const target = world.db.getAccountByNickname(friendName) ?? world.db.getAccountByLoginId(friendName);
      if (target) {
        if (op <= 1) {
          world.db.addFriend(session.primaryAccount.uid, target.uid, `群組${groupIdx}`);
        } else {
          world.db.removeFriend(session.primaryAccount.uid, target.uid);
        }
      }
      // Push updated Buddy Roster (`S->C 66`, `0x004A51B5`)
      sendFriendRosterS2C66(session, world, 0);
      return true;
    }

    // C->S 297:
    //  - Messenger Send Mail (`0x004810F3`): `[str senderNick, str receiverNick, str msgBody]` -> S->C 242 (`[u8(10=OK|14=BoxFull)]`) + receiver S->C 246 `[u8(1)]`
    //  - Guild Create: `[str guildName, str desc, str notice]` -> S->C 242 `[u8(0|1)]` + S->C 243
    case 297: {
      if (!session.primaryAccount) return true;
      const s1 = r.readStr();
      const s2 = r.remaining >= 2 ? r.readStr() : "";
      const s3 = r.remaining >= 2 ? r.readStr() : "";

      const isSelfSender =
        s1.toLowerCase() === session.primaryAccount.nickname.toLowerCase() ||
        s1.toLowerCase() === session.primaryAccount.loginId.toLowerCase();
      const mailTarget = isSelfSender
        ? world.db.getAccountByNickname(s2) ?? world.db.getAccountByLoginId(s2)
        : null;

      if (mailTarget) {
        const existingMails = world.db.getMails(mailTarget.uid);
        const p242 = new PacketWriter(242);
        if (existingMails.length >= 20) {
          // 14 (`10 + 4`) = "ReceiverMsgBoxFull" (`0x004838E8`)
          p242.writeU8(14);
          session.sendPacket(p242);
          return true;
        }
        world.db.sendMail(session.primaryAccount.nickname, mailTarget.uid, s3);
        // 10 = Mail Sent Success (`0x004838E8`)
        p242.writeU8(10);
        session.sendPacket(p242);

        const recvSess = world.sessionsByUid.get(mailTarget.uid);
        if (recvSess) {
          // S->C 246 (`0x005E369D`): `[u8(1)]` -> lights up `"NM/Dlg_NM-ListBt_MailNew"`!
          const p246 = new PacketWriter(246);
          p246.writeU8(1);
          recvSess.sendPacket(p246);
        }
        return true;
      }

      const guild = world.db.createGuild(session.primaryAccount.uid, s1, s2, s3);
      if (guild) {
        const refreshed = world.db.getAccountByUid(session.primaryAccount.uid);
        if (refreshed) session.accounts[0] = refreshed;
      }

      const p242 = new PacketWriter(242);
      p242.writeU8(guild ? 0 : 1);
      session.sendPacket(p242);

      if (guild && session.primaryAccount) {
        const p243 = new PacketWriter(243);
        p243.writeU8(15);
        p243.writeU8(1);
        p243.writeU32(session.primaryAccount.uid);
        p243.writeStr(session.primaryAccount.nickname);
        p243.writeStr("公會長");
        p243.writeU16(session.primaryAccount.grade);
        p243.writeU16(session.primaryAccount.wins & 0xffff);
        p243.writeU16(session.primaryAccount.draws & 0xffff);
        p243.writeU16(session.primaryAccount.losses & 0xffff);
        p243.writeU8(1);
        session.sendPacket(p243);
      }
      return true;
    }

    // C->S 298:
    //  - Messenger Fetch Mail Inbox (`0x0047F58F`): `[str myNick, u8(0)]` -> S->C 243 (`0x00484465` `[u8(15), u8 cnt, cnt × MailEntry]`)
    //  - Guild Member Roster (`[]`) -> S->C 243
    case 298: {
      if (!session.primaryAccount) return true;
      if (r.remaining >= 2) {
        /* myNick */ r.readStr();
        // Observed client flags 0 and 1 are currently ignored here; both use
        // the current account mailbox. Their full client semantics are unclear.
        if (r.remaining >= 1) r.readU8();
        const mails = world.db.getMails(session.primaryAccount.uid).slice(0, 20);
        const p243 = new PacketWriter(243);
        p243.writeU8(15);
        p243.writeU8(mails.length);
        for (const m of mails) {
          const dt = new Date(m.createdAt * 1000);
          p243.writeU32(m.id);
          p243.writeStr(m.senderName);
          p243.writeStr(m.message);
          p243.writeU16(dt.getUTCMonth() + 1);
          p243.writeU16(dt.getUTCDate());
          p243.writeU16(dt.getUTCHours());
          p243.writeU16(dt.getUTCMinutes());
          p243.writeU8(m.isRead ? 1 : 0);
        }
        session.sendPacket(p243);
        world.db.markMailsRead(session.primaryAccount.uid);
        return true;
      }

      if (session.primaryAccount.guildId === 0) return true;
      const members = world.db.getGuildMembers(session.primaryAccount.guildId);
      const p243 = new PacketWriter(243);
      p243.writeU8(15);
      p243.writeU8(members.length);
      for (const m of members) {
        p243.writeU32(m.account.uid);
        p243.writeStr(m.account.nickname);
        p243.writeStr(m.gradeIdx === 0 ? "公會長" : "一般會員");
        p243.writeU16(m.account.grade);
        p243.writeU16(m.account.wins & 0xffff);
        p243.writeU16(m.account.draws & 0xffff);
        p243.writeU16(m.account.losses & 0xffff);
        p243.writeU8(world.sessionsByUid.has(m.account.uid) ? 1 : 0);
      }
      session.sendPacket(p243);
      return true;
    }

    // C->S 299:
    //  - Messenger Delete Single Mail: `[str myNick, u32 mailId]` -> S->C 244 (`0x0047F653` `[u8(0)]`)
    //  - Join Guild: `[str guildName]` -> S->C 244 & S->C 243
    case 299: {
      if (!session.primaryAccount) return true;
      const s1 = r.remaining >= 2 ? r.readStr() : "";
      if (r.remaining >= 4) {
        const mailId = r.readU32();
        const deleted = world.db.deleteMail(session.primaryAccount.uid, mailId);
        const p244 = new PacketWriter(244);
        p244.writeU8(deleted ? 0 : 1);
        session.sendPacket(p244);
        return true;
      }

      const joined = world.db.joinGuild(session.primaryAccount.uid, s1);
      if (joined) {
        const refreshed = world.db.getAccountByUid(session.primaryAccount.uid);
        if (refreshed) session.accounts[0] = refreshed;
      }
      const p244 = new PacketWriter(244);
      p244.writeU8(joined ? 0 : 1);
      session.sendPacket(p244);
      if (joined) {
        const members = world.db.getGuildMembers(joined.id);
        const p243 = new PacketWriter(243);
        p243.writeU8(15);
        p243.writeU8(members.length);
        for (const m of members) {
          p243.writeU32(m.account.uid);
          p243.writeStr(m.account.nickname);
          p243.writeStr(m.gradeIdx === 0 ? "公會長" : "一般會員");
          p243.writeU16(m.account.grade);
          p243.writeU16(m.account.wins & 0xffff);
          p243.writeU16(m.account.draws & 0xffff);
          p243.writeU16(m.account.losses & 0xffff);
          p243.writeU8(world.sessionsByUid.has(m.account.uid) ? 1 : 0);
        }
        session.sendPacket(p243);
      }
      return true;
    }

    // C->S 300:
    //  - Messenger Delete All Mails: `[str myNick]` -> S->C 245 (`0x0047F66A` `[u8(0)]`)
    //  - Leave Guild (`[]`) -> S->C 245
    case 300: {
      if (!session.primaryAccount) return true;
      if (r.remaining >= 2) {
        /* myNick */ r.readStr();
        world.db.deleteAllMails(session.primaryAccount.uid);
        const p245 = new PacketWriter(245);
        p245.writeU8(0);
        session.sendPacket(p245);
        return true;
      }

      const ok = world.db.leaveGuild(session.primaryAccount.uid);
      if (ok) {
        const refreshed = world.db.getAccountByUid(session.primaryAccount.uid);
        if (refreshed) session.accounts[0] = refreshed;
      }
      const p245 = new PacketWriter(245);
      p245.writeU8(ok ? 0 : 1);
      session.sendPacket(p245);
      return true;
    }

    // C->S 301:
    //  - 0-byte `[]`: Close Shop Tunnel Notification (`CShopStageNew`) -> `session.shopTunnelOpen = false`
    //  - `[str notice]`: Update Guild Notice -> `S->C 244`
    case 301: {
      if (r.remaining === 0) {
        session.shopTunnelOpen = false;
        return true;
      }
      if (!session.primaryAccount) return true;
      const notice = r.remaining >= 2 ? r.readStr() : "";
      const ok = world.db.updateGuildNotice(session.primaryAccount.uid, notice);
      const p244 = new PacketWriter(244);
      p244.writeU8(ok ? 0 : 1);
      session.sendPacket(p244);
      return true;
    }

    // C->S 302 / 304 / 305 / 306: Couple Ring System
    case 302: {
      if (!session.primaryAccount) return true;
      // Verified in CA.exe.c (`0x005BBF91`):
      //  - If no couple (`cnt == 0`): `[u8(0)]` and client returns immediately!
      //  - If couple exists (`cnt == 1`): `[u8(1), u8(1), u8 ringType(1..6), str partnerName, u16 days, str loveMsg]` (no trailing u8!)
      const p250 = new PacketWriter(250);
      const hasPartner = session.primaryAccount.couplePartnerUid > 0;
      if (!hasPartner) {
        p250.writeU8(0);
      } else {
        p250.writeU8(1);
        p250.writeU8(1);
        p250.writeU8(Math.max(1, Math.min(6, session.primaryAccount.coupleRingType || 1)));
        p250.writeStr(session.primaryAccount.couplePartnerName);
        p250.writeU16(1);
        p250.writeStr("永遠在一起！");
      }
      session.sendPacket(p250);
      return true;
    }

    case 304: {
      if (!session.primaryAccount) return true;
      const localIdx = r.readU8() & 0xff;
      const proposerAcct = session.accounts[localIdx] ?? session.primaryAccount;
      const targetName = r.readStr();
      const msg = r.remaining >= 2 ? r.readStr() : "願意和我結為情侶嗎？";
      const target = world.db.getAccountByNickname(targetName);
      if (target && target.couplePartnerUid === 0 && proposerAcct.couplePartnerUid === 0) {
        const targetSess = world.sessionsByUid.get(target.uid);
        if (targetSess) {
          targetSess.pendingCoupleTargetUid = proposerAcct.uid;
          targetSess.pendingCoupleRingType = Math.max(1, Math.min(6, proposerAcct.coupleRingType || 1));
          // S->C 251 (`0x005BAA90`): `[u8 localPlayerIdx(0), str proposerNickname, str msg, u8 ringType]`
          const p251 = new PacketWriter(251);
          p251.writeU8(0);
          p251.writeStr(proposerAcct.nickname);
          p251.writeStr(msg);
          p251.writeU8(targetSess.pendingCoupleRingType);
          targetSess.sendPacket(p251);
          return true;
        }
      }
      // Target offline or already coupled -> `S->C 253` (`0x005BBAA7`): `[u8 localIdx, u8 code(1), str targetNick]`
      const p253Err = new PacketWriter(253);
      p253Err.writeU8(localIdx);
      p253Err.writeU8(1);
      p253Err.writeStr(targetName);
      session.sendPacket(p253Err);
      return true;
    }

    case 305: {
      if (!session.primaryAccount) return true;
      // Verified in `CA.exe.c` (`0x005B9FF0`): `C->S 305 [u8 localPlayerIdx(0|1), u8 acceptFlag(0|1), (optional u8 ringType)]`!
      // Also supports legacy 2-byte test payloads `[u8 accept(1), u8 ringType(2..6)]` when `b0 === 1 && b1 >= 2 && b1 <= 6`.
      let localIdx = 0;
      let accept = 0;
      let explicitRing: number | undefined;
      if (r.remaining === 2) {
        const saved = r.position;
        const b0 = r.readU8();
        const b1 = r.readU8();
        if (b0 === 1 && b1 >= 2 && b1 <= 6 && session.accounts.length < 2) {
          localIdx = 0;
          accept = 1;
          explicitRing = b1;
        } else {
          r.seek(saved);
          localIdx = r.readU8() & 0xff;
          accept = r.readU8();
        }
      } else if (r.remaining >= 3) {
        localIdx = r.readU8() & 0xff;
        accept = r.readU8();
        explicitRing = r.readU8();
      } else {
        accept = r.readU8();
      }
      const ringType = Math.max(
        1,
        Math.min(6, explicitRing || session.pendingCoupleRingType || 1),
      );
      const responderAcct = session.accounts[localIdx] ?? session.primaryAccount;
      const proposerUid = session.pendingCoupleTargetUid;
      session.pendingCoupleTargetUid = 0;

      if (accept !== 0 && proposerUid > 0) {
        world.db.setCouple(responderAcct.uid, proposerUid, ringType);
        const a1 = world.db.getAccountByUid(responderAcct.uid);
        const a2 = world.db.getAccountByUid(proposerUid);
        if (a1) {
          const idx1 = session.accounts.findIndex((x) => x.uid === a1.uid);
          session.accounts[idx1 >= 0 ? idx1 : 0] = a1;
        }
        const propSess = world.sessionsByUid.get(proposerUid);
        if (propSess && a2) {
          const idx2 = propSess.accounts.findIndex((x) => x.uid === a2.uid);
          propSess.accounts[idx2 >= 0 ? idx2 : 0] = a2;
        }

        // Verified in CA.exe.c (`0x005BBD3E`):
        // `[u8 localPlayerIdx(0), u8 code(12 = CoupleCreated!), str nameA, str nameB, (if code==12: u8 ringType)]`
        const p252 = new PacketWriter(252);
        p252.writeU8(localIdx);
        p252.writeU8(12);
        p252.writeStr(a2?.nickname ?? "");
        p252.writeStr(a1?.nickname ?? "");
        p252.writeU8(ringType);
        session.sendPacket(p252);
        if (propSess) {
          const p252Prop = new PacketWriter(252);
          p252Prop.writeU8(0);
          p252Prop.writeU8(12);
          p252Prop.writeStr(a2?.nickname ?? "");
          p252Prop.writeStr(a1?.nickname ?? "");
          p252Prop.writeU8(ringType);
          propSess.sendPacket(p252Prop);
        }

        // Hydrate `CCoupleInfo` Partner Card (`S->C 256` `0x004B96F3`) on both clients!
        sendCouplePartnerCardSyncS2C256(session, world);
        if (propSess) {
          sendCouplePartnerCardSyncS2C256(propSess, world);
        }
      } else if (proposerUid > 0) {
        // Proposal declined -> `S->C 253` (`0x005BBAA7`): `[u8 localIdx(0), u8 code(3), str responderNick]`
        const propSess = world.sessionsByUid.get(proposerUid);
        if (propSess) {
          const p253Rej = new PacketWriter(253);
          p253Rej.writeU8(0);
          p253Rej.writeU8(3);
          p253Rej.writeStr(responderAcct.nickname);
          propSess.sendPacket(p253Rej);
        }
      }
      return true;
    }

    case 306: {
      if (!session.primaryAccount) return true;
      const localIdx = r.remaining >= 1 ? (r.readU8() & 0xff) : 0;
      const actorAcct = session.accounts[localIdx] ?? session.primaryAccount;
      const exPartnerUid = actorAcct.couplePartnerUid;
      const initiatorNick = actorAcct.nickname;

      world.db.breakCouple(actorAcct.uid);
      const a1 = world.db.getAccountByUid(actorAcct.uid);
      if (a1) {
        const idx1 = session.accounts.findIndex((x) => x.uid === a1.uid);
        session.accounts[idx1 >= 0 ? idx1 : 0] = a1;
      }

      // S->C 254 (`0x005BC155`): `[u8 localPlayerIdx]` breakup confirmation to initiator
      const p254 = new PacketWriter(254);
      p254.writeU8(localIdx);
      session.sendPacket(p254);
      sendCouplePartnerCardSyncS2C256(session, world);

      // Notify ex-partner if online via `S->C 253` (`0x005BBAA7` `n2 == 2` `"LeaveCouple"`) + `S->C 256`!
      if (exPartnerUid > 0) {
        const exSess = world.sessionsByUid.get(exPartnerUid);
        const exRefreshed = world.db.getAccountByUid(exPartnerUid);
        if (exSess && exRefreshed) {
          const exIdx = exSess.accounts.findIndex((x) => x.uid === exRefreshed.uid);
          exSess.accounts[exIdx >= 0 ? exIdx : 0] = exRefreshed;
          const p253Leave = new PacketWriter(253);
          p253Leave.writeU8(exIdx >= 0 ? exIdx : 0);
          p253Leave.writeU8(2); // n2 == 2 -> `sub_5BA1CC` breakup banner!
          p253Leave.writeStr(initiatorNick);
          exSess.sendPacket(p253Leave);
          sendCouplePartnerCardSyncS2C256(exSess, world);
        }
      }
      return true;
    }

    // C->S 296: Query Offline Mails
    case 296: {
      if (!session.primaryAccount) return true;
      const mails = world.db.getMails(session.primaryAccount.uid);
      const p60 = new PacketWriter(60);
      p60.writeU32(mails.length);
      for (const m of mails) {
        p60.writeU32(m.id);
        p60.writeStr(`${m.senderName}: ${m.message}`);
      }
      session.sendPacket(p60);
      return true;
    }

    // C->S 303 (`0x004BB1..` & `CQuestWnd` `0x00551A..` when TW `sub_5CEA88(1) == 1`):
    // Native Taiwan Quest Log Request (`[u8 localPlayerIdx]` or `[]` via `C->S 318` Shop Tunnel) -> `S->C 248`!
    case 303: {
      if (!session.primaryAccount) return true;
      const localIdx = r.remaining >= 1 ? r.readU8() : 0;
      sendQuestLogPacketS2C248(session, localIdx, world);
      return true;
    }

    // C->S 311 (`0x00552332` -> `sub_5C649C` -> `sub_551D3C` `"OnShowQuest"` + `sub_5503B8`):
    // Exact `S->C 248` format: `[u8 localIdx, u32 activeQuestId, u32 cnt, cnt × raw(28) QuestRecord]`
    case 311: {
      if (!session.primaryAccount) return true;
      const localIdx = r.remaining >= 1 ? r.readU8() : 0;
      if (localIdx === 1 && r.remaining >= 4) {
        const claimId = r.readU32();
        const claimRes = world.db.claimQuestReward(session.primaryAccount.uid, claimId);
        if (claimRes.ok && claimRes.account) {
          session.accounts[0] = claimRes.account;
          sendBalanceAndInventorySync(session, world);
        }
      }
      sendQuestLogPacketS2C248(session, 0, world);
      return true;
    }

    // C->S 312 (`0x005BF2CB` in `CGachaponDlg` `"BasketDlgDefault00"`):
    //  - 9 bytes `[u8 localIdx, u32 ticketShopItemId, u32 basketId]`: Spin Gachapon / Mystery Basket -> `S->C 257` (`0x005C23DB`)!
    //  - 0 bytes `[]`: Query Quest / Basket List -> `S->C 258` (`0x005C261E`)
    case 312: {
      if (!session.primaryAccount) return true;
      if (r.remaining >= 9) {
        /* localIdx */ r.readU8();
        const ticketShopItemId = r.readU32();
        const basketId = r.readU32();

        const catalog = world.db.getShopCatalog();
        const acct = world.db.getAccountByUid(session.primaryAccount.uid);
        if (!acct || catalog.length === 0) {
          const pErr = new PacketWriter(257);
          pErr.writeU8(0); // "ErrorBuying"
          session.sendPacket(pErr);
          return true;
        }

        // Consume a matching ticket item if owned; otherwise deduct 2,000 Lucci per Gachapon capsule spin
        const owned = world.db.getUserItems(acct.uid);
        const ticketDef = catalog.find((c) => c.shopItemId === ticketShopItemId);
        const ticketOwned = ticketDef ? owned.find((it) => it.itemCode === ticketDef.itemCode) : undefined;

        if (ticketOwned) {
          world.db.consumeUserItem(acct.uid, ticketOwned.itemUid, 1);
        } else if (acct.lucci >= 2000) {
          world.db.addCurrency(acct.uid, -2000, 0, 50);
        } else {
          const pErr = new PacketWriter(257);
          pErr.writeU8(0); // "ErrorBuying"
          session.sendPacket(pErr);
          return true;
        }

        const prizeIdx = (acct.uid + basketId + Math.floor(Date.now() / 7)) % catalog.length;
        const prizeDef = catalog[prizeIdx]!;
        const expireUnix =
          prizeDef.durationDays > 0 ? Math.floor(Date.now() / 1000) + prizeDef.durationDays * 86400 : 0;
        world.db.grantUserItem(
          acct.uid,
          prizeDef.category,
          prizeDef.itemCode,
          prizeDef.defaultCount,
          expireUnix,
          `樂爆魔幻籃 #${basketId} 大獎`,
          0,
        );

        const singleShopItem: FxStockShopItem = {
          shopItemId: prizeDef.shopItemId,
          category: prizeDef.category,
          itemName: prizeDef.itemCode,
          assetCodeId: prizeDef.shopItemId,
          bonusOrCount: prizeDef.defaultCount,
          description: prizeDef.displayName,
          priceCash: prizeDef.priceCash,
          priceLucci: prizeDef.priceLucci,
          durationDays: prizeDef.durationDays,
          flags: 1,
        };
        const itemContainer = buildSingleShopItemSmartStream(singleShopItem).toContainer(false);

        // Verified in `CA.exe.c` (`0x005C23DB`):
        // `[u8(1), u32 consumedTicketShopItemId, str congratsMsg, SmartStream(ShopItem), u32(bonusCnt + 1), bonusCnt × [u32 shopItemId, u32 qty]]`
        const p257 = new PacketWriter(257);
        p257.writeU8(1);
        p257.writeU32(ticketShopItemId || prizeDef.shopItemId);
        p257.writeStr(`恭喜抽中【${prizeDef.displayName}】！`);
        p257.writeSmartStream(itemContainer);
        p257.writeU32(2); // i_1 = sub_697580(a2) - 1 == 1 bonus entry!
        p257.writeU32(prizeDef.shopItemId);
        p257.writeU32(prizeDef.defaultCount);
        session.sendPacket(p257);

        // Broadcast `S->C 58` (`0x004A8537` `"GachaponItemPrize%d"` / `"BasketItemPrize%d"`) server-wide!
        const jackpotPkt = buildGachaponJackpotBroadcastPacketS2C58(
          ticketShopItemId || prizeDef.shopItemId,
          prizeDef.shopItemId,
          acct.nickname,
          prizeDef.displayName,
        );
        for (const onlineSess of world.sessions.values()) {
          if (onlineSess.primaryAccount && onlineSess.stageId !== StageId.Login) {
            onlineSess.sendPacket(jackpotPkt);
          }
        }

        sendBalanceAndInventorySync(session, world);
        return true;
      }

      const quests = world.db.ensureUserQuests(session.primaryAccount.uid);
      const p258 = new PacketWriter(258);
      p258.writeU32(quests.length);
      for (const q of quests) {
        p258.writeU32(q.questId);
        p258.writeU32(q.claimed ? q.target : q.progress);
        p258.writeU32(q.target);
        p258.writeStr(q.title);
      }
      session.sendPacket(p258);
      return true;
    }

    // C->S 313 / 314 / 315 (`CGachaponDlg` `0x005C279C` & Quest Claim):
    //  - `313 []`: Open `"BasketDlgDefault00"` -> `S->C 258` (`0x005C261E` Basket Pools)
    //  - `313 [u32 questId]` (4B): Claim Quest Reward -> `S->C 259` (`0x005C0289`)
    //  - `314 [u8 localIdx]` / `315 [u32 basketId, u8 localIdx]`: Preview Basket Prize Pool -> `S->C 259` (`0x005C0289`)
    case 313:
    case 314:
    case 315: {
      if (!session.primaryAccount) return true;

      if (opcode === 313 && r.remaining === 0) {
        const catalog = world.db.getShopCatalog();
        const ticketId = catalog[0]?.shopItemId ?? 1001;
        const p258 = new PacketWriter(258);
        p258.writeU32(2);
        p258.writeU32(1);
        p258.writeU32(ticketId);
        p258.writeU32(2000);
        p258.writeStr("黃金樂爆魔幻籃");
        p258.writeU32(2);
        p258.writeU32(ticketId);
        p258.writeU32(2000);
        p258.writeStr("夢幻造型轉蛋機");
        session.sendPacket(p258);
        return true;
      }

      if (opcode === 314 || (opcode === 315 && r.remaining >= 5)) {
        if (opcode === 315) {
          const basketId = r.readU32();
          const localIdx = r.readU8();
          session.lastGachaponPreview = { itemIdx: basketId, slot: localIdx };
        } else if (r.remaining >= 1) {
          const localIdx = r.readU8();
          session.lastGachaponPreview = { itemIdx: 1, slot: localIdx };
        }
        const catalog = world.db.getShopCatalog().slice(0, 6);
        const p259 = new PacketWriter(259);
        p259.writeU32(catalog.length);
        for (const c of catalog) {
          p259.writeU32(c.shopItemId);
          p259.writeU32(c.defaultCount);
        }
        session.sendPacket(p259);
        return true;
      }

      const questId = r.remaining >= 4 ? r.readU32() : 101;
      const res = world.db.claimQuestReward(session.primaryAccount.uid, questId);
      if (res.ok && res.account) {
        session.accounts[0] = res.account;
        sendBalanceAndInventorySync(session, world);
      }
      // Verified in CA.exe.c (`0x005C0289`): `[u32 rewardCnt, rewardCnt × [u32 rewardId, u32 amount]]`!
      const p259 = new PacketWriter(259);
      if (!res.ok) {
        p259.writeU32(0);
      } else {
        const rewards: Array<[number, number]> = [];
        if (res.rewardLucci > 0) rewards.push([1, res.rewardLucci]);
        if (res.rewardExp > 0) rewards.push([2, res.rewardExp]);
        p259.writeU32(rewards.length);
        for (const [rId, rAmt] of rewards) {
          p259.writeU32(rId);
          p259.writeU32(rAmt);
        }
      }
      session.sendPacket(p259);
      return true;
    }

    // C->S 290 (`0x0053DEEA` in `CUserInfoDlg`): Query Target Player 3D Paperdoll Avatar & Match Record
    // -> `S->C 221` (`0x0053E0E5` + `0x0049D0A6` + `0x0049BE1B`)
    case 290: {
      const targetName = r.remaining >= 2 ? r.readStr() : "";
      const targetAcct =
        world.db.getAccountByNickname(targetName) ??
        world.db.getAccountByLoginId(targetName) ??
        session.primaryAccount;
      if (!targetAcct) return true;

      const equipped = world.db.getEquippedItems(targetAcct.uid);
      const p221 = new PacketWriter(221);
      // 1. `sub_49BE1B`: `[u8 propCnt(2), [u8(0), u16(defaultBomber)], [u8(1), u16(sex)]]`
      p221.writeU8(2);
      p221.writeU8(0);
      p221.writeU16(targetAcct.defaultBomber);
      p221.writeU8(1);
      p221.writeU16(targetAcct.sex);
      // 2. `u16 level`, `u8 hasCouple` (`"AutoEmotionCouple"` if != 0)
      p221.writeU16(targetAcct.level);
      p221.writeU8(targetAcct.couplePartnerUid > 0 ? 1 : 0);
      // 3. `u16 equipCount` + `equipCount × u32 shopItemId` (`sub_49CF2B`)
      p221.writeU16(equipped.length);
      for (const eq of equipped) {
        p221.writeU32(world.assets.resolveShopItemId(eq.itemCode));
      }
      // 4. `u16 extraCount` (`sub_49D06F`)
      p221.writeU16(0);
      // 5. `u32 wins`, `u32 lossesAndDraws` (`sub_53E0E5`: `total = wins + lossesAndDraws`)
      p221.writeU32(targetAcct.wins);
      p221.writeU32(targetAcct.losses + targetAcct.draws);
      session.sendPacket(p221);
      return true;
    }

    // C->S 319 (`BtUserMarket` Button ID `30` -> `0x004BC642`): Request Enter Free Market Stage (`Stage 20`)
    // -> `S->C 269 [u8 ok]` (`1` = calls `sub_5AAA5C(..., 20)` `CUserMarketStage`; `0` = `"UMCannotConnectToUserMarket"`)
    case 319: {
      if (!session.primaryAccount) return true; // stage lifecycle, see C->S 316
      session.stageId = StageId.UserMarket;
      const p269 = new PacketWriter(269);
      p269.writeU8(1);
      session.sendPacket(p269);
      return true;
    }

    // C->S 292 (`0x005495CD` `CMyPageDialog`): Save Player Profile Bio `[u8 localPlayerIdx, str bioText]`
    case 292: {
      if (!session.primaryAccount) return true;
      const lp = r.remaining >= 1 ? r.readU8() : 0;
      const bio = r.remaining >= 2 ? r.readStr() : "";
      const targetAcct = session.accounts[lp] ?? session.primaryAccount;
      const updated = world.db.updateAccountBio(targetAcct.uid, bio);
      if (updated) {
        session.accounts[lp < session.accounts.length ? lp : 0] = updated;
        const p222 = new PacketWriter(222);
        p222.writeStr(updated.bioText ?? bio);
        session.sendPacket(p222);
      }
      return true;
    }

    // C->S 293 (`0x0053DEEA` in `CUserInfoDlg`): Query Target Player Profile Bio / Guild & Couple Signature
    // -> `S->C 222` (`0x0053EC90`: `[str bioText]`)
    case 293: {
      const targetName = r.remaining >= 2 ? r.readStr() : "";
      const targetAcct =
        world.db.getAccountByNickname(targetName) ??
        world.db.getAccountByLoginId(targetName) ??
        session.primaryAccount;
      if (!targetAcct) return true;

      const guildTag = targetAcct.guildName ? `公會【${targetAcct.guildName}】 ` : "";
      const coupleTag = targetAcct.couplePartnerName ? `伴侶【${targetAcct.couplePartnerName}】 ` : "";
      const statsSummary = `${guildTag}${coupleTag}天梯 ${targetAcct.ladderPoint} 分 (${targetAcct.wins}勝/${targetAcct.losses}敗)`;
      const bio = targetAcct.bioText ? `${targetAcct.bioText} ｜ ${statsSummary}` : statsSummary;
      const p222 = new PacketWriter(222);
      p222.writeStr(bio);
      session.sendPacket(p222);
      return true;
    }

    // C->S 289 (`0x00549904` `CMyPageDialogBase` `[str targetNick]` OR Megaphone Loudspeaker):
    //  - When `str` matches an existing player nickname/loginId (`0x00549904`): opens MyPage -> sends `S->C 224` + `S->C 248` (`"OnShowQuest"`).
    //  - Otherwise (`[u8 lp, u32 itemUid, str msg]` or `[str megMsg]`): broadcasts Cross-Channel Megaphone `S->C 77` (`0x004A9245`).
    case 289: {
      if (!session.primaryAccount) return true;
      let strArg = "";
      let itemUid = 0;
      if (r.remaining >= 6 && r.peekU8() <= 1) {
        /* localIdx */ r.readU8();
        itemUid = r.readU32();
        strArg = r.remaining >= 2 ? r.readStr() : "";
      } else if (r.remaining >= 2) {
        strArg = r.readStr();
      }
      if (!strArg.trim()) return true;

      if (itemUid === 0) {
        const myPageTarget =
          world.db.getAccountByNickname(strArg.trim()) ?? world.db.getAccountByLoginId(strArg.trim());
        if (myPageTarget) {
          // `0x00549904` (`CMyPageDialogBase` / `CUserPageDialog` Init):
          // emit `S->C 224` (`0x00546C6B`) + `S->C 220` (`0x00544049` 73×155 Live Paperdoll!) + `S->C 248` (`"OnShowQuest"`)
          sendShopLoginResultS2C224(session, world);
          const equippedShopIds = world.db
            .getEquippedItems(myPageTarget.uid)
            .map((eq) => world.assets.resolveShopItemId(eq.itemCode));
          session.sendPacket(buildUserPagePaperdollPacketS2C220(myPageTarget, equippedShopIds));
          const quests = [...world.db.ensureUserQuests(myPageTarget.uid)].sort((a, b) => b.questId - a.questId);
          const activeQuest = quests.find((q) => !q.claimed) ?? quests[0];
          const p248 = new PacketWriter(248);
          p248.writeU8(0);
          p248.writeU32(activeQuest?.questId ?? 101);
          p248.writeU32(quests.length);
          for (let i = 0; i < quests.length; i++) {
            const q = quests[i]!;
            const rec = new Uint8Array(28);
            const dv = new DataView(rec.buffer);
            dv.setUint32(0, q.questId, true);
            dv.setUint32(4, q.claimed ? q.target : q.progress, true);
            dv.setUint32(8, q.target, true);
            dv.setUint32(12, q.rewardLucci, true);
            dv.setUint32(16, q.rewardExp, true);
            dv.setUint32(20, q.claimed ? 1 : 0, true);
            dv.setUint32(24, i + 1, true);
            p248.writeRaw(rec);
          }
          session.sendPacket(p248);
          return true;
        }
      }

      if (itemUid > 0) {
        world.db.consumeUserItem(session.primaryAccount.uid, itemUid, 1);
      } else {
        const owned = world.db
          .getUserItems(session.primaryAccount.uid)
          .find((it) => it.itemCode.toLowerCase().includes("mega") || it.itemCode.toLowerCase().includes("speaker"));
        if (owned) {
          world.db.consumeUserItem(session.primaryAccount.uid, owned.itemUid, 1);
        } else {
          world.db.addCurrency(session.primaryAccount.uid, -500, 0, 0);
        }
      }
      sendBalanceAndInventorySync(session, world);
      world.broadcastMegaphone(session.primaryAccount.nickname, strArg, 1);
      return true;
    }

    // C->S 337 has a shop audit form and a sanction form. Both are ignored:
    // the audit form was already a no-op; the sanction branch previously used
    // vipFlag as GM authorization even though new accounts default to 1. It
    // must stay disabled until trustworthy admin roles are implemented.
    case 337:
      return true;

    // C->S 16 (`0x004AD690`): Find User (`/where` / `[str targetNickname]`) -> S->C 71 (`0x004ACB63`)
    case 16: {
      const targetName = r.remaining >= 2 ? r.readStr() : "";
      const targetAcct = world.db.getAccountByNickname(targetName) ?? world.db.getAccountByLoginId(targetName);
      const targetSess = targetAcct ? world.sessionsByUid.get(targetAcct.uid) : undefined;
      const chCfg = targetSess
        ? world.config.channels.find((c) => c.id === targetSess.channelId)
        : undefined;
      const targetRoom =
        targetSess && targetSess.roomNo > 0
          ? world.roomsByChannel.get(targetSess.channelId)?.get(targetSess.roomNo)
          : undefined;
      const p71 = buildFindUserPacketS2C71(targetAcct, {
        online: !!targetSess,
        inLoginStage: targetSess?.stageId === StageId.Login || targetSess?.stageId === StageId.SelectServer,
        inShop: targetSess?.stageId === StageId.Shop || !!targetSess?.shopTunnelOpen,
        inGame: targetSess?.stageId === StageId.Game || !!targetRoom?.inGame,
        channelName: chCfg?.name ?? (targetSess ? `頻道 ${targetSess.channelId}` : ""),
        roomNo: targetSess?.roomNo ?? 0,
        roomTitle: targetRoom?.title ?? "",
      });
      session.sendPacket(p71);
      return true;
    }

    // C->S 20 (`0x004AE020`): Direct Whisper (`[str targetNickname, str message]`) -> S->C 23 (`0x004A8727`) / S->C 24 (`0x004AE106`)
    case 20: {
      if (!session.primaryAccount) return true;
      const targetName = r.remaining >= 2 ? r.readStr() : "";
      const whisperMsg = r.remaining >= 2 ? r.readStr() : "";
      const targetAcct = world.db.getAccountByNickname(targetName) ?? world.db.getAccountByLoginId(targetName);
      const targetSess = targetAcct ? world.sessionsByUid.get(targetAcct.uid) : undefined;
      if (targetSess && whisperMsg) {
        // S->C 23 (`0x004A8727`): `[str "${senderNickname} : ${whisperMsg}"]`
        const p23 = new PacketWriter(23);
        p23.writeStr(`${session.primaryAccount.nickname} : ${whisperMsg}`);
        targetSess.sendPacket(p23);
      } else {
        // S->C 24 (`0x004AE106`): `[u8(0), str targetNickname]` -> `"NotInSameChannel"`
        const p24 = new PacketWriter(24);
        p24.writeU8(0);
        p24.writeStr(targetName);
        session.sendPacket(p24);
      }
      return true;
    }

    // C->S 66:
    //  - Real client (`CStage::sub_4BABA0` `0x004BABA0`): Double-click user in Lobby/Buddy/Messenger
    //    `[str targetNick, u8 mode]` -> expects `S->C 70` (`buildUserInfoResultPacketS2C70` `0x004A3F8E`)!
    //  - Buddy group tab query (`[str groupOrFilter, u8 pageIdx]`) -> `S->C 66` (`0x004A51B5`)!
    case 66: {
      const targetOrGroup = r.remaining >= 2 ? r.readStr() : "";
      const pageIdx = r.remaining >= 1 ? r.readU8() : 0;
      if (targetOrGroup.length > 0) {
        const targetAcct = world.db.getAccountByNickname(targetOrGroup);
        if (targetAcct) {
          const targetSess = world.sessionsByUid.get(targetAcct.uid);
          const inShop =
            targetSess?.stageId === StageId.Shop ||
            targetSess?.stageId === StageId.UserMarket ||
            !!targetSess?.shopTunnelOpen;
          session.sendPacket(
            buildUserInfoResultPacketS2C70(targetAcct, {
              online: !!targetSess,
              channelId: targetSess?.channelId ?? 0,
              roomNo: targetSess?.roomNo ?? 0,
              inShop,
            }),
          );
        }
      }
      sendFriendRosterS2C66(session, world, pageIdx);
      return true;
    }

    // C->S 286: Open Gift Box / Use Consumable Item in MyRoom (`[u32 itemUid]`)
    case 286: {
      if (!session.primaryAccount || r.remaining < 4) return true;
      const itemUid = r.readU32();
      const consumed = world.db.consumeUserItem(session.primaryAccount.uid, itemUid, 1);
      if (consumed.ok) {
        // Reward Lucci bonus + sync inventory (`S->C 197`, `S->C 16`, `S->C 232`)
        const updated = world.db.addCurrency(session.primaryAccount.uid, 1000, 0, 0);
        if (updated) session.accounts[0] = updated;
        sendBalanceAndInventorySync(session, world);
      }
      return true;
    }

    // C->S 284 (`CNexonClubDlg` Guild Portal): Sync current Guild Roster (`S->C 243` `sub_op == 15`) if in a guild
    case 284: {
      if (session.primaryAccount && session.primaryAccount.guildId > 0) {
        const members = world.db.getGuildMembers(session.primaryAccount.guildId);
        const p243 = new PacketWriter(243);
        p243.writeU8(15);
        p243.writeU8(members.length);
        for (const m of members) {
          p243.writeU32(m.account.uid);
          p243.writeStr(m.account.nickname);
          p243.writeStr(m.gradeIdx === 0 ? "公會長" : "一般會員");
          p243.writeU16(m.account.grade);
          p243.writeU16(m.account.wins & 0xffff);
          p243.writeU16(m.account.draws & 0xffff);
          p243.writeU16(m.account.losses & 0xffff);
          p243.writeU8(world.sessionsByUid.has(m.account.uid) ? 1 : 0);
        }
        session.sendPacket(p243);
      }
      return true;
    }

    // C->S 294 (`0x004C135B` in `CLobbyStage`): Query Pending Grade / Ladder Promotion Notice -> `S->C 241` (`0x004C5FB4`)!
    case 294: {
      if (session.pendingGradeNotice) {
        const gn = session.pendingGradeNotice;
        session.pendingGradeNotice = null;
        session.sendPacket(
          buildGradeNoticePacketS2C241(
            gn.title,
            gn.newGrade,
            gn.prevGrade,
            gn.totalExp,
            gn.gradeDelta,
            gn.ladderPoint,
            gn.ladderDelta,
            gn.bonusLucci,
          ),
        );
      }
      return true;
    }

    // C->S 310 (`"GiveDelivered"` Gift Notification Ack `[u8 localIdx]`): Mark gift delivery dialog acknowledged
    case 310: {
      /* localIdx */ if (r.remaining >= 1) r.readU8();
      session.giftNoticeAcked = true;
      return true;
    }

    // C->S 338 (`[]`): Client Stage Transition / Session Telemetry Heartbeat
    case 338: {
      session.lastStageTelemetryAtMs = Date.now();
      return true;
    }

    default:
      return false;
  }
}
