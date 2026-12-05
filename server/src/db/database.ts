import { Database } from "bun:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import type {
  AccountModel,
  CouponRecord,
  FriendModel,
  GuildModel,
  MailModel,
  MarketListing,
  ShopCatalogItem,
  TradeLogRecord,
  UserItem,
} from "../models/types.ts";

function hashPassword(pw: string): string {
  const hasher = new Bun.CryptoHasher("sha256");
  hasher.update("BnB_TW_V22_Salt:" + pw);
  return hasher.digest("hex");
}

export class GameDatabase {
  public readonly db: Database;

  constructor(sqlitePath: string) {
    if (sqlitePath !== ":memory:") {
      mkdirSync(dirname(sqlitePath), { recursive: true });
    }
    this.db = new Database(sqlitePath, { create: true });
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA synchronous = NORMAL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS accounts (
        uid INTEGER PRIMARY KEY AUTOINCREMENT,
        login_id TEXT NOT NULL UNIQUE COLLATE NOCASE,
        nickname TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash TEXT NOT NULL,
        sex INTEGER NOT NULL DEFAULT 0,
        level INTEGER NOT NULL DEFAULT 1,
        grade INTEGER NOT NULL DEFAULT 1,
        exp INTEGER NOT NULL DEFAULT 0,
        lucci INTEGER NOT NULL DEFAULT 50000,
        cash INTEGER NOT NULL DEFAULT 10000,
        bonus_pt INTEGER NOT NULL DEFAULT 1000,
        wins INTEGER NOT NULL DEFAULT 0,
        draws INTEGER NOT NULL DEFAULT 0,
        losses INTEGER NOT NULL DEFAULT 0,
        ladder_point INTEGER NOT NULL DEFAULT 1000,
        default_bomber INTEGER NOT NULL DEFAULT 0,
        vip_flag INTEGER NOT NULL DEFAULT 1,
        guild_id INTEGER NOT NULL DEFAULT 0,
        couple_partner_uid INTEGER NOT NULL DEFAULT 0,
        couple_ring_type INTEGER NOT NULL DEFAULT 0,
        banned_until INTEGER NOT NULL DEFAULT 0,
        bio_text TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL DEFAULT (unixepoch())
      );

      CREATE TABLE IF NOT EXISTS user_items (
        item_uid INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_uid INTEGER NOT NULL REFERENCES accounts(uid) ON DELETE CASCADE,
        category INTEGER NOT NULL,
        item_code TEXT NOT NULL,
        count INTEGER NOT NULL DEFAULT 1,
        expire_unix INTEGER NOT NULL DEFAULT 0,
        attr_flag INTEGER NOT NULL DEFAULT 0,
        memo TEXT NOT NULL DEFAULT '',
        durability INTEGER NOT NULL DEFAULT 100,
        equipped_slot INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS idx_user_items_owner ON user_items(owner_uid);

      CREATE TABLE IF NOT EXISTS friends (
        owner_uid INTEGER NOT NULL REFERENCES accounts(uid) ON DELETE CASCADE,
        friend_uid INTEGER NOT NULL REFERENCES accounts(uid) ON DELETE CASCADE,
        group_name TEXT NOT NULL DEFAULT '一般好友',
        created_at INTEGER NOT NULL DEFAULT (unixepoch()),
        PRIMARY KEY (owner_uid, friend_uid)
      );

      CREATE TABLE IF NOT EXISTS guilds (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        description TEXT NOT NULL DEFAULT '',
        notice TEXT NOT NULL DEFAULT '',
        master_uid INTEGER NOT NULL,
        master_name TEXT NOT NULL,
        mark INTEGER NOT NULL DEFAULT 1,
        points INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL DEFAULT (unixepoch())
      );

      CREATE TABLE IF NOT EXISTS guild_members (
        guild_id INTEGER NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
        user_uid INTEGER NOT NULL UNIQUE REFERENCES accounts(uid) ON DELETE CASCADE,
        grade_idx INTEGER NOT NULL DEFAULT 0,
        joined_at INTEGER NOT NULL DEFAULT (unixepoch())
      );

      CREATE TABLE IF NOT EXISTS mails (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender_name TEXT NOT NULL,
        receiver_uid INTEGER NOT NULL REFERENCES accounts(uid) ON DELETE CASCADE,
        message TEXT NOT NULL,
        created_at INTEGER NOT NULL DEFAULT (unixepoch()),
        is_read INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS shop_catalog (
        shop_item_id INTEGER PRIMARY KEY,
        item_code TEXT NOT NULL,
        display_name TEXT NOT NULL,
        category INTEGER NOT NULL,
        price_lucci INTEGER NOT NULL,
        price_cash INTEGER NOT NULL,
        duration_days INTEGER NOT NULL,
        default_count INTEGER NOT NULL DEFAULT 1
      );

      CREATE TABLE IF NOT EXISTS market_listings (
        listing_uid INTEGER PRIMARY KEY AUTOINCREMENT,
        seller_uid INTEGER NOT NULL,
        seller_name TEXT NOT NULL,
        item_uid INTEGER NOT NULL,
        item_code TEXT NOT NULL,
        category INTEGER NOT NULL DEFAULT 1,
        count INTEGER NOT NULL DEFAULT 1,
        price_lucci INTEGER NOT NULL,
        sold INTEGER NOT NULL DEFAULT 0,
        settled INTEGER NOT NULL DEFAULT 0,
        buyer_uid INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL DEFAULT (unixepoch())
      );

      CREATE TABLE IF NOT EXISTS match_history (
        match_id INTEGER PRIMARY KEY AUTOINCREMENT,
        room_no INTEGER NOT NULL,
        map_id INTEGER NOT NULL,
        map_name TEXT NOT NULL,
        game_mode INTEGER NOT NULL,
        winner_team INTEGER NOT NULL,
        duration_ms INTEGER NOT NULL,
        played_at INTEGER NOT NULL DEFAULT (unixepoch())
      );

      CREATE TABLE IF NOT EXISTS user_quests (
        owner_uid INTEGER NOT NULL REFERENCES accounts(uid) ON DELETE CASCADE,
        quest_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        progress INTEGER NOT NULL DEFAULT 0,
        target INTEGER NOT NULL DEFAULT 1,
        reward_lucci INTEGER NOT NULL DEFAULT 1000,
        reward_exp INTEGER NOT NULL DEFAULT 100,
        claimed INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (owner_uid, quest_id)
      );

      CREATE TABLE IF NOT EXISTS trade_logs (
        trade_id INTEGER PRIMARY KEY AUTOINCREMENT,
        trader_a_uid INTEGER NOT NULL,
        trader_a_nick TEXT NOT NULL,
        trader_b_uid INTEGER NOT NULL,
        trader_b_nick TEXT NOT NULL,
        lucci_from_a INTEGER NOT NULL DEFAULT 0,
        lucci_from_b INTEGER NOT NULL DEFAULT 0,
        tax_lucci INTEGER NOT NULL DEFAULT 0,
        items_from_a_cnt INTEGER NOT NULL DEFAULT 0,
        items_from_b_cnt INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL DEFAULT (unixepoch())
      );

      CREATE TABLE IF NOT EXISTS coupons (
        code TEXT PRIMARY KEY COLLATE NOCASE,
        reward_shop_item_id INTEGER NOT NULL DEFAULT 1003,
        reward_qty INTEGER NOT NULL DEFAULT 1,
        reward_lucci INTEGER NOT NULL DEFAULT 10000,
        valid_days INTEGER NOT NULL DEFAULT 30,
        max_uses INTEGER NOT NULL DEFAULT 1000,
        used_count INTEGER NOT NULL DEFAULT 0,
        memo TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL DEFAULT (unixepoch())
      );

      CREATE TABLE IF NOT EXISTS coupon_redemptions (
        code TEXT NOT NULL COLLATE NOCASE,
        account_uid INTEGER NOT NULL REFERENCES accounts(uid) ON DELETE CASCADE,
        redeemed_at INTEGER NOT NULL DEFAULT (unixepoch()),
        PRIMARY KEY (code, account_uid)
      );

      CREATE TABLE IF NOT EXISTS player_reports (
        report_id INTEGER PRIMARY KEY AUTOINCREMENT,
        reporter_uid INTEGER NOT NULL,
        target_nickname TEXT NOT NULL,
        sanction_code INTEGER NOT NULL DEFAULT 1021,
        period_days INTEGER NOT NULL DEFAULT 1,
        reason TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL DEFAULT (unixepoch())
      );
    `);

    // Safe migration for pre-existing SQLite DB files
    const acctCols = this.db.query("PRAGMA table_info(accounts)").all() as Array<{ name: string }>;
    if (!acctCols.some((c) => c.name === "bio_text")) {
      this.db.exec("ALTER TABLE accounts ADD COLUMN bio_text TEXT NOT NULL DEFAULT '';");
    }

    // Seed official TW BnB starter coupon codes if table is empty
    const couponCnt = (this.db.query("SELECT COUNT(*) AS cnt FROM coupons").get() as { cnt: number }).cnt;
    if (couponCnt === 0) {
      const seedStmt = this.db.prepare(`
        INSERT OR IGNORE INTO coupons (code, reward_shop_item_id, reward_qty, reward_lucci, valid_days, max_uses, memo)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `);
      seedStmt.run("TWBNB2026", 1003, 1, 10000, 30, 9999, "台灣爆爆王 v22 開服慶典序號");
      seedStmt.run("WELCOME888", 1004, 20, 8888, 0, 9999, "新手衝等補給包");
      seedStmt.run("VIPGIFT22", 1006, 1, 20000, 90, 500, "天使羽翼皇家禮包");
    }
  }

  public seedShopCatalog(avatarCodes: string[]): void {
    const existing = this.db.query("SELECT COUNT(*) AS cnt FROM shop_catalog").get() as { cnt: number };
    if (existing.cnt > 0) return;

    const defaults: ShopCatalogItem[] = [
      {
        shopItemId: 1001,
        itemCode: avatarCodes[0] ?? "h0001",
        displayName: "經典水球帽",
        category: 1,
        priceLucci: 1500,
        priceCash: 30,
        durationDays: 30,
        defaultCount: 1,
      },
      {
        shopItemId: 1002,
        itemCode: avatarCodes[1] ?? "c0001",
        displayName: "藍寶戰鬥服",
        category: 2,
        priceLucci: 2000,
        priceCash: 45,
        durationDays: 30,
        defaultCount: 1,
      },
      {
        shopItemId: 1003,
        itemCode: avatarCodes[2] ?? "b0001",
        displayName: "夢幻泡泡水球",
        category: 4,
        priceLucci: 3000,
        priceCash: 60,
        durationDays: 30,
        defaultCount: 1,
      },
      {
        shopItemId: 1004,
        itemCode: "needle",
        displayName: "救命針組合包",
        category: 20,
        priceLucci: 500,
        priceCash: 10,
        durationDays: 0,
        defaultCount: 20,
      },
      {
        shopItemId: 1005,
        itemCode: "shield",
        displayName: "無敵防護盾",
        category: 20,
        priceLucci: 800,
        priceCash: 15,
        durationDays: 0,
        defaultCount: 10,
      },
      {
        shopItemId: 1006,
        itemCode: avatarCodes[3] ?? "w0001",
        displayName: "天使羽翼背飾",
        category: 5,
        priceLucci: 5000,
        priceCash: 90,
        durationDays: 90,
        defaultCount: 1,
      },
      {
        shopItemId: 1007,
        itemCode: "Shop/EmotSmile",
        displayName: "陽光微笑表情",
        category: 3,
        priceLucci: 1200,
        priceCash: 25,
        durationDays: 30,
        defaultCount: 1,
      },
      {
        shopItemId: 1008,
        itemCode: "pet_panda",
        displayName: "圓滾滾熊貓寵物",
        category: 11,
        priceLucci: 6800,
        priceCash: 120,
        durationDays: 30,
        defaultCount: 1,
      },
      {
        shopItemId: 1009,
        itemCode: "Item/BgStar",
        displayName: "星夜極光背景",
        category: 6,
        priceLucci: 2800,
        priceCash: 50,
        durationDays: 30,
        defaultCount: 1,
      },
      {
        shopItemId: 1010,
        itemCode: "Item/ItemSpeaker",
        displayName: "全服擴音大聲公",
        category: 20,
        priceLucci: 1000,
        priceCash: 20,
        durationDays: 0,
        defaultCount: 10,
      },
      {
        shopItemId: 1011,
        itemCode: "super_room_pass",
        displayName: "超級室長特權券",
        category: 9,
        priceLucci: 4500,
        priceCash: 80,
        durationDays: 30,
        defaultCount: 1,
      },
      {
        shopItemId: 1012,
        itemCode: avatarCodes[4] ?? "a0001",
        displayName: "皇家星耀光環",
        category: 16,
        priceLucci: 5500,
        priceCash: 100,
        durationDays: 30,
        defaultCount: 1,
      },
    ];

    const stmt = this.db.prepare(`
      INSERT INTO shop_catalog (shop_item_id, item_code, display_name, category, price_lucci, price_cash, duration_days, default_count)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const tx = this.db.transaction((items: ShopCatalogItem[]) => {
      for (const it of items) {
        stmt.run(
          it.shopItemId,
          it.itemCode,
          it.displayName,
          it.category,
          it.priceLucci,
          it.priceCash,
          it.durationDays,
          it.defaultCount,
        );
      }
    });
    tx(defaults);
  }

  private mapAccountRow(row: Record<string, unknown>): AccountModel {
    const guildId = Number(row.guild_id ?? 0);
    let guildName = "";
    let guildMark = 0;
    if (guildId > 0) {
      const g = this.db.query("SELECT name, mark FROM guilds WHERE id = ?").get(guildId) as
        | { name: string; mark: number }
        | null;
      if (g) {
        guildName = g.name;
        guildMark = g.mark;
      }
    }
    const partnerUid = Number(row.couple_partner_uid ?? 0);
    let partnerName = "";
    if (partnerUid > 0) {
      const p = this.db.query("SELECT nickname FROM accounts WHERE uid = ?").get(partnerUid) as
        | { nickname: string }
        | null;
      if (p) partnerName = p.nickname;
    }

    return {
      uid: Number(row.uid),
      loginId: String(row.login_id),
      nickname: String(row.nickname),
      passwordHash: String(row.password_hash),
      sex: Number(row.sex),
      level: Number(row.level),
      grade: Number(row.grade),
      exp: Number(row.exp),
      lucci: Number(row.lucci),
      cash: Number(row.cash),
      bonusPt: Number(row.bonus_pt),
      wins: Number(row.wins),
      draws: Number(row.draws),
      losses: Number(row.losses),
      ladderPoint: Number(row.ladder_point),
      defaultBomber: Number(row.default_bomber),
      vipFlag: Number(row.vip_flag),
      guildId,
      guildName,
      guildMark,
      couplePartnerUid: partnerUid,
      couplePartnerName: partnerName,
      coupleRingType: Number(row.couple_ring_type ?? 0),
      bannedUntil: Number(row.banned_until ?? 0),
      bioText: String(row.bio_text ?? ""),
    };
  }

  public updateAccountBio(uid: number, bioText: string): AccountModel | null {
    const clean = bioText.slice(0, 200);
    this.db.prepare("UPDATE accounts SET bio_text = ? WHERE uid = ?").run(clean, uid);
    return this.getAccountByUid(uid);
  }

  public getAccountByLoginId(loginId: string): AccountModel | null {
    const row = this.db.query("SELECT * FROM accounts WHERE login_id = ?").get(loginId) as Record<string, unknown> | null;
    return row ? this.mapAccountRow(row) : null;
  }

  public getAccountByUid(uid: number): AccountModel | null {
    const row = this.db.query("SELECT * FROM accounts WHERE uid = ?").get(uid) as Record<string, unknown> | null;
    return row ? this.mapAccountRow(row) : null;
  }

  public getAccountByNickname(nickname: string): AccountModel | null {
    const row = this.db.query("SELECT * FROM accounts WHERE nickname = ?").get(nickname) as Record<string, unknown> | null;
    return row ? this.mapAccountRow(row) : null;
  }

  public authenticateOrAutoCreate(
    loginId: string,
    password: string,
    autoRegister = true,
    starterCodes: string[] = ["needle", "shield"],
  ): { status: 0 | 1 | 2 | 4; account?: AccountModel } {
    const cleanId = loginId.trim();
    if (!cleanId) return { status: 2 };

    const existing = this.getAccountByLoginId(cleanId);
    const pwHash = hashPassword(password);
    const nowSec = Math.floor(Date.now() / 1000);

    if (!existing) {
      if (!autoRegister) return { status: 2 };
      this.db
        .prepare(`
          INSERT INTO accounts (login_id, nickname, password_hash, sex, level, grade, exp, lucci, cash, bonus_pt)
          VALUES (?, ?, ?, 0, 5, 3, 1200, 88000, 15000, 2000)
        `)
        .run(cleanId, cleanId, pwHash);
      const created = this.getAccountByLoginId(cleanId)!;
      // Grant starter items
      this.grantUserItem(created.uid, 20, starterCodes[0] ?? "needle", 30, 0, "新手禮包", 0);
      this.grantUserItem(created.uid, 20, starterCodes[1] ?? "shield", 15, 0, "新手禮包", 0);
      if (starterCodes[2]) {
        this.grantUserItem(created.uid, 1, starterCodes[2], 1, nowSec + 86400 * 365, "新手裝飾", 1);
      }
      return { status: 0, account: created };
    }

    if (existing.bannedUntil > nowSec) {
      return { status: 4 };
    }
    if (existing.passwordHash !== pwHash) {
      return { status: 1 };
    }
    return { status: 0, account: existing };
  }

  /**
   * Resolve the legacy channel handoff accounts as one database transaction.
   * This deliberately preserves the existing lookup/auto-registration behavior;
   * it does NOT authenticate the handoff. A missing, actively banned or
   * duplicate account rolls back all account and starter-item writes.
   */
  public resolveChannelHandoffAccounts(userIds: string[], autoRegister: boolean): AccountModel[] | null {
    if (userIds.length < 1 || userIds.length > 2) return null;
    const rejected = Symbol("incomplete channel handoff");
    const resolve = this.db.transaction(() => {
      const accounts: AccountModel[] = [];
      const seen = new Set<number>();
      const nowSec = Math.floor(Date.now() / 1000);
      for (const userId of userIds) {
        let acct = this.getAccountByNickname(userId) ?? this.getAccountByLoginId(userId);
        if (!acct) {
          acct = this.authenticateOrAutoCreate(userId, "channel_handoff", autoRegister).account ?? null;
        }
        if (!acct || acct.bannedUntil > nowSec || seen.has(acct.uid)) throw rejected;
        seen.add(acct.uid);
        accounts.push(acct);
      }
      return accounts;
    });
    try {
      return resolve();
    } catch (error) {
      if (error === rejected) return null;
      throw error;
    }
  }

  public registerNewAccount(
    loginId: string,
    password: string,
    nickname?: string,
    sex = 0,
    starterCodes: string[] = ["needle", "shield"],
  ): { status: 0 | 1 | 2; account?: AccountModel } {
    const cleanId = loginId.trim();
    if (!cleanId || cleanId.length > 32) {
      return { status: 2 };
    }
    const cleanNick = (nickname?.trim() || cleanId).slice(0, 32);
    if (this.getAccountByLoginId(cleanId) || this.getAccountByNickname(cleanNick)) {
      return { status: 1 };
    }
    const pwHash = hashPassword(password || "bnb1234");
    this.db
      .prepare(`
        INSERT INTO accounts (login_id, nickname, password_hash, sex, level, grade, exp, lucci, cash, bonus_pt)
        VALUES (?, ?, ?, ?, 1, 1, 0, 88000, 15000, 2000)
      `)
      .run(cleanId, cleanNick, pwHash, sex ? 1 : 0);
    const created = this.getAccountByLoginId(cleanId) ?? undefined;
    if (created) {
      this.grantUserItem(created.uid, 20, starterCodes[0] ?? "needle", 30, 0, "新手禮包", 0);
      this.grantUserItem(created.uid, 20, starterCodes[1] ?? "shield", 15, 0, "新手禮包", 0);
    }
    return { status: created ? 0 : 2, account: created };
  }

  public updateAccountPassword(loginIdOrNick: string, newPassword: string): boolean {
    const clean = loginIdOrNick.trim();
    if (!clean || !newPassword) return false;
    const acct = this.getAccountByLoginId(clean) ?? this.getAccountByNickname(clean);
    if (!acct) return false;
    const pwHash = hashPassword(newPassword);
    this.db.prepare("UPDATE accounts SET password_hash = ? WHERE uid = ?").run(pwHash, acct.uid);
    return true;
  }

  public getUserItems(ownerUid: number): UserItem[] {
    const rows = this.db
      .query("SELECT * FROM user_items WHERE owner_uid = ? ORDER BY item_uid ASC")
      .all(ownerUid) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      itemUid: Number(r.item_uid),
      category: Number(r.category),
      itemCode: String(r.item_code),
      count: Number(r.count),
      expireUnix: Number(r.expire_unix),
      attrFlag: Number(r.attr_flag),
      memo: String(r.memo),
      durability: Number(r.durability),
      equippedSlot: Number(r.equipped_slot),
    }));
  }

  public getEquippedItems(ownerUid: number): UserItem[] {
    return this.getUserItems(ownerUid).filter((it) => it.equippedSlot > 0 && it.equippedSlot <= 12);
  }

  public grantUserItem(
    ownerUid: number,
    category: number,
    itemCode: string,
    count: number,
    expireUnix: number,
    memo: string,
    equippedSlot = 0,
  ): UserItem {
    const res = this.db
      .prepare(`
        INSERT INTO user_items (owner_uid, category, item_code, count, expire_unix, attr_flag, memo, durability, equipped_slot)
        VALUES (?, ?, ?, ?, ?, 0, ?, 100, ?)
      `)
      .run(ownerUid, category, itemCode, count, expireUnix, memo, equippedSlot);
    const itemUid = Number(res.lastInsertRowid);
    return {
      itemUid,
      category,
      itemCode,
      count,
      expireUnix,
      attrFlag: 0,
      memo,
      durability: 100,
      equippedSlot,
    };
  }

  public setEquipState(ownerUid: number, updates: Array<{ itemUid: number; equippedSlot: number }>): UserItem[] {
    const tx = this.db.transaction(() => {
      this.db.prepare("UPDATE user_items SET equipped_slot = 0 WHERE owner_uid = ?").run(ownerUid);
      const upd = this.db.prepare(
        "UPDATE user_items SET equipped_slot = ? WHERE item_uid = ? AND owner_uid = ?",
      );
      for (const u of updates) {
        if (u.equippedSlot > 0 && u.equippedSlot <= 12) {
          upd.run(u.equippedSlot, u.itemUid, ownerUid);
        }
      }
    });
    tx();
    return this.getEquippedItems(ownerUid);
  }

  public setSingleEquipSlot(ownerUid: number, zeroBasedSlot: number, itemUid: number): UserItem[] {
    const dbSlot = zeroBasedSlot + 1;
    if (dbSlot < 1 || dbSlot > 12) return this.getEquippedItems(ownerUid);
    const tx = this.db.transaction(() => {
      this.db
        .prepare("UPDATE user_items SET equipped_slot = 0 WHERE owner_uid = ? AND equipped_slot = ?")
        .run(ownerUid, dbSlot);
      if (itemUid > 0) {
        this.db
          .prepare("UPDATE user_items SET equipped_slot = ? WHERE owner_uid = ? AND item_uid = ?")
          .run(dbSlot, ownerUid, itemUid);
      }
    });
    tx();
    return this.getEquippedItems(ownerUid);
  }

  public applyDirtyEquipBatch(
    ownerUid: number,
    changes: Array<{ equippedSlot: number; itemUid: number }>,
  ): UserItem[] {
    if (changes.length === 0) return this.getEquippedItems(ownerUid);
    const tx = this.db.transaction(() => {
      for (const ch of changes) {
        if (ch.equippedSlot <= 0) {
          this.db
            .prepare("UPDATE user_items SET equipped_slot = 0 WHERE owner_uid = ? AND item_uid = ?")
            .run(ownerUid, ch.itemUid);
        } else if (ch.equippedSlot >= 1 && ch.equippedSlot <= 12) {
          this.db
            .prepare("UPDATE user_items SET equipped_slot = 0 WHERE owner_uid = ? AND equipped_slot = ?")
            .run(ownerUid, ch.equippedSlot);
          if (ch.itemUid > 0) {
            this.db
              .prepare("UPDATE user_items SET equipped_slot = ? WHERE owner_uid = ? AND item_uid = ?")
              .run(ch.equippedSlot, ownerUid, ch.itemUid);
          }
        }
      }
    });
    tx();
    return this.getEquippedItems(ownerUid);
  }

  public updateMatchStats(
    uid: number,
    outcome: "win" | "draw" | "loss",
    expDelta: number,
    lucciDelta: number,
    ladderDelta: number,
  ): AccountModel | null {
    const col = outcome === "win" ? "wins" : outcome === "draw" ? "draws" : "losses";
    this.db
      .prepare(`
        UPDATE accounts
        SET ${col} = ${col} + 1,
            exp = MAX(0, exp + ?),
            level = MIN(99, 1 + (exp + ?) / 500),
            lucci = MAX(0, lucci + ?),
            ladder_point = MAX(0, ladder_point + ?)
        WHERE uid = ?
      `)
      .run(expDelta, expDelta, lucciDelta, ladderDelta, uid);
    return this.getAccountByUid(uid);
  }

  public recordMatchHistory(
    roomNo: number,
    mapId: number,
    mapName: string,
    gameMode: number,
    winnerTeam: number,
    durationMs: number,
  ): number {
    const res = this.db
      .prepare(`
        INSERT INTO match_history (room_no, map_id, map_name, game_mode, winner_team, duration_ms)
        VALUES (?, ?, ?, ?, ?, ?)
      `)
      .run(roomNo, mapId, mapName, gameMode, winnerTeam, durationMs);
    return Number(res.lastInsertRowid);
  }

  public getShopCatalog(): ShopCatalogItem[] {
    const rows = this.db.query("SELECT * FROM shop_catalog ORDER BY shop_item_id ASC").all() as Array<
      Record<string, unknown>
    >;
    return rows.map((r) => ({
      shopItemId: Number(r.shop_item_id),
      itemCode: String(r.item_code),
      displayName: String(r.display_name),
      category: Number(r.category),
      priceLucci: Number(r.price_lucci),
      priceCash: Number(r.price_cash),
      durationDays: Number(r.duration_days),
      defaultCount: Number(r.default_count),
    }));
  }

  public purchaseShopItems(
    buyerUid: number,
    useCash: boolean,
    orders: Array<{ shopItemId: number; quantity: number }>,
    recipientUid?: number,
    giftMemo = "",
  ): { ok: boolean; reason?: string; granted: UserItem[]; account?: AccountModel } {
    const targetUid = recipientUid ?? buyerUid;
    const catalog = new Map(this.getShopCatalog().map((c) => [c.shopItemId, c]));
    let totalCost = 0;
    for (const ord of orders) {
      const def = catalog.get(ord.shopItemId);
      if (!def || ord.quantity <= 0) return { ok: false, reason: "InvalidShopItem", granted: [] };
      totalCost += (useCash ? def.priceCash : def.priceLucci) * ord.quantity;
    }

    const acct = this.getAccountByUid(buyerUid);
    if (!acct) return { ok: false, reason: "NoAccount", granted: [] };
    if (useCash && acct.cash < totalCost) return { ok: false, reason: "NotEnoughCash", granted: [] };
    if (!useCash && acct.lucci < totalCost) return { ok: false, reason: "NotEnoughLucci", granted: [] };

    const granted: UserItem[] = [];
    const nowSec = Math.floor(Date.now() / 1000);
    const tx = this.db.transaction(() => {
      if (useCash) {
        this.db.prepare("UPDATE accounts SET cash = cash - ? WHERE uid = ?").run(totalCost, buyerUid);
      } else {
        this.db.prepare("UPDATE accounts SET lucci = lucci - ? WHERE uid = ?").run(totalCost, buyerUid);
      }
      for (const ord of orders) {
        const def = catalog.get(ord.shopItemId)!;
        const expire = def.durationDays > 0 ? nowSec + def.durationDays * 86400 : 0;
        const item = this.grantUserItem(
          targetUid,
          def.category,
          def.itemCode,
          def.defaultCount * ord.quantity,
          expire,
          giftMemo || def.displayName,
          0,
        );
        granted.push(item);
      }
    });
    tx();
    return { ok: true, granted, account: this.getAccountByUid(buyerUid)! };
  }

  // Friends, Guild, Couple, Mail, UserMarket
  public addFriend(ownerUid: number, friendUid: number, groupName = "一般好友"): boolean {
    if (ownerUid === friendUid) return false;
    this.db
      .prepare("INSERT OR IGNORE INTO friends (owner_uid, friend_uid, group_name) VALUES (?, ?, ?)")
      .run(ownerUid, friendUid, groupName);
    this.db
      .prepare("INSERT OR IGNORE INTO friends (owner_uid, friend_uid, group_name) VALUES (?, ?, ?)")
      .run(friendUid, ownerUid, groupName);
    return true;
  }

  public removeFriend(ownerUid: number, friendUid: number): boolean {
    const res = this.db
      .prepare("DELETE FROM friends WHERE (owner_uid = ? AND friend_uid = ?) OR (owner_uid = ? AND friend_uid = ?)")
      .run(ownerUid, friendUid, friendUid, ownerUid);
    return res.changes > 0;
  }

  public setDefaultBomber(uid: number, bomberId: number): AccountModel | null {
    const clamped = Math.max(0, Math.min(12, bomberId));
    this.db.prepare("UPDATE accounts SET default_bomber = ? WHERE uid = ?").run(clamped, uid);
    return this.getAccountByUid(uid);
  }

  public consumeUserItem(ownerUid: number, itemUid: number, qty = 1): { ok: boolean; remainingItem?: UserItem; itemCode?: string } {
    const row = this.db
      .query("SELECT * FROM user_items WHERE item_uid = ? AND owner_uid = ?")
      .get(itemUid, ownerUid) as Record<string, unknown> | null;
    if (!row) return { ok: false };
    const curCount = Number(row.count);
    const itemCode = String(row.item_code);
    if (curCount <= qty) {
      this.db.prepare("DELETE FROM user_items WHERE item_uid = ? AND owner_uid = ?").run(itemUid, ownerUid);
      return { ok: true, itemCode };
    }
    const nextCount = curCount - qty;
    this.db
      .prepare("UPDATE user_items SET count = ? WHERE item_uid = ? AND owner_uid = ?")
      .run(nextCount, itemUid, ownerUid);
    return {
      ok: true,
      itemCode,
      remainingItem: {
        itemUid,
        category: Number(row.category),
        itemCode,
        count: nextCount,
        expireUnix: Number(row.expire_unix),
        attrFlag: Number(row.attr_flag),
        memo: String(row.memo),
        durability: Number(row.durability),
        equippedSlot: Number(row.equipped_slot),
      },
    };
  }

  public getFriends(ownerUid: number, isOnlineFn: (uid: number) => { online: boolean; channelId: number }): FriendModel[] {
    const rows = this.db
      .query(`
        SELECT f.friend_uid, f.group_name, a.nickname
        FROM friends f
        JOIN accounts a ON a.uid = f.friend_uid
        WHERE f.owner_uid = ?
      `)
      .all(ownerUid) as Array<{ friend_uid: number; group_name: string; nickname: string }>;
    return rows.map((r) => {
      const st = isOnlineFn(r.friend_uid);
      return {
        friendUid: r.friend_uid,
        friendName: r.nickname,
        groupName: r.group_name,
        online: st.online,
        channelId: st.channelId,
      };
    });
  }

  public createGuild(masterUid: number, name: string, desc: string, notice: string): GuildModel | null {
    const master = this.getAccountByUid(masterUid);
    if (!master || master.guildId !== 0) return null;
    const existing = this.db.query("SELECT id FROM guilds WHERE name = ?").get(name);
    if (existing) return null;

    let guildId = 0;
    const tx = this.db.transaction(() => {
      const res = this.db
        .prepare("INSERT INTO guilds (name, description, notice, master_uid, master_name) VALUES (?, ?, ?, ?, ?)")
        .run(name, desc, notice, masterUid, master.nickname);
      guildId = Number(res.lastInsertRowid);
      this.db.prepare("INSERT INTO guild_members (guild_id, user_uid, grade_idx) VALUES (?, ?, 0)").run(guildId, masterUid);
      this.db.prepare("UPDATE accounts SET guild_id = ? WHERE uid = ?").run(guildId, masterUid);
    });
    tx();

    const row = this.db.query("SELECT * FROM guilds WHERE id = ?").get(guildId) as Record<string, unknown>;
    return {
      id: guildId,
      name: String(row.name),
      description: String(row.description),
      notice: String(row.notice),
      masterUid,
      masterName: master.nickname,
      mark: Number(row.mark),
      points: Number(row.points),
      createdAt: Number(row.created_at),
    };
  }

  public addGuildPoints(guildId: number, deltaPoints: number): GuildModel | null {
    if (guildId <= 0) return null;
    this.db.prepare("UPDATE guilds SET points = MAX(0, points + ?) WHERE id = ?").run(deltaPoints, guildId);
    const row = this.db.query("SELECT * FROM guilds WHERE id = ?").get(guildId) as Record<string, unknown> | null;
    if (!row) return null;
    return {
      id: Number(row.id),
      name: String(row.name),
      description: String(row.description),
      notice: String(row.notice),
      masterUid: Number(row.master_uid),
      masterName: String(row.master_name),
      mark: Number(row.mark),
      points: Number(row.points),
      createdAt: Number(row.created_at),
    };
  }

  public listTopGuilds(limit = 10): Array<{ id: number; name: string; mark: number; points: number }> {
    const cap = Math.max(0, Math.min(10, Math.floor(limit)));
    if (cap === 0) return [];
    const rows = this.db
      .query("SELECT id, name, mark, points FROM guilds ORDER BY points DESC, id ASC LIMIT ?")
      .all(cap) as Array<{ id: number; name: string; mark: number; points: number }>;
    return rows.map((r) => ({
      id: Number(r.id),
      name: String(r.name),
      mark: Number(r.mark) || 1,
      points: Number(r.points) || 0,
    }));
  }

  public getTopFriendAccounts(ownerUid: number, limit = 3): AccountModel[] {
    const cap = Math.max(0, Math.min(3, Math.floor(limit)));
    if (cap === 0) return [];
    const rows = this.db
      .query("SELECT friend_uid FROM friends WHERE owner_uid = ? ORDER BY created_at ASC LIMIT ?")
      .all(ownerUid, cap) as Array<{ friend_uid: number }>;
    const out: AccountModel[] = [];
    for (const r of rows) {
      const acct = this.getAccountByUid(Number(r.friend_uid));
      if (acct) out.push(acct);
    }
    return out;
  }

  public setCouple(uidA: number, uidB: number, ringType = 1): void {
    const tx = this.db.transaction(() => {
      this.db
        .prepare("UPDATE accounts SET couple_partner_uid = ?, couple_ring_type = ? WHERE uid = ?")
        .run(uidB, ringType, uidA);
      this.db
        .prepare("UPDATE accounts SET couple_partner_uid = ?, couple_ring_type = ? WHERE uid = ?")
        .run(uidA, ringType, uidB);
    });
    tx();
  }

  public breakCouple(uid: number): void {
    const acct = this.getAccountByUid(uid);
    if (!acct || acct.couplePartnerUid === 0) return;
    const partner = acct.couplePartnerUid;
    const tx = this.db.transaction(() => {
      this.db.prepare("UPDATE accounts SET couple_partner_uid = 0, couple_ring_type = 0 WHERE uid IN (?, ?)").run(uid, partner);
    });
    tx();
  }

  public sendMail(senderName: string, receiverUid: number, message: string): number {
    const res = this.db
      .prepare("INSERT INTO mails (sender_name, receiver_uid, message) VALUES (?, ?, ?)")
      .run(senderName, receiverUid, message);
    return Number(res.lastInsertRowid);
  }

  public getMails(receiverUid: number): MailModel[] {
    const rows = this.db
      .query("SELECT * FROM mails WHERE receiver_uid = ? ORDER BY id DESC LIMIT 50")
      .all(receiverUid) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: Number(r.id),
      senderName: String(r.sender_name),
      receiverUid: Number(r.receiver_uid),
      message: String(r.message),
      createdAt: Number(r.created_at),
      isRead: Number(r.is_read) !== 0,
    }));
  }

  public hasUnreadMails(receiverUid: number): boolean {
    const row = this.db
      .query("SELECT COUNT(*) AS c FROM mails WHERE receiver_uid = ? AND is_read = 0")
      .get(receiverUid) as { c: number } | null;
    return (row?.c ?? 0) > 0;
  }

  public markMailsRead(receiverUid: number): void {
    this.db.prepare("UPDATE mails SET is_read = 1 WHERE receiver_uid = ?").run(receiverUid);
  }

  public deleteMail(receiverUid: number, mailId: number): boolean {
    const res = this.db
      .prepare("DELETE FROM mails WHERE receiver_uid = ? AND id = ?")
      .run(receiverUid, mailId);
    return res.changes > 0;
  }

  public deleteAllMails(receiverUid: number): number {
    const res = this.db.prepare("DELETE FROM mails WHERE receiver_uid = ?").run(receiverUid);
    return res.changes;
  }

  public listMarketItem(sellerUid: number, itemUid: number, priceLucci: number): MarketListing | null {
    const seller = this.getAccountByUid(sellerUid);
    if (!seller || priceLucci <= 0) return null;
    const itemRow = this.db
      .query("SELECT * FROM user_items WHERE item_uid = ? AND owner_uid = ?")
      .get(itemUid, sellerUid) as Record<string, unknown> | null;
    if (!itemRow) return null;

    let listingId = 0;
    const tx = this.db.transaction(() => {
      this.db.prepare("DELETE FROM user_items WHERE item_uid = ? AND owner_uid = ?").run(itemUid, sellerUid);
      const res = this.db
        .prepare(`
          INSERT INTO market_listings (seller_uid, seller_name, item_uid, item_code, category, count, price_lucci)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          sellerUid,
          seller.nickname,
          itemUid,
          String(itemRow.item_code),
          Number(itemRow.category),
          Number(itemRow.count),
          priceLucci,
        );
      listingId = Number(res.lastInsertRowid);
    });
    tx();
    return this.getMarketListingById(listingId);
  }

  public getMarketListingById(listingUid: number): MarketListing | null {
    const r = this.db.query("SELECT * FROM market_listings WHERE listing_uid = ?").get(listingUid) as
      | Record<string, unknown>
      | null;
    if (!r) return null;
    return {
      listingUid: Number(r.listing_uid),
      sellerUid: Number(r.seller_uid),
      sellerName: String(r.seller_name),
      itemUid: Number(r.item_uid),
      itemCode: String(r.item_code),
      count: Number(r.count),
      priceLucci: Number(r.price_lucci),
      sold: Number(r.sold) !== 0,
      settled: Number(r.settled) !== 0,
      buyerUid: Number(r.buyer_uid),
      createdAt: Number(r.created_at),
    };
  }

  public searchMarketListings(keyword = "", searchMode = 0): MarketListing[] {
    const rows = (
      keyword
        ? searchMode === 1
          ? this.db
              .query("SELECT * FROM market_listings WHERE sold = 0 AND seller_name LIKE ? ORDER BY listing_uid DESC LIMIT 50")
              .all(`%${keyword}%`)
          : this.db
              .query(
                "SELECT * FROM market_listings WHERE sold = 0 AND (item_code LIKE ? OR seller_name LIKE ?) ORDER BY listing_uid DESC LIMIT 50",
              )
              .all(`%${keyword}%`, `%${keyword}%`)
        : this.db.query("SELECT * FROM market_listings WHERE sold = 0 ORDER BY listing_uid DESC LIMIT 50").all()
    ) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      listingUid: Number(r.listing_uid),
      sellerUid: Number(r.seller_uid),
      sellerName: String(r.seller_name),
      itemUid: Number(r.item_uid),
      itemCode: String(r.item_code),
      count: Number(r.count),
      priceLucci: Number(r.price_lucci),
      sold: Number(r.sold) !== 0,
      settled: Number(r.settled) !== 0,
      buyerUid: Number(r.buyer_uid),
      createdAt: Number(r.created_at),
    }));
  }

  public buyMarketListing(
    buyerUid: number,
    listingUid: number,
  ): {
    ok: boolean;
    item?: UserItem;
    sellerUid?: number;
    sellerName?: string;
    itemCode?: string;
    priceLucci?: number;
    netProceeds?: number;
    feeLucci?: number;
    buyerNewLucci?: number;
  } {
    const row = this.db
      .query("SELECT * FROM market_listings WHERE listing_uid = ? AND sold = 0")
      .get(listingUid) as Record<string, unknown> | null;
    if (!row) return { ok: false };
    const price = Number(row.price_lucci);
    const sellerUid = Number(row.seller_uid);
    const sellerName = String(row.seller_name);
    const itemCode = String(row.item_code);
    const buyer = this.getAccountByUid(buyerUid);
    if (!buyer || buyer.lucci < price) return { ok: false };

    const feeLucci = Math.floor(price * 0.05);
    const netProceeds = price - feeLucci;

    let granted: UserItem | undefined;
    const tx = this.db.transaction(() => {
      this.db.prepare("UPDATE accounts SET lucci = lucci - ? WHERE uid = ?").run(price, buyerUid);
      // Mark sold = 1, settled = 0 so seller can inspect proceeds (`S->C 271 / 282`) and claim via `CChangeLucciDlg` (`C->S 329 -> S->C 276`)!
      this.db
        .prepare("UPDATE market_listings SET sold = 1, settled = 0, buyer_uid = ? WHERE listing_uid = ?")
        .run(buyerUid, listingUid);
      granted = this.grantUserItem(
        buyerUid,
        Number(row.category),
        itemCode,
        Number(row.count),
        0,
        `自由市場購買 #${listingUid}`,
        0,
      );
    });
    tx();
    const updatedBuyer = this.getAccountByUid(buyerUid);
    return {
      ok: true,
      item: granted,
      sellerUid,
      sellerName,
      itemCode,
      priceLucci: price,
      netProceeds,
      feeLucci,
      buyerNewLucci: updatedBuyer?.lucci ?? 0,
    };
  }

  public getActiveSellerListingCount(sellerUid: number): number {
    const row = this.db
      .query("SELECT COUNT(*) AS c FROM market_listings WHERE seller_uid = ? AND sold = 0")
      .get(sellerUid) as { c: number } | null;
    return row?.c ?? 0;
  }

  public getUnsettledMarketSales(sellerUid: number): {
    items: Array<{ listingUid: number; itemCode: string; priceLucci: number; netLucci: number }>;
    totalNetLucci: number;
  } {
    const rows = this.db
      .query("SELECT * FROM market_listings WHERE seller_uid = ? AND sold = 1 AND settled = 0 ORDER BY listing_uid ASC")
      .all(sellerUid) as Array<Record<string, unknown>>;
    let totalNetLucci = 0;
    const items = rows.map((r) => {
      const priceLucci = Number(r.price_lucci);
      const netLucci = priceLucci - Math.floor(priceLucci * 0.05);
      totalNetLucci += netLucci;
      return {
        listingUid: Number(r.listing_uid),
        itemCode: String(r.item_code),
        priceLucci,
        netLucci,
      };
    });
    return { items, totalNetLucci };
  }

  public claimMarketProceeds(
    sellerUid: number,
    requestedLucci = 0,
  ): { ok: boolean; claimed: number; remainProceeds: number; newLucci: number } {
    const unsettled = this.getUnsettledMarketSales(sellerUid);
    if (unsettled.items.length === 0 || unsettled.totalNetLucci <= 0) {
      const acct = this.getAccountByUid(sellerUid);
      return { ok: false, claimed: 0, remainProceeds: 0, newLucci: acct?.lucci ?? 0 };
    }

    let claimed = 0;
    const settledIds: number[] = [];
    const targetCap = requestedLucci > 0 ? requestedLucci : unsettled.totalNetLucci;
    for (const it of unsettled.items) {
      if (claimed === 0 || claimed + it.netLucci <= targetCap || requestedLucci === 0) {
        claimed += it.netLucci;
        settledIds.push(it.listingUid);
      }
    }

    const tx = this.db.transaction(() => {
      const markStmt = this.db.prepare("UPDATE market_listings SET settled = 1 WHERE listing_uid = ?");
      for (const id of settledIds) {
        markStmt.run(id);
      }
      this.db.prepare("UPDATE accounts SET lucci = lucci + ? WHERE uid = ?").run(claimed, sellerUid);
    });
    tx();

    const remainProceeds = Math.max(0, unsettled.totalNetLucci - claimed);
    const updated = this.getAccountByUid(sellerUid);
    return {
      ok: true,
      claimed,
      remainProceeds,
      newLucci: updated?.lucci ?? 0,
    };
  }

  public getRecentMarketListings(limit = 20): MarketListing[] {
    const rows = this.db
      .query("SELECT * FROM market_listings ORDER BY listing_uid DESC LIMIT ?")
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      listingUid: Number(r.listing_uid),
      sellerUid: Number(r.seller_uid),
      sellerName: String(r.seller_name),
      itemUid: Number(r.item_uid),
      itemCode: String(r.item_code),
      count: Number(r.count),
      priceLucci: Number(r.price_lucci),
      sold: Number(r.sold) !== 0,
      settled: Number(r.settled) !== 0,
      buyerUid: Number(r.buyer_uid),
      createdAt: Number(r.created_at),
    }));
  }

  public setBanUntil(targetUid: number, bannedUntilUnix: number): boolean {
    const res = this.db
      .prepare("UPDATE accounts SET banned_until = ? WHERE uid = ?")
      .run(bannedUntilUnix, targetUid);
    return res.changes > 0;
  }

  public getLeaderboard(limit = 20): AccountModel[] {
    const rows = this.db
      .query("SELECT * FROM accounts ORDER BY ladder_point DESC, wins DESC, exp DESC LIMIT ?")
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapAccountRow(r));
  }

  public getRecentMatchHistory(limit = 15): Array<{
    matchId: number;
    roomNo: number;
    mapId: number;
    mapName: string;
    gameMode: number;
    winnerTeam: number;
    durationSec: number;
    playedAt: number;
  }> {
    const rows = this.db
      .query("SELECT * FROM match_history ORDER BY match_id DESC LIMIT ?")
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      matchId: Number(r.match_id),
      roomNo: Number(r.room_no),
      mapId: Number(r.map_id),
      mapName: String(r.map_name),
      gameMode: Number(r.game_mode),
      winnerTeam: Number(r.winner_team),
      durationSec: Math.max(1, Math.round(Number(r.duration_ms) / 1000)),
      playedAt: Number(r.played_at),
    }));
  }

  public getStatsSummary(): { totalAccounts: number; totalMatches: number; totalGuilds: number; activeListings: number } {
    const a = this.db.query("SELECT COUNT(*) AS c FROM accounts").get() as { c: number };
    const m = this.db.query("SELECT COUNT(*) AS c FROM match_history").get() as { c: number };
    const g = this.db.query("SELECT COUNT(*) AS c FROM guilds").get() as { c: number };
    const l = this.db.query("SELECT COUNT(*) AS c FROM market_listings WHERE sold = 0").get() as { c: number };
    return {
      totalAccounts: a.c,
      totalMatches: m.c,
      totalGuilds: g.c,
      activeListings: l.c,
    };
  }

  public addCurrency(
    uid: number,
    lucciDelta: number,
    cashDelta = 0,
    bonusDelta = 0,
  ): AccountModel | null {
    this.db
      .prepare(
        "UPDATE accounts SET lucci = MAX(0, lucci + ?), cash = MAX(0, cash + ?), bonus_pt = MAX(0, bonus_pt + ?) WHERE uid = ?",
      )
      .run(lucciDelta, cashDelta, bonusDelta, uid);
    return this.getAccountByUid(uid);
  }

  public ensureUserQuests(ownerUid: number): Array<{
    questId: number;
    title: string;
    progress: number;
    target: number;
    rewardLucci: number;
    rewardExp: number;
    claimed: boolean;
  }> {
    const cnt = this.db
      .query("SELECT COUNT(*) AS c FROM user_quests WHERE owner_uid = ?")
      .get(ownerUid) as { c: number };
    if (cnt.c === 0) {
      const stmt = this.db.prepare(
        "INSERT OR IGNORE INTO user_quests (owner_uid, quest_id, title, progress, target, reward_lucci, reward_exp) VALUES (?, ?, ?, ?, ?, ?, ?)",
      );
      stmt.run(ownerUid, 101, "初試啼聲：完成 1 場對戰", 1, 1, 1500, 120);
      stmt.run(ownerUid, 102, "水球達人：累計獲勝 3 場", 0, 3, 5000, 400);
      stmt.run(ownerUid, 103, "救援英雄：累計救援隊友 2 次", 0, 2, 3000, 250);
    }
    const rows = this.db
      .query("SELECT * FROM user_quests WHERE owner_uid = ? ORDER BY quest_id ASC")
      .all(ownerUid) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      questId: Number(r.quest_id),
      title: String(r.title),
      progress: Number(r.progress),
      target: Number(r.target),
      rewardLucci: Number(r.reward_lucci),
      rewardExp: Number(r.reward_exp),
      claimed: Number(r.claimed) !== 0,
    }));
  }

  public claimQuestReward(
    ownerUid: number,
    questId: number,
  ): { ok: boolean; rewardLucci: number; rewardExp: number; account?: AccountModel } {
    this.ensureUserQuests(ownerUid);
    const row = this.db
      .query("SELECT * FROM user_quests WHERE owner_uid = ? AND quest_id = ?")
      .get(ownerUid, questId) as Record<string, unknown> | null;
    if (!row || Number(row.claimed) !== 0 || Number(row.progress) < Number(row.target)) {
      return { ok: false, rewardLucci: 0, rewardExp: 0 };
    }
    const rewardLucci = Number(row.reward_lucci);
    const rewardExp = Number(row.reward_exp);
    const tx = this.db.transaction(() => {
      this.db
        .prepare("UPDATE user_quests SET claimed = 1 WHERE owner_uid = ? AND quest_id = ?")
        .run(ownerUid, questId);
      this.db
        .prepare("UPDATE accounts SET lucci = lucci + ?, exp = exp + ? WHERE uid = ?")
        .run(rewardLucci, rewardExp, ownerUid);
    });
    tx();
    return { ok: true, rewardLucci, rewardExp, account: this.getAccountByUid(ownerUid) ?? undefined };
  }

  public getGuildById(guildId: number): GuildModel | null {
    const row = this.db.query("SELECT * FROM guilds WHERE id = ?").get(guildId) as Record<string, unknown> | null;
    if (!row) return null;
    return {
      id: Number(row.id),
      name: String(row.name),
      description: String(row.description),
      notice: String(row.notice),
      masterUid: Number(row.master_uid),
      masterName: String(row.master_name),
      mark: Number(row.mark),
      points: Number(row.points),
      createdAt: Number(row.created_at),
    };
  }

  public getGuildMembers(guildId: number): Array<{ account: AccountModel; gradeIdx: number }> {
    const rows = this.db
      .query(
        "SELECT gm.grade_idx, a.* FROM guild_members gm JOIN accounts a ON a.uid = gm.user_uid WHERE gm.guild_id = ? ORDER BY gm.grade_idx ASC, gm.joined_at ASC",
      )
      .all(guildId) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      account: this.mapAccountRow(r),
      gradeIdx: Number(r.grade_idx),
    }));
  }

  public joinGuild(userUid: number, guildName: string): GuildModel | null {
    const acct = this.getAccountByUid(userUid);
    if (!acct || acct.guildId !== 0) return null;
    const gRow = this.db.query("SELECT * FROM guilds WHERE name = ?").get(guildName) as Record<string, unknown> | null;
    if (!gRow) return null;
    const gId = Number(gRow.id);
    const tx = this.db.transaction(() => {
      this.db.prepare("INSERT OR REPLACE INTO guild_members (guild_id, user_uid, grade_idx) VALUES (?, ?, 2)").run(gId, userUid);
      this.db.prepare("UPDATE accounts SET guild_id = ? WHERE uid = ?").run(gId, userUid);
    });
    tx();
    return this.getGuildById(gId);
  }

  public leaveGuild(userUid: number): boolean {
    const acct = this.getAccountByUid(userUid);
    if (!acct || acct.guildId === 0) return false;
    const tx = this.db.transaction(() => {
      this.db.prepare("DELETE FROM guild_members WHERE user_uid = ?").run(userUid);
      this.db.prepare("UPDATE accounts SET guild_id = 0 WHERE uid = ?").run(userUid);
    });
    tx();
    return true;
  }

  public updateGuildNotice(userUid: number, notice: string): boolean {
    const acct = this.getAccountByUid(userUid);
    if (!acct || acct.guildId === 0) return false;
    const g = this.getGuildById(acct.guildId);
    if (!g || g.masterUid !== userUid) return false;
    this.db.prepare("UPDATE guilds SET notice = ? WHERE id = ?").run(notice, g.id);
    return true;
  }

  public cancelMarketListing(sellerUid: number, listingUid: number): { ok: boolean; restoredItem?: UserItem } {
    const row = this.db
      .query("SELECT * FROM market_listings WHERE listing_uid = ? AND seller_uid = ? AND sold = 0")
      .get(listingUid, sellerUid) as Record<string, unknown> | null;
    if (!row) return { ok: false };

    let restored: UserItem | undefined;
    const tx = this.db.transaction(() => {
      this.db.prepare("DELETE FROM market_listings WHERE listing_uid = ?").run(listingUid);
      restored = this.grantUserItem(
        sellerUid,
        Number(row.category),
        String(row.item_code),
        Number(row.count),
        0,
        "自由市場下架退回",
        0,
      );
    });
    tx();
    return { ok: true, restoredItem: restored };
  }

  public getSellerMarketHistory(sellerUid: number): MarketListing[] {
    const rows = this.db
      .query("SELECT * FROM market_listings WHERE seller_uid = ? ORDER BY listing_uid DESC LIMIT 30")
      .all(sellerUid) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      listingUid: Number(r.listing_uid),
      sellerUid: Number(r.seller_uid),
      sellerName: String(r.seller_name),
      itemUid: Number(r.item_uid),
      itemCode: String(r.item_code),
      count: Number(r.count),
      priceLucci: Number(r.price_lucci),
      sold: Number(r.sold) !== 0,
      settled: Number(r.settled) !== 0,
      buyerUid: Number(r.buyer_uid),
      createdAt: Number(r.created_at),
    }));
  }

  /**
   * Atomic 1-on-1 Player Item & Lucci Trade (`CExchangeStage` `S->C 127` `case 14` `"ExLucciTax"`):
   * - Validates both traders exist, have sufficient Lucci, and still own all offered `item_uid`s.
   * - Deducts 5% Lucci tax on transferred Lucci (`Math.floor(gross * 0.05)`).
   * - Unequips (`equipped_slot = 0`) and swaps `owner_uid` on all offered items.
   * - Records an audit entry in `trade_logs`.
   */
  public executePlayerTrade(
    uidA: number,
    uidB: number,
    lucciFromA: number,
    lucciFromB: number,
    itemUidsFromA: number[],
    itemUidsFromB: number[],
  ): {
    ok: boolean;
    errCode?: number; // 13 = error, 17 = illegal lucci
    netToA?: number;
    taxFromB?: number;
    netToB?: number;
    taxFromA?: number;
  } {
    if (uidA === uidB || lucciFromA < 0 || lucciFromB < 0) {
      return { ok: false, errCode: 13 };
    }
    const acctA = this.getAccountByUid(uidA);
    const acctB = this.getAccountByUid(uidB);
    if (!acctA || !acctB) return { ok: false, errCode: 13 };
    if (acctA.lucci < lucciFromA || acctB.lucci < lucciFromB) {
      return { ok: false, errCode: 17 };
    }

    const uniqA = [...new Set(itemUidsFromA)];
    const uniqB = [...new Set(itemUidsFromB)];

    const taxFromA = Math.floor(lucciFromA * 0.05);
    const netToB = lucciFromA - taxFromA;
    const taxFromB = Math.floor(lucciFromB * 0.05);
    const netToA = lucciFromB - taxFromB;

    let txOk = true;
    const tx = this.db.transaction(() => {
      for (const idA of uniqA) {
        const r = this.db
          .query("SELECT item_uid FROM user_items WHERE item_uid = ? AND owner_uid = ?")
          .get(idA, uidA);
        if (!r) {
          txOk = false;
          return;
        }
      }
      for (const idB of uniqB) {
        const r = this.db
          .query("SELECT item_uid FROM user_items WHERE item_uid = ? AND owner_uid = ?")
          .get(idB, uidB);
        if (!r) {
          txOk = false;
          return;
        }
      }

      const freshA = this.db.query("SELECT lucci FROM accounts WHERE uid = ?").get(uidA) as { lucci: number } | null;
      const freshB = this.db.query("SELECT lucci FROM accounts WHERE uid = ?").get(uidB) as { lucci: number } | null;
      if (!freshA || !freshB || freshA.lucci < lucciFromA || freshB.lucci < lucciFromB) {
        txOk = false;
        return;
      }

      const newLucciA = freshA.lucci - lucciFromA + netToA;
      const newLucciB = freshB.lucci - lucciFromB + netToB;
      this.db.prepare("UPDATE accounts SET lucci = ? WHERE uid = ?").run(newLucciA, uidA);
      this.db.prepare("UPDATE accounts SET lucci = ? WHERE uid = ?").run(newLucciB, uidB);

      const xferStmt = this.db.prepare(
        "UPDATE user_items SET owner_uid = ?, equipped_slot = 0 WHERE item_uid = ?",
      );
      for (const idA of uniqA) {
        xferStmt.run(uidB, idA);
      }
      for (const idB of uniqB) {
        xferStmt.run(uidA, idB);
      }

      this.db
        .prepare(
          `INSERT INTO trade_logs
            (trader_a_uid, trader_a_nick, trader_b_uid, trader_b_nick, lucci_from_a, lucci_from_b, tax_lucci, items_from_a_cnt, items_from_b_cnt)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          uidA,
          acctA.nickname,
          uidB,
          acctB.nickname,
          lucciFromA,
          lucciFromB,
          taxFromA + taxFromB,
          uniqA.length,
          uniqB.length,
        );
    });
    tx();

    if (!txOk) return { ok: false, errCode: 13 };
    return {
      ok: true,
      netToA,
      taxFromB,
      netToB,
      taxFromA,
    };
  }

  public getRecentTrades(limit = 25): TradeLogRecord[] {
    const rows = this.db
      .query("SELECT * FROM trade_logs ORDER BY trade_id DESC LIMIT ?")
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      tradeId: Number(r.trade_id),
      traderAUid: Number(r.trader_a_uid),
      traderANick: String(r.trader_a_nick),
      traderBUid: Number(r.trader_b_uid),
      traderBNick: String(r.trader_b_nick),
      lucciFromA: Number(r.lucci_from_a),
      lucciFromB: Number(r.lucci_from_b),
      taxLucci: Number(r.tax_lucci),
      itemsFromACount: Number(r.items_from_a_cnt),
      itemsFromBCount: Number(r.items_from_b_cnt),
      createdUnix: Number(r.created_at),
    }));
  }

  public getUserItemByUid(itemUid: number): (UserItem & { ownerUid: number }) | null {
    const r = this.db.query("SELECT * FROM user_items WHERE item_uid = ?").get(itemUid) as Record<string, unknown> | null;
    if (!r) return null;
    return {
      ownerUid: Number(r.owner_uid),
      itemUid: Number(r.item_uid),
      category: Number(r.category),
      itemCode: String(r.item_code),
      count: Number(r.count),
      expireUnix: Number(r.expire_unix),
      attrFlag: Number(r.attr_flag),
      memo: String(r.memo),
      durability: Number(r.durability),
      equippedSlot: Number(r.equipped_slot),
    };
  }

  /**
   * Verified against `0x0058013E` (`"SureToDelete"` `C->S 271`) -> `0x00547038` (`S->C 202 [u8(2), u32 deletedUid, u32(0)]`).
   */
  public deleteUserItem(ownerUid: number, itemUid: number): { ok: boolean; deleted?: UserItem } {
    const found = this.getUserItemByUid(itemUid);
    if (!found || found.ownerUid !== ownerUid) return { ok: false };
    this.db.prepare("DELETE FROM user_items WHERE item_uid = ? AND owner_uid = ?").run(itemUid, ownerUid);
    return { ok: true, deleted: found };
  }

  /**
   * Verified against `0x0058BFE0` (`"SureToSellThis"` `C->S 283`) -> `0x00546D3F` (`S->C 212`):
   * Deletes owned item and refunds 50% of shop Lucci price (minimum 500 Lucci).
   */
  public resellUserItem(
    ownerUid: number,
    itemUid: number,
  ): { ok: boolean; itemName: string; refundLucci: number; account?: AccountModel } {
    const found = this.getUserItemByUid(itemUid);
    if (!found || found.ownerUid !== ownerUid) {
      return { ok: false, itemName: "", refundLucci: 0 };
    }
    const def = this.db
      .query("SELECT display_name, price_lucci FROM shop_catalog WHERE item_code = ? LIMIT 1")
      .get(found.itemCode) as { display_name: string; price_lucci: number } | null;

    const basePrice = def ? Math.max(1000, Number(def.price_lucci)) : 1000;
    const refundLucci = Math.max(500, Math.floor(basePrice / 2));
    const itemName = def?.display_name || found.memo || found.itemCode;

    const tx = this.db.transaction(() => {
      this.db.prepare("DELETE FROM user_items WHERE item_uid = ? AND owner_uid = ?").run(itemUid, ownerUid);
      this.db.prepare("UPDATE accounts SET lucci = lucci + ? WHERE uid = ?").run(refundLucci, ownerUid);
    });
    tx();

    return {
      ok: true,
      itemName,
      refundLucci,
      account: this.getAccountByUid(ownerUid) ?? undefined,
    };
  }

  /**
   * Verified against `0x0048ED44` (`CShopTextDlg` `C->S 275`):
   * Updates custom speech-balloon engraving text (`UserItem.memo` / `this+108`).
   */
  public updateUserItemMemo(ownerUid: number, itemUid: number, customText: string): boolean {
    const clean = customText.slice(0, 80);
    const res = this.db
      .prepare("UPDATE user_items SET memo = ? WHERE item_uid = ? AND owner_uid = ?")
      .run(clean, itemUid, ownerUid);
    return res.changes > 0;
  }

  public listCoupons(): CouponRecord[] {
    const rows = this.db
      .query("SELECT * FROM coupons ORDER BY created_at DESC, code ASC")
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      code: String(r.code),
      rewardShopItemId: Number(r.reward_shop_item_id),
      rewardQty: Number(r.reward_qty),
      rewardLucci: Number(r.reward_lucci),
      validDays: Number(r.valid_days),
      maxUses: Number(r.max_uses),
      usedCount: Number(r.used_count),
      memo: String(r.memo ?? ""),
      createdAt: Number(r.created_at),
    }));
  }

  public upsertCoupon(
    code: string,
    rewardShopItemId: number,
    rewardQty: number,
    rewardLucci: number,
    validDays: number,
    maxUses: number,
    memo: string,
  ): CouponRecord {
    const cleanCode = code.trim().toUpperCase();
    this.db
      .prepare(`
        INSERT INTO coupons (code, reward_shop_item_id, reward_qty, reward_lucci, valid_days, max_uses, memo)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(code) DO UPDATE SET
          reward_shop_item_id = excluded.reward_shop_item_id,
          reward_qty = excluded.reward_qty,
          reward_lucci = excluded.reward_lucci,
          valid_days = excluded.valid_days,
          max_uses = excluded.max_uses,
          memo = excluded.memo
      `)
      .run(
        cleanCode,
        Math.max(0, Math.floor(rewardShopItemId)),
        Math.max(1, Math.floor(rewardQty)),
        Math.max(0, Math.floor(rewardLucci)),
        Math.max(0, Math.floor(validDays)),
        Math.max(1, Math.floor(maxUses)),
        memo.slice(0, 100),
      );
    return this.listCoupons().find((c) => c.code.toUpperCase() === cleanCode)!;
  }

  /**
   * Verified against `0x00492CD9` -> `0x0053A6F1` (`S->C 204` `"UseItemCoupon"`):
   * Redeems coupon once per account, granting catalog item + Lucci bonus atomically.
   */
  public redeemCoupon(
    uid: number,
    rawCode: string,
  ): {
    ok: boolean;
    errCode: number;
    coupon?: CouponRecord;
    grantedItem?: UserItem;
    account?: AccountModel;
  } {
    const cleanCode = rawCode.trim();
    if (!cleanCode) return { ok: false, errCode: 0 };

    const row = this.db
      .query("SELECT * FROM coupons WHERE code = ? COLLATE NOCASE")
      .get(cleanCode) as Record<string, unknown> | null;
    if (!row) return { ok: false, errCode: 0 };

    const coupon: CouponRecord = {
      code: String(row.code),
      rewardShopItemId: Number(row.reward_shop_item_id),
      rewardQty: Number(row.reward_qty),
      rewardLucci: Number(row.reward_lucci),
      validDays: Number(row.valid_days),
      maxUses: Number(row.max_uses),
      usedCount: Number(row.used_count),
      memo: String(row.memo ?? ""),
      createdAt: Number(row.created_at),
    };

    if (coupon.usedCount >= coupon.maxUses) {
      return { ok: false, errCode: 2 };
    }
    const already = this.db
      .query("SELECT 1 FROM coupon_redemptions WHERE code = ? COLLATE NOCASE AND account_uid = ?")
      .get(coupon.code, uid);
    if (already) {
      return { ok: false, errCode: 3 };
    }

    const catalog = this.getShopCatalog();
    const def = catalog.find((c) => c.shopItemId === coupon.rewardShopItemId) ?? catalog[0];
    let grantedItem: UserItem | undefined;
    const nowSec = Math.floor(Date.now() / 1000);

    const tx = this.db.transaction(() => {
      this.db
        .prepare("INSERT INTO coupon_redemptions (code, account_uid) VALUES (?, ?)")
        .run(coupon.code, uid);
      this.db
        .prepare("UPDATE coupons SET used_count = used_count + 1 WHERE code = ? COLLATE NOCASE")
        .run(coupon.code);

      if (coupon.rewardLucci > 0) {
        this.db.prepare("UPDATE accounts SET lucci = lucci + ? WHERE uid = ?").run(coupon.rewardLucci, uid);
      }
      if (def && coupon.rewardQty > 0) {
        const expireUnix = coupon.validDays > 0 ? nowSec + coupon.validDays * 86400 : 0;
        grantedItem = this.grantUserItem(
          uid,
          def.category,
          def.itemCode,
          coupon.rewardQty,
          expireUnix,
          coupon.memo || `優惠序號【${coupon.code}】`,
          0,
        );
      }
    });
    tx();

    return {
      ok: true,
      errCode: 1,
      coupon: { ...coupon, usedCount: coupon.usedCount + 1 },
      grantedItem,
      account: this.getAccountByUid(uid) ?? undefined,
    };
  }

  public getCouponStats(): { totalCoupons: number; totalRedemptions: number } {
    const c1 = (this.db.query("SELECT COUNT(*) AS cnt FROM coupons").get() as { cnt: number }).cnt;
    const c2 = (this.db.query("SELECT COUNT(*) AS cnt FROM coupon_redemptions").get() as { cnt: number }).cnt;
    return { totalCoupons: c1, totalRedemptions: c2 };
  }

  /**
   * Search player nicknames by prefix/substring (`CGameIdListDlg` `S->C 267` `0x00465521`).
   */
  public searchNicknamesByPrefix(prefix: string, limit = 20): string[] {
    const q = prefix.trim();
    const rows = q
      ? (this.db
          .query(
            "SELECT nickname FROM accounts WHERE nickname LIKE ? COLLATE NOCASE ORDER BY level DESC, uid ASC LIMIT ?",
          )
          .all(`${q}%`, Math.max(1, Math.min(100, limit))) as Array<{ nickname: string }>)
      : (this.db
          .query("SELECT nickname FROM accounts ORDER BY level DESC, uid ASC LIMIT ?")
          .all(Math.max(1, Math.min(100, limit))) as Array<{ nickname: string }>);
    return rows.map((r) => String(r.nickname));
  }

  /**
   * Reclaim expired unsold UserMarket listings back to seller inventories and return
   * grouped items for `CLobbyStage` `S->C 278` (`0x004C5863` `"UMItemExpired1/2"`).
   */
  public expireMarketListings(
    olderThanUnix: number,
    specificListingUid?: number,
  ): Array<{ sellerUid: number; sellerName: string; shopItemId: number; itemCode: string }> {
    const rows =
      specificListingUid !== undefined && specificListingUid > 0
        ? (this.db
            .query("SELECT * FROM market_listings WHERE listing_uid = ? AND sold = 0")
            .all(specificListingUid) as Array<Record<string, unknown>>)
        : (this.db
            .query("SELECT * FROM market_listings WHERE sold = 0 AND created_at <= ?")
            .all(olderThanUnix) as Array<Record<string, unknown>>);
    if (rows.length === 0) return [];

    const codeToShopId = new Map<string, number>();
    for (const c of this.getShopCatalog()) {
      codeToShopId.set(c.itemCode.toLowerCase(), c.shopItemId);
    }

    const reclaimed: Array<{ sellerUid: number; sellerName: string; shopItemId: number; itemCode: string }> = [];
    const tx = this.db.transaction(() => {
      for (const r of rows) {
        const listingUid = Number(r.listing_uid);
        const sellerUid = Number(r.seller_uid);
        const sellerName = String(r.seller_name);
        const itemCode = String(r.item_code);
        this.db.prepare("DELETE FROM market_listings WHERE listing_uid = ?").run(listingUid);
        this.grantUserItem(
          sellerUid,
          Number(r.category),
          itemCode,
          Number(r.count),
          0,
          "自由市場逾期退回",
          0,
        );
        reclaimed.push({
          sellerUid,
          sellerName,
          shopItemId: codeToShopId.get(itemCode.toLowerCase()) ?? 1001,
          itemCode,
        });
      }
    });
    tx();
    return reclaimed;
  }

  public recordPlayerReport(
    reporterUid: number,
    targetNickname: string,
    sanctionCode: number,
    periodDays: number,
    reason: string,
  ): number {
    const res = this.db
      .prepare(
        `INSERT INTO player_reports (reporter_uid, target_nickname, sanction_code, period_days, reason)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(reporterUid, targetNickname, sanctionCode, periodDays, reason);
    return Number(res.lastInsertRowid);
  }

  public getRecentPlayerReports(limit = 20): Array<{
    reportId: number;
    reporterUid: number;
    targetNickname: string;
    sanctionCode: number;
    periodDays: number;
    reason: string;
    createdAt: number;
  }> {
    const rows = this.db
      .query(
        `SELECT report_id, reporter_uid, target_nickname, sanction_code, period_days, reason, created_at
         FROM player_reports ORDER BY report_id DESC LIMIT ?`,
      )
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      reportId: Number(r.report_id),
      reporterUid: Number(r.reporter_uid),
      targetNickname: String(r.target_nickname),
      sanctionCode: Number(r.sanction_code),
      periodDays: Number(r.period_days),
      reason: String(r.reason),
      createdAt: Number(r.created_at),
    }));
  }

  public close(): void {
    this.db.close();
  }
}
