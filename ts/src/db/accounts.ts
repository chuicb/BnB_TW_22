/**
 * Account / profile persistence.
 *
 * Replaces the Python reference's process-lifetime `UserProfile` dict. The behaviour that
 * matters for the wire protocol is unchanged: S->C 70 reports grade/exp/lucci and the
 * post-round update is
 *
 *     win : wins+1,  exp+100, lucci + 50 * max(1, mult), grade = max(grade, 1 + exp/1000)
 *     loss: losses+1, exp+20
 *
 * Those numbers are the reference's own choice; there is no RE evidence for a grade curve.
 * They live here rather than being smeared across the round code so the assumption is in
 * one place.
 */
import type { Database } from 'bun:sqlite';

export interface AccountRow {
  account: string;
  uid: number;
  nick: string;
  grade: number;
  exp: number;
  lucci: number;
  wins: number;
  losses: number;
  last_seen: number;
}

export interface RoundReward {
  readonly won: boolean;
  /** S->C 141 byte 0 (sub_447E6C a6); 1 is normal, 0 would multiply the prize to nothing. */
  readonly lucciMultiplier: number;
}

/**
 * The normal Lucci multiplier: S->C 141 byte 0 *and* the round-reward multiplier.
 *
 * The reference keeps this as a *room* property (`Room.lucci_multiplier`, `emu_server.py:446`)
 * and reads it in two places: the reward (`prof.lucci += 50 * max(1, room.lucci_multiplier)`,
 * `:2536`) and the authoritative-pickup tail (`:3271`). Nothing in the reference ever sets it to
 * anything but 1 -- there is no room option that raises it, no PC-room detection -- so the port
 * sends the constant instead of carrying an unreachable field.
 *
 * Both send sites must use *this* constant. They were two separate literal `1`s (one in
 * `game-channel.ts`, one in `bnb-server.ts`), which is the shape that drifts: raising the
 * multiplier in one place and not the other would make the reward and the packet disagree, and
 * only the packet is observable to the client.
 */
export const LUCCI_MULTIPLIER_NORMAL = 1;

const STARTING_LUCCI = 500;
const WIN_EXP = 100;
const LOSS_EXP = 20;
const LUCCI_PER_WIN = 50;
const EXP_PER_GRADE = 1000;

export class AccountStore {
  constructor(private readonly db: Database) {}

  /** Look up by primary account name (the login id the client sends in C->S 3/4). */
  get(account: string): AccountRow | null {
    return this.db
      .query<AccountRow, [string]>(
        `SELECT account, uid, nick, grade, exp, lucci, wins, losses, last_seen
           FROM accounts WHERE account = ?`,
      )
      .get(account);
  }

  getByUid(uid: number): AccountRow | null {
    return this.db
      .query<AccountRow, [number]>(
        `SELECT account, uid, nick, grade, exp, lucci, wins, losses, last_seen
           FROM accounts WHERE uid = ?`,
      )
      .get(uid);
  }

  /**
   * Create the account if absent, otherwise refresh the nickname. Returns the row.
   *
   * UIDs are wire-visible u32 values. Reserve them from a persistent high-water mark, in the
   * same IMMEDIATE transaction as the insert. This serializes competing connections and avoids
   * reusing IDs after account deletion; it cannot recover IDs deleted before migration.
   */
  ensure(account: string, nick: string, now: number): AccountRow {
    return this.db.transaction(() => {
      const existing = this.get(account);
      if (existing) {
        this.db.run('UPDATE accounts SET nick = ?, last_seen = ? WHERE account = ?', [nick, now, account]);
        return this.get(account)!;
      }
      const next = this.db.query<{ value: number }, []>(
        `UPDATE server_sequences SET value = value + 1
         WHERE name = 'account_uid' AND value < 4294967295 RETURNING value`,
      ).get();
      if (next === null) throw new Error('account UID sequence missing or exhausted');
      this.db.run(
        `INSERT INTO accounts (account, uid, nick, lucci, last_seen)
         VALUES (?, ?, ?, ?, ?)`,
        [account, next.value, nick, STARTING_LUCCI, now],
      );
      return this.get(account)!;
    }).immediate();
  }

  /**
   * Apply the post-round reward and return the updated row.
   *
   * Arithmetic happens in SQLite, not a separate read followed by an overwrite. Concurrent
   * connections therefore cannot lose an intervening reward update.
   */
  applyRound(account: string, reward: RoundReward): AccountRow | null {
    const columns = 'account, uid, nick, grade, exp, lucci, wins, losses, last_seen';
    if (reward.won) {
      return this.db.query<AccountRow, [number, number, number, number, string]>(
        `UPDATE accounts SET exp = exp + ?, grade = max(grade, 1 + (exp + ?) / ?),
         lucci = lucci + ?, wins = wins + 1 WHERE account = ? RETURNING ${columns}`,
      ).get(WIN_EXP, WIN_EXP, EXP_PER_GRADE, LUCCI_PER_WIN * Math.max(1, reward.lucciMultiplier), account);
    }
    return this.db.query<AccountRow, [number, string]>(
      `UPDATE accounts SET exp = exp + ?, losses = losses + 1 WHERE account = ? RETURNING ${columns}`,
    ).get(LOSS_EXP, account);
  }

  /** All rewards and the corresponding audit record commit together, or all roll back. */
  recordRound(entry: {
    roomId: number;
    mapId: number;
    teamMode: boolean;
    outcome: string;
    winners: readonly number[];
    rewards: readonly { account: string; reward: RoundReward }[];
  }): AccountRow[] {
    return this.db.transaction(() => {
      this.logRound(entry);
      return entry.rewards.map(({ account, reward }) => {
        const row = this.applyRound(account, reward);
        if (row === null) throw new Error(`round account no longer exists: ${account}`);
        return row;
      });
    }).immediate();
  }

  /** Atomically reserve a non-reusable u32 room ID across database-backed restarts. */
  allocateRoomId(): number | null {
    const row = this.db.query<{ value: number }, []>(
      `UPDATE server_sequences SET value = value + 1
       WHERE name = 'room_id' AND value < 4294967295 RETURNING value`,
    ).get();
    return row?.value ?? null; // exhausted (or missing sequence); never wrap to a duplicate
  }

  /**
   * Record that a room opened.
   *
   * Evidence, not live room state: the lobby directory is rebuilt in memory at startup and
   * never reads these rows for paging. Startup does inspect max(room_id) for allocator migration.
   * This is an opening snapshot: later changes to title, chief or map are not recorded here.
   * Audit writes can fail without preventing the room from opening.
   */
  logRoomOpened(entry: {
    roomId: number;
    roomNo: number;
    title: string;
    world: number;
    channel: number;
    mapId: number;
    mode: number;
    chiefUid: number;
    f2002: number;
    mapGroup: number;
    maxSlots: number;
  }): void {
    this.db.run(
      `INSERT INTO rooms (room_id, room_no, title, chief_uid, world, channel, map_id, mode, f2002, map_group, max_slots)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [entry.roomId, entry.roomNo, entry.title, entry.chiefUid, entry.world, entry.channel, entry.mapId,
       entry.mode, entry.f2002, entry.mapGroup, entry.maxSlots],
    );
  }

  /** Mark a room closed. An UPDATE, so a room with no open row stays absent. */
  logRoomClosed(roomId: number): void {
    this.db.run('UPDATE rooms SET closed = 1 WHERE room_id = ?', [roomId]);
  }

  /**
   * Append one completed-round record.
   *
   * The reference has no equivalent: its `_check_round_outcome` decides the round and
   * immediately forgets it, keeping only the per-account totals that `applyRound` writes. That
   * answers "how many wins does this player have" and not "what happened in the round that
   * ended at 22:40", which is the question an audit trail exists for.
   *
   * `winners` is a comma-separated slot list because a team win credits several slots and the
   * table is a log, not a join target.
   */
  logRound(entry: {
    roomId: number;
    mapId: number;
    teamMode: boolean;
    outcome: string;
    winners: readonly number[];
  }): void {
    this.db.run(
      `INSERT INTO round_log (room_id, map_id, team_mode, outcome, winners)
       VALUES (?, ?, ?, ?, ?)`,
      [entry.roomId, entry.mapId, entry.teamMode ? 1 : 0, entry.outcome, entry.winners.join(',')],
    );
  }

  /**
   * Write one cash item's remaining count back to the account.
   *
   * A count of zero deletes the row rather than storing a zero: the reference's loadout filter
   * is `{k: v for k, v in cash_items.items() if v > 0}`, so a stored zero would be silently
   * dropped on the next read anyway -- but it would keep a spent item's row alive and make the
   * inventory table grow without bound over a long-lived account.
   */
  setCashItem(account: string, typeId: number, count: number): void {
    if (count <= 0) {
      this.db.run('DELETE FROM cash_items WHERE account = ? AND type_id = ?', [account, typeId]);
      return;
    }
    this.db.run(
      `INSERT INTO cash_items (account, type_id, count) VALUES (?, ?, ?)
       ON CONFLICT(account, type_id) DO UPDATE SET count = excluded.count`,
      [account, typeId, count],
    );
  }

  /**
   * Apply a spend only if the durable account identity and the cached count still agree.
   * Every mutation is one SQLite statement, so two connections with the same snapshot cannot
   * both spend it. This compares counts, not revisions: an ABA change can still go unnoticed.
   */
  compareAndSetCashItem(account: string, uid: number, typeId: number, expected: number, next: number): boolean {
    if (!Number.isSafeInteger(expected) || !Number.isSafeInteger(next) || expected < 0 || next < 0 || next > expected) {
      throw new RangeError('invalid cash inventory transition');
    }
    if (expected === 0) {
      // No row represents zero. No update is needed for a previously-deducted report, but
      // both the identity and the absence of stock still have to match.
      return this.db.query<{ ok: number }, [string, number, number]>(
        `SELECT 1 AS ok FROM accounts a WHERE a.account = ? AND a.uid = ?
         AND NOT EXISTS (SELECT 1 FROM cash_items c WHERE c.account = a.account AND c.type_id = ?)`,
      ).get(account, uid, typeId) !== null;
    }
    const identity = 'EXISTS (SELECT 1 FROM accounts a WHERE a.account = cash_items.account AND a.uid = ?)';
    const result = next === 0
      ? this.db.run(`DELETE FROM cash_items WHERE account = ? AND type_id = ? AND count = ? AND ${identity}`,
        [account, typeId, expected, uid])
      : this.db.run(`UPDATE cash_items SET count = ? WHERE account = ? AND type_id = ? AND count = ? AND ${identity}`,
        [next, account, typeId, expected, uid]);
    return result.changes === 1;
  }

  /** Cash item inventory, loaded into the session profile at login. */
  cashItems(account: string): Map<number, number> {
    const rows = this.db
      .query<{ type_id: number; count: number }, [string]>(
        'SELECT type_id, count FROM cash_items WHERE account = ? ORDER BY type_id',
      )
      .all(account);
    return new Map(rows.map((r) => [r.type_id, r.count]));
  }

  /**
   * LRU eviction of offline accounts.
   *
   * The reference caps the profile dict at MAX_PROFILES and evicts offline rows first,
   * deliberately allowing the cap to be exceeded rather than discard a live player's
   * record. With SQLite there is no cache to overflow, so this exists only as an explicit
   * operator action (`prune`) and reports what it would remove.
   */
  pruneOffline(keep: Set<string>, limit: number): number {
    const total = this.db.query<{ n: number }, []>('SELECT COUNT(*) AS n FROM accounts').get()!.n;
    const excess = total - limit;
    if (excess <= 0) return 0;
    const candidates = this.db
      .query<{ account: string }, []>(
        'SELECT account FROM accounts ORDER BY last_seen ASC',
      )
      .all()
      .filter((r) => !keep.has(r.account))
      .slice(0, Math.max(excess, Math.floor(limit / 10)));
    for (const row of candidates) {
      this.db.run('DELETE FROM accounts WHERE account = ?', [row.account]);
    }
    return candidates.length;
  }
}
