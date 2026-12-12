/**
 * SQLite schema.
 *
 * The Python reference keeps account profiles in a process-lifetime dict (UserProfile),
 * which is why a restart wipes every win/loss/Lucci record. The rewrite puts the same
 * state in SQLite so it survives restarts, and so the profile cache has a real eviction
 * boundary instead of an arbitrary MAX_PROFILES cut-off.
 *
 * Column comments cite the S->C field that carries each value so the mapping to the wire
 * format is auditable. Where the reference invented a value (there is no RE source for a
 * grade curve), that is stated rather than implied.
 */
import { Database } from 'bun:sqlite';

/** Rank/exp/lucci are sent in S->C 70 (user info). See docs for the field list. */
const ACCOUNTS = `
CREATE TABLE IF NOT EXISTS accounts (
  account       TEXT PRIMARY KEY,
  uid           INTEGER NOT NULL UNIQUE,
  nick          TEXT    NOT NULL,
  -- Numeric account id echoed in C->S 6 (sub_5D893D) after the login->channel transfer.
  auth_key      TEXT    NOT NULL DEFAULT '',
  grade         INTEGER NOT NULL DEFAULT 1,
  exp           INTEGER NOT NULL DEFAULT 0,
  lucci         INTEGER NOT NULL DEFAULT 500,
  wins          INTEGER NOT NULL DEFAULT 0,
  losses        INTEGER NOT NULL DEFAULT 0,
  -- Unix epoch ms of last login; drives LRU ordering, never gameplay.
  last_seen     INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL DEFAULT (unixepoch()),
  CHECK (grade >= 1), CHECK (exp >= 0), CHECK (lucci >= 0),
  CHECK (wins >= 0), CHECK (losses >= 0)
);`;

/** Cash / item inventory. type_id is the ItemInfo typeId from the client's item table. */
const CASH_ITEMS = `
CREATE TABLE IF NOT EXISTS cash_items (
  account   TEXT    NOT NULL REFERENCES accounts(account) ON DELETE CASCADE,
  type_id   INTEGER NOT NULL,
  count     INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (account, type_id),
  CHECK (count > 0)
);`;

/** Monotonic per-account inventory revision; preserved even when the last item is deleted. */
const CASH_REVISIONS = `
CREATE TABLE IF NOT EXISTS cash_inventory_revisions (
  account TEXT PRIMARY KEY REFERENCES accounts(account) ON DELETE CASCADE,
  revision INTEGER NOT NULL CHECK (typeof(revision) = 'integer' AND revision BETWEEN 1 AND 9007199254740991)
);`;

/** Track ordinary SQL writes too, including delete/reinsert and updates from other connections. */
const CASH_REVISION_TRIGGERS = `
CREATE TRIGGER IF NOT EXISTS cash_inventory_insert AFTER INSERT ON cash_items BEGIN
  INSERT INTO cash_inventory_revisions(account, revision)
  SELECT NEW.account, 1 WHERE EXISTS (SELECT 1 FROM accounts WHERE account = NEW.account)
  ON CONFLICT(account) DO UPDATE SET revision = revision + 1;
END;
CREATE TRIGGER IF NOT EXISTS cash_inventory_delete AFTER DELETE ON cash_items BEGIN
  INSERT INTO cash_inventory_revisions(account, revision)
  SELECT OLD.account, 1 WHERE EXISTS (SELECT 1 FROM accounts WHERE account = OLD.account)
  ON CONFLICT(account) DO UPDATE SET revision = revision + 1;
END;
CREATE TRIGGER IF NOT EXISTS cash_inventory_update AFTER UPDATE ON cash_items BEGIN
  INSERT INTO cash_inventory_revisions(account, revision)
  SELECT OLD.account, 1 WHERE OLD.account != NEW.account AND EXISTS (SELECT 1 FROM accounts WHERE account = OLD.account)
  ON CONFLICT(account) DO UPDATE SET revision = revision + 1;
  INSERT INTO cash_inventory_revisions(account, revision)
  SELECT NEW.account, 1 WHERE EXISTS (SELECT 1 FROM accounts WHERE account = NEW.account)
  ON CONFLICT(account) DO UPDATE SET revision = revision + 1;
END;`;

/**
 * Rooms live in memory while the server runs.
 *
 * This table's comment used to claim two purposes, and only one of them was ever true:
 *
 *   "so a crash leaves enough state to explain what was open, and so the lobby directory can
 *    page deterministically"
 *
 * The second half was false. `roomPage` sorts `lobby.directory(...)` in memory
 * (`room.ts:322`, by `roomNo`) and never reads this table -- so the deterministic paging
 * guarantee comes from that sort, not from SQLite. Nothing wrote to or read from this table at
 * all: it was created by `openDatabase` and then untouched. §134.
 *
 * Kept, with the false claim removed, because the first half is a real property and it is the
 * one an operator would want after a crash: the room directory is rebuilt from scratch on
 * startup anyway: room rows do not restore live rooms. A row is written when a room is created
 * and marked closed when it is destroyed. On startup the maximum ID is also read to seed the
 * persistent allocator when upgrading an older database.
 *
 * Each row is an opening snapshot, not a current-state mirror: edits, map changes and chief
 * transfers are not reflected. Passwords are deliberately not copied into the audit row.
 * Bombs, timers and sessions are process state.
 */
const ROOMS = `
CREATE TABLE IF NOT EXISTS rooms (
  room_id     INTEGER PRIMARY KEY AUTOINCREMENT,
  room_no     INTEGER NOT NULL,
  title       TEXT    NOT NULL,
  chief_uid   INTEGER NOT NULL,
  password    TEXT    NOT NULL DEFAULT '',
  mode        INTEGER NOT NULL DEFAULT 0,
  f2002       INTEGER NOT NULL DEFAULT 0,
  map_group   INTEGER NOT NULL DEFAULT 0,
  map_id      INTEGER NOT NULL DEFAULT 0,
  world       INTEGER NOT NULL DEFAULT 1,
  channel     INTEGER NOT NULL DEFAULT 0,
  max_slots   INTEGER NOT NULL DEFAULT 8,
  closed      INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL DEFAULT (unixepoch())
);`;

/** One row per persisted decided round; slot-only winners cannot reconstruct account totals. */
const ROUND_LOG = `
CREATE TABLE IF NOT EXISTS round_log (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  room_id     INTEGER NOT NULL,
  map_id      INTEGER NOT NULL,
  team_mode   INTEGER NOT NULL,
  outcome     TEXT    NOT NULL,
  winners     TEXT    NOT NULL,  -- comma-separated slots
  finished_at INTEGER NOT NULL DEFAULT (unixepoch())
);`;

/** Persistent high-water marks; room IDs appear on the wire and in audit rows. */
const SEQUENCES = `
CREATE TABLE IF NOT EXISTS server_sequences (
  name TEXT PRIMARY KEY,
  value INTEGER NOT NULL CHECK (value >= 0)
);`;

const INDEXES = `
CREATE INDEX IF NOT EXISTS idx_accounts_uid ON accounts(uid);
CREATE INDEX IF NOT EXISTS idx_accounts_last_seen ON accounts(last_seen);
CREATE INDEX IF NOT EXISTS idx_rooms_world_channel ON rooms(world, channel, closed);
CREATE INDEX IF NOT EXISTS idx_round_log_room ON round_log(room_id);
`;

export const SCHEMA_STATEMENTS: readonly string[] = [
  ACCOUNTS,
  CASH_ITEMS,
  CASH_REVISIONS,
  ROOMS,
  ROUND_LOG,
  SEQUENCES,
  INDEXES,
  CASH_REVISION_TRIGGERS,
];

/**
 * Open a database and apply the schema.
 *
 * `path` is ':memory:' for tests. File databases use WAL. Schema DDL and sequence seeding
 * share one IMMEDIATE transaction; PRAGMAs are applied separately before it. Decided-round
 * audit and rewards share a transaction. With synchronous=NORMAL, recent committed
 * transactions may be lost after an OS crash or power failure.
 */
export function openDatabase(path = ':memory:'): Database {
  const db = new Database(path, { create: true });
  try {
    db.run('PRAGMA foreign_keys = ON');
    // Allow a second SQLite connection to wait briefly for a writer instead of failing immediately.
    db.run('PRAGMA busy_timeout = 5000');
    if (path !== ':memory:') {
      db.run('PRAGMA journal_mode = WAL');
    }
    // NORMAL trades power-loss durability of recent commits for fewer fsyncs; not a backup.
    db.run('PRAGMA synchronous = NORMAL');
    // DDL and both high-water mark seeds are one unit. A legacy/incompatible schema or a
    // failed second seed must not leave the earlier changes committed. IMMEDIATE acquires the
    // write reservation before inspecting historical maxima, including under concurrent opens.
    db.transaction(() => {
      for (const stmt of SCHEMA_STATEMENTS) db.run(stmt);
      // Upgrade existing databases without reusing IDs from either historical table. The maximum
      // with the existing sequence is essential when a reservation had no successful audit write.
      db.run(`INSERT INTO server_sequences (name, value)
        VALUES ('room_id', max(coalesce((SELECT max(room_id) FROM rooms), 0),
                               coalesce((SELECT max(room_id) FROM round_log), 0), 0))
        ON CONFLICT(name) DO UPDATE SET value = max(value, excluded.value)`);
      // Existing rows seed the sequence; IDs deleted before migration cannot be reconstructed.
      db.run(`INSERT INTO server_sequences (name, value)
        VALUES ('account_uid', max(coalesce((SELECT max(uid) FROM accounts), 0), 1000))
        ON CONFLICT(name) DO UPDATE SET value = max(value, excluded.value)`);
    }).immediate();
    return db;
  } catch (error) {
    try { db.close(); } catch { /* preserve the initialization error */ }
    throw error;
  }
}
