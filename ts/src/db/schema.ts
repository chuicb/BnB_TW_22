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
  -- Monotonic ms of last login; drives LRU eviction, never gameplay.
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
 * startup anyway (`rooms` is not consulted), so this table is evidence, not state. A row is
 * written when a room is created and marked closed when it is destroyed; nothing reads it back.
 *
 * Only what survives a restart is here -- bombs, timers and sessions are process state.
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

/** One row per completed round, so win/loss totals can be audited against the summaries. */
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

const INDEXES = `
CREATE INDEX IF NOT EXISTS idx_accounts_uid ON accounts(uid);
CREATE INDEX IF NOT EXISTS idx_accounts_last_seen ON accounts(last_seen);
CREATE INDEX IF NOT EXISTS idx_rooms_world_channel ON rooms(world, channel, closed);
CREATE INDEX IF NOT EXISTS idx_round_log_room ON round_log(room_id);
`;

export const SCHEMA_STATEMENTS: readonly string[] = [
  ACCOUNTS,
  CASH_ITEMS,
  ROOMS,
  ROUND_LOG,
  INDEXES,
];

/**
 * Open a database and apply the schema.
 *
 * `path` is ':memory:' for tests. WAL is enabled for file databases so a crash cannot
 * leave a half-written profile behind; the profile write path is a single statement so
 * it is already atomic, but WAL also lets the lobby directory read while a round writes.
 */
export function openDatabase(path = ':memory:'): Database {
  const db = new Database(path, { create: true });
  db.run('PRAGMA foreign_keys = ON');
  if (path !== ':memory:') {
    db.run('PRAGMA journal_mode = WAL');
  }
  // synchronous=NORMAL is safe under WAL and avoids an fsync per round summary.
  db.run('PRAGMA synchronous = NORMAL');
  for (const stmt of SCHEMA_STATEMENTS) db.run(stmt);
  return db;
}
