/**
 * Account store behaviour.
 *
 * These assertions encode the reward arithmetic the wire protocol exposes in S->C 70, so
 * a change to the formula shows up here instead of as a wrong number on the client.
 */
import { beforeEach, describe, expect, test } from 'bun:test';
import type { Database } from 'bun:sqlite';

import { AccountStore } from '../src/db/accounts.ts';
import { openDatabase } from '../src/db/schema.ts';

let db: Database;
let store: AccountStore;

beforeEach(() => {
  db = openDatabase(':memory:');
  store = new AccountStore(db);
});

describe('account creation', () => {
  test('new account starts with the reference starting Lucci and grade 1', () => {
    const row = store.ensure('alice', 'Alice', 1000);
    expect(row.uid).toBe(1001);
    expect(row.grade).toBe(1);
    expect(row.exp).toBe(0);
    expect(row.lucci).toBe(500);
    expect(row.wins).toBe(0);
    expect(row.losses).toBe(0);
  });

  test('uids are allocated sequentially from 1001', () => {
    expect(store.ensure('a', 'A', 1).uid).toBe(1001);
    expect(store.ensure('b', 'B', 2).uid).toBe(1002);
    expect(store.ensure('c', 'C', 3).uid).toBe(1003);
  });

  test('ensuring an existing account does not allocate a new uid', () => {
    const first = store.ensure('a', 'A', 1);
    const again = store.ensure('a', 'A', 5);
    expect(again.uid).toBe(first.uid);
    expect(again.last_seen).toBe(5);
  });

  test('nickname changes are persisted', () => {
    store.ensure('a', 'Old', 1);
    const row = store.ensure('a', 'New', 2);
    expect(row.nick).toBe('New');
    expect(store.get('a')!.nick).toBe('New');
  });

  test('deleting the highest uid never makes it available to a new account', () => {
    const a = store.ensure('a', 'A', 1);
    const b = store.ensure('b', 'B', 2);
    db.run('DELETE FROM accounts WHERE account = ?', ['b']);
    const c = store.ensure('c', 'C', 3);
    expect(c.uid).toBeGreaterThan(b.uid);
    expect(c.uid).toBeGreaterThan(a.uid);
  });

  test('lookup by uid and by account agree', () => {
    const created = store.ensure('a', 'A', 1);
    expect(store.getByUid(created.uid)!.account).toBe('a');
    expect(store.get(created.account)!.uid).toBe(created.uid);
  });

  test('unknown account returns null', () => {
    expect(store.get('nobody')).toBeNull();
    expect(store.getByUid(9999)).toBeNull();
  });
});

describe('round rewards', () => {
  test('a win adds 1 win, 100 exp, 50 lucci at multiplier 1', () => {
    store.ensure('a', 'A', 1);
    const row = store.applyRound('a', { won: true, lucciMultiplier: 1 })!;
    expect(row.wins).toBe(1);
    expect(row.exp).toBe(100);
    expect(row.lucci).toBe(550);
  });

  test('a win with multiplier 3 pays 150 lucci', () => {
    store.ensure('a', 'A', 1);
    const row = store.applyRound('a', { won: true, lucciMultiplier: 3 })!;
    expect(row.lucci).toBe(500 + 150);
  });

  test('multiplier 0 is clamped to 1 -- otherwise the prize would be zero', () => {
    store.ensure('a', 'A', 1);
    const row = store.applyRound('a', { won: true, lucciMultiplier: 0 })!;
    expect(row.lucci).toBe(550);
  });

  test('a loss adds 1 loss and 20 exp but no lucci and no grade', () => {
    store.ensure('a', 'A', 1);
    const row = store.applyRound('a', { won: false, lucciMultiplier: 1 })!;
    expect(row.losses).toBe(1);
    expect(row.exp).toBe(20);
    expect(row.lucci).toBe(500);
    expect(row.grade).toBe(1);
  });

  /**
   * The multiplier reaches the client twice: as S->C 141 byte 0 (the authoritative pickup tail)
   * and as the reward arithmetic. The reference keeps one room property for both, and nothing
   * ever raises it. The port sent two independent literal `1`s -- the shape that drifts, because
   * only the packet is observable, so raising the reward without the packet (or the reverse)
   * would look correct from inside the server.
   */
  test('the normal multiplier is one shared constant, not two literals', async () => {
    const { LUCCI_MULTIPLIER_NORMAL } = await import('../src/db/accounts.ts');
    expect(LUCCI_MULTIPLIER_NORMAL).toBe(1);
    // The reward path is the only writer, and it goes through `applyRound`.
    store.ensure('shared', 'S', 1);
    const row = store.applyRound('shared', { won: true, lucciMultiplier: LUCCI_MULTIPLIER_NORMAL })!;
    expect(row.lucci).toBe(500 + 50);
  });

  test('grade rises exactly at 1000 exp and never falls', () => {
    store.ensure('a', 'A', 1);
    for (let i = 0; i < 10; i++) store.applyRound('a', { won: true, lucciMultiplier: 1 });
    expect(store.get('a')!.exp).toBe(1000);
    expect(store.get('a')!.grade).toBe(2);
    // A loss afterwards must not reduce the grade.
    store.applyRound('a', { won: false, lucciMultiplier: 1 });
    expect(store.get('a')!.grade).toBe(2);
  });

  test('unknown account is a no-op, not an insert', () => {
    expect(store.applyRound('ghost', { won: true, lucciMultiplier: 1 })).toBeNull();
    expect(store.get('ghost')).toBeNull();
  });
});

describe('cash items', () => {
  test('inventory comes back ordered by type id', () => {
    const row = store.ensure('a', 'A', 1);
    db.run('INSERT INTO cash_items (account, type_id, count) VALUES (?, ?, ?)', [row.account, 30, 2]);
    db.run('INSERT INTO cash_items (account, type_id, count) VALUES (?, ?, ?)', [row.account, 10, 5]);
    const items = store.cashItems('a');
    expect([...items.keys()]).toEqual([10, 30]);
    expect(items.get(10)).toBe(5);
    expect(items.get(30)).toBe(2);
  });

  test('deleting an account cascades to its inventory', () => {
    const row = store.ensure('a', 'A', 1);
    db.run('INSERT INTO cash_items (account, type_id, count) VALUES (?, 1, 1)', [row.account]);
    db.run('DELETE FROM accounts WHERE account = ?', ['a']);
    const left = db.query('SELECT COUNT(*) AS n FROM cash_items').get() as { n: number };
    expect(left.n).toBe(0);
  });

  test('the count CHECK rejects zero', () => {
    const row = store.ensure('a', 'A', 1);
    expect(() =>
      db.run('INSERT INTO cash_items (account, type_id, count) VALUES (?, 1, 0)', [row.account]),
    ).toThrow();
  });

  test('setCashItem inserts, then overwrites in place', () => {
    store.ensure('a', 'A', 1);
    store.setCashItem('a', 30, 2);
    expect(store.cashItems('a').get(30)).toBe(2);
    store.setCashItem('a', 30, 7);
    // One row, not two: the upsert has to key on (account, type_id).
    expect(store.cashItems('a').get(30)).toBe(7);
    const rows = db.query('SELECT COUNT(*) AS n FROM cash_items WHERE type_id = 30').get() as { n: number };
    expect(rows.n).toBe(1);
  });

  test('setCashItem with a zero deletes rather than storing a zero', () => {
    // The table's CHECK forbids a zero row, so an UPDATE-to-zero would throw. Deleting is also
    // what the reference's reader does implicitly (`if v > 0`), so the two agree.
    store.ensure('a', 'A', 1);
    store.setCashItem('a', 30, 3);
    expect(store.cashItems('a').get(30)).toBe(3);
    expect(() => store.setCashItem('a', 30, 0)).not.toThrow();
    expect(store.cashItems('a').has(30)).toBe(false);
  });
});

describe('persistence', () => {
  test('a profile survives closing and reopening the database', () => {
    const path = `/tmp/bnb-db-test-${process.pid}-${Date.now()}.sqlite`;
    const first = openDatabase(path);
    new AccountStore(first).ensure('persist', 'P', 1);
    new AccountStore(first).applyRound('persist', { won: true, lucciMultiplier: 2 });
    first.close();

    const second = openDatabase(path);
    const row = new AccountStore(second).get('persist')!;
    expect(row.wins).toBe(1);
    expect(row.exp).toBe(100);
    expect(row.lucci).toBe(600);
    second.close();
    // Clean up the WAL sidecars too.
    for (const suffix of ['', '-wal', '-shm']) {
      try {
        require('node:fs').unlinkSync(path + suffix);
      } catch {
        /* already gone */
      }
    }
  });
});

describe('pruning', () => {
  test('prune is a no-op while under the limit', () => {
    store.ensure('a', 'A', 1);
    expect(store.pruneOffline(new Set(), 100)).toBe(0);
    expect(store.get('a')).not.toBeNull();
  });

  test('prune never touches an account that is currently online', () => {
    for (let i = 0; i < 20; i++) store.ensure(`acct${i}`, `N${i}`, i);
    const online = new Set(['acct19']);
    const removed = store.pruneOffline(online, 10);
    expect(removed).toBeGreaterThan(0);
    expect(store.get('acct19')).not.toBeNull();
    // The oldest offline rows go first.
    expect(store.get('acct0')).toBeNull();
  });
});

describe('the audit tables are written, not just declared', () => {
  /**
   * §134: `rooms` and `round_log` were created by `openDatabase` and then never written by
   * anything, and no test asserted they existed. A table nothing touches is not a feature that
   * works — its correctness is unknown, not verified. These assert the two writers.
   */
  test('a room can be logged open and then closed', () => {
    store.logRoomOpened({ roomId: 7, roomNo: 3, title: 'T', world: 1, channel: 0, mapId: 298, mode: 0,
      chiefUid: 1001, f2002: 0, mapGroup: 0, maxSlots: 8 });
    const row = db.query<{ room_no: number; title: string; closed: number }, [number]>(
      'SELECT room_no, title, closed FROM rooms WHERE room_id = ?',
    ).get(7)!;
    expect(row.room_no).toBe(3);
    expect(row.title).toBe('T');
    expect(row.closed).toBe(0);
    store.logRoomClosed(7);
    expect(
      db.query<{ closed: number }, [number]>('SELECT closed FROM rooms WHERE room_id = ?').get(7)!.closed,
    ).toBe(1);
  });

  test('closing a room that was never opened is a no-op, not an insert', () => {
    // `onRoomClosed` fires from `broadcastRoomRemove`, which both destroy paths reach. A room
    // destroyed without an open record (a refused create, or a reopen after restart) must not
    // conjure a row with a NULL title.
    const before = db.query<{ n: number }, []>('SELECT COUNT(*) AS n FROM rooms').get()!.n;
    store.logRoomClosed(999_999);
    expect(db.query<{ n: number }, []>('SELECT COUNT(*) AS n FROM rooms').get()!.n).toBe(before);
  });

  test('a decided round appends one round_log row carrying the winners', () => {
    store.logRound({ roomId: 7, mapId: 298, teamMode: false, outcome: 'ffa:2', winners: [2, 5] });
    const row = db.query<{ map_id: number; team_mode: number; outcome: string; winners: string }, []>(
      'SELECT map_id, team_mode, outcome, winners FROM round_log ORDER BY id DESC LIMIT 1',
    ).get()!;
    expect(row.map_id).toBe(298);
    expect(row.team_mode).toBe(0);
    expect(row.outcome).toBe('ffa:2');
    expect(row.winners).toBe('2,5'); // comma-separated slots; a team win credits several
    // A team round records the mode, which is what distinguishes the two credit rules.
    store.logRound({ roomId: 7, mapId: 298, teamMode: true, outcome: 'team:1', winners: [0, 1] });
    const t = db.query<{ team_mode: number; outcome: string }, []>(
      'SELECT team_mode, outcome FROM round_log ORDER BY id DESC LIMIT 1',
    ).get()!;
    expect(t.team_mode).toBe(1);
    expect(t.outcome).toBe('team:1');
  });

  test('the schema statements are all applied by openDatabase', () => {
    // A statement that is in SCHEMA_STATEMENTS but never run would leave a table missing and
    // every query above would throw; this makes the failure say so directly.
    const names = db
      .query<{ name: string }, []>("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
      .all()
      .map((r) => r.name);
    for (const t of ['accounts', 'cash_items', 'rooms', 'round_log']) {
      expect(names).toContain(t);
    }
    const idx = db
      .query<{ name: string }, []>("SELECT name FROM sqlite_master WHERE type = 'index'")
      .all()
      .map((r) => r.name);
    for (const i of ['idx_accounts_uid', 'idx_accounts_last_seen', 'idx_rooms_world_channel', 'idx_round_log_room']) {
      expect(idx).toContain(i);
    }
  });
});
