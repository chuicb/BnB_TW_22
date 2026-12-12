import { afterAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AccountStore } from '../src/db/accounts.ts';
import { openDatabase } from '../src/db/schema.ts';

const dir = mkdtempSync(join(tmpdir(), 'bnb-account-persistence-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

/** Separate Bun processes exercise real SQLite writer locks, not just one JS event loop. */
async function workers(path: string, body: string, count: number): Promise<void> {
  const schema = new URL('../src/db/schema.ts', import.meta.url).pathname;
  const accounts = new URL('../src/db/accounts.ts', import.meta.url).pathname;
  const processes = Array.from({ length: count }, (_, index) => {
    const script = `import {openDatabase} from ${JSON.stringify(schema)};
      import {AccountStore} from ${JSON.stringify(accounts)};
      const db = openDatabase(${JSON.stringify(path)});
      const store = new AccountStore(db);
      const worker = ${index};
      ${body}
      db.close();`;
    return Bun.spawn(['bun', '-e', script], { stdout: 'pipe', stderr: 'pipe' });
  });
  const results = await Promise.all(processes.map(async (p) => ({
    code: await p.exited,
    stderr: await new Response(p.stderr).text(),
    stdout: await new Response(p.stdout).text(),
  })));
  for (const r of results) {
    if (r.code !== 0) throw new Error(`worker exit ${r.code}: ${r.stderr}\n${r.stdout}`);
  }
}

describe('persistent account identity and round rewards', () => {
  test('legacy rows seed UID allocation, which remains monotonic after deletion and reopen', () => {
    const path = join(dir, 'migration.sqlite');
    const legacy = openDatabase(path);
    legacy.run("INSERT INTO accounts(account, uid, nick) VALUES ('old', 5000, 'old')");
    legacy.run("DELETE FROM server_sequences WHERE name = 'account_uid'");
    legacy.close();
    const upgraded = openDatabase(path);
    const store = new AccountStore(upgraded);
    expect(store.ensure('new', 'new', 1).uid).toBe(5001);
    upgraded.run("DELETE FROM accounts WHERE account IN ('old', 'new')");
    upgraded.close();
    const reopened = openDatabase(path);
    expect(new AccountStore(reopened).ensure('newer', 'newer', 2).uid).toBe(5002);
    reopened.close();
  });

  test('sequence exhaustion rejects new accounts but still permits existing ones', () => {
    const db = openDatabase(':memory:');
    const store = new AccountStore(db);
    const account = store.ensure('existing', 'old', 1);
    db.run("UPDATE server_sequences SET value = 4294967295 WHERE name = 'account_uid'");
    expect(() => store.ensure('new', 'new', 2)).toThrow(/UID sequence/);
    expect(store.ensure('existing', 'updated', 3).uid).toBe(account.uid);
    expect(store.get('new')).toBeNull();
    db.close();
  });

  test('preserving a nickname is atomic and still initializes new accounts', () => {
    const db = openDatabase(':memory:');
    const store = new AccountStore(db);
    try {
      const first = store.ensure('existing', 'Original', 1);
      const refreshed = store.ensurePreservingNickname('existing', 10);
      expect(refreshed.uid).toBe(first.uid);
      expect(refreshed.nick).toBe('Original');
      expect(refreshed.last_seen).toBe(10);
      const created = store.ensurePreservingNickname('new', 20);
      expect(created.nick).toBe('new');
      expect(created.uid).toBeGreaterThan(first.uid);
      expect(created.last_seen).toBe(20);
      expect(store.ensure('existing', 'ExplicitRename', 30).nick).toBe('ExplicitRename');
    } finally { db.close(); }
  });

  test('nickname-preserving ensure rolls back updates and UID allocation on failure', () => {
    const db = openDatabase(':memory:');
    const store = new AccountStore(db);
    try {
      const existing = store.ensure('existing', 'Original', 1);
      db.run(`CREATE TRIGGER fail_update AFTER UPDATE ON accounts
        BEGIN SELECT RAISE(ABORT, 'update failure'); END`);
      expect(() => store.ensurePreservingNickname('existing', 2)).toThrow(/update failure/);
      expect(store.get('existing')).toEqual(existing);
      db.run('DROP TRIGGER fail_update');
      db.run(`CREATE TRIGGER fail_insert AFTER INSERT ON accounts
        BEGIN SELECT RAISE(ABORT, 'insert failure'); END`);
      expect(() => store.ensurePreservingNickname('new', 3)).toThrow(/insert failure/);
      expect(store.get('new')).toBeNull();
      db.run('DROP TRIGGER fail_insert');
      expect(store.ensurePreservingNickname('new', 4).uid).toBe(existing.uid + 1);
    } finally { db.close(); }
  });

  test('nickname-preserving ensure respects a replacement committed before its transaction', () => {
    const path = join(dir, 'nickname-replacement.sqlite');
    const db = openDatabase(path);
    const other = openDatabase(path);
    try {
      const store = new AccountStore(db);
      const writer = new AccountStore(other);
      const old = store.ensure('account', 'Old', 1);
      other.run("DELETE FROM accounts WHERE account = 'account'");
      const replacement = writer.ensure('account', 'New', 2);
      expect(replacement.uid).not.toBe(old.uid);
      const result = store.ensurePreservingNickname('account', 3);
      expect(result.uid).toBe(replacement.uid);
      expect(result.nick).toBe('New');
      expect(result.last_seen).toBe(3);
    } finally { other.close(); db.close(); }
  });

  test('nickname-preserving ensure holds a SQLite writer lock across the read', () => {
    const path = join(dir, 'nickname-lock.sqlite');
    const db = openDatabase(path);
    const store = new AccountStore(db);
    try {
      const before = store.ensure('locked', 'Initial', 1);
      const script = `import { Database } from 'bun:sqlite';
        const db = new Database(${JSON.stringify(path)}); db.run('PRAGMA busy_timeout=0');
        try { db.run("UPDATE accounts SET nick='OtherWriter' WHERE account='locked'"); console.log('updated'); }
        catch (e) { console.log('busy:' + e.code); } finally { db.close(); }`;
      const attempt = () => {
        const p = Bun.spawnSync(['bun', '-e', script], { stdout: 'pipe', stderr: 'pipe' });
        expect(p.exitCode).toBe(0);
        return p.stdout.toString().trim();
      };
      expect(attempt()).toBe('updated');
      const originalGet = store.get.bind(store);
      let tried = false;
      store.get = account => {
        if (!tried) { tried = true; expect(attempt()).toMatch(/^busy:SQLITE_BUSY/); }
        return originalGet(account);
      };
      const row = store.ensurePreservingNickname('locked', 2);
      expect(tried).toBe(true);
      expect(row.uid).toBe(before.uid);
      expect(row.nick).toBe('OtherWriter');
      expect(row.last_seen).toBe(2);
      expect(attempt()).toBe('updated');
    } finally { db.close(); }
  }, 20000);

  test('a failed insert rolls back the UID reservation', () => {
    const db = openDatabase(':memory:');
    const store = new AccountStore(db);
    db.run("CREATE TRIGGER fail_account BEFORE INSERT ON accounts BEGIN SELECT RAISE(ABORT, 'injected'); END");
    expect(() => store.ensure('a', 'A', 1)).toThrow(/injected/);
    db.run('DROP TRIGGER fail_account');
    expect(store.ensure('a', 'A', 2).uid).toBe(1001);
    db.close();
  });

  test('parallel processes allocate unique IDs, including for the same account', async () => {
    const path = join(dir, 'concurrent-accounts.sqlite');
    openDatabase(path).close();
    await workers(path, `
      for (let i = 0; i < 10; i++) store.ensure('w' + worker + '-' + i, 'n', i);
      store.ensure('shared', 'n', 1);
    `, 6);
    const db = openDatabase(path);
    const rows = db.query<{ account: string; uid: number }, []>('SELECT account, uid FROM accounts').all();
    expect(rows).toHaveLength(61);
    expect(new Set(rows.map((r) => r.uid)).size).toBe(61);
    expect(rows.filter((r) => r.account === 'shared')).toHaveLength(1);
    db.close();
  }, 20000);

  test('parallel reward writes do not lose increments', async () => {
    const path = join(dir, 'concurrent-rewards.sqlite');
    const initial = openDatabase(path);
    new AccountStore(initial).ensure('shared', 'n', 1);
    initial.close();
    await workers(path, `
      for (let i = 0; i < 25; i++) store.applyRound('shared', {won: true, lucciMultiplier: 1});
    `, 4);
    const db = openDatabase(path);
    const row = new AccountStore(db).get('shared')!;
    expect([row.wins, row.exp, row.grade, row.lucci]).toEqual([100, 10000, 11, 5500]);
    db.close();
  }, 20000);

  test('channel snapshot rejects a replacement UID without changing it and loads a coherent profile', () => {
    const path = join(dir, 'channel-snapshot.sqlite');
    const db = openDatabase(path);
    const other = openDatabase(path);
    const store = new AccountStore(db);
    const writer = new AccountStore(other);
    try {
      const first = store.ensure('account', 'First', 1);
      writer.setCashItem('account', 91, 3);
      const snapshot = store.channelSnapshot('account', first.uid, 'First', 2)!;
      expect(snapshot.row.uid).toBe(first.uid);
      expect(snapshot.row.last_seen).toBe(2);
      expect([...snapshot.cash.items]).toEqual([[91, 3]]);
      expect(snapshot.cash.revision).toBe(writer.cashSnapshot('account').revision);
      other.run("DELETE FROM accounts WHERE account = 'account'");
      const replacement = writer.ensure('account', 'Replacement', 3);
      writer.setCashItem('account', 91, 7);
      expect(replacement.uid).not.toBe(first.uid);
      expect(store.channelSnapshot('account', first.uid, 'First', 4)).toBeNull();
      expect(store.get('account')).toEqual(replacement);
      expect([...store.cashSnapshot('account').items]).toEqual([[91, 7]]);
      expect(store.channelSnapshot('missing', first.uid, 'Missing', 4)).toBeNull();
      expect(store.get('missing')).toBeNull();
      const legacy = store.channelSnapshot('legacy', 0, 'Legacy', 5)!;
      expect(legacy.row.account).toBe('legacy');
      expect(legacy.row.nick).toBe('Legacy');
      expect(legacy.cash.revision).toBe(0);
      expect(legacy.cash.items.size).toBe(0);
    } finally { other.close(); db.close(); }
  });

  test('a separate SQLite writer cannot change the account inside a channel snapshot', () => {
    const path = join(dir, 'channel-lock.sqlite');
    const db = openDatabase(path);
    const store = new AccountStore(db);
    try {
      const first = store.ensure('locked', 'Initial', 1);
      const script = `import { Database } from 'bun:sqlite';
        const db = new Database(${JSON.stringify(path)}); db.run('PRAGMA busy_timeout=0');
        try { db.run("UPDATE accounts SET nick='OtherWriter' WHERE account='locked'"); console.log('updated'); }
        catch (e) { console.log('busy:' + e.code); } finally { db.close(); }`;
      const attempt = () => {
        const p = Bun.spawnSync(['bun', '-e', script], { stdout: 'pipe', stderr: 'pipe' });
        expect(p.exitCode).toBe(0);
        return p.stdout.toString().trim();
      };
      expect(attempt()).toBe('updated'); // positive control: the second process can write normally
      const originalGet = store.get.bind(store);
      let tried = false;
      store.get = (account) => {
        if (!tried) {
          tried = true;
          expect(attempt()).toMatch(/^busy:SQLITE_BUSY/);
        }
        return originalGet(account);
      };
      const result = store.channelSnapshot('locked', first.uid, 'Session', 2)!;
      expect(tried).toBe(true);
      expect(result.row.uid).toBe(first.uid);
      expect(result.row.nick).toBe('OtherWriter');
      expect(store.get('locked')?.nick).toBe('OtherWriter');
    } finally { db.close(); }
  }, 20000);

  test('an identity-changing account trigger rolls the channel snapshot back', () => {
    const db = openDatabase(':memory:');
    const store = new AccountStore(db);
    try {
      const before = store.ensure('account', 'Original', 1);
      db.run(`CREATE TRIGGER change_identity AFTER UPDATE OF nick ON accounts
        BEGIN UPDATE accounts SET uid = uid + 10 WHERE account = NEW.account; END`);
      for (const ticketUid of [before.uid, 0]) {
        expect(() => store.channelSnapshot('account', ticketUid, 'NewNick', 2)).toThrow(/identity changed/);
        expect(store.get('account')).toEqual(before);
      }
    } finally { db.close(); }
  });

  test('round rewards require a UID and reject a same-name replacement atomically', () => {
    const db = openDatabase(':memory:');
    const store = new AccountStore(db);
    try {
      const first = store.ensure('a', 'A', 1);
      const old = store.ensure('b', 'B', 1);
      db.run("DELETE FROM accounts WHERE account = 'b'");
      const replacement = store.ensure('b', 'New', 2);
      const entry = { roomId: 1, mapId: 298, teamMode: false, outcome: 'ffa:0', winners: [0],
        rewards: [
          { account: 'a', uid: first.uid, reward: { won: true, lucciMultiplier: 1 } },
          { account: 'b', uid: old.uid, reward: { won: false, lucciMultiplier: 1 } },
        ] };
      expect(() => store.recordRound(entry)).toThrow(/UID changed/);
      expect(store.get('a')).toEqual(first);
      expect(store.get('b')).toEqual(replacement);
      expect(db.query<{ n: number }, []>('SELECT count(*) AS n FROM round_log').get()!.n).toBe(0);
      for (const uid of [0, NaN, undefined as unknown as number]) {
        expect(() => store.recordRound({ ...entry, rewards: [{ ...entry.rewards[0]!, uid }] })).toThrow(/invalid round account UID/);
        expect(store.get('a')).toEqual(first);
        expect(db.query<{ n: number }, []>('SELECT count(*) AS n FROM round_log').get()!.n).toBe(0);
      }
      const rows = store.recordRound({ ...entry, rewards: [entry.rewards[0]!, { ...entry.rewards[1]!, uid: replacement.uid }] });
      expect(rows[0]!.wins).toBe(1);
      expect(rows[1]!.losses).toBe(1);
      expect(db.query<{ n: number }, []>('SELECT count(*) AS n FROM round_log').get()!.n).toBe(1);
    } finally { db.close(); }
  });

  test('an audit insert failure leaves every reward unchanged', () => {
    const db = openDatabase(':memory:');
    const store = new AccountStore(db);
    const { uid } = store.ensure('a', 'A', 1);
    db.run("CREATE TRIGGER fail_round BEFORE INSERT ON round_log BEGIN SELECT RAISE(ABORT, 'injected'); END");
    expect(() => store.recordRound({ roomId: 1, mapId: 298, teamMode: false, outcome: 'ffa:0',
      winners: [0], rewards: [{ account: 'a', uid, reward: { won: true, lucciMultiplier: 1 } }] })).toThrow(/injected/);
    expect(store.get('a')!.wins).toBe(0);
    expect(db.query<{ n: number }, []>('SELECT count(*) AS n FROM round_log').get()!.n).toBe(0);
    db.close();
  });

  test('a missing account rolls back earlier updates and the audit row', () => {
    const db = openDatabase(':memory:');
    const store = new AccountStore(db);
    const { uid } = store.ensure('a', 'A', 1);
    expect(() => store.recordRound({ roomId: 1, mapId: 298, teamMode: false, outcome: 'ffa:0',
      winners: [0], rewards: [
        { account: 'a', uid, reward: { won: true, lucciMultiplier: 1 } },
        { account: 'missing', uid: 1002, reward: { won: false, lucciMultiplier: 1 } },
      ] })).toThrow(/no longer exists/);
    expect(store.get('a')!.wins).toBe(0);
    expect(db.query<{ n: number }, []>('SELECT count(*) AS n FROM round_log').get()!.n).toBe(0);
    db.close();
  });
});
