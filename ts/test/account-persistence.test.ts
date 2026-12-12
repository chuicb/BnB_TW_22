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

  test('an audit insert failure leaves every reward unchanged', () => {
    const db = openDatabase(':memory:');
    const store = new AccountStore(db);
    store.ensure('a', 'A', 1);
    db.run("CREATE TRIGGER fail_round BEFORE INSERT ON round_log BEGIN SELECT RAISE(ABORT, 'injected'); END");
    expect(() => store.recordRound({ roomId: 1, mapId: 298, teamMode: false, outcome: 'ffa:0',
      winners: [0], rewards: [{ account: 'a', reward: { won: true, lucciMultiplier: 1 } }] })).toThrow(/injected/);
    expect(store.get('a')!.wins).toBe(0);
    expect(db.query<{ n: number }, []>('SELECT count(*) AS n FROM round_log').get()!.n).toBe(0);
    db.close();
  });

  test('a missing account rolls back earlier updates and the audit row', () => {
    const db = openDatabase(':memory:');
    const store = new AccountStore(db);
    store.ensure('a', 'A', 1);
    expect(() => store.recordRound({ roomId: 1, mapId: 298, teamMode: false, outcome: 'ffa:0',
      winners: [0], rewards: [
        { account: 'a', reward: { won: true, lucciMultiplier: 1 } },
        { account: 'missing', reward: { won: false, lucciMultiplier: 1 } },
      ] })).toThrow(/no longer exists/);
    expect(store.get('a')!.wins).toBe(0);
    expect(db.query<{ n: number }, []>('SELECT count(*) AS n FROM round_log').get()!.n).toBe(0);
    db.close();
  });
});
