import { afterAll, expect, test } from 'bun:test';
import { Database } from 'bun:sqlite';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDatabase } from '../src/db/schema.ts';
import { AccountStore } from '../src/db/accounts.ts';

const dir = mkdtempSync(join(tmpdir(), 'bnb-migration-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

test('an incompatible existing table cannot leave newly created tables or indexes behind', () => {
  const path = join(dir, 'incompatible.sqlite');
  const legacy = new Database(path, { create: true });
  legacy.run('CREATE TABLE accounts (account TEXT PRIMARY KEY, nick TEXT NOT NULL)');
  legacy.run("INSERT INTO accounts VALUES ('legacy', 'original')");
  legacy.close();
  expect(() => openDatabase(path)).toThrow();
  const inspect = new Database(path, { readonly: true });
  try {
    const tables = inspect.query<{ name: string }, []>(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    ).all().map(row => row.name);
    expect(tables).toEqual(['accounts']);
    expect(inspect.query('SELECT account, nick FROM accounts').all()).toEqual([{ account: 'legacy', nick: 'original' }]);
  } finally { inspect.close(); }
});

test('a late UID sequence failure rolls back the preceding room sequence seed', () => {
  const path = join(dir, 'sequence.sqlite');
  const initial = openDatabase(path);
  new AccountStore(initial).ensure('original', 'Original', 1);
  initial.run("INSERT INTO rooms (room_id, room_no, title, chief_uid) VALUES (41, 0, 'old', 1001)");
  initial.run("DELETE FROM server_sequences WHERE name = 'room_id'");
  initial.run(`CREATE TRIGGER fail_uid_seed BEFORE INSERT ON server_sequences
    WHEN NEW.name = 'account_uid' BEGIN SELECT RAISE(ABORT, 'injected uid seed failure'); END`);
  initial.close();
  expect(() => openDatabase(path)).toThrow('injected uid seed failure');
  const inspect = new Database(path, { readonly: true });
  try {
    expect(inspect.query("SELECT value FROM server_sequences WHERE name = 'room_id'").get()).toBeNull();
    expect(inspect.query("SELECT uid, nick FROM accounts WHERE account = 'original'").get()).toEqual({ uid: 1001, nick: 'Original' });
    expect(inspect.query('SELECT room_id, title FROM rooms').get()).toEqual({ room_id: 41, title: 'old' });
  } finally { inspect.close(); }
  const repair = new Database(path);
  repair.run('DROP TRIGGER fail_uid_seed');
  repair.close();
  const restored = openDatabase(path);
  try {
    expect(new AccountStore(restored).allocateRoomId()).toBe(42);
    expect(new AccountStore(restored).ensure('next', 'Next', 2).uid).toBe(1002);
  } finally { restored.close(); }
});

test('concurrent processes initialize one database and reserve distinct IDs', async () => {
  const path = join(dir, 'concurrent.sqlite');
  const schemaUrl = new URL('../src/db/schema.ts', import.meta.url).href;
  const accountsUrl = new URL('../src/db/accounts.ts', import.meta.url).href;
  const children = Array.from({ length: 4 }, (_, worker) => {
    const script = `
      import { openDatabase } from ${JSON.stringify(schemaUrl)};
      import { AccountStore } from ${JSON.stringify(accountsUrl)};
      const db = openDatabase(${JSON.stringify(path)});
      const store = new AccountStore(db);
      const rooms = [], users = [];
      for (let i = 0; i < 8; i++) {
        rooms.push(store.allocateRoomId());
        users.push(store.ensure('worker-${worker}-' + i, 'test', i).uid);
      }
      db.close(); console.log(JSON.stringify({rooms, users}));
    `;
    return Bun.spawn({ cmd: [process.execPath, '-e', script], stdout: 'pipe', stderr: 'pipe' });
  });
  const results = await Promise.all(children.map(async child => {
    const [out, err, code] = await Promise.all([
      new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited,
    ]);
    expect({ code, err }).toEqual({ code: 0, err: '' });
    return JSON.parse(out) as { rooms: number[]; users: number[] };
  }));
  const rooms = results.flatMap(r => r.rooms).sort((a, b) => a - b);
  const users = results.flatMap(r => r.users).sort((a, b) => a - b);
  expect(rooms).toEqual(Array.from({ length: 32 }, (_, i) => i + 1));
  expect(users).toEqual(Array.from({ length: 32 }, (_, i) => i + 1001));
  const final = openDatabase(path);
  try {
    expect(new AccountStore(final).allocateRoomId()).toBe(33);
    expect(new AccountStore(final).ensure('after', 'After', 1).uid).toBe(1033);
  } finally { final.close(); }
}, 30000);
