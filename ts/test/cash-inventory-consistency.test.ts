import { afterAll, expect, test } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDatabase } from '../src/db/schema.ts';
import { AccountStore } from '../src/db/accounts.ts';

const dir = mkdtempSync(join(tmpdir(), 'bnb-cash-cas-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

test('inventory compares both account identity and prior count; zero never resurrects a row', () => {
  const path = join(dir, 'compare.sqlite');
  const db = openDatabase(path);
  const store = new AccountStore(db);
  try {
    const { uid } = store.ensure('account', 'Account', 0);
    store.setCashItem('account', 91, 3);
    expect(store.compareAndSetCashItem('account', uid, 91, 3, 2)).toBe(true);
    expect(store.compareAndSetCashItem('account', uid, 91, 3, 2)).toBe(false);
    expect(store.compareAndSetCashItem('account', uid + 1, 91, 2, 1)).toBe(false);
    expect(store.cashItems('account').get(91)).toBe(2);
    expect(store.compareAndSetCashItem('account', uid, 91, 2, 0)).toBe(true);
    expect(store.compareAndSetCashItem('account', uid, 91, 2, 1)).toBe(false);
    expect(store.compareAndSetCashItem('account', uid, 91, 0, 0)).toBe(true);
    expect(store.cashItems('account').has(91)).toBe(false);
    store.setCashItem('account', 91, 5);
    expect(store.compareAndSetCashItem('account', uid, 91, 0, 0)).toBe(false);
    db.run('DELETE FROM accounts WHERE account = ?', ['account']);
    expect(store.compareAndSetCashItem('account', uid, 91, 0, 0)).toBe(false);
    const replacement = store.ensure('account', 'New', 1);
    store.setCashItem('account', 91, 2);
    expect(replacement.uid).not.toBe(uid);
    expect(store.compareAndSetCashItem('account', uid, 91, 2, 1)).toBe(false);
    expect(store.cashItems('account').get(91)).toBe(2);
    expect(() => store.compareAndSetCashItem('account', replacement.uid, 91, 2, 3)).toThrow();
    expect(() => store.compareAndSetCashItem('account', replacement.uid, 91, -1, 0)).toThrow();
  } finally { db.close(); }
});

test('two processes with the same snapshot cannot both spend it', async () => {
  const path = join(dir, 'workers.sqlite');
  const db = openDatabase(path);
  const initial = new AccountStore(db);
  const { uid } = initial.ensure('account', 'Account', 0);
  initial.setCashItem('account', 91, 3);
  db.close();
  const schemaUrl = new URL('../src/db/schema.ts', import.meta.url).href;
  const accountsUrl = new URL('../src/db/accounts.ts', import.meta.url).href;
  const script = `
    import { openDatabase } from ${JSON.stringify(schemaUrl)};
    import { AccountStore } from ${JSON.stringify(accountsUrl)};
    const db = openDatabase(${JSON.stringify(path)});
    const ok = new AccountStore(db).compareAndSetCashItem('account', ${uid}, 91, 3, 2);
    db.close(); console.log(JSON.stringify(ok));
  `;
  const workers = Array.from({ length: 2 }, () => Bun.spawn({
    cmd: [process.execPath, '-e', script], stdout: 'pipe', stderr: 'pipe',
  }));
  const result = await Promise.all(workers.map(async child => {
    const [out, err, code] = await Promise.all([
      new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited,
    ]);
    expect({ code, err }).toEqual({ code: 0, err: '' });
    return JSON.parse(out) as boolean;
  }));
  expect(result.filter(Boolean)).toHaveLength(1);
  const final = openDatabase(path);
  try { expect(new AccountStore(final).cashItems('account').get(91)).toBe(2); }
  finally { final.close(); }
}, 30000);
