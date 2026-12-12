import { afterAll, expect, test } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDatabase } from '../src/db/schema.ts';
import { AccountStore } from '../src/db/accounts.ts';

const dir = mkdtempSync(join(tmpdir(), 'bnb-cash-cas-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

test('inventory compares identity, count and revision including empty inventory', () => {
  const path = join(dir, 'compare.sqlite');
  const db = openDatabase(path);
  const store = new AccountStore(db);
  try {
    const { uid } = store.ensure('account', 'Account', 0);
    expect(store.cashSnapshot('account').revision).toBe(0);
    store.setCashItem('account', 91, 3);
    let version = store.cashSnapshot('account').revision;
    expect(version).toBe(1);
    expect(store.compareAndSetCashItem('account', uid, 91, 3, 2, version)).toBe(2);
    expect(store.compareAndSetCashItem('account', uid, 91, 3, 2, version)).toBeNull();
    version = store.cashSnapshot('account').revision;
    expect(store.compareAndSetCashItem('account', uid + 1, 91, 2, 1, version)).toBeNull();
    expect(store.cashItems('account').get(91)).toBe(2);
    expect(store.compareAndSetCashItem('account', uid, 91, 2, 0, version)).toBe(3);
    version = store.cashSnapshot('account').revision;
    expect(store.compareAndSetCashItem('account', uid, 91, 2, 1, version)).toBeNull();
    expect(store.compareAndSetCashItem('account', uid, 91, 0, 0, version)).toBe(version);
    expect(store.cashItems('account').has(91)).toBe(false);
    store.setCashItem('account', 91, 5);
    expect(store.compareAndSetCashItem('account', uid, 91, 0, 0, version)).toBeNull();
    db.run('DELETE FROM accounts WHERE account = ?', ['account']);
    expect(db.query("SELECT revision FROM cash_inventory_revisions WHERE account = 'account'").get()).toBeNull();
    expect(store.compareAndSetCashItem('account', uid, 91, 0, 0, version)).toBeNull();
    const replacement = store.ensure('account', 'New', 1);
    store.setCashItem('account', 91, 2);
    version = store.cashSnapshot('account').revision;
    expect(replacement.uid).not.toBe(uid);
    expect(store.compareAndSetCashItem('account', uid, 91, 2, 1, version)).toBeNull();
    expect(store.cashItems('account').get(91)).toBe(2);
    expect(() => store.compareAndSetCashItem('account', replacement.uid, 91, 2, 3, version)).toThrow();
    expect(() => store.compareAndSetCashItem('account', replacement.uid, 91, -1, 0, version)).toThrow();
  } finally { db.close(); }
});

test('raw SQL updates, delete/reinsert and another item invalidate old revisions', () => {
  const db = openDatabase(join(dir, 'raw.sqlite'));
  const store = new AccountStore(db);
  try {
    const { uid } = store.ensure('account', 'Account', 0);
    store.setCashItem('account', 91, 3);
    const old = store.cashSnapshot('account');
    db.run("UPDATE cash_items SET count = 1 WHERE account = 'account' AND type_id = 91");
    db.run("UPDATE cash_items SET count = 3 WHERE account = 'account' AND type_id = 91");
    expect(store.cashSnapshot('account').revision).toBeGreaterThan(old.revision);
    expect(store.compareAndSetCashItem('account', uid, 91, 3, 2, old.revision)).toBeNull();
    const next = store.cashSnapshot('account');
    db.run("DELETE FROM cash_items WHERE account = 'account' AND type_id = 91");
    db.run("INSERT INTO cash_items (account, type_id, count) VALUES ('account', 91, 3)");
    expect(store.compareAndSetCashItem('account', uid, 91, 3, 2, next.revision)).toBeNull();
    const afterInsert = store.cashSnapshot('account');
    db.run("INSERT OR REPLACE INTO cash_items (account, type_id, count) VALUES ('account', 91, 3)");
    expect(store.compareAndSetCashItem('account', uid, 91, 3, 2, afterInsert.revision)).toBeNull();
    const beforeOther = store.cashSnapshot('account');
    store.setCashItem('account', 92, 1);
    expect(store.compareAndSetCashItem('account', uid, 91, 3, 2, beforeOther.revision)).toBeNull();
    const fresh = store.cashSnapshot('account');
    expect(store.compareAndSetCashItem('account', uid, 91, 3, 2, fresh.revision)).not.toBeNull();
  } finally { db.close(); }
});

test('moving an inventory row invalidates both accounts and cannot recreate a deleted account revision', () => {
  const db = openDatabase(join(dir, 'move.sqlite'));
  const store = new AccountStore(db);
  try {
    store.ensure('first', 'First', 0);
    store.ensure('second', 'Second', 0);
    store.setCashItem('first', 91, 3);
    const first = store.cashSnapshot('first').revision;
    const second = store.cashSnapshot('second').revision;
    db.run("UPDATE cash_items SET account = 'second' WHERE account = 'first' AND type_id = 91");
    expect(store.cashSnapshot('first').revision).toBeGreaterThan(first);
    expect(store.cashSnapshot('second').revision).toBeGreaterThan(second);
    expect(store.cashItems('first').has(91)).toBe(false);
    expect(store.cashItems('second').get(91)).toBe(3);
    db.run("DELETE FROM accounts WHERE account = 'second'");
    expect(db.query("SELECT revision FROM cash_inventory_revisions WHERE account = 'second'").get()).toBeNull();
    expect(db.query("SELECT count FROM cash_items WHERE account = 'second'").get()).toBeNull();
  } finally { db.close(); }
});

test('two processes with the same snapshot cannot both spend it', async () => {
  const path = join(dir, 'workers.sqlite');
  const db = openDatabase(path);
  const initial = new AccountStore(db);
  const { uid } = initial.ensure('account', 'Account', 0);
  initial.setCashItem('account', 91, 3);
  const revision = initial.cashSnapshot('account').revision;
  db.close();
  const schemaUrl = new URL('../src/db/schema.ts', import.meta.url).href;
  const accountsUrl = new URL('../src/db/accounts.ts', import.meta.url).href;
  const script = `
    import { openDatabase } from ${JSON.stringify(schemaUrl)};
    import { AccountStore } from ${JSON.stringify(accountsUrl)};
    const db = openDatabase(${JSON.stringify(path)});
    const ok = new AccountStore(db).compareAndSetCashItem('account', ${uid}, 91, 3, 2, ${revision});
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
    return JSON.parse(out) as number | null;
  }));
  expect(result.filter(value => value !== null)).toHaveLength(1);
  const final = openDatabase(path);
  try { expect(new AccountStore(final).cashItems('account').get(91)).toBe(2); }
  finally { final.close(); }
}, 30000);

test('legacy cash rows migrate without resetting the count or consuming a revision on reopen', () => {
  const path = join(dir, 'legacy.sqlite');
  const legacy = openDatabase(path);
  const store = new AccountStore(legacy);
  const { uid } = store.ensure('legacy', 'Legacy', 0);
  store.setCashItem('legacy', 91, 3);
  legacy.run('DROP TRIGGER cash_inventory_insert');
  legacy.run('DROP TRIGGER cash_inventory_update');
  legacy.run('DROP TRIGGER cash_inventory_delete');
  legacy.run('DROP TABLE cash_inventory_revisions');
  legacy.close();
  const upgraded = openDatabase(path);
  const next = new AccountStore(upgraded);
  try {
    expect([...next.cashSnapshot('legacy').items]).toEqual([[91, 3]]);
    expect(next.cashSnapshot('legacy').revision).toBe(0);
    expect(next.compareAndSetCashItem('legacy', uid, 91, 3, 2, 0)).toBe(1);
  } finally { upgraded.close(); }
  const reopened = openDatabase(path);
  try {
    const snapshot = new AccountStore(reopened).cashSnapshot('legacy');
    expect(snapshot.revision).toBe(1);
    expect([...snapshot.items]).toEqual([[91, 2]]);
  } finally { reopened.close(); }
});

test('revision exhaustion rejects inventory writes without changing the count', () => {
  const db = openDatabase(join(dir, 'exhaustion.sqlite'));
  const store = new AccountStore(db);
  try {
    const { uid } = store.ensure('account', 'Account', 0);
    store.setCashItem('account', 91, 3);
    db.run("UPDATE cash_inventory_revisions SET revision = 9007199254740991 WHERE account = 'account'");
    const revision = store.cashSnapshot('account').revision;
    expect(() => store.compareAndSetCashItem('account', uid, 91, 3, 2, revision)).toThrow();
    expect(() => store.setCashItem('account', 91, 2)).toThrow();
    expect(store.cashSnapshot('account').revision).toBe(revision);
    expect(store.cashItems('account').get(91)).toBe(3);
  } finally { db.close(); }
});


test('a removed update trigger cannot commit an unversioned spend', () => {
  const db = openDatabase(join(dir, 'missing-trigger.sqlite'));
  const store = new AccountStore(db);
  try {
    const { uid } = store.ensure('account', 'Account', 0);
    store.setCashItem('account', 91, 3);
    const snapshot = store.cashSnapshot('account');
    db.run('DROP TRIGGER cash_inventory_update');
    expect(() => store.compareAndSetCashItem('account', uid, 91, 3, 2, snapshot.revision)).toThrow('revision failed to advance');
    expect(store.cashItems('account').get(91)).toBe(3);
    expect(store.cashSnapshot('account').revision).toBe(snapshot.revision);
  } finally { db.close(); }
});
