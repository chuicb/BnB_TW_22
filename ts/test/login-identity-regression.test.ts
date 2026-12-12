import { afterEach, expect, test } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { Client, loginToChannel, sendAccountName, stageAandB } from './harness.ts';

const dir = mkdtempSync(join(tmpdir(), 'bnb-login-identity-'));
const clients: Client[] = [];
let server: BnbServer | undefined;
afterEach(() => { for (const c of clients.splice(0)) c.end(); server?.stop(); server = undefined; rmSync(dir, { recursive: true, force: true }); });

async function webLogin(port: number, name: string) {
  const c = await stageAandB(port); clients.push(c);
  sendAccountName(c, name);
  c.send(new PacketWriter(11, 2).encstring('gi', 0x11223344).encstring('token', 0xaabbccdd).raw(new Uint8Array(16)).u32(0));
  const r = new PacketReader((await c.until(4)).pkt.payload, 3);
  expect(r.u8()).toBe(0); r.u16(); expect(r.u8()).toBe(1);
  r.u32(); r.u32(); r.u32();
  const uid = r.u32();
  expect(r.string()).toBe(name);
  return { c, uid };
}

test('web login UID matches persistent account across users, transfer and restart', async () => {
  const config = { host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1', databasePaths: join(dir, 'users.sqlite') };
  server = new BnbServer(config);
  server.accountStore.ensure('bob', 'Bobby', 1);
  const ports = await server.start();
  const a = await webLogin(ports.loginPort, 'alice');
  const b = await webLogin(ports.loginPort, 'bob');
  expect(a.uid).not.toBe(b.uid);
  expect(server.accountStore.get('alice')?.uid).toBe(a.uid);
  expect(server.accountStore.get('bob')?.uid).toBe(b.uid);
  expect(server.accountStore.get('bob')?.nick).toBe('Bobby');
  expect(server.accountStore.get('bob')!.last_seen).toBeGreaterThan(Date.now() - 10000);
  b.c.send(new PacketWriter(5, 2).u8(1).u32(0));
  await b.c.until(7);
  const channel = await Client.connect(ports.channelPort); clients.push(channel);
  await channel.next(0, true);
  channel.send(new PacketWriter(6, 2).u8(1).string('bob').u32(b.uid).u32(1).u8(0).u32(0).u32(0));
  await channel.until(16);
  expect(server.accountStore.get('bob')?.uid).toBe(b.uid);
  expect(server.accountStore.get('bob')?.nick).toBe('Bobby');
  const members = (server.channelDispatcher as unknown as { sessions: Set<{ account: string; uid: number }> }).sessions;
  expect([...members].find(s => s.account === 'bob')?.uid).toBe(b.uid);
  for (const c of clients.splice(0)) c.end();
  server.stop();
  server = new BnbServer(config);
  const reopened = await server.start();
  expect((await webLogin(reopened.loginPort, 'bob')).uid).toBe(b.uid);
}, 20000);


test('a failed SQLite identity allocation cannot return a made-up successful login', async () => {
  server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1' });
  server.database.run("CREATE TRIGGER fail_login BEFORE INSERT ON accounts BEGIN SELECT RAISE(ABORT, 'injected'); END");
  const ports = await server.start();
  const c = await stageAandB(ports.loginPort); clients.push(c);
  sendAccountName(c, 'new-user');
  c.send(new PacketWriter(11, 2).encstring('gi', 0x11223344).encstring('token', 0xaabbccdd).raw(new Uint8Array(16)).u32(0));
  const r = new PacketReader((await c.until(4)).pkt.payload, 3);
  expect(r.u8()).toBe(1);
  expect(r.remaining).toBe(0);
  expect(server.accountStore.get('new-user')).toBeNull();
});

test('C->S 31 selects the first of two account slots rather than the last', async () => {
  server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1' });
  const ports = await server.start();
  const c = await stageAandB(ports.loginPort); clients.push(c);
  c.send(new PacketWriter(31, 2).u8(2).encstring('first', 0x11223344).encstring('pw', 0x44332211)
    .encstring('second', 0x11223344).encstring('pw', 0x44332211));
  c.send(new PacketWriter(5, 2).u8(1).u32(0));
  expect(new PacketReader((await c.until(7)).pkt.payload, 3).u8()).toBe(1);
  const tickets = (server as unknown as { tickets: Map<string, { account: string }> }).tickets;
  expect([...tickets.values()].map(t => t.account)).toEqual(['first']);
});


test('a two-account request does not receive a false one-account web-auth success', async () => {
  server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1' });
  const ports = await server.start();
  const c = await stageAandB(ports.loginPort); clients.push(c);
  c.send(new PacketWriter(31, 2).u8(2).encstring('first', 0x11223344).encstring('pw', 0x44332211)
    .encstring('second', 0x11223344).encstring('pw', 0x44332211));
  c.send(new PacketWriter(11, 2).encstring('gi', 0x11223344).encstring('token', 0xaabbccdd).raw(new Uint8Array(16)).u32(0));
  const r = new PacketReader((await c.until(4)).pkt.payload, 3);
  expect(r.u8()).toBe(1);
  expect(r.remaining).toBe(0);
  expect(server.accountStore.get('first')).toBeNull();
});

test('changing the primary account clears a previous web-login UID', async () => {
  server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1' });
  const ports = await server.start();
  const a = await webLogin(ports.loginPort, 'alice');
  sendAccountName(a.c, 'other');
  a.c.send(new PacketWriter(5, 2).u8(1).u32(0));
  await a.c.until(7);
  const tickets = (server as unknown as { tickets: Map<string, { account: string; uid: number }> }).tickets;
  expect([...tickets.values()].map(t => [t.account, t.uid])).toEqual([['other', 0]]);
});

test('registration preserves an existing nickname and stores last_seen in epoch milliseconds', async () => {
  server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1' });
  server.accountStore.ensure('registered', 'OriginalNick', 1);
  const ports = await server.start();
  const c = await stageAandB(ports.loginPort); clients.push(c);
  c.send(new PacketWriter(4, 2).string('registered').string('a').string('b').string('c').string('d').u8(0));
  expect(new PacketReader((await c.until(6)).pkt.payload, 3).u8()).toBe(0);
  const row = server.accountStore.get('registered')!;
  expect(row.nick).toBe('OriginalNick');
  expect(row.last_seen).toBeGreaterThan(Date.now() - 10000);
});


test('a deleted identity cannot silently change UID during channel transfer', async () => {
  let rejected!: () => void;
  const rejection = new Promise<void>(r => { rejected = r; });
  server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1',
    log: (msg) => { if (msg.includes('persistent identity changed')) rejected(); } });
  const ports = await server.start();
  const a = await webLogin(ports.loginPort, 'removed');
  a.c.send(new PacketWriter(5, 2).u8(1).u32(0));
  await a.c.until(7);
  server.database.run('DELETE FROM accounts WHERE account = ?', ['removed']);
  const ch = await Client.connect(ports.channelPort); clients.push(ch);
  await ch.next(0, true);
  ch.send(new PacketWriter(6, 2).u8(1).string('removed').u32(a.uid).u32(1).u8(0).u32(0).u32(0));
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([rejection, new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('identity rejection timeout')), 2000); })]);
  } finally { if (timer) clearTimeout(timer); }
  expect(server.accountStore.get('removed')).toBeNull();
  expect(server.channelDispatcher.populationOf(1, 0)).toBe(0);
  expect(server.ticketCount).toBe(0);
});


test('user info never substitutes a replacement account for the active session', async () => {
  server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1' });
  const ports = await server.start();
  const client = await loginToChannel(ports, 'info-user'); clients.push(client);
  const uid = server.accountStore.get('info-user')!.uid;
  const request = () => client.send(new PacketWriter(70, 2).u8(0).string(''));
  request();
  let reader = new PacketReader((await client.until(70)).pkt.payload, 3);
  expect(reader.u32()).toBe(1);
  expect(reader.u32()).toBe(uid);
  server.database.run('DELETE FROM accounts WHERE account = ?', ['info-user']);
  const replacement = server.accountStore.ensure('info-user', 'Replacement', Date.now());
  expect(replacement.uid).not.toBe(uid);
  request();
  reader = new PacketReader((await client.until(70)).pkt.payload, 3);
  expect(reader.u32()).toBe(0);
  expect(reader.remaining).toBe(0);
});


test('a channel snapshot database failure closes transfer and does not partially refresh the account', async () => {
  let notify!: () => void;
  const failed = new Promise<void>(resolve => { notify = resolve; });
  server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1',
    log: msg => { if (msg.includes('account snapshot failed')) notify(); } });
  const ports = await server.start();
  const login = await webLogin(ports.loginPort, 'snapshot-error');
  login.c.send(new PacketWriter(5, 2).u8(1).u32(0));
  await login.c.until(7);
  const before = server.accountStore.get('snapshot-error');
  server.database.run(`CREATE TRIGGER fail_snapshot BEFORE UPDATE ON accounts
    WHEN OLD.account = 'snapshot-error' BEGIN SELECT RAISE(ABORT, 'snapshot injected'); END`);
  const ch = await Client.connect(ports.channelPort); clients.push(ch);
  await ch.next(0, true);
  ch.send(new PacketWriter(6, 2).u8(1).string('snapshot-error').u32(login.uid).u32(1).u8(0).u32(0).u32(0));
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([failed, new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('snapshot failure timeout')), 2000); })]);
  } finally { if (timer) clearTimeout(timer); }
  expect(server.accountStore.get('snapshot-error')).toEqual(before);
  expect(server.channelDispatcher.populationOf(1, 0)).toBe(0);
  expect(server.ticketCount).toBe(0);
});
