import { afterEach, expect, test } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { AccountStore } from '../src/db/accounts.ts';
import { openDatabase } from '../src/db/schema.ts';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { Client, sendAccountName, stageAandB } from './harness.ts';

let server: BnbServer | undefined;
let dir: string | undefined;
const clients: Client[] = [];
afterEach(() => {
  for (const c of clients.splice(0)) c.end();
  server?.stop(); server = undefined;
  if (dir) rmSync(dir, { recursive: true, force: true });
  dir = undefined;
});

for (const path of ['legacy-uid-zero', 'web-login'] as const) {
  test(`${path} transfer preserves the current stored nickname and sends it in the roster`, async () => {
    dir = mkdtempSync(join(tmpdir(), 'bnb-transfer-nick-'));
    const databasePaths = join(dir, 'accounts.sqlite');
    server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0,
      redirectIp: '127.0.0.1', databasePaths });
    const first = server.accountStore.ensure('account', 'OriginalNick', 1);
    const ports = await server.start();
    const login = await stageAandB(ports.loginPort); clients.push(login);
    sendAccountName(login, 'account');
    let ticketUid = 0;
    if (path === 'web-login') {
      login.send(new PacketWriter(11, 2).encstring('gi', 0x11223344)
        .encstring('token', 0xaabbccdd).raw(new Uint8Array(16)).u32(0));
      const r = new PacketReader((await login.until(4)).pkt.payload, 3);
      expect(r.u8()).toBe(0); r.u16(); r.u8(); r.u32(); r.u32(); r.u32();
      ticketUid = r.u32();
      expect(ticketUid).toBe(first.uid);
      expect(r.string()).toBe('account'); r.u8(); r.u32();
      expect(r.string()).toBe('OriginalNick');
    }
    login.send(new PacketWriter(5, 2).u8(1).u32(0));
    expect(new PacketReader((await login.until(7)).pkt.payload, 3).u8()).toBe(1);
    // A distinct SQLite connection updates the same identity after the ticket was issued.
    const other = openDatabase(databasePaths);
    try { expect(new AccountStore(other).ensure('account', 'NewNick', 100).uid).toBe(first.uid); }
    finally { other.close(); }
    const channel = await Client.connect(ports.channelPort); clients.push(channel);
    await channel.next(0, true);
    channel.send(new PacketWriter(6, 2).u8(1).string('account').u32(ticketUid).u32(1).u8(0).u32(0).u32(0));
    await channel.until(16, 3000);
    channel.send(new PacketWriter(80, 2).u16(0));
    const r = new PacketReader((await channel.until(78, 3000)).pkt.payload, 3);
    const n = r.u32();
    const roster = Array.from({ length: n }, () => ({ slot: r.u8(), uid: r.u32(), nick: r.string() }));
    expect(roster).toContainEqual({ slot: 0, uid: first.uid, nick: 'NewNick' });
    expect(server.accountStore.get('account')?.nick).toBe('NewNick');
    expect(server.accountStore.get('account')?.uid).toBe(first.uid);
  });
}
