import { afterEach, expect, test } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AccountStore } from '../src/db/accounts.ts';
import { openDatabase } from '../src/db/schema.ts';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { Client, sendAccountName, stageAandB } from './harness.ts';

const clients: Client[] = [];
let server: BnbServer | undefined;
let directory: string | undefined;
afterEach(() => {
  for (const client of clients.splice(0)) client.end();
  server?.stop(); server = undefined;
  if (directory) rmSync(directory, { recursive: true, force: true });
  directory = undefined;
});

for (const path of ['web-login', 'login-registration', 'channel-registration'] as const) {
  test(`${path} cannot overwrite a concurrently replaced account with the old nickname`, async () => {
    directory = mkdtempSync(join(tmpdir(), 'bnb-account-race-'));
    const dbPath = join(directory, 'race.sqlite');
    server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0,
      redirectIp: '127.0.0.1', databasePaths: dbPath });
    const old = server.accountStore.ensure('race', 'OldNickname', 1);
    const ports = await server.start();
    const client = path === 'channel-registration' ? await Client.connect(ports.channelPort) : await stageAandB(ports.loginPort);
    clients.push(client);
    if (path === 'channel-registration') await client.next(0, true);
    if (path === 'web-login') sendAccountName(client, 'race');
    const other = openDatabase(dbPath);
    other.run('PRAGMA busy_timeout = 0');
    const writer = new AccountStore(other);
    const store = server.accountStore;
    const originalGet = store.get.bind(store);
    let attempted = false;
    let busy = false;
    let replacementUid: number | undefined;
    store.get = account => {
      const row = originalGet(account);
      if (account === 'race' && !attempted) {
        attempted = true;
        try {
          other.run('DELETE FROM accounts WHERE account = ?', [account]);
          replacementUid = writer.ensure(account, 'ReplacementNickname', 2).uid;
        } catch (error) {
          if ((error as { code?: string }).code !== 'SQLITE_BUSY') throw error;
          busy = true;
        }
      }
      return row;
    };
    try {
      if (path === 'web-login') {
        client.send(new PacketWriter(11, 2).encstring('gi', 0x11223344).encstring('token', 0xaabbccdd)
          .raw(new Uint8Array(16)).u32(0));
        expect(new PacketReader((await client.until(4, 3000)).pkt.payload, 3).u8()).toBe(0);
      } else {
        client.send(new PacketWriter(4, 2).string('race').string('a').string('b').string('c').string('d').u8(0));
        expect(new PacketReader((await client.until(6, 3000)).pkt.payload, 3).u8()).toBe(0);
      }
      expect(attempted).toBe(true);
      const row = originalGet('race')!;
      if (busy) {
        expect(replacementUid).toBeUndefined();
        expect(row.uid).toBe(old.uid);
        expect(row.nick).toBe('OldNickname');
      } else {
        expect(replacementUid).toBeDefined();
        expect(row.uid).toBe(replacementUid!);
        expect(row.nick).toBe('ReplacementNickname');
      }
    } finally {
      store.get = originalGet;
      other.close();
    }
  }, 15000);
}

for (const path of ['login', 'channel'] as const) {
  for (const opcode of [4, 12] as const) {
    test(`${path} registration ${opcode} replies failure when SQLite cannot write`, async () => {
      server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1' });
      const ports = await server.start();
      const client = path === 'channel' ? await Client.connect(ports.channelPort) : await stageAandB(ports.loginPort);
      clients.push(client);
      if (path === 'channel') await client.next(0, true);
      server.database.run("CREATE TRIGGER fail_registration BEFORE INSERT ON accounts BEGIN SELECT RAISE(ABORT, 'test failure'); END");
      const request = () => {
        const w = new PacketWriter(opcode, 2);
        if (opcode === 12) w.u8(1);
        w.string('registerfail').string('a').string('b').string('c').string('d');
        if (opcode === 12) w.u32(0).u32(0); else w.u8(0);
        client.send(w);
      };
      request();
      expect(new PacketReader((await client.until(6, 700)).pkt.payload, 3).u8()).toBe(2);
      expect(server.accountStore.get('registerfail')).toBeNull();
      server.database.run('DROP TRIGGER fail_registration');
      request();
      expect(new PacketReader((await client.until(6, 3000)).pkt.payload, 3).u8()).toBe(0);
      expect(server.accountStore.get('registerfail')).not.toBeNull();
    });
  }
}

test('registration without a persistence provider cannot claim submission succeeded', async () => {
  const { handleRegistration } = await import('../src/server/registration.ts');
  const { Session } = await import('../src/server/session.ts');
  const replies: PacketWriter[] = [];
  const session = { peer: 'test', send: (reply: PacketWriter) => replies.push(reply) } as unknown as InstanceType<typeof Session>;
  for (const opcode of [3, 4, 12]) {
    const request = new PacketWriter(opcode, 2);
    if (opcode === 12) request.u8(1);
    request.string('account');
    handleRegistration({ session, opcode }, new PacketReader(request.body().subarray(2), 2));
    const reply = replies.pop()!;
    expect(reply.opcode).toBe(opcode === 3 ? 5 : 6);
    expect(new PacketReader(reply.body().subarray(2), 3).u8()).toBe(opcode === 3 ? 0 : 2);
  }
});
