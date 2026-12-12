import { afterEach, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { Client, sendAccountName, stageAandB } from './harness.ts';

let server: BnbServer | undefined;
let client: Client | undefined;
afterEach(() => { client?.end(); client = undefined; server?.stop(); server = undefined; });

test('web token without an explicit account is rejected without persisting or echoing it', async () => {
  const logs: string[] = [];
  server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0,
    redirectIp: '127.0.0.1', log: m => logs.push(m) });
  const ports = await server.start();
  client = await stageAandB(ports.loginPort);
  const login = (token: string) => client!.send(new PacketWriter(11, 2)
    .encstring('privateGI', 0x11223344).encstring(token, 0xaabbccdd)
    .raw(new Uint8Array(16)).u32(0));
  for (const token of ['PrivateToken_123', '', '!!!']) {
    login(token);
    const r = new PacketReader((await client.until(4, 3000)).pkt.payload, 3);
    expect(r.u8()).toBe(1);
    expect(r.remaining).toBe(0);
  }
  // A rejected token-only login must not turn into a ticket for the empty account.
  client.send(new PacketWriter(5, 2).u8(1).u32(0));
  expect(new PacketReader((await client.until(7, 3000)).pkt.payload, 3).u8()).toBe(0);
  expect(server.ticketCount).toBe(0);
  sendAccountName(client, '   ');
  login('PrivateToken_123');
  expect(new PacketReader((await client.until(4, 3000)).pkt.payload, 3).u8()).toBe(1);
  expect(server.database.query<{ n: number }, []>('SELECT count(*) AS n FROM accounts').get()!.n).toBe(0);
  expect(server.ticketCount).toBe(0);
  client.send(new PacketWriter(5, 2).u8(1).u32(0));
  expect(new PacketReader((await client.until(7, 3000)).pkt.payload, 3).u8()).toBe(0);
  expect(server.ticketCount).toBe(0);
  sendAccountName(client, 'explicit-user');
  login('PrivateToken_123');
  const r = new PacketReader((await client.until(4, 3000)).pkt.payload, 3);
  expect(r.u8()).toBe(0);
  r.u16(); r.u8(); r.u32(); r.u32(); r.u32();
  const uid = r.u32();
  expect(r.string()).toBe('explicit-user');
  expect(server.accountStore.get('explicit-user')?.uid).toBe(uid);
  client.send(new PacketWriter(5, 2).u8(1).u32(0));
  expect(new PacketReader((await client.until(7, 3000)).pkt.payload, 3).u8()).toBe(1);
  expect(server.ticketCount).toBe(1);
  expect(server.database.query<{ account: string }, []>('SELECT account FROM accounts').all()).toEqual([{ account: 'explicit-user' }]);
  expect(logs.join('\n')).not.toContain('PrivateToken_123');
  expect(logs.join('\n')).not.toContain('privateGI');
});
