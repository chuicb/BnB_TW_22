import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { decodeChannelList } from '../src/wire/channel-list.ts';
import { stageAandB, loginToChannel, Client } from './harness.ts';

let server: BnbServer | undefined;
const clients: Client[] = [];
afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  await server?.stop();
  server = undefined;
});

describe('channel2 query is independent of Stage B multisvr', () => {
  test('login cache miss returns the channel roster, not the op 1 Stage B blob', async () => {
    const unrelated = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
    server = new BnbServer({
      host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1',
      channels: [{ name: 'AB', world: 1, capacity: 10 }], forceResourceSync: false,
      resources: { payloads: new Map([[1, unrelated]]), versions: new Map() },
    });
    const ports = await server.start();
    const login = await stageAandB(ports.loginPort); clients.push(login);
    login.send(new PacketWriter(9, 2).u32(0));
    const pkt = (await login.until(76)).pkt;
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u32()).toBe(0);
    expect(r.u8()).toBe(1);
    expect(decodeChannelList(r.smartstream())).toEqual([{ name: 'AB', world: 1, capacity: 10, population: 0 }]);
    expect(r.remaining).toBe(0);
  });
  test('channel cache miss sends a roster even without any Stage B resource', async () => {
    server = new BnbServer({
      host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1',
      channels: [{ name: 'AB', world: 1, capacity: 10 }],
    });
    const ports = await server.start();
    const channel = await loginToChannel(ports, 'chancheck'); clients.push(channel);
    channel.send(new PacketWriter(9, 2).u32(0xdeadbeef));
    const r = new PacketReader((await channel.until(76)).pkt.payload, 3);
    expect(r.u32()).toBe(0xdeadbeef);
    expect(r.u8()).toBe(1);
    expect(decodeChannelList(r.smartstream())[0]?.name).toBe('AB');
    expect(r.remaining).toBe(0);
  });
});
