/**
 * C->S 125 box-interaction diagnostic.
 *
 * This is a desync report, not a command: the client sends it when its local box state disagrees
 * with the map's. It mutates nothing in the world, which is why it was the one game-channel
 * entry point without a round guard -- but "harmless" is not the same as "should be accepted".
 * A report that arrives with no round to disagree with still allocates a per-room set, so lobby
 * traffic could grow it.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { Client, loginToChannel } from './harness.ts';
import { PacketWriter } from '../src/wire/packet.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const clients: Client[] = [];
const servers: BnbServer[] = [];

async function start(logs: string[]): Promise<{ server: BnbServer; ports: { loginPort: number; channelPort: number } }> {
  const server = new BnbServer({
    host: '127.0.0.1',
    loginPort: 0,
    channelPort: 0,
    redirectIp: '127.0.0.1',
    defaultMapId: 298,
    defaultMapName: 'Village00',
    // Existing suites drive the room with C->S 86 alone; the reference needs --auto-start
    // for that, so they opt in explicitly (see ChannelConfig.autoStart).
    autoStart: true,
    assetRoot: ROOT,
    log: (m) => logs.push(m),
  });
  servers.push(server);
  return { server, ports: await server.start() };
}

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  for (const s of servers.splice(0)) await s.stop();
});

describe('C->S 125 outside a round', () => {
  test('is dropped before it can allocate per-room state', async () => {
    const logs: string[] = [];
    const { server, ports } = await start(logs);
    const c = await loginToChannel(ports, 'bxd0');
    clients.push(c);

    // No room at all: the dispatcher's own guard rejects this first.
    c.send(new PacketWriter(125, 2).u8(0).u8(0).u8(0).u8(0));
    await Bun.sleep(150);
    expect(logs.some((l) => l.includes('op125 box diag'))).toBe(false);

    // In a prepare room, still no round: the game-channel guard is what stops it here.
    c.send(new PacketWriter(75, 2).string('bx').string('').u8(0).u8(1).u8(0).u8(0).u8(0).u32(0));
    await c.until(79, 2000);
    c.send(new PacketWriter(125, 2).u8(1).u8(2).u8(3).u8(4));
    await Bun.sleep(150);
    expect(logs.some((l) => l.includes('op125 box diag'))).toBe(false);

    const gc = server.channelDispatcher.games as unknown as { boxReports: Map<number, Set<string>> };
    expect(gc.boxReports.size).toBe(0);
  });

  test('a truncated report is ignored rather than read past its end', async () => {
    const logs: string[] = [];
    const { ports } = await start(logs);
    const c = await loginToChannel(ports, 'bxd1');
    clients.push(c);
    c.send(new PacketWriter(75, 2).string('bx').string('').u8(0).u8(1).u8(0).u8(0).u8(0).u32(0));
    await c.until(79, 2000);
    // Four bytes are required; three must not throw and must not be recorded.
    c.sendRaw(125, new Uint8Array([1, 2, 3]));
    await Bun.sleep(150);
    expect(logs.some((l) => l.includes('op125 box diag'))).toBe(false);
    // The session survives a short payload.
    c.send(new PacketWriter(80, 2).u16(0));
    await c.until(78, 2000);
  });
});
