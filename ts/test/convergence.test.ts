/**
 * Idempotence and session convergence.
 *
 * Nothing here is visible in an opcode-coverage check: every packet involved is already handled.
 * What is being tested is what happens when the *same* action arrives twice, which is what a
 * retry, a double-click, or an unclean disconnect actually produces.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { Client, loginToChannel } from './harness.ts';
import { PacketWriter } from '../src/wire/packet.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const clients: Client[] = [];
const servers: BnbServer[] = [];

async function start(
  log: (m: string) => void = () => {},
): Promise<{ server: BnbServer; ports: { loginPort: number; channelPort: number } }> {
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
    log,
  });
  servers.push(server);
  return { server, ports: await server.start() };
}

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  for (const s of servers.splice(0)) await s.stop();
});

describe('duplicate sign-in', () => {
  test('the second login supersedes the first', async () => {
    const { server, ports } = await start();
    const first = await loginToChannel(ports, 'dup1');
    clients.push(first);
    const second = await loginToChannel(ports, 'dup1');
    clients.push(second);

    const d = server.channelDispatcher as unknown as {
      sessions: Set<{ closed: boolean; uid: number }>;
    };
    const live = [...d.sessions].filter((s) => !s.closed);
    // One account, one session. Keeping both would list the player twice, let one account hold
    // two room slots, and leave a socket receiving broadcasts it can never answer.
    expect(live.length).toBe(1);
    expect(live[0]!.uid).toBe(1001);
  });

  test('the superseded session loses its room slot', async () => {
    const { server, ports } = await start();
    const first = await loginToChannel(ports, 'dup2');
    clients.push(first);
    // Create a room so the stale session owns a slot worth reclaiming.
    first.send(new PacketWriter(75, 2).string('old').string('').u8(0).u8(1).u8(0).u8(0).u8(0).u32(0));
    await Bun.sleep(150);
    const lobby = (server.channelDispatcher as unknown as {
      lobby: { rooms: Map<number, { members: Map<number, unknown> } > };
    }).lobby;
    const before = [...lobby.rooms.values()].reduce((n, r) => n + r.members.size, 0);
    expect(before).toBe(1);

    const second = await loginToChannel(ports, 'dup2');
    clients.push(second);
    await Bun.sleep(200);
    // The old room is gone with it: a one-player room dissolves when its chief is superseded.
    const after = [...lobby.rooms.values()].reduce((n, r) => n + r.members.size, 0);
    expect(after).toBe(0);
  });
});

describe('repeated actions are idempotent', () => {
  test('leaving twice does not corrupt the lobby', async () => {
    const { server, ports } = await start();
    const c = await loginToChannel(ports, 'leave2');
    clients.push(c);
    c.send(new PacketWriter(75, 2).string('r').string('').u8(0).u8(1).u8(0).u8(0).u8(0).u32(0));
    await Bun.sleep(150);
    // C->S 78 twice: the second must be a no-op, not a double removal.
    c.send(new PacketWriter(78, 2));
    c.send(new PacketWriter(78, 2));
    await Bun.sleep(200);
    const lobby = (server.channelDispatcher as unknown as {
      lobby: { rooms: Map<number, { members: Map<number, unknown> }> };
    }).lobby;
    expect([...lobby.rooms.values()].reduce((n, r) => n + r.members.size, 0)).toBe(0);
    expect(server).toBeDefined();
  });

  test('creating a room while in one replaces it rather than leaking', async () => {
    const { server, ports } = await start();
    const c = await loginToChannel(ports, 'create2');
    clients.push(c);
    const mk = (t: string) =>
      new PacketWriter(75, 2).string(t).string('').u8(0).u8(1).u8(0).u8(0).u8(0).u32(0);
    c.send(mk('first'));
    await Bun.sleep(120);
    c.send(mk('second'));
    await Bun.sleep(200);
    const lobby = (server.channelDispatcher as unknown as {
      lobby: { rooms: Map<number, { title: string }> };
    }).lobby;
    // The first room must be gone, not orphaned with a member who is now elsewhere.
    expect(lobby.rooms.size).toBe(1);
    expect([...lobby.rooms.values()][0]!.title).toBe('second');
  });
});

describe('stage-10 and pre-auth packets', () => {
  test('C->S 7 is a client report, not a channel select', async () => {
    const logs: string[] = [];
    const { ports } = await start((m) => logs.push(m));
    const c = await loginToChannel(ports, 'op7');
    clients.push(c);
    c.send(new PacketWriter(7, 2).string('crash dump here'));
    await Bun.sleep(200);
    // It must be consumed and logged, not fall through to the unknown-opcode path.
    expect(logs.some((l) => l.includes('C->S 7 client report len=15'))).toBe(true);
    expect(logs.some((l) => l.includes('unhandled'))).toBe(false);
  });
});
