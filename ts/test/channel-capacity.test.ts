/**
 * The channel capacity is a real admission gate, not a display value.
 *
 * `emu_server.py:1599-1601` refuses C->S 5 with code 0 when `ch["population"] >= ch["capacity"]`.
 * That field is live there -- `_refresh_channels` recomputes it from `channel_sessions` before
 * every select (`:1204-1216`) -- so the same number drives both the refusal and the population
 * the client sees in S->C 10.
 *
 * This port keeps the static roster field and the live count separate, and the gate was reading
 * the *static* one. `entry.population` is 0 in every real configuration, so `population < capacity`
 * was always true and no channel could ever be full: with `--channel-capacity 1`, two players were
 * both admitted to the same channel while the client was shown a live population of 1. The gate
 * now asks the same question the display asks.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { Client, sendAccountName, stageAandB } from './harness.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const servers: BnbServer[] = [];
const clients: Client[] = [];

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  for (const s of servers.splice(0)) await s.stop?.();
});

async function make(capacity: number): Promise<{ loginPort: number; channelPort: number }> {
  const server = new BnbServer({
    host: '127.0.0.1',
    loginPort: 0,
    channelPort: 0,
    redirectIp: '127.0.0.1',
    defaultMapId: 298,
    assetRoot: ROOT,
    channelCapacity: capacity,
    log: () => {},
  });
  servers.push(server);
  return await server.start();
}

/**
 * Full login, select `(world, channel)`, and -- when admitted -- actually connect to the channel
 * server and become lobby-ready. Occupancy begins at ticket redemption, not lobby readiness.
 * Returns S->C 7's code.
 */
async function join(ports: { loginPort: number; channelPort: number }, nick: string): Promise<{ code: number; cli: Client | null }> {
  const login = await stageAandB(ports.loginPort);
  clients.push(login);
  sendAccountName(login, nick);
  login.send(new PacketWriter(10, 2));
  await login.until(5);
  login.send(new PacketWriter(5, 2).u8(2).u32(0));
  const { pkt } = await login.until(7);
  const code = new PacketReader(pkt.payload, 3).u8();
  login.end();
  if (code !== 1) return { code, cli: null };

  const ch = await Client.connect(ports.channelPort);
  clients.push(ch);
  await ch.next(0, true);
  ch.send(new PacketWriter(6, 2).u8(1).string(nick).u32(0).u32(1).u8(0).u32(0).u32(0));
  await ch.until(16);
  // C->S 64/80 marks the session lobby-ready for display; authentication already counted it.
  ch.send(new PacketWriter(64, 2).u16(0));
  ch.send(new PacketWriter(80, 2).u16(0));
  await ch.until(78);
  return { code, cli: ch };
}

describe('channel capacity is enforced on C->S 5', () => {
  test('a full channel refuses the next player', async () => {
    const ports = await make(1);
    const first = await join(ports, 'capOne');
    expect(first.code).toBe(1);
    // The first player is genuinely on (world 2, channel 0) now, so this is not a fixture that
    // never populated anything.
    const second = await join(ports, 'capTwo');
    expect(second.code).toBe(0); // ErrCannotConnect
    expect(second.cli).toBeNull();
  });

  test('positive control: with room to spare both are admitted', async () => {
    // Same sequence, capacity 255. If this also refused, the gate would be "always refuse" and
    // the test above would be passing for the wrong reason.
    const ports = await make(255);
    expect((await join(ports, 'roomA')).code).toBe(1);
    expect((await join(ports, 'roomB')).code).toBe(1);
  });

  test('the count is per (world, channel), not global', async () => {
    // A full world-2 channel must not block world 1: `populationOf` compares both fields.
    const ports = await make(1);
    expect((await join(ports, 'perA')).code).toBe(1); // world 2, channel 0 -- now full
    // A different world/channel pair has its own count, so this is admitted.
    const other = await joinOtherWorld(ports, 'perB');
    expect(other).toBe(1);
  });
});

/** Select world 1 channel 0 instead of world 2 channel 0. */
async function joinOtherWorld(ports: { loginPort: number }, nick: string): Promise<number> {
  const c = await stageAandB(ports.loginPort);
  clients.push(c);
  sendAccountName(c, nick);
  c.send(new PacketWriter(10, 2));
  await c.until(5);
  c.send(new PacketWriter(5, 2).u8(1).u32(0));
  const { pkt } = await c.until(7);
  return new PacketReader(pkt.payload, 3).u8();
}

test('channel population counts a redeemed ticket before lobby-ready', async () => {
  const ports = await make(1);
  const login = await stageAandB(ports.loginPort); clients.push(login);
  sendAccountName(login, 'notReady');
  login.send(new PacketWriter(5, 2).u8(2).u32(0));
  expect(new PacketReader((await login.until(7)).pkt.payload, 3).u8()).toBe(1);
  const channel = await Client.connect(ports.channelPort); clients.push(channel);
  await channel.next(0, true);
  channel.send(new PacketWriter(6, 2).u8(1).string('notReady').u32(0).u32(1).u8(0).u32(0).u32(0));
  await channel.until(16);
  // Do not send C->S 64/80: the connection is nevertheless authenticated and occupies a slot.
  const second = await stageAandB(ports.loginPort); clients.push(second);
  sendAccountName(second, 'second');
  second.send(new PacketWriter(5, 2).u8(2).u32(0));
  expect(new PacketReader((await second.until(7)).pkt.payload, 3).u8()).toBe(0);
});

test('an outstanding redirect reserves the last capacity slot until redemption or expiry', async () => {
  const ports = await make(1);
  const a = await stageAandB(ports.loginPort); clients.push(a);
  sendAccountName(a, 'resA');
  a.send(new PacketWriter(5, 2).u8(2).u32(0));
  expect(new PacketReader((await a.until(7)).pkt.payload, 3).u8()).toBe(1);
  // The first client deliberately does not connect to the channel yet.
  const b = await stageAandB(ports.loginPort); clients.push(b);
  sendAccountName(b, 'resB');
  b.send(new PacketWriter(5, 2).u8(2).u32(0));
  expect(new PacketReader((await b.until(7)).pkt.payload, 3).u8()).toBe(0);
  const tickets = (servers.at(-1)! as unknown as { tickets: Map<string, { issuedAt: number }> }).tickets;
  for (const ticket of tickets.values()) ticket.issuedAt = Date.now() - 61000;
  b.send(new PacketWriter(5, 2).u8(2).u32(0));
  expect(new PacketReader(await b.nthOpcode(7, 1), 3).u8()).toBe(1);
});
