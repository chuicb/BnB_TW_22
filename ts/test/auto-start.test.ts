/**
 * A room does NOT self-start unless the server is configured with `autoStart` (the reference's
 * `--auto-start`, emu_server.py:1076 / 4309-4317).
 *
 * The reference default is *not* to auto-start: the chief presses the start button, which is
 * C->S 93 (`Room_GameStart`). TS used to call `tryStart` from `broadcastReady` unconditionally,
 * so a two-player room self-started as soon as the guest readied, and C->S 93 was effectively
 * unreachable. The contradiction was visible in the source: `case 93`'s own comment says "the
 * room is not expected to self-start just because everyone is ready" while `broadcastReady` did
 * exactly that.
 *
 * The single-player path is unaffected either way: it goes through C->S 96 (practice start),
 * which is a different branch.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { Client, loginToChannel } from './harness.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const servers: BnbServer[] = [];
const clients: Client[] = [];

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  for (const s of servers.splice(0)) await s.stop?.();
});

const logs: string[] = [];

function make(extra: { autoStart?: boolean } = {}): Promise<{ loginPort: number; channelPort: number }> {
  const server = new BnbServer({
    host: '127.0.0.1',
    loginPort: 0,
    channelPort: 0,
    redirectIp: '127.0.0.1',
    defaultMapId: 298,
    defaultMapName: 'Village00',
    assetRoot: ROOT,
    allowSolo: true,
    log: (m: string) => logs.push(m),
    ...extra,
  });
  servers.push(server);
  return server.start();
}

/** Two players in one room, both readied through C->S 86 (the non-chief can only use 86). */
async function createRoom(ports: { loginPort: number; channelPort: number }, nick: string): Promise<{ cli: Client; roomNo: number }> {
  const cli = await loginToChannel(ports, nick);
  cli.send(new PacketWriter(64, 2).u16(0));
  cli.send(new PacketWriter(80, 2).u16(0));
  await cli.until(78);
  // C->S 75: str title, str password, u8 mode, u8 nLocal, chars, u8 f2002, u32 group
  cli.send(new PacketWriter(75, 2).string('auto').string('').u8(0).u8(1).u8(0).u8(14).u32(0));
  const { pkt } = await cli.until(79);
  const r = new PacketReader(pkt.payload, 3);
  r.u8(); // code
  return { cli, roomNo: r.u16() };
}

async function joinRoom(ports: { loginPort: number; channelPort: number }, nick: string, roomNo: number): Promise<Client> {
  const cli = await loginToChannel(ports, nick);
  cli.send(new PacketWriter(64, 2).u16(0));
  cli.send(new PacketWriter(80, 2).u16(0));
  await cli.until(78);
  cli.send(new PacketWriter(76, 2).u16(roomNo).u32(0).string('').u8(0));
  const { pkt } = await cli.until(80);
  expect(new PacketReader(pkt.payload, 3).u8()).toBe(0);
  return cli;
}

async function twoReady(ports: { loginPort: number; channelPort: number }, tag: string): Promise<{ chief: Client; guest: Client }> {
  const { cli: chief, roomNo } = await createRoom(ports, `${tag}A`);
  const guest = await joinRoom(ports, `${tag}B`, roomNo);
  clients.push(chief, guest);
  // Only the guest readies. C->S 86 is the *non-chief* ready toggle -- the chief's own 86 is
  // rejected outright (`channel.ts` case 86: "the chief starts the match with this button"), and
  // `allReady()` exempts the chief's slot, so one guest ready is what makes the room ready.
  guest.send(new PacketWriter(86, 2).u8(1).u32(0));
  return { chief, guest };
}

describe('autoStart is opt-in; the reference default is off', () => {
  test('with autoStart off, both players ready does not start the room', async () => {
    const ports = await make();
    const { chief, guest } = await twoReady(ports, 'autooff');
    // `Client.seen` only grows when `next()` reads, so `has(109)` would be false for a server
    // that had already sent it. Drain with a short timeout and assert the read fails.
    const started = await chief.until(109, 600).then(() => true, () => false);
    expect(started).toBe(false);
    const guestStarted = await guest.until(109, 100).then(() => true, () => false);
    expect(guestStarted).toBe(false);
    // The guest's ready must actually have reached the server, or "no 109" would be trivially
    // true for a fixture that never got as far as the ready path.
    expect(logs.some((l) => l.includes('ready'))).toBe(true);
  });

  test('with autoStart on, the same sequence does start the room', async () => {
    const ports = await make({ autoStart: true });
    const { chief } = await twoReady(ports, 'autoon');
    // Positive control for the test above: the identical sequence reaches S->C 109 here, so the
    // absence there is the gate and not a broken fixture.
    const { pkt } = await chief.until(109);
    expect(pkt.payload.length).toBeGreaterThan(0);
  });
});
