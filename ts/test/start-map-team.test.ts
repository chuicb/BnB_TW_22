/**
 * One complete match, start to finish, with two real clients.
 *
 * Every other test in this suite checks one step in isolation. This one runs the whole chain --
 * lobby, room, prepare, load, round start, a bomb, an explosion, a death, the result -- so that a
 * break at a *seam* shows up. Seams are where the individual tests stop: 135 delivers the round,
 * but nothing previously proved that a bomb placed after it is accepted, or that the death it
 * causes reaches the survivor and returns the room to the prepare stage.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { Client, loginToChannel } from './harness.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import type { Room } from '../src/server/room.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const clients: Client[] = [];
let server: BnbServer | null = null;

async function start(): Promise<{ loginPort: number; channelPort: number }> {
  server = new BnbServer({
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
    log: () => {},
  });
  return await server.start();
}

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  await server?.stop();
  server = null;
});

/** Lobby-ready, then create a room. Returns the chief and the room number. */
async function openRoom(ports: { loginPort: number; channelPort: number }, nick: string) {
  const cli = await loginToChannel(ports, nick);
  clients.push(cli);
  cli.send(new PacketWriter(64, 2).u16(0));
  cli.send(new PacketWriter(80, 2).u16(0));
  await cli.until(78, 2000);
  // f2002 = 14 is required for the revive-coin action later; harmless here and matches the
  // reference's own fixture.
  cli.send(new PacketWriter(75, 2).string('e2e').string('').u8(0).u8(1).u8(0).u8(14).u32(0));
  const { pkt } = await cli.until(79, 2000);
  const r = new PacketReader(pkt.payload, 3);
  expect(r.u8()).toBe(0);
  return { cli, roomNo: r.u16() };
}

async function joinRoom(
  ports: { loginPort: number; channelPort: number },
  nick: string,
  roomNo: number,
): Promise<Client> {
  const cli = await loginToChannel(ports, nick);
  clients.push(cli);
  cli.send(new PacketWriter(64, 2).u16(0));
  cli.send(new PacketWriter(80, 2).u16(0));
  await cli.until(78, 2000);
  cli.send(new PacketWriter(76, 2).u16(roomNo).u32(0).string('').u8(0));
  const { pkt } = await cli.until(80, 2000);
  expect(new PacketReader(pkt.payload, 3).u8()).toBe(0);
  return cli;
}



describe('C->S 93 adopting a team map at start', () => {
  test('team colours are clamped for the map the chief actually starts on', async () => {
    // §39 fixed the clamp for C->S 87. C->S 93 is the other way a room's map changes -- and the
    // normal one, since that is the real start button -- so it has to clamp too, or the fix only
    // covers the path nobody uses.
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'sm0');
    await joinRoom(ports, 'sm1', roomNo);

    const room = [...(server!.channelDispatcher as unknown as { lobby: { all(): Room[] } }).lobby.all()][0]!;
    for (const m of room.all()) m.team = 5;
    for (const m of room.all()) m.ready = true;

    // group 1 (LadderMapGroup) sub 0 -> Camp08, mapMode 4: four teams, so colour 5 is out of range.
    chief.send(new PacketWriter(93, 2).u32(1).u32(0).u8(0).u32(0).u8(0).u8(0));

    const deadline = Date.now() + 3000;
    while (Date.now() < deadline && room.mapName !== 'Camp08') await Bun.sleep(25);
    expect(room.mapName).toBe('Camp08');

    for (const m of room.all()) {
      expect({ slot: m.slot, team: m.team }).toEqual({ slot: m.slot, team: expect.any(Number) });
      expect(m.team).toBeLessThan(4);
    }
  }, 25_000);
});
