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



describe('map identity after a start-map change', () => {
  test('mapId moves with mapName, so S->C 113 does not name two different maps', async () => {
    // S->C 113 carries BOTH an id and a name. C->S 93 names the map by (groupIdx, subIdx), which
    // resolves to a *name* -- so the id has to be derived from it. If it is not, the room
    // advertises "id 0 is called Camp08", and the client keys its local map cache on the id.
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'mi0');
    await joinRoom(ports, 'mi1', roomNo);

    const room = [...(server!.channelDispatcher as unknown as { lobby: { all(): Room[] } }).lobby.all()][0]!;
    expect(room.mapName).not.toBe('Camp08');
    const oldId = room.mapId;

    for (const m of room.all()) m.ready = true;
    // group 1 (LadderMapGroup) sub 0 -> Camp08, whose archive id is 25.
    chief.send(new PacketWriter(93, 2).u32(1).u32(0).u8(0).u32(0).u8(0).u8(0));

    const deadline = Date.now() + 4000;
    while (Date.now() < deadline && room.mapName !== 'Camp08') await Bun.sleep(25);
    expect(room.mapName).toBe('Camp08');

    // The id is what the client uses to find the map it already has on disk. Leaving it at the
    // old value means the load screen and the simulation disagree about which map this is.
    expect(room.mapId).not.toBe(oldId);
    expect(room.mapId).toBe(25);
  }, 25_000);
});
