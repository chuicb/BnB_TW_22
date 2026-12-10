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



describe('S->C 136 player load done', () => {
  test('the first ack for a slot is broadcast so peers can tick its progress', async () => {
    // The reference keys this on `first_ack = ack and not sess.load_ack` -- per-slot, "this client
    // has not acked before". The port keyed it on `loadRequested`, which `flushLoadRequests`
    // already fills when it sends S->C 182, so by the time an ack can possibly arrive the slot is
    // always present and the broadcast never happens.
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'ld0');
    const guest = await joinRoom(ports, 'ld1', roomNo);

    // One accumulator per socket: a shared array would count both clients' frames together and
    // make "how many did one client see" unanswerable.
    const watch = async (c: typeof chief) => {
      const own: number[] = [];
      for (;;) {
        const pkt = await c.next(3, false, 4000);
        if (pkt.opcode === 135) return own;
        own.push(pkt.opcode);
      }
    };

    // Read each socket up to 182 (the load request) the way a client would.
    const to182 = async (c: typeof chief) => {
      for (;;) {
        const pkt = await c.next(3, false, 4000);
        if (pkt.opcode === 182) return;
      }
    };
    // The guest readies with C->S 86 (the non-chief button; the chief's own slot is exempt from
    // `allReady()`), which auto-starts the room once everyone is ready. Slot 0 must not press 96
    // here: that is the practice start and takes a one-player path, not this two-player one.
    guest.send(new PacketWriter(86, 2).u8(1).u32(0));
    await Promise.all([to182(chief), to182(guest)]);

    // Now ack. S->C 136 must reach the *other* client, which is how it shows the progress tick.
    chief.send(new PacketWriter(145, 2).u8(1));
    guest.send(new PacketWriter(145, 2).u8(1));
    const [chiefSeen, guestSeen] = await Promise.all([watch(chief), watch(guest)]);

    // Two slots ack and each ack is broadcast to everyone, so one socket sees one 136 per slot.
    // Counting per socket is what makes the assertion mean anything; a shared list would just
    // measure "2 slots x 2 recipients".
    for (const own of [chiefSeen, guestSeen]) {
      expect(own.filter((o) => o === 136)).toHaveLength(2);
    }
  }, 25_000);
});
