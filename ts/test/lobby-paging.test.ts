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




/** Drive both players into a live round and return their slots. */
describe('lobby room paging', () => {
  /** Open a room and return its assigned roomNo. */
  async function makeRoom(ports: { loginPort: number; channelPort: number }, nick: string, title: string) {
    const owner = await loginToChannel(ports, nick);
    clients.push(owner);
    owner.send(new PacketWriter(64, 2).u16(0));
    owner.send(new PacketWriter(80, 2).u16(0));
    await owner.until(78, 2000);
    owner.send(new PacketWriter(75, 2).string(title).string('').u8(0).u8(1).u8(0).u8(14).u32(0));
    const { pkt } = await owner.until(79, 2000);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0);
    return { no: r.u16(), cli: owner };
  }

  /** Ask for a page starting at `startNo` and count the S->C 82 upserts that come back. */
  async function pageCount(cli: Client, startNo: number): Promise<number> {
    // Drain first. Creating a room broadcasts S->C 82 to every lobby viewer, so upserts for the
    // rooms made during setup are already queued; counting from here would add them to the
    // page's own rows and report twice the real page size.
    for (;;) {
      try {
        await cli.next(3, false, 150);
      } catch {
        break;
      }
    }
    cli.send(new PacketWriter(64, 2).u16(startNo));
    let n = 0;
    const deadline = Date.now() + 600;
    while (Date.now() < deadline) {
      let pkt;
      try {
        pkt = await cli.next(3, false, 200);
      } catch {
        break;
      }
      if (pkt.opcode === 82) n += 1;
    }
    return n;
  }

  test('a page is a roomNo window, so a reused number is invisible past it', async () => {
    const ports = await start();
    const pager = await loginToChannel(ports, 'pager');
    clients.push(pager);
    pager.send(new PacketWriter(64, 2).u16(0));
    pager.send(new PacketWriter(80, 2).u16(0));
    await pager.until(78, 2000);

    const a = await makeRoom(ports, 'pg0', 'p0');
    const b = await makeRoom(ports, 'pg1', 'p1');
    const c = await makeRoom(ports, 'pg2', 'p2');
    expect([a.no, b.no, c.no]).toEqual([0, 1, 2]);

    // Page 0 covers roomNo [0, 50): all three.
    expect(await pageCount(pager, 0)).toBe(3);

    // Free roomNo 1 and create a replacement. The allocator returns the lowest free number, so
    // the new room takes 1 -- a number behind a client that has already paged to 50.
    b.cli.end();
    await Bun.sleep(300);
    const d = await makeRoom(ports, 'pgN', 'pN');
    expect(d.no).toBe(1);

    // The consequence: [50, 100) does not contain roomNo 1. Nothing is corrupted -- the page is a
    // faithful snapshot of the window it asked for -- but a client that expects new rooms to
    // appear on later pages misses this one. Recorded in the audit doc, not changed: the
    // reference's _alloc_room_no does the same lowest-free search.
    expect(await pageCount(pager, 50)).toBe(0);
    // Still visible to anyone who starts from 0.
    expect(await pageCount(pager, 0)).toBe(3);
  }, 25_000);

  test('S->C 86 goes to lobby viewers only, not to players inside a room', async () => {
    // The reference routes 86 through _lobby_viewers, which requires `room_id is None`. A player
    // already seated in another room is not showing that room number, so the packet is at best
    // noise and at worst clears an unrelated slot in the client's per-roomNo table.
    const ports = await start();
    const viewer = await loginToChannel(ports, 'v86');
    clients.push(viewer);
    viewer.send(new PacketWriter(64, 2).u16(0));
    viewer.send(new PacketWriter(80, 2).u16(0));
    await viewer.until(78, 2000);

    const host = await makeRoom(ports, 'h86', 'gone');
    const inside = await makeRoom(ports, 'i86', 'mine');

    // "gone" is the only room with one member, so the host leaving destroys it.
    host.cli.end();
    await viewer.until(86, 3000); // a lobby viewer must hear about it

    const got86: number[] = [];
    const deadline = Date.now() + 800;
    while (Date.now() < deadline) {
      let pkt;
      try {
        pkt = await inside.cli.next(3, false, 200);
      } catch {
        break;
      }
      if (pkt.opcode === 86) got86.push(1);
    }
    expect(got86).toHaveLength(0);
  }, 25_000);
});
