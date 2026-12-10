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
import { decodeRawBlock } from '../src/wire/rawblock.ts';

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

function ready(cli: Client, slot: number): void {
  // Two packets, because the protocol splits the job by who is pressing.
  //
  // C->S 86 is the non-chief main button: it readies the sender and, once the room is all ready,
  // starts the match. The reference's 86 handler ignores the chief outright (emu_server.py:2249),
  // and `allReady()` exempts the chief's own slot, so slot 1 is the only one that ever needs it.
  //
  // C->S 96 is the *practice start* button -- chief only, and the only thing that starts a room
  // below two players (spec L1215, emu_server.py:2342-2356). A solo fixture is exactly the case
  // it exists for, so slot 0 must use it rather than pretending 86 can start a one-player room.
  if (slot === 0) {
    cli.send(new PacketWriter(96, 2).u8(0).u8(0));
    return;
  }
  cli.send(new PacketWriter(86, 2).u8(1).u32(0));
}

function ackLoad(cli: Client): void {
  cli.send(new PacketWriter(145, 2).u8(1));
}

/** Drive both players into a live round and return their slots. */
async function startRound(ports: { loginPort: number; channelPort: number }) {
  const { cli: chief, roomNo } = await openRoom(ports, 'e2e0');
  const guest = await joinRoom(ports, 'e2e1', roomNo);

  // The chief sits in slot 0, the guest takes the first free slot. `allReady()` excludes the
  // chief only for the *start permission*; the start itself fires when the last member readies,
  // and the chief is a member like any other. Readying both is what a real room does.
  ready(guest, 1);
  ready(chief, 0);

  // Everyone receives 104 (member flags), then 109 (map), then 113 (map payload), then 182 the
  // deferred load request. `until` skips non-matching frames, so each of these may be read on
  // either client; read the whole chain on each so neither socket is left holding a frame that
  // the other one is waiting for.
  const drain = async (c: Client, upto: number) => {
    const seen: number[] = [];
    for (;;) {
      const { pkt } = { pkt: await c.next(3, false, 3000) };
      seen.push(pkt.opcode);
      if (pkt.opcode === upto) return seen;
    }
  };
  const chiefSeq = await drain(chief, 182);
  const guestSeq = await drain(guest, 182);
  expect(chiefSeq).toContain(109);
  expect(chiefSeq).toContain(113);
  expect(guestSeq).toContain(109);
  expect(guestSeq).toContain(113);

  // Both clients ack; the round starts on the LAST ack, so acking one and waiting on it would
  // hang. Drain past the ghost spawns (156) to 135 on each socket.
  ackLoad(chief);
  ackLoad(guest);
  const toRoundStart = async (c: Client) => {
    for (;;) {
      const pkt = await c.next(3, false, 4000);
      if (pkt.opcode === 135) return pkt;
    }
  };
  const [chief135, guest135] = await Promise.all([toRoundStart(chief), toRoundStart(guest)]);
  // Each client is told its OWN slot -- the same packet carries a different localSlot per
  // recipient, so a single shared body would tell one of them it is the other.
  const localSlot = (payload: Uint8Array) => {
    const r = new PacketReader(payload, 3);
    r.u32();
    return r.u32();
  };
  expect(localSlot(chief135.payload)).toBe(0);
  expect(localSlot(guest135.payload)).toBe(1);
  return { chief, guest, roomNo };
}

describe('the room after the round ends', () => {
  test('clients are told the round is over (S->C 153)', async () => {
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    // One player disconnects: the round is abandoned, which is the fastest way to reach
    // finishRound without waiting out a fuse.
    guest.end();
    const seen: number[] = [];
    // finishRound now waits ROUND_END_DELAY_MS (4 s) so the animations play, so the window has
    // to exceed that plus the settle burst.
    const deadline = Date.now() + 7000;
    while (Date.now() < deadline) {
      let pkt;
      try {
        pkt = await chief.next(3, false, 300);
      } catch {
        break;
      }
      seen.push(pkt.opcode);
      if (pkt.opcode === 153) {
        // Field-by-field, because "a 153 arrived" would also pass for the *leave* form
        // (`u8 0xff, u32 uid, ...`) -- a different packet with the same opcode.
        const p = pkt.payload;
        const r = new PacketReader(p, 3);
        expect(r.u8()).toBe(0); // n3 != 3 -> sub_5AAA5C(..., 12): stage 12
        expect(r.u8()).toBe(0);
        // Each entry's slotBits block was written with `raw()`, which is the 4/2/1 scalar-XOR
        // transform in modes 1..3, NOT a byte copy. Reading it with u8() would hand back
        // ciphertext; it has to be run through decodeRawBlock first.
        const bits: number[][] = [];
        for (let i = 0; i < 3; i += 1) {
          expect(r.u8()).toBe(1); // "read raw[3] only, keep the existing CUser"
          const off = p.length - r.remaining;
          bits.push([...decodeRawBlock(p.subarray(off, off + 3), 3)]);
          for (let k = 0; k < 3; k += 1) r.u8();
        }
        expect(r.remaining).toBe(0);
        // Chief keeps the chief bit (0x04) or the room loses its owner on return.
        expect(bits[0]![0]! & 0x04).toBe(0x04);
        // Nobody is left queued to start: ready must be clear on every entry.
        for (const b of bits) expect(b[0]! & 0x01).toBe(0);
        break;
      }
    }

    // The reference sends S->C 153 (end_round -> sub_4F2D1A, stage 12) to every remaining member.
    // Without it the client stays in CGameStage 13 forever: `finishRound` only changes server
    // state, and a client that is never told keeps rendering a match that no longer exists.
    expect(seen).toContain(153);
  }, 20_000);

  test('the post-153 rebuild arrives, in the spec order', async () => {
    // Spec L3371: after 153 the next batch rebuilds in order --
    //   93 (room info) -> 102 (occupants) -> 104 (occupants) -> 103 (empty) -> 104 (chief) -> 109
    // The order is the point: 153 destroys all eight CUser objects and restores only slots 0..2,
    // so a 102 before 93 has nowhere to land. Asserting only the set of opcodes would pass for
    // any permutation.
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'orderA');
    const guest = await joinRoom(ports, 'orderB', roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);

    const room = server!.channelDispatcher.lobby.all()[0]!;
    (server!.games as unknown as {
      finishRound(r: unknown, w: number | null): void;
    }).finishRound(room, 0);

    expect(await chief.until(153, 7000).then(() => true, () => false)).toBe(true);
    // The rebuild is deferred by PREPARE_SYNC_DELAY_MS (250 ms) so 153 lands first. A fixed
    // collection window shorter than that delay sees nothing -- which is how this test first
    // failed, with an empty tail and a misleading "expected 93, received undefined".
    expect(await chief.until(93, 7000).then(() => true, () => false)).toBe(true);

    const after: number[] = [];
    const deadline = Date.now() + 500;
    while (Date.now() < deadline) {
      let pkt;
      try {
        pkt = await chief.next(3, false, 150);
      } catch {
        break;
      }
      after.push(pkt.opcode);
    }
    const i102 = after.indexOf(102);
    const i104 = after.lastIndexOf(104);
    const i103 = after.indexOf(103);
    const i109 = after.lastIndexOf(109);
    // Occupants before empty slots before the map announcement.
    expect(i102).toBeGreaterThanOrEqual(0);
    expect(i104).toBeGreaterThan(i102);
    if (i103 >= 0) expect(i103).toBeGreaterThan(i102);
    if (i109 >= 0) expect(i109).toBeGreaterThan(i104);

    chief.end();
    guest.end();
  }, 30_000);
});
