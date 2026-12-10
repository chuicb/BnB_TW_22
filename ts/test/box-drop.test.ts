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

describe('breaking a box must not push drop packets', () => {
  test('an explosion that breaks a box sends no 142, 151 or 181', async () => {
    // Spec L893 is explicit: for an ordinary explosion-broken box (and for the 123->154 drill
    // path) the server must NOT send S->C 142, 151 or 181. The client already knows the drop --
    // it pre-computed it from the round's itemSeed -- so an extra packet makes it spawn a second
    // copy, and 142 on an already-broken box drives sub_4EAB99(slot,4) and desyncs the room.
    //
    // Nothing in the suite guarded this. A future change that "helpfully" notifies clients about
    // a drop would pass every existing test while corrupting every client's item table.
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    const gc = server!.channelDispatcher.games as unknown as {
      games: Map<number, {
        round: {
          players: Map<number, { row: number; col: number }>;
          liveBoxes: Map<string, unknown>;
        } | null;
      }>;
    };
    const entry = [...gc.games.values()].find((x) => x.round !== null)!;
    const round = entry.round!;
    const me = round.players.get(0)!;

    // Place and detonate. Whether a box actually sits next to the blast is map-dependent, so the
    // assertion is on the *packets*, not on a box count: the rule is "never send these", and it
    // holds whether or not this particular blast broke anything.
    chief.send(new PacketWriter(107, 2).u8(0).u32(0xffffffff).u8(me.row).u8(me.col).u8(0).u8(0));
    const { pkt: p138 } = await chief.until(138, 2000);
    const kb = new PacketReader(p138.payload, 3);
    kb.u8(); kb.u32(); kb.u32(); kb.u32(); kb.u8(); kb.u8(); kb.u8(); kb.u8();
    const key = kb.u16();
    chief.send(new PacketWriter(109, 2).u16(key).u8(me.row).u8(me.col).u16(0));

    const forbidden: number[] = [];
    const seen: number[] = [];
    for (const c of [chief, guest]) {
      const deadline = Date.now() + 1500;
      while (Date.now() < deadline) {
        let pkt;
        try {
          pkt = await c.next(3, false, 250);
        } catch {
          break;
        }
        seen.push(pkt.opcode);
        if (pkt.opcode === 142 || pkt.opcode === 151 || pkt.opcode === 181) forbidden.push(pkt.opcode);
      }
    }
    // The blast did happen -- otherwise the assertion below would be vacuous.
    expect(seen.some((o) => o === 137 || o === 144)).toBe(true);
    expect(forbidden).toEqual([]);
  }, 30_000);
});
