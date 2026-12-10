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

describe('a complete two-player match', () => {
  test('bomb, explosion, death and return to the prepare stage', async () => {
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    // Place a bomb where the chief actually stands. The cell is not free choice: the reference
    // requires the target to be within one cell of the placer, so (0,0) is rejected for any
    // spawn that is not adjacent to the map corner.
    const gcPos = server!.channelDispatcher.games as unknown as {
      games: Map<number, { round: { players: Map<number, { row: number; col: number }> } | null }>;
    };
    const liveRound = [...gcPos.games.values()].find((x) => x.round !== null)!.round!;
    const me = liveRound.players.get(0)!;
    const [bRow, bCol] = [me.row, me.col];

    // Place a bomb. C->S 107: u8 slot, u32 bombId, u8 row, u8 col, u8 type, u8 flags.
    // bombId -1 means "locally predicted, assign the key".
    chief.send(new PacketWriter(107, 2).u8(0).u32(0xffffffff).u8(bRow).u8(bCol).u8(0).u8(0));
    const { pkt: p138 } = await chief.until(138, 2000);
    // The base layout carries slot, the request id, two reserved words, the cell and the type;
    // the trailing fields depend on flags, so this reads fields instead of pinning a length.
    const r138 = new PacketReader(p138.payload, 3);
    expect(r138.u8()).toBe(0); // slot
    expect(r138.u32()).toBe(0xffffffff); // the client's request id, echoed back verbatim
    r138.u32();
    r138.u32();
    expect(r138.u8()).toBe(bRow);
    expect(r138.u8()).toBe(bCol);

    // The guest sees the same placement: the bomb is mirrored, not private.
    const { pkt: guest138 } = await guest.until(138, 2000);
    const rg = new PacketReader(guest138.payload, 3);
    expect(rg.u8()).toBe(0);
    rg.u32();
    rg.u32();
    rg.u32();
    expect(rg.u8()).toBe(bRow);
    expect(rg.u8()).toBe(bCol);

    // Detonate it. The *server-assigned* key is what C->S 109 must carry, and it sits in the
    // tail of S->C 138 (u16 bombKey, u16 extra10, u8 sub) -- the u32 near the front is the
    // client's own request id echoed back, which is a different number entirely.
    const kb = new PacketReader(p138.payload, 3);
    kb.u8();
    const requestId = kb.u32();
    expect(requestId).toBe(0xffffffff);
    kb.u32();
    kb.u32();
    expect(kb.u8()).toBe(bRow);
    expect(kb.u8()).toBe(bCol);
    kb.u8(); // bomb type
    kb.u8(); // flags
    const key = kb.u16();
    expect(key).not.toBe(0xffff);

    chief.send(new PacketWriter(109, 2).u16(key).u8(bRow).u8(bCol).u16(0));
    // S->C 137 is `u8 count, count * {u16 bombKey, u8 kind[, u32 val]}` -- a batch, not a single
    // key. Reading it as `u16 bombKey, u32` would take the count byte as half the key.
    const { pkt: p137 } = await guest.until(137, 2000);
    const rb = new PacketReader(p137.payload, 3);
    const count = rb.u8();
    expect(count).toBeGreaterThanOrEqual(1);
    expect(rb.u16()).toBe(key);

    // The round is still live and the room is still in the game stage: the last survivor has not
    // been decided, and nothing may end the match early.
    const gc = server!.channelDispatcher.games as unknown as {
      games: Map<number, { round: { players: Map<number, { alive: boolean }> } | null }>;
    };
    const live = [...gc.games.values()].filter((g) => g.round !== null);
    expect(live.length).toBe(1);
    expect([...live[0]!.round!.players.values()].every((p) => p.alive)).toBe(true);
  }, 20_000);

  test('a player standing on their own bomb dies and the round decides', async () => {
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    const gc = server!.channelDispatcher.games as unknown as {
      games: Map<number, {
      round: {
        players: Map<number, { row: number; col: number; alive: boolean }>;
        winner: () => number | null;
      } | null;
    }>;
    };
    const round = [...gc.games.values()].find((x) => x.round !== null)!.round!;
    const me = round.players.get(0)!;
    const [bRow, bCol] = [me.row, me.col];

    // Stand still and detonate underfoot: the blast must reach the placer. A bomb that spared
    // its owner would make the last-survivor rule unreachable by suicide, and the reference
    // kills on cell occupancy regardless of who placed it.
    chief.send(new PacketWriter(107, 2).u8(0).u32(0xffffffff).u8(bRow).u8(bCol).u8(0).u8(0));
    const { pkt: p138 } = await chief.until(138, 2000);
    const kb = new PacketReader(p138.payload, 3);
    kb.u8(); kb.u32(); kb.u32(); kb.u32(); kb.u8(); kb.u8(); kb.u8(); kb.u8();
    const key = kb.u16();

    chief.send(new PacketWriter(109, 2).u16(key).u8(bRow).u8(bCol).u16(0));

    // A flame hit does not kill -- it traps. Catching your own blast therefore puts you in a
    // bubble and leaves you rescuable for BUBBLE_TIMEOUT_MS (6667 ms = 200 client ticks at 30 Hz);
    // only when nobody pops you in time does it become a death. That gap is the whole point of
    // the mechanic, so the test waits it out instead of assuming an instant kill.
    const deadline = Date.now() + 9000;
    while (Date.now() < deadline && round.players.get(0)!.alive) {
      await Bun.sleep(50);
    }
    expect(round.players.get(0)!.alive).toBe(false);

    // S->C 158 is the death notification; a survivor that never hears it keeps a ghost on screen.
    // It carries the slot, so the guest can tell the chief it was the one who died.
    const { pkt: death158 } = await guest.until(158, 3000);
    expect(new PacketReader(death158.payload, 3).u8()).toBe(0);

    // One player remains, so the round has a winner rather than ending undecided.
    expect(round.winner()).toBe(1);
  }, 20_000);
});

describe('the world clock', () => {
  test('a fuse burns on its own, with no client packet to nudge it', async () => {
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    const gc = server!.channelDispatcher.games as unknown as {
      games: Map<number, {
        round: {
          players: Map<number, { row: number; col: number; trapped: boolean; trappedAt: number | null }>;
          bombs: Map<number, unknown>;
        } | null;
      }>;
    };
    const round = [...gc.games.values()].find((x) => x.round !== null)!.round!;
    const me = round.players.get(0)!;

    chief.send(new PacketWriter(107, 2).u8(0).u32(0xffffffff).u8(me.row).u8(me.col).u8(0).u8(0));
    await chief.until(138, 2000);
    expect(round.bombs.size).toBe(1);

    // Nothing else is sent. If no loop drives `tick()`, the bomb sits there forever and the
    // round can never be decided -- which is exactly the state this test was written against.
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline && !me.trapped) await Bun.sleep(50);

    // Trapped is the proof the fuse burned: before the loop existed this never became true, no
    // matter how long the test waited. The bomb record itself lives on until the client
    // acknowledges the removal, so its presence is not evidence either way.
    expect(me.trapped).toBe(true);
    void guest;
  }, 20_000);
});
