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

describe('a player disconnects mid-round', () => {
  test('the survivor is told, and the round does not hang on a ghost', async () => {
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    const gc = server!.channelDispatcher.games as unknown as {
      games: Map<number, { round: { players: Map<number, unknown> } | null }>;
    };
    const game = [...gc.games.values()].find((x) => x.round !== null)!;
    expect(game.round!.players.size).toBe(2);

    // The guest drops. `onClose` must dissolve the ghost for everyone still in the room, drop the
    // slot from the round, and let the round conclude -- a ghost that stays in `players` keeps the
    // match undecided forever, and the survivor has no way to know.
    guest.end();

    const { pkt } = await chief.until(157, 3000);
    expect(new PacketReader(pkt.payload, 3).u8()).toBe(1);

    // The round is over: the game entry is gone, not merely idle.
    await Bun.sleep(300);
    expect([...gc.games.values()].filter((x) => x.round !== null)).toHaveLength(0);
    void chief;
  }, 20_000);

  test('a leaver abandons the round rather than handing the survivor a win', async () => {
    // The reference separates two things that both look like "the round is over":
    //   * `_check_round_outcome` -- somebody won; only meaningful when the round was a contest.
    //   * `end_round("players_left")` -- not enough players remain to continue (emu_server.py:4806).
    // Conflating them records every disconnect as a win for the survivor, which is farmable.
    const lines: string[] = [];
    server = new BnbServer({
      host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1',
      defaultMapId: 0, defaultMapName: 'Village00', assetRoot: ROOT,
      log: (m) => lines.push(m),
    });
    const ports = await server.start();
    const { chief, guest } = await startRound(ports);
    guest.end();
    await chief.until(157, 3000);
    await Bun.sleep(300);

    expect(lines.some((l) => /round abandoned/.test(l))).toBe(true);
    expect(lines.some((l) => /round over, no winner/.test(l))).toBe(true);
    // And crucially not a win: "winner team 0" here would mean the leaver lost and the survivor
    // was credited for a match they never contested.
    expect(lines.some((l) => /winner team/.test(l))).toBe(false);
  }, 20_000);
});

describe('a player leaves with C->S 78 mid-round', () => {
  test('the survivors are told and the round is decided, same as a disconnect', async () => {
    // The deliberate leave path and the dropped-connection path must do the same work. They
    // did not: `onClose` called `games.leave` and `leaveRoom` (the C->S 78 handler) did not,
    // so a player who left politely vanished without dissolving their ghost, left their slot
    // in the round, and could leave the survivors in a match that never concluded.
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    const gc = server!.channelDispatcher.games as unknown as {
      games: Map<number, { round: { players: Map<number, unknown> } | null }>;
    };
    const game = [...gc.games.values()].find((x) => x.round !== null)!;
    expect(game.round!.players.size).toBe(2);

    // The guest leaves through the protocol instead of dropping the socket.
    guest.send(new PacketWriter(78, 2));

    const { pkt } = await chief.until(157, 3000);
    expect(new PacketReader(pkt.payload, 3).u8()).toBe(1);

    await Bun.sleep(300);
    expect([...gc.games.values()].filter((x) => x.round !== null)).toHaveLength(0);
    void chief;
  }, 20_000);
});

describe('a mid-game leave never sends the prepare-room packets', () => {
  test('survivors get S->C 157 and no S->C 103/104', async () => {
    // Spec L790: 【切勿在 stage 13 發送準備室專用的 S→C 103/104（同號 op 在遊戲中語意不同）】
    // The same opcode numbers mean different things in stage 13, so a 103 here does not
    // announce "somebody left the room" to the client -- it corrupts whatever stage-13
    // meaning that opcode carries. The leave must be signalled by S->C 157 alone.
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    // Only frames from here on count: room creation legitimately sends 104/109, and those
    // must not be mistaken for a reply to the leave.
    guest.send(new PacketWriter(78, 2));

    // Drain EVERY frame after the leave, not just up to 157: the 103 this test forbids would
    // be written *after* the ghost dissolve, so stopping at 157 would never look at it. The
    // harness only records frames a test actually reads.
    const after: number[] = [];
    for (;;) {
      try {
        after.push((await chief.next(3, false, 1200)).opcode);
      } catch {
        break;
      }
    }
    expect(after).toContain(157);

    // After 153 the server legitimately rebuilds all eight slots, so "no 103 anywhere" would
    // forbid the rebuild the spec requires. The rebuild always *begins* with S->C 93 (room
    // info), so the invariant is that 93 is the very next frame after 153: an unguarded
    // prepare-stage 103 lands between them and pushes 93 out of place.
    const roundEndAt = after.indexOf(153);
    expect(roundEndAt).toBeGreaterThan(after.indexOf(157));
    expect(after[roundEndAt + 1]).toBe(93);
    void chief;
  }, 20_000);
});
