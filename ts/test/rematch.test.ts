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
import { ROUND_END_DELAY_MS } from '../src/server/game-channel.ts';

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

describe('a second match in the same room', () => {
  test('bomb authority from match one does not carry into match two', async () => {
    // Bomb keys restart at 1 every match (`nextBombKey = 1`), and `bombAuthority` is keyed by that
    // number. It lives on the game rather than on the bomb precisely so a recycled key cannot
    // inherit stale authority -- but nothing cleared it between matches, so the comment's promise
    // relied on KICK_AUTHORITY_MS (5 s) expiring before anyone re-used key 1. A rematch inside
    // that window inherits the previous match's kicker.
    const ports = await start();
    const { guest } = await startRound(ports);

    const games = server!.channelDispatcher.games as unknown as {
      games: Map<number, {
        bombAuthority: Map<number, unknown>;
        round: unknown | null;
      }>;
    };
    const entry = [...games.games.values()].find((x) => x.round !== null)!;

    // Bomb keys restart at 1 every match (`nextBombKey = 1`) and `bombAuthority` is keyed by that
    // number, so a record surviving into match two is inherited authority for a bomb that no
    // longer exists. Seeding the map directly is the honest way to test that: reaching it through
    // a real kick needs the shoe ability and a bomb in a neighbouring cell, which would make the
    // test about kicking rather than about what survives a rematch.
    const now = Date.now();
    entry.bombAuthority.set(1, { lastKicker: 0, lastTouchAt: now });
    expect(entry.bombAuthority.size).toBe(1);

    // End the match: the guest dropping leaves one player, which abandons the round. This is a
    // rematch well inside KICK_AUTHORITY_MS (5 s), the window where a stale record would matter.
    guest.end();
    await Bun.sleep(400);

    // finishRound must have released the per-match authority along with the round itself.
    expect(entry.bombAuthority.size).toBe(0);
  }, 25_000);

  test('a one-player round still tears down, it just credits nobody', async () => {
    // The reference splits two jobs that look like one: `_check_round_outcome` decides a winner
    // and bails early when `had_multiple_players` is false; `end_round` does the teardown and runs
    // unconditionally. This port merged them into `settleRound`, so the early return skipped the
    // teardown too -- a room whose round began with one player never cleared `g.round`, never
    // dropped `started`, and sat in CGameStage forever.
    //
    // Unreachable until §94 wired C->S 96 (practice start) to `allowSmall`, which is exactly how
    // it became live: the packet that lets a lone player start is the packet that then wedged the
    // room. The flag has to gate the *result*, not the teardown.
    const ports = await start();
    await startRound(ports);
    const room = server!.channelDispatcher.lobby.all()[0]!;

    const games = server!.channelDispatcher.games as unknown as {
      games: Map<number, { deadline: unknown; starters: number; round: unknown | null }>;
      finishRound(r: unknown, w: number | null): void;
    };
    const entry = [...games.games.values()].find((x) => x.round !== null)!;

    // Pretend the round began with one player, which is what `allowSmall` permits.
    entry.starters = 1;
    expect(entry.deadline).not.toBeNull(); // armed, on the teardown path

    games.finishRound(room, null);
    await Bun.sleep(50);

    // The teardown ran...
    expect(entry.round).toBeNull();
    expect(room.started).toBe(false);
    expect(room.roundStarted).toBe(false);
    // ...and the deadline was disarmed by it rather than left to be neutered by `onRoundDeadline`'s
    // own `if (!room.started || !room.roundStarted) return` guard.
    expect(entry.deadline).toBeNull();
    expect(room.all().length).toBeGreaterThan(0);
  }, 25_000);

  test('the C->S 125 dedup set does not survive into the next match', async () => {
    // `box_reports` is part of reset_round_state, so it is per round. It also only self-clears
    // past 256 entries, which means a quiet room keeps match one's set forever: a genuine
    // retransmission in match two is then suppressed as a duplicate of something that happened
    // in a match the player has already finished. Growth is the other half -- the set is keyed
    // by roomId and outlives the Game object, so a destroyed room left it behind entirely.
    const ports = await start();
    const { chief, guest, roomNo } = await startRound(ports);

    const games = server!.channelDispatcher.games as unknown as {
      games: Map<number, { round: unknown | null }>;
      boxReports: Map<number, Set<string>>;
    };
    const roomId = [...games.games.entries()].find(([, v]) => v.round !== null)![0];

    // A real report through the wire, so the key shape is the server's own, not one I invented.
    chief.send(new PacketWriter(125, 2).u8(1).u8(2).u8(3).u8(4));
    await Bun.sleep(200);
    expect(games.boxReports.get(roomId)?.size).toBe(1);

    // Rematch: the guest leaves, which abandons the round. The settle -- and with it the round
    // reset this set belongs to -- is deferred by round_end_delay (4 s), so asserting at 400 ms
    // would measure the pre-settle map and pass even with the leak present.
    guest.end();
    await Bun.sleep(ROUND_END_DELAY_MS + 1200);
    // The control: the settle really did run. One player leaving an abandoned round returns the
    // room to prepare rather than destroying the game (`abandon()` is only for an empty room), so
    // the observable is "no round any more", not "no game any more".
    expect(games.games.get(roomId)?.round ?? null).toBeNull();
    expect(games.boxReports.has(roomId)).toBe(false);

    // The room itself survives, so the cleared set is what match two starts from.
    expect(server!.channelDispatcher.lobby.all()[0]!.roomId).toBe(roomId);
    chief.end();
    void roomNo;
  }, 25_000);

});
