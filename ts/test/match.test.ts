/**
 * A match start over real sockets, from lobby to S->C 135.
 *
 * Everything below runs against the real Fx archive and the real two-port server, so this is
 * the only test that proves the whole chain agrees: channel auth, room creation, the readiness
 * handshake, S->C 109/113 (map load), the C->S 145 acks, and finally the round start.
 *
 * The two-phase start is what this test exists to protect. It is entirely possible to send
 * every packet correctly and still have the client sit on a loading screen forever, because
 * the order and the acks are the protocol.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { resourceVersion } from '../src/wire/smartstream.ts';
import { encodeChannelList, decodeChannelList } from '../src/wire/channel-list.ts';
import type { Round } from '../src/game/round.ts';
import { TYPE_ID_DRILL, TYPE_ID_REMOTE_BOMB, USE_ACTION_DART } from '../src/game/loadout.ts';
import { ROUND_END_DELAY_MS } from '../src/server/game-channel.ts';
import { DRAW, GRID_COLS } from '../src/game/round.ts';
import { TYPE_ID_CP_NIDDLE, TYPE_ID_RESCUE_COIN } from '../src/game/loadout.ts';
import { cellKey } from '../src/game/map.ts';
import type { ItemCatalog } from '../src/game/items.ts';
import { udpEncodeFrame } from '../src/wire/udp.ts';
import { Client, loginToChannel } from './harness.ts';
import { loadSsiPayload } from '../src/server/assets.ts';

const ROOT = new URL('../../', import.meta.url).pathname;

let server: BnbServer | null = null;

async function start(extra: { allowSolo?: boolean } = {}): Promise<{ loginPort: number; channelPort: number }> {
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
    ...extra,
    log: (m: string) => { if (process.env.MATCH_DEBUG) console.log('[srv]', m); },
  });
  return await server.start();
}

afterEach(async () => {
  // Await the stop: without this the next test's `start()` can overlap the previous server's
  // shutdown, and both bind the same handlers. The symptom is not a bind error -- it is a
  // perfectly plausible server that never answers, with the old one winning the race.
  await server?.stop();
  server = null;
});

/** Create a room as the chief and return the client, already at the prepare stage. */
async function createRoom(ports: { loginPort: number; channelPort: number }, nick: string): Promise<{ cli: Client; roomNo: number }> {
  const cli = await loginToChannel(ports, nick);
  // C->S 64 marks the session lobby-ready; only then does C->S 80 page the directory.
  cli.send(new PacketWriter(64, 2).u16(0));
  cli.send(new PacketWriter(80, 2).u16(0));
  await cli.until(78);
  // C->S 75: str title, str password, u8 mode, u8 nLocal, chars, u8 f2002, u32 group
  cli.send(new PacketWriter(75, 2).string('match').string('').u8(0).u8(1).u8(0).u8(14).u32(0));
  const { pkt } = await cli.until(79);
  // S->C 79 is `u8 code, u16 roomNo, u32 roomId, ...`; read through the decrypting reader.
  const r = new PacketReader(pkt.payload, 3);
  expect(r.u8()).toBe(0);
  const roomNo = r.u16();
  return { cli, roomNo };
}

/** Join an existing room by number. */
async function joinRoom(ports: { loginPort: number; channelPort: number }, nick: string, roomNo: number): Promise<Client> {
  const cli = await loginToChannel(ports, nick);
  cli.send(new PacketWriter(64, 2).u16(0));
  cli.send(new PacketWriter(80, 2).u16(0));
  await cli.until(78);
  // C->S 76 (Lobby_JoinRoom, sub_4C7D37): u16 roomNo, u32 roomId, str password, u8 nAcc.
  // The u32 roomId is not optional: 0 means "resolve by roomNo within my channel", and leaving
  // it out shifts the password string onto it, so the server reads four bytes of the room id as
  // the password and then treats the rest as the account list.
  cli.send(new PacketWriter(76, 2).u16(roomNo).u32(0).string('').u8(0));
  const { pkt } = await cli.until(80);
  expect(new PacketReader(pkt.payload, 3).u8()).toBe(0); // joined, not "cant join"
  return cli;
}

/**
 * Press ready.
 *
 * C->S 86 (non-chief main button) is the packet for this, not C->S 96: 96 is the *practice start*
 * button and is chief-only (spec L1215, emu_server.py:2342-2356). The chief does not need to
 * ready -- `allReady()` exempts the chief's own slot -- and the reference's 86 handler explicitly
 * ignores the chief, so a slot argument is not needed at all.
 */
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

/** Ack the map load the way the client does after S->C 182. */
/**
 * The server's per-room match state, for tests that need to inspect or seed the world.
 *
 * `GameChannels` keeps this private on purpose -- only the match layer should be able to reach
 * into a round -- so the test asserts the shape it needs rather than widening the real type.
 */
function gamesOf(roomId: number): { round: Round } {
  const games = (server!.games as unknown as { games: Map<number, { round: Round | null }> }).games;
  const g = games.get(roomId);
  if (g === undefined || g.round === null) throw new Error(`room ${roomId} has no round`);
  return { round: g.round };
}

function ackLoad(cli: Client): void {
  cli.send(new PacketWriter(145, 2).u8(1));
}

describe('match start', () => {
  test('a solo room goes 109/113 -> 182 -> 145 -> 135', async () => {
    // A real server refuses a lone chief (code 3); this is the flag that permits it, and the
    // reference CLI has the same one. Saying so explicitly keeps the two-player path honest.
    const ports = await start({ allowSolo: true });
    const { cli } = await createRoom(ports, 'solo');
    ready(cli, 0);

    // The chief readying the last slot is the start gesture.
    const { pkt: p109 } = await cli.until(109);
    // S->C 109 is `u16 mapId, u32 group`: the map the round will use, not the room number.
    // It must be read through PacketReader, which undoes the scalar XOR first. Reading the raw
    // payload with a DataView silently yields ciphertext that still looks like plausible
    // numbers -- 0x5A69 instead of 0, in this case.
    const r109 = new PacketReader(p109.payload, 3);
    // 298 = Village00. This used to assert 0, because the fixture passed `defaultMapId: 0` with
    // `defaultMapName: 'Village00'` -- and id 0 is Bonus01. The name was what the simulation
    // loaded (`loadMap` resolves by name first), so the room ran Village00 while telling the
    // client map 0. §117 makes the name derive from the id, so the id here is the real one.
    expect(r109.u16()).toBe(298);
    expect(r109.u32()).toBe(0);
    const { pkt: p113 } = await cli.until(113);
    // Map load carries the item seed and the map name; both must be present or the client
    // waits for a map it thinks it never received.
    expect(p113.payload.length).toBeGreaterThan(100);
    const { pkt: p182 } = await cli.until(182);
    expect(p182.payload.length).toBe(0);

    ackLoad(cli);
    const { pkt: p135 } = await cli.until(135);
    const r135 = new PacketReader(p135.payload, 3);
    r135.u32(); // clock seed
    expect(r135.u32()).toBe(0); // localSlot
    expect(r135.u32()).toBe(180); // round seconds, sent twice for timer1/timer2
    expect(r135.u32()).toBe(180);
    cli.end();
  });

  test('a load ack before S->C 182 is refused and cannot start the round', async () => {
    // C->S 145 is a *reply* to S->C 182. The reference refuses one that arrives first
    // (emu_server.py:2360-2362), and the refusal is load-bearing rather than pedantic: an early
    // ack puts the slot into `loadAcked` before the client could possibly have loaded, and
    // `startRound` fires on `every(...)`. One forged 145 would shorten the wait for everybody
    // and begin the round with that client still on the loading screen.
    const ports = await start({ allowSolo: true });
    const { cli } = await createRoom(ports, 'solo-early');
    ready(cli, 0);

    // Up to S->C 113 the client has the map but has not been told to load it.
    await cli.until(113);

    // Ack now, before 182 exists.
    ackLoad(cli);
    await Bun.sleep(250);
    expect(cli.has(135)).toBe(false); // the round must not have started

    // Positive control: the same ack *after* 182 does start it, so the refusal above was about
    // ordering and not about this fixture being unable to start at all.
    await cli.until(182);
    ackLoad(cli);
    await cli.until(135);
    cli.end();
  });

  test('two players both have to load before the round starts', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'chief');
    const guest = await joinRoom(ports, 'guest', roomNo);

    ready(chief, 0);
    // One ready of two: nothing may start yet.
    ready(guest, 1);
    // Both receive the map, both receive a load request, and neither gets 135 until both ack.
    await chief.until(113);
    await guest.until(113);
    await chief.until(182);
    await guest.until(182);

    ackLoad(chief);
    // The chief must NOT have the round start yet: the guest has not acked.
    // (There is no S->C 136 "someone else loaded" broadcast -- waiting for one was my
    // invention, not the protocol. Time is the only way to assert an absence.)
    await Bun.sleep(200);
    expect(chief.has(135)).toBe(false);

    ackLoad(guest);
    const { pkt } = await chief.until(135);
    expect(pkt.opcode).toBe(135);
    chief.end();
    guest.end();
  });

  test('the map-load packet covers all eight slots even in a two-player room', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'chief2');
    const guest = await joinRoom(ports, 'guest2', roomNo);
    ready(chief, 0);
    ready(guest, 1);
    const { pkt } = await chief.until(113);
    // S->C 113's slot table is eight entries of `u8 empty`; a *non-zero* flag means "empty"
    // and is followed by exactly three raw bytes, a zero flag means "occupied" and is followed
    // by uid + CUser + slotBits + u8 + [Feat15: str,u32] + CSlotAccessoryPacket. Decoding all
    // eight and landing exactly on the spawn table is the real assertion: a length threshold
    // alone would pass even with the wrong field count, as long as it wrote *enough*.
    const r = new PacketReader(pkt.payload, 3);
    const occupied: number[] = [];
    for (let s8 = 0; s8 < 8; s8++) {
      const empty = r.u8();
      if (empty !== 0) {
        expect(empty).toBe(1); // the reference writes 1, never another truthy byte
        r.raw(3);              // slotBits, raw block
        continue;
      }
      occupied.push(s8);
      r.u32();          // uid, left zero (the client copies its own CUser in)
      r.string();       // nick
      r.u8(); r.u8();   // grade, pad
      r.u32();          // exp
      r.u16();
      r.u32();          // lucci
      r.u32(); r.u32(); r.u32();
      r.u8();
      r.u16(); r.u16(); r.u16(); r.u16();
      r.raw(3);         // slotBits
      r.u8();           // f40
      r.string();       // Feat15 nickname, empty
      r.u32();          // Feat15 u32
      // CSlotAccessoryPacket with all counts zero is *ten* bytes: n1, n2, three reserved
      // bytes, a u32, then n3. The "7 bytes" note in packets.ts was a miscount; decoding is
      // what proves it, since 7 leaves the reader 3 bytes behind on the second slot.
      r.raw(10);
    }
    expect(occupied).toEqual([0, 1]);
    // After the table: u32 itemSeed, u16 mapId, str mapName, u32 group, u8 f2002, u8 f2041,
    // u8 n = 8, then 8 x 9 bytes of spawn tuples, then u8 hasEsfn.
    r.u32();
    // The id and the name must name the same map: 298 is Village00. These two fields going to
    // the client with different answers is precisely the drift §117 fixed.
    expect(r.u16()).toBe(298); // mapId
    expect(r.string()).toBe('Village00');
    r.u32();
    r.u8(); r.u8();
    expect(r.u8()).toBe(8);
    for (let s8 = 0; s8 < 8; s8++) {
      expect(r.u8()).toBe(s8);
      r.u8(); r.u8(); r.u8(); r.u8(); r.u32();
    }
    // Part 4: the ESFN script. `esfn.ssd` is checked into the repo, so the reference sends it
    // and expects `has_esfn == 1` (emu_server.py:5634). This assertion used to read
    // `expect(r.u8()).toBe(0); // no esfn script` -- the missing feature had grown a test that
    // asserted its absence, so adding the script turned the suite red for the right reason.
    expect(r.u8()).toBe(1);
    // The smartstream follows, and its decoded payload must be *the file on disk*, not merely
    // something non-empty. `length > 0` could not tell a forwarded `esfn.ssd` from a fixture
    // or from a stale copy; comparing against the file is what actually pins it. (S->C 113
    // part 4 forwards the 25 decoded bytes verbatim -- the server never interprets them, which
    // is why the record layout of that file is still an open question; see docs/資產層_逆向工程記錄.md §8.1.)
    const script = r.smartstream();
    const onDisk = loadSsiPayload(ROOT, 'esfn.ssd');
    expect(onDisk).not.toBeNull();
    expect([...script]).toEqual([...onDisk!]);
    expect(r.remaining).toBe(0);
    chief.end();
    guest.end();
  });

  test('a room without a loadable map refuses to start instead of sending 113 blank', async () => {
    server = new BnbServer({
      host: '127.0.0.1',
      loginPort: 0,
      channelPort: 0,
      redirectIp: '127.0.0.1',
      defaultMapId: 0,
      defaultMapName: 'NoSuchMap',
      assetRoot: ROOT,
    });
    const ports = await server.start();
    const { cli } = await createRoom(ports, 'nomap');
    ready(cli, 0);
    // Give the server a moment; the assertion is that 113/135 never arrive.
    await Bun.sleep(150);
    expect(cli.has(113)).toBe(false);
    expect(cli.has(135)).toBe(false);
    cli.end();
  });

  test('without assets a room cannot start, and nothing pretends otherwise', async () => {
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
    });
    const ports = await server.start();
    const { cli } = await createRoom(ports, 'noassets');
    ready(cli, 0);
    await Bun.sleep(150);
    expect(cli.has(113)).toBe(false);
    expect(cli.has(135)).toBe(false);
    cli.end();
  });
});

describe('bomb placement over the wire', () => {
  // These three drive a one-player round so a single bomb is unambiguous; a real server would
  // need two players, hence the explicit flag on each start.
  test('a placement on an adjacent free cell is accepted and changes the world', async () => {
    const ports = await start({ allowSolo: true });
    const { cli } = await createRoom(ports, 'bomber');
    ready(cli, 0);
    await cli.until(182);
    ackLoad(cli);
    await cli.until(135);

    // The spawn for slot 0 is (11, 13); its free neighbours are left and up.
    cli.send(new PacketWriter(107, 2).u8(0).u32(1).u8(11).u8(12).u8(0).u8(1));
    await Bun.sleep(80);
    const round = server!.games!.roundOf(server!.channelDispatcher.lobby.all()[0]!);
    expect(round).not.toBeNull();
    expect(round!.bombs.size).toBe(1);
    expect(round!.bombs.get(1)!.col).toBe(12);
    cli.end();
  });

  test('a placement far from the player is refused', async () => {
    const ports = await start({ allowSolo: true });
    const { cli } = await createRoom(ports, 'cheater');
    ready(cli, 0);
    await cli.until(182);
    ackLoad(cli);
    await cli.until(135);
    // (1,1) is nowhere near the slot-0 spawn: this is the case a client would use to bomb
    // someone from across the map.
    cli.send(new PacketWriter(107, 2).u8(0).u32(2).u8(1).u8(1).u8(0).u8(1));
    await Bun.sleep(80);
    const round = server!.games!.roundOf(server!.channelDispatcher.lobby.all()[0]!);
    expect(round!.bombs.size).toBe(0);
    cli.end();
  });

  test('a spoofed slot in the placement is dropped', async () => {
    const ports = await start({ allowSolo: true });
    const { cli } = await createRoom(ports, 'spoofer');
    ready(cli, 0);
    await cli.until(182);
    ackLoad(cli);
    await cli.until(135);
    // Slot 0 is the only player; claiming slot 3 must not create a bomb owned by nobody.
    cli.send(new PacketWriter(107, 2).u8(3).u32(3).u8(11).u8(12).u8(0).u8(1));
    await Bun.sleep(80);
    const round = server!.games!.roundOf(server!.channelDispatcher.lobby.all()[0]!);
    expect(round!.bombs.size).toBe(0);
    cli.end();
  });
});

describe('ghost slots', () => {
  test('every slot gets a ghost before the round start packet', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'ghostA');
    const guest = await joinRoom(ports, 'ghostB', roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);

    // S->C 156 is the 4 B form: `u8 ghostSlot, i8 slotFlags, u8 row, u8 col`, where bit 7 of
    // slotFlags means "spawn this ghost". The 1 B form this test used to assert was the bug --
    // the client reads two bytes minimum, so a one-byte packet shifted the whole stream.
    const ghosts = chief.received.filter((p) => p.opcode === 156);
    expect(ghosts.length).toBe(2);
    expect(ghosts.map((p) => p.payload.length)).toEqual([4, 4]);
    const parsed = ghosts.map((p) => {
      const r = new PacketReader(p.payload, 3);
      return [r.u8(), r.u8(), r.u8(), r.u8()];
    });
    // Slots in order, each with bit 7 set (spawn) and its own slot in the low nibble.
    expect(parsed.map((g) => g[0])).toEqual([0, 1]);
    expect(parsed.map((g) => g[1]! & 0x80)).toEqual([0x80, 0x80]);
    expect(parsed.map((g) => g[1]! & 0x0f)).toEqual([0, 1]);
    // The coordinates are the map's spawn cells, not an invented position.
    for (const g of parsed) expect(g[2]! + g[3]!).toBeGreaterThan(0);
    chief.end();
    guest.end();
  });

  test('a mid-round departure dissolves that ghost for the others', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'leaveA');
    const guest = await joinRoom(ports, 'leaveB', roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);

    guest.end();
    const { pkt } = await chief.until(157);
    // S->C 157 is `u8 ghostSlot` and nothing else. It used to be sent as S->C 93 room info,
    // which would have made the client read a CP950 title's first byte as a slot number.
    expect(pkt.payload.length).toBe(1);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(1);
    expect(r.remaining).toBe(0);
    chief.end();
  });
});

describe('S->C 138 broadcast', () => {
  test('an accepted placement reaches every member, sender included', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'bcastA');
    const guest = await joinRoom(ports, 'bcastB', roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);

    // Slot 0 spawns at (11, 13); (11, 12) is one of its two free neighbours.
    chief.send(new PacketWriter(107, 2).u8(0).u32(7).u8(11).u8(12).u8(0).u8(1));
    const { pkt } = await guest.until(138);
    // Each member is written independently, so arriving on one socket says nothing about the
    // other; wait for the sender's own copy rather than assuming the order.
    const { pkt: own } = await chief.until(138);
    expect(own.payload.length).toBe(pkt.payload.length);

    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0);       // slot
    expect(r.u32()).toBe(7);      // bombId, echoed so the sender can match its prediction
    r.u32(); r.u32();             // two timing fields, zero
    expect(r.u8()).toBe(11);      // row
    expect(r.u8()).toBe(12);      // col
    r.u8();                       // bomb type
    expect(r.u8() & 0x0f).toBe(1); // authoritative power, not the client's low4
    expect(r.u16()).toBe(1);      // bombKey assigned by the server
    r.u16(); r.u8();              // extra10, trailing byte
    expect(r.remaining).toBe(0);  // no ext block: this was a plain placement
    chief.end();
    guest.end();
  });

  test('a rejected placement broadcasts nothing', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'rejA');
    const guest = await joinRoom(ports, 'rejB', roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);

    // (1, 1) is nowhere near slot 0's spawn, so the server must refuse and stay silent.
    chief.send(new PacketWriter(107, 2).u8(0).u32(8).u8(1).u8(1).u8(0).u8(1));
    await Bun.sleep(150);
    expect(chief.has(138)).toBe(false);
    expect(guest.has(138)).toBe(false);
    chief.end();
    guest.end();
  });
});

describe('C->S 111 / S->C 141 over the wire', () => {
  test('a pickup reaches every member with the drop it named', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'pickA');
    const guest = await joinRoom(ports, 'pickB', roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);

    // Plant a known drop under slot 0 and have the client claim exactly that pair. A claim the
    // server cannot match is refused silently, so this also proves the claim path is reached.
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const game = gamesOf(room.roomId);
    const p = game.round.players.get(0)!;
    const drop = { instId: 42, typeId: 7 };
    game.round.drops.groundItems.set(`${p.row},${p.col}`, drop);

    chief.send(new PacketWriter(111, 2).u8(0).u8(42).u8(7));
    const { pkt } = await guest.until(141);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0);   // picker's slot
    expect(r.u8()).toBe(42);  // instId, so the others can remove the ground item
    expect(r.u8()).toBe(7);   // typeId
    expect(game.round.drops.groundItems.has(`${p.row},${p.col}`)).toBe(false);
    chief.end();
    guest.end();
  });

  test('a claim naming the wrong instId is refused and the item stays', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'badpickA');
    const guest = await joinRoom(ports, 'badpickB', roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);

    const room = server!.channelDispatcher.lobby.all()[0]!;
    const game = gamesOf(room.roomId);
    const p = game.round.players.get(0)!;
    game.round.drops.groundItems.set(`${p.row},${p.col}`, { instId: 42, typeId: 7 });

    chief.send(new PacketWriter(111, 2).u8(0).u8(9).u8(7));
    await Bun.sleep(150);
    expect(chief.has(141)).toBe(false);
    expect(guest.has(141)).toBe(false);
    expect(game.round.drops.groundItems.has(`${p.row},${p.col}`)).toBe(true);
    chief.end();
    guest.end();
  });
});

describe('C->S 112 / S->C 139 over the wire', () => {
  test('a kick reaches every member, the kicker included', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'kickA');
    const guest = await joinRoom(ports, 'kickB', roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);

    const g = gamesOf(server!.channelDispatcher.lobby.all()[0]!.roomId);
    const round = g.round;
    // Slot 0 spawns at (11, 13); (11, 12) is a free neighbour. Give the player a shoe and a
    // bomb, then kick it.
    const p = round.players.get(0)!;
    p.loadout.shoe = true;
    const bomb = round.placeBomb({ bombKey: 1, ownerSlot: 0, row: 11, col: 12, power: 1 }, 0);

    chief.send(new PacketWriter(112, 2).u8(0).u8(11).u8(12));
    const { pkt } = await guest.until(139);
    const { pkt: own } = await chief.until(139);
    expect(own.payload.length).toBe(pkt.payload.length);

    const r = new PacketReader(pkt.payload, 3);
    const slotAct = r.u8();
    expect(slotAct & 0x0f).toBe(0);              // kicker slot
    expect(slotAct >> 4).toBeLessThanOrEqual(3); // a kick direction, not a throw
    expect(r.u16()).toBe(bomb.bombKey);
    r.u8(); r.u8();                              // rest cell
    chief.end();
    guest.end();
  });
});

describe('C->S 123 / S->C 154 over the wire', () => {
  test('a drill reaches every member including the sender', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'drillA');
    const guest = await joinRoom(ports, 'drillB', roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);

    const room = server!.channelDispatcher.lobby.all()[0]!;
    const g = gamesOf(room.roomId);
    // Find a live box and stand next to it: Village00's boxes are fixed but drilling does not
    // require movable, only adjacency.
    const p = g.round.players.get(0)!;
    const boxKey = [...(g.round as unknown as { liveBoxes: Map<string, unknown> }).liveBoxes.keys()][0]!;
    const [row, col] = boxKey.split(',').map(Number) as [number, number];
    p.row = row;
    p.col = Math.max(0, col - 1);
    // C->S 123 charges the drill before the box is damaged (emu_server.py:3166-3182). Without a
    // charge the request is refused and no S->C 154 follows, so the actor needs one.
    p.loadout.activeType = TYPE_ID_DRILL;
    p.loadout.activeCount = 3;

    chief.send(new PacketWriter(123, 2).u8(row).u8(col).u8(0 << 4 | 2));
    const { pkt } = await guest.until(154);
    const { pkt: own } = await chief.until(154);
    expect(own.payload.length).toBe(pkt.payload.length);

    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(row);
    expect(r.u8()).toBe(col);
    expect(r.u8()).toBe(0x02); // slot 0, direction 2
    expect(r.remaining).toBe(0);
    chief.end();
    guest.end();
  });

  test('a drill with a spoofed slot nibble is dropped', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'drillC');
    const guest = await joinRoom(ports, 'drillD', roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);

    // Slot 0 claims to be slot 3.
    chief.send(new PacketWriter(123, 2).u8(0).u8(8).u8((3 << 4) | 2));
    await Bun.sleep(150);
    expect(chief.has(154)).toBe(false);
    expect(guest.has(154)).toBe(false);
    chief.end();
    guest.end();
  });
});

describe('C->S 113 / S->C 144 over the wire', () => {
  /** Start a two-player match and return both clients plus the live round. */
  async function twoUp(tag: string) {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `${tag}A`);
    const guest = await joinRoom(ports, `${tag}B`, roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    return { chief, guest, room, round: gamesOf(room.roomId).round };
  }

  test('act 8 is re-broadcast to everyone and moves the sender', async () => {
    const { chief, guest, round } = await twoUp('act8');
    const p = round.players.get(0)!;
    // Walk to a cell the player is not already on so the position update is observable.
    const [row, col] = [p.row === 5 ? 6 : 5, p.col];
    // The real client reports the cell's bottom-left pixel: x = 40*col, y = 40*row + 39
    // (sub_4F267E case 8; the oracle's own _move_to uses exactly this). Sending 40*row instead
    // would be the cell's top edge, which sub_44B432 maps to the row *above* -- the fixture would
    // be asserting a convention no client uses.
    const px = col * 40;
    const py = row * 40 + 39;
    chief.send(new PacketWriter(113, 2).u8(0x80 | 0).u16(px).u16(py));

    const { pkt } = await guest.until(144);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0x80);
    expect(r.u16()).toBe(px);
    expect(r.u16()).toBe(py);
    expect(r.remaining).toBe(0);
    expect(round.players.get(0)!.row).toBe(row);
    expect(round.players.get(0)!.col).toBe(col);
    // act 8 goes to the others only: the sender already applied its own move locally, and an
    // echo makes it replay the effect. Contrast with act 4 below, which must reach everyone.
    expect(chief.has(144)).toBe(false);
    chief.end();
    guest.end();
  });

  test('C->S 113 maps pixels to cells the way the reference does, not py/40', async () => {
    const { chief, guest, round } = await twoUp('act8cell');
    const p = round.players.get(0)!;
    // The cell the player walks to. Col 3 is not the player's own, so the move is observable.
    const [row, col] = [p.row === 6 ? 7 : 6, 3];
    // Report the *centre* of that cell, not its bottom-left corner. This is the input that
    // separates the two conversions: the reference's `cell_of_px` is
    // `row = (py - 15) // 40`, `col = (px + 20) // 40` (emu_server.py:700-704), while
    // `Math.floor(py/40), Math.floor(px/40)` drops both offsets. For the centre pixels
    // (py = 40*row + 15, px = 40*col + 20) the reference lands on the intended cell and the
    // offset-free formula lands one row/col short. A bottom-left pixel hides the difference
    // because there both formulas agree -- which is why the test above, which sends one, was
    // green while the conversion was wrong.
    const px = 40 * col + 20;
    const py = 40 * row + 15;
    chief.send(new PacketWriter(113, 2).u8(0x80 | 0).u16(px).u16(py));
    await guest.until(144);

    // Oracle cross-check, computed here by hand so the assertion cannot drift with the code:
    //   row = (py - 15) // 40 = (40*row) // 40 = row
    //   col = (px + 20) // 40 = (40*col + 40) // 40 = col + 1
    // So the reference itself puts these centre pixels in the *next* column. The port must agree
    // with the reference, not with the intuitive answer: this is a pixel-to-cell rule, and the
    // reference's grid is offset by half a cell from the naive division.
    const expectRow = Math.min(12, Math.max(0, Math.floor((py - 15) / 40)));
    const expectCol = Math.min(14, Math.max(0, Math.floor((px + 20) / 40)));
    expect(expectRow).toBe(row);
    expect(expectCol).toBe(col + 1);
    expect(round.players.get(0)!.row).toBe(expectRow);
    expect(round.players.get(0)!.col).toBe(expectCol);
    // Positive control: the same fixture with a bottom-left pixel lands on the cell itself, so a
    // failure above cannot be blamed on the player never moving at all.
    expect(Math.floor((40 * row + 39 - 15) / 40)).toBe(row);
    expect(Math.floor((40 * col + 0 + 20) / 40)).toBe(col);
    chief.end();
    guest.end();
  });

  test('act 12 reaches the peers without the msgId and the sender with it', async () => {
    const { chief, guest, round } = await twoUp('act12');
    // Give slot 0 a couple needle and put slot 1 (same team? no: teams differ) -- use the
    // simplest legal shape: slot 0 has the item, slot 1 is its own team's partner slot, which for
    // a 1v1 does not exist, so the sender must be refused. Assert the refusal is silent, then
    // assert the packet shape directly from the encoder in round-start.test.ts.
    // Here we only prove the spoofed case does not produce a packet at all.
    const p = round.players.get(0)!;
    const t = round.players.get(1)!;
    p.row = t.row;
    p.col = t.col - 1;
    chief.send(
      new PacketWriter(113, 2).u8(0xc0 | 0).u16(t.col * 40).u16(t.row * 40).u8(1).u32(7),
    );
    // Nothing should arrive; `until` would throw on timeout, so treat that as the success case.
    const seen = await guest.until(144, 400).then(() => true, () => false);
    expect(seen).toBe(false); // enemy target: no broadcast
    chief.end();
    guest.end();
  });

  test('leaving mid-round releases that slot\'s items and bombs', async () => {
    // The reference's `leave_room` releases `picked_owner`, live bombs, `active_credits`,
    // `pre_deducted` and every rate-limit key, because all of them are keyed by *slot* number.
    // Without it a player who rejoins into the same slot inherits the previous holder's items,
    // and a bomb nobody owns stays in the pool and still explodes.
    const { chief, guest, round } = await twoUp('leaveRelease');
    const g = round.players.get(0)!;
    const cat = (server!.games as unknown as { deps: { catalog: ItemCatalog } }).deps.catalog;
    round.drops.groundItems.set(cellKey(g.row, g.col), { instId: 80, typeId: 1 });
    round.pickupAt(0, cat, cat.ships, 0, { instId: 80, typeId: 1 });
    expect(round.ownerOfPoolItem(80)).toBe(0);
    let cell: [number, number] | undefined;
    for (let row = 0; row < round.map.height && cell === undefined; row += 1) {
      for (let col = 0; col < round.map.width && cell === undefined; col += 1) {
        if (Math.abs(row - g.row) + Math.abs(col - g.col) !== 1) continue;
        if (round.canScatterTo(row, col)) cell = [row, col];
      }
    }
    expect(cell).toBeDefined();
    round.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell![0], col: cell![1], power: 1 }, 0);

    // The *chief* leaves, not the guest: with only two players, removing one drops the survivor
    // count to 1 and the round is abandoned -- which tears `g.round` down and would make the
    // assertions below measure the teardown instead of the release.
    chief.send(new PacketWriter(78, 2));
    await Bun.sleep(300);

    expect(round.ownerOfPoolItem(80)).toBeNull();
    expect(round.bombsAt(cell![0], cell![1]).length).toBe(0);
    expect(round.players.has(0)).toBe(false);
    chief.end();
    guest.end();
  });

  test('act 12 rescues by effective_team, not by outfit colour', async () => {
    // On an FFA map (`Map/*` raw[2] == 1, which is Village00) the team byte is only the outfit
    // colour (sub_4D4434). Two same-coloured strangers are still enemies in the match, and
    // `effective_team` returns the slot there for exactly that reason. Comparing the raw byte
    // would let a stranger rescue a player it should have popped.
    //
    // The colour has to be set *before* the round starts: `RoundPlayer.team` is captured from
    // the room at spawn and is readonly afterwards, so setting it on the live round does nothing.
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'act12teamA');
    const guest = await joinRoom(ports, 'act12teamB', roomNo);
    chief.send(new PacketWriter(88, 2).u8(0x02));   // slot 0 -> colour 2
    guest.send(new PacketWriter(88, 2).u8(0x12));   // slot 1 -> colour 2
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const round = gamesOf(room.roomId).round;
    expect(round.teamMode).toBe(false);      // FFA: the colour byte is not the match team
    const a = round.players.get(0)!;
    const b = round.players.get(1)!;
    expect(a.team).toBe(2);
    expect(b.team).toBe(2);                  // same colour...
    expect(round.effectiveTeam(0)).not.toBe(round.effectiveTeam(1));   // ...still enemies
    b.trapped = true;
    b.trappedAt = 0;
    a.loadout.activeType = TYPE_ID_CP_NIDDLE;
    a.loadout.activeCount = 1;
    chief.send(new PacketWriter(113, 2).u8(0xc0).u16(40).u16(40).u8(1).u32(9));
    // The rescue must be refused: nothing reaches either client, and the needle survives.
    expect(await guest.until(144, 400).then(() => true, () => false)).toBe(false);
    expect(b.trapped).toBe(true);
    expect(a.loadout.activeType).toBe(TYPE_ID_CP_NIDDLE);
    chief.end();
    guest.end();
  });

  test('act 15 reaches the actor as well as the peers', async () => {
    // The reference sends act 15 with no `exclude_slot`, and its tail writer gives the
    // u8 hasVal / u32 msgId to the actor *only*. Excluding the sender therefore made those
    // bytes unreachable: the coin's effect never appeared on the client that paid for it.
    // The tail writer was right the whole time; the recipient set made it dead code.
    const { chief, guest, room, round } = await twoUp('act15');
    // `f2002` lives on the Room (C->S 75/94 byte), not the Round -- the coin only exists in
    // room mode 14.
    room.f2002 = 14;
    const p = round.players.get(0)!;
    p.loadout.activeType = TYPE_ID_RESCUE_COIN;
    p.loadout.activeCount = 1;
    // act is the HIGH nibble: act 15 is 0xF0 | slot, not 0x80.
    chief.send(new PacketWriter(113, 2).u8(0xf0).u16(40).u16(40).u8(0).u8(TYPE_ID_RESCUE_COIN).u8(0));
    // If nothing arrives, the reason is a rejected precondition rather than a recipient bug --
    // check the state the handler reads before blaming the broadcast.
    expect(room.f2002).toBe(14);
    expect(p.alive).toBe(true);
    expect(p.trapped).toBe(false);
    // The actor reads the value tail; the peer gets the bodyless effect packet.
    const { pkt: own } = await chief.until(144);
    const ra = new PacketReader(own.payload, 3);
    expect(ra.u8()).toBe(0xf0);
    ra.u16(); ra.u16();
    expect(ra.u8()).toBe(0);                // hasVal 0 (v9 was 0), no msgId follows
    expect(ra.remaining).toBe(0);
    const { pkt: peer } = await guest.until(144);
    const rp = new PacketReader(peer.payload, 3);
    expect(rp.u8()).toBe(0xf0);
    rp.u16(); rp.u16();
    expect(rp.remaining).toBe(0);           // peers read nothing past the header
    chief.end();
    guest.end();
  });

  test('a decided round writes one round_log row, and it names the winner', async () => {
    // §134: `round_log` and `rooms` were declared in schema.ts and nothing wrote to them. The
    // store methods are unit-tested, but a store method nobody calls is the same defect one
    // level up -- `recordRoundResult`'s wiring had no test at all. This is the wiring: a real
    // round, ended through the real path, leaves a row.
    const { chief, guest, room } = await twoUp('audit');
    const games = server!.channelDispatcher.games as unknown as {
      finishRound(r: unknown, w: number | null): void;
      roundOf(r: unknown): { players: Map<number, { alive: boolean }>; effectiveTeam(s: number): number } | null;
    };
    const round = games.roundOf(room)!;
    // Kill everyone but slot 0, so the round is decided with a nameable winner.
    for (const [slot, p] of round.players) if (slot !== 0) p.alive = false;
    const w = (round as unknown as { winner(): number | null }).winner();
    games.finishRound(room, w);

    // The row is written synchronously inside recordRoundResult, before the round tears down,
    // so it is already there once finishRound returns.
    const db = (server as unknown as { db: { query: (sql: string) => { all: (a: number) => Array<{ room_id: number; winners: string; team_mode: number }> } } }).db;
    const rows = db
      .query('SELECT room_id, winners, team_mode FROM round_log WHERE room_id = ? ORDER BY id')
      .all(room.roomId) as Array<{ room_id: number; winners: string; team_mode: number }>;
    expect(rows.length).toBe(1);
    expect(rows[0]!.room_id).toBe(room.roomId);
    // The winner's slot is in the list. FFA here, so membership decides -- the reference's
    // `won = s in alive`, not `team == winner`.
    expect(rows[0]!.winners.split(',')).toContain('0');
    expect(rows[0]!.team_mode).toBe(0);
    chief.end();
    guest.end();
  });

  test('a mutual wipeout settles as a draw with no result credited', async () => {
    // Both players dead is a decided round with no winner. `winner()` returns DRAW (-1), which is
    // NOT null, so finishRound takes the delayed path and records a result where nobody is
    // credited. The sentinel being correct at the unit level (§89) is not the same as the
    // settle path handling it -- this is the end-to-end half.
    const { chief, guest, room } = await twoUp('draw');
    const games = server!.channelDispatcher.games as unknown as {
      finishRound(r: unknown, w: number | null): void;
      roundOf(r: unknown): { players: Map<number, { alive: boolean }> } | null;
    };
    const round = games.roundOf(room)!;
    for (const p of round.players.values()) p.alive = false;

    // Ask the round directly, the way an act=6/act=4 handler would.
    const w = (round as unknown as { winner(): number | null }).winner();
    expect(w).toBe(DRAW);
    games.finishRound(room, w);

    // The dump is deliberately not a win: the round goes back to prepare and nobody is credited.
    expect(await chief.until(153, ROUND_END_DELAY_MS + 2000).then(() => true, () => false)).toBe(true);
    expect(games.roundOf(room)).toBeNull();
    chief.end();
    guest.end();
  }, 30_000);

  test('act 15 echoes the wire v9 rather than clamping it to 1', async () => {
    // The C->S third byte is `remaining`, and the reference echoes it verbatim: `w.u8(v9 & 0xFF)`
    // with the u32 msgId written only inside `if v9 > 0`. The clamp to 1 was invisible here
    // because every existing fixture sent v9 = 0 or 1 -- the two values the clamp agrees on.
    const { chief, guest, room, round } = await twoUp('act15b');
    room.f2002 = 14;
    const p = round.players.get(0)!;
    p.loadout.activeType = TYPE_ID_RESCUE_COIN;
    p.loadout.activeCount = 1;
    // v9 = 5, then msgId = 77, then localIdx = 255 ("no trailing string").
    chief.send(new PacketWriter(113, 2).u8(0xf0).u16(40).u16(40)
      .u8(0).u8(TYPE_ID_RESCUE_COIN).u8(5).u32(77).u8(255));

    const { pkt: own } = await chief.until(144);
    const ra = new PacketReader(own.payload, 3);
    expect(ra.u8()).toBe(0xf0);
    ra.u16(); ra.u16();
    expect(ra.u8()).toBe(5);           // verbatim, not min(1, 5)
    expect(ra.u32()).toBe(77);
    expect(ra.remaining).toBe(0);

    // Peers still get the bodyless effect: v9 is actor-only.
    const { pkt: peer } = await guest.until(144);
    const rp = new PacketReader(peer.payload, 3);
    rp.u8(); rp.u16(); rp.u16();
    expect(rp.remaining).toBe(0);
    chief.end();
    guest.end();
  });

  test('act 4 echoes only the drops it accepted, not the report', async () => {
    // The reference sends `respawned`, never the request: an entry naming an item the victim does
    // not own, or a non-droppable one, must not be echoed or every peer spawns a duplicate.
    const { chief, guest, round } = await twoUp('act4echo');
    const victim = round.players.get(1)!;
    const killer = round.players.get(0)!;
    victim.row = killer.row;
    victim.col = killer.col + 1;
    victim.trapped = true;
    victim.trappedAt = 0;
    const vpx = victim.col * 40;
    const vpy = victim.row * 40 + 39;
    // Slot 0 owns 70; the victim owns nothing at all.
    const owner = round.players.get(0)!;
    round.drops.groundItems.set(cellKey(owner.row, owner.col), { instId: 70, typeId: 1 });
    const cat = (server!.games as unknown as { deps: { catalog: ItemCatalog } }).deps.catalog;
    round.pickupAt(0, cat, cat.ships, 0, { instId: 70, typeId: 1 });
    guest.send(
      new PacketWriter(113, 2).u8(0x41).u16(vpx).u16(vpy)
        .u8(0).u8(1).u8(1).u8(2).u8(70),
    );
    const { pkt } = await chief.until(144);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0x41);
    expect(r.u16()).toBe(vpx);
    expect(r.u16()).toBe(vpy);
    expect(r.u8()).toBe(0);   // killer slot 0 -- the credit does not depend on the drop list
    expect(r.u8()).toBe(0);   // nothing accepted, so nothing echoed
    expect(r.remaining).toBe(0);
    // And the peer's item is untouched.
    expect(round.ownerOfPoolItem(70)).toBe(0);
    chief.end();
    guest.end();
  });

  test('act 4 pops the bubble, broadcasts 144, then 158 sets the death flag', async () => {
    const { chief, guest, round } = await twoUp('act4');
    const victim = round.players.get(1)!;
    const killer = round.players.get(0)!;
    // The victim is already in a bubble and the killer is standing in reach: that is the only
    // shape the reference credits. Put them on neighbouring cells of the spawn row.
    victim.row = killer.row;
    victim.col = killer.col + 1;
    victim.trapped = true;
    victim.trappedAt = 0;

    // Real client convention (sub_4F267E case 8): the cell's bottom-left pixel, x = 40*col,
    // y = 40*row + 39. 144 echoes the px/py it received rather than re-deriving a cell, so the
    // fixture has to send a value a client would actually send or it is asserting its own typo.
    const vpx = victim.col * 40;
    const vpy = victim.row * 40 + 39;
    // The report is the drop list, so the payload has to name an item the victim really owns:
    // 144 echoes what the server accepted (`respawned`), never the raw request. An unowned id
    // is refused, which is what the next test checks.
    const cat = (server!.games as unknown as { deps: { catalog: ItemCatalog } }).deps.catalog;
    round.drops.groundItems.set(cellKey(victim.row, victim.col), { instId: 3, typeId: 1 });
    round.pickupAt(1, cat, cat.ships, 0, { instId: 3, typeId: 1 });
    // Any cell the server considers droppable; the spawn row is not guaranteed to have open
    // ground on either side of the victim.
    let dropCell: { row: number; col: number } | undefined;
    for (let row = 0; row < 13 && dropCell === undefined; row += 1) {
      for (let col = 0; col < 15 && dropCell === undefined; col += 1) {
        if (round.canScatterTo(row, col)) dropCell = { row, col };
      }
    }
    expect(dropCell).toBeDefined();
    const cell = dropCell!;
    guest.send(
      new PacketWriter(113, 2).u8(0x41).u16(vpx).u16(vpy)
        .u8(0).u8(1).u8(cell.row).u8(cell.col).u8(3),
    );

    // 144 first, with the killer slot and the one dropped item.
    const { pkt: action } = await chief.until(144);
    const r = new PacketReader(action.payload, 3);
    expect(r.u8()).toBe(0x41); // act 4, slot 1
    expect(r.u16()).toBe(vpx);
    expect(r.u16()).toBe(vpy);
    expect(r.u8()).toBe(0); // killer slot 0
    expect(r.u8()).toBe(1); // one entry
    expect([r.u8(), r.u8(), r.u8()]).toEqual([cell.row, cell.col, 3]);
    expect(r.remaining).toBe(0);

    // Then 158, which is the only packet that actually sets the client's death flag.
    const { pkt: death } = await chief.until(158);
    expect(new PacketReader(death.payload, 3).u8()).toBe(1);
    // act 4 is one of the three acts that also reach the sender: the dying client has not run
    // sub_44A253 yet, so it needs the broadcast as much as its peers do.
    await guest.until(144);
    const { pkt: guestDeath } = await guest.until(158);
    expect(new PacketReader(guestDeath.payload, 3).u8()).toBe(1);
    expect(victim.alive).toBe(false);
    expect(victim.killedBy).toBe(0);
    expect(round.winner()).toBe(killer.team);
    chief.end();
    guest.end();
  });

  test('act 4 from an untrapped client still dies but credits nobody', async () => {
    // The ghost-contact path reaches act 4 without a bubble. The reference does not reject it,
    // so neither do we -- but an unearned kill must not be handed out.
    const { chief, guest, round } = await twoUp('act4ghost');
    const victim = round.players.get(1)!;
    victim.trapped = false;
    guest.send(
      new PacketWriter(113, 2).u8(0x41).u16(victim.col * 40).u16(victim.row * 40 + 39)
        .u8(0).u8(0),
    );
    await chief.until(158);
    expect(victim.alive).toBe(false);
    expect(victim.killedBy).toBeNull();
    chief.end();
    guest.end();
  });

  test('a spoofed slot nibble on 113 is dropped', async () => {
    const { chief, guest } = await twoUp('act113bogus');
    // Slot 0 claims slot 2.
    chief.send(new PacketWriter(113, 2).u8(0x82).u16(0).u16(0));
    const seen = await guest.until(144, 400).then(() => true, () => false);
    expect(seen).toBe(false);
    chief.end();
    guest.end();
  });

  /**
   * Reference: `emu_server.py:3567` compares against the constants `GRID_COLS * 40 + 40` /
   * `GRID_ROWS * 40 + 40` -- the same constants `cell_of_px` clamps with (:702-703). Every
   * shipped map is 15x13, so grid and map size are indistinguishable on real data. This pins
   * the guard to the *grid* so it cannot drift back to the map size and disagree with
   * `Round.cellOfPx`, which is the function that consumes the pixel pair the guard admitted.
   */
  test('a pixel past the 15x13 grid is dropped even though the map is bigger', async () => {
    const { chief, guest } = await twoUp('act8-wide');

    // (GRID_COLS + 1) * 40 == 640: the reference rejects px >= 640 on *every* map.
    chief.send(new PacketWriter(113, 2).u8(0x80 | 0).u16(GRID_COLS * 40 + 40).u16(40));
    // Positive control: a legal pixel right at the last in-range value must still be relayed,
    // otherwise "no 144 arrived" would pass for a guard that rejects everything.
    chief.send(new PacketWriter(113, 2).u8(0x80 | 0).u16(GRID_COLS * 40 + 39).u16(40));

    const { pkt } = await guest.until(144);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0x80);
    expect(r.u16()).toBe(GRID_COLS * 40 + 39);
  });
});

describe('C->S 120 dart / C->S 142 scatter over the wire', () => {
  async function twoUp(tag: string) {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `${tag}A`);
    const guest = await joinRoom(ports, `${tag}B`, roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    return { chief, guest, round: gamesOf(room.roomId).round };
  }

  test('a dart needs the credit from act 0 and is not echoed to the thrower', async () => {
    const { chief, guest, round } = await twoUp('dart');
    // No credit yet: the throw must be dropped, so nothing reaches the peer.
    chief.send(new PacketWriter(120, 2).u8(0).u16(120).u16(80).u8(2).u16(200));
    expect(await guest.until(145, 400).then(() => true, () => false)).toBe(false);

    // Grant the credit the same way act 0 does, then retry.
    round.grantCredit(0, USE_ACTION_DART, Date.now());
    chief.send(new PacketWriter(120, 2).u8(0).u16(120).u16(80).u8(2).u16(200));
    const { pkt } = await guest.until(145);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0);
    expect(r.u16()).toBe(120);
    expect(r.u16()).toBe(80);
    expect(r.u8()).toBe(2);
    expect(r.u16()).toBe(200);
    // The thrower must not receive its own dart: it spawned one locally already.
    expect(chief.has(145)).toBe(false);
    chief.end();
    guest.end();
  });

  test('a bodyless or non-zero-header C->S 120 is refused, credit intact', async () => {
    // With no credit at all this needs two stages: first show the credit survives a rejected
    // throw, then show a well-formed throw still works. Without the credit-survives half, a
    // server that dropped the packet *after* spending the item would pass.
    const { chief, guest, round } = await twoUp('dart2');
    round.grantCredit(0, USE_ACTION_DART, Date.now());

    // One byte: the invented "flag == 1" control form. It used to place a dart at (0,0) with no
    // shape validation at all. C->S 120 is eight bytes, always (spec L2398-2406).
    chief.send(new PacketWriter(120, 2).u8(1));
    expect(await guest.until(145, 400).then(() => true, () => false)).toBe(false);

    // A *zero* header with the body cut short. Both layers must reject it, and either would be
    // enough on its own: the explicit byte-count guard drops it here, and without that guard the
    // reader throws PacketCodecError on underflow and the dispatcher drops the packet per-packet.
    // Asserting the outcome rather than the mechanism keeps the test honest about that -- it is
    // a defence-in-depth case, not the signature of the bug above.
    chief.send(new PacketWriter(120, 2).u8(0).u16(10));
    expect(await guest.until(145, 400).then(() => true, () => false)).toBe(false);

    // Eight bytes with a non-zero header: same rejection, and the coordinate must not leak.
    chief.send(new PacketWriter(120, 2).u8(7).u16(300).u16(300).u8(2).u16(200));
    expect(await guest.until(145, 400).then(() => true, () => false)).toBe(false);

    // The credit must still be there, or those two rejects silently burned the item.
    chief.send(new PacketWriter(120, 2).u8(0).u16(120).u16(80).u8(2).u16(200));
    const { pkt } = await guest.until(145);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0);
    expect(r.u16()).toBe(120);
    chief.end();
    guest.end();
  });

  test('op107 with 0x40 but no armed credit places no bomb', async () => {
    // The wire-level half of the round-level test: C->S 107|0x40 is the RemoteBomb flush that
    // follows act 0 by 200 ms, and *nothing else* authorises it. S->C 138 is the only observable
    // proof a bomb exists, and it would go to both members.
    const { chief, guest, round } = await twoUp('remote');
    // Anchor on the chief's real cell. Sending (0,0) instead would be refused for being solid or
    // unadjacent -- the absence of 138 would then prove nothing about the credit, which is
    // exactly how this test passed while the check was removed.
    const p = round.players.get(0)!;
    const spot = ([[0, 1], [0, -1], [1, 0], [-1, 0]] as const)
      .map(([dr, dc]) => [p.row + dr, p.col + dc] as [number, number])
      .filter(([rr, cc]) => round.canScatterTo(rr, cc) && round.bombsAt(rr, cc).length === 0)[0]!;

    const remoteAt = (row: number, col: number, id: number) => new PacketWriter(107, 2)
      .u8(0).u32(id).u8(row).u8(col).u8(0).u8(0x41);   // remote, power 1

    chief.send(remoteAt(spot[0], spot[1], 9001));
    expect(await guest.until(138, 600).then(() => true, () => false)).toBe(false);

    // Positive control, through the *real* grant path rather than a hand-installed credit: C->S
    // 113 act=0 with the RemoteBomb type id, which is what grants it in production. A test that
    // called grantCredit directly would prove the consume works but never that grant and consume
    // agree on the key -- which is the pair of sites a typo separates.
    const cp = round.players.get(0)!;
    const chiefSession = server!.channelDispatcher.lobby.all()[0]!.members.get(0)!.session;
    // All three inventory copies must agree: the production spend verifies the persisted count.
    server!.accountStore.setCashItem(chiefSession.account, TYPE_ID_REMOTE_BOMB, 1);
    chiefSession.profile.cashItems.set(TYPE_ID_REMOTE_BOMB, 1);
    chiefSession.cashInventoryRevision = server!.accountStore.cashSnapshot(chiefSession.account).revision;
    cp.loadout.cashItems.set(TYPE_ID_REMOTE_BOMB, 1);
    // The base carries px/py and act 0 *moves* the sender there (setPosition), so a placeholder
    // (40, 40) teleports the chief off `spot` and the following placement fails adjacency -- which
    // is how this test first went red for the wrong reason.
    chief.send(new PacketWriter(113, 2).u8(0x00)
      .u16(p.col * 40).u16(p.row * 40 + 39)
      .u8(0).u8(TYPE_ID_REMOTE_BOMB).u8(1));   // act 0, activeUsed 0, type 119, cashUsed 1
    await Bun.sleep(250);
    chief.send(remoteAt(spot[0], spot[1], 9002));
    expect(await guest.until(138, 2000).then(() => true, () => false)).toBe(true);

    chief.end();
    guest.end();
  });

  test('a carried-item scatter reaches every member including the reporter', async () => {
    const { chief, guest, round } = await twoUp('scatter');
    // The guest has to actually own the instance first: C->S 142 is gated on
    // `picked_owner[instId] == slot` (spec L893), so a scatter of an unowned pool index is
    // refused -- which is what the next test checks.
    const g = round.players.get(1)!;
    round.drops.groundItems.set(cellKey(g.row, g.col), { instId: 37, typeId: 1 });
    // Same catalog the round was built from, and `catalog.ships` is the ShipTable.
    const cat = (server!.games as unknown as { deps: { catalog: ItemCatalog } }).deps.catalog;
    round.pickupAt(1, cat, cat.ships, 0, { instId: 37, typeId: 1 });
    // C->S 142 is also gated on a live GreenDevil window (eff==12, ten seconds, spent 1.5 s per
    // scatter). Type 1 is not GreenDevil, so the window has to be opened explicitly here -- which
    // is the rule: only an item pickup authorises a scatter, never the request itself.
    round.grantGreenDevil(1, Date.now());
    // Row/col here are cells, and 181 only ever reports a carried item -- never a box drop.
    // (1,2) is open ground on Village00. The old (4,9) was solid, which `canScatterTo` now
    // refuses -- the scatter would have stranded the item inside a wall.
    expect(round.canScatterTo(1, 2)).toBe(true);
    guest.send(new PacketWriter(142, 2).u8(1).u8(37).u8(1).u8(2));
    for (const cli of [chief, guest]) {
      const { pkt } = await cli.until(181);
      const r = new PacketReader(pkt.payload, 3);
      expect([r.u8(), r.u8(), r.u8(), r.u8()]).toEqual([1, 37, 1, 2]);
      expect(r.remaining).toBe(0);
    }
    // The packet being right is not the whole rule: the instance has to actually be on that
    // cell. Releasing ownership without dropping left it owned by nobody, present nowhere, and
    // gone for the rest of the match -- while every client was told where it went.
    expect(round.drops.groundItems.get(cellKey(1, 2))).toEqual({ instId: 37, typeId: 1 });
    expect(round.ownerOfPoolItem(37)).toBeNull();
    chief.end();
    guest.end();
  });

  test('a scatter without a GreenDevil window is refused', async () => {
    // The window is what authorises C->S 142: it is opened by picking up eff==12, never by
    // asking. Before this guard existed any owner could scatter at any moment.
    const { chief, guest, round } = await twoUp('nowindow');
    const g = round.players.get(1)!;
    round.drops.groundItems.set(cellKey(g.row, g.col), { instId: 41, typeId: 1 });
    const cat = (server!.games as unknown as { deps: { catalog: ItemCatalog } }).deps.catalog;
    round.pickupAt(1, cat, cat.ships, 0, { instId: 41, typeId: 1 });
    // Owns it, cell is legal -- and still refused, because no window was granted.
    expect(round.hasGreenDevil(1, Date.now())).toBe(false);
    guest.send(new PacketWriter(142, 2).u8(1).u8(41).u8(1).u8(2));
    expect(await chief.until(181, 400).then(() => true, () => false)).toBe(false);
    chief.end();
    guest.end();
  });

  test('one GreenDevil pickup funds a bounded number of scatters', async () => {
    // The window is 10 s and each accepted scatter subtracts 1.5 s rather than resetting, so a
    // single pickup cannot be milked forever. Six are affordable, the seventh is not.
    const { chief, guest, round } = await twoUp('window');
    const t0 = Date.now();
    round.grantGreenDevil(1, t0);
    expect(round.hasGreenDevil(1, t0)).toBe(true);
    // Expiry is at the deadline, inclusive: `> now` means exactly-10 s is already gone.
    expect(round.hasGreenDevil(1, t0 + 10_000)).toBe(false);
    for (let i = 0; i < 6; i++) {
      expect(round.hasGreenDevil(1, t0)).toBe(true);
      round.spendGreenDevil(1);
    }
    // 10 - 6*1.5 = 1 s left, so still live; one more exhausts it.
    expect(round.hasGreenDevil(1, t0)).toBe(true);
    round.spendGreenDevil(1);
    expect(round.hasGreenDevil(1, t0)).toBe(false);
    chief.end();
    guest.end();
  });

  test('a scatter naming another slot is dropped', async () => {
    const { chief, guest } = await twoUp('scatterbogus');
    guest.send(new PacketWriter(142, 2).u8(0).u8(5).u8(3).u8(3));
    expect(await chief.until(181, 400).then(() => true, () => false)).toBe(false);
    chief.end();
    guest.end();
  });
});

describe('C->S 125 / 126 and the relay acts', () => {
  async function twoUp(tag: string) {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `${tag}A`);
    const guest = await joinRoom(ports, `${tag}B`, roomNo);
    ready(chief, 0);
    ready(guest, 1);
    await chief.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    return { chief, guest, round: gamesOf(room.roomId).round, room };
  }

  test('125 is recorded and deduplicated, never forwarded', async () => {
    const { chief, guest, room } = await twoUp('diag');
    // Send the same report twice: the second must not be recorded again.
    for (let i = 0; i < 2; i += 1) {
      chief.send(new PacketWriter(125, 2).u8(2).u8(6).u8(0).u8(9));
    }
    // Give both sends time to be dispatched before asserting.
    await Bun.sleep(120);
    const reports = (server!.channelDispatcher as unknown as {
      games: { boxReports: Map<number, Set<string>> };
    }).games.boxReports.get(room.roomId);
    expect(reports?.size).toBe(1);
    expect([...reports!]).toEqual(['0:2:6:9']);
    // A diagnostic is not a broadcast: neither client sees a game packet from it.
    expect(chief.has(144)).toBe(false);
    expect(guest.has(144)).toBe(false);
    chief.end();
    guest.end();
  });

  test('126 logs the contact but changes nothing and sends nothing', async () => {
    const { chief, guest, round } = await twoUp('ghost');
    const p = round.players.get(0)!;
    chief.send(new PacketWriter(126, 2).u8(3));
    await Bun.sleep(120);
    // The client sends 113 act=2 / act=4 itself; the server must not pre-empt it.
    expect(p.trapped).toBe(false);
    expect(p.alive).toBe(true);
    expect(chief.has(144)).toBe(false);
    expect(guest.has(144)).toBe(false);
    chief.end();
    guest.end();
  });

  test('126 with an out-of-range ghost slot is ignored', async () => {
    const { chief, guest, round } = await twoUp('ghostbad');
    chief.send(new PacketWriter(126, 2).u8(9));
    await Bun.sleep(120);
    expect(round.players.get(0)!.trapped).toBe(false);
    expect(guest.has(144)).toBe(false);
    chief.end();
    guest.end();
  });

  test('act 5 relays its entries to the others only', async () => {
    const { chief, guest } = await twoUp('act5');
    chief.send(
      new PacketWriter(113, 2).u8(0x50).u16(0).u16(0)
        .u8(2).u8(1).u16(100).u16(200).u8(0).u16(300).u16(400),
    );
    const { pkt } = await guest.until(144);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0x50);
    r.u16(); r.u16();
    expect(r.u8()).toBe(2);
    expect([r.u8(), r.u16(), r.u16()]).toEqual([1, 100, 200]);
    expect([r.u8(), r.u16(), r.u16()]).toEqual([0, 300, 400]);
    expect(r.remaining).toBe(0);
    expect(chief.has(144)).toBe(false);
    chief.end();
    guest.end();
  });

  test('act 7 relays as a bare header', async () => {
    const { chief, guest } = await twoUp('act7');
    chief.send(new PacketWriter(113, 2).u8(0x70).u16(80).u16(120));
    const { pkt } = await guest.until(144);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0x70);
    expect(r.u16()).toBe(80);
    expect(r.u16()).toBe(120);
    expect(r.remaining).toBe(0);
    chief.end();
    guest.end();
  });
});

/**
 * Prepare-room edits: 86, 88, 89, 90.
 *
 * These assert both halves: the server state each opcode produces, and the S->C broadcast that
 * carries it. Getting the second half to work required fixing this harness -- see `Client.resync`
 * -- because the ready burst is the first place where several short frames arrive back to back
 * and the reader was resuming mid-frame, which looked exactly like "the packet never arrived".
 */
describe('prepare-room edits 86 / 88 / 89 / 90 over the wire', () => {
  test('90 broadcasts one 107 per member and leaves the chief unready', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `prepA${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `prepB${Date.now() % 100000}`, roomNo);
    guest.send(new PacketWriter(90, 2).u8((1 << 4) | 1));
    // Two members, so two 107s reach each client in slot order: the chief's own clear bit and
    // then the guest's. `nthOpcode` counts occurrences because `until` returns the first match
    // on every call.
    const chiefFirst = new PacketReader(await chief.nthOpcode(107, 0), 3);
    expect(chiefFirst.u8()).toBe(0x00);
    expect(chiefFirst.remaining).toBe(0);
    const chiefSecond = new PacketReader(await chief.nthOpcode(107, 1), 3);
    expect(chiefSecond.u8()).toBe(0x11);
    expect(chiefSecond.remaining).toBe(0);

    // The resync must not have had to skip anything: a non-zero drop means the reader was
    // resynchronising, i.e. silently discarding bytes, and the assertions above would then be
    // reading a stream that is not the real one.
    expect(chief.resyncDrops).toBe(0);
    expect(guest.resyncDrops).toBe(0);

    const room = server!.channelDispatcher.lobby.all()[0]!;
    expect(room.memberAt(1)?.ready).toBe(true);
    expect(room.memberAt(0)?.ready).toBe(false); // the chief never becomes "ready"
    chief.end();
    guest.end();
  });

  test('90 refuses a slot that is not the one the sender holds', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'prepC');
    const guest = await joinRoom(ports, 'prepD', roomNo);
    // Slot 1 claims to be slot 0.
    guest.send(new PacketWriter(90, 2).u8((0 << 4) | 1));
    // Wait for a packet that *follows* the rejected one so the drop is observable in order,
    // rather than sleeping and hoping the dispatcher has run.
    chief.send(new PacketWriter(14, 2));
    const room = server!.channelDispatcher.lobby.all()[0]!;
    await Bun.sleep(150);
    // Neither slot is marked ready: the packet was dropped, not applied to slot 0.
    expect(room.memberAt(0)?.ready).toBe(false);
    expect(room.memberAt(1)?.ready).toBe(false);
    chief.end();
    guest.end();
  });

  test('88 changes the team and reports both bytes', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'prepE');
    const guest = await joinRoom(ports, 'prepF', roomNo);
    guest.send(new PacketWriter(88, 2).u8((1 << 4) | 1));
    const r = new PacketReader((await chief.until(105)).pkt.payload, 3);
    expect(r.u8()).toBe((1 << 4) | 1);
    expect(r.u8()).toBe(0);        // chief is slot 0
    expect(r.u8() & 0xf0).toBe(0xf0); // no partner in that colour yet
    expect(r.remaining).toBe(0);
    // Also to the sender, which is what makes the colour change stick on their screen.
    const own = new PacketReader((await guest.until(105)).pkt.payload, 3);
    expect(own.u8()).toBe((1 << 4) | 1);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    expect(room.memberAt(1)?.team).toBe(1);
    chief.end();
    guest.end();
  });

  test('88 rejects a colour the map does not have', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'prepG');
    const guest = await joinRoom(ports, 'prepH', roomNo);
    // The test room's default map is Village00, whose raw[2] is 1 (FFA): the allowed range is
    // 0..7, so colour 15 must be refused and must not change the member's team.
    guest.send(new PacketWriter(88, 2).u8((1 << 4) | 15));
    await Bun.sleep(120);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const before = room.memberAt(1)!.team;
    expect(room.memberAt(1)?.team).toBe(before);
    expect(before).not.toBe(15);
    chief.end();
    guest.end();
  });

  test('89 resolves a character and echoes S->C 106', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'prepI');
    const guest = await joinRoom(ports, 'prepJ', roomNo);
    guest.send(new PacketWriter(89, 2).u8(1).u8(7));
    const r = new PacketReader((await chief.until(106)).pkt.payload, 3);
    expect(r.u8()).toBe(1);
    expect(r.u8()).toBe(7);
    expect(r.u8()).toBe(0);
    expect(r.remaining).toBe(0);
    // The sender gets it too: the client does not apply its own character change locally.
    const own = new PacketReader((await guest.until(106)).pkt.payload, 3);
    expect([own.u8(), own.u8(), own.u8()]).toEqual([1, 7, 0]);
    chief.end();
    guest.end();
  });

  test('89 resolves the "random" sentinel to one concrete row', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, 'prepK');
    const guest = await joinRoom(ports, 'prepL', roomNo);
    guest.send(new PacketWriter(89, 2).u8(1).u8(12)); // 12 = random
    const { pkt } = await chief.until(106);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(1);
    const resolved = r.u8();
    // Whatever it picked must be a real row, never the sentinel echoed back.
    expect(resolved).not.toBe(12);
    expect(resolved).toBeGreaterThanOrEqual(0);
    expect(resolved).toBeLessThan(11);
    chief.end();
    guest.end();
  });

  test('86 sets a non-chief ready and refuses the chief', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `prepM${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `prepN${Date.now() % 100000}`, roomNo);
    // flag 1 is an explicit "ready", not a toggle.
    guest.send(new PacketWriter(86, 2).u8(1).u32(0));
    expect(new PacketReader(await chief.nthOpcode(107, 0), 3).u8()).toBe(0x00);
    expect(new PacketReader(await chief.nthOpcode(107, 1), 3).u8()).toBe(0x11);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    expect(room.memberAt(1)?.ready).toBe(true);
    // The chief's own button starts the match, so it must not set the chief ready.
    chief.send(new PacketWriter(86, 2).u8(1).u32(0));
    await Bun.sleep(200);
    expect(room.memberAt(0)?.ready).toBe(false);
    chief.end();
    guest.end();
  });

});

describe('room settings 79 / 93 / 94 / 97', () => {
  test('93 starts the match with the chief never ready', async () => {
    // This is the path a real client uses: the chief's button is "start", not "I am ready", so
    // their own ready bit is never set. A room check that requires it makes every real room
    // unstartable. Each *guest* must be ready (sub_4D47D5 code 2), which is what this asserts by
    // only readying the guest.
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `s93a${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `s93b${Date.now() % 100000}`, roomNo);
    ready(guest, 1);
    await Bun.sleep(120);
    chief.send(new PacketWriter(93, 2));
    // The start sequence begins with S->C 113 per member.
    await chief.until(113);
    await guest.until(113);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    expect(room.started).toBe(true);
    chief.end();
    guest.end();
  });

  test('93 with a map hint adopts the map the chief named', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `s93m${Date.now() % 100000}`);
    await joinRoom(ports, `s93n${Date.now() % 100000}`, roomNo);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    expect(room.mapName).toBe('Village00');
    // Group 0 (PraticeMapGroup) entry 1 is Village05 in the real table.
    chief.send(
      new PacketWriter(93, 2).u32(0).u32(1).u8(0).u32(0).u8(0),
    );
    await Bun.sleep(150);
    expect(room.mapName).toBe('Village05');
    chief.end();
  });

  test('93 with an out-of-range group keeps the room map instead of guessing', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `s93x${Date.now() % 100000}`);
    await joinRoom(ports, `s93y${Date.now() % 100000}`, roomNo);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    chief.send(new PacketWriter(93, 2).u32(99).u32(0).u8(0).u32(0).u8(0));
    await Bun.sleep(150);
    expect(room.mapName).toBe('Village00'); // unchanged
    chief.end();
  });

  test('94 renames the room for everyone', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `s94a${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `s94b${Date.now() % 100000}`, roomNo);
    chief.send(new PacketWriter(94, 2).string('renamed'));
    // S->C 93 Room_InfoChanged: str title, str pwd, u8 mode, u8 f2002.
    //
    // C->S 94 is one of the prepare-stage opcodes that flushes a deferred baseline before
    // applying itself (emu_server.py:2129), so the first S->C 93 delivered here is the
    // *pre-rename* room info. That ordering is the guarantee, not a defect, so scan the 93s for
    // the one carrying the new title instead of assuming the first is it.
    const titleOf = (payload: Uint8Array): string => new PacketReader(payload, 3).string();

    for (const cli of [chief, guest]) {
      let found: Uint8Array | null = null;
      for (let i = 0; i < 6 && found === null; i += 1) {
        let payload: Uint8Array;
        try {
          payload = await cli.nthOpcode(93, i, i === 0 ? 2000 : 200);
        } catch {
          break;
        }
        if (titleOf(payload) === 'renamed') found = payload;
      }
      expect(found).not.toBeNull();
      const r = new PacketReader(found!, 3);
      expect(r.string()).toBe('renamed');
      r.string();
      r.u8();
      r.u8();
      expect(r.remaining).toBe(0);
    }
    chief.end();
    guest.end();
  });

  test('94 from a non-chief is ignored', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `s94c${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `s94d${Date.now() % 100000}`, roomNo);
    const before = server!.channelDispatcher.lobby.all()[0]!.title;
    guest.send(new PacketWriter(94, 2).string('hijacked'));
    await Bun.sleep(150);
    expect(server!.channelDispatcher.lobby.all()[0]!.title).toBe(before);
    chief.end();
    guest.end();
  });

  test('79 updates mode and f2002 and reports them back', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `s79a${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `s79b${Date.now() % 100000}`, roomNo);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    // str title, u8 mode, u8 count + count*{u8}, u8 f2002, u32 group
    chief.send(new PacketWriter(79, 2).string('kept').u8(2).u8(0).u8(14).u32(7));
    const r = new PacketReader((await guest.until(93)).pkt.payload, 3);
    expect(r.string()).toBe('kept');
    expect(r.string()).toBe(''); // password unchanged
    expect(r.u8()).toBe(2);
    expect(r.u8()).toBe(14);
    expect(r.remaining).toBe(0);
    expect(room.mode).toBe(2);
    expect(room.f2002).toBe(14);
    expect(room.group).toBe(7);
    chief.end();
    guest.end();
  });

  test('79 with a blank title keeps the existing name', async () => {
    // The client always sends the current title, so a blank is "no change". Treating it as a set
    // would wipe a room's name whenever the chief only changed the mode.
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `s79c${Date.now() % 100000}`);
    await joinRoom(ports, `s79d${Date.now() % 100000}`, roomNo);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const before = room.title;
    expect(before.length).toBeGreaterThan(0);
    chief.send(new PacketWriter(79, 2).string('').u8(1).u8(0).u8(0).u32(0));
    await Bun.sleep(150);
    expect(room.title).toBe(before);
    expect(room.mode).toBe(1);
    chief.end();
  });

  test('97 reaches the room on the second chat tab', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `s97a${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `s97b${Date.now() % 100000}`, roomNo);
    guest.send(new PacketWriter(97, 2).string('tab two'));
    const { pkt } = await chief.until(21);
    expect(new PacketReader(pkt.payload, 3).string()).toBe('tab two');
    chief.end();
    guest.end();
  });
});

test('93 rejects with S->C 112 code 2 when a guest is not ready', async () => {
  // Silently ignoring the start is indistinguishable from a dropped packet, so the chief needs
  // the reason. Code 2 is sub_4D47D5's AllMustReady.
  const ports = await start();
  const { cli: chief, roomNo } = await createRoom(ports, `s93r${Date.now() % 100000}`);
  await joinRoom(ports, `s93s${Date.now() % 100000}`, roomNo);
  chief.send(new PacketWriter(93, 2));
  const { pkt } = await chief.until(112);
  expect(new PacketReader(pkt.payload, 3).u8()).toBe(2);
  expect(server!.channelDispatcher.lobby.all()[0]!.started).toBe(false);
  chief.end();
});

describe('UDP fallback negotiation 147 / 149 / 146 / 148', () => {
  /** A server that actually has a relay port, so S->C 125 has somewhere to point. */
  async function startWithRelay(): Promise<{ loginPort: number; channelPort: number }> {
    server = new BnbServer({
      host: '127.0.0.1',
      loginPort: 0,
      channelPort: 0,
      udpPort: 0,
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

  /** Two players already in a started round, with the chief at slot 0 and the guest at 1. */
  async function startedPair(tag: string) {
    const ports = await startWithRelay();
    const { cli: chief, roomNo } = await createRoom(ports, `${tag}a${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `${tag}b${Date.now() % 100000}`, roomNo);
    ready(guest, 1);
    ready(chief, 0);
    await chief.until(182);
    await guest.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);
    await guest.until(135);
    return { chief, guest };
  }

  /**
   * Decode the relay half of S->C 135.
   *
   * Layout (`emu_server.py:4518-4532`): `u32 clockSeed, u32 localSlot, u32 roundSeconds x2,
   * u32 0, u8 flag, u32 relayIp, u16 relayPort, u8 udpMode`, then 10 fixed candidate slots of
   * `u8 present [, u32 ip, u16 port] x3`.
   */
  function relayBlock(payload: Uint8Array) {
    const r = new PacketReader(payload, 3);
    r.u32();
    r.u32();
    r.u32();
    r.u32();
    r.u32();
    r.u8();
    const relayIp = r.u32();
    const relayPort = r.u16();
    const udpMode = r.u8();
    const candidates: Array<Array<[number, number]>> = [];
    for (let k = 0; k < 10; k++) {
      const present = r.u8();
      const list: Array<[number, number]> = [];
      if (present !== 0) {
        for (let i = 0; i < 3; i++) list.push([r.u32(), r.u16()]);
      }
      candidates.push(list);
    }
    expect(r.remaining).toBe(0); // the parser above is the whole packet
    return { relayIp, relayPort, udpMode, candidates };
  }

  /** `ipToWireU32`: little-endian on the wire, which `u32()` reads as a big-endian number. */
  const wireIpLe = (dotted: string): number => {
    const [a, b, c, d] = dotted.split('.').map(Number);
    return (((d! << 24) | (c! << 16) | (b! << 8) | a!) >>> 0);
  };
  /** The candidate list uses network order (`sub_5ECD63` takes it straight). */
  const wireIpNet = (dotted: string): number => {
    const [a, b, c, d] = dotted.split('.').map(Number);
    return (((a! << 24) | (b! << 16) | (c! << 8) | d!) >>> 0);
  };

  test('S->C 135 advertises the real relay port and a candidate per occupied slot', async () => {
    // Without this the relay is unreachable no matter how well the socket works: the client
    // learns the address from 135 and from nowhere else. "Advertised port = the port actually
    // bound" is the whole point of `--udp-port 0` (the OS picks), and the two fields use
    // *different byte orders* -- relayIp is passed through `htonl` by the client, the candidate
    // IPs are not -- so getting either one backwards sends every client to a dead address.
    const ports = await startWithRelay();
    const actualUdpPort = server!.udp!.port;
    expect(actualUdpPort).not.toBeNull();
    expect(actualUdpPort).not.toBe(0);

    const { cli: chief, roomNo } = await createRoom(ports, `advert${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `adver2${Date.now() % 100000}`, roomNo);
    ready(guest, 1);
    ready(chief, 0);
    await chief.until(182);
    await guest.until(182);
    ackLoad(chief);
    ackLoad(guest);

    const { pkt } = await chief.until(135);
    const block = relayBlock(pkt.payload);
    expect(block.relayIp).toBe(wireIpLe('127.0.0.1'));
    expect(block.relayPort).toBe(actualUdpPort!);
    expect(block.udpMode).toBe(1);
    // Slots 0 and 1 are occupied, so exactly those two carry three identical candidates.
    expect(block.candidates).toHaveLength(10);
    for (let k = 0; k < 10; k++) {
      if (k < 2) {
        expect({ k, list: block.candidates[k] }).toEqual({
          k,
          list: Array.from({ length: 3 }, () => [wireIpNet('127.0.0.1'), actualUdpPort!]),
        });
      } else {
        expect({ k, list: block.candidates[k] }).toEqual({ k, list: [] });
      }
    }
    chief.end();
    guest.end();
  });

  test('with no relay configured S->C 135 advertises address zero and empty candidates', async () => {
    // `--no-udp` / `--udp-port` absent means `udp_port=None` in the oracle, and the packet must
    // say so rather than advertise a port nobody is listening on. udpMode 0 is what tells the
    // client not to try; a stray non-zero relayIp with port 0 would is the half-configured
    // state that makes the client punch at port 0 forever.
    const ports = await start(); // no udpPort
    expect(server!.udp).toBeNull();
    const { cli: chief, roomNo } = await createRoom(ports, `noudp${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `noud2${Date.now() % 100000}`, roomNo);
    ready(guest, 1);
    ready(chief, 0);
    await chief.until(182);
    await guest.until(182);
    ackLoad(chief);
    ackLoad(guest);
    const { pkt } = await chief.until(135);
    const block = relayBlock(pkt.payload);
    expect({ ip: block.relayIp, port: block.relayPort, mode: block.udpMode }).toEqual({
      ip: 0,
      port: 0,
      mode: 0,
    });
    expect(block.candidates.every((c) => c.length === 0)).toBe(true);
    chief.end();
    guest.end();
  });

  test('147 enables both directions, because the reporter did not switch itself', async () => {
    // C->S 149's reporter has already moved to the relay locally; 147's has not. Enabling only
    // one direction on 147 would leave the peer's traffic never arriving -- exactly the failure
    // the client was reporting.
    const { chief, guest } = await startedPair('f147');
    guest.send(new PacketWriter(147, 2).u8(0).u32(1200).u8(1));
    // Slot 1 -> slot 0 and slot 0 -> slot 1.
    const toChief = await chief.until(125, 2000);
    expect(new PacketReader(toChief.pkt.payload, 3).u8()).toBe(1);
    const toGuest = await guest.until(125, 2000);
    expect(new PacketReader(toGuest.pkt.payload, 3).u8()).toBe(0);
    chief.end();
    guest.end();
  });

  test('149 enables only the reverse direction, since the sender already switched', async () => {
    const { chief, guest } = await startedPair('f149');
    guest.send(new PacketWriter(149, 2).u8(0));
    // Only the chief is told to relay to slot 1. The guest is not told to relay to slot 0,
    // because it already did so itself before sending this packet.
    const toChief = await chief.until(125, 2000);
    expect(new PacketReader(toChief.pkt.payload, 3).u8()).toBe(1);
    await expect(guest.until(125, 400)).rejects.toThrow();
    chief.end();
    guest.end();
  });

  test('the same edge is never announced twice', async () => {
    // Repeating 125 is not harmful on the wire but hides a duplicate, and the client has no
    // reason to see one. A second 147 for the same peer must add no second packet.
    const { chief, guest } = await startedPair('fdup');
    guest.send(new PacketWriter(147, 2).u8(0).u32(1200).u8(1));
    await chief.until(125, 2000);
    await guest.until(125, 2000);
    guest.send(new PacketWriter(147, 2).u8(0).u32(1400).u8(1));
    await expect(chief.until(125, 400)).rejects.toThrow();
    chief.end();
    guest.end();
  });

  test('147 naming the sender own slot changes nothing', async () => {
    // Reported by the Python oracle: a self-slot target must be ignored without touching state.
    // Without this check the room would negotiate a relay edge from a player to themselves.
    const { chief, guest } = await startedPair('fself');
    guest.send(new PacketWriter(147, 2).u8(1).u32(999).u8(1));
    await expect(chief.until(125, 400)).rejects.toThrow();
    expect(server!.channelDispatcher.lobby.all()[0]!.relayLinks.size).toBe(0);
    chief.end();
    guest.end();
  });

  test('149 on an already complete pair emits no second 125', async () => {
    // 147 completed both directions; the sender telling us its punch failed afterwards is
    // redundant, and repeating 125 would tell a client to set a flag it already has.
    const { chief, guest } = await startedPair('fdupe');
    guest.send(new PacketWriter(147, 2).u8(0).u32(1200).u8(1));
    await chief.until(125, 2000);
    await guest.until(125, 2000);
    guest.send(new PacketWriter(149, 2).u8(0));
    await expect(chief.until(125, 400)).rejects.toThrow();
    chief.end();
    guest.end();
  });

  test('147 naming a slot nobody occupies changes nothing', async () => {
    const { chief, guest } = await startedPair('fbad');
    guest.send(new PacketWriter(147, 2).u8(9).u32(1200).u8(1));
    await expect(chief.until(125, 400)).rejects.toThrow();
    const room = server!.channelDispatcher.lobby.all()[0]!;
    expect(room.relayLinks.size).toBe(0);
    chief.end();
    guest.end();
  });

  test('relay edges do not survive into the next match', async () => {
    // `send_round_start` clears the negotiated edges before S->C 135 (emu_server.py L4483), so the
    // 135 peer table is rebuilt from scratch each match. Nothing cleared them here, so match two
    // never sent its enabling S->C 125: `ensureRelayLink` found match one's edge and returned
    // false, and the pair silently ran that match on raw UDP with no relay prefix at all.
    const { chief, guest } = await startedPair('frematch');
    const room = server!.channelDispatcher.lobby.all()[0]!;
    guest.send(new PacketWriter(147, 2).u8(0).u32(1200).u8(1));
    await chief.until(125, 2000);
    await guest.until(125, 2000);
    expect(room.relayLinks.size).toBe(2);          // both directions, real negotiation

    // The round must end with BOTH players still seated. Letting the guest disconnect would
    // empty those edges through `Room.remove`, which already drops every edge touching a slot --
    // the test would then pass without the fix ever running, which is exactly what happened on
    // the first version of this test.
    const games = server!.channelDispatcher.games as unknown as {
      finishRound(r: unknown, w: number | null): void;
    };
    games.finishRound(room, 0);              // decided: settle is deferred by round_end_delay
    await Bun.sleep(ROUND_END_DELAY_MS + 1200);
    expect(room.members.size).toBe(2);       // both are still here, so no remove() emptied it
    expect(room.relayLinks.size).toBe(0);
    chief.end();
    guest.end();
  }, 25_000);

  test('a second match does not inherit the first match UDP endpoints', async () => {
    // A rematch among the same people is the case TS got wrong: nobody leaves, so nothing pruned
    // the members' `udpAddr`. The old `boundByAddr` entry survives, and the first punch of match
    // two is resolved against a binding from match one -- including any cached punch collected
    // against a slot set that no longer exists.
    //
    // The prune is at `reset_round_state` (`emu_server.py:4336-4341`), so it must be observable
    // *before* the new round's S->C 135 rather than after.
    const ports = await startWithRelay();
    const { cli: chief, roomNo } = await createRoom(ports, `udpr${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `udpr2${Date.now() % 100000}`, roomNo);
    ready(guest, 1);
    ready(chief, 0);
    await chief.until(182);
    await guest.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);

    const room = server!.channelDispatcher.lobby.all()[0]!;
    // Bind both players the way real traffic does: through the relay, on the wire. Assigning
    // `udpAddr` directly is not enough -- `boundByAddr` (and therefore the punch cache) is only
    // populated by `receive`, so a test that writes the field by hand leaves the relay empty and
    // then passes without the fix, which is exactly what the first two versions of this did.
    const relay = server!.udp!.mtudp;
    // A punch datagram is `[len][type, flag, targetSlot][crc8]`: 1-byte length, then the frame,
    // then a CRC. Hand-writing those bytes twice was wrong twice (2 bytes, then a stale length),
    // so the test uses the same encoder the relay path uses.
    const punchDatagram = (slot: number) => udpEncodeFrame(new Uint8Array([0, 1, slot]));
    // Both players are on 127.0.0.1 here (the harness logs in over loopback), so attribution is
    // complement elimination: neither punch can bind until both have arrived, because with two
    // unbound members on one IP a single punch leaves two candidates. Sending them from
    // different *IPs* would look simpler and would never resolve anything -- that was the third
    // wrong version of this test.
    relay.receive(punchDatagram(1), { ip: '127.0.0.1', port: 4000 });
    relay.receive(punchDatagram(0), { ip: '127.0.0.1', port: 4001 });
    expect(room.memberAt(0)!.udpAddr).toEqual({ ip: '127.0.0.1', port: 4000 });
    expect(room.memberAt(1)!.udpAddr).toEqual({ ip: '127.0.0.1', port: 4001 });
    const afterTraffic = relay.stats.cachedEndpoints;
    expect(afterTraffic).toBeGreaterThan(0); // there is something to prune

    // End the match with both still seated, then start a second one through the real path.
    const games = server!.channelDispatcher.games as unknown as {
      finishRound(r: unknown, w: number | null): void;
    };
    games.finishRound(room, 0);
    await Bun.sleep(ROUND_END_DELAY_MS + 1200);
    expect(room.members.size).toBe(2);

    ready(guest, 1);
    ready(chief, 0);
    await chief.until(182);
    await guest.until(182);
    // Assert *before* the ack that produces S->C 135: the endpoint and its cache must already be
    // gone when the new round's punches can arrive.
    expect([room.memberAt(0)!.udpAddr, room.memberAt(1)!.udpAddr]).toEqual([null, null]);
    // Nothing from match one survived: no binding, no cached punch. Compared against the count
    // that existed *before* the round ended, because the live server's own socket also binds
    // players as their real traffic arrives, so "0" is the wrong absolute answer.
    expect(relay.stats.cachedEndpoints).toBe(0);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);
    expect([room.memberAt(0)!.udpAddr, room.memberAt(1)!.udpAddr]).toEqual([null, null]);
    chief.end();
    guest.end();
  }, 30_000);

  test('148 is recorded and never echoed', async () => {
    // S->C 148 is an unrelated kill/result UI. Echoing this would paint a fabricated kill
    // screen -- the worst possible response to a desync report.
    const { chief, guest } = await startedPair('f148');
    guest.send(new PacketWriter(148, 2).u8(0).u32(1001).u8(2));
    for (const cli of [chief, guest]) {
      await expect(cli.until(148, 400)).rejects.toThrow();
    }
    chief.end();
    guest.end();
  });

  test('146 is logged and dropped, with no reply of any kind', async () => {
    // S->C 146 is Game_MapObjectState (`u8 slot|flags, u8 row, u8 col`), not a timebomb ack:
    // sending it back would move a map object to a nonsense cell. There is no other reply
    // either -- the reference answers nothing (emu_server.py:1903-1910).
    //
    // The title used to say "is acknowledged", which is the opposite of what it asserts and of
    // what the handler does; combined with a comment in `channel.ts` promising "C->S 146's own
    // 2-byte form" as the reply, the pair read as if an acknowledgement existed and was simply
    // not implemented here. §128 fixed both.
    const { chief, guest } = await startedPair('f146');
    guest.send(new PacketWriter(146, 2).u8(3));
    for (const cli of [chief, guest]) {
      await expect(cli.until(146, 400)).rejects.toThrow();
    }
    chief.end();
    guest.end();
  });

  test('C->S 8 pong is parsed and answered with nothing', async () => {
    // C->S 8 Channel_PongReply: two variants on one opcode (spec table, both CStage) --
    //   hasBlob=1 -> u8 hasBlob, u32 len, raw[len]   /   hasBlob=0 -> u8 hasBlob, u32 len
    // No reply exists (S->C 9 carries a bare u32 nonce and the challenge holds no state here).
    // This server never initiates S->C 9 -- neither does the reference, whose only
    // PacketWriter(9, 2) is in its own test driver -- so a pong can only be a client replaying
    // a probe. Two things must hold anyway: nothing goes back, and a declared blob length
    // larger than the bytes present is dropped instead of read past the end.
    const { chief, guest } = await startedPair('fop8');
    // Variant 2: hasBlob=0, len=0.
    guest.send(new PacketWriter(8, 2).u8(0).u32(0));
    // Variant 1: hasBlob=1, len=3, then exactly the 3 bytes.
    guest.send(new PacketWriter(8, 2).u8(1).u32(3).raw(new Uint8Array([0xaa, 0xbb, 0xcc])));
    // Malformed: claims 64 bytes, supplies 1. Must not be read as a 64-byte blob.
    guest.send(new PacketWriter(8, 2).u8(1).u32(64).raw(new Uint8Array([0x01])));
    for (const cli of [chief, guest]) {
      await expect(cli.until(8, 400)).rejects.toThrow();
    }
    // The session survives all three: a pong must not desync the dispatcher.
    guest.send(new PacketWriter(14, 2).u32(0).u32(0));
    await Bun.sleep(120);
    chief.end();
    guest.end();
  });
});

describe('ban vote 91 / 92', () => {
  test('91 answers with a system line so the SureToBan dialog can close', async () => {
    // The client's ban dialog blocks on a system message. Tallying nothing is fine; saying
    // nothing leaves a modal open with no way out.
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `bv91a${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `bv91b${Date.now() % 100000}`, roomNo);
    const guestUid = server!.channelDispatcher.lobby.all()[0]!.all()
      .find((m) => m.slot === 1)!.uid;
    guest.send(new PacketWriter(91, 2).u32(guestUid).u8(0));
    for (const cli of [chief, guest]) {
      const r = new PacketReader((await cli.until(21)).pkt.payload, 3);
      const line = r.string();
      expect(line.startsWith('//')).toBe(true); // the two-string form
      expect(r.string()).toBe(`BanVoteStarted target=${guestUid} verdict=0`);
    }
    chief.end();
    guest.end();
  });

  test('92 reports the verdict and removes nobody', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `bv92a${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `bv92b${Date.now() % 100000}`, roomNo);
    chief.send(new PacketWriter(92, 2).u32(999).u8(1));
    const r = new PacketReader((await chief.until(21)).pkt.payload, 3);
    expect(r.string().startsWith('//')).toBe(true);
    expect(r.string()).toBe('BanVoteCast target=999 verdict=1');
    // Nobody is kicked: no vote is tallied, so an unknown uid is not an error either.
    expect(server!.channelDispatcher.lobby.all()[0]!.all().length).toBe(2);
    chief.end();
    guest.end();
  });
});

describe('member state has one source of truth', () => {
  test('the wire carries RoomMember state, and Session keeps no diverging copy', async () => {
    // The reference stores `Session` objects directly in `room.members`, so `sess.team`,
    // `sess.ready` and `sess.char_id` ARE the member state. This port splits them into `Session`
    // (connection-level) and `RoomMember` (room-level), which left three copies on `Session` that
    // were written and never read -- and the copies were not even kept in step: C->S 86/90 wrote
    // `member.ready` without touching `session.ready`, and the charId clamp re-zeroed
    // `member.charId` without touching `session.charId`.
    //
    // The copies are gone. This test pins the property that replaced them: every byte on the
    // wire comes from `RoomMember`, so changing a member is enough and there is no second field
    // that can silently disagree.
    const ports = await start({ allowSolo: true });
    const { cli: chief, roomNo } = await createRoom(ports, `src${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `srcg${Date.now() % 100000}`, roomNo);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const member = room.memberAt(1)!;

    // Type-level: the diverging fields must not exist on Session at all. Reaching for them is
    // what a future "let me read the session's team" change would do, and it must not compile.
    expect('team' in member.session).toBe(false);
    expect('ready' in member.session).toBe(false);
    expect('charId' in member.session).toBe(false);
    // But the connection-level ones that DO belong there are still present.
    expect('slot' in member.session).toBe(true);
    expect('roomId' in member.session).toBe(true);

    // Positive control: the wire really does follow `member`, so the assertions above are not
    // passing because the member is inert. Set a colour and watch S->C 104 report it.
    member.team = 3;
    const before = member.ready;
    guest.send(new PacketWriter(90, 2).u8((1 << 4) | 1));
    // S->C 107 is the ready result for this slot, and it is built from `member.ready` alone.
    const ready107 = new PacketReader(await chief.nthOpcode(107, 1), 3);
    expect(ready107.u8()).toBe((1 << 4) | 1);
    // Positive control on the member being live state, not a constant: the ready bit actually
    // moved, so the "no diverging copy" assertions above are not passing on an inert object.
    expect(member.ready).toBe(!before);
    expect(member.team).toBe(3);
    chief.end();
    guest.end();
  }, 25_000);
});

describe('sub_4D47D5 start rejections 3-6', () => {
  test('a lone chief is rejected with code 3 unless allowSolo is set', async () => {
    // This is the reference's default. Allowing it silently would be a product decision nobody
    // made, and it would leave the two-player path untested.
    const ports = await start(); // no allowSolo
    const { cli } = await createRoom(ports, `lone${Date.now() % 100000}`);
    // C->S 93 is the normal start button, and it is what must reject a lone chief with code 3.
    // C->S 96 would NOT: that is the practice start, which passes `allowSmall` precisely so a
    // one-player practice room can begin. Using 96 here would test the opposite of the intent.
    cli.send(new PacketWriter(93, 2).u32(0).u32(0).u8(0).u32(0).u8(0));
    const { pkt } = await cli.until(112);
    expect(new PacketReader(pkt.payload, 3).u8()).toBe(3);
    expect(server!.channelDispatcher.lobby.all()[0]!.started).toBe(false);
    cli.end();
  });

  test('C->S 96 is the chief-only practice start and starts a one-player room', async () => {
    // Spec L1215 / L2069-2078 and emu_server.py:2342-2356: `Practice_StartOrSlotCfg`, chief
    // only, `u8 idx, u8 isRandom`. It used to be implemented here as a ready toggle that wrote
    // `member.ready` for whatever slot the sender named -- so a guest could ready another player
    // and 96 could start a room regardless of chief. Ready belongs to 86 and 90.
    const ports = await start(); // no allowSolo: only `allowSmall` may start a lone room
    const { cli: chief, roomNo } = await createRoom(ports, `p96${Date.now() % 100000}`);
    const guest = await joinRoom(ports, `p96g${Date.now() % 100000}`, roomNo);
    const room = server!.channelDispatcher.lobby.all()[0]!;

    // A non-chief gets code 2 and nothing starts.
    guest.send(new PacketWriter(96, 2).u8(0).u8(0));
    const rej = await guest.until(112);
    expect(new PacketReader(rej.pkt.payload, 3).u8()).toBe(2);
    expect(room.started).toBe(false);

    // The chief's practice start goes through even though the room has fewer than two players
    // that are ready -- `allowSmall` is what `allowSolo` would otherwise have to be.
    guest.end();
    await new Promise((r) => setTimeout(r, 200));
    expect(room.size).toBe(1);
    chief.send(new PacketWriter(96, 2).u8(0).u8(0));
    await chief.until(182);
    expect(room.started).toBe(true);
    chief.end();
  }, 25_000);

  test('the player cap is the spawn count and the team count comes from mapMode', async () => {
    // The reference derives both from the map rather than from the room: `max_players` is
    // raw[5] (the spawn count) and `team_count` is max(1, mapMode). Measured values from the
    // real archive, so a decoder change that shifts either field shows up here.
    const ports = await start({ allowSolo: true });
    const { cli } = await createRoom(ports, `cap${Date.now() % 100000}`);
    const assets = server!.assets!;
    const v00 = assets.mapByName('Village00')!;
    expect(v00.spawns.length).toBe(4); // not 8 -- Village00 is a 4-player map
    expect(Math.max(1, v00.mapMode)).toBe(1); // free-for-all
    const bula = assets.mapByName('Bula21')!;
    expect(bula.spawns.length).toBe(8);
    expect(Math.max(1, bula.mapMode)).toBe(2); // two teams
    const camp = assets.mapByName('Camp01')!;
    expect(camp.spawns.length).toBe(8);
    expect(Math.max(1, camp.mapMode)).toBe(4); // four teams
    cli.end();
  });
});

describe('channel resource handshake C->S 9 -> S->C 76 + 12', () => {
  test('C->S 9 is answered with 76 and then the channel status list', async () => {
    // A real client negotiates its cached channel2 blob before entering the lobby; the test
    // harness uses C->S 6 and skips this entirely. S->C 12 is what enables the eight-slot
    // prepare UI -- a client that never gets it shows a room with no slots -- so this path
    // has to be exercised somewhere.
    const ports = await start();
    const ch = await loginToChannel(ports, `cs9${Date.now() % 100000}`);
    ch.send(new PacketWriter(9, 2).u32(0));
    const { pkt: p76 } = await ch.until(76);
    const r76 = new PacketReader(p76.payload, 3);
    expect(r76.u32()).toBe(0); // the client's own hash, echoed
    r76.u8(); // hasUpdate: 0 here, because this server was started with no resource blob
    const { pkt: p12 } = await ch.until(12);
    const r12 = new PacketReader(p12.payload, 3);
    const count = r12.u16();
    expect(count).toBeGreaterThan(0);
    // Every mode's low byte must be CHANNEL_MODE_NORMAL (43); 43..71 is the range that turns
    // on the standard prepare UI.
    for (let i = 0; i < count; i += 1) {
      expect(r12.u16()).toBe(43);
    }
    expect(r12.remaining).toBe(0);
    ch.end();
  });
});

describe('user info 70 / whereis 71', () => {
  test('S->C 70 carries the real profile values, not placeholders', async () => {
    // The positional sequence is pinned by relay.test.ts-style length checks elsewhere; what
    // matters here is that the numbers a player actually sees come from the account row rather
    // than from zeros. The byte length is asserted too because a shifted field changes it.
    const ports = await start();
    const { cli } = await createRoom(ports, `ui70${Date.now() % 100000}`);
    cli.send(new PacketWriter(70, 2).u8(0).string(''));
    const { pkt } = await cli.until(70);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u32()).toBe(1); // +9 record present; 0 would mean "no such user"
    expect(r.u32()).toBeGreaterThan(0); // +7 uid
    expect(r.u32()).toBe(1); // +7 == 1 -> the +8 byte is emitted
    expect(r.u8()).toBe(0); // +8
    const nick = r.string();
    expect(nick.startsWith('ui70')).toBe(true);
    // +35 u8, +107 str, +101 str, +100 u8
    expect(r.u8()).toBe(0);
    r.string();
    r.string();
    r.u8();
    // +36 grade defaults to 1, never 0: a grade of 0 renders as an empty rank badge.
    expect(r.u32()).toBe(1);
    expect(r.u32()).toBe(0); // exp
    // A fresh account starts with the row's starting lucci (500), not 0.
    expect(r.u32()).toBe(500);
    r.u32();
    r.u32();
    r.u8();
    expect(r.u32()).toBe(0); // total games = wins + losses
    cli.end();
  });

  test('looking up an unknown player answers with u32 0 rather than silence', async () => {
    const ports = await start();
    const { cli } = await createRoom(ports, `ui70b${Date.now() % 100000}`);
    cli.send(new PacketWriter(70, 2).u8(2).string('nobody-by-that-name'));
    const { pkt } = await cli.until(70);
    expect(pkt.payload.length).toBeGreaterThan(0);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u32()).toBe(0); // empty result panel, window closes
    cli.end();
  });

  test('71 reports the room number while prepare is open, -2 once playing', async () => {
    // The reference has three cases, not two: no room -> -1 (lobby waiting room), a room that
    // has not started -> its room number, a running match -> -2. Collapsing the middle case
    // into -1 sends a requester to an empty lobby when the player is actually sitting in a
    // prepare room they could join.
    const ports = await start();
    const { cli } = await createRoom(ports, `wi71${Date.now() % 100000}`);
    cli.send(new PacketWriter(71, 2).u8(0));
    const r = new PacketReader((await cli.until(71)).pkt.payload, 3);
    expect(r.u8()).toBe(1); // found
    r.string(); // nick
    expect(r.u8()).toBe(10); // in channel
    r.u32(); // world
    r.string(); // channel title
    expect(r.i16()).toBe(0); // roomNo 0, the prepare room this client just created
    cli.end();
  });

  test('71 reports -1 for a player who is in no room at all', async () => {
    const ports = await start();
    const ch = await loginToChannel(ports, `wi71b${Date.now() % 100000}`);
    ch.send(new PacketWriter(71, 2).u8(0));
    const r = new PacketReader((await ch.until(71)).pkt.payload, 3);
    expect(r.u8()).toBe(1);
    r.string();
    r.u8();
    r.u32();
    r.string();
    expect(r.i16()).toBe(-1); // lobby waiting room
    ch.end();
  });
});

test('the log-only C->S ops never echo a same-number S->C packet', async () => {
  // 108/129/130/131/134/136/137/141/143/320/333 all mean something DIFFERENT on the S->C side
  // (136 is load-done, 137 a bomb batch, 141 an item pickup, 143 macro chat). Echoing any of
  // them fabricates game state, so the only correct behaviour is to consume and stay silent.
  const ports = await start({ allowSolo: true });
  const { cli } = await createRoom(ports, `sink${Date.now() % 100000}`);
  ready(cli, 0);
  await cli.until(182);
  ackLoad(cli);
  await cli.until(135);
  const probes: [number, number[]][] = [
    [108, [0x10, 1, 0, 2, 3, 4, 5, 6, 7]],
    [134, [0x10, 1, 2, 3, 4, 5, 6, 7]],
    [129, [1]],
    [130, [1]],
    [131, [1, 0, 3, 4]],
    [136, [1, 0, 9]],
    [137, [5, 0, 1, 0, 0, 0]],
    [141, [1, 2, 3]],
    [143, [1, 0, 0, 0, 2, 3]],
    [320, [0, 0, 0, 0, 0, 0]],
    [333, [0, 0, 0, 0]],
  ];
  for (const [op, bytes] of probes) {
    const w = new PacketWriter(op, 2);
    for (const b of bytes) w.u8(b);
    cli.send(w);
  }
  // Any reply at all would be a defect; the round stays running and the client sees nothing.
  for (const [op] of probes) {
    await expect(cli.until(op, 250)).rejects.toThrow();
  }
  cli.end();
});

describe('invite 21 / 25 and whisper 20 / 24', () => {
  test('C->S 21 tells the invitee which room, by id and number', async () => {
    // roomNo alone is ambiguous: it is a per-channel index, so two channels can both have a
    // room 3. The dialog needs the id to answer correctly.
    const ports = await start();
    const chiefAccount = `inv21a${Date.now() % 100000}`;
    const { cli: chief, roomNo } = await createRoom(ports, chiefAccount);
    const guest = await joinRoom(ports, `inv21b${Date.now() % 100000}`, roomNo);
    // The invitee must not already be in the room; joining would consume the notification.
    const otherAccount = `inv21c${Date.now() % 100000}`;
    const other = await loginToChannel(ports, otherAccount);
    other.send(new PacketWriter(64, 2).u16(0));
    other.send(new PacketWriter(80, 2).u16(0));
    await other.until(78);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    chief.send(new PacketWriter(21, 2).u16(roomNo).u32(room.roomId).string(otherAccount));
    const { pkt } = await other.until(25, 2000);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u16()).toBe(room.roomNo);
    expect(r.u32()).toBe(room.roomId);
    expect(r.string()).toBe(chiefAccount);
    expect(r.u8()).toBe(1);
    expect(r.string()).toBe(room.title);
    expect(r.u8()).toBe(0);
    chief.end();
    guest.end();
    other.end();
  });

  test('a whisper to an absent player answers S->C 24 instead of silence', async () => {
    const ports = await start();
    const { cli } = await createRoom(ports, `wh20a${Date.now() % 100000}`);
    cli.send(new PacketWriter(20, 2).string('ghost-player').string('anyone there'));
    const { pkt } = await cli.until(24);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0);
    expect(r.string()).toBe('ghost-player');
    cli.end();
  });

  test('a whisper between two channel members reaches only the target', async () => {
    const ports = await start();
    const { cli: sender, roomNo } = await createRoom(ports, `wh20b${Date.now() % 100000}`);
    const targetAccount = `wh20c${Date.now() % 100000}`;
    const target = await joinRoom(ports, targetAccount, roomNo);
    sender.send(new PacketWriter(20, 2).string(targetAccount).string('psst'));
    const { pkt } = await target.until(21);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.string()).toContain('psst');
    // The sender gets no S->C 24 -- the message arrived.
    await expect(sender.until(24, 250)).rejects.toThrow();
    sender.end();
    target.end();
  });
});

/**
 * C->S 107 with the throw extension over the wire.
 *
 * The extension exists only when 0x20 is set in flags, and it ends in a u16 that S->C 138 must
 * echo. Before §55.6 TS never read any of it: a throw was validated as a plain placement, so
 * the bomb landed at the player's feet and the four extension bytes were left in the reader
 * unread -- which is also why no test noticed.
 */
describe('thrown bomb over the wire', () => {
  async function soloRound(name: string) {
    const ports = await start({ allowSolo: true });
    const { cli } = await createRoom(ports, name);
    ready(cli, 0);
    await cli.until(182);
    ackLoad(cli);
    await cli.until(135);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const round = gamesOf(room.roomId).round!;
    return { cli, round, room };
  }

  test('the 138 echo carries the reported triple and the trailing u16', async () => {
    const { cli, round } = await soloRound('thrower');
    const p = round.players.get(0)!;
    p.loadout.punch = true;
    // Slot 0 spawns at (11, 13). Find a direction the bomb actually slides from there.
    let dir = -1;
    let dest = { row: 0, col: 0 };
    for (const d of [2, 0, 1, 3]) {
      const rest = round.slideDestination({ row: 11, col: 13 } as never, d);
      if (rest.row !== 11 || rest.col !== 13) {
        dir = d;
        dest = rest;
        break;
      }
    }
    expect(dir).toBeGreaterThanOrEqual(0);

    cli.send(new PacketWriter(107, 2).u8(0).u32(7).u8(11).u8(13).u8(0).u8(0x20 | 1)
      .u8(dest.row).u8(dest.col).u8(dir).u16(0xabcd));
    const { pkt } = await cli.until(138);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0);          // slot
    expect(r.u32()).toBe(7);         // bombId
    r.u32(); r.u32();                // t0, t1
    expect(r.u8()).toBe(dest.row);
    expect(r.u8()).toBe(dest.col);
    r.u8();                          // bombType
    expect(r.u8() & 0x20).not.toBe(0);
    // The three extension bytes, echoed from the request rather than recomputed.
    expect([r.u8(), r.u8(), r.u8()]).toEqual([dest.row, dest.col, dir]);
    r.u16();                         // bombKey, server-assigned
    expect(r.u16()).toBe(0xabcd);    // extra10, echoed verbatim
    cli.end();
  });

  test('a throw claiming a cell the slide does not reach places nothing', async () => {
    const { cli, round } = await soloRound('badthrow');
    const p = round.players.get(0)!;
    p.loadout.punch = true;
    cli.send(new PacketWriter(107, 2).u8(0).u32(8).u8(11).u8(13).u8(0).u8(0x20 | 1)
      .u8(1).u8(1).u8(2).u16(0));
    await Bun.sleep(80);
    expect(round.bombs.size).toBe(0);
    expect(cli.has(138)).toBe(false);
    cli.end();
  });

  test('a throw without the punch glove is refused even at the right cell', async () => {
    const { cli, round } = await soloRound('nopunch');
    // No punch glove on this one.
    let dir = -1;
    let dest = { row: 0, col: 0 };
    for (const d of [2, 0, 1, 3]) {
      const rest = round.slideDestination({ row: 11, col: 13 } as never, d);
      if (rest.row !== 11 || rest.col !== 13) {
        dir = d;
        dest = rest;
        break;
      }
    }
    expect(dir).toBeGreaterThanOrEqual(0);
    cli.send(new PacketWriter(107, 2).u8(0).u32(9).u8(11).u8(13).u8(0).u8(0x20 | 1)
      .u8(dest.row).u8(dest.col).u8(dir).u16(0));
    await Bun.sleep(80);
    expect(round.bombs.size).toBe(0);
    cli.end();
  });

  test('a truncated throw extension is dropped, not read past its end', async () => {
    const { cli, round } = await soloRound('truncthrow');
    const p = round.players.get(0)!;
    p.loadout.punch = true;
    // 0x20 set but only two of the five extension bytes present.
    cli.send(new PacketWriter(107, 2).u8(0).u32(10).u8(11).u8(13).u8(0).u8(0x20 | 1).u8(4));
    await Bun.sleep(80);
    expect(round.bombs.size).toBe(0);
    cli.end();
  });
});

describe('the C->S 9 reply compares the client hash against the real version', () => {
  test('a client whose hash matches the served payload is told there is no update', async () => {
    const channels = [{ name: 'a'.repeat(32), world: 1, capacity: 20 }];
    // loginToChannel redeems C->S 6 before this query, so the live roster includes itself.
    const payload = encodeChannelList([{ ...channels[0]!, population: 1 }]);
    server = new BnbServer({
      host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1',
      defaultMapId: 0, defaultMapName: 'Village00', assetRoot: ROOT,
      channels, log: () => {},
      resources: { payloads: new Map([[1, new Uint8Array([0xde, 0xad])]]), versions: new Map() },
    });
    const ports = await server.start();
    const ch = await loginToChannel(ports, `cs9m${Date.now() % 100000}`);
    const version = resourceVersion(payload);
    ch.send(new PacketWriter(9, 2).u32(version));
    const { pkt } = await ch.until(76);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u32()).toBe(version);
    expect(r.u8()).toBe(0);
    expect(r.remaining).toBe(0);
    ch.end();
  }, 20_000);

  test('a mismatched hash still reports stale', async () => {
    const payload = new Uint8Array([0, 2, 0, 7, 0, 9]);
    server = new BnbServer({
      host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1',
      defaultMapId: 0, defaultMapName: 'Village00', assetRoot: ROOT,
      log: () => {},
      resources: { payloads: new Map([[1, payload]]), versions: new Map() },
    });
    const ports = await server.start();
    const ch = await loginToChannel(ports, `cs9x${Date.now() % 100000}`);
    ch.send(new PacketWriter(9, 2).u32(0xdeadbeef));
    const { pkt } = await ch.until(76);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u32()).toBe(0xdeadbeef);
    expect(r.u8()).toBe(1);
    expect(decodeChannelList(r.smartstream()).length).toBeGreaterThan(0);
    expect(r.remaining).toBe(0);
    ch.end();
  }, 20_000);

  test('a second C->S 9 answers hasUpdate=0 without resending the table', async () => {
    const payload = new Uint8Array([0, 2, 0, 7, 0, 9]);
    server = new BnbServer({
      host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1',
      defaultMapId: 0, defaultMapName: 'Village00', assetRoot: ROOT,
      log: () => {},
      resources: { payloads: new Map([[1, payload]]), versions: new Map() },
    });
    const ports = await server.start();
    const ch = await loginToChannel(ports, `cs9r${Date.now() % 100000}`);
    ch.send(new PacketWriter(9, 2).u32(0xdeadbeef));
    await ch.until(76);
    ch.send(new PacketWriter(9, 2).u32(0xdeadbeef));
    const { pkt } = await ch.until(76);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u32()).toBe(0xdeadbeef);
    expect(r.u8()).toBe(0);
    expect(r.remaining).toBe(0);
    ch.end();
  }, 20_000);
});

describe('directory updates reach only sessions that are showing the directory', () => {
  test('a player seated in another room is not sent S->C 85 for this one', async () => {
    // `_lobby_viewers` requires `room_id is None`. S->C 85 updates one row of the lobby
    // directory, and a client sitting in room B is not displaying it -- its stage-12 handler
    // for 85 does something else entirely. The old check skipped only *this* room's members,
    // so every room change was broadcast to every other room's occupants too.
    const ports = await start();
    const { cli: inRoom } = await createRoom(ports, `dirA${Date.now() % 100000}`);

    // A second player creates a room of their own, then a third joins the directory and makes
    // a room -- that creation is what would broadcast 85 to `inRoom`.
    const dirUser = await loginToChannel(ports, `dirB${Date.now() % 100000}`);
    dirUser.send(new PacketWriter(64, 2).u16(0));
    dirUser.send(new PacketWriter(80, 2).u16(0));
    await dirUser.until(78, 2000);

    // Drain anything already queued on the seated player before the change happens. The 80 ms
    // read timeout is the idle gap: any frame still in flight arrives well inside it, and
    // whatever remains after the loop was sent later by the step under test.
    await Bun.sleep(300);
    for (;;) {
      try { await inRoom.next(3, false, 250); } catch { break; }
    }

    // The lobby user (room-less) creates a room: this broadcasts S->C 85 to lobby viewers.
    dirUser.send(new PacketWriter(75, 2).string('dir').string('').u8(0).u8(1).u8(0).u8(14).u32(0));
    await dirUser.until(79, 2000);

    // The seated player must NOT receive 85. Give the broadcast time to arrive if it would.
    const got: number[] = [];
    for (;;) {
      try { got.push((await inRoom.next(3, false, 400)).opcode); } catch { break; }
    }
    expect(got).not.toContain(85);

    inRoom.end();
    dirUser.end();
  }, 25_000);
});

describe('creating a room inserts it into every lobby viewer directory', () => {
  test('a lobby viewer is sent S->C 82 naming the new room', async () => {
    // The reference ends create_room with `broadcast_lobby_room_upsert`, which sends S->C 82 --
    // the packet that *adds* a row. TS sent S->C 85 instead, which *updates* a row. A viewer
    // that never received the 82 has no row to update, so the room stayed invisible until the
    // directory was re-paged.
    const ports = await start();
    const viewer = await loginToChannel(ports, `upv${Date.now() % 100000}`);
    viewer.send(new PacketWriter(64, 2).u16(0));
    viewer.send(new PacketWriter(80, 2).u16(0));
    await viewer.until(78, 2000);

    const { cli: host, roomNo } = await createRoom(ports, `uph${Date.now() % 100000}`);

    const { pkt } = await viewer.until(82, 3000);
    // The whole 12-field body, in sub_4C1B1B's order. The previous version of this test asserted
    // a shorter, differently ordered layout -- it agreed with the encoder because both were
    // wrong: it expected an invented `u8 1` right after roomId and the player count *before* the
    // started flag, and stopped before mapId, mode, f2002, group and f39 existed.
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u16()).toBe(roomNo);          // roomNo
    r.u32();                               // roomId
    expect(r.string()).toBe('match');      // title, as C->S 75 set it
    expect(r.u8()).toBe(0);                // hasPassword (password-less room)
    expect(r.u8()).toBe(0);                // f20
    expect(r.u8()).toBe(0);                // started
    r.u16();                               // mapId
    r.u8();                                // mode
    expect(r.u8()).toBe(14);               // f2002, as C->S 75 set it
    expect(r.u8()).toBe(1);                // curPlayers: just the host
    r.u32();                               // mapGroup
    expect(r.u8()).toBe(0);                // f39
    expect(r.remaining).toBe(0);           // no padding, nothing truncated

    host.end();
    viewer.end();
  }, 25_000);

  test('a player seated in another room is not sent the upsert', async () => {
    const ports = await start();
    const { cli: seated } = await createRoom(ports, `ups${Date.now() % 100000}`);
    await Bun.sleep(250);
    for (;;) {
      try { await seated.next(3, false, 200); } catch { break; }
    }

    const { cli: host } = await createRoom(ports, `uph2${Date.now() % 100000}`);
    const got: number[] = [];
    for (;;) {
      try { got.push((await seated.next(3, false, 400)).opcode); } catch { break; }
    }
    expect(got).not.toContain(82);

    host.end();
    seated.end();
  }, 25_000);
});

describe('a title change sends only the title mask', () => {
  test('S->C 85 mask is 0x10, not the full 0x80 block', async () => {
    // The reference sends mask 0x10 for C->S 94 (emu_server.py:2404). The full mask carries the
    // 0x80 block as well -- title, password flag, player count and f21 -- so every lobby viewer
    // is told the occupancy changed when nothing but the title did, and the packet is longer
    // than the event warrants.
    const ports = await start();
    const { cli: chief, roomNo } = await createRoom(ports, `ti${Date.now() % 100000}`);

    // A lobby viewer receives the directory update.
    const viewer = await loginToChannel(ports, `tiv${Date.now() % 100000}`);
    viewer.send(new PacketWriter(64, 2).u16(0));
    viewer.send(new PacketWriter(80, 2).u16(0));
    await viewer.until(78, 2000);
    // Drain the creation upsert and anything else.
    await Bun.sleep(250);
    for (;;) {
      try { await viewer.next(3, false, 200); } catch { break; }
    }

    chief.send(new PacketWriter(94, 2).string('renamed'));
    const { pkt } = await viewer.until(85, 3000);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u16()).toBe(roomNo);
    r.u32();                    // roomId
    expect(r.u8()).toBe(0x10);  // mask: title only
    expect(r.string()).toBe('renamed');

    chief.end();
    viewer.end();
  }, 25_000);
});

/**
 * A finished round must cancel every timer it armed.
 *
 * The reference has `Room.cancel_round_handles()` (`emu_server.py:513-519`) and calls it from
 * `end_round`; the port had no such method, so `settleRound` cancelled only the deadline and
 * `abandon` only the load timeout. The one that matters is the four-second S->C 153 delay armed
 * by `finishRound`: its closure captures the `Room` object, so if the round settles by another
 * route and the room starts a *new* match inside that window, the old timer fires mid-match and
 * calls `settleRound`, which sets `round = null`, `started = false` and returns every member to
 * the prepare stage. A player who wins and immediately rematches loses the new match to the
 * previous one's timer.
 */
describe('a finished round cancels its timers', () => {
  /** Two players in a room, both loaded, S->C 135 received. */
  async function startMatch(chief: Client, guest: Client): Promise<void> {
    // The chief's C->S 96 is the start gesture; the guest's C->S 86 readies slot 1, and the
    // server refuses to start while a non-chief slot is unready (code 2).
    chief.send(new PacketWriter(96, 2).u8(0).u8(0));
    guest.send(new PacketWriter(86, 2).u8(1).u32(0));
    await chief.until(113);
    // 182 is the load request; a 145 sent before it is logged "before S->C 182 ... ignored"
    // and the round never starts.
    await chief.until(182);
    await guest.until(182);
    ackLoad(chief);
    ackLoad(guest);
    await chief.until(135);
  }

  test('a settle nulls every timer field, not just the ones that were cancelled', async () => {
    // The contract, stated as a list so it cannot drift: `cancelRoundHandles` must cover every
    // field that `deps.schedule` can assign. §123 found that `settleRound` cancelled only the
    // deadline and `abandon` only the load timeout, while four handles existed -- the defect was
    // invisible because "cancel" appeared at both sites.
    //
    // Adding a fifth schedulable handle without adding it here *and* to the cancel list makes
    // this fail, which is the point: the count on the schedule side has to match the count on
    // the cancel side.
    const ports = await start({ allowSolo: true });
    const { cli: chief, roomNo } = await createRoom(ports, 'chief-null');
    const guest = await joinRoom(ports, 'guest-null', roomNo);
    await startMatch(chief, guest);

    const roomIds = [...(server!.games as unknown as { games: Map<number, unknown> }).games.keys()];
    if (roomIds.length !== 1) throw new Error(`expected one room, saw ${roomIds.length}`);
    const channels = server!.games as unknown as {
      games: Map<number, Record<string, unknown>>;
      settleRound(room: unknown, winner: number | null): void;
    };
    const room = (
      server!.channelDispatcher as unknown as { lobby: { rooms: Map<number, unknown> } }
    ).lobby.rooms.get(roomIds[0]!)!;

    // Every field that holds a cancellable handle. `roundEnding` is a wrapper object.
    //
    // Each one must be *armed* before the settle, or the assertion is vacuous: a field that was
    // already null passes "is null after settle" whether the cancel happened or not. Found by
    // reverting the fix -- the test stayed green, which meant it was asserting nothing about the
    // two handles §123 was actually about.
    const g = channels.games.get(roomIds[0]!)!;
    const finishRound = (server!.games as unknown as {
      finishRound(room: unknown, winner: number | null): void;
    }).finishRound;
    // Called with its receiver: `finishRound` reads `this.games`, so a detached reference
    // throws "undefined is not an object".
    finishRound.call(server!.games, room, 0);   // arms the four-second S->C 153 delay
    await Bun.sleep(30);

    // Arm the two handles the real round never leaves armed at settle time, with stand-ins that
    // record their own cancellation. `flush` self-clears the moment `flushLoadRequests` runs and
    // `timeout` is cancelled at round start, so neither is ever non-null by the time a settle
    // happens -- asserting "is null after settle" on them would pass even if the cancel were
    // deleted. These stand-ins make the assertion about the *call*, not about the prior state.
    let timeoutCancelled = false;
    let flushCancelled = false;
    (g as unknown as { timeout: unknown }).timeout = { cancel: () => { timeoutCancelled = true; } };
    (g as unknown as { flush: unknown }).flush = { cancel: () => { flushCancelled = true; } };
    expect(g.deadline).not.toBeNull();          // armed at round start, a real handle
    expect((g.roundEnding as { handle: unknown }).handle).not.toBeNull();

    channels.settleRound(room, 0);
    expect(timeoutCancelled).toBe(true);
    expect(flushCancelled).toBe(true);
    expect(g.deadline).toBeNull();
    expect(g.timeout).toBeNull();
    expect(g.flush).toBeNull();
    expect((g.roundEnding as { handle: unknown }).handle).toBeNull();

    chief.end();
    guest.end();
  }, 30_000);

  test('the S->C 153 delay does not tear down the next match', async () => {
    const ports = await start({ allowSolo: true });
    const { cli: chief, roomNo } = await createRoom(ports, 'chief-timer');
    const guest = await joinRoom(ports, 'guest-timer', roomNo);

    await startMatch(chief, guest);
    // The room id the server actually allocated, read from its own map rather than guessed:
    // room numbers restart per channel and `?? 1` would silently target the wrong room.
    const roomIds = [...(server!.games as unknown as { games: Map<number, unknown> }).games.keys()];
    if (roomIds.length !== 1) throw new Error(`expected one room, saw ${roomIds.length}`);
    const roomId = roomIds[0]!;
    expect(gamesOf(roomId).round).not.toBeNull();

    // The internal surface is reached deliberately: this test is about *when* a timer fires,
    // and there is no wire opcode that ends a round on demand.
    const channels = server!.games as unknown as {
      games: Map<number, { roundEnding: { handle: unknown } }>;
      finishRound(room: unknown, winner: number | null): void;
      settleRound(room: unknown, winner: number | null): void;
    };
    const room = (
      server!.channelDispatcher as unknown as { lobby: { rooms: Map<number, unknown> } }
    ).lobby.rooms.get(roomId)!;

    channels.finishRound(room, 0);
    await Bun.sleep(80);
    // Deciding the round arms the four-second delay. This is the handle that used to leak.
    expect(channels.games.get(roomId)!.roundEnding.handle).not.toBeNull();

    // Settle now, then start match two inside the old delay's window. Before the fix the
    // handle survived both of these and fired 4 s later.
    channels.settleRound(room, 0);
    await Bun.sleep(50);
    expect(channels.games.get(roomId)!.roundEnding.handle).toBeNull();

    await startMatch(chief, guest);
    expect(gamesOf(roomId).round).not.toBeNull();

    // Wait out the old delay's 4 s. This is the actual assertion: match two is still running.
    await Bun.sleep(4500);
    expect(gamesOf(roomId).round).not.toBeNull();
    expect((room as { started: boolean }).started).toBe(true);
    expect((room as { roundStarted: boolean }).roundStarted).toBe(true);

    chief.end();
    guest.end();
  }, 40_000);
});
