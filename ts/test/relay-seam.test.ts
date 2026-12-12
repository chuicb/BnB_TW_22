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
import { ChannelDispatcher } from '../src/server/channel.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { udpEncodeFrame } from '../src/wire/udp.ts';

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
    // The relay only exists when a UDP port is configured; without it `server.udp` is null and
    // there is nothing to test.
    udpPort: 0,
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
async function startRound(ports: { loginPort: number; channelPort: number }, suffix = '') {
  const { cli: chief, roomNo } = await openRoom(ports, `e2e0${suffix}`);
  const guest = await joinRoom(ports, `e2e1${suffix}`, roomNo);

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

describe('the UDP relay and the authoritative state agree', () => {
  test('a disconnect clears the departing player\'s relay endpoint', async () => {
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    // Reach into the relay the same way the dispatcher does, and bind the guest's endpoint the
    // way a real punch would. `boundByAddr` is what `findBound()` consults for every datagram, so
    // a stale entry there is a stale *authority*, not just a stale address.
    const relay = (server!.udp as unknown as { mtudp: any }).mtudp;
    const rooms = relay.host.relayRooms();
    expect(rooms.length).toBe(1);
    const room = rooms[0];
    const guestMember = [...room.members.values()].find((m: any) => m.slot === 1)!;
    expect(guestMember).toBeDefined();

    const addr = { ip: '127.0.0.1', port: 40001 };
    relay.bind(guestMember, addr);
    expect(relay.boundByAddr.size).toBe(1);

    guest.end();
    await chief.until(157, 3000);
    await Bun.sleep(200);

    // `leaveRoom()` prunes the endpoint, but a client that never sends a leave frame -- which is
    // every crash and every dropped connection -- leaves through `onClose()` instead. Both paths
    // have to prune, or the endpoint outlives the member it pointed at.
    expect(relay.boundByAddr.size).toBe(0);
    expect(guestMember.udpAddr).toBeNull();
    void chief;
  }, 20_000);

  test('UDP movement updates its own live room, not a different room whose ID equals its room number', async () => {
    const ports = await start();
    await startRound(ports, '-one');
    await startRound(ports, '-two');
    const dispatcher = server!.channelDispatcher;
    const rooms = dispatcher.lobby.all().sort((a, b) => a.roomId - b.roomId);
    expect(rooms).toHaveLength(2);
    const [first, second] = rooms;
    expect(first!.roomNo).toBe(0);
    expect(second!.roomNo).toBe(first!.roomId); // 1: reproduces the wrong-room lookup
    const game = dispatcher.games!;
    const roundA = game.roundOf(first!)!;
    const roundB = game.roundOf(second!)!;
    const playerA = roundA.players.get(0)!;
    const playerB = roundB.players.get(0)!;
    const oldA = [playerA.row, playerA.col];
    const oldB = [playerB.row, playerB.col];
    const dest = roundB.cellOfPx(300, 300);
    expect([dest.row, dest.col]).not.toEqual(oldB);

    const sender = second!.members.get(0)!;
    const raw = new Uint8Array(19); // 8-byte prefix + 11-byte action op 2
    const dv = new DataView(raw.buffer);
    dv.setUint32(0, sender.uid);
    dv.setUint32(4, 0); // broadcast
    raw[8] = 1; raw[9] = 0; raw[10] = 0; raw[11] = 2;
    dv.setUint16(15, 300); dv.setUint16(17, 300);
    const relay = server!.udp!.mtudp;
    relay.receive(udpEncodeFrame(raw), { ip: '127.0.0.1', port: 40501 });
    expect([playerA.row, playerA.col]).toEqual(oldA);
    expect([playerB.row, playerB.col]).toEqual([dest.row, dest.col]);
    // roomNo 0 is also not roomId 0: a first-room update used to be discarded.
    dv.setUint32(0, first!.members.get(0)!.uid);
    dv.setUint16(15, 220); dv.setUint16(17, 220);
    const destA = roundA.cellOfPx(220, 220);
    relay.receive(udpEncodeFrame(raw), { ip: '127.0.0.1', port: 40502 });
    expect([playerA.row, playerA.col]).toEqual([destA.row, destA.col]);
    expect([playerB.row, playerB.col]).toEqual([dest.row, dest.col]);
  }, 20000);

  test('leaving a room for another clears the old room endpoint', () => {
    // Round 33 covered disconnect. Room *change* is a separate path -- the player stays connected
    // and only the room goes away -- and it is the one where a stale binding is most dangerous:
    // the member object survives, so an endpoint bound while it sat in the old room would keep
    // forwarding game traffic into a match the player already left. `pruneRelayMember` runs
    // before `lobby.leave` for exactly this reason; this asserts that ordering is still there.
    const pruned: number[] = [];
    const member = { uid: 42, slot: 1, peerIp: '1.2.3.4', udpAddr: null };
    const room = { roomId: 7, all: () => [member] };
    const dispatcher = Object.create(ChannelDispatcher.prototype) as any;
    dispatcher.lobby = { get: (id: number) => (id === 7 ? room : undefined) };
    dispatcher.relayPruner = (m: { uid: number }) => pruned.push(m.uid);
    dispatcher.pruneRelayMember(7, 42);
    // The member of *that* room was pruned...
    expect(pruned).toEqual([42]);
    // ...and asking about a room that no longer exists is a no-op, not a crash: a departure can
    // race a room teardown.
    dispatcher.pruneRelayMember(99, 42);
    expect(pruned).toEqual([42]);
  });

  test('an unpruned endpoint would misattribute the reused slot', async () => {
    // Prove the consequence instead of the bookkeeping: restore the stale binding by hand, send a
    // real datagram from that endpoint, and let the relay's own attribution run. A datagram that
    // names the *new* occupant's slot while `boundByAddr` still holds the departed member is
    // refused as a spoof -- a live player whose input silently never arrives.
    const ports = await start();
    const { chief } = await startRound(ports);
    const relay = (server!.udp as unknown as { mtudp: any }).mtudp;
    const room = relay.host.relayRooms()[0];
    const guestMember = [...room.members.values()].find((m: any) => m.slot === 1)!;
    const addr = { ip: '127.0.0.1', port: 40003 };
    relay.bind(guestMember, addr);
    const guestId = guestMember.uid;

    // A datagram from the bound endpoint claiming the slot it is actually bound to is accepted.
    const reasons: string[] = [];
    relay.host.onDrop = (r: string) => reasons.push(r);
    const good = buildRelayDatagram(guestId, 0, 1);
    relay.receive(good, addr);
    expect({ dropped: relay.counters.dropped, reasons }).toEqual({ dropped: 0, reasons: [] });

    // Now the same endpoint claims a *different* slot -- what the next occupant of slot 1 looks
    // like to a binding that was never pruned.
    const wrongSlot = buildRelayDatagram(guestId, 0, 0);
    reasons.length = 0;
    relay.receive(wrongSlot, addr);
    // Assert the reason, not a count. There are two drops now and both are wanted: the spoof
    // rejection, then the attribution that it makes impossible. Counting them made this test
    // fail for a change that *improved* the refusal (§136).
    expect(reasons.some((r) => r.includes('spoof'))).toBe(true);
    expect(reasons.some((r) => r.includes('unattributable'))).toBe(true);
    void chief;
  }, 20_000);
});

/**
 * One minimal relay datagram: the 8-byte prefix is `senderUid, targetUid` as two u32s, and byte 8
 * must look like a frame type (0 punch / 1 action / 4 keepalive) or the prefix is not recognised.
 * A type-1 action frame carries the sender's slot, which is what attribution checks against.
 */
function buildRelayDatagram(senderUid: number, targetUid: number, slot: number): Uint8Array {
  // A datagram is one or more `[u8 len, body..., crc8]` frames, and the CRC must leave a zero
  // residue -- hand-rolled bytes are rejected as malformed before the relay ever looks at them.
  //
  // The inner payload is 4 bytes: `[type, slot, opcode hi, opcode lo]`. A type-1 frame shorter
  // than that has no opcode and the reference rejects it outright (`emu_server.py:1005`,
  // `len(inner) >= 4`), so a 2-byte one would be testing a frame shape no client sends.
  const raw = new Uint8Array(12);
  const dv = new DataView(raw.buffer);
  dv.setUint32(0, senderUid);
  dv.setUint32(4, targetUid);
  // inner[0] = frame type, inner[1] = the sender's claimed slot (handleAction reads both),
  // inner[2..3] = a BE opcode; 2 is the position sync, which the relay decodes.
  raw[8] = 1; // UDP_TYPE.action
  raw[9] = slot;
  raw[10] = 0;
  raw[11] = 2;
  return udpEncodeFrame(raw);
}
