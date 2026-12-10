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



describe('switching to a team map', () => {
  test('team colours are clamped into the new team count, with S->C 104 before S->C 109', async () => {
    // The reference clamps on C->S 87 (emu_server.py:2228-2236): a member whose colour is outside
    // [0, teamCount) is reassigned round-robin and told via S->C 104 *before* the S->C 109 that
    // unlocks the map button. Without the clamp the client's sub_4D3B85 gets a colour index the
    // team map has no slot for.
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'mt0');
    const guest = await joinRoom(ports, 'mt1', roomNo);

    const room = [...(server!.channelDispatcher as unknown as { lobby: { all(): Room[] } }).lobby.all()][0]!;
    // Put everyone on a high colour, as an FFA map permits (0..7).
    for (const m of room.all()) m.team = 5;

    // Switch to a two-team map. mapName is what the metadata lookup keys on, so this exercises
    // the same path C->S 87 does.
    chief.send(new PacketWriter(87, 2).u16(7).u32(0));

    // Order matters: 104 (member flags, carrying the new colour) must precede 109 (the map
    // announcement that re-enables the map button). Reversed, the client draws a colour for a map
    // it has not been told about yet.
    const order: number[] = [];
    for (;;) {
      const pkt = await chief.next(3, false, 3000);
      if (pkt.opcode === 104 || pkt.opcode === 109) order.push(pkt.opcode);
      if (pkt.opcode === 109) break;
    }
    expect(order).toContain(104);
    expect(order.indexOf(104)).toBeLessThan(order.lastIndexOf(109));

    const teamOf = (slot: number) => room.memberAt(slot)?.team;
    for (const m of room.all()) expect(m.team).toBeLessThan(2);
    // Round-robin, not all-zero: two members land on different teams so the match is playable.
    expect(new Set([teamOf(0), teamOf(1)]).size).toBe(2);
    void guest;
  }, 25_000);

  test('the round-robin counter advances over members that keep their colour', async () => {
    // emu_server.py:2230 is `for idx, m in enumerate(room.members.values())`: enumerate counts every
    // member, so a member whose colour already fits still consumes a turn. An implementation that
    // only counted members it actually reassigned would give slots 1 and 2 the colours 0 and 1
    // instead of 1 and 0. Slot 0 is the positive control -- it fits, so it must keep colour 0.
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'rc0');
    const guest1 = await joinRoom(ports, 'rc1', roomNo);
    const guest2 = await joinRoom(ports, 'rc2', roomNo);
    const room = [...(server!.channelDispatcher as unknown as { lobby: { all(): Room[] } }).lobby.all()][0]!;

    room.memberAt(0)!.team = 0; // in range for a 2-team map: must not move
    room.memberAt(1)!.team = 5; // out of range
    room.memberAt(2)!.team = 5; // out of range

    chief.send(new PacketWriter(87, 2).u16(7).u32(0));
    for (;;) {
      const pkt = await chief.next(3, false, 3000);
      if (pkt.opcode === 109) break;
    }

    expect(room.memberAt(0)!.team).toBe(0);
    expect(room.memberAt(1)!.team).toBe(1); // idx 1 % 2, not 0
    expect(room.memberAt(2)!.team).toBe(0); // idx 2 % 2
    void guest1;
    void guest2;
  }, 25_000);

  test('an unknown map id or one over the player cap is refused but still answered', async () => {
    // emu_server.py:2211 gates on `map_id in self.valid_map_ids`, and :2215-2217 refuses a map the
    // room no longer fits on. In both cases the room keeps its map, yet S->C 109 still goes out --
    // the client locked its map button waiting for it (":2210 MUST always reply 109!"). Getting this
    // wrong either desyncs the button or points the room at a map id that does not exist.
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'rj0');
    await joinRoom(ports, 'rj1', roomNo);
    const room = [...(server!.channelDispatcher as unknown as { lobby: { all(): Room[] } }).lobby.all()][0]!;
    const before = { id: room.mapId, name: room.mapName };

    const mapOf109 = async () => {
      for (;;) {
        const pkt = await chief.next(3, false, 3000);
        if (pkt.opcode === 109) return new PacketReader(pkt.payload, 3).u16();
      }
    };

    // Positive control: 0 is a real id and must be adopted, so a handler that refuses everything
    // would fail here rather than passing the two rejections below by accident.
    chief.send(new PacketWriter(87, 2).u16(0).u32(0));
    expect(await mapOf109()).toBe(0);
    expect(room.mapId).toBe(0);

    // An id far outside the table. The room must keep map 0 and 109 must echo 0, not the bogus id.
    chief.send(new PacketWriter(87, 2).u16(9999).u32(0));
    expect(await mapOf109()).toBe(0);
    expect(room.mapId).toBe(0);
    expect(room.mapName).toBeDefined();

    // Over cap: id 23 (Camp06) seats four, and a room with five members no longer fits on it. The
    // update must not go out and the map must not change -- refilling past the cap is what lets a
    // fifth player reach a load screen the map cannot seat. 109 still answers.
    for (const nick of ['rj2', 'rj3', 'rj4']) await joinRoom(ports, nick, roomNo);
    expect(room.size).toBe(5);
    chief.send(new PacketWriter(87, 2).u16(23).u32(0));
    expect(await mapOf109()).toBe(0);
    expect(room.mapId).toBe(0);
    // Positive control on the same room state: a map that does seat five (id 7, Bula00) is adopted,
    // so the refusal above is the cap and not a handler that stopped responding.
    chief.send(new PacketWriter(87, 2).u16(7).u32(0));
    expect(await mapOf109()).toBe(7);
    expect(room.mapId).toBe(7);
    expect(before.name).toBeDefined();
  }, 25_000);

  test('C->S 93 refuses a MapGroup entry that has no map data', async () => {
    // ReBirthMapGroup (group 2) lists only `Tomb?` and `Cemetery?`, and neither has a `Map/`
    // archive member -- so every selection from that group is unloadable. The reference checks
    // `map_repo.get_by_name(name)` and keeps the room's map when it comes back empty
    // (emu_server.py:1373-1380); without it the room adopts a name the start path can never load
    // and the chief gets CantDecideMap for a map the client was just told to show.
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'bg0');
    await joinRoom(ports, 'bg1', roomNo);
    const room = [...(server!.channelDispatcher as unknown as { lobby: { all(): Room[] } }).lobby.all()][0]!;
    const before = room.mapName;

    // Positive control first: group 0 / sub 1 is Village05, a real map different from the room's
    // Village00, and must be adopted. A handler that rejected every hint would fail here instead
    // of passing the rejection below by doing nothing at all.
    chief.send(new PacketWriter(93, 2).u32(0).u32(1).u8(0).u32(0).u8(0).u8(1).u32(0));
    await chief.until(112, 2000).catch(() => null);
    const adopted = room.mapName;
    expect(adopted).not.toBe(before);
    expect(adopted).toBe('Village05');

    // Group 2 / sub 0 is `Tomb?`, which cannot be loaded. The room must keep whatever it has.
    room.started = false;
    chief.send(new PacketWriter(93, 2).u32(2).u32(0).u8(0).u32(0).u8(0).u8(1).u32(0));
    await chief.until(112, 2000).catch(() => null);
    expect(room.mapName).toBe(adopted);
    expect(room.mapName).not.toBe('Tomb?');
  }, 25_000);
});

describe('C->S 95 slot grid action', () => {
  test('echoes S->C 104 without writing charId or colour', async () => {
    // The reference (:1916-1930) reads `u8 slot, u8 a3, u8 a4, u16 a5` and records nothing; it
    // only echoes the authoritative slot. The handler here used to read the same bytes as
    // `slot, charId, team` and write both into the member, so a grid action silently recoloured
    // the player -- past C->S 88's team-count check, which is the only place allowed to.
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'g95a');
    await joinRoom(ports, 'g95b', roomNo);
    const room = [...(server!.channelDispatcher as unknown as { lobby: { all(): Room[] } }).lobby.all()][0]!;

    // Give the slot a distinctive charId so a write is unmistakable rather than coincidentally
    // equal to what the old layout would have stored.
    room.memberAt(0)!.charId = 3;
    const teamBefore = room.memberAt(0)!.team;

    // a3=9 and a4=5 would have been written as charId 9 and colour 5 by the old layout.
    chief.send(new PacketWriter(95, 2).u8(0).u8(9).u8(5).u16(0));
    const flags = await chief.until(104, 2000);
    expect(flags).toBeDefined();
    expect(room.memberAt(0)!.charId).toBe(3);
    expect(room.memberAt(0)!.team).toBe(teamBefore);

    // Positive control on the echo itself: the first 104 above proves the handler replies at all,
    // so "wrote nothing because it never ran" cannot pass. What must NOT happen is a write.
    //
    //
    // And the guard that matters alongside it: an empty slot is silence, not an echo for a member
    // that is not in the room. Drain first -- the 104s from the real slot are still queued and an
    // `until()` here would match one of those instead of an answer to this packet.
    while ((await chief.next(3, false, 300).catch(() => null)) !== null) {
      // drain
    }
    chief.send(new PacketWriter(95, 2).u8(6).u8(0).u8(0).u16(0));
    const silent = await chief.until(104, 800).catch(() => null);
    expect(silent).toBeNull();
  }, 25_000);
});
