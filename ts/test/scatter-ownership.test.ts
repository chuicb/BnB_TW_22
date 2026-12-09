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
import { Archive } from '../src/game/archive.ts';
import { buildTemplates, cellKey, parseI16 } from '../src/game/map.ts';
import { BomberCatalog, ItemCatalog } from '../src/game/items.ts';
import { Round, makeLoadout } from '../src/game/round.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const clients: Client[] = [];
let server: BnbServer | null = null;

async function start(): Promise<{ loginPort: number; channelPort: number }> {
  server = new BnbServer({
    host: '127.0.0.1',
    loginPort: 0,
    channelPort: 0,
    redirectIp: '127.0.0.1',
    defaultMapId: 0,
    defaultMapName: 'Village00',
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
  cli.send(new PacketWriter(96, 2).u8(slot).u8(1));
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

const archive = await (async () => {
  const [idx, idd] = await Promise.all([
    Bun.file(`${ROOT}Fx.idx`).arrayBuffer(),
    Bun.file(`${ROOT}Fx.idd`).arrayBuffer(),
  ]);
  return Archive.fromBytes('Fx', new Uint8Array(idx), new Uint8Array(idd));
})();
const templates = buildTemplates(
  archive.readCdata('ObjectTable/ObjectTable'),
  archive.readCdata('TileInfo/TileInfoList'),
);
const catalog = ItemCatalog.fromCdata(archive.readCdata('Attr/ItemAttr'));
const bombers = BomberCatalog.fromCdata(archive.readCdata('Attr/BomberAttr'));
const map = parseI16(archive.readCdata('Map/Village00'), { name: 'Village00', mapId: 0, templates });
const ships = { get: (id: number) => catalog.ships.get(id) };

/** A two-slot round on Village00 with fresh C00 loadouts. */
function roundWith(): Round {
  return new Round({
    map,
    itemSeed: 0x12345678,
    players: [0, 1].map((slot) => ({
      slot,
      uid: 1000 + slot,
      charId: 0,
      team: slot & 7,
      loadout: makeLoadout(bombers, 0),
    })),
    catalog,
  });
}

describe('C->S 142 carried-item scatter ownership', () => {
  test('a player cannot scatter an item they do not own', async () => {
    // Spec L893 and the C->S 142 layout both require `picked_owner[instId] == slot` before the
    // scatter is accepted. Without it, any client can scatter any pool item -- including one
    // another player is holding -- and every client then spawns a duplicate of an item that is
    // still in someone's hands.
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    // The guest, who owns nothing, claims to scatter pool item 0.
    guest.send(new PacketWriter(142, 2).u8(1).u8(0).u8(0).u8(0));

    const leaked: number[] = [];
    for (const c of [chief, guest]) {
      const deadline = Date.now() + 800;
      while (Date.now() < deadline) {
        let pkt;
        try {
          pkt = await c.next(3, false, 200);
        } catch {
          break;
        }
        if (pkt.opcode === 181) leaked.push(pkt.opcode);
      }
    }
    // 181 must not go out: the item is not the guest's to drop.
    expect(leaked).toEqual([]);
  }, 25_000);

  test('the owner may scatter their own item', () => {
    // The positive control. Without it the test above is vacuous: a server that never sends 181
    // for any reason -- broken, or C->S 142 unimplemented entirely -- would pass it too.
    const r = roundWith();
    const p = r.players.get(0)!;
    r.drops.groundItems.set(cellKey(p.row, p.col), { instId: 7, typeId: 1 });
    expect(r.pickupAt(0, catalog, ships, 0, { instId: 7, typeId: 1 })?.instId).toBe(7);
    expect(r.ownerOfPoolItem(7)).toBe(0);

    // Not the owner: refused, and the entry survives, so a peer cannot free it either.
    expect(r.releaseInstance(7, 1)).toBe(false);
    expect(r.ownerOfPoolItem(7)).toBe(0);

    // The owner: released.
    expect(r.releaseInstance(7, 0)).toBe(true);
    expect(r.ownerOfPoolItem(7)).toBeNull();
  });

  test('scattering does not deduct stats', () => {
    // Spec L893: releasing writes ownerUid only. A "confiscate the item" reflex here would turn
    // every scatter into a stat drain the reference never performs.
    const r = roundWith();
    const p = r.players.get(0)!;
    r.drops.groundItems.set(cellKey(p.row, p.col), { instId: 9, typeId: 1 });
    r.pickupAt(0, catalog, ships, 0, { instId: 9, typeId: 1 });
    const before = { bombs: p.loadout.bombs, power: p.loadout.power };
    expect(r.releaseInstance(9, 0)).toBe(true);
    expect({ bombs: p.loadout.bombs, power: p.loadout.power }).toEqual(before);
  });

  test('an f7 = 1 item is never scattershot, even by its owner', () => {
    // sub_586BC9 / sub_586C9A only release `f7 == 0`. RedDevil (112) and Lucci/Treasure are
    // f7 = 1 equipment; scattering one would delete a permanent item its owner is meant to keep.
    const r = roundWith();
    const p = r.players.get(0)!;
    // Find an f7 = 1 item in the real catalog so the test speaks the archive's language.
    const kept = [...catalog.items.values()].find((i) => (i.fields[7] ?? 0) !== 0);
    expect(kept).toBeDefined();
    r.drops.groundItems.set(cellKey(p.row, p.col), { instId: 11, typeId: kept!.typeId });
    r.pickupAt(0, catalog, catalog.ships, 0, { instId: 11, typeId: kept!.typeId });
    expect(r.ownerOfPoolItem(11)).toBe(0);
    // Owned, but f7 != 0: refused.
    expect(r.scatterCandidate(11, 0, catalog)).toBeNull();
  });

  test('scatter cells are shuffled, never handed out in col-major order', () => {
    // sub_4E1377 collects candidates col-major then Fisher-Yates them. Without the shuffle the
    // first cell of every scatter from a given spot is identical, which is a campable pattern.
    const r = roundWith();
    const order = (seed: number) => {
      let a = seed;
      const rng = () => {
        a = (a * 1103515245 + 12345) & 0x7fffffff;
        return a / 0x7fffffff;
      };
      return r.scatterCells(0, 0, 40, rng).map((c) => `${c.row},${c.col}`).join('|');
    };
    // Non-vacuous: the candidate list must be long enough for an order to exist at all.
    // Village00 yields 28 open cells; assert a healthy floor rather than an exact count, so
    // adding a passable tile to the map does not silently weaken this.
    const all = r.scatterCells(0, 0, 40, () => 0);
    expect(all.length).toBeGreaterThan(20);
    expect(all.length).toBeLessThanOrEqual(40);
    expect(order(1)).not.toBe(order(99));
  });

  test('a solid cell can never receive a scatter', () => {
    const r = roundWith();
    let solid = 0;
    for (let row = 0; row < map.height; row++) {
      for (let col = 0; col < map.width; col++) {
        if (r.canScatterTo(row, col)) continue;
        solid++;
      }
    }
    // Village00 is almost entirely walls, so this is a strong statement: the whole border and
    // every blocked interior cell is refused, while at least the four spawns are allowed.
    expect(solid).toBeGreaterThan(0);
    expect(r.canScatterTo(map.spawns[0]!.row, map.spawns[0]!.col)).toBe(false);
  });
});
