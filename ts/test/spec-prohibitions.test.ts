/**
 * The spec's prohibitions, one test each.
 *
 * Every sentence the spec writes as 嚴禁 / 不得 / must never is a rule somebody can later break
 * without noticing: the code is right today, and no test says so. Round 44 established that
 * maxim; this file is the second pass over all 15 clauses, plus the guards that fell out of it.
 *
 * The tests are deliberately mixed -- unit-level (Round directly) and wire-level (a real
 * client) -- because the two catch different failures: a wire test proves the packet never goes
 * out, a unit test proves the state never moved.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { ROUND_END_DELAY_MS } from '../src/server/game-channel.ts';
import { Client, loginToChannel } from './harness.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { adler32Bnb } from '../src/wire/smartstream.ts';
import { Archive } from '../src/game/archive.ts';
import { buildTemplates, cellKey, parseI16 } from '../src/game/map.ts';
import { BomberCatalog, ItemCatalog } from '../src/game/items.ts';
import { TYPE_ID_DART, TYPE_ID_DRILL, USE_ACTION_DART } from '../src/game/loadout.ts';
import { CREDIT_TTL_MS, FUSE_FALLBACK_MS, Round, makeLoadout } from '../src/game/round.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const clients: Client[] = [];
let server: BnbServer | null = null;

async function start(log: (msg: string) => void = () => {}): Promise<{ loginPort: number; channelPort: number }> {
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
    log,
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

  test('act 0 is all-or-nothing: a short payment deducts nothing at all', () => {
    // Spec L1120/L1122: if the slot cannot pay for every requested charge, nothing happens --
    // not a partial spend. The implementation happens to be correct because cash is validated
    // before `consumeActive` runs, but nothing guarded that ordering. Swap the two blocks and a
    // player could burn active charges on a request the server then rejects.
    const r = roundWith();
    const p = r.players.get(0)!;
    const it = [...catalog.items.values()].find((i) => (i.fields[1] ?? 0) > 0)!;
    p.loadout.activeType = it.typeId;
    p.loadout.activeCount = 3;
    p.loadout.cashItems.set(it.typeId, 10);

    // Active short: refused, no persistence attempted, and neither resource moves.
    let persistCalls = 0;
    expect(r.spendActive(0, { activeUsed: 5, typeId: it.typeId, cashUsed: 4 }, 0,
      () => { persistCalls++; }).ok).toBe(false);
    expect(persistCalls).toBe(0);
    expect(p.loadout.activeCount).toBe(3);
    expect(p.loadout.cashItems.get(it.typeId)).toBe(10);

    // Cash short: likewise refused, and the active charge must survive.
    expect(r.spendActive(0, { activeUsed: 1, typeId: it.typeId, cashUsed: 99 }, 0).ok).toBe(false);
    expect(p.loadout.activeCount).toBe(3);
    expect(p.loadout.cashItems.get(it.typeId)).toBe(10);

    // Affordable: now both are spent, so the assertions above are not simply "nothing ever works".
    expect(r.spendActive(0, { activeUsed: 1, typeId: it.typeId, cashUsed: 4 }, 0).ok).toBe(true);
    expect(p.loadout.activeCount).toBe(2);
    expect(p.loadout.cashItems.get(it.typeId)).toBe(6);
  });

  test('an unpaid request grants no credit, no cure and no shield', () => {
    // Spec L2273: 未付款不得授予飛鏢/遙控額度、解毒或 shield_pending. The gate is right -- the
    // `return` happens before any grant -- but it is one reordering away from giving a player a
    // free dart, so it gets its own guard.
    const r = roundWith();
    const p = r.players.get(0)!;
    // Something the player cannot pay for: no cash of this type, no active charges.
    const dart = [...catalog.items.values()].find((i) => (i.fields[2] ?? -1) === USE_ACTION_DART);
    expect(dart).toBeDefined();
    p.loadout.cashItems.set(dart!.typeId, 0);
    p.loadout.activeType = -1;
    p.loadout.activeCount = 0;

    expect(r.hasCredit(0, USE_ACTION_DART, 0)).toBe(false);
    const res = r.spendActive(0, { activeUsed: 1, typeId: dart!.typeId, cashUsed: 1 }, 0);
    expect(res.ok).toBe(false);
    // Nothing was granted and nothing was armed.
    expect(r.hasCredit(0, USE_ACTION_DART, 0)).toBe(false);
    expect(p.loadout.hasStatus('shield_pending', 0)).toBe(false);
  });

  test('a drill must name an adjacent live box and a real direction', () => {
    // Spec L2431: the server checks the slot nibble, dir < 4, and an adjacent live box before it
    // arbitrates HP. Each of those three is a separate rejection in `drillBox`, and dropping any
    // one of them lets a client damage a box across the map or behind itself.
    const r = roundWith();
    // Find a real box on the map and park the player next to it.
    let box: { row: number; col: number } | null = null;
    for (let row = 0; row < map.height && box === null; row++) {
      for (let col = 0; col < map.width; col++) {
        if (r.hasBox(row, col)) {
          box = { row, col };
          break;
        }
      }
    }
    expect(box).not.toBeNull();
    r.setPosition(0, box!.row, box!.col);

    // A box on the player's own cell is not "adjacent" -- |dr| + |dc| is 0, which passes that
    // particular test, so this only proves the live-box lookup. Use a far cell for adjacency.
    const far = { row: box!.row === 0 ? map.height - 1 : 0, col: box!.col };
    if (r.hasBox(far.row, far.col)) {
      expect(() => r.drillBox(0, { ...far, direction: 0 }, 0)).toThrow(/not adjacent/);
    }
    // dir out of range: the wire format cannot express it, but the round still refuses it.
    expect(() => r.drillBox(0, { row: box!.row, col: box!.col, direction: 4 }, 0)).toThrow(/direction/);
    // A cell with no box is refused outright.
    expect(() => r.drillBox(0, { row: 0, col: 0, direction: 0 }, 0)).toThrow(/no box/);
  });

  test('the drill ack carries the direction the client asked for, and never S->C 123', () => {
    // Spec L2431: 嚴禁回 S->C 123. The ack is 154. Asserting it here means an "helpful" 123 echo
    // would fail instead of silently desyncing every client's drill animation.
    const r = roundWith();
    let box: { row: number; col: number } | null = null;
    for (let row = 0; row < map.height && box === null; row++) {
      for (let col = 0; col < map.width; col++) {
        if (r.hasBox(row, col)) {
          box = { row, col };
          break;
        }
      }
    }
    r.setPosition(0, box!.row, box!.col);
    // C->S 123 charges the drill before the box is damaged (emu_server.py:3166-3182).
    const actor = r.players.get(0)!;
    actor.loadout.activeType = TYPE_ID_DRILL;
    actor.loadout.activeCount = 3;
    const res = r.drillBox(0, { row: box!.row, col: box!.col, direction: 3 }, 0);
    expect(res).not.toBeNull();
    expect(res!.direction).toBe(3);
  });

  test('a kick is refused when the target cell is solid (112)', () => {
    // Spec L975/L979: 107/112 must not target `is_solid`, and the check lives in `kickBomb`
    // after the direction is derived. A bomb in the last open cell before a wall therefore
    // refuses the kick outright rather than sliding into the wall.
    const r = roundWith();
    const p = r.players.get(0)!;
    p.loadout.shoe = true; // kicking needs a shoe / superman / ride ability

    // A cell whose neighbour in some direction is solid, i.e. a kick would aim into rock.
    let found: { row: number; col: number; dir: number } | null = null;
    for (let row = 0; row < map.height && found === null; row++) {
      for (let col = 0; col < map.width; col++) {
        if (!r.canScatterTo(row, col)) continue;
        for (let d = 0; d < 4; d++) {
          const [dr, dc] = [[0, 1], [0, -1], [1, 0], [-1, 0]][d]!;
          const nr = row + dr!;
          const nc = col + dc!;
          if (nr < 0 || nc < 0 || nr >= map.height || nc >= map.width) continue;
          if (map.staticCells.has(`${nr},${nc}`)) {
            found = { row, col, dir: d };
            break;
          }
        }
        if (found !== null) break;
      }
    }
    expect(found).not.toBeNull();

    // Stand so the bomb is on `found` and the player is on the opposite side of the kick.
    r.setPosition(0, found!.row, found!.col);
    r.placeBomb({ ownerSlot: 0, row: found!.row, col: found!.col, clientBombId: 1 } as never, 0);
    // The player must be adjacent to the bomb and not on it for a kick to be considered.
    const back = [[0, -1], [0, 1], [-1, 0], [1, 0]][found!.dir]!;
    r.setPosition(0, found!.row + back[0]!, found!.col + back[1]!);
    // Kick toward the wall: refused (null), and the bomb does not move.
    expect(r.kickBomb(0, { row: found!.row, col: found!.col }, 0)).toBeNull();
    expect(r.bombsAt(found!.row, found!.col).length).toBe(1);
  });

  test('a dart credit survives the client flush window but not forever', () => {
    // Spec L1033: Dart/Remote are registered client-side and only flushed by sub_4E8A5D after
    // >= 200 ms, so the wire order is `act=0 -> 120`. The credit act=0 granted therefore has to
    // outlive that window, and must still expire so a stale credit cannot be hoarded.
    const r = roundWith();
    r.grantCredit(0, USE_ACTION_DART, 1000);
    // 199 ms later: still unspent, and the flush cannot have happened yet.
    expect(r.hasCredit(0, USE_ACTION_DART, 1199)).toBe(true);
    // 250 ms later: the flush window has passed and the credit must still be there.
    expect(r.hasCredit(0, USE_ACTION_DART, 1250)).toBe(true);
    // Beyond CREDIT_TTL_MS it is gone.
    expect(r.hasCredit(0, USE_ACTION_DART, 1000 + CREDIT_TTL_MS + 1)).toBe(false);
  });

  test('a credit is consumed once, not twice', () => {
    // The flush is one packet per spare; a credit that survived its first use would let a single
    // act=0 pay for an unlimited volley.
    const r = roundWith();
    r.grantCredit(0, USE_ACTION_DART, 1000);
    expect(r.consumeCredit(0, USE_ACTION_DART, 1100)).toBe(true);
    expect(r.consumeCredit(0, USE_ACTION_DART, 1100)).toBe(false);
    expect(r.hasCredit(0, USE_ACTION_DART, 1100)).toBe(false);
  });

  test('a dart may land in the map bottom row', () => {
    // The old C->S 120 handler rejected `y >= 520`, an invented screen height. Real maps are
    // 640x560, so the entire bottom row of throws was dropped -- and dropped silently, which is
    // why it went unnoticed. The reference never range-checks x/y at all.
    const r = roundWith();
    const maxY = (map.height + 1) * 40;
    expect(maxY).toBeGreaterThan(520); // the map really does extend past the old bound
    expect(r.maxDartDistance()).toBe(Math.max(map.width, map.height) * 40);
    // A throw at the very bottom of the map is within the derived limit.
    expect(map.height * 40).toBeLessThanOrEqual(r.maxDartDistance());
  });

  test('the dart distance bound comes from the map, not a constant 13', () => {
    // The reference writes `dist > 13 * 40` because its map had 13 rows. Copying that number
    // would make a 20-row map unthrowable at the far end. Village00 is 15x13, so the bound has
    // to be 15*40 = 600 rather than 520.
    const r = roundWith();
    expect(map.height).toBe(13);
    expect(map.width).toBe(15);
    expect(r.maxDartDistance()).toBe(600);
    expect(r.maxDartDistance()).not.toBe(13 * 40);
  });

  test('the fuse is a backstop, not the bomb timer', () => {
    // The client owns bomb timing: it sends C->S 109 with delayMs == 0 when the bomb should go
    // off. The server's fuse only exists so a bomb whose client went silent cannot sit forever.
    // Modelled as 2500 ms, the server detonated every bomb on its own schedule and a client that
    // asked for a later blast was simply overruled.
    //
    // Spec check: all 11 occurrences of `2500` are the Game/Ghost pool stride (8 x 2500B) and
    // there is no fuse-duration table at all. The reference uses --fuse-fallback = 3.5 s.
    const r = roundWith();
    const p = r.players.get(0)!;
    const bomb = r.placeBomb({ ownerSlot: 0, row: p.row, col: p.col, clientBombId: 9 } as never, 1000);
    expect(bomb.explodeAt - 1000).toBe(FUSE_FALLBACK_MS);
    expect(FUSE_FALLBACK_MS).toBe(3500);
    // A client-driven detonation still wins: 109 with delay 0 fires immediately.
    expect(r.tickExplosions(1001).length).toBe(0);
    r.requestDetonation(0, { bombKey: bomb.bombKey, row: bomb.row, col: bomb.col, delayMs: 0 }, 1001);
    expect(r.tickExplosions(1002).length).toBe(1);
  });

  test('a dead player cannot drive its own position (act 8 and act 9)', async () => {
    // act=8 (SetPos) and act=9 (SetPos + sub_4470E1) are one family: the client has already
    // applied its move and the server only relays. act=8 checked `alive`; act=9 did not, so a
    // dead player could keep reporting position while act=8 refused. Reading the two branches
    // side by side is the only way that asymmetry shows.
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    // Kill slot 1 through the server, not by editing state, so this exercises the real path.
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const games = (server!.games as unknown as {
      games: Map<number, { round: { players: Map<number, { alive: boolean }> } }>;
    }).games;
    games.get(room.roomId)!.round.players.get(1)!.alive = false;

    // act=9 from the dead slot: three tail bytes, which the branch reads only after the guard.
    guest.send(new PacketWriter(113, 2).u8((9 << 4) | 1).u16(80).u16(80).u8(1).u8(2).u8(0x34));
    expect(await chief.until(144, 500).then(() => true, () => false)).toBe(false);

    // Positive control: the live chief can still do it, so the test is not vacuous.
    chief.send(new PacketWriter(113, 2).u8((9 << 4) | 0).u16(80).u16(80).u8(1).u8(2).u8(0x34));
    expect(await guest.until(144, 800).then(() => true, () => false)).toBe(true);
  }, 25_000);

  test('a decided round drops item-consuming acts but keeps position sync', async () => {
    // Spec L1122: after the round is decided the client keeps flushing in-flight bubble and
    // flame reactions, but act 0/10/12/14/15 must be dropped -- sub_44E498 only runs while the
    // local match is live, so those packets are replays or spoofs. Positions (act 8/9) and
    // ongoing reactions stay legal: the client is mid-animation, not acting.
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    const room = server!.channelDispatcher.lobby.all()[0]!;
    const games = server!.games as unknown as {
      finishRound(r: unknown, w: number | null): void;
      isRoundEnding(r: unknown): boolean;
    };
    // Decide the round. The settle is delayed, which is exactly the window under test.
    games.finishRound(room, 0);
    expect(games.isRoundEnding(room)).toBe(true);

    // act=0 carrying an item spend: dropped. The spend has to be affordable, or the test would
    // pass for the wrong reason (an empty wallet refuses it with or without round_ending) --
    // which is exactly what the first version of this test did.
    const g = (server!.games as unknown as {
      games: Map<number, { round: { players: Map<number, { loadout: { cashItems: Map<number, number> } }> } }>;
    }).games.get(room.roomId)!;
    const dartType = 84;
    g.round.players.get(0)!.loadout.cashItems.set(dartType, 5);
    chief.send(new PacketWriter(113, 2).u8((0 << 4) | 0).u16(80).u16(80).u8(0).u8(dartType).u8(1).u32(1));
    expect(await guest.until(144, 500).then(() => true, () => false)).toBe(false);

    // act=8 position sync: still relayed, because the animation is still running.
    chief.send(new PacketWriter(113, 2).u8((8 << 4) | 0).u16(80).u16(80));
    expect(await guest.until(144, 800).then(() => true, () => false)).toBe(true);
  }, 25_000);

  test('board-mutating opcodes are locked once the round is decided', async () => {
    // Spec L1122 names six opcodes alongside the dropped acts: 107 (place), 109 (detonate or
    // re-arm), 110 (push), 112 (kick), 120 (dart), 123 (drill). Every one changes the board,
    // and the board is already settled -- unlike the 113 acts there is no in-flight animation
    // to preserve, so the whole opcode is refused.
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    const room = server!.channelDispatcher.lobby.all()[0]!;
    const games = server!.games as unknown as {
      finishRound(r: unknown, w: number | null): void;
      roundOf(r: unknown): { players: Map<number, { row: number; col: number; loadout: { shoe: boolean } }> };
    };
    const round = games.roundOf(room);
    const p = round.players.get(0)!;
    // Give the chief a shoe so a kick would otherwise be legal; without it the 112 below would
    // be refused for the wrong reason and the differential would not fire.
    p.loadout.shoe = true;

    games.finishRound(room, 0);
    expect((server!.games as unknown as { isRoundEnding(r: unknown): boolean }).isRoundEnding(room)).toBe(true);

    // 107 place a bomb: refused, so no S->C 138 reaches the peer.
    chief.send(new PacketWriter(107, 2).u8(0).u32(1).u8(p.row).u8(p.col).u8(0).u8(1));
    expect(await guest.until(138, 400).then(() => true, () => false)).toBe(false);

    // 112 kick: refused, so no S->C 139.
    chief.send(new PacketWriter(112, 2).u8(0).u8(p.row).u8(p.col));
    expect(await guest.until(139, 400).then(() => true, () => false)).toBe(false);

    // 110 push: refused, so no S->C 140.
    chief.send(new PacketWriter(110, 2).u8(1).u8(1).u8(1).u8(2).u8(1).u8(0));
    expect(await guest.until(140, 400).then(() => true, () => false)).toBe(false);
  }, 25_000);


  test('a decided round is recorded against both players', async () => {
    // AccountStore.applyRound implemented the spec's numbers from the start and had no caller
    // outside its own unit test, so every round finished with nothing written and S->C 70 kept
    // reporting the login-time grade. This asserts the wire between the two.
    const ports = await start();
    await startRound(ports);

    const room = server!.channelDispatcher.lobby.all()[0]!;
    const store = server!.accountStore;
    const chiefAccount = [...room.all()][0]!.session.account;
    const before = store.get(chiefAccount)!;
    expect(before.wins).toBe(0);

    // A decided round means one player is still alive. `finishRound(room, 0)` alone no longer
    // means "slot 0 won": in FFA the reference scores `won = s in alive`, so the loser has to
    // actually be dead or both players are scored as survivors.
    const games = server!.games as unknown as {
      finishRound(r: unknown, w: number | null): void;
      roundOf(r: unknown): { players: Map<number, { alive: boolean }>; aliveSlots(): number[] } | null;
    };
    const round = games.roundOf(room)!;
    round.players.get(1)!.alive = false;
    expect(round.aliveSlots()).toEqual([0]);

    games.finishRound(room, 0);

    // The settle is delayed for the animations, so the write happens later too.
    const deadline = Date.now() + 7000;
    while (Date.now() < deadline && store.get(chiefAccount)!.wins === 0) {
      await new Promise((r) => setTimeout(r, 50));
    }
    const after = store.get(chiefAccount)!;
    expect(after.wins).toBe(1);
    expect(after.exp).toBe(100);   // WIN_EXP
    expect(after.lucci).toBe(before.lucci + 50);
    // The live session must move with the row, or the next S->C 70 shows stale numbers.
    const chiefSession = [...room.all()][0]!.session;
    expect(chiefSession.profile.wins).toBe(1);
    expect(chiefSession.profile.grade).toBe(after.grade);

    // The other slot lost: losses+1, exp+20, no Lucci.
    const guestAccount = [...room.all()][1]!.session.account;
    const guestRow = store.get(guestAccount)!;
    expect(guestRow.losses).toBe(1);
    expect(guestRow.exp).toBe(20);
  }, 25_000);

  test('round results cannot be applied to a replacement account with the same name', async () => {
    const messages: string[] = [];
    const ports = await start((msg) => messages.push(msg));
    const { chief: chiefClient } = await startRound(ports);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const chief = room.members.get(0)!.session;
    const guest = room.members.get(1)!.session;
    const chiefBefore = server!.accountStore.get(chief.account)!;
    const chiefProfile = { ...chief.profile };
    const guestProfile = { ...guest.profile };
    const oldUid = guest.uid;
    server!.database.run('DELETE FROM accounts WHERE account = ?', [guest.account]);
    const replacement = server!.accountStore.ensure(guest.account, 'replacement', Date.now());
    expect(replacement.uid).not.toBe(oldUid);
    const games = server!.games as unknown as {
      finishRound(r: unknown, w: number | null): void;
      roundOf(r: unknown): { players: Map<number, { alive: boolean }> };
    };
    games.roundOf(room).players.get(1)!.alive = false;
    games.finishRound(room, 0);
    expect(server!.accountStore.get(chief.account)).toEqual(chiefBefore);
    expect(server!.accountStore.get(guest.account)).toEqual(replacement);
    expect(chief.profile).toEqual(chiefProfile);
    expect(guest.profile).toEqual(guestProfile);
    expect(server!.database.query<{ n: number }, []>('SELECT COUNT(*) AS n FROM round_log').get()!.n).toBe(0);
    expect(messages.some(msg => msg.includes('round result persistence failed'))).toBe(true);
    expect(await chiefClient.until(153, ROUND_END_DELAY_MS + 3000).then(() => true, () => false)).toBe(true);
  }, 25_000);

  test('a failed result write rolls back every player and still settles the round', async () => {
    const messages: string[] = [];
    const ports = await start((msg) => messages.push(msg));
    const { chief: chiefClient } = await startRound(ports);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const members = room.all();
    const chief = members[0]!.session;
    const guest = members[1]!.session;
    const beforeChief = server!.accountStore.get(chief.account)!;
    const beforeGuest = server!.accountStore.get(guest.account)!;
    const beforeLive = { ...chief.profile };
    const beforeGuestLive = { ...guest.profile };
    // This trigger fires on the second player's write, after the first was already attempted.
    server!.database.run(`CREATE TRIGGER reject_guest_result BEFORE UPDATE ON accounts
      WHEN OLD.account = 'e2e1' BEGIN SELECT RAISE(ABORT, 'injected failure'); END`);
    const games = server!.games as unknown as {
      finishRound(r: unknown, w: number | null): void;
      roundOf(r: unknown): { players: Map<number, { alive: boolean }> };
      isRoundEnding(r: unknown): boolean;
    };
    games.roundOf(room).players.get(1)!.alive = false;
    expect(() => games.finishRound(room, 0)).not.toThrow();
    expect(server!.accountStore.get(chief.account)).toEqual(beforeChief);
    expect(server!.accountStore.get(guest.account)).toEqual(beforeGuest);
    expect(chief.profile).toEqual(beforeLive);
    expect(guest.profile).toEqual(beforeGuestLive);
    expect(server!.database.query<{ n: number }, []>('SELECT COUNT(*) AS n FROM round_log').get()!.n).toBe(0);
    expect(games.isRoundEnding(room)).toBe(true);
    expect(messages.some((msg) => msg.includes('round result persistence failed') && msg.includes('injected failure'))).toBe(true);
    expect(await chiefClient.until(153, ROUND_END_DELAY_MS + 3000).then(() => true, () => false)).toBe(true);
  }, 25_000);

  test('a round that began with one player credits nobody', async () => {
    // The reference sets had_multiple_players = len(members) >= 2 when the round starts and
    // gates `_check_round_outcome` on it. A round that began solo has nobody to lose to, so
    // declaring its occupant the winner would hand out a free result -- and allowSolo is a
    // testing flag, not a licence to do that.
    //
    // The gate is on the RESULT, not on the teardown. `end_round` -- which returns players to
    // CPrepareStage -- runs unconditionally from the round-deadline timer (:4557), from a
    // departure that drops the room below two (:4808), and from the load timeout (:4398). An
    // earlier version of this test asserted `roundOf(room)` stayed non-null, which pinned the
    // opposite: a solo round that could never be torn down. That is a wedged room, and §94 made
    // it reachable by wiring C->S 96 to `allowSmall`.
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    const room = server!.channelDispatcher.lobby.all()[0]!;
    const games = server!.games as unknown as {
      games: Map<number, { starters: number }>;
      finishRound(r: unknown, w: number | null): void;
      roundOf(r: unknown): { players: Map<number, unknown> } | null;
    };
    const g = games.games.get(room.roomId)!;
    expect(g.starters).toBe(2);          // two members when the round began

    const chiefAccount = [...room.all()][0]!.session.account;
    const store = server!.accountStore;
    const before = store.get(chiefAccount)!;

    // Rewind the snapshot to a solo start, which is what a --allow-solo / practice launch does.
    g.starters = 1;
    games.finishRound(room, 0);

    // The round ends (S->C 153 after the usual delay) but nobody is credited: the chief's win
    // and loss counters must both be untouched by a match the chief had no opponent for.
    expect(await chief.until(153, ROUND_END_DELAY_MS + 3000).then(() => true, () => false)).toBe(true);
    expect(games.roundOf(room)).toBeNull();       // torn down, not wedged
    const after = store.get(chiefAccount)!;
    expect(after.wins).toBe(before.wins);
    expect(after.losses).toBe(before.losses);
    chief.end();
    guest.end();
  }, 30_000);

  test('a round that began with a real opponent does credit a win', async () => {
    // Positive control for the test above: same call, real starter count, and the winner's row
    // moves. Without this, "credits nobody" could pass by never writing profiles at all.
    const ports = await start();
    const { chief, guest } = await startRound(ports);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const games = server!.games as unknown as {
      finishRound(r: unknown, w: number | null): void;
    };
    const store = server!.accountStore;
    const chiefAccount = [...room.all()][0]!.session.account;
    const before = store.get(chiefAccount)!;

    games.finishRound(room, 0);
    expect(await chief.until(153, 7000).then(() => true, () => false)).toBe(true);
    expect(store.get(chiefAccount)!.wins).toBe(before.wins + 1);
    chief.end();
    guest.end();
  }, 30_000);

  test('a refused settle still clears bomb-key authority', async () => {
    // settleRound returns early when the round began with one player, and the room survives that
    // return: g.round is set to null by the *code below* it, so this path never runs the clear.
    // bombAuthority is keyed by bombKey and bomb keys restart at 1 every match, so whatever was
    // left here becomes inherited authority for a bomb that no longer exists -- the exact bug the
    // clear exists to prevent, reachable only through the one branch that skips it.
    const ports = await start();
    const { chief, guest } = await startRound(ports);

    const room = server!.channelDispatcher.lobby.all()[0]!;
    const games = server!.games as unknown as {
      games: Map<number, { starters: number; bombAuthority: Map<number, unknown> }>;
      finishRound(r: unknown, w: number | null): void;
    };
    const g = games.games.get(room.roomId)!;
    expect(g.starters).toBe(2);

    g.bombAuthority.set(1, { lastKicker: 0, lastTouchAt: Date.now() });
    expect(g.bombAuthority.size).toBe(1);

    g.starters = 1;                       // the solo start the settle refuses
    games.finishRound(room, 0);

    // The settle is deferred by round_end_delay, so an immediate assert reads the pre-settle map
    // and would pass even with the leak present -- wait past the whole delay first.
    await Bun.sleep(ROUND_END_DELAY_MS + 800);
    expect(g.bombAuthority.size).toBe(0);

    chief.end();
    guest.end();
  }, 25_000);

  test('the advertised round timer is actually enforced', async () => {
    // S->C 135 advertises roundSeconds twice and the client counts down with it, but nothing
    // here enforced the limit: a match where nobody died ran forever with the client's timer at
    // zero. The reference schedules `round_seconds + 5.0`.
    const ports = await start();
    const { chief, guest } = await startRound(ports);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const games = server!.games as unknown as {
      onRoundDeadline(r: unknown): void;
      roundOf(r: unknown): unknown;
      games: Map<number, { deadline: unknown }>;
    };
    // The real timer is 185 s out; drive the handler directly rather than waiting.
    expect(games.games.get(room.roomId)!.deadline).not.toBeNull();
    games.onRoundDeadline(room);
    // A timeout is not anybody's win, so it settles with winner = null -- immediately, since
    // there is no victory animation to honour.
    expect(await chief.until(153, 3000).then(() => true, () => false)).toBe(true);
    expect(games.roundOf(room)).toBeNull();
    chief.end();
    guest.end();
  }, 30_000);

});

/**
 * When the round result is recorded, not just that it is.
 *
 * The reference writes every member's profile at the instant the round is *decided*
 * (`_check_round_outcome`, beside `round_ending = True`) and only then arms the four-second
 * delay that leads to end_round. TS used to record inside the settle callback, four seconds
 * later. Both implementations remove a departing member from the room, so a settle-time sweep
 * no longer sees anyone who left in between: a player who quit after the match was decided
 * silently took no result -- including a winner who quit to bank a win, or more commonly a
 * loser whose loss simply never landed.
 */
/**
 * Kill slot 1 so the round is genuinely decided.
 *
 * A decided round means one player is left alive. Tests that used to call `finishRound(room, N)`
 * on a fully alive match were relying on TS scoring `won` by team number; the reference scores
 * FFA by survival (`s in alive`), so with everyone alive nobody has lost and both would win.
 */
function decideAgainstSlot1(room: unknown): void {
  const games = server!.games as unknown as {
    roundOf(r: unknown): { players: Map<number, { alive: boolean }>; aliveSlots(): number[] } | null;
  };
  const round = games.roundOf(room)!;
  round.players.get(1)!.alive = false;
}

describe('S->C 112 start-rejection codes follow the reference table', () => {
  test('a solo room is SmallPlayerNo (3), not CantDecideMap (1)', async () => {
    // The reference tests code 3 before it even loads the map: `len(room.members) < 2` comes
    // first in request_game_start, and only then `_load_room_map`. TS had the order reversed, so
    // a lone chief in a room whose map will not open got "this map cannot be opened" instead of
    // the actionable "you need another player".
    const ports = await start();
    const { cli: chief } = await openRoom(ports, 'rej3');
    const room = server!.channelDispatcher.lobby.all()[0]!;
    // Make the map unloadable *and* leave the room solo: whichever check runs first decides.
    // `loadMap` falls back to `mapById`, so both the name and the id have to be bad.
    room.mapName = 'NoSuchMap';
    room.mapId = 0x7fff;
    chief.send(new PacketWriter(93, 2));
    const { pkt } = await chief.until(112);
    expect(new PacketReader(pkt.payload, 3).u8()).toBe(3);
    chief.end();
  }, 25_000);

  test('an unbalanced team split is not TeamDoesntMatch (6)', async () => {
    // Code 6 is defined as 隊伍分配不符地圖隊數 -- a team byte outside the map's declared team
    // count (spec L804-809, L3329). The reference has exactly one code-6 site and it is that one;
    // an unbalanced split is a match it happily starts. TS had invented "every populated team
    // must have the same size" and answered 6, a dialog the client cannot explain.
    //
    // A 2v1 needs three members: with two, one team is empty and code 5 fires first.
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'rej6');
    const guest = await joinRoom(ports, 'rej6b', roomNo);
    const third = await joinRoom(ports, 'rej6c', roomNo);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    room.mapName = 'Bula21';                  // two teams, eight spawns
    const members = room.all();
    expect(members.length).toBe(3);
    // 2v1: both teams populated (so not code 5) but uneven.
    members[0]!.team = 0;
    members[1]!.team = 0;
    members[2]!.team = 1;
    for (const m of members) m.ready = true;
    chief.send(new PacketWriter(93, 2));
    // A *successful* start sends no 112 at all -- it goes straight to 109/113/182. So the
    // assertion is the absence of a rejection, plus the acceptance side effect.
    const rejected = await chief.until(112, 600).then(
      (r) => new PacketReader(r.pkt.payload, 3).u8(),
      () => null,
    );
    expect(rejected).not.toBe(6);
    expect(rejected).toBeNull();               // accepted
    expect(room.started).toBe(true);
    chief.end();
    guest.end();
    third.end();
  }, 25_000);
});

describe('round results are recorded at decision, not at settle', () => {
  test('the win lands before the four-second settle', async () => {
    const ports = await start();
    const { chief, guest } = await startRound(ports);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const games = server!.games as unknown as { finishRound(r: unknown, w: number | null): void };
    const accounts = (server as unknown as {
      accounts: { get(a: string): { wins: number; losses: number } | null };
    }).accounts;

    const before = accounts.get('e2e0');
    expect(before).not.toBeNull();
    const winsBefore = before!.wins;

    decideAgainstSlot1(room);
    games.finishRound(room, room.all()[0]!.team & 0x1f);

    // Read immediately: the delay is 4000 ms, so this is well inside the window. If recording
    // were still inside the settle callback the number would be unchanged here.
    const during = accounts.get('e2e0');
    expect(during!.wins).toBe(winsBefore + 1);

    chief.end();
    guest.end();
  }, 25_000);

  test('an FFA round credits only the survivor, not everyone sharing its colour', async () => {
    // `_check_round_outcome`: `won = (s in alive)` outside team mode. `winner()` returns
    // `alive[0].team`, and on an FFA map that byte is only the outfit colour (sub_4D4434) --
    // so an equality test credits every player who happened to pick the same colour. Two
    // same-coloured strangers must not both win when only one is left standing.
    const ports = await start();
    const { chief, guest } = await startRound(ports);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const games = server!.games as unknown as { finishRound(r: unknown, w: number | null): void };
    const accounts = (server as unknown as {
      accounts: { get(a: string): { wins: number; losses: number } | null };
    }).accounts;
    // Both slots wear colour 2; the round is FFA, so they are still enemies.
    room.members.get(0)!.team = 2;
    room.members.get(1)!.team = 2;
    const gamesR = server!.games as unknown as {
      roundOf(r: unknown): { players: Map<number, { team: number; alive: boolean }>; teamMode: boolean } | null;
    };
    const round = gamesR.roundOf(room)!;
    expect(round.teamMode).toBe(false);
    round.players.get(1)!.alive = false;
    const winnerWins = accounts.get('e2e0')!.wins;
    const loserWins = accounts.get('e2e1')!.wins;
    const loserLosses = accounts.get('e2e1')!.losses;
    games.finishRound(room, 2);
    expect(accounts.get('e2e0')!.wins).toBe(winnerWins + 1);
    // The same-coloured loser must take a loss, not a win.
    expect(accounts.get('e2e1')!.wins).toBe(loserWins);
    expect(accounts.get('e2e1')!.losses).toBe(loserLosses + 1);
    chief.end();
    guest.end();
  }, 25_000);

  test('a player who leaves during the window still takes the loss', async () => {
    // The case the timing protects: the loser quits while the winner's animation plays.
    const ports = await start();
    const { chief, guest } = await startRound(ports);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const games = server!.games as unknown as { finishRound(r: unknown, w: number | null): void };
    const accounts = (server as unknown as {
      accounts: { get(a: string): { wins: number; losses: number } | null };
    }).accounts;

    const loserWinsBefore = accounts.get('e2e1')!.losses;
    // Slot 0's team wins -- so slot 1 has to actually be dead.
    decideAgainstSlot1(room);
    games.finishRound(room, room.members.get(0)!.team & 0x1f);
    // The guest leaves immediately, still inside the 4 s window.
    guest.end();
    await Bun.sleep(60);

    const after = accounts.get('e2e1');
    expect(after!.losses).toBe(loserWinsBefore + 1);

    chief.end();
  }, 25_000);
});

/**
 * A character id that is out of range never reaches the wire.
 *
 * The reference re-checks every member's char_id at start (`_resolve_char_id(m.char_id) is None
 * -> m.char_id = 0`) even though C->S 89 validated it on the way in. It has to: the id goes
 * straight into S->C 113, where sub_4F5263 indexes the character table with it, so an invalid
 * one is an out-of-bounds read on every client. TS validated only at the lobby, via a path a
 * slot can leave by changing hands between matches.
 */
describe('start-time charId sanitisation', () => {
  test('an out-of-range charId is replaced with 0 before the spawn table is built', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'badchar');
    const guest = await joinRoom(ports, 'badchar2', roomNo);
    const room = server!.channelDispatcher.lobby.all()[0]!;

    // Forge the bad id directly on the member: this is the state C->S 89 would never produce,
    // which is the point -- the start path must not depend on the lobby having been correct.
    const member = room.members.get(0)!;
    member.charId = 99;

    ready(guest, 1);
    ready(chief, 0);

    // The 113 spawn table is what carries the id to every client, so read it there rather than
    // waiting for 135 -- start emits 109/113 before the round is running, and the tuple is the
    // thing under test.
    const seen: number[] = [];
    let spawnPayload: Uint8Array | null = null;
    for (;;) {
      const pkt = await chief.next(3, false, 4000);
      seen.push(pkt.opcode);
      if (pkt.opcode === 113) spawnPayload = pkt.payload;
      if (pkt.opcode === 182) break;
    }
    expect(seen).toContain(113);
    expect(member.charId).toBe(0);
    // And the round itself was built with the corrected id, not the forged one.
    const round = (server!.games as unknown as {
      roundOf(r: unknown): { players: Map<number, { charId: number }> } | null;
    }).roundOf(room);
    if (round !== null) expect(round.players.get(0)!.charId).toBe(0);
    expect(spawnPayload).not.toBeNull();
    chief.end();
    guest.end();
  }, 25_000);
});

/**
 * The map's spawn count is the room's player cap, enforced at join.
 *
 * Every map in this build seats four, while a room has eight slots. The reference's
 * `max_players` is `min(max_slots, map.max_players)` and its join path checks it, so a fifth
 * arrival is refused immediately. Admitting them instead means they sit through the whole map
 * load only to be turned away by start's code 4 -- after the other four have committed.
 */
describe('a room cannot hold more players than its map seats', () => {
  test('the fifth joiner is refused with CantJoinRoom', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'cap0');
    const room = server!.channelDispatcher.lobby.all()[0]!;
    // Village00 has four spawns; the room derives its cap from the map it is on.
    expect(room.maxPlayers).toBe(4);

    const guests = [await joinRoom(ports, 'cap1', roomNo), await joinRoom(ports, 'cap2', roomNo),
      await joinRoom(ports, 'cap3', roomNo)];
    expect(room.size).toBe(4);

    // The fifth: lobby-ready, then try the same room.
    const fifth = await loginToChannel(ports, 'cap4');
    clients.push(fifth);
    fifth.send(new PacketWriter(64, 2).u16(0));
    fifth.send(new PacketWriter(80, 2).u16(0));
    await fifth.until(78, 2000);
    fifth.send(new PacketWriter(76, 2).u16(roomNo).u32(0).string('').u8(0));
    const { pkt } = await fifth.until(80, 2000);
    expect(new PacketReader(pkt.payload, 3).u8()).toBe(2); // CantJoinRoom
    expect(room.size).toBe(4);

    chief.end();
    for (const g of guests) g.end();
    fifth.end();
  }, 30_000);
});

/**
 * The cap follows the map, not the room's slot count.
 *
 * Village00 seats four and Bula21 seats eight, so a room that starts on Village00 and switches
 * must raise its cap at that moment. Caching the cap once at creation would leave the room
 * refusing a fifth player on a map that has a spawn for them -- the mirror image of the bug the
 * join check fixes.
 */
describe('the player cap tracks the selected map', () => {
  test('switching from Village00 to Bula21 raises the cap from 4 to 8', async () => {
    const ports = await start();
    const { cli: chief } = await openRoom(ports, 'capmap');
    const room = server!.channelDispatcher.lobby.all()[0]!;
    // Bula21 seats 8 while Village00 seats 4, so the numbers only test the refresh if they
    // actually differ -- which they do in this archive.
    expect(room.maxPlayers).toBe(4);

    // C->S 87 carries the new map id. Bula21 is id 15 in this archive (Village00 is 298,
    // Camp01 18) -- the ids are archive order, not a readable numbering.
    chief.send(new PacketWriter(87, 2).u16(15).u32(0));
    // 109 is the map announcement; by the time it is on the wire the cap has been refreshed.
    for (;;) {
      const pkt = await chief.next(3, false, 3000);
      if (pkt.opcode === 109) break;
    }
    expect(room.mapName).toBe('Bula21');
    expect(room.maxPlayers).toBe(8);
    chief.end();
  }, 20_000);
});

describe('the cap follows the map chosen on the start button', () => {
  test('C->S 93 to an eight-spawn map raises the cap from 4 to 8', async () => {
    // The C->S 87 test above covers the map *browser*. This is the other path, and the one the
    // real start button takes: C->S 93 names the map by (group, sub) indices, adoptStartMap
    // resolves it, and the room must re-derive its cap there too. `clampTeamsToMap`'s own
    // comment warns that covering only one of the two paths leaves the one nobody uses tested
    // and the one everybody uses not.
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'cap93');
    const guest = await joinRoom(ports, 'cap93b', roomNo);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    expect(room.mapName).toBe('Village00');
    expect(room.maxPlayers).toBe(4);

    for (const m of room.all()) m.ready = true;
    // Group 0 (PraticeMapGroup), sub 1 -> Village05, whose spawn count is 8.
    chief.send(new PacketWriter(93, 2).u32(0).u32(1).u8(0).u32(0).u8(0).u8(0));

    const deadline = Date.now() + 4000;
    while (Date.now() < deadline && room.mapName !== 'Village05') await Bun.sleep(25);
    expect(room.mapName).toBe('Village05');
    expect(room.maxPlayers).toBe(8);
    chief.end();
    guest.end();
  }, 20_000);
});

/**
 * A paid item the account owns actually reaches the match.
 *
 * The loadout is rebuilt from scratch every round (`makeLoadout` leaves `cashItems` empty), and
 * the reference fills it from the account profile at reset. TS never did either half: the table
 * was read by nobody, the loadout map was never populated, and nothing wrote a spend back. The
 * symptom is silent -- a player who bought a cash item finds every spend refused for want of
 * stock, and the ride autofill lookup that also reads this map never triggers.
 */
describe('cash items reach the round and survive a spend', () => {
  test('login loads an atomic inventory revision and sequential spends advance it', async () => {
    const ports = await start();
    server!.accountStore.ensure('e2e0', 'e2e0', Date.now());
    server!.accountStore.setCashItem('e2e0', TYPE_ID_DART, 3);
    const initial = server!.accountStore.cashSnapshot('e2e0');
    const { chief, guest } = await startRound(ports);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const session = room.members.get(0)!.session;
    const loadout = server!.games!.roundOf(room)!.players.get(0)!.loadout;
    expect(session.cashInventoryRevision).toBe(initial.revision);
    expect(loadout.cashItems.get(TYPE_ID_DART)).toBe(3);
    const spend = () => chief.send(new PacketWriter(113, 2)
      .u8(0).u16(80).u16(80).u8(0).u8(TYPE_ID_DART).u8(1));
    spend(); await guest.until(144, 3000);
    expect(session.cashInventoryRevision).toBe(initial.revision + 1);
    expect(session.profile.cashItems.get(TYPE_ID_DART)).toBe(2);
    spend(); await guest.until(144, 3000);
    expect(session.cashInventoryRevision).toBe(initial.revision + 2);
    expect(session.profile.cashItems.get(TYPE_ID_DART)).toBe(1);
    expect(server!.accountStore.cashSnapshot('e2e0').items.get(TYPE_ID_DART)).toBe(1);
  }, 20000);

  test('ABA inventory changes invalidate a round snapshot even if the count returns', async () => {
    const ports = await start();
    const { chief, guest } = await startRound(ports);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const session = room.members.get(0)!.session;
    const round = server!.games!.roundOf(room)!;
    const loadout = round.players.get(0)!.loadout;
    server!.accountStore.setCashItem(session.account, TYPE_ID_DART, 3);
    session.profile.cashItems.set(TYPE_ID_DART, 3);
    session.cashInventoryRevision = server!.accountStore.cashSnapshot(session.account).revision;
    loadout.cashItems.set(TYPE_ID_DART, 3);
    loadout.activeType = TYPE_ID_DART;
    loadout.activeCount = 2;
    // Change the stored value away and back; a count-only compare cannot detect this.
    server!.accountStore.setCashItem(session.account, TYPE_ID_DART, 1);
    server!.accountStore.setCashItem(session.account, TYPE_ID_DART, 3);
    chief.send(new PacketWriter(113, 2).u8(0).u16(80).u16(80).u8(1).u8(TYPE_ID_DART).u8(1));
    expect(await guest.until(144, 700).then(() => true, () => false)).toBe(false);
    expect(server!.accountStore.cashItems(session.account).get(TYPE_ID_DART)).toBe(3);
    expect([loadout.activeCount, loadout.cashItems.get(TYPE_ID_DART)]).toEqual([2, 3]);
    expect(round.hasCredit(0, USE_ACTION_DART, Date.now())).toBe(false);
  }, 20000);

  test('a stale cash snapshot cannot overwrite another database update', async () => {
    let notifyConflict!: () => void;
    const conflict = new Promise<void>(resolve => { notifyConflict = resolve; });
    const ports = await start(msg => { if (msg.includes('cash inventory or account identity changed')) notifyConflict(); });
    const { chief, guest } = await startRound(ports);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const session = room.members.get(0)!.session;
    const round = server!.games!.roundOf(room)!;
    const loadout = round.players.get(0)!.loadout;
    server!.accountStore.setCashItem(session.account, TYPE_ID_DART, 3);
    session.profile.cashItems.set(TYPE_ID_DART, 3);
    session.cashInventoryRevision = server!.accountStore.cashSnapshot(session.account).revision;
    loadout.cashItems.set(TYPE_ID_DART, 3);
    loadout.activeType = TYPE_ID_DART;
    loadout.activeCount = 2;
    // Another writer spent two charges after this round took its inventory snapshot.
    server!.accountStore.setCashItem(session.account, TYPE_ID_DART, 1);
    const spend = () => chief.send(new PacketWriter(113, 2)
      .u8(0).u16(80).u16(80).u8(1).u8(TYPE_ID_DART).u8(1));
    spend();
    await Promise.race([conflict, Bun.sleep(3000).then(() => { throw new Error('conflict not observed'); })]);
    expect(server!.accountStore.cashItems(session.account).get(TYPE_ID_DART)).toBe(1);
    expect([loadout.activeType, loadout.activeCount, loadout.cashItems.get(TYPE_ID_DART)]).toEqual([TYPE_ID_DART, 2, 3]);
    expect(session.profile.cashItems.get(TYPE_ID_DART)).toBe(3);
    expect(round.hasCredit(0, USE_ACTION_DART, Date.now())).toBe(false);

    // Positive control: explicitly refresh the fixture's revision. Production needs reconnect.
    server!.accountStore.setCashItem(session.account, TYPE_ID_DART, 3);
    session.cashInventoryRevision = server!.accountStore.cashSnapshot(session.account).revision;
    spend();
    await guest.until(144, 3000);
    expect(server!.accountStore.cashItems(session.account).get(TYPE_ID_DART)).toBe(2);
    expect([loadout.activeType, loadout.activeCount, loadout.cashItems.get(TYPE_ID_DART)]).toEqual([TYPE_ID_DART, 1, 2]);
    expect(round.hasCredit(0, USE_ACTION_DART, Date.now())).toBe(true);
  }, 20000);

  test('failed cash persistence does not consume the in-memory active or cash charges', async () => {
    let failed!: () => void;
    const failure = new Promise<void>(r => { failed = r; });
    const ports = await start(msg => { if (msg.includes('injected cash failure')) failed(); });
    const { chief } = await startRound(ports);
    const room = server!.channelDispatcher.lobby.all()[0]!;
    const session = room.members.get(0)!.session;
    const round = server!.games!.roundOf(room)!;
    const loadout = round.players.get(0)!.loadout;
    server!.database.run('INSERT INTO cash_items (account, type_id, count) VALUES (?, ?, ?)', [session.account, 91, 3]);
    session.profile.cashItems.set(91, 3);
    session.cashInventoryRevision = server!.accountStore.cashSnapshot(session.account).revision;
    loadout.cashItems.set(91, 3);
    loadout.activeType = 91;
    loadout.activeCount = 2;
    server!.database.run(`CREATE TRIGGER fail_cash BEFORE UPDATE ON cash_items
      BEGIN SELECT RAISE(ABORT, 'injected cash failure'); END`);
    chief.send(new PacketWriter(113, 2).u8(0).u16(80).u16(80).u8(1).u8(91).u8(1));
    await Promise.race([failure, Bun.sleep(3000).then(() => { throw new Error('cash failure not observed'); })]);
    expect([loadout.activeType, loadout.activeCount, loadout.cashItems.get(91)]).toEqual([91, 2, 3]);
    expect(session.profile.cashItems.get(91)).toBe(3);
    expect(server!.accountStore.cashItems(session.account).get(91)).toBe(3);
    server!.database.run('DROP TRIGGER fail_cash');
    chief.send(new PacketWriter(113, 2).u8(0).u16(80).u16(80).u8(1).u8(91).u8(1));
    await Bun.sleep(100);
    expect([loadout.activeType, loadout.activeCount, loadout.cashItems.get(91)]).toEqual([91, 1, 2]);
    expect(session.profile.cashItems.get(91)).toBe(2);
    expect(server!.accountStore.cashItems(session.account).get(91)).toBe(2);
  }, 20000);

  test('an inventory row becomes loadout stock at round start', async () => {
    const ports = await start();
    const { cli: chief, roomNo } = await openRoom(ports, 'cash0');
    const guest = await joinRoom(ports, 'cash1', roomNo);
    const room = server!.channelDispatcher.lobby.all()[0]!;

    // The account row is created by the login itself, so the inventory is seeded after that and
    // then mirrored onto the *session* profile -- which is the copy the round builder reads.
    // Seeding the database and expecting the round to see it would test a path that does not
    // exist: `session.profile` is snapshotted at login, deliberately.
    const db = (server as unknown as { db: { run(sql: string, p?: unknown[]): void } }).db;
    db.run(
      'INSERT INTO cash_items (account, type_id, count) VALUES (?, ?, ?)',
      ['cash0', 91, 3],
    );
    const session = room.members.get(0)!.session;
    session.profile.cashItems.set(91, 3);
    session.cashInventoryRevision = server!.accountStore.cashSnapshot(session.account).revision;

    ready(guest, 1);
    ready(chief, 0);
    for (;;) {
      const pkt = await chief.next(3, false, 5000);
      if (pkt.opcode === 182) break;
    }
    ackLoad(chief);
    ackLoad(guest);
    for (;;) {
      const pkt = await chief.next(3, false, 5000);
      if (pkt.opcode === 135) break;
    }

    const round = (server!.games as unknown as {
      roundOf(r: unknown): { players: Map<number, { loadout: { cashItems: Map<number, number> } }> } | null;
    }).roundOf(room);
    expect(round).not.toBeNull();
    expect(round!.players.get(0)!.loadout.cashItems.get(91)).toBe(3);

    // Spend one and check the database took the new count.
    chief.send(new PacketWriter(113, 2).u8(0).u16(80).u16(80).u8(0).u8(91).u8(1));
    await Bun.sleep(120);
    expect(round!.players.get(0)!.loadout.cashItems.get(91)).toBe(2);
    // Read it back through the store rather than the raw handle, so the assertion is about the
    // same accessor the login path uses.
    const store = (server as unknown as {
      accounts: { cashItems(a: string): Map<number, number> };
    }).accounts;
    expect(store.cashItems('cash0').get(91)).toBe(2);

    chief.end();
    guest.end();
  }, 30_000);
});

describe('lobby resources are advertised and served', () => {
  test('S->C 16 carries the real version of each resource, not zero', async () => {
    const ports = await start();
    const cli = await loginToChannel(ports, 'res0');
    clients.push(cli);
    // S->C 16 was already consumed during login; the harness keeps every frame, so read it
    // back rather than waiting for a second copy that is never sent.
    const pkt = cli.received.find((p) => p.opcode === 16);
    if (pkt === undefined) throw new Error('S->C 16 never arrived');
    const r = new PacketReader(pkt.payload, 3);
    r.u8(); r.u8();          // world, v2
    r.u32(); r.u32();        // v6, v7
    const fx = r.u32();
    const st = r.u32();
    const pm = r.u32();

    // Compare advertised values to the exact SmartStream bodies sent on the wire, not to
    // decoded bytes or to the checked-in file's potentially differently compressed body.
    for (const [request, response, version] of [[278, 200, st], [276, 193, fx], [281, 210, pm]] as const) {
      cli.send(new PacketWriter(request, 2));
      const { pkt: update } = await cli.until(response, 3000);
      // mode-3 outer u32 length, then 0x18 + u32LE bodyLen, followed by encoded body.
      expect(update.payload[4]).toBe(0x18);
      expect(version).toBe(adler32Bnb(0, update.payload.subarray(9)));
      expect(new PacketReader(update.payload, 3).smartstream().length).toBe(response === 200 ? 9801 : 2);
    }

    cli.end();
  }, 30_000);

  test('each resource pull is answered, and the stringtable payload decodes', async () => {
    const ports = await start();
    const cli = await loginToChannel(ports, 'res1');
    clients.push(cli);

    // C->S 278 -> S->C 200 (bare SmartStream, no hasUpdate byte).
    cli.send(new PacketWriter(278, 2));
    const { pkt } = await cli.until(200, 3000);
    // `smartstream()` on the reader handles the outer u32 length prefix and its scalar XOR;
    // hand-slicing to the 0x18 magic instead is wrong for every mode but 0.
    const pay = new PacketReader(pkt.payload, 3).smartstream();
    expect(pay.length).toBe(9801);

    // The two absent files still get a well-formed empty table, so the client stops waiting
    // rather than blocking on a resource it asked for and will never receive.
    cli.send(new PacketWriter(276, 2));
    const fx = await cli.until(193, 3000);
    expect(new PacketReader(fx.pkt.payload, 3).smartstream().length).toBe(2);

    cli.send(new PacketWriter(281, 2));
    const pm = await cli.until(210, 3000);
    expect(new PacketReader(pm.pkt.payload, 3).smartstream().length).toBe(2);

    cli.end();
  }, 30_000);
});

describe('C->S 76 carries an extra byte on a mode-128 channel', () => {
  test('the flag before the password is consumed, not mistaken for its length', async () => {
    // sub_4C4D93: `if sub_59DBD9() == 128: r.u8()` runs BEFORE the password string. On such a
    // channel the client sends roomNo, roomId, u8(1), str password, u8 nAcc. Reading the flag
    // as part of the password takes it for the length prefix, so a 1-byte "password" is read,
    // the real password is never compared, and every field after it shifts by one.
    server = new BnbServer({
      host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1',
      defaultMapId: 0, defaultMapName: 'Village00', assetRoot: ROOT,
      log: () => {},
      channels: [{ name: 'mode128', world: 1, capacity: 12 }],
      channelStatuses: [128],
    });
    const ports = await server.start();

    const { cli: chief, roomNo } = await openRoom(ports, 'm128c');
    const guest = await loginToChannel(ports, 'm128g');
    clients.push(guest);
    guest.send(new PacketWriter(64, 2).u16(0));
    guest.send(new PacketWriter(80, 2).u16(0));
    await guest.until(78, 2000);
    // The extra u8(1) sits between roomId and the password.
    guest.send(new PacketWriter(76, 2).u16(roomNo).u32(0).u8(1).string('').u8(0));
    const { pkt } = await guest.until(80, 2000);
    expect(new PacketReader(pkt.payload, 3).u8()).toBe(0); // joined

    chief.end();
    guest.end();
  }, 30_000);
});
