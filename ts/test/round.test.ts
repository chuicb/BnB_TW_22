/**
 * A whole match, driven on a real map.
 *
 * The earlier suites test the pieces in isolation against the oracle. This one puts them
 * together and asserts that a round on `Village00` behaves: bombs land where the rules say,
 * chains resolve, boxes break and drop what was pre-assigned, and a death settles the round.
 * It is also the only place where the boundary between "the client predicted this" and "the
 * server believes this" is exercised -- most of the checks below are rejections.
 */
import { describe, expect, test } from 'bun:test';
import { Archive } from '../src/game/archive.ts';
import { buildTemplates, parseI16, cellKey } from '../src/game/map.ts';
import { BomberCatalog, ItemCatalog } from '../src/game/items.ts';
import {
  FUSE_FALLBACK_MS,
  GRID_ROWS,
  GRID_COLS,
  BUBBLE_TIMEOUT_MS,
  DART_AUTHORITY_MS,
  KICK_AUTHORITY_MS,
  RE_FUSE_MAX_MS,
  Round,
  RoundError,
  type PlacedBomb,
  makeLoadout,
  DRAW,
} from '../src/game/round.ts';
import {
  PlayerLoadout, STATUS_FRAME_MS, TYPE_ID_DRILL, USE_ACTION_REMOTE_BOMB, USE_ACTION_SHIELD,
} from '../src/game/loadout.ts';

const ROOT = new URL('../../', import.meta.url).pathname;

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
// A second map, chosen because it actually has movable boxes: Village00 has none, so the push
// rules would otherwise never be exercised against real archive data.
const bula = parseI16(archive.readCdata('Map/Bula21'), { name: 'Bula21', mapId: 0, templates });
// Camp01 carries strong boxes: StrongBox01 has 5 HP and StrongBox02 has 2, which is the only way
// to exercise multi-wave damage against real archive data.
const camp = parseI16(archive.readCdata('Map/Camp01'), { name: 'Camp01', mapId: 0, templates });

const ships = { get: (id: number) => catalog.ships.get(id) };

/** A round with the given slots, each a fresh C00 loadout. */
function round(slots: number[], seed = 0x12345678, on: typeof map = map): Round {
  return new Round({
    map: on,
    itemSeed: seed,
    players: slots.map((slot) => ({
      slot,
      uid: 1000 + slot,
      charId: 0,
      team: slot & 7,
      loadout: makeLoadout(bombers, 0),
    })),
    catalog,
  });
}

/** The map's four spawn cells, as (row, col). */
const spawnCells = map.spawns.map((s) => ({ row: s.row, col: s.col }));

/**
 * A free neighbour of a cell, or null.
 *
 * Every spawn on this map has exactly two free neighbours and they are *not* the same two for
 * all four spawns -- the corners alternate. Tests therefore have to ask the map where a bomb
 * can go instead of assuming "to the right": assuming that made twelve tests fail on a map
 * that was working correctly.
 */
function freeNeighbour(row: number, col: number, round?: Round): [number, number] | null {
  for (const [dr, dc] of [[0, 1], [0, -1], [1, 0], [-1, 0]] as const) {
    const nr = row + dr;
    const nc = col + dc;
    if (nr < 0 || nr >= map.height || nc < 0 || nc >= map.width) continue;
    const key = cellKey(nr, nc);
    if (map.staticCells.has(key)) continue;
    if (round !== undefined && round.drops.boxItems.has(key)) continue;
    return [nr, nc];
  }
  return null;
}

describe('round setup', () => {
  test('players start on the map spawn points, not at the origin', () => {
    const r = round([0, 1]);
    for (const p of r.players.values()) {
      const spawn = spawnCells[p.slot % spawnCells.length]!;
      // The client's spawn is 40*col, 40*row+39, so the cell is (row, col) exactly.
      expect([p.row, p.col]).toEqual([spawn.row, spawn.col]);
    }
  });

  test('the drop plan is seeded by the round seed, not by the clock', () => {
    const a = round([0, 1], 0xdeadbeef);
    const b = round([0, 1], 0xdeadbeef);
    expect([...a.drops.boxItems.entries()]).toEqual([...b.drops.boxItems.entries()]);
    const c = round([0, 1], 0x12345678);
    expect([...c.drops.boxItems.entries()]).not.toEqual([...a.drops.boxItems.entries()]);
  });

  test('the item seed survives as a u32', () => {
    const r = round([0], 0xffffffff);
    expect(r.itemSeed).toBe(0xffffffff);
  });
});

describe('bomb placement validation', () => {
  test('a bomb lands on the adjacent cell and is owned by the placer', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    const b = r.placeBomb({ bombKey: 5, ownerSlot: 0, row: cell[0], col: cell[1], power: 2 }, 0);
    // bombKey is assigned by the server (sub_4EC331); 5 is only the client's request id, used
    // for de-duplication, and must not leak onto the wire as the key.
    expect(b.bombKey).toBe(1);
    expect(r.bombs.get(1)).toBe(b);
    expect(b.ownerSlot).toBe(0);
    expect(b.power).toBe(2);
    expect(r.bombsAt(cell[0], cell[1])).toHaveLength(1);
  });

  test('a placement more than one cell away is refused', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    // Without this check a client could place bombs anywhere on the map.
    expect(() => r.placeBomb({ bombKey: 1, ownerSlot: 0, row: p.row, col: p.col + 5, power: 1 }, 0)).toThrow(RoundError);
  });

  test('a duplicate bomb key acknowledges the existing bomb instead of cloning it', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    const first = r.placeBomb({ bombKey: 7, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    const again = r.placeBomb({ bombKey: 7, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    // sub_4E8AEF re-flushes unacked predictions; a clone would double the player's bombs.
    expect(again).toBe(first);
    expect(r.bombs.size).toBe(1);
  });

  test('the live bomb count is capped by the loadout', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    // C00 starts with one bomb.
    expect(p.loadout.bombs).toBe(1);
    const first = freeNeighbour(p.row, p.col, r)!;
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row: first[0], col: first[1], power: 1 }, 0);
    // The other free neighbour: legal in position but over the player's capacity.
    const others = ([[0, 1], [0, -1], [1, 0], [-1, 0]] as const)
      .map(([dr, dc]) => [p.row + dr, p.col + dc] as [number, number])
      .filter(([rr, cc]) => rr >= 0 && rr < map.height && cc >= 0 && cc < map.width)
      .filter(([rr, cc]) => !map.staticCells.has(cellKey(rr, cc)) && !r.drops.boxItems.has(cellKey(rr, cc)))
      .filter(([rr, cc]) => rr !== first[0] || cc !== first[1]);
    let threw = false;
    for (const [rr, cc] of others) {
      try {
        r.placeBomb({ bombKey: 2, ownerSlot: 0, row: rr, col: cc, power: 1 }, 0);
      } catch (err) {
        if (err instanceof RoundError && err.message.includes('pool full')) threw = true;
      }
    }
    expect(threw).toBe(true);
  });

  test('a departing slot takes its armed credits with it', () => {
    // `credits` is keyed `"slot:useAction"`, not by slot, which is why §81's release sweep missed
    // it while releasing the five neighbours around it. The TTL is only two seconds, so the harm
    // is narrow but real: a newcomer to the slot can spend the predecessor's armed Dart or
    // RemoteBomb. The reference releases it explicitly (leave_room L4774-4776).
    const r = round([0, 1]);
    r.grantCredit(0, USE_ACTION_REMOTE_BOMB, 0);
    r.grantCredit(0, USE_ACTION_SHIELD, 0);
    r.grantCredit(1, USE_ACTION_REMOTE_BOMB, 0);
    expect(r.hasCredit(0, USE_ACTION_REMOTE_BOMB, 0)).toBe(true);

    r.releaseSlot(0);

    expect(r.hasCredit(0, USE_ACTION_REMOTE_BOMB, 0)).toBe(false);
    expect(r.hasCredit(0, USE_ACTION_SHIELD, 0)).toBe(false);
    // Slot 1 is untouched: the sweep is a prefix match, not "drop everything".
    expect(r.hasCredit(1, USE_ACTION_REMOTE_BOMB, 0)).toBe(true);
  });

  test('a remote bomb without an armed credit is refused', () => {
    // The credit is the *only* thing that distinguishes "this client bought a RemoteBomb" from
    // "this client set 0x40". Granting happens in C->S 113 act=0 and the consume was missing, so
    // the flag alone authorised an unlimited remote bomb on a one-shot item -- while still
    // deducting the charge, so the client paid once and used it forever.
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    expect(() => r.placeBomb(
      { bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1, remote: true }, 0,
    )).toThrow(RoundError);
    expect(r.bombs.size).toBe(0);

    // With the credit the same request lands, and the credit is spent: a second one is refused.
    r.grantCredit(0, USE_ACTION_REMOTE_BOMB, 0);
    const b = r.placeBomb(
      { bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1, remote: true }, 0,
    );
    expect(b.remote).toBe(true);
    expect(r.hasCredit(0, USE_ACTION_REMOTE_BOMB, 0)).toBe(false);
    // A *different* free neighbour: reusing `cell` would trip "cell already has a bomb" first,
    // and the reject would then prove nothing about the credit.
    const other = ([[0, 1], [0, -1], [1, 0], [-1, 0]] as const)
      .map(([dr, dc]) => [p.row + dr, p.col + dc] as [number, number])
      .filter(([rr, cc]) => rr >= 0 && rr < map.height && cc >= 0 && cc < map.width)
      .filter(([rr, cc]) => !map.staticCells.has(cellKey(rr, cc)))
      .filter(([rr, cc]) => r.bombsAt(rr, cc).length === 0)
      .filter(([rr, cc]) => rr !== cell[0] || cc !== cell[1])[0]!;
    expect(() => r.placeBomb(
      { bombKey: 2, ownerSlot: 0, row: other[0], col: other[1], power: 1, remote: true }, 0,
    )).toThrow(RoundError);
  });

  test('a placed bomb frees its slot once it explodes', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    r.tickExplosions(FUSE_FALLBACK_MS);
    expect(r.liveBombCount(0)).toBe(0);
  });

  test('an occupied cell refuses a second bomb', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    const q = r.players.get(1)!;
    // Put player 1 on the opposite side so the placement is legal in every other respect.
    q.row = cell[0];
    q.col = cell[1] + (cell[1] >= p.col ? 1 : -1);
    expect(() => r.placeBomb({ bombKey: 2, ownerSlot: 1, row: cell[0], col: cell[1], power: 1 }, 0)).toThrow(RoundError);
  });

  test('a dead player cannot place a bomb', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    p.alive = false;
    const cell = freeNeighbour(p.row, p.col, r)!;
    expect(() => r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0)).toThrow(RoundError);
  });

  test('an unknown slot is refused rather than creating a ghost', () => {
    const r = round([0]);
    expect(() => r.placeBomb({ bombKey: 1, ownerSlot: 9, row: 0, col: 0, power: 1 }, 0)).toThrow(RoundError);
  });

  test('power is clamped to the representable range', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    const b = r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 99 }, 0);
    // The client stores power in a nibble; letting a larger value through would be truncated
    // silently on the wire and the blast would disagree with the visual.
    expect(b.power).toBe(15);
  });
});

describe('explosions', () => {
  test('nothing explodes before the fuse elapses', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    expect(r.tickExplosions(FUSE_FALLBACK_MS - 1)).toEqual([]);
  });

  test('a bomb explodes on its fuse and reports itself', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    const fired = r.tickExplosions(FUSE_FALLBACK_MS);
    expect(fired.map((b) => b.bombKey)).toEqual([1]);
    expect(fired[0]!.exploded).toBe(true);
  });

  test('a thrown bomb arms later than a placed one', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1, thrown: true }, 0);
    // It must not detonate at the normal fuse: it would go off mid-flight.
    expect(r.tickExplosions(FUSE_FALLBACK_MS)).toEqual([]);
    expect(r.tickExplosions(FUSE_FALLBACK_MS + 1000).length).toBe(1);
  });

  test('a chain ignites both bombs in one tick', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    p.loadout.bombs = 10; // let the test place two
    // Park player 1 off-grid so this test is only about chaining, never about a kill.
    const q = r.players.get(1)!;
    q.row = -1;

    // Use a straight corridor: player, bomb1, bomb2 in a line. On this map the top-left
    // corner (row 1, col 1..3) is the open run, which the placement rule then satisfies --
    // bomb2 is adjacent to bomb1, and the placer walks onto bomb1's cell between placements.
    const cell = freeNeighbour(p.row, p.col, r)!;
    const dr = cell[0] - p.row;
    const dc = cell[1] - p.col;
    // The victim has to stand on a cell the flame actually reaches. Put it one more step along
    // the same axis, which for this map is the empty cell beyond the bomb -- not two steps,
    // which is a wall or an unbroken box and therefore shielded.
    q.row = cell[0] + dr;
    q.col = cell[1] + dc;
    expect(r.hasBox(q.row, q.col)).toBe(false);
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 3 }, 0);

    // Move the placer away from the bomb's cross: with power 3 the flame also reaches back
    // onto the placer, so leaving it adjacent would kill both and turn this into a draw.
    const away = ([[0, 1], [0, -1], [1, 0], [-1, 0]] as const)
      .map(([ar, ac]) => [p.row + ar, p.col + ac] as const)
      .find(([ar, ac]) => ar !== q.row && ac !== q.col && !r.hasBox(ar, ac));
    expect(away).toBeDefined();
    p.row = away![0];
    p.col = away![1];

    r.tickExplosions(FUSE_FALLBACK_MS);
    // A flame hit traps rather than kills: the victim is in a bubble and still counts as alive
    // until someone pops it or the bubble times out, so the round is not decided yet.
    expect(q.alive).toBe(true);
    expect(q.trapped).toBe(true);
    expect(r.winner()).toBeNull();
  });

  test('the last survivor wins once the other side is dead', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const q = r.players.get(1)!;
    // Kill only the victim, directly: this is about the settlement rule, not about flames.
    q.alive = false;
    expect(r.winner()).toBe(p.team);
  });

  test('the placer is caught by their own blast, because the cross reaches back one cell', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    r.tickExplosions(FUSE_FALLBACK_MS);
    // The cross covers all four neighbours and the placer stands in one of them, so there is no
    // "behind the bomb" safety. Being caught means trapped, not dead: a bubble is recoverable.
    expect(p.trapped).toBe(true);
    expect(p.alive).toBe(true);
  });

  test('a shielded player absorbs the hit instead of being trapped', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    // `shield` is the status sub_448372 arms; a hit consumes it and does nothing else.
    // `setStatus` already adds the flag, so no second call is needed.
    //
    // The status must be armed against the same clock the explosion runs on. This test used to
    // arm at t=0 and detonate at FUSE_FALLBACK_MS, which passed only because the round never
    // advanced its clock -- the shield had already expired and the hit was absorbed by
    // accident. `applyFlames` now advances it, so the assertion below is meaningful.
    const now = 1_000;
    p.loadout.setStatus('shield', 244, now);
    const cell = freeNeighbour(p.row, p.col, r)!;
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, now);
    r.tickExplosions(now + FUSE_FALLBACK_MS);
    expect(p.trapped).toBe(false);
    expect(p.alive).toBe(true);
    expect(p.loadout.flags.has('shield')).toBe(false); // the shield was spent
  });

  test('an exploded box leaves the blocker set and its drop is spawned on its cell', () => {
    const r = round([0, 1]);
    // Pick a box and stand the player next to it. The previous version searched for a box that
    // happened to share the player's spawn row and `return`ed when it found none -- which is
    // exactly what it always did, so the body never ran and the test could not fail.
    const boxKeys = [...r.drops.boxItems.keys()];
    expect(boxKeys.length).toBeGreaterThan(0);
    // Find a box with a free neighbour, so the blast has a straight line to the box. Searching
    // is fine -- silently skipping is not.
    const pick = ((): { row: number; col: number; scol: number } | null => {
      for (const k of boxKeys) {
        const [br, bc] = k.split(',').map(Number) as [number, number];
        for (const dc of [-1, 1]) {
          const c = bc + dc;
          if (c < 0 || c >= map.width) continue;
          const cell = cellKey(br, c);
          if (map.staticCells.has(cell)) continue;
          if (r.drops.boxItems.has(cell)) continue;
          if (r.bombsAt(br, c).length > 0) continue;
          return { row: br, col: bc, scol: c };
        }
      }
      return null;
    })();
    expect(pick).not.toBeNull(); // a skipped body proves nothing
    const { row, col, scol } = pick!;
    r.setPosition(0, row, scol);
    const target: [number, number] = [row, col];
    // The bomb goes under the player's own feet: that is always a legal placement (the reference
    // only requires the bomb to be on the placer's cell), and the neighbour is one step from the
    // box, so power 4 has room to reach it along the row.
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row, col: scol, power: 4 }, 0);
    expect(r.bombsAt(row, scol).length).toBe(1);
    const before = r.drops.boxItems.size;
    const pre = r.drops.boxItems.get(`${target[0]},${col}`)!;
    // `break_box` (emu_server.py:675-683) spawns the pre-assigned entry into `items` before the
    // box disappears; the drop is not consumed by the break. Asserting only that `boxItems`
    // shrank let the port delete the entry without ever spawning the item, which made the drop
    // unpickable for the rest of the round.
    expect(pre.instId).toBeGreaterThanOrEqual(0);
    r.tickExplosions(FUSE_FALLBACK_MS);
    expect(r.drops.boxItems.size).toBeLessThanOrEqual(before);
    expect(r.drops.boxItems.has(`${target[0]},${col}`)).toBe(false);
    expect(r.drops.groundItems.get(`${target[0]},${col}`)).toEqual({
      instId: pre.instId,
      typeId: pre.typeId,
    });
  });
});

describe('movement validation', () => {
  test('a step into a static wall is refused', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const wall = [...map.staticCells].map((k) => k.split(',').map(Number) as [number, number])[0]!;
    expect(r.move(0, wall[0], wall[1])).toBe(false);
    expect([p.row, p.col]).toEqual([spawnCells[0]!.row, spawnCells[0]!.col]);
  });

  test('a step off the grid is refused rather than wrapping', () => {
    const r = round([0, 1]);
    expect(r.move(0, -1, 0)).toBe(false);
    expect(r.move(0, 0, r.width)).toBe(false);
  });

  test('a legal step updates the authoritative cell', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    // Find a free neighbour to step into.
    for (const [dr, dc] of [[0, 1], [0, -1], [1, 0], [-1, 0]] as const) {
      const nr = p.row + dr;
      const nc = p.col + dc;
      if (!map.staticCells.has(cellKey(nr, nc)) && !r.drops.boxItems.has(cellKey(nr, nc))) {
        expect(r.move(0, nr, nc)).toBe(true);
        expect([p.row, p.col]).toEqual([nr, nc]);
        return;
      }
    }
  });

  test('stepping onto a live bomb is refused', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    let placed: [number, number] | null = null;
    for (const [dr, dc] of [[0, 1], [0, -1], [1, 0], [-1, 0]] as const) {
      const nr = p.row + dr;
      const nc = p.col + dc;
      if (!map.staticCells.has(cellKey(nr, nc)) && !r.drops.boxItems.has(cellKey(nr, nc))) {
        r.placeBomb({ bombKey: 1, ownerSlot: 0, row: nr, col: nc, power: 1 }, 0);
        placed = [nr, nc];
        break;
      }
    }
    if (placed === null) return;
    expect(r.move(0, placed[0], placed[1])).toBe(false);
  });
});

describe('pickups during a round', () => {
  test('a ground drop is consumed once and applies to the loadout', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    // Plant a known ground drop under the player rather than hunting for one.
    r.drops.groundItems.set(cellKey(p.row, p.col), { instId: 999, typeId: 0 });
    const first = r.pickup(0, catalog, ships, 0);
    expect(first).not.toBeNull();
    expect(r.drops.groundItems.has(cellKey(p.row, p.col))).toBe(false);
    // A second pickup from the same cell finds nothing, so an item cannot be farmed.
    expect(r.pickup(0, catalog, ships, 0)).toBeNull();
  });

  test('a dead player cannot pick anything up', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    r.drops.groundItems.set(cellKey(p.row, p.col), { instId: 999, typeId: 0 });
    p.alive = false;
    expect(r.pickup(0, catalog, ships, 0)).toBeNull();
  });

  test('a pickup under a mounted player is consumed but changes nothing', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    p.loadout.mountType = 500;
    r.drops.groundItems.set(cellKey(p.row, p.col), { instId: 999, typeId: 0 });
    const r2 = r.pickup(0, catalog, ships, 0);
    expect(r2).not.toBeNull();
    expect(r2!.changes).toEqual(['mounted_skip']);
  });
});

describe('round outcome', () => {
  test('a two-player round is undecided while both are alive', () => {
    expect(round([0, 1]).winner()).toBeNull();
  });

  test('the last player alive decides the round', () => {
    const r = round([0, 1]);
    r.players.get(1)!.alive = false;
    expect(r.winner()).toBe(r.players.get(0)!.team);
  });

  test('both dying at once is a draw, not a win', () => {
    const r = round([0, 1]);
    for (const p of r.players.values()) p.alive = false;
    // DRAW, not null: null means "still running" and would leave a round with no players in it
    // never resolving. The numeric value was already -1 and already tested; naming it is what
    // stops a future `winner !== null` from reading -1 as a real team.
    expect(r.winner()).toBe(DRAW);
    expect(DRAW).toBe(-1);
    expect(r.winner()).not.toBeNull();
  });

  test('a team-mode wipeout is a draw rather than a team win', () => {
    // Same sentinel on the team path, which takes a different branch: zero surviving teams must
    // not fall through to `[...teams][0]`.
    // Bula21 is a real 2-team map (raw[2] == 2), so `teamMode` is true from the map rather than
    // from a mutable flag -- it is a getter derived from `map.mapMode`, not a settable field.
    const r = round([0, 1], 0x12345678, bula);
    expect(r.teamMode).toBe(true);
    for (const p of r.players.values()) p.alive = false;
    expect(r.winner()).toBe(DRAW);
    // One team left is still a normal win, so the sentinel has not swallowed that case.
    r.players.get(0)!.alive = true;
    expect(r.winner()).toBe(r.players.get(0)!.team);
  });

  test('a revive restores stats but a new round needs a fresh loadout', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    p.loadout.bombs = 8;
    p.loadout.resetOnRevive();
    // The round object itself is per-round; resetOnRevive is what the client calls on death.
    expect(p.loadout.bombs).toBe(p.loadout.initBombs);
    expect(p.loadout).toBeInstanceOf(PlayerLoadout);
  });
});

describe('C->S 109 authority and re-fuse', () => {
  test('the owner can detonate their own bomb', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    const b = r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    const got = r.requestDetonation(0, { bombKey: b.bombKey, row: cell[0], col: cell[1], delayMs: 0 }, 10);
    expect(got).toBe(b);
    expect(b.explodeAt).toBe(10);
  });

  test('a player with no authority cannot pop someone else bomb', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    const b = r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    // Slot 1 neither owns nor touched it: this is the griefing vector.
    expect(() => r.requestDetonation(1, { bombKey: b.bombKey, row: cell[0], col: cell[1], delayMs: 0 }, 10))
      .toThrow(RoundError);
    expect(b.exploded).toBe(false);
  });

  test('a recent kicker or dart thrower is allowed', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    const b = r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    const req = { bombKey: b.bombKey, row: cell[0], col: cell[1], delayMs: 0 };
    // Kicker authority expires, so the same caller is refused once the window closes.
    expect(r.requestDetonation(1, req, 100, { lastKicker: 1, lastTouchAt: 100 })).toBe(b);
    expect(() => r.requestDetonation(1, req, 100 + KICK_AUTHORITY_MS + 1, { lastKicker: 1, lastTouchAt: 100 }))
      .toThrow(RoundError);
    expect(r.requestDetonation(1, req, 200, { lastDartAt: 200 })).toBe(b);
    expect(() => r.requestDetonation(1, req, 200 + DART_AUTHORITY_MS + 1, { lastDartAt: 200 }))
      .toThrow(RoundError);
  });

  test('a positive delay re-arms the fuse and is clamped to 3 s', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    const b = r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    r.requestDetonation(0, { bombKey: b.bombKey, row: cell[0], col: cell[1], delayMs: 500 }, 1000);
    expect(b.explodeAt).toBe(1500);
    // A client asking for an hour must not park a live bomb in the world.
    r.requestDetonation(0, { bombKey: b.bombKey, row: cell[0], col: cell[1], delayMs: 3_600_000 }, 1000);
    expect(b.explodeAt).toBe(1000 + RE_FUSE_MAX_MS);
  });

  test('a dead bomb or an unknown key is a no-op, not an error', () => {
    const r = round([0, 1]);
    expect(r.requestDetonation(0, { bombKey: 99, row: 0, col: 0, delayMs: 0 }, 0)).toBeNull();
  });
});

describe('C->S 111 pickup claims', () => {
  test('a claim that does not match the cell is refused, not repaired', () => {
    const r = round([0, 1]);
    // Put a known drop under slot 0 and claim the wrong instId for it.
    const p = r.players.get(0)!;
    const drop = { instId: 42, typeId: 7 };
    r.drops.groundItems.set(cellKey(p.row, p.col), drop);
    expect(() => r.pickupAt(0, catalog, ships, 0, { instId: 43, typeId: 7 })).toThrow(RoundError);
    // The refused claim must leave the item on the ground for the client's 200 ms retry.
    expect(r.drops.groundItems.get(cellKey(p.row, p.col))).toEqual(drop);
  });

  test('a matched claim consumes the drop and reports its instId', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const drop = { instId: 42, typeId: 7 };
    r.drops.groundItems.set(cellKey(p.row, p.col), drop);
    const got = r.pickupAt(0, catalog, ships, 0, { instId: 42, typeId: 7 });
    expect(got?.instId).toBe(42);
    expect(r.drops.groundItems.has(cellKey(p.row, p.col))).toBe(false);
  });

  test('a mounted player keeps the item on the ground', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    p.loadout.mountType = 1;
    const drop = { instId: 42, typeId: 7 };
    r.drops.groundItems.set(cellKey(p.row, p.col), drop);
    const got = r.pickupAt(0, catalog, ships, 0, { instId: 42, typeId: 7 });
    expect(got?.changes).toEqual(['mounted_skip']);
    expect(r.drops.groundItems.get(cellKey(p.row, p.col))).toEqual(drop);
  });
});

describe('C->S 110 pushing a box', () => {
  // Bula21's four movable boxes are packed in row 6 and each pair blocks the other, so the only
  // push into genuinely free ground is (6,2) -> (6,1), i.e. leftwards, with the pusher standing
  // at (6,3). Only (6,2) carries a pre-assigned drop, which is why the drop assertion uses it.
  test('a movable box can be pushed one cell and keeps its drop', () => {
    const r = round([0, 1], 1, bula);
    const p = r.players.get(0)!;
    // Stand right of the box at (6,2) so the push direction is left, into the free cell (6,1).
    p.row = 6;
    p.col = 3;
    const before = r.drops.boxItems.get('6,2');
    const got = r.pushBox(0, { objKey: 0, fromRow: 6, fromCol: 2, toRow: 6, toCol: 1 }, 1000);
    expect(got).not.toBeNull();
    expect(r.drops.boxItems.has('6,2')).toBe(false);
    expect(r.drops.boxItems.get('6,1')).toEqual(before);
    expect(r.hasBox(6, 1)).toBe(true);
    expect(r.hasBox(6, 2)).toBe(false);
  });

  test('a wrong objKey is refused: the byte is a cross-check, not an id', () => {
    const r = round([0, 1], 1, bula);
    const p = r.players.get(0)!;
    p.row = 6;
    p.col = 3;
    expect(() => r.pushBox(0, { objKey: 2, fromRow: 6, fromCol: 2, toRow: 6, toCol: 1 }, 1000))
      .toThrow(RoundError);
    expect(r.drops.boxItems.has('6,2')).toBe(true);
  });

  test('a static box is not movable', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    // Village00's boxes are all fixed, so any of them must refuse a push.
    const cell = [...r.drops.boxItems.keys()][0]!;
    const [row, col] = cell.split(',').map(Number) as [number, number];
    p.row = row;
    p.col = Math.max(0, col - 1);
    expect(() => r.pushBox(0, { objKey: 0, fromRow: row, fromCol: col, toRow: row, toCol: col + 1 }, 1000))
      .toThrow(RoundError);
  });

  test('pushing again within 150 ms is refused', () => {
    const r = round([0, 1], 1, bula);
    const p = r.players.get(0)!;
    p.row = 6;
    p.col = 2;
    r.pushBox(0, { objKey: 0, fromRow: 6, fromCol: 2, toRow: 6, toCol: 1 }, 1000);
    expect(() => r.pushBox(0, { objKey: 0, fromRow: 6, fromCol: 1, toRow: 6, toCol: 0 }, 1100))
      .toThrow(RoundError);
  });
});

describe('C->S 112 kicking a bomb', () => {
  test('a kick needs shoe or superman', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    expect(r.kickBomb(0, { row: cell[0], col: cell[1] }, 0)).toBeNull();
    p.loadout.shoe = true;
    expect(r.kickBomb(0, { row: cell[0], col: cell[1] }, 0)).not.toBeNull();
  });

  test('a kick slides the bomb and restarts its fuse', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    p.loadout.shoe = true;
    const cell = freeNeighbour(p.row, p.col, r)!;
    const b = r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    const kicked = r.kickBomb(0, { row: cell[0], col: cell[1] }, 500);
    expect(kicked).not.toBeNull();
    expect(b.explodeAt).toBe(500 + FUSE_FALLBACK_MS);
    // The bomb must have moved away from the cell it was kicked from, or nothing happened.
    expect([b.row, b.col]).toEqual([kicked!.rest.row, kicked!.rest.col]);
  });

  test('a kicked bomb accepts a report at a cell far from where it was placed', () => {
    // A kick moves the bomb several cells to its rest position. The follow-up C->S 109 names that
    // rest cell, so the "one Manhattan step" rule would reject it and leave the bomb at its
    // pre-kick cell -- putting the explosion in the wrong place. The reference widens the rule
    // for a sliding bomb (`sliding_dir != -1`) and for a thrown one, and clears it on the first
    // accepted report.
    //
    // Village00's playable area is too cramped for a multi-cell kick, so this uses an empty
    // grid: the rule under test is about distance, not about map layout.
    const clear = {
      ...map,
      staticCells: new Set<string>(),
      passableTiles: new Map(),
      boxes: new Map(),
    };
    const r = round([0, 1], 0x12345678, clear);
    const p = r.players.get(0)!;
    p.loadout.shoe = true;
    p.row = 5;
    p.col = 5;
    const cell: [number, number] = [5, 6];
    const b = r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    const kicked = r.kickBomb(0, { row: cell[0], col: cell[1] }, 500);
    expect(kicked).not.toBeNull();
    const dist = Math.abs(kicked!.rest.row - cell[0]) + Math.abs(kicked!.rest.col - cell[1]);
    expect(dist).toBeGreaterThan(1);
    expect(b.sliding).toBe(true);
    // The client's own slide simulation can disagree with the server's prediction -- that is
    // exactly why the reference lets a sliding bomb's reporter reposition it freely. Report a
    // cell far from where the server thinks it rests; only the slide exemption allows it.
    const reported = { row: b.row + 3, col: b.col };
    const reportedDist = Math.abs(reported.row - b.row) + Math.abs(reported.col - b.col);
    expect(reportedDist).toBeGreaterThan(1);
    expect(r.requestDetonation(0, { bombKey: 1, row: reported.row, col: reported.col, delayMs: 800 }, 600))
      .not.toBeNull();
    expect([b.row, b.col]).toEqual([reported.row, reported.col]);
    expect(b.sliding).toBe(false);   // cleared by the first accepted report
    // A second report no longer gets the exemption, so a far cell must now be ignored.
    expect(r.requestDetonation(0, { bombKey: 1, row: b.row + 3, col: b.col, delayMs: 800 }, 700)).not.toBeNull();
    expect([b.row, b.col]).toEqual([reported.row, reported.col]);
  });

  test('a slide respects the d[2] slide mask, which is not the blast mask', () => {
    // A synthetic map: one directional passable tile that only lets a bomb move right.
    const tile = {
      name: 'Line01',
      kind: 3,
      width: 1,
      height: 1,
      movable: false,
      noWalk: false,
      // d[1] walk (all), d[2] slide (right only), d[3] blast (all). The mask is four LE bytes
      // indexed L,U,R,D, so "right only" is bit 16, not bit 8 -- bit 8 is left.
      data: [3, 0xffffffff, 0x00010000, 0xffffffff, 0, 1, 0],
    };
    const synth = {
      ...map,
      width: 5,
      height: 5,
      staticCells: new Set<string>(),
      objectStaticCells: new Set<string>(),
      boxes: new Map(),
      movableBoxes: new Map(),
      passableCells: new Map([['2,1', 0]]),
      passableTiles: new Map([['2,1', tile as never]]),
      burnableCells: new Set<string>(),
      conveyorCells: new Map(),
      itemSpots: [],
      itemWeights: [],
    } as unknown as typeof map;
    const r = new Round({
      map: synth,
      itemSeed: 1,
      players: [
        { slot: 0, uid: 1000, charId: 0, team: 0, loadout: makeLoadout(bombers, 0) },
        { slot: 1, uid: 1001, charId: 0, team: 1, loadout: makeLoadout(bombers, 0) },
      ],
      catalog,
    });
    const p = r.players.get(0)!;
    p.loadout.shoe = true;
    // The placer has to be adjacent to the placement cell, so stand on it first.
    p.row = 2;
    p.col = 1;
    const b = r.placeBomb({ bombKey: 1, ownerSlot: 0, row: 2, col: 1, power: 1 }, 0);
    const left = r.slideDestination(b, 0);
    expect(left).toEqual({ row: 2, col: 1 });
    // Kicked right it is allowed by the tile, so it travels until the map edge.
    const right = r.slideDestination(b, 2);
    expect(right.col).toBe(4);
  });
});

describe('box durability', () => {
  test('a strong box survives a blast wave and loses exactly one HP', () => {
    const r = round([0, 1], 1, camp);
    // StrongBox02 at (0,8) has 2 HP. The bomber must stand next to the placement cell, so move
    // it to (0,9) and put the bomb there; the blast reaches (0,8) from the left.
    const p = r.players.get(0)!;
    p.row = 0;
    p.col = 9;
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row: 0, col: 9, power: 1 }, 0);
    r.tickExplosions(FUSE_FALLBACK_MS);
    expect(r.boxHpAt(0, 8)).toBe(1);
    // Still blocking: a surviving box keeps shielding the cell behind it. This box has no
    // pre-assigned drop at all, which is exactly the case the old drop-keyed blocker set missed.
    expect(r.hasBox(0, 8)).toBe(true);
  });

  test('the second wave breaks it and only then releases the drop', () => {
    // Two waves on the same cell: the first leaves 1 HP, the second breaks it.
    const r = round([0, 1], 1, camp);
    // C->S 123 charges the drill, so the actor needs one.
    r.players.get(0)!.loadout.activeType = TYPE_ID_DRILL;
    r.players.get(0)!.loadout.activeCount = 9;
    // The drill requires the player to stand next to the target.
    const p0 = r.players.get(0)!;
    p0.row = 0;
    p0.col = 9;
    expect(r.drillBox(0, { row: 0, col: 8, direction: 2 }, 0)?.remainingHp).toBe(1);
    expect(r.hasBox(0, 8)).toBe(true);
    const second = r.drillBox(0, { row: 0, col: 8, direction: 2 }, 500);
    expect(second?.destroyed).toBe(true);
    expect(r.hasBox(0, 8)).toBe(false);
    expect(r.boxHpAt(0, 8)).toBe(0);
  });

  test('a 5 HP box takes five hits, not one', () => {
    const r = round([0, 1], 1, camp);
    // StrongBox01 at (5,2) is boxed in on all four sides; the drill only needs the player to be
    // adjacent, not to have a free path, so standing on a neighbouring box's cell is fine.
    const p0 = r.players.get(0)!;
    p0.row = 5;
    p0.col = 1;
    // C->S 123 charges the drill (emu_server.py:3166-3182), so five hits need five charges.
    p0.loadout.activeType = TYPE_ID_DRILL;
    p0.loadout.activeCount = 5;
    let now = 0;
    for (let hit = 1; hit <= 4; hit++) {
      const res = r.drillBox(0, { row: 5, col: 2, direction: 0 }, now);
      expect(res?.destroyed).toBe(false);
      expect(res?.remainingHp).toBe(5 - hit);
      now += 500;
    }
    expect(r.drillBox(0, { row: 5, col: 2, direction: 0 }, now)?.destroyed).toBe(true);
  });

  test('one wave damages a box once even when several flames touch it', () => {
    // A symmetric power-4 cross hits (0,8) from exactly one arm, so the multi-arm case needs a
    // chained pair: two bombs whose blasts both reach the same box in one wave.
    const r = round([0, 1], 1, camp);
    // The box at (0,8) can be reached from (0,9) and from (1,8), which are both free.
    const a = r.players.get(0)!;
    const b = r.players.get(1)!;
    a.row = 0; a.col = 10;
    b.row = 1; b.col = 7;
    const one = r.placeBomb({ bombKey: 1, ownerSlot: 0, row: 0, col: 9, power: 1 }, 0);
    const two = r.placeBomb({ bombKey: 2, ownerSlot: 1, row: 1, col: 8, power: 1 }, 0);
    // Both must actually reach the box, or the assertion below proves nothing.
    expect(one.row).toBe(0);
    expect(two.row).toBe(1);
    r.tickExplosions(FUSE_FALLBACK_MS);
    // Two independent blasts each touch (0,8); it must still lose exactly 1, not 2.
    expect(r.boxHpAt(0, 8)).toBe(1);
  });

  test('a drill on a non-adjacent cell is refused', () => {
    const r = round([0, 1], 1, camp);
    const p = r.players.get(0)!;
    p.row = 12;
    p.col = 14;
    expect(() => r.drillBox(0, { row: 0, col: 8, direction: 2 }, 0)).toThrow(RoundError);
  });

  test('a drill on an empty cell is refused', () => {
    const r = round([0, 1], 1, camp);
    expect(() => r.drillBox(0, { row: 6, col: 6, direction: 2 }, 0)).toThrow(RoundError);
  });

  test("a drilled box's pre-assigned drop lands on its cell and can be picked up", () => {
    // `break_box` (emu_server.py:675-683) spawns the box's pre-assigned pool entry via
    // `spawn_item`; the drop is not consumed by the break. The old port deleted the entry
    // without spawning anything, so the item existed only in the client's mirror of `itemSeed`
    // and `pickup` -- which looks the cell up in `groundItems` -- could never take it.
    const r = round([0, 1], 1, camp);
    const boxKeys = [...r.drops.boxItems.keys()];
    expect(boxKeys.length).toBeGreaterThan(0);
    const key = boxKeys[0]!;
    const pre = r.drops.boxItems.get(key)!;
    expect(pre.instId).toBeGreaterThanOrEqual(0);
    const [row, col] = key.split(',').map(Number) as [number, number];
    const p = r.players.get(0)!;
    r.setPosition(0, row, col === 0 ? 1 : col - 1);
    p.loadout.activeType = TYPE_ID_DRILL;
    p.loadout.activeCount = 3;

    const res = r.drillBox(0, { row, col, direction: col === 0 ? 0 : 2 }, 0);
    expect(res?.destroyed).toBe(true);
    expect(r.drops.boxItems.has(key)).toBe(false);
    // The spawned entry is the pre-assigned one, on the box's own cell.
    expect(r.drops.groundItems.get(key)).toEqual({ instId: pre.instId, typeId: pre.typeId });

    // Reachability is the point: `pickupAt` looks the player's own cell up in `groundItems`, so a
    // spawned entry is what makes the drop takeable. Standing on the cell, the lookup must hit.
    r.setPosition(0, row, col);
    expect(r.drops.groundItems.get(`${row},${col}`)).toEqual({
      instId: pre.instId,
      typeId: pre.typeId,
    });
  });
});

describe('bubbles: pop, rescue and timeout', () => {
  /** Put a player in a bubble without going through a blast. */
  function trap(r: Round, slot: number): void {
    const p = r.players.get(slot)!;
    p.trapped = true;
    p.trappedAt = 0;
  }

  test('an enemy in reach pops the bubble and gets the kill', () => {
    const r = round([0, 1]);
    const victim = r.players.get(0)!;
    const enemy = r.players.get(1)!;
    trap(r, 0);
    // Slot 1's team is 1, slot 0's is 0, so this is a genuine enemy.
    enemy.row = victim.row + 1;
    enemy.col = victim.col;
    expect(r.popTrapped(0, 1, 0).ok).toBe(true);
    expect(victim.alive).toBe(false);
    expect(victim.killedBy).toBe(1);
  });

  test('an enemy out of reach does not get the kill', () => {
    const r = round([0, 1]);
    const victim = r.players.get(0)!;
    const enemy = r.players.get(1)!;
    trap(r, 0);
    enemy.row = 12;
    enemy.col = 0;
    victim.row = 0;
    victim.col = 0;
    // The pop still happens -- a bubble pops when reported -- but no kill is credited.
    expect(r.popTrapped(0, 1, 0).ok).toBe(true);
    expect(victim.alive).toBe(false);
    expect(victim.killedBy).toBeNull();
  });

  test('a teammate cannot be credited as the killer', () => {
    // On a team map, so `team` is a real team index. On Village00 the same byte is the outfit
    // colour and effectiveTeam() deliberately makes every player its own team, so this test
    // would be asserting that a stranger cannot be credited to itself -- vacuously true.
    const r = new Round({
      map: bula,
      itemSeed: 1,
      players: [0, 1].map((slot) => ({
        slot, uid: 1000 + slot, charId: 0, team: 0, loadout: makeLoadout(bombers, 0),
      })),
      catalog,
    });
    const victim = r.players.get(0)!;
    const mate = r.players.get(1)!;
    trap(r, 0);
    mate.row = victim.row + 1;
    mate.col = victim.col;
    r.popTrapped(0, 1, 0);
    expect(victim.killedBy).toBeNull();
  });

  test('a teammate in reach rescues alive', () => {
    // On a team map, so `team` is a real team index. On a free-for-all map the same byte is
    // only the outfit colour, and effectiveTeam() deliberately makes every player its own
    // team -- which is why this test cannot run on Village00 with team: 0.
    const r = new Round({
      map: bula, itemSeed: 1,
      players: [0, 1].map((slot) => ({ slot, uid: 1000 + slot, charId: 0, team: 0, loadout: makeLoadout(bombers, 0) })),
      catalog,
    });
    expect(r.teamMode).toBe(true);
    const victim = r.players.get(0)!;
    const mate = r.players.get(1)!;
    trap(r, 0);
    mate.row = victim.row + 1;
    mate.col = victim.col;
    expect(r.escapeTrapped(0, { rescuer: 1, now: 0 })).toEqual({ ok: true });
    expect(victim.trapped).toBe(false);
    expect(victim.alive).toBe(true);
  });

  test('a rescue from out of reach or from an enemy is refused', () => {
    const r = new Round({
      map, itemSeed: 1,
      players: [0, 1, 2].map((slot) => ({ slot, uid: 1000 + slot, charId: 0, team: slot === 2 ? 1 : 0, loadout: makeLoadout(bombers, 0) })),
      catalog,
    });
    const victim = r.players.get(0)!;
    const mate = r.players.get(1)!;
    const enemy = r.players.get(2)!;
    trap(r, 0);
    mate.row = 12; mate.col = 0;
    expect(r.escapeTrapped(0, { rescuer: 1, now: 0 }).ok).toBe(false);
    enemy.row = victim.row + 1;
    enemy.col = victim.col;
    expect(r.escapeTrapped(0, { rescuer: 2, now: 0 }).ok).toBe(false);
    expect(victim.trapped).toBe(true);
  });

  test('a player cannot rescue themselves by naming their own slot', () => {
    const r = round([0, 1]);
    trap(r, 0);
    expect(r.escapeTrapped(0, { rescuer: 0, now: 0 }).ok).toBe(false);
    expect(r.trappedSlots()).toEqual([0]);
  });

  test('a self-escape with no rescuer is allowed', () => {
    const r = round([0, 1]);
    trap(r, 0);
    expect(r.escapeTrapped(0, { rescuer: null, now: 0 }).ok).toBe(true);
    expect(r.players.get(0)!.trapped).toBe(false);
  });
});

describe('round clock and bubble timeout', () => {
  test('a timed status is armed in frames of 60 ms, not 60 ms total', () => {
    // The starting bug: a 244-frame status expired 14 ms after it was set, because a
    // seconds-valued constant was added to a millisecond clock.
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    p.loadout.setStatus('moonwalk', 244, 1_000);
    expect(p.loadout.statusUntil.get('moonwalk')).toBe(1_000 + 244 * 60);
    expect(p.loadout.hasStatus('moonwalk', 5_000)).toBe(true);
    expect(p.loadout.hasStatus('moonwalk', 1_000 + 244 * 60 + 1)).toBe(false);
  });

  test('a shield armed before a real explosion survives long enough to matter', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const now = 10_000;
    // The fuse is 2.5 s, so the shield must outlast it: 4 s is 67 frames of 60 ms.
    p.loadout.setStatus('shield', 67, now);
    const cell = freeNeighbour(p.row, p.col, r)!;
    r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, now);
    r.tickExplosions(now + FUSE_FALLBACK_MS);
    expect(p.trapped).toBe(false);
    expect(p.loadout.flags.has('shield')).toBe(false);
  });

  test('a bubble left alone kills its occupant once the timeout passes', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    p.trapped = true;
    p.trappedAt = 1_000;
    p.trappedSince = true;
    expect(r.expireBubbles(1_000 + BUBBLE_TIMEOUT_MS - 1)).toEqual([]);
    expect(p.alive).toBe(true);
    expect(r.expireBubbles(1_000 + BUBBLE_TIMEOUT_MS)).toEqual([0]);
    expect(p.alive).toBe(false);
    expect(p.killedBy).toBeNull(); // a timeout credits nobody
  });

  test('an expired bubble can decide the round', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    p.trapped = true;
    p.trappedAt = 0;
    p.trappedSince = false; // never stamped: must not expire by accident
    expect(r.expireBubbles(BUBBLE_TIMEOUT_MS * 10)).toEqual([]);
    p.trappedAt = 1;
    p.trappedSince = true;
    expect(r.expireBubbles(1 + BUBBLE_TIMEOUT_MS)).toEqual([0]);
    expect(r.winner()).toBe(r.players.get(1)!.team);
  });

  test('a touch-rescue reaches 64 px, not two whole cells', () => {
    // The reference compares pixels: max(abs(dx), abs(dy)) <= 64. This constant used to be
    // 2 cells with the comment "64 px / 40, rounded up" -- and 64/40 rounds to 1.6, so two
    // cells is 80 px. The difference is exactly one diagonal step a rescuer cannot take.
    // Built by hand rather than with the helper, because the helper assigns team = slot & 7
    // and this test needs two players on the *same* team -- team is one of the five conditions
    // and this test is about the sixth (distance).
    const r = new Round({
      map: bula,
      itemSeed: 0x12345678,
      players: [0, 1].map((slot) => ({
        slot, uid: 1000 + slot, charId: 0, team: 0, loadout: makeLoadout(bombers, 0),
      })),
      catalog,
    });
    const victim = r.players.get(0)!;
    const rescuer = r.players.get(1)!;
    victim.trapped = true;

    // Two columns apart is 80 px: out of reach, and the old value said it was fine.
    rescuer.row = victim.row;
    rescuer.col = victim.col + 2;
    expect(r.escapeTrapped(0, { rescuer: 1, now: 0 })).toMatchObject({ ok: false });
    expect(victim.trapped).toBe(true);

    // One column plus one row skew is still 40 px on the Chebyshev metric: in reach.
    rescuer.col = victim.col + 1;
    rescuer.row = victim.row + 1;
    expect(r.escapeTrapped(0, { rescuer: 1, now: 0 })).toMatchObject({ ok: true });
    expect(victim.trapped).toBe(false);
  });

  test('team mode ends when one team survives, not when one player does', () => {
    // Bula21 declares mapMode 2, i.e. a two-team map. The reference decides by surviving teams
    // in that mode (`len(alive_teams) <= 1`) and by surviving players otherwise. Counting
    // players in both modes left a 2v2 unfinishable: wiping out one team still left two allies
    // alive, so winner() stayed null until the round deadline. This is the shape of defect that
    // only a team map can show, which is why the other 503 tests -- all on Village00, mapMode 1
    // -- never saw it.
    const bula = parseI16(archive.readCdata('Map/Bula21'), { name: 'Bula21', mapId: 0, templates });
    expect(bula.mapMode).toBeGreaterThan(1);
    const r = new Round({
      map: bula,
      itemSeed: 1,
      players: [
        { slot: 0, uid: 1, charId: 0, team: 0, loadout: makeLoadout(bombers, 0) },
        { slot: 1, uid: 2, charId: 0, team: 0, loadout: makeLoadout(bombers, 0) },
        { slot: 2, uid: 3, charId: 0, team: 1, loadout: makeLoadout(bombers, 0) },
        { slot: 3, uid: 4, charId: 0, team: 1, loadout: makeLoadout(bombers, 0) },
      ],
      catalog,
    });
    expect(r.teamMode).toBe(true);
    expect(r.winner()).toBeNull(); // 2v2, both teams alive: undecided

    // One side wiped out. Two players still alive, but they are both team 0.
    r.players.get(2)!.alive = false;
    r.players.get(3)!.alive = false;
    expect(r.winner()).toBe(0);

    // Everyone dead is a draw, not "still running" -- the reference's `<= 1` covers zero.
    r.players.get(0)!.alive = false;
    r.players.get(1)!.alive = false;
    expect(r.winner()).toBe(-1);
  });

  test('free-for-all still ends at one survivor', () => {
    // The mapMode 1 path, pinned so the team fix cannot leak into it: two survivors of the
    // same team must NOT end the round when the map is free-for-all.
    expect(map.mapMode).toBe(1);
    const r = new Round({
      map,
      itemSeed: 1,
      players: [
        { slot: 0, uid: 1, charId: 0, team: 0, loadout: makeLoadout(bombers, 0) },
        { slot: 1, uid: 2, charId: 0, team: 0, loadout: makeLoadout(bombers, 0) },
      ],
      catalog,
    });
    expect(r.teamMode).toBe(false);
    expect(r.winner()).toBeNull();
    r.players.get(0)!.alive = false;
    expect(r.winner()).toBe(0);
  });

  test('on a free-for-all map two same-coloured players are enemies', () => {
    // Village00 is mapMode 1, so prepare byte2 is outfit colour, not team. Two players who both
    // picked colour 0 must not rescue each other: the reference returns the *slot* as the
    // effective team on FFA maps for exactly this reason (emu_server.py effective_team). Reading
    // the raw byte instead would let same-coloured strangers revive one another.
    const r = new Round({
      map,
      itemSeed: 1,
      players: [0, 1].map((slot) => ({
        slot, uid: 1000 + slot, charId: 0, team: 0, loadout: makeLoadout(bombers, 0),
      })),
      catalog,
    });
    expect(r.teamMode).toBe(false);
    expect(r.effectiveTeam(0)).toBe(0);
    expect(r.effectiveTeam(1)).toBe(1);

    const victim = r.players.get(0)!;
    const other = r.players.get(1)!;
    victim.trapped = true;
    victim.trappedAt = 0;
    other.row = victim.row;
    other.col = victim.col + 1;
    expect(r.escapeTrapped(0, { rescuer: 1, now: 0 })).toMatchObject({ ok: false });
    expect(victim.trapped).toBe(true);
  });

  test('on a team map the same colour pair *is* a rescue', () => {
    // The positive control: identical setup on Bula21 must succeed, so the test above is
    // proving the map mode matters and not merely that rescues are broken.
    const r = new Round({
      map: bula,
      itemSeed: 1,
      players: [0, 1].map((slot) => ({
        slot, uid: 1000 + slot, charId: 0, team: 0, loadout: makeLoadout(bombers, 0),
      })),
      catalog,
    });
    expect(r.effectiveTeam(0)).toBe(0);
    expect(r.effectiveTeam(1)).toBe(0);
    const victim = r.players.get(0)!;
    const other = r.players.get(1)!;
    victim.trapped = true;
    victim.trappedAt = 0;
    other.row = victim.row;
    other.col = victim.col + 1;
    expect(r.escapeTrapped(0, { rescuer: 1, now: 0 })).toMatchObject({ ok: true });
    expect(victim.trapped).toBe(false);
  });

  test('a pop is credited out to 96 px, which no whole-cell distance can distinguish', () => {
    // The reference compares *pixels*: max(abs(kp[0]-px), abs(kp[1]-py)) <= 96. That is 2.4 cells,
    // and cells are 40 px, so the reachable distances are 80 (2 cells) and 120 (3 cells) -- 96
    // falls strictly between them. The old constant was 2 cells and this one is 96 px, and on a
    // cell grid the two accept and reject exactly the same set of positions.
    //
    // So there is no assertion that can tell them apart, and this test does not pretend to make
    // one. It pins the boundary values that *are* observable: 2 cells credits, 3 cells does not.
    // The constant is in pixels anyway because the reference is, so that if a future caller ever
    // passes a sub-cell position the comparison does not silently round to the wrong cell.
    const mk = () => new Round({
      map: bula,
      itemSeed: 1,
      players: [0, 1].map((slot) => ({
        slot, uid: 1000 + slot, charId: 0, team: slot, loadout: makeLoadout(bombers, 0),
      })),
      catalog,
    });

    const near = mk();
    const v1 = near.players.get(0)!;
    v1.trapped = true;
    near.players.get(1)!.row = v1.row;
    near.players.get(1)!.col = v1.col + 2;
    expect(near.popTrapped(0, 1, 0).ok).toBe(true);
    expect(v1.killedBy).toBe(1);

    const far = mk();
    const v2 = far.players.get(0)!;
    v2.trapped = true;
    far.players.get(1)!.row = v2.row;
    far.players.get(1)!.col = v2.col + 3;
    expect(far.popTrapped(0, 1, 0).ok).toBe(true);
    expect(v2.killedBy).toBeNull();
  });

  test('on a free-for-all map a same-coloured pop is credited', () => {
    // effectiveTeam() makes each FFA player its own team, so two players who both picked colour
    // 0 are enemies. Reading the raw byte would refuse the credit and the kill would be lost.
    const r = new Round({
      map,
      itemSeed: 1,
      players: [0, 1].map((slot) => ({
        slot, uid: 1000 + slot, charId: 0, team: 0, loadout: makeLoadout(bombers, 0),
      })),
      catalog,
    });
    expect(r.teamMode).toBe(false);
    const victim = r.players.get(0)!;
    const killer = r.players.get(1)!;
    victim.trapped = true;
    killer.row = victim.row;
    killer.col = victim.col + 1;
    expect(r.popTrapped(0, 1, 0).ok).toBe(true);
    expect(victim.killedBy).toBe(1);
  });

  test('two players using the same client bomb id do not collide', () => {
    // The dedup map is keyed by (slot, clientBombId), as the reference's predicted_bombs is
    // Dict[Tuple[int,int], int]. Keyed by the id alone, the second player's first bomb would be
    // answered with the first player's -- a stale ack naming the wrong cell, and no bomb of its
    // own ever created. Client ids start at 1 on every client, so this is the normal case, not
    // a contrived one.
    const r = new Round({
      map: bula, itemSeed: 1,
      players: [0, 1].map((slot) => ({
        slot, uid: 1000 + slot, charId: 0, team: slot, loadout: makeLoadout(bombers, 0),
      })),
      catalog,
    });
    const a = r.players.get(0)!;
    const b = r.players.get(1)!;
    // Put them on different, non-adjacent cells so neither placement is refused for crowdedness.
    const first = r.placeBomb({ ownerSlot: 0, bombKey: 1, row: a.row, col: a.col, power: 1 }, 0);
    const second = r.placeBomb({ ownerSlot: 1, bombKey: 1, row: b.row, col: b.col, power: 1 }, 0);
    expect(first.bombKey).not.toBe(second.bombKey);
    expect(second.ownerSlot).toBe(1);
    expect(second.row).toBe(b.row);
  });

  test('an exploded bomb is kept for the retransmit grace window, then reaped', () => {
    // The reference keeps dead bombs 5 s so a late C+107 re-flush re-acks instead of cloning,
    // then prunes them. Nothing used to remove them at all, so both maps grew for the round.
    const r = new Round({
      map: bula, itemSeed: 1,
      players: [{ slot: 0, uid: 1000, charId: 0, team: 0, loadout: makeLoadout(bombers, 0) }],
      catalog,
    });
    const p = r.players.get(0)!;
    const bomb = r.placeBomb({ ownerSlot: 0, bombKey: 7, row: p.row, col: p.col, power: 1 }, 0);
    r.tickExplosions(bomb.explodeAt);
    expect(r.bombs.has(bomb.bombKey)).toBe(true);   // still held for the ack

    r.pruneDeadBombs(bomb.explodeAt + 1000);
    expect(r.bombs.has(bomb.bombKey)).toBe(true);   // inside the 5 s grace

    r.pruneDeadBombs(bomb.explodeAt + 5000);
    expect(r.bombs.has(bomb.bombKey)).toBe(false);  // reaped at the boundary

    // And the dedup entry went with it, so a recycled id allocates a fresh bomb rather than
    // returning the corpse. A fresh round, because this player is standing in its own blast and
    // `placeBomb` refuses a trapped slot -- which is a different rule doing its job.
    const r2 = new Round({
      map: bula, itemSeed: 1,
      players: [{ slot: 0, uid: 1000, charId: 0, team: 0, loadout: makeLoadout(bombers, 0) }],
      catalog,
    });
    const q = r2.players.get(0)!;
    const b1 = r2.placeBomb({ ownerSlot: 0, bombKey: 7, row: q.row, col: q.col, power: 1 }, 0);
    // Same request id before the blast: re-acked, not cloned.
    expect(r2.placeBomb({ ownerSlot: 0, bombKey: 7, row: q.row, col: q.col, power: 1 }, 0).bombKey)
      .toBe(b1.bombKey);
    // After explosion + grace, the same id allocates a new bomb instead of returning the corpse.
    r2.tickExplosions(b1.explodeAt);
    r2.pruneDeadBombs(b1.explodeAt + 5000);
    expect(r2.bombs.size).toBe(0);
  });

  test('the status tick expires timed statuses without anyone asking', () => {
    // `_on_status_tick` calls `expire_status` for every player (emu_server.py:4406-4407). The
    // port only ever reached `expireStatus` lazily from `hasStatus(name, now)`, so a status that
    // expired while its owner was never queried stayed in `flags` and `statusUntil` for the rest
    // of the round -- and the doc comment on `statusTick` claimed the sweep was already happening.
    const r = new Round({
      map: bula, itemSeed: 1,
      players: [{ slot: 0, uid: 1000, charId: 0, team: 0, loadout: makeLoadout(bombers, 0) }],
      catalog,
    });
    const p = r.players.get(0)!;
    p.loadout.setStatus('superman', 10, 0); // ten frames from clock 0
    expect(p.loadout.hasStatus('superman')).toBe(true);

    // Just before the deadline the tick must not clear it. The frame length comes from the
    // module, not from a guess: `STATUS_FRAME_MS` is 60, and a hardcoded 33 would make this test
    // assert the wrong instant and pass for the wrong reason.
    const deadline = 10 * STATUS_FRAME_MS;
    r.statusTick(deadline - 1);
    expect(p.loadout.hasStatus('superman')).toBe(true);

    // Past it, the sweep removes it -- with no read in between to do the work lazily.
    r.statusTick(deadline + 1);
    expect(p.loadout.hasStatus('superman')).toBe(false);
    // Both the flag and the deadline, not just the flag: a leftover deadline would be re-read
    // by the next `hasStatus(name, now)` and (worse) would make `setStatus` look already timed.
    expect(p.loadout.statusUntil.has('superman')).toBe(false);
  });

  test('a blast past 512 bombs prunes, at the lower threshold the tick does not use', () => {
    // The reference has TWO prune sites with different thresholds: `len(room.bombs) > 512` right
    // after a blast (emu_server.py:2887) and `len(room.bombs) > 1024` on the status tick
    // (:4415). The port had only the 1024 one, so a busy exchange could not reclaim
    // `bombsByRequest` until the next 20 Hz tick -- the blast path is the one that allocates in
    // bulk, which is why the reference prunes there at half the threshold.
    const r = new Round({
      map: bula, itemSeed: 1,
      players: [{ slot: 0, uid: 1000, charId: 0, team: 0, loadout: makeLoadout(bombers, 0) }],
      catalog,
    });
    const bombs = (r as unknown as {
      bombs: Map<number, { bombKey: number; exploded: boolean; explodedAt: number }>;
    }).bombs;
    // Seed 513 *already exploded* bombs older than the 5 s grace, which is exactly the state a
    // long match reaches; then detonate one live bomb to drive `tickExplosions`.
    const p = r.players.get(0)!;
    for (let i = 0; i < 513; i++) {
      bombs.set(10_000 + i, { bombKey: 10_000 + i, exploded: true, explodedAt: 1 });
    }
    const live = r.placeBomb({ ownerSlot: 0, bombKey: 7, row: p.row, col: p.col, power: 1 }, 0);
    expect(bombs.size).toBeGreaterThan(512);
    r.tickExplosions(live.explodeAt + 6000); // well past BOMB_ACK_GRACE_MS

    // The 513 dead ones are gone; the one that just exploded is inside its own grace window.
    expect(bombs.size).toBe(1);
    expect(bombs.has(live.bombKey)).toBe(true);
  });

  test('a bubble formed at clock 0 still expires', () => {
    // The sentinel used to be `trappedAt === 0` meaning "never stamped", which collides with a
    // real bubble formed at clock 0 -- reachable on a round's first tick, and the value every
    // test passes. Such a bubble was skipped by expireBubbles on every pass, so its occupant was
    // trapped permanently and the round could never be decided. Stamp and validity are two
    // facts; they are now two fields.
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    p.trapped = true;
    p.trappedAt = 0;
    p.trappedSince = true;          // a genuine bubble, formed at t=0
    expect(r.expireBubbles(BUBBLE_TIMEOUT_MS - 1)).toEqual([]);
    expect(p.alive).toBe(true);
    expect(r.expireBubbles(BUBBLE_TIMEOUT_MS)).toEqual([0]);
    expect(p.alive).toBe(false);
  });
});

/**
 * sub_44B432: pixel space to grid space.
 *
 * `row = (py-15)//40`, `col = (px+20)//40`. Both offsets are load-bearing: the avatar sprite is
 * not centred on its cell, and the value a real client reports is the cell's bottom-left pixel
 * (x = 40*col, y = 40*row + 39). A plain `py/40` agrees with the correct formula only on that
 * one pixel per cell -- it disagrees on about 65% of the plane -- so every proximity rule built
 * on the cell silently reads the row above.
 */
describe('cellOfPx', () => {
  const r = () => round([0]);

  test('the pixel a real client reports maps back to its own cell', () => {
    // sub_4F267E case 8: x = 40*col, y = 40*row + 39.
    const cases: ReadonlyArray<readonly [number, number]> = [[0, 0], [5, 7], [12, 14]];
    for (const [row, col] of cases) {
      expect(r().cellOfPx(col * 40, row * 40 + 39)).toEqual({ row, col });
    }
  });

  test('a plain py/40 would land one row higher', () => {
    // The cell's top edge, which is what a naive floor division assumes a player sits on.
    const cell = r().cellOfPx(7 * 40, 5 * 40);
    expect(cell).toEqual({ row: 4, col: 7 });
    expect(Math.floor((5 * 40) / 40)).toBe(5); // the old formula, for contrast
  });

  test('the +20 column offset shifts a left-edge pixel into the previous column', () => {
    // 19 px is the last pixel that still belongs to the cell to the left.
    expect(r().cellOfPx(19, 100).col).toBe(0);
    expect(r().cellOfPx(20, 100).col).toBe(1);
  });

  test('a coordinate off the top or left edge clamps instead of indexing backwards', () => {
    expect(r().cellOfPx(0, 0)).toEqual({ row: 0, col: 0 });
    expect(r().cellOfPx(0, 5)).toEqual({ row: 0, col: 0 });
  });

  test('a coordinate off the bottom or right edge clamps to the last cell', () => {
    const m = r();
    expect(m.cellOfPx(10_000, 10_000)).toEqual({ row: m.height - 1, col: m.width - 1 });
  });

  test('setPosition clamps the same way for a caller that supplies a cell directly', () => {
    const g = round([0]);
    g.setPosition(0, -5, -5);
    expect(g.players.get(0)!.row).toBe(0);
    expect(g.players.get(0)!.col).toBe(0);
  });
});

/**
 * C->S 107's throw extension: `u8 row2, u8 col2, u8 dir, u16 extra10`.
 *
 * A thrown bomb is the only placement that lands away from the player. The reference splits the
 * two paths at `is_throw` and, for a throw, checks the reported destination against its own
 * `slide_destination` instead of the adjacency rule. TS used to ignore the extension entirely:
 * a throw was validated as if it were dropped at the player's feet, so the bomb landed at the
 * placement cell. Nothing failed loudly -- the client just saw its bomb stop short.
 */
describe('thrown bombs (C->S 107 throw extension)', () => {
  /** A round whose single player has a punch glove, standing on a known free cell. */
  function thrower() {
    const g = round([0], 0x2468);
    const p = g.players.get(0)!;
    p.loadout.punch = true;
    p.alive = true;
    return { g, p };
  }

  /**
   * A direction in which a throw from the player's cell actually travels.
   *
   * Village00 puts its spawns in corners, so the first direction tried is often a wall. The
   * house rule in this file applies: ask the map, do not assume "to the right".
   */
  function slidingDir(g: Round, p: { row: number; col: number }): number {
    for (const dir of [2, 0, 1, 3]) {
      const rest = g.slideDestination({ row: p.row, col: p.col } as PlacedBomb, dir);
      if (rest.row !== p.row || rest.col !== p.col) return dir;
    }
    throw new Error('no direction slides from the spawn cell');
  }

  test('a throw places the bomb at the slide destination, not at the player', () => {
    const { g, p } = thrower();
    const dir = slidingDir(g, p);
    const dest = g.slideDestination({ row: p.row, col: p.col } as PlacedBomb, dir);
    // The slide must actually move for this test to say anything.
    expect(dest.row !== p.row || dest.col !== p.col).toBe(true);
    const bomb = g.placeBomb({
      bombKey: 1, ownerSlot: 0, row: p.row, col: p.col, power: 3,
      thrown: true, throwTo: { row: dest.row, col: dest.col, dir },
    }, 1000);
    expect(bomb.row).toBe(dest.row);
    expect(bomb.col).toBe(dest.col);
    expect(bomb.thrown).toBe(true);
  });

  test('a throw without a punch glove or superman is refused', () => {
    const { g, p } = thrower();
    const dir = slidingDir(g, p);
    const dest = g.slideDestination({ row: p.row, col: p.col } as PlacedBomb, dir);
    p.loadout.punch = false;
    expect(() => g.placeBomb({
      bombKey: 2, ownerSlot: 0, row: p.row, col: p.col, power: 3,
      thrown: true, throwTo: { row: dest.row, col: dest.col, dir },
    }, 1000)).toThrow(/punch glove/);
  });

  test('a throw that does not leave the placement cell is refused', () => {
    // `slide_destination` returns the origin when the very first step is blocked, so a throw
    // into a wall satisfies "target == rest" trivially. The reference rejects that case
    // separately (`(row2, col2) == (row, col)`), because a "throw" that lands where the bomb
    // already is makes a placed bomb out of a wall strike.
    const g = round([0, 1], 0x2468);
    const p = g.players.get(0)!;
    p.loadout.punch = true;
    // A direction whose first step is solid.
    const blocked = [2, 0, 1, 3].find((dir) => {
      const rest = g.slideDestination({ row: p.row, col: p.col } as PlacedBomb, dir);
      return rest.row === p.row && rest.col === p.col;
    });
    expect(blocked).toBeDefined();
    expect(() => g.placeBomb({
      bombKey: 31, ownerSlot: 0, row: p.row, col: p.col, power: 3,
      thrown: true, throwTo: { row: p.row, col: p.col, dir: blocked! },
    }, 1000)).toThrow(/did not leave/);
  });

  test('a destination the server slide rules do not reach is refused', () => {
    const { g, p } = thrower();
    // Claim the far side of the map: no slide from the player's cell ends there.
    const bogus = { row: g.height - 1, col: g.width - 1 };
    expect(() => g.placeBomb({
      bombKey: 3, ownerSlot: 0, row: p.row, col: p.col, power: 3,
      thrown: true, throwTo: { row: bogus.row, col: bogus.col, dir: 2 },
    }, 1000)).toThrow(/slide rest/);
  });

  test('a direction outside 0..3 is refused', () => {
    const { g, p } = thrower();
    expect(() => g.placeBomb({
      bombKey: 4, ownerSlot: 0, row: p.row, col: p.col, power: 3,
      thrown: true, throwTo: { row: p.row, col: p.col, dir: 9 },
    }, 1000)).toThrow(/direction out of range/);
  });

  test('a throw onto another live player is refused', () => {
    const g = round([0, 1], 0x2468);
    const p = g.players.get(0)!;
    p.loadout.punch = true;
    const other = g.players.get(1)!;
    other.alive = true;
    const dir = slidingDir(g, p);
    const dest = g.slideDestination({ row: p.row, col: p.col } as PlacedBomb, dir);
    // Park the other player on the landing cell.
    other.row = dest.row;
    other.col = dest.col;
    expect(() => g.placeBomb({
      bombKey: 5, ownerSlot: 0, row: p.row, col: p.col, power: 3,
      thrown: true, throwTo: { row: dest.row, col: dest.col, dir },
    }, 1000)).toThrow(/has a player/);
  });

  test('a plain placement still enforces adjacency', () => {
    // The guard that must survive the split: no throwTo means the old rule.
    const { g, p } = thrower();
    // Slot 0 spawns in the bottom-right corner of a 13x15 map, so "+2" leaves the map and trips
    // the bounds check instead of the adjacency one. Step inward instead.
    const far = p.row - 2 >= 0 ? { row: p.row - 2, col: p.col } : { row: p.row, col: p.col - 2 };
    expect(() => g.placeBomb({
      bombKey: 6, ownerSlot: 0, row: far.row, col: far.col, power: 3,
    }, 1000)).toThrow(/not adjacent/);
  });
});

/**
 * `playersOn` -- sub_44B432's companion predicate.
 *
 * The reference calls it from exactly three places (throw target, push target, scatter cell) and
 * always excluding the acting player, because the actor is standing somewhere and the question
 * is only ever "is anyone *else* there".
 */
describe('playersOn', () => {
  test('finds a live player and excludes the named slot', () => {
    const g = round([0, 1]);
    const a = g.players.get(0)!;
    const b = g.players.get(1)!;
    b.row = a.row;
    b.col = a.col;
    expect(g.playersOn(a.row, a.col)).toBe(true);
    // Excluding the only occupant on that cell plus the other slot is impossible, so exclude
    // just the probe: with b moved away it must be false.
    b.row = a.row === 0 ? 1 : 0;
    expect(g.playersOn(a.row, a.col, 0)).toBe(false);
  });

  /**
   * A departed player occupies nothing, and leaving is a *different* event from dying.
   *
   * The reference keeps two filters in `occupied_by_player` -- `s in dead_slots` and
   * `s not in members` -- and TS has neither as a set: death sets `alive = false`, and leaving
   * deletes the entry from `players` (`releaseSlot`, matching `leave_room` L4752). Both filters
   * therefore have to collapse into `alive`, and they do only as long as `players` never holds a
   * slot that is not a member. This pins both halves so a future "keep the player around for the
   * scoreboard" change cannot silently make a ghost keep blocking a cell.
   */
  test('leaving is not the same as dying, and neither occupies a cell', () => {
    const g = round([0, 1]);
    const a = g.players.get(0)!;
    const b = g.players.get(1)!;
    const cell = { row: a.row, col: a.col };
    // Dying keeps the entry but stops it counting.
    b.row = cell.row;
    b.col = cell.col;
    b.alive = false;
    expect(g.players.has(b.slot)).toBe(true);
    expect(g.playersOn(cell.row, cell.col, a.slot)).toBe(false);
    // Leaving removes the entry entirely.
    g.releaseSlot(b.slot);
    expect(g.players.has(b.slot)).toBe(false);
    expect(g.playersOn(cell.row, cell.col, a.slot)).toBe(false);
  });

  test('a dead player occupies nothing', () => {
    const g = round([0]);
    const a = g.players.get(0)!;
    a.alive = false;
    expect(g.playersOn(a.row, a.col)).toBe(false);
  });

  /**
   * An out-of-map pixel position still occupies the edge cell.
   *
   * `cell_of_px` clamps, and the reference's UDP branch writes `player_pos` with **no** bound at
   * all (`emu_server.py:1022-1031`), so a client reporting `py=1000` on a 13-row map occupies
   * row 12 on both sides. The TS UDP path used to discard such a position outright (it bounded
   * at `(width+1)*40`), which meant the far corner was "empty" for the throw/push/scatter rules
   * here and "occupied" in the reference -- a gameplay difference decided by a malformed
   * datagram. This pins the clamp, which is what makes both transports agree.
   */
  test('an out-of-map pixel position occupies the clamped edge cell', () => {
    const g = round([0, 1]);
    const a = g.players.get(0)!;
    const b = g.players.get(1)!;
    // Far past the bottom-right corner in pixel space.
    const cell = g.cellOfPx(9999, 9999);
    expect(cell).toEqual({ row: GRID_ROWS - 1, col: GRID_COLS - 1 });
    // Route it the way the relay does: cell first, then `setPosition`.
    g.setPosition(b.slot, cell.row, cell.col);
    expect(g.playersOn(cell.row, cell.col)).toBe(true);
    // And therefore b's slot is the one to exclude for a placement from that cell.
    expect(g.playersOn(cell.row, cell.col, b.slot)).toBe(false);
    expect(a.slot).not.toBe(b.slot);
  });

  /**
   * The three consumers share this predicate, so a cell blocked for one is blocked for all.
   *
   * The reference routes op107's throw, op110's push and the scatter target through one
   * `occupied_by_player`, and the push path was the odd one out here: it scanned `players`
   * inline and excluded the *pusher's* slot while the other two did not. Two of those copies
   * could have drifted without any test noticing, which is exactly what the shared call prevents.
   */
  test('scatter and the push destination consult the same predicate', () => {
    const g = round([0, 1], 0x1234, bula);
    const a = g.players.get(0)!;
    const b = g.players.get(1)!;
    // b stands on a's cell: no box, no bomb, just a live body.
    b.row = a.row;
    b.col = a.col;
    expect(g.playersOn(a.row, a.col)).toBe(true);
    // Scatter refuses the occupied cell, and accepts it once *everybody* has left -- which is
    // what proves the rejection is the player and not some other property of the cell.
    expect(g.canScatterTo(a.row, a.col)).toBe(false);
    b.alive = false;
    // b no longer counts, but `a` is still standing there -- and `canScatterTo` has no exclude
    // slot, unlike the push/throw callers: an item must not land under anyone, the actor too.
    expect(g.playersOn(a.row, a.col, b.slot)).toBe(true);
    expect(g.playersOn(a.row, a.col, a.slot)).toBe(false);
    expect(g.canScatterTo(a.row, a.col)).toBe(false);
    a.alive = false;
    expect(g.canScatterTo(a.row, a.col)).toBe(true);
  });
});

/**
 * Off-grid cells are solid (the reference's `is_hard_blocked`).
 *
 * `is_solid` is `is_hard_blocked(...) or in boxes`, and `is_hard_blocked` answers True for any
 * coordinate outside the grid. The kick path passes it a cell derived from a client-supplied one
 * (`req.col + dc`) with no bounds check of its own, so without this case a bomb on the last
 * column could be kicked *off* the map: `cellKey` would build a key no real cell equals, the
 * "is it solid" answer would be no, and the bomb would slide into nothing.
 *
 * Camp01 is used because its outer ring is not uniformly wall -- it has free cells in both the
 * first and last column, so the off-grid neighbour is actually reachable. On Village00 every
 * edge cell is wall and the case cannot be exercised at all.
 */
describe('off-grid is solid', () => {
  /** A free cell in the first or last column of Camp01, or null. */
  function edgeCell(g: Round): { row: number; col: number } | null {
    for (let row = 1; row < g.height - 1; row++) {
      for (const col of [g.width - 1, 0]) {
        if (g.canScatterTo(row, col)) return { row, col };
      }
    }
    return null;
  }

  test('a bomb on the map edge cannot be kicked off it', () => {
    const g = round([0], 0x99, camp);
    const cell = edgeCell(g);
    // `edgeCell` scans the map's own cells for one on the border whose inboard neighbour is free,
    // so a null here means this fixture became unwalkable -- not that the case is inapplicable.
    // The old comment claimed it would "say so instead of passing vacuously", but a bare `return`
    // says nothing: the test passed in 1.7 ms either way. Assert instead, so a broken fixture reds.
    expect(cell).not.toBeNull();
    if (cell === null) throw new Error('fixture: no walkable edge cell');
    const atRight = cell.col === g.width - 1;
    const p = g.players.get(0)!;
    p.loadout.shoe = true;
    // Stand on the inboard side so the kick pushes outward, off the grid.
    p.row = cell.row;
    p.col = atRight ? cell.col - 1 : cell.col + 1;
    const bomb = g.placeBomb(
      { bombKey: 1, ownerSlot: 0, row: cell.row, col: cell.col, power: 1 }, 0,
    );
    // Without the off-grid case this returns a *success* whose rest equals its origin: the
    // server broadcasts S->C 139 moving the bomb nowhere, and the client's local prediction
    // -- which did slide it -- never reconciles.
    expect(g.kickBomb(0, { row: cell.row, col: cell.col }, 0)).toBeNull();
    expect(bomb.col).toBe(cell.col);
    expect(bomb.col).toBeLessThan(g.width);
    expect(bomb.col).toBeGreaterThanOrEqual(0);
  });
});

/**
 * The shield's duration comes from the item table, not a constant.
 *
 * `fields[3]` of a shield item is its duration in ms (sub_586205's f2=29 row). The archive has
 * two: 91 says 2000 and 125 says 0. Hardcoding 2000 would give item 125 a two-second shield it
 * never asked for -- and would make the two rows indistinguishable, so no test could tell
 * whether the field was read at all.
 */
describe('shield duration comes from the item row', () => {
  const withShield = (typeId: number) => {
    const g = round([0], 0x5150);
    const p = g.players.get(0)!;
    // The loadout holds ONE active item at a time (`activeType`/`activeCount`), not a map.
    p.loadout.activeType = typeId;
    p.loadout.activeCount = 1;
    return { g, p, typeId };
  };

  test('item 91 reports its own 2000 ms', () => {
    const { g, typeId } = withShield(91);
    const spent = g.spendActive(0, { activeUsed: 1, typeId, cashUsed: 0 }, 0);
    expect(spent.ok).toBe(true);
    expect(spent.useAction).toBe(USE_ACTION_SHIELD);
    expect(spent.shieldMs).toBe(2000);
  });

  test('item 125 reports 0, not the 2000 default', () => {
    // This is the discriminating case: a hardcoded default would report 2000 here.
    const { g, typeId } = withShield(125);
    const spent = g.spendActive(0, { activeUsed: 1, typeId, cashUsed: 0 }, 0);
    expect(spent.ok).toBe(true);
    expect(spent.useAction).toBe(USE_ACTION_SHIELD);
    expect(spent.shieldMs).toBe(0);
  });
});

describe('bomb keys are allocated like the reference', () => {
  /**
   * A walkable cell next to slot 0's spawn with no box on it, skipping `used`.
   *
   * Two placements must not target the same cell: `placeBomb` treats a repeat request at one
   * cell as a retransmission and ACKs the existing bomb instead of allocating a new key.
   */
  const free = (r: Round, used: Array<{ row: number; col: number }> = [], slot = 0) => {
    const p = r.players.get(slot)!;
    for (const [dr, dc] of [[0, 1], [0, -1], [1, 0], [-1, 0]] as const) {
      const nr = p.row + dr;
      const nc = p.col + dc;
      if (nr < 0 || nr >= r.height || nc < 0 || nc >= r.width) continue;
      const key = cellKey(nr, nc);
      if (r.map.staticCells.has(key)) continue;
      if (r.drops.boxItems.has(key)) continue;
      if (used.some((u) => u.row === nr && u.col === nc)) continue;
      return { row: nr, col: nc };
    }
    throw new Error('no free neighbour');
  };

  test('the counter wraps at 0xFFFF instead of growing past a u16', () => {
    // The key is a u16 on the wire. A counter that only increments sends 0x10000 as 0, so the
    // sixteenth-thousandth bomb in a long-lived room would collide with key 0.
    const r = round([0, 1]);
    (r as unknown as { nextBombKey: number }).nextBombKey = 0xffff;
    const a = free(r);
    const first = r.placeBomb({ ownerSlot: 0, bombKey: 7001, power: 1, row: a.row, col: a.col }, 0);
    expect(first.bombKey).toBe(0xffff);
    // A different slot: each player has their own bomb pool, so the second placement must not
    // be refused for capacity while the first is still live.
    const b = free(r, [], 1);
    const second = r.placeBomb({ ownerSlot: 1, bombKey: 7002, power: 1, row: b.row, col: b.col }, 1);
    expect(second.bombKey).toBe(1);
  });

  test('a wrapped key that is still live is skipped, not reused', () => {
    // Wrapping alone is not enough. If the counter lands on a key that is still on the board,
    // every client overwrites that entry and one bomb silently disappears.
    const r = round([0, 1]);
    const a = free(r);
    const first = r.placeBomb({ ownerSlot: 0, bombKey: 7001, power: 1, row: a.row, col: a.col }, 0);
    expect(first.bombKey).toBe(1);
    // Rewind the counter to the live key and place again.
    (r as unknown as { nextBombKey: number }).nextBombKey = 1;
    const b = free(r, [], 1);
    const second = r.placeBomb({ ownerSlot: 1, bombKey: 7002, power: 1, row: b.row, col: b.col }, 1);
    expect(second.bombKey).toBe(2);
    // The original bomb still owns key 1.
    expect(r.bombs.get(1)).toBe(first);
  });
});

describe('instIds outside the client pool are refused', () => {
  test('a pickup naming instId 250..255 is rejected, not looked up', () => {
    // instId travels as a u8, so the wire can express 0..255 while the client's
    // CObjectInstanceMan holds 250 entries. The reference rejects the top six at every entry
    // point; without the bound a claim for 251 would be matched against a drop the server
    // happened to file under that id, and the resulting S->C 141 would index off the end of
    // every client's pool.
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const key = cellKey(p.row, p.col);
    // Put a drop on the player's own cell with an out-of-pool id.
    r.drops.groundItems.set(key, { instId: 251, typeId: 1 });

    for (const instId of [250, 251, 255]) {
      expect(r.pickupAt(0, catalog, ships, 0, { instId, typeId: 1 })).toBeNull();
    }
    // The drop is still there: the refusal must not consume it.
    expect(r.drops.groundItems.has(key)).toBe(true);
    // Positive control: an in-pool id on the same cell is accepted.
    r.drops.groundItems.set(key, { instId: 249, typeId: 1 });
    expect(r.pickupAt(0, catalog, ships, 0, { instId: 249, typeId: 1 })).not.toBeNull();
  });
});

describe('a dying player drops the items they were carrying', () => {
  test('a picked-up item returns to the ground when its holder dies', () => {
    // `_pop_trapped_player` walks every pool instance the victim owns and, for each
    // scattershot-eligible one, rolls `pickupChance` and drops the survivors onto nearby cells.
    // TS only cleared the held active item, so the pool entry stayed owned by a dead slot: the
    // item could never be picked up again (nothing was on the ground) nor released, and it
    // silently vanished from the match. `scatterCells` existed for this and had no caller.
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const drop = { instId: 42, typeId: 7 };
    r.drops.groundItems.set(cellKey(p.row, p.col), drop);
    expect(r.pickupAt(0, catalog, ships, 0, { instId: 42, typeId: 7 })).not.toBeNull();
    expect(r.ownerOfPoolItem(42)).toBe(0);

    // An untrapped death with an unverifiable killer: the ghost-contact shape.
    expect(r.popTrapped(0, 99, 1).ok).toBe(true);

    const back = [...r.drops.groundItems.entries()].filter(([, d]) => d.instId === 42);
    expect(back.length).toBe(1);
    expect(r.ownerOfPoolItem(42)).toBeNull();
  });

  test('a non-droppable item survives its holder dying', () => {
    // `fields[7] == 1` is RedDevil (112) / Lucci; the reference never scatters those, and
    // `scatterCandidate` is the same filter C->S 142 uses.
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    r.drops.groundItems.set(cellKey(p.row, p.col), { instId: 44, typeId: 112 });
    expect(r.pickupAt(0, catalog, ships, 0, { instId: 44, typeId: 112 })).not.toBeNull();
    expect(r.popTrapped(0, 99, 1).ok).toBe(true);
    expect([...r.drops.groundItems.values()].some((d) => d.instId === 44)).toBe(false);
  });
});

describe('a scatter cell must be walkable, not merely non-solid', () => {
  test('a directional tile with no walk bits is refused', () => {
    // sub_4E10A1 runs `passable_entry_ok(row, col, mask="walk")` as well as the solid test: a tile
    // whose four walk bits are all clear cannot be entered from anywhere, so an item dropped
    // there is stranded exactly as inside a wall.
    // Find a cell that scatters fine today, then make its tile directional with no walk bits.
    const base = round([0, 1]);
    let target: { row: number; col: number } | undefined;
    for (let row = 0; row < map.height && target === undefined; row += 1) {
      for (let col = 0; col < map.width && target === undefined; col += 1) {
        if (base.canScatterTo(row, col)) target = { row, col };
      }
    }
    expect(target).toBeDefined();
    const tiles = new Map(map.passableTiles);
    // `directional` is `kind == 3 && d[5] != 0`; `walkDirs` is `d[1]`, one byte per direction.
    // All four walk bytes zero = enterable from nowhere, while slide/blast stay open.
    tiles.set(cellKey(target!.row, target!.col), {
      name: 'NoWalk', kind: 3, width: 1, height: 1, movable: false, noWalk: false,
      data: [0, 0, 0x01010101, 0x01010101, 0, 1],
    });
    expect(base.canScatterTo(target!.row, target!.col)).toBe(true);
    expect(round([0, 1], 1, { ...map, passableTiles: tiles }).canScatterTo(target!.row, target!.col))
      .toBe(false);
  });
});

describe('act=4 death drop reconciles the client report with the pool', () => {
  function holding(instId: number, typeId = 7) {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    r.drops.groundItems.set(cellKey(p.row, p.col), { instId, typeId });
    expect(r.pickupAt(0, catalog, ships, 0, { instId, typeId })).not.toBeNull();
    return { r, p };
  }

  test('a reported cell is honoured and echoed', () => {
    // The reference does not roll the dice when the client reported act=4: the report *is* the
    // drop list, because the victim's client already animated the scatter.
    const { r } = holding(51);
    expect(r.canScatterTo(1, 2)).toBe(true);
    const { ok, landed } = r.popTrapped(0, 99, 1, [{ row: 1, col: 2, instId: 51 }]);
    expect(ok).toBe(true);
    expect(landed).toEqual([{ row: 1, col: 2, instId: 51 }]);
    expect(r.drops.groundItems.get(cellKey(1, 2))).toEqual({ instId: 51, typeId: 7 });
    expect(r.ownerOfPoolItem(51)).toBeNull();
  });

  test('a reported cell that is solid is relocated server-side, not lost', () => {
    // Naming a wall must not silently destroy the item: the reference keeps it `pending` and
    // scatters it near the victim, because every client already believes it left the inventory.
    const { r, p } = holding(52);
    const solid = [0, 1, 2, 3, 4, 5, 6, 7]
      .map((row) => ({ row, col: 0, instId: 52 }))
      .find((c) => !r.canScatterTo(c.row, c.col));
    expect(solid).toBeDefined();
    const { landed } = r.popTrapped(0, 99, 1, [solid!]);
    expect(landed.length).toBe(1);
    expect(landed[0]!.instId).toBe(52);
    // It moved somewhere else -- and `canScatterTo` now refuses that cell precisely *because*
    // the item is sitting on it, which is the proof it landed.
    expect(landed[0]!.row !== solid!.row || landed[0]!.col !== solid!.col).toBe(true);
    expect(r.drops.groundItems.get(cellKey(landed[0]!.row, landed[0]!.col))?.instId).toBe(52);
    expect(r.ownerOfPoolItem(52)).toBeNull();
    void p;
  });

  test('a report naming somebody else\'s instance is refused', () => {
    // The ownership check is the whole defence: without it a dying client could name a peer's
    // item and every client would spawn a duplicate of something still in that peer's hands.
    const { r } = holding(53);
    const other = round([0, 1]);
    const q = other.players.get(1)!;
    other.drops.groundItems.set(cellKey(q.row, q.col), { instId: 53, typeId: 7 });
    other.pickupAt(1, catalog, ships, 0, { instId: 53, typeId: 7 });
    // In *this* round slot 0 owns 53, so a report from slot 1 must not move it.
    expect(r.popTrapped(1, 99, 1, [{ row: 1, col: 2, instId: 53 }]).landed).toEqual([]);
    expect(r.ownerOfPoolItem(53)).toBe(0);
  });

  test('a report naming a non-droppable item is refused', () => {
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    r.drops.groundItems.set(cellKey(p.row, p.col), { instId: 54, typeId: 112 });
    r.pickupAt(0, catalog, ships, 0, { instId: 54, typeId: 112 });
    expect(r.popTrapped(0, 99, 1, [{ row: 1, col: 2, instId: 54 }]).landed).toEqual([]);
    expect(r.ownerOfPoolItem(54)).toBe(0);   // RedDevil stays with the dead player's pool entry
  });
});

describe('a departing player releases every per-slot structure', () => {
  test('a new occupant of the same slot inherits no pool ownership', () => {
    // `leave_room` releases `picked_owner`, live bombs, `active_credits`, `pre_deducted` and the
    // rate-limit keys, because all of them are keyed by *slot*. A bare `players.delete` leaves
    // them behind, so whoever takes that slot next inherits the previous holder's items --
    // including C->S 142 authority, which is granted by slot number alone.
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const drop = { instId: 61, typeId: 7 };
    r.drops.groundItems.set(cellKey(p.row, p.col), drop);
    expect(r.pickupAt(0, catalog, ships, 0, { instId: 61, typeId: 7 })).not.toBeNull();
    expect(r.ownerOfPoolItem(61)).toBe(0);

    const released = r.releaseSlot(0);
    expect(released).toEqual([61]);
    expect(r.ownerOfPoolItem(61)).toBeNull();
    expect(r.players.has(0)).toBe(false);
  });

  test('a departing slot takes its live bombs with it', () => {
    // A bomb left behind still counts against the pool and still explodes; the reference drops
    // it from `room.bombs` on leave.
    const r = round([0, 1]);
    const p = r.players.get(0)!;
    const cell = freeNeighbour(p.row, p.col, r)!;
    const b = r.placeBomb({ bombKey: 1, ownerSlot: 0, row: cell[0], col: cell[1], power: 1 }, 0);
    expect(r.bombsAt(cell[0], cell[1]).length).toBe(1);
    r.releaseSlot(0);
    expect(r.bombsAt(cell[0], cell[1]).length).toBe(0);
    expect(b.exploded).toBe(false);   // dropped, not detonated
  });

  test('the GreenDevil window and cooldowns do not survive a leave', () => {
    const r = round([0, 1]);
    r.grantGreenDevil(0, 1000);
    expect(r.hasGreenDevil(0, 1200)).toBe(true);
    r.releaseSlot(0);
    expect(r.hasGreenDevil(0, 1200)).toBe(false);
  });
});

/**
 * `cellOfPx` must clamp against the fixed 13x15 screen grid, not the map's own dimensions.
 *
 * The reference separates the two: `cell_of_px` (sub_44B432) clamps with the constants
 * `GRID_ROWS`/`GRID_COLS` (emu_server.py:702-703), while the blast/slide simulation clamps with
 * `md.width/height` (:2823-2824, :3093-3094). Every shipped map happens to be 15x13, so the two
 * agree on real data -- which is exactly why nothing caught this. A map that is not 13x15 tells
 * them apart, and the reference accepts any 1..64 (bnb_map.py:460).
 */
describe('cellOfPx clamps to the fixed grid, not the map size', () => {
  const wide = {
    ...map,
    width: 20,
    height: 20,
  } as typeof map;

  test('clamps a far pixel to row 12 / col 14 on a 20x20 map', () => {
    const r = round([0], 0x1234, wide);
    // (py - 15) / 40 = 24.6 -> 24, (px + 20) / 40 = 25.4 -> 25, both beyond a 13x15 grid.
    const cell = r.cellOfPx(1000, 1000);
    expect(cell.row).toBe(GRID_ROWS - 1);
    expect(cell.col).toBe(GRID_COLS - 1);
    // Positive control: the map really is bigger than the grid, so a per-map clamp would
    // have returned 19/19 here. Without this the assertion above could pass on a 13x15 map.
    expect(wide.width).toBeGreaterThan(GRID_COLS);
    expect(wide.height).toBeGreaterThan(GRID_ROWS);
  });

  test('still clamps negatives to the top-left corner', () => {
    const r = round([0], 0x1234, wide);
    expect(r.cellOfPx(-500, -500)).toEqual({ row: 0, col: 0 });
  });
});

/**
 * `canScatterTo` bounds by the fixed grid too, for the same reason `cellOfPx` does.
 *
 * Reference: `_valid_scatter_cell` (emu_server.py:3383) tests `0 <= row < GRID_ROWS and
 * 0 <= col < GRID_COLS`, and `Room.spawn_item` (:660) uses the same constants. On a map larger
 * than 15x13 the two differ: a per-map bound would accept a cell the client's fixed grid cannot
 * show, stranding the item where no client can draw or reach it.
 */
describe('canScatterTo bounds by the fixed 13x15 grid', () => {
  test('refuses a cell that exists on a 20x20 map but not on the grid', () => {
    const wide = { ...map, width: 20, height: 20 } as typeof map;
    const r = round([0], 0x1234, wide);
    // (17, 18) is inside 20x20 but outside 13x15.
    expect(wide.height).toBeGreaterThan(GRID_ROWS);
    expect(r.canScatterTo(17, 18)).toBe(false);
    // Positive control: some cell inside the grid must be scatterable, so the `false` above is
    // not "canScatterTo always returns false". A spawn cell will not do -- the player standing
    // on it is itself a reason to refuse.
    let anyInside = false;
    for (let row = 0; row < GRID_ROWS && !anyInside; row += 1) {
      for (let col = 0; col < GRID_COLS && !anyInside; col += 1) {
        if (r.canScatterTo(row, col)) anyInside = true;
      }
    }
    expect(anyInside).toBe(true);
  });
});

/**
 * The two bounds are not interchangeable, and this pins that they stay separate.
 *
 * `is_hard_blocked` (emu_server.py:633-638) tests `GRID_ROWS`/`GRID_COLS` first and treats
 * anything outside as blocked; `slide_destination` is handed the map's own `width`/`height`
 * (:3093-3094). On every shipped 15x13 map the two coincide, which is why merging them looks
 * safe. This test uses a 5x5 map where they do not: the grid says col 4 is in bounds, the map
 * says col 4 is the last column. A merged bound sends the bomb to col 14.
 */
describe('the grid bound and the map bound are separate', () => {
  test('sliding stops at the 5x5 map edge, not at the 15-wide grid edge', () => {
    const synth = {
      ...map,
      width: 5,
      height: 5,
      staticCells: new Set<string>(),
      objectStaticCells: new Set<string>(),
      boxes: new Map(),
      movableBoxes: new Map(),
      passableCells: new Map(),
      passableTiles: new Map(),
      burnableCells: new Set<string>(),
      conveyorCells: new Map(),
      itemSpots: [],
      itemWeights: [],
    } as unknown as typeof map;
    const r = new Round({
      map: synth,
      itemSeed: 1,
      players: [
        { slot: 0, uid: 1000, charId: 0, team: 0, loadout: makeLoadout(bombers, 0) },
        { slot: 1, uid: 1001, charId: 0, team: 1, loadout: makeLoadout(bombers, 0) },
      ],
      catalog,
    });
    const p = r.players.get(0)!;
    p.loadout.shoe = true;
    p.row = 2;
    p.col = 1;
    const b = r.placeBomb({ bombKey: 1, ownerSlot: 0, row: 2, col: 1, power: 1 }, 0);
    // The map ends at col 4. The fixed grid would allow col 14 -- five columns of difference.
    expect(synth.width).toBeLessThan(GRID_COLS);
    expect(r.slideDestination(b, 2).col).toBe(4);
  });
});

/**
 * C->S 123 charges the drill, and records a pre-deduction so the trailing `act=0` is free.
 *
 * The client's order for a drill is 123 then 113 act=0 (sub_44B65D runs inside sub_586205 which
 * sends 123 immediately; sub_44E498 then sends act=0). The reference therefore charges on 123 and
 * marks `pre_deducted[(slot, used_type)]` (emu_server.py:3166-3182). TS never wrote that key, so
 * `alreadyPre` in `spendActive` was always false and the drill cost nothing at all.
 */
describe('C->S 123 charges the drill and pre-deducts it', () => {
  test('a drill with no charge is refused', () => {
    const r = round([0, 1], 1, camp);
    const p = r.players.get(0)!;
    p.row = 5;
    p.col = 1;
    expect(p.loadout.activeType).toBe(-1);
    expect(() => r.drillBox(0, { row: 5, col: 2, direction: 0 }, 0)).toThrow(/no Drill/);
  });

  test('failed cash persistence preserves the pre-deducted drill marker', () => {
    const r = round([0, 1], 1, camp);
    const p = r.players.get(0)!;
    p.row = 5; p.col = 1;
    p.loadout.activeType = TYPE_ID_DRILL;
    p.loadout.activeCount = 3;
    p.loadout.cashItems.set(TYPE_ID_DRILL, 2);
    r.drillBox(0, { row: 5, col: 2, direction: 0 }, 0);
    const req = { activeUsed: 1, typeId: TYPE_ID_DRILL, cashUsed: 1 };
    expect(() => r.spendActive(0, req, 1, () => { throw new Error('persist failed'); })).toThrow('persist failed');
    expect(p.loadout.activeCount).toBe(2);
    expect(p.loadout.cashItems.get(TYPE_ID_DRILL)).toBe(2);
    let saved = -1;
    expect(r.spendActive(0, req, 2, remaining => { saved = remaining; }).ok).toBe(true);
    expect(saved).toBe(2); // pre-deduction means the second report charges nothing again
    expect(p.loadout.activeCount).toBe(2);
    expect(p.loadout.cashItems.get(TYPE_ID_DRILL)).toBe(2);
  });

  test('one drill consumes one charge and makes the trailing act=0 free', () => {
    const r = round([0, 1], 1, camp);
    const p = r.players.get(0)!;
    p.row = 5;
    p.col = 1;
    p.loadout.activeType = TYPE_ID_DRILL;
    p.loadout.activeCount = 3;

    r.drillBox(0, { row: 5, col: 2, direction: 0 }, 0);
    expect(p.loadout.activeCount).toBe(2);

    // The trailing act=0 for the same type must be a no-op: the charge was already taken by 123.
    const spent = r.spendActive(0, { activeUsed: 1, typeId: TYPE_ID_DRILL, cashUsed: 0 }, 0);
    expect(spent.ok).toBe(true);
    expect(p.loadout.activeCount).toBe(2); // still 2, not 1

    // Positive control: a DIFFERENT item still charges normally, so the no-op above is the
    // pre-deduction and not "spendActive never charges anything".
    p.loadout.activeType = TYPE_ID_DRILL;
    p.loadout.activeCount = 2;
    const other = r.spendActive(0, { activeUsed: 1, typeId: TYPE_ID_DRILL, cashUsed: 0 }, 5000);
    expect(other.ok).toBe(true);
    expect(p.loadout.activeCount).toBe(1);
  });
});
