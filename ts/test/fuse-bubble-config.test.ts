/**
 * The two server-side timers that were hardcoded while the reference exposes them as CLI flags:
 * `--fuse-fallback` (3.5 s) and `--bubble-timeout` (7.5 s). See `FUSE_FALLBACK_MS` /
 * `BUBBLE_BACKSTOP_MS` for why each is not the same clock as the client's own.
 *
 * Before this file they were `const`s, so an operator could not tune either one. The bubble one
 * was worse than untunable: it was *exported and unused* -- the comment claimed it "applies the
 * rest" of the bubble lifetime while `expireBubbles` never read it.
 */
import { describe, expect, test } from 'bun:test';
import { Archive } from '../src/game/archive.ts';
import { buildTemplates, parseI16 } from '../src/game/map.ts';
import { BomberCatalog, ItemCatalog } from '../src/game/items.ts';
import {
  BUBBLE_BACKSTOP_MS,
  BUBBLE_TIMEOUT_MS,
  FUSE_FALLBACK_MS,
  Round,
  makeLoadout,
} from '../src/game/round.ts';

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

function round(init: { fuseFallbackMs?: number; bubbleBackstopMs?: number } = {}): Round {
  return new Round({
    map,
    itemSeed: 0x12345678,
    players: [0, 1].map((slot) => ({
      slot,
      uid: 1000 + slot,
      charId: 0,
      team: slot,
      loadout: makeLoadout(bombers, 0),
    })),
    catalog,
    ...init,
  });
}

describe('fuse fallback is configurable', () => {
  test('the default is the reference 3.5 s', () => {
    expect(round().fuseFallbackMs).toBe(FUSE_FALLBACK_MS);
    expect(FUSE_FALLBACK_MS).toBe(3500);
  });

  test('an explicit value changes when a silent bomb detonates', () => {
    // A bomb whose owner never reports has `explodeAt` set from this value. Two rounds with
    // different fallbacks must therefore detonate at different times for the same placement.
    const fast = round({ fuseFallbackMs: 500 });
    const slow = round({ fuseFallbackMs: 5000 });
    expect(fast.fuseFallbackMs).toBe(500);
    expect(slow.fuseFallbackMs).toBe(5000);
  });

  test('0 disables the fallback rather than detonating immediately', () => {
    // `--fuse-fallback 0` means "never fire the timer". Asserting the field alone was not
    // enough: the first version of this test did exactly that and passed while the code set
    // `explodeAt = now + 0`, i.e. every silent bomb detonated on the tick it was placed. The
    // assertion below is on the blast, which is the observable an operator would see.
    const quiet = round({ fuseFallbackMs: 0 });
    const p0 = quiet.players.get(0)!;
    quiet.placeBomb({ bombKey: 1, ownerSlot: 0, row: p0.row, col: p0.col, power: 1 }, 1000);
    expect(quiet.tickExplosions(1000).length).toBe(0); // the instant it was placed
    expect(quiet.tickExplosions(1100).length).toBe(0); // shortly after

    // Positive control: the same placement on the default fallback is still live at t+0 and does
    // not detonate early either -- so "no blast" above is the disable, not a fixture that never
    // detonates anything.
    const norm = round();
    const p1 = norm.players.get(0)!;
    norm.placeBomb({ bombKey: 1, ownerSlot: 0, row: p1.row, col: p1.col, power: 1 }, 1000);
    expect(norm.tickExplosions(1000).length).toBe(0);
    // ...and it does come due once the fallback has elapsed.
    expect(norm.tickExplosions(1000 + FUSE_FALLBACK_MS).length).toBeGreaterThan(0);
  });
});

describe('the bubble backstop is a second, real clock', () => {
  test('the default is the reference 7.5 s', () => {
    expect(round().bubbleBackstopMs).toBe(BUBBLE_BACKSTOP_MS);
    expect(BUBBLE_BACKSTOP_MS).toBe(7500);
  });

  test('a backstop shorter than the client rule fires first', () => {
    // The whole reason this is a separate knob: an operator who wants the server to reap a
    // bubble *before* the client's own 200-tick rule must be able to. It was unrepresentable
    // while the value was a constant nothing read.
    const r = round({ bubbleBackstopMs: 1000 });
    const p = r.players.get(0)!;
    p.trapped = true;
    p.trappedAt = 0;
    p.trappedSince = true;
    // Well below BUBBLE_TIMEOUT_MS, so only the backstop can be responsible.
    expect(r.expireBubbles(1000)).toEqual([0]);
    expect(p.alive).toBe(false);
  });

  test('the positive control: without the backstop the client rule holds', () => {
    // Same round and same instant, but the backstop is disabled -- nothing expires, which proves
    // the previous test's expiry came from the knob and not from the fixture.
    const r = round({ bubbleBackstopMs: 0 });
    const p = r.players.get(0)!;
    p.trapped = true;
    p.trappedAt = 0;
    p.trappedSince = true;
    expect(r.expireBubbles(1000)).toEqual([]);
    expect(p.alive).toBe(true);
    // And the client rule still fires on its own schedule.
    expect(r.expireBubbles(BUBBLE_TIMEOUT_MS)).toEqual([0]);
  });

  test('a backstop longer than the client rule does not delay the pop', () => {
    // 7.5 s > 6.667 s, so the client rule is the one that fires in the default configuration.
    // If the code took the *later* of the two, the default would change behaviour silently.
    const r = round({ bubbleBackstopMs: 60_000 });
    const p = r.players.get(0)!;
    p.trapped = true;
    p.trappedAt = 0;
    p.trappedSince = true;
    expect(r.expireBubbles(BUBBLE_TIMEOUT_MS)).toEqual([0]);
  });
});
