/**
 * Determinism of the item plan.
 *
 * The client generates drops locally from the round's `itemSeed` (spec L893), so the server's plan
 * and the client's must be the same function of the same seed. If the plan depended on anything
 * else -- insertion order, wall clock, a call counter -- the two sides would disagree and the
 * client would show items the server does not have, or miss items it does.
 *
 * These tests are the guard for "the seed is the only input": same seed reproduces exactly, and
 * different seeds are actually different (a constant plan would satisfy the first test alone).
 */
import { describe, expect, test } from 'bun:test';
import { GameAssets } from '../src/server/assets.ts';
import { planMapDrops } from '../src/game/items.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const assets = GameAssets.open(ROOT);

function plan(seed: number) {
  const md = assets.mapByName('Village00');
  if (md === null) throw new Error('Village00 missing from the archive');
  return planMapDrops(md, assets.items, seed);
}

function fingerprint(p: ReturnType<typeof plan>): string {
  const box = [...p.boxItems.entries()].map(([k, v]) => `${k}=${v.typeId}:${v.instId}`).sort();
  const ground = [...p.groundItems.entries()].map(([k, v]) => `${k}=${v.typeId}:${v.instId}`).sort();
  return `${box.join('|')}#${ground.join('|')}`;
}

describe('item plan determinism', () => {
  test('the same seed produces the same plan, twice', () => {
    const a = plan(0x1234abcd);
    const b = plan(0x1234abcd);
    expect(fingerprint(b)).toBe(fingerprint(a));
  });

  test('a different seed produces a different plan', () => {
    // Without this, a plan that ignored the seed entirely would still pass the test above.
    const a = fingerprint(plan(0x1234abcd));
    const b = fingerprint(plan(0x1234abce));
    expect(b).not.toBe(a);
  });

  test('a seed of 0 is not treated as "unset"', () => {
    // `startRound` re-rolls a 0 seed because the reference reads it as unset and would re-roll per
    // client. The plan itself must still be a pure function of whatever it is given.
    const a = plan(0);
    const b = plan(0);
    expect(fingerprint(b)).toBe(fingerprint(a));
    expect(fingerprint(plan(0))).not.toBe(fingerprint(plan(1)));
  });

  test('every pre-assigned instance id is inside the 250-slot pool', () => {
    // Spec L893: on-the-wire instId is the CItemSpotOwner pool index, 0..249. An id outside that
    // range is an out-of-bounds write on the client.
    const p = plan(0x5eed);
    for (const v of [...p.boxItems.values(), ...p.groundItems.values()]) {
      expect(v.instId).toBeGreaterThanOrEqual(0);
      expect(v.instId).toBeLessThan(250);
    }
  });
});
