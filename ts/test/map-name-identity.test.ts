/**
 * Map identity: `mapId` <-> `mapName` must round-trip through the archive *as shipped*.
 *
 * Three separate hazards live here, and each has a different correct answer:
 *
 *   1. **Archive casing is load-bearing data, not formatting.** The archive contains
 *      `Map/Xmas17` next to `Map/xmas15` / `Map/xmas16`. Casing must be preserved in
 *      `mapName` because the client echoes it back and compares; lowercasing it for identity
 *      would be wrong even though it happens to be collision-free *today*.
 *   2. **Only the `Map/` prefix test is case-insensitive** (`_mbsnbicmp` at `CA.exe.c:225078`).
 *      That is a different question from name identity and must not be conflated with it.
 *   3. **`.i16` stripping is a no-op on this data.** `assets.ts` strips a trailing `.i16`, but
 *      no `Map/` entry in any shipped archive carries that suffix, so the strip never fires.
 *      It is harmless; asserting it is a no-op is what stops someone "fixing" it later.
 *
 * The specific numbers (`Village00` at id 298, 319 maps) are the ones the spec prints and the
 * server CLI defaults to, so they are pinned rather than recomputed.
 */
import { describe, expect, test } from 'bun:test';
import { Archive } from '../src/game/archive.ts';
import { GameAssets } from '../src/server/assets.ts';

const assets = GameAssets.open(new URL('../..', import.meta.url).pathname);
const names = assets.names();

describe('map name identity', () => {
  test('the map table is 319 entries and Village00 is id 298', () => {
    expect(names.length).toBe(319);
    expect(names[298]).toBe('Village00');
    expect(assets.mapById(298)?.name).toBe('Village00');
  });

  test('no Map/ entry carries a .i16 suffix, so the strip is a no-op', () => {
    // If this ever becomes non-zero the strip starts mattering and the `.i16` handling in
    // `mapByName` / `load` needs to be re-derived, not just left in place.
    expect(names.filter((n) => /\.i16$/i.test(n))).toEqual([]);
    // But stripping must remain harmless: asking for either spelling finds the same map.
    expect(assets.mapByName('Village00.i16')?.mapId).toBe(298);
    expect(assets.mapByName('Village00')?.mapId).toBe(298);
  });

  test('archive casing is preserved, including the odd ones out', () => {
    // These are the entries that would be silently rewritten by a lowercasing "cleanup".
    expect(names).toContain('Xmas17');
    expect(names).toContain('xmas15');
    expect(names).toContain('xmas16');
    expect(names).toContain('Pangland13');
    expect(names).toContain('PangLand15');
    expect(names).toContain('forest21');
    expect(names).toContain('kfg01');
    expect(names).toContain('patrit19');

    // Every name is exactly the archive path with the 4-byte `Map/` prefix removed -- no
    // normalisation, no extension handling.
    const archive = Archive.fromBytes(
      'Fx',
      new Uint8Array(require('fs').readFileSync(new URL('../../Fx.idx', import.meta.url).pathname)),
      new Uint8Array(require('fs').readFileSync(new URL('../../Fx.idd', import.meta.url).pathname)),
    );
    const raw = archive.mapEntryNames();
    expect(raw.length).toBe(319);
    for (let i = 0; i < raw.length; i++) {
      expect(raw[i]!.path).toBe(`Map/${raw[i]!.name}`);
      expect(raw[i]!.name).toBe(names[i]!);
    }
  });

  test('the prefix test is case-insensitive while identity is not', () => {
    // `mapEntryNames` lowercases only to decide "is this under Map/", then slices the original.
    // A name that differs only by case from another must stay a distinct id.
    const archive = Archive.fromBytes(
      'Fx',
      new Uint8Array(require('fs').readFileSync(new URL('../../Fx.idx', import.meta.url).pathname)),
      new Uint8Array(require('fs').readFileSync(new URL('../../Fx.idd', import.meta.url).pathname)),
    );
    const entries = archive.mapEntryNames().map((m) => m.path);
    expect(entries.every((p) => p.toLowerCase().startsWith('map/'))).toBe(true);
    // 319 distinct paths, and they are all still distinct case-insensitively (so no id clash).
    expect(new Set(entries).size).toBe(319);
    expect(new Set(entries.map((p) => p.toLowerCase())).size).toBe(319);
  });

  test('every map id resolves to a map that parses', () => {
    // Id -> payload -> parse is the path the server takes on S->C 113; a single bad id would
    // fail the whole load for one room, so check all 319 rather than a sample.
    for (let id = 0; id < names.length; id++) {
      const md = assets.mapById(id);
      expect(md).not.toBeNull();
      expect(md!.mapId).toBe(id);
    }
  });
});
