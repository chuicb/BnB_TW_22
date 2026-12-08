/**
 * `Attr/MapGroup`, the table that turns C->S 93's (groupIdx, subIdx) pair into a map name.
 *
 * Verified against the real archive, and against the reference implementation's decode of the
 * same bytes: the three groups and their sizes are the fact that matters, because a wrong
 * offset here silently starts the round on a different map than the chief picked.
 */
import { describe, expect, test } from 'bun:test';
import { Archive } from '../src/game/archive.ts';
import { parseMapGroups } from '../src/game/mapgroup.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const archive = await (async () => {
  const [idx, idd] = await Promise.all([
    Bun.file(`${ROOT}Fx.idx`).arrayBuffer(),
    Bun.file(`${ROOT}Fx.idd`).arrayBuffer(),
  ]);
  return Archive.fromBytes('Fx', new Uint8Array(idx), new Uint8Array(idd));
})();

describe('Attr/MapGroup', () => {
  const groups = parseMapGroups(archive.readCdata('Attr/MapGroup'));

  test('the archive has the three groups the reference sees', () => {
    expect(groups).toHaveLength(3);
    expect(groups.map((g) => g.name)).toEqual([
      'PraticeMapGroup',
      'LadderMapGroup',
      'ReBirthMapGroup',
    ]);
  });

  test('the group sizes match, which is what the subIdx bound depends on', () => {
    expect(groups.map((g) => g.mapNames.length)).toEqual([45, 6, 2]);
  });

  test('index equals position, so a wire index addresses the right group', () => {
    expect(groups.map((g) => g.index)).toEqual([0, 1, 2]);
  });

  test('the names are usable map names, not mojibake', () => {
    expect(groups[0]!.mapNames[0]).toBe('Village00');
    expect(groups[1]!.mapNames).toEqual([
      'Camp08', 'Factory07', 'Forest07', 'Village10', 'Tomb12', 'Patrit14',
    ]);
  });

  test('every name in the ladder group resolves in the archive', () => {
    // Only the ladder group is checked for resolvability. ReBirth's two entries are literally
    // "Tomb?" / "Cemetery?" -- the question marks are in the data, not a decode failure -- so a
    // blanket "every name must load" assertion would be asserting something untrue.
    const entry = (n: string): boolean => archive.has(`Map/${n}.i16`) || archive.has(`Map/${n}`);
    expect(groups[1]!.mapNames.filter((n) => !entry(n))).toEqual([]);
  });

  test('the practice group does not contain every map, which is why it is not a fallback', () => {
    // Concrete rather than incidental: Camp01 is a real, loadable map that appears in no group.
    // Anything that treats "not in MapGroup" as "unknown map" therefore has to fall back to the
    // room's own mapId instead of assuming group 0 covers the archive.
    expect(groups.some((g) => g.mapNames.includes('Camp01'))).toBe(false);
    expect(archive.has('Map/Camp01.i16') || archive.has('Map/Camp01')).toBe(true);
  });

  test('a truncated table is rejected rather than silently short', () => {
    const raw = archive.readCdata('Attr/MapGroup');
    expect(() => parseMapGroups(raw.subarray(0, 8))).toThrow();
  });
});
