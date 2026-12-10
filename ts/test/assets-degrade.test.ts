/**
 * Asset loading must degrade, not abort the server (emu_server.py:1399-1417).
 *
 * The reference loads `Attr/ItemAttr` and `Attr/BomberAttr` lazily and returns `None` with a
 * warning when either is missing, leaving drop pre-allocation disabled but the lobby, chat, room
 * and match flow fully usable. This port read all four tables unconditionally inside the
 * `GameAssets` constructor, so one absent entry threw `ResourceFormatError` out of
 * `GameAssets.open` and the process never came up.
 */
import { describe, expect, test } from 'bun:test';
import { Archive } from '../src/game/archive.ts';
import { GameAssets } from '../src/server/assets.ts';

/**
 * An archive holding exactly the named entries of the real one.
 *
 * Copying the entry list rather than synthesising payloads keeps the test about *absence*: the
 * tables that are present still decode normally, which is what makes the difference between
 * "degraded" and "everything broken" observable.
 */
function subset(names: readonly string[]): { archive: Archive; dropped: string[] } {
  const real = Archive.fromBytes(
    'Fx',
    require('fs').readFileSync(new URL('../../Fx.idx', import.meta.url).pathname),
    require('fs').readFileSync(new URL('../../Fx.idd', import.meta.url).pathname),
  );
  const keep = real.entries.filter((e) => names.includes(e.name));
  const payload = require('fs').readFileSync(new URL('../../Fx.idd', import.meta.url).pathname);
  return {
    archive: new Archive('Fx', keep, payload),
    dropped: real.entries.map((e) => e.name).filter((n) => !names.includes(n)),
  };
}

describe('asset degradation', () => {
  test('a missing Attr/ItemAttr yields an empty catalog instead of throwing', () => {
    // Everything except ItemAttr, so the failure is the one specific entry.
    const { archive } = subset(['Attr/BomberAttr', 'Attr/MapGroup', 'ObjectTable/ObjectTable', 'TileInfo/TileInfoList']);
    const logs: string[] = [];
    const assets = GameAssets.fromArchive(archive, (m) => logs.push(m));

    // The server is up: the catalog exists and simply has no rows.
    expect(assets.items).toBeDefined();
    expect(assets.items.get(1)).toBeUndefined();
    // And the failure is reported rather than swallowed silently.
    expect(logs.some((l) => l.includes('Attr/ItemAttr'))).toBe(true);
  });

  test('a missing object table leaves maps loadable without templates', () => {
    const { archive } = subset(['Attr/ItemAttr', 'Attr/BomberAttr', 'Attr/MapGroup']);
    const logs: string[] = [];
    const assets = GameAssets.fromArchive(archive, (m) => logs.push(m));

    expect(assets.objectTemplates).toEqual([]);
    expect(logs.some((l) => l.includes('object templates'))).toBe(true);
    // Positive control: the tables that *were* present still decoded.
    expect(assets.items.get(1)).toBeDefined();
  });
});
