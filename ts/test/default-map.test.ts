/**
 * The default map fallback chain mirrors the reference (emu_server.py:1128-1141).
 *
 * An explicit `--map-id` wins when that id exists; otherwise the reference uses
 * `DEFAULT_MAP_ID` (298, Village00 -- the FFA map the spec's worked examples assume), then the
 * lowest loaded id, then 0. TS used to hardcode `?? 0`, which silently picked `Bonus01` for
 * every default room.
 *
 * The helper is a pure function so the chain is testable without a socket; the wiring into
 * `ChannelConfig` is one line and is covered by every end-to-end test that creates a room.
 */
import { describe, expect, test } from 'bun:test';
import { DEFAULT_MAP_ID, resolveDefaultMap } from '../src/server/bnb-server.ts';

/** A fake asset table: ids are dense from 0, as the archive's `Map/` entries are. */
function table(count: number): { names(): readonly string[] } {
  return { names: () => Array.from({ length: count }, (_, i) => `Map${String(i).padStart(3, '0')}`) };
}

describe('resolveDefaultMap', () => {
  test('with no explicit default it picks DEFAULT_MAP_ID, not map 0', () => {
    const r = resolveDefaultMap(undefined, table(319));
    expect(r.id).toBe(DEFAULT_MAP_ID);
    expect(r.id).not.toBe(0);
    // The name is derived from the table for the id actually chosen, so the two cannot drift.
    expect(r.name).toBe(`Map${String(DEFAULT_MAP_ID).padStart(3, '0')}`);
  });

  test('an explicit id that exists is used verbatim', () => {
    expect(resolveDefaultMap(3, table(319)).id).toBe(3);
  });

  test('an explicit id outside the table falls back to DEFAULT_MAP_ID', () => {
    // Positive control: the same broken id on a table that does NOT contain 298 must fall to
    // the lowest id instead, which proves the branch order rather than "298 always wins".
    expect(resolveDefaultMap(60_000, table(319)).id).toBe(DEFAULT_MAP_ID);
    expect(resolveDefaultMap(60_000, table(10)).id).toBe(0);
  });

  test('with no assets at all it keeps the requested id and an empty name', () => {
    expect(resolveDefaultMap(undefined, null)).toEqual({ id: 0, name: '' });
    expect(resolveDefaultMap(7, null)).toEqual({ id: 7, name: '' });
  });
});
