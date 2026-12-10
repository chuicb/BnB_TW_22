/**
 * The default map's id and name must name the same map.
 *
 * The reference keeps no independent name: `:1139` is
 * `self.default_map_name = valid_ids.get(self.default_map_id, "")`, and every later assignment
 * writes the pair together from the table (`:1386-1387`, `:2221-2222`). It has no `--map-name`.
 *
 * This port accepted the two as separate config fields, so a caller could pass
 * `defaultMapId: 0, defaultMapName: 'Village00'` -- and 28 test files did exactly that. Id 0 is
 * `Bonus01`; `Village00` is 298. Because `loadMap` resolves by name first, the room *simulated*
 * Village00 while carrying id 0, and S->C 113 writes both fields, so the client was told two
 * different maps at once. §114 fixed the same drift in the default-map *fallback*; this is the
 * same defect one layer up, in the config surface.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer, resolveDefaultMap } from '../src/server/bnb-server.ts';
import { GameAssets } from '../src/server/assets.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const assets = GameAssets.open(ROOT, () => {})!;
const servers: BnbServer[] = [];

afterEach(async () => {
  for (const s of servers.splice(0)) await s.stop?.();
});

function make(cfg: { defaultMapId?: number; defaultMapName?: string }): { server: BnbServer; logs: string[] } {
  const logs: string[] = [];
  const server = new BnbServer({
    host: '127.0.0.1',
    loginPort: 0,
    channelPort: 0,
    redirectIp: '127.0.0.1',
    assetRoot: ROOT,
    allowSolo: true,
    log: (m) => logs.push(m),
    ...cfg,
  });
  servers.push(server);
  return { server, logs };
}

describe('the default map name derives from the id', () => {
  test('the table says Village00 is 298 and Bonus01 is 0', () => {
    // The premise of the whole section. Without this, the rest could pass for the wrong reason.
    expect(resolveDefaultMap(298, assets).name).toBe('Village00');
    expect(resolveDefaultMap(0, assets).name).toBe('Bonus01');
  });

  test('a name that disagrees with the id is refused, and the table wins', () => {
    const { server, logs } = make({ defaultMapId: 298, defaultMapName: 'Camp01' });
    const cfg = (server as unknown as { channelDispatcher: { cfg: { defaultMapName: string; defaultMapId: number } } })
      .channelDispatcher.cfg;
    // Camp01 is a real map (18) but not the one id 298 names.
    expect(cfg.defaultMapName).toBe('Village00');
    expect(cfg.defaultMapId).toBe(298);
    // Refusing silently would leave an operator convinced their flag took effect.
    expect(logs.some((l) => l.includes('disagrees') && l.includes('Camp01'))).toBe(true);
  });

  test('an agreeing name is accepted without a warning', () => {
    // Positive control: the check is an equality test, not "always refuse a supplied name".
    const { server, logs } = make({ defaultMapId: 298, defaultMapName: 'Village00' });
    const cfg = (server as unknown as { channelDispatcher: { cfg: { defaultMapName: string } } })
      .channelDispatcher.cfg;
    expect(cfg.defaultMapName).toBe('Village00');
    expect(logs.some((l) => l.includes('disagrees'))).toBe(false);
  });

  test('id 0 alone gives Bonus01, not Village00', () => {
    // The old fixture combination, now that nothing can relabel it: asking for id 0 gets Bonus01.
    const { server } = make({ defaultMapId: 0 });
    const cfg = (server as unknown as { channelDispatcher: { cfg: { defaultMapName: string } } })
      .channelDispatcher.cfg;
    expect(cfg.defaultMapName).toBe('Bonus01');
  });
});
