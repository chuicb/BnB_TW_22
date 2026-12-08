/**
 * S->C 125 relay enablement, unit level.
 *
 * The end-to-end tests in match.test.ts cover the negotiation for real two-player rooms, but
 * the two properties that matter most here are cheap to state directly: an edge is announced
 * once, and with no relay configured nothing is announced at all.
 */
import { describe, expect, test } from 'bun:test';
import { GameChannels } from '../src/server/game-channel.ts';
import { Lobby } from '../src/server/room.ts';
import { Session } from '../src/server/session.ts';

function makeGames(relay: { ip: number; port: number } | null): GameChannels {
  return new GameChannels({
    loadMap: () => null,
    catalog: null as never,
    bombers: null as never,
    relay: () => relay,
    log: () => {},
    now: () => Date.now(),
    schedule: () => ({ cancel: () => {} }),
  } as never);
}

function makeRoom(withRelay = true) {
  const games = makeGames(withRelay ? { ip: 0x7f000001, port: 9000 } : null);
  const lobby = new Lobby();
  const chief = new Session('channel', 'chief');
  const room = lobby.create({
    session: chief,
    title: 't',
    mapId: 0,
    mapName: 'Village00',
    charId: 0,
    world: 0,
    channel: 0,
  });
  if (room === null) throw new Error('room cap reached');
  return { games, room, lobby };
}

describe('ensureRelayLink', () => {
  test('announces an edge once and reports the change', () => {
    const { games, room } = makeRoom();
    const a = new Session('channel', 'a');
    const b = new Session('channel', 'b');
    const ma = room.add(a, 1, 0);
    const mb = room.add(b, 2, 0);
    expect(games.ensureRelayLink(room, ma, mb)).toBe(true);
    // Same edge again: no change, and no second packet.
    expect(games.ensureRelayLink(room, ma, mb)).toBe(false);
    expect(room.relayLinks.size).toBe(1);
  });

  test('the reverse edge is independent', () => {
    // Directed, not a pair: A->B being enabled says nothing about B->A. Treating this as an
    // unordered pair would silently skip the reverse notification on C->S 147.
    const { games, room } = makeRoom();
    const a = new Session('channel', 'a');
    const b = new Session('channel', 'b');
    const ma = room.add(a, 1, 0);
    const mb = room.add(b, 2, 0);
    expect(games.ensureRelayLink(room, ma, mb)).toBe(true);
    expect(games.ensureRelayLink(room, mb, ma)).toBe(true);
    expect(room.relayLinks.size).toBe(2);
  });

  test('with no relay configured the edge is recorded but nothing is sent', () => {
    // Sending 125 would tell the client to prefix every datagram for a relay that is not there.
    const { games, room } = makeRoom(false);
    const a = new Session('channel', 'a');
    const b = new Session('channel', 'b');
    const ma = room.add(a, 1, 0);
    const mb = room.add(b, 2, 0);
    expect(games.ensureRelayLink(room, ma, mb)).toBe(false);
    // Recorded anyway: the decision is made, so a retry should not repeat it.
    expect(room.relayLinks.size).toBe(1);
  });
});
