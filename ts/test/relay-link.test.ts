/**
 * S->C 125 relay enablement, unit level.
 *
 * The end-to-end tests in match.test.ts cover the negotiation for real two-player rooms, but
 * the two properties that matter most here are cheap to state directly: an edge is announced
 * once, and with no relay configured nothing is announced at all.
 */
import { describe, expect, test } from 'bun:test';
import { GameChannels } from '../src/server/game-channel.ts';
import { advertiseRelay } from '../src/server/bnb-server.ts';
import { GameAssets } from '../src/server/assets.ts';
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
  test('a relay that exists but has no bound port advertises nothing', () => {
    // `UdpRelayHost.stop()` sets `boundPort = null` but leaves the object in place, and
    // `BnbServer.stop()` stops the relay *before* the channel -- so a channel action queued
    // behind the relay teardown sees a host object with no port.
    //
    // The reference gates on `if not self.udp_port` (emu_server.py:3959), which is falsy for 0.
    // Gating only on "the host object is null" made that window return `{port: 0}`, which is
    // non-null, so `ensureRelayLink` sent S->C 125 telling the client to begin its 8-byte relay
    // copy at an address S->C 135 had already refused to advertise (`roundStart` emits
    // `relayPort = 0` and suppresses the whole peer table when the port is falsy).
    //
    // Tested on `advertiseRelay`, the decision itself: the injection point in these tests takes
    // whatever `relay()` returned and cannot see how it was built.
    expect(advertiseRelay('10.20.30.40', null)).toBeNull();
    expect(advertiseRelay('10.20.30.40', 0)).toBeNull();
    // A real port still produces both encodings.
    expect(advertiseRelay('10.20.30.40', 4000)).toEqual({
      ip: 0x281e140a, peerIp: 0x0a141e28, port: 4000,
    });
  });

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

/**
 * C->S 147/149 are only accepted from a reporter who is actually in the match.
 *
 * `_game_peer` (`emu_server.py:3937-3949`) refuses unless the reporter's phase is `game_loading`
 * or `game`. Nothing checked that here, and the window is reachable: a player who leaves a
 * started room is moved to phase `lobby` while the survivors' match keeps running
 * (`channel.ts:1941`), so their frame could still flip two *active* players onto the TCP relay
 * -- one S->C 125 each, and a relay edge that then suppresses the real one.
 *
 * The reference drops the frame, so the observable difference is an S->C 125 that never happens.
 * Only the reporter's phase is checked: the peer may legitimately still be loading.
 */
describe('UDP health reports are gated on the reporter being in the match', () => {
  test('a reporter outside game_loading/game is refused', () => {
    const { games, room } = makeRoom();
    const a = new Session('channel', 'a');
    const b = new Session('channel', 'b');
    const ma = room.add(a, 1, 0);
    const mb = room.add(b, 2, 0);
    room.started = true;
    ma.session.phase = 'game';
    for (const phase of ['lobby', 'prepare', 'channel_auth'] as const) {
      ma.session.phase = phase;
      expect({ phase, peer: games.peerIn(room, ma.session, 2) }).toEqual({ phase, peer: null });
    }
    ma.session.phase = 'game';
    expect(games.peerIn(room, ma.session, 2)).toBe(mb);
  });

  test('the peer may still be loading while the reporter is in game', () => {
    const { games, room } = makeRoom();
    const ma = room.add(new Session('channel', 'a'), 1, 0);
    const mb = room.add(new Session('channel', 'b'), 2, 0);
    room.started = true;
    ma.session.phase = 'game';
    mb.session.phase = 'game_loading';
    expect(games.peerIn(room, ma.session, 2)).toBe(mb);
  });
});

describe('a slot reused after a leave re-negotiates its relay edges', () => {
  test('remove() drops every edge touching the slot, in both directions', () => {
    // Slots are recycled. If the departed slot's edges survive, the next occupant inherits an
    // edge that `ensureRelayLink` already believes is enabled, returns false for, and never
    // announces -- so that pair runs on raw UDP forever with no error anywhere.
    const { games, room } = makeRoom();
    const a = new Session('channel', 'a');
    const b = new Session('channel', 'b');
    const c = new Session('channel', 'c');
    const ma = room.add(a, 1, 0);
    const mb = room.add(b, 2, 0);
    const mc = room.add(c, 3, 0);

    expect(games.ensureRelayLink(room, ma, mb)).toBe(true);  // 1 -> 2
    expect(games.ensureRelayLink(room, mb, ma)).toBe(true);  // 2 -> 1
    expect(games.ensureRelayLink(room, mb, mc)).toBe(true);  // 2 -> 3
    expect(room.relayLinks.size).toBe(3);

    // Slot 2 leaves: both of its edges go, and the unrelated 1->? ... none remain here.
    room.remove(2);
    expect(room.relayLinks.size).toBe(0);

    // The edge is negotiable again for whoever takes slot 2 next.
    const d = new Session('channel', 'd');
    const md = room.add(d, 2, 0);
    expect(games.ensureRelayLink(room, ma, md)).toBe(true);
  });

  test('an unrelated edge is left alone', () => {
    const { games, room } = makeRoom();
    const a = new Session('channel', 'a');
    const b = new Session('channel', 'b');
    const c = new Session('channel', 'c');
    const ma = room.add(a, 1, 0);
    const mb = room.add(b, 2, 0);
    const mc = room.add(c, 3, 0);
    expect(games.ensureRelayLink(room, ma, mb)).toBe(true); // 1 -> 2
    expect(games.ensureRelayLink(room, ma, mc)).toBe(true); // 1 -> 3
    room.remove(2);
    // 1 -> 3 survives; only edges touching slot 2 are dropped.
    expect([...room.relayLinks]).toEqual([1 * 16 + 3]);
  });
});

/**
 * Per-member UDP health counters (C->S 147 / 149).
 *
 * Nothing on the wire reads these, so a differential cannot see them; they are here for the one
 * thing the relay's own behaviour cannot explain after the fact: *how often* a player's direct
 * UDP failed. The reset schedule is the reference's and is deliberately lopsided
 * (`emu_server.py:4345` clears both at round start, `:4585` clears only the flag at round end).
 */
describe('UDP timeout accounting', () => {
  test('a member starts clean', () => {
    const { room } = makeRoom();
    const s = new Session('channel', 'a');
    const m = room.add(s, 1, 0);
    expect({ timeouts: m.udpTimeouts, fallback: m.udpFallback }).toEqual({ timeouts: 0, fallback: false });
  });

  test('the counters are per member, not per room', () => {
    // C->S 147 names one reporter and one peer; counting on the room (or on the peer) would make
    // one player's bad NAT look like everyone's.
    const { room } = makeRoom();
    const a = room.add(new Session('channel', 'a'), 1, 0);
    const b = room.add(new Session('channel', 'b'), 2, 0);
    a.udpTimeouts += 1;
    a.udpFallback = true;
    expect({ a: a.udpTimeouts, b: b.udpTimeouts }).toEqual({ a: 1, b: 0 });
    expect({ a: a.udpFallback, b: b.udpFallback }).toEqual({ a: true, b: false });
  });
});

/**
 * Round start forgets every member's relay endpoint, not just the ones who left.
 *
 * The reference prunes the whole room at `start_round` (`emu_server.py:4336-4341`) and again
 * when a member departs. TS only did the second, which leaves exactly the rooms that never
 * lose a player -- a rematch among the same people -- holding last match's bindings. The
 * failure is quiet: `boundByAddr` still maps the old `ip:port` to a member, so a client that
 * comes back on a different port leaves a stale entry that its cached punches were also
 * collected against.
 *
 * The room is walked *before* the load phase, at `tryStart`, because that is where the
 * reference does it (`reset_round_state` runs before S->C 109/113/182). `startRound` would work
 * too but is private, and the public path is what a caller actually exercises.
 */
describe('round start prunes relay endpoints', () => {
  // A real map, because `tryStart` refuses a room whose map will not open (code 1) and that
  // refusal happens *before* the prune -- a fake `MapData` would have to satisfy ~25 fields and
  // would prove nothing the archive does not prove exactly.
  const assets = GameAssets.open(new URL('../../', import.meta.url).pathname);
  const realMap = () => assets.mapByName('Village00');

  test('every member is pruned, not only the one who left', () => {
    const pruned: number[] = [];
    const games = new GameChannels({
      loadMap: realMap,
      catalog: assets.items,
      bombers: assets.bombers,
      relay: () => ({ ip: 0x7f000001, port: 9000 }),
      log: () => {},
      now: () => Date.now(),
      schedule: () => ({ cancel: () => {} }),
      pruneRelay: (m: { uid: number }) => pruned.push(m.uid),
    } as never);
    const lobby = new Lobby();
    const a = new Session('channel', 'a');
    const b = new Session('channel', 'b');
    a.uid = 11;
    b.uid = 22;
    const room = lobby.create({
      session: a, title: 't', mapId: 0, mapName: 'Village00', charId: 0, world: 0, channel: 0,
    });
    if (room === null) throw new Error('room cap reached');
    room.add(b, 1, 0);
    room.memberAt(1)!.ready = true;
    room.memberAt(0)!.udpAddr = { ip: '10.0.0.1', port: 4000 };
    room.memberAt(1)!.udpAddr = { ip: '10.0.0.2', port: 4001 };
    expect(games.tryStart(a, room)).toBe(true);
    // Both, and once each: the prune runs for the room, not for "whoever asked".
    expect(pruned.sort((x, y) => x - y)).toEqual([11, 22]);
  });

  test('round start clears the timeout count the previous round left behind', () => {
    // The other half of the asymmetry above, and the half nothing checked: `end_round`
    // deliberately *keeps* `udpTimeouts` so the prepare room can still show how bad the last
    // match was -- which means round start is the only thing that ever clears it. Deleting
    // `m.udpTimeouts = 0` from `startRound` left all 869 tests green, so a player whose NAT
    // failed twice in match 1 carried "2" into match 2 forever, and every later C->S 147 would
    // report a count inflated by history that no longer applies.
    //
    // `emu_server.py:4345` clears it in `reset_round_state`; :4585 (end_round) does not.
    const pending: Array<() => void> = [];
    const games = new GameChannels({
      loadMap: realMap,
      catalog: assets.items,
      bombers: assets.bombers,
      relay: () => ({ ip: 0x7f000001, port: 9000 }),
      log: () => {},
      now: () => Date.now(),
      schedule: (fn: () => void) => { pending.push(fn); return { cancel: () => {} }; },
      pruneRelay: () => {},
    } as never);
    const lobby = new Lobby();
    const a = new Session('channel', 'a');
    a.uid = 11;
    const room = lobby.create({
      session: a, title: 't', mapId: 0, mapName: 'Village00', charId: 0, world: 0, channel: 0,
    });
    if (room === null) throw new Error('room cap reached');
    const m = room.memberAt(0)!;
    // History from a previous match. Both are set: round start clears the pair
    // (`emu_server.py:4344-4345`), and asserting only the count would leave the flag's reset
    // unchecked -- an earlier version of this test pre-cleared the flag itself, which made the
    // reset line unfalsifiable.
    m.udpTimeouts = 2;
    m.udpFallback = true;
    m.ready = true;
    expect(games.tryStart(a, room, true)).toBe(true);
    // The reset is in `startRound`, which only runs once every slot has acked the load, so the
    // handshake has to be driven for real: S->C 182 goes out on a timer, and the ack is a reply
    // to it. Skipping this and asserting after `tryStart` would test nothing -- the count is
    // still 2 at that point in both the correct and the broken implementation.
    while (pending.length > 0) pending.shift()!();
    games.acknowledgeLoad(a, room, true);
    expect({ timeouts: m.udpTimeouts, fallback: m.udpFallback }).toEqual({
      timeouts: 0,
      fallback: false,
    });
  });

  test('the reset is lopsided: end clears the flag but keeps the timeout count', () => {
    // `emu_server.py:4341-4345` (reset_round_state) clears `udp_addr`, `udp_fallback` *and*
    // `udp_timeouts`; `:4584-4585` (end_round) clears only the first two. The asymmetry is the
    // reference's, and it is load-bearing for diagnosis: the counter says how bad the round that
    // just ended was, so a prepare-room view still shows it, and only the next round forgets.
    // Treating the pair symmetrically is the tidier-looking change that destroys that number.
    const pending: Array<() => void> = [];
    const games = new GameChannels({
      loadMap: realMap,
      catalog: assets.items,
      bombers: assets.bombers,
      relay: () => ({ ip: 0x7f000001, port: 9000 }),
      log: () => {},
      now: () => Date.now(),
      // Capture the scheduled callbacks instead of dropping them: the load handshake is timer
      // driven, and a fake that never fires would let `acknowledgeLoad` no-op while the test
      // still passed for the wrong reason.
      schedule: (fn: () => void) => { pending.push(fn); return { cancel: () => {} }; },
      pruneRelay: () => {},
    } as never);
    const lobby = new Lobby();
    const a = new Session('channel', 'a');
    a.uid = 11;
    const room = lobby.create({
      session: a, title: 't', mapId: 0, mapName: 'Village00', charId: 0, world: 0, channel: 0,
    });
    if (room === null) throw new Error('room cap reached');
    room.memberAt(0)!.ready = true;
    expect(games.tryStart(a, room, true)).toBe(true);
    // S->C 182 must go out before the ack is legitimate; that send is on its own timer.
    while (pending.length > 0) pending.shift()!();
    // `finishRound` needs `g.round`, which only exists once the load handshake completes, so the
    // ack has to be driven for real rather than faked.
    games.acknowledgeLoad(a, room, true);
    const m = room.memberAt(0)!;
    m.udpTimeouts = 3;
    m.udpFallback = true;
    m.udpAddr = { ip: '10.0.0.1', port: 4000 };
    // `null` winner = an abandoned round, which settles immediately instead of waiting out the
    // four-second animation delay -- the timer path is not what this test is about.
    games.finishRound(room, null);
    // `udpAddr` is the other half of the reset: end_round *does* clear it (`:4584`), so only the
    // timeout count survives. Asserted as a tuple because `toMatchObject` would silently accept
    // a non-null address by ignoring the extra fields.
    expect<[number, boolean, { ip: string; port: number } | null]>(
      [m.udpTimeouts, m.udpFallback, m.udpAddr],
    ).toEqual([3, false, null]);
  });

  test('a hand-built deps without the hook still starts', () => {
    // The hook is optional; most suites construct GameDeps by hand. Omitting it must not turn a
    // legal start into a crash -- the cost is a stale binding, not a broken room.
    const games = new GameChannels({
      loadMap: realMap,
      catalog: assets.items,
      bombers: assets.bombers,
      relay: () => null,
      log: () => {},
      now: () => Date.now(),
      schedule: () => ({ cancel: () => {} }),
    } as never);
    const lobby = new Lobby();
    const a = new Session('channel', 'a');
    a.uid = 11;
    const room = lobby.create({
      session: a, title: 't', mapId: 0, mapName: 'Village00', charId: 0, world: 0, channel: 0,
    });
    if (room === null) throw new Error('room cap reached');
    expect(games.tryStart(a, room, true)).toBe(true);
  });
});
