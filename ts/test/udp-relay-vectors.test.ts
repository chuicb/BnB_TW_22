/**
 * MTUDP relay, driven by the reference implementation.
 *
 * `udp-relay-vectors.json` is not a table someone wrote by hand -- it is what
 * `server/emu_server.py`'s `MtudpRelayProtocol` actually sent when `tools/gen_udp_vectors.py`
 * fed it each script in `tools/gen_udp_vectors.py`'s scenario table. The test below replays the
 * same scripts through `MtudpRelay` and demands the same bytes, the same bindings and the same
 * authoritative positions.
 *
 * This exists because §136 audited `mtudp.ts` by reading it side by side with the reference and
 * concluded it was clean, and §137 immediately found nine behavioural differences by *running*
 * both -- two of them silent total outages for a class of players. Reading finds what you think
 * to look for; a differential finds the rest. The scenario table is therefore the durable
 * artifact, and `bun test` is what keeps it honest.
 *
 * Every scenario name here is a specific defect that was live in the tree, so a regression
 * fails with the name of the thing that broke.
 */
import { describe, expect, test } from 'bun:test';
import { MtudpRelay, type Endpoint, type RelayMember, type RelayRoom } from '../src/server/mtudp.ts';
import { udpDecodeDatagram, udpEncodeFrame } from '../src/wire/udp.ts';

interface Scenario {
  /** `[uid, slot, ip]`, or `[uid, slot, ip, roomNo]` when the scenario spans several rooms. */
  readonly members: ReadonlyArray<readonly [number, number, string, number?]>;
  readonly steps: ReadonlyArray<{
    readonly from?: readonly [string, number];
    readonly frames: readonly string[];
    /** Prune this member's relay endpoint state instead of (or before) any datagram. */
    readonly prune_uid?: number;
    /** Also clear the member's own binding, as every production caller does after pruning. */
    readonly clear_addr?: boolean;
  }>;
}

interface Expectation {
  readonly trace: ReadonlyArray<{
    readonly sends: ReadonlyArray<readonly [string, number]>;
    readonly payloads: readonly string[];
    /**
     * Punch caches after this step, as `{endpoint: {slot: framed-hex}}`.
     *
     * Recorded because output-only traces are blind to a whole class of defect: a cache-scope
     * mistake changes nothing that is *sent* until a later frame consumes the stale entry. Every
     * relay defect §139.11 found was that shape, and §139.26 was another -- a punch committed on
     * the punch path but not the action path. A scenario written to catch §139.26 passed with the
     * fix reverted until these two fields existed.
     */
    readonly pending: Readonly<Record<string, Readonly<Record<string, string>>>>;
    readonly last: Readonly<Record<string, Readonly<Record<string, string>>>>;
  }>;
  readonly bound: Readonly<Record<string, readonly [string, number] | null>>;
  readonly positions: Readonly<Record<string, readonly [number, number]>>;
}

const vectors = (await Bun.file(`${import.meta.dir}/udp-relay-vectors.json`).json()) as {
  scenarios: Record<string, Expectation>;
};

const scenarios: Record<string, Scenario> = (await Bun.file(
  `${import.meta.dir}/udp-relay-scenarios.json`,
).json()) as Record<string, Scenario>;

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

/** Replay one scenario and collect exactly the facts the golden records. */
function replay(spec: Scenario): Expectation {
  // Rooms are keyed by the scenario's own room number; a member without one is in room 1, which
  // is what every single-room scenario meant before the field existed. Slots are only unique
  // inside a room, so the bound/position records below are keyed `room:slot`.
  const rooms = new Map<number, RelayRoom>();
  const memberOf = new Map<string, RelayMember>();
  for (const entry of spec.members) {
    const [uid, slot, ip, roomNo = 1] = entry;
    let room = rooms.get(roomNo);
    if (room === undefined) {
      room = { roomNo, started: true, members: new Map<number, RelayMember>() };
      rooms.set(roomNo, room);
    }
    const member: RelayMember = { uid, slot, peerIp: ip, udpAddr: null, udpTimeouts: 0, udpFallback: false };
    (room.members as Map<number, RelayMember>).set(slot, member);
    memberOf.set(`${roomNo}:${slot}`, member);
  }
  let sent: Array<{ to: Endpoint; payload: Uint8Array }> = [];
  const positions: Array<[number, number, number, number]> = [];
  const relay = new MtudpRelay({
    relayRooms: () => [...rooms.values()],
    sendUdp: (to, datagram) => sent.push({ to, payload: datagram }),
    onDrop: () => {},
    onPosition: (room, slot, px, py) => positions.push([room.roomNo, slot, px, py]),
  });

  const trace = spec.steps.map((step) => {
    sent = [];
    const sentBefore = relay.stats.bytesSent;
    if (step.prune_uid !== undefined) {
      const target = [...memberOf.values()].find((m) => m.uid === step.prune_uid)!;
      relay.pruneMember(target);
      return { sends: [], payloads: [], ...relay.caches };
    }
    // One call per frame, because that is one datagram per frame on the wire: the reference's
    // `datagram_received` is invoked once per datagram, and a client that batched two frames
    // into one datagram would be sending something the reference never produces.
    for (const frameHex of step.frames) {
      const payload = Uint8Array.from(Buffer.from(frameHex, 'hex'));
      relay.receive(udpEncodeFrame(payload), { ip: step.from![0], port: step.from![1] });
    }
    // Every datagram that left the relay went through one counted door: the socket-level send
    // count must equal what the harness actually received. The reference has no counter to
    // compare against, so this is an identity, not a golden -- and it is the one thing the byte
    // comparison above cannot see when the duplicate happens to be decodable (§137.5).
    expect(relay.stats.bytesSent - sentBefore).toBe(sent.length);
    // The caches, in the same canonical form the generator writes. `toEqual` on the whole object
    // then compares them too, which is the point: these are the only witness for a stale-entry
    // bug whose sends look identical.
    return {
      sends: sent.map((s) => [s.to.ip, s.to.port] as [string, number]),
      payloads: sent.flatMap((s) => udpDecodeDatagram(s.payload).map((f) => hex(f))),
      ...relay.caches,
    };
  });

  const bound: Record<string, [string, number] | null> = {};
  for (const key of [...memberOf.keys()].sort()) {
    const member = memberOf.get(key)!;
    bound[key] = member.udpAddr === null ? null : [member.udpAddr.ip, member.udpAddr.port];
  }
  const pos: Record<string, [number, number]> = {};
  for (const [roomNo, slot, px, py] of positions) pos[`${roomNo}:${slot}`] = [px, py];

  return { trace, bound, positions: pos };
}

describe('MTUDP relay against the reference implementation', () => {
  test('the golden was generated from the reference relay, not from this port', async () => {
    // The vectors are regenerated by `python3 tools/gen_udp_vectors.py`; `generated.test.ts`
    // re-runs it and byte-compares, so this only asserts the file is non-trivial and paired.
    const names = Object.keys(vectors.scenarios).sort();
    expect(names).toEqual(Object.keys(scenarios).sort());
    expect(names.length).toBeGreaterThanOrEqual(20);
    // And that the defects the sweep was written for are actually exercised: a scenario whose
    // whole point is a non-empty send trace must have one.
    // Scenarios written to catch a *concurrency* defect (§139.9.4: cached punches replayed by
    // scanning the global uid cache while slots are per-room) are worth a separate guard,
    // because their send traces are empty in the correct case: a scenario that asserts nothing
    // happened looks identical to a scenario that forgot to exercise anything. Sabotaging the
    // room-scoping in `replayPunchesTo` fails `two_rooms_slot_collision` and nothing else.
    for (const mustExist of [
      'two_rooms_replay_is_room_scoped',
      'two_rooms_slot_collision',
      'two_rooms_same_ip_attribution',
    ]) {
      expect(Object.keys(scenarios)).toContain(mustExist);
    }
    for (const mustSend of [
      'byte8_collision',
      'punch_absent_slot',
      'target_zero_broadcast',
      'four_fullmesh',
      'positions',
    ]) {
      expect({ name: mustSend, sends: vectors.scenarios[mustSend]!.trace.some((t) => t.sends.length > 0) })
        .toEqual({ name: mustSend, sends: true });
    }
  });

  for (const name of Object.keys(scenarios).sort()) {
    test(`${name} matches the reference byte for byte`, () => {
      expect(replay(scenarios[name]!)).toEqual(vectors.scenarios[name]!);
    });
  }
});
