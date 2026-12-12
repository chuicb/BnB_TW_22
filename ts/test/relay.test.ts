/**
 * MTUDP relay attribution.
 *
 * The relay's only hard job is deciding who sent a datagram that carries no identity. Each
 * of the four attribution paths gets a test that fails if that path is removed, plus the
 * cascade case that is the whole reason complement elimination exists: N players behind one
 * NAT IP, resolved without ever trusting a byte the client could forge.
 */
import { describe, expect, test } from 'bun:test';
import { MtudpRelay, type Endpoint, type RelayMember, type RelayRoom } from '../src/server/mtudp.ts';
import { ROUND_START_CANDIDATES } from '../src/server/packets.ts';
import { UDP_TYPE, udpDecodeDatagram, udpEncodeFrame } from '../src/wire/udp.ts';

interface Harness {
  readonly relay: MtudpRelay;
  readonly room: RelayRoom;
  readonly sent: Array<{ to: Endpoint; payload: Uint8Array }>;
  readonly drops: string[];
  /** `[slot, px, py]` per decoded UDP position, in arrival order. */
  readonly positions: Array<[number, number, number]>;
  addMember(uid: number, slot: number, ip: string): RelayMember;
  start(): void;
  /** Mark the room as no longer started, as happens between two datagrams of a match. */
  stop(): void;
}

function harness(): Harness {
  const members = new Map<number, RelayMember>();
  let started = false;
  const room: RelayRoom = {
    roomNo: 0,
    get started() {
      return started;
    },
    members,
  };
  const sent: Array<{ to: Endpoint; payload: Uint8Array }> = [];
  const drops: string[] = [];
  const positions: Array<[number, number, number]> = [];
  const relay = new MtudpRelay({
    relayRooms: () => [room],
    sendUdp: (to, datagram) => sent.push({ to, payload: datagram }),
    onDrop: (reason) => drops.push(reason),
    onPosition: (_room, slot, px, py) => positions.push([slot, px, py]),
  });
  return {
    relay,
    room,
    sent,
    drops,
    positions,
    addMember(uid, slot, ip) {
      const member: RelayMember = { uid, slot, peerIp: ip, udpAddr: null, udpTimeouts: 0, udpFallback: false };
      members.set(slot, member);
      return member;
    },
    start() {
      started = true;
    },
    stop() {
      started = false;
    },
  };
}

const punch = (targetSlot: number, flag = 1): Uint8Array =>
  udpEncodeFrame(new Uint8Array([UDP_TYPE.punch, flag, targetSlot]));

const action = (senderSlot: number, op: number, body = new Uint8Array(0)): Uint8Array => {
  const inner = new Uint8Array(4 + body.length);
  inner[0] = UDP_TYPE.action;
  inner[1] = senderSlot;
  inner[2] = (op >> 8) & 0xff;
  inner[3] = op & 0xff;
  inner.set(body, 4);
  return udpEncodeFrame(inner);
};

const keepalive = (): Uint8Array => udpEncodeFrame(new Uint8Array([UDP_TYPE.keepalive]));

const relayPrefix = (senderUid: number, targetUid: number, inner: Uint8Array): Uint8Array => {
  const out = new Uint8Array(8 + inner.length);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, senderUid);
  dv.setUint32(4, targetUid);
  out.set(inner, 8);
  return out;
};

const ep = (port: number, ip = '10.0.0.1'): Endpoint => ({ ip, port });

/**
 * A datagram carrying one prefixed frame. The prefix is inside the frame payload, so the
 * length byte covers prefix+inner, not just the inner bytes -- framing the prefix and the
 * frame separately would produce something the client never sends.
 */
const relayDatagram = (senderUid: number, targetUid: number, inner: Uint8Array): Uint8Array =>
  udpEncodeFrame(relayPrefix(senderUid, targetUid, inner));

/** The single frame the relay sent, decoded. */
function onlyPayload(sent: Array<{ payload: Uint8Array }>): Uint8Array {
  expect(sent).toHaveLength(1);
  const frames = udpDecodeDatagram(sent[0]!.payload);
  expect(frames).toHaveLength(1);
  return frames[0]!;
}

describe('relay attribution', () => {
  test('path 1: an already-bound endpoint is matched by address alone', () => {
    const h = harness();
    h.addMember(1001, 1, '10.0.0.1');
    h.addMember(1002, 2, '10.0.0.2');
    h.start();
    // 1002 binds by claiming its own slot in a type-1 frame.
    h.relay.receive(action(2, 0x10), ep(5002, '10.0.0.2'));
    expect(h.sent).toHaveLength(0); // sole peer 1001 is unbound: nothing to send to yet
    // 1001 binds with a prefixed frame, then receives 1002's traffic by address.
    h.relay.receive(keepalive(), ep(5001, '10.0.0.1'));
    expect(h.relay.stats.bound).toBe(2);
  });

  test('path 2: the 8-byte prefix identifies an unbound sender', () => {
    const h = harness();
    const a = h.addMember(1001, 1, '10.0.0.1');
    h.addMember(1002, 2, '10.0.0.2');
    h.start();
    const peer = h.room.members.get(2)!;
    peer.udpAddr = ep(5002, '10.0.0.2');
    const inner = new Uint8Array([UDP_TYPE.action, 1, 0x00, 0x10]);
    h.relay.receive(relayDatagram(1001, 1002, inner), ep(5001, '10.0.0.1'));
    expect(a.udpAddr).toEqual(ep(5001, '10.0.0.1'));
    expect(onlyPayload(h.sent)).toEqual(inner);
    expect(h.sent[0]!.to).toEqual(ep(5002, '10.0.0.2'));
  });

  test('recognized UID selects a later room before an earlier same-IP slot', () => {
    const first: RelayMember = { uid: 1001, slot: 0, peerIp: '10.0.0.1', udpAddr: null, udpTimeouts: 0, udpFallback: false };
    const second: RelayMember = { uid: 1002, slot: 0, peerIp: '10.0.0.1', udpAddr: null, udpTimeouts: 0, udpFallback: false };
    const rooms: RelayRoom[] = [first, second].map(member => ({
      roomNo: 0, started: true, members: new Map([[0, member]]),
    }));
    const relay = new MtudpRelay({ relayRooms: () => rooms, sendUdp: () => {} });
    const address = ep(9000);
    relay.receive(relayDatagram(1002, 0, new Uint8Array([1, 1, 0, 16])), address);
    expect(first.udpAddr).toBeNull();
    expect(second.udpAddr).toBeNull(); // conflicting claimed slot rejected
    relay.receive(relayDatagram(1002, 0, new Uint8Array([1, 0, 0, 16])), address);
    expect(first.udpAddr).toBeNull();
    expect(second.udpAddr).toEqual(address);
  });

  test('path 2 is refused when the claimed uid is not a member on that IP', () => {
    const h = harness();
    // Two unbound members on the same IP so complement elimination cannot identify the
    // endpoint either: the only thing that could have identified it is the forged uid.
    h.addMember(1001, 1, '10.0.0.1');
    h.addMember(1002, 2, '10.0.0.1');
    h.start();
    const inner = new Uint8Array([UDP_TYPE.action, 1, 0x00, 0x10]);
    // 9999 exists nowhere, so the prefix is not trusted. Without this check any datagram
    // could impersonate a member simply by picking a 9th byte of 1.
    h.relay.receive(relayDatagram(9999, 1001, inner), ep(6000, '10.0.0.1'));
    expect(h.relay.stats.bound).toBe(0);
    expect(h.sent).toHaveLength(0);
  });

  test('path 3: a type-1 slot claim binds the only unbound member on that IP', () => {
    const h = harness();
    const a = h.addMember(1001, 1, '10.0.0.1');
    const b = h.addMember(1002, 2, '10.0.0.1');
    h.start();
    h.relay.receive(action(2, 0x10), ep(5002));
    expect(b.udpAddr).toEqual(ep(5002));
    expect(a.udpAddr).toBeNull();
    h.relay.receive(action(1, 0x10), ep(5001));
    expect(a.udpAddr).toEqual(ep(5001));
  });

  test('path 3 refuses a slot claim from an IP that does not own that member', () => {
    const h = harness();
    h.addMember(1001, 1, '10.0.0.1');
    h.start();
    // Same slot number, different host: the peer_ip guard must reject it.
    h.relay.receive(action(1, 0x10), ep(5001, '10.9.9.9'));
    expect(h.relay.stats.bound).toBe(0);
  });

  test('path 4: one unbound candidate is bound from a raw punch', () => {
    const h = harness();
    const a = h.addMember(1001, 1, '10.0.0.1');
    h.addMember(1002, 2, '10.0.0.1');
    h.start();
    // Punches slot 2, so it cannot be slot 2 -> it is slot 1.
    h.relay.receive(punch(2), ep(5001));
    expect(a.udpAddr).toEqual(ep(5001));
  });

  test('path 4 cascade: two players behind one NAT resolve without any prefix', () => {
    const h = harness();
    const a = h.addMember(1001, 1, '203.0.113.7');
    const b = h.addMember(1002, 2, '203.0.113.7');
    h.start();
    const first = ep(40001, '203.0.113.7');
    const second = ep(40002, '203.0.113.7');
    // Both punch at round start, before either is bound. The first one seen binds by
    // elimination; that bind then makes the second decidable.
    h.relay.receive(punch(2), first);
    h.relay.receive(punch(1), second);
    expect(a.udpAddr).toEqual(first);
    expect(b.udpAddr).toEqual(second);
    expect(h.relay.stats.bound).toBe(2);
  });

  test('path 4 cascade works in the reverse arrival order too', () => {
    const h = harness();
    const a = h.addMember(1001, 1, '203.0.113.7');
    const b = h.addMember(1002, 2, '203.0.113.7');
    h.start();
    const first = ep(40001, '203.0.113.7');
    const second = ep(40002, '203.0.113.7');
    h.relay.receive(punch(1), second);
    h.relay.receive(punch(2), first);
    expect(b.udpAddr).toEqual(second);
    expect(a.udpAddr).toEqual(first);
  });

  test('an ambiguous punch stays cached instead of being guessed', () => {
    const h = harness();
    h.addMember(1001, 1, '203.0.113.7');
    h.addMember(1002, 2, '203.0.113.7');
    h.addMember(1003, 3, '203.0.113.7');
    h.start();
    // Three candidates, one punched slot: four minus one still leaves three. Guessing here
    // would route one player's input to another.
    h.relay.receive(punch(2), ep(40001, '203.0.113.7'));
    expect(h.relay.stats.bound).toBe(0);
    expect(h.drops).toHaveLength(0);
  });

  test('a punch is replayed to the target once that target binds via a punch', () => {
    const h = harness();
    h.addMember(1001, 1, '10.0.0.1');
    const b = h.addMember(1002, 2, '10.0.0.2');
    h.start();
    const aEp = ep(5001, '10.0.0.1');
    const bEp = ep(5002, '10.0.0.2');
    // A binds via prefix, punches B's slot while B is still unbound -> cached, not delivered.
    h.relay.receive(relayDatagram(1001, 0, new Uint8Array([UDP_TYPE.punch, 1, 2])), aEp);
    expect(h.sent).toHaveLength(0);
    // B binds by punching A's slot. That is a punch, so the newly-bound path runs and A's
    // cached punch is replayed -- without it B's NAT never opens for A.
    h.relay.receive(punch(1), bEp);
    expect(b.udpAddr).toEqual(bEp);
    // Two datagrams leave, matching the reference exactly: B's own punch is delivered to A, and
    // the punch A had cached *for B's slot* is replayed **to B** -- `_replay_punches_to` sends
    // the cached frame to the endpoint that just bound, which is the whole point: B's NAT has
    // to open for A, and A's punch is what does it.
    expect(h.sent.filter((x) => x.to.port === aEp.port)).toHaveLength(1);
    const toB = h.sent.filter((x) => x.to.port === bEp.port);
    expect(toB).toHaveLength(1);
    expect(udpDecodeDatagram(toB[0]!.payload)[0]).toEqual(new Uint8Array([UDP_TYPE.punch, 1, 2]));
  });

  test('a keepalive binds but does not replay cached punches', () => {
    // The reference's keepalive branch is a bare `_bind` and nothing else
    // (`emu_server.py:944-950`: "Bind only if unambiguous / already bound"). No commit, no
    // replay, no cascade -- those are consequences of learning where someone *is* from a punch
    // or an action frame. A keepalive only says "still here".
    //
    // This test previously asserted the opposite, on the reasoning that a bind without a replay
    // leaves the peer's NAT shut. The reasoning is sound and the oracle still does not do it;
    // the relay is not the only participant and inventing traffic on a one-byte keepalive is
    // how a relay starts amplifying unsolicited input (§137.5).
    const h = harness();
    h.addMember(1001, 1, '10.0.0.1');
    const b = h.addMember(1002, 2, '10.0.0.2');
    h.start();
    h.relay.receive(relayDatagram(1001, 0, new Uint8Array([UDP_TYPE.punch, 1, 2])), ep(5001, '10.0.0.1'));
    expect(h.sent).toHaveLength(0);
    h.relay.receive(keepalive(), ep(5002, '10.0.0.2'));
    expect(b.udpAddr).toEqual(ep(5002, '10.0.0.2')); // bound...
    expect(h.sent).toHaveLength(0); // ...but nothing replayed
  });

  test('a bound endpoint claiming another uid is dropped as a same-NAT spoof', () => {
    const h = harness();
    const a = h.addMember(1001, 1, '10.0.0.1');
    h.addMember(1002, 2, '10.0.0.1');
    h.start();
    // Bind A the way the client actually does it at round start: by punching the other
    // slot. A keepalive cannot disambiguate two members on one IP because it carries no slot.
    h.relay.receive(punch(2), ep(5001));
    expect(a.udpAddr).toEqual(ep(5001));
    const inner = new Uint8Array([UDP_TYPE.action, 1, 0x00, 0x10]);
    h.relay.receive(relayDatagram(1002, 1001, inner), ep(5001));
    expect(h.drops.some((d) => d.includes('spoof'))).toBe(true);
  });

  test('a spoof rejection is terminal: the claimed slot does not get bound to the attacker', () => {
    // The spoof check existed but the rejection was not final. `findBound` returned null for
    // "bound endpoint claiming another slot", which `findSender` read as "unbound" and
    // answered by trying the next attribution path -- the claimed slot. Net effect: alice
    // (slot 0, bound on 10.0.0.1:4000) sent a frame naming carol's slot 2, and carol's
    // endpoint became 10.0.0.1:4000. Every frame the attacker then sent was attributed to
    // carol, and every frame bound for carol was delivered to the attacker. The reference's
    // `return None, None` on the same check is terminal (§136).
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    const carol = h.addMember(1003, 2, '10.0.0.1');
    h.start();
    h.relay.receive(punch(2), ep(4000, '10.0.0.1'));
    expect(a.udpAddr).toEqual(ep(4000, '10.0.0.1'));

    // A type-1 frame from that bound endpoint naming slot 2.
    const inner = new Uint8Array([UDP_TYPE.action, 2, 0x00, 0x02, 0, 0, 0, 0x01, 0x2c, 0x00, 0x64]);
    h.relay.receive(udpEncodeFrame(inner), ep(4000, '10.0.0.1'));

    expect(carol.udpAddr).toBeNull();
    expect(a.udpAddr).toEqual(ep(4000, '10.0.0.1'));
    expect(h.drops.some((d) => d.includes('spoof'))).toBe(true);
    expect(h.sent).toHaveLength(0);
  });

  test('a NAT that remaps its source port keeps its binding', () => {
    // The reference rebinds on `sender.udp_addr != addr` and treats only `udp_addr is None` as
    // newly-bound (emu_server.py:1008-1016), so a client whose source port changes mid-match
    // keeps playing. TS returned early for *any* bound member, so the new endpoint matched
    // nothing, `memberBySlot` refuses bound members by design, and every action frame from that
    // player was dropped as unattributable for the rest of the match -- input stops, everything
    // else keeps running. Reproduced before the fix (§136).
    //
    // The frame must carry the 8-byte relay prefix. That is what a real client sends once it
    // has switched to relay mode, and it is the only path the reference lets rebind: the
    // prefix's uid branch (`member.uid == sender_uid and member.peer_ip == addr[0]`) has no
    // unbound requirement, while the prefix-less slot branch does. An earlier version of this
    // test sent a bare type-1 from the new port -- the reference drops those too, so it was
    // asserting behaviour the oracle does not have.
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    expect(a.udpAddr).toEqual(ep(4000, '10.0.0.1'));
    // The two punches above are forwarded too, so count from here rather than from zero.
    const before = h.sent.length;

    // Same client, new source port, same uid in the prefix.
    const inner = new Uint8Array([UDP_TYPE.action, 0, 0x00, 0x02, 0, 0, 0, 0x01, 0x2c, 0x00, 0x64]);
    h.relay.receive(relayDatagram(1001, 1002, inner), ep(4001, '10.0.0.1'));

    expect(a.udpAddr).toEqual(ep(4001, '10.0.0.1'));
    expect(h.drops).toEqual([]);
    // The action still reaches the peer, and the position still lands.
    expect(h.sent.length - before).toBe(1);
    expect(h.sent.at(-1)!.to).toEqual(ep(5000, '10.0.0.2'));
    expect(h.positions).toEqual([[0, 300, 100]]);
    // And the stale address must not stay indexed: the old port is free, so a different peer
    // arriving on it is not attributed to `a`.
    h.relay.receive(keepalive(), ep(4000, '10.0.0.9'));
    expect(a.udpAddr).toEqual(ep(4001, '10.0.0.1'));
  });

  test('a punch cached before a remap is delivered by the frame that remaps', () => {
    // Committing the punches cached against an address is NOT part of the "newly bound" work:
    // the reference does it for every attributable frame, before the `newly_bound` block
    // (emu_server.py:996-1000). A version of `bindIfUnbound` that committed only on the
    // first bind left the rebind path silently discarding the punch -- no drop log, the punch
    // just never arrived (§136).
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    const b = h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(0), ep(5000, '10.0.0.2')); // binds b
    h.relay.receive(punch(1), ep(4000, '10.0.0.1')); // binds a, punches b
    expect(a.udpAddr).toEqual(ep(4000, '10.0.0.1'));
    expect(b.udpAddr).toEqual(ep(5000, '10.0.0.2'));

    // Alice's port moves; the prefixed punch she sends from the new port must reach bob.
    const before = h.sent.length;
    const prefix = new Uint8Array(11);
    const dv = new DataView(prefix.buffer);
    dv.setUint32(0, 1001);
    dv.setUint32(4, 1002);
    prefix[8] = UDP_TYPE.punch;
    prefix[9] = 1;
    prefix[10] = 1; // target slot 1 = bob
    h.relay.receive(udpEncodeFrame(prefix), ep(4001, '10.0.0.1'));
    expect(a.udpAddr).toEqual(ep(4001, '10.0.0.1'));
    expect(h.sent.length - before).toBe(1);
    expect(h.sent.at(-1)!.to).toEqual(ep(5000, '10.0.0.2'));
  });

  test('a prefix-less frame from a remapped port stays unattributable', () => {
    // The complement of the test above, and the reason `memberBySlot` must keep its
    // `udpAddr === null` test. Without the prefix there is no uid to match and no unbound slot
    // to claim, so the reference cannot attribute the frame (`_find_sender` step 2,
    // emu_server.py:817-820) and neither may we. Relaxing `memberBySlot` to accept bound
    // members made this frame rebind the member -- correct-looking, but the oracle drops it,
    // and the relaxation also re-opened the spoof fall-through fixed in §136.2.
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    const before = h.sent.length;
    const inner = new Uint8Array([UDP_TYPE.action, 0, 0x00, 0x02, 0, 0, 0, 0x01, 0x2c, 0x00, 0x64]);
    h.relay.receive(udpEncodeFrame(inner), ep(4001, '10.0.0.1'));
    expect(a.udpAddr).toEqual(ep(4000, '10.0.0.1')); // unchanged
    expect(h.sent.length - before).toBe(0);
    expect(h.drops.some((d) => d.includes('unattributable'))).toBe(true);
  });

  // ---------------------------------------------------------------------------------------
  // §137: a differential sweep against the real MtodpRelayProtocol found nine behaviours TS
  // got wrong that the §136 tests did not cover. Each test below is one of them, written
  // against the reference's observable behaviour (bytes sent, who got bound), and each was
  // checked by reverting the fix and watching it fail.
  // ---------------------------------------------------------------------------------------

  test('a legitimate action whose 9th byte is 0/1/4 is still forwarded', () => {
    // The prefix test is a *shape* test: a type-1 frame is 11+ bytes and byte 8 is the low byte
    // of x, so any movement frame with x & 0xFF in {0,1,4} looks prefixed. The reference
    // settles it by identity, not shape -- if the claimed uid belongs to nobody the datagram is
    // a plain frame (`emu_server.py:922-940`). TS dropped the whole datagram, which killed
    // roughly 1 movement frame in 85 for every bound player (§137.1).
    for (const x of [0x0100, 0x0101, 0x0104]) {
      const h = harness();
      h.addMember(1001, 0, '10.0.0.1');
      h.addMember(1002, 1, '10.0.0.2');
      h.start();
      h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
      h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
      const before = h.sent.length;
      const inner = new Uint8Array([
        UDP_TYPE.action, 0, 0x00, 0x02, 0, 0, 0, (x >> 8) & 0xff, x & 0xff, 0x00, 0x64,
      ]);
      expect(inner[8]).toBe(x & 0xff); // the collision being tested
      h.relay.receive(udpEncodeFrame(inner), ep(4000, '10.0.0.1'));
      expect({ x, drops: h.drops }).toEqual({ x, drops: [] });
      expect(h.sent.length - before).toBe(1);
      expect(udpDecodeDatagram(h.sent.at(-1)!.payload)[0]).toEqual(inner);
      expect(h.positions).toEqual([[0, x, 100]]);
    }
  });

  test('a prefixed uid that belongs to nobody is forwarded raw, not dropped', () => {
    // Same rule from the other side: a bound endpoint claiming uid 777 (which is not a member)
    // is not an impersonation attempt, because there is nobody to impersonate. The frame is a
    // raw action frame whose byte 8 happened to look like a type.
    const h = harness();
    h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    const before = h.sent.length;
    const inner = new Uint8Array([UDP_TYPE.action, 0, 0x00, 0x02, 0, 0, 0, 0x01, 0x2c, 0x00, 0x64]);
    h.relay.receive(relayDatagram(777, 0, inner), ep(4000, '10.0.0.1'));
    expect(h.drops).toEqual([]);
    expect(h.sent.length - before).toBe(1);
  });

  test('a prefixed uid that belongs to another member on this IP is dropped', () => {
    // ...and the case the check exists for still fires.
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    const c = h.addMember(1002, 1, '10.0.0.1');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    expect(a.udpAddr).toEqual(ep(4000, '10.0.0.1'));
    const inner = new Uint8Array([UDP_TYPE.action, 0, 0x00, 0x02, 0, 0, 0, 1, 44, 0, 100]);
    h.relay.receive(relayDatagram(1002, 0, inner), ep(4000, '10.0.0.1'));
    expect(h.drops.some((d) => d.includes('spoof'))).toBe(true);
    expect(c.udpAddr).toBeNull();
  });

  test('every relayed frame is counted once per recipient', () => {
    // `forwarded` exists for exactly one reason, stated at its declaration: a fan-out mistake
    // is invisible in the reference's observable behaviour (same payload, same peer), so only a
    // counter makes "sent twice" show up in a test instead of in a sniffer. Nothing asserted
    // it -- deleting all three increment sites left all 883 tests green, which makes the
    // counter's own doc-comment false.
    const h = harness();
    h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    const afterPunches = h.relay.stats.forwarded;
    expect(afterPunches).toBeGreaterThan(0);

    // One targeted action from 1001 to 1002: exactly one recipient, so exactly one increment.
    const inner = new Uint8Array([UDP_TYPE.action, 0, 0x00, 0x02, 0, 0, 0, 0x01, 0x2c, 0x00, 0x64]);
    h.relay.receive(relayDatagram(1001, 1002, inner), ep(4000, '10.0.0.1'));
    expect(h.relay.stats.forwarded).toBe(afterPunches + 1);
    expect(h.sent.length).toBeGreaterThan(0);
  });

  test('a prefix whose uid and slot disagree from a fresh endpoint is dropped', () => {
    // The 8-byte prefix carries the sender's uid; a type-1 frame carries its senderSlot. When
    // both are present they must agree -- they are two halves of one identity. Disagreement
    // means the frame is attributed to *nobody* (`mtudp.ts:261`, `emu_server.py:817`).
    //
    // This must arrive from an endpoint bound to nobody: from a bound one, step 1's spoof
    // guard fires first and this guard is never reached, which is exactly how the existing
    // "another member on this IP" test covers the spoof check but not this one. Mutating
    // `return null` to `return byUid` left all 883 TS tests green.
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.1');
    h.start();
    // uid 1001 is slot 0, but the frame claims slot 1.
    const inner = new Uint8Array([UDP_TYPE.action, 1, 0x00, 0x02, 0, 0, 0, 1, 44, 0, 100]);
    h.relay.receive(relayDatagram(1001, 0, inner), ep(4000, '10.0.0.1'));
    expect(a.udpAddr).toBeNull();
  });

  test('a punch to an out-of-table slot binds the only candidate and delivers', () => {
    // Found by line coverage, then by minimising a fuzz scenario: `mtudp.ts:590` -- the
    // `deliverPunch` on the *slow* path, after `findSender` succeeded -- was reached by
    // **no hand-written test in the suite**. 36 of the 701 corpus scenarios reach it; the
    // smallest is one frame.
    //
    // The shape: a punch to slot 255. 255 is outside the 10-entry peer table, so it is
    // never cached (`targetSlot < ROUND_START_CANDIDATES` is false), which means the early
    // cache-and-return never fires. There is exactly one unbound member on the IP, so
    // `findSender` resolves the sender by unambiguous complement elimination, and with no
    // cache entry the code falls to the else branch that delivers.
    const h = harness();
    h.addMember(11, 0, '10.0.0.1');
    h.start();
    h.relay.receive(udpEncodeFrame(new Uint8Array([UDP_TYPE.punch, 0, 255])), ep(4002, '10.0.0.1'));
    // Asserting the *bind* is not enough: the bind happens before the branch, so deleting
    // the `deliverPunch` call still left that assertion green (measured). What only the call
    // produces is the `lastPunch` entry -- `deliverPunch` caches the frame for replay before
    // deciding whether to send. That is the discriminating observable.
    expect(h.relay.caches.last['11']).toEqual({ 255: '040000ffab' });
    expect(h.room.members.get(0)!.udpAddr).toEqual(ep(4002, '10.0.0.1'));
    // Slot 255 names nobody, so the broadcast fallback has no recipient either.
    expect(h.sent).toEqual([]);
  });

  test('a prefixed punch with nothing cached still reaches its addressed slot', () => {
    // The relay has two punch paths. One is the "already bound" fast path at the top of
    // `handlePunch`; the other is after `findSender` succeeds, and it only runs for a
    // **prefixed** punch (a bare one from an unknown endpoint would have taken the fast path
    // or been cached). Nothing exercised the second path: `deliverPunch` on that branch was
    // dead in the whole suite, so a defect there — wrong slot, wrong destination, or a
    // missing send — could not have been detected by any test.
    const h = harness();
    h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    // Bind both endpoints first with bare punches.
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    const before = h.sent.length;
    // A prefixed punch from an *unbound* port naming uid 1001: `boundMemberAt` misses (the
    // port is new), `findSender` succeeds by uid, there is nothing cached for this address,
    // and targetUid is 0 (broadcast) -- so the else branch delivers to slot 1.
    h.relay.receive(relayDatagram(1001, 0, new Uint8Array([UDP_TYPE.punch, 1, 1])), ep(4001, '10.0.0.1'));
    expect(h.sent.length - before).toBe(1);
    expect(h.sent.at(-1)!.to).toEqual(ep(5000, '10.0.0.2'));
  });

  test('an action from a member whose room stopped is dropped, not forwarded', () => {
    // A match can end between two datagrams. The member is still in the map the relay was
    // handed, but its room is no longer `started`, so `roomOf` returns null. Forwarding then
    // would send to peers of a finished match -- and `forward` iterates the room it cannot
    // find. Nothing tested this: the drop at `mtudp.ts:653` was unreachable in the suite.
    const h = harness();
    h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    const before = h.sent.length;
    h.stop();
    const inner = new Uint8Array([UDP_TYPE.action, 0, 0x00, 0x02, 0, 0, 0, 1, 44, 0, 100]);
    h.relay.receive(udpEncodeFrame(inner), ep(4000, '10.0.0.1'));
    expect(h.sent.length).toBe(before);
    // Assert the EXACT message, not a substring. `forward` has its own
    // 'action from a member with no started room' drop (mtudp.ts:946), so a substring match
    // on 'no started room' is satisfied by that one when this guard is deleted -- the test
    // passed against a mutant that removed the very check it was written for. Two distinct
    // messages exist precisely because they are two distinct decisions.
    expect(h.drops).toContain('action from a member in no started room (slot 0)');
    expect(h.drops.some((d) => d.includes('with no started room'))).toBe(false);
  });

  test('a keepalive never rebinds an endpoint that moved', () => {
    // `bind only if unambiguous / already bound` (emu_server.py:944-950). Rebinding on the
    // strength of one unsolicited byte is how a NAT remap becomes a hijack (§137.2).
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    h.relay.receive(keepalive(), ep(4001, '10.0.0.1'));
    expect(a.udpAddr).toEqual(ep(4000, '10.0.0.1'));
    // Neither does a *prefixed* keepalive, which the reference also treats as a bare bind.
    h.relay.receive(relayDatagram(1001, 0, keepalive()), ep(4002, '10.0.0.1'));
    expect(a.udpAddr).toEqual(ep(4000, '10.0.0.1'));
  });

  test('a keepalive binds a free member without replaying punches', () => {
    // The bound-but-nothing-else half of the same rule: on a shared IP the keepalive must bind
    // a *different*, still-unbound member and must not replay anyone's cached punch.
    const h = harness();
    h.addMember(1001, 0, '10.0.0.1');
    const b = h.addMember(1002, 1, '10.0.0.1');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1')); // replay registers lastPunch
    const before = h.sent.length;
    h.relay.receive(keepalive(), ep(4001, '10.0.0.1'));
    expect(b.udpAddr).toEqual(ep(4001, '10.0.0.1'));
    expect(h.sent.length - before).toBe(0);
  });

  test('an action commits punches cached before the endpoint was attributable', () => {
    // A punch cached while the sender was unknown must be delivered once the sender *becomes*
    // known -- including when the frame that makes it known is an action rather than a punch.
    //
    // The reference commits on the type-1 path unconditionally (`emu_server.py:1033-1035`).
    // TS routed the commit through `bindIfUnbound`, which returns early when the endpoint is
    // unchanged, so this exact sequence -- punch cached, keepalive binds (bare bind, no
    // commit, by design §137.5), action arrives -- left the punch in `pending` for the rest of
    // the match. The peer it addressed was never told to punch back, and nothing in the send
    // trace showed it: no frame is forwarded at commit time either way, so the loss only
    // surfaces when a *later* frame would have consumed the cache entry.
    //
    // Found by diffing the two implementations' caches rather than their output (§139.26).
    const h = harness();
    const a = h.addMember(44, 0, '10.0.0.2');
    h.start();
    // 1. A punch from an unattributable endpoint: cached, sender unknown. The frame is the
    //    11-byte shape whose byte 8 happens to be 0, so it *looks* prefixed and is settled by
    //    identity (uid 0 belongs to nobody) -- the byte-8 collision case, taken verbatim from
    //    fuzz scenario rnd0338 where the cache divergence first showed.
    h.relay.receive(
      udpEncodeFrame(Uint8Array.from(Buffer.from('0000000000000309000207', 'hex'))),
      ep(4001, '10.0.0.2'),
    );
    expect(Object.keys(h.relay.caches.pending)).toHaveLength(1);
    // 2. A keepalive binds the endpoint. Deliberately a *bare* bind: no commit, per §137.5.
    h.relay.receive(
      udpEncodeFrame(Uint8Array.from(Buffer.from('0000002c0000000004', 'hex'))),
      ep(4001, '10.0.0.2'),
    );
    expect(a.udpAddr).toEqual(ep(4001, '10.0.0.2'));
    expect(Object.keys(h.relay.caches.pending)).toHaveLength(1);
    // 3. An action from the same, now-bound endpoint commits it.
    h.relay.receive(
      udpEncodeFrame(Uint8Array.from(Buffer.from('0000002c0000000001000010000000021a0203', 'hex'))),
      ep(4001, '10.0.0.2'),
    );
    expect(h.relay.caches.pending).toEqual({});
    expect(Object.keys(h.relay.caches.last)).toEqual(['44']);
  });

  test('a type-0 punch shorter than 3 bytes cannot bind an endpoint', () => {
    // The type-1 boundary above has a twin, and it was not tested: `handlePunch` reads
    // `inner[2]` as the target slot, so a 2-byte punch has no slot at all. The reference's
    // guard is `ptype == 0 and len(inner) >= 3` (`emu_server.py:952`), i.e. such a frame falls
    // through to "malformed inner" and is dropped.
    //
    // This is not a cosmetic difference. With the guard loosened to `< 2`, the probe below
    // *binds* the member: an undefined `inner[2]` becomes `targetSlot`, the punch is cached
    // under it, and complement elimination then resolves the only unbound member on the IP --
    // so a 2-byte frame whose contents the relay cannot interpret has moved a player's
    // endpoint. Attribution must be a side effect only of frames that were understood.
    for (const len of [1, 2]) {
      const h = harness();
      const a = h.addMember(1001, 0, '10.0.0.1');
      h.addMember(1002, 1, '10.0.0.2');
      h.start();
      const body = new Uint8Array(len);
      body[0] = UDP_TYPE.punch;
      h.relay.receive(udpEncodeFrame(body), ep(4000, '10.0.0.1'));
      expect({ len, addr: a.udpAddr }).toEqual({ len, addr: null });
      expect({ len, drops: h.drops.length }).toEqual({ len, drops: 1 });
      expect(h.drops[0]).toContain('short punch');
    }
    // 3 bytes is the boundary and does bind.
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    expect(a.udpAddr).not.toBeNull();
  });

  test('only a punch that names a round-start slot is cached and excluded', () => {
    // `targetSlot < ROUND_START_CANDIDATES` (10) guards two things at once: whether an
    // unambiguous punch is cached, and whether its slot is excluded from that endpoint's own
    // complement-elimination candidate set. Both sides of the port had this untested --
    // widening the threshold by 6 left all 878 TS tests and all 168 Python tests green.
    //
    // The boundary is visible in the cache alone, with two unbound members on the IP so the
    // frame stays ambiguous and nothing binds. Slots 0 and 1 are deliberately not tested: both
    // are held by these members, so naming either excludes it and leaves the other as the sole
    // candidate -- it binds on the spot instead of caching. That is the exclusion working, not a
    // counterexample, and it is why the boundary below starts at 2.
    //
    //   slot 5, 9 (< 10)  -> cached
    //   slot 10, 12 (>= 10) -> not cached
    //
    // ROUND_START_CANDIDATES is the reference's own 10 (`emu_server.py:967`); it is the number
    // of slots a round reassigns at start, so a punch naming anything outside that table cannot
    // be talking about this round's peers.
    const cachedFor = (targetSlot: number): string[] => {
      const h = harness();
      h.addMember(1001, 0, '10.0.0.1');
      h.addMember(1002, 1, '10.0.0.1');
      h.start();
      h.relay.receive(punch(targetSlot), ep(5000));
      return Object.keys(h.relay.caches.pending);
    };
    expect(ROUND_START_CANDIDATES).toBe(10);
    expect(cachedFor(2)).not.toHaveLength(0);
    expect(cachedFor(9)).not.toHaveLength(0);
    // One past the table: nothing cached. A `<=`/off-by-one or a widened threshold flips this.
    expect(cachedFor(10)).toHaveLength(0);
    expect(cachedFor(12)).toHaveLength(0);
  });

  test('a 9-byte frame is prefixed only when its last byte is a keepalive', () => {
    // `splitRelayPrefix` has two clauses and they are not interchangeable:
    //
    //   len == 9  and byte8 == keepalive   -> prefixed (the shortest prefixed form: 8 bytes of
    //                                         prefix + a 1-byte keepalive)
    //   len >= 10 and byte8 in {0,1,4}     -> prefixed
    //
    // Relaxing the second to `>= 9` swallows the first clause's exception: a 9-byte *raw* frame
    // whose byte 8 happens to be 0 or 1 gets re-read as a prefix plus a 1-byte inner, and is
    // then discarded because the inner is too short to interpret. Measured: `>= 9` left all 879
    // TS tests green (and the oracle's 169, for the mirror edit), so neither side had a witness.
    //
    // The frame below is a raw punch naming slot 0, which excludes that slot and leaves slot 1
    // as the only candidate for an unbound member on the IP.
    const h = harness();
    const a = h.addMember(11, 0, '10.0.0.1');
    const b = h.addMember(22, 1, '10.0.0.1');
    h.start();
    h.relay.receive(
      udpEncodeFrame(Uint8Array.from(Buffer.from('000000160000000001', 'hex'))),
      ep(4000),
    );
    expect(b.udpAddr).toEqual(ep(4000));
    expect(a.udpAddr).toBeNull();
    // And the punch reached slot 0's cache rather than being thrown away unparsed.
    expect(Object.keys(h.relay.caches.last)).toEqual(['22']);
  });

  test('the cached-endpoint table stays bounded, as MAX_PENDING_PUNCH requires', () => {
    // `MAX_PENDING_PUNCH = 256` is the reference's own bound (`emu_server.py:140`) and the
    // comment above it says the oldest quarter is evicted. Nothing checked that: with the cap
    // disabled, 400 distinct source endpoints leave 400 cached entries instead of 208.
    //
    // The hole this closes is an attacker, not a client -- random source ports would otherwise
    // grow the map without bound -- so the assertion has to be on the *table*, not on any one
    // punch being delivered.
    const h = harness();
    h.addMember(1001, 0, '10.9.9.9');
    h.start();
    const frame = punch(0);
    for (let i = 0; i < 400; i++) {
      h.relay.receive(frame, { ip: `10.7.${i >> 8}.${i & 255}`, port: 4000 });
    }
    const cached = h.relay.stats.cachedEndpoints;
    // The bound is the assertion, not an exact figure: eviction is chunked (a quarter at a
    // time), so the table oscillates below the cap rather than sitting on it.
    expect(cached).toBeLessThan(256);
    expect(cached).toBeGreaterThan(0);
  });

  test('eviction drops the oldest cached endpoints, not the newest', () => {
    // The cap test above asserts only that the table stays *bounded*. That is a different
    // claim from evicting the *right* entries, and the difference is not academic: reversing
    // the eviction order -- dropping the newest 64 instead of the oldest 64 -- passes every
    // other test in this file.
    //
    // The reference evicts from the front of an insertion-ordered dict
    // (`emu_server.py:969-972`: `for stale in list(self.pending_punch)[:MAX_PENDING_PUNCH // 4]`),
    // i.e. the oldest endpoints. Getting this backwards discards exactly the punches that were
    // cached *most recently* -- the ones whose senders are most likely still mid-handshake --
    // and keeps stale ones from endpoints that may already be gone. Measured against the
    // oracle at 300 distinct endpoints: both retain 236 and drop 64, with the same keys, so
    // the *policy* is what has to be asserted, not the count.
    const h = harness();
    h.addMember(1001, 0, '10.9.9.9');
    h.start();
    const frame = punch(0);
    // Stop at 257 -- the frame that *triggers* the first eviction -- because by 300 endpoints
    // two 32-entry chunks and one 64-entry chunk happen to have dropped the same total, which
    // would hide a changed chunk size. One past the cap is the only place the chunk is visible.
    for (let i = 0; i < 257; i++) {
      h.relay.receive(frame, { ip: '10.0.0.1', port: 5000 + i });
    }
    const surviving = Object.keys(h.relay.caches.pending);
    expect(surviving.length).toBe(193); // 256 - 64 evicted + 1 new
    // One eviction fires, on the 257th endpoint: the oldest quarter, 5000..5063, goes. The
    // *boundary* is the assertion, not just the count -- evicting a different chunk size
    // (256>>3 instead of 256>>2) happens to drop the same total over 300 endpoints, so a
    // count-only check passes it. The oldest survivor is what fixes the chunk.
    expect(surviving[0]).toBe('10.0.0.1:5064');
    expect(surviving).not.toContain('10.0.0.1:5063');
    expect(surviving).toContain('10.0.0.1:5256'); // the newest is always kept
  });

  test('a rebind drops the index entry for the address it left', () => {
    // `bind` is keyed by address. When a NAT remaps a player to a new source port, the old key
    // must go: left behind it still points at that member, so a *different* peer arriving on
    // the vacated port is attributed to them (the spoof shape `pruneMember` exists to prevent)
    // -- and the leak is visible without any of that, as an index that grows per remap.
    const h = harness();
    const a = h.addMember(111, 0, '10.0.0.1');
    h.addMember(222, 1, '10.0.0.1');
    h.start();
    const prefixed = (uid: number, x: number): Uint8Array => {
      const inner = new Uint8Array([UDP_TYPE.action, 0, 0, 0, 0, x]);
      const raw = new Uint8Array(8 + inner.length);
      new DataView(raw.buffer).setUint32(0, uid);
      raw.set(inner, 8);
      return udpEncodeFrame(raw);
    };
    h.relay.receive(prefixed(111, 1), ep(4000, '10.0.0.1'));
    expect(a.udpAddr).toEqual({ ip: '10.0.0.1', port: 4000 });
    const afterBind = h.relay.stats.cachedEndpoints;
    h.relay.receive(prefixed(111, 2), ep(5001, '10.0.0.1'));
    expect(a.udpAddr).toEqual({ ip: '10.0.0.1', port: 5001 });
    // The binding moved *and* the old address stopped being an index entry.
    expect(h.relay.stats.cachedEndpoints).toBe(afterBind);
    // Which is what stops a stranger on the vacated port from being taken for this member.
    h.relay.receive(prefixed(999, 3), ep(4000, '10.0.0.1'));
    expect(a.udpAddr).toEqual({ ip: '10.0.0.1', port: 5001 });
  });

  test('a type-1 frame shorter than 4 bytes neither binds nor forwards', () => {
    // The reference's guard is `len(inner) >= 4` (emu_server.py:1005): a frame with no opcode
    // cannot be interpreted, so it must not have side effects either (§137.4).
    for (const len of [1, 2, 3]) {
      const h = harness();
      const a = h.addMember(1001, 0, '10.0.0.1');
      h.addMember(1002, 1, '10.0.0.2');
      h.start();
      const body = new Uint8Array(len);
      body[0] = UDP_TYPE.action;
      if (len > 1) body[1] = 0; // claims slot 0
      h.relay.receive(udpEncodeFrame(body), ep(4000, '10.0.0.1'));
      expect({ len, addr: a.udpAddr }).toEqual({ len, addr: null });
      expect({ len, sent: h.sent.length }).toEqual({ len, sent: 0 });
    }
    // ...and 4 bytes does bind, which is the boundary.
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(udpEncodeFrame(new Uint8Array([UDP_TYPE.action, 0, 0x00, 0x02])), ep(4000, '10.0.0.1'));
    expect(a.udpAddr).toEqual(ep(4000, '10.0.0.1'));
  });

  test('a prefixed punch with target uid 0 broadcasts to the whole room', () => {
    // Token 0 is the wire's "no particular peer", and the reference's `_forward` tests
    // `if target_token:` -- falsy means broadcast (emu_server.py:1060-1064). TS compared the
    // literal 0 against member uids and delivered to nobody (§137.3).
    const h = harness();
    h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.addMember(1003, 2, '10.0.0.3');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    h.relay.receive(punch(0), ep(6000, '10.0.0.3'));
    const before = h.sent.length;
    h.relay.receive(relayDatagram(1001, 0, new Uint8Array([UDP_TYPE.punch, 1, 2])), ep(4000, '10.0.0.1'));
    // Both other members, and never the sender.
    expect(h.sent.slice(before).map((x) => x.to).sort((p, q) => p.port - q.port)).toEqual([
      ep(5000, '10.0.0.2'),
      ep(6000, '10.0.0.3'),
    ]);
  });

  test('a prefixed punch with a real target uid unicasts to that peer only', () => {
    // Token names a peer: only that peer, even when the *slot* is empty or is the sender's own.
    const h = harness();
    h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    for (const slot of [1, 0, 7]) {
      const before = h.sent.length;
      h.relay.receive(relayDatagram(1001, 1002, new Uint8Array([UDP_TYPE.punch, 1, slot])), ep(4000, '10.0.0.1'));
      expect({ slot, to: h.sent.slice(before).map((x) => x.to) }).toEqual({
        slot,
        to: [ep(5000, '10.0.0.2')],
      });
    }
  });

  test('a punch is relayed as the frame the client sent, not a reframed copy', () => {
    // `_forward` takes an already-framed `out`. TS called the payload-level `forward`, which
    // framed the 3-byte punch a second time and put `[4,0,1,1]` on the wire (§137.3).
    const h = harness();
    h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    const before = h.sent.length;
    h.relay.receive(punch(7), ep(4000, '10.0.0.1')); // absent slot -> broadcast
    const sent = h.sent.slice(before);
    expect(sent).toHaveLength(1);
    expect(udpDecodeDatagram(sent[0]!.payload)[0]).toEqual(new Uint8Array([UDP_TYPE.punch, 1, 7]));
  });

  test('an action with an invalid target uid is rejected before it binds', () => {
    // The reference validates the token before `_bind` (emu_server.py:1011-1016). TS bound
    // first and then forwarded with a token that matched nobody, so a rejected frame still
    // moved the binding (§137.4).
    for (const tgt of [999, 1001]) {
      const h = harness();
      const a = h.addMember(1001, 0, '10.0.0.1');
      h.addMember(1002, 1, '10.0.0.2');
      h.start();
      const inner = new Uint8Array([UDP_TYPE.action, 0, 0x00, 0x02, 0, 0, 0, 1, 44, 0, 100]);
      h.relay.receive(relayDatagram(1001, tgt, inner), ep(4000, '10.0.0.1'));
      expect({ tgt, addr: a.udpAddr }).toEqual({ tgt, addr: null });
      expect({ tgt, sent: h.sent.length }).toEqual({ tgt, sent: 0 });
      expect(h.drops.some((d) => d.includes('target uid'))).toBe(true);
    }
  });

  test('a punch naming an absent slot is broadcast, not dropped', () => {
    // `_deliver_punch` (emu_server.py:846-849) only unicasts when the target slot exists, is
    // not the sender, and has bound; every other case falls through to `_forward(None)`, a
    // broadcast to the room. TS returned without sending anything. The reachable case is a
    // stale roster: a client punches a slot whose member has left, gets silence, and retries
    // forever against a relay that has already stopped answering (§136).
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    const before = h.sent.length;
    expect(a.udpAddr).toEqual(ep(4000, '10.0.0.1'));
    h.relay.receive(punch(5), ep(4000, '10.0.0.1')); // slot 5 does not exist
    expect(h.sent.length - before).toBe(1);
    expect(h.sent.at(-1)!.to).toEqual(ep(5000, '10.0.0.2'));
  });

  test('a punch naming the sender own slot is broadcast, not dropped', () => {
    // Same else-branch. A client punches its own slot to find out whether the relay hairpins;
    // the reference answers with a broadcast to everyone but the sender.
    const h = harness();
    h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    const before = h.sent.length;
    h.relay.receive(punch(0), ep(4000, '10.0.0.1'));
    expect(h.sent.length - before).toBe(1);
    expect(h.sent.at(-1)!.to).toEqual(ep(5000, '10.0.0.2'));
    // ...and never to the sender itself.
    expect(h.sent.slice(before).some((x) => x.to.port === 4000)).toBe(false);
  });

  test('a punch naming a slot that exists but has not bound is cached, not broadcast', () => {
    // The boundary between the two branches: a real peer that simply has not punched yet must
    // NOT trigger the broadcast, or one lagging client would receive everyone else's punches
    // as traffic. It gets the cached punch replayed when it does bind.
    const h = harness();
    h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    const pending = h.addMember(1003, 2, '10.0.0.3');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    const before = h.sent.length;
    h.relay.receive(punch(2), ep(4000, '10.0.0.1'));
    expect(h.sent.length - before).toBe(0);
    // A keepalive binds the target but does not replay the punch -- the reference's keepalive
    // branch is a bare `_bind` (`emu_server.py:944-950`). The punch stays in `lastPunch` and is
    // replayed when the target next binds *through a punch*, which is the path below.
    h.relay.receive(keepalive(), ep(6000, '10.0.0.3'));
    expect(pending.udpAddr).toEqual(ep(6000, '10.0.0.3'));
    expect(h.sent.slice(before).some((x) => x.to.port === 6000)).toBe(false);
  });

  test('a punch naming a uid outside the sender room is dropped', () => {
    const h = harness();
    h.addMember(1001, 1, '10.0.0.1');
    h.addMember(1002, 2, '10.0.0.2');
    h.start();
    h.relay.receive(keepalive(), ep(5001, '10.0.0.1'));
    h.relay.receive(relayDatagram(1001, 424242, new Uint8Array([UDP_TYPE.punch, 1, 2])), ep(5001, '10.0.0.1'));
    expect(h.drops.some((d) => d.includes('target uid'))).toBe(true);
    expect(h.sent).toHaveLength(0);
  });

  test('actions fan out to every bound peer when no target is named', () => {
    const h = harness();
    h.addMember(1001, 1, '10.0.0.1');
    const b = h.addMember(1002, 2, '10.0.0.2');
    const c = h.addMember(1003, 3, '10.0.0.3');
    h.start();
    b.udpAddr = ep(5002, '10.0.0.2');
    c.udpAddr = ep(5003, '10.0.0.3');
    h.relay.receive(action(1, 0x2a), ep(5001, '10.0.0.1'));
    expect(h.sent).toHaveLength(2);
    expect(h.sent.map((s) => s.to.port).sort()).toEqual([5002, 5003]);
  });

  test('actions honour a target uid', () => {
    const h = harness();
    h.addMember(1001, 1, '10.0.0.1');
    const b = h.addMember(1002, 2, '10.0.0.2');
    const c = h.addMember(1003, 3, '10.0.0.3');
    h.start();
    b.udpAddr = ep(5002, '10.0.0.2');
    c.udpAddr = ep(5003, '10.0.0.3');
    const inner = new Uint8Array([UDP_TYPE.action, 1, 0x00, 0x2a]);
    h.relay.receive(relayDatagram(1001, 1003, inner), ep(5001, '10.0.0.1'));
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0]!.to.port).toBe(5003);
  });

  test('an action is never echoed back to its sender', () => {
    const h = harness();
    const a = h.addMember(1001, 1, '10.0.0.1');
    const b = h.addMember(1002, 2, '10.0.0.2');
    h.start();
    a.udpAddr = ep(5001, '10.0.0.1');
    b.udpAddr = ep(5002, '10.0.0.2');
    h.relay.receive(action(1, 0x2a), ep(5001, '10.0.0.1'));
    expect(h.sent.every((s) => s.to.port !== 5001)).toBe(true);
  });

  test('prefix-less punches and actions cannot bind an arbitrary room sharing the IP', () => {
    const mk = (uid: number, slot: number): RelayMember => ({
      uid, slot, peerIp: '10.0.0.9', udpAddr: null, udpTimeouts: 0, udpFallback: false,
    });
    const r1 = new Map([[0, mk(1001, 0)], [1, mk(1002, 1)]]);
    const r2 = new Map([[0, mk(2001, 0)], [1, mk(2002, 1)]]);
    const rooms: RelayRoom[] = [
      { roomNo: 1, started: true, members: r1 },
      { roomNo: 2, started: true, members: r2 },
    ];
    const sent: Endpoint[] = [];
    const relay = new MtudpRelay({ relayRooms: () => rooms, sendUdp: (to) => sent.push(to) });
    relay.receive(punch(1), ep(7000, '10.0.0.9'));
    relay.receive(action(0, 0x10), ep(7001, '10.0.0.9'));
    expect([...r1.values(), ...r2.values()].every(member => member.udpAddr === null)).toBe(true);
    expect(sent).toEqual([]);
    expect(relay.stats.cachedEndpoints).toBe(0);
    // Explicit UID still binds to the intended room.
    relay.receive(relayDatagram(2001, 0, new Uint8Array([1, 0, 0, 16])), ep(7002, '10.0.0.9'));
    expect(r2.get(0)!.udpAddr).toEqual(ep(7002, '10.0.0.9'));
    expect(r1.get(0)!.udpAddr).toBeNull();
  });

  test('a cached punch from one room cannot cascade into a later room on the same IP', () => {
    const mk = (uid: number, slot: number): RelayMember => ({
      uid, slot, peerIp: '10.0.0.9', udpAddr: null, udpTimeouts: 0, udpFallback: false,
    });
    const r1 = new Map([[0, mk(1001, 0)], [1, mk(1002, 1)], [2, mk(1003, 2)]]);
    const r2 = new Map([[0, mk(2001, 0)], [1, mk(2002, 1)]]);
    let secondStarted = false;
    const rooms: RelayRoom[] = [
      { roomNo: 1, started: true, members: r1 },
      { roomNo: 2, get started() { return secondStarted; }, members: r2 },
    ];
    const sent: Endpoint[] = [];
    const relay = new MtudpRelay({ relayRooms: () => rooms, sendUdp: (to) => sent.push(to) });
    relay.receive(punch(1), ep(7000, '10.0.0.9'));
    expect(relay.stats.cachedEndpoints).toBe(1);
    secondStarted = true;
    relay.receive(relayDatagram(2002, 0, new Uint8Array([1, 1, 0, 16])), ep(7002, '10.0.0.9'));
    expect(r2.get(1)!.udpAddr).toEqual(ep(7002, '10.0.0.9'));
    expect(r2.get(0)!.udpAddr).toBeNull();
    expect(r1.get(0)!.udpAddr).toBeNull();
    expect(r1.get(2)!.udpAddr).toBeNull();
    expect(sent).toEqual([]);
    expect(relay.stats.cachedEndpoints).toBe(1); // only the explicitly bound endpoint
  });

  test('a prefixed action cannot commit an old ambiguous punch at the same endpoint', () => {
    const mk = (uid: number, slot: number): RelayMember => ({
      uid, slot, peerIp: '10.0.0.9', udpAddr: null, udpTimeouts: 0, udpFallback: false,
    });
    const first = new Map([[0, mk(1001, 0)], [1, mk(1002, 1)], [2, mk(1003, 2)]]);
    const second = new Map([[0, mk(2001, 0)], [1, mk(2002, 1)]]);
    let started = false;
    const rooms: RelayRoom[] = [
      { roomNo: 1, started: true, members: first },
      { roomNo: 2, get started() { return started; }, members: second },
    ];
    const relay = new MtudpRelay({ relayRooms: () => rooms, sendUdp: () => {} });
    const addr = ep(7000, '10.0.0.9');
    relay.receive(punch(1), addr);
    expect(relay.stats.cachedEndpoints).toBe(1);
    started = true;
    relay.receive(relayDatagram(2001, 0, new Uint8Array([1, 0, 0, 16])), addr);
    expect(second.get(0)!.udpAddr).toEqual(addr);
    expect(relay.caches.pending).toEqual({});
    expect(relay.caches.last).toEqual({});
  });

  test('unstarted rooms carry no relay traffic', () => {
    const h = harness();
    h.addMember(1001, 1, '10.0.0.1');
    h.addMember(1002, 2, '10.0.0.2');
    // no start()
    h.relay.receive(action(1, 0x2a), ep(5001, '10.0.0.1'));
    expect(h.sent).toHaveLength(0);
    expect(h.relay.stats.bound).toBe(0);
  });

  test('a keepalive binds but never provokes a reply', () => {
    const h = harness();
    const a = h.addMember(1001, 1, '10.0.0.1');
    h.addMember(1002, 2, '10.0.0.2');
    h.start();
    h.relay.receive(keepalive(), ep(5001));
    expect(a.udpAddr).toEqual(ep(5001));
    // The client never answers a keepalive, so the relay must not synthesise a pong.
    expect(h.sent).toHaveLength(0);
  });

  test('pruning a member drops its endpoint so the address can be rebound', () => {
    const h = harness();
    const a = h.addMember(1001, 1, '10.0.0.1');
    h.start();
    h.relay.receive(keepalive(), ep(5001));
    h.relay.pruneMember(a);
    expect(a.udpAddr).toBeNull();
    // Reconnect from a new port must bind again rather than being shadowed by a stale entry.
    h.relay.receive(action(1, 0x2a), ep(5009));
    expect(a.udpAddr).toEqual(ep(5009));
  });

  /**
   * A round boundary must forget the elimination memory, not just the binding.
   *
   * `pending_punch` is what complement elimination reasons from: "this endpoint did not punch
   * slots X, so it must be whoever is left". That is only valid inside the round it was
   * collected in -- the slot set does not survive the boundary. Clearing `udpAddr` alone leaves
   * the records behind and the next match resolves against them:
   *
   *   round N   three same-NAT members, :4000 punches slot 1 -> {0,2} left, cached
   *   round N+1 :4000 punches slot 2 -> stale record excludes {1,2}, leaving {0}
   *
   * so :4000 is bound to slot 0, which is the *wrong player*, for the whole of match two. The
   * oracle prunes at both boundaries (`emu_server.py:4339`, `:4579`) and stays ambiguous.
   *
   * Sabotage check: dropping the `pendingPunch` loop from `pruneMember` fails this test.
   */
  test('pruning at a round boundary resets complement elimination, not just the binding', () => {
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    const b = h.addMember(1002, 1, '10.0.0.1');
    const c = h.addMember(1003, 2, '10.0.0.1');
    h.start();

    // Round N: a punch at slot 1 leaves {0, 2}; with two candidates nobody is bound.
    h.relay.receive(punch(1), ep(5001));
    expect([a.udpAddr, b.udpAddr, c.udpAddr]).toEqual([null, null, null]);

    // Round boundary: every member is pruned, exactly as start_round/end_round do.
    for (const m of [a, b, c]) h.relay.pruneMember(m);

    // Round N+1: a punch at slot 2 must again leave a set -- {0, 1} -- not a single candidate.
    h.relay.receive(punch(2), ep(5001));
    expect([a.udpAddr, b.udpAddr, c.udpAddr]).toEqual([null, null, null]);
  });

  /**
   * Pruning drops what this member *cached*, not what others cached *for* it.
   *
   * `prune_endpoint_state` pops `last_punch[member.uid]` -- the punches this member sent and
   * that have not been deliverable yet -- and nothing else. A punch another member sent *at* this
   * slot (`last_punch[other][thisSlot]`) survives, because it is the other member's state and the
   * rebinding member still needs to receive it. Clearing the whole `lastPunch` map would pass any
   * test that only looks at the binding, and would silently lose a hole punch on every rebind.
   */
  test('pruning drops the member\'s own cached punches, not the ones cached for it', () => {
    const h = harness();
    const a = h.addMember(1011, 0, '10.0.0.1');
    const b = h.addMember(1022, 1, '10.0.0.1');
    h.start();

    // :5001 punches slot 1 while slot 1 is unbound, so the punch is held for b's arrival.
    h.relay.receive(punch(1), ep(5001));
    expect(a.udpAddr).toEqual(ep(5001));
    expect(b.udpAddr).toBeNull();

    // Pruning b must not discard the punch a cached for b.
    h.relay.pruneMember(b);
    h.sent.length = 0;
    // b arrives from :5002; the held punch must now be replayed to it.
    h.relay.receive(action(1, 0x2a), ep(5002));
    expect(b.udpAddr).toEqual(ep(5002));
    // At least one datagram reaches b: that is the held punch being replayed. (The action itself
    // also goes out, which is why this is `toContain` rather than an exact list.)
    expect(h.sent.map((x) => x.to)).toContainEqual(ep(5002));
  });

  /**
   * Pruning drops the punches this member *sent*, so they cannot be replayed to whoever takes
   * the slot next.
   *
   * This is the other half of the test above, and it was the unasserted half. Deleting
   * `lastPunch.delete(member.uid)` from `pruneMember` left all 875 tests green, because every
   * existing prune test asks what prune *keeps*. The leak is not a stale map entry that sits
   * there costing bytes: `replayPunchesTo` walks the room on the next bind and hands the entry
   * to the slot's new occupant, so player B receives a hole punch that player A aimed at a
   * slot A no longer holds. On a shared NAT that is the wrong endpoint being told to punch at
   * the wrong peer, with nothing in the logs to say so.
   *
   * `emu_server.py:886` pops it for the same reason.
   */
  test('pruning drops the punches the member sent, so no one replays them later', () => {
    const h = harness();
    const a = h.addMember(1011, 0, '10.0.0.1');
    const b = h.addMember(1022, 1, '10.0.0.1');
    h.start();
    // a binds and punches slot 1 while b is still unbound: cached as lastPunch[1011][1].
    h.relay.receive(punch(1), ep(5001));
    expect(a.udpAddr).toEqual(ep(5001));
    // The cached form is the *framed* payload (length byte + inner + crc), ready to resend.
    expect(h.relay.caches.last).toEqual({ '1011': { '1': '040001014a' } });
    // a is pruned but remains in the room -- that is what makes the stale entry reachable,
    // because `replayPunchesTo` walks `room.members`, not the binding index.
    h.relay.pruneMember(a);
    expect(h.relay.caches.last).toEqual({});
    // b arrives; only its own bind/action may reach it.
    h.sent.length = 0;
    h.relay.receive(action(1, 0x2a), ep(5002));
    expect(b.udpAddr).toEqual(ep(5002));
    // The stale punch is `[0,1,1]` (type punch, flag 1, slot 1). It must not appear.
    const replayed = h.sent
      .filter((x) => x.to.port === 5002)
      .flatMap((x) => [...udpDecodeDatagram(x.payload)]);
    expect(replayed.some((f) => f[0] === UDP_TYPE.punch)).toBe(false);
  });

  /**
   * The IP sweep is scoped to the pruned member's own peer IP.
   *
   * `prune_endpoint_state` drops every cached *endpoint* on `member.peer_ip`, because a slot
   * leaving or a round ending invalidates the elimination reasoning for that address. It must
   * stop at the IP boundary: players on other NAT addresses have their own candidate sets and
   * their own cached punches, and clearing those would drop a hole punch that nobody asked to
   * forget. Too-narrow and too-broad are both wrong here, so this pins the edge.
   */
  test('pruning one member sweeps only its own peer IP', () => {
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.1');
    const f = h.addMember(1055, 4, '10.0.0.9');
    const g = h.addMember(1066, 5, '10.0.0.9');
    h.start();

    // .1's :5001 punches slot 1 -> ambiguity {0}, resolves via `exclude_slot`.
    h.relay.receive(punch(1), ep(5001, '10.0.0.1'));
    // .9's :5001 punches slot 0 -> {4,5} stays ambiguous, so it is *cached*. This is the entry
    // the IP sweep must not touch.
    h.relay.receive(punch(0), ep(5001, '10.0.0.9'));
    expect(a.udpAddr).toEqual(ep(5001, '10.0.0.1'));
    expect([f.udpAddr, g.udpAddr]).toEqual([null, null]);

    // Prune a member of .1. An unscoped sweep would also drop the cached .9 punch.
    h.relay.pruneMember(a);
    expect(a.udpAddr).toBeNull();

    // .9's slot 4 now names itself by uid from a *new* port, which leaves {5} as the only
    // candidate for the cached :5001. If the cache survived, slot 5 binds to :5001.
    // `relayDatagram` builds `[myUid][peerUid][inner]` and frames the whole thing once, which is
    // the only shape the client sends.
    h.relay.receive(relayDatagram(1055, 0, new Uint8Array([UDP_TYPE.action, 4, 0, 0x2a])), ep(5002, '10.0.0.9'));
    expect(f.udpAddr).toEqual(ep(5002, '10.0.0.9'));
    expect(g.udpAddr).toEqual(ep(5001, '10.0.0.9'));
  });

  /**
   * The address index must not outlive the member's own field.
   *
   * `boundByAddr` is a TS-only cache -- the reference has no such map, so it cannot drift. The
   * two must agree, and the check has to be "does the member still point at *this* address",
   * not "is the member bound at all": a member that *moved* keeps a non-null `udpAddr`, so a
   * null-only check lets the old entry survive. A frame from the abandoned address is then
   * attributed to somebody who is no longer there -- the attribution the index exists to get
   * right, silently inverted.
   *
   * Honest classification: this is currently **unreachable through production code**. `bind()` is
   * the only writer of a non-null `udpAddr` (`mtudp.ts:310`) and it deletes the previous key on
   * the same call (`:307-309`); every clearing site sets null. So the check is belt-and-braces,
   * not a fix for a live defect -- it is here because the invariant is cheap to state and the
   * cost of being wrong about "unreachable" is a silently inverted attribution.
   *
   * The test therefore reaches the state the way a future caller would: by writing the field.
   * Its value is that it fails if the check is loosened back to the null-only form.
   */
  test('an index entry whose member moved away is not trusted', () => {
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    const b = h.addMember(1002, 1, '10.0.0.1');
    h.start();

    // Bind b to :5001 through the real path.
    h.relay.receive(relayDatagram(1002, 0, new Uint8Array([UDP_TYPE.action, 1, 0, 0x2a])), ep(5001));
    expect(b.udpAddr).toEqual(ep(5001));

    // Move it behind the index's back -- the shape any direct `udpAddr` write produces.
    b.udpAddr = ep(5002);
    h.sent.length = 0;

    // A punch at slot 1 arriving from the *abandoned* :5001. A stale index entry attributes it
    // to b and stops there, so `a` -- the only unbound member on that IP -- never binds. With
    // the invariant enforced the entry is discarded, complement elimination runs, `a` is the
    // single remaining candidate and binds to the address that actually sent the datagram.
    h.relay.receive(punch(1), ep(5001));
    expect(a.udpAddr).toEqual(ep(5001));
  });

  /**
   * Cached punches are room-scoped, because slot numbers are.
   *
   * `lastPunch` is keyed by uid -- globally -- while a slot index only means something inside
   * one room. Replaying by scanning the cache therefore answers "did anybody, anywhere, punch
   * this slot number", and with two concurrent rooms (the normal case, since slots restart at
   * 0) a member who binds receives a stranger's punch from the other room. The reference
   * iterates the roster instead (`emu_server.py:894-900`), so it can only ever replay punches
   * from the binder's own room.
   *
   * The victim also loses the punch they were actually owed: the cache entry is read once and
   * never re-examined for the correct recipient.
   */
  test('a cached punch is not replayed into another room', () => {
    const membersA = new Map<number, RelayMember>();
    const membersB = new Map<number, RelayMember>();
    const roomA: RelayRoom = { roomNo: 1, started: true, members: membersA };
    const roomB: RelayRoom = { roomNo: 2, started: true, members: membersB };
    const mk = (uid: number, slot: number, ip: string): RelayMember => {
      const m: RelayMember = { uid, slot, peerIp: ip, udpAddr: null, udpTimeouts: 0, udpFallback: false };
      return m;
    };
    const alice = mk(1001, 1, '10.0.0.1'); // room A, slot 1
    const carol = mk(1002, 3, '10.0.0.2'); // room B, slot 3
    const dave = mk(1003, 1, '10.0.0.3'); // room B, slot 1 -- the colliding slot number
    membersA.set(1, alice);
    membersB.set(3, carol);
    membersB.set(1, dave);

    const sent: Array<{ to: Endpoint; payload: Uint8Array }> = [];
    const relay = new MtudpRelay({
      relayRooms: () => [roomA, roomB],
      sendUdp: (to, payload) => sent.push({ to, payload }),
      onDrop: () => {},
      onPosition: () => {},
    });

    // carol (room B) binds, then punches slot 1 -- dave's slot, inside her own room.
    relay.receive(relayDatagram(1002, 0, new Uint8Array([UDP_TYPE.action, 1, 0, 0x2a])), ep(6000, '10.0.0.2'));
    relay.receive(punch(1), ep(6000, '10.0.0.2'));

    // alice (room A, slot 1) binds. Room A holds nobody else, so nothing may be replayed.
    sent.length = 0;
    relay.receive(relayDatagram(1001, 0, new Uint8Array([UDP_TYPE.action, 1, 0, 0x2b])), ep(7000, '10.0.0.1'));
    expect(sent).toHaveLength(0);
  });

  /**
   * Pruning is scoped by a parsed IP, not a string prefix.
   *
   * An IPv4 cache key is exactly `ip:port`, so `startsWith(ip + ':')` happens to be right. An
   * IPv6 literal *contains* colons, so `::1` prefix-matches `::1:4000` -- a different host.
   * The reference compares the address tuple element (`emu_server.py:888-890`), which cannot
   * over-match. Over-matching silently discards another host's cached punch (possibly in
   * another room, since the cache is global), and that peer never gets its hole punch.
   */
  test('pruning one IPv6 peer does not discard another host\'s punches', () => {
    // `::1` and `::1:4000` are both valid IPv6 literals and one is a string prefix of the other.
    const victim = { uid: 1001, slot: 1, peerIp: '::1:4000', udpAddr: null, udpTimeouts: 0, udpFallback: false } as RelayMember;
    const pruner = { uid: 1002, slot: 2, peerIp: '::1', udpAddr: null, udpTimeouts: 0, udpFallback: false } as RelayMember;
    const h = harness();
    const members = h.room.members as Map<number, RelayMember>;
    members.set(1, victim);
    members.set(2, pruner);
    h.start();

    // A punch cached against an endpoint on the *victim's* host.
    const relay = h.relay as unknown as { pendingPunch: Map<string, Map<number, Uint8Array>> };
    const cached = new Map([[1, punch(1)]]);
    relay.pendingPunch.set('::1:4000:5555', cached);

    h.relay.pruneMember(pruner);

    expect(relay.pendingPunch.has('::1:4000:5555')).toBe(true);
  });

  test('malformed datagrams are dropped whole and counted', () => {
    const h = harness();
    h.addMember(1001, 1, '10.0.0.1');
    h.start();
    h.relay.receive(new Uint8Array([0x00]), ep(5001));
    expect(h.relay.stats.dropped).toBe(1);
    expect(h.relay.stats.bound).toBe(0);
  });
});

/**
 * UDP position tracking.
 *
 * The reference writes `room.player_pos[sender.slot]` from the relay's inner op 0/1/2 as well as
 * from TCP 113, and eight proximity rules read that one map. A relay that forwards the action
 * but drops the position leaves every one of those rules computing against a stale coordinate,
 * and nothing observable fails -- the movement just silently stops mattering.
 */
describe('UDP position tracking', () => {
  interface PosHarness {
    readonly relay: MtudpRelay;
    readonly member: RelayMember;
    readonly seen: Array<{ slot: number; px: number; py: number }>;
  }

  function posHarness(): PosHarness {
    const members = new Map<number, RelayMember>();
    const seen: Array<{ slot: number; px: number; py: number }> = [];
    const member: RelayMember = { uid: 7, slot: 3, peerIp: '10.0.0.7', udpAddr: null, udpTimeouts: 0, udpFallback: false };
    members.set(3, member);
    const room: RelayRoom = { roomNo: 1, started: true, members };
    const relay = new MtudpRelay({
      relayRooms: () => [room],
      sendUdp: () => {},
      onPosition: (_room, slot, px, py) => seen.push({ slot, px, py }),
    });
    return { relay, member, seen };
  }

  const frame = (senderSlot: number, op: number, payload: number[]): Uint8Array => {
    const inner = new Uint8Array(4 + payload.length);
    inner[0] = UDP_TYPE.action;
    inner[1] = senderSlot;
    inner[2] = (op >> 8) & 0xff;
    inner[3] = op & 0xff;
    inner.set(payload, 4);
    return udpEncodeFrame(inner);
  };

  test('op 2 carries a big-endian position at offset 7', () => {
    const h = posHarness();
    // localSlot, slotAttr, f8, then u16BE x = 0x01A0 (416), u16BE y = 0x00B0 (176)
    h.relay.receive(frame(3, 2, [0, 0, 0, 0x01, 0xa0, 0x00, 0xb0]), { ip: '10.0.0.7', port: 5000 });
    expect(h.seen).toEqual([{ slot: 3, px: 0x01a0, py: 0x00b0 }]);
  });

  test('op 1 carries a big-endian position at offset 8', () => {
    const h = posHarness();
    h.relay.receive(frame(3, 1, [0, 3, 0, 0, 0x00, 0xc8, 0x01, 0x2c]), { ip: '10.0.0.7', port: 5000 });
    expect(h.seen).toEqual([{ slot: 3, px: 0x00c8, py: 0x012c }]);
  });

  test('op 0 unpacks x and y out of one little-endian word', () => {
    const h = posHarness();
    // x = 100, y = 200 -> raw = (100 << 4) | (200 << 14)
    const raw = ((100 << 4) | (200 << 14)) >>> 0;
    h.relay.receive(frame(3, 0, [0, raw & 0xff, (raw >>> 8) & 0xff,
      (raw >>> 16) & 0xff, (raw >>> 24) & 0xff]), { ip: '10.0.0.7', port: 5000 });
    expect(h.seen).toEqual([{ slot: 3, px: 100, py: 200 }]);
  });

  test('an action that carries no position reports nothing', () => {
    const h = posHarness();
    // op 5 is a real action but not one of the three position layouts.
    h.relay.receive(frame(3, 5, [1, 2, 3, 4, 5, 6, 7, 8]), { ip: '10.0.0.7', port: 5000 });
    expect(h.seen).toEqual([]);
  });

  test('a truncated position frame is skipped, not read past its end', () => {
    const h = posHarness();
    h.relay.receive(frame(3, 2, [0, 0, 0, 0x01]), { ip: '10.0.0.7', port: 5000 });
    expect(h.seen).toEqual([]);
  });

  test('every layout has its own length gate, and a short frame reports nothing', () => {
    // Only op 2 was pinned above. The other two gates were not, and the failure mode is not a
    // throw: `inner[8]` on a short frame is `undefined`, `undefined << 8` is `0`, so the relay
    // reports position (0, 0) -- a *legal* cell, which every proximity rule then believes.
    // The reference has the same three gates (`emu_server.py:1019-1031`) and simply does not
    // write `player_pos` for a short frame, so "reports nothing" is the oracle's behaviour too.
    //
    // Each case is one byte short of its own layout: op 0 needs 9, op 1 needs 12, op 2 needs 11.
    for (const [op, payload] of [
      [0, [0, 0, 0, 0]], // 8 bytes total
      [1, [0, 3, 0, 0, 0x00, 0xc8, 0x01]], // 11 bytes total
      [2, [0, 0, 0, 0x01, 0xa0, 0x00]], // 10 bytes total
    ] as Array<[number, number[]]>) {
      const h = posHarness();
      h.relay.receive(frame(3, op, payload), { ip: '10.0.0.7', port: 5000 });
      expect({ op, seen: h.seen }).toEqual({ op, seen: [] });
    }
  });

  test('op 0 masks x and y to 10 bits each', () => {
    // `(raw >>> 4) & 0x3FF`, not a bare shift. Without the mask the high bits of y bleed into
    // x, and the relay reports a cell far outside the grid -- which `cellOfPx` then clamps to
    // the edge, silently moving the player to a corner.
    const h = posHarness();
    const raw = ((0x3ff << 4) | (0x3ff << 14)) >>> 0; // both fields saturated
    h.relay.receive(
      frame(3, 0, [0, raw & 0xff, (raw >>> 8) & 0xff, (raw >>> 16) & 0xff, (raw >>> 24) & 0xff]),
      { ip: '10.0.0.7', port: 5000 },
    );
    expect(h.seen).toEqual([{ slot: 3, px: 0x3ff, py: 0x3ff }]);
  });

});

describe('the bound index cannot outlive the binding', () => {
  /**
   * `boundByAddr` is a TS-only cache -- the reference compares `member.udp_addr == addr` at every
   * step (`emu_server.py:801-809`) and therefore cannot drift. Here, anything that clears
   * `udpAddr` without telling the relay (a room reset, a settle path, a future caller of
   * `pruneMember`) used to leave an address that still looked bound: `boundMemberAt` returned a
   * member whose field was null, and attribution then skipped complement elimination entirely.
   */
  test('an entry whose member is no longer bound is dropped, not trusted', () => {
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    expect(a.udpAddr).toEqual(ep(4000, '10.0.0.1'));
    expect(h.relay.stats.cachedEndpoints).toBe(2);

    // Something outside the relay forgets the binding. The index entry is now a lie.
    (a as RelayMember).udpAddr = null;
    // The next punch from that address must go through complement elimination again: with one
    // bound member (B) and one unbound (A) on 10.0.0.1, it resolves to A rather than being
    // attributed to the stale entry.
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    expect(a.udpAddr).toEqual({ ip: '10.0.0.1', port: 4000 });
    expect(h.relay.stats.cachedEndpoints).toBe(2); // no duplicate entry accumulated
  });

  test('pruneMember clears the index by member, not by the nullable field', () => {
    // The exact bug a round-start prune exposed: `settleRound` nulls `udpAddr`, so a prune that
    // keys off that field deletes nothing.
    const h = harness();
    const a = h.addMember(1001, 0, '10.0.0.1');
    h.addMember(1002, 1, '10.0.0.2');
    h.start();
    h.relay.receive(punch(1), ep(4000, '10.0.0.1'));
    h.relay.receive(punch(0), ep(5000, '10.0.0.2'));
    (a as RelayMember).udpAddr = null; // as the settle path would leave it
    h.relay.pruneMember(a);
    expect(h.relay.stats.cachedEndpoints).toBe(1); // only B remains
  });
});
