/**
 * S->C 135 round start, verified field by field.
 *
 * The packet is the handoff between the reliable channel and the unreliable one: after it,
 * the client stops asking the server about the match and starts hole-punching the peers
 * listed here. A wrong field does not produce an error -- it produces players who never see
 * each other, so each field is asserted explicitly rather than by round-trip.
 */
import { describe, expect, test } from 'bun:test';
import { parseFrame } from '../src/wire/frame.ts';
import { ipToNetworkU32, ipToWireU32 } from '../src/protocol/ip.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { SocketCipherState } from '../src/wire/socket-state.ts';
import {
  ROUND_START_CANDIDATES,
  bombBatch,
  bombKicked,
  bombPlaced,
  carriedItemScatter,
  dartSpawn,
  drillAck,
  itemPickedUp,
  playerAction,
  playerDeath,
  readyResult,
  slotCharResult,
  teamColorResult,
  pushedObject,
  roundStart,
} from '../src/server/packets.ts';
import { Session } from '../src/server/session.ts';
import { relayEndpoint } from '../src/server/bnb-server.ts';

interface Sent {
  opcode: number;
  reader: PacketReader;
  /** The decrypted payload, for length assertions. */
  raw: Uint8Array;
}

/**
 * Capture the packets a session would send, without a socket.
 *
 * The session encrypts while building, and scalar XOR is its own inverse, so reading the
 * captured bytes back with the same mode recovers the plaintext. That keeps the test on the
 * real serialisation path instead of a parallel one.
 */
function capture(): { session: Session; sent: Sent[] } {
  const session = new Session('channel', '10.0.0.1:5000');
  const sent: Sent[] = [];
  // Decoding uses a *client* state, not the server one: a server session writes frames with
  // the server check byte (0x9F family), and only a client state computes that same check
  // byte on the receive path. Reusing `isServer: true` here makes every frame fail the check.
  const mirror = new SocketCipherState(false);
  session.attachSink((bytes: Uint8Array) => {
      const pkt = parseFrame(bytes, 3, mirror);
    sent.push({ opcode: pkt.opcode, reader: new PacketReader(pkt.payload), raw: pkt.payload });
  });
  return { session, sent };
}

describe('S->C 135', () => {
  test('field order matches sub_4F2065', () => {
    const { session, sent } = capture();
    roundStart(session, {
      clockSeed: 0x11223344,
      localSlot: 3,
      roundSeconds: 180,
      relayIp: 0x0a141e28,
      relayPort: 9000,
      peers: new Map(),
    });
    expect(sent).toHaveLength(1);
    expect(sent[0]!.opcode).toBe(135);
    const r = sent[0]!.reader;
    expect(r.u32()).toBe(0x11223344); // clock base, NOT a seed
    expect(r.u32()).toBe(3); // localSlot
    expect(r.u32()).toBe(180); // timer1 in seconds
    expect(r.u32()).toBe(180); // timer2, same value
    expect(r.u32()).toBe(0); // f16188
    expect(r.u8()).toBe(0); // flag
    expect(r.u32()).toBe(0x0a141e28); // relay ip, reading order
    expect(r.u16()).toBe(9000); // relay port
    expect(r.u8()).toBe(1); // udpMode: relay is present
  });

  test('relayEndpoint gives the two fields the encodings the reference emits', () => {
    // Splitting this from the packet test is the point. A test that supplies BOTH fields to
    // `roundStart()` cannot catch a producer that fills them from the wrong helper -- it only
    // re-asserts its own arguments. And the live server always runs with `redirectIp:
    // '127.0.0.1'`, whose two encodings coincide, so no end-to-end capture can see it either.
    // So the producer is the unit under test, with an address where the two differ.
    //
    // Expected values are the reference's emitted bytes for 10.20.30.40:
    //   relayIp     struct.unpack("<I", inet_aton(ip)) -> 0x281e140a
    //   candidates  struct.unpack(">I", inet_aton(ip)) -> 0x0a141e28
    // cross-checked against bnb_inspect.py:1355-1362 (`<I` for the relay, `>I` for candidates).
    const ep = relayEndpoint('10.20.30.40', 4000);
    expect(ep.ip).toBe(0x281e140a); // relay address: address bytes reversed
    expect(ep.peerIp).toBe(0x0a141e28); // candidate: address bytes in order
    expect(ep.ip).not.toBe(ep.peerIp); // a single shared encoding is the defect
    expect(ep.port).toBe(4000);
    // Loopback separates them too (0x0100007f vs 0x7f000001) -- `127.0.0.1` is not a
    // palindrome, so it is *not* the blind spot §12.1 claimed it was. Recorded because that
    // claim has now been repeated twice in this project's notes and is simply false.
    expect(relayEndpoint('127.0.0.1', 1).ip).toBe(0x0100007f);
    expect(relayEndpoint('127.0.0.1', 1).peerIp).toBe(0x7f000001);
  });

  test('the peer table is always ten entries even in a two-player room', () => {
    const { session, sent } = capture();
    roundStart(session, {
      clockSeed: 1,
      localSlot: 0,
      roundSeconds: 180,
      relayIp: 0x7f000001,
      relayPort: 9000,
      peers: new Map([
        [0, [{ ip: 0x7f000001, port: 9000 }]],
        [1, [{ ip: 0x7f000001, port: 9000 }]],
      ]),
    });
    const r = sent[0]!.reader;
    r.u32(); r.u32(); r.u32(); r.u32(); r.u32(); r.u8(); r.u32(); r.u16(); r.u8();
    const present: number[] = [];
    for (let k = 0; k < ROUND_START_CANDIDATES; k++) {
      const p = r.u8();
      present.push(p);
      if (p !== 0) for (let i = 0; i < 3; i++) { r.u32(); r.u16(); }
    }
    // Exactly slots 0 and 1, and the table still occupies ten entries: the client iterates
    // a fixed range, so a short table would make it read the next field as a peer slot.
    expect(present).toEqual([1, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    expect(r.remaining).toBe(0);
  });

  test('each advertised peer carries three candidates', () => {
    const { session, sent } = capture();
    const cands = [
      { ip: 0x01020304, port: 111 },
      { ip: 0x05060708, port: 222 },
      { ip: 0x090a0b0c, port: 333 },
    ];
    roundStart(session, {
      clockSeed: 0,
      localSlot: 0,
      roundSeconds: 60,
      relayIp: 0x01010101,
      relayPort: 4000,
      peers: new Map([[0, cands]]),
    });
    const r = sent[0]!.reader;
    r.u32(); r.u32(); r.u32(); r.u32(); r.u32(); r.u8(); r.u32(); r.u16(); r.u8();
    expect(r.u8()).toBe(1);
    const got = [0, 1, 2].map(() => ({ ip: r.u32(), port: r.u16() }));
    expect(got).toEqual(cands);
  });

  test('a single candidate is repeated to fill all three slots', () => {
    const { session, sent } = capture();
    roundStart(session, {
      clockSeed: 0,
      localSlot: 0,
      roundSeconds: 60,
      relayIp: 1,
      relayPort: 4000,
      peers: new Map([[0, [{ ip: 0xaabbccdd, port: 7 }]]]),
    });
    const r = sent[0]!.reader;
    r.u32(); r.u32(); r.u32(); r.u32(); r.u32(); r.u8(); r.u32(); r.u16(); r.u8();
    r.u8();
    // Repeating is the only correct choice: leaving a slot zeroed would tell the client to
    // send to 0.0.0.0:0, and omitting it would shift every later field.
    expect([0, 1, 2].map(() => ({ ip: r.u32(), port: r.u16() }))).toEqual([
      { ip: 0xaabbccdd, port: 7 },
      { ip: 0xaabbccdd, port: 7 },
      { ip: 0xaabbccdd, port: 7 },
    ]);
  });

  test('relayPort 0 disables the relay and empties the table', () => {
    const { session, sent } = capture();
    roundStart(session, {
      clockSeed: 0,
      localSlot: 1,
      roundSeconds: 180,
      relayIp: 0,
      relayPort: 0,
      peers: new Map([[0, [{ ip: 1, port: 1 }]]]),
    });
    const r = sent[0]!.reader;
    r.u32(); r.u32(); r.u32(); r.u32(); r.u32(); r.u8();
    expect(r.u32()).toBe(0);
    expect(r.u16()).toBe(0);
    expect(r.u8()).toBe(0); // udpMode 0: peer-to-peer only
    const present = Array.from({ length: ROUND_START_CANDIDATES }, () => r.u8());
    // With no relay every entry must be absent even though peers were supplied, because a
    // candidate list without a relay is not addressable.
    expect(present.every((p) => p === 0)).toBe(true);
    expect(r.remaining).toBe(0);
  });

  test('the relay address and the candidate addresses use different byte orders', () => {
    const { session, sent } = capture();
    roundStart(session, {
      clockSeed: 0,
      localSlot: 0,
      roundSeconds: 60,
      // 127.0.0.1 in ipToWireU32 form: dotted quad read in order.
      relayIp: ipToWireU32('127.0.0.1'),
      relayPort: 9000,
      // The same host as a peer candidate, in network order. The reference passes these to
      // sub_693B50 without htonl, unlike the relay address which is byte-swapped first, so
      // the two fields must hold different numbers for the same address.
      peers: new Map([[0, [{ ip: 0x7f000001, port: 9000 }]]]),
    });
    const r = sent[0]!.reader;
    r.u32(); r.u32(); r.u32(); r.u32(); r.u32(); r.u8();
    expect(r.u32()).toBe(0x7f000001); // relay address, reading order
    r.u16(); r.u8();
    expect(r.u8()).toBe(1);
    expect(r.u32()).toBe(0x7f000001); // candidate, network order
    expect(ipToWireU32('127.0.0.1')).toBe(0x7f000001);
    // For 10.20.30.40 the two encodings genuinely differ, which is what makes this test
    // meaningful: reading order is 0x0A141E28, network order is 0x281E140A. For 127.0.0.1
    // they coincide, so a test using loopback alone would prove nothing.
    expect(ipToWireU32('10.20.30.40')).toBe(0x0a141e28);
    expect(ipToNetworkU32('10.20.30.40')).toBe(0x281e140a);
  });
});

describe('S->C 138', () => {
  test('22-byte base layout for a plain placement', () => {
    const { session, sent } = capture();
    bombPlaced(session, {
      slot: 3,
      bombId: 0xdeadbeef,
      row: 11,
      col: 12,
      bombType: 0,
      flags: 0x41, // remote, power 1
      bombKey: 7,
    });
    expect(sent[0]!.opcode).toBe(138);
    const r = sent[0]!.reader;
    expect(r.u8()).toBe(3);          // kind = player slot
    expect(r.u32()).toBe(0xdeadbeef); // bombId, echoed for prediction binding
    expect(r.u32()).toBe(0);          // t0
    expect(r.u32()).toBe(0);          // t1, a no-op in the reference
    expect(r.u8()).toBe(11);          // row
    expect(r.u8()).toBe(12);          // col
    expect(r.u8()).toBe(0);           // bomb type
    expect(r.u8()).toBe(0x41);        // flags
    expect(r.u16()).toBe(7);          // bombKey, server-assigned
    expect(r.u16()).toBe(0);          // extra10
    expect(r.u8()).toBe(0);           // sub = 0: no subVal follows
    expect(r.remaining).toBe(0);
  });

  test('a thrown placement appends row2/col2/moveVal', () => {
    const { session, sent } = capture();
    bombPlaced(session, {
      slot: 0,
      bombId: 1,
      row: 2,
      col: 3,
      bombType: 0,
      flags: 0x21, // thrown, power 1
      ext: { row2: 4, col2: 5, moveVal: 6 },
      bombKey: 2,
    });
    const r = sent[0]!.reader;
    r.u8(); r.u32(); r.u32(); r.u32(); r.u8(); r.u8(); r.u8();
    expect(r.u8()).toBe(0x21); // flags before the optional block
    expect(r.u8()).toBe(4);    // row2
    expect(r.u8()).toBe(5);    // col2
    expect(r.u8()).toBe(6);    // moveVal
    expect(r.u16()).toBe(2);   // bombKey
    expect(r.remaining).toBe(3); // extra10, sub
  });

  test('sub is a value, not a flag: only 1 and 2 add a trailing byte', () => {
    for (const [sub, extra] of [[0, 0], [1, 1], [2, 1]] as const) {
      const { session, sent } = capture();
      bombPlaced(session, {
        slot: 0, bombId: 1, row: 2, col: 3, bombType: 0, flags: 1, bombKey: 2,
        sub, subVal: 9,
      });
      const r = sent[0]!.reader;
      r.u8(); r.u32(); r.u32(); r.u32(); r.u8(); r.u8(); r.u8(); r.u8();
      r.u16(); r.u16();
      expect(r.u8()).toBe(sub); // v13[11] holds the value itself
      expect(r.remaining).toBe(extra);
    }
  });
});

describe('S->C 137', () => {
  test('a batch is `u8 count, count * {u16 bombKey, u8 kind}`', () => {
    const { session, sent } = capture();
    bombBatch(session, [
      { bombKey: 1, kind: 1 },
      { bombKey: 2, kind: 1 },
    ]);
    const r = sent[0]!.reader;
    expect(r.u8()).toBe(2);
    expect(r.u16()).toBe(1);
    expect(r.u8()).toBe(1); // kind 1 = detonate now, no u32 follows
    expect(r.u16()).toBe(2);
    expect(r.u8()).toBe(1);
    expect(r.remaining).toBe(0);
  });

  test('a kind-0 entry carries its u32 payload', () => {
    const { session, sent } = capture();
    bombBatch(session, [{ bombKey: 3, kind: 0, val: 0x01020304 }]);
    const r = sent[0]!.reader;
    expect(r.u8()).toBe(1);
    expect(r.u16()).toBe(3);
    expect(r.u8()).toBe(0);
    expect(r.u32()).toBe(0x01020304);
    expect(r.remaining).toBe(0);
  });

  test('more than 255 entries split, because the count is one byte', () => {
    const { session, sent } = capture();
    const many = Array.from({ length: 300 }, (_, i) => ({ bombKey: i + 1, kind: 1 }));
    bombBatch(session, many);
    expect(sent).toHaveLength(2);
    expect(sent[0]!.reader.u8()).toBe(255);
    expect(sent[1]!.reader.u8()).toBe(45);
  });
});

describe('S->C 141', () => {
  test('three bytes for an ordinary item', () => {
    const { session, sent } = capture();
    itemPickedUp(session, { slot: 2, instId: 17, typeId: 33 });
    expect(sent[0]!.reader.data.length).toBe(3);
  });

  test('a Lucci award appends the multiplier, and it is never zero', () => {
    const { session, sent } = capture();
    // A multiplier of 0 would zero the award via sub_447E6C, so the encoder raises it to 1.
    itemPickedUp(session, { slot: 0, instId: 1, typeId: 2, award: { multiplier: 0, pcroom: 0 } });
    const r = sent[0]!.reader;
    expect(r.u8()).toBe(0); // slot
    expect(r.u8()).toBe(1); // instId
    expect(r.u8()).toBe(2); // typeId
    expect(r.u8()).toBe(1); // multiplier, clamped
    expect(r.u8()).toBe(0); // pcroom
    expect(r.remaining).toBe(0);
  });
});

describe('S->C 139', () => {
  test('slot and action share one byte: low nibble slot, high nibble action', () => {
    const { session, sent } = capture();
    bombKicked(session, { slot: 3, act: 2, bombKey: 0x1234, row: 7, col: 9 });
    const r = sent[0]!.reader;
    expect(r.u8()).toBe(0x23); // act 2 (right) | slot 3
    expect(r.u16()).toBe(0x1234);
    expect(r.u8()).toBe(7);  // row
    expect(r.u8()).toBe(9);  // col
    expect(r.remaining).toBe(0);
  });

  test('an act above 3 is the throw/punch path and still fits the nibble', () => {
    const { session, sent } = capture();
    bombKicked(session, { slot: 1, act: 5, bombKey: 1, row: 0, col: 0 });
    expect(sent[0]!.reader.u8()).toBe(0x51);
  });
});

describe('S->C 140', () => {
  test('six u8 fields, slot last', () => {
    const { session, sent } = capture();
    pushedObject(session, { objKey: 1, fromRow: 6, fromCol: 2, toRow: 6, toCol: 3, slot: 4 });
    const r = sent[0]!.reader;
    expect(r.u8()).toBe(1); // objKey
    expect(r.u8()).toBe(6); // fromRow
    expect(r.u8()).toBe(2); // fromCol
    expect(r.u8()).toBe(6); // toRow
    expect(r.u8()).toBe(3); // toCol
    expect(r.u8()).toBe(4); // slot
    expect(r.remaining).toBe(0);
  });
});

describe('S->C 154', () => {
  test('three bytes, and the third packs slot high / dir low', () => {
    const { session, sent } = capture();
    drillAck(session, { row: 2, col: 6, slot: 1, direction: 3 });
    const r = sent[0]!.reader;
    expect(r.u8()).toBe(2);   // row
    expect(r.u8()).toBe(6);   // col
    expect(r.u8()).toBe(0x13); // slot 1 << 4 | dir 3
    expect(r.remaining).toBe(0);
  });

  test('the first two bytes are not a raw block', () => {
    // If these were written through raw(), the first two bytes would be packed into one
    // 0xA569-XOR'd u16 and read back as unrelated values. Reading them as two u8s and getting
    // (2, 6) is what proves the layout.
    const { session, sent } = capture();
    drillAck(session, { row: 2, col: 6, slot: 0, direction: 0 });
    const raw = sent[0]!.reader.data;
    // Two plain u8 writes differ from one raw-block write; check the total is exactly 3.
    expect(raw.length).toBe(3);
    const r = sent[0]!.reader;
    expect([r.u8(), r.u8(), r.u8()]).toEqual([2, 6, 0]);
  });
});

describe('S->C 144 player action', () => {
  test('the header packs act and slot and carries the acted-on position', () => {
    const { session, sent } = capture();
    playerAction(session, { slot: 3, px: 320, py: 200, tail: { act: 8 }, isActor: false });
    expect(sent).toHaveLength(1);
    expect(sent[0]!.opcode).toBe(144);
    const r = sent[0]!.reader;
    expect(r.u8()).toBe(0x83); // act 8 in the high nibble, slot 3 in the low one
    expect(r.u16()).toBe(320);
    expect(r.u16()).toBe(200);
    expect(r.remaining).toBe(0); // act 8 reads nothing more
  });

  test('act 0 carries the three charge bytes for every recipient', () => {
    const { session, sent } = capture();
    playerAction(session, {
      slot: 1, px: 40, py: 80,
      tail: { act: 0, activeUsed: 1, typeId: 97, cashUsed: 2 },
      isActor: true,
    });
    const r = sent[0]!.reader;
    r.u8(); r.u16(); r.u16();
    expect(r.u8()).toBe(1);
    expect(r.u8()).toBe(97);
    expect(r.u8()).toBe(2);
    expect(r.remaining).toBe(0);
  });

  test('act 12 is four bytes longer for the actor than for the peers', () => {
    // This is the trap in this packet: one broadcast, two lengths. A peer that read the extra
    // u32 would consume the next packet's header.
    const actor = capture();
    playerAction(actor.session, {
      slot: 0, px: 100, py: 100, tail: { act: 12, targetSlot: 2, msgId: 0xdeadbeef }, isActor: true,
    });
    const peer = capture();
    playerAction(peer.session, {
      slot: 0, px: 100, py: 100, tail: { act: 12, targetSlot: 2, msgId: 0xdeadbeef }, isActor: false,
    });
    const ra = actor.sent[0]!.reader;
    ra.u8(); ra.u16(); ra.u16();
    expect(ra.u8()).toBe(2);
    expect(ra.u32()).toBe(0xdeadbeef);
    expect(ra.remaining).toBe(0);

    const rp = peer.sent[0]!.reader;
    rp.u8(); rp.u16(); rp.u16();
    expect(rp.u8()).toBe(2);
    expect(rp.remaining).toBe(0); // no msgId for the peers
    expect(actor.sent[0]!.raw.length - peer.sent[0]!.raw.length).toBe(4);
  });

  test('act 4 carries the killer and one record per dropped item', () => {
    const { session, sent } = capture();
    playerAction(session, {
      slot: 1, px: 40, py: 40,
      tail: { act: 4, killerSlot: 0, entries: [{ row: 3, col: 4, instId: 9 }, { row: 5, col: 6, instId: 10 }] },
      isActor: false,
    });
    const r = sent[0]!.reader;
    r.u8(); r.u16(); r.u16();
    expect(r.u8()).toBe(0);
    expect(r.u8()).toBe(2);
    expect([r.u8(), r.u8(), r.u8()]).toEqual([3, 4, 9]);
    expect([r.u8(), r.u8(), r.u8()]).toEqual([5, 6, 10]);
    expect(r.remaining).toBe(0);
  });

  test('act 15 sends nothing to peers but a value to the actor', () => {
    const peer = capture();
    playerAction(peer.session, { slot: 2, px: 0, py: 0, tail: { act: 15, hasVal: 1, msgId: 7 }, isActor: false });
    const rp = peer.sent[0]!.reader;
    rp.u8(); rp.u16(); rp.u16();
    expect(rp.remaining).toBe(0);

    const actor = capture();
    playerAction(actor.session, { slot: 2, px: 0, py: 0, tail: { act: 15, hasVal: 1, msgId: 7 }, isActor: true });
    const ra = actor.sent[0]!.reader;
    ra.u8(); ra.u16(); ra.u16();
    expect(ra.u8()).toBe(1);
    expect(ra.u32()).toBe(7);
  });

  test('act 15 echoes v9 verbatim and drops msgId when it is zero', () => {
    // hasVal = 1 is the one value where "echo" and "clamp to 1" agree, so the test above cannot
    // tell them apart. v9 = 5 is the discriminator, and v9 = 0 is the other branch: the reference
    // writes `u32 msgId` only inside `if v9 > 0`.
    const capped = capture();
    playerAction(capped.session, { slot: 2, px: 1, py: 2, tail: { act: 15, hasVal: 5, msgId: 9 }, isActor: true });
    const rc = capped.sent[0]!.reader;
    rc.u8(); rc.u16(); rc.u16();
    expect(rc.u8()).toBe(5);      // not 1
    expect(rc.u32()).toBe(9);
    expect(rc.remaining).toBe(0);

    const zero = capture();
    playerAction(zero.session, { slot: 2, px: 1, py: 2, tail: { act: 15, hasVal: 0, msgId: 9 }, isActor: true });
    const rz = zero.sent[0]!.reader;
    rz.u8(); rz.u16(); rz.u16();
    expect(rz.u8()).toBe(0);
    expect(rz.remaining).toBe(0);   // no msgId after a zero

    // The gate is `hasVal > 0`, not `hasVal !== 0`. Byte 255 on the wire is positive as a JS
    // number, so to exercise the difference at all the field has to be driven negative -- which
    // is reachable via the C->S reader handing over a signed value. Only `> 0` drops the msgId
    // here; `!== 0` would write it.
    const signed = capture();
    playerAction(signed.session, { slot: 2, px: 1, py: 2, tail: { act: 15, hasVal: -1, msgId: 9 }, isActor: true });
    const rs = signed.sent[0]!.reader;
    rs.u8(); rs.u16(); rs.u16();
    expect(rs.u8()).toBe(0xff);     // written as a byte, unchanged
    expect(rs.remaining).toBe(0);   // but no msgId: -1 is not > 0
  });

  test('S->C 158 is the single slot byte that actually sets the death flag', () => {
    const { session, sent } = capture();
    playerDeath(session, 5);
    expect(sent[0]!.opcode).toBe(158);
    expect(sent[0]!.reader.u8()).toBe(5);
    expect(sent[0]!.reader.remaining).toBe(0);
  });
});

describe('S->C 145 dart / S->C 181 scatter', () => {
  test('145 flag 0 is eight bytes and flag 1 is the bodyless control form', () => {
    const body = capture();
    dartSpawn(body.session, { flag: 0, x: 200, y: 120, dir: 2, dist: 300 });
    const r = body.sent[0]!.reader;
    expect(body.sent[0]!.opcode).toBe(145);
    expect(r.u8()).toBe(0);
    expect(r.u16()).toBe(200);
    expect(r.u16()).toBe(120);
    expect(r.u8()).toBe(2);
    expect(r.u16()).toBe(300);
    expect(r.remaining).toBe(0);
    expect(body.sent[0]!.raw.length).toBe(8);

    const ctrl = capture();
    dartSpawn(ctrl.session, { flag: 1 });
    expect(ctrl.sent[0]!.raw.length).toBe(1);
    expect(ctrl.sent[0]!.reader.u8()).toBe(1);
  });

  test('181 carries the pool index, not a type id', () => {
    const { session, sent } = capture();
    carriedItemScatter(session, { slot: 6, instId: 249, row: 12, col: 14 });
    expect(sent[0]!.opcode).toBe(181);
    const r = sent[0]!.reader;
    expect([r.u8(), r.u8()]).toEqual([6, 249]);
    expect([r.u8(), r.u8()]).toEqual([12, 14]);
    expect(r.remaining).toBe(0);
  });
});

describe('prepare-room result packets 105 / 106 / 107', () => {
  test('105 packs the slot and colour in one byte and marks "no partner" as 0xF0', () => {
    const { session, sent } = capture();
    teamColorResult(session, { slot: 3, color: 5, chief: 0, slot2: 0x0f, color2: 0 });
    expect(sent[0]!.opcode).toBe(105);
    const r = sent[0]!.reader;
    expect(r.u8()).toBe(0x35); // slot 3 high nibble, colour 5 low
    expect(r.u8()).toBe(0);
    expect(r.u8()).toBe(0xf0); // high nibble 15 = there is no second slot
    expect(r.remaining).toBe(0);
  });

  test('105 carries the real partner when one shares the colour', () => {
    const { session, sent } = capture();
    teamColorResult(session, { slot: 2, color: 1, chief: 2, slot2: 4, color2: 1 });
    const r = sent[0]!.reader;
    expect(r.u8()).toBe(0x21);
    expect(r.u8()).toBe(2);
    expect(r.u8()).toBe(0x41);
    expect(r.remaining).toBe(0);
  });

  test('106 is three bytes and carries the resolved character', () => {
    const { session, sent } = capture();
    slotCharResult(session, { slot: 6, charId: 10 });
    expect(sent[0]!.opcode).toBe(106);
    const r = sent[0]!.reader;
    expect([r.u8(), r.u8(), r.u8()]).toEqual([6, 10, 0]);
    expect(r.remaining).toBe(0);
    expect(sent[0]!.raw.length).toBe(3);
  });

  test('107 is one byte: slot in the high nibble, ready in the low', () => {
    for (const [slot, ready, want] of [[0, true, 0x01], [5, false, 0x50], [7, true, 0x71]] as const) {
      const { session, sent } = capture();
      readyResult(session, slot, ready);
      expect(sent[0]!.opcode).toBe(107);
      expect(sent[0]!.raw.length).toBe(1);
      expect(sent[0]!.reader.u8()).toBe(want);
    }
  });
});

describe('Session.write failure handling', () => {
  test('a rejected sink write does not close the session', () => {
    // This used to set `closed`, so one failed write silently killed every later packet to
    // that client. The frame is built and encrypted before the sink is called, so a rejected
    // write says nothing about the integrity of the cipher stream.
    const session = new Session('channel', '10.0.0.1:6000');
    let calls = 0;
    session.attachSink(() => {
      calls += 1;
      throw new Error('socket buffer full');
    });
    const w = new PacketWriter(93, 2).u8(0);
    expect(session.send(w)).toBe(false);
    expect(session.closed).toBe(false);
    expect(session.writeFailures).toBe(1);
    expect(session.lastWriteError).toBe('socket buffer full');

    // A second attempt is allowed to try again rather than being refused up front.
    expect(session.send(w)).toBe(false);
    expect(calls).toBe(2);
    expect(session.writeFailures).toBe(2);
  });

  test('a sink that recovers resumes delivering', () => {
    const session = new Session('channel', '10.0.0.1:6001');
    let attempt = 0;
    const delivered: number[] = [];
    session.attachSink(() => {
      attempt += 1;
      if (attempt === 1) throw new Error('transient');
      delivered.push(attempt);
    });
    const w = new PacketWriter(93, 2).u8(0);
    expect(session.send(w)).toBe(false);
    expect(session.send(w)).toBe(true);
    expect(delivered).toEqual([2]);
    expect(session.writeFailures).toBe(1); // the failure is still counted
  });

  test('a closed session refuses without touching the sink', () => {
    const session = new Session('channel', '10.0.0.1:6002');
    let calls = 0;
    session.attachSink(() => { calls += 1; });
    session.close();
    expect(session.send(new PacketWriter(93, 2).u8(0))).toBe(false);
    expect(calls).toBe(0);
  });
});
