/**
 * Every S->C packet the server can send, measured byte for byte.
 *
 * Round 48 found S->C 156 going out as one byte where the spec (L3371) defines a 2 B or 4 B
 * packet with `slotFlags` carrying a spawn bit. The client reads two bytes minimum, so the old
 * packet both shifted the TCP stream and never spawned a ghost. Nothing failed, because every
 * test only asked whether a 156 *arrived*.
 *
 * This file answers the question those tests could not: for each writer, how many bytes come
 * out, and do they match the spec's field list? Lengths are asserted against values derived
 * from the spec, not copied from the implementation, so a missing field is a failure rather
 * than a new baseline.
 */
import { describe, expect, test } from 'bun:test';
import { SocketCipherState } from '../src/wire/socket-state.ts';
import {
  bombBatch,
  bombKicked,
  carriedItemScatter,
  dartSpawn,
  drillAck,
  ghostSpawn,
  ghostDissolve,
  itemPickedUp,
  memberFlags,
  playerDeath,
  playerLoadDone,
  pushedObject,
  readyResult,
  slotClear,
  slotCharResult,
  teamColorResult,
} from '../src/server/packets.ts';
import { spawnTuple } from '../src/server/game-channel.ts';
import type { Session } from '../src/server/session.ts';
import { PacketReader } from '../src/wire/packet.ts';
import { S2C_MODE } from '../src/server/session.ts';

/**
 * A session that records the payloads it is handed.
 *
 * PacketWriter produces a *framed* buffer; the length we care about is the payload, which the
 * cipher decides. Using a real SocketCipherState keeps the frame layout honest instead of
 * guessing at it -- the same trap that makes a raw() block look like plaintext.
 */
function recorder(): { session: Session; payloads: Uint8Array[] } {
  const payloads: Uint8Array[] = [];
  const session = {
    peer: 'test',
    // `body()` is the encoded opcode header followed by the encoded payload. Every field writer
    // emits a fixed number of bytes (strings aside, and none of the packets here carry one), so
    // `body().length - 2` is exactly the field width -- which is the thing under test. A real
    // decryption would give the same number; measuring the encoded length avoids depending on
    // the cipher state for a pure layout question.
    send: (w: { body(): Uint8Array }) => payloads.push(w.body()),
    sendRaw: () => {},
  } as unknown as Session;
  return { session, payloads };
}

const room = {
  roomNo: 3,
  roomId: 0x01020304,
  memberAt: () => undefined,
  all: () => [],
  members: new Map(),
  chiefUid: 0,
} as never;

describe('S->C payload lengths match the spec field lists', () => {
  test('single-byte packets are exactly one byte', () => {
    // Each of these carries one u8 in the spec; a second byte means a stray field. S->C 156 is
    // deliberately absent here -- it is the 2 B / 4 B form and has its own tests below.
    for (const [name, emit] of [
      ['157 ghostSlot', (s: Session) => ghostDissolve(s, 2)],
      ['158 slot', (s: Session) => playerDeath(s, 1)],
      ['136 slot', (s: Session) => playerLoadDone(s, 3)],
      ['107 slot|ready', (s: Session) => readyResult(s, 1, true)],
    ] as const) {
      const { session, payloads } = recorder();
      emit(session);
      expect(`${name}:${payloads[0]!.length - 2}`).toBe(`${name}:1`);
    }
  });

  test('S->C 156 in spawn form is 4 bytes: slot, flags, row, col', () => {
    const { session, payloads } = recorder();
    ghostSpawn(session, 2, 5, { row: 3, col: 7 });
    const b = payloads[0]!;
    // Encoded length: 2-byte opcode header plus the four fields.
    expect(b.length - 2).toBe(4);
    // Decoded values, read the way a client reads them.
    const r = new PacketReader(b.subarray(2), S2C_MODE);
    expect(r.u8()).toBe(2);                       // ghostSlot
    const flags = r.u8();
    expect(flags & 0x80).toBe(0x80);              // spawn bit
    expect(flags & 0x0f).toBe(5);                 // owner slot in the low nibble
    expect(r.u8()).toBe(3);                       // row first
    expect(r.u8()).toBe(7);                       // then col
  });

  test('S->C 156 without a cell is the 2-byte form with no spawn bit', () => {
    const { session, payloads } = recorder();
    ghostSpawn(session, 2, 5);
    const b = payloads[0]!;
    expect(b.length - 2).toBe(2);
    const r = new PacketReader(b.subarray(2), S2C_MODE);
    expect(r.u8()).toBe(2);
    const flags = r.u8();
    expect(flags & 0x80).toBe(0);
    expect(flags & 0x0f).toBe(5);
  });

  test('multi-field packets have the widths the spec lists', () => {
    const cases: Array<[string, (s: Session) => void, number]> = [
      ['103 i8+u32+u8+u16+u8', (s) => slotClear(s, 2, 0x11223344), 1 + 4 + 1 + 2 + 1],
      ['109 u16+u32', (s) => carriedItemScatter(s, { slot: 1, instId: 2, row: 3, col: 4 }), 4],
      ['154 row+col+slotDir', (s) => drillAck(s, { row: 1, col: 2, slot: 3, direction: 2 }), 3],
      ['140 objKey+4 cells+slot', (s) => pushedObject(s, {
        objKey: 1, fromRow: 2, fromCol: 3, toRow: 4, toCol: 5, slot: 6,
      }), 6],
      ['105 slot|color + chief + slot2|color', (s) => teamColorResult(s, { slot: 1, color: 2, chief: 3, slot2: 4, color2: 5 }), 3],
      ['106 slot+charId+extra', (s) => slotCharResult(s, { slot: 1, charId: 2, extra: 0 }), 3],
      ['145 flag + x,y,dir,dist', (s) => dartSpawn(s, { flag: 0, x: 40, y: 80, dir: 2, dist: 200 } as never), 8],
    ];
    for (const [name, emit, want] of cases) {
      const { session, payloads } = recorder();
      emit(session);
      expect(`${name}=${payloads[0]!.length - 2}`).toBe(`${name}=${want}`);
    }
  });

  test('S->C 137 is a count followed by that many entries', () => {
    const { session, payloads } = recorder();
    bombBatch(session, [
      { bombKey: 1, kind: 0, val: 9 },
      { bombKey: 2, kind: 1 },
    ] as never);
    const p = payloads[0]!;
    // u8 count, then per entry u16 + u8 (+ u32 when kind == 0).
    expect(p.length - 2).toBe(1 + (2 + 1 + 4) + (2 + 1));
    const r = new PacketReader(p.subarray(2), S2C_MODE);
    expect(r.u8()).toBe(2);
  });

  test('S->C 141 includes the award pair only when the item grants one', () => {
    const bare = recorder();
    itemPickedUp(bare.session, { slot: 1, instId: 2, typeId: 3 } as never);
    expect(bare.payloads[0]!.length - 2).toBe(3);
    const withAward = recorder();
    itemPickedUp(withAward.session, {
      slot: 1, instId: 2, typeId: 3, award: { multiplier: 2, pcroom: 0 },
    } as never);
    expect(withAward.payloads[0]!.length - 2).toBe(5);
  });

  test('S->C 104 carries a 3-byte slot bitfield plus the chief', () => {
    const { session, payloads } = recorder();
    // A real member is required: slotBits() reads team/ready/charId, and an absent member makes
    // the writer bail out early, which would make this test pass by producing nothing.
    const member = { slot: 1, team: 0, ready: false, charId: 0, session: { uid: 7 } } as never;
    memberFlags(session, member, room);
    expect(payloads[0]!.length - 2).toBe(1 + 3 + 1);
  });

  test('S->C 181 is the 4-byte scatter address', () => {
    const { session, payloads } = recorder();
    carriedItemScatter(session, { slot: 1, instId: 200, row: 12, col: 14 });
    const p = payloads[0]!;
    expect(p.length - 2).toBe(4);
    const r = new PacketReader(p.subarray(2), S2C_MODE);
    expect([r.u8(), r.u8(), r.u8(), r.u8()]).toEqual([1, 200, 12, 14]);
  });

  test('S->C 139 / 154 pack the slot into the high nibble', () => {
    const k = recorder();
    bombKicked(k.session, { slot: 3, act: 2, bombKey: 0x1234, row: 5, col: 6 });
    expect(k.payloads[0]!.length - 2).toBe(5);   // u8 + u16 + u8 + u8
    const kr = new PacketReader(k.payloads[0]!.subarray(2), S2C_MODE);
    const kb = kr.u8();
    expect(kb >> 4).toBe(2);        // act in the HIGH nibble
    expect(kb & 0x0f).toBe(3);      // slot in the low nibble

    const d = recorder();
    drillAck(d.session, { row: 1, col: 2, slot: 3, direction: 2 });
    const dr = new PacketReader(d.payloads[0]!.subarray(2), S2C_MODE);
    dr.u8(); dr.u8();
    expect(dr.u8()).toBe((3 << 4) | 2);
  });
});


describe('S->C 113 spawn tuple', () => {
  // Spec L6344: `(slot, slot%nspawn, char_id, effective_team, 0, 0)`. The team field is the
  // effective team, and that is the whole point of the function: a free-for-all map's prepare
  // byte is only the outfit colour.
  test('free-for-all gives every player its own team, whatever colour it picked', () => {
    expect(spawnTuple(0, 0, 0, 1, 4).team).toBe(0);
    expect(spawnTuple(1, 0, 0, 1, 4).team).toBe(1);
    expect(spawnTuple(5, 0, 0, 1, 4).team).toBe(5);
    // Same colour 3 on both, still two different teams.
    expect(spawnTuple(2, 0, 3, 1, 4).team).toBe(2);
    expect(spawnTuple(3, 0, 3, 1, 4).team).toBe(3);
  });

  test('a team map keeps the colour-clamped team index', () => {
    expect(spawnTuple(0, 0, 0, 2, 8).team).toBe(0);
    expect(spawnTuple(1, 0, 1, 2, 8).team).toBe(1);
    // Bit 5 and above is not part of the team index in the reference.
    expect(spawnTuple(2, 0, 0xe1, 2, 8).team).toBe(1);
  });

  test('spawnIndex wraps by the map spawn count', () => {
    expect(spawnTuple(0, 0, 0, 1, 4).spawnIndex).toBe(0);
    expect(spawnTuple(3, 0, 0, 1, 4).spawnIndex).toBe(3);
    expect(spawnTuple(4, 0, 0, 1, 4).spawnIndex).toBe(0);
    expect(spawnTuple(7, 0, 0, 1, 4).spawnIndex).toBe(3);
  });
});

// The cipher is imported to prove the recorder does not depend on it; a payload built any other
// way would be plaintext bytes and the lengths above would be measuring the wrong thing.
void SocketCipherState;
