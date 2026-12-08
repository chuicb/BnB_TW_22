/**
 * Byte-level cross-check of the S->C encoders against the Python oracle.
 *
 * `case N:` coverage only proves a packet is *sent*; it says nothing about whether its fields
 * are in the right order or the right width. These vectors were produced by the reference
 * `bnb_codec.PacketWriter` with the same inputs, so a mismatch here is a real wire difference,
 * not a difference of opinion.
 *
 * `body()` in Python already applies the scalar XOR, which is why the hex below can be compared
 * directly with `PacketWriter.body()` on the TS side. Comparing still-encrypted payloads was a
 * deliberate choice: it pins the cipher layout too, so a change to the XOR constants fails here
 * rather than silently producing packets no client can read.
 */
import { describe, expect, test } from 'bun:test';
import { PacketWriter } from '../src/wire/packet.ts';
import { userInfoResult } from '../src/server/packets.ts';
import vectors from './packet-vectors.json' with { type: 'json' };

const V = vectors.vectors as Record<string, string>;

function hex(w: PacketWriter): string {
  return Buffer.from(w.body()).toString('hex');
}

describe('S->C encoder bytes match the Python oracle', () => {
  test('105 team colour result', () => {
    expect(hex(new PacketWriter(105, 3).u8(0x12).u8(1).u8(0xf0))).toBe(V['105']!);
  });

  test('106 slot character result', () => {
    expect(hex(new PacketWriter(106, 3).u8(2).u8(7).u8(0))).toBe(V['106']!);
  });

  test('107 ready result', () => {
    expect(hex(new PacketWriter(107, 3).u8(0x10).u8(1).u8(0))).toBe(V['107']!);
  });

  test('103 slot clear', () => {
    expect(hex(new PacketWriter(103, 3).u8(3))).toBe(V['103']!);
  });

  test('112 start rejection code', () => {
    expect(hex(new PacketWriter(112, 3).u8(2))).toBe(V['112']!);
  });

  test('24 whisper failure', () => {
    expect(hex(new PacketWriter(24, 3).u8(0).string('nobody'))).toBe(V['24']!);
  });

  test('25 room invite', () => {
    const w = new PacketWriter(25, 3)
      .u16(5)
      .u32(77)
      .string('nick')
      .u8(1)
      .string('title')
      .u8(0);
    expect(hex(w)).toBe(V['25']!);
  });

  test('12 channel status list', () => {
    expect(hex(new PacketWriter(12, 3).u16(2).u16(43).u16(43))).toBe(V['12']!);
  });

  test('21 chat line', () => {
    expect(hex(new PacketWriter(21, 3).string('a : b').u8(0))).toBe(V['21']!);
  });

  test("71 whereis", () => {
    const w = new PacketWriter(71, 3)
      .u8(1)
      .string('nick')
      .u8(10)
      .u32(1)
      .string('ch')
      .i16(-1)
      .string('');
    expect(hex(w)).toBe(V['71']!);
  });

  test('156 / 157 ghost spawn and dissolve', () => {
    expect(hex(new PacketWriter(156, 3).u8(2))).toBe(V['156']!);
    expect(hex(new PacketWriter(157, 3).u8(2))).toBe(V['157']!);
  });

  test('70 user info has the exact reference field sequence', () => {
    // The 48-field positional sequence is the easiest thing in the protocol to get wrong: any
    // one missing field shifts everything after it and the client shows garbage rather than
    // failing visibly. Pinning the whole payload catches that in one assertion.
    const sent: Uint8Array[] = [];
    const sink = { send: (w: { body(): Uint8Array }) => sent.push(w.body()) } as never;
    userInfoResult(sink, {
      uid: 7,
      nick: 'abc',
      grade: 2,
      exp: 1500,
      lucci: 900,
      wins: 3,
      losses: 1,
    });
    expect(Buffer.from(sent[0]!).toString('hex')).toBe(V['70']!);
  });

  test('79 room create result', () => {
    const w = new PacketWriter(79, 3).u8(0).u16(5).u32(77).u8(1).u8(0).u8(0);
    expect(hex(w)).toBe(V['79']!);
  });

  test('135 round start header', () => {
    const w = new PacketWriter(135, 3)
      .u32(111)
      .u32(0)
      .u32(180)
      .u32(180)
      .u32(0)
      .u8(1)
      .u32(0x7f000001)
      .u16(9000)
      .u8(0);
    expect(hex(w)).toBe(V['135']!);
  });

  test('158 player death', () => {
    expect(hex(new PacketWriter(158, 3).u8(1))).toBe(V['158']!);
  });
});
