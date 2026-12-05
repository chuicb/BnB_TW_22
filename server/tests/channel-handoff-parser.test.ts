import { describe, expect, test } from "bun:test";
import { PacketReader, PacketWriter, type EncryptDegree } from "../src/crypto/packet-io.ts";
import { inspectFullChannelHandoff, inspectShortChannelHandoff } from "../src/protocol/channel-handoff.ts";

function fullPacket(degree: EncryptDegree, names = ["測試一", "second"]) {
  const w = new PacketWriter(undefined, degree);
  w.writeU8(names.length);
  for (let i = 0; i < names.length; i++) w.writeStr(names[i]!).writeU32(i + 1).writeU32(0xaabbccdd + i);
  w.writeU8(3).writeU32(0x84d8653c).writeU32(0x573479b4);
  return w.toPayloadBytes();
}

describe("full channel handoff structural inspection", () => {
  for (const degree of [0, 2, 3] as const) {
    test(`decodes 1P and 2P in degree ${degree} without moving the reader`, () => {
      for (const names of [["測試一"], ["測試一", "second"]]) {
        const r = new PacketReader(fullPacket(degree, names), degree);
        const count = r.readU8();
        const position = r.position;
        const parsed = inspectFullChannelHandoff(r, count);
        expect(parsed).toEqual({
          accounts: names.map((nickname, i) => ({ nickname, uid: i + 1, key: 0xaabbccdd + i })),
          subMode: 3, crcCombined: 0x84d8653c, crcText: 0x573479b4,
        });
        expect(r.position).toBe(position);
        expect(r.readStr()).toBe(names[0]!);
      }
    });

    test(`rejects every truncated prefix and extra bytes in degree ${degree}`, () => {
      const bytes = fullPacket(degree);
      for (let len = 1; len < bytes.length; len++) {
        const r = new PacketReader(bytes.subarray(0, len), degree);
        const count = r.readU8();
        expect(inspectFullChannelHandoff(r, count)).toBeNull();
        expect(r.position).toBe(1);
      }
      const extra = new Uint8Array(bytes.length + 1); extra.set(bytes);
      const r = new PacketReader(extra, degree);
      expect(inspectFullChannelHandoff(r, r.readU8())).toBeNull();
      expect(r.position).toBe(1);
    });
  }

  test("invalid counts, empty names and oversized declared strings are rejected", () => {
    const r = new PacketReader(fullPacket(0), 0);
    r.readU8();
    for (const count of [0, 3, 255]) {
      expect(inspectFullChannelHandoff(r, count)).toBeNull();
      expect(r.position).toBe(1);
    }
    const empty = new PacketWriter(undefined, 0);
    empty.writeU8(1).writeStr("").writeU32(1).writeU32(1).writeU8(0).writeU32(0).writeU32(0);
    const emptyReader = new PacketReader(empty.toPayloadBytes(), 0);
    expect(inspectFullChannelHandoff(emptyReader, emptyReader.readU8())).toBeNull();
    const huge = new PacketWriter(undefined, 0);
    huge.writeU8(1).writeU16(0xffff).writeU8(0);
    const hugeReader = new PacketReader(huge.toPayloadBytes(), 0);
    expect(inspectFullChannelHandoff(hugeReader, hugeReader.readU8())).toBeNull();
  });
});


describe("short channel handoff structural inspection", () => {
  for (const degree of [0, 1, 2, 3] as const) {
    test(`decodes both observed 1P/2P shapes in degree ${degree} without moving the reader`, () => {
      for (const names of [["測試一"], ["測試一", "second"]]) {
        for (const withTail of [false, true]) {
          const w = new PacketWriter(undefined, degree).writeU8(names.length);
          for (let i = 0; i < names.length; i++) w.writeStr(names[i]!).writeU32(0x12345678 + i);
          if (withTail) w.writeU8(42);
          const r = new PacketReader(w.toPayloadBytes(), degree);
          const count = r.readU8();
          expect(inspectShortChannelHandoff(r, count)).toEqual({
            accounts: names.map((userId, i) => ({ userId, value: 0x12345678 + i })),
            trailingByte: withTail ? 42 : null,
          });
          expect(r.position).toBe(1);
          expect(r.readStr()).toBe(names[0]!);
        }
      }
    });
    test(`rejects incomplete entries and unsupported tails in degree ${degree}`, () => {
      const w = new PacketWriter(undefined, degree).writeU8(2)
        .writeStr("測試一").writeU32(10).writeStr("second").writeU32(20);
      const bytes = w.toPayloadBytes();
      for (let len = 1; len < bytes.length; len++) {
        const r = new PacketReader(bytes.subarray(0, len), degree);
        expect(inspectShortChannelHandoff(r, r.readU8())).toBeNull();
        expect(r.position).toBe(1);
      }
      const withTwoExtra = new Uint8Array(bytes.length + 2); withTwoExtra.set(bytes);
      const r = new PacketReader(withTwoExtra, degree);
      expect(inspectShortChannelHandoff(r, r.readU8())).toBeNull();
      expect(r.position).toBe(1);
    });
  }
  test("rejects invalid counts and lengths without consuming input", () => {
    const w = new PacketWriter(undefined, 0).writeU8(1).writeStr("a").writeU32(1);
    const r = new PacketReader(w.toPayloadBytes(), 0);
    r.readU8();
    for (const count of [0, 3, 255]) {
      expect(inspectShortChannelHandoff(r, count)).toBeNull();
      expect(r.position).toBe(1);
    }
    for (const length of [0, 0xffff]) {
      const malformed = new PacketReader(new PacketWriter(undefined, 0).writeU8(1).writeU16(length).writeU32(1).toPayloadBytes(), 0);
      expect(inspectShortChannelHandoff(malformed, malformed.readU8())).toBeNull();
      expect(malformed.position).toBe(1);
    }
  });
  test("a complete short form is indistinguishable from a full-form prefix", () => {
    const w = new PacketWriter(undefined, 0).writeU8(1).writeStr("a").writeU32(1).writeU32(2).writeU8(0).writeU32(0).writeU32(0);
    const full = w.toPayloadBytes();
    const r = new PacketReader(full.subarray(0, 1 + 2 + 1 + 4), 0);
    const count = r.readU8();
    expect(inspectFullChannelHandoff(r, count)).toBeNull();
    expect(inspectShortChannelHandoff(r, count)?.accounts[0]).toEqual({ userId: "a", value: 1 });
    expect(r.position).toBe(1);
  });
});
