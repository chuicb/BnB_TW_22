import { describe, expect, test } from "bun:test";
import { TW_CONSTANTS } from "../src/config.ts";
import { HEADER_SBOX_ENC_0 } from "../src/crypto/cipher.ts";
import {
  computeSeqHeaderByte,
  encodePacketFrame,
  MAX_DEGREE_3_DECODE_PAYLOAD_BYTES,
  MAX_U16_FRAME_PAYLOAD_BYTES,
  PacketReader,
  PacketWriter,
  tryDecodePacketFrame,
  type EncryptDegree,
} from "../src/crypto/packet-io.ts";
import { ClientPacketCodec, newC2SPacket } from "../src/net/client-simulator.ts";
import { ServerPacketCodec } from "../src/net/tcp-framing.ts";

function join(...parts: Uint8Array[]): Uint8Array {
  const bytes = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let offset = 0;
  for (const part of parts) { bytes.set(part, offset); offset += part.length; }
  return bytes;
}

describe("packet framing and primitive boundaries", () => {
  test("primitive output and short reads retain the existing byte semantics", () => {
    const plain = new PacketWriter(undefined, 0).writeU16(0x1234).writeU8(0x7f).writeU32(0x01020304);
    expect([...plain.toPayloadBytes()]).toEqual([0x12, 0x34, 0x7f, 1, 2, 3, 4]);
    const encrypted = new PacketWriter(undefined, 2).writeU16(0x1234).writeU8(0x7f).writeU32(0x01020304);
    expect([...encrypted.toPayloadBytes()]).toEqual([0xb7, 0x5d, 0x25, 0x97, 0xc8, 0x50, 0x91]);
    const reader = new PacketReader(encrypted.toPayloadBytes(), 2);
    expect(reader.readU16()).toBe(0x1234);
    expect(reader.readU8()).toBe(0x7f);
    expect(reader.readU32()).toBe(0x01020304);
    expect(reader.readU16()).toBe(0);
    expect(reader.position).toBe(7);
    // Direct readRaw retains legacy zero-padding; callers must bound lengths.
    expect([...new PacketReader(new Uint8Array([7]), 0).readRaw(3)]).toEqual([7, 0, 0]);
  });

  test("degree 0 opcode bytes decode in the order described by client 0x006963B0", () => {
    const writer = new PacketWriter(0x1234, 0).writeU8(0x56);
    const frame = encodePacketFrame(writer, 0, 40, "C2S");
    expect([...frame.subarray(4)]).toEqual([HEADER_SBOX_ENC_0[0x34]!, HEADER_SBOX_ENC_0[0x12]!, 0x56]);
    const result = tryDecodePacketFrame(frame, 0, 0, 40, "C2S")!;
    expect(result.opcode).toBe(0x1234);
    expect(result.reader.readU8()).toBe(0x56);
    for (const [key, seq] of [[0, 0], [1, 40]]) {
      const noSwap = encodePacketFrame(writer, key!, seq!, "C2S");
      expect(tryDecodePacketFrame(noSwap, 0, key!, seq!, "C2S")!.opcode).toBe(0x1234);
    }
  });

  test("degrees 0, 1 and 2 reject unrepresentable payload lengths without truncating", () => {
    for (const degree of [0, 1, 2] as EncryptDegree[]) {
      const maximum = new PacketWriter(0x1234, degree).writeRaw(new Uint8Array(MAX_U16_FRAME_PAYLOAD_BYTES - 2));
      expect(maximum.length).toBe(MAX_U16_FRAME_PAYLOAD_BYTES);
      const frame = encodePacketFrame(maximum, 0, 40, "C2S");
      expect(tryDecodePacketFrame(frame, degree, 0, 40, "C2S")!.opcode).toBe(0x1234);
      maximum.writeU8(0);
      expect(() => encodePacketFrame(maximum, 0, 40, "C2S")).toThrow(RangeError);
    }
    const degree3 = new PacketWriter(0x1234, 3).writeRaw(new Uint8Array(MAX_U16_FRAME_PAYLOAD_BYTES - 1));
    const frame3 = encodePacketFrame(degree3, 0, 40, "S2C");
    expect(tryDecodePacketFrame(frame3, 3, 0, 40, "S2C")!.opcode).toBe(0x1234);
  });

  test("oversized degree 3 headers and bad checksums are rejected", () => {
    const header = new Uint8Array(7);
    header[0] = computeSeqHeaderByte(0, 40, "S2C");
    new DataView(header.buffer).setUint32(2, ((MAX_DEGREE_3_DECODE_PAYLOAD_BYTES + 1) ^ 0x96ca5395) >>> 0, false);
    expect(() => tryDecodePacketFrame(header, 3, 0, 40, "S2C")).toThrow("out of bounds");
    for (const degree of [1, 2, 3] as EncryptDegree[]) {
      const writer = new PacketWriter(21, degree).writeU8(42);
      const frame = encodePacketFrame(writer, 0, 40, "C2S");
      frame[frame.length - 1] = frame[frame.length - 1]! ^ 1;
      expect(() => tryDecodePacketFrame(frame, degree, 0, 40, "C2S")).toThrow("CRC");
    }
  });

  test("length-prefixed SmartStreams reject truncated data without padding allocations", () => {
    const bytes = new Uint8Array([1, 2, 3, 4, 5]);
    for (const degree of [1, 2, 3] as EncryptDegree[]) {
      const valid = new PacketWriter(undefined, degree).writeSmartStream(bytes);
      expect([...new PacketReader(valid.toPayloadBytes(), degree).readSmartStreamContainer()]).toEqual([...bytes]);
      for (let n = 0; n < 4; n++) {
        const reader = new PacketReader(new Uint8Array(n), degree);
        expect(() => reader.readSmartStreamContainer()).toThrow("Truncated SmartStream length");
        expect(reader.position).toBe(0);
      }
      const huge = new PacketWriter(undefined, degree).writeU32(0xffffffff).writeU8(1);
      const reader = new PacketReader(huge.toPayloadBytes(), degree);
      expect(() => reader.readSmartStreamContainer()).toThrow("Truncated SmartStream container");
      expect(reader.position).toBe(4);
      expect(reader.remaining).toBe(1);
    }
    expect([...new PacketReader(bytes, 0).readSmartStreamContainer()]).toEqual([...bytes]);
  });

  test("codec preserves order and sequence across coalesced and one-byte fragments", () => {
    const server = new ServerPacketCodec();
    const client = new ClientPacketCodec();
    const handshake = server.createHandshake("127.0.0.1");
    const first = server.encodeS2C(new PacketWriter(12).writeU8(42));
    const second = server.encodeS2C(new PacketWriter(14).writeU16(1234));
    const decodedS2C = [];
    for (const byte of join(handshake, first, second)) decodedS2C.push(...client.pushServerChunk(Uint8Array.of(byte)));
    expect(client.connected).toBe(true);
    expect(client.serverMajorVer).toBe(TW_CONSTANTS.CLIENT_VERSION);
    expect(decodedS2C.map(p => p.opcode)).toEqual([12, 14]);
    expect(decodedS2C[0]!.reader.readU8()).toBe(42);
    expect(decodedS2C[1]!.reader.readU16()).toBe(1234);
    expect(client.s2cSeq).toBe(server.s2cSeq);

    const a = client.encodeClientPacket(newC2SPacket(21).writeStr("測試"));
    const b = client.encodeClientPacket(newC2SPacket(14).writeU32(123));
    const decodedC2S = server.feedData(join(a, b));
    expect(decodedC2S.map(p => p.opcode)).toEqual([21, 14]);
    expect(decodedC2S[0]!.reader.readStr()).toBe("測試");
    expect(decodedC2S[1]!.reader.readU32()).toBe(123);
    expect(client.c2sSeq).toBe(server.c2sSeq);
    expect(() => server.feedData(a)).toThrow("seq header");
  });
});
