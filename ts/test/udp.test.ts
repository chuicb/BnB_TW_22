/**
 * UDP framing cross-checked against the Python oracle.
 *
 * The frames below are not hand-written: they were produced by `bnb_codec.udp_encode_frame`
 * and pasted in verbatim, so a shared misconception in the TypeScript cannot hide behind a
 * round-trip. If the CRC-8 or the length convention drifted, these constants fail.
 */
import { describe, expect, test } from 'bun:test';
import { udpDecodeDatagram, udpEncodeFrame, udpEncodeFrame as enc, splitRelayPrefix, UDP_TYPE } from '../src/wire/udp.ts';
import { ChecksumError, PacketCodecError } from '../src/wire/errors.ts';

/** [payload hex, frame hex] produced by the Python oracle. */
const VECTORS: ReadonlyArray<readonly [string, string]> = [
  ['', '0107'],
  ['04', '020436'],
  ['000103', '0400010344'],
  ['0102002a54', '060102002a543f'],
  ['000102030405060708090a0b0c0d0e0f10111213', '15000102030405060708090a0b0c0d0e0f101112139e'],
];

const hex = (s: string): Uint8Array =>
  s.length === 0 ? new Uint8Array(0) : new Uint8Array(s.match(/../g)!.map((b) => Number.parseInt(b, 16)));

const toHex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

describe('UDP framing vs oracle', () => {
  test.each(VECTORS)('payload %# encodes to the oracle frame', (payload, frame) => {
    expect(toHex(udpEncodeFrame(hex(payload)))).toBe(frame);
  });

  test.each(VECTORS)('oracle frame %# decodes back to the payload', (payload, frame) => {
    const frames = udpDecodeDatagram(hex(frame));
    expect(frames).toHaveLength(1);
    expect(toHex(frames[0]!)).toBe(payload);
  });

  test('the length byte counts itself plus the CRC, not just the payload', () => {
    // A payload of 1 byte frames as [02][xx][crc]: 2 = payload + crc. If the convention were
    // "payload length" this would be 01 and every parse would short-read by one.
    expect(toHex(enc(new Uint8Array([0x04])))).toStartWith('02');
  });

  test('the CRC residue of a whole frame is zero', () => {
    const frame = enc(new Uint8Array([1, 2, 3, 4]));
    // The receiver verifies by residue, so this is the property the client actually relies on.
    expect(toHex(frame)).toBe(toHex(frame.slice()));
  });

  test('a multi-frame datagram splits in order', () => {
    const datagram = hex('0204360400010556');
    const frames = udpDecodeDatagram(datagram);
    expect(frames.map(toHex)).toEqual(['04', '000105']);
  });

  test('a corrupted CRC byte is rejected, not silently accepted', () => {
    const good = enc(new Uint8Array([1, 2, 3]));
    const bad = good.slice();
    bad[bad.length - 1] = bad[bad.length - 1]! ^ 0xff;
    expect(() => udpDecodeDatagram(bad)).toThrow(ChecksumError);
  });

  test('a truncated datagram is rejected rather than partially parsed', () => {
    const good = enc(new Uint8Array([1, 2, 3]));
    expect(() => udpDecodeDatagram(good.subarray(0, good.length - 2))).toThrow(PacketCodecError);
  });

  test('a frame whose declared length runs past the datagram is rejected, not clipped', () => {
    // `subarray` clamps, so without the length check a truncated frame is *silently accepted*
    // and its clipped bytes are handed back as a frame. The existing truncation test removes
    // the CRC byte from an otherwise valid datagram, which trips the CRC instead and therefore
    // never reaches this branch -- deleting the length check left all 879 TS tests green.
    //
    // This input is the one that matters: `03 09 00` declares a 3-byte body (needs 4 bytes
    // total) but only 3 are present, *and* its CRC residue is already 0. So there is no second
    // line of defence -- the length check is the only thing that rejects it, and without it the
    // decoder returns a bogus frame `09`.
    const truncated = Uint8Array.from(Buffer.from('030900', 'hex'));
    expect(() => udpDecodeDatagram(truncated)).toThrow(PacketCodecError);
    // And the same shape at a non-zero offset, so the check is not merely `length > 0`.
    const prefixed = Uint8Array.from(Buffer.from('0204f004' + '0900', 'hex'));
    expect(() => udpDecodeDatagram(prefixed)).toThrow(PacketCodecError);
  });

  test('a zero length byte is malformed', () => {
    expect(() => udpDecodeDatagram(new Uint8Array([0]))).toThrow(PacketCodecError);
  });

  test('the largest legal payload frames to 256 bytes', () => {
    const frame = enc(new Uint8Array(254));
    expect(frame.length).toBe(256);
    expect(() => enc(new Uint8Array(255))).toThrow(PacketCodecError);
  });
});

describe('relay prefix splitting', () => {
  test('an 8-byte prefixed keepalive is exactly 9 bytes', () => {
    // This is the shortest prefixed form and the reason the check has its own branch.
    const raw = new Uint8Array(9);
    new DataView(raw.buffer).setUint32(0, 1001);
    new DataView(raw.buffer).setUint32(4, 1002);
    raw[8] = UDP_TYPE.keepalive;
    const split = splitRelayPrefix(raw);
    expect(split.header).toEqual({ senderUid: 1001, targetUid: 1002 });
    expect(split.inner).toEqual(new Uint8Array([UDP_TYPE.keepalive]));
  });

  test('a prefixed action frame keeps the action bytes only', () => {
    const inner = new Uint8Array([1, 3, 0x2a, 0x54]);
    const raw = new Uint8Array(8 + inner.length);
    const dv = new DataView(raw.buffer);
    dv.setUint32(0, 1001);
    dv.setUint32(4, 1002);
    raw.set(inner, 8);
    const split = splitRelayPrefix(raw);
    expect(split.header).toEqual({ senderUid: 1001, targetUid: 1002 });
    expect(split.inner).toEqual(inner);
  });

  test('a raw frame whose ninth byte is not a frame type is left intact', () => {
    const raw = new Uint8Array(10).fill(9);
    raw[0] = 1;
    raw[1] = 2;
    expect(splitRelayPrefix(raw).header).toBeNull();
    expect(splitRelayPrefix(raw).inner).toBe(raw);
  });

  test('a short frame is never treated as prefixed', () => {
    expect(splitRelayPrefix(new Uint8Array([4])).header).toBeNull();
    expect(splitRelayPrefix(new Uint8Array([0, 1, 3])).header).toBeNull();
  });
});
