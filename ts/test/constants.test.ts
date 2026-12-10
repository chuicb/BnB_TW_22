/**
 * Wire constants pinned by value against the CA.exe dump.
 *
 * This file is *referenced* by two doc comments that predate it:
 *
 *   src/wire/constants.ts:5  "...asserted by value in test/constants.test.ts..."
 *   src/wire/rolling.ts:13   "...pinned against the dump by value in constants.test.ts."
 *
 * It did not exist. That is the §127 defect shape again -- a comment describing a safeguard
 * that was never built -- and it matters more here than anywhere else in the tree, because the
 * thing left unguarded is the one constant this project has already transcribed wrongly once.
 *
 * Why a value assertion and not just a round trip, in the words of the reference's own test
 * (server/test_bnb_codec.py:128): an earlier transcription read the decimal literal 1674226915
 * as 0x63C72463 (1673995363), off by 231552. Every golden vector then in existence encrypted
 * exactly *one* word, where only ROLL_INIT_XOR participates, so encrypt/decrypt stayed mutually
 * consistent and the whole suite stayed green while 8+ byte payloads diverged at byte 4.
 *
 * A round trip proves two copies of one formula agree. It cannot prove either is the dump's.
 * So each assertion below names the RE expression the value came from, and the rolling cipher
 * is additionally recomputed here from that arithmetic -- not by calling `rollingXorEncrypt` --
 * on a payload long enough for ROLL_STEP to actually participate.
 */
import { describe, expect, test } from 'bun:test';
import {
  CRC32_POLY,
  CRC8_POLY,
  MASK32,
  MAX_FRAME_BYTES,
  MAX_STRING_BYTES,
  ROLL_INIT_XOR,
  ROLL_STEP,
  XOR_U16,
  XOR_U32,
  XOR_U64,
  XOR_U8,
} from '../src/wire/constants.ts';
import { rollingXorDecrypt, rollingXorEncrypt } from '../src/wire/rolling.ts';
import { CDAT_XOR_CONST, CRC32_POLY as CDAT_CRC32_POLY } from '../src/game/cdata.ts';
import { smartstreamDecodeInner, smartstreamEncodeInner } from '../src/wire/smartstream.ts';
import { C2S_MODE, S2C_MODE } from '../src/server/session.ts';
import { KILL_REACH_PX } from '../src/game/round.ts';
import { MAX_UDP_PAYLOAD, RELAY_PREFIX_BYTES, udpEncodeFrame } from '../src/wire/udp.ts';

describe('wire constants are the dump literal, not a self-consistent pair', () => {
  test('the five independent scalar XOR keys', () => {
    // Each is a separate literal in the binary. Deriving one from another is how XOR_U16
    // once became (0x5A << 8) | 0x69 instead of 0xA569: the two agree only by coincidence
    // when the high byte happens to match, and they do not.
    expect(XOR_U8).toBe(0x5a); // sub_669220: `*a1 = a2 ^ 0x5A`
    expect(XOR_U16).toBe(0xa569); // sub_669230: `*a1 = (a2 ^ 0xA569) >> 8 ...`
    expect(XOR_U32).toBe(0x96ca5395); // sub_669260 span
    expect(XOR_U64).toBe(0x71b18589n); // sub_669280, 64-bit sibling
    expect(MASK32).toBe(0xffffffff);
    // The near-miss that a derivation would have produced, spelled out so the failure is
    // legible if anyone "simplifies" these back into each other.
    expect(XOR_U16).not.toBe((XOR_U8 << 8) | 0x69);
  });

  test('ROLL_INIT_XOR and ROLL_STEP are the RE literals', () => {
    // sub_695B00: `v7 = a4 ^ 0x53351D9C;` then per word i>=1 `v7 -= 1674226915;`
    expect(ROLL_INIT_XOR).toBe(0x53351d9c);
    expect(ROLL_STEP).toBe(1674226915); // == 0x63CAACE3
    // The transcription error that survived a whole suite. Named so a future regression
    // fails with the number rather than a mysterious byte-4 difference.
    expect(ROLL_STEP).not.toBe(0x63c72463);
    expect(ROLL_STEP - 0x63c72463).toBe(231552);
  });

  test('CRC polynomials', () => {
    expect(CRC32_POLY).toBe(0x04c11db7); // sub_668E80, non-reflected, no final XOR
    expect(CRC8_POLY).toBe(0x07); // sub_668F90
    // cdata.ts carries its own copy for the map crypt. Two copies of one formula that agree
    // on today's fixtures are still two formulas -- pin both, and pin them to each other.
    expect(CDAT_CRC32_POLY).toBe(CRC32_POLY);
    expect(CDAT_XOR_CONST).toBe(0x9c6c95ce); // sub_6731A0
  });

  test('frame limits are the wire widths', () => {
    expect(MAX_STRING_BYTES).toBe(0xffff); // u16 length prefix
    expect(MAX_FRAME_BYTES).toBe(0x100000); // 1 MiB hostile-length guard
  });
});

describe('format constants, pinned to the spec rather than to a round trip', () => {
  test('smartstream magic is the dump literal 0x18', () => {
    // Spec §4.1: `[0x18]  ; 1B magic（十進位 24）`. Both the writer and the reader compare
    // against it, so a wrong value would round-trip perfectly against itself -- which is why
    // this asserts the byte on the wire rather than the constant. `MAGIC` is module-private
    // on purpose; exporting it just to reach it from a test would widen the API to serve the
    // test, and the observable (byte 0) is the thing that actually matters.
    const inner = smartstreamEncodeInner(new Uint8Array([1, 2, 3]));
    expect(inner[0]).toBe(0x18);
    // bodyLen = 1 (flag byte) + payload length, NOT the payload length. Spec §4.1:
    // `u32 LE bodyLen ; 4B，等於 1 + 後續區段長度；總內層長度 innerLen = 5 + bodyLen`.
    // Getting this off by one here would still round-trip against this module's own reader.
    expect(inner[1]).toBe(4);
    expect(inner.length).toBe(5 + 4);
    const back = smartstreamDecodeInner(inner);
    expect(Array.from(back.payload)).toEqual([1, 2, 3]);
    // And it must actually refuse a different magic, not merely compare equal to itself.
    const corrupt = Uint8Array.from(inner);
    corrupt[0] = 0x19;
    expect(() => smartstreamDecodeInner(corrupt)).toThrow();
  });

  test('the two wire modes are the numbers the framing code branches on', () => {
    // Mode 2 = TCP client->server, mode 3 = server->client. `uses_scalar_xor` treats both the
    // same (they differ only in length-field width), so a swap is invisible to a round trip;
    // the reference pins them the same way (test_bnb_codec.py:122-124).
    expect(C2S_MODE).toBe(2);
    expect(S2C_MODE).toBe(3);
  });

  test('CELL_SIZE_PX is the 40 px grid the client uses', () => {
    // Spec S->C 156: `px = 40*col, py = 40*row + 39`. The units are observable through the
    // bomb-kill radius, which is expressed in pixels and derived from the cell size: a 2.4
    // cell reach is 96 px. Asserting the derived value pins the grid without exporting it.
    expect(KILL_REACH_PX).toBe(96);
    expect(KILL_REACH_PX % 40).toBe(16); // 2 cells + 16 px, not a whole number of cells
  });

  test('UDP payload limit is the len-byte budget, and the relay prefix is separate', () => {
    // MAX_UDP_PAYLOAD is 254 because the `len` byte maxes at 255 and counts itself, leaving
    // one byte for the CRC-8: `len = payload + 1`, so a 254-byte payload encodes as 0xFF.
    // It is a bound on one frame, not on the datagram -- several frames may be concatenated,
    // and the 8-byte relay prefix sits outside this budget entirely. An earlier draft of
    // this test added the two together and asserted < 256, which is a rule the code does not
    // have; the honest assertion is the round trip at the boundary.
    expect(MAX_UDP_PAYLOAD).toBe(254);
    expect(RELAY_PREFIX_BYTES).toBe(8);
    const max = new Uint8Array(MAX_UDP_PAYLOAD);
    const framed = udpEncodeFrame(max);
    expect(framed[0]).toBe(0xff); // len byte: 254 payload + 1 for itself
    expect(framed.length).toBe(256); // 1 len + 254 payload + 1 crc
    expect(() => udpEncodeFrame(new Uint8Array(MAX_UDP_PAYLOAD + 1))).toThrow();
    // The prefix is its own 8 bytes and must be split off before any of the above applies.
    expect(MAX_UDP_PAYLOAD + RELAY_PREFIX_BYTES).toBe(262); // deliberately > 256: different budgets
  });
});

describe('rolling cipher recomputed from the RE arithmetic', () => {
  /**
   * A transcription of sub_695B00 that deliberately does not call the implementation.
   *
   *   word[0]   = plain[0] ^ (seed ^ 0x53351D9C)
   *   word[i]   = plain[i] ^ plain[i-1] ^ s_i        s_i = s_{i-1} - 1674226915
   *   tail      = plain[k] ^ byte (k&3) of the final s
   *
   * The literals are written out here rather than imported, so that changing the module
   * constant breaks this test instead of being silently adopted by it.
   */
  function reference(plain: Uint8Array, seed: number): Uint8Array {
    const n = plain.length;
    const nw = n >>> 2;
    let s = (seed ^ 0x53351d9c) >>> 0;
    const out = new Uint8Array(n);
    const dvIn = new DataView(plain.buffer, plain.byteOffset, n);
    const dvOut = new DataView(out.buffer, out.byteOffset, n);
    if (nw > 0) {
      const w0 = dvIn.getUint32(0, true);
      dvOut.setUint32(0, (w0 ^ s) >>> 0, true);
      let prev = w0;
      for (let i = 1; i < nw; i++) {
        s = (s - 1674226915) >>> 0;
        const w = dvIn.getUint32(i * 4, true);
        dvOut.setUint32(i * 4, (w ^ prev ^ s) >>> 0, true);
        prev = w;
      }
    }
    // The tail XORs against the *plaintext* last word, not against `s`.
    //
    // Two candidate formulae circulate for this byte, and they disagree whenever tail != 0:
    // `s` (which the reference's own test helper at server/test_bnb_codec.py:159 uses) versus
    // the last plaintext word (which the reference's *implementation* at bnb_codec.py:112 and
    // ts/src/wire/rolling.ts:52 both use). Spec §3.3 settles it and flags the distinction:
    //   `last = p[n-1]   ; 注意：取「明文」最後一個 LE u32！`
    // so the implementation is right and that test helper -- described as an independent
    // recomputation -- cannot actually validate the tail. It agrees only because every vector
    // it is applied to has tail == 0. Recorded in §130.
    const last = nw > 0 ? dvIn.getUint32((nw - 1) * 4, true) : s;
    for (let k = n - (n & 3); k < n; k++) {
      out[k] = plain[k]! ^ ((last >>> (8 * (k & 3))) & 0xff);
    }
    return out;
  }

  test('16-byte payload: the step actually participates', () => {
    // Four words, so word[1..3] are each shifted by ROLL_STEP. A one-word vector -- which is
    // all the old goldens had -- never touches it.
    const plain = new Uint8Array([
      0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
      0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    ]);
    expect(Array.from(rollingXorEncrypt(plain, 0))).toEqual(Array.from(reference(plain, 0)));
    expect(Array.from(rollingXorEncrypt(plain, 0x1234))).toEqual(Array.from(reference(plain, 0x1234)));
  });

  test('with the wrong step the reference disagrees from byte 4', () => {
    // Proof that the vector above can fail. Rebuilding it with 0x63C72463 -- the historical
    // typo -- must differ, and must first differ exactly where the step starts applying.
    const plain = new Uint8Array([
      0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
      0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    ]);
    const good = rollingXorEncrypt(plain, 0);
    const dvIn = new DataView(plain.buffer);
    const nw = plain.length >>> 2;
    let s = 0 ^ 0x53351d9c;
    const bad = new Uint8Array(plain.length);
    const dvBad = new DataView(bad.buffer);
    const w0 = dvIn.getUint32(0, true);
    dvBad.setUint32(0, (w0 ^ s) >>> 0, true);
    let prev = w0;
    for (let i = 1; i < nw; i++) {
      s = (s - 0x63c72463) >>> 0;
      const w = dvIn.getUint32(i * 4, true);
      dvBad.setUint32(i * 4, (w ^ prev ^ s) >>> 0, true);
      prev = w;
    }
    expect(Array.from(bad)).not.toEqual(Array.from(good));
    // Byte 4 is the first byte of word 1: the first word the step touches.
    expect(bad[4]).not.toBe(good[4]);
  });

  test('tail bytes beyond the last whole word use the last plaintext word', () => {
    // 6 bytes = 1 word + 2 tail bytes. A vector that only ever tests multiples of 4 would
    // leave the tail path unexercised. This is the case the two competing formulae disagree
    // on, so it is the one that actually pins the behaviour.
    const plain = new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22]);
    expect(Array.from(rollingXorEncrypt(plain, 7))).toEqual(Array.from(reference(plain, 7)));
    expect(Array.from(rollingXorDecrypt(rollingXorEncrypt(plain, 7), 7))).toEqual(Array.from(plain));
  });

  test('shorter than one word XORs against s itself', () => {
    // n < 4: no word loop runs, so every byte comes from the initial s.
    const plain = new Uint8Array([0x01, 0x02, 0x03]);
    expect(Array.from(rollingXorEncrypt(plain, 0x99))).toEqual(Array.from(reference(plain, 0x99)));
  });
});
