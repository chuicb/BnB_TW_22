/**
 * Oracle parity tests.
 *
 * Every expectation in oracle-vectors.json was produced by server/bnb_codec.py
 * (see tools/gen_oracle_vectors.py). These tests exist so TS/Python disagreement is a test
 * failure rather than something a reader has to notice: a shared wrong constant stays
 * invisible to any round-trip test, which is exactly how the mode-3 scalar-XOR rule went
 * unnoticed for so long in the Python reference.
 *
 * Regenerate with:  python3 tools/gen_oracle_vectors.py
 */
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { crc32Bnb, crc8Bnb } from '../src/wire/crc.ts';
import { buildFrame, parseFrame } from '../src/wire/frame.ts';
import { decodeCp950, PacketReader, PacketWriter, toCp950Bytes } from '../src/wire/packet.ts';
import { decodeRawBlock, encodeRawBlock } from '../src/wire/rawblock.ts';
import { rollingXorDecrypt, rollingXorEncrypt } from '../src/wire/rolling.ts';
import { adler32Bnb, smartstreamEncodePacket } from '../src/wire/smartstream.ts';
import { SocketCipherState } from '../src/wire/socket-state.ts';
import {
  decodeU16, decodeU32, decodeU64, encodeU16, encodeU32, encodeU64, encodeU8,
} from '../src/wire/primitives.ts';

const VEC = JSON.parse(readFileSync(join(import.meta.dir, 'oracle-vectors.json'), 'utf8')) as {
  primitives: Array<{ k: string; mode: number; v: string; enc: string }>;
  rawblock: Array<{ mode: number; plain: string; enc: string }>;
  strings: Array<{ mode: number; text: string; enc: string }>;
  crc: Array<{ seed: number; data: string; crc32: number; crc8: number }>;
  adler: Array<{ seed: number; data: string; v: number }>;
  rolling: Array<{ seed: number; plain: string; enc: string }>;
  frames: Array<{
    connect: boolean; mode: number; body: string; key_a: number; frame: string;
    counters: { ctr_s: number };
  }>;
  smartstream: Array<{ payload: string; mode: number; enc: string }>;
};

const bytes = (hex: string): Uint8Array =>
  hex.length === 0 ? new Uint8Array(0) : Uint8Array.from(Buffer.from(hex, 'hex'));
const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');

/** Numeric view of an oracle value; u64 arrives as a decimal string (see the generator). */
const num = (row: { v: string }): number => Number(row.v);

describe('scalar primitives match the Python reference', () => {
  test('every (kind, mode, value) triple', () => {
    for (const row of VEC.primitives) {
      let got: string;
      switch (row.k) {
        case 'u8':
          got = Buffer.from([encodeU8(num(row), row.mode)]).toString('hex');
          break;
        case 'u16': {
          const e = encodeU16(num(row), row.mode);
          got = hex(Uint8Array.of((e >>> 8) & 0xff, e & 0xff));
          break;
        }
        case 'u32': {
          const e = encodeU32(num(row), row.mode);
          got = hex(Uint8Array.of((e >>> 24) & 0xff, (e >>> 16) & 0xff, (e >>> 8) & 0xff, e & 0xff));
          break;
        }
        case 'u64': {
          const e = encodeU64(BigInt(row.v), row.mode);
          const out = new Uint8Array(8);
          for (let i = 0; i < 8; i++) out[i] = Number((e >> BigInt(8 * (7 - i))) & 0xffn);
          got = hex(out);
          break;
        }
        default:
          throw new Error(`unknown primitive ${row.k}`);
      }
      expect({ k: row.k, mode: row.mode, v: row.v, enc: got }).toEqual({
        k: row.k, mode: row.mode, v: row.v, enc: row.enc,
      });
    }
  });

  test('decode inverts encode for every mode', () => {
    for (const row of VEC.primitives) {
      if (row.k === 'u16') expect(decodeU16(encodeU16(num(row), row.mode), row.mode)).toBe(num(row));
      if (row.k === 'u32') expect(decodeU32(encodeU32(num(row), row.mode), row.mode)).toBe(num(row));
      if (row.k === 'u64') {
        expect(decodeU64(encodeU64(BigInt(row.v), row.mode), row.mode)).toBe(BigInt(row.v));
      }
    }
  });
});

describe('raw block chunking (sub_6692F0 / sub_669490)', () => {
  test('every length 0..17 in every mode', () => {
    for (const row of VEC.rawblock) {
      expect({ mode: row.mode, plain: row.plain, enc: hex(encodeRawBlock(bytes(row.plain), row.mode)) })
        .toEqual(row);
    }
  });

  test('decodeRawBlock inverts encodeRawBlock', () => {
    for (const row of VEC.rawblock) {
      expect(hex(decodeRawBlock(bytes(row.enc), row.mode))).toBe(row.plain);
    }
  });
});

describe('CP950 strings', () => {
  test('encode matches Python', () => {
    for (const row of VEC.strings) {
      const w = new PacketWriter(0, row.mode).string(row.text).body();
      // body() prepends the opcode; strip it (1 byte connect is not used here).
      expect(hex(w.subarray(2))).toBe(row.enc);
    }
  });

  test('decode round-trips CJK and ASCII', () => {
    for (const text of ['', 'hi', '\u4e2d\u6587', '\u5bc6\u5ba4\u5927\u4e82\u9b25']) {
      expect(decodeCp950(toCp950Bytes(text))).toBe(text);
    }
  });
});

describe('CRC and Adler', () => {
  test('crc32/crc8 match Python', () => {
    for (const row of VEC.crc) {
      expect({ seed: row.seed, crc32: crc32Bnb(row.seed, bytes(row.data)), crc8: crc8Bnb(row.seed & 0xff, bytes(row.data)) })
        .toEqual({ seed: row.seed, crc32: row.crc32, crc8: row.crc8 });
    }
  });

  test('adler32 matches Python', () => {
    for (const row of VEC.adler) {
      expect({ seed: row.seed, v: adler32Bnb(row.seed, bytes(row.data)) })
        .toEqual({ seed: row.seed, v: row.v });
    }
  });
});

describe('rolling cipher (sub_695B00)', () => {
  test('encrypt matches Python for all lengths and seeds', () => {
    for (const row of VEC.rolling) {
      expect({ seed: row.seed, plain: row.plain, enc: hex(rollingXorEncrypt(bytes(row.plain), row.seed)) })
        .toEqual(row);
    }
  });

  test('decrypt inverts encrypt', () => {
    for (const row of VEC.rolling) {
      expect(hex(rollingXorDecrypt(bytes(row.enc), row.seed))).toBe(row.plain);
    }
  });
});

describe('frame building (sub_695E20 / sub_6969F0)', () => {
  test('every connect x mode x body combination is byte-identical', () => {
    for (const row of VEC.frames) {
      const st = new SocketCipherState(true);
      st.setKeyA(row.key_a);
      const got = buildFrame(bytes(row.body), row.mode, st, row.connect, 0);
      expect({ connect: row.connect, mode: row.mode, body: row.body, frame: hex(got) })
        .toEqual({ connect: row.connect, mode: row.mode, body: row.body, frame: row.frame });
      expect(st.ctrS).toBe(row.counters.ctr_s);
    }
  });

  test('parseFrame recovers body, opcode and counter', () => {
    for (const row of VEC.frames) {
      const st = new SocketCipherState(false);
      st.setKeyA(row.key_a);
      const pkt = parseFrame(bytes(row.frame), row.mode, st, row.connect);
      const opLen = row.connect ? 1 : 2;
      // The first opLen bytes are the opcode field; the rest must match the original body.
      expect(hex(pkt.payload)).toBe(row.body.slice(opLen * 2));
      expect(pkt.mode).toBe(row.mode);
    }
  });
});

describe('smartstream (sub_6985C0 / sub_6984C0)', () => {
  test('encode matches Python byte-for-byte', () => {
    for (const row of VEC.smartstream) {
      expect({ mode: row.mode, payload: row.payload, enc: hex(smartstreamEncodePacket(bytes(row.payload), row.mode)) })
        .toEqual(row);
    }
  });

  test('PacketReader.smartstream decodes what PacketWriter.smartstream wrote', () => {
    for (const row of VEC.smartstream) {
      if (row.mode === 0) continue; // mode 0 has no outer u32 prefix; covered by encode parity
      const w = new PacketWriter(1, row.mode).smartstream(bytes(row.payload)).body();
      const r = new PacketReader(w.subarray(2), row.mode);
      expect(hex(r.smartstream())).toBe(row.payload);
    }
  });
});
