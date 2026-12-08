/**
 * Frame build / parse / peek -- sub_695E20, sub_6963B0, sub_6965C0 (normal channel)
 * and sub_6969F0, sub_696F60, sub_697150 (connect channel).
 *
 * Wire shape (normal): [chk u8][gap u8][len][body][trailer]
 * Wire shape (connect):[chk u8]      [len][body][trailer]
 *
 * Per-mode specifics:
 *   mode 0  len plain u16, body plaintext (appendix-optional opcode substitution)
 *   mode 1  len ^= XOR_U16, body rolling-XOR, trailer = plain BE32 CRC-32(ctr, body)
 *   mode 2  len ^= XOR_U16, body rolling-XOR, trailer = u8 CRC-8(ctr, body)
 *   mode 3  len ^= XOR_U32, body rolling-XOR, trailer = u8 CRC-8(ctr, body)
 */
import { MAX_FRAME_BYTES, XOR_U16, XOR_U32 } from './constants.ts';
import { crc32Bnb, crc8Bnb } from './crc.ts';
import { CheckByteError, ChecksumError, PacketCodecError } from './errors.ts';
import { layoutFor, opcodeBytes, overhead } from './layout.ts';
import {
  decodeU16,
  decodeU8,
  encodeU16,
  readU16BE,
  readU32BE,
  writeU16BE,
  writeU32BE,
} from './primitives.ts';
import { rollingXorDecrypt, rollingXorEncrypt } from './rolling.ts';
import type { SocketCipherState } from './socket-state.ts';

export interface DecodedPacket {
  readonly opcode: number;
  /** Decrypted body, including the opcode bytes. */
  readonly body: Uint8Array;
  /** Body after the opcode bytes. */
  readonly payload: Uint8Array;
  readonly mode: number;
  readonly isConnect: boolean;
  readonly ctr: number;
  readonly checkByte: number;
  readonly rawFrame: Uint8Array;
}

/** Build one complete wire frame and advance the send counter. */
export function buildFrame(
  body: Uint8Array,
  mode: number,
  state: SocketCipherState,
  isConnect = false,
  gapByte = 0,
): Uint8Array {
  const lay = layoutFor(mode, isConnect);
  const ctr = state.ctrS;
  const chk = state.sendCheckByte();
  const blen = body.length;

  if (lay.lenSize === 2 && blen > 0xffff) {
    throw new PacketCodecError(
      `body length ${blen} exceeds the 16-bit length field in mode ${mode}; use mode 3`,
    );
  }
  const total = overhead(lay) + blen;
  if (total > MAX_FRAME_BYTES) {
    throw new PacketCodecError(`frame length ${total} exceeds MAX_FRAME_BYTES (${MAX_FRAME_BYTES})`);
  }

  const buf = new Uint8Array(total);
  buf[0] = chk;
  if (!isConnect) buf[1] = gapByte & 0xff;

  switch (mode) {
    case 0: {
      if (lay.lenSize === 2) writeU16BE(buf, lay.lenOff, blen);
      let raw = body;
      if (ctr !== 0 && state.opEncTable !== null) {
        raw = body.slice();
        const n = opcodeBytes(isConnect);
        for (let i = 0; i < n; i++) {
          raw[i] = state.opEncTable[state.keyA * 256 + raw[i]!]!;
        }
      }
      buf.set(raw, lay.bodyOff);
      break;
    }
    case 1: {
      writeU16BE(buf, lay.lenOff, encodeU16(blen, 1));
      buf.set(rollingXorEncrypt(body, ctr), lay.bodyOff);
      writeU32BE(buf, total - 4, crc32Bnb(ctr, body));
      break;
    }
    case 2: {
      writeU16BE(buf, lay.lenOff, encodeU16(blen, 2));
      buf.set(rollingXorEncrypt(body, ctr), lay.bodyOff);
      buf[total - 1] = crc8Bnb(ctr, body);
      break;
    }
    case 3: {
      // sub_669250: the mode-3 length goes through the XOR_U32 writer even though mode 3
      // applies no scalar XOR to *payload fields*. Length XOR and field XOR are separate
      // rules: lengths are XOR'd in modes 1,2 (u16) and 3 (u32); fields only in 1,2.
      writeU32BE(buf, lay.lenOff, (blen ^ XOR_U32) >>> 0);
      buf.set(rollingXorEncrypt(body, ctr), lay.bodyOff);
      buf[total - 1] = crc8Bnb(ctr, body);
      break;
    }
    default:
      throw new PacketCodecError(`invalid packet mode ${mode}`);
  }

  state.advanceSend();
  return buf;
}

/**
 * Total wire size implied by the header, or null when more bytes are needed.
 * Never allocates based on the length field beyond checking it against MAX_FRAME_BYTES.
 */
export function peekFrameLength(buf: Uint8Array, mode: number, isConnect = false): number | null {
  const lay = layoutFor(mode, isConnect);
  const minHdr = lay.lenOff + lay.lenSize;
  const minTotal = overhead(lay) + opcodeBytes(isConnect);
  if (buf.length < minHdr || buf.length < minTotal) return null;

  let blen: number;
  if (mode === 0) blen = readU16BE(buf, lay.lenOff);
  else if (mode === 1 || mode === 2) blen = readU16BE(buf, lay.lenOff) ^ XOR_U16;
  else blen = readU32BE(buf, lay.lenOff) ^ XOR_U32;

  const total = overhead(lay) + blen;
  if (total > MAX_FRAME_BYTES) {
    throw new PacketCodecError(`frame length ${total} exceeds MAX_FRAME_BYTES (${MAX_FRAME_BYTES})`);
  }
  if (blen < opcodeBytes(isConnect)) {
    throw new PacketCodecError(`frame body ${blen} shorter than the opcode`);
  }
  return total;
}

/** Validate check byte + trailer checksum, decrypt the body, optionally advance ctrR. */
export function parseFrame(
  frame: Uint8Array,
  mode: number,
  state: SocketCipherState,
  isConnect = false,
  advance = true,
): DecodedPacket {
  const lay = layoutFor(mode, isConnect);
  const minSize = overhead(lay) + opcodeBytes(isConnect);
  if (frame.length < minSize) throw new PacketCodecError('frame shorter than minimum size');

  const chk = frame[0]!;
  const ctr = state.ctrR;

  if (!state.isServer && !state.synced) {
    // First server->client frame teaches keyA (sub_699AB0 else-branch).
    state.keyA = ((chk ^ ((state.k0 + ctr) & 0xff)) - state.k2) & 0xff;
    state.synced = true;
  } else {
    const expected = state.expectedRecvCheckByte();
    if (chk !== expected) {
      throw new CheckByteError(
        `check byte mismatch: got 0x${chk.toString(16)}, expected 0x${expected.toString(16)} (ctr=${ctr})`,
      );
    }
  }

  const expectedLen = peekFrameLength(frame, mode, isConnect);
  if (expectedLen !== frame.length) {
    throw new PacketCodecError(
      `frame length mismatch: header says ${expectedLen}, got ${frame.length}`,
    );
  }

  const blen = frame.length - overhead(lay);
  const encBody = frame.subarray(lay.bodyOff, lay.bodyOff + blen);

  let body: Uint8Array;
  switch (mode) {
    case 0: {
      body = encBody.slice();
      if (ctr !== 0 && state.opDecTable !== null) {
        const n = opcodeBytes(isConnect);
        for (let i = 0; i < n; i++) {
          body[i] = state.opDecTable[state.keyA * 256 + body[i]!]!;
        }
      }
      break;
    }
    case 1: {
      body = rollingXorDecrypt(encBody, ctr);
      const gotCrc = readU32BE(frame, frame.length - 4);
      const calcCrc = crc32Bnb(ctr, body);
      if (gotCrc !== calcCrc) {
        throw new ChecksumError(
          `CRC-32 mismatch: got 0x${gotCrc.toString(16)}, expected 0x${calcCrc.toString(16)}`,
        );
      }
      break;
    }
    case 2:
    case 3: {
      body = rollingXorDecrypt(encBody, ctr);
      const gotCrc = frame[frame.length - 1]!;
      const calcCrc = crc8Bnb(ctr, body);
      if (gotCrc !== calcCrc) {
        throw new ChecksumError(
          `CRC-8 mismatch: got 0x${gotCrc.toString(16)}, expected 0x${calcCrc.toString(16)}`,
        );
      }
      break;
    }
    default:
      throw new PacketCodecError(`invalid packet mode ${mode}`);
  }

  const nOp = opcodeBytes(isConnect);
  const opcode = isConnect ? decodeU8(body[0]!, mode) : decodeU16(readU16BE(body, 0), mode);

  if (advance) state.advanceRecv();

  return {
    opcode,
    body,
    payload: body.subarray(nOp),
    mode,
    isConnect,
    ctr,
    checkByte: chk,
    rawFrame: frame.slice(),
  };
}
