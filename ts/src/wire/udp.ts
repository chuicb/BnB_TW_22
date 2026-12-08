/**
 * MTUDP datagram framing.
 *
 * A datagram is a sequence of length-prefixed frames:
 *
 *     [len u8][payload ... len bytes][crc8 u8]
 *
 * where `len` is `payload.length + 1` (it counts itself-inclusive body length, i.e. payload
 * plus the CRC byte). The CRC-8 is computed over the length byte *and* the payload, with
 * seed 0, and is chosen so that `crc8Bnb(0, wholeFrame) === 0` -- the receiver verifies by
 * residue rather than by comparison.
 *
 * A datagram may carry several frames back to back; the client sends them that way when
 * an action and a position sync are produced in the same tick.
 */
import { crc8Bnb } from './crc.ts';
import { ChecksumError, PacketCodecError } from './errors.ts';

/** Largest payload a single frame can carry: len byte maxes at 255, minus the CRC byte. */
export const MAX_UDP_PAYLOAD = 254;

/** Frame one payload. Throws when it cannot be represented. */
export function udpEncodeFrame(payload: Uint8Array): Uint8Array {
  if (payload.length > MAX_UDP_PAYLOAD) {
    throw new PacketCodecError(`UDP frame payload must be 0..${MAX_UDP_PAYLOAD} bytes`);
  }
  const head = new Uint8Array(1 + payload.length);
  head[0] = payload.length + 1;
  head.set(payload, 1);
  const out = new Uint8Array(head.length + 1);
  out.set(head, 0);
  out[head.length] = crc8Bnb(0, head);
  return out;
}

/**
 * Split a datagram into its frames, verifying each CRC.
 *
 * Verification is by residue (`crc8Bnb(0, frame) === 0`), which is what the client does --
 * comparing against a recomputed CRC would also work but would accept a frame whose
 * trailing byte happened to match, and more importantly it is not what the RE shows.
 */
export function udpDecodeDatagram(datagram: Uint8Array): Uint8Array[] {
  const frames: Uint8Array[] = [];
  let pos = 0;
  while (pos < datagram.length) {
    const flen = datagram[pos]!;
    if (flen === 0 || pos + 1 + flen > datagram.length) {
      throw new PacketCodecError('malformed UDP datagram frame length');
    }
    const chunk = datagram.subarray(pos, pos + 1 + flen);
    if (crc8Bnb(0, chunk) !== 0) {
      throw new ChecksumError(`UDP CRC-8 residue != 0 at offset ${pos}`);
    }
    frames.push(chunk.subarray(1, chunk.length - 1));
    pos += 1 + flen;
  }
  return frames;
}

/** MTUDP message types the client emits. */
export const UDP_TYPE = {
  /** 3-byte hole punch: [0, flag, targetSlot]. Byte 1 is a flag, NOT the sender slot. */
  punch: 0,
  /** Action relay: [1, senderSlot, u16 BE op, payload...]. */
  action: 1,
  /** 1-byte keepalive. The client never answers one, so neither do we. */
  keepalive: 4,
} as const;

/**
 * Relay prefix the client prepends once CUDPPeer+76 is set:
 * `[myUid u32 BE][peerUid u32 BE][inner...]`.
 *
 * The receiving client does not understand this prefix -- it is addressed to the server --
 * so the relay must strip it and forward only `inner`. A prefixed 1-byte keepalive is
 * therefore exactly 9 bytes, which is the shortest prefixed form.
 */
export const RELAY_PREFIX_BYTES = 8;

export interface RelayHeader {
  readonly senderUid: number;
  readonly targetUid: number;
}

/**
 * Decide whether a received frame carries the 8-byte relay prefix, and if so split it off.
 *
 * The check is deliberately conservative: the byte after the prefix must look like a frame
 * type, and the caller must additionally confirm the claimed uid is a real same-IP member
 * before trusting it. Without that second check a raw action frame whose 9th byte happens
 * to be 0/1/4 would be misread as a prefixed one.
 */
export function splitRelayPrefix(raw: Uint8Array): { header: RelayHeader | null; inner: Uint8Array } {
  const prefixedKeepalive = raw.length === 9 && raw[8] === UDP_TYPE.keepalive;
  const prefixedOther =
    raw.length >= 10 && (raw[8] === UDP_TYPE.punch || raw[8] === UDP_TYPE.action || raw[8] === UDP_TYPE.keepalive);
  // The prefix itself must parse as two u32s; length already guarantees that.
  if (!prefixedKeepalive && !prefixedOther) return { header: null, inner: raw };
  const senderUid =
    ((raw[0]! << 24) | (raw[1]! << 16) | (raw[2]! << 8) | raw[3]!) >>> 0;
  const targetUid =
    ((raw[4]! << 24) | (raw[5]! << 16) | (raw[6]! << 8) | raw[7]!) >>> 0;
  return { header: { senderUid, targetUid }, inner: raw.subarray(RELAY_PREFIX_BYTES) };
}
