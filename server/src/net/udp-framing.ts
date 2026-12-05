import { crc8BnB } from "../crypto/crc.ts";

/** Maximum inner bytes representable by the one-byte (payload + CRC) length. */
export const MAX_MTUDP_INNER_BYTES = 0xfe;
export type MtUdpChecksumMode = "client" | "legacy";
export type UdpDatagramMode = "compat" | "frame-only";
export const DEFAULT_UDP_DATAGRAM_MODE: UdpDatagramMode = "compat";

/** Validate deployment input; the mode controls parsing, not authentication. */
export function validateUdpDatagramMode(value: unknown): UdpDatagramMode {
  if (value === "compat" || value === "frame-only") return value;
  throw new Error('udpDatagramMode must be "compat" or "frame-only"');
}

/**
 * Encode a single MTUDP frame. The selected CA.exe sender 0x00693100 checksums
 * [length, ...inner]. The old server format checksums inner only; it remains
 * the default to avoid silently changing existing callers. Select "client"
 * when constructing a frame for the reviewed client path.
 */
export function encodeMtUdpFrame(inner: Uint8Array, mode: MtUdpChecksumMode = "legacy"): Uint8Array {
  if (inner.length > MAX_MTUDP_INNER_BYTES) {
    throw new RangeError(`MTUDP inner payload exceeds ${MAX_MTUDP_INNER_BYTES} bytes`);
  }
  const out = new Uint8Array(inner.length + 2);
  out[0] = inner.length + 1;
  out.set(inner, 1);
  const crcInput = mode === "client" ? out.subarray(0, -1) : inner;
  out[out.length - 1] = crc8BnB(crcInput, 0);
  return out;
}

/**
 * Validate one complete frame (not multiple frames in one datagram).
 * Default accepts both the reviewed client checksum and legacy server format;
 * specify a mode to require one. CRC-8 does not authenticate the sender.
 */
export function decodeMtUdpFrame(
  datagram: Uint8Array,
  mode: MtUdpChecksumMode | "either" = "either",
): Uint8Array | null {
  if (datagram.length < 2 || datagram[0] !== datagram.length - 1) return null;
  const inner = datagram.subarray(1, datagram.length - 1);
  const expectedCrc = datagram[datagram.length - 1]!;
  const clientValid = mode !== "legacy" && crc8BnB(datagram.subarray(0, -1), 0) === expectedCrc;
  const legacyValid = mode !== "client" && crc8BnB(inner, 0) === expectedCrc;
  return clientValid || legacyValid ? inner : null;
}


/**
 * Classification is based only on wire shape, not identity or trust. Views
 * point into the caller's bytes. The legacy raw formats overlap with malformed
 * MTUDP frames; a failed CRC alone cannot distinguish them.
 */
export type UdpDatagram =
  | { kind: "mtudp"; inner: Uint8Array }
  | { kind: "legacy-relay"; sourceUid: number; destinationUid: number; inner: Uint8Array }
  | { kind: "legacy-bind"; uid: number }
  | { kind: "legacy-raw-relay"; uid: number };

/**
 * In compat mode, preserve the server's existing precedence: complete MTUDP
 * frame, 8-byte legacy relay header plus complete frame, then raw bind / relay.
 * In frame-only mode, skip both fallbacks. Either checksum is still accepted.
 * A legacy-shaped datagram that is also a valid frame is classified as a frame.
 * Returns null for unsupported shapes. CRC validation applies only to frames.
 */
export function classifyUdpDatagram(
  datagram: Uint8Array,
  mode: UdpDatagramMode = DEFAULT_UDP_DATAGRAM_MODE,
): UdpDatagram | null {
  if (datagram.length < 2) return null;
  const inner = decodeMtUdpFrame(datagram);
  if (inner !== null) return { kind: "mtudp", inner };
  if (mode === "frame-only") return null;

  if (datagram.length >= 10) {
    const relayInner = decodeMtUdpFrame(datagram.subarray(8));
    if (relayInner !== null) {
      const view = new DataView(datagram.buffer, datagram.byteOffset, datagram.byteLength);
      return {
        kind: "legacy-relay",
        sourceUid: view.getUint32(0, false),
        destinationUid: view.getUint32(4, false),
        inner: relayInner,
      };
    }
  }

  if (datagram.length >= 5 && (datagram[0] === 2 || datagram[0] === 5)) {
    const uid = new DataView(datagram.buffer, datagram.byteOffset, datagram.byteLength).getUint32(1, true);
    return datagram[0] === 2 ? { kind: "legacy-bind", uid } : { kind: "legacy-raw-relay", uid };
  }
  return null;
}
