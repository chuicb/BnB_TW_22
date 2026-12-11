/**
 * IPv4 encoding for the wire.
 *
 * Two different conventions appear in this protocol for the same address, and mixing them
 * up is silent: the client simply dials the wrong host or punches a stranger's address.
 *
 *  * `ipToWireU32` -- the dotted quad read in order (10.20.30.40 -> 0x0A141E28). Used where
 *    the reference takes an `inet_aton` dword and byte-swaps it with htonl before sending,
 *    i.e. S->C 7 and the relay address in S->C 135.
 *  * `ipToNetworkU32` -- the plain network-order value (10.20.30.40 -> 0x281E140A). Used for
 *    the S->C 135 candidate table, whose values are handed to sub_693B50 with no htonl.
 *
 * `PacketWriter.u32` writes big-endian, so the *value* decides the bytes on the wire.
 */

/** Address in `ipToWireU32` (reading-order) form. */
export function ipToWireU32(ip: string): number {
  const [a, b, c, d] = partsOf(ip);
  return ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
}

/** Address in network-order form, matching `struct.unpack(">I", inet_aton(ip))`. */
export function ipToNetworkU32(ip: string): number {
  const [a, b, c, d] = partsOf(ip);
  return ((d << 24) | (c << 16) | (b << 8) | a) >>> 0;
}

/**
 * True when `ip` is a dotted-quad IPv4 literal, i.e. something the 4-byte wire fields can hold.
 *
 * Not a general address validator: it answers exactly the question `ipToNetworkU32` needs, so a
 * caller that must reject IPv6 can ask before it throws mid-packet.
 */
export function isIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (p === '' || !/^\d{1,3}$/.test(p)) return false;
    const n = Number.parseInt(p, 10);
    return n >= 0 && n <= 255;
  });
}

function partsOf(ip: string): [number, number, number, number] {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    throw new Error(`invalid IPv4 address: ${ip}`);
  }
  return parts as [number, number, number, number];
}
