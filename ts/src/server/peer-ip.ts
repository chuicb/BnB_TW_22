/**
 * One normal form for a peer address.
 *
 * This server hears the same peer from two independent sources that do not have to agree on
 * how to write the address: the TCP session's remote address, and the source field of each UDP
 * datagram. The relay's whole attribution model is "same player == same IP" (a player's TCP
 * port and UDP port differ, and a NAT may rewrite them independently), so the two sides must
 * be reduced to a comparable form *before* they meet.
 *
 * Two mitigations, both of which are silent when missing -- the comparison simply never
 * succeeds and nothing is logged as dropped, because nothing was ever attributed:
 *
 *   * **brackets.** `[::1]:50000` carries the address in brackets; the UDP source does not.
 *   * **IPv4-mapped IPv6.** A dual-stack listener may report `::ffff:127.0.0.1` while the
 *     datagram arrives from `127.0.0.1`, or the reverse. They are the same host.
 *
 * `emu_server.py` never has this problem: `StreamWriter.get_extra_info('peername')` and
 * `DatagramProtocol`'s `addr` both come from the kernel as `(host, port)` with an unbracketed
 * host. The normalisation exists only because the TS side assembles the string itself (§137.6).
 */

/** Strip brackets and an optional `host:port` suffix; collapse IPv4-mapped IPv6 to IPv4. */
export function normalizePeerIp(address: string): string {
  let ip = address;
  if (ip.startsWith('[')) {
    const close = ip.indexOf(']');
    if (close > 0) ip = ip.slice(1, close);
  } else {
    const first = ip.indexOf(':');
    // Exactly one colon can only be an IPv4 `host:port`; a bare IPv6 literal has several.
    if (first >= 0 && first === ip.lastIndexOf(':')) ip = ip.slice(0, first);
  }
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  return mapped === null ? ip.toLowerCase() : mapped[1]!;
}
