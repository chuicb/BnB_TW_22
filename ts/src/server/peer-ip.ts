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
    else if (first >= 0) {
      // Several colons: either a bare IPv6 literal (leave it) or an *unbracketed* IPv6
      // `host:port`. The latter is what `${remoteAddress}:${remotePort}` produced before
      // `peerAddr` existed, and it cannot be parsed in general -- `::1:51840` could be address
      // `::1` port 51840 or address `::1:51840` with no port. The trailing group settles it:
      // a decimal port is 1..5 digits, and a valid IPv6 trailing group may be 1..4 hex digits,
      // so a 5-digit tail is unambiguously a port and a tail containing a-f or a `%` is not.
      // Ambiguous 1..4 digit tails are left alone, which is the conservative choice: returning
      // the string unchanged is what the bug did, and it fails *closed* (no attribution) rather
      // than silently attributing to the wrong host.
      // The tail is the port, which is all digits; the host before it may end in an
      // IPv4-mapped group (`::ffff:10.0.0.1`), so "all digits" is the discriminator, not
      // "no dots". Five digits is the smallest unambiguous length.
      const tail = /^(.*):(\d{5})$/.exec(ip);
      if (tail !== null) ip = tail[1]!;
    }
  }
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  return mapped === null ? ip.toLowerCase() : mapped[1]!;
}

/**
 * Join a host and port into the `peer` string a `Session` carries.
 *
 * The naive `` `${host}:${port}` `` is ambiguous for IPv6, and **Bun hands us the bare form**:
 * a dual-stack listener reports `remoteAddress` as `::1`, not `[::1]`, so concatenating produces
 * `::1:51840` -- which cannot be parsed back, because "last colon" is inside the address and
 * "first colon" is too. `normalizePeerIp` then returns the string unchanged, `member.peerIp`
 * never equals a datagram's source address, and every attribution path fails on its first
 * comparison: the relay goes silent for those peers with no drop log and no error (§137.6 shape,
 * but this time caused by the producer rather than the parser).
 *
 * Bracketing is the only join that survives the round trip, and it is what the platform's own
 * `getpeername` would have shown if it did not strip them.
 *
 * The percent-encoded zone id (`fe80::1%eth0`) is left inside the brackets; it is part of the
 * address literal and `normalizePeerIp` keeps it.
 */
export function peerAddr(host: string, port: number): string {
  return host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
}
