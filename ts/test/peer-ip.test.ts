/**
 * The relay decides "same player" by comparing IP addresses, and it gets those addresses from
 * two places that do not have to agree on how to write them: the TCP session's remote address
 * (`[::1]:50000`) and the source field of each UDP datagram (`::1`). Every attribution path
 * starts with that comparison, so if it never succeeds the relay goes silent -- no drops, no
 * errors, nothing forwarded (§137.6).
 */
import { describe, expect, test } from 'bun:test';
import { normalizePeerIp, peerAddr } from '../src/server/peer-ip.ts';
import { Session } from '../src/server/session.ts';

describe('peer address normalisation', () => {
  test('IPv4 host:port keeps only the host', () => {
    expect(normalizePeerIp('10.20.30.40:50000')).toBe('10.20.30.40');
    expect(normalizePeerIp('127.0.0.1:1')).toBe('127.0.0.1');
  });

  test('a bracketed address loses its brackets', () => {
    expect(normalizePeerIp('[::1]:50000')).toBe('::1');
    expect(normalizePeerIp('[2001:db8::1]:50000')).toBe('2001:db8::1');
    expect(normalizePeerIp('[::1]')).toBe('::1');
  });

  test('a bare IPv6 literal is not mistaken for host:port', () => {
    // Chopping at the last colon would turn `2001:db8::1` into `2001:db8:`, which matches
    // nothing. A bare IPv6 address has more than one colon and no port.
    expect(normalizePeerIp('::1')).toBe('::1');
    expect(normalizePeerIp('2001:db8::1')).toBe('2001:db8::1');
    expect(normalizePeerIp('fe80::1%eth0')).toBe('fe80::1%eth0');
  });

  test('IPv4-mapped IPv6 collapses to plain IPv4', () => {
    // A dual-stack listener may report either form for the same host; they must compare equal.
    expect(normalizePeerIp('::ffff:127.0.0.1')).toBe('127.0.0.1');
    expect(normalizePeerIp('[::ffff:10.20.30.40]:1234')).toBe('10.20.30.40');
    expect(normalizePeerIp('::FFFF:10.20.30.40')).toBe('10.20.30.40');
  });

  test('a session and a datagram for the same host normalise to the same string', () => {
    // The property the relay actually depends on, stated directly. Every pair here is one
    // host as the two sources may legitimately report it.
    const pairs: Array<[string, string]> = [
      ['127.0.0.1:50000', '127.0.0.1'],
      ['[::1]:50000', '::1'],
      ['[::ffff:127.0.0.1]:50000', '127.0.0.1'],
      ['[::ffff:10.20.30.40]:50000', '10.20.30.40'],
      ['10.20.30.40:99', '10.20.30.40'],
      ['[2001:db8::1]:99', '2001:db8::1'],
    ];
    for (const [peer, datagramSource] of pairs) {
      expect({ peer, ip: new Session('channel', peer).peerIp }).toEqual({
        peer,
        ip: normalizePeerIp(datagramSource),
      });
    }
  });

  /**
   * The producer end: `peerAddr` is what `tcp.ts` builds a Session's `peer` from.
   *
   * Bun reports `remoteAddress` as a **bare** IPv6 literal (`::1`, not `[::1]`), which this test
   * pins by asserting the join, so a future "the platform brackets it for us" assumption fails
   * loudly. Concatenating `host:port` directly produced `::1:51840`, which cannot be parsed:
   * last colon is inside the address, first colon is too. `normalizePeerIp` returned it
   * unchanged, `member.peerIp` matched no datagram source, and every attribution path failed at
   * its first comparison -- the relay went silent for dual-stack peers with no log line.
   *
   * The round trip is the property that matters, so each case asserts it directly rather than
   * asserting the bracketed string.
   */
  test('a host and port round-trip through peerAddr for every address family', () => {
    // Both an already-folded and an upper-case literal, because asserting `host.toLowerCase()`
    // against a list where every element is already lower case is a comparison that cannot
    // fail -- it was, and dropping `.toLowerCase()` from the implementation left it green.
    for (const host of ['10.0.0.1', '::1', '2001:db8::5', 'fe80::1%eth0', '2001:DB8::9']) {
      const peer = peerAddr(host, 51840);
      expect({ host, ip: normalizePeerIp(peer) }).toEqual({ host, ip: host.toLowerCase() });
    }
    // The IPv4-mapped form collapses on the way out, which is the documented behaviour: the
    // datagram from the same host arrives as plain IPv4.
    expect(normalizePeerIp(peerAddr('::ffff:10.20.30.40', 1234))).toBe('10.20.30.40');
  });

  test('two spellings of the same address normalise to one form', () => {
    // The whole attribution model is "same player == same IP", so an address that reaches the
    // relay in two different spellings must reduce to one string or the comparison silently
    // never succeeds -- no drop log, because nothing was ever attributed.
    //
    // Hex case is the spelling that actually varies: IPv6 literals are case-insensitive and a
    // peer's TCP session and its UDP source need not agree. Dropping `.toLowerCase()` from
    // `normalizePeerIp` left all 881 tests green, because the existing round-trip test asserts
    // `host.toLowerCase()` against a list of hosts that are *already* lowercase -- a comparison
    // that cannot fail.
    expect(normalizePeerIp('[2001:DB8::5]:1')).toBe(normalizePeerIp('2001:db8::5'));
    expect(normalizePeerIp('[2001:DB8::5]:1')).toBe('2001:db8::5');
    expect(normalizePeerIp('2001:DB8::5')).toBe('2001:db8::5');
    // The zone id is part of the literal and is folded with it.
    expect(normalizePeerIp('FE80::1%ETH0')).toBe('fe80::1%eth0');
    // The round trip the producer promises, for a host that is not already folded.
    expect(normalizePeerIp(peerAddr('2001:DB8::5', 51840))).toBe('2001:db8::5');
  });

  test('an unbracketed IPv6 host:port is still recovered where it is unambiguous', () => {
    // Defence in depth for any `peer` string built before `peerAddr` existed. It cannot be
    // parsed in general -- a 1..4 digit tail could be an IPv6 group -- so only the unambiguous
    // shape (a 5-digit port) is recovered, and anything else fails *closed* rather than
    // attributing to the wrong host.
    expect(normalizePeerIp('::1:51840')).toBe('::1');
    expect(normalizePeerIp('2001:db8::5:51840')).toBe('2001:db8::5');
    expect(normalizePeerIp('::ffff:10.20.30.40:51840')).toBe('10.20.30.40');
    // Ambiguous tails are left alone on purpose: this is the fail-closed case.
    expect(normalizePeerIp('::1:1234')).toBe('::1:1234');
    expect(normalizePeerIp('2001:db8::beef')).toBe('2001:db8::beef');
  });

  test('one host written two ways still compares equal through the normaliser', () => {
    // The mixed-stack case that motivated all of this: TCP says ::1, the datagram says 127.0.0.1.
    // These are different hosts and must NOT collapse -- recorded so a future "simplification"
    // to "strip everything and compare prefixes" is visibly wrong.
    expect(normalizePeerIp('[::1]:1')).not.toBe(normalizePeerIp('127.0.0.1:1'));
    expect(normalizePeerIp('[::ffff:127.0.0.1]:1')).toBe(normalizePeerIp('127.0.0.1:1'));
  });
});
