/**
 * The relay decides "same player" by comparing IP addresses, and it gets those addresses from
 * two places that do not have to agree on how to write them: the TCP session's remote address
 * (`[::1]:50000`) and the source field of each UDP datagram (`::1`). Every attribution path
 * starts with that comparison, so if it never succeeds the relay goes silent -- no drops, no
 * errors, nothing forwarded (§137.6).
 */
import { describe, expect, test } from 'bun:test';
import { normalizePeerIp } from '../src/server/peer-ip.ts';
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

  test('one host written two ways still compares equal through the normaliser', () => {
    // The mixed-stack case that motivated all of this: TCP says ::1, the datagram says 127.0.0.1.
    // These are different hosts and must NOT collapse -- recorded so a future "simplification"
    // to "strip everything and compare prefixes" is visibly wrong.
    expect(normalizePeerIp('[::1]:1')).not.toBe(normalizePeerIp('127.0.0.1:1'));
    expect(normalizePeerIp('[::ffff:127.0.0.1]:1')).toBe(normalizePeerIp('127.0.0.1:1'));
  });
});
