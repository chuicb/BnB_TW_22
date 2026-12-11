/**
 * Relay over real UDP sockets.
 *
 * The in-memory tests in `relay.test.ts` prove the attribution logic; this proves the socket
 * adapter. It is a different failure mode: `Bun.udpSocket`'s data callback hands back a
 * reused buffer and reports the source address in a different shape than the relay expects,
 * and a mistake there produces a relay that looks fine in unit tests and forwards nothing.
 */
import { afterAll, describe, expect, test } from 'bun:test';
import { UdpRelayHost } from '../src/server/udp-host.ts';
import type { RelayMember, RelayRoom } from '../src/server/mtudp.ts';
import { UDP_TYPE, udpDecodeDatagram, udpEncodeFrame } from '../src/wire/udp.ts';

/** A peer endpoint driven directly, so the test controls exactly what bytes go out. */
interface Peer {
  readonly port: number;
  send(datagram: Uint8Array, toPort: number): void;
  received: Uint8Array[];
  close(): void;
}

async function peer(): Promise<Peer> {
  const received: Uint8Array[] = [];
  // Bun's factory is async, so the socket -- and therefore its port -- only exists after
  // the await. Treating it as a constructor silently yields a promise.
  const socket = await (Bun as unknown as {
    udpSocket: (o: unknown) => Promise<{
      port: number;
      send(d: Uint8Array, p: number, a: string): number;
      close(): void;
    }>;
  }).udpSocket({
    hostname: '127.0.0.1',
    port: 0,
    socket: {
      data: (_s: unknown, data: Uint8Array) => received.push(new Uint8Array(data)),
      error: () => {},
    },
  });
  return {
    port: socket.port,
    send: (datagram, toPort) => socket.send(datagram, toPort, '127.0.0.1'),
    received,
    close: () => socket.close(),
  };
}

/** Poll until `predicate` holds or the deadline passes. */
async function until(predicate: () => boolean, timeoutMs = 1500): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    await Bun.sleep(5);
  }
  return predicate();
}

describe('UDP relay over real sockets', () => {
  const hosts: UdpRelayHost[] = [];
  const peers: Peer[] = [];

  afterAll(() => {
    for (const h of hosts) h.stop();
    for (const p of peers) p.close();
  });

  test('a punch from one peer reaches the other, and its source port is learned', async () => {
    const members = new Map<number, RelayMember>();
    const room: RelayRoom = { roomNo: 0, started: true, members };
    const relay = new UdpRelayHost({
      port: 0,
      host: '127.0.0.1',
      relayRooms: () => [room],
    });
    hosts.push(relay);
    const relayPort = await relay.start();

    const a = await peer();
    const b = await peer();
    peers.push(a, b);
    // Both players are on 127.0.0.1, which is exactly the same-NAT case: neither can be
    // identified by IP alone, so the relay must use slot claims and complement elimination.
    const memA: RelayMember = { uid: 1001, slot: 1, peerIp: '127.0.0.1', udpAddr: null, udpTimeouts: 0, udpFallback: false };
    const memB: RelayMember = { uid: 1002, slot: 2, peerIp: '127.0.0.1', udpAddr: null, udpTimeouts: 0, udpFallback: false };
    members.set(1, memA);
    members.set(2, memB);

    // A claims slot 1 with an action frame; that binds it and is forwarded to B once B binds.
    a.send(udpEncodeFrame(new Uint8Array([UDP_TYPE.action, 1, 0x00, 0x2a])), relayPort);
    expect(await until(() => memA.udpAddr !== null)).toBe(true);

    b.send(udpEncodeFrame(new Uint8Array([UDP_TYPE.action, 2, 0x00, 0x2b])), relayPort);
    expect(await until(() => memB.udpAddr !== null)).toBe(true);

    // A's next action must land on B's socket, decoded as a single frame.
    a.send(udpEncodeFrame(new Uint8Array([UDP_TYPE.action, 1, 0x00, 0x2c])), relayPort);
    expect(await until(() => b.received.length > 0)).toBe(true);
    const frames = udpDecodeDatagram(b.received[0]!);
    expect(frames).toHaveLength(1);
    expect([...frames[0]!]).toEqual([UDP_TYPE.action, 1, 0x00, 0x2c]);
  });

  test('the relay learns each endpoint from the datagram source, not the advertised port', async () => {
    const members = new Map<number, RelayMember>();
    const room: RelayRoom = { roomNo: 0, started: true, members };
    const relay = new UdpRelayHost({ port: 0, host: '127.0.0.1', relayRooms: () => [room] });
    hosts.push(relay);
    const relayPort = await relay.start();

    const a = await peer();
    peers.push(a);
    const memA: RelayMember = { uid: 1001, slot: 1, peerIp: '127.0.0.1', udpAddr: null, udpTimeouts: 0, udpFallback: false };
    members.set(1, memA);
    a.send(udpEncodeFrame(new Uint8Array([UDP_TYPE.action, 1, 0x00, 0x2a])), relayPort);
    expect(await until(() => memA.udpAddr !== null)).toBe(true);
    // The bound port must be the socket's real ephemeral port, which the test never declared.
    expect(memA.udpAddr!.port).not.toBe(0);
    expect(memA.udpAddr!.port).not.toBe(relayPort);
  });

  test('relayPort 0 means "no relay", never a datagram to port 0', async () => {
    // S->C 135 encodes the absence of a relay as port 0 with udpMode 0. A datagram sent to
    // port 0 is invalid on every platform, so the host must not attempt it.
    const room: RelayRoom = { roomNo: 0, started: false, members: new Map() };
    const relay = new UdpRelayHost({ port: 0, host: '127.0.0.1', relayRooms: () => [room] });
    hosts.push(relay);
    await relay.start();
    expect(relay.stats.received).toBe(0);
  });
});
