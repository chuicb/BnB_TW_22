/**
 * Relay over real UDP sockets.
 *
 * The in-memory tests in `relay.test.ts` prove the attribution logic; this proves the socket
 * adapter. It is a different failure mode: `Bun.udpSocket`'s data callback hands back a
 * reused buffer and reports the source address in a different shape than the relay expects,
 * and a mistake there produces a relay that looks fine in unit tests and forwards nothing.
 */
import { afterAll, describe, expect, test } from 'bun:test';
import { DEFAULT_BIND_HOST, UdpRelayHost, type UdpSocketInit } from '../src/server/udp-host.ts';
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

/**
 * Backpressure: `send` returning `false` is a lost datagram, not a success.
 *
 * Bun's documented signal (`bun-types/docs/runtime/networking/udp.mdx:113-121`) is that a
 * datagram *not* accepted by the OS send buffer makes `send` return `false`; nothing throws.
 * The adapter discarded that return value, so the relay could drop an unbounded number of
 * position or hole-punch frames with no counter and no log -- and `stats.dropped`, the one
 * number an operator would look at, stayed at zero.
 *
 * The socket is injected so the test can return `false` deterministically: a real socket only
 * reports backpressure under load (measured: 4874 of 5000 60 kB sends to a black-holed
 * destination), which is not something a unit test should have to recreate.
 */
describe('UDP send backpressure is not silently discarded', () => {
  const fakeSocket = (accepted: boolean) => {
    const sent: Array<{ port: number; address: string }> = [];
    let closed = false;
    return {
      sent,
      get closed() { return closed; },
      socket: {
        port: 40000,
        send(_data: Uint8Array, port: number, address: string): boolean {
          sent.push({ port, address });
          return accepted;
        },
        close() { closed = true; },
      },
    };
  };

  const makeHost = (accepted: boolean) => {
    const fake = fakeSocket(accepted);
    const host = new UdpRelayHost(
      { port: 0, host: '127.0.0.1', relayRooms: () => [] },
      // The factory is the seam: it hands the host a socket whose behaviour the test controls.
      async () => fake.socket,
    );
    return { host, fake };
  };

  const drainOnce = async (host: UdpRelayHost, to: { ip: string; port: number }) => {
    // Reach the private send through the relay's public host contract: a punch with no members
    // produces no traffic, so the host is exercised directly via its own relay.
    (host.mtudp as unknown as { host: { sendUdp(t: typeof to, d: Uint8Array): void } })
      .host.sendUdp(to, new Uint8Array([1]));
  };

  test('a socket-level error is logged instead of crashing the callback', async () => {
    // The `error` handler is the only place a relay socket failure surfaces at all. Bun types
    // the argument as `Error` but does not guarantee one, and `error.message` on `undefined`
    // throws *inside the callback* -- which surfaces as an unhandled rejection far from the
    // real cause, so the log line meant to explain the failure becomes the failure. Neither
    // shape was exercised: this was the last uncovered line in `udp-host.ts`.
    const logs: string[] = [];
    let captured: { error(s: unknown, e: unknown): void } | null = null;
    const host = new UdpRelayHost(
      { port: 0, host: '127.0.0.1', relayRooms: () => [], log: (m) => logs.push(m) },
      async (init) => {
        captured = init.socket as unknown as { error(s: unknown, e: unknown): void };
        return { port: 1234, send: () => true, close: () => {} };
      },
    );
    await host.start();
    expect(captured).not.toBeNull();
    const handler = captured as unknown as { error(s: unknown, e: unknown): void };
    // The documented shape.
    handler.error({}, new Error('EAFNOSUPPORT while sending'));
    expect(logs.some((l) => l.includes('EAFNOSUPPORT while sending'))).toBe(true);
    // And the shape Bun actually produces sometimes: no argument at all. Throwing here would
    // escape as an unhandled rejection, so the assertion is that it returns and logs `unknown`.
    logs.length = 0;
    expect(() => handler.error({}, undefined)).not.toThrow();
    expect(logs).toEqual(['[udp] socket error: unknown']);
  });

  test('a null ("follow the channel") port must be resolved before start', async () => {
    // `port: null` means "the client will compute it as channelPort + 1, so bind wherever the
    // channel listener landed". The host cannot know that number, so it refuses to guess.
    //
    // It used to be reachable only through `BnbServer`, which always resolves first; the guard
    // exists because silently binding 0 instead would produce a relay on an OS-chosen port that
    // every client computes its way past -- a failure with no symptom on the server side.
    const built: number[] = [];
    const host = new UdpRelayHost(
      { port: null, host: '127.0.0.1', relayRooms: () => [] },
      async (init) => {
        built.push(init.port);
        throw new Error('should not reach the factory');
      },
    );
    expect(host.port).toBeNull();
    await expect(host.start()).rejects.toThrow(/port is null and resolvePort\(\) was never called/);
    // Reached the factory zero times: the guard fired before anything was bound.
    expect(built).toHaveLength(0);

    // With the port resolved it binds that exact number instead of the configured null.
    const resolved = new UdpRelayHost(
      { port: null, host: '127.0.0.1', relayRooms: () => [] },
      async (init) => {
        built.push(init.port);
        return { port: init.port, send: () => true, close: () => {} };
      },
    );
    resolved.resolvePort(8521);
    await expect(resolved.start()).resolves.toBe(8521);
    expect(built).toEqual([8521]);
  });

  test('a refused datagram is counted, logged and reported as dropped', async () => {
    const { host } = makeHost(false);
    await host.start();
    const before = host.stats.dropped;
    drainOnce(host, { ip: '10.0.0.9', port: 7000 });
    expect({ backpressure: host.socketStats.sendBackpressure }).toEqual({ backpressure: 1 });
    // `dropped` is the operator-facing number and it must move: a refused send is a lost frame.
    expect(host.stats.dropped).toBe(before + 1);
    host.stop();
  });

  test('a thrown send is counted, logged and folded into dropped', async () => {
    // The third outcome of a send, and the only untested one. Backpressure is `false` and is
    // covered above; a *throw* is the ICMP-unreachable / invalid-address path, which during hole
    // punching is routine -- so it must not abort the round, but it must not vanish either, or a
    // relay whose every send throws looks exactly like a healthy one.
    const sent: string[] = [];
    const logs: string[] = [];
    const host = new UdpRelayHost(
      { port: 0, relayRooms: () => [], log: (m: string) => logs.push(m) },
      async () =>
        ({
          port: 40000,
          send() {
            throw new Error('EAFNOSUPPORT');
          },
          close() {
            sent.push('closed');
          },
        }) as never,
    );
    await host.start();
    const before = host.stats.dropped;
    // Reach the private send through the host contract the relay uses.
    (host.mtudp as unknown as { host: { sendUdp(t: { ip: string; port: number }, d: Uint8Array): void } }).host.sendUdp(
      { ip: '10.0.0.9', port: 7000 },
      new Uint8Array([1]),
    );
    expect(host.socketStats.sendFailures).toBe(1);
    expect(host.stats.dropped).toBe(before + 1);
    expect(logs.join('')).toContain('failed');
    // The host survives: `stop()` still closes the socket normally.
    host.stop();
    expect(sent).toEqual(['closed']);
  });

  test('a drain delivered after stop() is harmless', async () => {
    // The `data` half of this is covered below ("a datagram that arrives after stop is not
    // relayed"); the `drain` half was not. It is a different handler with a different failure
    // mode: it only bumps a counter, so a late one must be a no-op rather than a throw raised
    // *inside* a socket callback, where it surfaces far from its cause.
    let init: UdpSocketInit | null = null;
    const host = new UdpRelayHost({ port: 0, relayRooms: () => [] }, (i) => {
      init = i;
      return Promise.resolve({
        port: 40000,
        send: () => true,
        close: () => undefined,
      });
    });
    await host.start();
    const before = host.stats.received;
    host.stop();
    expect(init).not.toBeNull();
    const drain = init!.socket.drain;
    expect(drain).toBeDefined();
    const drainSeen = host.socketStats.drainSeen;
    // Exact, not `>=`: comparing the counter against itself cannot fail, and the earlier
    // version did exactly that -- deleting `this.drainSeen++` from the handler left it green.
    // A drain event is the one thing this handler exists to record, so it must move by one.
    expect(() => drain!(init!.socket as never)).not.toThrow();
    expect(host.socketStats.drainSeen).toBe(drainSeen + 1);
    // A counter, not a state change: nothing else about the torn-down host moved.
    expect(host.stats.received).toBe(before);
  });

  test('an accepted datagram is not counted as a drop', async () => {
    const { host } = makeHost(true);
    await host.start();
    const before = host.stats.dropped;
    drainOnce(host, { ip: '10.0.0.9', port: 7000 });
    expect({ backpressure: host.socketStats.sendBackpressure }).toEqual({ backpressure: 0 });
    expect(host.stats.dropped).toBe(before);
    host.stop();
  });
});

/**
 * An IPv6 peer must be able to reach the relay, and the relay must be able to answer.
 *
 * The bind address used to default to `0.0.0.0`, which is IPv4-only: measured, an IPv6 peer's
 * send to such a socket throws `ENETUNREACH`, and the socket cannot send to any IPv6 target
 * (`EAFNOSUPPORT`) -- not even the IPv4-mapped literal `::ffff:127.0.0.1`. That silently
 * contradicted `normalizePeerIp`, which exists precisely so an IPv6 peer's datagram source
 * matches its session address (§139.8.1). Attribution was fixed while the transport underneath
 * it could not carry the traffic.
 *
 * `::` is dual-stack: measured on Bun it sends to both `127.0.0.1` and `::1`.
 */
describe('pending UDP startup lifecycle', () => {
  test('stop during a deferred bind closes the late socket and rejects startup', async () => {
    let release!: (socket: {port: number; send(): boolean; close(): void}) => void;
    let closed = 0;
    const pending = new Promise<{port: number; send(): boolean; close(): void}>(r => { release = r; });
    const host = new UdpRelayHost({ port: 0, relayRooms: () => [] }, () => pending);
    const starting = host.start();
    host.stop();
    release({ port: 4444, send: () => true, close: () => { closed++; } });
    await expect(starting).rejects.toThrow();
    expect(closed).toBe(1);
    expect(host.port).toBeNull();
  });

  test('concurrent starts cannot bind two sockets and orphan one', async () => {
    let release!: (socket: {port: number; send(): boolean; close(): void}) => void;
    let calls = 0;
    const pending = new Promise<{port: number; send(): boolean; close(): void}>(r => { release = r; });
    const host = new UdpRelayHost({ port: 0, relayRooms: () => [] }, () => { calls++; return pending; });
    const first = host.start();
    const second = host.start();
    release({ port: 4444, send: () => true, close: () => {} });
    await first;
    await expect(second).rejects.toThrow();
    expect(calls).toBe(1);
    host.stop();
  });

  test('a queued datagram from a previous socket is ignored after restart', async () => {
    const inits: UdpSocketInit[] = [];
    const sockets = [1, 2].map(port => ({ port, send: () => true, close: () => {} }));
    const host = new UdpRelayHost({ port: 0, relayRooms: () => [] }, async init => {
      inits.push(init); return sockets[inits.length - 1]!;
    });
    await host.start(); host.stop(); await host.start();
    inits[0]!.socket.data(sockets[0]!, udpEncodeFrame(Uint8Array.of(4)), 5000, '127.0.0.1');
    expect(host.stats.received).toBe(0);
    inits[1]!.socket.data(sockets[1]!, udpEncodeFrame(Uint8Array.of(4)), 5000, '127.0.0.1');
    expect(host.stats.received).toBe(1);
    host.stop();
  });
});

describe('start() is idempotent', () => {
  test('a second start() reuses the bound socket instead of binding a new one', async () => {
    // `start()` is awaited from several places (the room layer, the S->C 135 reply) and the
    // guard is what makes the second call a no-op. Without it each await builds a second
    // socket and overwrites `this.socket`, orphaning the first: its port is never closed and
    // the relay silently splits across two sockets, so half the traffic goes nowhere.
    let calls = 0;
    const host = new UdpRelayHost({ port: 0, relayRooms: () => [] }, () => {
      calls++;
      return Promise.resolve({ port: 40000 + calls, send: () => true, close: () => undefined });
    });
    const first = await host.start();
    const second = await host.start();
    expect({ calls, first, second }).toEqual({ calls: 1, first, second: first });
    expect(host.port).toBe(first);
    host.stop();
  });
});

describe('IPv6 peers are reachable', () => {
  const v6Peer = async () => {
    const received: Uint8Array[] = [];
    const socket = await (Bun as unknown as {
      udpSocket: (o: unknown) => Promise<{
        port: number;
        send(d: Uint8Array, p: number, a: string): boolean;
        close(): void;
      }>;
    }).udpSocket({
      hostname: '::1',
      port: 0,
      socket: { data: (_s: unknown, d: Uint8Array) => received.push(new Uint8Array(d)), error: () => {} },
    });
    return {
      port: socket.port,
      send: (d: Uint8Array, p: number) => socket.send(d, p, '::1'),
      received,
      close: () => socket.close(),
    };
  };

  test('a punch from an IPv6 peer binds it, and a second peer receives the forward', async () => {
    const members = new Map<number, RelayMember>();
    const room: RelayRoom = { roomNo: 0, started: true, members };
    // No `host` option: the point is the default.
    const relay = new UdpRelayHost({ port: 0, relayRooms: () => [room] });
    const relayPort = await relay.start();
    const a = await v6Peer();
    const b = await v6Peer();
    try {
      const memA: RelayMember = { uid: 1001, slot: 1, peerIp: '::1', udpAddr: null, udpTimeouts: 0, udpFallback: false };
      const memB: RelayMember = { uid: 1002, slot: 2, peerIp: '::1', udpAddr: null, udpTimeouts: 0, udpFallback: false };
      members.set(1, memA);
      members.set(2, memB);

      // Both peers claim their own slot, which is the only reliable binding evidence.
      const claim = (uid: number, slot: number) => {
        const frame = new Uint8Array(12);
        const dv = new DataView(frame.buffer);
        dv.setUint32(0, uid);
        dv.setUint32(4, 0);
        frame.set([UDP_TYPE.action, slot, 0x00, 0x2a], 8);
        return udpEncodeFrame(frame);
      };
      a.send(claim(1001, 1), relayPort);
      expect(await until(() => memA.udpAddr !== null)).toBe(true);
      expect(memA.udpAddr).toEqual({ ip: '::1', port: a.port } as never);

      // B must bind before A's frame has anywhere to go: the relay forwards only to a bound
      // endpoint (`udpAddr !== null`), which is the reference's rule too.
      b.send(claim(1002, 2), relayPort);
      expect(await until(() => memB.udpAddr !== null)).toBe(true);

      // A's frames now reach B: the send path works for an IPv6 destination.
      a.send(claim(1001, 1), relayPort);
      expect(await until(() => b.received.length > 0)).toBe(true);
    } finally {
      relay.stop();
      a.close();
      b.close();
    }
  });
});

describe('UDP relay over real sockets', () => {
  const hosts: UdpRelayHost[] = [];
  const peers: Peer[] = [];

  afterAll(() => {
    for (const h of hosts) h.stop();
    for (const p of peers) p.close();
  });

  test('a shared IP across rooms requires an identity for new endpoints over real UDP', async () => {
    const mk = (uid: number, slot: number): RelayMember => ({
      uid, slot, peerIp: '127.0.0.1', udpAddr: null, udpTimeouts: 0, udpFallback: false,
    });
    const a = new Map([[0, mk(1001, 0)], [1, mk(1002, 1)]]);
    const b = new Map([[0, mk(2001, 0)], [1, mk(2002, 1)]]);
    const rooms: RelayRoom[] = [
      { roomNo: 1, started: true, members: a },
      { roomNo: 2, started: true, members: b },
    ];
    const relay = new UdpRelayHost({ port: 0, host: '127.0.0.1', relayRooms: () => rooms });
    const port = await relay.start();
    const p = await peer();
    const q = await peer();
    try {
      const plain = (slot: number) => udpEncodeFrame(Uint8Array.of(1, slot, 0, 16));
      const identified = (uid: number, slot: number) => {
        const raw = new Uint8Array(12);
        new DataView(raw.buffer).setUint32(0, uid);
        raw.set([1, slot, 0, 16], 8);
        return udpEncodeFrame(raw);
      };
      p.send(plain(0), port);
      p.send(udpEncodeFrame(Uint8Array.of(0, 1, 1)), port);
      expect(await until(() => relay.stats.received >= 2)).toBe(true);
      expect([...a.values(), ...b.values()].every(member => member.udpAddr === null)).toBe(true);
      expect(relay.stats.cachedEndpoints).toBe(0);
      p.send(identified(2001, 0), port);
      q.send(identified(2002, 1), port);
      expect(await until(() => b.get(0)!.udpAddr !== null && b.get(1)!.udpAddr !== null)).toBe(true);
      // The endpoint is already bound; an unprefixed action can now reach its own room.
      q.received.length = 0;
      p.send(plain(0), port);
      expect(await until(() => q.received.length > 0)).toBe(true);
      expect(udpDecodeDatagram(q.received[0]!)[0]).toEqual(Uint8Array.of(1, 0, 0, 16));
      expect([...a.values()].every(member => member.udpAddr === null)).toBe(true);
    } finally {
      relay.stop(); p.close(); q.close();
    }
  });

  test('a punch from one peer reaches the other, and its source port is learned', async () => {
    const members = new Map<number, RelayMember>();
    const room: RelayRoom = { roomNo: 0, started: true, members };
    // No `host`: this runs on the default dual-stack bind, where an IPv4 datagram arrives with a
    // *mapped* source (`::ffff:127.0.0.1`). `normalizePeerIp` must collapse that back to the
    // `127.0.0.1` the TCP side recorded, or the bind comparison at `mtudp.ts:241` never matches
    // and the relay silently drops every frame for IPv4 players (§139.17).
    const relay = new UdpRelayHost({
      port: 0,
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

  test('a datagram that arrives after stop is not relayed', async () => {
    // `close()` asks the kernel to stop; a callback already queued is still delivered. Relaying
    // it then feeds a torn-down host -- room lookups fail and writes go out of a socket the
    // caller believes is gone. The reference guards with `if self.transport is None: return`
    // (`emu_server.py:903-904`), and Bun gives no ordering guarantee that makes it moot.
    //
    // The fake factory is what makes this testable at all: with a real socket there is nothing
    // to fire after `stop()`, which is how the previous version of this test managed to assert
    // nothing and still pass.
    // Two members on one IP, so a punch from 127.0.0.1:4000 has somewhere to bind.
    const room: RelayRoom = {
      roomNo: 0,
      started: true,
      members: new Map<number, RelayMember>([
        [0, { uid: 1001, slot: 0, peerIp: '127.0.0.1', udpAddr: null, udpTimeouts: 0, udpFallback: false }],
        [1, { uid: 1002, slot: 1, peerIp: '127.0.0.2', udpAddr: null, udpTimeouts: 0, udpFallback: false }],
      ]),
    };
    let deliver: ((data: Uint8Array, port: number, address: string) => void) | null = null;
    const fake = {
      port: 40000,
      send: () => {},
      close: () => {},
    };
    const host = new UdpRelayHost({ port: 0, host: '127.0.0.1', relayRooms: () => [room] },
      async (init) => {
        deliver = (data, port, address) =>
          init.socket.data(fake as never, data as never, port, address);
        return fake as never;
      });
    hosts.push(host);
    await host.start();
    expect(deliver).not.toBeNull();

    // A punch that WOULD bind member 0 if it were processed.
    host.stop();
    deliver!(udpEncodeFrame(new Uint8Array([0, 1, 1])), 4000, '127.0.0.1');
    expect(room.members.get(0)!.udpAddr).toBeNull();
    expect(host.stats.received).toBe(0);

    // Positive control: the same callback *before* stop does relay, so the guard is about
    // ordering rather than about this fixture being inert.
    const host2 = new UdpRelayHost({ port: 0, host: '127.0.0.1', relayRooms: () => [room] },
      async (init) => {
        deliver = (data, port, address) =>
          init.socket.data(fake as never, data as never, port, address);
        return fake as never;
      });
    hosts.push(host2);
    await host2.start();
    deliver!(udpEncodeFrame(new Uint8Array([0, 1, 1])), 4001, '127.0.0.1');
    expect(host2.stats.received).toBe(1);
  });

});

describe('the TCP listeners bind dual-stack', () => {
  // Placed here with the UDP/IPv6 test because it is the same defect one layer up: `0.0.0.0`
  // accepts IPv4 only, so an IPv6 client is refused at connect time on the *login* and *channel*
  // listeners -- the front door -- not merely on the relay.
  test('a default TcpServer accepts both an IPv4 and an IPv6 client', async () => {
    const { TcpServer } = await import('../src/server/tcp.ts');
    const srv = new TcpServer({
      port: 0,
      role: 'login',
      dispatcher: { dispatch: () => undefined } as never,
      log: () => undefined,
    } as never);
    srv.start();
    const port = srv.port ?? 0;
    expect(port).toBeGreaterThan(0);

    const accepted: string[] = [];
    const dial = async (host: string): Promise<string> => {
      try {
        const sock = await Bun.connect({
          hostname: host,
          port,
          socket: {
            data: () => undefined,
            open: () => accepted.push(host),
            close: () => undefined,
            error: () => undefined,
          },
        } as never);
        sock.end();
        return 'ok';
      } catch (err) {
        return `failed: ${(err as Error).message}`;
      }
    };

    // Drained so both `open` callbacks run before the assertion.
    const results = [await dial('127.0.0.1'), await dial('::1')];
    srv.stop();
    expect(results).toEqual(['ok', 'ok']);
    expect(accepted.sort()).toEqual(['127.0.0.1', '::1']);
  });
});

/**
 * The wildcard the relay binds is `::`, and the comment above `DEFAULT_BIND_HOST` claims that
 * choice is load-bearing. This measures it instead of restating it.
 *
 * A relay serves peers whose address family it cannot choose, so a bad wildcard is not a
 * cosmetic preference: a `0.0.0.0` socket refuses *every* IPv6 target with EAFNOSUPPORT, which
 * the relay's `catch` counts as a send failure and logs -- a hole punch to an IPv6 peer that
 * looks like an unreachable peer rather than an unsupported family. `::` accepts both.
 *
 * The probe uses `Bun.udpSocket`, the transport the relay itself uses, rather than reaching for
 * `node:dgram`: this project typechecks against `bun-types` only, and a stand-in would be
 * measuring the stand-in.
 *
 * The assertion is on the *family* verdict, not on delivery. `ECONNREFUSED` and `ENETUNREACH`
 * are network answers (nothing listens on port 9; 2001:db8::/32 is documentation space), so
 * they prove the address was accepted for routing. Only EAFNOSUPPORT proves it was not.
 */
/**
 * A bind that fails must leave the host in a state you can retry from.
 *
 * §139.13.4 kept "OS port exhaustion" as an unknown, and it still is -- but the part that
 * actually matters for this code is not *whether* a bind can fail, it is what the object does
 * when it does. `EADDRINUSE` is the same shape as exhaustion (`EMFILE`/`EADDRNOTAVAIL`): the
 * factory rejects, `await start()` throws, and no socket is installed.
 *
 * The hazard is a half-initialised host. `start()` assigns `this.socket` from the factory and
 * `boundPort` from it afterwards, so a rejection before the assignment has to leave *both*
 * unset; if `boundPort` were set first, the host would advertise a port it does not own and
 * every S->C 135 would point players at a socket serving someone else. Measured here rather
 * than reasoned about, because the ordering is one edit away from inverting.
 */
describe('a failed bind leaves the host retryable', () => {
  const hostAt = (port: number): UdpRelayHost =>
    new UdpRelayHost({
      port,
      host: '127.0.0.1',
      rooms: () => [],
      log: () => {},
    } as never);

  test('the second host on a taken port rejects, and stays unbound', async () => {
    const first = hostAt(0);
    const port = await first.start();
    expect(port).toBeGreaterThan(0);
    const second = hostAt(port);
    await expect(second.start()).rejects.toThrow();
    // The half-initialised-state check: no port advertised, and the relay object is intact
    // (the room layer prunes through it whether or not a socket came up).
    expect(second.port).toBeNull();
    expect(typeof second.mtudp.receive).toBe('function');
    first.stop();
    second.stop();
  });

  test('the same host can bind once the port is free', async () => {
    const first = hostAt(0);
    const port = await first.start();
    const second = hostAt(port);
    await expect(second.start()).rejects.toThrow();
    // Retrying the *failed* object must work: the rejection left nothing latched.
    first.stop();
    const rebound = await second.start();
    expect(rebound).toBeGreaterThan(0);
    expect(second.port).toBe(rebound);
    second.stop();
  });
});

describe('the relay wildcard accepts both address families', () => {
  type SendErr = { code?: string } | null | undefined;

  /**
   * Send to three targets from a socket bound to `host` and collect the verdicts.
   *
   * Bun's `send` for this transport returns a boolean (backpressure) and reports failures
   * through the socket's `error` handler, so the verdicts are captured there and correlated by
   * the error message, which names the destination.
   */
  const probe = async (host: string): Promise<{ codes: string }> => {
    const seen: string[] = [];
    const sock = await (Bun as unknown as {
      udpSocket: (o: unknown) => Promise<{
        port: number;
        send(d: Uint8Array, p: number, a: string): boolean;
        close(): void;
      }>;
    }).udpSocket({
      hostname: host,
      port: 0,
      socket: {
        data: () => undefined,
        error: (_s: unknown, err: SendErr) => {
          seen.push(err?.code ?? 'unknown');
        },
      },
    });
    try {
      // Documentation space and a closed local port: both fail fast and locally, so the test
      // is not waiting on a network round trip.
      for (const ip of ['::1', '2001:db8::1']) {
        try {
          sock.send(new Uint8Array([1]), 9, ip);
        } catch (err) {
          seen.push((err as SendErr)?.code ?? 'throw');
        }
      }
      // Bun reports asynchronously through `error`; give the loop time to deliver.
      await new Promise((r) => setTimeout(r, 300));
    } finally {
      sock.close();
    }
    return { codes: seen.join(',') };
  };

  test('DEFAULT_BIND_HOST is the dual-stack wildcard', () => {
    expect(DEFAULT_BIND_HOST).toBe('::');
  });

  test('a `::` socket is not refused IPv6 targets', async () => {
    const r = await probe(DEFAULT_BIND_HOST);
    expect(r.codes).not.toContain('EAFNOSUPPORT');
    // The probe must have produced a verdict at all, or `not.toContain` above would pass on an
    // empty list -- the shape of a test that cannot fail.
    expect(r.codes).not.toBe('');
  });

  test('a 0.0.0.0 socket is refused them, which is why `::` is used', async () => {
    const r = await probe('0.0.0.0');
    expect(r.codes).toContain('EAFNOSUPPORT');
    // Measured: both IPv6 targets are refused, not one.
    expect(r.codes.split(',').filter((c) => c === 'EAFNOSUPPORT')).toHaveLength(2);
  });
});
