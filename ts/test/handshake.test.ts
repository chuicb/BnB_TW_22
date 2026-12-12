/**
 * End-to-end handshake over a real TCP socket.
 *
 * These tests drive the server exactly as the client does: connect, read S->C 0, learn
 * keyA from it, then speak mode 2 upward and mode 3 downward. Nothing is stubbed, so a
 * counter or framing mistake shows up here rather than in a mock.
 */
import { afterEach, describe, expect, test } from 'bun:test';

import { parseFrame, peekFrameLength } from '../src/wire/frame.ts';
import type { DecodedPacket } from '../src/wire/frame.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { SocketCipherState } from '../src/wire/socket-state.ts';
import { LoginDispatcher } from '../src/server/login.ts';
import { ipToWireU32 } from '../src/protocol/ip.ts';
import { TcpServer } from '../src/server/tcp.ts';

/** Minimal client: buffers bytes and yields whole frames. */
class TestClient {
  private buf = new Uint8Array(0);
  private waiters: Array<() => void> = [];
  readonly crypto = new SocketCipherState(false);
  socket: import('bun').Socket<undefined> | null = null;

  static async connect(port: number): Promise<TestClient> {
    const c = new TestClient();
    c.socket = await Bun.connect({
      hostname: '127.0.0.1',
      port,
      socket: {
        data: (_s, chunk) => {
          const merged = new Uint8Array(c.buf.length + chunk.length);
          merged.set(c.buf, 0);
          merged.set(chunk, c.buf.length);
          c.buf = merged;
          for (const w of c.waiters.splice(0)) w();
        },
      },
    });
    return c;
  }

  send(w: PacketWriter): void {
    this.socket!.write(w.build(this.crypto));
  }

  /** Next complete frame in the given direction, or throw on timeout. */
  async next(mode: number, isConnect: boolean, timeoutMs = 2000): Promise<DecodedPacket> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const total = peekFrameLength(this.buf, mode, isConnect);
      if (total !== null && this.buf.length >= total) {
        const frame = this.buf.subarray(0, total);
        this.buf = this.buf.subarray(total);
        return parseFrame(frame, mode, this.crypto, isConnect);
      }
      if (Date.now() > deadline) throw new Error(`timeout waiting for a ${mode}/${isConnect} frame`);
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          const i = this.waiters.indexOf(wake);
          if (i >= 0) this.waiters.splice(i, 1);
          resolve();
        }, Math.max(1, deadline - Date.now()));
        const wake = () => {
          clearTimeout(timer);
          resolve();
        };
        this.waiters.push(wake);
      });
    }
  }

  end(): void {
    this.socket?.end();
  }
}

let server: TcpServer | null = null;

function startServer(overrides: Partial<Parameters<typeof makeDispatcher>[0]> = {}): number {
  server = new TcpServer({
    port: 0,
    hostname: '127.0.0.1',
    role: 'login',
    dispatcher: makeDispatcher(overrides),
  });
  server.start();
  return server.port;
}

function makeDispatcher(overrides: Record<string, unknown>): LoginDispatcher {
  return new LoginDispatcher({
    resources: { payloads: new Map(), versions: new Map() },
    forceResourceSync: false,
    redirectIp: '10.20.30.40',
    redirectPort: 8520,
    channels: [
      { name: 'test1', world: 1, capacity: 12, population: 0 },
      { name: 'test2', world: 2, capacity: 12, population: 0 },
    ],
    ...overrides,
  } as never);
}

afterEach(() => {
  server?.stop();
  server = null;
});

describe('Stage A', () => {
  test('server opens with S->C 0 on the connect channel, mode 0', async () => {
    const client = await TestClient.connect(startServer({}));
    const pkt = await client.next(0, true);
    expect(pkt.opcode).toBe(0);
    expect(pkt.isConnect).toBe(true);
    client.end();
  });

  test('payload is status=0, two zero i16s, keyA, empty string, extFlag=0', async () => {
    const client = await TestClient.connect(startServer({}));
    const pkt = await client.next(0, true);
    const r = new PacketReader(pkt.payload, 0);
    expect(r.u8()).toBe(0);            // status
    expect(r.u16()).toBe(0);           // a3
    expect(r.u16()).toBe(0);           // a4
    const keyA = r.u32();
    expect(keyA).toBeGreaterThanOrEqual(1);
    expect(keyA).toBeLessThanOrEqual(255);
    expect(r.string()).toBe('');
    expect(r.u8()).toBe(0);            // extFlag
    expect(r.remaining).toBe(0);
    client.end();
  });

  test('keyA is random per socket, not a constant', async () => {
    const port = startServer({});
    const seen = new Set<number>();
    for (let i = 0; i < 6; i++) {
      const c = await TestClient.connect(port);
      // Read S->C 0 as a *raw* frame: the client cannot verify the check byte until it has
      // learned keyA from this very frame (sub_699AB0 else-branch), and that learning
      // happens inside parseFrame. c.next() therefore already leaves keyA populated.
      const pkt = await c.next(0, true);
      const r = new PacketReader(pkt.payload, 0);
      r.u8(); r.u16(); r.u16();
      seen.add(r.u32());
      c.end();
    }
    // Six draws from 1..255 colliding is possible but overwhelmingly unlikely; what this
    // really guards is a hardcoded key.
    expect(seen.size).toBeGreaterThan(1);
  });

  test('the client learns keyA from the frame and can then speak mode 2', async () => {
    const client = await TestClient.connect(startServer({}));
    // parseFrame derives keyA from the check byte of this first S->C frame, so by the time
    // next() returns, the client's cipher state is already synced (sub_699AB0).
    const stageA = await client.next(0, true);
    // keyA sits after status(u8) + a3(i16) + a4(i16), so read past those five bytes.
    const r = new PacketReader(stageA.payload, 0);
    r.u8(); r.u16(); r.u16();
    const keyA = r.u32();
    expect(client.crypto.keyA).toBe(keyA);

    client.send(new PacketWriter(0, 2).u32(0).u32(0).u32(0).u32(0));
    const first = await client.next(3, false);
    expect([189, 2, 1, 53]).toContain(first.opcode);
    client.end();
  });
});

describe('Stage B resource exchange', () => {
  test('four replies arrive in the fixed order 189, 2, 1, 53', async () => {
    const client = await TestClient.connect(startServer({}));
    await client.next(0, true);
    client.send(new PacketWriter(0, 2).u32(0).u32(0).u32(0).u32(0));
    const order: number[] = [];
    for (let i = 0; i < 4; i++) order.push((await client.next(3, false)).opcode);
    expect(order).toEqual([189, 2, 1, 53]);
    client.end();
  });

  test('with no payload configured every reply is hasUpdate=0', async () => {
    const client = await TestClient.connect(startServer({}));
    await client.next(0, true);
    client.send(new PacketWriter(0, 2).u32(0).u32(0).u32(0).u32(0));
    for (let i = 0; i < 4; i++) {
      const pkt = await client.next(3, false);
      expect(new PacketReader(pkt.payload, 3).u8()).toBe(0);
      expect(pkt.payload.length).toBe(1);
    }
    client.end();
  });

  test('a mismatched client hash causes hasUpdate=1 with a SmartStream payload', async () => {
    const body = new TextEncoder().encode('resource-bytes');
    const port = startServer({
      resources: { payloads: new Map([[2, body]]), versions: new Map([[2, 0xdeadbeef]]) },
    });
    const client = await TestClient.connect(port);
    await client.next(0, true);
    // Client claims version 0, server has 0xdeadbeef -> update required.
    client.send(new PacketWriter(0, 2).u32(0).u32(0).u32(0).u32(0));
    await client.next(3, false); // 189
    const two = await client.next(3, false);
    expect(two.opcode).toBe(2);
    const r = new PacketReader(two.payload, 3);
    expect(r.u8()).toBe(1);
    expect(new TextDecoder().decode(r.smartstream())).toBe('resource-bytes');
    client.end();
  });

  test('a matching hash suppresses the payload unless force is set', async () => {
    const body = new Uint8Array([1, 2, 3]);
    // Index 1 of the version list corresponds to opcode 2.
    const resources = { payloads: new Map([[2, body]]), versions: new Map([[2, 0x1234]]) };
    const port = startServer({ resources, forceResourceSync: false });
    const client = await TestClient.connect(port);
    await client.next(0, true);
    client.send(new PacketWriter(0, 2).u32(0).u32(0x1234).u32(0).u32(0));
    await client.next(3, false); // 189
    const two = await client.next(3, false);
    expect(new PacketReader(two.payload, 3).u8()).toBe(0);
    expect(two.payload.length).toBe(1);
    client.end();
  });

  test('forceResourceSync sends the payload even when the hash matches', async () => {
    const body = new Uint8Array([9, 9, 9]);
    const resources = { payloads: new Map([[2, body]]), versions: new Map([[2, 0x1234]]) };
    const port = startServer({ resources, forceResourceSync: true });
    const client = await TestClient.connect(port);
    await client.next(0, true);
    client.send(new PacketWriter(0, 2).u32(0).u32(0x1234).u32(0).u32(0));
    await client.next(3, false);
    const two = await client.next(3, false);
    expect(new PacketReader(two.payload, 3).u8()).toBe(1);
    client.end();
  });
});

describe('channel selection', () => {
  test('ipToWireU32 puts the address bytes in reading order', () => {
    // 10.20.30.40 must land on the wire as 0a 14 1e 28, i.e. the value is little-endian.
    const v = ipToWireU32('10.20.30.40');
    expect(v).toBe(0x0a141e28);
    const out = new Uint8Array(4);
    out[0] = (v >>> 24) & 0xff;
    out[1] = (v >>> 16) & 0xff;
    out[2] = (v >>> 8) & 0xff;
    out[3] = v & 0xff;
    expect([...out]).toEqual([0x0a, 0x14, 0x1e, 0x28]);
  });

  test('ipToWireU32 rejects malformed input', () => {
    expect(() => ipToWireU32('1.2.3')).toThrow();
    expect(() => ipToWireU32('1.2.3.999')).toThrow();
    expect(() => ipToWireU32('a.b.c.d')).toThrow();
  });

  test('C->S 5 for a valid channel yields S->C 7 with world, channel, ip and port', async () => {
    const client = await TestClient.connect(startServer({}));
    await client.next(0, true);
    client.send(new PacketWriter(0, 2).u32(0).u32(0).u32(0).u32(0));
    for (let i = 0; i < 4; i++) await client.next(3, false);
    client.send(new PacketWriter(31, 2).u8(1).encstring('handshake', 0x11223344).encstring('pw', 0x44332211));

    client.send(new PacketWriter(5, 2).u8(1).u32(0));
    const pkt = await client.next(3, false);
    expect(pkt.opcode).toBe(7);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(1);            // success code
    expect(r.u8()).toBe(1);            // world
    expect(r.u32()).toBe(0);           // channel
    expect(r.u32()).toBe(0x0a141e28);  // 10.20.30.40, address bytes in reading order
    expect(r.u16()).toBe(8520);        // redirect port
    expect(r.remaining).toBe(0);
    client.end();
  });

  test('an unknown channel is refused with code 0 and no redirect fields', async () => {
    const client = await TestClient.connect(startServer({}));
    await client.next(0, true);
    client.send(new PacketWriter(0, 2).u32(0).u32(0).u32(0).u32(0));
    for (let i = 0; i < 4; i++) await client.next(3, false);

    client.send(new PacketWriter(31, 2).u8(1).encstring('handshake', 0x11223344).encstring('pw', 0x44332211));
    client.send(new PacketWriter(5, 2).u8(1).u32(99));
    const pkt = await client.next(3, false);
    expect(pkt.opcode).toBe(7);
    expect(new PacketReader(pkt.payload, 3).u8()).toBe(0);
    expect(pkt.payload.length).toBe(1);
    client.end();
  });

  test('a world/channel mismatch is refused', async () => {
    const client = await TestClient.connect(startServer({}));
    await client.next(0, true);
    client.send(new PacketWriter(0, 2).u32(0).u32(0).u32(0).u32(0));
    for (let i = 0; i < 4; i++) await client.next(3, false);

    // The channel index is per-world (`emu_server.py:1593` "u32 channelIndexInWorld"), so
    // "world 2, channel 0" is a real channel -- the first 自由頻道 -- not a mismatch. This test
    // used to assert it was refused, which was true only because the handler indexed the flat
    // roster; that made every world-2 channel unjoinable. A genuine mismatch is an index past
    // the end of *that* world's list.
    client.send(new PacketWriter(31, 2).u8(1).encstring('handshake', 0x11223344).encstring('pw', 0x44332211));
    client.send(new PacketWriter(5, 2).u8(2).u32(9));
    const pkt = await client.next(3, false);
    expect(new PacketReader(pkt.payload, 3).u8()).toBe(0);
    client.end();
  });
});
