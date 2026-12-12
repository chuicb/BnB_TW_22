/**
 * Partial writes and outbound backpressure.
 *
 * Bun's `socket.write()` returns the byte count and may accept less than asked, or -1 once the
 * socket is shutting down. The encoder side is what makes this dangerous: every frame advances
 * the cipher counters before it is written, so a dropped tail does not merely lose one packet --
 * the peer decrypts every later frame against the wrong offset and the connection is useless.
 */
import { describe, expect, test, spyOn } from 'bun:test';
import {
  Session,
  WRITE_HIGH_WATER_BYTES,
  WRITE_ABORT_BYTES,
  WRITE_LOW_WATER_BYTES,
} from '../src/server/session.ts';
import { PacketWriter } from '../src/wire/packet.ts';

/** A sink that accepts at most `cap` bytes per call, like a socket under backpressure. */
function cappedSink(cap: number): { sink: (b: Uint8Array) => number; out: number[] } {
  const out: number[] = [];
  return {
    sink: (b) => {
      const take = Math.min(cap, b.length);
      for (let i = 0; i < take; i += 1) out.push(b[i]!);
      return take;
    },
    out,
  };
}

describe('partial sink writes', () => {
  test('a truncated write keeps the tail instead of dropping it', () => {
    const s = new Session('channel', 'peer');
    const { sink, out } = cappedSink(3);
    s.attachSink(sink);

    s.write(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]));
    expect(out).toEqual([1, 2, 3]);
    expect(s.writeBacklogBytes).toBe(5);

    // The tail is retried before the next frame, but a cap of 3 admits only three more bytes,
    // so the new frame queues behind whatever is left. Order is what matters.
    s.write(new Uint8Array([9, 10]));
    expect(out).toEqual([1, 2, 3, 4, 5, 6]);
    expect(s.writeBacklogBytes).toBe(4); // 7, 8 then 9, 10

    // Drain with empty writes; the cap still applies, so it takes more than one pass.
    for (let i = 0; i < 5; i += 1) s.write(new Uint8Array(0));
    expect(out).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    expect(s.writeBacklogBytes).toBe(0);
  });

  test('a sink that returns void still counts as fully written', () => {
    const s = new Session('channel', 'peer');
    const seen: Uint8Array[] = [];
    s.attachSink((b) => {
      seen.push(b);
    });
    expect(s.write(new Uint8Array([1, 2, 3]))).toBe(true);
    expect(s.writeBacklogBytes).toBe(0);
    expect(seen.length).toBe(1);
  });

  test('-1 means the socket is gone, not a short write', () => {
    const s = new Session('channel', 'peer');
    s.attachSink(() => -1);
    expect(s.write(new Uint8Array([1, 2, 3]))).toBe(false);
    // Nothing is retained: there is no peer left to drain it.
    expect(s.writeBacklogBytes).toBe(0);
    expect(s.writeFailures).toBe(1);
  });

  test('a backlog drains across several calls without loss', () => {
    const s = new Session('channel', 'peer');
    const { sink, out } = cappedSink(2);
    s.attachSink(sink);
    // Four bytes each against a two-byte cap, so every call leaves two queued and the next
    // appends behind them rather than overtaking.
    for (let i = 0; i < 5; i += 1) s.write(Uint8Array.of(i * 4, i * 4 + 1, i * 4 + 2, i * 4 + 3));
    expect(s.writeBacklogBytes).toBeGreaterThan(0);
    for (let i = 0; i < 20; i += 1) s.write(new Uint8Array(0));
    expect(s.writeBacklogBytes).toBe(0);
    expect(out).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]);
  });
});

describe('backpressure watermarks', () => {
  test('high water sits above low water and both are sane', () => {
    // Same shape as the Python server: pause at 1 MiB, resume at 256 KiB. A gap is required or
    // the pause would flap on every packet once the backlog settled near the mark.
    expect(WRITE_HIGH_WATER_BYTES).toBe(1 << 20);
    expect(WRITE_LOW_WATER_BYTES).toBe(256 << 10);
    expect(WRITE_LOW_WATER_BYTES).toBeLessThan(WRITE_HIGH_WATER_BYTES);
  });

  test('a real packet is far below the high water mark', () => {
    // The check runs once per batch; if a single ordinary reply could cross the mark, every
    // burst would pause reads.
    const s = new Session('channel', 'peer');
    let bytes = 0;
    s.attachSink((b) => {
      bytes += b.length;
    });
    s.send(new PacketWriter(78, 2).u16(0));
    expect(bytes).toBeGreaterThan(0);
    expect(bytes).toBeLessThan(WRITE_HIGH_WATER_BYTES / 1000);
  });
});

describe('TCP drain and read backpressure', () => {
  test('the Bun listener actually registers the drain callback', async () => {
    const { TcpServer } = await import('../src/server/tcp.ts');
    let options: { socket: { drain?: (s: unknown) => void } } | undefined;
    const spy = spyOn(Bun, 'listen').mockImplementation(((opts: typeof options) => {
      options = opts;
      return { port: 12345, stop() {} };
    }) as never);
    const tcp = new TcpServer({ port: 0, role: 'login', dispatcher: { dispatch() {} } });
    try {
      tcp.start();
      expect(typeof options?.socket.drain).toBe('function');
      const session = new Session('login', 'peer');
      let ready = false; const out: number[] = [];
      session.attachSink((b) => { if (!ready) return 0; out.push(...b); return b.length; });
      session.write(Uint8Array.of(5, 6)); ready = true;
      options!.socket.drain!({ data: session, pause() {}, resume() {} });
      expect(out).toEqual([5, 6]);
    } finally { tcp.stop(); spy.mockRestore(); }
  });

  test('broadcast writes cannot grow the application backlog past its limit', () => {
    const s = new Session('channel', 'slow reader');
    s.attachSink(() => 0);
    expect(s.write(new Uint8Array(WRITE_ABORT_BYTES))).toBe(true);
    expect(s.write(Uint8Array.of(1))).toBe(false);
    expect(s.closed).toBe(true);
    expect(s.writeBacklogBytes).toBe(0);
    expect(s.lastWriteError).toContain('backlog exceeds limit');
  });

  test('drain retries the last partial write even when no more frames are sent', async () => {
    const { TcpServer } = await import('../src/server/tcp.ts');
    const s = new Session('login', 'peer');
    let ready = false;
    const output: number[] = [];
    s.attachSink((b) => { if (!ready) return 0; output.push(...b); return b.length; });
    const fake = { data: s, pause() {}, resume() {} };
    const tcp = new TcpServer({ port: 0, role: 'login', dispatcher: { dispatch() {} } });
    s.write(Uint8Array.of(1, 2, 3));
    expect(s.writeBacklogBytes).toBe(3);
    ready = true;
    (tcp as unknown as { drain(s: unknown): void }).drain(fake);
    expect(output).toEqual([1, 2, 3]);
    expect(s.writeBacklogBytes).toBe(0);
  });

  test('pausing uses the actual socket, and in-flight bytes are not discarded', async () => {
    const { TcpServer } = await import('../src/server/tcp.ts');
    const s = new Session('login', 'peer');
    let ready = false; let pauses = 0; let resumes = 0; let dispatched = 0;
    s.attachSink((b) => ready ? b.length : 0);
    // Isolate the TCP flow-control state machine from framing, which has separate tests.
    s.ingest = function* () { yield { opcode: 42, payload: new Uint8Array(0) } as never; };
    const fake = { data: s, pause() { pauses++; }, resume() { resumes++; } };
    const tcp = new TcpServer({ port: 0, role: 'login', dispatcher: { dispatch() { dispatched++; } } });
    const internal = tcp as unknown as { applyBackpressure(s: Session, socket: unknown): void; data(socket: unknown, chunk: Uint8Array): void; drain(socket: unknown): void };
    s.write(new Uint8Array(WRITE_HIGH_WATER_BYTES + 1));
    internal.applyBackpressure(s, fake);
    expect(s.readPaused).toBe(true); expect(pauses).toBe(1);
    internal.data(fake, Uint8Array.of(1)); // a callback already in flight when pause occurred
    expect(dispatched).toBe(1);
    ready = true;
    internal.drain(fake);
    expect(s.readPaused).toBe(false); expect(resumes).toBe(1);
    expect(s.writeBacklogBytes).toBe(0);
  });
});
