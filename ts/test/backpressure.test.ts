/**
 * Partial writes and outbound backpressure.
 *
 * Bun's `socket.write()` returns the byte count and may accept less than asked, or -1 once the
 * socket is shutting down. The encoder side is what makes this dangerous: every frame advances
 * the cipher counters before it is written, so a dropped tail does not merely lose one packet --
 * the peer decrypts every later frame against the wrong offset and the connection is useless.
 */
import { describe, expect, test } from 'bun:test';
import {
  Session,
  WRITE_HIGH_WATER_BYTES,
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
