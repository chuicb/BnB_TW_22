/**
 * Resource limits, cross-checked against the reference server.
 *
 * These are all remote-triggerable: each one is reachable by a single client, so a limit that is
 * too loose is a memory-exhaustion vector and one that is too tight rejects legal traffic.
 */
import { describe, expect, test } from 'bun:test';
import {
  MAX_RX_BUFFER,
  MAX_SESSIONS,
  Session,
  WRITE_ABORT_BYTES,
  WRITE_HIGH_WATER_BYTES,
  WRITE_LOW_WATER_BYTES,
} from '../src/server/session.ts';
import { LOAD_TIMEOUT_MS } from '../src/server/game-channel.ts';
import { MAX_FRAME_BYTES } from '../src/wire/constants.ts';
import { MAX_ROOMS } from '../src/server/room.ts';
import { MAX_CHAT_CHARS } from '../src/server/channel.ts';

describe('RX buffer ceiling', () => {
  test('holds two maximum frames, not one', () => {
    // A peer may legally send a max-size frame and then the header of the next one; both sit in
    // the buffer until the first is yielded. A ceiling of exactly one frame rejects that.
    expect(MAX_RX_BUFFER).toBe(2 * MAX_FRAME_BYTES);
    expect(MAX_RX_BUFFER).toBeGreaterThan(MAX_FRAME_BYTES);
  });

  test('the ceiling is enforced, not advisory', () => {
    const s = new Session('channel', 'peer');
    // `ingest` is a generator, so the body does not run until it is first advanced -- asserting
    // on the call alone would pass whether or not the ceiling exists.
    expect(() => {
      for (const _ of s.ingest(new Uint8Array(MAX_RX_BUFFER + 1))) {
        // No complete frame is expected; the throw happens before any is yielded.
      }
    }).toThrow();
    // Nothing was consumed: the buffer is not silently truncated and treated as a frame boundary.
    expect(s.rxPending).toBeGreaterThan(MAX_RX_BUFFER);
  });
});

describe('outbound watermarks', () => {
  test('low < high < abort', () => {
    // Ordered marks, each an order of magnitude apart, exactly as the reference has them. A
    // missing abort mark means a paused peer grows the backlog until the process dies, because
    // pausing reads stops new output but not output already owed.
    expect(WRITE_LOW_WATER_BYTES).toBeLessThan(WRITE_HIGH_WATER_BYTES);
    expect(WRITE_HIGH_WATER_BYTES).toBeLessThan(WRITE_ABORT_BYTES);
    expect(WRITE_ABORT_BYTES).toBe(8 << 20);
  });
});

describe('values matched to the reference server', () => {
  test('load timeout is the reference 20s', () => {
    // Server policy, not a protocol field: the spec states no number, so the reference is the
    // authority. 30s was an invention of this port.
    expect(LOAD_TIMEOUT_MS).toBe(20_000);
  });

  test('session, room and chat caps agree', () => {
    expect(MAX_SESSIONS).toBe(512);
    expect(MAX_ROOMS).toBe(500);
    expect(MAX_CHAT_CHARS).toBe(160);
  });
});

describe('limited-map start rule', () => {
  /**
   * The half-full cap applies only to "small" map modes. Modes 1, 5, 6 and 7 are exempt.
   *
   * The spec never explains what those four modes mean, so the set comes from the reference --
   * but the *size* of the set is checkable, and an earlier version of this port tested only
   * mode 1, silently capping 5, 6 and 7.
   */
  test('the exempt set is four modes, not one', async () => {
    const { isUncappedMapMode } = await import('../src/server/game-channel.ts');
    for (const mode of [1, 5, 6, 7]) expect(isUncappedMapMode(mode)).toBe(true);
    for (const mode of [0, 2, 3, 4, 8, 9, 255]) expect(isUncappedMapMode(mode)).toBe(false);
  });
});

describe('login ticket lifetime', () => {
  /**
   * The spec gives C->S 6 sixty seconds to redeem the login ticket, and the ticket is single-use.
   *
   * Both halves matter: without the TTL a client that sat on the redirect for minutes could
   * still transfer in, which reopens the replay window the single-use rule exists to close;
   * without the sweep an abandoned login leaks a map entry per attempt, since an unredeemed
   * ticket is otherwise never removed.
   */
  test('ttl matches the spec', async () => {
    const { TICKET_TTL_SEC } = await import('../src/server/channel.ts');
    expect(TICKET_TTL_SEC).toBe(60);
  });

  test('an expired ticket is swept, a fresh one is kept', async () => {
    const { ChannelDispatcher } = await import('../src/server/channel.ts');
    const tickets = new Map<string, { account: string; uid: number; nick: string; world: number; channel: number; issuedAt: number }>();
    const mk = (account: string, issuedAt: number) => ({
      account, uid: 1001, nick: account, world: 1, channel: 0, issuedAt,
    });
    const now = 1_000_000;
    tickets.set('stale', mk('stale', now - 61_000));
    tickets.set('fresh', mk('fresh', now - 59_000));

    // sweepExpiredTickets only touches the ticket map, so a minimal dispatcher suffices.
    const d = Object.create(ChannelDispatcher.prototype) as {
      cfg: { tickets: typeof tickets };
      sweepExpiredTickets: (now: number) => number;
    };
    d.cfg = { tickets };
    expect(d.sweepExpiredTickets(now)).toBe(1);
    expect([...tickets.keys()]).toEqual(['fresh']);
  });
});

describe('chat token bucket', () => {
  /**
   * A chat line fans out to every listener, so an unbounded sender costs O(listeners) per
   * packet. The limit therefore sits on the sender, and whisper draws from the same bucket --
   * otherwise a single-delivery opcode would be a free way around it.
   */
  test('burst and refill match the spec', async () => {
    const { CHAT_BURST, CHAT_REFILL_SEC } = await import('../src/server/channel.ts');
    expect(CHAT_BURST).toBe(5);
    expect(CHAT_REFILL_SEC).toBe(0.4);
  });

  test('the bucket allows a burst then refuses, and refills over time', async () => {
    const { ChannelDispatcher } = await import('../src/server/channel.ts');
    const { Session } = await import('../src/server/session.ts');
    const d = Object.create(ChannelDispatcher.prototype) as {
      takeChatToken: (s: unknown, now?: number) => boolean;
    };
    const s = new Session('channel', 'peer');
    const t0 = 1_000_000;

    // Five through, the sixth refused.
    for (let i = 0; i < 5; i += 1) expect(d.takeChatToken(s, t0)).toBe(true);
    expect(d.takeChatToken(s, t0)).toBe(false);

    // 0.4s buys exactly one token.
    expect(d.takeChatToken(s, t0 + 400)).toBe(true);
    expect(d.takeChatToken(s, t0 + 400)).toBe(false);

    // Credit does not bank past the burst: an idle minute still only allows CHAT_BURST.
    const t1 = t0 + 60_000;
    let allowed = 0;
    for (let i = 0; i < 20; i += 1) if (d.takeChatToken(s, t1)) allowed += 1;
    expect(allowed).toBe(5);
  });
});
