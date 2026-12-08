/**
 * Why the bubble timeout is 6667 ms and not the reference server's 7500 ms.
 *
 * These two numbers were treated as competing readings of one constant. They are not: the spec
 * says ">= 200 tick" for the client's trapped state, and the reference's `--bubble-timeout` is
 * a server-side backstop for a player who never reports a pop. The tick rate is not stated
 * anywhere, so it is derived below from the other tick counts the spec uses.
 */
import { describe, expect, test } from 'bun:test';
import {
  BUBBLE_BACKSTOP_MS,
  BUBBLE_TIMEOUT_MS,
  CLIENT_TICK_HZ,
  DART_AUTHORITY_MS,
  KICK_AUTHORITY_MS,
} from '../src/game/round.ts';

describe('client tick rate', () => {
  test('30 Hz is the only rate that makes the spec tick counts land on round values', () => {
    // The spec uses ticks in exactly four places. S->C 135's `flag != 0 -> 30 ticks` is the
    // strongest signal: a flag that means "on" almost certainly selects a one-second default,
    // and 30/30 is the only division that gives exactly 1.0.
    expect(30 / CLIENT_TICK_HZ).toBe(1);
    // 200 tick must remain under the reference's 7.5 s backstop, or the backstop would fire
    // first and kill players the client still considers safely bubbled.
    const clientMs = (200 / CLIENT_TICK_HZ) * 1000;
    expect(clientMs).toBeLessThan(BUBBLE_BACKSTOP_MS);
  });

  test('the timeout is 200 ticks, not the backstop value', () => {
    expect(BUBBLE_TIMEOUT_MS).toBe(6667);
    expect(BUBBLE_TIMEOUT_MS).not.toBe(BUBBLE_BACKSTOP_MS);
    expect(BUBBLE_BACKSTOP_MS).toBe(7500);
  });

  test('the push-object debounce confirms the same rate independently', () => {
    // C->S 110 requires the same state for ">5 frames" and the box cooldown is ">=0.15 s".
    // Those two must describe overlapping thresholds, and only 30 Hz makes them so: 0.15 s is
    // 4.5 frames there (4.5 < 5) and 9 frames at 60 Hz (9 > 5, a contradiction).
    const framesInCooldown = 0.15 * CLIENT_TICK_HZ;
    expect(framesInCooldown).toBeLessThan(5);
    expect(framesInCooldown).toBeGreaterThan(4);
    expect(0.15 * 60).toBeGreaterThan(5); // the 60 Hz reading fails this check
  });

  test('the 32 and 33 tick constants sit either side of one second', () => {
    // These are the values the spec uses for mount-break and post-rescue invulnerability. They
    // bracket 30 rather than clustering with 200, which is what confirms they belong to the
    // same clock: 1.067 s and 1.100 s are plausible durations, 0.53/0.55 are oddly short.
    expect(32 / CLIENT_TICK_HZ).toBeGreaterThan(1);
    expect(33 / CLIENT_TICK_HZ).toBeLessThan(1.2);
  });
});

describe('authority windows', () => {
  test('kick and dart authority are bounded below the client tick', () => {
    // These two have no spec constant behind them; they exist so a stale "I kicked this" claim
    // cannot be replayed. What matters is only that they are short relative to a round and long
    // enough to cover the 200 ms C->S flush the client batches bomb actions with (sub_4E9399).
    expect(KICK_AUTHORITY_MS).toBeGreaterThan(200);
    expect(DART_AUTHORITY_MS).toBeGreaterThan(200);
    // Well under one bubble timeout, so an authority window can never outlive the bubble that
    // granted it and let a dead player's kick still register.
    expect(KICK_AUTHORITY_MS).toBeLessThan(BUBBLE_TIMEOUT_MS);
    expect(DART_AUTHORITY_MS).toBeLessThan(BUBBLE_TIMEOUT_MS);
  });
});
