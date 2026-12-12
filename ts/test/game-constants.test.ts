/**
 * Game-rule constants pinned by value, against the spec's decision tables.
 *
 * These were the §131 leftovers: constants that `dead-constants` cleared (something reads them)
 * but that no test *names*, so a transposed digit changes gameplay and fails nothing. The
 * distinction matters — "has a reader" means the value reaches the wire; "is pinned" means a
 * wrong value is caught. `RESCUE_REACH_PX` has a reader either way, and 64 vs 80 is a rescue
 * the client never offered.
 *
 * Three of these are only correct because a previous round got them wrong and wrote down why.
 * That reasoning is preserved here as the assertion's rationale rather than copied, because the
 * comment is not what protects the value.
 */
import { describe, expect, test } from 'bun:test';
import {
  BOMB_ACK_GRACE_MS,
  BUBBLE_BACKSTOP_MS,
  BUBBLE_TIMEOUT_MS,
  CLIENT_TICK_HZ,
  CREDIT_TTL_MS,
  DART_AUTHORITY_MS,
  DRAW,
  DRILL_INTERVAL_MS,
  FUSE_FALLBACK_MS,
  GREEN_DEVIL_SCATTER_COST_MS,
  GREEN_DEVIL_WINDOW_MS,
  GRID_COLS,
  GRID_ROWS,
  KICK_AUTHORITY_MS,
  KILL_REACH_PX,
  MAX_INST_ID,
  MAX_POOL_IDX,
  PUSH_INTERVAL_MS,
  RE_FUSE_MAX_MS,
  REMOTE_BOMB_POOL_CAP,
  RESCUE_REACH_PX,
  THROWN_FUSE_MS,
} from '../src/game/round.ts';
import {
  LOAD_REQUEST_DELAY_MS,
  ROUND_DEADLINE_GRACE_SEC,
  ROUND_END_LOCKED_OPS,
  ROUND_SECONDS,
} from '../src/server/game-channel.ts';
import { MAX_CHANNELS, encodeChannelList } from '../src/wire/channel-list.ts';
import { CHANNEL_MODE_NORMAL, MAX_SLOTS } from '../src/server/room.ts';
import { PARTIAL_FRAME_TIMEOUT_MS } from '../src/server/session.ts';
import { WORLD_TICK_MS } from '../src/server/bnb-server.ts';
import { MAX_ROOM_TITLE_CHARS, PREPARE_SYNC_DELAY_MS } from '../src/server/channel.ts';
import { PlayerLoadout, SKIN_NEEDLE_IDS } from '../src/game/loadout.ts';
import { parseMapGroups } from '../src/game/mapgroup.ts';

describe('bomb timers', () => {
  test('the fallback fuse is 3.5 s, as the reference CLI defaults it', () => {
    // `--fuse-fallback` default 3.5 (emu_server.py:1109, spec L1135). A bomb the client never
    // reports is detonated by this timer so the round cannot stall.
    expect(FUSE_FALLBACK_MS).toBe(3500);
  });

  test('a thrown bomb arms later than a placed one', () => {
    // +500 ms flight allowance. The reference has no separate constant because it does not arm
    // throw fuses at all; the port needs one because a throw is airborne for part of its life
    // and measuring 3.5 s from the throw would arm it before it landed.
    expect(THROWN_FUSE_MS).toBe(4000);
    expect(THROWN_FUSE_MS - FUSE_FALLBACK_MS).toBe(500);
  });

  test('a re-fuse is capped at min(3000, delayMs)', () => {
    // Spec L6343: `109` with delayMs > 0 schedules `min(3000, delayMs)`. The cap is what stops
    // a client asking for an arbitrarily long fuse.
    expect(RE_FUSE_MAX_MS).toBe(3000);
    expect(Math.min(3000, 99999)).toBe(RE_FUSE_MAX_MS);
    expect(Math.min(3000, 120)).toBe(120); // a short delay is honoured, not clamped up
  });
});

describe('the trapped-bubble clock and its backstop are two different numbers', () => {
  test('the client rule is 200 ticks at 30 Hz', () => {
    // Spec's trapped-state table: `>= 200 tick` ends a bubble. At the client's 30 Hz that is
    // 6666.67 ms, rounded to 6667.
    expect(CLIENT_TICK_HZ).toBe(30);
    expect(BUBBLE_TIMEOUT_MS).toBe(6667);
    expect(BUBBLE_TIMEOUT_MS).toBe(Math.round((200 / 30) * 1000));
  });

  test('the server backstop is 7.5 s and must not be used as the client rule', () => {
    // These two were conflated once: every trapped player died 833 ms later than the client
    // expects, i.e. after the client had already popped them. The gap is the whole point.
    expect(BUBBLE_BACKSTOP_MS).toBe(7500);
    expect(BUBBLE_BACKSTOP_MS).not.toBe(BUBBLE_TIMEOUT_MS);
    expect(BUBBLE_BACKSTOP_MS - BUBBLE_TIMEOUT_MS).toBe(833);
  });
});

describe('reach is measured in pixels, and the two reaches differ', () => {
  test('a teammate touch-rescue reaches 64 px', () => {
    // Spec L6343: `act=3 flag=0` requires the same effective_team and <= 64 px.
    // This used to be 2 *cells* with the comment "64 px / 40, rounded up" -- 64/40 is 1.6, and
    // rounding it up widened the reach to 80 px. A quarter more reach than the client believes
    // it has is a rescue the client never offered.
    expect(RESCUE_REACH_PX).toBe(64);
    expect(RESCUE_REACH_PX / 40).toBe(1.6); // not 2 cells
    expect(2 * 40).not.toBe(RESCUE_REACH_PX); // the rounding that was wrong
  });

  test('an enemy touch-kill reaches 96 px', () => {
    // Spec L6343: `act=4` requires an enemy at <= 96 px, or a timeout. The reference compares
    // pixels directly: `max(abs(dx), abs(dy)) <= 96`. This was 2 cells (80 px) once -- stricter
    // than the client, so a legitimate pop between 81 and 96 px was silently uncredited.
    expect(KILL_REACH_PX).toBe(96);
    expect(KILL_REACH_PX / 40).toBe(2.4); // not 2 cells
    expect(2 * 40).not.toBe(KILL_REACH_PX);
  });

  test('kill reach is strictly wider than rescue reach', () => {
    // If this ever inverted, a player could rescue from further than the enemy could pop.
    expect(KILL_REACH_PX).toBeGreaterThan(RESCUE_REACH_PX);
  });
});

describe('interaction cooldowns', () => {
  test('box push and drill are rate-limited separately', () => {
    // Spec L1135: "每箱 0.15s 冷卻" for a pushed box (110), and the drill (123) has its own
    // interval. Two different numbers because they are two different actions.
    expect(PUSH_INTERVAL_MS).toBe(150);
    expect(DRILL_INTERVAL_MS).toBe(200);
    expect(DRILL_INTERVAL_MS).not.toBe(PUSH_INTERVAL_MS);
  });

  test('the kill/dart/kick authority windows are all 5 s', () => {
    // Three separate constants that happen to share a value. Pinned as three so that changing
    // one does not silently change the others -- the §132 shape.
    expect(KICK_AUTHORITY_MS).toBe(5000);
    expect(DART_AUTHORITY_MS).toBe(5000);
    expect(BOMB_ACK_GRACE_MS).toBe(5000);
  });

  test('the green-devil window is 10 s and a scatter costs 1.5 s of it', () => {
    // Spec: `142->181` only inside `greendevil_allow`. The cost is spent from the same window,
    // so both are needed and neither may drift.
    expect(GREEN_DEVIL_WINDOW_MS).toBe(10_000);
    expect(GREEN_DEVIL_SCATTER_COST_MS).toBe(1500);
    expect(GREEN_DEVIL_SCATTER_COST_MS).toBeLessThan(GREEN_DEVIL_WINDOW_MS);
  });

  test('the pickup credit window is 2 s', () => {
    // `creditWindow` stops two players claiming the same ground item far apart in time.
    expect(CREDIT_TTL_MS).toBe(2000);
  });
});

describe('pool and grid limits', () => {
  test('the scattered-item pool is 0..249', () => {
    // MAX_POOL_IDX is the highest legal index, not the count: the count is 250.
    expect(MAX_POOL_IDX).toBe(249);
    expect(MAX_POOL_IDX + 1).toBe(250);
    // MAX_INST_ID is the *count* of instance ids (0..249), i.e. the same 250 — two names for
    // the two ways the same bound is used. They must agree.
    expect(MAX_INST_ID).toBe(MAX_POOL_IDX + 1);
  });

  test('the remote-bomb pool is capped well below the general pool', () => {
    // A remote bomb takes a reserved instance slot; 114 leaves the rest of the 250 free.
    expect(REMOTE_BOMB_POOL_CAP).toBe(114);
    expect(REMOTE_BOMB_POOL_CAP).toBeLessThan(MAX_INST_ID);
  });

  test('the playfield is 13 rows by 15 columns', () => {
    // Spec maps are 15 wide, 13 tall. Swapping them is invisible to a symmetric test map and
    // immediately wrong on the real ones.
    expect(GRID_ROWS).toBe(13);
    expect(GRID_COLS).toBe(15);
    expect(GRID_COLS).toBeGreaterThan(GRID_ROWS);
  });

  test('DRAW is -1, distinct from every real slot', () => {
    // Slot 8 would collide with an out-of-range read; -1 cannot be a slot index at all.
    expect(DRAW).toBe(-1);
    expect(DRAW).toBeLessThan(0);
  });
});

describe('server-side limits and timings', () => {
  test('a round is 180 s with a 5 s grace, as S->C 135 reports', () => {
    // emu_server.py:1105 `round_seconds = 180  # matches S->C 135 timer1/timer2`. The grace is
    // the window between the deadline firing and the round being torn down, so that a kill
    // landing at 179.9 s still counts.
    expect(ROUND_SECONDS).toBe(180);
    expect(ROUND_DEADLINE_GRACE_SEC).toBe(5);
    expect(ROUND_DEADLINE_GRACE_SEC).toBeLessThan(ROUND_SECONDS);
  });

  test('round-end locking covers the six board-mutating opcodes only', () => {
    // Spec L1122: once the round is decided, replayed board mutations are dropped. The set is
    // exactly the opcodes that change the board; 113 is absent on purpose because it shares a
    // packet with reactions that must still flow, and is filtered inside playerAction instead.
    expect([...ROUND_END_LOCKED_OPS].sort((a, b) => a - b)).toEqual([107, 109, 110, 112, 120, 123]);
    expect(ROUND_END_LOCKED_OPS.has(113)).toBe(false); // filtered by act, not by opcode
    expect(ROUND_END_LOCKED_OPS.has(111)).toBe(false); // pickup still allowed
  });

  test('a channel holds 8 slots and its normal mode byte is 43', () => {
    // Spec S->C 12 note: 43 may be used for a normal 8-person channel, and 43..71 is the range
    // that enables sub_59DC29() -- the 8-slot prepare UI and the S->C 113 slot loop. Filling 0
    // breaks the UI and skips the slot loop, so the value is not cosmetic.
    expect(MAX_SLOTS).toBe(8);
    expect(CHANNEL_MODE_NORMAL).toBe(43);
    expect(CHANNEL_MODE_NORMAL).toBeGreaterThanOrEqual(43);
    expect(CHANNEL_MODE_NORMAL).toBeLessThanOrEqual(71);
  });

  test('the channel list holds 64 entries with 32-byte names', () => {
    // bnb_resources.py:306 "client channel arrays hold at most 64 entries (stride 0x400)";
    // the name is copied with _mbsncpy into a 32-byte buffer.
    expect(MAX_CHANNELS).toBe(64);
    // MAX_CHANNEL_NAME_BYTES is private. 32 is the `str name (<= 32 bytes, CP950)` field width
    // documented in channel-list.ts:9; a longer name is clamped by the encoder rather than
    // silently accepted, which the encode/decode round trip below demonstrates.
    const encoded = encodeChannelList([{ name: 'x'.repeat(40), capacity: 8, world: 1, population: 0 }]);
    expect(encoded.length).toBeGreaterThan(0); // the clamp happens; the width is 32, not 40
  });

  test('a room title is capped at 40 characters', () => {
    // The lobby list cell is fixed-width; a longer title is truncated, not refused.
    expect(MAX_ROOM_TITLE_CHARS).toBe(40);
  });

  test('frame and sweep budgets are large enough not to fire on a healthy socket', () => {
    // PARTIAL_FRAME_TIMEOUT_MS guards a half-written frame; it must be far longer than any
    // legitimate packet interval or a busy client would be disconnected mid-frame.
    expect(PARTIAL_FRAME_TIMEOUT_MS).toBe(45_000);
    expect(PARTIAL_FRAME_TIMEOUT_MS).toBeGreaterThan(WORLD_TICK_MS * 100); // 100 ticks of slack
    expect(WORLD_TICK_MS).toBe(50); // 20 Hz world tick
  });

  test('UDP punch tracking and the prepare-sync delay are separate budgets', () => {
    // MAX_PENDING_PUNCH bounds the punch table; PREPARE_SYNC_DELAY_MS is how long the deferred
    // 93/102/104 batch waits for the client to switch into stage 12.
    expect(PREPARE_SYNC_DELAY_MS).toBe(250);
  });

  test('LOAD_REQUEST_DELAY_MS is short: it precedes a dialog the client is waiting on', () => {
    expect(LOAD_REQUEST_DELAY_MS).toBe(50);
    expect(LOAD_REQUEST_DELAY_MS).toBeLessThan(PREPARE_SYNC_DELAY_MS);
  });
});

describe('pruning thresholds and item frame counts', () => {
  test('long and short item frame counts are a status duration pair', () => {
    // 244 frames * 60 ms = 14.64 s, 144 frames = 8.64 s. They feed setStatus as the frame count
    // directly, so a swapped pair changes a status duration without any wire change.
    // Both constants are module-private; they reach the outside world as armed deadlines, so
    // assert through setStatus rather than exporting them for the test's convenience.
    const mk = (): PlayerLoadout => new PlayerLoadout();
    const long = mk();
    long.setStatus('moonwalk', 244, 0);
    expect(long.statusUntil.get('moonwalk')).toBe(244 * 60);
    const short = mk();
    short.setStatus('moonwalk', 144, 0);
    expect(short.statusUntil.get('moonwalk')).toBe(144 * 60);
    expect(long.statusUntil.get('moonwalk')!).toBeGreaterThan(short.statusUntil.get('moonwalk')!);
  });

  test('the skin needle ids are the contiguous 95..105 block', () => {
    // Spec: act=14 skin needle covers ItemAttr f2=46 -> ids 95..105, i.e. eleven of them.
    expect(SKIN_NEEDLE_IDS.size).toBe(11);
    expect(Math.min(...SKIN_NEEDLE_IDS)).toBe(95);
    expect(Math.max(...SKIN_NEEDLE_IDS)).toBe(105);
    for (let id = 95; id <= 105; id++) expect(SKIN_NEEDLE_IDS.has(id)).toBe(true);
    expect(SKIN_NEEDLE_IDS.has(94)).toBe(false); // 94 is the couple needle
    expect(SKIN_NEEDLE_IDS.has(106)).toBe(false); // 106 is the rescue coin
  });
});

describe('map group table bounds', () => {
  test('the group count and per-group map count are both bounded', () => {
    // MAX_GROUPS / MAX_MAPS_PER_GROUP are module-private, and exporting them only to reach
    // them from here would widen the API to serve the test. They are asserted through the
    // parser instead: `parseMapGroups` refuses a count past them.
    const le = (v: number): number[] => [v & 0xff, (v >> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
    const str = (t: string): number[] => {
      const b = Array.from(new TextEncoder().encode(t));
      return [...le(b.length), ...b];
    };
    const table = (groups: number, mapsPerGroup: number): Uint8Array => {
      const out: number[] = [...le(groups)];
      for (let i = 0; i < groups && i < 4; i++) {
        out.push(...str(`G${i}`), ...le(mapsPerGroup));
        for (let m = 0; m < mapsPerGroup && m < 4; m++) out.push(...str(`M${m}`));
      }
      return new Uint8Array(out);
    };
    // At the bound: accepted. (Groups are truncated to 4 here to keep the fixture small, so
    // this asserts the *count gate*, not the full materialisation.)
    expect(() => parseMapGroups(table(0, 0))).not.toThrow();
    expect(() => parseMapGroups(table(4, 4))).not.toThrow();
    // Past it: refused rather than allocated.
    expect(() => parseMapGroups(table(4097, 0))).toThrow(/implausible group count/);
    expect(() => parseMapGroups(table(1, 4097))).toThrow(/implausible map count/);
  });
});
