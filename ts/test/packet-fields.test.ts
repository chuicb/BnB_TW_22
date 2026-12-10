/**
 * Field-by-field checks for the packets with the most fields.
 *
 * S->C 78 was once the wrong shape end to end and survived twenty-nine rounds because every
 * test asserted only the opcode. These are the packets most likely to hide the same defect:
 * variable counts, variable-length strings, and per-recipient tails. Each is parsed here the way
 * the client parses it, and each asserts that nothing trails the last declared field -- an extra
 * or missing field then fails instead of being silently ignored.
 */
import { describe, expect, test } from 'bun:test';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { S2C_MODE } from '../src/server/session.ts';
import type { Room, RoomMember } from '../src/server/room.ts';
import type { Session } from '../src/server/session.ts';

/**
 * Build the packet and return its decoded payload.
 *
 * The writer encrypts as it goes, so a real cipher state is needed; the frame is then parsed
 * back with the same layout the client applies rather than being sliced by a hard-coded header
 * size, which would bake in the very assumption under test.
 */
async function payloadOf(build: (s: Session) => void): Promise<Uint8Array> {
  const { SocketCipherState } = await import('../src/wire/socket-state.ts');
  const { parseFrame } = await import('../src/wire/frame.ts');
  let frame: Uint8Array<ArrayBuffer> = new Uint8Array(0);
  const fake = {
    send(w: PacketWriter) {
      frame = w.build(new SocketCipherState(true)) as Uint8Array<ArrayBuffer>;
    },
  } as unknown as Session;
  build(fake);
  // A fresh reading state, matching what a client holds when the frame arrives.
  const reader = new SocketCipherState(false);
  return parseFrame(frame, S2C_MODE, reader, false).payload;
}

function fakeRoom(over: Partial<Room> = {}): Room {
  return {
    roomNo: 1,
    roomId: 7,
    title: 'r',
    password: '',
    mode: 0,
    f2002: 0,
    group: 0,
    mapId: 0,
    maxSlots: 8,
    chiefUid: 1001,
    started: false,
    members: new Map(),
    all: () => [],
    memberAt: () => undefined,
    ...over,
  } as unknown as Room;
}

function fakeMember(slot: number, uid: number): RoomMember {
  return {
    slot,
    uid,
    team: 0,
    ready: false,
    charId: 0,
    session: {
      uid,
      nick: `n${uid}`,
      profile: { nick: `n${uid}`, grade: 1, exp: 0, lucci: 0, wins: 0 },
    },
  } as unknown as RoomMember;
}

describe('S->C 104 member flags', () => {
  test('is exactly {u8 slot, raw[3] slotBits, u8 chief}', async () => {
    const { memberFlags } = await import('../src/server/packets.ts');
    const room = fakeRoom({ all: () => [fakeMember(0, 1001)] });
    const p = await payloadOf((s) => memberFlags(s, fakeMember(2, 1002), room));
    // 1 + 3 + 1: a 4-byte payload means the slotBits block is the wrong width, which would
    // shift the chief byte into the middle of the next field for every reader.
    expect(p.length).toBe(5);
    const r = new PacketReader(p, S2C_MODE);
    expect(r.u8()).toBe(2);
    r.raw(3);
    expect(r.u8()).toBe(0);
    expect(r.remaining).toBe(0);
  });
});

describe('S->C 141 item pickup', () => {
  test('is 3 bytes plus a conditional 2-byte award tail', async () => {
    const { itemPickedUp } = await import('../src/server/packets.ts');
    const plain = await payloadOf((s) => itemPickedUp(s, { slot: 3, instId: 5, typeId: 7 }));
    expect(plain.length).toBe(3);

    const withAward = await payloadOf((s) =>
      itemPickedUp(s, { slot: 3, instId: 5, typeId: 7, award: { multiplier: 1, pcroom: 0 } }),
    );
    expect(withAward.length).toBe(5);
    const r = new PacketReader(withAward, S2C_MODE);
    expect(r.u8()).toBe(3);
    expect(r.u8()).toBe(5);
    expect(r.u8()).toBe(7);
    // (0, 0) here would multiply the Lucci award by zero.
    expect(r.u8()).toBe(1);
    expect(r.u8()).toBe(0);
    expect(r.remaining).toBe(0);
  });

  test('a zero multiplier is clamped to 1', async () => {
    const { itemPickedUp } = await import('../src/server/packets.ts');
    const p = await payloadOf((s) =>
      itemPickedUp(s, { slot: 1, instId: 2, typeId: 58, award: { multiplier: 0, pcroom: 0 } }),
    );
    const r = new PacketReader(p, S2C_MODE);
    r.u8(); r.u8(); r.u8();
    expect(r.u8()).toBe(1);
  });
});

describe('S->C 144 player action', () => {
  test('header is slot in the low nibble and act in the high nibble', async () => {
    const { playerAction } = await import('../src/server/packets.ts');
    // act=3 slot=5 must be 0x35: the spec gives the header as `u8 slot|act<<4`, so the reverse
    // packing would put the slot where the client looks for the action and vice versa.
    const p = await payloadOf((s) =>
      playerAction(s, { slot: 5, px: 0x1234, py: 0x5678, tail: { act: 3, flag: 1 }, isActor: false }),
    );
    // `payload` still carries the scalar XOR, so the header must be read through a reader.
    expect(new PacketReader(p, S2C_MODE).u8()).toBe(0x35);
    const r = new PacketReader(p, S2C_MODE);
    r.u8();
    expect(r.u16()).toBe(0x1234);
    expect(r.u16()).toBe(0x5678);
    expect(r.u8()).toBe(1);
    expect(r.remaining).toBe(0);
  });

  test('act 12 is longer for the actor than for a peer', async () => {
    const { playerAction } = await import('../src/server/packets.ts');
    const peer = await payloadOf((s) =>
      playerAction(s, { slot: 1, px: 0, py: 0, tail: { act: 12, targetSlot: 2 }, isActor: false }),
    );
    const actor = await payloadOf((s) =>
      playerAction(s, { slot: 1, px: 0, py: 0, tail: { act: 12, targetSlot: 2, msgId: 9 }, isActor: true }),
    );
    // 5 header + 1 target = 6 for peers; the actor additionally reads its message id.
    expect(peer.length).toBe(6);
    expect(actor.length).toBe(10);
  });

  test('act 4 carries one triple per scattered item', async () => {
    const { playerAction } = await import('../src/server/packets.ts');
    const p = await payloadOf((s) =>
      playerAction(s, {
        slot: 0, px: 0, py: 0,
        tail: { act: 4, killerSlot: 255, entries: [{ row: 1, col: 2, instId: 3 }, { row: 4, col: 5, instId: 6 }] },
        isActor: false,
      }),
    );
    // 5 header + killer + count + 2*3
    expect(p.length).toBe(13);
    expect(new PacketReader(p, S2C_MODE).u8()).toBe(0x40);
  });
});

describe('S->C 135 round start', () => {
  test('has a fixed ten-candidate table regardless of player count', async () => {
    const { roundStart } = await import('../src/server/packets.ts');
    const r = new PacketReader(
      await payloadOf((s) =>
        roundStart(s, {
          clockSeed: 1, localSlot: 0, roundSeconds: 180, relayIp: 0, relayPort: 0, peers: new Map(),
        }),
      ),
      S2C_MODE,
    );
    expect(r.u32()).toBe(1);       // clock seed
    expect(r.u32()).toBe(0);       // local slot
    expect(r.u32()).toBe(180);     // round seconds
    expect(r.u32()).toBe(180);     // again, not a copy error: the client reads it twice
    expect(r.u32()).toBe(0);
    expect(r.u8()).toBe(0);        // flag
    expect(r.u32()).toBe(0);       // relay ip
    expect(r.u16()).toBe(0);       // relay port
    expect(r.u8()).toBe(0);        // udp mode
    // The loop is fixed at ten: with no relay each entry is a single zero byte.
    for (let k = 0; k < 10; k += 1) expect(r.u8()).toBe(0);
    expect(r.remaining).toBe(0);
  });
});

/**
 * The lobby occupant page is 12 wide, and all three of its uses are the same number.
 *
 * `emu_server.py:165` names it `LOBBY_USER_PAGE_SIZE = 12`; the port had it as three bare
 * `12`s -- the default page size, the `count` clamp and the `pageSlot` modulus. All three must
 * agree, because the client allocates a fixed 12-entry vector: a `pageSlot` of 12 or more writes
 * past its array, and so does a `count` above 12. Three literals that happen to match are not the
 * same as one constant.
 */
describe('lobby occupant paging', () => {
  test('the page width is one named constant, and both of its bounds are enforced', async () => {
    const { LOBBY_USER_PAGE_SIZE, writeLobbyUserList } = await import('../src/server/packets.ts');
    const { LOBBY_ROOM_PAGE_SIZE } = await import('../src/server/channel.ts');
    const { PacketWriter, PacketReader } = await import('../src/wire/packet.ts');

    expect(LOBBY_USER_PAGE_SIZE).toBe(12); // emu_server.py:165
    // The room directory is a different vector in the client and has its own size; conflating
    // them would make one of the two packets wrong.
    expect(LOBBY_ROOM_PAGE_SIZE).toBe(50);
    expect(LOBBY_USER_PAGE_SIZE).not.toBe(LOBBY_ROOM_PAGE_SIZE);

    // 20 occupants, so a page has to be truncated rather than happening to fit.
    const users = Array.from({ length: 20 }, (_, i) => ({
      uid: 1000 + i, nick: `u${i}`, grade: 1, exp: 0, lucci: 500, wins: 0,
    }));
    const w = new PacketWriter(78, 3);
    writeLobbyUserList(w, users, 0);
    const r = new PacketReader(w.body().subarray(2), 3);
    const count = r.u32();
    expect(count).toBe(LOBBY_USER_PAGE_SIZE);
    const slots: number[] = [];
    for (let i = 0; i < count; i += 1) {
      slots.push(r.u8());
      r.u32();
      r.string();
    }
    // pageSlot must stay inside the client's vector, not merely equal the loop index.
    expect(Math.max(...slots)).toBe(LOBBY_USER_PAGE_SIZE - 1);

    // A second page starting past the vector's width still must not produce out-of-range slots.
    const w2 = new PacketWriter(78, 3);
    writeLobbyUserList(w2, users, 18);
    const r2 = new PacketReader(w2.body().subarray(2), 3);
    const count2 = r2.u32();
    const slots2: number[] = [];
    for (let i = 0; i < count2; i += 1) {
      slots2.push(r2.u8());
      r2.u32();
      r2.string();
    }
    expect(count2).toBeLessThanOrEqual(LOBBY_USER_PAGE_SIZE);
    for (const s of slots2) expect(s).toBeLessThan(LOBBY_USER_PAGE_SIZE);
  });
});

/**
 * Every `u8()`/`u16()` writer argument is either a literal or explicitly bounded.
 *
 * `encodeU8`/`encodeU16` truncate silently (`& 0xff`, and the reference does the same with
 * `& 0xFF`), so a value wider than its field goes out wrong with no error anywhere: a roomNo of
 * 300 becomes 44 and the client joins a different room. §126 swept all 287 non-literal writer
 * arguments and found no reachable case, but the sweep was a one-off, and the tool that listed
 * them (114 at the time) was unusable because of two false-positive classes:
 *
 *   - a reader call (`this.u8()`) has no argument and was counted as a writer;
 *   - the argument regex stopped at the first `)`, so `Math.max(1, x) & 0xff` was reported as
 *     the unmasked `Math.max(1, x`.
 *
 * This test is the durable half: it parses with balanced parentheses, skips reader calls, and
 * requires each remaining argument to be bounded by a mask, by shape (`? 1 : 0`, a nibble shift,
 * a modulus), or to be on the traced list below -- each entry of which was checked against where
 * the value is actually produced (a byte off the wire, a slot in 0..7, a port, an enum literal).
 *
 * A new unbounded argument turns this red, which is the point: it makes the decision "this value
 * cannot exceed its field" something the author has to write down.
 */
describe('unsigned writer widths', () => {
  /**
   * Arguments whose range was traced to its origin in §126. Each is a *fact about the value*,
   * not a promise: they come off the wire as one byte, or out of a bounded allocator, or are
   * internal enum literals.
   */
  const TRACED = new Set([
    // one byte off the wire, so already 0..255
    'world', 'room.mode', 'room.f2002',
    // internal enum literals / constants
    'code', 'flags', 'SLOT_EMPTY', 's', 'member.slot', 'chiefSlot(room)',
    // bounded by its producer
    'top.length', 'roomNo', 'room.roomNo', 'invite.roomNo', 'room.mapId', 'mapId',
    'init.mapId', 'this.cfg.channels.length', 'this.channelModeOf(i)', 'this.redirectPort',
    'init.relayPort', 'cand.port', 'init.award.multiplier', 'init.extra ?? 0',
    '0x80 | (slot & 0x0f)', 'Math.max(1, Math.min(255, p.grade))',
  ]);

  test('no writer argument is left unbounded', async () => {
    const { readFileSync } = await import('node:fs');
    const { Glob } = await import('bun');
    const root = new URL('../../', import.meta.url).pathname;
    const masked = /&\s*0x_?[fF]{2}\b|&\s*0x_?[fF]{4}\b/;
    const boundedShape = /\?\s*1\s*:\s*0$|&\s*0x_?0?f\b.*<<|%\s*\w+$/;
    const odd: string[] = [];
    let writerCalls = 0; // positive control: the scan must actually see writers

    for (const rel of new Glob('ts/src/**/*.ts').scanSync({ cwd: root })) {
      if (rel.includes('/wire/')) continue; // the codec itself
      const src = readFileSync(`${root}${rel}`, 'utf8');
      for (const width of ['u8', 'u16'] as const) {
        const re = new RegExp(`\\.${width}\\(`, 'g');
        for (let m = re.exec(src); m !== null; m = re.exec(src)) {
          // Balanced-paren read of the argument, so a nested call is not truncated.
          const open = m.index + m[0].length - 1;
          let depth = 0;
          let end = open;
          for (; end < src.length; end += 1) {
            if (src[end] === '(') depth += 1;
            else if (src[end] === ')') {
              depth -= 1;
              if (depth === 0) break;
            }
          }
          const arg = src.slice(open + 1, end).trim().replace(/\n/g, ' ');
          if (arg === '') continue;                       // reader call
          writerCalls += 1;
          if (/^(0x[0-9a-fA-F]+|\d+)$/.test(arg)) continue; // literal
          if (masked.test(arg) || boundedShape.test(arg)) continue;
          if (TRACED.has(arg)) continue;
          const line = src.slice(0, m.index).split('\n').length;
          odd.push(`${rel}:${line} ${width}(${arg})`);
        }
      }
    }

    // The control the comment used to claim but not assert: if the glob matched nothing, or the
    // paren walk broke and every argument came back empty, `odd` would be empty for the wrong
    // reason. ~290 writer calls exist; anything in the hundreds means the scan is live.
    expect(writerCalls).toBeGreaterThan(200);
    expect(odd).toEqual([]);
  });
});

/**
 * S->C 113 part 4 carries the ESFN script when `esfn.ssd` is present.
 *
 * The port wrote an unconditional `u8 0` here -- the "no script" branch -- and `esfn.ssd` is
 * checked into the repo, so the reference's own wire test (`emu_server.py:5634`, asserting
 * `has_esfn == 1`) had no counterpart on this side. The frame was well-formed either way, which
 * is why nothing caught it: a client that receives `u8 0` simply runs no script.
 *
 * Two independent facts, because either alone could pass for the wrong reason:
 *   - the byte where the flag sits goes up by exactly one (0 -> 1); it is XOR-masked on the
 *     wire, so the *difference* is what is asserted, not the value;
 *   - the frame grows by more than the payload length, which only a real smartstream can do.
 */
describe('S->C 113 ESFN script', () => {
  test('the script is sent when it is present, and the flag says so', async () => {
    const { mapLoad } = await import('../src/server/packets.ts');
    const { loadSsiPayload } = await import('../src/server/assets.ts');
    const root = new URL('../../', import.meta.url).pathname;

    const esfn = loadSsiPayload(root, 'esfn.ssd');
    expect(esfn).not.toBeNull();
    expect(esfn!.length).toBeGreaterThan(0);

    const build = (withScript: boolean): Uint8Array => {
      const bytes: number[] = [];
      const sink = { send: (w: { body(): Uint8Array }) => { bytes.push(...w.body()); } } as never;
      mapLoad(sink, {
        slots: [], itemSeed: 1, mapId: 298, mapName: 'Village00', group: 0, f2002: 0,
        esfn: withScript ? esfn : null,
      }, new Map());
      return new Uint8Array(bytes);
    };

    const without = build(false);
    const withScript = build(true);

    // The flag is the last byte of the no-script frame, and it is scalar-XOR masked. Asserting
    // the *delta* keeps this independent of the mask.
    const flagWithout = without[without.length - 1]!;
    const flagWith = withScript[without.length - 1]!;
    expect(flagWith - flagWithout).toBe(1);

    // 1 flag byte + smartstream framing around a 25-byte payload: strictly more than the payload.
    expect(withScript.length - without.length).toBeGreaterThan(esfn!.length);
  });
});
