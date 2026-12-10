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
