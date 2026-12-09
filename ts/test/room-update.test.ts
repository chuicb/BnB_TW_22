/**
 * S->C 85 masked room update, field by field.
 *
 * The packet's wire order is FIXED as 01, 02, 04, 08, **20, 10**, 40, 80 -- note that 0x20 is
 * serialised before 0x10, which is not bit order. Spec L4333 calls this out explicitly and the
 * reference does the same, so a writer that follows ascending bit order produces a packet that is
 * well formed, arrives on time, and is misread. Nothing else in this suite covered any mask other
 * than `full`, so the trap was entirely unguarded.
 */
import { describe, expect, test } from 'bun:test';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { SocketCipherState } from '../src/wire/socket-state.ts';
import { parseFrame } from '../src/wire/frame.ts';
import { S2C_MODE } from '../src/server/session.ts';
import { Room } from '../src/server/room.ts';
import { roomUpdate } from '../src/server/packets.ts';

describe('S->C 85 masked room update', () => {
  /** One room, sent to a fake session so the payload can be inspected byte by byte. */
  function build(mask: number, over: Partial<{ title: string; password: string; started: boolean; members: number }> = {}) {
    const room = new Room({
      roomId: 0x11223344, roomNo: 7, title: over.title ?? 'T',
      chiefUid: 1, mapId: 0x0203, mapName: 'V', world: 1, channel: 0,
    });
    room.group = 0x01020304;
    room.mode = 5;
    room.f2002 = 9;
    room.password = over.password ?? '';
    room.started = over.started === true;
    let out: Uint8Array = new Uint8Array(0);
    const fake = { send: (w: PacketWriter) => { out = w.build(new SocketCipherState(true)); } } as never;
    roomUpdate(fake, room, mask);
    return parseFrame(out, S2C_MODE, new SocketCipherState(false), false).payload;
  }

  test('fields follow the fixed order 01,02,04,08,20,10,40,80 -- 0x20 before 0x10', () => {
    // Spec L4333 and the reference both serialise 0x20 before 0x10, which is NOT bit order. That
    // trap is the whole reason this test exists: writing them in the obvious ascending order
    // produces a packet that is well formed, arrives on time, and is misread by the client.
    const p = build(0x20 | 0x10, { title: 'AB', password: 'x' });
    const r = new PacketReader(p, 3);
    expect(r.u16()).toBe(7);
    expect(r.u32()).toBe(0x11223344);
    expect(r.u8()).toBe(0x30); // the mask itself
    expect(r.u8()).toBe(1); // 0x20 hasPassword -- comes FIRST despite the higher bit
    expect(r.string()).toBe('AB'); // then 0x10 title
    expect(r.remaining).toBe(0);
  });

  test('every mask bit writes its own field, in order, and nothing extra', () => {
    const all = 0x01 | 0x02 | 0x04 | 0x08 | 0x20 | 0x10 | 0x40 | 0x80;
    const p = build(all, { title: 'CD', password: 'y', started: true });
    const r = new PacketReader(p, 3);
    expect(r.u16()).toBe(7);
    expect(r.u32()).toBe(0x11223344);
    expect(r.u8()).toBe(0xff);
    expect(r.u8()).toBe(1); // 01 started
    expect(r.u16()).toBe(0x0203); // 02 mapId
    expect(r.u32()).toBe(0x01020304); // 02 group
    expect(r.u8()).toBe(5); // 04 mode
    expect(r.u8()).toBe(9); // 08 f2002
    expect(r.u8()).toBe(1); // 20 hasPassword
    expect(r.string()).toBe('CD'); // 10 title
    expect(r.u8()).toBe(0); // 40 f39
    expect(r.string()).toBe('CD'); // 80 title again
    expect(r.u8()).toBe(1); // 80 hasPassword again
    expect(r.u8()).toBe(0); // 80 curPlayers (no members added)
    expect(r.u8()).toBe(0); // 80 zero
    expect(r.remaining).toBe(0);
  });

  test('player count travels only inside the 0x80 block', () => {
    // A 0x10-only update must NOT contain a count: the client reads one only under 0x80, so a
    // stray byte here becomes part of the next field it parses.
    const p = build(0x10, { title: 'E' });
    const r = new PacketReader(p, 3);
    r.u16(); r.u32(); r.u8();
    expect(r.string()).toBe('E');
    expect(r.remaining).toBe(0);
  });
});
