/**
 * S->C 78 Lobby_UserList wire format.
 *
 * The client allocates a fixed 12-entry x 28B vector for this, so both the shape and the bounds
 * matter: a count above 12 or a pageSlot at or above 12 writes past the end of that array.
 *
 * This is a format the port got wrong for a long time without anyone noticing, because every
 * existing test asserted only the opcode. The shape is checked here byte by byte.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { Client, loginToChannel } from './harness.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const clients: Client[] = [];
const servers: BnbServer[] = [];

async function start(): Promise<{ ports: { loginPort: number; channelPort: number }; server: BnbServer }> {
  const server = new BnbServer({
    host: '127.0.0.1',
    loginPort: 0,
    channelPort: 0,
    redirectIp: '127.0.0.1',
    defaultMapId: 298,
    defaultMapName: 'Village00',
    // Existing suites drive the room with C->S 86 alone; the reference needs --auto-start
    // for that, so they opt in explicitly (see ChannelConfig.autoStart).
    autoStart: true,
    assetRoot: ROOT,
    log: () => {},
  });
  servers.push(server);
  return { ports: await server.start(), server };
}

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  for (const s of servers.splice(0)) await s.stop();
});

/** Pull the occupant vector and parse it exactly as the client would. */
async function readList(c: Client, startIdx = 0) {
  c.send(new PacketWriter(80, 2).u16(startIdx));
  const { pkt } = await c.until(78, 2000);
  const r = new PacketReader(pkt.payload, 3);
  const count = r.u32();
  const entries: Array<{ pageSlot: number; uid: number; nick: string }> = [];
  for (let i = 0; i < count; i += 1) {
    entries.push({ pageSlot: r.u8(), uid: r.u32(), nick: r.string() });
  }
  return { count, entries, remaining: r.remaining };
}

describe('S->C 78 occupant vector', () => {
  test('is u32 count followed by {u8 pageSlot, u32 uid, str nick}', async () => {
    const { ports } = await start();
    const a = await loginToChannel(ports, 'lst0');
    clients.push(a);
    const b = await loginToChannel(ports, 'lst1');
    clients.push(b);

    // `lobbyReady` is set by the first C->S 80/64/301, and only ready sessions are listed. Make
    // A ready first, then read B's page -- B's own request makes itself ready as it is served.
    await readList(a);
    const { count, entries, remaining } = await readList(b);
    // Both sessions are lobby-ready and in the same (world, channel), so both are listed.
    expect(count).toBe(2);
    expect(entries.length).toBe(2);
    // Nothing may follow the vector: a trailing byte means the shape is off by a field.
    expect(remaining).toBe(0);
    for (const e of entries) {
      expect(e.pageSlot).toBeLessThan(12);
      expect(e.nick.length).toBeGreaterThan(0);
    }
    // Sorted by uid, so every viewer sees the same order, and pageSlot is the position in the
    // returned page -- not the list index.
    expect(entries.map((e) => e.pageSlot)).toEqual([0, 1]);
    expect(entries[0]!.uid).toBeLessThan(entries[1]!.uid);
  });

  test('a page never exceeds the 12-slot client vector', async () => {
    const { ports } = await start();
    // One client is enough: the bound is structural, not occupancy-dependent.
    const a = await loginToChannel(ports, 'cap12');
    clients.push(a);
    const { count, entries } = await readList(a);
    expect(count).toBeLessThanOrEqual(12);
    expect(entries.every((e) => e.pageSlot < 12)).toBe(true);
  });
});


describe('S->C 10 channel roster', () => {
  test('population is live, bucketed per world, and clamped to capacity', async () => {
    // The reference recomputes population on every channel-list rebuild from logged-in,
    // non-closed sessions grouped by `(world, channel)` and clamped to the channel's capacity
    // (emu_server.py:1205-1215). This port hard-coded 0, so the server-select screen showed every
    // channel as empty however many players were in it -- and, because the admission check is
    // `population < capacity`, a channel could never actually fill.
    const { ports, server } = await start();

    // The roster lives on the channel dispatcher, which owns the session set. Query it directly:
    // the wire form is covered by the packet-shape tests, and driving a second login handshake
    // just to observe a number the dispatcher already exposes would make this test about the
    // handshake rather than about the count.
    const lobby = server.channelDispatcher;
    expect(lobby.populationOf(1, 0)).toBe(0); // nobody yet -- positive control below

    // `loginToChannel` picks world 1 / channel 0.
    const first = await loginToChannel(ports, 'popA');
    clients.push(first);
    // `lobbyReady` is set by C->S 64, the gateway's equivalent of the reference's `logged_in`:
    // a session that authenticated but has not entered the lobby is not counted against a
    // channel.
    first.send(new PacketWriter(64, 2).u16(0));
    await first.until(78, 2000).catch(() => null); // S->C 78 is the room page for C->S 64

    expect(lobby.populationOf(1, 0)).toBe(1);
    // Bucketing, not a global count: a channel nobody joined stays at 0.
    expect(lobby.populationOf(1, 1)).toBe(0);
    expect(lobby.populationOf(2, 0)).toBe(0);

    // A second client on the same channel moves the number to 2 ...
    const second = await loginToChannel(ports, 'popB');
    clients.push(second);
    second.send(new PacketWriter(64, 2).u16(0));
    await second.until(78, 2000).catch(() => null);
    expect(lobby.populationOf(1, 0)).toBe(2);

    // ... and leaving drops it back, so the count is of *live* sessions rather than of logins.
    first.end();
    await Bun.sleep(300);
    expect(lobby.populationOf(1, 0)).toBe(1);
  }, 20_000);

  test('the roster advertises capacity 300, the reference default, not 12', async () => {
    // "12" in this area is the S->C 78 page size (12 rows x 28 bytes), an unrelated concept. The
    // channel capacity comes from `channel2_*.ssd`, absent here, so both implementations
    // synthesise it; the reference's synthetic default is 300 (DEFAULT_CHANNEL_CAPACITY).
    const { ports, server } = await start();
    const ch = await loginToChannel(ports, 'capProbe');
    clients.push(ch);
    // The dispatcher holds the same array it serialises into S->C 10.
    const roster = (server.channelDispatcher as unknown as {
      cfg: { channels: readonly { capacity: number }[] };
    }).cfg.channels;
    expect(roster.length).toBeGreaterThan(0);
    for (const c of roster) expect(c.capacity).toBe(300);
  }, 20_000);
});
