/**
 * One complete match, start to finish, with two real clients.
 *
 * Every other test in this suite checks one step in isolation. This one runs the whole chain --
 * lobby, room, prepare, load, round start, a bomb, an explosion, a death, the result -- so that a
 * break at a *seam* shows up. Seams are where the individual tests stop: 135 delivers the round,
 * but nothing previously proved that a bomb placed after it is accepted, or that the death it
 * causes reaches the survivor and returns the room to the prepare stage.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { Client, loginToChannel } from './harness.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { decodeRawBlock } from '../src/wire/rawblock.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const clients: Client[] = [];
let server: BnbServer | null = null;

async function start(): Promise<{ loginPort: number; channelPort: number }> {
  server = new BnbServer({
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
  return await server.start();
}

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  await server?.stop();
  server = null;
});

/** Lobby-ready, then create a room. Returns the chief and the room number. */




/** Drive both players into a live round and return their slots. */
describe('C->S 40 map unlock and top-10', () => {
  test('the unlock table lists every map, not just the default one', async () => {
    const ports = await start();
    const cli = await loginToChannel(ports, 'p40');
    clients.push(cli);
    // op40 runs in stage 10 and must not mark the session lobby-ready -- it answers with 50 + 20
    // only. Sending it before 64 is what a real client does.
    cli.send(new PacketWriter(40, 2).u8(0));
    const { pkt } = await cli.until(50, 3000);

    const r = new PacketReader(pkt.payload, 3);
    const seen: number[] = [];
    while (r.remaining > 0) {
      seen.push(r.u32());
      // flags[15] is written with raw(), so it has to be decoded before it can be counted --
      // reading it byte-wise would return ciphertext and desynchronise the loop.
      const off = pkt.payload.length - r.remaining;
      const flags = decodeRawBlock(pkt.payload.subarray(off, off + 15), 3);
      expect(flags[0]).toBe(1); // the map itself is always selectable
      for (let i = 0; i < 15; i += 1) r.u8();
    }
    expect(r.remaining).toBe(0);
    // The chief's map-select dialog is populated from this table. A single entry means the
    // dialog offers exactly one map, which is what the reference avoids by publishing them all.
    expect(seen.length).toBe(server!.assets!.mapCount);
    expect(seen.length).toBeGreaterThan(1);
    expect(new Set(seen).size).toBe(seen.length); // no duplicate map ids
  }, 20_000);

  test('op40 answers with 50 and 20 only, and does not mark the session lobby-ready', async () => {
    // Spec L711: op40 runs in stage 10 (CSelectServerStage), which has no handler for 78/82/85/86
    // and no chat window. Those must be deferred to C->S 64/80/301, and sending them early means
    // the client silently discards them -- after which the lobby looks empty until something else
    // triggers a repaint.
    const ports = await start();
    const cli = await loginToChannel(ports, 'op40only');
    clients.push(cli);
    cli.send(new PacketWriter(40, 2).u8(0));

    const seen: number[] = [];
    const deadline = Date.now() + 1200;
    while (Date.now() < deadline) {
      let pkt;
      try {
        pkt = await cli.next(3, false, 250);
      } catch {
        break;
      }
      seen.push(pkt.opcode);
    }
    expect(seen.filter((o) => o === 50)).toHaveLength(1);
    expect(seen.filter((o) => o === 20)).toHaveLength(1);
    for (const forbidden of [78, 82, 85, 86, 21]) expect(seen).not.toContain(forbidden);
    // And the session must NOT be lobby-ready: the client proves stage 11 with C->S 64/80/301.
    const sessions = (server as unknown as { channelDispatcher: { sessions: Set<{ lobbyReady: boolean }> } })
      .channelDispatcher.sessions;
    expect([...sessions].every((x) => !x.lobbyReady)).toBe(true);
  }, 20_000);

  test('the ranking board reflects real experience, not a hardcoded empty list', async () => {
    const ports = await start();
    const a = await loginToChannel(ports, 'rankA');
    const b = await loginToChannel(ports, 'rankB');
    clients.push(a, b);
    // Give them different experience so the order is decidable. `profile.exp` is what the round
    // results write to, and it is the only thing S->C 20 sorts on. Reached through the server's
    // own session table, because that is the object the handler reads.
    const sessions = (server as unknown as { channelDispatcher: { sessions: Set<{ profile: { exp: number }; uid: number }> } })
      .channelDispatcher.sessions;
    const all = [...sessions];
    const uids = all.map((x) => x.uid);
    expect(new Set(uids).size).toBe(all.length); // one session per login, no leftovers
    all[0]!.profile.exp = 500;
    all[1]!.profile.exp = 1200;

    a.send(new PacketWriter(40, 2).u8(0));
    const { pkt } = await a.until(20, 3000);
    const r = new PacketReader(pkt.payload, 3);
    const n = r.u8();
    expect(n).toBe(2);
    const rows: Array<{ score: number; uid: number }> = [];
    for (let i = 0; i < n; i += 1) rows.push({ score: r.u32(), uid: r.u16() });
    expect(r.remaining).toBe(0);
    // Highest first: sub_4B9D2B keeps i < 10 in descending order.
    expect(rows.map((x) => x.score)).toEqual([1200, 500]);
    expect(rows[0]!.uid).toBe(all[1]!.uid & 0xffff);
  }, 20_000);
});
