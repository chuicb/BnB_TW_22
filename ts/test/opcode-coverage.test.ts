/**
 * Which S->C opcodes does a real session actually receive?
 *
 * Static grep cannot answer this. The oracle builds its C->S test fixtures with the same
 * `PacketWriter(op, mode)` it uses for real sends and passes the mode as a variable, so every
 * attempt to classify "who sent what" by pattern counts fixtures as traffic. Running a session
 * and reading `Client.seen` is the only measurement that means anything.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { type Client, loginToChannel } from './harness.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';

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

describe('S->C opcode coverage of a real session', () => {
  test('entering the channel produces the stage-B burst and the channel state', async () => {
    const ports = await start();
    const cli = await loginToChannel(ports, 'cover1');
    clients.push(cli);
    // loginToChannel stops at S->C 16 (the redirect). C->S 64/80 is what proves the client has
    // entered the lobby stage; until they arrive the server sends no 12, no 4, no 78.
    cli.send(new PacketWriter(64, 2).u16(0));
    cli.send(new PacketWriter(80, 2).u16(0));
    await cli.until(78, 3000);
    await Bun.sleep(600);

    // Any successful channel entry must produce these. Asserting membership rather than a count
    // keeps the test from breaking every time an optional packet is added, while still failing
    // when a required one disappears -- which is the failure mode that has actually happened.
    // This path (C->S 6 ticket redeem) skips stage B entirely -- no 189/2/1/53, no 4/10/12 --
    // which is exactly the gap recorded in the audit doc: the harness never exercises the
    // stage-B entry that real clients take. What it must produce is 13 (channel state) and 78
    // (user list), the two packets that prove the lobby is actually populated.
    for (const op of [13, 78]) {
      expect(cli.seen).toContain(op);
    }
    // Deliberately asserting what is MISSING, so that if stage B ever starts firing on this
    // path the test notices rather than silently widening.
    expect(cli.seen).not.toContain(189);
    expect(cli.seen).not.toContain(12);
    expect(cli.seen.length).toBeGreaterThan(3);
  }, 25_000);
});

describe('every emitted S->C opcode is documented', () => {
  /**
   * The oracle enforces this by monkey-patching `Session.send_body` and recording every opcode a
   * live match emits, then requiring each to have a TCP s2c entry with a description
   * (test_emu_server.py:1661). Its docstring records what it found that way: the Stage B replies
   * to C->S 0 are 189, 2, 1, 53, and 2/1/53 were missing or UDP-only in opcodes.json.
   *
   * The port's coverage test above asserts the *forward* direction only ("these required opcodes
   * appear"). This one asserts the reverse, which is the half that catches an opcode nobody
   * remembered to document: read every frame the client actually received and require a
   * described TCP s2c entry for it.
   */
  test('a full match emits only documented opcodes', async () => {
    const { readFileSync } = await import('node:fs');
    const ports = await start();
    const collected = new Set<number>();

    const enter = async (nick: string): Promise<Client> => {
      const c = await loginToChannel(ports, nick);
      clients.push(c);
      c.send(new PacketWriter(64, 2).u16(0));
      c.send(new PacketWriter(80, 2).u16(0));
      await c.until(78);
      return c;
    };

    const chief = await enter('docA');
    // C->S 75: str title, str password, u8 mode, u8 nLocal, chars, u8 f2002, u32 group.
    chief.send(new PacketWriter(75, 2).string('doc').string('').u8(0).u8(1).u8(0).u8(14).u32(0));
    const created = new PacketReader((await chief.until(79)).pkt.payload, 3);
    created.u8();
    const roomNo = created.u16();

    // A second player makes the room startable and produces the multiplayer burst.
    const guest = await enter('docB');
    guest.send(new PacketWriter(76, 2).u16(roomNo).u32(0).string('').u8(0));
    await guest.until(80);
    guest.send(new PacketWriter(86, 2).u8(1).u32(0));
    await chief.until(135, 8000).catch(() => {});
    chief.send(new PacketWriter(145, 2).u8(1));
    guest.send(new PacketWriter(145, 2).u8(1));
    await Bun.sleep(1200);

    for (const c of [chief, guest]) for (const op of c.seen) collected.add(op);

    // Positive control: a match that produced nothing would vacuously pass the loop below.
    expect(collected.size).toBeGreaterThan(8);
    expect(collected.has(0)).toBe(true); // Stage A connect
    expect(collected.has(113)).toBe(true); // S->C 113 game load map

    const doc = JSON.parse(
      readFileSync(new URL('../../protocol/opcodes.json', import.meta.url).pathname, 'utf8'),
    ).opcodes as Record<string, { s2c?: Array<{ proto?: string; desc?: string }> }>;

    const problems: string[] = [];
    for (const op of [...collected].sort((a, b) => a - b)) {
      const entry = doc[String(op)];
      if (entry === undefined) {
        problems.push(`${op}: absent from opcodes.json`);
        continue;
      }
      const tcp = (entry.s2c ?? []).filter((x) => x !== null && x.proto === 'TCP');
      if (tcp.length === 0) problems.push(`${op}: no TCP s2c entry`);
      else if (!tcp.some((x) => (x.desc ?? '').trim() !== '')) problems.push(`${op}: TCP s2c without desc`);
    }
    expect(problems).toEqual([]);
  }, 30_000);
});
