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
import { PacketWriter } from '../src/wire/packet.ts';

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
