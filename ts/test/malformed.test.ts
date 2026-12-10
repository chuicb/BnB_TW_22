/**
 * Malformed C->S payloads must cost one packet, not the connection.
 *
 * The TCP layer already distinguishes "this packet is bad" (PacketCodecError -> drop it, stream
 * still in sync) from "the framing is broken" (close). These tests exist because nothing
 * exercised the first branch at the socket level: the earlier probe showed the drop being logged
 * but never asserted that the session survived it.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketWriter } from '../src/wire/packet.ts';
import { Client, loginToChannel } from './harness.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
let server: BnbServer | null = null;

afterEach(async () => {
  await server?.stop();
  server = null;
});

async function channelClient(tag: string): Promise<Client> {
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
  const ports = await server.start();
  const c = await loginToChannel(ports, `${tag}${Date.now() % 100000}`);
  return c;
}

/** True when the session is still usable: a fresh request gets its answer. */
async function stillUsable(c: Client): Promise<boolean> {
  try {
    // C->S 80 is the lobby user-page request; it always answers with S->C 78 (the user list),
    // even for an empty channel, because the reply is a fixed 12-slot array. C->S 64 would be a
    // poor probe here: it answers with a room page, which only emits packets when rooms exist.
    c.send(new PacketWriter(80, 2).u16(0));
    await c.until(78, 1500);
    return true;
  } catch {
    return false;
  }
}

describe('malformed payloads', () => {
  test('a string length past the payload drops one packet and keeps the connection', async () => {
    // The commonest malformed payload: a u16 length claiming more bytes than the body holds.
    // Nothing is applied and the frame itself was well-formed, so the session must survive.
    const c = await channelClient('mal');
    // C->S 16 is `str msg`: claim 0x0500 bytes, supply four.
    c.sendRaw(16, new Uint8Array([0x05, 0x00, 0x61, 0x62, 0x63, 0x64]));
    await Bun.sleep(150);
    expect(await stillUsable(c)).toBe(true);
    c.end();
  });

  test('every log-only opcode tolerates garbage without killing the session', async () => {
    // These handlers consume variable-length fields, so a truncated payload reaches into the
    // reader. A throw there must cost one packet.
    const c = await channelClient('garb');
    for (const op of [108, 129, 130, 131, 134, 136, 137, 138, 141, 143, 146, 148, 149, 333]) {
      c.sendRaw(op, new Uint8Array([0xff, 0xff]));
    }
    await Bun.sleep(250);
    expect(await stillUsable(c)).toBe(true);
    c.end();
  });

  test('an empty body is not an error for any handler', async () => {
    // A zero-length body is legal framing with no fields. Handlers that read unconditionally
    // would throw before the "remaining" checks, so this covers the guards themselves.
    const c = await channelClient('empt');
    for (const op of [9, 14, 16, 20, 21, 40, 70, 71, 72, 79, 80, 86, 87, 88, 89, 90, 91, 92,
                      93, 94, 95, 96, 97, 107, 108, 109, 110, 111, 112, 113, 120, 123, 125,
                      126, 129, 130, 131, 134, 136, 137, 138, 141, 142, 143, 145, 146, 147,
                      148, 149, 150, 296, 301, 320, 329, 333]) {
      c.sendRaw(op, new Uint8Array());
    }
    await Bun.sleep(300);
    expect(await stillUsable(c)).toBe(true);
    c.end();
  });
});
