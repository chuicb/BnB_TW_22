/**
 * C->S 16 `Chat_Public` -> S->C 21 (emu_server.py:2072-2084).
 *
 * C->S 16 had no test at all, which is why two defects lived here: the broadcast line was the
 * bare message body (so every public message was anonymous -- the client renders S->C 21
 * verbatim and has no other place to get a sender from), and an empty body was still fanned out.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { Client, loginToChannel } from './harness.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const clients: Client[] = [];
const servers: BnbServer[] = [];

async function start(): Promise<{ loginPort: number; channelPort: number }> {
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
  return server.start();
}

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  for (const s of servers.splice(0)) await s.stop();
});

/** S->C 21: `str line, [str body when the line starts with "//"], u8 gold`. */
function readChat(payload: Uint8Array): { line: string; gold: number } {
  const r = new PacketReader(payload, 3);
  const line = r.string();
  if (line.startsWith('//')) r.string();
  return { line, gold: r.u8() };
}

async function enterLobby(ports: { loginPort: number; channelPort: number }, account: string): Promise<Client> {
  const cli = await loginToChannel(ports, account);
  clients.push(cli);
  cli.send(new PacketWriter(64, 2).u16(0));
  await cli.nthOpcode(21, 0, 3000); // the stage-11 welcome line
  return cli;
}

describe('C->S 16 public chat', () => {
  test('the broadcast line names the sender', async () => {
    const ports = await start();
    const talker = await enterLobby(ports, 'chatA');
    const listener = await enterLobby(ports, 'chatB');

    talker.send(new PacketWriter(16, 2).string('hello there'));

    // Find the chat frame that carries the message, skipping any system lines.
    let line: string | null = null;
    for (let i = 0; i < 8 && line === null; i += 1) {
      let payload: Uint8Array;
      try {
        payload = await listener.nthOpcode(21, i, 300);
      } catch {
        break;
      }
      const chat = readChat(payload);
      if (chat.line.includes('hello there')) line = chat.line;
    }

    expect(line).not.toBeNull();
    // The sender's nick must be on the line: S->C 21 has no sender field, so a bare body leaves
    // the client with nothing to attribute the message to.
    expect(line!).toContain('chatA');
    expect(line!).toContain(' : ');
  }, 20_000);

  test('an empty body is not broadcast', async () => {
    const ports = await start();
    const talker = await enterLobby(ports, 'chatC');
    const listener = await enterLobby(ports, 'chatD');

    const before = listener.received.filter((p) => p.opcode === 21).length;
    talker.send(new PacketWriter(16, 2).string(''));
    await Bun.sleep(250);

    // Drain whatever did arrive so the count reflects the server's output, not the reader's
    // laziness -- otherwise this test passes no matter what the server does.
    for (let i = 0; i < 3; i += 1) {
      await listener.next(3, false, 120).catch(() => undefined);
    }
    const after = listener.received.filter((p) => p.opcode === 21).length;
    expect(after).toBe(before);

    // Positive control: a real message does reach this listener through the same path, so the
    // assertion above is about the empty body and not about a broken audience.
    talker.send(new PacketWriter(16, 2).string('visible'));
    for (let i = 0; i < 4; i += 1) {
      await listener.next(3, false, 200).catch(() => undefined);
    }
    const hasVisible = listener.received.some(
      (p) => p.opcode === 21 && readChat(p.payload).line.includes('visible'),
    );
    expect(hasVisible).toBe(true);
  }, 20_000);
});
