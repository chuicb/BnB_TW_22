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

/**
 * Audience scope: who hears a chat line.
 *
 * `_chat_audience` (emu_server.py:4839-4845) is one function with two branches, and the port
 * had neither of them right:
 *
 *   room  -> `list(room.members.values())`           (no filtering of the sender)
 *   lobby -> `s.room_id is None and s.lobby_ready`   (not "same channel" alone)
 *
 * The practical consequences were: the speaker never saw their own line, a player who had
 * authenticated to the channel but not entered the lobby stage received lobby chat, and the
 * megaphone/ban-vote paths -- which used a channel-wide list unconditionally -- went to the
 * wrong people when used from inside a room.
 */
describe('chat audience scope', () => {
  /** Drain every frame the server has already sent; returns the opcodes in order. */
  async function drain(cli: Client, quietMs = 200): Promise<number[]> {
    const out: number[] = [];
    for (;;) {
      try {
        out.push((await cli.next(3, false, quietMs)).opcode);
      } catch {
        return out;
      }
    }
  }

  test('the speaker sees their own line in the lobby', async () => {
    const ports = await start();
    const talker = await enterLobby(ports, 'echoA');
    const listener = await enterLobby(ports, 'echoB');
    await drain(talker);
    await drain(listener);

    talker.send(new PacketWriter(16, 2).string('my own line'));
    await Bun.sleep(300);
    const own = await drain(talker);
    const theirs = await drain(listener);

    // The client echoes nothing locally, so a server that filters the sender leaves the
    // speaker's own chat pane permanently empty.
    expect(own.filter((o) => o === 21).length).toBe(1);
    // Positive control: the listener got it too, so the line was broadcast, not just mirrored.
    expect(theirs.filter((o) => o === 21).length).toBe(1);
  }, 20_000);

  test('a channel session that has not entered the lobby receives no lobby chat', async () => {
    const ports = await start();
    const talker = await enterLobby(ports, 'scopeA');
    // Channel auth done (so it is in `sessions`) but C->S 64 never sent, so `lobbyReady` is
    // still false -- the reference's `s.lobby_ready` term.
    const raw = await loginToChannel(ports, 'scopeB');
    clients.push(raw);
    await Bun.sleep(250);
    await drain(talker);
    await drain(raw);

    talker.send(new PacketWriter(16, 2).string('lobby only'));
    await Bun.sleep(350);
    expect((await drain(raw)).filter((o) => o === 21).length).toBe(0);

    // Positive control: after C->S 64 the same session does receive it. Without this the
    // assertion above would also pass if chat were simply broken for everyone.
    raw.send(new PacketWriter(64, 2).u16(0));
    await raw.nthOpcode(21, 0, 3000); // the stage-11 welcome line means lobbyReady took effect
    await drain(talker);
    await drain(raw);
    talker.send(new PacketWriter(16, 2).string('now you see it'));
    await Bun.sleep(350);
    expect((await drain(raw)).filter((o) => o === 21).length).toBe(1);
  }, 20_000);

  test('a megaphone sent from inside a room reaches the room, not the channel', async () => {
    const ports = await start();
    const chief = await enterLobby(ports, 'megA');
    const mate = await enterLobby(ports, 'megB');
    const outsider = await enterLobby(ports, 'megC');
    await drain(chief);
    await drain(mate);
    await drain(outsider);

    chief.send(new PacketWriter(75, 2).string('meg').string('').u8(0).u8(1).u8(0).u8(14).u32(0));
    const p79 = await chief.until(79);
    const r79 = new PacketReader(p79.pkt.payload, 3);
    r79.u8();
    const roomNo = r79.u16();
    mate.send(new PacketWriter(76, 2).u16(roomNo).u32(0).string('').u8(0));
    await mate.until(80);
    await Bun.sleep(300);
    await drain(chief);
    await drain(mate);
    await drain(outsider);

    // C->S 72: u8 speakerKind, u8 itemType, str msg.
    chief.send(new PacketWriter(72, 2).u8(1).u8(15).string('gold shout'));
    await Bun.sleep(400);
    const inRoom = (await drain(mate)).filter((o) => o === 21).length;
    const inLobby = (await drain(outsider)).filter((o) => o === 21).length;
    const self = (await drain(chief)).filter((o) => o === 21).length;

    // `_chat_audience` with a room is room.members.values() -- so the room hears it, the
    // lobby does not, and the sender is included because the reference does not filter them.
    expect(inRoom).toBe(1);
    expect(self).toBe(1);
    expect(inLobby).toBe(0);
  }, 25_000);
});

describe('S->C 21 prefix injection', () => {
  /**
   * S->C 21 (`chatLine`) writes a SECOND string when the first starts with `//` -- that is how
   * system lines carry a body. A normal chat packet carries none, so a line that *starts* with
   * `//` makes every listener's client read a string that is not there.
   *
   * C->S 97 is the exposed path: it passes the body straight through as the line, with no nick
   * prefix to sit in front of it. Oracle: `sanitize_chat_text` trims and then prefixes one space
   * to any leading `/` (emu_server.py:196-198), and its test asserts the property holds on the
   * wire *bytes* (test_emu_server.py:2155-2176).
   */
  test('sanitizeText defuses a leading slash the way the reference does', async () => {
    const { sanitizeText } = await import('../src/server/packets.ts');
    // The reference's own probes, with its own expected shape.
    for (const probe of ['//x', '/x', ' //x', '\x01\x02', '  lead', '//']) {
      const cleaned = sanitizeText(probe, 160);
      expect(cleaned.startsWith('//')).toBe(false);
    }
    // Step 2 (trim) and step 3 (one space) are separately observable:
    expect(sanitizeText('  lead', 160)).toBe('lead');
    expect(sanitizeText('//x', 160)).toBe(' //x');
    expect(sanitizeText('/x', 160)).toBe(' /x');
    // Control characters are dropped, not replaced (a replacement char would still be printable).
    expect(sanitizeText('a\x01b', 160)).toBe('ab');
    // Python drops DEL but keeps C1. Exercise the helper directly so the test detects an
    // accidental C1 exclusion even if the CP950 decoder cannot produce that character.
    expect(sanitizeText('a\x7fb', 160)).toBe('ab');
    expect(sanitizeText('\x7f', 160)).toBe('');
    expect(sanitizeText('a\u0085b', 160)).toBe('a\u0085b');

    // The prefix cannot push a max-length line over its limit: truncation is last.
    expect([...sanitizeText(`/${'x'.repeat(200)}`, 10)].length).toBe(10);
  });

  test('no character encodes to bytes that start with 0x2F, so the property survives cp950', async () => {
    // The reference asserts this exhaustively over the BMP because `sanitize_chat_text` works on
    // characters while the wire is bytes. Same sweep here: if any char's cp950 encoding began
    // with '/', a line could regain the prefix *after* sanitising.
    // The table is `pair -> code` (cp950-table.ts), generated from Python's codec, where a pair
    // is the big-endian 2-byte encoding. Reading the table directly tests the same property the
    // reference's exhaustive sweep does -- "no double-byte char begins with 0x2F" -- without
    // depending on how the encoder is wired.
    const { cp950Records } = await import('../src/wire/cp950-table.ts');
    const offenders: number[] = [];
    for (const [pair] of cp950Records()) {
      if ((pair >> 8) === 0x2f) offenders.push(pair);
    }
    expect(cp950Records().length).toBeGreaterThan(1000); // positive control: the sweep is real
    expect(offenders).toEqual([]);
  });

  test('a hostile C->S 97 body reaches the listener with the prefix defused', async () => {
    const ports = await start();
    const talker = await enterLobby(ports, 'injA');
    const listener = await enterLobby(ports, 'injB');

    talker.send(new PacketWriter(97, 2).string('//evil'));
    await Bun.sleep(200);

    // Read the frames the listener got and check none of them starts with '//' *without* a
    // body -- a `//` line that carries no second string is the desync this guards against.
    const lines: string[] = [];
    for (let i = 0; i < 10; i += 1) {
      let payload: Uint8Array;
      try {
        payload = await listener.nthOpcode(21, i, 200);
      } catch {
        break;
      }
      lines.push(new PacketReader(payload, 3).string());
    }
    const hostile = lines.filter((l) => l.includes('evil'));
    // Positive control: the body must actually have arrived, or the assertion proves nothing.
    expect(hostile.length).toBeGreaterThan(0);
    for (const l of hostile) expect(l.startsWith('//')).toBe(false);
  });
});
