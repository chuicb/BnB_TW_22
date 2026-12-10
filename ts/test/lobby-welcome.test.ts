/**
 * Stage-11 lobby welcome line (emu_server.py:3963-3975).
 *
 * Entering the lobby sends exactly one gold S->C 21 naming the channel. It is the only
 * confirmation the client gets that its channel select took effect -- every other stage-11
 * packet is a silent list refresh -- and the reference guards it on three conditions that this
 * port had all dropped: authenticated, not closed, and *not already holding a room slot*.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { Client, loginToChannel } from './harness.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const clients: Client[] = [];
const servers: BnbServer[] = [];

async function start(): Promise<{ server: BnbServer; ports: { loginPort: number; channelPort: number } }> {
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
  return { server, ports: await server.start() };
}

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  for (const s of servers.splice(0)) await s.stop();
});

/** S->C 21: str line, [str body when line starts with "//"], u8 gold. */
function readChat(payload: Uint8Array): { line: string; body: string | null; gold: number } {
  const r = new PacketReader(payload, 3);
  const line = r.string();
  const body = line.startsWith('//') ? r.string() : null;
  return { line, body, gold: r.u8() };
}

describe('stage-11 welcome', () => {
  test('entering the lobby sends one gold system line naming the channel', async () => {
    const { ports } = await start();
    const cli = await loginToChannel(ports, 'wel1');
    clients.push(cli);

    // C->S 64 is CLobbyStage OnEnter; before it the session is authenticated but not lobby-ready.
    cli.send(new PacketWriter(64, 2).u16(0));
    const payload = await cli.nthOpcode(21, 0, 3000);
    const chat = readChat(payload);

    expect(chat.line).toBe('//System');
    expect(chat.body).not.toBeNull();
    expect(chat.body).toContain('wel1'); // the nick
    expect(chat.gold).toBe(1); // gold, not an ordinary chat line
  }, 20_000);

  test('the line is sent once, not on every lobby opcode', async () => {
    // C->S 64/80/296/301 all reach `markLobbyReady`. Without the `lobbyReady` guard the welcome
    // would repeat on every room-list page, which is what the reference's `welcome_sent` flag
    // exists to prevent.
    const { ports } = await start();
    const cli = await loginToChannel(ports, 'wel2');
    clients.push(cli);

    cli.send(new PacketWriter(64, 2).u16(0));
    await cli.nthOpcode(21, 0, 3000);

    cli.send(new PacketWriter(80, 2).u16(0)); // paging the lobby user list
    cli.send(new PacketWriter(296, 2));
    cli.send(new PacketWriter(301, 2));
    // Every one of those replies before the assertion below would complete: the op is about what
    // the client *received*, so drain until the replies to all three have landed. A bare sleep
    // left `received` short and made this assertion pass no matter how many welcomes were sent.
    for (let i = 0; i < 3; i += 1) {
      // S->C 4 96 (directory page), 26 (user list) and the two bare acks are the replies; just
      // keep reading frames until nothing new arrives for a while.
      await cli.next(3, false, 200).catch(() => undefined);
    }
    await Bun.sleep(150);

    const welcomes = cli.received.filter(
      (p) => p.opcode === 21 && readChat(p.payload).line === '//System',
    );
    expect(welcomes.length).toBe(1);
  }, 20_000);

  test('a member already holding a room slot is not marked lobby-ready', async () => {
    // The reference's third guard. Without it, a player who leaves a prepare room but keeps the
    // slot would be listed in the lobby directory *and* counted in the room, and would get a
    // second welcome line on the way back.
    const { server, ports } = await start();
    const chief = await loginToChannel(ports, 'wel3');
    clients.push(chief);

    chief.send(new PacketWriter(64, 2).u16(0));
    await chief.nthOpcode(21, 0, 3000);

    // Create a room: the session now holds a slot and a roomId.
    chief.send(new PacketWriter(75, 2).string('wroom').string('').u8(0).u8(1).u8(0).u8(0).u8(0).u32(0));
    await chief.until(93, 3000);

    const disp = server.channelDispatcher as unknown as {
      sessions: Set<{ uid: number; roomId: number | null; lobbyReady: boolean }>;
    };
    const me = [...disp.sessions].find((s) => s.uid === 1001)!;
    expect(me.roomId).not.toBeNull();

    // Force the flag back to false, then drive C->S 64 again while still holding the slot.
    me.lobbyReady = false;
    chief.send(new PacketWriter(64, 2).u16(0));
    await Bun.sleep(200);

    expect(me.lobbyReady).toBe(false);
  }, 20_000);
});
