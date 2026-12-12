/**
 * Session phase and the two lobby flags, checked against `emu_server.py`.
 *
 * Two separate things were wrong here, and they hid each other:
 *
 *   1. **One flag did two jobs.** The reference keeps `lobby_ready` (`:238`) and `welcome_sent`
 *      (`:262`) apart because they have different lifetimes: `_mark_lobby_ready` (`:3964-3971`)
 *      sets `lobby_ready` whenever the session is in the lobby, but greets only `if not
 *      welcome_sent`. `leave_room` clears the first (`:4730`, at the very top) and leaves the
 *      second alone. With a single flag the greeting could only ever be right for one of the two
 *      cases, and `lobbyReady` could never go false again after the first entry.
 *
 *   2. **The `select_channel` phase did not exist.** `:1568` and `:1592` gate C->S 9 and C->S 5
 *      on `sess.phase == "select_channel"`. TS called that window `lobby` -- a channel-server
 *      concept -- and gated neither opcode, so a socket that had sent nothing but Stage B could
 *      still obtain a redirect, and a session could choose a channel twice.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { Client, loginToChannel, sendAccountName, stageAandB } from './harness.ts';
import type { Session } from '../src/server/session.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const servers: BnbServer[] = [];
const clients: Client[] = [];

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  for (const s of servers.splice(0)) await s.stop?.();
});

function make(): Promise<{ loginPort: number; channelPort: number }> {
  const server = new BnbServer({
    host: '127.0.0.1',
    loginPort: 0,
    channelPort: 0,
    redirectIp: '127.0.0.1',
    defaultMapId: 298,
    assetRoot: ROOT,
    log: () => {},
  });
  servers.push(server);
  return server.start();
}

describe('C->S 5 and C->S 9 are gated on the select_channel phase', () => {
  test('before Stage B, C->S 5 gets no redirect at all', async () => {
    // Stage A received, nothing sent. `:1592` would not match, so the reference falls through and
    // answers nothing -- the client must not be handed a redirect, and especially not a ticket.
    const c = await Client.connect((await make()).loginPort);
    clients.push(c);
    await c.next(0, true);
    c.send(new PacketWriter(5, 2).u8(1).u32(0));
    const code = await c.until(7, 700).then((x) => new PacketReader(x.pkt.payload, 3).u8()).catch(() => null);
    expect(code).toBeNull();
  });

  test('after Stage B the same packet succeeds', async () => {
    // Positive control: the gate must be a phase check, not "always refuse C->S 5".
    const ports = await make();
    const c = await stageAandB(ports.loginPort);
    clients.push(c);
    sendAccountName(c, 'phase-positive');
    c.send(new PacketWriter(5, 2).u8(1).u32(0));
    const code = await c.until(7).then((x) => new PacketReader(x.pkt.payload, 3).u8());
    expect(code).toBe(1);
  });

  test('a second C->S 5 is refused, so a session cannot switch channels on one redirect', async () => {
    const ports = await make();
    const c = await stageAandB(ports.loginPort);
    clients.push(c);
    sendAccountName(c, 'phase-second');
    c.send(new PacketWriter(5, 2).u8(1).u32(0));
    expect(await c.until(7).then((x) => new PacketReader(x.pkt.payload, 3).u8())).toBe(1);
    // The first choice consumed the phase (`:1779` moves on here). A second one must produce
    // nothing rather than a second redirect with a second ticket to another channel.
    c.send(new PacketWriter(5, 2).u8(2).u32(1));
    const second = await c.until(7, 700).then((x) => new PacketReader(x.pkt.payload, 3).u8()).catch(() => null);
    expect(second).toBeNull();
  });

  test('C->S 9 before Stage B is refused', async () => {
    const c = await Client.connect((await make()).loginPort);
    clients.push(c);
    await c.next(0, true);
    c.send(new PacketWriter(9, 2).u32(0));
    // S->C 76 is the hash echo; S->C 10 the roster push. Neither may arrive.
    const echoed = await c.until(76, 700).then(() => true).catch(() => false);
    expect(echoed).toBe(false);
  });
});

describe('lobbyReady and welcomeSent are separate flags', () => {
  /** The live session for an account, so the flags can be read directly. */
  function sessionFor(server: BnbServer, account: string): Session {
    const sessions = (server as unknown as { channelDispatcher: { sessions: Set<Session> } })
      .channelDispatcher.sessions;
    const found = [...sessions].find((s) => s.account === account);
    if (found === undefined) throw new Error(`no session for ${account}`);
    return found;
  }

  test('leaving a room clears lobbyReady but not welcomeSent', async () => {
    // `:4730` clears `lobby_ready` at the top of `leave_room`; `:2066` re-states it at the caller.
    // Neither touches `welcome_sent`. This is the distinction a single flag could not express:
    // the player is no longer "in the lobby" but has still been greeted on this channel.
    const server = new BnbServer({
      host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1',
      defaultMapId: 298, assetRoot: ROOT, log: () => {},
    });
    servers.push(server);
    const ports = await server.start();
    const c = await loginToChannel(ports, 'leaver');
    clients.push(c);

    c.send(new PacketWriter(64, 2).u16(0));
    await c.until(21); // the welcome line
    let s = sessionFor(server, 'leaver');
    expect(s.lobbyReady).toBe(true);
    expect(s.welcomeSent).toBe(true);

    c.send(new PacketWriter(80, 2).u16(0));
    await c.until(78);
    c.send(new PacketWriter(75, 2).string('r').string('').u8(0).u8(1).u8(0).u8(14).u32(0));
    await c.until(79);
    c.send(new PacketWriter(78, 2)); // leave
    await Bun.sleep(200);

    s = sessionFor(server, 'leaver');
    expect(s.roomId).toBeNull();
    expect(s.lobbyReady).toBe(false); // `:4730`
    expect(s.welcomeSent).toBe(true); // untouched by leave_room
  });

  test('re-entering the lobby restores lobbyReady without a second greeting', async () => {
    // The observable consequence of the split: `_mark_lobby_ready` runs again (lobbyReady false
    // again) but the `if not welcome_sent` guard suppresses the chat line.
    const server = new BnbServer({
      host: '127.0.0.1', loginPort: 0, channelPort: 0, redirectIp: '127.0.0.1',
      defaultMapId: 298, assetRoot: ROOT, log: () => {},
    });
    servers.push(server);
    const ports = await server.start();
    const c = await loginToChannel(ports, 'returner');
    clients.push(c);

    c.send(new PacketWriter(64, 2).u16(0));
    await c.until(21);
    c.send(new PacketWriter(80, 2).u16(0));
    await c.until(78);
    c.send(new PacketWriter(75, 2).string('r').string('').u8(0).u8(1).u8(0).u8(14).u32(0));
    await c.until(79);
    c.send(new PacketWriter(78, 2));
    await Bun.sleep(200);
    c.send(new PacketWriter(64, 2).u16(0));
    await Bun.sleep(250);

    const s = sessionFor(server, 'returner');
    expect(s.lobbyReady).toBe(true); // restored by markLobbyReady
    // No second welcome: the oracle's `welcome_sent` is still true.
    const again = await c.until(21, 500).then(() => true).catch(() => false);
    expect(again).toBe(false);
  });
});
