/**
 * The chat token bucket guards a *fan-out*, so it has to be wired into every opcode that fans
 * out -- not just into the bucket itself.
 *
 * `limits.test.ts` already proves the arithmetic (`takeChatToken` allows 5, refills at 0.4 s).
 * It cannot prove the *wiring*, and the wiring is where the defects were: C->S 72 (megaphone)
 * and C->S 97 (second chat tab) both fan out to the same audience as C->S 16 but neither drew
 * from the bucket, so either was a free way to bypass the flood limit. The reference guards all
 * four: `chat_rate_allow` at emu_server.py:1818 (op72), :1956 (op97), :2076 (op16), :2089 (op20).
 *
 * These tests therefore drive the *whole dispatcher* and assert on the bucket, which is the only
 * place the two halves meet.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { CHAT_BURST } from '../src/server/channel.ts';
import type { Session } from '../src/server/session.ts';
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

async function enterLobby(ports: { loginPort: number; channelPort: number }, account: string): Promise<Client> {
  const cli = await loginToChannel(ports, account);
  clients.push(cli);
  cli.send(new PacketWriter(64, 2).u16(0));
  await cli.nthOpcode(21, 0, 3000); // the stage-11 welcome line
  return cli;
}

/**
 * The most recently admitted channel session.
 *
 * `Client` carries no uid (it is a raw socket plus decode state), so the test identifies its own
 * session by admission order. Each test starts a fresh server and enters the lobby exactly once
 * before asking, so "the last one" is unambiguous.
 */
function latestSession(server: BnbServer): Session {
  // `sessions` is private on the dispatcher; the other suites reach it through the same cast
  // (session-phase.test.ts:96, lobby-pages.test.ts:104).
  const all = [
    ...(server as unknown as { channelDispatcher: { sessions: Set<Session> } }).channelDispatcher
      .sessions,
  ];
  const s = all[all.length - 1];
  if (s === undefined) throw new Error('no channel session yet');
  return s;
}

describe('every fan-out chat opcode draws from the token bucket', () => {
  test('positive control: C->S 16 spends tokens', async () => {
    const ports = await start();
    const cli = await enterLobby(ports, 'thr16');
    const server = servers[servers.length - 1]!;
    const session = latestSession(server);
    const before = session.chatTokens;
    expect(before).toBe(CHAT_BURST);
    for (let i = 0; i < 3; i += 1) cli.send(new PacketWriter(16, 2).string(`m${i}`));
    await Bun.sleep(120);
    expect(session.chatTokens).toBeLessThan(before);
  });

  test('C->S 97 second-tab chat spends tokens', () => {
    // Same shape as above; kept as a separate case so a regression names the opcode.
    return (async () => {
      const ports = await start();
      const cli = await enterLobby(ports, 'thr97');
      const server = servers[servers.length - 1]!;
      const session = latestSession(server);
      const before = session.chatTokens;
      expect(before).toBe(CHAT_BURST);
      for (let i = 0; i < 3; i += 1) cli.send(new PacketWriter(97, 2).string(`t${i}`));
      await Bun.sleep(120);
      expect(session.chatTokens).toBeLessThan(before);
    })();
  });

  test('C->S 72 megaphone spends tokens', async () => {
    const ports = await start();
    const cli = await enterLobby(ports, 'thr72');
    const server = servers[servers.length - 1]!;
    const session = latestSession(server);
    const before = session.chatTokens;
    expect(before).toBe(CHAT_BURST);
    for (let i = 0; i < 3; i += 1) {
      cli.send(new PacketWriter(72, 2).u8(1).u8(15).string(`g${i}`));
    }
    await Bun.sleep(120);
    expect(session.chatTokens).toBeLessThan(before);
  });

  test('the bucket is shared: a burst of 97 starves a following 16', async () => {
    const ports = await start();
    const cli = await enterLobby(ports, 'thrs');
    const server = servers[servers.length - 1]!;
    // Grab the sender *before* the listener connects: `latestSession` returns the newest one, and
    // after the second `enterLobby` that would be the listener, whose bucket is untouched.
    const session = latestSession(server);
    const listener = await enterLobby(ports, 'thrl');
    for (let i = 0; i < CHAT_BURST; i += 1) cli.send(new PacketWriter(97, 2).string(`s${i}`));
    await Bun.sleep(120);
    expect(session.chatTokens).toBeLessThan(1);
    // Now C->S 16 must be refused: no S->C 21 reaches the listener for it.
    cli.send(new PacketWriter(16, 2).string('starved'));
    await Bun.sleep(200);
    // Collect whatever the listener saw. `nthOpcode` indexes *arrivals* of an opcode, so ask for
    // the ones that exist rather than poking the raw queue (whose frames may be mid-resync).
    const lines: string[] = [];
    for (let i = 0; i < 12; i += 1) {
      let payload: Uint8Array;
      try {
        payload = await listener.nthOpcode(21, i, 250);
      } catch {
        break;
      }
      lines.push(new PacketReader(payload, 3).string());
    }
    expect(lines.some((l) => l.includes('starved'))).toBe(false);
  });
});
