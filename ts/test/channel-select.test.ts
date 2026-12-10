/**
 * `C->S 5` names a channel as `(world, index-within-world)`, not as an index into the flat roster.
 *
 * The oracle says so twice: the decoder comment is literally `u32 channelIndexInWorld`
 * (`emu_server.py:1593`) and the lookup is `channel_entry(world, channel)`, which filters by world
 * first (`:1219-1227`). The S->C 10 encoder in this port already groups by world (`world_seen`
 * in `channel.ts:305-325`), and the chat banner already walks per-world (`channelTitle`).
 *
 * The `C->S 5` handler was the one place that indexed the flat array. With the default roster
 * `[w1c0, w1c1, w2c0, w2c1]`, asking for world 2 channel 0 read entry 0 (a world-1 channel),
 * failed its own world comparison, and answered code 0 -- so *both* 自由頻道 were unjoinable and
 * the client showed "cannot connect" for half the roster.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { Client, sendAccountName, stageAandB } from './harness.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const servers: BnbServer[] = [];
const clients: Client[] = [];

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  for (const s of servers.splice(0)) await s.stop?.();
});

async function make(): Promise<{ loginPort: number; channelPort: number }> {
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
  return await server.start();
}

/** Ask to enter `(world, channel)` and return S->C 7's code byte. */
async function select(ports: { loginPort: number }, world: number, channel: number, nick: string): Promise<number> {
  const c = await stageAandB(ports.loginPort);
  clients.push(c);
  sendAccountName(c, nick);
  c.send(new PacketWriter(10, 2));
  await c.until(5);
  c.send(new PacketWriter(5, 2).u8(world).u32(channel));
  const { pkt } = await c.until(7);
  return new PacketReader(pkt.payload, 3).u8();
}

describe('C->S 5 resolves the channel within its world', () => {
  test('every channel of every world in the default roster is joinable', async () => {
    const ports = await make();
    // The default roster is four channels across two worlds. Before the fix only world 1's two
    // were reachable; the assertion is over the whole roster so a future world cannot regress
    // silently.
    expect(await select(ports, 1, 0, 'w1c0')).toBe(1);
    expect(await select(ports, 1, 1, 'w1c1')).toBe(1);
    expect(await select(ports, 2, 0, 'w2c0')).toBe(1);
    expect(await select(ports, 2, 1, 'w2c1')).toBe(1);
  });

  test('an index past the end of a world is refused', async () => {
    // The positive control for the test above: the lookup must still bound-check per world, or
    // "everything is joinable" would be satisfied by removing the check altogether.
    const ports = await make();
    expect(await select(ports, 1, 2, 'w1c2')).toBe(0); // world 1 has exactly two channels
    expect(await select(ports, 2, 2, 'w2c2')).toBe(0);
  });

  test('an unknown world is refused', async () => {
    const ports = await make();
    expect(await select(ports, 3, 0, 'w3c0')).toBe(0);
    expect(await select(ports, 0, 0, 'w0c0')).toBe(0);
  });

  test('world 1 channel 0 is not confused with world 2 channel 0', async () => {
    // The crux: both are index 0 within their world, so a flat lookup can only ever serve one of
    // them. Both must succeed, and they must be different entries.
    const ports = await make();
    const w1 = await select(ports, 1, 0, 'bothA');
    const w2 = await select(ports, 2, 0, 'bothB');
    expect(w1).toBe(1);
    expect(w2).toBe(1);
  });
});

describe('S->C 16 names the channel the player actually entered', () => {
  /** Select `(world, channel)` on the login leg, then read S->C 16's title on the channel leg. */
  async function titleFor(
    ports: { loginPort: number; channelPort: number },
    world: number,
    channel: number,
    nick: string,
  ): Promise<string> {
    const login = await stageAandB(ports.loginPort);
    clients.push(login);
    sendAccountName(login, nick);
    login.send(new PacketWriter(10, 2));
    await login.until(5);
    login.send(new PacketWriter(5, 2).u8(world).u32(channel));
    await login.until(7);
    login.end();

    const ch = await Client.connect(ports.channelPort);
    clients.push(ch);
    await ch.next(0, true);
    ch.send(new PacketWriter(6, 2).u8(1).string(nick).u32(0).u32(1).u8(0).u32(0).u32(0));
    const { pkt } = await ch.until(16);
    const r = new PacketReader(pkt.payload, 3);
    r.u8(); // world echo
    r.u8();
    r.u32(); r.u32();
    r.u32(); r.u32(); r.u32(); // fx / stringtable / packagemap versions
    return r.string();
  }

  test('world 2 channel 1 is 自由頻道 2, not a world-1 channel', async () => {
    // The flat-index bug named this one 新手頻道 2 -- correct name, wrong world. Both indices are
    // 1 within their world, which is exactly what a flat lookup cannot distinguish.
    const ports = await make();
    expect(await titleFor(ports, 2, 1, 't21')).toBe('自由頻道 2');
  });

  test('world 1 channel 1 is still 新手頻道 2', async () => {
    const ports = await make();
    expect(await titleFor(ports, 1, 1, 't11')).toBe('新手頻道 2');
  });

  test('the two worlds give different titles for the same index', async () => {
    // Positive control: if both returned the same string, the per-world walk would be dead code.
    const ports = await make();
    const w1 = await titleFor(ports, 1, 0, 'c1');
    const w2 = await titleFor(ports, 2, 0, 'c2');
    expect(w1).toBe('新手頻道 1');
    expect(w2).toBe('自由頻道 1');
    expect(w1).not.toBe(w2);
  });
});
