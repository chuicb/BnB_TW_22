/**
 * Deferred prepare baseline ordering (spec L998; emu_server.py:2128-2130).
 *
 * Entering a room defers the 93/102/104 rebuild, because the client has just been told to switch
 * to stage 12 and cannot apply prepare packets until its next recv batch. The reference flushes
 * that deferral on three occasions: the 250 ms fallback timer, a C->S 14 heartbeat, and -- the
 * one this file is about -- *any* prepare-stage action, which proves the switch already happened
 * and must therefore be applied against a client that has been told the current state.
 *
 * The action-flush is not an optimisation. Without it, a client that enters a room and presses a
 * button inside the 250 ms window has the action applied against state it was never sent, and the
 * deferred rebuild then lands and silently overwrites what the user just saw happen.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { Client, loginToChannel } from './harness.ts';
import { PacketWriter } from '../src/wire/packet.ts';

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

/** The deferral map, reached by cast: it is the only observable that separates "flushed here" from "the timer got there first". */
function pendingCount(server: BnbServer): number {
  const d = server.channelDispatcher as unknown as { prepareSync: Map<unknown, unknown> };
  return d.prepareSync.size;
}

describe('deferred prepare baseline', () => {
  test('a prepare action flushes a pending deferral instead of waiting for the timer', async () => {
    const { server, ports } = await start();
    const chief = await loginToChannel(ports, 'psChief');
    clients.push(chief);

    // Create a room. C->S 75 -> the 93/102/104 rebuild is deferred by PREPARE_SYNC_DELAY_MS (250).
    chief.send(new PacketWriter(75, 2).string('ps').string('').u8(0).u8(1).u8(0).u8(0).u8(0).u32(0));

    // Sample well inside the window. If this is 0 the test proves nothing, so assert it is 1 --
    // a positive control that the deferral is genuinely outstanding at the moment we act.
    await Bun.sleep(15);
    expect(pendingCount(server)).toBe(1);

    // Now act. C->S 87 (map select) is one of the reference's ten prepare-stage opcodes; it must
    // flush the pending baseline *before* applying the map change.
    chief.send(new PacketWriter(87, 2).u16(0).u32(0));
    await Bun.sleep(15);

    // Still inside the 250 ms window, and the deferral is gone: only the action flush can have
    // done that. A fix that merely waited for the timer would leave this at 1.
    expect(pendingCount(server)).toBe(0);
  }, 20_000);

  test('a non-prepare opcode does not flush', async () => {
    // The counterpart matters as much as the fix. If the guard were dropped and *every* opcode
    // flushed, prepare packets would be delivered to sessions that are not in a prepare room --
    // and this test would fail while the previous one still passed.
    const { server, ports } = await start();
    const chief = await loginToChannel(ports, 'psChief2');
    clients.push(chief);

    chief.send(new PacketWriter(75, 2).string('ps2').string('').u8(0).u8(1).u8(0).u8(0).u8(0).u32(0));
    await Bun.sleep(15);
    expect(pendingCount(server)).toBe(1);

    // C->S 40 (map unlock request) is a lobby/menu opcode, not a prepare-stage one. It must leave
    // the deferral alone, because it says nothing about whether the client reached stage 12.
    chief.send(new PacketWriter(40, 2).u16(0));
    await Bun.sleep(15);
    expect(pendingCount(server)).toBe(1);
  }, 20_000);

  test('the trigger set is the reference ten', async () => {
    // Read the set out of the source rather than restating the fix: a list that silently drifts
    // away from emu_server.py:2129 is the failure mode worth catching here.
    const src = await Bun.file(new URL('../src/server/channel.ts', import.meta.url).pathname).text();
    const m = /PREPARE_SYNC_TRIGGER_OPS[^=]*=\s*new Set\(\[([^\]]+)\]\)/.exec(src);
    expect(m).not.toBeNull();
    const got = m![1]!.split(',').map((x) => Number(x.trim()));
    expect(got).toEqual([75, 81, 86, 87, 88, 89, 90, 93, 94, 96]);
  });
});
