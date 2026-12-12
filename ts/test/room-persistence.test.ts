import { afterAll, afterEach, describe, expect, test } from 'bun:test';
import { AccountStore } from '../src/db/accounts.ts';
import { openDatabase } from '../src/db/schema.ts';
import { parseCli, toServerConfig } from '../src/index.ts';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { Client, loginToChannel } from './harness.ts';

const dir = mkdtempSync(join(tmpdir(), 'bnb-room-restart-'));
const servers: BnbServer[] = [];
const clients: Client[] = [];
afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  await Bun.sleep(50);
  for (const s of servers.splice(0)) s.stop();
});

async function start(path: string, log: (msg: string) => void = () => {}): Promise<{ server: BnbServer; ports: { loginPort: number; channelPort: number } }> {
  const server = new BnbServer({
    host: '127.0.0.1', loginPort: 0, channelPort: 0,
    redirectIp: '127.0.0.1', databasePaths: path, log,
  });
  servers.push(server);
  return { server, ports: await server.start() };
}

async function create(ports: { loginPort: number; channelPort: number }, account: string): Promise<number> {
  const client = await loginToChannel(ports, account);
  clients.push(client);
  client.send(new PacketWriter(75, 2).string('restart test').string('').u8(2).u8(1).u8(0).u8(14).u32(7));
  const reply = await client.until(79, 3000);
  const r = new PacketReader(reply.pkt.payload, 3);
  expect(r.u8()).toBe(0);
  r.u16();
  return r.u32();
}

describe('room IDs survive a SQLite-backed restart', () => {
  test('the CLI database option survives a server restart', () => {
    const path = join(dir, 'cli.sqlite');
    const config = toServerConfig(parseCli(['--database', path]));
    const first = new BnbServer(config);
    first.accountStore.ensure('persisted', 'persisted', 1);
    first.stop();
    const second = new BnbServer(config);
    expect(second.accountStore.get('persisted')?.uid).toBe(1001);
    second.stop();
  });

  test('a second server can create a room without overwriting or colliding with history', async () => {
    const path = join(dir, 'restart.sqlite');
    const first = await start(path);
    const oldId = await create(first.ports, 'restart-first');
    clients.pop()!.end();
    await Bun.sleep(50);
    first.server.stop();
    servers.pop();

    const second = await start(path);
    const newId = await create(second.ports, 'restart-second');
    expect(newId).toBeGreaterThan(oldId);
    const rows = second.server.database.query<{ room_id: number }, []>('SELECT room_id FROM rooms ORDER BY room_id').all();
    expect(rows.map((r) => r.room_id)).toEqual([oldId, newId]);
    const room = second.server.channelDispatcher.lobby.get(newId)!;
    const record = second.server.database.query<{
      world: number; channel: number; chief_uid: number; map_id: number; mode: number;
      f2002: number; map_group: number; max_slots: number;
    }, [number]>(`SELECT world, channel, chief_uid, map_id, mode, f2002, map_group, max_slots
                   FROM rooms WHERE room_id = ?`).get(newId)!;
    expect(record).toEqual({ world: room.world, channel: room.channel, chief_uid: room.chiefUid,
      map_id: room.mapId, mode: room.mode, f2002: room.f2002, map_group: room.group,
      max_slots: room.maxSlots });
    expect([record.mode, record.f2002, record.map_group]).toEqual([2, 14, 7]);
    expect(record.chief_uid).toBeGreaterThan(0);
  });

  test('stopping with an active room finalizes its audit before closing SQLite', async () => {
    const path = join(dir, 'stop-active.sqlite');
    const logs: string[] = [];
    const first = await start(path, (msg) => logs.push(msg));
    const id = await create(first.ports, 'stop-active');
    expect(first.server.database.query<{closed: number}, [number]>('SELECT closed FROM rooms WHERE room_id = ?').get(id)?.closed).toBe(0);
    first.server.stop();
    servers.pop();
    await Bun.sleep(50); // flush late socket close callbacks if any
    const db = openDatabase(path);
    try {
      expect(db.query<{closed: number}, [number]>('SELECT closed FROM rooms WHERE room_id = ?').get(id)?.closed).toBe(1);
      expect(logs.filter(msg => msg.includes('audit close failed'))).toEqual([]);
    } finally { db.close(); }
  });

  test('legacy history seeds the sequence and an unused reservation is not reused', () => {
    const path = join(dir, 'legacy.sqlite');
    const original = openDatabase(path);
    original.run('DROP TABLE server_sequences'); // schema before this migration
    original.run("INSERT INTO rooms (room_id, room_no, title, chief_uid) VALUES (41, 0, 'old', 1)");
    original.run("INSERT INTO round_log (room_id, map_id, team_mode, outcome, winners) VALUES (67, 1, 0, 'old', '')");
    original.close();
    const upgraded = openDatabase(path);
    expect(new AccountStore(upgraded).allocateRoomId()).toBe(68);
    upgraded.run('DELETE FROM rooms');
    upgraded.run('DELETE FROM round_log');
    upgraded.close();
    const reopened = openDatabase(path);
    expect(new AccountStore(reopened).allocateRoomId()).toBe(69);
    reopened.close();
  });

  test('reservations on separate connections do not collide', () => {
    const path = join(dir, 'connections.sqlite');
    const a = openDatabase(path);
    const b = openDatabase(path);
    expect(new AccountStore(a).allocateRoomId()).toBe(1);
    expect(new AccountStore(b).allocateRoomId()).toBe(2);
    expect(new AccountStore(a).allocateRoomId()).toBe(3);
    a.close();
    b.close();
  });

  test('u32 exhaustion refuses a room instead of wrapping', async () => {
    const { server, ports } = await start(join(dir, 'exhausted.sqlite'));
    server.database.run("UPDATE server_sequences SET value = 4294967295 WHERE name = 'room_id'");
    const client = await loginToChannel(ports, 'exhausted');
    clients.push(client);
    client.send(new PacketWriter(75, 2).string('no id').string('').u8(0).u8(1).u8(0).u8(0).u8(0).u32(0));
    const reply = await client.until(79, 3000);
    expect(new PacketReader(reply.pkt.payload, 3).u8()).toBe(3);
    expect(server.channelDispatcher.lobby.roomCount).toBe(0);
  });

  test('a missing sequence rejects creation with a reply, rather than reusing IDs', async () => {
    const { server, ports } = await start(join(dir, 'missing-sequence.sqlite'));
    // Leave account_uid intact so login works; only the room allocator is under test.
    server.database.run("DELETE FROM server_sequences WHERE name = 'room_id'");
    const client = await loginToChannel(ports, 'missing-sequence');
    clients.push(client);
    client.send(new PacketWriter(75, 2).string('no id').string('').u8(0).u8(1).u8(0).u8(0).u32(0));
    const reply = await client.until(79, 3000);
    expect(new PacketReader(reply.pkt.payload, 3).u8()).toBe(3);
    expect(server.channelDispatcher.lobby.roomCount).toBe(0);
  });

  test('a broken optional audit table does not suppress room open or close', async () => {
    const messages: string[] = [];
    let notifyClose!: () => void;
    const closed = new Promise<void>((resolve) => { notifyClose = resolve; });
    const { server, ports } = await start(join(dir, 'audit-failure.sqlite'), (msg) => {
      messages.push(msg);
      if (msg.includes('audit close failed')) notifyClose();
    });
    server.database.run('DROP TABLE rooms');
    const roomId = await create(ports, 'audit-failure');
    expect(roomId).toBe(1);
    expect(server.channelDispatcher.lobby.get(roomId)).toBeDefined();
    expect(messages.some((msg) => msg.includes('audit open failed'))).toBe(true);
    clients.pop()!.end();
    await Promise.race([closed, Bun.sleep(3000).then(() => { throw new Error('close was not observed'); })]);
    expect(server.channelDispatcher.lobby.get(roomId)).toBeUndefined();
  });
});

// `dir` is outside the repository; remove it after this test module has finished.
afterAll(() => rmSync(dir, { recursive: true, force: true }));
