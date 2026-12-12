import { afterEach, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { DefaultStageBResources } from '../src/server/stage-b-resources.ts';
import { BnbServer } from '../src/server/bnb-server.ts';
import { parseCli, toServerConfig } from '../src/index.ts';
import { Client } from './harness.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { adler32Bnb, ssi1Decode } from '../src/wire/smartstream.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
let server: BnbServer | undefined;
const clients: Client[] = [];
afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  await server?.stop(); server = undefined;
});

async function exchange(port: number, versions: number[]) {
  const c = await Client.connect(port); clients.push(c);
  await c.next(0, true);
  c.send(new PacketWriter(0, 2).u32(versions[0]!).u32(versions[1]!).u32(versions[2]!).u32(versions[3]!));
  const replies = [];
  for (const opcode of [189, 2, 1, 53]) {
    const pkt = await c.next(3, false, 8000);
    expect(pkt.opcode).toBe(opcode);
    replies.push(pkt);
  }
  return replies;
}

function payload(pkt: Awaited<ReturnType<Client['next']>>): Uint8Array {
  const r = new PacketReader(pkt.payload, 3);
  expect(r.u8()).toBe(1);
  const result = r.smartstream();
  expect(r.remaining).toBe(0);
  return result;
}

test('CLI bootstrap serves checked-in Stage B files and synthetic multisvr at bound login port', async () => {
  const config = toServerConfig(parseCli(['--port', '0', '--game-port', '0', '--no-udp', '--database', ':memory:', '--login-ip', '10.20.30.40', '--redirect-ip', '10.30.40.50']), { assetRoot: ROOT });
  server = new BnbServer(config);
  const ports = await server.start();
  const frames = await exchange(ports.loginPort, [0, 0, 0, 0]);
  expect(new PacketReader(frames[0]!.payload, 3).u8()).toBe(0); // missing fxdynimginfo
  expect(payload(frames[1]!)).toEqual(ssi1Decode(readFileSync(`${ROOT}/csysstr.ssd`)));
  expect(payload(frames[3]!)).toEqual(ssi1Decode(readFileSync(`${ROOT}/filterstr.ssd`)));
  const multisvr = payload(frames[2]!);
  // sub_5D782C consumes u8, two u32 length strings, u32, u16, ip bytes, u16, u8, u8.
  const view = new DataView(multisvr.buffer, multisvr.byteOffset, multisvr.byteLength);
  let p = 0;
  expect(view.getUint8(p++)).toBe(1);
  const text = () => { const n = view.getUint32(p, true); p += 4; const b = multisvr.subarray(p, p + n); p += n; return new TextDecoder('big5').decode(b); };
  expect(text()).toBe('Default'); expect(text()).toBe('爆爆王');
  expect(view.getUint32(p, true)).toBe(0); p += 4;
  expect(view.getUint16(p, true)).toBe(1); p += 2;
  expect([...multisvr.subarray(p, p + 4)]).toEqual([10, 20, 30, 40]); p += 4;
  expect(view.getUint16(p, true)).toBe(ports.loginPort); p += 2;
  expect(view.getUint8(p++)).toBe(8); expect(view.getUint8(p++)).toBe(0);
  expect(p).toBe(multisvr.length);
});

test('no-force compares Stage B cache versions to the encoded body that was sent', async () => {
  const config = toServerConfig(parseCli(['--port', '0', '--game-port', '0', '--no-udp', '--database', ':memory:', '--no-force-sync']), { assetRoot: ROOT });
  server = new BnbServer(config);
  const ports = await server.start();
  const first = await exchange(ports.loginPort, [0, 0, 0, 0]);
  const version = (i: number) => {
    // SmartStream inner bytes are copied verbatim in mode 3; only the outer u32 is XORed.
    const data = first[i]!.payload;
    expect(data[5]).toBe(0x18);
    const len = new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(6, true);
    expect(data.length).toBe(10 + len);
    return adler32Bnb(0, data.subarray(10));
  };
  expect(payload(first[1]!).length).toBeGreaterThan(200000);
  payload(first[2]!); payload(first[3]!);
  const second = await exchange(ports.loginPort, [0, version(1), version(2), 0]);
  expect(new PacketReader(second[1]!.payload, 3).u8()).toBe(0);
  expect(new PacketReader(second[2]!.payload, 3).u8()).toBe(0);
  expect(new PacketReader(second[3]!.payload, 3).u8()).toBe(1);
});

test('invalid login-ip is rejected even when redirect-ip is valid', () => {
  expect(() => toServerConfig(parseCli(['--login-ip', 'nope', '--redirect-ip', '127.0.0.1']), { assetRoot: ROOT })).toThrow(/login-ip/);
});


test('missing Stage B files are reported, corrupt and oversized resources fail closed', () => {
  const root = mkdtempSync(join(tmpdir(), 'bnb-stageb-'));
  try {
    const logs: string[] = [];
    const resources = new DefaultStageBResources(root, '127.0.0.1', (msg) => logs.push(msg));
    expect(resources.payloads.size).toBe(0);
    expect(logs.length).toBe(3);
    expect(logs.join(' ')).toContain('csysstr.ssd');
    writeFileSync(join(root, 'csysstr.ssd'), Buffer.from('ssi1bad'));
    expect(() => new DefaultStageBResources(root, '127.0.0.1', () => {})).toThrow();
    const oversized = randomBytes(1 << 20); oversized[0] = 0x55;
    writeFileSync(join(root, 'csysstr.ssd'), oversized);
    expect(() => new DefaultStageBResources(root, '127.0.0.1', () => {})).toThrow(/frame limit/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
