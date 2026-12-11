/**
 * S->C 4 `Login_Result` layout (spec L3574-3588; emu_server.py:1654-1710).
 *
 * The web-auth fallback (C->S 11) is the one path in this server that answers with S->C 4 rather
 * than the C->S 10 -> S->C 5 account query, so it is the only place the layout is written. It had
 * been written as `u8(1)` -- code 1 is "wrong password" -- followed by a four-field stub, which
 * told a client that had just authenticated successfully that its credentials were rejected.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { Client, stageAandB } from './harness.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { rollingXorEncrypt } from '../src/wire/rolling.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const clients: Client[] = [];
const servers: BnbServer[] = [];

async function start(): Promise<{ server: BnbServer; loginPort: number; channelPort: number }> {
  const server = new BnbServer({
    host: '127.0.0.1',
    loginPort: 0,
    channelPort: 0,
    redirectIp: '10.20.30.40',
    defaultMapId: 298,
    defaultMapName: 'Village00',
    // Existing suites drive the room with C->S 86 alone; the reference needs --auto-start
    // for that, so they opt in explicitly (see ChannelConfig.autoStart).
    autoStart: true,
    assetRoot: ROOT,
    log: () => {},
  });
  servers.push(server);
  const ports = await server.start();
  return { server, loginPort: ports.loginPort, channelPort: ports.channelPort };
}

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  for (const s of servers.splice(0)) await s.stop();
});

/** `u16 len + rolling-XOR bytes`, which is what `decodeEncstring` reads. */
function encstring(w: PacketWriter, text: string, seed: number): void {
  const plain = new TextEncoder().encode(text);
  const cipher = rollingXorEncrypt(plain, seed);
  w.u16(cipher.length).raw(cipher);
}

describe('S->C 4 Login_Result', () => {
  test('a web-auth login answers code 0 with a full account record', async () => {
    const { loginPort, channelPort } = await start();
    const cli = await stageAandB(loginPort);
    clients.push(cli);

    const w = new PacketWriter(11, 2);
    encstring(w, 'webgi', 0x11223344);
    encstring(w, 'sometoken', 0xaabbccdd);
    w.raw(new Uint8Array(16));
    w.u32(0);
    cli.send(w);

    const payload = await cli.nthOpcode(4, 0, 3000);
    const r = new PacketReader(payload, 3);

    // code 0 is what makes the client continue; 1 is "wrong password" and aborts the handshake.
    expect(r.u8()).toBe(0);
    expect(r.u16()).toBe(1); // loginKeyOrVer
    expect(r.u8()).toBe(1); // acctCount

    expect(r.u32()).toBe(1); // v12
    expect(r.u32()).toBe(0x0a141e28); // v14: 10.20.30.40 in reading order
    // v16: the port the channel ACTUALLY bound, not the configured one. The fixture starts
    // with `channelPort: 0`, so the two disagree: asserting 0 here asserted the defect. S->C 7
    // in the same login already reports the live port, and the reference keeps one mutable
    // `self.redirect_port` updated after the bind (`emu_server.py:1304`).
    expect(r.u32()).toBe(channelPort);
    const uid = r.u32(); // v18
    expect(uid).toBeGreaterThan(0);
    expect(r.string().length).toBeGreaterThan(0); // v19 account
    expect(r.u8()).toBe(0); // v21
    // v23 must be non-zero: the client clears its login state if any account has 0 here.
    expect(r.u32()).toBe(1);
    r.string(); // v24 nick
    r.u32(); r.u8(); r.u16(); r.u8(); r.u8(); r.u8(); r.u32(); r.u16(); // v26..v39

    // Channel-feature tail, then Feat(9)'s zero-length catalogue.
    expect(r.u8()).toBe(0); // g72
    expect(r.u8()).toBe(0); // g73
    expect(r.u8()).toBe(0); // g89
    expect(r.u8()).toBe(0); // g368
    expect(r.u16()).toBe(0); // g512
    expect(r.u8()).toBe(0); // g668
    expect(r.u32()).toBe(0); // Feat(9) entry count
    // Nothing left over: a short record would make the client read the next account's fields
    // from the wrong offsets, and a long one would leave trailing bytes it never consumes.
    expect(r.remaining).toBe(0);
  }, 20_000);
});

describe('S->C 10 Channel_ListPush', () => {
  test('the push is hasUpdate=1 plus a little-endian channel2 payload', async () => {
    // Spec L3659-3668: `u8 hasUpdate`, and when it is 1 a smartstream the client reads as
    // `channel2_%03d%s.ssd`. This server used to write a flat big-endian per-channel list into
    // op 10 with a leading 0 -- "no update" -- in front of it, so a client that believed the
    // flag kept its stale cache and one that read past it misparsed the payload.
    const { loginPort } = await start();
    const cli = await stageAandB(loginPort);
    clients.push(cli);

    cli.send(new PacketWriter(9, 2).u32(0)); // Channel_HashQuery -> S->C 76 then S->C 10
    const payload = await cli.nthOpcode(10, 0, 3000);
    const r = new PacketReader(payload, 3);

    expect(r.u8()).toBe(1); // hasUpdate: the payload follows
    const blob = r.smartstream();
    expect(r.remaining).toBe(0); // nothing after the smartstream

    // Decode the channel2 image: u16 LE count, then fixed-size records.
    const dv = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
    let off = 0;
    const count = dv.getUint16(off, true);
    off += 2;
    expect(count).toBeGreaterThan(0);

    const first = () => {
      const start = off;
      const nameLen = dv.getUint16(off, true);
      off += 2;
      const name = new TextDecoder('big5').decode(blob.subarray(off, off + nameLen));
      off += nameLen;
      off += 2; // f37900
      off += 4; // f41996
      const capacity = dv.getUint32(off, true);
      off += 4;
      const world = dv.getUint16(off, true);
      off += 2;
      off += 4; // f46092
      const population = dv.getUint32(off, true);
      off += 4;
      off += 1 + 1 + 2 + 2; // f48144, f52240, f56336, f60432
      return { name, capacity, world, population, size: off - start };
    };

    const a = first();
    expect(a.name.length).toBeGreaterThan(0);
    // §97's capacity default and the world the roster assigns -- both read little-endian here,
    // which is the point: big-endian would give 0x2c010000 for 300.
    expect(a.capacity).toBe(300);
    expect([1, 2]).toContain(a.world);

    // Every record is the same stride; a variable one would make the rest unreadable.
    if (count > 1) {
      const b = first();
      expect(b.size).toBe(a.size);
    }
  }, 20_000);
});
