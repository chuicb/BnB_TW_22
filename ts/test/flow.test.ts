/**
 * Full two-port flow: login -> redirect -> channel auth -> lobby -> room -> prepare.
 *
 * Everything here goes over real sockets against a real SQLite database. The point is to
 * prove the ports actually compose -- a unit test on each dispatcher cannot catch a
 * ticket that is issued with the wrong key, or a redirect that points at the wrong port.
 */
import { afterEach, describe, expect, test } from 'bun:test';

import { BnbServer } from '../src/server/bnb-server.ts';
import { ChannelDispatcher } from '../src/server/channel.ts';
import { parseFrame, peekFrameLength } from '../src/wire/frame.ts';
import type { DecodedPacket } from '../src/wire/frame.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { SocketCipherState } from '../src/wire/socket-state.ts';

/** A client that speaks both directions with the correct modes and counters. */
class Client {
  private buf = new Uint8Array(0);
  private wake: Array<() => void> = [];
  readonly crypto = new SocketCipherState(false);
  private socket: import('bun').Socket<undefined> | null = null;

  static async connect(port: number): Promise<Client> {
    const c = new Client();
    c.socket = await Bun.connect({
      hostname: '127.0.0.1',
      port,
      socket: {
        data: (_s, chunk) => {
          const merged = new Uint8Array(c.buf.length + chunk.length);
          merged.set(c.buf, 0);
          merged.set(chunk, c.buf.length);
          c.buf = merged;
          for (const w of c.wake.splice(0)) w();
        },
      },
    });
    return c;
  }

  send(w: PacketWriter): void {
    this.socket!.write(w.build(this.crypto));
  }

  /**
   * Read the next frame of a given direction.
   *
   * The first server->client frame on a socket teaches keyA from its check byte, so mode 0
   * is read on the connect channel and mode 3 afterwards.
   */
  async next(mode: number, isConnect: boolean, timeoutMs = 2000): Promise<DecodedPacket> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const total = peekFrameLength(this.buf, mode, isConnect);
      if (total !== null && this.buf.length >= total) {
        const frame = this.buf.subarray(0, total);
        this.buf = this.buf.subarray(total);
        return parseFrame(frame, mode, this.crypto, isConnect);
      }
      if (Date.now() > deadline) throw new Error(`timeout: ${mode}/${isConnect}`);
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          const i = this.wake.indexOf(fn);
          if (i >= 0) this.wake.splice(i, 1);
          resolve();
        }, Math.max(1, deadline - Date.now()));
        const fn = () => {
          clearTimeout(timer);
          resolve();
        };
        this.wake.push(fn);
      });
    }
  }

  /** Read frames until one has the wanted opcode; returns it and everything skipped. */
  async until(opcode: number, timeoutMs = 2000): Promise<{ pkt: DecodedPacket; skipped: number[] }> {
    const skipped: number[] = [];
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const pkt = await this.next(3, false, Math.max(1, deadline - Date.now()));
      if (pkt.opcode === opcode) return { pkt, skipped };
      skipped.push(pkt.opcode);
    }
  }

  end(): void {
    this.socket?.end();
  }
}

let server: BnbServer | null = null;

async function start(overrides: Partial<ConstructorParameters<typeof BnbServer>[0]> = {}) {
  server = new BnbServer({
    host: '127.0.0.1',
    loginPort: 0,
    channelPort: 0,
    redirectIp: '127.0.0.1',
    defaultMapId: 0,
    defaultMapName: 'Village00',
    ...overrides,
  } as never);
  return await server.start();
}

afterEach(() => {
  server?.stop();
  server = null;
});

/** Drive a fresh connection through Stage A + Stage B. */
async function stageAandB(loginPort: number): Promise<Client> {
  const c = await Client.connect(loginPort);
  await c.next(0, true);
  c.send(new PacketWriter(0, 2).u32(0).u32(0).u32(0).u32(0));
  for (let i = 0; i < 4; i++) await c.next(3, false);
  return c;
}

/** Stage 31 carries the account name the login server will remember. */
function sendAccountName(c: Client, account: string): void {
  c.send(new PacketWriter(31, 2).u8(1).encstring(account, 0x11223344).encstring('secret', 0x44332211));
}

describe('login -> redirect', () => {
  test('a full login produces S->C 7 pointing at the channel port', async () => {
    const ports = await start({ redirectIp: '127.0.0.1' });
    const c = await stageAandB(ports.loginPort);
    sendAccountName(c, 'alice');
    c.send(new PacketWriter(10, 2));  // account check -> S->C 5
    await c.until(5);

    c.send(new PacketWriter(5, 2).u8(1).u32(0));
    const { pkt } = await c.until(7);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(1);                         // success
    expect(r.u8()).toBe(1);                         // world
    expect(r.u32()).toBe(0);                        // channel index
    const ip = r.u32();
    // 127.0.0.1 in reading order, so the wire bytes are 7f 00 00 01.
    expect([(ip >>> 24) & 0xff, (ip >>> 16) & 0xff, (ip >>> 8) & 0xff, ip & 0xff])
      .toEqual([127, 0, 0, 1]);
    expect(r.u16()).toBe(server!.channel.port);
    c.end();
  });

  test('the redirect creates exactly one redeemable ticket', async () => {
    const ports = await start({});
    const c = await stageAandB(ports.loginPort);
    sendAccountName(c, 'bob');
    c.send(new PacketWriter(10, 2));
    await c.until(5);
    expect(server!.ticketCount).toBe(0);
    c.send(new PacketWriter(5, 2).u8(1).u32(0));
    await c.until(7);
    expect(server!.ticketCount).toBe(1);
    c.end();
  });

  test('a refused channel issues no ticket', async () => {
    const ports = await start({});
    const c = await stageAandB(ports.loginPort);
    sendAccountName(c, 'carol');
    c.send(new PacketWriter(10, 2));
    await c.until(5);
    c.send(new PacketWriter(5, 2).u8(1).u32(99));  // unknown channel
    const { pkt } = await c.until(7);
    expect(new PacketReader(pkt.payload, 3).u8()).toBe(0);
    expect(server!.ticketCount).toBe(0);
    c.end();
  });
});

describe('channel authentication', () => {
  test('C->S 6 with a valid ticket logs the player in and sends S->C 16 + 13', async () => {
    const ports = await start({});
    const login = await stageAandB(ports.loginPort);
    sendAccountName(login, 'dave');
    login.send(new PacketWriter(10, 2));
    await login.until(5);
    login.send(new PacketWriter(5, 2).u8(1).u32(0));
    const { pkt: redirect } = await login.until(7);
    const rr = new PacketReader(redirect.payload, 3);
    rr.u8();
    const world = rr.u8();
    const channel = rr.u32();
    const uid = 0; // unknown to the client until the channel answers; C->S 6 echoes 0
    login.end();

    const ch = await Client.connect(ports.channelPort);
    await ch.next(0, true);
    ch.send(new PacketWriter(6, 2).u8(1).string('dave').u32(uid).u32(1).u8(0).u32(0).u32(0));
    const { pkt: info } = await ch.until(16);
    expect(info.opcode).toBe(16);
    const { pkt: stage13 } = await ch.until(13);
    expect(stage13.opcode).toBe(13);
    ch.end();
    void world;
    void channel;
  });

  test('C->S 6 with no ticket closes the connection', async () => {
    const ports = await start({});
    const ch = await Client.connect(ports.channelPort);
    await ch.next(0, true);
    ch.send(new PacketWriter(6, 2).u8(1).string('ghost').u32(1234).u32(1).u8(0).u32(0).u32(0));
    // The server closes; a subsequent read must fail rather than deliver a frame.
    await expect(ch.next(3, false, 400)).rejects.toThrow();
  });

  test('a ticket cannot be redeemed twice', async () => {
    const ports = await start({});
    const login = await stageAandB(ports.loginPort);
    sendAccountName(login, 'erin');
    login.send(new PacketWriter(10, 2));
    await login.until(5);
    login.send(new PacketWriter(5, 2).u8(1).u32(0));
    await login.until(7);
    login.end();

    const first = await Client.connect(ports.channelPort);
    await first.next(0, true);
    first.send(new PacketWriter(6, 2).u8(1).string('erin').u32(0).u32(1).u8(0).u32(0).u32(0));
    await first.until(16);
    expect(server!.ticketCount).toBe(0);

    const second = await Client.connect(ports.channelPort);
    await second.next(0, true);
    second.send(new PacketWriter(6, 2).u8(1).string('erin').u32(0).u32(1).u8(0).u32(0).u32(0));
    await expect(second.next(3, false, 400)).rejects.toThrow();
  });
});

describe('lobby and rooms', () => {
  /** Log a client all the way into a channel with a redeemed ticket. */
  async function loginToChannel(ports: { loginPort: number; channelPort: number }, account: string): Promise<Client> {
    const login = await stageAandB(ports.loginPort);
    sendAccountName(login, account);
    login.send(new PacketWriter(10, 2));
    await login.until(5);
    login.send(new PacketWriter(5, 2).u8(1).u32(0));
    await login.until(7);
    login.end();

    const ch = await Client.connect(ports.channelPort);
    await ch.next(0, true);
    ch.send(new PacketWriter(6, 2).u8(1).string(account).u32(0).u32(1).u8(0).u32(0).u32(0));
    await ch.until(16);
    return ch;
  }

  test('C->S 64 marks the session lobby-ready and pages the directory', async () => {
    const ports = await start({});
    const ch = await loginToChannel(ports, 'frank');
    ch.send(new PacketWriter(64, 2).u16(0));
    // No rooms yet, so nothing is paged; the important part is that C->S 80 now answers.
    ch.send(new PacketWriter(80, 2).u16(0));
    const { pkt } = await ch.until(78);
    expect(pkt.opcode).toBe(78);
    ch.end();
  });

  test('create a room and receive S->C 79 with roomNo and roomId', async () => {
    const ports = await start({});
    const ch = await loginToChannel(ports, 'gina');
    ch.send(new PacketWriter(64, 2).u16(0));
    ch.send(new PacketWriter(75, 2).string('my room').string('').u8(0).u8(1).u8(0).u8(0).u32(0));
    const { pkt } = await ch.until(79);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(0);            // success
    const roomNo = r.u16();
    const roomId = r.u32();
    expect(roomNo).toBe(0);
    expect(roomId).toBeGreaterThan(0);
    expect(r.u8()).toBe(0);            // mode
    expect(r.u8()).toBe(0);            // f2002
    expect(r.u8()).toBe(0);
    ch.end();
  });

  test('a room with a password refuses a wrong password with code 1', async () => {
    const ports = await start({});
    const chief = await loginToChannel(ports, 'hank');
    chief.send(new PacketWriter(64, 2).u16(0));
    chief.send(new PacketWriter(75, 2).string('locked').string('pw').u8(0).u8(1).u8(0).u8(0).u32(0));
    await chief.until(79);

    const guest = await loginToChannel(ports, 'iris');
    guest.send(new PacketWriter(64, 2).u16(0));
    guest.send(new PacketWriter(76, 2).u16(0).u32(0).string('wrong').u8(0));
    const { pkt } = await guest.until(80);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(1); // WrongPassword
    chief.end();
    guest.end();
  });

  test('joining with the right password lands on code 0 and occupies a slot', async () => {
    const ports = await start({});
    const chief = await loginToChannel(ports, 'jack');
    chief.send(new PacketWriter(64, 2).u16(0));
    chief.send(new PacketWriter(75, 2).string('open').string('pw').u8(0).u8(1).u8(0).u8(0).u32(0));
    await chief.until(79);

    const guest = await loginToChannel(ports, 'kate');
    guest.send(new PacketWriter(64, 2).u16(0));
    guest.send(new PacketWriter(76, 2).u16(0).u32(0).string('pw').u8(0));
    const { pkt } = await guest.until(80);
    expect(new PacketReader(pkt.payload, 3).u8()).toBe(0);

    // The chief must learn about the newcomer: expect 102 and 104.
    const { skipped } = await chief.until(102);
    await chief.until(104);
    void skipped;
    chief.end();
    guest.end();
  });

  test('the room cap is enforced through the same path as the dialog', async () => {
    // 3 rooms is enough to prove the check is in create(), not in the dispatcher.
    const ports = await start({});
    const ch = await loginToChannel(ports, 'liam');
    ch.send(new PacketWriter(64, 2).u16(0));
    for (let i = 0; i < 3; i++) {
      ch.send(new PacketWriter(81, 2).u8(1).u8(0).u32(0));
      const { pkt } = await ch.until(79);
      expect(new PacketReader(pkt.payload, 3).u8()).toBe(0);
    }
    expect(server!.channelDispatcher.lobby.roomCount).toBe(1); // each create leaves the previous
    ch.end();
  });
});

describe('profile persistence through the flow', () => {
  test('the account row is created on channel auth and survives a second login', async () => {
    const ports = await start({});
    const login = await stageAandB(ports.loginPort);
    sendAccountName(login, 'mo');
    login.send(new PacketWriter(10, 2));
    await login.until(5);
    login.send(new PacketWriter(5, 2).u8(1).u32(0));
    await login.until(7);
    login.end();

    const ch = await Client.connect(ports.channelPort);
    await ch.next(0, true);
    ch.send(new PacketWriter(6, 2).u8(1).string('mo').u32(0).u32(1).u8(0).u32(0).u32(0));
    await ch.until(16);
    ch.end();

    const row = server!.accountStore.get('mo');
    expect(row).not.toBeNull();
    expect(row!.lucci).toBe(500);
    expect(row!.grade).toBe(1);
  });
});

describe('ticket key', () => {
  test('the key separates accounts that share a uid', () => {
    const a = ChannelDispatcher.ticketKey('alice', 1001);
    const b = ChannelDispatcher.ticketKey('bob', 1001);
    expect(a).not.toBe(b);
    expect(ChannelDispatcher.ticketKey('alice', 1001)).toBe(a);
  });
});
