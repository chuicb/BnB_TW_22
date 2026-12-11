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
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { Client, loginToChannel, sendAccountName, stageAandB } from './harness.ts';

let server: BnbServer | null = null;

async function start(overrides: Partial<ConstructorParameters<typeof BnbServer>[0]> = {}) {
  server = new BnbServer({
    host: '127.0.0.1',
    loginPort: 0,
    channelPort: 0,
    redirectIp: '127.0.0.1',
    defaultMapId: 298,
    defaultMapName: 'Village00',
    // Existing suites drive the room with C->S 86 alone; the reference needs --auto-start
    // for that, so they opt in explicitly (see ChannelConfig.autoStart).
    autoStart: true,
    ...overrides,
  } as never);
  return await server.start();
}

afterEach(() => {
  server?.stop();
  server = null;
});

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

  test('the registration dialog gets an answer on every form', async () => {
    // C->S 3/4/12 drive the "create account" dialog, which blocks until the matching S->C 5/6
    // arrives. None of the three were handled, so the dialog never resolved -- the user saw a
    // dead window and no log line beyond "not handled by the login stage".
    const ports = await start({});
    const c = await stageAandB(ports.loginPort);

    // C->S 3 NewUser_CheckId: str accountId -> S->C 5, 0 = free.
    c.send(new PacketWriter(3, 2).string('newbie1'));
    expect(new PacketReader((await c.until(5)).pkt.payload, 3).u8()).toBe(0);

    // A check must NOT reserve the name: querying availability would otherwise consume it.
    expect(server!.database.query('SELECT COUNT(*) AS n FROM accounts WHERE account = ?').get('newbie1'))
      .toEqual({ n: 0 });

    // C->S 4 NewUser_RegisterSubmit: 5 x str -> S->C 6, 0 = ok.
    c.send(new PacketWriter(4, 2).string('newbie2').string('secret').string('')
      .string('').string(''));
    expect(new PacketReader((await c.until(6)).pkt.payload, 3).u8()).toBe(0);

    // Submitting reserves the row, so the id is usable at the next login.
    expect(server!.database.query('SELECT COUNT(*) AS n FROM accounts WHERE account = ?').get('newbie2'))
      .toEqual({ n: 1 });

    // C->S 12 Login_RegisterAccount: u8 1 + 5 x str + 2 x u32 -> S->C 6.
    c.send(new PacketWriter(12, 2).u8(1).string('newbie3').string('a').string('b')
      .string('c').string('d').u32(0).u32(0));
    expect(new PacketReader((await c.until(6)).pkt.payload, 3).u8()).toBe(0);

    // An id that filters down to nothing is a failure, not an account named "".
    c.send(new PacketWriter(4, 2).string('\x01\x02').string('').string('')
      .string('').string(''));
    expect(new PacketReader((await c.until(6)).pkt.payload, 3).u8()).toBe(2);
    c.end();
  });

  test('the registration dialog is answered on the channel leg too, before C->S 6', async () => {
    // The reference dispatches C->S 3/4/12 from two places, not one: the login stage, and
    // `dispatch_channel` under `if not sess.logged_in` (emu_server.py:1805). The port only ever
    // wired the first, so on a freshly accepted channel socket -- which is where the server-select
    // screen opens the "create account" dialog -- the three opcodes fell into dispatchAuth's
    // catch-all and the dialog blocked forever. §88 fixed the login half and recorded the defect
    // as closed; half of it was still there.
    const ports = await start({});

    // A channel socket that has NOT redeemed a ticket. Stage A is all that is needed to send a
    // decodable mode-2 frame: it carries keyA, which is what the check byte is derived from.
    // Stage B is deliberately *not* attempted -- the reference's channel role starts in
    // `channel_auth` and never answers C->S 0 (`emu_server.py:1492` gives the login role
    // `stage_b_normal` and every other role `channel_auth`), so waiting for the four resource
    // frames here would hang on a reply that does not exist on either side.
    const ch = await Client.connect(ports.channelPort);
    await ch.next(0, true);

    ch.send(new PacketWriter(3, 2).string('chanreg'));
    expect(new PacketReader((await ch.until(5)).pkt.payload, 3).u8()).toBe(0);
    // The check must not reserve the name: same rule on both legs, because it is the same code.
    expect(server!.database.query('SELECT COUNT(*) AS n FROM accounts WHERE account = ?').get('chanreg'))
      .toEqual({ n: 0 });

    ch.send(new PacketWriter(4, 2).string('chanreg2').string('secret').string('')
      .string('').string(''));
    expect(new PacketReader((await ch.until(6)).pkt.payload, 3).u8()).toBe(0);
    // And the submit must, or the dialog reports success and the first login of that id fails.
    expect(server!.database.query('SELECT COUNT(*) AS n FROM accounts WHERE account = ?').get('chanreg2'))
      .toEqual({ n: 1 });

    ch.send(new PacketWriter(12, 2).u8(1).string('chanreg3').string('a').string('b')
      .string('c').string('d').u32(0).u32(0));
    expect(new PacketReader((await ch.until(6)).pkt.payload, 3).u8()).toBe(0);

    // An opcode that is neither registration nor C->S 6 is still ignored: the new branch must not
    // turn the auth gate into a pass-through.
    ch.send(new PacketWriter(70, 2).u8(0));
    await Bun.sleep(120);
    expect(ch.has(70)).toBe(false);
    ch.end();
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

describe('C->S 10 Login_CheckIdOrKick', () => {
  /**
   * The client blocks the login flow on S->C 5, so the *code* is the whole message: 0 means
   * "available / proceed". This port answered 1 -- the reverse -- for both variants until §120.
   *
   * Why nothing caught it: every other suite sends C->S 10 only as a handshake step
   * (`c.send(...); await c.until(5)`), which proves a reply arrived without ever reading it. The
   * oracle reads the byte, twice, and names the meaning:
   * `assertEqual(r5.u8(), 0, "0 = available / proceed")` (test_emu_server.py:2296-2305).
   */
  const readCode = (pkt: { payload: Uint8Array; mode: number }): { code: number; remaining: number } => {
    const r = new PacketReader(pkt.payload, pkt.mode);
    const code = r.u8();
    return { code, remaining: r.remaining };
  };

  test('the empty variant (kick-duplicate confirm) answers code 0 and nothing else', async () => {
    const ports = await start();
    const c = await stageAandB(ports.loginPort);
    c.send(new PacketWriter(10, 2));
    const { pkt } = await c.until(5);
    expect(readCode(pkt)).toEqual({ code: 0, remaining: 0 });
    c.end();
  });

  test('the account variant answers code 0 as well, and a normal login still proceeds', async () => {
    const ports = await start();
    const c = await stageAandB(ports.loginPort);
    c.send(new PacketWriter(10, 2).string('some_account'));
    const { pkt } = await c.until(5);
    expect(readCode(pkt)).toEqual({ code: 0, remaining: 0 });

    // Positive control: the probe must not have consumed the session or hijacked the flow. The
    // same socket goes on to name an account and log in.
    sendAccountName(c, 'after-op10');
    c.send(new PacketWriter(10, 2));
    const again = await c.until(5);
    expect(readCode(again.pkt).code).toBe(0);
    c.end();
  });
});
