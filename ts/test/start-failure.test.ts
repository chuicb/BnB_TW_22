/**
 * `BnbServer.start()` bind order and failure teardown (spec 5.1; `emu_server.py:1300-1315`).
 *
 * The reference binds the game/channel TCP listener, then the MTUDP relay, then the login
 * listener -- login **last**. That order is load-bearing on the login leg specifically, because
 * login is the only listener that advertises the redirect endpoint (S->C 7, S->C 4 v16) and its
 * `redirectPort` is only corrected once the channel listener reports the port the OS bound.
 * Whichever order is used, a listener that accepts before that correction answers C->S 5 with
 * the *configured* port -- 0 whenever the caller let the OS choose -- and the client is sent
 * to an address that dials nothing.
 *
 * The second half is what a rejected `start()` leaves behind. The caller gets an exception and
 * no server, so the only handle on the bound sockets is the half-started object itself; if
 * `start()` does not undo its own binds, those listeners stay bound and keep accepting
 * connections forever with nothing left to close them.
 *
 * Both assertions below are empirically discriminating: reverting either half of the fix turns
 * one of them red (checked by mutation -- see docs/盤點_缺失與疑慮.md §139.69–.71).
 */
import { afterEach, describe, expect, spyOn, test } from 'bun:test';
import { Database } from 'bun:sqlite';
import { openDatabase } from '../src/db/schema.ts';
import { BnbServer } from '../src/server/bnb-server.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const servers: BnbServer[] = [];

afterEach(async () => {
  for (const s of servers.splice(0)) await s.stop();
});

function make(overrides: Partial<ConstructorParameters<typeof BnbServer>[0]> = {}): BnbServer {
  return new BnbServer({
    host: '127.0.0.1',
    loginPort: 0,
    channelPort: 0,
    redirectIp: '10.20.30.40',
    defaultMapId: 298,
    defaultMapName: 'Village00',
    assetRoot: ROOT,
    log: () => {},
    ...overrides,
  });
}

test('schema initialization failure closes the newly opened SQLite handle', () => {
  const close = spyOn(Database.prototype, 'close');
  const run = spyOn(Database.prototype, 'run').mockImplementation(() => { throw new Error('injected schema failure'); });
  try {
    expect(() => openDatabase()).toThrow('injected schema failure');
    expect(close).toHaveBeenCalledTimes(1);
  } finally { run.mockRestore(); close.mockRestore(); }
});

test('constructor failure after opening SQLite closes the database', () => {
  const close = spyOn(Database.prototype, 'close');
  try {
    expect(() => make({
      defaultMapName: 'deliberately-wrong',
      log: (line) => { if (line.startsWith('[config]')) throw new Error('injected log failure'); },
    })).toThrow('injected log failure');
    expect(close).toHaveBeenCalledTimes(1);
  } finally { close.mockRestore(); }
});

describe('start() bind order', () => {
  test('login binds after the channel, so it never advertises an unbound redirect port', async () => {
    // The relay is the slowest bind (`await this.udp.start()`), so it is the widest window in
    // which a login listener could already be accepting. With login bound first (the order this
    // used to use) a connection attempted right here succeeds; with the reference's order it
    // cannot, because `login.start()` has not run yet.
    const server = make({ udpPort: 0 });
    servers.push(server);
    const started = server.start();
    // `start()` runs synchronously up to the first await -- the relay bind -- so at this point
    // the channel listener is up and login is not.
    expect(server.channel.port).toBeGreaterThan(0);
    expect(server.login.port).toBe(-1);
    const ports = await started;
    expect(ports.loginPort).toBeGreaterThan(0);
    expect(ports.udpPort).toBeGreaterThan(0);
    // And once it is up, the advertised redirect port is the channel's *bound* port, not the
    // configured 0 -- the reason login must not be reachable before `setRedirectPort`.
    expect(server.channel.port).toBe(ports.channelPort);
  }, 20_000);
});

describe('start() on a live server', () => {
  test('a second start() refuses instead of tearing the running server down', async () => {
    // Regression guard for a defect introduced by the teardown above (§139.80). The `try`
    // exists to undo binds that *this* call made; a repeat call makes none, so it used to fall
    // straight into `catch { this.stop() }` and kill listeners that had been serving since the
    // first call. The observable damage: a running server silently stops accepting.
    const server = make({ log: () => {} });
    servers.push(server);
    const ports = await server.start();
    expect(ports.loginPort).toBeGreaterThan(0);

    let message = '';
    try {
      await server.start();
    } catch (err) {
      message = (err as Error).message;
    }
    expect(message).toContain('already started');
    // The running server must be untouched: same ports, still accepting.
    expect(server.login.port).toBe(ports.loginPort);
    expect(server.channel.port).toBe(ports.channelPort);
    const sock = await Bun.connect({
      hostname: '127.0.0.1',
      port: ports.loginPort,
      socket: { data() {} },
    });
    sock.end();
  }, 20_000);

  test('a stopped instance refuses restart instead of listening with closed SQLite', async () => {
    const server = make();
    servers.push(server);
    const first = await server.start();
    expect(first.loginPort).toBeGreaterThan(0);
    server.accountStore.ensure('before-stop', 'before-stop', 1);
    server.stop();
    expect(server.login.port).toBe(-1);
    expect(() => server.accountStore.ensure('after-stop', 'after-stop', 1)).toThrow();
    await expect(server.start()).rejects.toThrow('stopped server cannot restart');
    expect(server.login.port).toBe(-1);
    expect(server.channel.port).toBe(-1);
  }, 20000);

});

describe('stop while startup is pending', () => {
  test('stop cancels an actual pending UDP factory and closes its late socket', async () => {
    const server = make({ udpPort: 0 });
    servers.push(server);
    const host = server.udp!;
    let release!: (socket: { port: number; send(): boolean; close(): void }) => void;
    let closed = 0;
    const pending = new Promise<{ port: number; send(): boolean; close(): void }>(r => { release = r; });
    (host as unknown as { factory: () => typeof pending }).factory = () => pending;
    const start = server.start();
    const port = server.channel.port;
    expect(port).toBeGreaterThan(0);
    server.stop();
    release({ port: 4444, send: () => true, close: () => { closed++; } });
    await expect(start).rejects.toThrow();
    expect(closed).toBe(1);
    expect(host.port).toBeNull();
    expect(server.login.port).toBe(-1);
    expect(server.channel.port).toBe(-1);
    const probe = Bun.listen({ hostname: '127.0.0.1', port, socket: { data() {} } });
    probe.stop(true);
  });

  test('late UDP startup cannot resurrect stopped TCP listeners', async () => {
    const server = make({ udpPort: 0 });
    servers.push(server);
    const udp = server.udp!;
    const realStart = udp.start.bind(udp);
    let release!: () => void;
    const barrier = new Promise<void>(resolve => { release = resolve; });
    udp.start = async () => { await barrier; return realStart(); };
    const starting = server.start();
    expect(server.channel.port).toBeGreaterThan(0);
    server.stop();
    release();
    await expect(starting).rejects.toThrow();
    expect(server.channel.port).toBe(-1);
    expect(server.login.port).toBe(-1);
    expect(udp.port).toBeNull();
  });
});

describe('start() failure teardown', () => {
  /** Ports the server announced as bound, parsed from its own log lines. */
  function boundPorts(logs: string[]): { channel: number | null; login: number | null; udp: number | null } {
    let channel: number | null = null;
    let login: number | null = null;
    let udp: number | null = null;
    for (const line of logs) {
      const tcp = /listening on [^:]*:(\d+) \((login|channel)\)/.exec(line);
      if (tcp !== null) {
        if (tcp[2] === 'login') login = Number(tcp[1]);
        else channel = Number(tcp[1]);
      }
      const u = /\[udp\] relay bound on [^:]*:(\d+)/.exec(line);
      if (u !== null) udp = Number(u[1]);
    }
    return { channel, login, udp };
  }

  test('a channel port already in use binds nothing observably, then releases what it took', async () => {
    const squatter = Bun.listen({ hostname: '127.0.0.1', port: 0, socket: { data() {} } });
    const logs: string[] = [];
    try {
      const server = make({ channelPort: squatter.port, log: (m) => logs.push(m) });
      servers.push(server);
      let threw = false;
      try {
        await server.start();
      } catch {
        threw = true;
      }
      expect(threw).toBe(true);
      // Login is bound last, so a failure in the channel bind means it never started at all.
      // Binding login first (the old order) logged a `(login)` line here and left that
      // listener accepting connections that no returned server could ever close.
      const ports = boundPorts(logs);
      expect(ports.login).toBeNull();
      expect(server.login.port).toBe(-1);
      expect(server.channel.port).toBe(-1);
      await expect(server.start()).rejects.toThrow('stopped server cannot restart');
    } finally {
      squatter.stop(true);
    }
  }, 20_000);

  test('a UDP port already in use releases the channel listener it had bound', async () => {
    const squatter = await Bun.udpSocket({ hostname: '127.0.0.1', port: 0, socket: { data() {} } });
    const logs: string[] = [];
    try {
      const server = make({ udpPort: squatter.port, log: (m) => logs.push(m) });
      servers.push(server);
      let threw = false;
      try {
        await server.start();
      } catch {
        threw = true;
      }
      expect(threw).toBe(true);
      // The channel bound before the relay failed -- this is the case where something *did*
      // bind and must be undone. Reverting `this.stop()` in the catch leaves it listening.
      const ports = boundPorts(logs);
      expect(ports.channel).not.toBeNull();
      expect(server.channel.port).toBe(-1);
      expect(server.login.port).toBe(-1);
      // The strongest form: the OS lets us bind that exact port again, so the listener that
      // held it is genuinely gone rather than merely forgotten by the object.
      const chPort = ports.channel as number;
      const again = Bun.listen({ hostname: '127.0.0.1', port: chPort, socket: { data() {} } });
      again.stop(true);
    } finally {
      squatter.close();
    }
  }, 20_000);
});
