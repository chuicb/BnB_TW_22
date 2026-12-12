/**
 * The two numbers login and the relay have to agree on (spec 5.1, `sub_5A2042 -> sub_5B206F`).
 *
 * Login advertises the channel listener's *bound* port in S->C 7, and the client derives its
 * UDP target from that same number as `channelPort + 1`. Nothing on the login leg carries the
 * relay port, so "the relay is one above the redirect" is the entire contract -- and it was
 * never asserted. Both halves were individually correct while the pair could drift:
 * `--game-port 0` made login advertise the bound port (say 46055) and bound the relay to port 1,
 * i.e. 46054 below the address clients dial. An unprivileged operator got `bind EACCES ::`,
 * which names neither the flag nor the relay; a privileged one would have got a silently
 * unreachable relay.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { parseCli, toServerConfig } from '../src/index.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const servers: BnbServer[] = [];

afterEach(async () => {
  for (const s of servers.splice(0)) await s.stop();
});

/** A TCP port that is free right now: bind 0, read it, release it. */
function freeTcpPort(): number {
  const probe = Bun.listen({ hostname: '127.0.0.1', port: 0, socket: { data() {} } });
  const port = probe.port;
  probe.stop(true);
  return port;
}

describe('the relay sits at the redirect port + 1', () => {
  test('an OS-assigned channel port puts the relay one above it, not one above 0', async () => {
    // Through the real CLI translation, so the `--game-port 0` path is what is under test.
    const cfg = toServerConfig(parseCli(['--database', ':memory:', '--host', '127.0.0.1', '--game-port', '0', '--port', '0']));
    expect(cfg.udpPort).toBeNull();
    const server = new BnbServer({ ...cfg, assetRoot: ROOT, log: () => {} });
    servers.push(server);
    const ports = await server.start();
    expect(ports.channelPort).toBeGreaterThan(1024);
    // The invariant: exactly one above the *bound* channel port. Deriving from the configured
    // 0 gives 1, and off-by-anything makes every hole punch go nowhere.
    expect(ports.udpPort).toBe(ports.channelPort + 1);
  }, 20_000);

  test('an explicit channel port still lands the relay one above it', async () => {
    const channelPort = freeTcpPort();
    const server = new BnbServer({
      host: '127.0.0.1',
      loginPort: 0,
      channelPort,
      redirectIp: '10.20.30.40',
      defaultMapId: 298,
      defaultMapName: 'Village00',
      udpPort: null, // derive -> channelPort + 1
      assetRoot: ROOT,
      log: () => {},
    });
    servers.push(server);
    const ports = await server.start();
    expect(ports.channelPort).toBe(channelPort);
    expect(ports.udpPort).toBe(channelPort + 1);
  }, 20_000);

  test('--no-udp leaves no relay, so nothing advertises one', async () => {
    const cfg = toServerConfig(parseCli(['--database', ':memory:', '--host', '127.0.0.1', '--no-udp', '--game-port', '0']));
    const server = new BnbServer({ ...cfg, assetRoot: ROOT, log: () => {} });
    servers.push(server);
    const ports = await server.start();
    // 0 means "no relay bound" in the ports record, and `udp` is null so S->C 135 advertises
    // relayIp 0 -- the same thing the oracle does with `udp_port=None`.
    expect(server.udp).toBeNull();
    expect(ports.udpPort).toBe(0);
  }, 20_000);

  test('an explicit --udp-port that is taken names the flag, not the channel', async () => {
    // The other arm of the same message: when the operator named the port, blaming
    // `channelPort + 1` would send them looking at a flag they did not use.
    const blocker = await Bun.udpSocket({ hostname: '127.0.0.1', port: 0, socket: { data() {} } });
    try {
      const server = new BnbServer({
        host: '127.0.0.1',
        loginPort: 0,
        channelPort: 0,
        redirectIp: '10.20.30.40',
        defaultMapId: 298,
        defaultMapName: 'Village00',
        udpPort: blocker.port, // explicit, and already held
        assetRoot: ROOT,
        log: () => {},
      });
      servers.push(server);
      let message = '';
      try {
        await server.start();
      } catch (err) {
        message = (err as Error).message;
      }
      expect(message).toContain('MTUDP relay could not bind');
      expect(message).toContain(String(blocker.port));
      expect(message).toContain('from --udp-port');
      expect(message).not.toContain('channelPort + 1');
    } finally {
      blocker.close();
    }
  }, 20_000);

  test('a relay bind failure names the derived port and where it came from', async () => {
    // The relay binds a *UDP* socket, so the squatter must be UDP on that exact port. A TCP
    // squatter would not collide and the test would pass for the wrong reason.
    const channelPort = freeTcpPort();
    const derived = channelPort + 1;
    const blocker = await Bun.udpSocket({ hostname: '127.0.0.1', port: derived, socket: { data() {} } });
    try {
      const server = new BnbServer({
        host: '127.0.0.1',
        loginPort: 0,
        channelPort,
        redirectIp: '10.20.30.40',
        defaultMapId: 298,
        defaultMapName: 'Village00',
        udpPort: null, // derive -> channelPort + 1, which `blocker` holds
        assetRoot: ROOT,
        log: () => {},
      });
      servers.push(server);
      let message = '';
      try {
        await server.start();
      } catch (err) {
        message = (err as Error).message;
      }
      expect(message).toContain('MTUDP relay could not bind');
      expect(message).toContain(String(derived));
      // The message must say *why* that number, or an operator goes looking at the TCP flags.
      expect(message).toContain('channelPort + 1');
      // And the channel that did bind must not stay bound.
      expect(server.channel.port).toBe(-1);
      expect(server.login.port).toBe(-1);
    } finally {
      blocker.close();
    }
  }, 20_000);
});
