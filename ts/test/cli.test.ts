/**
 * The CLI that `package.json` has always claimed (`"module"`, `"start"`, `"self-test"`).
 *
 * Before §116 there was no `src/index.ts` at all, so `npm start` and `npm run self-test` both
 * failed with ENOENT. That is tested here at three levels:
 *
 *   1. `parseCli` maps every one of the reference CLI's 15 flags (emu_server.py:6041-6073).
 *   2. `toServerConfig` translates them without dropping or inverting one -- three of them are
 *      negative (`--no-udp`, `--no-force-sync`) and one doubles as a disable (`--udp-port 0`).
 *   3. The flags are observable on the wire, which is the only claim worth making: a flag that
 *      parses and then does nothing is the defect this section is about.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { CLI_DEFAULTS, parseCli, toServerConfig } from '../src/index.ts';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { decodeChannelList } from '../src/wire/channel-list.ts';
import { loginToChannel, sendAccountName, stageAandB, type Client } from './harness.ts';

const ROOT = new URL('../../', import.meta.url).pathname;
const servers: BnbServer[] = [];
const clients: Client[] = [];

afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  for (const s of servers.splice(0)) await s.stop?.();
});

describe('the flag table matches the reference CLI', () => {
  test('defaults are the oracle argparse defaults', () => {
    // emu_server.py:6042-6072, one line per flag.
    expect(CLI_DEFAULTS.host).toBe('0.0.0.0');
    expect(CLI_DEFAULTS.database).toBe('bnb.sqlite3');
    expect(CLI_DEFAULTS.port).toBe(8510);
    expect(CLI_DEFAULTS.gamePort).toBe(8520);
    // `--udp-port` is the one flag whose default is *not* a number here, and deliberately so:
    // the reference's argparse default is 8521, but the client never reads a default -- it sends
    // to `channelPort + 1` (spec 5.1). The two agree only at the default game port, so keeping
    // 8521 would break the invariant the moment `--game-port` is used. See the test below.
    expect(CLI_DEFAULTS.udpPort).toBeUndefined();
    expect(CLI_DEFAULTS.loginIp).toBe('127.0.0.1');
    expect(CLI_DEFAULTS.channelName).toBe('新手頻道 1');
    expect(CLI_DEFAULTS.channelCapacity).toBe(255); // DEFAULT_CHANNEL_CAPACITY
    expect(CLI_DEFAULTS.mapId).toBe(298); // DEFAULT_MAP_ID = Village00
    expect(CLI_DEFAULTS.fuseFallback).toBe(3.5);
    expect(CLI_DEFAULTS.bubbleTimeout).toBe(7.5);
    // The four `store_true` flags all default off.
    expect(CLI_DEFAULTS.noUdp).toBe(false);
    expect(CLI_DEFAULTS.allowSolo).toBe(false);
    expect(CLI_DEFAULTS.autoStart).toBe(false);
    expect(CLI_DEFAULTS.noForceSync).toBe(false);
  });

  test('every flag parses, including the negative ones', () => {
    const o = parseCli([
      '--host', '1.2.3.4', '--port', '9001', '--game-port', '9002', '--udp-port', '9003',
      '--no-udp', '--login-ip', '10.0.0.1', '--redirect-ip', '10.0.0.2',
      '--channel-name', 'lab', '--channel-capacity', '7', '--map-id', '18',
      '--allow-solo', '--auto-start', '--no-force-sync',
      '--fuse-fallback', '1.25', '--bubble-timeout', '0', '--self-test',
    ]);
    expect(o.host).toBe('1.2.3.4');
    expect(o.port).toBe(9001);
    expect(o.gamePort).toBe(9002);
    expect(o.udpPort).toBe(9003);
    expect(o.noUdp).toBe(true);
    expect(o.loginIp).toBe('10.0.0.1');
    expect(o.redirectIp).toBe('10.0.0.2');
    expect(o.channelName).toBe('lab');
    expect(o.channelCapacity).toBe(7);
    expect(o.mapId).toBe(18);
    expect(o.allowSolo).toBe(true);
    expect(o.autoStart).toBe(true);
    expect(o.noForceSync).toBe(true);
    expect(o.fuseFallback).toBe(1.25);
    expect(o.bubbleTimeout).toBe(0);
    expect(o.selfTest).toBe(true);
  });

  test('a typo is a startup error, not a silently ignored flag', () => {
    // argparse exits non-zero on an unknown option; so does this. A server that starts with
    // `--allow-soloo` and no solo mode is worse than one that refuses to start.
    expect(() => parseCli(['--allow-soloo'])).toThrow();
  });

  test('a negative number is accepted, as argparse accepts it', () => {
    // `--bubble-timeout -1` is legal in argparse and the oracle clamps it to 0 at :6085.
    // `util.parseArgs` refuses a value that starts with `-` unless it is glued with `=`; the CLI
    // must therefore accept both spellings rather than silently ending up with the default.
    expect(parseCli(['--bubble-timeout', '-1']).bubbleTimeout).toBe(-1);
    expect(parseCli(['--bubble-timeout=-1']).bubbleTimeout).toBe(-1);
    expect(parseCli(['--fuse-fallback', '-0.5']).fuseFallback).toBe(-0.5);
  });

  test('channel capacity rejects values the client u8 cannot represent', () => {
    for (const n of ['-1', '256', '1.5']) expect(() => parseCli(['--channel-capacity', n])).toThrow(/channel-capacity/);
    expect(parseCli(['--channel-capacity', '255']).channelCapacity).toBe(255);
  });

  test('a non-numeric value is rejected rather than coerced to 0', () => {
    // `?? 0` here would silently make `--map-id abc` mean Bonus01.
    expect(() => parseCli(['--map-id', 'abc'])).toThrow();
    expect(() => parseCli(['--fuse-fallback', 'soon'])).toThrow();
  });
});

describe('toServerConfig translates without dropping or inverting', () => {
  test('SQLite is persistent by default and :memory: is an explicit opt-in', () => {
    expect(toServerConfig(parseCli([])).databasePaths).toBe('bnb.sqlite3');
    expect(toServerConfig(parseCli(['--database', '/tmp/bnb-test.sqlite'])).databasePaths).toBe('/tmp/bnb-test.sqlite');
    expect(toServerConfig(parseCli(['--database', ':memory:'])).databasePaths).toBe(':memory:');
    expect(() => parseCli(['--database', ''])).toThrow(/--database/);
  });

  test('the negative flags invert; the positive ones pass through', () => {
    const on = toServerConfig(parseCli(['--allow-solo', '--auto-start']));
    expect(on.allowSolo).toBe(true);
    expect(on.autoStart).toBe(true);
    expect(on.forceResourceSync).toBe(true);

    const off = toServerConfig(parseCli(['--no-force-sync']));
    expect(off.forceResourceSync).toBe(false);
    // Omitted means "no relay at all", which is what `--no-udp` does in the oracle
    // (`udp_port=None`) and what makes S->C 135 advertise relayIp=0.
    expect(toServerConfig(parseCli(['--no-udp'])).udpPort).toBeUndefined();
    expect(toServerConfig(parseCli(['--udp-port', '0'])).udpPort).toBe(0);
  });

  test('redirect-ip falls back to login-ip, as `args.redirect_ip or args.login_ip` does', () => {
    expect(toServerConfig(parseCli(['--login-ip', '10.1.1.1'])).redirectIp).toBe('10.1.1.1');
    expect(toServerConfig(parseCli(['--login-ip', '10.1.1.1', '--redirect-ip', '10.2.2.2'])).redirectIp).toBe('10.2.2.2');
  });

  test('the relay port follows the channel port unless --udp-port is given', () => {
    // Spec 5.1: the client binds its own socket to `9200 + rand() % 799` and sends to
    // `channelPort + 1` (`sub_5A2042 -> sub_5B206F`). S->C 135 advertises one relay address for
    // every occupied slot, so if that address is not `channelPort + 1` the client hands it to
    // `CUDPPeerMan` as a *peer* candidate and every punch goes to a port nobody is listening on.
    // Match UDP then silently degrades to TCP for the whole room.
    //
    // This was a real gap: `--game-port 9000` left the relay on 8521, i.e. -479 from the
    // channel port, and nothing noticed because the differential never sets a non-default port.
    expect(toServerConfig(parseCli(['--game-port', '9000'])).udpPort).toBe(9001);
    expect(toServerConfig(parseCli([])).udpPort).toBe(8521); // 8520 + 1
    // An explicit flag still wins: the reference exposes it, and an operator may front the
    // relay with a proxy that terminates on a different port.
    expect(toServerConfig(parseCli(['--udp-port', '7000'])).udpPort).toBe(7000);
    // `--no-udp` still means "no relay at all", whatever the other flags say.
    expect(toServerConfig(parseCli(['--no-udp', '--game-port', '9000'])).udpPort).toBeUndefined();
  });

  test('--game-port 0 defers the relay port instead of deriving 1', () => {
    // Found by driving the CLI with `--game-port 0`, which both this CLI and Bun accept as
    // "let the OS pick". `gamePort + 1` then derived port **1**: an unprivileged operator got
    // `bind EACCES ::` (which names neither the flag nor the relay -- the relay was the only
    // thing failing!), and a privileged process would have bound port 1 and advertised a relay
    // no client ever sends to, because spec 5.1 has them compute `boundChannelPort + 1`.
    //
    // `null` is the sentinel for "derive it once the channel is actually bound", which is the
    // only moment the right number exists.
    expect(toServerConfig(parseCli(['--game-port', '0'])).udpPort).toBeNull();
    // A non-zero port still derives eagerly: nothing is left to discover.
    expect(toServerConfig(parseCli(['--game-port', '9000'])).udpPort).toBe(9001);
    // An explicit --udp-port 0 keeps the oracle's meaning ("ephemeral"), and must NOT be
    // rewritten into the sentinel: the operator asked for" let the OS choose", not "follow
    // the channel".
    expect(toServerConfig(parseCli(['--game-port', '0', '--udp-port', '0'])).udpPort).toBe(0);
    expect(toServerConfig(parseCli(['--udp-port', '0'])).udpPort).toBe(0);
  });

  test('out-of-range ports are rejected with the flag name, not a Bun RangeError', () => {
    // The relay failure above surfaced as a bare socket error. The same shape of failure
    // existed for every port flag: argparse takes `type=int` and says nothing about range, so
    // the reference dies inside `asyncio.start_server` naming neither flag nor value, and this
    // port died inside `Bun.listen` with `SocketOptions.port must be in the range [0, 65535]`.
    for (const bad of ['70000', '-1', '1.5']) {
      expect(() => parseCli(['--game-port', bad])).toThrow(/--game-port expects a port in 0\.\.65535/);
    }
    expect(() => parseCli(['--port', '70000'])).toThrow(/--port expects a port in 0\.\.65535/);
    expect(() => parseCli(['--udp-port', '-5'])).toThrow(/--udp-port expects a port in 0\.\.65535/);
    // The boundaries themselves are legal.
    expect(parseCli(['--game-port', '0']).gamePort).toBe(0);
    expect(parseCli(['--game-port', '65535']).gamePort).toBe(65535);
  });

  test('an IPv6 relay address is rejected at startup, not mid-match', () => {
    // The relay address rides S->C 7 / S->C 135 in a 4-byte field, so `::1` cannot be encoded.
    // Before this check the throw happened inside `relayEndpoint` while the first 135s were being
    // written, i.e. some members had already been told the round started and the rest never were.
    expect(() => toServerConfig(parseCli(['--login-ip', '::1']))).toThrow(/IPv4/);
    expect(() => toServerConfig(parseCli(['--login-ip', '10.1.1.1', '--redirect-ip', '::1']))).toThrow(/IPv4/);
    // The IPv4 form still passes, and so does every other flag combination the CLI defaults to.
    expect(toServerConfig(parseCli([])).redirectIp).toBe(CLI_DEFAULTS.loginIp);
  });

  test('seconds become milliseconds and negatives are clamped to 0 (= disabled)', () => {
    // `server.fuse_fallback = max(0.0, args.fuse_fallback)` at :6084.
    const o = toServerConfig(parseCli(['--fuse-fallback', '4.5', '--bubble-timeout', '-1']));
    expect(o.fuseFallbackMs).toBe(4500);
    expect(o.bubbleBackstopMs).toBe(0);
  });
});

describe('the flags are observable on the wire', () => {
  async function run(extra: string[]): Promise<{ server: BnbServer; ports: { loginPort: number; channelPort: number } }> {
    const config = toServerConfig(
      parseCli(['--database', ':memory:', '--port', '0', '--game-port', '0', '--udp-port', '0', ...extra]),
      { assetRoot: ROOT, log: () => {} },
    );
    const server = new BnbServer(config);
    servers.push(server);
    const ports = await server.start();
    return { server, ports };
  }

  /**
   * The roster with `capacity` and `name` is the S->C 10 `Channel_ListPush` smartstream -- the
   * `channel2` payload whose records are `{u32-length str name, u16 f37900, u8 f41996, u8 capacity, ...}`
   * (spec L644-646). S->C 4 is `Login_Result` and carries no channel data at all, which is what
   * the first draft of these two tests wrongly assumed.
   */
  async function channelRecords(extra: string[]): Promise<Array<{ name: string; capacity: number }>> {
    const { ports } = await run(extra);
    // S->C 10 is a *login-stage* packet, sent when the client announces its channel2 hash
    // (C->S 9) or on C->S 31. `loginToChannel` jumps straight to the redirect, so the login leg
    // is done by hand here -- the roster is not visible on the channel port at all.
    const cli = await stageAandB(ports.loginPort);
    clients.push(cli);
    sendAccountName(cli, 'chanuser');
    // C->S 9 is the "my channel2 hash is X" probe; the reply is S->C 76 (hash echo) followed by
    // S->C 10 carrying the roster. C->S 10 is unrelated (account availability -> S->C 5), and
    // C->S 31 only records the account name with no reply at all, so a test that stops there
    // waits forever.
    cli.send(new PacketWriter(9, 2).u32(0));
    const { pkt } = await cli.until(10);
    const r = new PacketReader(pkt.payload, 3);
    expect(r.u8()).toBe(1); // hasUpdate: the payload follows
    return decodeChannelList(r.smartstream());
  }

  test('--channel-capacity reaches the channel roster', async () => {
    // A flag that parses and does not reach this field is the "accepted and ignored" defect.
    const recs = await channelRecords(['--channel-capacity', '7']);
    expect(recs.length).toBeGreaterThan(0);
    expect(recs[0]!.capacity).toBe(7);
  });

  test('--channel-name reaches the channel roster', async () => {
    const recs = await channelRecords(['--channel-name', 'labch']);
    expect(recs[0]!.name).toBe('labch');
  });

  /** Create a one-player room and press the practice-start button (C->S 96). */
  async function soloStart(ports: { loginPort: number; channelPort: number }, nick: string): Promise<Client> {
    const cli = await loginToChannel(ports, nick);
    clients.push(cli);
    cli.send(new PacketWriter(64, 2).u16(0));
    cli.send(new PacketWriter(80, 2).u16(0));
    await cli.until(78);
    cli.send(new PacketWriter(75, 2).string('m').string('').u8(0).u8(1).u8(0).u8(14).u32(0));
    await cli.until(79);
    cli.send(new PacketWriter(96, 2).u8(0).u8(0));
    return cli;
  }

  test('--map-id reaches S->C 109 when a room starts', async () => {
    // The map is the one thing an operator sets most often, and S->C 109 carries it as a u16.
    //
    // The map must be FFA: 18 is Camp01, `mapMode 4`, and a lone chief there is one team, which
    // the reference refuses with code 5 SmallTeamNo (:4299). That refusal is correct behaviour,
    // not a bug -- see the next test, which pins it.
    const { ports } = await run(['--map-id', '298', '--allow-solo']);
    const cli = await soloStart(ports, 'mapuser');
    const { pkt } = await cli.until(109);
    expect(new PacketReader(pkt.payload, 3).u16()).toBe(298);
  });

  test('a team map refuses a lone chief with code 5, as the reference does', async () => {
    // Oracle :4299: `if sum(c > 0) < 2 and not (allow_solo or allow_small): reject(5)`. Camp01 is
    // `mapMode 4`, so a single player is a single populated team. This is the check that stops
    // `--allow-solo` from manufacturing a one-team "match" on a team map.
    const { ports } = await run(['--map-id', '18', '--allow-solo']);
    const cli = await soloStart(ports, 'teamuser');
    const { pkt } = await cli.until(112);
    expect(new PacketReader(pkt.payload, 3).u8()).toBe(5);
  });
});
