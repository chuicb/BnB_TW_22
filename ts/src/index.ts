/**
 * Command-line entry point: the TS counterpart of `emu_server.py`'s `main()` (:6039-6100).
 *
 * This file existed in `package.json` (`"module"`, `"start"`, `"self-test"`) long before it
 * existed on disk. Every test built `BnbServer` by hand, so the library was well covered while
 * the thing an operator would actually run did not exist at all. That is the failure mode this
 * file closes: the flags below are the 15 the reference CLI accepts, and each one is wired to a
 * real config field rather than accepted-and-ignored.
 *
 * Deliberately no argument-parsing dependency: `node:util`'s `parseArgs` is in the standard
 * library and the reference uses `argparse`, so the behaviour that matters (long flags, `type=int`
 * coercion, `store_true` booleans, defaults) is reproducible without one.
 *
 * The oracle resolves several flags *after* construction (`server.fuse_fallback = ...`), because
 * they are mutable attributes there. Here they are constructor options, so `main()` passes
 * everything at once and there is no window where a server runs with a partially-applied
 * configuration.
 */
import { parseArgs } from 'node:util';
import { BnbServer } from './server/bnb-server.ts';
import type { BnbServerConfig } from './server/bnb-server.ts';
import { DEFAULT_MAP_ID } from './server/bnb-server.ts';
import { isIpv4 } from './protocol/ip.ts';

/** The reference's `DEFAULT_CHANNEL_CAPACITY` (emu_server.py:352). */
const DEFAULT_CHANNEL_CAPACITY = 255;

export interface CliOptions {
  host: string;
  port: number;
  gamePort: number;
  /**
   * `--udp-port` as given, or `undefined` when it was not.
   *
   * The absent case is meaningful: see `toServerConfig`, where an omitted flag means "follow the
   * channel port" rather than "use 8521".
   */
  udpPort: number | undefined;
  noUdp: boolean;
  loginIp: string;
  redirectIp: string | undefined;
  channelName: string;
  channelCapacity: number;
  mapId: number;
  allowSolo: boolean;
  autoStart: boolean;
  noForceSync: boolean;
  fuseFallback: number;
  bubbleTimeout: number;
  selfTest: boolean;
  /** SQLite path; ':memory:' explicitly disables persistence. */
  database: string;
}

/**
 * Defaults, one per `ap.add_argument` in `emu_server.py:6041-6073`.
 *
 * Kept as data rather than inline literal defaults so the tests can assert the table against the
 * oracle's without running the CLI.
 */
export const CLI_DEFAULTS: Readonly<CliOptions> = {
  host: '0.0.0.0',
  port: 8510,
  gamePort: 8520,
  // No number. The reference's argparse default is 8521, but the *client* does not read a
  // default: it sends to `channelPort + 1` (spec 5.1, `sub_5A2042 -> sub_5B206F`). Those agree
  // only while `--game-port` is left alone, and the flag exists precisely so it is not.
  udpPort: undefined,
  noUdp: false,
  loginIp: '127.0.0.1',
  redirectIp: undefined,
  channelName: '新手頻道 1',
  channelCapacity: DEFAULT_CHANNEL_CAPACITY,
  mapId: DEFAULT_MAP_ID,
  allowSolo: false,
  autoStart: false,
  noForceSync: false,
  fuseFallback: 3.5,
  bubbleTimeout: 7.5,
  selfTest: false,
  database: 'bnb.sqlite3',
};

/**
 * Parse argv (without the node/bun executable and script path).
 *
 * Throws on an unknown flag, like `argparse` does, rather than silently ignoring it: a typo in
 * `--allow-soloo` that starts a server without solo mode is worse than a startup error.
 */
/**
 * Flags whose value may legitimately start with `-`.
 *
 * `util.parseArgs` refuses such a value (`--bubble-timeout -1` is read as a missing argument)
 * unless it is glued on with `=`, but argparse accepts it and the reference clamps the result
 * with `max(0.0, ...)` -- so `--bubble-timeout -1` is a documented way to disable the timer.
 * These are glued to their value before parsing and restored afterwards.
 */
const NUMERIC_FLAGS = new Set([
  '--port', '--game-port', '--udp-port', '--channel-capacity', '--map-id',
  '--fuse-fallback', '--bubble-timeout',
]);

export function parseCli(argv: readonly string[]): CliOptions {
  const glued: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const next = argv[i + 1];
    if (NUMERIC_FLAGS.has(a) && next !== undefined && /^-\d/.test(next)) {
      glued.push(`${a}=${next}`);
      i++; // consumed the value
      continue;
    }
    glued.push(a);
  }
  const { values } = parseArgs({
    args: glued,
    strict: true,
    allowPositionals: false,
    options: {
      host: { type: 'string' },
      port: { type: 'string' },
      'game-port': { type: 'string' },
      'udp-port': { type: 'string' },
      'no-udp': { type: 'boolean' },
      'login-ip': { type: 'string' },
      'redirect-ip': { type: 'string' },
      'channel-name': { type: 'string' },
      'channel-capacity': { type: 'string' },
      'map-id': { type: 'string' },
      'allow-solo': { type: 'boolean' },
      'auto-start': { type: 'boolean' },
      'no-force-sync': { type: 'boolean' },
      'fuse-fallback': { type: 'string' },
      'bubble-timeout': { type: 'string' },
      'self-test': { type: 'boolean' },
      database: { type: 'string' },
    },
  });

  /** `type=int`/`type=float` in argparse: a non-numeric value is a startup error, not a 0. */
  const num = (raw: string | undefined, fallback: number, flag: string): number => {
    if (raw === undefined) return fallback;
    const n = Number(raw);
    if (!Number.isFinite(n)) throw new Error(`${flag} expects a number, got ${JSON.stringify(raw)}`);
    return n;
  };

  /**
   * A TCP/UDP port, validated where the operator can still read the flag name.
   *
   * argparse takes `type=int` and says nothing about range, so the reference dies in
   * `asyncio.start_server` with a traceback naming neither the flag nor the value -- and the
   * relay's own failure was worse still: `--game-port 0` derived port 1 and surfaced as a bare
   * `bind EACCES ::`, which points at nothing an operator chose. Rejecting here is the only
   * place the flag name and the number are both in hand.
   *
   * 0 is allowed everywhere it means "let the OS choose", which is a real operator convenience
   * for running several instances without picking ports by hand.
   */
  const port = (raw: string | undefined, fallback: number, flag: string): number => {
    const n = num(raw, fallback, flag);
    if (!Number.isInteger(n) || n < 0 || n > 65535) {
      throw new Error(`${flag} expects a port in 0..65535, got ${JSON.stringify(raw ?? n)}`);
    }
    return n;
  };

  const d = CLI_DEFAULTS;
  const loginIp = values['login-ip'] ?? d.loginIp;
  const database = values.database ?? d.database;
  if (database.trim() === '') throw new Error('--database must be a non-empty path or :memory:');
  const capacity = num(values['channel-capacity'], d.channelCapacity, '--channel-capacity');
  if (!Number.isInteger(capacity) || capacity < 0 || capacity > 255) {
    throw new Error('--channel-capacity expects an integer in 0..255');
  }
  return {
    host: values.host ?? d.host,
    port: port(values.port, d.port, '--port'),
    gamePort: port(values['game-port'], d.gamePort, '--game-port'),
    udpPort: values['udp-port'] === undefined ? undefined : port(values['udp-port'], CLI_DEFAULTS.port, '--udp-port'),
    noUdp: values['no-udp'] === true,
    loginIp,
    // `--redirect-ip` defaults to `--login-ip`, and the oracle resolves that at the call site
    // (`args.redirect_ip or args.login_ip`) rather than in the parser. Doing it here keeps the
    // "was it given?" distinction visible in `redirectIp === undefined`.
    redirectIp: values['redirect-ip'],
    channelName: values['channel-name'] ?? d.channelName,
    channelCapacity: capacity,
    mapId: num(values['map-id'], d.mapId, '--map-id'),
    allowSolo: values['allow-solo'] === true,
    autoStart: values['auto-start'] === true,
    noForceSync: values['no-force-sync'] === true,
    fuseFallback: num(values['fuse-fallback'], d.fuseFallback, '--fuse-fallback'),
    bubbleTimeout: num(values['bubble-timeout'], d.bubbleTimeout, '--bubble-timeout'),
    selfTest: values['self-test'] === true,
    database,
  };
}

/**
 * Turn parsed flags into a `BnbServerConfig`.
 *
 * Three of the oracle's flags are negative (`--no-udp`, `--no-force-sync`) and one doubles as a
 * disable (`--udp-port 0`), so the translation is not mechanical and is worth keeping in one
 * pure, testable place.
 *
 * `channelName` has no `BnbServerConfig` field: the reference's `--channel-name` renames the
 * *single* synthetic channel its lobby serves, whereas this port's default roster is four
 * channels (two 新手, two 自由) and the flag names one of them. Rather than invent a mapping the
 * oracle does not have, the CLI applies the name to the first channel and leaves the rest --
 * documented here and in §116 rather than silently dropped.
 */
export function toServerConfig(o: CliOptions, extra: { assetRoot?: string; log?: (m: string) => void } = {}): BnbServerConfig {
  const redirectIp = o.redirectIp ?? o.loginIp;
  if (!isIpv4(o.loginIp)) throw new Error(`--login-ip must be an IPv4 literal, got ${JSON.stringify(o.loginIp)}`);
  // The relay address reaches the client inside S->C 7 and S->C 135 as a 4-byte field
  // (`inet_aton` / `ipToNetworkU32`), so an IPv6 literal cannot be represented at all -- it used
  // to surface as a thrown `invalid IPv4 address` in the middle of round start, after some
  // members had already received their 135. Reject it here instead, where the operator can see it
  // and nothing has been sent. This is about the *advertised* address only; the listeners bind
  // dual-stack, so IPv6 clients are unaffected.
  if (!isIpv4(redirectIp)) {
    throw new Error(`--redirect-ip/--login-ip must be an IPv4 literal, got ${JSON.stringify(redirectIp)} (the relay address is a 4-byte wire field)`);
  }
  return {
    host: o.host,
    loginPort: o.port,
    channelPort: o.gamePort,
    redirectIp,
    databasePaths: o.database,
    // `--no-udp` disables the relay entirely (the oracle passes `udp_port=None`, and S->C 135
    // advertises relayIp=0). Omitting the field is what does that here.
    //
    // Otherwise the default follows the channel port: the client hardcodes `channelPort + 1`
    // (spec 5.1), so a relay left on a fixed 8521 while `--game-port` moves is advertised at an
    // address no peer will ever send to, and match UDP silently degrades to TCP for everyone.
    // An explicit `--udp-port` still wins, since the reference exposes the flag and an operator
    // may front the relay with a proxy.
    //
    // `--game-port 0` is "let the OS pick" and is accepted by both this CLI and Bun, so the
    // derivation cannot be `0 + 1 = 1`: that binds the relay to a privileged port nobody sends
    // to (or gets EACCES for an unprivileged operator, which is how this was found). `null` is
    // the sentinel for "derive it from the channel listener once it is bound".
    udpPort: o.noUdp ? undefined : (o.udpPort ?? (o.gamePort === 0 ? null : o.gamePort + 1)),
    defaultMapId: o.mapId,
    // `--channel-name` names the *first* synthetic channel (the reference roster has one);
    // `--channel-capacity` reshapes the whole default roster. Both are handled by the server so
    // an explicit `channels` array would still win, as the oracle's `channel_plan_is_synthetic`
    // check does.
    channelCapacity: o.channelCapacity,
    channelName: o.channelName,
    allowSolo: o.allowSolo,
    autoStart: o.autoStart,
    forceResourceSync: !o.noForceSync,
    // The oracle clamps both to >= 0 (`max(0.0, args.fuse_fallback)`), so a negative value on the
    // command line disables the timer rather than scheduling in the past.
    fuseFallbackMs: Math.max(0, o.fuseFallback) * 1000,
    bubbleBackstopMs: Math.max(0, o.bubbleTimeout) * 1000,
    ...(extra.assetRoot === undefined ? {} : {
      assetRoot: extra.assetRoot,
      stageBBootstrap: { assetRoot: extra.assetRoot, loginIp: o.loginIp },
    }),
    ...(extra.log === undefined ? {} : { log: extra.log }),
  };
}

const HELP = `Usage: bun run src/index.ts [options]

BnB TW login + channel/lobby/room/game + MTUDP relay server (TypeScript port).

Options (includes emu_server.py options plus SQLite storage):
  --database PATH             SQLite file (default ./bnb.sqlite3; :memory: is temporary)
  --host HOST                 bind address (default 0.0.0.0)
  --port N                    login TCP port (default 8510)
  --game-port N               redirected channel/lobby TCP port (default 8520)
  --udp-port N                MTUDP game relay port, 0 = ephemeral (default 8521)
  --no-udp                    disable the MTUDP relay (S->C 135 relayIp=0)
  --login-ip IP               IP written into the multisvr.ssd sync (default 127.0.0.1)
  --redirect-ip IP            IP written into S->C 7 and S->C 135 (default: --login-ip)
  --channel-name NAME         channel title sent in S->C 16 (default 新手頻道 1)
  --channel-capacity N        capacity of the synthetic roster (default 255; not a
                              protocol constant -- the real value is in an absent
                              channel2_*.ssd)
  --map-id N                  default Fx.idx mapId (default 298 = Village00)
  --allow-solo                allow a chief to start with one player
  --auto-start                auto-start once all non-chief players are ready
  --no-force-sync             only push Stage B resources when the client version differs
  --fuse-fallback SEC         server detonates a silent bomb after SEC (default 3.5, 0 = off)
  --bubble-timeout SEC        server pops an unreported bubble after SEC (default 7.5, 0 = off)
  --self-test                 run the test suite and exit
  --help                      show this message
`;

/** `main()`. Returns the process exit code instead of calling `process.exit` (testable). */
export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP);
    return 0;
  }

  let opts: CliOptions;
  try {
    opts = parseCli(argv);
  } catch (err) {
    process.stderr.write(`${(err as Error).message}\n\n${HELP}`);
    return 2;
  }

  if (opts.selfTest) {
    // The oracle's `--self-test` runs a built-in protocol smoke check in-process. Here the
    // equivalent is the real suite: spawning `bun test` keeps a single source of truth instead
    // of a second, drifting list of assertions.
    const proc = Bun.spawnSync({ cmd: ['bun', 'test'], cwd: new URL('..', import.meta.url).pathname, stdout: 'inherit', stderr: 'inherit' });
    return proc.exitCode ?? 1;
  }

  // `assetRoot` must be the directory holding Fx.idx/Fx.idd, i.e. the *repository* root: this
  // file lives in `ts/src/`, so that is two levels up, not one. Getting this wrong is not a
  // graceful degradation -- `GameAssets.open` throws ENOENT inside the `BnbServer` constructor,
  // so `npm start` died before binding a port. `BNB_ASSET_ROOT` overrides for a deployed layout.
  const assetRoot = process.env.BNB_ASSET_ROOT ?? new URL('../../', import.meta.url).pathname;
  const config = toServerConfig(opts, {
    assetRoot,
    log: (m) => process.stdout.write(`${new Date().toISOString()} INFO ${m}\n`),
  });

  const server = new BnbServer(config);
  const ports = await server.start();
  process.stdout.write(`SQLite database: ${opts.database}\n`);
  process.stdout.write(`BnB TW login server listening on ${opts.host}:${ports.loginPort}\n`);
  process.stdout.write(
    `BnB TW channel/lobby server listening on ${opts.host}:${ports.channelPort} (advertised ${config.redirectIp}:${ports.channelPort})\n`,
  );
  if (config.udpPort !== undefined) {
    process.stdout.write(`BnB TW MTUDP game relay on ${opts.host}:${ports.udpPort}/udp\n`);
  }

  const shutdown = (): void => {
    server.stop();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  // Resolve never: the listeners hold the process open, exactly as `serve_forever` does.
  await new Promise<void>(() => {});
  return 0;
}

if (import.meta.main) await main();
