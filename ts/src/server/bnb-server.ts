/**
 * Composition root: one login listener and one channel listener over a shared SQLite
 * database.
 *
 * The two ports must share the ticket table but nothing else -- the login server has no
 * idea which rooms exist, and the channel server never issues keyA or talks to a client
 * before C->S 6. Keeping that boundary explicit is what makes the redirect meaningful:
 * the client's session on :8510 is *finished* once S->C 7 is sent.
 */
import { AccountStore, LUCCI_MULTIPLIER_NORMAL } from '../db/accounts.ts';
import { openDatabase } from '../db/schema.ts';
import { ChannelDispatcher, TICKET_TTL_SEC } from './channel.ts';
import type { Ticket } from './channel.ts';
import { LoginDispatcher } from './login.ts';
import type { StageBResources } from './handshake.ts';
import { DefaultStageBResources } from './stage-b-resources.ts';
import { DEFAULT_TCP_BIND_HOST, TcpServer } from './tcp.ts';
import { sendStageA } from './handshake.ts';
import { ipToNetworkU32, ipToWireU32 } from '../protocol/ip.ts';
import { MAX_CHANNELS } from '../wire/channel-list.ts';

/**
 * Build the S->C 135 relay advertisement for one address.
 *
 * The packet carries the *same* address twice under two different encodings, and getting them
 * the wrong way round is silent: the client punches an address whose bytes are reversed, logs
 * no error, and never reaches its peers.
 *
 * Values are fixed by the reference's emitted bytes rather than by the helper names, which
 * describe the value's shape and not which field consumes it:
 *
 *   `relayIp`     `struct.unpack("<I", inet_aton(ip))`  -> 10.20.30.40 becomes 0x281e140a
 *   candidates    `struct.unpack(">I", inet_aton(ip))`  -> 10.20.30.40 becomes 0x0a141e28
 *
 * (emu_server.py:4507-4510; bnb_inspect.py:1355-1362 decodes the two fields as `<I` and `>I`.)
 * Exported so a test can pin the encoding without starting a server -- `redirectIp` is
 * loopback in every suite, and `127.0.0.1` encodes identically both ways, so an end-to-end
 * capture cannot distinguish them no matter how it is written.
 */
export function relayEndpoint(redirectIp: string, port: number): {
  ip: number;
  peerIp: number;
  port: number;
} {
  return { ip: ipToNetworkU32(redirectIp), peerIp: ipToWireU32(redirectIp), port };
}

/**
 * The relay endpoint to advertise, or `null` when there is nothing to advertise.
 *
 * A bound port is the whole test, not "a relay object exists". `UdpRelayHost.stop()` clears
 * `boundPort` but leaves the object alive, and `BnbServer.stop()` stops the relay *before* the
 * channel -- so a channel action queued behind the relay teardown sees a host with no port.
 *
 * The reference gates on `if not self.udp_port` (`emu_server.py:3959`), which is falsy for 0.
 * Gating on the object alone made that window send S->C 125 -- "start your 8-byte relay copy" --
 * at an address S->C 135 had already declined to advertise, because `roundStart` emits
 * `relayPort = 0` and suppresses the peer table whenever the port is falsy. The client would set
 * `CUDPPeer+76` and prefix every datagram for a relay that no longer exists.
 */
export function advertiseRelay(
  redirectIp: string,
  port: number | null,
): { ip: number; peerIp: number; port: number } | null {
  if (port === null || port === 0) return null;
  return relayEndpoint(redirectIp, port);
}
import { UdpRelayHost } from './udp-host.ts';
import { Room } from './room.ts';
import { GameChannels } from './game-channel.ts';
import { GameAssets, loadSsiPayload } from './assets.ts';
import type { Session } from './session.ts';

export interface BnbServerConfig {
  readonly host?: string;
  readonly loginPort: number;
  readonly channelPort: number;
  readonly redirectIp: string;
  readonly databasePaths?: string;
  readonly channels?: readonly { name: string; world: number; capacity: number }[];
  /**
   * Per-channel status words for S->C 12, indexed by channel.
   *
   * Only the low byte is compared (sub_59DBD9), and 128 is special: the client then writes an
   * extra u8 into C->S 76 before the password. There is no `channel2_*.ssd` in this build, so
   * absent entries fall back to CHANNEL_MODE_NORMAL, exactly as the reference does.
   */
  readonly channelStatuses?: readonly number[];
  readonly defaultMapId?: number;
  /**
   * The default map's name. **Derived from `defaultMapId`, never independent of it.**
   *
   * The reference has no `--map-name`: `:1139` is
   * `self.default_map_name = valid_ids.get(self.default_map_id, "")`, i.e. the name is a lookup
   * of the id. Every later assignment likewise writes the pair together from the table
   * (`:1386-1387`, `:2221-2222`).
   *
   * This port used to accept the two as *independent* config fields, so a caller could pass
   * `defaultMapId: 0, defaultMapName: 'Village00'` and every room would carry id 0 (`Bonus01`)
   * while the simulation ran Village00 -- and S->C 113 writes both fields, so the client was told
   * two different maps. 28 test files did exactly that. The name is now always taken from the
   * resolved id; a caller-supplied name that disagrees is reported rather than silently used, so
   * the drift cannot come back.
   */
  readonly defaultMapName?: string;
  /** UDP relay port for match traffic. 0 binds an OS-chosen port; omitted disables the relay. */
  /**
   * Relay port, or `null` to derive it from the channel listener once it is bound.
   *
   * `null` exists because the client does not read a relay port from a default table: spec 5.1
   * has it send to `channelPort + 1` (`sub_5A2042 -> sub_5B206F`). So when the channel port is
   * left to the OS the relay port cannot be computed from configuration at all -- it is
   * `boundChannelPort + 1`, knowable only after `channel.start()`. Omitted (`undefined`) still
   * means "no relay"; `null` means "a relay, on the port the client will compute".
   */
  readonly udpPort?: number | null;
  /**
   * Bind address for the UDP relay, independent of `host` (which is the TCP bind).
   *
   * Defaults to `::` -- dual-stack -- because an IPv4-only wildcard can neither receive from nor
   * send to an IPv6 peer. Passing `0.0.0.0` here restores the old IPv4-only behaviour for
   * operators who want it; it is no longer the default (§139.17).
   */
  readonly udpHost?: string;

  /**
   * Allow a chief to start alone (the reference's `--allow-solo`).
   *
   * Defaults to false, matching the reference CLI: a real server rejects a one-player start
   * with sub_4D47D5 code 3. Set it for single-player scripts and tests, not in production.
   */
  readonly allowSolo?: boolean;
  /**
   * Start a room automatically once every non-chief member is ready (the reference's
   * `--auto-start`). Default false: the reference does not self-start, and the chief starts with
   * C->S 93. See `ChannelConfig.autoStart`.
   */
  readonly autoStart?: boolean;
  /**
   * Server-side fuse fallback in ms (the reference's `--fuse-fallback`, default 3500, `0`
   * disables). Only used when a bomb's owner never reports its detonation.
   */
  readonly fuseFallbackMs?: number;
  /**
   * Server-side bubble backstop in ms (the reference's `--bubble-timeout`, default 7500, `0`
   * disables). Distinct from the client's own 200-tick rule; see `BUBBLE_BACKSTOP_MS`.
   */
  readonly bubbleBackstopMs?: number;
  /**
   * Capacity written into the synthetic channel roster (the reference's `--channel-capacity`).
   * Not a protocol constant -- see `DEFAULT_CHANNEL_CAPACITY`.
   */
  readonly channelCapacity?: number;
  /**
   * Title of the first channel (the reference's `--channel-name`, default `新手頻道 1`).
   *
   * The oracle's roster is a single synthetic channel, so the flag renames *the* channel there.
   * This port's default roster is four, so the flag renames the first and leaves the other three
   * -- the alternative (collapsing to one channel) would change the lobby the client sees.
   * Ignored when `channels` is given explicitly.
   */
  readonly channelName?: string;
  /** Directory holding Fx.idd / Fx.idx. Omitted disables match starts (rooms stay in prepare). */
  readonly assetRoot?: string;
  readonly resources?: StageBResources;
  /** Opt in to disk-backed Stage B and a synthetic single-server multisvr. */
  readonly stageBBootstrap?: { readonly assetRoot: string; readonly loginIp: string };
  readonly forceResourceSync?: boolean;
  readonly log?: (msg: string) => void;
}

/** Synthetic policy, not an original server value. Client stores capacity as u8. */
const DEFAULT_CHANNEL_CAPACITY = 255;
const DEFAULT_CHANNELS = [
  { name: '新手頻道 1', world: 1, capacity: DEFAULT_CHANNEL_CAPACITY },
  { name: '新手頻道 2', world: 1, capacity: DEFAULT_CHANNEL_CAPACITY },
  { name: '自由頻道 1', world: 2, capacity: DEFAULT_CHANNEL_CAPACITY },
  { name: '自由頻道 2', world: 2, capacity: DEFAULT_CHANNEL_CAPACITY },
] as const;

/**
 * World-clock period. The reference advances rooms on a 0.05 s (20 Hz) loop, which is coarse
 * against the client's 30 Hz simulation but enough for the two things the server owns: bomb fuses
 * and bubble timeouts. Events are broadcast when they happen, so no cadence is imposed on them.
 */
/**
 * The default map, resolved the way the reference resolves it (emu_server.py:1128-1141).
 *
 * An explicit `--map-id` wins if that id exists. Otherwise the reference falls back to
 * `DEFAULT_MAP_ID` (298, Village00 -- the FFA map the spec's worked examples and the self-test
 * harness assume), then to the lowest loaded id, then to 0 when nothing loaded. TS used to
 * hardcode `?? 0`, which silently picked map 0 (`Bonus01`, a bonus-round map) for every default
 * room. The name is always derived from the table for the id actually chosen, never a second
 * literal, so id and name cannot drift apart -- the reference says this explicitly.
 *
 * Exported so the fallback chain is testable without opening a socket.
 */
export function resolveDefaultMap(
  requested: number | undefined,
  assets: { names(): readonly string[] } | null | undefined,
): { id: number; name: string } {
  const names = assets === null || assets === undefined ? [] : assets.names();
  const exists = (id: number): boolean => id >= 0 && id < names.length;
  let id: number;
  if (requested !== undefined && exists(requested)) id = requested;
  else if (exists(DEFAULT_MAP_ID)) id = DEFAULT_MAP_ID;
  else if (names.length > 0) id = 0;
  else id = requested ?? 0;
  return { id, name: names[id] ?? '' };
}

/**
 * The reference's `DEFAULT_MAP_ID` (emu_server.py:347): 298 == `Village00`, the FFA map the
 * spec's worked examples and the self-test harness assume. Kept as a named constant rather
 * than an inline literal so the fallback chain reads the way the reference does.
 */
export const DEFAULT_MAP_ID = 298;

export const WORLD_TICK_MS = 50;

export class BnbServer {
  private readonly db;
  private stopped = false;
  private readonly accounts: AccountStore;
  private readonly tickets = new Map<string, Ticket>();
  /** Interval that drops unredeemed tickets past their TTL; cleared on stop(). */
  private ticketSweep: ReturnType<typeof setInterval> | null = null;
  /**
   * The world clock. Without it a round is inert: fuses never burn, a bubble never times out,
   * and no match can ever be decided -- `tick()` exists but nothing was calling it.
   */
  private worldTick: ReturnType<typeof setInterval> | null = null;
  readonly login: TcpServer;
  readonly channel: TcpServer;
  readonly channelDispatcher: ChannelDispatcher;
  private readonly log: (msg: string) => void;
  private readonly loginDispatcher: LoginDispatcher;
  private readonly stageBBootstrap: DefaultStageBResources | null;
  readonly udp: UdpRelayHost | null;
  readonly assets: GameAssets | null;
  readonly games: GameChannels | null;

  constructor(cfg: BnbServerConfig) {
    this.log = cfg.log ?? (() => {});
    // `--channel-capacity` only reshapes the *synthetic* roster. An explicit `channels` array
    // carries its own capacities and must not be silently overwritten, exactly as the reference
    // only uses the flag when its roster is synthetic (`channel_plan_is_synthetic`).
    const cap = cfg.channelCapacity;
    const named = cfg.channelName === undefined
      ? undefined
      : DEFAULT_CHANNELS.map((c, i) => (i === 0 ? { ...c, name: cfg.channelName as string } : c));
    const base = named ?? DEFAULT_CHANNELS;
    const channels = cfg.channels
      ?? (cap === undefined ? base : base.map((c) => ({ ...c, capacity: cap })));
    if (channels.length > MAX_CHANNELS) throw new RangeError(`at most ${MAX_CHANNELS} channels are supported`);
    for (const ch of channels) {
      if (!Number.isInteger(ch.world) || ch.world < 0 || ch.world > 0xffff) {
        throw new RangeError(`channel world must be in 0..65535, got ${ch.world}`);
      }
      if (!Number.isInteger(ch.capacity) || ch.capacity < 0 || ch.capacity > 255) {
        throw new RangeError(`channel capacity must be in 0..255, got ${ch.capacity}`);
      }
    }
    if (cfg.resources !== undefined && cfg.stageBBootstrap !== undefined) {
      throw new Error('resources and stageBBootstrap are mutually exclusive');
    }
    this.stageBBootstrap = cfg.stageBBootstrap === undefined ? null
      : new DefaultStageBResources(cfg.stageBBootstrap.assetRoot, cfg.stageBBootstrap.loginIp, this.log);
    this.db = openDatabase(cfg.databasePaths ?? ':memory:');
    try {
      this.accounts = new AccountStore(this.db);
      const hostname = cfg.host ?? DEFAULT_TCP_BIND_HOST;
      // Stage B resources are distinct from the dynamically generated channel2 roster.
      const resources = cfg.resources ?? this.stageBBootstrap ?? { payloads: new Map(), versions: new Map() };

      this.loginDispatcher = new LoginDispatcher({
        resources,
        forceResourceSync: cfg.forceResourceSync ?? true,
        redirectIp: cfg.redirectIp,
        // Filled in by start(): binding port 0 lets the OS choose, so the advertised port
        // must be read back from the listener rather than assumed from the config.
        redirectPort: cfg.channelPort,
        channels: channels.map((c) => ({ name: c.name, world: c.world, capacity: c.capacity, population: 0 })),
        // Population is computed live from the channel side's session roster, exactly as the
        // reference does before every channel-list rebuild (emu_server.py:1205-1215). The static
        // `population: 0` above is only the fallback when the dispatcher is not reachable.
        populationOf: (world, channel) => this.channelDispatcher.populationOf(world, channel),
        reservationsOf: (world, channel, account, uid) => {
          const currentKey = ChannelDispatcher.ticketKey(account, uid);
          const now = Date.now();
          let count = 0;
          for (const [key, ticket] of this.tickets) {
            if (key !== currentKey && ticket.world === world && ticket.channel === channel &&
                now - ticket.issuedAt <= TICKET_TTL_SEC * 1000) count++;
          }
          return count;
        },
        log: this.log,
        // Registration reserves the row so the id keeps one uid from the moment it is created.
        ensureAccount: (account) => {
          this.accounts.ensure(account, this.accounts.get(account)?.nick ?? account, Date.now());
        },
        resolveIdentity: (account) => {
          const existing = this.accounts.get(account);
          return this.accounts.ensure(account, existing?.nick ?? account, Date.now());
        },
        // The transfer ticket identifies the same row returned in S->C 4.
        issueTicket: (account, uid, nick, world, channel) => {
          this.tickets.set(ChannelDispatcher.ticketKey(account, uid), {
            account,
            uid,
            nick,
            world,
            channel,
            issuedAt: Date.now(),
          });
        },
        now: () => Date.now(),
        ticketTtlSec: 60,
      });

      // Opened before the channel dispatcher because the prepare-room handlers need it; the
      // field is assigned here and only read later.
      this.assets = cfg.assetRoot === undefined ? null : GameAssets.open(cfg.assetRoot, this.log);
      const assets = this.assets;
      // The prepare-room edits (C->S 88/89) need two facts the channel cannot derive on its own:
      // the character table, to resolve the "random character" sentinel to one concrete row, and
      // the chosen map's team count, because a team map limits the colour to its team count while
      // an FFA map allows any outfit colour. Both come from the asset archive when it is present.
      const assetBombers = assets?.bombers;
      const mapMeta = assets === null || assets === undefined
        ? undefined
        : (name: string): { isTeam: boolean; teamCount: number; spawns: number } | undefined => {
            const m = assets.mapByName(name);
            // raw[2] is the team count: 1 means FFA (every player is their own team), >= 2 teams.
            if (m === null) return undefined;
            // The spawn count is the map's hard player cap (sub_4E7D30), enforced at join.
            return {
              isTeam: m.mapMode > 1,
              teamCount: Math.max(1, m.mapMode),
              spawns: m.spawns.length,
            };
          };
      const lobbyResources = assets === null || assets === undefined
        ? undefined
        : assets.lobbyResources;
      const mapNameById = assets === null || assets === undefined
        ? undefined
        : (mapId: number): string | undefined => assets.names()[mapId];
      const defaultMap = resolveDefaultMap(cfg.defaultMapId, assets);
      const mapIdByName = assets === null || assets === undefined
        ? undefined
        // The archive's `Map/` entries are in id order, so the index is the id. Strip the `.i16`
        // suffix the same way `mapByName` does, or a name with it would not match.
        : (name: string): number | undefined => {
            const wanted = name.toLowerCase().replace(/\.i16$/, '');
            const idx = assets.names().findIndex((n) => n.toLowerCase().replace(/\.i16$/, '') === wanted);
            return idx < 0 ? undefined : idx;
          };
      this.channelDispatcher = new ChannelDispatcher({
        redirectIp: cfg.redirectIp,
        redirectPort: cfg.channelPort,
        channels,
        autoStart: cfg.autoStart ?? false,
        defaultMapId: defaultMap.id,
        // Always the table's name for the id that was actually resolved. A caller-supplied name is
        // checked, not obeyed: see `defaultMapName`'s doc for the drift this prevents.
        defaultMapName: (() => {
          const derived = defaultMap.name;
          const given = cfg.defaultMapName;
          if (given !== undefined && given !== derived) {
            this.log(
              `[config] defaultMapName ${JSON.stringify(given)} disagrees with defaultMapId ${defaultMap.id} ` +
                `(which is ${JSON.stringify(derived)}); using the table's name`,
            );
          }
          return derived;
        })(),
        // S->C 50 publishes one entry per map; without the real count the chief's map-select
        // dialog offers a single choice.
        mapCount: this.assets?.mapCount ?? 1,
        tickets: this.tickets,
        db: this.db,
        channelPayload: () => this.loginDispatcher.channelPayload(),
        log: this.log,
        schedule: (fn, delayMs) => {
          const t = setTimeout(fn, delayMs);
          // Do not let a pending prepare-room flush hold the process open after stop().
          t.unref?.();
          return () => clearTimeout(t);
        },
        ...(assetBombers === undefined ? {} : { bombers: assetBombers }),
        ...(mapMeta === undefined ? {} : { mapByName: mapMeta }),
        // Audit rows for the `rooms` table. The table's own comment used to claim two purposes and
        // only one was ever true; §134 wired both halves up. The lobby directory sorts in memory;
        // the stored opening snapshots are audit evidence, not live room state. The ID maximum is
        // read during migration. Audit writes are best effort on the gameplay path.
        allocateRoomId: () => {
          try {
            return this.accounts.allocateRoomId();
          } catch (error) {
            this.log(`[room] could not reserve durable ID: ${String(error)}`);
            return null;
          }
        },
        onRoomOpened: (room) => {
          this.accounts.logRoomOpened({
            roomId: room.roomId,
            roomNo: room.roomNo,
            title: room.title,
            world: room.world,
            channel: room.channel,
            mapId: room.mapId,
            mode: room.mode,
            chiefUid: room.chiefUid,
            f2002: room.f2002,
            mapGroup: room.group,
            maxSlots: room.maxSlots,
          });
        },
        onRoomClosed: (roomId) => this.accounts.logRoomClosed(roomId),
        ...(lobbyResources === undefined ? {} : { lobbyResources }),
        ...(cfg.channelStatuses === undefined ? {} : { channelStatuses: cfg.channelStatuses }),
        ...(mapNameById === undefined ? {} : { mapNameById }),
        ...(mapIdByName === undefined ? {} : { mapIdByName }),
        ...(assets === null || assets === undefined ? {} : { mapGroups: assets.mapGroups }),
        // The reference answers the registration dialog on the channel leg too, *before* C->S 6
        // (`emu_server.py:1805`), and its `profile_for` there is what gives the new id a uid. Same
        // hook the login dispatcher gets, for the same reason: without it the dialog reports
        // success and the first login of that account then fails.
        ensureAccount: (account) => {
          this.accounts.ensure(account, this.accounts.get(account)?.nick ?? account, Date.now());
        },
      });

      this.login = new TcpServer({
        port: cfg.loginPort,
        hostname,
        role: 'login',
        dispatcher: this.loginDispatcher,
        log: this.log,
      });
      this.channel = new TcpServer({
        port: cfg.channelPort,
        hostname,
        role: 'channel',
        dispatcher: {
          dispatch: (session, opcode, payload) => this.channelDispatcher.dispatch(session, opcode, payload),
          onOpen: (session: Session) => {
            // Stage A must be sent on the channel socket too; the client repeats the
            // handshake on every connection it opens.
            const keyA = 1 + Math.floor(Math.random() * 255);
            sendStageA(session, keyA);
            this.channelDispatcher.onOpen(session);
          },
          onClose: (session: Session) => this.channelDispatcher.onClose(session),
        },
        log: this.log,
      });

      // The relay only needs started rooms, so it asks the lobby each time rather than
      // being wired to room creation.
      this.udp =
        cfg.udpPort === undefined
          ? null
          : new UdpRelayHost({
              port: cfg.udpPort,
              // NOT `hostname`: that is the TCP bind, whose default was chosen for the listeners.
              // The relay has its own default (`::`, dual-stack) because an IPv4-only wildcard
              // cannot receive from or send to an IPv6 peer -- see `udp-host.ts` and §139.17. An
              // explicit `cfg.udpHost` wins; otherwise the relay's own default applies.
              ...(cfg.udpHost !== undefined ? { host: cfg.udpHost } : {}),
              relayRooms: () => this.channelDispatcher.relayRooms(),
              onPosition: (room, slot, px, py) => {
                // Production relayRooms() returns the actual lobby objects, not room numbers.
                if (room instanceof Room) this.channelDispatcher.applyRelayPosition(room, slot, px, py);
              },
              log: this.log,
            });
      // A departing player's endpoint must not stay bound: the port may be reused by whoever
      // connects next, and traffic would be delivered to the wrong account.
      if (this.udp !== null) {
        const relay = this.udp.mtudp;
        this.channelDispatcher.relayPruner = (member) => relay.pruneMember(member);
      }

      // Match support needs the real Fx archive: the map grid, item table and character rows
      // all come from it, and starting a round on a fabricated map would desync every client.
      // The archive itself was opened above, before the channel needed it for C->S 88/89.
      if (this.assets !== null) {
        const assets = this.assets;
        this.games = new GameChannels({
          loadMap: (room) => assets.mapByName(room.mapName) ?? assets.mapById(room.mapId),
          // `esfn.ssd` for S->C 113 part 4 (`emu_server.py:1140`). Loaded once here rather than
          // per round: the script is immutable, and the reference loads it at startup for the same
          // reason. `assetRoot` is the same root the lobby resources come from.
          esfn: cfg.assetRoot === undefined ? null : loadSsiPayload(cfg.assetRoot, 'esfn.ssd'),
          catalog: assets.items,
          bombers: assets.bombers,
          // The port, not the object: `UdpRelayHost.stop()` sets `boundPort = null`, and the
          // reference gates on `if not self.udp_port` (`emu_server.py:3959`) -- falsy for 0.
          // Testing only `this.udp === null` made a stopped relay answer with `port: 0`, so
          // `ensureRelayLink` sent S->C 125 telling the client to start its 8-byte relay copy at
          // an address S->C 135 had already declined to advertise (it emits `relayPort = 0` and
          // suppresses the whole peer table when the port is falsy). During shutdown the relay is
          // stopped first, so a channel action queued behind it lands exactly in that window.
          relay: () => (this.udp === null ? null : advertiseRelay(cfg.redirectIp, this.udp.port)),
          // Round start must forget every member's endpoint, not just the ones who left. The
          // reference prunes the whole room there (`emu_server.py:4336-4341`); without it the
          // relay keeps last match's bindings and cached punches, and the first punch of the new
          // match is resolved against a slot set that no longer exists.
          pruneRelay: (member) => this.udp?.mtudp.pruneMember(member),
          allowSolo: cfg.allowSolo === true,
          fuseFallbackMs: cfg.fuseFallbackMs,
          bubbleBackstopMs: cfg.bubbleBackstopMs,
          log: this.log,
          now: () => Date.now(),
          schedule: (fn, ms) => {
            const handle = setTimeout(fn, ms);
            // `unref`, exactly like the lobby scroller's `schedule` above. This one is the *round*
            // scheduler, and its longest delay is `ROUND_END_DELAY_MS` (4 s), so a `stop()` during a
            // decided round left the process alive for up to four seconds afterwards: measured with
            // a probe that armed the timer, called stop() and then simply returned -- stop() finished
            // at 132 ms, the process exited at 4132 ms. A CLI that ends a match and shuts down hangs
            // on its own result animation.
            handle.unref?.();
            return { cancel: () => clearTimeout(handle) };
          },
          // A finished round has to hand the client back to the prepare stage. Both of these live on
          // the dispatcher, and `GameChannels` deliberately knows nothing about the lobby, so they
          // are injected rather than reached for.
          requestPrepareSync: (session, clearEmpty) =>
            this.channelDispatcher.requestPrepareSyncFor(session, clearEmpty),
          broadcastRoomUpdate: (room, mask) => this.channelDispatcher.announceRoomChanged(room, mask),
          // Spec L6344 / emu_server.py _check_round_outcome: every member's profile takes the win
          // or the loss. Team mode credits the winning team; free-for-all credits the survivors.
          // The alive list is passed in because by the time this runs the round is being torn down.
          saveCashItem: (session, typeId, previous, count) => {
            if (session.account === '') return;
            const revision = this.accounts.compareAndSetCashItem(
              session.account, session.uid, typeId, previous, count, session.cashInventoryRevision,
            );
            if (revision === null) throw new Error('cash inventory or account identity changed; reconnect to refresh');
            session.cashInventoryRevision = revision;
          },
          recordRoundResult: (room, round, winner) => {
            const alive = new Set(round.aliveSlots());
            const teamMode = round.teamMode;
            const members = room.all();
            // FFA winners are living slots, not everyone wearing the winner's colour.
            const won = (slot: number): boolean => teamMode
              ? round.effectiveTeam(slot) === winner : alive.has(slot);
            const winners = members.filter((m) => won(m.slot)).map((m) => m.slot).sort((a, b) => a - b);
            const rewarded = members.filter((m) => m.session.account !== '');
            // The log and every account update share one SQLite transaction. Only publish the
            // returned rows to live sessions after COMMIT, so a failure cannot expose partial data.
            const rows = this.accounts.recordRound({
              roomId: room.roomId,
              mapId: room.mapId,
              teamMode,
              outcome: teamMode ? `team:${winner}` : `ffa:${winner}`,
              winners,
              rewards: rewarded.map((m) => ({
                account: m.session.account,
                uid: m.session.uid,
                reward: { won: won(m.slot), lucciMultiplier: LUCCI_MULTIPLIER_NORMAL },
              })),
            });
            for (let i = 0; i < rewarded.length; i++) {
              const session = rewarded[i]!.session;
              const after = rows[i]!;
              session.profile = {
                ...session.profile,
                grade: after.grade, exp: after.exp, lucci: after.lucci, wins: after.wins,
              };
            }
          },
        });
        this.channelDispatcher.games = this.games;
      } else {
        this.games = null;
      }
    } catch (error) {
      try { this.db.close(); } catch { /* preserve the construction error */ }
      throw error;
    }
  }

  /**
   * Bind both TCP listeners and, when configured, the UDP relay.
   *
   * Asynchronous only because `Bun.udpSocket` is: with a relay the bound port must be known
   * before S->C 135 can advertise it. Callers that do not use the relay still await.
   */
  async start(): Promise<{ loginPort: number; channelPort: number; udpPort: number }> {
    // Bind in the reference's order: game/channel TCP, then the UDP relay, then login **last**
    // (`emu_server.py:1300-1315`: `game_srv`, then `create_datagram_endpoint`, then `login_srv`).
    //
    // The order is load-bearing, not cosmetic. Login is the only listener that advertises the
    // redirect port, and it can only advertise `cfg.channelPort` until `setRedirectPort` reads
    // the port the OS actually bound. So while the relay is still starting, a login socket that
    // is already accepting would answer C->S 5 with a stale (often 0) redirect target and hand
    // the client an address that dials nothing. Binding login last means the redirect port is
    // final before a single login byte can be read.
    //
    // Everything below runs before `login.start()`, so nothing can observe an intermediate
    // `redirectPort`. A failure in any of it must not leave the sockets already bound listening:
    // the caller gets an exception and no server, so the only reachable handle would be this
    // half-started object, and its listeners would answer forever with no `stop()` in sight.
    // That is exactly what happened with `channelPort` taken or a UDP port already in use --
    // both TCP listeners stayed bound and accepting after `start()` rejected.
    // A second `start()` on a live server is a caller error, not a half-started server: the
    // `try` below exists to undo binds that *this* call made, and a repeat call made none. It
    // used to fall straight into the catch, whose `this.stop()` then tore down listeners that
    // had been serving since the first call -- one misplaced call killed a running server.
    // Refusing up front keeps the teardown honest: everything the catch may undo is ours.
    if (this.stopped) throw new Error('BnbServer.start(): stopped server cannot restart; construct a new server');
    if (this.login.port !== -1 || this.channel.port !== -1) {
      throw new Error('BnbServer.start(): already started');
    }
    let udpPort = 0;
    try {
      this.channel.start();
      // Spec 5.1: the client computes the relay port as `channelPort + 1` from the S->C 7
      // redirect it was just given, so the relay has to sit exactly there. A configured
      // `udpPort === null` means "derive it", and the only honest time to derive it is now --
      // `this.channel.port` is the port the OS bound, not the one the flag asked for.
      if (this.udp !== null) {
        // `null` as the configured port means "let the channel decide": resolve it here, where
        // the bound port is finally known, and hand the relay a concrete number.
        this.udp.resolvePort(this.channel.port + 1);
        udpPort = await this.udp.start();
        if (this.stopped) throw new Error('BnbServer.start(): stopped during startup');
      }
      // The channel listener may have been given port 0; S->C 7 must advertise the port the
      // OS actually bound, or the client dials nothing. The relay's own advertisement is read
      // live from `this.udp.port` (the `relay` dependency), so it tracks this too.
      this.loginDispatcher.setRedirectPort(this.channel.port);
      this.login.start();
      this.stageBBootstrap?.setLoginPort(this.login.port);
    } catch (err) {
      // Undo whatever did bind. `stop()` is idempotent on every part (`TcpServer` null-checks
      // its listener, `UdpRelayHost.stop` null-checks its socket), so this is safe from any
      // point in the sequence, including a first statement that threw.
      this.stop();
      throw err;
    }
    // Sweep abandoned tickets: one that is never redeemed is only removed by expiry, so a
    // client that logs in and never follows the redirect would otherwise leak an entry each
    // time. Once a minute is far finer than the 60s TTL.
    this.ticketSweep = setInterval(() => {
      const dropped = this.channelDispatcher.sweepExpiredTickets();
      if (dropped > 0) this.log(`swept ${dropped} expired ticket(s)`);
    }, 60_000);
    this.ticketSweep.unref?.();
    // 20 Hz. Deliberately NOT the reference's STATUS_TICK_SEC (0.25 s): that tick only sweeps
    // expired status flags, credits and stale bombs, so its period never shows on the wire.
    // This tick also resolves fuses and bubble timeouts, where 250 ms would quantise every
    // explosion to a quarter second. 20 Hz keeps an authoritative event within 50 ms of its
    // deadline while staying coarser than the client's 30 Hz simulation -- every event is still
    // broadcast when it happens, not on this cadence.
    this.worldTick = setInterval(() => {
      const now = Date.now();
      const games = this.games;
      if (games === null) return;
      for (const room of this.channelDispatcher.relayRooms()) {
        games.tick(room, now);
      }
    }, WORLD_TICK_MS);
    this.worldTick.unref?.();
    return { loginPort: this.login.port, channelPort: this.channel.port, udpPort };
  }

  /** Terminal: a fresh server instance is required after stop or a failed start. */
  stop(): void {
    const closeDatabase = !this.stopped;
    this.stopped = true;
    if (this.worldTick !== null) {
      clearInterval(this.worldTick);
      this.worldTick = null;
    }
    if (this.ticketSweep !== null) {
      clearInterval(this.ticketSweep);
      this.ticketSweep = null;
    }
    this.udp?.stop();
    this.login.stop();
    this.channel.stop();
    if (closeDatabase) this.db.close();
  }

  /** Currently redeemable tickets, for tests and the /status path. */
  get ticketCount(): number {
    return this.tickets.size;
  }

  get accountStore(): AccountStore {
    return this.accounts;
  }

  get database() {
    return this.db;
  }
}
