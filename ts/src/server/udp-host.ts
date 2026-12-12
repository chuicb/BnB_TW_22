/**
 * UDP socket host for the MTUDP relay.
 *
 * Bun gives us a UDP socket through `Bun.udpSocket`, which delivers datagrams by callback.
 * The relay itself is socket-free (so it can be tested with an in-memory harness); this
 * module is the thin adapter that turns callbacks into `receive(...)` calls and
 * `sendUdp` into `socket.send(...)`.
 *
 * Two Bun-specific details matter:
 *   * `socket.send` is synchronous and throws on an unreachable address; a single bad
 *     endpoint must not take the relay down, so failures are counted and swallowed.
 *   * the socket must be bound to a wildcard, not localhost, or peers behind another NAT
 *     candidate cannot reach it. **Which wildcard is not a detail**: `0.0.0.0` is IPv4-only, so
 *     an IPv6 peer cannot even reach it (`ENETUNREACH`) and no reply can be sent to one
 *     (`EAFNOSUPPORT`). `::` is dual-stack: measurably, a `::` socket sends to both
 *     `127.0.0.1` and `::1`, while a `0.0.0.0` socket sends to neither IPv6 form, including the
 *     IPv4-mapped `::ffff:127.0.0.1`.
 */
import { MtudpRelay, type Endpoint, type RelayHost, type RelayRoom, type RelayStats } from './mtudp.ts';
import { normalizePeerIp } from './peer-ip.ts';

export interface UdpHostOptions {
  /**
   * Port to bind, or `null` to follow the channel listener.
   *
   * `null` is the "the client will derive it" case: spec 5.1 says the client sends to
   * `channelPort + 1` (`sub_5A2042 -> sub_5B206F`), so the relay has to sit on the port the
   * channel listener *actually bound* plus one -- not on a number worked out from the
   * configuration before anything was bound. With `--game-port 0` the config says 0, the OS
   * picks (say) 41234, and `0 + 1 = 1` would try to bind port 1: `EACCES` for an operator, and
   * on a privileged process it would succeed and advertise a relay nobody is sending to.
   * `BnbServer.start` resolves `null` once the channel is listening.
   */
  port: number | null;
  /**
   * Bind address. Defaults to `::`, which is dual-stack on Linux/Bun and therefore reaches both
   * address families.
   *
   * It used to default to `0.0.0.0`. That is IPv4-only, and it silently contradicted the rest of
   * this module: `normalizePeerIp` exists specifically so an IPv6 peer's datagram source matches
   * its session address (§139.8.1), but a `0.0.0.0` socket can neither receive from an IPv6 peer
   * nor send to one. Attribution was fixed while the transport underneath it could not carry the
   * traffic. An operator who needs IPv4-only can pass `0.0.0.0` explicitly.
   */
  host?: string;
  relayRooms: () => Iterable<RelayRoom>;
  /** Forwarded to the relay; see `RelayHost.onPosition`. */
  onPosition?: (room: RelayRoom, slot: number, px: number, py: number) => void;
  log?: (msg: string) => void;
}

/**
 * Wildcard bind address for the relay socket.
 *
 * `::` (not `0.0.0.0`): a dual-stack socket sends to and receives from both families, which is
 * what a relay serving arbitrary peers needs. Measured on Bun: a `::` socket delivers to
 * `127.0.0.1` and `::1`; a `0.0.0.0` socket delivers to IPv4 only and throws EAFNOSUPPORT for
 * every IPv6 target, including IPv4-mapped literals.
 */
export const DEFAULT_BIND_HOST = '::';

export interface UdpSocketLike {
  readonly port: number;
  /**
   * `false` means the datagram was **not** buffered and will never be sent -- Bun's documented
   * backpressure signal (`bun-types/docs/runtime/networking/udp.mdx:113-121`), not an error.
   * The declaration used to say `number | boolean`, which is not what Bun returns.
   */
  send(data: Uint8Array, port: number, address: string): boolean;
  close(): void;
}

export interface UdpSocketInit {
  hostname: string;
  port: number;
  socket: {
    data(socket: UdpSocketLike, data: Uint8Array, port: number, address: string): void;
    error(socket: UdpSocketLike, error: Error): void;
    /** Bun calls this once the socket is writable again after `send` returned false. */
    drain?(socket: UdpSocketLike): void;
  };
}

/** `Bun.udpSocket` is an async factory, not a constructor -- and it resolves, not returns. */
export type UdpSocketFactory = (init: UdpSocketInit) => Promise<UdpSocketLike>;

export class UdpRelayHost {
  private socket: UdpSocketLike | null = null;
  private boundPort: number | null = null;
  private generation = 0;
  private starting = false;
  /** Filled by `resolvePort` when the configured port is `null` ("follow the channel"). */
  private resolvedPort: number | null = null;
  private readonly relay: MtudpRelay;
  private readonly log: (msg: string) => void;
  private sendFailures = 0;
  /**
   * Datagrams refused by the kernel because the send buffer was full.
   *
   * These are *not* send failures: nothing threw, and the peer did nothing wrong. They are lost
   * hole-punch or position frames, and before this counter existed the return value was
   * discarded, so a relay could drop thousands of datagrams with no log line, no counter and no
   * way to tell "the network is saturated" from "nothing happened".
   *
   * Measured: 5000 sends of 60 kB to a black-holed destination produced 4874 `false` returns.
   */
  private sendBackpressure = 0;
  private drainSeen = 0;

  constructor(
    private readonly opts: UdpHostOptions,
    private readonly factory: UdpSocketFactory = defaultFactory,
  ) {
    this.log = opts.log ?? (() => {});
    const host: RelayHost = {
      relayRooms: opts.relayRooms,
      ...(opts.onPosition !== undefined ? { onPosition: opts.onPosition } : {}),
      sendUdp: (target, datagram) => this.send(target, datagram),
      onDrop: (reason, endpoint) => this.log(`[udp] drop ${endpoint.ip}:${endpoint.port} ${reason}`),
    };
    this.relay = new MtudpRelay(host);
  }

  get stats(): RelayStats {
    return {
      ...this.relay.stats,
      dropped: this.relay.stats.dropped + this.sendFailures + this.sendBackpressure,
    };
  }

  /** Socket-level counters that are not relay decisions, exposed for tests and diagnostics. */
  get socketStats(): { sendFailures: number; sendBackpressure: number; drainSeen: number } {
    return {
      sendFailures: this.sendFailures,
      sendBackpressure: this.sendBackpressure,
      drainSeen: this.drainSeen,
    };
  }

  /** The relay, for membership pruning from the room layer. */
  get mtudp(): MtudpRelay {
    return this.relay;
  }

  /**
   * Turn a `null` ("derive it") port into a concrete one, before `start`.
   *
   * Separate from `start` so the caller supplies the value and the relay does not have to know
   * where it came from. A port that is already explicit is left alone: an operator who passed
   * `--udp-port` asked for that number, whatever the channel ended up on.
   */
  resolvePort(port: number): void {
    this.resolvedPort = port;
  }

  /**
   * Bind the socket. Asynchronous because Bun's factory is: it returns a promise, so a
   * synchronous `start` would hand out a port before the socket exists and the first
   * datagrams would be lost.
   */
  async start(): Promise<number> {
    if (this.boundPort !== null) return this.boundPort;
    if (this.starting) throw new Error('UdpRelayHost.start: bind already in progress');
    const want = this.opts.port ?? this.resolvedPort;
    if (want === null) {
      // Unreachable through `BnbServer`, which always resolves first. Thrown rather than
      // silently binding 0: a relay on an OS-chosen port is advertised to clients that compute
      // `channelPort + 1` and would never reach it, so the failure would be invisible.
      throw new Error('UdpRelayHost.start: port is null and resolvePort() was never called');
    }
    this.starting = true;
    const generation = this.generation;
    let socket: UdpSocketLike;
    try {
      socket = await this.factory({
        hostname: this.opts.host ?? DEFAULT_BIND_HOST,
        port: want,
        socket: {
          data: (_socket, data, port, address) => {
            // A datagram can still be delivered after `stop()`, because close() only asks the
            // kernel to stop and the callback is already queued. Relaying it then feeds a
            // torn-down server: room lookups fail, and anything the relay writes goes out of a
            // socket the caller believes is gone. The reference has the same guard for the same
            // reason (`emu_server.py:903-904`: `if self.transport is None: return`).
            //
            // The payload is copied out of the reused receive buffer: the relay may keep a
            // reference and the buffer is overwritten by the next datagram.
            if (this.socket !== _socket) return;
            this.relay.receive(new Uint8Array(data), { ip: normalizePeerIp(address), port });
          },
          // `error` is typed as `Error` but is not guaranteed: Bun reports some socket failures
          // with no argument at all, and `error.message` on `undefined` throws *inside the socket
          // callback*, which surfaces as an unhandled rejection far from the real cause. A log
          // line is the whole purpose of this handler, so it must not be the thing that crashes.
          error: (_socket, error) =>
            this.log(`[udp] socket error: ${(error as Error | undefined)?.message ?? 'unknown'}`),
          // Registered so a saturated socket is observable rather than merely counted. The
          // datagram that returned `false` is already lost -- UDP has no retransmit and the relay
          // is a forwarder, so re-sending it could duplicate a frame the client will also resend.
          // What the handler buys is the *fact* that the socket became writable again.
          drain: () => {
            this.drainSeen++;
          },
        },
      });
    } catch (err) {
      // Name the port and, when it was derived, *why* it is that number. A bare `bind EACCES`
      // on port 1 sent an operator looking at the TCP listeners; the relay was the only thing
      // failing and its port was an artefact of `channelPort + 1`.
      const reason = this.opts.port === null
        ? `derived from the channel port (channelPort + 1, spec 5.1)`
        : `from --udp-port`;
      throw new Error(
        `MTUDP relay could not bind ${this.opts.host ?? DEFAULT_BIND_HOST}:${want} ` +
          `(${reason}): ${(err as Error).message}`,
      );
    } finally {
      this.starting = false;
    }
    // stop() may have run while the factory was pending. Never publish its late socket.
    if (generation !== this.generation) {
      socket.close();
      throw new Error('UdpRelayHost.start: stopped during bind');
    }
    this.socket = socket;
    // With port 0 the OS picks the port; S->C 135 must advertise what was actually bound.
    this.boundPort = socket.port;
    return this.boundPort;
  }

  /** The port actually bound, or null before `start` resolves. */
  get port(): number | null {
    return this.boundPort;
  }

  private send(target: Endpoint, datagram: Uint8Array): void {
    if (this.socket === null) return;
    try {
      // The return value is the backpressure signal, not a success flag: `false` means the
      // kernel refused to buffer this datagram and it will never leave. Discarding it (which
      // this did) makes a saturated relay indistinguishable from an idle one.
      const accepted = this.socket.send(datagram, target.port, target.ip);
      if (accepted === false) {
        this.sendBackpressure++;
        // Logged on the first drop and then every 256th, so a burst produces a signal without
        // one line per packet turning a saturated socket into a logging storm.
        if (this.sendBackpressure === 1 || this.sendBackpressure % 256 === 0) {
          this.log(
            `[udp] send buffer full, datagram dropped (total ${this.sendBackpressure}) ` +
              `to ${target.ip}:${target.port}`,
          );
        }
      }
    } catch (err) {
      // An ICMP-unreachable peer is normal during hole punching; it must not abort the round.
      this.sendFailures++;
      this.log(`[udp] send to ${target.ip}:${target.port} failed: ${(err as Error).message}`);
    }
  }

  stop(): void {
    this.generation++;
    this.socket?.close();
    this.socket = null;
    this.boundPort = null;
  }
}

function defaultFactory(init: UdpSocketInit): Promise<UdpSocketLike> {
  const bun = Bun as unknown as { udpSocket: UdpSocketFactory };
  return bun.udpSocket(init);
}
