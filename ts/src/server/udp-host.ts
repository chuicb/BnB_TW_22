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
 *   * the socket must be bound to 0.0.0.0, not localhost, or peers behind another NAT
 *     candidate cannot reach it.
 */
import { MtudpRelay, type Endpoint, type RelayHost, type RelayRoom, type RelayStats } from './mtudp.ts';
import { normalizePeerIp } from './peer-ip.ts';

export interface UdpHostOptions {
  port: number;
  /** Bind address. Defaults to 0.0.0.0 -- a relay on 127.0.0.1 is unreachable. */
  host?: string;
  relayRooms: () => Iterable<RelayRoom>;
  /** Forwarded to the relay; see `RelayHost.onPosition`. */
  onPosition?: (room: RelayRoom, slot: number, px: number, py: number) => void;
  log?: (msg: string) => void;
}

export interface UdpSocketLike {
  readonly port: number;
  send(data: Uint8Array, port: number, address: string): number | boolean;
  close(): void;
}

export interface UdpSocketInit {
  hostname: string;
  port: number;
  socket: {
    data(socket: UdpSocketLike, data: Uint8Array, port: number, address: string): void;
    error(socket: UdpSocketLike, error: Error): void;
  };
}

/** `Bun.udpSocket` is an async factory, not a constructor -- and it resolves, not returns. */
export type UdpSocketFactory = (init: UdpSocketInit) => Promise<UdpSocketLike>;

export class UdpRelayHost {
  private socket: UdpSocketLike | null = null;
  private boundPort: number | null = null;
  private readonly relay: MtudpRelay;
  private readonly log: (msg: string) => void;
  private sendFailures = 0;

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
    return { ...this.relay.stats, dropped: this.relay.stats.dropped + this.sendFailures };
  }

  /** The relay, for membership pruning from the room layer. */
  get mtudp(): MtudpRelay {
    return this.relay;
  }

  /**
   * Bind the socket. Asynchronous because Bun's factory is: it returns a promise, so a
   * synchronous `start` would hand out a port before the socket exists and the first
   * datagrams would be lost.
   */
  async start(): Promise<number> {
    if (this.boundPort !== null) return this.boundPort;
    this.socket = await this.factory({
      hostname: this.opts.host ?? '0.0.0.0',
      port: this.opts.port,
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
          if (this.socket === null) return;
          this.relay.receive(new Uint8Array(data), { ip: normalizePeerIp(address), port });
        },
        // `error` is typed as `Error` but is not guaranteed: Bun reports some socket failures
        // with no argument at all, and `error.message` on `undefined` throws *inside the socket
        // callback*, which surfaces as an unhandled rejection far from the real cause. A log
        // line is the whole purpose of this handler, so it must not be the thing that crashes.
        error: (_socket, error) =>
          this.log(`[udp] socket error: ${(error as Error | undefined)?.message ?? 'unknown'}`),
      },
    });
    // With port 0 the OS picks the port; S->C 135 must advertise what was actually bound.
    this.boundPort = this.socket.port;
    return this.boundPort;
  }

  /** The port actually bound, or null before `start` resolves. */
  get port(): number | null {
    return this.boundPort;
  }

  private send(target: Endpoint, datagram: Uint8Array): void {
    if (this.socket === null) return;
    try {
      this.socket.send(datagram, target.port, target.ip);
    } catch (err) {
      // An ICMP-unreachable peer is normal during hole punching; it must not abort the round.
      this.sendFailures++;
      this.log(`[udp] send to ${target.ip}:${target.port} failed: ${(err as Error).message}`);
    }
  }

  stop(): void {
    this.socket?.close();
    this.socket = null;
    this.boundPort = null;
  }
}

function defaultFactory(init: UdpSocketInit): Promise<UdpSocketLike> {
  const bun = Bun as unknown as { udpSocket: UdpSocketFactory };
  return bun.udpSocket(init);
}
