/**
 * TCP listener.
 *
 * Bun's `Bun.listen` is used rather than node:net because it hands us the raw socket and
 * lets a handler write back synchronously, which matters here: the handshake is
 * request/response and the cipher counters advance per frame, so a reply must be queued in
 * the same tick as the frame that triggered it.
 *
 * The listener is deliberately thin. It owns three things only:
 *   1. accept/close bookkeeping against MAX_SESSIONS
 *   2. turning bytes into frames (Session.ingest)
 *   3. routing each frame to the dispatcher for the session's role
 *
 * Framing failures close the connection; per-packet payload failures do not. That split is
 * not cosmetic -- a length or CRC mismatch means the cipher stream is no longer
 * interpretable, while a short payload inside a valid frame is one bad packet and must not
 * be allowed to evict a player mid-round.
 */
import type { Socket, TCPSocketListener } from 'bun';

import { PacketCodecError } from '../wire/errors.ts';
import { peerAddr } from './peer-ip.ts';
import {
  MAX_SESSIONS,
  PARTIAL_FRAME_TIMEOUT_MS,
  Session,
  WRITE_ABORT_BYTES,
  WRITE_HIGH_WATER_BYTES,
  WRITE_LOW_WATER_BYTES,
  describeCodecFailure,
} from './session.ts';

/** How often to look for sessions stuck on an unfinished frame. */
const SWEEP_INTERVAL_MS = 5_000;
import type { Role } from './session.ts';

export interface Dispatcher {
  /** Handle one decoded C->S packet. Throwing PacketCodecError drops only that packet. */
  dispatch(session: Session, opcode: number, payload: Uint8Array): void | Promise<void>;
  /** Called after a session closes, for room/channel cleanup. */
  onClose?(session: Session): void;
  /** Called once a session is accepted, before Stage A. */
  onOpen?(session: Session): void;
}

/**
 * Wildcard bind for the TCP listeners.
 *
 * `::` rather than `0.0.0.0`: a dual-stack listener accepts IPv4 and IPv6, and a `0.0.0.0`
 * listener rejects every IPv6 client at connect time. Measured on Bun (see §139.17).
 */
export const DEFAULT_TCP_BIND_HOST = '::';

export interface TcpServerOptions {
  readonly port: number;
  /**
   * Bind address. Defaults to `::` (dual-stack).
   *
   * It used to default to `0.0.0.0`, which accepts IPv4 only: measured, an IPv6 client's connect
   * to a `0.0.0.0` listener fails outright, so the game could not be reached at all over IPv6 --
   * on the login and channel listeners, not just the relay. `::` accepts both families on Bun.
   */
  readonly hostname?: string;
  readonly role: Role;
  readonly dispatcher: Dispatcher;
  readonly log?: (msg: string) => void;
}

export class TcpServer {
  private listener: TCPSocketListener<Session> | null = null;
  private sweepTimer: ReturnType<typeof setInterval> | null = null;
  private readonly sessions = new Set<Session>();
  private readonly log: (msg: string) => void;

  constructor(private readonly opts: TcpServerOptions) {
    this.log = opts.log ?? (() => {});
  }

  get port(): number {
    return this.listener?.port ?? -1;
  }

  get sessionCount(): number {
    return this.sessions.size;
  }

  start(): void {
    if (this.listener !== null) throw new Error('listener already started');
    this.listener = Bun.listen<Session>({
      hostname: this.opts.hostname ?? DEFAULT_TCP_BIND_HOST,
      port: this.opts.port,
      socket: {
        open: (socket) => this.open(socket),
        data: (socket, chunk) => this.data(socket, chunk),
        drain: (socket) => this.drain(socket),
        close: (socket) => this.close(socket),
        error: (socket, err) => {
          this.log(`[${socket.data.peer}] socket error: ${String(err)}`);
        },
      },
    });
    this.log(`listening on ${this.opts.hostname ?? DEFAULT_TCP_BIND_HOST}:${this.listener.port} (${this.opts.role})`);
    // A peer can announce a frame body it never finishes sending, which parks every later byte
    // behind an incomplete frame in `Session.ingest`. Sweeping is the only way to notice: there
    // is no read timeout on the socket itself, so without this the session waits forever and the
    // connection looks alive while processing nothing.
    this.sweepTimer = setInterval(() => this.sweepStalled(), SWEEP_INTERVAL_MS);
    this.sweepTimer.unref?.();
  }

  /**
   * Pause input while the peer is not draining output, and resume once it is.
   *
   * Checked after a batch rather than per packet: a single reply is normally far below the
   * watermark, so checking every frame would just add a comparison to the hot path.
   */
  private applyBackpressure(session: Session, socket: Socket<Session>): void {
    // A paused peer is not making progress, so the backlog can only grow. Past the abort mark
    // there is no recovery worth attempting: closing frees the memory now and the client can
    // reconnect, whereas buffering further risks taking the whole process down.
    if (session.writeBacklogBytes > WRITE_ABORT_BYTES) {
      this.log(
        `[${session.peer}] closing: ${session.writeBacklogBytes}B queued, exceeds ${WRITE_ABORT_BYTES}B`,
      );
      session.close();
      return;
    }
    if (session.readPaused) {
      if (session.writeBacklogBytes <= WRITE_LOW_WATER_BYTES) {
        session.readPaused = false;
        socket.resume();
      }
      return;
    }
    if (session.writeBacklogBytes > WRITE_HIGH_WATER_BYTES) {
      session.readPaused = true;
      socket.pause();
      this.log(
        `[${session.peer}] read paused: ${session.writeBacklogBytes}B backed up (high water ${WRITE_HIGH_WATER_BYTES}B)`,
      );
    }
  }

  /** Close sessions whose RX buffer has held an unfinished frame for too long. */
  private sweepStalled(): void {
    const now = Date.now();
    for (const session of this.sessions) {
      if (session.closed || session.rxPending === 0) continue;
      if (session.lastRxAt === 0) session.lastRxAt = now;
      if (now - session.lastRxAt < PARTIAL_FRAME_TIMEOUT_MS) continue;
      this.log(
        `[${session.peer}] closing: ${session.rxPending}B of an unfinished frame, ` +
          `no input for ${now - session.lastRxAt}ms`,
      );
      session.close();
    }
  }

  stop(): void {
    if (this.sweepTimer !== null) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }
    this.listener?.stop(true);
    this.listener = null;
    for (const session of this.sessions) session.close();
    this.sessions.clear();
  }

  private open(socket: Socket<Session>): void {
    if (this.sessions.size >= MAX_SESSIONS) {
      this.log(`refused connection: ${this.sessions.size} sessions (cap ${MAX_SESSIONS})`);
      socket.end();
      return;
    }
    const peer = peerAddr(socket.remoteAddress, socket.remotePort);
    const session = new Session(this.opts.role, peer);
    session.attach(socket);
    socket.data = session;
    this.sessions.add(session);
    this.opts.dispatcher.onOpen?.(session);
    this.log(`[${peer}] connected (${this.sessions.size} active)`);
  }

  private data(socket: Socket<Session>, chunk: Uint8Array): void {
    const session = socket.data;
    if (session.closed) return;
    // Process any already-delivered data even if pause was requested: dropping bytes would
    // corrupt framing and cipher counters. socket.pause() stops future reads instead.
    let frames: IterableIterator<import('../wire/frame.ts').DecodedPacket>;
    try {
      frames = session.ingest(chunk);
    } catch (err) {
      this.fatal(session, err);
      return;
    }
    try {
      for (const pkt of frames) {
        if (session.closed) return;
        try {
          const result = this.opts.dispatcher.dispatch(session, pkt.opcode, pkt.payload);
          // Parsing advances cipher counters in wire order, but a Promise handler is NOT
          // awaited: its side effects may race later packets. Production dispatchers are
          // synchronous today; serialize per session before introducing async handlers.
          if (result instanceof Promise) {
            result.catch((err) => this.packetFailed(session, pkt.opcode, err));
          }
        } catch (err) {
          this.packetFailed(session, pkt.opcode, err);
        }
      }
      this.applyBackpressure(session, socket);
    } catch (err) {
      this.fatal(session, err);
    }
  }

  private drain(socket: Socket<Session>): void {
    const session = socket.data;
    if (session === undefined || session.closed) return;
    if (!session.drain()) {
      this.log(`[${session.peer}] closing: TCP backlog drain failed`);
      session.close();
      return;
    }
    this.applyBackpressure(session, socket);
  }

  /** One bad packet: log and continue. The stream is still in sync. */
  private packetFailed(session: Session, opcode: number, err: unknown): void {
    if (err instanceof PacketCodecError) {
      this.log(`[${session.peer}] C->S ${opcode} payload rejected: ${err.message}; packet dropped`);
      return;
    }
    this.log(`[${session.peer}] C->S ${opcode} handler error: ${String(err)}`);
  }

  /** Unrecoverable: framing is broken, so the connection cannot continue. */
  private fatal(session: Session, err: unknown): void {
    this.log(`[${session.peer}] closing: ${describeCodecFailure(err)}`);
    session.close();
  }

  private close(socket: Socket<Session>): void {
    const session = socket.data;
    if (session === undefined) return;
    session.closed = true;
    this.sessions.delete(session);
    this.opts.dispatcher.onClose?.(session);
    this.log(`[${session.peer}] disconnected`);
  }
}
