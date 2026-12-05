import { AssetManager } from "./assets/asset-manager.ts";
import { type ServerConfig, createDefaultConfig } from "./config.ts";
import type { Channel2ConfigEntry } from "./crypto/smart-stream.ts";
import { GameDatabase } from "./db/database.ts";
import { PacketRouter } from "./handlers/packet-router.ts";
import { PlayerSession, WorldState } from "./models/world-state.ts";
import { MtUdpRelayServer } from "./net/udp-server.ts";
import { handleAdminRequest } from "./admin/admin-handler.ts";

interface SocketAttachment {
  session: PlayerSession;
}

export class BnbTwV22Server {
  public readonly config: ServerConfig;
  public readonly assets: AssetManager;
  public readonly db: GameDatabase;
  public readonly world: WorldState;
  public readonly router: PacketRouter;

  public loginTcp: Bun.TCPSocketListener<SocketAttachment> | null = null;
  public channelTcp: Bun.TCPSocketListener<SocketAttachment> | null = null;
  public shopTcp: Bun.TCPSocketListener<SocketAttachment> | null = null;
  public loginUdp: MtUdpRelayServer | null = null;
  public channelUdp: MtUdpRelayServer | null = null;
  public httpServer: Bun.Server<undefined> | null = null;

  private startedAtMs = Date.now();
  // A server owns a database and listeners for one lifecycle only.
  private lifecycle: "created" | "starting" | "running" | "stopped" = "created";

  constructor(customConfig: Partial<ServerConfig> = {}) {
    this.config = createDefaultConfig(customConfig);
    this.assets = new AssetManager(this.config);
    this.assets.loadAll(this.channel2Entries());

    this.db = new GameDatabase(this.config.sqlitePath);
    try {
      this.db.seedShopCatalog([...this.assets.validAvatarAssets]);
      this.world = new WorldState(this.config, this.assets, this.db);
      this.router = new PacketRouter();
    } catch (error) {
      this.db.close();
      throw error;
    }
  }

  /** Single mapping for initial asset loading and the post-bind network rebuild. */
  private channel2Entries(): Channel2ConfigEntry[] {
    return this.config.channels.map((channel) => ({
      name: channel.name,
      channelId: channel.id,
      worldIdx: 0,
      category: channel.category,
      maxUsers: channel.maxUsers,
      minLevel: channel.minLv,
      maxLevel: channel.maxLv,
      flagA: 1,
      flagB: 0,
      optU16A: 0,
      optU16B: 0,
    }));
  }

  private spawnTcpListener(
    role: "login" | "channel" | "shop",
    port: number,
  ): Bun.TCPSocketListener<SocketAttachment> {
    return Bun.listen<SocketAttachment>({
      hostname: this.config.bindHost,
      port,
      socket: {
        open: (socket) => {
          const sessionId = this.world.allocateSessionId();
          const session = new PlayerSession(
            sessionId,
            role,
            socket.remoteAddress || "127.0.0.1",
            0,
            (bytes: Uint8Array) => {
              try {
                socket.write(bytes);
              } catch {
                // socket closed
              }
            },
            () => {
              try {
                socket.end();
              } catch {
                // ignore
              }
            },
            (opcode, len) => {
              this.world.logPacket("S->C", session, opcode, len);
            },
          );
          socket.data = { session };
          this.world.sessions.set(session.sessionId, session);

          // Immediately transmit `CSendPacketConnect` (`0x006969F0` + `0x005D86DD`)
          session.sendHandshake(this.config.publicIp);
        },
        data: (socket, data) => {
          const session = socket.data?.session;
          if (!session || session.disconnectRequested) return;
          session.lastActiveMs = Date.now();
          const chunk = new Uint8Array(data);
          // Gracefully respond if an HTTP healthcheck/browser probes a binary BnB TCP port
          if (
            session.packetsIn === 0 &&
            chunk.length >= 4 &&
            chunk[0] === 0x47 && // 'G'
            chunk[1] === 0x45 && // 'E'
            chunk[2] === 0x54 && // 'T'
            chunk[3] === 0x20 // ' '
          ) {
            const body = JSON.stringify({
              ok: true,
              service: `BnB Taiwan v22 ${role.toUpperCase()} Binary TCP Socket`,
              dashboardHttpPort: this.config.adminHttpPort,
            });
            socket.write(
              `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`,
            );
            socket.end();
            return;
          }
          try {
            const packets = session.codec.feedData(chunk);
            for (const pkt of packets) {
              session.packetsIn++;
              this.world.logPacket("C->S", session, pkt.opcode, pkt.reader.remaining + 2);
              this.router.dispatch(session, pkt.opcode, pkt.reader, this.world);
              // socket.end() is asynchronous; do not dispatch later frames
              // already decoded from this chunk after a handler rejects it.
              if (session.disconnectRequested) break;
            }
          } catch (err) {
            console.warn(
              `[TCP:${role}] Frame decode error from session#${session.sessionId} (${session.remoteIp}):`,
              err,
            );
            socket.end();
          }
        },
        close: (socket) => {
          const session = socket.data?.session;
          if (session && this.world.sessions.get(session.sessionId) === session) {
            this.world.removeSession(session);
          }
        },
        error: (socket, err) => {
          const session = socket.data?.session;
          console.warn(`[TCP:${role}] Socket error on session#${session?.sessionId}:`, err);
        },
      },
    });
  }

  /** Start once; failures roll back opened resources and close the database. */
  public async start(): Promise<void> {
    if (this.lifecycle !== "created") {
      throw new Error(`Cannot start server in ${this.lifecycle} state; create a new instance`);
    }
    this.lifecycle = "starting";
    this.startedAtMs = Date.now();
    try {
      await this.startResources();
      if (this.lifecycle !== "starting") throw new Error("Server startup was cancelled");
      this.lifecycle = "running";
    } catch (error) {
      try {
        this.stop();
      } catch (cleanupError) {
        console.error("[Server] Startup cleanup failed:", cleanupError);
      }
      throw error;
    }
  }

  private async startResources(): Promise<void> {
    const loginUdp = new MtUdpRelayServer(
      "LoginUDP",
      this.config.gatewayUdpPort,
      (uid) => this.world.getRoomPeerUids(uid),
      undefined,
      undefined,
      { datagramMode: this.config.udpDatagramMode },
    );
    this.loginUdp = loginUdp;
    await loginUdp.start(this.config.bindHost);
    // stop() can run while Bun.udpSocket is still resolving. Dispose the
    // locally held socket even if stop() already cleared the public reference.
    if (this.lifecycle !== "starting") {
      loginUdp.stop();
      throw new Error("Server startup was cancelled");
    }

    const channelUdp = new MtUdpRelayServer(
      "ChannelUDP",
      this.config.channelUdpPort,
      (uid) => this.world.getRoomPeerUids(uid),
      (upd) => this.world.applyUdpMovementSync(upd.senderUid, upd.slotIdx, upd.pixelX, upd.pixelY),
      (addr, slotIdx) => this.world.resolveUdpSenderUidByAddrAndSlot(addr, slotIdx),
      { datagramMode: this.config.udpDatagramMode },
    );
    this.channelUdp = channelUdp;
    await channelUdp.start(this.config.bindHost);
    if (this.lifecycle !== "starting") {
      channelUdp.stop();
      throw new Error("Server startup was cancelled");
    }

    this.world.loginUdp = loginUdp;
    this.world.channelUdp = channelUdp;

    this.loginTcp = this.spawnTcpListener("login", this.config.gatewayTcpPort);
    this.channelTcp = this.spawnTcpListener("channel", this.config.channelTcpPort);
    this.shopTcp = this.spawnTcpListener("shop", this.config.guildTcpPort);

    // Sync runtime bound ports (important when ephemeral port 0 is used in automated tests)
    this.config.gatewayTcpPort = this.loginTcp.port;
    this.config.channelTcpPort = this.channelTcp.port;
    this.config.guildTcpPort = this.shopTcp.port;
    this.config.gatewayUdpPort = this.loginUdp.boundPort;
    this.config.channelUdpPort = this.channelUdp.boundPort;

    // Rebuild multisvr.ssd cache with actual bound gatewayTcpPort
    this.assets.rebuildNetworkSsds(this.channel2Entries());

    // Start 20Hz authoritative match loop
    this.world.startTickLoop();

    // Start Live Preview HTTP Dashboard & Telemetry API (`0.0.0.0:8080`)
    if (this.config.adminHttpPort >= 0) {
      this.httpServer = Bun.serve({
        hostname: this.config.bindHost,
        port: this.config.adminHttpPort,
        fetch: (req) => handleAdminRequest(req, this, () => this.startedAtMs),
      });
      this.config.adminHttpPort = this.httpServer.port ?? this.config.adminHttpPort;
    }
  }

  /** Idempotent; a stopped or failed instance cannot be restarted. */
  public stop(): void {
    if (this.lifecycle === "stopped") return;
    this.lifecycle = "stopped";
    const errors: unknown[] = [];
    const attempt = (close: () => void) => {
      try { close(); } catch (error) { errors.push(error); }
    };
    attempt(() => this.world.stopTickLoop());
    // Session departure may access SQLite (e.g. host migration), so remove
    // sessions while the database is still open. Shutdown must not award a
    // win just because the server disconnects players. Socket close callbacks
    // skip sessions already removed here.
    for (const session of [...this.world.sessions.values()]) {
      attempt(() => this.world.removeSession(session, { settleMatchOnLeave: false }));
    }
    // Even if a departure failed, later socket close callbacks must not retry
    // against the database after it has been closed.
    this.world.sessions.clear();
    this.world.sessionsByUid.clear();
    attempt(() => this.httpServer?.stop(true));
    attempt(() => this.loginTcp?.stop(true));
    attempt(() => this.channelTcp?.stop(true));
    attempt(() => this.shopTcp?.stop(true));
    attempt(() => this.loginUdp?.stop());
    attempt(() => this.channelUdp?.stop());
    this.httpServer = null;
    this.loginTcp = this.channelTcp = this.shopTcp = null;
    this.loginUdp = this.channelUdp = null;
    this.world.loginUdp = this.world.channelUdp = null;
    attempt(() => this.db.close());
    if (errors.length) throw new AggregateError(errors, "Failed to close some server resources");
  }
}
