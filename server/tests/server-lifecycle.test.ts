import { describe, expect, spyOn, test } from "bun:test";
import { BnbTwV22Server } from "../src/server.ts";
import { createDefaultConfig } from "../src/config.ts";
import { encodeMtUdpFrame, MtUdpRelayServer } from "../src/net/udp-server.ts";
import { PlayerSession } from "../src/models/world-state.ts";
import { StageId } from "../src/models/types.ts";
import { joinRoomAndNotify } from "../src/handlers/lobby-handler.ts";
import { startRoomMatch } from "../src/handlers/room-handler.ts";
import { GameDatabase } from "../src/db/database.ts";

function serverWithPorts(overrides: ConstructorParameters<typeof BnbTwV22Server>[0] = {}) {
  return new BnbTwV22Server({
    bindHost: "127.0.0.1",
    publicIp: "127.0.0.1",
    gatewayTcpPort: 0,
    gatewayUdpPort: 0,
    channelTcpPort: 0,
    channelUdpPort: 0,
    guildTcpPort: 0,
    adminHttpPort: -1,
    sqlitePath: ":memory:",
    ...overrides,
  });
}

function tcpListener(port = 0) {
  return Bun.listen({ hostname: "127.0.0.1", port, socket: { data() {} } });
}

async function udpListener(port = 0) {
  return Bun.udpSocket({ hostname: "127.0.0.1", port, socket: { data() {} } });
}

async function unusedUdpPort(): Promise<number> {
  const socket = await udpListener();
  const port = socket.port;
  socket.close();
  return port;
}

function unusedTcpPort(): number {
  const socket = tcpListener();
  const port = socket.port;
  socket.stop(true);
  return port;
}

describe("server lifecycle and cleanup", () => {
  test("constructor closes the database if initialization after opening it fails", () => {
    const seed = spyOn(GameDatabase.prototype, "seedShopCatalog").mockImplementation(() => {
      throw new Error("seed failed");
    });
    const close = spyOn(GameDatabase.prototype, "close");
    try {
      expect(() => serverWithPorts()).toThrow("seed failed");
      expect(close).toHaveBeenCalledTimes(1);
    } finally {
      seed.mockRestore();
      close.mockRestore();
    }
  });

  test("duplicate starts and restart after stop are rejected; stop is idempotent", async () => {
    const server = serverWithPorts();
    try {
      const starting = server.start();
      await expect(server.start()).rejects.toThrow("starting state");
      await starting;
      await expect(server.start()).rejects.toThrow("running state");
      const ports = [server.config.gatewayTcpPort, server.config.channelTcpPort, server.config.guildTcpPort];
      const udpPorts = [server.config.gatewayUdpPort, server.config.channelUdpPort];
      server.stop();
      expect(() => server.stop()).not.toThrow();
      await expect(server.start()).rejects.toThrow("stopped state");
      for (const port of ports) tcpListener(port).stop(true);
      for (const port of udpPorts) (await udpListener(port)).close();
      expect(server.loginTcp).toBeNull();
      expect(server.world.channelUdp).toBeNull();
      expect(() => server.db.getLeaderboard()).toThrow();
    } finally {
      server.stop();
    }
  });

  test("HTTP administration defaults to disabled but can be explicitly enabled", async () => {
    const defaultPort = createDefaultConfig({}, {}).adminHttpPort;
    expect(defaultPort).toBe(-1);
    for (const adminHttpPort of [defaultPort, 0]) {
      const server = serverWithPorts({ adminHttpPort });
      try {
        await server.start();
        if (adminHttpPort === -1) {
          expect(server.httpServer).toBeNull();
          expect(server.config.adminHttpPort).toBe(-1);
        } else {
          expect(server.httpServer).not.toBeNull();
          expect(server.config.adminHttpPort).toBeGreaterThan(0);
          const response = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/protocol/catalog`);
          expect(response.status).toBe(200);
          // Explicit enablement preserves existing unauthenticated CORS behavior.
          expect(response.headers.get("access-control-allow-origin")).toBe("*");
        }
      } finally { server.stop(); }
    }
  });

  test("configured frame-only mode reaches both live UDP listeners", async () => {
    const server = serverWithPorts({ udpDatagramMode: "frame-only" });
    let peer: Awaited<ReturnType<typeof udpListener>> | undefined;
    let resolveEcho: ((data: Uint8Array) => void) | undefined;
    try {
      await server.start();
      peer = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: {
        data(_socket, data) {
          // Ignore any unexpected raw response; the probe echo is the marker.
          if (data.length === 4 && data[0] === 3) resolveEcho?.(Uint8Array.from(data));
        },
      } });
      for (const listener of [server.loginUdp!, server.channelUdp!]) {
        expect(listener.datagramMode).toBe("frame-only");
        const rawBind = Buffer.alloc(5); rawBind[0] = 2; rawBind.writeUInt32LE(77, 1);
        const corrupt = encodeMtUdpFrame(Uint8Array.of(1, 2, 3, 4), "client"); corrupt[5]! ^= 1;
        const probe = encodeMtUdpFrame(Uint8Array.of(0, 2), "client");
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          const echo = new Promise<Uint8Array>((resolve, reject) => {
            resolveEcho = resolve;
            timer = setTimeout(() => reject(new Error("UDP probe timed out")), 1000);
          });
          peer.send(rawBind, listener.boundPort, "127.0.0.1");
          peer.send(corrupt, listener.boundPort, "127.0.0.1");
          peer.send(probe, listener.boundPort, "127.0.0.1");
          expect(await echo).toEqual(probe);
          const deadline = Date.now() + 1000;
          while (listener.totalPacketsIn < 3 && Date.now() < deadline) await Bun.sleep(5);
          expect(listener.totalPacketsIn).toBe(3);
          expect(listener.totalPacketsOut).toBe(1);
          expect(listener.peersByUid.has(77)).toBe(false);
          expect(listener.peersByUid.has(0x04030201)).toBe(false);
        } finally { clearTimeout(timer); resolveEcho = undefined; }
      }
    } finally { peer?.close(); server.stop(); }
  });

  test("UDP bind failure releases the previously bound UDP listener", async () => {
    const blocked = await udpListener();
    const gatewayPort = await unusedUdpPort();
    const server = serverWithPorts({ gatewayUdpPort: gatewayPort, channelUdpPort: blocked.port });
    try {
      await expect(server.start()).rejects.toThrow();
      expect(server.loginUdp).toBeNull();
      (await udpListener(gatewayPort)).close();
      expect(() => server.db.getLeaderboard()).toThrow();
      expect(() => server.stop()).not.toThrow();
    } finally {
      server.stop();
      blocked.close();
    }
  });

  test("later HTTP bind failure rolls back TCP, UDP, and the match timer", async () => {
    const blocked = tcpListener();
    const gatewayTcpPort = unusedTcpPort();
    const gatewayUdpPort = await unusedUdpPort();
    const server = serverWithPorts({ gatewayTcpPort, gatewayUdpPort, adminHttpPort: blocked.port });
    const started = spyOn(server.world, "startTickLoop");
    const stopped = spyOn(server.world, "stopTickLoop");
    try {
      await expect(server.start()).rejects.toThrow();
      expect(started).toHaveBeenCalledTimes(1);
      expect(stopped).toHaveBeenCalledTimes(1);
      expect(server.loginTcp).toBeNull();
      expect(server.world.loginUdp).toBeNull();
      tcpListener(gatewayTcpPort).stop(true);
      (await udpListener(gatewayUdpPort)).close();
      expect(() => server.db.getLeaderboard()).toThrow();
    } finally {
      server.stop();
      blocked.stop(true);
      started.mockRestore();
      stopped.mockRestore();
    }
  });

  for (const blockedName of ["LoginUDP", "ChannelUDP"]) {
    test(`stop during ${blockedName} startup closes a socket that resolves afterwards`, async () => {
      const port = await unusedUdpPort();
      const server = serverWithPorts(blockedName === "LoginUDP" ? { gatewayUdpPort: port } : { channelUdpPort: port });
      const original = MtUdpRelayServer.prototype.start;
      let release!: () => void;
      let signalEntered!: () => void;
      const gate = new Promise<void>((resolve) => { release = resolve; });
      const entered = new Promise<void>((resolve) => { signalEntered = resolve; });
      const spy = spyOn(MtUdpRelayServer.prototype, "start").mockImplementation(async function (this: MtUdpRelayServer, host) {
        if (this.name === blockedName) {
          signalEntered();
          await gate;
        }
        await original.call(this, host);
      });
      try {
        const startup = server.start();
        await entered;
        server.stop();
        release();
        await expect(startup).rejects.toThrow("cancelled");
        (await udpListener(port)).close();
        expect(server.loginUdp).toBeNull();
        expect(server.channelUdp).toBeNull();
        expect(() => server.db.getLeaderboard()).toThrow();
      } finally {
        release();
        server.stop();
        spy.mockRestore();
      }
    });
  }

  test("real room host migration finishes before the database is closed", () => {
    const server = serverWithPorts();
    const hostAccount = server.db.registerNewAccount("host", "pw").account!;
    const guestAccount = server.db.registerNewAccount("guest", "pw").account!;
    const host = new PlayerSession(1, "channel", "127.0.0.1", 0, () => {}, () => {});
    const guest = new PlayerSession(2, "channel", "127.0.0.1", 0, () => {}, () => {});
    host.accounts = [hostAccount];
    guest.accounts = [guestAccount];
    host.channelId = guest.channelId = 1;
    host.stageId = guest.stageId = StageId.Lobby;
    server.world.sessions.set(host.sessionId, host);
    server.world.sessions.set(guest.sessionId, guest);
    server.world.sessionsByUid.set(hostAccount.uid, host);
    server.world.sessionsByUid.set(guestAccount.uid, guest);
    const room = server.world.createRoom(host, "test", "", 0, [], 0, 0)!;
    expect(joinRoomAndNotify(guest, room, "", server.world)).toBe(true);
    room.slots.find(slot => slot.sessionId === guest.sessionId)!.ready = true;
    expect(startRoomMatch(room, server.world)).toBe(true);
    const getItems = spyOn(server.db, "getUserItems");
    const settle = spyOn(server.world, "settleMatch");
    try {
      server.stop();
      expect(settle).not.toHaveBeenCalled();
      expect(getItems).toHaveBeenCalledWith(guestAccount.uid);
      expect(server.world.sessions.size).toBe(0);
      expect(server.world.sessionsByUid.size).toBe(0);
      expect(server.world.roomsByChannel.get(1)!.size).toBe(0);
      expect(() => server.db.getLeaderboard()).toThrow();
    } finally {
      server.stop();
      getItems.mockRestore();
      settle.mockRestore();
    }
  });

  for (const first of ["old", "current"] as const) {
    test(`UDP endpoint survives while another session for the UID remains (${first} disconnects first)`, () => {
      const server = serverWithPorts();
      const loginUdp = new MtUdpRelayServer("login", 0, () => []);
      const channelUdp = new MtUdpRelayServer("channel", 0, () => []);
      server.world.loginUdp = loginUdp;
      server.world.channelUdp = channelUdp;
      try {
        const account = server.db.registerNewAccount("shared-uid", "pw").account!;
        const old = new PlayerSession(1, "channel", "127.0.0.1", 0, () => {}, () => {});
        const current = new PlayerSession(2, "channel", "127.0.0.1", 0, () => {}, () => {});
        old.accounts = [account]; current.accounts = [account];
        server.world.sessions.set(1, old); server.world.sessions.set(2, current);
        server.world.sessionsByUid.set(account.uid, current);
        loginUdp.registerPeerEndpoint(account.uid, "127.0.0.1", 1001);
        channelUdp.registerPeerEndpoint(account.uid, "127.0.0.1", 1002);
        const one = first === "old" ? old : current;
        const two = first === "old" ? current : old;
        server.world.removeSession(one);
        expect(loginUdp.peersByUid.has(account.uid)).toBe(true);
        expect(channelUdp.peersByUid.has(account.uid)).toBe(true);
        if (first === "old") expect(server.world.sessionsByUid.get(account.uid)).toBe(current);
        server.world.removeSession(two);
        expect(loginUdp.peersByUid.has(account.uid)).toBe(false);
        expect(channelUdp.peersByUid.has(account.uid)).toBe(false);
        expect(loginUdp.uidByAddrKey.size).toBe(0);
        expect(channelUdp.uidByAddrKey.size).toBe(0);
      } finally { server.stop(); }
    });
  }

  test("an ordinary disconnect still checks and settles an active match", () => {
    const server = serverWithPorts();
    try {
      const host = new PlayerSession(1, "channel", "127.0.0.1", 0, () => {}, () => {});
      const guest = new PlayerSession(2, "channel", "127.0.0.1", 0, () => {}, () => {});
      host.accounts = [server.db.registerNewAccount("ordinary-host", "pw").account!];
      guest.accounts = [server.db.registerNewAccount("ordinary-guest", "pw").account!];
      host.channelId = guest.channelId = 1;
      host.stageId = guest.stageId = StageId.Lobby;
      server.world.sessions.set(1, host);
      server.world.sessions.set(2, guest);
      server.world.sessionsByUid.set(host.accounts[0]!.uid, host);
      server.world.sessionsByUid.set(guest.accounts[0]!.uid, guest);
      const room = server.world.createRoom(host, "test", "", 0, [], 0, 0)!;
      expect(joinRoomAndNotify(guest, room, "", server.world)).toBe(true);
      room.slots.find(slot => slot.sessionId === guest.sessionId)!.ready = true;
      expect(startRoomMatch(room, server.world)).toBe(true);
      const settle = spyOn(server.world, "settleMatch");
      try {
        server.world.removeSession(host);
        expect(settle).toHaveBeenCalledTimes(1);
        expect(room.match!.finished).toBe(true);
      } finally {
        settle.mockRestore();
      }
    } finally {
      server.stop();
    }
  });

  test("connected sockets close without removing their session twice", async () => {
    const server = serverWithPorts();
    const remove = spyOn(server.world, "removeSession");
    let onClose!: () => void;
    const closed = new Promise<void>((resolve) => { onClose = resolve; });
    let socket: Bun.Socket<undefined> | undefined;
    try {
      await server.start();
      socket = await Bun.connect({
        hostname: "127.0.0.1", port: server.config.gatewayTcpPort,
        socket: { data() {}, close() { onClose(); }, error(_sock, error) { throw error; } },
      });
      expect(server.world.sessions.size).toBe(1);
      server.stop();
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([closed, new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error("socket did not close")), 1000);
        })]);
      } finally {
        if (timer) clearTimeout(timer);
      }
      expect(remove).toHaveBeenCalledTimes(1);
      expect(server.world.sessions.size).toBe(0);
    } finally {
      socket?.end();
      server.stop();
      remove.mockRestore();
    }
  });

  test("a failing session cleanup still releases other resources and reports the failure", async () => {
    const server = serverWithPorts();
    const remove = spyOn(server.world, "removeSession").mockImplementation(() => { throw new Error("departure failed"); });
    try {
      await server.start();
      const port = server.config.gatewayTcpPort;
      server.world.sessions.set(77, { sessionId: 77 } as PlayerSession);
      expect(() => server.stop()).toThrow(AggregateError);
      expect(server.world.sessions.size).toBe(0);
      expect(() => server.db.getLeaderboard()).toThrow();
      tcpListener(port).stop(true);
      expect(() => server.stop()).not.toThrow();
    } finally {
      server.stop();
      remove.mockRestore();
    }
  });

  test("sessions are removed before the database is closed", () => {
    const server = serverWithPorts();
    const session = { sessionId: 42 } as PlayerSession;
    server.world.sessions.set(session.sessionId, session);
    const order: string[] = [];
    const remove = spyOn(server.world, "removeSession").mockImplementation((value) => {
      expect(server.db.getLeaderboard()).toEqual([]);
      order.push("remove");
      server.world.sessions.delete(value.sessionId);
    });
    const originalClose = server.db.close.bind(server.db);
    const close = spyOn(server.db, "close").mockImplementation(() => {
      order.push("close");
      originalClose();
    });
    try {
      server.stop();
      server.stop();
      expect(order).toEqual(["remove", "close"]);
      expect(remove).toHaveBeenCalledTimes(1);
      expect(close).toHaveBeenCalledTimes(1);
    } finally {
      server.stop();
      remove.mockRestore();
      close.mockRestore();
    }
  });
});
