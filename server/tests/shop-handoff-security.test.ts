import { expect, test } from "bun:test";
import { KEY_STR_SEEDS } from "../src/crypto/cipher.ts";
import { StageId } from "../src/models/types.ts";
import { newC2SPacket, SimulatedBnbClient } from "../src/net/client-simulator.ts";
import { BnbTwV22Server } from "../src/server.ts";

function fixture(strictChannelHandoff: boolean) {
  return new BnbTwV22Server({
    bindHost: "127.0.0.1", publicIp: "127.0.0.1", gatewayTcpPort: 0, gatewayUdpPort: 0,
    channelTcpPort: 0, channelUdpPort: 0, guildTcpPort: 0, adminHttpPort: -1,
    sqlitePath: ":memory:", autoRegister: false, strictChannelHandoff,
  });
}

for (const strict of [false, true]) {
  test(`C2S 38 cannot attach an unbound account on any TCP role (strict C2S 6 = ${strict})`, async () => {
    const server = fixture(strict);
    const clients: SimulatedBnbClient[] = [];
    try {
      const victim = server.db.registerNewAccount(`shop-victim-${strict}`, "pw").account!;
      await server.start();
      for (const [role, port] of [["login", server.config.gatewayTcpPort], ["channel", server.config.channelTcpPort], ["shop", server.config.guildTcpPort]] as const) {
        const client = new SimulatedBnbClient(); clients.push(client);
        await client.connect("127.0.0.1", port);
        const session = [...server.world.sessions.values()].find((s) => s.role === role)!;
        const attach = () => newC2SPacket(38).writeU8(1).writeU8(1).writeStr(victim.nickname).writeU32(0);
        client.send(attach());
        // The wrapped form reaches the same inner handler and must not bypass it.
        const inner = attach().toPayloadBytes();
        client.send(newC2SPacket(318).writeU32(inner.length).writeRaw(inner));
        client.send(newC2SPacket(285));
        client.send(newC2SPacket(14).writeU32(123).writeU32(0));
        expect((await client.waitForOpcode(18)).readU32()).toBe(123);
        expect(session.accounts).toHaveLength(0);
        expect(session.stageId).toBe(StageId.Login);
        expect(server.db.getAccountByUid(victim.uid)!.lucci).toBe(victim.lucci);
        expect(server.world.sessionsByUid.has(victim.uid)).toBe(false);
      }
      expect(server.router.failedOpcodes.size).toBe(0);
    } finally { for (const client of clients) client.close(); server.stop(); }
  });
}

test("in-band C2S 38 keeps the established channel accounts even if payload names a different user", async () => {
  const server = fixture(true);
  const login = new SimulatedBnbClient(); const channel = new SimulatedBnbClient();
  try {
    const actor = server.db.registerNewAccount("shop-actor", "pw").account!;
    const victim = server.db.registerNewAccount("shop-other", "pw").account!;
    await server.start();
    await login.connect("127.0.0.1", server.config.gatewayTcpPort);
    login.send(newC2SPacket(2).writeU8(1).writeKeyStr(actor.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW));
    expect((await login.waitForOpcode(4)).readU8()).toBe(0);
    const key = server.world.authTokensByLoginId.get(actor.loginId)!.token;
    login.close();
    await channel.connect("127.0.0.1", server.config.channelTcpPort);
    channel.send(newC2SPacket(6).writeU8(1).writeStr(actor.nickname).writeU32(actor.uid).writeU32(key).writeU8(0).writeU32(0).writeU32(0));
    await channel.waitForOpcode(13);
    const session = server.world.sessionsByUid.get(actor.uid)!;
    channel.send(newC2SPacket(316).writeU8(11)); await channel.waitForOpcode(0);
    channel.send(newC2SPacket(38).writeU8(1).writeU8(1).writeStr(victim.nickname).writeU32(0));
    await channel.waitForOpcode(224);
    expect(session.accounts.map((a) => a.uid)).toEqual([actor.uid]);
    expect(server.world.sessionsByUid.get(actor.uid)).toBe(session);
    expect(server.world.sessionsByUid.has(victim.uid)).toBe(false);
    expect(server.db.getAccountByUid(victim.uid)!.lucci).toBe(victim.lucci);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { login.close(); channel.close(); server.stop(); }
});

test("stage lifecycle opcodes (269/316/317/319/321/324/325/328) fail-closed on unbound sessions", async () => {
  const server = fixture(false);
  const clients: SimulatedBnbClient[] = [];
  try {
    await server.start();
    for (const [role, port] of [["login", server.config.gatewayTcpPort], ["channel", server.config.channelTcpPort], ["shop", server.config.guildTcpPort]] as const) {
      const client = new SimulatedBnbClient(); clients.push(client);
      await client.connect("127.0.0.1", port);
      const session = [...server.world.sessions.values()].find((s) => s.role === role)!;
      // Shop open/refresh/close + UserMarket entry/browse, none of which a
      // real client sends before C->S 6 attached accounts.
      client.send(newC2SPacket(316).writeU8(0));
      client.send(newC2SPacket(317));
      client.send(newC2SPacket(269));
      client.send(newC2SPacket(319));
      client.send(newC2SPacket(321).writeU8(32).writeU8(0));
      client.send(newC2SPacket(324).writeU8(0));
      client.send(newC2SPacket(325).writeU8(0).writeU8(0).writeU16(0).writeU8(0));
      client.send(newC2SPacket(328).writeStr("").writeU16(0).writeU8(0));
      // C->S 14 barrier: every lifecycle packet above must have returned
      // without touching stage/tunnel or answering.
      client.send(newC2SPacket(14).writeU32(123).writeU32(0));
      expect((await client.waitForOpcode(18)).readU32()).toBe(123);
      expect(session.stageId).toBe(StageId.Login);
      expect(session.shopTunnelOpen).toBe(false);
      expect(session.accounts).toHaveLength(0);
      // no replies: 0 (316 ack), 17 (269 shop ack), 269 (319 market ack),
      // 272 (market listings) — all previously reachable without accounts.
      for (const op of [0, 17, 269, 272]) {
        await expect(client.waitForOpcode(op, 150)).rejects.toThrow();
      }
    }
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { for (const client of clients) client.close(); server.stop(); }
});
