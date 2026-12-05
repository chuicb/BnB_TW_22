import { expect, test } from "bun:test";
import { BnbTwV22Server } from "../src/server.ts";
import { newC2SPacket, SimulatedBnbClient } from "../src/net/client-simulator.ts";
import { KEY_STR_SEEDS } from "../src/crypto/cipher.ts";

// Regression for the previous unauthenticated password-change vulnerability.
test("C2S 36 rejects unauthenticated password updates, including old and client-shaped payloads", async () => {
  const server = new BnbTwV22Server({
    bindHost: "127.0.0.1", publicIp: "127.0.0.1", gatewayTcpPort: 0, gatewayUdpPort: 0,
    channelTcpPort: 0, channelUdpPort: 0, guildTcpPort: 0, adminHttpPort: -1,
    sqlitePath: ":memory:", autoRegister: false,
  });
  const client = new SimulatedBnbClient();
  try {
    expect(server.db.registerNewAccount("local-audit-account", "before").status).toBe(0);
    await server.start();
    await client.connect("127.0.0.1", server.config.gatewayTcpPort);
    for (const fields of [[], ["local-audit-account", "after"], ["local-audit-account", "before", "after"]]) {
      const change = newC2SPacket(36);
      for (const value of fields) change.writeStr(value);
      client.send(change);
      const response = await client.waitForOpcode(59);
      expect(response.readU8()).toBe(1);
      expect(response.readStr()).toContain("尚未開放");
      expect(server.db.authenticateOrAutoCreate("local-audit-account", "before", false).status).toBe(0);
      expect(server.db.authenticateOrAutoCreate("local-audit-account", "after", false).status).toBe(1);
    }
    // The reviewed client path writes two strings and a trailing byte.
    const clientShaped = newC2SPacket(36);
    clientShaped.writeStr("local-audit-account").writeStr("after").writeU8(0);
    client.send(clientShaped);
    expect((await client.waitForOpcode(59)).readU8()).toBe(1);
    expect(server.db.authenticateOrAutoCreate("local-audit-account", "before", false).status).toBe(0);
    expect(server.db.authenticateOrAutoCreate("local-audit-account", "after", false).status).toBe(1);
    const login = newC2SPacket(2);
    login.writeU8(1).writeKeyStr("local-audit-account", KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("before", KEY_STR_SEEDS.LOGIN_PW);
    client.send(login);
    expect((await client.waitForOpcode(4)).readU8()).toBe(0);
    const loggedInChange = newC2SPacket(36);
    loggedInChange.writeStr("local-audit-account").writeStr("before").writeStr("after");
    client.send(loggedInChange);
    expect((await client.waitForOpcode(59)).readU8()).toBe(1);
    expect(server.db.authenticateOrAutoCreate("local-audit-account", "before", false).status).toBe(0);
    expect(server.db.authenticateOrAutoCreate("local-audit-account", "after", false).status).toBe(1);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { client.close(); server.stop(); }
});

test("C2S 337 and selected administrative chat commands fail closed over TCP", async () => {
  const server = new BnbTwV22Server({
    bindHost: "127.0.0.1", publicIp: "127.0.0.1", gatewayTcpPort: 0, gatewayUdpPort: 0,
    channelTcpPort: 0, channelUdpPort: 0, guildTcpPort: 0, adminHttpPort: -1,
    sqlitePath: ":memory:", autoRegister: false,
  });
  const client = new SimulatedBnbClient();
  try {
    const actor = server.db.registerNewAccount("test-actor", "pw").account!;
    const victim = server.db.registerNewAccount("test-victim", "pw").account!;
    expect(actor.vipFlag).toBe(1); // the old sanction check accepted every new account
    await server.start();
    await client.connect("127.0.0.1", server.config.gatewayTcpPort);
    const login = newC2SPacket(2);
    login.writeU8(1).writeKeyStr(actor.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    client.send(login);
    expect((await client.waitForOpcode(4)).readU8()).toBe(0);
    const originalItems = server.db.getUserItems(actor.uid).map(item => item.itemUid);
    const originalNotice = server.world.serverNotice;
    for (const command of [
      "/notice forged", "/LUCCI 99999", "/cash 99999", "/item needle 9", "/win",
      "/megaphone fake", "/loud fake", "/map 1", "/heal", "/bonus", "/returnstage", "/nextstage",
      "/addbot", "/guildwar", "/superroom", "/airplane", "/ghost", "/rgbnotice fake", "/zzang",
      "/clusterdrop", "/timersync", "/floorrle", "/jackpot",
    ]) {
      const chat = newC2SPacket(21);
      chat.writeU16(0).writeU32(0).writeStr(command).writeU8(0);
      client.send(chat);
      expect((await client.waitForOpcode(21)).readStr()).toContain("已停用");
    }
    const after = server.db.getAccountByUid(actor.uid)!;
    expect(after.lucci).toBe(actor.lucci);
    expect(after.cash).toBe(actor.cash);
    expect(server.db.getUserItems(actor.uid).map(item => item.itemUid)).toEqual(originalItems);
    expect(server.world.serverNotice).toBe(originalNotice);
    for (const days of [0, 1, 255]) {
      const sanction = newC2SPacket(337);
      sanction.writeStr(victim.nickname).writeU8(days).writeU8(1).writeStr("test");
      client.send(sanction);
    }
    const barrier = newC2SPacket(14);
    barrier.writeU32(12345).writeU32(0);
    client.send(barrier);
    expect((await client.waitForOpcode(18)).readU32()).toBe(12345);
    expect(server.db.getAccountByUid(victim.uid)!.bannedUntil).toBe(0);
    expect(server.db.authenticateOrAutoCreate(victim.loginId, "pw", false).status).toBe(0);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { client.close(); server.stop(); }
});
