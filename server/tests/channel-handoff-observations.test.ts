import { expect, spyOn, test } from "bun:test";
import { KEY_STR_SEEDS } from "../src/crypto/cipher.ts";
import { newC2SPacket, SimulatedBnbClient } from "../src/net/client-simulator.ts";
import { BnbTwV22Server } from "../src/server.ts";

function testServer() {
  return new BnbTwV22Server({
    bindHost: "127.0.0.1", publicIp: "127.0.0.1", gatewayTcpPort: 0, gatewayUdpPort: 0,
    channelTcpPort: 0, channelUdpPort: 0, guildTcpPort: 0, adminHttpPort: -1,
    sqlitePath: ":memory:", autoRegister: false,
  });
}

// These tests record known unsafe behavior; they do not endorse it.
test("C2S 6 admits an existing account without any issued token", async () => {
  const server = testServer();
  const client = new SimulatedBnbClient();
  try {
    const account = server.db.registerNewAccount("handoff-observation", "private-test-password").account!;
    expect(server.world.authTokensByLoginId.size).toBe(0);
    await server.start();
    await client.connect("127.0.0.1", server.config.channelTcpPort);
    const handoff = newC2SPacket(6);
    handoff.writeU8(1).writeStr(account.loginId).writeU32(0);
    client.send(handoff);
    await client.waitForOpcode(13);
    expect(server.world.sessionsByUid.get(account.uid)?.accounts[0]?.uid).toBe(account.uid);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { client.close(); server.stop(); }
});

test("C2S 6 accepts a client-shaped packet even when its second u32 is not the issued key", async () => {
  const server = testServer();
  const client = new SimulatedBnbClient();
  try {
    const account = server.db.registerNewAccount("second-field-observation", "pw").account!;
    server.world.issueSessionToken(account);
    const issued = server.world.authTokensByLoginId.get(account.loginId)!;
    issued.token = 0xa0b0c0d0; // deterministic fixture, unlike the production token generator
    expect(issued.token).not.toBe(account.uid);
    await server.start();
    await client.connect("127.0.0.1", server.config.channelTcpPort);
    const handoff = newC2SPacket(6);
    handoff.writeU8(1).writeStr(account.nickname).writeU32(account.uid).writeU32(issued.token ^ 1)
      .writeU8(0).writeU32(0).writeU32(0);
    client.send(handoff);
    await client.waitForOpcode(13);
    expect(server.world.sessionsByUid.get(account.uid)?.accounts[0]?.uid).toBe(account.uid);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { client.close(); server.stop(); }
});

test("channel selection preserves the transmitted token for its issuing session", async () => {
  const server = testServer();
  const client = new SimulatedBnbClient();
  try {
    const account = server.db.registerNewAccount("rotation-observation", "pw").account!;
    await server.start();
    await client.connect("127.0.0.1", server.config.gatewayTcpPort);
    const login = newC2SPacket(2);
    login.writeU8(1).writeKeyStr(account.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    client.send(login);
    const response = await client.waitForOpcode(4);
    expect(response.readU8()).toBe(0);
    response.readU16(); response.readU8();
    response.readU32(); response.readU32(); response.readU32(); response.readU32();
    response.readStr(); response.readU8();
    const transmittedToken = response.readU32();
    const rec = server.world.authTokensByLoginId.get(account.loginId)!;
    expect(rec.token).toBe(transmittedToken);
    expect(rec.issuingSessionId).toBe(server.world.sessionsByUid.get(account.uid)!.sessionId);
    const select = newC2SPacket(10); select.writeU32(1);
    client.send(select);
    const redirect = await client.waitForOpcode(7);
    expect(redirect.readU8()).toBe(1);
    redirect.readU8(); expect(redirect.readU32()).toBe(1); redirect.readU32(); redirect.readU16();
    expect(redirect.remaining).toBe(0);
    expect(server.world.authTokensByLoginId.get(account.loginId)).toBe(rec);
    expect(rec.token).toBe(transmittedToken);
    expect(rec.targetChannelId).toBe(2);
    // Exact comparison now rejects zero and wrong tokens, but does not consume
    // or expire a record. C2S 6 still does not enforce this comparison.
    rec.issuedAtMs = 1;
    expect(server.world.verifySessionToken(account.loginId, 0)).toBeNull();
    expect(server.world.verifySessionToken(account.loginId, (transmittedToken ^ 1) >>> 0)).toBeNull();
    expect(server.world.verifySessionToken(account.loginId, transmittedToken)).toBe(rec);
    expect(server.world.verifySessionToken(account.loginId, transmittedToken)).toBe(rec);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { client.close(); server.stop(); }
});

test("tokens use cryptographic randomness, retry zero, and retain the full u32", () => {
  const server = testServer();
  try {
    const account = server.db.registerNewAccount("rng-observation", "pw").account!;
    let draws = 0;
    const rng = spyOn(crypto, "getRandomValues").mockImplementation((array: Uint32Array) => {
      if (!(array instanceof Uint32Array) || array.length !== 1) throw new Error("unexpected random request");
      array[0] = ++draws === 1 ? 0 : 0xfedcba98;
      return array;
    });
    try {
      expect(server.world.issueSessionToken(account, 2, 123)).toBe(0xfedcba98);
      expect(draws).toBe(2);
      expect(server.world.authTokensByLoginId.get(account.loginId)).toMatchObject({
        uid: account.uid, token: 0xfedcba98, targetChannelId: 2, issuingSessionId: 123,
      });
    } finally { rng.mockRestore(); }
  } finally { server.stop(); }
});

test("stale and partially stale 2P sessions cannot retarget newer token records", async () => {
  const server = testServer();
  const dual = new SimulatedBnbClient();
  const newer = new SimulatedBnbClient();
  try {
    const a = server.db.registerNewAccount("dual-a", "pw").account!;
    const b = server.db.registerNewAccount("dual-b", "pw").account!;
    await server.start();
    await dual.connect("127.0.0.1", server.config.gatewayTcpPort);
    const dualLogin = newC2SPacket(2);
    dualLogin.writeU8(2);
    for (const acct of [a, b]) dualLogin.writeKeyStr(acct.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    dual.send(dualLogin);
    expect((await dual.waitForOpcode(4)).readU8()).toBe(0);
    const oldA = server.world.authTokensByLoginId.get(a.loginId)!;
    const oldB = server.world.authTokensByLoginId.get(b.loginId)!;
    expect(oldA.issuingSessionId).toBe(oldB.issuingSessionId);
    await newer.connect("127.0.0.1", server.config.gatewayTcpPort);
    const newLogin = newC2SPacket(2);
    newLogin.writeU8(1).writeKeyStr(b.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    newer.send(newLogin);
    expect((await newer.waitForOpcode(4)).readU8()).toBe(0);
    const newB = server.world.authTokensByLoginId.get(b.loginId)!;
    expect(newB).not.toBe(oldB);
    expect(newB.issuingSessionId).not.toBe(oldA.issuingSessionId);
    const staleSelect = newC2SPacket(10); staleSelect.writeU32(2);
    dual.send(staleSelect);
    expect((await dual.waitForOpcode(7)).readU8()).toBe(1);
    expect(oldA.targetChannelId).toBe(1); // no partial update
    expect(newB.targetChannelId).toBe(1);
    const freshSelect = newC2SPacket(10); freshSelect.writeU32(1);
    newer.send(freshSelect);
    expect((await newer.waitForOpcode(7)).readU8()).toBe(1);
    expect(newB.targetChannelId).toBe(2);
    expect(server.world.authTokensByLoginId.get(b.loginId)).toBe(newB);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { dual.close(); newer.close(); server.stop(); }
});

test("client-shaped handoff still ignores the key and may enter the wrong channel; re-entry is unresolved", async () => {
  const server = testServer();
  const loginClient = new SimulatedBnbClient();
  const channelClient = new SimulatedBnbClient();
  try {
    const account = server.db.registerNewAccount("selected-channel", "pw").account!;
    await server.start();
    await loginClient.connect("127.0.0.1", server.config.gatewayTcpPort);
    const rng = spyOn(crypto, "getRandomValues").mockImplementation((array: Uint32Array) => {
      array[0] = 0xa0b0c0d0; return array;
    });
    let uid: number, nickname: string, key: number;
    try {
      const login = newC2SPacket(2);
      login.writeU8(1).writeKeyStr(account.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
      loginClient.send(login);
      const response = await loginClient.waitForOpcode(4);
      expect(response.readU8()).toBe(0);
      response.readU16(); response.readU8();
      response.readU32(); response.readU32(); response.readU32();
      uid = response.readU32(); nickname = response.readStr(); response.readU8(); key = response.readU32();
    } finally { rng.mockRestore(); }
    expect(uid).not.toBe(key);
    const select = newC2SPacket(10); select.writeU32(1);
    loginClient.send(select);
    expect((await loginClient.waitForOpcode(7)).readU8()).toBe(1);
    const rec = server.world.authTokensByLoginId.get(account.loginId)!;
    expect(rec.targetChannelId).toBe(2);
    expect(rec.token).toBe(key);
    await channelClient.connect("127.0.0.1", server.config.channelTcpPort);
    const handoff = newC2SPacket(6);
    handoff.writeU8(1).writeStr(nickname).writeU32(uid).writeU32(key).writeU8(0).writeU32(0).writeU32(0);
    channelClient.send(handoff);
    await channelClient.waitForOpcode(13);
    expect(server.world.sessionsByUid.get(uid)!.channelId).toBe(1); // known mismatch
    // After returning to selection, the channel session did not receive S2C 4;
    // it must not retarget a record owned by the old login connection. The
    // redirect is still reported as successful, so this flow is unresolved.
    channelClient.send(newC2SPacket(13));
    await channelClient.waitForOpcode(75);
    const reselect = newC2SPacket(10); reselect.writeU32(2);
    channelClient.send(reselect);
    const redirect = await channelClient.waitForOpcode(7);
    expect(redirect.readU8()).toBe(1);
    redirect.readU8(); expect(redirect.readU32()).toBe(2);
    expect(rec.targetChannelId).toBe(2);
    expect(rec.token).toBe(key);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { loginClient.close(); channelClient.close(); server.stop(); }
});
