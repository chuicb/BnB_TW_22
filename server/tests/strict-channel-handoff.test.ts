import { describe, expect, test } from "bun:test";
import { KEY_STR_SEEDS } from "../src/crypto/cipher.ts";
import { PacketReader, PacketWriter } from "../src/crypto/packet-io.ts";
import { TW_CONSTANTS } from "../src/config.ts";
import { handleAuthPacket } from "../src/handlers/auth-handler.ts";
import { PlayerSession } from "../src/models/world-state.ts";
import { ClientPacketCodec, newC2SPacket, SimulatedBnbClient } from "../src/net/client-simulator.ts";
import type { FullChannelHandoff } from "../src/protocol/channel-handoff.ts";
import { consumeStrictChannelHandoff, STRICT_HANDOFF_TTL_MS } from "../src/protocol/strict-channel-handoff.ts";
import { BnbTwV22Server } from "../src/server.ts";

function serverForTest(strictPeCrc = false) {
  return new BnbTwV22Server({
    bindHost: "127.0.0.1", publicIp: "127.0.0.1", gatewayTcpPort: 0, gatewayUdpPort: 0,
    channelTcpPort: 0, channelUdpPort: 0, guildTcpPort: 0, adminHttpPort: -1,
    sqlitePath: ":memory:", autoRegister: true, strictChannelHandoff: true, strictPeCrc,
  });
}

function fullPacket(handoff: FullChannelHandoff): PacketReader {
  const w = new PacketWriter(undefined, 0).writeU8(handoff.accounts.length);
  for (const { nickname, uid, key } of handoff.accounts) w.writeStr(nickname).writeU32(uid).writeU32(key);
  w.writeU8(handoff.subMode).writeU32(handoff.crcCombined).writeU32(handoff.crcText);
  return new PacketReader(w.toPayloadBytes(), 0);
}

let nextSyntheticSessionId = 9000;
function mkSession(role: "channel" | "login" | "shop" = "channel") {
  let disconnected = false;
  // Unique ids matter: bindAccountSession's takeover only disconnects the
  // previous owner when the session ids actually differ.
  const session = new PlayerSession(nextSyntheticSessionId++, role, "127.0.0.1", 0, () => {}, () => { disconnected = true; });
  return { session, get disconnected() { return disconnected; } };
}

function issueFixture(server: BnbTwV22Server) {
  const a = server.db.registerNewAccount("strict-a", "pw", "嚴格甲").account!;
  const b = server.db.registerNewAccount("strict-b", "pw", "嚴格乙").account!;
  const keys = server.world.issueSessionTokenBatch([a, b], 42);
  const recA = server.world.authTokensByLoginId.get(a.loginId)!;
  const recB = server.world.authTokensByLoginId.get(b.loginId)!;
  recA.targetChannelId = 2; recB.targetChannelId = 2;
  const full: FullChannelHandoff = {
    accounts: [{ nickname: a.nickname, uid: a.uid, key: keys[0]! }, { nickname: b.nickname, uid: b.uid, key: keys[1]! }],
    subMode: 0, crcCombined: TW_CONSTANTS.PE_CRC_SECTIONS_DISK, crcText: TW_CONSTANTS.PE_CRC_TEXT_DISK,
  };
  return { a, b, recA, recB, full };
}

describe("experimental strict C2S 6 only", () => {
  test("a rejected 2P attempt consumes nothing for wrong identities, keys, order, group, expiry or target", () => {
    const server = serverForTest();
    try {
      const { a, b, recA, recB, full } = issueFixture(server);
      const now = Date.now();
      const copy = () => structuredClone(full);
      const invalid: FullChannelHandoff[] = [];
      let item = copy(); item.accounts[1]!.key = (item.accounts[1]!.key ^ 1) >>> 0; invalid.push(item);
      item = copy(); item.accounts[1]!.key = 0; invalid.push(item);
      item = copy(); item.accounts[1]!.uid = a.uid; invalid.push(item);
      item = copy(); item.accounts[1]!.uid = b.uid + 100; invalid.push(item);
      item = copy(); item.accounts[1]!.nickname = a.nickname; invalid.push(item);
      item = copy(); item.accounts.reverse(); invalid.push(item);
      item = copy(); item.accounts.pop(); invalid.push(item);
      for (const value of invalid) expect(consumeStrictChannelHandoff(server.world, value, now)).toBeNull();
      recB.batchId = recA.batchId! + 1;
      expect(consumeStrictChannelHandoff(server.world, full, now)).toBeNull();
      recB.batchId = recA.batchId;
      recB.issuingSessionId = 43;
      expect(consumeStrictChannelHandoff(server.world, full, now)).toBeNull();
      recB.issuingSessionId = recA.issuingSessionId;
      recB.targetChannelId = 3;
      expect(consumeStrictChannelHandoff(server.world, full, now)).toBeNull();
      recB.targetChannelId = 2;
      recA.targetChannelId = recB.targetChannelId = 999;
      expect(consumeStrictChannelHandoff(server.world, full, now)).toBeNull();
      recA.targetChannelId = recB.targetChannelId = 2;
      recB.issuedAtMs = now - STRICT_HANDOFF_TTL_MS;
      expect(consumeStrictChannelHandoff(server.world, full, now)).toBeNull();
      recB.issuedAtMs = now + 1;
      expect(consumeStrictChannelHandoff(server.world, full, now)).toBeNull();
      recB.issuedAtMs = now;
      recA.issuedAtMs = now - STRICT_HANDOFF_TTL_MS + 1;
      expect(server.world.authTokensByLoginId.get(a.loginId)).toBe(recA);
      expect(server.world.authTokensByLoginId.get(b.loginId)).toBe(recB);
      const accepted = consumeStrictChannelHandoff(server.world, full, now);
      expect(accepted?.accounts.map((acct) => acct.uid)).toEqual([a.uid, b.uid]);
      expect(accepted?.channelId).toBe(2);
      expect(server.world.authTokensByLoginId.size).toBe(0);
      expect(consumeStrictChannelHandoff(server.world, full, now)).toBeNull();
    } finally { server.stop(); }
  });

  test("short/malformed/unknown/wrong-role/PE-failed packets cannot create accounts or consume keys", () => {
    const server = serverForTest(true);
    try {
      const { a, b, recA, recB, full } = issueFixture(server);
      const packets = [
        new PacketReader(new PacketWriter(undefined, 0).writeU8(1).writeStr("strict-unknown").writeU32(0).toPayloadBytes(), 0),
        new PacketReader(new PacketWriter(undefined, 0).writeU8(2).writeStr(a.nickname).writeU32(a.uid).toPayloadBytes(), 0),
        fullPacket({ ...full, crcText: 0 }),
        fullPacket({ ...full, accounts: [{ nickname: "strict-unknown", uid: 500, key: 123 }] }),
      ];
      for (const packet of packets) {
        const f = mkSession();
        expect(handleAuthPacket(f.session, 6, packet, server.world)).toBe(true);
        expect(f.disconnected).toBe(true);
        expect(f.session.accounts).toHaveLength(0);
        expect(server.world.sessionsByUid.size).toBe(0);
        expect(server.db.getAccountByLoginId("strict-unknown")).toBeNull();
        expect(server.world.authTokensByLoginId.get(a.loginId)).toBe(recA);
        expect(server.world.authTokensByLoginId.get(b.loginId)).toBe(recB);
      }
      const wrongRole = mkSession("login");
      expect(handleAuthPacket(wrongRole.session, 6, fullPacket(full), server.world)).toBe(true);
      expect(wrongRole.disconnected).toBe(true);
      expect(server.world.authTokensByLoginId.size).toBe(2);
    } finally { server.stop(); }
  });

  test("a later issuance cannot be mixed with an earlier 2P batch, even for the same issuing session", () => {
    const server = serverForTest();
    try {
      const { a, b, recA, full } = issueFixture(server);
      const key = server.world.issueSessionTokenBatch([b], 42)[0]!;
      const newer = server.world.authTokensByLoginId.get(b.loginId)!;
      newer.targetChannelId = 2;
      full.accounts[1]!.key = key;
      expect(consumeStrictChannelHandoff(server.world, full)).toBeNull();
      expect(server.world.authTokensByLoginId.get(a.loginId)).toBe(recA);
      expect(server.world.authTokensByLoginId.get(b.loginId)).toBe(newer);
    } finally { server.stop(); }
  });

  test("active ban rejects a whole batch and preserves its records", () => {
    const server = serverForTest();
    try {
      const { a, b, recA, recB, full } = issueFixture(server);
      server.db.db.prepare("UPDATE accounts SET banned_until = ? WHERE uid = ?")
        .run(Math.floor(Date.now() / 1000) + 3600, b.uid);
      const f = mkSession();
      expect(handleAuthPacket(f.session, 6, fullPacket(full), server.world)).toBe(true);
      expect(f.disconnected).toBe(true);
      expect(server.world.authTokensByLoginId.get(a.loginId)).toBe(recA);
      expect(server.world.authTokensByLoginId.get(b.loginId)).toBe(recB);
      expect(server.world.sessionsByUid.size).toBe(0);
    } finally { server.stop(); }
  });

  test("strict mode accepts an actual 1P S2C 4 key but does not support same-connection re-entry", async () => {
    const server = serverForTest();
    const login = new SimulatedBnbClient(); const channel = new SimulatedBnbClient();
    try {
      const a = server.db.registerNewAccount("strict-live-one", "pw").account!;
      await server.start();
      await login.connect("127.0.0.1", server.config.gatewayTcpPort);
      login.send(newC2SPacket(2).writeU8(1).writeKeyStr(a.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW));
      const response = await login.waitForOpcode(4);
      expect(response.readU8()).toBe(0); response.readU16(); expect(response.readU8()).toBe(1);
      response.readU32(); response.readU32(); response.readU32(); const uid = response.readU32();
      const nickname = response.readStr(); response.readU8(); const key = response.readU32();
      expect(uid).toBe(a.uid);
      expect(key).toBe(server.world.authTokensByLoginId.get(a.loginId)!.token);
      login.close();
      await channel.connect("127.0.0.1", server.config.channelTcpPort);
      const handoff = () => newC2SPacket(6).writeU8(1).writeStr(nickname).writeU32(uid).writeU32(key).writeU8(0).writeU32(0).writeU32(0);
      channel.send(handoff()); await channel.waitForOpcode(13);
      const session = server.world.sessionsByUid.get(a.uid)!;
      expect(session.channelId).toBe(1);
      expect(server.world.authTokensByLoginId.has(a.loginId)).toBe(false);
      channel.send(newC2SPacket(13)); await channel.waitForOpcode(75);
      const stage = session.stageId;
      channel.send(handoff());
      channel.send(newC2SPacket(14).writeU32(1).writeU32(0)); await channel.waitForOpcode(18);
      expect(session.stageId).toBe(stage);
      expect(session.channelId).toBe(0);
      expect(server.router.failedOpcodes.size).toBe(0);
    } finally { login.close(); channel.close(); server.stop(); }
  });

  test("a rejected packet followed by a valid frame in the same TCP chunk does not consume the batch", async () => {
    const server = serverForTest();
    try {
      const account = server.db.registerNewAccount("strict-pipelined", "pw").account!;
      const key = server.world.issueSessionTokenBatch([account], 42)[0]!;
      const record = server.world.authTokensByLoginId.get(account.loginId)!;
      await server.start();
      const codec = new ClientPacketCodec();
      let sent = false;
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("TCP close timed out")), 4000);
        Bun.connect({ hostname: "127.0.0.1", port: server.config.channelTcpPort, socket: {
          data(socket, bytes) {
            codec.pushServerChunk(new Uint8Array(bytes));
            if (codec.connected && !sent) {
              sent = true;
              const packet = (value: number) => newC2SPacket(6).writeU8(1).writeStr(account.nickname)
                .writeU32(account.uid).writeU32(value).writeU8(0).writeU32(0).writeU32(0);
              const bad = codec.encodeClientPacket(packet((key ^ 1) >>> 0));
              const good = codec.encodeClientPacket(packet(key));
              const combined = new Uint8Array(bad.length + good.length);
              combined.set(bad); combined.set(good, bad.length);
              socket.write(combined);
            }
          },
          close() { clearTimeout(timer); resolve(); },
          error(_socket, error) { clearTimeout(timer); reject(error); },
        } }).catch((error) => { clearTimeout(timer); reject(error); });
      });
      expect(sent).toBe(true);
      expect(server.world.authTokensByLoginId.get(account.loginId)).toBe(record);
      expect(server.world.sessionsByUid.has(account.uid)).toBe(false);
      expect(server.router.failedOpcodes.size).toBe(0);
    } finally { server.stop(); }
  });

  test("strict mode uses actual login-issued 2P batch once and routes to selected channel over TCP", async () => {
    const server = serverForTest();
    const login = new SimulatedBnbClient(); const channel = new SimulatedBnbClient();
    try {
      const a = server.db.registerNewAccount("strict-live-a", "pw").account!;
      const b = server.db.registerNewAccount("strict-live-b", "pw").account!;
      await server.start();
      await login.connect("127.0.0.1", server.config.gatewayTcpPort);
      const packet = newC2SPacket(2).writeU8(2);
      for (const acct of [a, b]) packet.writeKeyStr(acct.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
      login.send(packet); expect((await login.waitForOpcode(4)).readU8()).toBe(0);
      const aRec = server.world.authTokensByLoginId.get(a.loginId)!;
      const bRec = server.world.authTokensByLoginId.get(b.loginId)!;
      expect(aRec.batchId).toBe(bRec.batchId);
      login.send(newC2SPacket(10).writeU32(1)); expect((await login.waitForOpcode(7)).readU8()).toBe(1);
      expect(aRec.targetChannelId).toBe(2); expect(bRec.targetChannelId).toBe(2);
      login.close();
      await channel.connect("127.0.0.1", server.config.channelTcpPort);
      const handoff = newC2SPacket(6).writeU8(2);
      for (const [account, record] of [[a, aRec], [b, bRec]] as const) handoff.writeStr(account.nickname).writeU32(account.uid).writeU32(record.token);
      handoff.writeU8(0).writeU32(0).writeU32(0);
      channel.send(handoff); await channel.waitForOpcode(13);
      const session = server.world.sessionsByUid.get(a.uid)!;
      expect(session.channelId).toBe(2);
      expect(session.accounts.map((acct) => acct.uid)).toEqual([a.uid, b.uid]);
      expect(server.world.sessionsByUid.get(b.uid)).toBe(session);
      expect(server.world.authTokensByLoginId.has(a.loginId)).toBe(false);
      expect(server.world.authTokensByLoginId.has(b.loginId)).toBe(false);
      const replay = mkSession();
      const full: FullChannelHandoff = { accounts: [{ nickname: a.nickname, uid: a.uid, key: aRec.token }, { nickname: b.nickname, uid: b.uid, key: bRec.token }], subMode: 0, crcCombined: 0, crcText: 0 };
      expect(handleAuthPacket(replay.session, 6, fullPacket(full), server.world)).toBe(true);
      expect(replay.disconnected).toBe(true);
      expect(server.world.sessionsByUid.get(a.uid)).toBe(session);
      expect(server.world.sessionsByUid.get(b.uid)).toBe(session);
      expect(server.router.failedOpcodes.size).toBe(0);
    } finally { login.close(); channel.close(); server.stop(); }
  });
});

// Every bind point goes through bindAccountSession: a fresh strict C->S 6
// with a newly issued single-use batch takes over UIDs owned by another
// live session and disconnects the older connection (the same takeover rule
// as C->S 2/11/31/33 and compatibility C->S 6).
test("a fresh strict C->S 6 takes over UIDs owned by another live session", () => {
  const server = serverForTest();
  try {
    const { a, b, full } = issueFixture(server);

    const s1 = mkSession("channel");
    expect(handleAuthPacket(s1.session, 6, fullPacket(full), server.world)).toBe(true);
    expect(s1.disconnected).toBe(false);
    expect(s1.session.accounts.map((x) => x.uid)).toEqual([a.uid, b.uid]);
    expect(server.world.sessionsByUid.get(a.uid)).toBe(s1.session);
    expect(server.world.sessionsByUid.get(b.uid)).toBe(s1.session);

    // Batches are single-use: a real takeover arrives with a fresh issuance
    // for the same accounts (as the gateway would issue on re-login).
    const keys2 = server.world.issueSessionTokenBatch([a, b], 42);
    const recA2 = server.world.authTokensByLoginId.get(a.loginId)!;
    const recB2 = server.world.authTokensByLoginId.get(b.loginId)!;
    recA2.targetChannelId = 2;
    recB2.targetChannelId = 2;
    const full2: FullChannelHandoff = {
      accounts: [
        { nickname: a.nickname, uid: a.uid, key: keys2[0]! },
        { nickname: b.nickname, uid: b.uid, key: keys2[1]! },
      ],
      subMode: 0,
      crcCombined: TW_CONSTANTS.PE_CRC_SECTIONS_DISK,
      crcText: TW_CONSTANTS.PE_CRC_TEXT_DISK,
    };

    const s2 = mkSession("channel");
    expect(handleAuthPacket(s2.session, 6, fullPacket(full2), server.world)).toBe(true);
    expect(s2.disconnected).toBe(false);
    expect(s1.disconnected).toBe(true);
    expect(s2.session.accounts.map((x) => x.uid)).toEqual([a.uid, b.uid]);
    expect(server.world.sessionsByUid.get(a.uid)).toBe(s2.session);
    expect(server.world.sessionsByUid.get(b.uid)).toBe(s2.session);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally {
    server.stop();
  }
});
