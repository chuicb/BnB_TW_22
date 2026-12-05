import { expect, test } from "bun:test";
import { KEY_STR_SEEDS } from "../src/crypto/cipher.ts";
import { StageId } from "../src/models/types.ts";
import { newC2SPacket, SimulatedBnbClient } from "../src/net/client-simulator.ts";
import { BnbTwV22Server } from "../src/server.ts";

function fixture() {
  return new BnbTwV22Server({
    bindHost: "127.0.0.1", publicIp: "127.0.0.1", gatewayTcpPort: 0, gatewayUdpPort: 0,
    channelTcpPort: 0, channelUdpPort: 0, guildTcpPort: 0, adminHttpPort: -1,
    sqlitePath: ":memory:", autoRegister: false, strictChannelHandoff: false,
  });
}

async function barrier(client: SimulatedBnbClient, tag: number): Promise<void> {
  client.send(newC2SPacket(14).writeU32(tag).writeU32(0));
  expect((await client.waitForOpcode(18)).readU32()).toBe(tag);
}

async function expectNoLoginResult(client: SimulatedBnbClient): Promise<void> {
  await expect(client.waitForOpcode(4, 150)).rejects.toThrow();
}

// C->S 2/11/33 are login-connection only. Client evidence: the builders run
// from login-stage code (`CLoginStageChina`, login dialogs, Beanfun launch)
// through the shared facade send, with a `facade+20 == -1` login-route guard
// for 2/11 that channel routes (table index) do not satisfy. All three remain
// password-gated via authenticateOrAutoCreate (incl. active-ban check).
// C->S 31 is deliberately NOT role-gated — see its case comment and below.
test("C2S 2/11/33 are ignored on channel and shop sockets but work on the login connection", async () => {
  const server = fixture();
  const gateway = new SimulatedBnbClient();
  const channel = new SimulatedBnbClient();
  const shop = new SimulatedBnbClient();
  try {
    const a = server.db.registerNewAccount("xrole-a", "pw-a").account!;
    const b = server.db.registerNewAccount("xrole-b", "pw-b").account!;
    await server.start();

    // Channel socket (post C->S 6, in Lobby): every login opcode is ignored
    // even with correct passwords — no S->C 4, no account swap, no stage reset.
    await channel.connect("127.0.0.1", server.config.channelTcpPort);
    channel.send(newC2SPacket(6).writeU8(1).writeStr(a.nickname).writeU32(a.uid).writeU32(0).writeU8(0).writeU32(0).writeU32(0));
    await channel.waitForOpcode(13);
    const channelSession = server.world.sessionsByUid.get(a.uid)!;
    expect(channelSession.role).toBe("channel");
    expect(channelSession.stageId).toBe(StageId.Lobby);

    const chLogin2 = newC2SPacket(2);
    chLogin2.writeU8(1).writeKeyStr(b.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw-b", KEY_STR_SEEDS.LOGIN_PW);
    channel.send(chLogin2);
    const ch11 = newC2SPacket(11);
    ch11.writeKeyStr(`GI=${b.loginId}`, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw-b", KEY_STR_SEEDS.BEANFUN_EXT);
    channel.send(ch11);
    const ch33 = newC2SPacket(33);
    ch33.writeU8(1).writeU8(7);
    ch33.writeKeyStr(b.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw-b", KEY_STR_SEEDS.LOGIN_PW);
    channel.send(ch33);
    await barrier(channel, 0xc0de);
    await expectNoLoginResult(channel);
    expect(channelSession.accounts.map((x) => x.uid)).toEqual([a.uid]);
    expect(channelSession.stageId).toBe(StageId.Lobby);
    expect(server.world.sessionsByUid.get(b.uid)).toBeUndefined();

    // Standalone shop socket: same gate, nothing is attached.
    await shop.connect("127.0.0.1", server.config.guildTcpPort);
    const shop2 = newC2SPacket(2);
    shop2.writeU8(1).writeKeyStr(b.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw-b", KEY_STR_SEEDS.LOGIN_PW);
    shop.send(shop2);
    await barrier(shop, 0x5a17);
    await expectNoLoginResult(shop);
    const shopSessions = [...server.world.sessions.values()].filter((s) => s.role === "shop");
    expect(shopSessions.length).toBeGreaterThan(0);
    for (const s of shopSessions) expect(s.accounts).toHaveLength(0);

    // Login connection: password-gated C->S 2 still works as before.
    await gateway.connect("127.0.0.1", server.config.gatewayTcpPort);
    const gw2 = newC2SPacket(2);
    gw2.writeU8(1).writeKeyStr(b.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw-b", KEY_STR_SEEDS.LOGIN_PW);
    gateway.send(gw2);
    expect((await gateway.waitForOpcode(4)).readU8()).toBe(0);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { gateway.close(); channel.close(); shop.close(); server.stop(); }
});

test("C2S 31 and 33 attach password-verified accounts on the login connection without any prior login", async () => {
  const server = fixture();
  const first = new SimulatedBnbClient(); const second = new SimulatedBnbClient();
  try {
    const a = server.db.registerNewAccount("xrole-c", "pw").account!;
    const banned = server.db.registerNewAccount("xrole-banned", "pw").account!;
    server.db.setBanUntil(banned.uid, Math.floor(Date.now() / 1000) + 3600);
    await server.start();

    // C->S 33 on a brand-new gateway socket acts as a full login equivalent:
    // it attaches the account and issues S->C 4 without any prior handshake.
    await first.connect("127.0.0.1", server.config.gatewayTcpPort);
    const c33 = newC2SPacket(33);
    c33.writeU8(1).writeU8(0);
    c33.writeKeyStr(a.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    first.send(c33);
    expect((await first.waitForOpcode(4)).readU8()).toBe(0);
    const session33 = [...server.world.sessions.values()].find(
      (s) => s.role === "login" && s.accounts[0]?.uid === a.uid,
    )!;
    expect(session33).toBeDefined();
    first.close();

    // C->S 31 on another brand-new socket: wrong password and an active ban
    // attach nothing; the correct password hydrates slot 0 (S->C 16) from a
    // session that never completed C->S 2/11/33.
    await second.connect("127.0.0.1", server.config.gatewayTcpPort);
    const session31 = [...server.world.sessions.values()].find(
      (s) => s.role === "login" && s.accounts.length === 0 && s.sessionId !== session33.sessionId,
    )!;
    expect(session31).toBeDefined();
    const refused: Array<[string, string]> = [["xrole-c", "wrong"], ["xrole-banned", "pw"]];
    let tag = 0x3100;
    for (const [id, pw] of refused) {
      const c31 = newC2SPacket(31);
      c31.writeU8(1).writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr(pw, KEY_STR_SEEDS.LOGIN_PW);
      second.send(c31);
      await barrier(second, tag++);
      expect(session31.accounts).toHaveLength(0);
    }
    const c31ok = newC2SPacket(31);
    c31ok.writeU8(1).writeKeyStr(a.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    second.send(c31ok);
    await second.waitForOpcode(16);
    expect(session31.accounts.map((x) => x.uid)).toEqual([a.uid]);
    expect(server.world.sessionsByUid.get(a.uid)).toBe(session31);

    // Duplicate credentials (cnt=2, same account twice) must stay
    // uid-unique: a duplicate uid would seat the same player into two room
    // slots via joinRoomAndNotify's neededSlots loop. No S->C 16 is emitted
    // for the skipped duplicate.
    const c31dup = newC2SPacket(31);
    c31dup.writeU8(2);
    c31dup.writeKeyStr(a.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    c31dup.writeKeyStr(a.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    second.send(c31dup);
    await barrier(second, 0x31d0);
    expect(session31.accounts.map((x) => x.uid)).toEqual([a.uid]);
    await expect(second.waitForOpcode(16, 100)).rejects.toThrow(
      "Timed out waiting for S->C 16",
    );
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { first.close(); second.close(); server.stop(); }
});

// C->S 31 stays reachable on a channel lobby session: the client builder has
// a login-route guard, but no call site for `sub_5D8494` exists in the
// reviewed decompile while our E2E models a lobby 2P add — the real send
// context is unresolved, so no role gate is applied. It is still
// password-gated and append-only; this test pins the deliberate behavior.
test("C2S 31 still appends a password-verified 2P account on a channel lobby session", async () => {
  const server = fixture();
  const gateway = new SimulatedBnbClient(); const channel = new SimulatedBnbClient();
  try {
    const a = server.db.registerNewAccount("xrole-d", "pw").account!;
    const b = server.db.registerNewAccount("xrole-e", "pw").account!;
    await server.start();

    await gateway.connect("127.0.0.1", server.config.gatewayTcpPort);
    const login = newC2SPacket(2);
    login.writeU8(1).writeKeyStr(a.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    gateway.send(login);
    expect((await gateway.waitForOpcode(4)).readU8()).toBe(0);
    gateway.close();

    await channel.connect("127.0.0.1", server.config.channelTcpPort);
    channel.send(newC2SPacket(6).writeU8(1).writeStr(a.nickname).writeU32(a.uid).writeU32(0).writeU8(0).writeU32(0).writeU32(0));
    await channel.waitForOpcode(13);
    const session = server.world.sessionsByUid.get(a.uid)!;
    expect(session.accounts.map((x) => x.uid)).toEqual([a.uid]);

    channel.clearOpcode(16); // drop the channel-entry welcome (lp = 0)

    // Re-submitting the already-attached 1P account must not append a
    // duplicate uid — accounts.length < 2 alone would allow [a, a], which
    // joinRoomAndNotify would seat into two room slots.
    channel.send(newC2SPacket(31).writeU8(1)
      .writeKeyStr(a.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW));
    await barrier(channel, 0x31d1);
    expect(session.accounts.map((x) => x.uid)).toEqual([a.uid]);

    channel.send(newC2SPacket(31).writeU8(1)
      .writeKeyStr(b.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW));
    const r16 = await channel.waitForOpcode(16);
    expect(r16.readU8()).toBe(1); // localPlayerIdx = 1
    expect(session.accounts.map((x) => x.uid)).toEqual([a.uid, b.uid]);
    expect(server.world.sessionsByUid.get(b.uid)).toBe(session);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { gateway.close(); channel.close(); server.stop(); }
});

// C->S 6 initial handoff is channel-connection only. Client evidence: every
// send point runs after the old socket is closed (sub_5AA9A8/sub_5D8157),
// the route is re-resolved from the channel table (sub_5D828F) and a fresh
// connect to the channel address succeeds (sub_5AC031 -> sub_5D847C ->
// sub_5D82E1) — the builders only fire behind a non-null socket check
// (inline at 0x004C55BA; sub_5D893D via 0x0056C0C8; sub_5D8A3F via
// 0x004B3BF9/0x004B7B3E; sub_5D8879 has no call sites). A real client never
// sends 6 on the login or shop connection, nor from a non-login channel
// stage (first entry is immediate; re-entry carries accounts).
test("C2S 6 initial handoff is ignored outside a fresh channel connection", async () => {
  const server = new BnbTwV22Server({
    bindHost: "127.0.0.1", publicIp: "127.0.0.1", gatewayTcpPort: 0, gatewayUdpPort: 0,
    channelTcpPort: 0, channelUdpPort: 0, guildTcpPort: 0, adminHttpPort: -1,
    sqlitePath: ":memory:", autoRegister: true, strictChannelHandoff: false,
  });
  const gateway = new SimulatedBnbClient();
  const shop = new SimulatedBnbClient();
  const channel = new SimulatedBnbClient();
  try {
    const existing = server.db.registerNewAccount("c6-existing", "pw").account!;
    await server.start();

    // Login socket: neither an existing account nor auto-creation is admitted.
    await gateway.connect("127.0.0.1", server.config.gatewayTcpPort);
    gateway.send(newC2SPacket(6).writeU8(1).writeStr(existing.loginId).writeU32(0));
    gateway.send(newC2SPacket(6).writeU8(1).writeStr("c6-gw-created").writeU32(0));
    await barrier(gateway, 0x6001);
    await expect(gateway.waitForOpcode(13, 150)).rejects.toThrow();
    expect(server.world.sessionsByUid.has(existing.uid)).toBe(false);
    expect(server.db.getAccountByLoginId("c6-gw-created")).toBeNull();

    // Standalone shop socket: same gate.
    await shop.connect("127.0.0.1", server.config.guildTcpPort);
    shop.send(newC2SPacket(6).writeU8(1).writeStr(existing.loginId).writeU32(0));
    await barrier(shop, 0x6002);
    await expect(shop.waitForOpcode(13, 150)).rejects.toThrow();
    expect(server.world.sessionsByUid.has(existing.uid)).toBe(false);

    // Channel socket past Login stage (C->S 13 empty -> SelectServer): the
    // initial handoff must not re-enter either.
    await channel.connect("127.0.0.1", server.config.channelTcpPort);
    channel.send(newC2SPacket(13));
    await channel.waitForOpcode(75);
    const channelSession = [...server.world.sessions.values()].find((s) => s.role === "channel")!;
    expect(channelSession.stageId).toBe(StageId.SelectServer);
    channel.send(newC2SPacket(6).writeU8(1).writeStr(existing.loginId).writeU32(0));
    await barrier(channel, 0x6003);
    await expect(channel.waitForOpcode(13, 150)).rejects.toThrow();
    expect(channelSession.accounts).toHaveLength(0);
    expect(server.world.sessionsByUid.has(existing.uid)).toBe(false);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { gateway.close(); shop.close(); channel.close(); server.stop(); }
});

async function waitUntil(predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) throw new Error("waitUntil timed out");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

// Every authenticated attach goes through bindAccountSession: the newer
// binding owns the UID index and disconnects the older live session (the
// reviewed client closes its gateway socket before the channel handoff, so
// one live owner is the real shape; kicking also tolerates the FIN/handoff
// race). removeSession deletes the index conditionally, so the kicked
// session's cleanup can never unbind the newer owner. A same-connection
// re-login releases UIDs it no longer holds instead of leaving a stale
// index that removeSession would never clean up.
test("duplicate logins resolve to a single live owner for each UID", async () => {
  const server = fixture();
  const gateway = new SimulatedBnbClient();
  const channel = new SimulatedBnbClient();
  const channel2 = new SimulatedBnbClient();
  try {
    const x = server.db.registerNewAccount("dup-x", "pw").account!;
    const y = server.db.registerNewAccount("dup-y", "pw").account!;
    await server.start();

    // Channel connection enters with X first (compat handoff).
    await channel.connect("127.0.0.1", server.config.channelTcpPort);
    channel.send(newC2SPacket(6).writeU8(1).writeStr(x.loginId).writeU32(0));
    await channel.waitForOpcode(13);
    const channelSession = server.world.sessionsByUid.get(x.uid)!;
    expect(channelSession.role).toBe("channel");

    // Gateway login for the same X takes over: the channel session is
    // disconnected and the index moves to the gateway session.
    await gateway.connect("127.0.0.1", server.config.gatewayTcpPort);
    const loginX = newC2SPacket(2);
    loginX.writeU8(1).writeKeyStr(x.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    gateway.send(loginX);
    expect((await gateway.waitForOpcode(4)).readU8()).toBe(0);
    const gatewaySession = server.world.sessionsByUid.get(x.uid)!;
    expect(gatewaySession.role).toBe("login");
    expect(gatewaySession).not.toBe(channelSession);
    await waitUntil(() => !server.world.sessions.has(channelSession.sessionId));
    expect(server.world.sessionsByUid.get(x.uid)).toBe(gatewaySession);

    // Same-connection re-login as Y replaces the account list: X is
    // released (not a stale index) and Y binds to the same session.
    const loginY = newC2SPacket(2);
    loginY.writeU8(1).writeKeyStr(y.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    gateway.send(loginY);
    expect((await gateway.waitForOpcode(4)).readU8()).toBe(0);
    expect(server.world.sessionsByUid.has(x.uid)).toBe(false);
    expect(server.world.sessionsByUid.get(y.uid)).toBe(gatewaySession);
    expect(gatewaySession.accounts.map((acct) => acct.uid)).toEqual([y.uid]);

    // Reverse direction: a fresh channel handoff for Y kicks the gateway
    // session (the FIN/handoff race the real client can produce).
    await channel2.connect("127.0.0.1", server.config.channelTcpPort);
    channel2.send(newC2SPacket(6).writeU8(1).writeStr(y.loginId).writeU32(0));
    await channel2.waitForOpcode(13);
    const channel2Session = server.world.sessionsByUid.get(y.uid)!;
    expect(channel2Session.role).toBe("channel");
    await waitUntil(() => !server.world.sessions.has(gatewaySession.sessionId));
    expect(server.world.sessionsByUid.get(y.uid)).toBe(channel2Session);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally { gateway.close(); channel.close(); channel2.close(); server.stop(); }
});

// Inventory close-out for the unbound-session audit: a channel socket with
// no attached account must not (a) walk the lobby/room entry chain — C->S 78
// (lobby entry), 77 (quick join), 76 (specific room) all funnel into the
// enterChannelLobby / joinRoomAndNotify / performQuickJoin choke points —
// (b) spoof Shop/Game stage via C->S 261 (stage + tunnel), 273 (equip-sync
// stage transitions) or an unhandled in-range opcode that falls through to
// game-handler's default (e.g. 151), or (c) read the lobby/room surfaces
// (67/69/74/80) and file reports (105) that previously defaulted uid to 0.
// Stage must stay Login, channelId/roomNo 0, tunnel closed, and none of the
// corresponding responses may be emitted.
test("unbound sessions cannot enter lobby/room flow or spoof stage", async () => {
  const server = fixture();
  const channel = new SimulatedBnbClient();

  try {
    await server.start();
    await channel.connect("127.0.0.1", server.config.channelTcpPort);
    const session = [...server.world.sessions.values()].find((s) => s.role === "channel");
    expect(session).toBeDefined();
    expect(session?.primaryAccount).toBeNull();

    // Entry chain: lobby entry, quick join, join specific room.
    channel.send(newC2SPacket(78));
    channel.send(newC2SPacket(77));
    channel.send(newC2SPacket(76).writeU16(1).writeU32(0).writeU8(0));
    // Stage/tunnel spoofing: shop availability, shop-social transitions,
    // game-handler default fall-through.
    channel.send(newC2SPacket(261));
    channel.send(newC2SPacket(273));
    channel.send(newC2SPacket(151));
    // Read surfaces + report submission.
    channel.send(newC2SPacket(67).writeU16(0));
    channel.send(newC2SPacket(69));
    channel.send(newC2SPacket(74).writeU8(0).writeU8(0));
    channel.send(newC2SPacket(80).writeU16(0));
    channel.send(
      newC2SPacket(105).writeStr("victim").writeU16(1021).writeU8(1).writeStr("x"),
    );

    await barrier(channel, 0xb00b);

    expect(session?.stageId).toBe(StageId.Login);
    expect(session?.channelId).toBe(0);
    expect(session?.roomNo).toBe(0);
    expect(session?.shopTunnelOpen).toBe(false);

    // Responses that only a bound session may ever receive: 13 lobby
    // welcome, 66 lobby/online lists (78/67/80), 69 waiting list,
    // 79/80 room join state or error (76/77), 85 room card (80's
    // channelId||1 fallback), 89 ladder score, 261 availability, 21
    // report ack (105).
    for (const opcode of [13, 21, 66, 69, 79, 80, 85, 89, 261]) {
      await expect(channel.waitForOpcode(opcode, 100)).rejects.toThrow(
        `Timed out waiting for S->C ${opcode}`,
      );
    }

    expect(server.router.failedOpcodes.size).toBe(0);
  } finally {
    channel.close();
    server.stop();
  }
});

// Same-connection re-login swaps the account list without ever
// disconnecting, so removeSession never walks the released UID: its UDP
// endpoints (peersByUid + uidByAddrKey — the latter authenticates relay
// senders at udp-server.ts) must be dropped by the rebind itself, unless
// another live session still holds the UID (the removeSession rule).
test("same-connection re-login releases the swapped-out UID's UDP endpoints", async () => {
  const server = fixture();
  const gw = new SimulatedBnbClient();
  const shop = new SimulatedBnbClient();
  try {
    const a = server.db.registerNewAccount("udprele-a", "pw").account!;
    const b = server.db.registerNewAccount("udprele-b", "pw").account!;
    const c = server.db.registerNewAccount("udprele-c", "pw").account!;
    const d = server.db.registerNewAccount("udprele-d", "pw").account!;
    await server.start();
    await gw.connect("127.0.0.1", server.config.gatewayTcpPort);

    const loginAs = async (acct: typeof a): Promise<void> => {
      const p = newC2SPacket(2);
      p.writeU8(1).writeKeyStr(acct.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
      gw.send(p);
      expect((await gw.waitForOpcode(4)).readU8()).toBe(0);
    };

    // A logs in and has prior UDP activity on both relays.
    await loginAs(a);
    const gwSess = server.world.sessionsByUid.get(a.uid)!;
    server.world.channelUdp!.registerPeerEndpoint(a.uid, "203.0.113.7", 40000);
    server.world.loginUdp!.registerPeerEndpoint(a.uid, "203.0.113.7", 40001);

    // Same connection re-login as B: A's index AND UDP endpoints go away.
    await loginAs(b);
    expect(server.world.sessionsByUid.has(a.uid)).toBe(false);
    expect(server.world.sessionsByUid.get(b.uid)).toBe(gwSess);
    expect(gwSess.accounts.map((x) => x.uid)).toEqual([b.uid]);
    expect(server.world.channelUdp!.peersByUid.has(a.uid)).toBe(false);
    expect(server.world.loginUdp!.peersByUid.has(a.uid)).toBe(false);
    expect(server.world.channelUdp!.uidByAddrKey.has("203.0.113.7:40000")).toBe(false);
    expect(server.world.loginUdp!.uidByAddrKey.has("203.0.113.7:40001")).toBe(false);

    // Keep-case: C's endpoints survive the gateway swapping C out for D when
    // a second (shop) session still holds C.
    await loginAs(c);
    server.world.channelUdp!.registerPeerEndpoint(c.uid, "198.51.100.9", 41000);
    await shop.connect("127.0.0.1", server.config.guildTcpPort);
    const shopSess = [...server.world.sessions.values()].find((s) => s.role === "shop")!;
    shopSess.accounts = [c];
    server.world.sessionsByUid.set(c.uid, shopSess);

    await loginAs(d);
    expect(server.world.sessionsByUid.get(c.uid)).toBe(shopSess);
    expect(server.world.channelUdp!.peersByUid.has(c.uid)).toBe(true);
    expect(server.world.channelUdp!.uidByAddrKey.has("198.51.100.9:41000")).toBe(true);
    expect(server.world.sessionsByUid.get(d.uid)).toBe(gwSess);
    expect(gwSess.accounts.map((x) => x.uid)).toEqual([d.uid]);

    expect(server.router.failedOpcodes.size).toBe(0);
  } finally {
    gw.close();
    shop.close();
    server.stop();
  }
});

// bindAccountSession's newer-authenticated-connection takeover also applies
// to C->S 31: a later socket presenting the same password takes over the UID
// and the older live connection is disconnected — same rule as C->S 2/11/33
// and C->S 6.
test("C->S 31 takes over a UID owned by another live connection", async () => {
  const server = fixture();
  const gw1 = new SimulatedBnbClient();
  const gw2 = new SimulatedBnbClient();
  try {
    const t = server.db.registerNewAccount("t31-a", "pw").account!;
    await server.start();

    await gw1.connect("127.0.0.1", server.config.gatewayTcpPort);
    const login = newC2SPacket(2);
    login.writeU8(1).writeKeyStr(t.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    gw1.send(login);
    expect((await gw1.waitForOpcode(4)).readU8()).toBe(0);
    const owner = server.world.sessionsByUid.get(t.uid)!;
    expect(owner.role).toBe("login");

    // A second connection appends the same account via C->S 31 and wins.
    await gw2.connect("127.0.0.1", server.config.gatewayTcpPort);
    const add = newC2SPacket(31);
    add.writeU8(1).writeKeyStr(t.loginId, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
    gw2.send(add);
    await gw2.waitForOpcode(16); // slot-0 hydration fires after the bind
    const winner = server.world.sessionsByUid.get(t.uid)!;
    expect(winner.sessionId).not.toBe(owner.sessionId);
    expect(winner.accounts.map((x) => x.uid)).toEqual([t.uid]);
    await waitUntil(() => !server.world.sessions.has(owner.sessionId));
    expect(server.world.sessionsByUid.get(t.uid)).toBe(winner);
    expect(server.router.failedOpcodes.size).toBe(0);
  } finally {
    gw1.close();
    gw2.close();
    server.stop();
  }
});
