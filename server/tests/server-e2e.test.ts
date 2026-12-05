import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  TW_CONSTANTS,
  createDefaultConfig,
  ipv4ToHostLongBE,
  ipv4ToInAddrLE,
} from "../src/config.ts";
import { KEY_STR_SEEDS } from "../src/crypto/cipher.ts";
import { buildDefaultMultisvrSsdBytes, buildMultisvrSsdBytes, parseMultisvrSsdBytes } from "../src/crypto/multisvr-builder.ts";
import {
  SmartStreamReader,
  parseFxStockSmartStream,
  parsePackageMapSmartStream,
  parseSsdFile,
  parseStringTableSmartStream,
  readSingleShopItemLE,
  unpackSmartStreamContainer,
} from "../src/crypto/smart-stream.ts";
import {
  ClientPacketCodec,
  SimulatedBnbClient,
  newC2SPacket,
} from "../src/net/client-simulator.ts";
import { ServerPacketCodec } from "../src/net/tcp-framing.ts";
import { decodeMtUdpFrame, encodeMtUdpFrame } from "../src/net/udp-server.ts";
import { BnbTwV22Server } from "../src/server.ts";
import {
  StageId,
  buildBillingBrowserPacketS2C201,
  buildCredentialRecoveryResultPacketS2C46,
  buildEKeyChallengePacketS2C41,
  buildEKeyErrorPacketS2C43,
  buildEKeyVerifyResultPacketS2C42,
  buildGuildEmblemDynI16PacketS2C33,
  buildGuildEmblemI16DynPayload,
  buildIdCheckStatusPacketS2C44,
  buildMaintenanceNoticePacketS2C40,
  buildNexonClubModalPacketS2C287,
  buildNoopAckPacketS2C14,
  buildNoopAckPacketS2C55,
  buildRegisterStatusPacketS2C45,
  buildZzangBadgePacketS2C226,
  buildZzangModeResultPacketS2C228to230,
  buildZzangRoomUpdatePacketS2C234,
} from "../src/models/types.ts";
import {
  CA_EXE_C2S_OPCODES,
  CA_EXE_S2C_OPCODES,
  MTUDP_OPCODE_CATALOG,
  NOOP_ACK_S2C_OPCODES,
  OPT_IN_MODAL_S2C_OPCODES,
  SERVER_COMPAT_C2S_OPCODES,
  getProtocolCoverageSummary,
} from "../src/protocol/opcodes.ts";

describe("BnB Taiwan v22 Server — Crypto, Archives & Full E2E Gameplay", () => {
  let server: BnbTwV22Server;

  beforeAll(async () => {
    server = new BnbTwV22Server({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      gatewayTcpPort: 0,
      gatewayUdpPort: 0,
      channelTcpPort: 0,
      channelUdpPort: 0,
      guildTcpPort: 0,
      adminHttpPort: 0,
      sqlitePath: ":memory:",
    });
    await server.start();
  });

  afterAll(() => {
    server.stop();
  });

  test("1. Pack v1.5 archives & .ssd SmartStream containers verify cleanly", () => {
    expect(server.assets.bombers.length).toBe(11);
    expect(server.assets.mounts.length).toBe(12);
    expect(server.assets.fieldItems.length).toBe(131);
    expect(server.assets.maps.length).toBeGreaterThanOrEqual(319);
    expect(server.assets.csysstrSsd.c2sHash).toBe(0xe734d04f);
    expect(server.assets.filterstrSsd.c2sHash).toBe(0x000e496d);
    expect(server.assets.esfnSsd.c2sHash).toBe(0x491e0722);

    expect(ipv4ToInAddrLE("127.0.0.1")).toBe(0x0100007f);
    expect(ipv4ToHostLongBE("127.0.0.1")).toBe(0x7f000001);

    const ssd = buildMultisvrSsdBytes([
      {
        groupId: 1,
        groupName: "台灣爆爆王主區",
        groupDesc: "BnB TW v22",
        endpoints: [{ ip: "127.0.0.1", port: 3838 }],
      },
    ]);
    const parsed = parseMultisvrSsdBytes(ssd);
    expect(parsed).toHaveLength(1);
    expect(parsed[0]!.groupName).toBe("台灣爆爆王主區");
    expect(parsed[0]!.endpoints[0]).toEqual({ ip: "127.0.0.1", port: 3838 });
  });

  test("dashboard SSD defaults follow the configured IP and actual bound gateway port", async () => {
    const oldIp = server.config.publicIp;
    const base = `http://127.0.0.1:${server.config.adminHttpPort}`;
    server.config.publicIp = "192.0.2.44"; // documentation-only address; no network connection is made to it
    try {
      const status = await (await fetch(base + "/api/status")).json() as any;
      expect(status.publicIp).toBe("192.0.2.44");
      expect(status.ports.loginTcp).toBe(server.config.gatewayTcpPort);
      const dashboard = await (await fetch(base + "/")).text();
      expect(dashboard).toContain('href="/api/multisvr.ssd"');
      expect(dashboard).not.toContain('href="/api/multisvr.ssd?ip=127.0.0.1&port=3838"');
      const download = await fetch(base + "/api/multisvr.ssd");
      expect(download.status).toBe(200);
      const downloaded = new Uint8Array(await download.arrayBuffer());
      expect(parseMultisvrSsdBytes(downloaded)[0]!.endpoints[0]).toEqual({
        ip: "192.0.2.44", port: server.config.gatewayTcpPort,
      });
      expect([...downloaded]).toEqual([...buildDefaultMultisvrSsdBytes("192.0.2.44", server.config.gatewayTcpPort)]);
      const custom = await fetch(base + "/api/multisvr.ssd?ip=198.51.100.20&port=4321");
      expect(parseMultisvrSsdBytes(new Uint8Array(await custom.arrayBuffer()))[0]!.endpoints[0]).toEqual({
        ip: "198.51.100.20", port: 4321,
      });
      for (const query of ["ip=invalid", "ip=256.1.2.3", "port=0", "port=65536", "port=42junk", "port=-1"]) {
        const bad = await fetch(base + "/api/multisvr.ssd?" + query);
        expect(bad.status).toBe(400);
        expect((await bad.json() as any).ok).toBe(false);
      }
    } finally {
      server.config.publicIp = oldIp;
    }
  });

  test("2. TCP Framing & Stream Cipher roundtrip fragmented packets across seq step +3", () => {
    const sCodec = new ServerPacketCodec();
    const cCodec = new ClientPacketCodec();

    const connectFrame = sCodec.createHandshake("127.0.0.1");
    for (const b of connectFrame) {
      cCodec.pushServerChunk(new Uint8Array([b]));
    }
    expect(cCodec.connected).toBe(true);
    expect(cCodec.serverIp).toBe("127.0.0.1");

    for (let i = 0; i < 5; i++) {
      const cw = newC2SPacket(21);
      cw.writeU16(100 + i);
      cw.writeStr(`測試中文訊息_${i}`);
      const wire = cCodec.encodeClientPacket(cw);
      const decoded = sCodec.feedData(wire);
      expect(decoded).toHaveLength(1);
      expect(decoded[0]!.opcode).toBe(21);
      expect(decoded[0]!.reader.readU16()).toBe(100 + i);
      expect(decoded[0]!.reader.readStr()).toBe(`測試中文訊息_${i}`);
    }
  });

  test("3. Outdated .ssd sync (C->S 0 -> S->C 1/53) and fxdynmapinfo download (C->S 282 -> S->C 205)", async () => {
    const client = new SimulatedBnbClient();
    await client.connect("127.0.0.1", server.config.gatewayTcpPort);

    // Send mismatched multisvr & filterstr hashes to trigger SmartStream pushes
    const p0 = newC2SPacket(0);
    p0.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
    p0.writeU32(server.assets.csysstrSsd.c2sHash);
    p0.writeU32(0x11111111); // outdated multisvr!
    p0.writeU32(0x22222222); // outdated filterstr!
    client.send(p0);

    const r1 = await client.waitForOpcode(1);
    expect(r1.readU8()).toBe(1);
    const multiContainer = r1.readSmartStreamContainer();
    expect(unpackSmartStreamContainer(multiContainer).inner.length).toBeGreaterThan(10);

    const r53 = await client.waitForOpcode(53);
    expect(r53.readU8()).toBe(1);
    const filterContainer = r53.readSmartStreamContainer();
    expect(unpackSmartStreamContainer(filterContainer).inner.length).toBeGreaterThan(100);

    // Request fxdynmapinfo via C->S 282 -> S->C 205 (no leading u8!)
    const p282 = newC2SPacket(282);
    p282.writeU32(0);
    client.send(p282);
    const r205 = await client.waitForOpcode(205);
    const dynMapContainer = r205.readSmartStreamContainer();
    expect(unpackSmartStreamContainer(dynMapContainer).inner.length).toBe(4);

    client.close();
  });

  test("4. Full 2-Player Login -> Channel -> Room -> Authoritative Match -> S->C 148 + Shop/Market/Social", async () => {
    const p1 = new SimulatedBnbClient();
    const p2 = new SimulatedBnbClient();

    try {
      // --- Step A: Login Player 1 via C->S 2 (Classic 1P) & Player 2 via C->S 11 (Beanfun OTP) ---
      await p1.connect("127.0.0.1", server.config.gatewayTcpPort);
      const c0a = newC2SPacket(0);
      c0a.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
      c0a.writeU32(server.assets.csysstrSsd.c2sHash);
      c0a.writeU32(server.assets.multisvrSsd.c2sHash);
      c0a.writeU32(server.assets.filterstrSsd.c2sHash);
      p1.send(c0a);
      await p1.waitForOpcode(53);

      const login1 = newC2SPacket(2);
      login1.writeU8(1);
      login1.writeKeyStr("痞子妹一號", KEY_STR_SEEDS.LOGIN_ID);
      login1.writeKeyStr("pw123", KEY_STR_SEEDS.LOGIN_PW);
      login1.writeZeros(16);
      login1.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      p1.send(login1);

      const r4a = await p1.waitForOpcode(4);
      expect(r4a.readU8()).toBe(0);
      expect(r4a.readU16()).toBe(1); // authMask != 0
      expect(r4a.readU8()).toBe(1); // playerCount == 1
      r4a.readU32(); // wins
      r4a.readU32(); // draws
      r4a.readU32(); // losses
      const uid1 = r4a.readU32(); // uid
      const id1 = r4a.readStr();
      r4a.readU8(); // sex
      const key1 = r4a.readU32();
      expect(key1).toBeGreaterThan(0);

      // Request channel list C->S 9 -> S->C 10 & S->C 12
      p1.send(newC2SPacket(9));
      const r10 = await p1.waitForOpcode(10);
      expect(r10.readU8()).toBe(1);
      const chInner = unpackSmartStreamContainer(r10.readSmartStreamContainer()).inner;
      const chReader = new SmartStreamReader(chInner);
      expect(chReader.readU16LE()).toBe(4); // 4 TW channels
      await p1.waitForOpcode(12);

      // Select Channel 0 (C->S 10 -> S->C 7)
      const c10 = newC2SPacket(10);
      c10.writeU32(0);
      p1.send(c10);
      const r7 = await p1.waitForOpcode(7);
      expect(r7.readU8()).toBe(1); // status == 1
      r7.readU8();
      r7.readU32();
      expect(r7.readU32()).toBe(0x7f000001); // u32_BE IP
      const chPort = r7.readU16();
      expect(chPort).toBe(server.config.channelTcpPort);
      p1.close();

      // Player 2 logs in via Beanfun OTP (`C->S 11`)
      await p2.connect("127.0.0.1", server.config.gatewayTcpPort);
      const c0b = newC2SPacket(0);
      c0b.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
      c0b.writeU32(server.assets.csysstrSsd.c2sHash);
      c0b.writeU32(server.assets.multisvrSsd.c2sHash);
      c0b.writeU32(server.assets.filterstrSsd.c2sHash);
      p2.send(c0b);
      await p2.waitForOpcode(53);

      const login2 = newC2SPacket(11);
      login2.writeKeyStr("GI=藍寶二號", KEY_STR_SEEDS.LOGIN_ID);
      login2.writeKeyStr("BEANFUN_OTP_TOKEN", KEY_STR_SEEDS.BEANFUN_EXT);
      login2.writeZeros(16);
      login2.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      p2.send(login2);
      const r4b = await p2.waitForOpcode(4);
      expect(r4b.readU8()).toBe(0);
      r4b.readU16();
      r4b.readU8();
      r4b.readU32();
      r4b.readU32();
      r4b.readU32();
      const uid2 = r4b.readU32();
      const id2 = r4b.readStr();
      r4b.readU8();
      const key2 = r4b.readU32();
      p2.close();

      // --- Step B: Both reconnect to Channel TCP (`C->S 6`) ---
      const enterChannel = async (cl: SimulatedBnbClient, id: string, uid: number, key: number) => {
        await cl.connect("127.0.0.1", server.config.channelTcpPort);
        const c6 = newC2SPacket(6);
        c6.writeU8(1);
        c6.writeStr(id);
        c6.writeU32(uid);
        c6.writeU32(key);
        c6.writeU8(0);
        c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
        c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c6);
        await cl.waitForOpcode(16);
        await cl.waitForOpcode(63);
        const r13 = await cl.waitForOpcode(13);
        expect(r13.readU8()).toBe(0);
        const r263Init = await cl.waitForOpcode(263);
        expect(r263Init.readU8()).toBe(1);
        expect(r263Init.readU32()).toBe(server.assets.fxstockIni.c2sHash);
      };

      await enterChannel(p1, id1, uid1, key1);
      await enterChannel(p2, id2, uid2, key2);

      // --- Step C: Verify MTUDP NAT Probe (op=2) & Room P2P Relay (op=5) ---
      const acct1 = server.db.getAccountByNickname("痞子妹一號")!;
      const acct2 = server.db.getAccountByNickname("藍寶二號")!;
      let natReplyReceived = false;
      const udpClient = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_sock, buf) {
            if (buf.length >= 11 && buf[0] === 2) {
              natReplyReceived = true;
            }
          },
        },
      });
      const probe = new Uint8Array(7);
      probe[0] = 2;
      new DataView(probe.buffer).setUint32(1, acct1.uid, true);
      udpClient.send(probe, server.config.channelUdpPort, "127.0.0.1");
      await new Promise((res) => setTimeout(res, 60));
      expect(natReplyReceived).toBe(true);
      udpClient.close();

      // --- Step D: Create Room, Join, Change Character, Ready & Start Match ---
      const createRm = newC2SPacket(75);
      createRm.writeStr("水球大戰測試房");
      createRm.writeStr("");
      createRm.writeU8(0);
      createRm.writeU8(8);
      for (let i = 0; i < 8; i++) createRm.writeU8(0);
      p1.send(createRm);
      expect((await p1.waitForOpcode(79)).readU8()).toBe(0);

      // Host changes character (`C->S 89 -> S->C 106`)
      const chgChar = newC2SPacket(89);
      chgChar.writeU8(0);
      chgChar.writeU8(2);
      p1.send(chgChar);
      const r106 = await p1.waitForOpcode(106);
      expect(r106.readU8()).toBe(0);
      expect(r106.readU8()).toBe(2);

      // Player 2 joins room #1 (`C->S 76 -> S->C 80`)
      const joinRm = newC2SPacket(76);
      joinRm.writeU16(1);
      joinRm.writeU32(0);
      joinRm.writeU8(0);
      joinRm.writeU8(1);
      joinRm.writeU8(1);
      p2.send(joinRm);
      const r80 = await p2.waitForOpcode(80);
      expect(r80.readU8()).toBe(0);
      const p2Slot = r80.readU8();
      expect(p2Slot).toBe(1);

      // Player 2 toggles Ready (`C->S 90 -> S->C 104`)
      const rdy = newC2SPacket(90);
      rdy.writeU8((p2Slot << 4) | 1);
      p2.send(rdy);
      await p1.waitForOpcode(104);

      // Host starts match (`C->S 86` 5-byte -> `S->C 113`)
      const startPkt = newC2SPacket(86);
      startPkt.writeU8(1);
      startPkt.writeU32(0);
      p1.send(startPkt);

      const s113a = await p1.waitForOpcode(113);
      expect(s113a.remaining).toBeGreaterThan(40);
      await p2.waitForOpcode(113);

      // Map Loaded (`C->S 108 -> S->C 135`)
      p1.send(newC2SPacket(108));
      p2.send(newC2SPacket(108));
      await p1.waitForOpcode(135);
      await p2.waitForOpcode(135);

      // Place Water Bomb (`C->S 107 -> S->C 138`)
      const bomb = newC2SPacket(107);
      bomb.writeU8(0);
      bomb.writeU32(acct1.uid);
      bomb.writeU8(4);
      bomb.writeU8(4);
      bomb.writeU8(3);
      bomb.writeU8(0);
      p1.send(bomb);
      const r138 = await p2.waitForOpcode(138);
      expect(r138.readU8()).toBe(0);

      // Soft block break (`C->S 131`) + field-item pickup (`C->S 141 -> S->C 141`)
      const brk = newC2SPacket(131);
      brk.writeU8(1);
      brk.writeU8(1); // itemType = Potion
      brk.writeU8(5); // colX
      brk.writeU8(4); // rowY
      p1.send(brk);

      const pick = newC2SPacket(141);
      pick.writeU8(0); // slotIdx = 0
      pick.writeU8(4 * 15 + 5); // cellIdx = rowY * width + colX
      pick.writeU8(1); // itemType = Potion
      p1.send(pick);
      const r141 = await p2.waitForOpcode(141);
      expect(r141.readU8()).toBe(0);
      expect(r141.readU8()).toBe(4 * 15 + 5);
      expect(r141.readU8()).toBe(1);

      // Trap & Pop Player 2 (`C->S 113 sub_op=0x4 -> S->C 144 & S->C 148` settlement!)
      const pop = newC2SPacket(113);
      pop.writeU8((0x4 << 4) | p2Slot);
      pop.writeU16(200);
      pop.writeU16(200);
      pop.writeU8(0);
      p2.send(pop);

      await p1.waitForOpcode(148);
      await p2.waitForOpcode(148);

      // Verify SQLite updated wins, Lucci, EXP, and match_history!
      const updated1 = server.db.getAccountByUid(acct1.uid)!;
      expect(updated1.wins).toBe(1);
      expect(updated1.lucci).toBeGreaterThan(88000);
      expect(server.db.getRecentMatchHistory(5).length).toBeGreaterThanOrEqual(1);

      // Return to room (`C->S 150`) & leave to Lobby (`C->S 83`)
      p1.send(newC2SPacket(150));
      p1.send(newC2SPacket(83));
      await p1.waitForOpcode(13);

      // --- Step E: Test CA.exe Direct Channel-Socket Shop (`C->S 316 -> S->C 0 -> C->S 38/276/278/281/271/279`) ---
      const openTunnel = newC2SPacket(316);
      openTunnel.writeU8(11);
      p1.send(openTunnel);
      const r0 = await p1.waitForOpcode(0);
      r0.readU16();
      r0.readU16();
      r0.readU32();
      r0.readStr();
      expect(r0.readU8()).toBe(11);

      // CA.exe `0x00529D8E` sends `C->S 38` directly on channel socket followed by empty `C->S 318`
      const s38 = newC2SPacket(38);
      s38.writeU8(0);
      s38.writeU8(1);
      s38.writeStr(id1);
      s38.writeU32(key1);
      p1.send(s38);
      p1.send(newC2SPacket(318));

      await p1.waitForOpcode(17);
      const r224 = await p1.waitForOpcode(224);
      expect(r224.readU8()).toBe(1);
      expect(r224.readU32()).toBe(server.assets.fxstockIni.c2sHash);
      expect(r224.readU32()).toBe(server.assets.stringtableIni.c2sHash);
      expect(r224.readU32()).toBe(server.assets.packagemapIni.c2sHash);
      await p1.waitForOpcode(194);
      await p1.waitForOpcode(196);
      await p1.waitForOpcode(203);
      await p1.waitForOpcode(197); // Initial shop inventory sync from C->S 38

      // Request `fxstock.ini` (`C->S 276 -> S->C 193`), `stringtable.ini` (`C->S 278 -> S->C 200`), `packagemap.ini` (`C->S 281 -> S->C 210`)
      p1.send(newC2SPacket(276));
      const r193 = await p1.waitForOpcode(193);
      const fxItems = parseFxStockSmartStream(unpackSmartStreamContainer(r193.readSmartStreamContainer()).inner);
      expect(fxItems.length).toBeGreaterThanOrEqual(4);

      p1.send(newC2SPacket(278));
      const r200 = await p1.waitForOpcode(200);
      const strMap = parseStringTableSmartStream(unpackSmartStreamContainer(r200.readSmartStreamContainer()).inner);
      expect(strMap.size).toBeGreaterThanOrEqual(1);

      p1.send(newC2SPacket(281));
      const r210 = await p1.waitForOpcode(210);
      const pkgMap = parsePackageMapSmartStream(unpackSmartStreamContainer(r210.readSmartStreamContainer()).inner);
      expect(pkgMap.length).toBeGreaterThanOrEqual(1);

      // Buy item via exact TW `C->S 271 [u32 shopItemId, u32 payType]` -> `S->C 199 [u8(0), raw(8) VariantTime]`
      const catalog = server.db.getShopCatalog();
      const buy = newC2SPacket(271);
      buy.writeU32(catalog[0]!.shopItemId);
      buy.writeU32(0); // Lucci
      p1.send(buy);
      const r199 = await p1.waitForOpcode(199);
      expect(r199.readU8()).toBe(0);
      expect(r199.readVariantTime()).toBeGreaterThan(40000);
      expect(r199.remaining).toBe(0);
      const r197AfterBuy = await p1.waitForOpcode(197);
      expect(r197AfterBuy.readU16()).toBe(4);
      const p1Items = server.db.getUserItems(acct1.uid);
      expect(p1Items.length).toBeGreaterThanOrEqual(4);

      // Gift Shop Item #2 to Player 2 (`C->S 279 -> S->C 238`)
      const gift = newC2SPacket(279);
      gift.writeU32(catalog[1]!.shopItemId);
      gift.writeStr("藍寶二號");
      gift.writeStr("送你的水球造型！");
      p1.send(gift);
      const r238 = await p1.waitForOpcode(238);
      expect(r238.readStr()).toBe("藍寶二號");
      expect(r238.readU32()).toBe(catalog[1]!.shopItemId);
      expect(r238.readVariantTime()).toBeGreaterThan(40000);
      expect(r238.readU8()).toBe(0);
      expect(r238.readVariantTime()).toBeGreaterThan(40000);
      expect(r238.remaining).toBe(0);
      await p2.waitForOpcode(197);
      expect(server.db.getMails(acct2.uid).length).toBe(1);

      p1.send(newC2SPacket(317));

      // --- Step F: User Market (`C->S 326 -> S->C 273`, `C->S 328 -> S->C 275`, `C->S 330 -> S->C 277`), Guild (`297`), Couple (`304/305`) ---
      const sellItemUid = p1Items[0]!.itemUid;
      const listMkt = newC2SPacket(326);
      listMkt.writeU32(sellItemUid);
      listMkt.writeU32(1200);
      p1.send(listMkt);
      const r273Reg = await p1.waitForOpcode(273);
      expect(r273Reg.readU16()).toBe(0);
      expect(r273Reg.readU32()).toBe(sellItemUid);

      const srchMkt = newC2SPacket(328);
      srchMkt.writeStr("");
      srchMkt.writeU16(0);
      srchMkt.writeU8(0);
      p2.send(srchMkt);
      const r275 = await p2.waitForOpcode(275);
      expect(r275.readU16()).toBeGreaterThanOrEqual(1);
      const listingUid = r275.readU32();

      const buyMkt = newC2SPacket(330);
      buyMkt.writeU32(listingUid);
      p2.send(buyMkt);
      expect((await p2.waitForOpcode(277)).readU16()).toBe(0);

      const mkGuild = newC2SPacket(297);
      mkGuild.writeStr("台灣爆爆王戰隊");
      mkGuild.writeStr("最強水球公會");
      mkGuild.writeStr("歡迎加入！");
      p1.send(mkGuild);
      expect((await p1.waitForOpcode(242)).readU8()).toBe(0);
      await p1.waitForOpcode(243);

      const propose = newC2SPacket(304);
      propose.writeU8(1);
      propose.writeStr("藍寶二號");
      propose.writeStr("結為情侶吧！");
      p1.send(propose);
      await p2.waitForOpcode(251);

      const accept = newC2SPacket(305);
      accept.writeU8(1);
      accept.writeU8(2);
      p2.send(accept);
      await p1.waitForOpcode(252);
      expect(server.db.getAccountByUid(acct1.uid)!.couplePartnerUid).toBe(acct2.uid);

      // --- Step G: Verify HTTP Telemetry, Dashboard & multisvr.ssd Endpoint ---
      const statusRes = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/status`);
      expect(statusRes.status).toBe(200);
      const statusJson = (await statusRes.json()) as { ok: boolean; assets: { maps: number } };
      expect(statusJson.ok).toBe(true);
      expect(statusJson.assets.maps).toBeGreaterThanOrEqual(319);

      const ssdRes = await fetch(
        `http://127.0.0.1:${server.config.adminHttpPort}/api/multisvr.ssd?ip=127.0.0.1&port=3838`,
      );
      expect(ssdRes.status).toBe(200);
      const dlBytes = new Uint8Array(await ssdRes.arrayBuffer());
      expect(parseMultisvrSsdBytes(dlBytes)[0]!.endpoints[0]!.port).toBe(3838);
    } finally {
      p1.close();
      p2.close();
    }
  });

  test("5. Authoritative 20Hz Bomb Cross-Flame Raycast & POST /api/simulate-match Bot Runner", async () => {
    // Verify POST /api/simulate-match runs a full 2-player TCP match end-to-end
    const simRes = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/simulate-match`, {
      method: "POST",
    });
    expect(simRes.status).toBe(200);
    const simJson = (await simRes.json()) as { ok: boolean; winner: string; roomNo: number };
    expect(simJson.ok).toBe(true);
    expect(simJson.winner).toContain("藍寶");

    // Also verify server-side bomb fuse + 4-way cross-flame raycast traps a player in range!
    const a = new SimulatedBnbClient();
    const b = new SimulatedBnbClient();
    try {
      const quickLogin = async (cl: SimulatedBnbClient, name: string) => {
        await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
        const c0 = newC2SPacket(0);
        c0.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
        c0.writeU32(server.assets.csysstrSsd.c2sHash);
        c0.writeU32(server.assets.multisvrSsd.c2sHash);
        c0.writeU32(server.assets.filterstrSsd.c2sHash);
        cl.send(c0);
        await cl.waitForOpcode(53);

        const c2 = newC2SPacket(2);
        c2.writeU8(1);
        c2.writeKeyStr(name, KEY_STR_SEEDS.LOGIN_ID);
        c2.writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
        c2.writeZeros(16);
        c2.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c2);
        const r4 = await cl.waitForOpcode(4);
        r4.readU8();
        r4.readU16();
        r4.readU8();
        r4.readU32();
        r4.readU32();
        r4.readU32();
        r4.readU32();
        const nick = r4.readStr();
        r4.readU8();
        const skey = r4.readU32();
        cl.close();

        await cl.connect("127.0.0.1", server.config.channelTcpPort);
        const c6 = newC2SPacket(6);
        c6.writeU8(1);
        c6.writeStr(nick);
        c6.writeU32(skey);
        c6.writeU32(skey);
        c6.writeU8(0);
        c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
        c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c6);
        await cl.waitForOpcode(13);
      };

      await quickLogin(a, "射線測試甲");
      await quickLogin(b, "射線測試乙");

      const c75 = newC2SPacket(75);
      c75.writeStr("射線爆炸房");
      c75.writeStr("");
      c75.writeU8(0);
      c75.writeU8(8);
      for (let i = 0; i < 8; i++) c75.writeU8(0);
      a.send(c75);
      await a.waitForOpcode(79);

      b.send(newC2SPacket(78));
      const r80 = await b.waitForOpcode(80);
      r80.readU8();
      const bSlot = r80.readU8();
      const rmNo = r80.readU16() + 1; // S->C 80 sends 0-based dispIdx (`sub_4C455D`)

      const c90 = newC2SPacket(90);
      c90.writeU8((bSlot << 4) | 1);
      b.send(c90);
      await a.waitForOpcode(104);

      const c86 = newC2SPacket(86);
      c86.writeU8(1);
      c86.writeU32(0);
      a.send(c86);
      await a.waitForOpcode(113);
      await b.waitForOpcode(113);

      // Position Player B onto an empty tile (1, 1) and clear (1, 2) to 0xFFFFFFFF (`empty` in Fx.idd!) so ray reaches (1, 1)
      const rm = server.world.roomsByChannel.get(1)!.get(rmNo)!;
      rm.match!.blockGrid[1 * rm.match!.width + 1] = 0xffffffff;
      rm.match!.blockGrid[2 * rm.match!.width + 1] = 0xffffffff;
      const rtB = rm.match!.players.get(bSlot)!;
      rtB.pixelX = 1 * 40 + 20;
      rtB.pixelY = 1 * 40 + 20;

      // Place short-fuse (120ms) bomb at (1, 2) with power 2 (`flags = 0x20` custom fuse!)
      const shortBomb = newC2SPacket(107);
      shortBomb.writeU8(0);
      shortBomb.writeU32(0);
      shortBomb.writeU8(1); // x = 1
      shortBomb.writeU8(2); // y = 2 -> north ray hits (1, 1)!
      shortBomb.writeU8(2); // power = 2
      shortBomb.writeU8(0x20); // custom fuse flag
      shortBomb.writeU8(0);
      shortBomb.writeU8(0);
      shortBomb.writeU8(0);
      shortBomb.writeU16(120); // 120ms fuse!
      a.send(shortBomb);

      // Authoritative 20Hz loop detonates bomb and broadcasts S->C 144 (sub_op=0x2 PlayerTrapped)!
      const trap144 = await b.waitForOpcode(144, 1500);
      const tag = trap144.readU8();
      expect((tag >>> 4) & 0x0f).toBe(0x2); // sub_op 0x2 = PlayerTrapped!
      expect(tag & 0x0f).toBe(bSlot);
      expect(rtB.trapped).toBe(true);
    } finally {
      a.close();
      b.close();
    }
  });

  test("6. Legacy MTUDP probe and relay simulation, C->S 14 Heartbeat & S->C 70 User Profile", async () => {
    const probeOp2 = encodeMtUdpFrame(new Uint8Array([0x00, 0x02]));
    expect([...probeOp2]).toEqual([0x03, 0x00, 0x02, 0x0e]);
    const probeOp5 = encodeMtUdpFrame(new Uint8Array([0x00, 0x05]));
    expect([...probeOp5]).toEqual([0x03, 0x00, 0x05, 0x1b]);

    const echoedFrames: Uint8Array[] = [];
    const udpProbeSock = await Bun.udpSocket({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(_sock, buf) {
          echoedFrames.push(new Uint8Array(buf));
        },
      },
    });
    udpProbeSock.send(probeOp2, server.config.gatewayUdpPort, "127.0.0.1");
    udpProbeSock.send(probeOp5, server.config.channelUdpPort, "127.0.0.1");
    await new Promise((r) => setTimeout(r, 60));
    udpProbeSock.close();
    expect(echoedFrames.some((f) => [...f].join(",") === "3,0,2,14")).toBe(true);
    expect(echoedFrames.some((f) => [...f].join(",") === "3,0,5,27")).toBe(true);

    const c1 = new SimulatedBnbClient();
    const c2 = new SimulatedBnbClient();
    try {
      const loginAndEnter = async (cl: SimulatedBnbClient, id: string) => {
        await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
        const c0 = newC2SPacket(0);
        c0.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
        c0.writeU32(server.assets.csysstrSsd.c2sHash);
        c0.writeU32(server.assets.multisvrSsd.c2sHash);
        c0.writeU32(server.assets.filterstrSsd.c2sHash);
        cl.send(c0);
        await cl.waitForOpcode(53);

        const c33 = newC2SPacket(33);
        c33.writeU8(1);
        c33.writeU8(77);
        c33.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
        c33.writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
        cl.send(c33);
        const r4 = await cl.waitForOpcode(4);
        expect(r4.readU8()).toBe(0);
        r4.readU16();
        r4.readU8();
        r4.readU32();
        r4.readU32();
        r4.readU32();
        const uid = r4.readU32();
        const nick = r4.readStr();
        r4.readU8();
        const skey = r4.readU32();
        cl.close();

        await cl.connect("127.0.0.1", server.config.channelTcpPort);
        const c6 = newC2SPacket(6);
        c6.writeU8(1);
        c6.writeStr(nick);
        c6.writeU32(skey);
        c6.writeU32(skey);
        c6.writeU8(0);
        c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
        c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c6);
        await cl.waitForOpcode(13);
        return { uid, nick };
      };

      const u1 = await loginAndEnter(c1, "睏寶UDP一號");
      const u2 = await loginAndEnter(c2, "小蜜桃UDP二號");

      // C->S 14 Heartbeat -> S->C 18 [u32 clientTimeMs, u32 serverTimeMs]
      const hb = newC2SPacket(14);
      hb.writeU32(12345678);
      hb.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      c1.send(hb);
      const r18 = await c1.waitForOpcode(18);
      expect(r18.readU32()).toBe(12345678);
      expect(r18.readU32()).toBeGreaterThan(0);

      // C->S 68 User Profile Query -> S->C 70 PUserInfoResult (`0x004368BF`)
      const qProf = newC2SPacket(68);
      qProf.writeStr(u2.nick);
      c1.send(qProf);
      const r70 = await c1.waitForOpcode(70);
      expect(r70.readU32()).toBe(u2.uid);
      r70.readU32();
      expect(r70.readStr()).toBe(u2.nick);

      // Create room on c1, preview room card from c2 (`C->S 80 -> S->C 85`), then join & start!
      const mk = newC2SPacket(75);
      mk.writeStr("MTUDP中繼測試房");
      mk.writeStr("");
      mk.writeU8(0);
      mk.writeU8(8);
      for (let i = 0; i < 8; i++) mk.writeU8(0);
      c1.send(mk);
      await c1.waitForOpcode(79);

      const prev80 = newC2SPacket(80);
      prev80.writeU16(0);
      c2.send(prev80);
      const r85 = await c2.waitForOpcode(85);
      r85.readU16();
      expect(r85.readU32()).toBeGreaterThan(10000);

      c2.send(newC2SPacket(78));
      const r80Join = await c2.waitForOpcode(80);
      r80Join.readU8();
      const c2Slot = r80Join.readU8();
      const roomNo = r80Join.readU16() + 1; // S->C 80 sends 0-based dispIdx

      const rdy = newC2SPacket(90);
      rdy.writeU8((c2Slot << 4) | 1);
      c2.send(rdy);
      await c1.waitForOpcode(104);

      const st = newC2SPacket(86);
      st.writeU8(1);
      st.writeU32(0);
      c1.send(st);
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);

      // Bind c2's UDP socket, then send the server's legacy 8-byte relay format from c1 -> c2 (`op=0` movement to px=320, py=240)!
      let relayedInner: Uint8Array | null = null;
      const udp1 = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
      const udp2 = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_s, buf) {
            const dec = decodeMtUdpFrame(new Uint8Array(buf));
            if (dec && dec[0] === 0x01) relayedInner = dec;
          },
        },
      });
      const bindProbe = new Uint8Array(7);
      bindProbe[0] = 2;
      new DataView(bindProbe.buffer).setUint32(1, u2.uid, true);
      udp2.send(bindProbe, server.config.channelUdpPort, "127.0.0.1");
      await new Promise((r) => setTimeout(r, 40));

      const moveInner = new Uint8Array(10);
      const mdv = new DataView(moveInner.buffer);
      moveInner[0] = 0x01;
      moveInner[1] = 0;
      mdv.setUint16(2, 0, false);
      moveInner[4] = 0;
      moveInner[5] = 2;
      mdv.setUint16(6, 320, false);
      mdv.setUint16(8, 240, false);
      const mtMove = encodeMtUdpFrame(moveInner);

      const relayPkt = new Uint8Array(8 + mtMove.length);
      const rdv = new DataView(relayPkt.buffer);
      rdv.setUint32(0, u1.uid, false);
      rdv.setUint32(4, u2.uid, false);
      relayPkt.set(mtMove, 8);
      udp1.send(relayPkt, server.config.channelUdpPort, "127.0.0.1");
      await new Promise((r) => setTimeout(r, 60));

      expect(relayedInner).not.toBeNull();
      const match = server.world.roomsByChannel.get(1)!.get(roomNo)!.match!;
      expect(match.players.get(0)!.pixelX).toBe(320);
      expect(match.players.get(0)!.pixelY).toBe(240);

      udp1.close();
      udp2.close();
    } finally {
      c1.close();
      c2.close();
    }
  });

  test("7. PvE Monster Stage Clear, Lucci Bag & Death Scatter, GM Commands, Guild/Market/Quest & Admin APIs", async () => {
    const p1 = new SimulatedBnbClient();
    const p2 = new SimulatedBnbClient();
    try {
      const loginCh = async (cl: SimulatedBnbClient, id: string) => {
        await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
        const c0 = newC2SPacket(0);
        c0.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
        c0.writeU32(server.assets.csysstrSsd.c2sHash);
        c0.writeU32(server.assets.multisvrSsd.c2sHash);
        c0.writeU32(server.assets.filterstrSsd.c2sHash);
        cl.send(c0);
        await cl.waitForOpcode(53);

        const c2 = newC2SPacket(2);
        c2.writeU8(1);
        c2.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
        c2.writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
        c2.writeZeros(16);
        c2.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c2);
        const r4 = await cl.waitForOpcode(4);
        r4.readU8();
        r4.readU16();
        r4.readU8();
        r4.readU32();
        r4.readU32();
        r4.readU32();
        const uid = r4.readU32();
        const nick = r4.readStr();
        r4.readU8();
        const skey = r4.readU32();
        cl.close();

        await cl.connect("127.0.0.1", server.config.channelTcpPort);
        const c6 = newC2SPacket(6);
        c6.writeU8(1);
        c6.writeStr(nick);
        c6.writeU32(skey);
        c6.writeU32(skey);
        c6.writeU8(0);
        c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
        c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c6);
        await cl.waitForOpcode(13);
        return { uid, nick };
      };

      const u1 = await loginCh(p1, "怪物獵人甲");
      const u2 = await loginCh(p2, "公會夥伴乙");

      const bcRes = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/broadcast`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: "伺服器週末經驗加倍活動開啟！" }),
      });
      expect(bcRes.status).toBe(200);
      const r32 = await p1.waitForOpcode(32);
      r32.readU8();
      r32.readU16();
      r32.readU8();
      expect(r32.readStr()).toContain("週末經驗加倍");
      await p1.waitForOpcode(21); // Drain [系統公告] chat line emitted alongside S->C 32

      const grantRes = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/grant`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ nickname: u1.nick, lucci: 5000, cash: 200, itemCode: "shield", count: 5 }),
      });
      expect(grantRes.status).toBe(200);
      await p1.waitForOpcode(197);
      expect(server.db.getAccountByUid(u1.uid)!.lucci).toBe(93000);

      const chatCmd = newC2SPacket(21);
      chatCmd.writeU16(0);
      chatCmd.writeU32(0);
      chatCmd.writeStr("/lucci 2000");
      chatCmd.writeU8(0);
      p1.send(chatCmd);
      expect((await p1.waitForOpcode(21)).readStr()).toContain("已停用");
      expect(server.db.getAccountByUid(u1.uid)!.lucci).toBe(93000);

      p1.send(newC2SPacket(312));
      const r258 = await p1.waitForOpcode(258);
      expect(r258.readU32()).toBeGreaterThanOrEqual(3);

      const claimQ = newC2SPacket(313);
      claimQ.writeU32(101);
      p1.send(claimQ);
      const r259 = await p1.waitForOpcode(259);
      const rewardCnt = r259.readU32();
      expect(rewardCnt).toBe(2);
      expect(r259.readU32()).toBe(1);
      expect(r259.readU32()).toBe(1500);
      expect(r259.readU32()).toBe(2);
      expect(r259.readU32()).toBeGreaterThan(0);

      // Independent fixture: this test must not depend on a guild created in test 4.
      const guildMaster = server.db.registerNewAccount("pve-guild-fixture-master", "pw").account!;
      expect(server.db.createGuild(guildMaster.uid, "PvEFixtureGuild", "", "")).not.toBeNull();
      const joinG = newC2SPacket(299);
      joinG.writeStr("PvEFixtureGuild");
      p2.send(joinG);
      expect((await p2.waitForOpcode(244)).readU8()).toBe(0);
      await p2.waitForOpcode(243);

      p2.send(newC2SPacket(300));
      expect((await p2.waitForOpcode(245)).readU8()).toBe(0);

      const u2Items = server.db.getUserItems(u2.uid);
      const listPkt = newC2SPacket(326);
      listPkt.writeU32(u2Items[0]!.itemUid);
      listPkt.writeU32(999);
      p2.send(listPkt);
      expect((await p2.waitForOpcode(273)).readU16()).toBe(0);

      const srchU2 = newC2SPacket(328);
      srchU2.writeStr(u2.nick);
      srchU2.writeU16(0);
      srchU2.writeU8(1); // searchMode = 1 (seller)
      p2.send(srchU2);
      const r275 = await p2.waitForOpcode(275);
      r275.readU16();
      const cancelId = r275.readU32();

      const cancelPkt = newC2SPacket(327);
      cancelPkt.writeU32(cancelId);
      p2.send(cancelPkt);
      expect((await p2.waitForOpcode(274)).readU16()).toBe(0);
      const r280 = await p2.waitForOpcode(280);
      expect(r280.readU32()).toBe(1);

      const mkPve = newC2SPacket(75);
      mkPve.writeStr("章魚王合作關卡");
      mkPve.writeStr("");
      mkPve.writeU8(3);
      mkPve.writeU8(8);
      for (let i = 0; i < 8; i++) mkPve.writeU8(0);
      p1.send(mkPve);
      await p1.waitForOpcode(79);

      const stPve = newC2SPacket(86);
      stPve.writeU8(1);
      stPve.writeU32(0);
      p1.send(stPve);
      await p1.waitForOpcode(113);

      const lucciPick = newC2SPacket(133);
      lucciPick.writeU8(12);
      lucciPick.writeU32(120);
      lucciPick.writeU32(120);
      p1.send(lucciPick);
      const r165 = await p1.waitForOpcode(165);
      r165.readU8();
      expect(r165.readU16()).toBe(150);

      const scatter = newC2SPacket(132);
      scatter.writeU8(1);
      scatter.writeU16(120);
      scatter.writeU16(120);
      scatter.writeU8(0);
      scatter.writeU16(77);
      scatter.writeU8(3);
      scatter.writeU8(3);
      p1.send(scatter);
      const r171 = await p1.waitForOpcode(171);
      expect(r171.readU8()).toBe(0);
      r171.readU8();
      expect(r171.readU8()).toBe(3);
      expect(r171.readU8()).toBe(3);
      expect(r171.readU8()).toBe(3);
      expect(r171.readU8()).toBe(3);

      const fb149 = newC2SPacket(149);
      fb149.writeU8(1);
      p1.send(fb149);
      const r176 = await p1.waitForOpcode(176);
      expect(r176.readU16()).toBe(1);
      expect(r176.readU8()).toBe(1);

      for (const mUid of [1, 2, 3, 3]) {
        const hit = newC2SPacket(136);
        hit.writeU16(mUid);
        p1.send(hit);
      }
      const r160 = await p1.waitForOpcode(160);
      expect(r160.readU8()).toBe(1);
      expect(r160.readU8()).toBe(0);
      await p1.waitForOpcode(161);
      await p1.waitForOpcode(266);

      // Synthetic three-byte stage-clear report; not proof of authorization.
      const stageClear = newC2SPacket(153);
      stageClear.writeU8(0).writeU8(0).writeU8(0);
      p1.send(stageClear);
      await p1.waitForOpcode(148);
    } finally {
      p1.close();
      p2.close();
    }
  });

  test("8. Disk .ssd/.ini and generated multisvr SmartStream, Shop Equip (274), Coupon (280) & Standalone Shop Socket (37->36)", async () => {
    const repoRoot = resolve(import.meta.dir, "..", "..");

    // 1. Verify the four workspace assets and an explicitly generated multisvr fixture.
    const csys = parseSsdFile(new Uint8Array(readFileSync(resolve(repoRoot, "csysstr.ssd"))));
    expect(csys.c2sHash).toBe(0xe734d04f);
    const csysR = new SmartStreamReader(csys.inner);
    expect(csysR.readU16LE()).toBe(5335);
    expect(csysR.readStrLE()).toBe("?ChangeUserTitleFail");

    const esfn = parseSsdFile(new Uint8Array(readFileSync(resolve(repoRoot, "esfn.ssd"))));
    expect(esfn.c2sHash).toBe(0x491e0722);
    const esfnR = new SmartStreamReader(esfn.inner);
    expect(esfnR.readU8()).toBe(1);
    expect(esfnR.readStrLE()).toBe("Basket00");

    const flt = parseSsdFile(new Uint8Array(readFileSync(resolve(repoRoot, "filterstr.ssd"))));
    expect(flt.c2sHash).toBe(0x000e496d);
    expect(flt.inner.length).toBe(410);

    const strIni = parseSsdFile(new Uint8Array(readFileSync(resolve(repoRoot, "stringtable.ini"))));
    expect(strIni.c2sHash).toBe(0x6683b836);
    const stEntries = parseStringTableSmartStream(strIni.inner);
    expect(stEntries.size).toBe(114);

    // multisvr.ssd is a local generated configuration, not an official fixture.
    // Do not read, depend on, or overwrite a user's existing file.
    const multisvr = buildDefaultMultisvrSsdBytes("192.0.2.10", 5000);
    expect(parseMultisvrSsdBytes(multisvr)[0]!.endpoints[0]).toEqual({ ip: "192.0.2.10", port: 5000 });

    // 2. Test `S->C 16/232/235`, `C->S 37 -> S->C 36` standalone Shop socket, `C->S 274` Equip, `C->S 280` Coupon, `C->S 273` Leave Shop
    const cl = new SimulatedBnbClient();
    const shopCl = new SimulatedBnbClient();
    try {
      await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
      const c0 = newC2SPacket(0);
      c0.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
      c0.writeU32(server.assets.csysstrSsd.c2sHash);
      c0.writeU32(server.assets.multisvrSsd.c2sHash);
      c0.writeU32(server.assets.filterstrSsd.c2sHash);
      cl.send(c0);
      await cl.waitForOpcode(53);

      const c2 = newC2SPacket(2);
      c2.writeU8(1);
      c2.writeKeyStr("商城測試員", KEY_STR_SEEDS.LOGIN_ID);
      c2.writeKeyStr("pw123", KEY_STR_SEEDS.LOGIN_PW);
      c2.writeZeros(16);
      c2.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      cl.send(c2);
      const r4 = await cl.waitForOpcode(4);
      r4.readU8();
      r4.readU16();
      r4.readU8();
      r4.readU32();
      r4.readU32();
      r4.readU32();
      r4.readU32();
      const nick = r4.readStr();
      r4.readU8();
      const skey = r4.readU32();
      cl.close();

      await cl.connect("127.0.0.1", server.config.channelTcpPort);
      const c6 = newC2SPacket(6);
      c6.writeU8(1);
      c6.writeStr(nick);
      c6.writeU32(skey);
      c6.writeU32(skey);
      c6.writeU8(0);
      c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
      c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      cl.send(c6);

      const r16 = await cl.waitForOpcode(16);
      expect(r16.readU8()).toBe(0); // lp = 0
      r16.readU8(); // level
      r16.readU32(); // exp
      expect(r16.readU32()).toBe(88000); // lucci
      expect(r16.readU32()).toBe(server.assets.fxstockIni.c2sHash);
      expect(r16.readU32()).toBe(server.assets.stringtableIni.c2sHash);
      expect(r16.readU32()).toBe(server.assets.packagemapIni.c2sHash);

      const r232 = await cl.waitForOpcode(232);
      expect(r232.readU32()).toBe(0); // lp = 0 (`<= 1`)
      expect(r232.readU32()).toBe(15000); // cash

      const r235 = await cl.waitForOpcode(235);
      expect(r235.readU32()).toBe(0); // lp = 0 (`<= 1`)
      expect(r235.readU32()).toBe(2000); // bonusPt

      await cl.waitForOpcode(13);

      // Request standalone Shop endpoint (`C->S 37 -> S->C 36`)
      const c37 = newC2SPacket(37);
      c37.writeU8(11);
      c37.writeU32(0);
      cl.send(c37);
      const r36 = await cl.waitForOpcode(36);
      expect(r36.readU8()).toBe(1);
      r36.readU8();
      r36.readU32();
      expect(r36.readU32()).toBe(0x7f000001);
      const shopPort = r36.readU16();
      expect(shopPort).toBe(server.config.guildTcpPort);

      // Standalone Shop socket (`0x005AC7A4`): `C->S 38` can no longer bind an
      // account by nickname/loginId. The standalone port has no verified
      // handoff (its per-account u32 is the public UID from S->C 4 offset 95,
      // not a secret), so shop entry there must fail closed — see
      // `shop-handoff-security.test.ts`.
      await shopCl.connect("127.0.0.1", shopPort);
      const s38 = newC2SPacket(38);
      s38.writeU8(1);
      s38.writeU8(1);
      s38.writeStr(nick);
      s38.writeU32(skey);
      shopCl.send(s38);
      // Barrier: socket stays live, but no shop session is ever established.
      shopCl.send(newC2SPacket(14).writeU32(0x5a17).writeU32(0));
      expect((await shopCl.waitForOpcode(18)).readU32()).toBe(0x5a17);
      const standaloneShopSessions = [...server.world.sessions.values()].filter((s) => s.role === "shop");
      expect(standaloneShopSessions.length).toBeGreaterThan(0);
      for (const s of standaloneShopSessions) {
        expect(s.accounts).toHaveLength(0);
        expect(s.stageId).not.toBe(StageId.Shop);
      }

      // Shop entry runs over the in-band channel tunnel (S->C 263 flag 1
      // direct-shop mode): `C->S 316 -> S->C 0[..., u8 11] -> C->S 38 -> 17/224/194`.
      const openTunnel = newC2SPacket(316);
      openTunnel.writeU8(11);
      cl.send(openTunnel);
      const r0 = await cl.waitForOpcode(0);
      r0.readU16();
      r0.readU16();
      r0.readU32();
      r0.readStr();
      expect(r0.readU8()).toBe(11);
      const s38Main = newC2SPacket(38);
      s38Main.writeU8(1);
      s38Main.writeU8(1);
      s38Main.writeStr(nick);
      s38Main.writeU32(skey);
      cl.send(s38Main);
      await cl.waitForOpcode(17);
      const r224 = await cl.waitForOpcode(224);
      expect(r224.readU8()).toBe(1);
      expect(r224.readU32()).toBe(server.assets.fxstockIni.c2sHash);
      expect(r224.readU32()).toBe(server.assets.stringtableIni.c2sHash);
      expect(r224.readU32()).toBe(server.assets.packagemapIni.c2sHash);
      const r194 = await cl.waitForOpcode(194);
      expect(r194.readU8()).toBe(1);
      const invCnt = r194.readU32();
      expect(invCnt).toBeGreaterThanOrEqual(3);
      const firstUid = r194.readU32();
      r194.readU8();
      r194.readU32();
      const firstCode = r194.readStr();
      expect(r194.readVariantTime()).toBeGreaterThan(40000);

      // Equip slot 2 via `C->S 274`
      const eq274 = newC2SPacket(274);
      eq274.writeU8(0);
      eq274.writeU8(2);
      eq274.writeU32(firstUid);
      eq274.writeStr(firstCode);
      cl.send(eq274);
      await cl.waitForOpcode(78);

      // Redeem coupon via `C->S 280 -> S->C 204` (`0x0053A6F1` `"UseItemCoupon"`, NOT `S->C 201`!)
      const cp280 = newC2SPacket(280);
      cp280.writeStr("TWBNB2026");
      cp280.writeStr("");
      cl.send(cp280);
      const r204 = await cl.waitForOpcode(204);
      expect(r204.readU8()).toBe(1); // 1 = "UseItemCoupon" success!
      expect(r204.readU32()).toBe(1);
      expect(r204.readVariantTime()).toBeGreaterThan(40000);
      expect(r204.readU32()).toBe(1003);
      expect(r204.readU32()).toBe(1);
      expect(r204.readU32()).toBe(30);
      expect(r204.readU32()).toBe(0);
      expect(r204.remaining).toBe(0);

      // Leave Shop via `C->S 273 [u8(1), u8(0)] -> S->C 13 [u8(0)]`
      const lv273 = newC2SPacket(273);
      lv273.writeU8(1);
      lv273.writeU8(0);
      cl.send(lv273);
      const r13Back = await cl.waitForOpcode(13);
      expect(r13Back.readU8()).toBe(0);
    } finally {
      cl.close();
      shopCl.close();
    }
  });

  test("9. Wave 3 Binary Schemas & TileInfoList Physics: Chat 21, Emotion 122, Practice 81, Push-Box 140, Bomb Kick 139, HardWall/SoftBox/Bush Raycast & Map MonsterSpawns", async () => {
    // 1. Verify Fx.idd TileInfo/TileInfoList.i16 (`899` tiles) & Map/Bula00 monsterSpawns
    expect(server.assets.tileInfos.length).toBe(899);
    expect(server.assets.getTileCollisionType(0xffffffff)).toEqual({ kind: "empty", pushable: false });
    expect(server.assets.getTileCollisionType(0)).toEqual({ kind: "soft", pushable: true }); // Tile00_Box/BoxGray!
    expect(server.assets.getTileCollisionType(1)).toEqual({ kind: "soft", pushable: false }); // Tile00_Box/BoxOrange
    expect(server.assets.getTileCollisionType(3)).toEqual({ kind: "hard", pushable: false }); // Tile00_Event/Windmill_c
    expect(server.assets.getTileCollisionType(220)).toEqual({ kind: "bush", pushable: false }); // Tile05_Passable/Plant02

    const bula00 = server.assets.getMapByStem("Bula00")!;
    expect(bula00).toBeDefined();
    expect(bula00.monsterSpawns.length).toBeGreaterThanOrEqual(4);
    expect(bula00.monsterSpawns[0]!.monsterType).toBe("OuterSoul");

    const c1 = new SimulatedBnbClient();
    const c2 = new SimulatedBnbClient();
    try {
      const loginCh = async (cl: SimulatedBnbClient, id: string) => {
        await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
        const c0 = newC2SPacket(0);
        c0.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
        c0.writeU32(server.assets.csysstrSsd.c2sHash);
        c0.writeU32(server.assets.multisvrSsd.c2sHash);
        c0.writeU32(server.assets.filterstrSsd.c2sHash);
        cl.send(c0);
        await cl.waitForOpcode(53);

        const c2Pkt = newC2SPacket(2);
        c2Pkt.writeU8(1);
        c2Pkt.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
        c2Pkt.writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
        c2Pkt.writeZeros(16);
        c2Pkt.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c2Pkt);
        const r4 = await cl.waitForOpcode(4);
        r4.readU8();
        r4.readU16();
        r4.readU8();
        r4.readU32();
        r4.readU32();
        r4.readU32();
        const uid = r4.readU32();
        const nick = r4.readStr();
        r4.readU8();
        const skey = r4.readU32();
        cl.close();

        await cl.connect("127.0.0.1", server.config.channelTcpPort);
        const c6 = newC2SPacket(6);
        c6.writeU8(1);
        c6.writeStr(nick);
        c6.writeU32(skey);
        c6.writeU32(skey);
        c6.writeU8(0);
        c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
        c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c6);
        await cl.waitForOpcode(13);
        return { uid, nick };
      };

      const u1 = await loginCh(c1, "波浪三號甲");
      const u2 = await loginCh(c2, "波浪三號乙");

      // 2. Lobby Chat (`C->S 21 -> S->C 21` single formatted `"${nick} : ${msg}"` + `u8(0)` per `0x004B070C`)
      const chatPkt = newC2SPacket(21);
      chatPkt.writeU16(0);
      chatPkt.writeU32(0);
      chatPkt.writeStr("哈囉台灣爆爆王");
      chatPkt.writeU8(0);
      c1.send(chatPkt);
      const r21 = await c2.waitForOpcode(21);
      expect(r21.readStr()).toBe(`${u1.nick} : 哈囉台灣爆爆王`);
      expect(r21.readU8()).toBe(0);
      expect(r21.remaining).toBe(0);

      // 3. Lobby Emotion Bubble (`C->S 22 -> S->C 122 [u8 slot, u32 uid, str emoCode]` per `0x004BB3AE`)
      const emoPkt = newC2SPacket(22);
      emoPkt.writeU8(0);
      emoPkt.writeStr("e0001");
      c1.send(emoPkt);
      const r122 = await c2.waitForOpcode(122);
      expect(r122.readU8()).toBe(0);
      expect(r122.readU32()).toBe(u1.uid);
      expect(r122.readStr()).toBe("e0001");

      // 4. Couple Info (`C->S 302 -> S->C 250 [u8(0)]` when single, then `[u8(1), u8(1), u8 ring, str partner, u16 days, str msg]` + `S->C 252 code=12`)
      c1.send(newC2SPacket(302));
      const r250Single = await c1.waitForOpcode(250);
      expect(r250Single.readU8()).toBe(0);
      expect(r250Single.remaining).toBe(0);

      const prop304 = newC2SPacket(304);
      prop304.writeU8(1);
      prop304.writeStr(u2.nick);
      prop304.writeStr("結婚吧！");
      c1.send(prop304);
      const r251 = await c2.waitForOpcode(251);
      expect(r251.readU8()).toBe(0); // localPlayerIdx = 0
      expect(r251.readStr()).toBe(u1.nick);

      const acc305 = newC2SPacket(305);
      acc305.writeU8(1);
      acc305.writeU8(3); // ringType = 3
      c2.send(acc305);
      const r252 = await c1.waitForOpcode(252);
      expect(r252.readU8()).toBe(0); // localPlayerIdx
      expect(r252.readU8()).toBe(12); // code == 12 (`0x005BBD3E`)!
      expect(r252.readStr()).toBe(u1.nick);
      expect(r252.readStr()).toBe(u2.nick);
      expect(r252.readU8()).toBe(3);

      c1.send(newC2SPacket(302));
      const r250Couple = await c1.waitForOpcode(250);
      expect(r250Couple.readU8()).toBe(1);
      expect(r250Couple.readU8()).toBe(1);
      expect(r250Couple.readU8()).toBe(3);
      expect(r250Couple.readStr()).toBe(u2.nick);
      expect(r250Couple.readU16()).toBe(1);
      expect(r250Couple.readStr()).toBe("永遠在一起！");
      expect(r250Couple.remaining).toBe(0);

      // 5. Practice Room (`C->S 81 -> S->C 82 + S->C 81 [u8(0), u16 dispIdx, u32 roomUid, u8(15)]`) & S->C 86 room delete
      c1.send(newC2SPacket(81));
      const r81 = await c1.waitForOpcode(81);
      expect(r81.readU8()).toBe(0); // 0 = success (`0x004C4635`)!
      const pracDispIdx = r81.readU16();
      const pracUid = r81.readU32();
      expect(r81.readU8()).toBe(15);

      c1.send(newC2SPacket(83)); // leave practice room -> S->C 86 broadcast to c2!
      await c1.waitForOpcode(13);
      const r86Del = await c2.waitForOpcode(86);
      expect(r86Del.readU16()).toBe(pracDispIdx);
      expect(r86Del.readU32()).toBe(pracUid);

      // 6. Create room on Map/Bula00 -> verify Pushable Box (`C->S 121 -> S->C 140`), `C->S 118` Bomb, `C->S 123 -> S->C 139` Kick, and HardWall/SoftBox/Bush Raycast!
      const mk = newC2SPacket(75);
      mk.writeStr("物理引擎驗證房");
      mk.writeStr("");
      mk.writeU8(0);
      mk.writeU8(8);
      for (let i = 0; i < 8; i++) mk.writeU8(0);
      c1.send(mk);
      const r82Host = await c1.waitForOpcode(82);
      const hostDispIdx = r82Host.readU16();
      const hostRoomUid = r82Host.readU32();
      await c1.waitForOpcode(79);

      // c2 joins using exact CA.exe `C->S 76 [u16 dispIdx, u32 roomUid, u8(0), u8(1), u8(0)]`
      const j76 = newC2SPacket(76);
      j76.writeU16(hostDispIdx);
      j76.writeU32(hostRoomUid);
      j76.writeU8(0);
      j76.writeU8(1);
      j76.writeU8(0);
      c2.send(j76);
      const r80 = await c2.waitForOpcode(80);
      expect(r80.readU8()).toBe(0);
      const c2Slot = r80.readU8();
      expect(r80.readU16()).toBe(hostDispIdx);

      // Host switches map to Bula00 (`C->S 87`) & starts match (`C->S 86`)
      const chMap = newC2SPacket(87);
      chMap.writeU16(bula00.mapId);
      chMap.writeU32(0);
      c1.send(chMap);
      await c1.waitForOpcode(109);

      const rdy = newC2SPacket(90);
      rdy.writeU8((c2Slot << 4) | 1);
      c2.send(rdy);
      await c2.waitForOpcode(104);

      const st = newC2SPacket(86);
      st.writeU8(1);
      st.writeU32(0);
      c1.send(st);
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);

      const activeRoom = server.world.roomsByChannel.get(1)!.get(hostDispIdx + 1)!;
      const match = activeRoom.match!;
      expect(match.monsters.size).toBe(bula00.monsterSpawns.length);

      // Set up a controlled 5-tile strip around (5, 5):
      // - (5, 3): Pushable BoxGray (`0`), pushed UP to (5, 2) via `C->S 121 -> S->C 140`!
      // - (4, 5): Hard Wall (`3` = Windmill_c) -> must survive bomb & block flame to (3, 5)!
      // - (6, 5): Soft BoxOrange (`1`) -> must break to `0xFFFFFFFF` & stop flame before (7, 5)!
      // - (5, 6): Passable Bush (`220` = Plant02) -> must burn to `0xFFFFFFFF` AND let flame trap c2 at (5, 7)!
      for (let y = 1; y <= 8; y++) {
        for (let x = 2; x <= 8; x++) {
          match.blockGrid[y * match.width + x] = 0xffffffff;
        }
      }
      match.blockGrid[3 * match.width + 5] = 0; // BoxGray (`pushable = true`)
      match.blockGrid[5 * match.width + 4] = 3; // Hard Wall (`tileType = 1`)
      match.blockGrid[5 * match.width + 6] = 1; // Soft BoxOrange (`tileType = 2`)
      match.blockGrid[6 * match.width + 5] = 220; // Passable Bush (`tileType = 3`)

      // Push BoxGray at (rowY=3, colX=5) UP (`dir=0`, `flag=0x40`) -> lands at (rowY=2, colX=5)!
      const push121 = newC2SPacket(121);
      push121.writeU8(0x40 | 0); // dir=0 (Up), flag=1
      push121.writeU8(3); // srcRowY
      push121.writeU8(5); // srcColX
      c1.send(push121);
      const r140 = await c2.waitForOpcode(140);
      expect(r140.readU8()).toBe(0); // pusherSlot
      expect(r140.readU8()).toBe(3); // srcRowY
      expect(r140.readU8()).toBe(5); // srcColX
      expect(r140.readU8()).toBe(2); // dstRowY
      expect(r140.readU8()).toBe(5); // dstColX
      expect(r140.readU8()).toBe(1); // flag
      expect(match.blockGrid[3 * match.width + 5]).toBe(0xffffffff);
      expect(match.blockGrid[2 * match.width + 5]).toBe(0);

      // Place a bomb via `C->S 118 subOp=1` at (rowY=1, colX=2), then Kick it RIGHT (`dir=3`) via `C->S 123 -> S->C 139`!
      const b118 = newC2SPacket(118);
      b118.writeU8(0); // slotIdx
      b118.writeU8(1); // subOp = 1 (normal bomb)
      b118.writeU8(1); // rowY = 1
      b118.writeU8(2); // colX = 2
      b118.writeU8(2); // power
      b118.writeU8(0); // flags
      c1.send(b118);
      await c2.waitForOpcode(138);

      const kick123 = newC2SPacket(123);
      kick123.writeU8(1); // rowY = 1
      kick123.writeU8(2); // colX = 2
      kick123.writeU8((0 << 4) | 3); // slotIdx=0, dir=3 (Right)
      c1.send(kick123);
      const r139 = await c2.waitForOpcode(139);
      const tag139 = r139.readU8();
      expect((tag139 >>> 4) & 0x0f).toBe(1); // action = 1
      expect(tag139 & 0x0f).toBe(0); // slotIdx = 0
      r139.readU16(); // bombUid
      expect(r139.readU8()).toBeGreaterThan(2); // slid right!

      // Position c2 behind the Passable Bush at (colX=5, rowY=7) and detonate a 100ms power-3 bomb (`C->S 118 subOp=3`) at (colX=5, rowY=5)!
      const rt2 = match.players.get(c2Slot)!;
      rt2.pixelX = 5 * 40 + 20;
      rt2.pixelY = 7 * 40 + 20;

      const fuseBomb = newC2SPacket(118);
      fuseBomb.writeU8(0); // slotIdx
      fuseBomb.writeU8(3); // subOp = 3 (custom fuse)
      fuseBomb.writeU8(3 | 0x20); // power = 3
      fuseBomb.writeU8(0);
      fuseBomb.writeU8(0);
      fuseBomb.writeU8(0);
      fuseBomb.writeU16(100); // 100ms fuse!
      fuseBomb.writeU8(5); // rowY = 5
      fuseBomb.writeU8(5); // colX = 5
      c1.send(fuseBomb);
      await c2.waitForOpcode(138);

      const trap144 = await c2.waitForOpcode(144, 1500);
      expect((trap144.readU8() >>> 4) & 0x0f).toBe(0x2); // c2 trapped behind burnt bush!
      expect(match.blockGrid[5 * match.width + 4]).toBe(3); // Hard Wall survived!
      expect(match.blockGrid[5 * match.width + 6]).toBe(0xffffffff); // Soft BoxOrange broke!
      expect(match.blockGrid[6 * match.width + 5]).toBe(0xffffffff); // Passable Bush burned away!
    } finally {
      c1.close();
      c2.close();
    }
  });

  test("10. Wave 4 CPrepareStage Exact Schemas (102/105/107/114/115/121/231/103/99), Whisper (20->23/24), FindUser (16->71), Buddy (72/66), Messenger Mail (297..300) & PvE Boss Bonus (120)", async () => {
    const c1 = new SimulatedBnbClient();
    const c2 = new SimulatedBnbClient();
    try {
      const loginCh = async (cl: SimulatedBnbClient, id: string) => {
        await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
        const c0 = newC2SPacket(0);
        c0.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
        c0.writeU32(server.assets.csysstrSsd.c2sHash);
        c0.writeU32(server.assets.multisvrSsd.c2sHash);
        c0.writeU32(server.assets.filterstrSsd.c2sHash);
        cl.send(c0);
        await cl.waitForOpcode(53);

        const c2Pkt = newC2SPacket(2);
        c2Pkt.writeU8(1);
        c2Pkt.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
        c2Pkt.writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
        c2Pkt.writeZeros(16);
        c2Pkt.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c2Pkt);
        const r4 = await cl.waitForOpcode(4);
        r4.readU8();
        r4.readU16();
        r4.readU8();
        r4.readU32();
        r4.readU32();
        r4.readU32();
        const uid = r4.readU32();
        const nick = r4.readStr();
        r4.readU8();
        const skey = r4.readU32();
        cl.close();

        await cl.connect("127.0.0.1", server.config.channelTcpPort);
        const c6 = newC2SPacket(6);
        c6.writeU8(1);
        c6.writeStr(nick);
        c6.writeU32(skey);
        c6.writeU32(skey);
        c6.writeU8(0);
        c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
        c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c6);
        await cl.waitForOpcode(13);
        return { uid, nick };
      };

      const u1 = await loginCh(c1, "波浪四號甲");
      const u2 = await loginCh(c2, "波浪四號乙");

      // 1. Direct Whisper (`C->S 20 -> S->C 23` online & `S->C 24 [u8(0), str]` offline)
      const wOnline = newC2SPacket(20);
      wOnline.writeStr(u2.nick);
      wOnline.writeStr("嗨！我們去打布拉怪！");
      c1.send(wOnline);
      const r23 = await c2.waitForOpcode(23);
      expect(r23.readStr()).toBe(`${u1.nick} : 嗨！我們去打布拉怪！`);
      expect(r23.remaining).toBe(0);

      const wOffline = newC2SPacket(20);
      wOffline.writeStr("不存在的玩家999");
      wOffline.writeStr("測試離線密語");
      c1.send(wOffline);
      const r24 = await c1.waitForOpcode(24);
      expect(r24.readU8()).toBe(0);
      expect(r24.readStr()).toBe("不存在的玩家999");

      // 2. Find User (`C->S 16 -> S->C 71` `0x004ACB63`: registered in Lobby `roomState == -1` & unregistered `[u8(0)]`)
      const findOnline = newC2SPacket(16);
      findOnline.writeStr(u2.nick);
      c1.send(findOnline);
      const r71Ok = await c1.waitForOpcode(71);
      expect(r71Ok.readU8()).toBe(1);
      expect(r71Ok.readStr()).toBe(u2.nick);
      expect(r71Ok.readU8()).toBe(10); // state = 10 (Channel)
      expect(r71Ok.readU32()).toBe(0);
      expect(r71Ok.readStr().length).toBeGreaterThan(0);
      expect(r71Ok.readI16()).toBe(-1); // -1 = UsingChannelWaitRoom
      expect(r71Ok.readStr()).toBe("");

      const findNone = newC2SPacket(16);
      findNone.writeStr("查無此人XYZ");
      c1.send(findNone);
      const r71None = await c1.waitForOpcode(71);
      expect(r71None.readU8()).toBe(0);
      expect(r71None.remaining).toBe(0);

      // 3. Friends / Buddy Roster (`C->S 72 -> S->C 66` add & remove, `C->S 66 -> S->C 66`)
      c1.clearOpcode(66);
      const addFr = newC2SPacket(72);
      addFr.writeU8(0); // add
      addFr.writeU8(0);
      addFr.writeStr(u2.nick);
      c1.send(addFr);
      const r66Added = await c1.waitForOpcode(66);
      expect(r66Added.readU16()).toBe(0); // pageIdx = 0
      expect(r66Added.readU8()).toBe(1); // 1 friend!
      expect(r66Added.readStr()).toBe(u2.nick);

      const q66 = newC2SPacket(66);
      q66.writeStr("群組0");
      q66.writeU8(0);
      c1.send(q66);
      const r66Query = await c1.waitForOpcode(66);
      expect(r66Query.readU16()).toBe(0);
      expect(r66Query.readU8()).toBe(1);

      // 4. Messenger Mailbox (`C->S 297 -> S->C 242 [10]` + receiver `S->C 246 [1]`, `C->S 298 -> S->C 243`, `C->S 299 -> S->C 244`, `C->S 300 -> S->C 245`)
      c2.clearOpcode(246);
      const sendMail = newC2SPacket(297);
      sendMail.writeStr(u1.nick);
      sendMail.writeStr(u2.nick);
      sendMail.writeStr("這是來自台灣爆爆王信箱的測試信件！");
      c1.send(sendMail);
      const r242 = await c1.waitForOpcode(242);
      expect(r242.readU8()).toBe(10); // 10 = Mail Sent Success!
      const r246 = await c2.waitForOpcode(246);
      expect(r246.readU8()).toBe(1); // "NM/Dlg_NM-ListBt_MailNew"

      const fetchInbox = newC2SPacket(298);
      fetchInbox.writeStr(u2.nick);
      fetchInbox.writeU8(0);
      c2.send(fetchInbox);
      const r243 = await c2.waitForOpcode(243);
      expect(r243.readU8()).toBe(15); // sub_op = 15
      expect(r243.readU8()).toBe(1); // 1 mail
      const mailId = r243.readU32();
      expect(mailId).toBeGreaterThan(0);
      expect(r243.readStr()).toBe(u1.nick);
      expect(r243.readStr()).toBe("這是來自台灣爆爆王信箱的測試信件！");
      expect(r243.readU16()).toBeGreaterThanOrEqual(1); // month
      expect(r243.readU16()).toBeGreaterThanOrEqual(1); // day
      r243.readU16(); // hour
      r243.readU16(); // minute
      expect(r243.readU8()).toBe(0); // unread before fetch!

      const delMail = newC2SPacket(299);
      delMail.writeStr(u2.nick);
      delMail.writeU32(mailId);
      c2.send(delMail);
      expect((await c2.waitForOpcode(244)).readU8()).toBe(0);

      const clearAllMails = newC2SPacket(300);
      clearAllMails.writeStr(u2.nick);
      c2.send(clearAllMails);
      expect((await c2.waitForOpcode(245)).readU8()).toBe(0);

      // 5. MyRoom Default Bomber (`C->S 103 -> S->C 198 [u32 bomberId, u8(0)]`) & Open Consumable (`C->S 286`)
      const setBomber = newC2SPacket(103);
      setBomber.writeU8(0);
      setBomber.writeU8(3); // Dao/Cappi
      c1.send(setBomber);
      const r198 = await c1.waitForOpcode(198);
      expect(r198.readU32()).toBe(3);
      expect(r198.readU8()).toBe(0);
      expect(r198.remaining).toBe(0);

      const gifted = server.db.grantUserItem(u1.uid, 20, "giftbox01", 1, 0, "禮盒", 0);
      const lucciBeforeBox = server.db.getAccountByUid(u1.uid)!.lucci;
      c1.clearOpcode(197);
      const openBox = newC2SPacket(286);
      openBox.writeU32(gifted.itemUid);
      c1.send(openBox);
      await c1.waitForOpcode(197);
      expect(server.db.getAccountByUid(u1.uid)!.lucci).toBe(lucciBeforeBox + 1000);

      // 6. CPrepareStage Exact Binary Schemas (`S->C 114` Title, `S->C 102` CSlotAccessoryPacket, `S->C 105` high-nibble + `0xF0`, `S->C 107` Ready, `C->S 94/97 -> S->C 114/231`, `C->S 95 -> S->C 115`, `C->S 99 -> S->C 78 + S->C 121` shopItemId, `C->S 91 -> S->C 103 + S->C 99 [11]`)
      c1.clearOpcode(114);
      c1.clearOpcode(102);
      const cr75 = newC2SPacket(75);
      cr75.writeStr("第四波備戰室驗證");
      cr75.writeStr("");
      cr75.writeU8(3); // PvE Co-op Monster Mode!
      cr75.writeU8(8);
      for (let i = 0; i < 8; i++) cr75.writeU8(0);
      c1.send(cr75);
      const r79 = await c1.waitForOpcode(79);
      expect(r79.readU8()).toBe(0);
      const dispIdx = r79.readU16();
      const r114Init = await c1.waitForOpcode(114);
      expect(r114Init.readStr()).toBe("第四波備戰室驗證");

      // Verify S->C 102 includes full CSlotAccessoryPacket tail (`>= 45` total bytes)
      const r102Host = await c1.waitForOpcode(102);
      expect(r102Host.remaining).toBeGreaterThanOrEqual(45);

      // Player 2 joins Room (`C->S 76 -> S->C 80` + `S->C 114`)
      c2.clearOpcode(114);
      const jn76 = newC2SPacket(76);
      jn76.writeU16(dispIdx);
      jn76.writeU32(0);
      jn76.writeU8(0);
      jn76.writeU8(1);
      jn76.writeU8(2);
      c2.send(jn76);
      const r80 = await c2.waitForOpcode(80);
      expect(r80.readU8()).toBe(0);
      const c2Slot = r80.readU8();
      expect(c2Slot).toBe(1);
      expect((await c2.waitForOpcode(114)).readStr()).toBe("第四波備戰室驗證");

      // Player 2 changes Team Color (`C->S 88 -> S->C 105 [u8 ((slot<<4)|team), u8 ready, u8(0xF0)]`)
      const chgTeam = newC2SPacket(88);
      chgTeam.writeU8((0 << 4) | 1); // localIdx=0, team=1 (same team for PvE co-op!)
      c2.send(chgTeam);
      const r105 = await c1.waitForOpcode(105);
      const b105 = r105.readU8();
      expect((b105 >>> 4) & 0x0f).toBe(c2Slot); // HIGH nibble is slotIdx = 1!
      expect(b105 & 0x0f).toBe(1); // LOW nibble is team = 1!
      expect(r105.readU8()).toBe(0); // ready = 0
      expect(r105.readU8()).toBe(0xf0); // 0xF0 = no 2nd swapped slot!

      // Host edits Room Title (`C->S 94 -> S->C 114`) and Room Password (`C->S 97 -> S->C 231 [1]`)
      c2.clearOpcode(114);
      const editTitle = newC2SPacket(94);
      editTitle.writeStr("布拉怪討伐戰");
      c1.send(editTitle);
      expect((await c2.waitForOpcode(114)).readStr()).toBe("布拉怪討伐戰");

      const editPw = newC2SPacket(97);
      editPw.writeStr("7788");
      c1.send(editPw);
      expect((await c1.waitForOpcode(231)).readU8()).toBe(1);

      // Practice AI Bot Slot (`C->S 95 -> S->C 115`)
      const botCfg = newC2SPacket(95);
      botCfg.writeU8(3); // slot 3
      botCfg.writeU8(1); // enabled
      botCfg.writeU8(2); // team 2
      botCfg.writeU16(501);
      c1.send(botCfg);
      const r115 = await c2.waitForOpcode(115);
      expect(r115.readU8()).toBe(3);
      expect(r115.readU8()).toBe(1);
      expect(r115.readU8()).toBe(2);
      r115.readU8(); // bomberId
      expect(r115.readU16()).toBe(501);
      expect(r115.readU8()).toBe(1);

      // Equip Avatar inside Room (`C->S 99 -> S->C 78` + `S->C 121` with valid `fxstock.ini` `shopItemId`, NO `S->C 99` kick!)
      const catalogFirst = server.db.getShopCatalog()[0]!;
      const avatarItem = server.db.grantUserItem(u2.uid, 4, catalogFirst.itemCode, 1, 0, "頭飾", 0);
      const eq99 = newC2SPacket(99);
      eq99.writeU8(0); // localSlot
      eq99.writeU16(1); // 1 item
      eq99.writeU32(avatarItem.itemUid);
      eq99.writeU32(catalogFirst.shopItemId);
      eq99.writeU32(4); // slotCategory = 4
      c2.send(eq99);
      const r78 = await c2.waitForOpcode(78);
      expect(r78.readU32()).toBe(1);
      expect(r78.readU8()).toBe(3); // 0-based slot index (4 - 1 = 3)
      expect(r78.readU32()).toBe(avatarItem.itemUid);
      expect(r78.readStr()).toBe(catalogFirst.itemCode);

      const r121 = await c1.waitForOpcode(121);
      expect(r121.readU8()).toBe(c2Slot);
      expect(r121.readU16()).toBe(1);
      expect(r121.readU32()).toBe(4); // slotCategory
      expect(r121.readU32()).toBe(avatarItem.itemUid);
      expect(r121.readU32()).toBe(server.assets.resolveShopItemId(catalogFirst.itemCode)); // valid shopItemId > 0!

      // Player 2 toggles Ready (`C->S 90 -> S->C 107 [((slotIdx<<4)|1)]`)
      const rdy90 = newC2SPacket(90);
      rdy90.writeU8((0 << 4) | 1);
      c2.send(rdy90);
      const r107 = await c1.waitForOpcode(107);
      expect(r107.readU8()).toBe((c2Slot << 4) | 1);

      // Host kicks Player 2 (`C->S 91 [u32 targetUid, u8(0)]` -> c1 gets `S->C 103` reason=1, c2 gets `S->C 99 [11]` + `S->C 13` Lobby!)
      c2.clearOpcode(13);
      const kick91 = newC2SPacket(91);
      kick91.writeU32(u2.uid);
      kick91.writeU8(0);
      c1.send(kick91);
      const r103 = await c1.waitForOpcode(103);
      expect(r103.readU8()).toBe(c2Slot);
      expect(r103.readU32()).toBe(u1.uid);
      expect(r103.readU8()).toBe(1); // 1 = BannedBySuperChief!
      expect((await c2.waitForOpcode(99)).readU16()).toBe(11); // Stage 11 Lobby!
      await c2.waitForOpcode(13);

      // 7. PvE Monster Kill Bonus (`S->C 120` case 8 `"BossKillLucciBonus"` + Stage Clear `S->C 160` + `S->C 148`)
      const bula00 = server.assets.getMapByStem("Bula00")!;
      const setMap87 = newC2SPacket(87);
      setMap87.writeU16(bula00.mapId);
      setMap87.writeU32(0);
      c1.send(setMap87);
      await c1.waitForOpcode(109);

      // Solo start PvE match (`C->S 93 -> S->C 113`)
      c1.send(newC2SPacket(93));
      await c1.waitForOpcode(113);
      c1.send(newC2SPacket(108));
      await c1.waitForOpcode(135);

      const pveRoom = server.world.roomsByChannel.get(1)!.get(dispIdx + 1)!;
      const pveMatch = pveRoom.match!;
      expect(pveMatch.monsters.size).toBeGreaterThan(0);

      // Move all monsters except 1 out of the way (mark dead), place the final Boss monster at (4, 3) with 1 HP, and detonate a 80ms bomb at (3, 3)!
      const monArr = [...pveMatch.monsters.values()];
      for (let i = 1; i < monArr.length; i++) {
        monArr[i]!.alive = false;
      }
      const bossMon = monArr[0]!;
      bossMon.npcCode = "BossBula";
      bossMon.tileX = 4;
      bossMon.tileY = 3;
      bossMon.hp = 1;
      pveMatch.blockGrid[3 * pveMatch.width + 3] = 0xffffffff;
      pveMatch.blockGrid[3 * pveMatch.width + 4] = 0xffffffff;

      const bossBomb = newC2SPacket(118);
      bossBomb.writeU8(0);
      bossBomb.writeU8(3); // custom fuse
      bossBomb.writeU8(2 | 0x20);
      bossBomb.writeU8(0);
      bossBomb.writeU8(0);
      bossBomb.writeU8(0);
      bossBomb.writeU16(80);
      bossBomb.writeU8(3); // rowY = 3
      bossBomb.writeU8(3); // colX = 3
      c1.send(bossBomb);
      await c1.waitForOpcode(138);

      const r120 = await c1.waitForOpcode(120, 1500);
      expect(r120.readU8()).toBe(8); // case 8 = BossKillLucciBonus!
      expect(r120.readU16()).toBe(500);
      expect(r120.readU8()).toBe(0); // killerSlotIdx = 0
      expect(r120.readStr()).toBe("BossBula");

      await c1.waitForOpcode(160, 1500); // Stage Clear!
      await c1.waitForOpcode(148, 1500); // Match Result!
    } finally {
      c1.close();
      c2.close();
    }
  });

  test("11. Wave 5 CExchangeStage 1-on-1 Item/Lucci Trade (70->73->101->100->127[14] + 5% Tax) & CGameStage Mount Shield (142), CGODart Bomb-Pierce (124->145), Rebirth (125->156/157) & CGONpcAttackMon (115/116)", async () => {
    const c1 = new SimulatedBnbClient();
    const c2 = new SimulatedBnbClient();

    try {
      const loginCh = async (cl: SimulatedBnbClient, id: string) => {
        await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
        const c2Pkt = newC2SPacket(2);
        c2Pkt.writeU8(1);
        c2Pkt.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
        c2Pkt.writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
        c2Pkt.writeZeros(16);
        c2Pkt.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c2Pkt);
        const r4 = await cl.waitForOpcode(4);
        r4.readU8();
        r4.readU16();
        r4.readU8();
        r4.readU32();
        r4.readU32();
        r4.readU32();
        const uid = r4.readU32();
        const nick = r4.readStr();
        r4.readU8();
        const skey = r4.readU32();
        cl.close();

        await cl.connect("127.0.0.1", server.config.channelTcpPort);
        const c6 = newC2SPacket(6);
        c6.writeU8(1);
        c6.writeStr(nick);
        c6.writeU32(skey);
        c6.writeU32(skey);
        c6.writeU8(0);
        c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
        c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c6);
        await cl.waitForOpcode(13);
        return { uid, nick };
      };

      const u1 = await loginCh(c1, "波浪五號甲");
      const u2 = await loginCh(c2, "波浪五號乙");

      // Grant each trader a unique avatar item to swap
      const itemFromA = server.db.grantUserItem(u1.uid, 1, "h0001", 1, 0, "甲方水球帽", 0);
      const itemFromB = server.db.grantUserItem(u2.uid, 2, "c0001", 1, 0, "乙方戰鬥服", 0);
      const startLucciA = server.db.getAccountByUid(u1.uid)!.lucci;
      const startLucciB = server.db.getAccountByUid(u2.uid)!.lucci;

      // 1A. Trade Invite to offline user -> `S->C 73 [u8(5), str]` `"AskExNoUser"`
      const invOffline = newC2SPacket(70);
      invOffline.writeU8(0);
      invOffline.writeStr("不存在的交易對象");
      c1.send(invOffline);
      const r73NoUser = await c1.waitForOpcode(73);
      expect(r73NoUser.readU8()).toBe(5);
      expect(r73NoUser.readStr()).toBe("不存在的交易對象");

      // 1B. Trade Invite Decline flow (`C->S 70 [0] -> S->C 73 [0]` -> `C->S 70 [2] -> S->C 73 [2]`)
      const invDecline = newC2SPacket(70);
      invDecline.writeU8(0);
      invDecline.writeStr(u2.nick);
      c1.send(invDecline);
      const r73Ask1 = await c2.waitForOpcode(73);
      expect(r73Ask1.readU8()).toBe(0);
      expect(r73Ask1.readStr()).toBe(u1.nick);
      expect(r73Ask1.readU8()).toBe(0);

      const decPkt = newC2SPacket(70);
      decPkt.writeU8(2);
      decPkt.writeStr(u1.nick);
      c2.send(decPkt);
      const r73No = await c1.waitForOpcode(73);
      expect(r73No.readU8()).toBe(2);
      expect(r73No.readStr()).toBe(u2.nick);

      // 1C. Trade Invite Accept -> Enter `CExchangeStage` (`S->C 73 [3, roomNo, roomUid]` + `S->C 102` + `S->C 127 [12]`)
      c1.clearOpcode(102);
      c2.clearOpcode(102);
      c1.clearOpcode(127);
      c2.clearOpcode(127);

      const invAccept = newC2SPacket(70);
      invAccept.writeU8(0);
      invAccept.writeStr(u2.nick);
      c1.send(invAccept);
      const r73Ask2 = await c2.waitForOpcode(73);
      expect(r73Ask2.readU8()).toBe(0);

      const accPkt = newC2SPacket(70);
      accPkt.writeU8(1);
      accPkt.writeStr(u1.nick);
      c2.send(accPkt);

      // c1 receives case 1 ("AskExAnswerYes") then case 3 (enter CExchangeStage)
      const r73Yes = await c1.waitForOpcode(73);
      expect(r73Yes.readU8()).toBe(1);
      expect(r73Yes.readStr()).toBe(u2.nick);

      const r73Enter1 = await c1.waitForOpcode(73);
      expect(r73Enter1.readU8()).toBe(3);
      const exRoomNo = r73Enter1.readU16();
      const exRoomUid = r73Enter1.readU32();
      expect(exRoomNo).toBeGreaterThanOrEqual(1);

      const r73Enter2 = await c2.waitForOpcode(73);
      expect(r73Enter2.readU8()).toBe(3);
      expect(r73Enter2.readU16()).toBe(exRoomNo);
      expect(r73Enter2.readU32()).toBe(exRoomUid);

      expect((await c1.waitForOpcode(127)).readU8()).toBe(12); // "ExJoined"
      expect((await c2.waitForOpcode(127)).readU8()).toBe(12); // "ExJoined"

      // 1D. Security Unlock (`C->S 101 -> S->C 130 [1]` + `S->C 127 [1, nick]`)
      c1.clearOpcode(127);
      c2.clearOpcode(127);
      const unlk1 = newC2SPacket(101);
      unlk1.writeStr("pw");
      c1.send(unlk1);
      expect((await c1.waitForOpcode(130)).readU8()).toBe(1);
      const r127Unlk = await c2.waitForOpcode(127);
      expect(r127Unlk.readU8()).toBe(1);
      expect(r127Unlk.readStr()).toBe(u1.nick);

      const unlk2 = newC2SPacket(101);
      unlk2.writeStr("pw");
      c2.send(unlk2);
      expect((await c2.waitForOpcode(130)).readU8()).toBe(1);
      await c1.waitForOpcode(127); // from unlk1
      await c1.waitForOpcode(127); // from unlk2
      c1.clearOpcode(127);
      c2.clearOpcode(127);

      // 1E. Illegal Lucci validation (`C->S 100 [3]` > balance -> `S->C 127 [17]` `"ExIllegalLucci"`)
      const badOffer = newC2SPacket(100);
      badOffer.writeU8(3);
      badOffer.writeU32(99_999_999);
      badOffer.writeU8(0);
      c1.send(badOffer);
      expect((await c1.waitForOpcode(127)).readU8()).toBe(17);

      // 1F. Set real Trade Offers (`u1`: 10,000 Lucci + itemFromA; `u2`: 4,000 Lucci + itemFromB)
      c1.clearOpcode(128);
      c2.clearOpcode(128);
      c1.clearOpcode(126);
      c2.clearOpcode(126);

      const off1 = newC2SPacket(100);
      off1.writeU8(3);
      off1.writeU32(10000);
      off1.writeU8(1);
      off1.writeU32(itemFromA.itemUid);
      off1.writeZeros(16);
      c1.send(off1);

      const r128FromA = await c2.waitForOpcode(128);
      expect(r128FromA.readU8()).toBe(0); // slot 0
      expect(r128FromA.readU32()).toBe(10000);
      expect(r128FromA.readU8()).toBe(1);
      expect(r128FromA.readU32()).toBe(itemFromA.itemUid);
      const r126FromA = await c2.waitForOpcode(126);
      expect(r126FromA.readU8()).toBe(0);
      expect(r126FromA.readU8()).toBe(4); // "ExConfirm"
      expect(r126FromA.readStr()).toBe(u1.nick);

      c1.clearOpcode(128);
      c1.clearOpcode(126);
      const off2 = newC2SPacket(100);
      off2.writeU8(3);
      off2.writeU32(4000);
      off2.writeU8(1);
      off2.writeU32(itemFromB.itemUid);
      off2.writeZeros(16);
      c2.send(off2);

      const r128FromB = await c1.waitForOpcode(128);
      expect(r128FromB.readU8()).toBe(1); // slot 1
      expect(r128FromB.readU32()).toBe(4000);
      expect(r128FromB.readU8()).toBe(1);
      expect(r128FromB.readU32()).toBe(itemFromB.itemUid);
      await c1.waitForOpcode(126);

      // 1G. Dual Final Confirmation (`C->S 100 [2]` -> Atomic SQLite Swap + 5% Lucci Tax `S->C 127 [14]`)
      c1.clearOpcode(127);
      c2.clearOpcode(127);
      const conf1 = newC2SPacket(100);
      conf1.writeU8(2);
      c1.send(conf1);
      expect((await c1.waitForOpcode(127)).readU8()).toBe(9); // "ExWaitExchange"
      const r127PartnerPressed = await c2.waitForOpcode(127);
      expect(r127PartnerPressed.readU8()).toBe(8); // "ExExchangePressed"
      expect(r127PartnerPressed.readStr()).toBe(u1.nick);

      const conf2 = newC2SPacket(100);
      conf2.writeU8(2);
      c2.send(conf2);

      const rDone1 = await c1.waitForOpcode(127);
      expect(rDone1.readU8()).toBe(14); // "ExLucciTax"
      expect(rDone1.readStr()).toBe(u2.nick);
      expect(rDone1.readU32()).toBe(3800); // 4000 - 5% (200)
      expect(rDone1.readU32()).toBe(200);

      const rDone2 = await c2.waitForOpcode(127);
      expect(rDone2.readU8()).toBe(14);
      expect(rDone2.readStr()).toBe(u1.nick);
      expect(rDone2.readU32()).toBe(9500); // 10000 - 5% (500)
      expect(rDone2.readU32()).toBe(500);

      // Verify atomic SQLite ownership swap, Lucci balance with 5% tax, and GM `/api/status` `recentTrades`!
      const afterAcctA = server.db.getAccountByUid(u1.uid)!;
      const afterAcctB = server.db.getAccountByUid(u2.uid)!;
      expect(afterAcctA.lucci).toBe(startLucciA - 10000 + 3800);
      expect(afterAcctB.lucci).toBe(startLucciB - 4000 + 9500);
      expect(server.db.getUserItems(u1.uid).some((x) => x.itemUid === itemFromB.itemUid)).toBe(true);
      expect(server.db.getUserItems(u2.uid).some((x) => x.itemUid === itemFromA.itemUid)).toBe(true);

      const statusRes = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/status`);
      const statusJson = (await statusRes.json()) as { recentTrades: Array<{ traderANick: string; taxLucci: number }> };
      expect(statusJson.recentTrades.length).toBeGreaterThanOrEqual(1);
      expect(statusJson.recentTrades[0]!.traderANick).toBe(u1.nick);
      expect(statusJson.recentTrades[0]!.taxLucci).toBe(700); // 500 + 200

      // 1H. Exit `CExchangeStage` (`C->S 106 -> S->C 99 [11]` + partner receives `S->C 127 [11]` `"ExLeaved"`)
      c1.clearOpcode(99);
      c2.clearOpcode(127);
      c1.send(newC2SPacket(106));
      expect((await c1.waitForOpcode(99)).readU16()).toBe(11);
      expect((await c2.waitForOpcode(127)).readU8()).toBe(11); // "ExLeaved"
      c2.clearOpcode(99);
      c2.send(newC2SPacket(106));
      expect((await c2.waitForOpcode(99)).readU16()).toBe(11);

      // ======================================================================
      // 2. Wave 5 CGameStage Mechanics: Rebirth Mode (`gameMode = 1`),
      //    In-Game Emotion (`122`), Mount Shield (`142`), & CGODart (`124 -> 145`)
      // ======================================================================
      c1.clearOpcode(79);
      c2.clearOpcode(82);
      const createRebirth = newC2SPacket(75);
      createRebirth.writeStr("波浪五復活飛鏢坐騎房");
      createRebirth.writeStr("");
      createRebirth.writeU8(1); // gameMode = 1 (Rebirth 復活戰!)
      createRebirth.writeU8(8);
      for (let i = 0; i < 8; i++) createRebirth.writeU8(0);
      c1.send(createRebirth);
      expect((await c1.waitForOpcode(79)).readU8()).toBe(0);

      const rbCard = await c2.waitForOpcode(82);
      const rbDispIdx = rbCard.readU16();
      const rbRoomUid = rbCard.readU32();

      c2.clearOpcode(80);
      const joinRb = newC2SPacket(76);
      joinRb.writeU16(rbDispIdx);
      joinRb.writeU32(rbRoomUid);
      joinRb.writeU8(0);
      c2.send(joinRb);
      expect((await c2.waitForOpcode(80)).readU8()).toBe(0);

      // Ready u2 & Start Rebirth Match
      c2.send(newC2SPacket(90));
      await c1.waitForOpcode(107);
      c1.send(newC2SPacket(93));
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);
      c1.send(newC2SPacket(108));
      c2.send(newC2SPacket(108));
      await c1.waitForOpcode(135);
      await c2.waitForOpcode(135);

      const rbRoom = server.world.roomsByChannel.get(1)!.get(rbDispIdx + 1)!;
      const rbMatch = rbRoom.match!;

      // Clear row y=2 so darts & flames travel unobstructed
      for (let x = 1; x <= 8; x++) {
        rbMatch.blockGrid[2 * rbMatch.width + x] = 0xffffffff;
      }
      const rt0 = rbMatch.players.get(0)!;
      const rt1 = rbMatch.players.get(1)!;
      rt0.pixelX = 5 * 40 + 20;
      rt0.pixelY = 2 * 40 + 20;
      rt1.pixelX = 8 * 40 + 20;
      rt1.pixelY = 5 * 40 + 20;

      // 2A. In-Game Emotion Bubble (`C->S 122 -> S->C 122 [u8 slot, u32 uid, str emoCode]`)
      c2.clearOpcode(122);
      const emoGame = newC2SPacket(122);
      emoGame.writeU8(0);
      emoGame.writeStr("/hi");
      c1.send(emoGame);
      const r122Game = await c2.waitForOpcode(122);
      expect(r122Game.readU8()).toBe(0);
      expect(r122Game.readU32()).toBe(u1.uid);
      expect(r122Game.readStr()).toBe("/hi");

      // 2B. Mount Pickup (`C->S 141` itemTypeId=6 Owl -> `S->C 142` + `rt0.mountType === 1`)
      c2.clearOpcode(142);
      c2.clearOpcode(141);
      const pickOwl = newC2SPacket(141);
      pickOwl.writeU8(0); // slot 0
      pickOwl.writeU8(2 * rbMatch.width + 5); // cell (5, 2)
      pickOwl.writeU8(6); // 6 = Owl Mount!
      c1.send(pickOwl);
      const r142Mount = await c2.waitForOpcode(142);
      expect(r142Mount.readU8()).toBe(0);
      expect(r142Mount.readU8()).toBe(5);
      expect(r142Mount.readU8()).toBe(2);
      await c2.waitForOpcode(141);
      expect(rt0.mountType).toBe(1);

      // 2C. Place long-fuse bomb at (4, 2), then throw `CGODart` (`C->S 124`) from (1, 2) pointing Right (`dir=3`)!
      //     The flying dart (`S->C 145`) pierces & immediately detonates the bomb at (4, 2);
      //     `rt0` at (5, 2) is hit by the blast, and Owl Mount SHIELDS `rt0` (`S->C 142` dismount, NOT trapped)!
      c1.clearOpcode(145);
      c2.clearOpcode(142);
      const bPlace = newC2SPacket(107);
      bPlace.writeU8(0);
      bPlace.writeU32(u1.uid);
      bPlace.writeU8(4); // colX = 4
      bPlace.writeU8(2); // rowY = 2
      bPlace.writeU8(3); // power = 3 -> reaches (5, 2)!
      bPlace.writeU8(0);
      c1.send(bPlace);
      await c1.waitForOpcode(138);
      expect(rbMatch.bombs.size).toBe(1);

      const throwDart = newC2SPacket(124);
      throwDart.writeU16(1 * 40 + 20); // start (1, 2)
      throwDart.writeU16(2 * 40 + 20);
      throwDart.writeU8(3); // dir = 3 (Right -> hits (4, 2)!)
      throwDart.writeU16(0); // ownerSlot = 0
      c1.send(throwDart);

      const r145 = await c1.waitForOpcode(145);
      expect(r145.readU8()).toBe(0);
      expect(r145.readU16()).toBe(60);
      expect(r145.readU16()).toBe(100);
      expect(r145.readU8()).toBe(3);
      expect(r145.readU16()).toBe(0);

      // Bomb was immediately detonated by dart, and Owl Mount absorbed the blast (`S->C 142`, untrapped)!
      expect(rbMatch.bombs.size).toBe(0);
      const r142ShieldDismount = await c2.waitForOpcode(142);
      expect(r142ShieldDismount.readU8()).toBe(0);
      expect(rt0.mountType).toBe(0);
      expect(rt0.alive).toBe(true);
      expect(rt0.trapped).toBe(false);

      // 2D. Rebirth Mode Kill + Respawn (`C->S 113` sub_op=4 -> match stays open -> `C->S 125 -> S->C 156 + 157`)
      const popKill = newC2SPacket(113);
      popKill.writeU8((0x4 << 4) | 1); // slot 1 killed by slot 0
      popKill.writeU16(rt1.pixelX);
      popKill.writeU16(rt1.pixelY);
      popKill.writeU8(0); // killer = slot 0
      c2.send(popKill);
      await c1.waitForOpcode(144);
      expect(rbMatch.finished).toBe(false); // Rebirth mode continues until 5 kills!
      expect(rt0.kills).toBe(1);
      expect(rt1.alive).toBe(false);
      expect(rt1.respawnAtMs).toBeGreaterThan(0);

      c1.clearOpcode(156);
      c1.clearOpcode(157);
      const reqRespawn = newC2SPacket(125);
      reqRespawn.writeU8(10); // colX
      reqRespawn.writeU8(10); // rowY
      reqRespawn.writeU8(1); // spawnIdx
      reqRespawn.writeU8(1); // slot 1
      c2.send(reqRespawn);
      const r156 = await c1.waitForOpcode(156);
      expect(r156.readU8()).toBe(1);
      expect(r156.readU8()).toBe(1);
      expect((await c1.waitForOpcode(157)).readU8()).toBe(1);
      expect(rt1.alive).toBe(true);

      // Leave Rebirth match cleanly (`C->S 110`)
      c2.send(newC2SPacket(110));
      await c1.waitForOpcode(148, 1500);
      c1.send(newC2SPacket(150));

      // ======================================================================
      // 3. Real `CA.exe` `CGONpcAttackMon` (`C->S 115 / 116`) & 22B `CNetSyncMan` (`C->S 136`) Guard
      // ======================================================================
      const bula01 = server.assets.getMapByStem("Bula01") ?? server.assets.getMapByStem("Bula00")!;
      const chgBula = newC2SPacket(87);
      chgBula.writeU16(bula01.mapId);
      chgBula.writeU32(0);
      c1.send(chgBula);
      await c1.waitForOpcode(109);

      c1.clearOpcode(113);
      c1.clearOpcode(135);
      c1.clearOpcode(120);
      c1.clearOpcode(160);
      c1.clearOpcode(148);
      c1.send(newC2SPacket(93));
      await c1.waitForOpcode(113);
      c1.send(newC2SPacket(108));
      await c1.waitForOpcode(135);

      const monMatch = rbRoom.match!;
      const monsters = [...monMatch.monsters.values()];
      expect(monsters.length).toBeGreaterThanOrEqual(2);
      for (let i = 2; i < monsters.length; i++) monsters[i]!.alive = false;
      monsters[0]!.hp = 1;
      monsters[0]!.npcCode = "MobBulaA";
      monsters[1]!.hp = 1;
      monsters[1]!.npcCode = "BossBulaKing";

      // 22-byte `C->S 136` (`CNetSyncMan` telemetry) must NOT damage `monsters[0]`!
      const netTelemetry = newC2SPacket(136);
      netTelemetry.writeU16(monsters[0]!.monsterUid);
      netTelemetry.writeZeros(20);
      c1.send(netTelemetry);
      await Bun.sleep(25);
      expect(monsters[0]!.alive).toBe(true);

      // TCP-level regression: a high-bit alias for our own slot must not
      // cause damage, nor may a client-shaped 117 script event. Ownership
      // of an actual other-player slot is covered separately by router tests.
      const ownSlot = rbRoom.slots.find(slot => slot.user?.uid === u1.uid)!;
      expect(ownSlot.slotIdx).toBe(0);
      const ownKills = monMatch.players.get(ownSlot.slotIdx)!.kills;
      const forged115 = newC2SPacket(115);
      forged115.writeU16(monsters[0]!.monsterUid).writeU16(0x10);
      c1.send(forged115);
      const alias116 = newC2SPacket(116);
      alias116.writeU8(monsters[0]!.monsterUid & 0xff).writeU16(0x10);
      c1.send(alias116);
      const script117 = newC2SPacket(117);
      script117.writeU16(monsters[0]!.monsterUid).writeU16(0).writeStr("script");
      c1.send(script117);
      // A heartbeat response confirms the server dispatched the preceding
      // TCP packets before checking state, without relying on a fixed delay.
      c1.clearOpcode(18);
      const barrier = newC2SPacket(14);
      barrier.writeU32(0x1234).writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      c1.send(barrier);
      expect((await c1.waitForOpcode(18)).readU32()).toBe(0x1234);
      expect(monsters[0]!.alive).toBe(true);
      expect(monsters[0]!.hp).toBe(1);
      expect(monMatch.players.get(ownSlot.slotIdx)!.kills).toBe(ownKills);

      // Synthetic server damage interpretation; client field meanings remain unverified.
      const atk115 = newC2SPacket(115);
      atk115.writeU16(monsters[0]!.monsterUid);
      atk115.writeU16(0);
      c1.send(atk115);
      const r120Mob = await c1.waitForOpcode(120);
      expect(r120Mob.readU8()).toBe(8);
      expect(r120Mob.readU16()).toBe(150);

      // Synthetic C->S 116 server damage interpretation kills the boss.
      const atk116 = newC2SPacket(116);
      atk116.writeU8(monsters[1]!.monsterUid & 0xff);
      atk116.writeU16(0);
      c1.send(atk116);
      const r120Boss = await c1.waitForOpcode(120);
      expect(r120Boss.readU8()).toBe(8);
      expect(r120Boss.readU16()).toBe(500);
      expect(r120Boss.readU8()).toBe(0);
      expect(r120Boss.readStr()).toBe("BossBulaKing");

      await c1.waitForOpcode(160, 1500);
      await c1.waitForOpcode(148, 1500);
    } finally {
      c1.close();
      c2.close();
    }
  });

  test("12. Wave 6 CUserMarketStage Lifecycle (270..282 / 320..330), CUserInfoDlg 3D Paperdoll & Bio (290->221, 293->222), Quest S->C 248 28B Records, CGachaponDlg Basket00 (312..315 -> 257..259), 3P Vote-Kick (91/92 -> 110/111), Observer (98) & Megaphone/GM (289->77, 337)", async () => {
    const c1 = new SimulatedBnbClient();
    const c2 = new SimulatedBnbClient();
    const c3 = new SimulatedBnbClient();
    try {
      const loginCh = async (cl: SimulatedBnbClient, id: string) => {
        await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
        const c0 = newC2SPacket(0);
        c0.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
        c0.writeU32(server.assets.csysstrSsd.c2sHash);
        c0.writeU32(server.assets.multisvrSsd.c2sHash);
        c0.writeU32(server.assets.filterstrSsd.c2sHash);
        cl.send(c0);
        await cl.waitForOpcode(53);

        const c2Pkt = newC2SPacket(2);
        c2Pkt.writeU8(1);
        c2Pkt.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
        c2Pkt.writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
        c2Pkt.writeZeros(16);
        c2Pkt.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c2Pkt);
        const r4 = await cl.waitForOpcode(4);
        r4.readU8();
        r4.readU16();
        r4.readU8();
        r4.readU32();
        r4.readU32();
        r4.readU32();
        const uid = r4.readU32();
        const nick = r4.readStr();
        r4.readU8();
        const skey = r4.readU32();
        cl.close();

        await cl.connect("127.0.0.1", server.config.channelTcpPort);
        const c6 = newC2SPacket(6);
        c6.writeU8(1);
        c6.writeStr(nick);
        c6.writeU32(skey);
        c6.writeU32(skey);
        c6.writeU8(0);
        c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
        c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c6);
        await cl.waitForOpcode(13);
        return { uid, nick };
      };

      const u1 = await loginCh(c1, "波浪六賣家甲");
      const u2 = await loginCh(c2, "波浪六買家乙");
      const u3 = await loginCh(c3, "波浪六裁判丙");

      // ======================================================================
      // 1. Complete `CUserMarketStage` Lifecycle (`0x00574380`, `321..330` ⇄ `270..282`)
      // ======================================================================
      const catalog0 = server.db.getShopCatalog()[0]!;
      const mktItemA = server.db.grantUserItem(u1.uid, catalog0.category, catalog0.itemCode, 1, 0, "市集測試帽A", 0);
      const mktItemB = server.db.grantUserItem(u1.uid, catalog0.category, catalog0.itemCode, 1, 0, "市集測試帽B", 0);

      // Enter UserMarket (`C->S 321 [u8(10), u8(0)] -> S->C 270 [10] + S->C 271 [0] + S->C 272`)
      const enter321 = newC2SPacket(321);
      enter321.writeU8(10);
      enter321.writeU8(0);
      c1.send(enter321);
      expect((await c1.waitForOpcode(270)).readU32()).toBe(10); // 10 remain sell slots
      expect((await c1.waitForOpcode(271)).readU32()).toBe(0); // 0 unsettled proceeds
      await c1.waitForOpcode(272);

      // Register Item A for 4,000 Lucci (`CRegisterItemDlg` `C->S 326 -> S->C 273 [0, itemUid]` + `S->C 270 [9]`)
      c1.clearOpcode(270);
      const regA = newC2SPacket(326);
      regA.writeU32(mktItemA.itemUid);
      regA.writeU32(4000);
      c1.send(regA);
      const r273A = await c1.waitForOpcode(273);
      expect(r273A.readU16()).toBe(0); // "UMSuccessRegisterItemToMarket"
      expect(r273A.readU32()).toBe(mktItemA.itemUid);
      expect((await c1.waitForOpcode(270)).readU32()).toBe(9);

      // Register Item B for 2,500 Lucci (`C->S 320 [u32 itemUid, str code, u32 price] -> S->C 273`)
      const regB = newC2SPacket(320);
      regB.writeU32(mktItemB.itemUid);
      regB.writeStr(catalog0.itemCode);
      regB.writeU32(2500);
      c1.send(regB);
      expect((await c1.waitForOpcode(273)).readU16()).toBe(0);

      // Buyer searches by seller name (`C->S 328 [str sellerNick, u16(0), u8(1)] -> S->C 275` exact `[u32 uid, u32 shopId, str seller, u32 price, u16 remainHours]`)
      const srch328 = newC2SPacket(328);
      srch328.writeStr(u1.nick);
      srch328.writeU16(0);
      srch328.writeU8(1);
      c2.send(srch328);
      const r275 = await c2.waitForOpcode(275);
      expect(r275.readU16()).toBe(2);
      const listUidB = r275.readU32();
      expect(r275.readU32()).toBe(catalog0.shopItemId);
      expect(r275.readStr()).toBe(u1.nick); // Verified `0x00570E5B`: sellerName BEFORE price!
      expect(r275.readU32()).toBe(2500);
      expect(r275.readU16()).toBeGreaterThanOrEqual(1); // u16 remainHours (NOT 8B f64!)
      const listUidA = r275.readU32();
      expect(r275.readU32()).toBe(catalog0.shopItemId);
      expect(r275.readStr()).toBe(u1.nick);
      expect(r275.readU32()).toBe(4000);
      expect(r275.readU16()).toBeGreaterThanOrEqual(1);
      expect(r275.remaining).toBe(0);

      // Unmatched search returns count = 0 (`"UMItemNotFound"`)
      const srchNone = newC2SPacket(328);
      srchNone.writeStr("絕對不存在的道具ZZZ");
      srchNone.writeU16(0);
      srchNone.writeU8(0);
      c2.send(srchNone);
      expect((await c2.waitForOpcode(275)).readU16()).toBe(0);

      // Seller cancels Listing B (`C->S 327 [u32 listUidB] -> S->C 274 [0, listUidB]` + `S->C 277` restore + `S->C 280`)
      c1.clearOpcode(277);
      c1.clearOpcode(280);
      const stop327 = newC2SPacket(327);
      stop327.writeU32(listUidB);
      c1.send(stop327);
      const r274 = await c1.waitForOpcode(274);
      expect(r274.readU16()).toBe(0); // "UMSuccessStopSelling"
      expect(r274.readU32()).toBe(listUidB);
      const r277Restore = await c1.waitForOpcode(277);
      expect(r277Restore.readU16()).toBe(0);
      expect(r277Restore.readU32()).toBe(catalog0.shopItemId);
      expect((await c1.waitForOpcode(280)).readU32()).toBe(1);

      // Buyer purchases Listing A (`C->S 330 [u32 listUidA]`):
      // - Buyer gets `S->C 277 [0, shopItemId, newLucci, VariantTime]` + `S->C 280`
      // - Online Seller gets real-time `S->C 279` (`"UMItemSold1"`: `[str seller, u32(1), u32 shopId, u32(3800)]` after 5% fee!) + `S->C 271 [3800]`
      c1.clearOpcode(279);
      c1.clearOpcode(271);
      const u2LucciBefore = server.db.getAccountByUid(u2.uid)!.lucci;
      const buy330 = newC2SPacket(330);
      buy330.writeU32(listUidA);
      c2.send(buy330);
      const r277Buy = await c2.waitForOpcode(277);
      expect(r277Buy.readU16()).toBe(0);
      expect(r277Buy.readU32()).toBe(catalog0.shopItemId);
      expect(r277Buy.readU32()).toBe(u2LucciBefore - 4000);
      expect(r277Buy.readVariantTime()).toBeGreaterThan(40000);
      expect(r277Buy.remaining).toBe(0);

      const r279Sold = await c1.waitForOpcode(279);
      expect(r279Sold.readStr()).toBe(u1.nick);
      expect(r279Sold.readU32()).toBe(1);
      expect(r279Sold.readU32()).toBe(catalog0.shopItemId);
      expect(r279Sold.readU32()).toBe(3800); // 4000 - 5% (200) = 3800 net!
      expect((await c1.waitForOpcode(271)).readU32()).toBe(3800);

      // Query Unsettled Proceeds Summary (`C->S 323 -> S->C 282` exact `[u16(1), u32 shopItemId, u32(3800)]` per `0x004BAD83`)
      const q323 = newC2SPacket(323);
      q323.writeU8(0);
      q323.writeU8(1);
      c1.send(q323);
      const r282 = await c1.waitForOpcode(282);
      expect(r282.readU16()).toBe(1);
      expect(r282.readU32()).toBe(catalog0.shopItemId);
      expect(r282.readU32()).toBe(3800);
      expect(r282.remaining).toBe(0);

      // Claim Unsettled Proceeds via `CChangeLucciDlg` (`C->S 329 [u8(0), u32(3800)] -> S->C 276 [0, newLucci, 0]` `"UMSuccessChageLucci"`)
      const u1LucciBeforeClaim = server.db.getAccountByUid(u1.uid)!.lucci;
      const claim329 = newC2SPacket(329);
      claim329.writeU8(0);
      claim329.writeU32(3800);
      c1.send(claim329);
      const r276 = await c1.waitForOpcode(276);
      expect(r276.readU16()).toBe(0);
      expect(r276.readU32()).toBe(u1LucciBeforeClaim + 3800);
      expect(r276.readU32()).toBe(0); // 0 remaining proceeds!

      // ======================================================================
      // 2. 3-Packet `CUserInfoDlg` Profile Card (`C->S 68 + 290 + 293` ⇄ `S->C 70 + 221 + 222`)
      // ======================================================================
      server.db.setCouple(u1.uid, u2.uid, 2);
      const eqTarget = server.db.getUserItems(u1.uid)[0]!;
      server.db.setSingleEquipSlot(u1.uid, 0, eqTarget.itemUid);
      server.db.updateMatchStats(u1.uid, "win", 50, 100, 15);

      const q290 = newC2SPacket(290);
      q290.writeStr(u1.nick);
      c2.send(q290);
      const r221 = await c2.waitForOpcode(221);
      expect(r221.readU8()).toBe(2); // 2 avatar props (`sub_49BE1B`)
      expect(r221.readU8()).toBe(0);
      r221.readU16(); // defaultBomber
      expect(r221.readU8()).toBe(1);
      r221.readU16(); // sex
      expect(r221.readU16()).toBeGreaterThanOrEqual(1); // level
      expect(r221.readU8()).toBe(1); // hasCouple == 1 ("AutoEmotionCouple")!
      const eqCnt = r221.readU16();
      expect(eqCnt).toBeGreaterThanOrEqual(1);
      for (let i = 0; i < eqCnt; i++) {
        expect(r221.readU32()).toBeGreaterThan(0); // valid shopItemId
      }
      expect(r221.readU16()).toBe(0); // extraCount
      expect(r221.readU32()).toBe(1); // wins
      expect(r221.readU32()).toBe(0); // losses + draws
      expect(r221.remaining).toBe(0);

      const q293 = newC2SPacket(293);
      q293.writeStr(u1.nick);
      c2.send(q293);
      const r222 = await c2.waitForOpcode(222);
      expect(r222.readStr()).toContain(u2.nick); // Couple partner shown in bio!

      // ======================================================================
      // 3. Quest Journal (`"OnShowQuest"` `C->S 311 -> S->C 248` 28B Descending Records) & Claim
      // ======================================================================
      c1.send(newC2SPacket(311));
      const r248 = await c1.waitForOpcode(248);
      expect(r248.readU8()).toBe(0); // localPlayerIdx
      expect(r248.readU32()).toBeGreaterThanOrEqual(101); // activeQuestId
      const qCnt = r248.readU32();
      expect(qCnt).toBeGreaterThanOrEqual(3);
      let prevQuestId = 0xffffffff;
      for (let i = 0; i < qCnt; i++) {
        const rec = r248.readRaw(28);
        const dv = new DataView(rec.buffer, rec.byteOffset, rec.byteLength);
        const qId = dv.getUint32(0, true);
        expect(qId).toBeLessThanOrEqual(prevQuestId); // Sorted descending per `sub_5C58AA`!
        prevQuestId = qId;
      }
      expect(r248.remaining).toBe(0);

      // ======================================================================
      // 4. `CGachaponDlg` / `"BasketDlgDefault00"` (`C->S 313, 314, 315, 312` ⇄ `S->C 258, 259, 257`)
      // ======================================================================
      c1.clearOpcode(258);
      c1.clearOpcode(259);
      c1.send(newC2SPacket(313)); // 0-byte open `"BasketDlgDefault00"`
      const p314 = newC2SPacket(314);
      p314.writeU8(0);
      c1.send(p314);

      const r258Gacha = await c1.waitForOpcode(258);
      expect(r258Gacha.readU32()).toBe(2); // 2 Mystery Baskets
      expect(r258Gacha.readU32()).toBe(1);
      const ticketShopId = r258Gacha.readU32();
      expect(r258Gacha.readU32()).toBe(2000);
      expect(r258Gacha.readStr()).toContain("樂爆");

      const r259Preview = await c1.waitForOpcode(259);
      expect(r259Preview.readU32()).toBeGreaterThanOrEqual(4);

      // Spin Basket #1 (`C->S 312 [u8(0), u32 ticketShopId, u32(1)] -> S->C 257`)
      const invBeforeSpin = server.db.getUserItems(u1.uid).length;
      const spin312 = newC2SPacket(312);
      spin312.writeU8(0);
      spin312.writeU32(ticketShopId);
      spin312.writeU32(1);
      c1.send(spin312);
      const r257 = await c1.waitForOpcode(257);
      expect(r257.readU8()).toBe(1); // ok == 1
      expect(r257.readU32()).toBe(ticketShopId);
      expect(r257.readStr()).toContain("恭喜抽中");
      const wonStream = unpackSmartStreamContainer(r257.readSmartStreamContainer());
      const wonShopItem = readSingleShopItemLE(new SmartStreamReader(wonStream.inner));
      expect(wonShopItem.shopItemId).toBeGreaterThanOrEqual(1001);
      expect(r257.readU32()).toBe(2); // i_1 = 2 - 1 = 1 bonus pair
      expect(r257.readU32()).toBe(wonShopItem.shopItemId);
      expect(r257.readU32()).toBeGreaterThanOrEqual(1);
      expect(r257.remaining).toBe(0);
      expect(server.db.getUserItems(u1.uid).length).toBeGreaterThanOrEqual(invBeforeSpin);

      // ======================================================================
      // 5. 3-Player Democratic Vote-Kick (`C->S 91 / 92` ⇄ `S->C 110 / 111`) & Observer (`C->S 98`)
      // ======================================================================
      for (const cl of [c1, c2, c3]) {
        const lv = newC2SPacket(324);
        lv.writeU8(0);
        cl.send(lv);
      }
      // Create 3-player room with `c1` (Host), `c2` (Initiator), `c3` (Target)
      const mkRm = newC2SPacket(75);
      mkRm.writeStr("第六波投票踢人房");
      mkRm.writeStr("");
      mkRm.writeU8(0);
      mkRm.writeU8(8);
      for (let i = 0; i < 8; i++) mkRm.writeU8(0);
      c1.send(mkRm);
      const r79 = await c1.waitForOpcode(79);
      expect(r79.readU8()).toBe(0);
      const dispIdx = r79.readU16();

      for (const joiner of [c2, c3]) {
        const j76 = newC2SPacket(76);
        j76.writeU16(dispIdx);
        j76.writeU32(0);
        j76.writeU8(0);
        j76.writeU8(1);
        j76.writeU8(0);
        joiner.send(j76);
        expect((await joiner.waitForOpcode(80)).readU8()).toBe(0);
      }

      // Observer toggle (`C->S 98 [1]` -> `S->C 105` team=8, then `C->S 98 [0]` back to normal)
      c1.clearOpcode(105);
      const obsOn = newC2SPacket(98);
      obsOn.writeU8(1);
      c2.send(obsOn);
      expect((await c1.waitForOpcode(105)).readU8() & 0x0f).toBe(8);

      const obsOff = newC2SPacket(98);
      obsOff.writeU8(0);
      c2.send(obsOff);
      expect((await c1.waitForOpcode(105)).readU8() & 0x0f).toBe(0);

      // Non-host `c2` initiates Vote-Kick against `c3` (`C->S 91 [u32 u3.uid, u8(1)]`):
      // - `c2` gets `S->C 111 [u8(0)]` (`"SendBanMsg"`)
      // - `c1` gets `S->C 110 [u32 u3.uid, str u3.nick]` (`"BanAgree"`)
      const vote91 = newC2SPacket(91);
      vote91.writeU32(u3.uid);
      vote91.writeU8(1);
      c2.send(vote91);
      expect((await c2.waitForOpcode(111)).readU8()).toBe(0); // "SendBanMsg"
      const r110 = await c1.waitForOpcode(110);
      expect(r110.readU32()).toBe(u3.uid);
      expect(r110.readStr()).toBe(u3.nick);

      // `c1` votes YES (`C->S 92 [u32 u3.uid, u8(1)]`) -> `2/2` majority reached!
      // - `c1` & `c2` receive `S->C 111 [u8(2), str u3.nick]` (`"BanUser"`) + `S->C 103`
      // - `c3` is ejected to Lobby (`S->C 99 [11]`)!
      c3.clearOpcode(99);
      const ballot92 = newC2SPacket(92);
      ballot92.writeU32(u3.uid);
      ballot92.writeU8(1);
      c1.send(ballot92);

      const r111Ban = await c2.waitForOpcode(111);
      expect(r111Ban.readU8()).toBe(2); // "BanUser"
      expect(r111Ban.readStr()).toBe(u3.nick);
      expect((await c3.waitForOpcode(99)).readU16()).toBe(11);

      // ======================================================================
      // 6. Cross-Channel Megaphone (`C->S 289` & `POST /api/megaphone` -> `S->C 77`) & GM Sanction (`C->S 337`)
      // ======================================================================
      c2.clearOpcode(77);
      c3.clearOpcode(77);
      const meg289 = newC2SPacket(289);
      meg289.writeStr("收購傳說夢幻泡泡水球！");
      c1.send(meg289);

      const r77InRoom = await c2.waitForOpcode(77);
      expect(r77InRoom.readU8()).toBe(1);
      expect(r77InRoom.readStr()).toBe(`${u1.nick} : 收購傳說夢幻泡泡水球！`);

      const r77InLobby = await c3.waitForOpcode(77);
      expect(r77InLobby.readU8()).toBe(1);
      expect(r77InLobby.readStr()).toBe(`${u1.nick} : 收購傳說夢幻泡泡水球！`);

      // HTTP GM `/api/megaphone` (`megType = 0` -> `"公告 : ..."`)
      c1.clearOpcode(77);
      const megApi = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/megaphone`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sender: "GM", message: "全服轉蛋機大獎機率雙倍！", megType: 0 }),
      });
      expect(megApi.status).toBe(200);
      const r77Admin = await c1.waitForOpcode(77);
      expect(r77Admin.readU8()).toBe(0);
      expect(r77Admin.readStr()).toBe("公告 : 全服轉蛋機大獎機率雙倍！");

      // C->S 337 sanction is disabled even though ordinary accounts have
      // vipFlag 1. Heartbeat establishes processing order on this socket.
      expect(server.db.getAccountByUid(u1.uid)!.vipFlag).toBe(1);
      expect(server.db.getAccountByUid(u3.uid)!.bannedUntil).toBe(0);
      const targetSession = server.world.sessionsByUid.get(u3.uid);
      const gm337 = newC2SPacket(337);
      gm337.writeStr(u3.nick).writeU8(1).writeU8(1).writeStr("test sanction");
      c1.send(gm337);
      c1.clearOpcode(18);
      const barrier337 = newC2SPacket(14);
      barrier337.writeU32(0x337).writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      c1.send(barrier337);
      expect((await c1.waitForOpcode(18)).readU32()).toBe(0x337);
      expect(server.db.getAccountByUid(u3.uid)!.bannedUntil).toBe(0);
      expect(server.world.sessionsByUid.get(u3.uid)).toBe(targetSession);

      // Verify `/api/status` exposes `marketListings` and `recentMegaphones`
      const stRes = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/status`);
      const stJson = (await stRes.json()) as {
        marketListings: Array<{ sold: boolean; settled: boolean }>;
        recentMegaphones: Array<{ message: string }>;
      };
      expect(stJson.marketListings.some((m) => m.sold && m.settled)).toBe(true);
      expect(stJson.recentMegaphones.length).toBeGreaterThanOrEqual(2);
    } finally {
      c1.close();
      c2.close();
      c3.close();
    }
  });

  test("13. Wave 7 CShopStageNew & CMyPageDialog Binary Lifecycle (270/309->199, 271->202 Delete, 283->212 50% Resell, 275 Balloon Text, 280->204 Coupon, 288+337 Cart, 307->255 Card Roll, 319->269, 289/292/65 MyPage) & CSurvivalComponent (152/159/144) / CRabbitCatchComponent (155) / StaticLucci (133->214)", async () => {
    const c1 = new SimulatedBnbClient();
    const c2 = new SimulatedBnbClient();
    try {
      const loginCh = async (cl: SimulatedBnbClient, id: string) => {
        await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
        const c0 = newC2SPacket(0);
        c0.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
        c0.writeU32(server.assets.csysstrSsd.c2sHash);
        c0.writeU32(server.assets.multisvrSsd.c2sHash);
        c0.writeU32(server.assets.filterstrSsd.c2sHash);
        cl.send(c0);
        await cl.waitForOpcode(53);

        const c2Pkt = newC2SPacket(2);
        c2Pkt.writeU8(1);
        c2Pkt.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
        c2Pkt.writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
        c2Pkt.writeZeros(16);
        c2Pkt.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c2Pkt);
        const r4 = await cl.waitForOpcode(4);
        r4.readU8();
        r4.readU16();
        r4.readU8();
        r4.readU32();
        r4.readU32();
        r4.readU32();
        const uid = r4.readU32();
        const nick = r4.readStr();
        r4.readU8();
        const skey = r4.readU32();
        cl.close();

        await cl.connect("127.0.0.1", server.config.channelTcpPort);
        const c6 = newC2SPacket(6);
        c6.writeU8(1);
        c6.writeStr(nick);
        c6.writeU32(skey);
        c6.writeU32(skey);
        c6.writeU8(0);
        c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
        c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c6);
        await cl.waitForOpcode(13);
        return { uid, nick };
      };

      const u1 = await loginCh(c1, "波浪七商城王");
      const u2 = await loginCh(c2, "波浪七挑戰者");

      // ======================================================================
      // 1. `BtUserMarket` Button (`C->S 319 -> S->C 269 [u8(1)]` `0x004BC642` Stage 20)
      // ======================================================================
      c1.send(newC2SPacket(319));
      const r269 = await c1.waitForOpcode(269);
      expect(r269.readU8()).toBe(1);
      expect(r269.remaining).toBe(0);

      // ======================================================================
      // 2. `CShopStageNew` Single Buy (`270`), Renew (`309`), Custom Balloon Text (`275`),
      //    `"SureToDelete"` (`271 -> 202`), `"SureToSellThis"` 50% Resell (`283 -> 212`),
      //    Cart Checkout (`288` + `337 ["/sc", "UpdateFxItem"]`), & Ticket Card Roll (`307 -> 255`)
      // ======================================================================
      const catalog = server.db.getShopCatalog();
      c1.send(newC2SPacket(316));
      await c1.waitForOpcode(0);

      // Authentic `CA.exe` Single Buy (`C->S 270 [u32 shopItemId, u32 tierIdx] -> S->C 199`)
      c1.clearOpcode(199);
      const buy270 = newC2SPacket(270);
      buy270.writeU32(catalog[0]!.shopItemId);
      buy270.writeU32(0); // Lucci
      c1.send(buy270);
      const r199Buy = await c1.waitForOpcode(199);
      expect(r199Buy.readU8()).toBe(0);
      expect(r199Buy.readVariantTime()).toBeGreaterThan(40000);
      expect(r199Buy.remaining).toBe(0);

      // Authentic `CA.exe` Package / Duration Renew (`C->S 309 [str pass, u32 shopItemId, u32 tierIdx] -> S->C 199`)
      c1.clearOpcode(199);
      const ren309 = newC2SPacket(309);
      ren309.writeStr("pw");
      ren309.writeU32(catalog[2]!.shopItemId); // priceLucci = 3000
      ren309.writeU32(0);
      c1.send(ren309);
      const r199Ren = await c1.waitForOpcode(199);
      expect(r199Ren.readU8()).toBe(0);
      expect(r199Ren.readVariantTime()).toBeGreaterThan(40000);

      const u1ItemsAfterBuy = server.db.getUserItems(u1.uid);
      const boughtHat = u1ItemsAfterBuy.find((it) => it.itemCode === catalog[0]!.itemCode)!;
      const boughtBalloon = u1ItemsAfterBuy.find((it) => it.itemCode === catalog[2]!.itemCode)!;
      expect(boughtHat).toBeDefined();
      expect(boughtBalloon).toBeDefined();

      // Custom Speech-Balloon Text Engraving (`C->S 275 [u8 lp, u8 cnt, cnt × [u32 itemUid, str text]]` `0x0048ED44`)
      c1.clearOpcode(197);
      const txt275 = newC2SPacket(275);
      txt275.writeU8(0);
      txt275.writeU8(1);
      txt275.writeU32(boughtBalloon.itemUid);
      txt275.writeStr("爆爆王全場制霸！");
      c1.send(txt275);
      await c1.waitForOpcode(197);
      expect(server.db.getUserItemByUid(boughtBalloon.itemUid)?.memo).toBe("爆爆王全場制霸！");

      // `"SureToDelete"` (`C->S 271 [u32 itemUid, u32 slotIdx] -> S->C 202 [u8(2), u32 deletedUid, u32(0)]` `0x00547038`)
      const del271 = newC2SPacket(271);
      del271.writeU32(boughtHat.itemUid);
      del271.writeU32(0);
      c1.send(del271);
      const r202 = await c1.waitForOpcode(202);
      expect(r202.readU8()).toBe(2); // 2 = Delete Success!
      expect(r202.readU32()).toBe(boughtHat.itemUid);
      expect(r202.readU32()).toBe(0);
      expect(r202.remaining).toBe(0);
      expect(server.db.getUserItemByUid(boughtHat.itemUid)).toBeNull();

      // `"SureToSellThis"` 50% Lucci Resell (`C->S 283 [u32 itemUid, u32 lp] -> S->C 212` `0x00546D3F`)
      const lucciBeforeSell = server.db.getAccountByUid(u1.uid)!.lucci;
      const sell283 = newC2SPacket(283);
      sell283.writeU32(boughtBalloon.itemUid);
      sell283.writeU32(0);
      c1.send(sell283);
      const r212 = await c1.waitForOpcode(212);
      expect(r212.readU8()).toBe(0); // 0 = Resell Success!
      expect(r212.readStr().length).toBeGreaterThan(0);
      expect(r212.readU32()).toBe(boughtBalloon.itemUid);
      expect(r212.readU32()).toBe(0);
      const refundedLucci = r212.readU32();
      expect(refundedLucci).toBe(Math.floor(catalog[2]!.priceLucci / 2)); // 3000 / 2 = 1500!
      expect(r212.remaining).toBe(0);
      expect(server.db.getAccountByUid(u1.uid)!.lucci).toBe(lucciBeforeSell + refundedLucci);
      expect(server.db.getUserItemByUid(boughtBalloon.itemUid)).toBeNull();

      // Cart Multi-Item Checkout (`C->S 288` 3-dword entries + `C->S 337 ["/sc", "UpdateFxItem"]` non-sanction guard!)
      c1.clearOpcode(199);
      const cart288 = newC2SPacket(288);
      cart288.writeU32(0); // lp = 0
      cart288.writeU32(2); // 2 items
      cart288.writeU32(catalog[0]!.shopItemId);
      cart288.writeU32(0);
      cart288.writeU32(0); // 0 = Lucci currency flag
      cart288.writeU32(catalog[1]!.shopItemId);
      cart288.writeU32(0);
      cart288.writeU32(1); // 1 = Cash currency flag
      c1.send(cart288);
      const scAudit337 = newC2SPacket(337);
      scAudit337.writeStr("/sc");
      scAudit337.writeStr("UpdateFxItem");
      c1.send(scAudit337);
      const r199Cart = await c1.waitForOpcode(199);
      expect(r199Cart.readU8()).toBe(0);
      expect(server.db.getAccountByUid(u1.uid)!.bannedUntil).toBe(0); // "/sc" was safely ignored!

      // ======================================================================
      // 3. GM Coupon HTTP API (`POST /api/coupons`) & `"UseItemCoupon"` (`C->S 280 -> S->C 204`)
      // ======================================================================
      const cpRes = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/coupons`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code: "WAVE7ROYAL",
          rewardShopItemId: catalog[5]!.shopItemId,
          rewardQty: 1,
          rewardLucci: 15000,
          validDays: 90,
          maxUses: 10,
          memo: "第七波皇室羽翼序號",
        }),
      });
      expect(cpRes.status).toBe(200);

      const lucciBeforeCp = server.db.getAccountByUid(u1.uid)!.lucci;
      c1.clearOpcode(204);
      const redeemOk = newC2SPacket(280);
      redeemOk.writeStr("WAVE7ROYAL");
      redeemOk.writeStr("");
      c1.send(redeemOk);
      const r204Ok = await c1.waitForOpcode(204);
      expect(r204Ok.readU8()).toBe(1); // "UseItemCoupon" OK
      expect(r204Ok.readU32()).toBe(1);
      expect(r204Ok.readVariantTime()).toBeGreaterThan(40000);
      expect(r204Ok.readU32()).toBe(catalog[5]!.shopItemId);
      expect(r204Ok.readU32()).toBe(1);
      expect(r204Ok.readU32()).toBe(90);
      expect(r204Ok.readU32()).toBe(0);
      expect(r204Ok.remaining).toBe(0);
      expect(server.db.getAccountByUid(u1.uid)!.lucci).toBe(lucciBeforeCp + 15000);

      // Re-redeeming the same coupon on the same account returns `S->C 204 [u8(0), u32(0), VariantTime]`!
      const redeemDup = newC2SPacket(280);
      redeemDup.writeStr("WAVE7ROYAL");
      redeemDup.writeStr("");
      c1.send(redeemDup);
      const r204Dup = await c1.waitForOpcode(204);
      expect(r204Dup.readU8()).toBe(0);
      expect(r204Dup.readU32()).toBe(0);
      expect(r204Dup.readVariantTime()).toBeGreaterThan(40000);

      // `"RollingGachaponCard"` (`C->S 307 -> S->C 255` `0x0053BBD8`) + `C->S 308` close
      const roll307 = newC2SPacket(307);
      roll307.writeU32(0);
      c1.send(roll307);
      const r255 = await c1.waitForOpcode(255);
      expect(r255.readU8()).toBe(1);
      expect(r255.readU32()).toBeGreaterThanOrEqual(1001);
      expect(r255.readStr()).toContain("幸運卡");
      const cardStream = unpackSmartStreamContainer(r255.readSmartStreamContainer());
      const cardItem = readSingleShopItemLE(new SmartStreamReader(cardStream.inner));
      expect(cardItem.shopItemId).toBeGreaterThanOrEqual(1001);
      for (let k = 0; k < 4; k++) {
        expect(r255.readU32()).toBeGreaterThanOrEqual(1001);
        expect(r255.readU32()).toBeGreaterThanOrEqual(1);
      }
      expect(r255.remaining).toBe(0);
      c1.send(newC2SPacket(308));
      c1.send(newC2SPacket(317));

      // ======================================================================
      // 4. `CMyPageDialog` (`0x00549E03`: `289 [nick] -> 224 + 248`, `292 [0, bio]` -> `293 -> 222`)
      // ======================================================================
      c1.clearOpcode(224);
      c1.clearOpcode(248);
      const myPage289 = newC2SPacket(289);
      myPage289.writeStr(u1.nick);
      c1.send(myPage289);
      expect((await c1.waitForOpcode(224)).readU8()).toBe(1);
      expect((await c1.waitForOpcode(248)).readU8()).toBe(0);

      const saveBio292 = newC2SPacket(292);
      saveBio292.writeU8(0);
      saveBio292.writeStr("水球連環泡宗師");
      c1.send(saveBio292);

      const qBio293 = newC2SPacket(293);
      qBio293.writeStr(u1.nick);
      c2.send(qBio293);
      const r222Bio = await c2.waitForOpcode(222);
      expect(r222Bio.readStr()).toContain("水球連環泡宗師");

      // ======================================================================
      // 5. `CSurvivalComponent` (`gameMode = 1`: `S->C 152` Kill Scoreboard + `S->C 159` Lives + `C->S 144` Resurrection)
      //    & `CGOTileStaticLucci` (`C->S 133 -> S->C 165 + S->C 214`)
      // ======================================================================
      const mkSurv = newC2SPacket(75);
      mkSurv.writeStr("第七波生存復活戰");
      mkSurv.writeStr("");
      mkSurv.writeU8(1); // gameMode = 1 (Survival / Rebirth!)
      mkSurv.writeU8(8);
      for (let i = 0; i < 8; i++) mkSurv.writeU8(0);
      c1.send(mkSurv);
      const r79Surv = await c1.waitForOpcode(79);
      expect(r79Surv.readU8()).toBe(0);
      const survDispIdx = r79Surv.readU16();

      const jSurv = newC2SPacket(76);
      jSurv.writeU16(survDispIdx);
      jSurv.writeU32(0);
      jSurv.writeU8(0);
      jSurv.writeU8(1);
      jSurv.writeU8(0);
      c2.send(jSurv);
      expect((await c2.waitForOpcode(80)).readU8()).toBe(0);

      const rdySurv = newC2SPacket(90);
      rdySurv.writeU8(1);
      c2.send(rdySurv);
      await c1.waitForOpcode(107);

      c1.send(newC2SPacket(93));
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);
      c1.send(newC2SPacket(108));
      c2.send(newC2SPacket(108));
      await c1.waitForOpcode(135);
      await c2.waitForOpcode(135);

      // Collect Static Lucci (`C->S 133 -> S->C 165 + S->C 214` `0x005396F0`)
      const luc133 = newC2SPacket(133);
      luc133.writeU8(7);
      luc133.writeU32(100);
      luc133.writeU32(100);
      c1.send(luc133);
      await c1.waitForOpcode(165);
      const r214 = await c1.waitForOpcode(214);
      expect(r214.readU32()).toBe(2);
      expect(r214.readU32()).toBe(150);
      expect(r214.readU32()).toBe(0);

      // Slot 0 pops Slot 1 (`C->S 113` subOp=0x4) -> emits `S->C 152` (`CSurvivalComponent` Kill Scoreboard) & `S->C 159`!
      c1.clearOpcode(152);
      c1.clearOpcode(159);
      const pop113 = newC2SPacket(113);
      pop113.writeU8((0x4 << 4) | 1); // subOp=4, victim=slot 1
      pop113.writeU16(100);
      pop113.writeU16(100);
      pop113.writeU8(0); // killer=slot 0
      c2.send(pop113);

      const r152 = await c1.waitForOpcode(152);
      expect(r152.readU8()).toBe(1); // victimSlot = 1
      expect(r152.readU8()).toBe(0); // killerSlot = 0
      expect(r152.readU8()).toBe(1); // victimDeaths = 1
      expect(r152.readU8()).toBe(1); // killerKills = 1
      expect(r152.readU8()).toBe(1); // killerStreak = 1
      expect(r152.remaining).toBe(0);

      const r159 = await c1.waitForOpcode(159);
      expect(r159.readU8()).toBe(1); // victimSlot = 1
      expect(r159.readU8()).toBe(4); // remainLives = 5 - 1 = 4!
      expect(r159.readU32()).toBe(2500);

      // Immediate Resurrection (`C->S 144 [u8(1)] -> S->C 156 + S->C 157 + S->C 159`)
      c1.clearOpcode(157);
      const res144 = newC2SPacket(144);
      res144.writeU8(1);
      c2.send(res144);
      expect((await c1.waitForOpcode(157)).readU8()).toBe(1);

      // End Survival match cleanly via time-up (`C->S 120 -> S->C 148`)
      c1.clearOpcode(148);
      c1.send(newC2SPacket(120));
      await c1.waitForOpcode(148);

      // ======================================================================
      // 6. `CRabbitCatchComponent` (`gameMode = 2`: `S->C 155` `"Mp3/Rabbit_HurryUp"` Pickup, Steal & Score)
      // ======================================================================
      // Leave previous room and create `gameMode = 2` Rabbit-Catch room!
      for (const cl of [c1, c2]) {
        cl.send(newC2SPacket(83));
        await cl.waitForOpcode(13);
      }

      const mkRab = newC2SPacket(75);
      mkRab.writeStr("第七波抓兔皇冠戰");
      mkRab.writeStr("");
      mkRab.writeU8(2); // gameMode = 2 (Rabbit-Catch / Crown Mode!)
      mkRab.writeU8(8);
      for (let i = 0; i < 8; i++) mkRab.writeU8(0);
      c1.send(mkRab);
      const r79Rab = await c1.waitForOpcode(79);
      expect(r79Rab.readU8()).toBe(0);
      const rabDispIdx = r79Rab.readU16();

      const jRab = newC2SPacket(76);
      jRab.writeU16(rabDispIdx);
      jRab.writeU32(0);
      jRab.writeU8(0);
      jRab.writeU8(1);
      jRab.writeU8(0);
      c2.send(jRab);
      expect((await c2.waitForOpcode(80)).readU8()).toBe(0);

      const rdyRab = newC2SPacket(90);
      rdyRab.writeU8(1);
      c2.send(rdyRab);
      await c1.waitForOpcode(107);

      c1.clearOpcode(155);
      c1.send(newC2SPacket(93));
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);

      // Initial `S->C 155` spawns Rabbit at center (`carrierSlot === 0xFFFF`)!
      const r155Init = await c1.waitForOpcode(155);
      expect(r155Init.readU16()).toBe(0xffff);
      const rabInitY = r155Init.readU16();
      const rabInitX = r155Init.readU16();

      // Slot 0 walks onto `(rabInitX, rabInitY)` (`C->S 113` subOp=0xE) -> picks up Rabbit (`S->C 155` `carrierSlot === 0`)!
      c1.clearOpcode(155);
      const walkRab = newC2SPacket(113);
      walkRab.writeU8((0xe << 4) | 0);
      walkRab.writeU16(rabInitX);
      walkRab.writeU16(rabInitY);
      walkRab.writeU8(0);
      walkRab.writeU8(1);
      c1.send(walkRab);

      const r155Pick = await c1.waitForOpcode(155);
      expect(r155Pick.readU16()).toBe(0); // Slot 0 now carries the Rabbit!

      // Slot 1 traps Slot 0 (`C->S 113` subOp=0x2, bombOwner=1) -> Rabbit steals/transfers to Slot 1 (`S->C 155` `carrierSlot === 1`)!
      c1.clearOpcode(155);
      const trapCarrier = newC2SPacket(113);
      trapCarrier.writeU8((0x2 << 4) | 0);
      trapCarrier.writeU16(rabInitX);
      trapCarrier.writeU16(rabInitY);
      trapCarrier.writeU32(1); // trapped by Slot 1
      trapCarrier.writeU32(4500);
      c1.send(trapCarrier);

      const r155Steal = await c1.waitForOpcode(155);
      expect(r155Steal.readU16()).toBe(1); // Rabbit stolen by Slot 1!

      // Fast-forward Slot 1's Rabbit score to 75 so the next 1Hz tick (`+25` -> `100`) broadcasts `S->C 155` & wins (`S->C 148`)!
      const rabRoom = server.world.roomsByChannel.get(1)!.get(rabDispIdx + 1)!;
      const slot1Rt = rabRoom.match!.players.get(1)!;
      const slot1TeamKey = slot1Rt.team > 0 ? slot1Rt.team : slot1Rt.slotIdx + 10;
      rabRoom.match!.rabbitTeamScores.set(slot1TeamKey, 75);
      rabRoom.match!.startedAtMs -= 2000;

      c1.clearOpcode(148);
      await c1.waitForOpcode(148, 2500);
    } finally {
      c1.close();
      c2.close();
    }
  });

  test("14. Wave 8 Binary Lifecycle: Shop Gate (261/301), Security/Heartbeat Probes (281->332, 284->333, 182->145, 184), Room Detail (67->83), Guild Prepare (87), Captain Mode (gameMode=12 + S->C 148), Timebomb Mode (gameMode=13 + LE S->C 183), Bula Territory (178/179) & 12-Seat Café CChattingStage (Stage 17)", async () => {
    const c1 = new SimulatedBnbClient();
    const c2 = new SimulatedBnbClient();
    const c3 = new SimulatedBnbClient();

    try {
      const loginCh = async (cl: SimulatedBnbClient, id: string) => {
        await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
        const c0 = newC2SPacket(0);
        c0.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
        c0.writeU32(server.assets.csysstrSsd.c2sHash);
        c0.writeU32(server.assets.multisvrSsd.c2sHash);
        c0.writeU32(server.assets.filterstrSsd.c2sHash);
        cl.send(c0);
        await cl.waitForOpcode(53);

        const c2Pkt = newC2SPacket(2);
        c2Pkt.writeU8(1);
        c2Pkt.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
        c2Pkt.writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
        c2Pkt.writeZeros(16);
        c2Pkt.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c2Pkt);
        const r4 = await cl.waitForOpcode(4);
        r4.readU8();
        r4.readU16();
        r4.readU8();
        r4.readU32();
        r4.readU32();
        r4.readU32();
        const uid = r4.readU32();
        const nick = r4.readStr();
        r4.readU8();
        const skey = r4.readU32();
        cl.close();

        await cl.connect("127.0.0.1", server.config.channelTcpPort);
        const c6 = newC2SPacket(6);
        c6.writeU8(1);
        c6.writeStr(nick);
        c6.writeU32(skey);
        c6.writeU32(skey);
        c6.writeU8(0);
        c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
        c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c6);
        await cl.waitForOpcode(13);
        return { uid, nick };
      };

      const u1 = await loginCh(c1, "波浪八紅隊長");
      const u2 = await loginCh(c2, "波浪八藍隊長");
      const u3 = await loginCh(c3, "波浪八紅隊員");

      // Create a guild for u1 so `CPrepareStageGuild` (`S->C 87` `0x004CF9D8`) is exercised!
      const mkGuild = newC2SPacket(297);
      mkGuild.writeStr("波浪八皇家公會");
      mkGuild.writeStr("Wave 8 Guild");
      mkGuild.writeStr("歡迎加入");
      c1.send(mkGuild);
      await c1.waitForOpcode(242);

      // ======================================================================
      // 1. `LB_Bt_Shop` Shop Stage Gate (`C->S 261 -> S->C 261 [u8(1)]` `0x0052A129` + `C->S 301`)
      //    & Security / Region Probes (`POST /api/room-control` `S->C 281 -> C->S 332`, `S->C 284 -> C->S 333`)
      // ======================================================================
      c1.clearOpcode(261);
      c1.send(newC2SPacket(261));
      const r261 = await c1.waitForOpcode(261);
      expect(r261.readU8()).toBe(1);
      expect(r261.remaining).toBe(0);

      // Verify `/api/status` reflects `shopTunnelOpenCount >= 1`
      const stBeforeClose = (await (await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/status`)).json()) as {
        securityStats: {
          shopTunnelOpenCount: number;
          regionVerifiedCount: number;
          securityVerifiedCount: number;
          gamePongCount: number;
        };
      };
      expect(stBeforeClose.securityStats.shopTunnelOpenCount).toBeGreaterThanOrEqual(1);

      // Close shop tunnel (`C->S 301`) and return to Lobby (`C->S 83`)
      c1.send(newC2SPacket(301));
      c1.send(newC2SPacket(83));
      await c1.waitForOpcode(13);

      // Trigger GM Security & Region Probe (`S->C 281` + `S->C 284`)
      c1.clearOpcode(281);
      c1.clearOpcode(284);
      const secProbeRes = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "security_probe", nickname: u1.nick }),
      });
      const secProbeJson = (await secProbeRes.json()) as { ok: boolean; probedSessions: number; nonce: number };
      expect(secProbeJson.ok).toBe(true);
      expect(secProbeJson.probedSessions).toBe(1);

      const r281 = await c1.waitForOpcode(281);
      expect(r281.remaining).toBe(0);
      const r284 = await c1.waitForOpcode(284);
      expect(r284.readU32()).toBe(secProbeJson.nonce >>> 0);

      // Reply with `C->S 332 [u32BE(4)]` (TW region code) and `C->S 333 [u32BE(0xCAFEBABE)]`
      const c332 = newC2SPacket(332);
      c332.writeU32(4);
      c1.send(c332);

      const c333 = newC2SPacket(333);
      c333.writeU32(0xcafebabe);
      c1.send(c333);

      // Sync via `C->S 67` invalid room check (`S->C 83 [u8(0)]`)
      c1.clearOpcode(83);
      const bad67 = newC2SPacket(67);
      bad67.writeU16(0);
      bad67.writeU32(999999);
      c1.send(bad67);
      const r83Invalid = await c1.waitForOpcode(83);
      expect(r83Invalid.readU8()).toBe(0);
      expect(r83Invalid.remaining).toBe(0);

      const stAfterSec = (await (await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/status`)).json()) as {
        securityStats: {
          shopTunnelOpenCount: number;
          regionVerifiedCount: number;
          securityVerifiedCount: number;
        };
      };
      expect(stAfterSec.securityStats.shopTunnelOpenCount).toBe(0);
      expect(stAfterSec.securityStats.regionVerifiedCount).toBeGreaterThanOrEqual(1);
      expect(stAfterSec.securityStats.securityVerifiedCount).toBeGreaterThanOrEqual(1);

      // ======================================================================
      // 2. `CCaptainComponent` (`gameMode = 12` 隊長擒王模式 `0x004FDCF0`),
      //    `CRoomDetailInfoDialog` (`C->S 67 -> S->C 83`), `CPrepareStageGuild` (`S->C 87` `0x004CF9D8`),
      //    `S->C 184` AdminControlRoom, `S->C 182 -> C->S 145` Pong, & `CGOGameResultCaptain` (`S->C 148` `0x004FE874`)
      // ======================================================================
      c1.clearOpcode(79);
      c1.clearOpcode(87);
      const mkCap = newC2SPacket(75);
      mkCap.writeStr("第八波隊長擒王決戰");
      mkCap.writeStr("");
      mkCap.writeU8(12); // gameMode = 12 (`CCaptainComponent`)
      mkCap.writeU8(8);
      for (let i = 0; i < 8; i++) mkCap.writeU8(0);
      c1.send(mkCap);

      const r79Cap = await c1.waitForOpcode(79);
      expect(r79Cap.readU8()).toBe(0);
      const capDispIdx = r79Cap.readU16();
      const capRoomUid = r79Cap.readU32();
      expect(capRoomUid).toBeGreaterThan(0);
      /* hasPw */ expect(r79Cap.readU8()).toBe(0);
      /* gameMode */ expect(r79Cap.readU8()).toBe(12);
      /* assignedSlot */ expect(r79Cap.readU8()).toBe(0);

      // Verify `CPrepareStageGuild` `S->C 87 [u32 cnt, cnt × [u32 slotIdx, u32 rank, u32 badge]]` (`0x004CF9D8`)
      const r87Guild = await c1.waitForOpcode(87);
      expect(r87Guild.readU32()).toBe(1);
      expect(r87Guild.readU32()).toBe(0); // slot 0
      expect(r87Guild.readU32()).toBeGreaterThanOrEqual(1);
      r87Guild.readU32(); // badge
      expect(r87Guild.remaining).toBe(0);

      // `c2` queries `CRoomDetailInfoDialog` (`C->S 67 [u16 dispIdx, u32 roomUid] -> S->C 83`) BEFORE joining!
      c2.clearOpcode(83);
      const q67 = newC2SPacket(67);
      q67.writeU16(capDispIdx);
      q67.writeU32(capRoomUid);
      c2.send(q67);
      const r83Valid = await c2.waitForOpcode(83);
      expect(r83Valid.readU8()).toBe(1); // valid room
      expect(r83Valid.readU8()).toBe(1); // slot 0 occupied
      /* bomberId */ r83Valid.readU8();
      expect(r83Valid.readStr()).toBe(u1.nick);
      /* level */ expect(r83Valid.readU16()).toBeGreaterThanOrEqual(1);
      /* sex */ r83Valid.readU8();
      /* team */ expect(r83Valid.readU8()).toBe(1);
      for (let s = 1; s < 8; s++) {
        expect(r83Valid.readU8()).toBe(0); // slots 1..7 empty
      }
      expect(r83Valid.readU32()).toBeGreaterThan(0); // mapId
      expect(r83Valid.remaining).toBe(0);

      // `c2` (Slot 1, Team 2 -> Team 2 Captain!) and `c3` (Slot 2, Team 1 -> Team 1 Minion!) join!
      for (const cl of [c2, c3]) {
        const j = newC2SPacket(76);
        j.writeU16(capDispIdx);
        j.writeU32(capRoomUid);
        j.writeU8(0);
        j.writeU8(1);
        j.writeU8(0);
        cl.send(j);
        expect((await cl.waitForOpcode(80)).readU8()).toBe(0);
      }

      // Test Captain reassignment on Team Switch (`C->S 88`):
      // Slot 0 switches from Team 1 -> Team 2 (`C->S 88 [u8(0x02)]`), so Slot 2 (Team 1) becomes the NEW Team 1 Captain!
      c1.clearOpcode(105);
      const swTo2 = newC2SPacket(88);
      swTo2.writeU8(0x02); // localIdx=0, newTeam=2
      c1.send(swTo2);
      const r105Sw1 = await c1.waitForOpcode(105);
      expect(r105Sw1.readU8()).toBe((0 << 4) | 2); // slot 0 -> team 2
      expect(r105Sw1.readU8()).toBe(1); // slot 0 is earliest slot in team 2 -> Captain!
      // Both slot 1 (demoted on team 2) and slot 2 (promoted on team 1) changed; verify valid non-0xF0 second slot byte!
      expect(r105Sw1.readU8()).not.toBe(0xf0);

      // Switch Slot 0 back to Team 1 (`C->S 88 [u8(0x01)]`) -> Slot 0 = Team 1 Captain, Slot 1 = Team 2 Captain, Slot 2 = Team 1 Minion!
      c1.clearOpcode(105);
      const swBack1 = newC2SPacket(88);
      swBack1.writeU8(0x01);
      c1.send(swBack1);
      await c1.waitForOpcode(105);

      // Ready `c2` and `c3` (`C->S 90`) and verify `S->C 104` 5th byte preserves `isCaptain` (`1` for Slot 1, `0` for Slot 2)!
      c1.clearOpcode(104);
      const rdy2 = newC2SPacket(90);
      rdy2.writeU8((1 << 4) | 1);
      c2.send(rdy2);
      const r104Slot1 = await c1.waitForOpcode(104);
      expect(r104Slot1.readU8()).toBe(1);
      r104Slot1.readRaw(3);
      expect(r104Slot1.readU8()).toBe(1); // Slot 1 is Team 2 Captain!

      c1.clearOpcode(104);
      const rdy3 = newC2SPacket(90);
      rdy3.writeU8((2 << 4) | 1);
      c3.send(rdy3);
      const r104Slot2 = await c1.waitForOpcode(104);
      expect(r104Slot2.readU8()).toBe(2);
      r104Slot2.readRaw(3);
      expect(r104Slot2.readU8()).toBe(0); // Slot 2 is Team 1 Minion (NOT Captain)!

      // Start Captain Mode match!
      c1.clearOpcode(113);
      c1.send(newC2SPacket(93));
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);
      await c3.waitForOpcode(113);

      // Test GM `admin_room_msg` (`S->C 184 [u8(2)]`) & `game_ping` (`S->C 182 [] -> C->S 145 [u8(1)]`)
      c1.clearOpcode(184);
      const rc184 = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "admin_room_msg", channelId: 1, roomNo: capDispIdx + 1, code: 2 }),
      });
      expect((await rc184.json() as { ok: boolean }).ok).toBe(true);
      const r184 = await c1.waitForOpcode(184);
      expect(r184.readU8()).toBe(2);

      c1.clearOpcode(182);
      const rc182 = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "game_ping", channelId: 1, roomNo: capDispIdx + 1 }),
      });
      expect((await rc182.json() as { ok: boolean }).ok).toBe(true);
      const r182 = await c1.waitForOpcode(182);
      expect(r182.remaining).toBe(0);

      const c145 = newC2SPacket(145);
      c145.writeU8(1);
      c1.send(c145);

      // Pop Team 1's CAPTAIN (Slot 0) via `C->S 113` subOp=0x4 (`BubblePoppedKill`, killer=Slot 1),
      // while Team 1's Minion (Slot 2) is STILL ALIVE!
      // Verify `CCaptainComponent` IMMEDIATELY settles the match in favor of Team 2 (`winTeamByte === 2`)
      // and `S->C 148` (`CGOGameResultCaptain::sub_4FE874` `0x004FE874`) writes exact Captain trailers!
      c1.clearOpcode(148);
      const popCap0 = newC2SPacket(113);
      popCap0.writeU8((0x4 << 4) | 0); // subOp=4, victim=Slot 0 (Team 1 Captain)
      popCap0.writeU16(60);
      popCap0.writeU16(60);
      popCap0.writeU8(1); // killer=Slot 1 (Team 2 Captain)
      c2.send(popCap0);

      const r148Cap = await c1.waitForOpcode(148);
      /* v96 */ expect(r148Cap.readU8()).toBe(0);
      /* winTeamByte */ expect(r148Cap.readU8()).toBe(2); // Team 2 won instantly despite Slot 2 still alive!
      /* guildFlag */ expect(r148Cap.readU8()).toBe(0);
      /* banner */ expect(r148Cap.readU8()).toBe(1);
      /* pad */ expect(r148Cap.readU8()).toBe(0);

      const capTrailers: Array<{ slot: number; isCap: number; bonus: number }> = [];
      for (let s = 0; s < 8; s++) {
        const occ = r148Cap.readU8();
        if (s <= 2) {
          expect(occ).toBe(1);
          /* uid */ r148Cap.readU32();
          /* resultCode */ r148Cap.readU8();
          /* kills */ r148Cap.readU8();
          /* saves */ r148Cap.readU8();
          r148Cap.readU8();
          /* exp */ r148Cap.readU32();
          /* lv */ r148Cap.readU8();
          /* expDelta */ r148Cap.readU32();
          /* lucciDelta */ r148Cap.readU16();
          r148Cap.readU16();
          /* grade */ r148Cap.readU16();
          r148Cap.readU8();
          r148Cap.readU8(); // TW perm(9)
          r148Cap.readU16();
          r148Cap.readU16();
          /* totalLucci */ r148Cap.readU32();
          // `CGOGameResultCaptain` (`0x004FE874`): `[u8 isCaptain, u32 bonusMarker]`
          const isCap = r148Cap.readU8();
          const bonus = r148Cap.readU32();
          capTrailers.push({ slot: s, isCap, bonus });
        } else {
          expect(occ).toBe(0); // Empty slots have NO extra bytes!
        }
      }
      expect(r148Cap.remaining).toBe(0);
      expect(capTrailers[0]).toEqual({ slot: 0, isCap: 1, bonus: 0xffffffff });
      expect(capTrailers[1]).toEqual({ slot: 1, isCap: 1, bonus: 1 }); // Winning Captain!
      expect(capTrailers[2]).toEqual({ slot: 2, isCap: 0, bonus: 0xffffffff });

      // `c3` leaves to Lobby; `c1` & `c2` leave to Lobby for Timebomb & Bula tests
      for (const cl of [c1, c2, c3]) {
        cl.send(newC2SPacket(83));
        await cl.waitForOpcode(13);
      }

      // ======================================================================
      // 3. `CTimebombComponent` (`gameMode = 13` 定時炸彈輪盤傳遞 `0x00509CA8`
      //    + `PTimebombServer` `S->C 183` `0x004379BA` 4-byte Little-Endian `u32LE`)
      // ======================================================================
      c1.clearOpcode(79);
      const mkTb = newC2SPacket(75);
      mkTb.writeStr("第八波定時炸彈傳遞");
      mkTb.writeStr("");
      mkTb.writeU8(13); // gameMode = 13 (`CTimebombComponent`)
      mkTb.writeU8(8);
      for (let i = 0; i < 8; i++) mkTb.writeU8(0);
      c1.send(mkTb);
      const r79Tb = await c1.waitForOpcode(79);
      expect(r79Tb.readU8()).toBe(0);
      const tbDispIdx = r79Tb.readU16();
      const tbRoomUid = r79Tb.readU32();

      const jTb = newC2SPacket(76);
      jTb.writeU16(tbDispIdx);
      jTb.writeU32(tbRoomUid);
      jTb.writeU8(0);
      jTb.writeU8(1);
      jTb.writeU8(0);
      c2.send(jTb);
      expect((await c2.waitForOpcode(80)).readU8()).toBe(0);

      const rdyTb = newC2SPacket(90);
      rdyTb.writeU8(1);
      c2.send(rdyTb);
      await c1.waitForOpcode(107);

      c1.clearOpcode(113);
      c1.send(newC2SPacket(93));
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);

      // Step A: Start Roulette (`C->S 146 [u8(1)] -> S->C 183 [u32LE(1)]`)
      c1.clearOpcode(183);
      const tbSpin = newC2SPacket(146);
      tbSpin.writeU8(1);
      c1.send(tbSpin);
      const r183Spin = await c1.waitForOpcode(183);
      expect(r183Spin.readU32LE()).toBe(1);
      expect(r183Spin.remaining).toBe(0);

      // Step B: Stop Roulette on Slot 0 (`C->S 146 [u8(3), u8(0)] -> S->C 183 [u32LE(2), u32LE(0)]`)
      c1.clearOpcode(183);
      const tbStop = newC2SPacket(146);
      tbStop.writeU8(3);
      tbStop.writeU8(0);
      c1.send(tbStop);
      const r183Stop = await c1.waitForOpcode(183);
      expect(r183Stop.readU32LE()).toBe(2);
      expect(r183Stop.readU32LE()).toBe(0);
      expect(r183Stop.remaining).toBe(0);

      // Step C: Collision Pass from Slot 0 -> Slot 1 (`C->S 146 [u8(5), u32BE(1)] -> S->C 183 [u32LE(3), u32LE(1)]` `0x0050B796`)
      await new Promise((r) => setTimeout(r, 170)); // respect 150ms anti-bounce cooldown
      c1.clearOpcode(183);
      const tbPass = newC2SPacket(146);
      tbPass.writeU8(5);
      tbPass.writeU32(1);
      c1.send(tbPass);
      const r183Pass = await c1.waitForOpcode(183);
      expect(r183Pass.readU32LE()).toBe(3);
      expect(r183Pass.readU32LE()).toBe(1);
      expect(r183Pass.remaining).toBe(0);

      // Step D: Fuse Expires on Slot 1 (`C->S 146 [u8(4)]`) -> Slot 1 explodes (`S->C 144`) & Slot 0's Team 1 wins (`S->C 148`)!
      c1.clearOpcode(144);
      c1.clearOpcode(148);
      const tbBoom = newC2SPacket(146);
      tbBoom.writeU8(4);
      c2.send(tbBoom);
      const r144Boom = await c1.waitForOpcode(144);
      expect(r144Boom.readU8() & 0x0f).toBe(1); // Slot 1 died from Timebomb!
      const r148Tb = await c1.waitForOpcode(148);
      r148Tb.readU8();
      expect(r148Tb.readU8()).toBe(1); // Team 1 won!

      for (const cl of [c1, c2]) {
        cl.send(newC2SPacket(83));
        await cl.waitForOpcode(13);
      }

      // ======================================================================
      // 4. `CBulaComponent` (`gameMode = 2, subRule = 2` 領地佔領模式 `S->C 178 / 179` `0x004F9765`)
      //    & Canonical `gameMode = 10` (`CSurvivalComponent`)
      // ======================================================================
      c1.clearOpcode(79);
      const mkBula = newC2SPacket(75);
      mkBula.writeStr("第八波領地佔領戰");
      mkBula.writeStr("");
      mkBula.writeU8(2); // gameMode = 2
      mkBula.writeU8(8);
      for (let i = 0; i < 8; i++) mkBula.writeU8(0);
      mkBula.writeU8(2); // subRule = 2 -> `CBulaComponent`!
      mkBula.writeU32(server.assets.getDefaultMap().mapId);
      c1.send(mkBula);
      const r79Bula = await c1.waitForOpcode(79);
      expect(r79Bula.readU8()).toBe(0);
      const bulaDispIdx = r79Bula.readU16();
      const bulaRoomUid = r79Bula.readU32();

      const jBula = newC2SPacket(76);
      jBula.writeU16(bulaDispIdx);
      jBula.writeU32(bulaRoomUid);
      jBula.writeU8(0);
      jBula.writeU8(1);
      jBula.writeU8(0);
      c2.send(jBula);
      expect((await c2.waitForOpcode(80)).readU8()).toBe(0);

      const rdyBula = newC2SPacket(90);
      rdyBula.writeU8(1);
      c2.send(rdyBula);
      await c1.waitForOpcode(107);

      c1.clearOpcode(178);
      c1.send(newC2SPacket(93));
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);

      // Initial `S->C 178` (`sub_4F934D`) seeds starting territory tiles!
      const r178 = await c1.waitForOpcode(178);
      const seedCnt = r178.readU8();
      expect(seedCnt).toBe(2);

      // Capture 2 tiles via `C->S 139` -> broadcasts `S->C 179 [u8 slot, u8 cnt, cnt × [u8 col, u8 row], u8 pts, u8 dropCnt]`!
      c1.clearOpcode(179);
      const cap139 = newC2SPacket(139);
      cap139.writeU8(0); // slot 0
      cap139.writeU8(2); // 2 tiles
      cap139.writeU8(3);
      cap139.writeU8(4);
      cap139.writeU8(4);
      cap139.writeU8(4);
      c1.send(cap139);

      const r179 = await c1.waitForOpcode(179);
      expect(r179.readU8()).toBe(0); // slot 0
      expect(r179.readU8()).toBe(2); // 2 tiles
      expect(r179.readU8()).toBe(3);
      expect(r179.readU8()).toBe(4);
      expect(r179.readU8()).toBe(4);
      expect(r179.readU8()).toBe(4);
      expect(r179.readU8()).toBe(10); // pts
      expect(r179.readU8()).toBe(0); // dropCnt
      expect(r179.remaining).toBe(0);

      // End Bula match via `C->S 120` (Time-Up Draw) and verify canonical `gameMode = 10` (`CSurvivalComponent`)
      c1.clearOpcode(148);
      c1.send(newC2SPacket(120));
      await c1.waitForOpcode(148);

      for (const cl of [c1, c2]) {
        cl.send(newC2SPacket(83));
        await cl.waitForOpcode(13);
      }

      // Quick verification of canonical `gameMode = 10` (`CSurvivalComponent` `sub_4F8260` `0x004F8260`)
      c1.clearOpcode(79);
      const mkSurv10 = newC2SPacket(75);
      mkSurv10.writeStr("第八波正統模式10復活戰");
      mkSurv10.writeStr("");
      mkSurv10.writeU8(10); // canonical CA.exe `gameMode = 10`!
      mkSurv10.writeU8(8);
      for (let i = 0; i < 8; i++) mkSurv10.writeU8(0);
      c1.send(mkSurv10);
      const r79S10 = await c1.waitForOpcode(79);
      expect(r79S10.readU8()).toBe(0);
      const s10Disp = r79S10.readU16();
      const s10Uid = r79S10.readU32();

      const jS10 = newC2SPacket(76);
      jS10.writeU16(s10Disp);
      jS10.writeU32(s10Uid);
      jS10.writeU8(0);
      jS10.writeU8(1);
      jS10.writeU8(0);
      c2.send(jS10);
      await c2.waitForOpcode(80);
      const rdyS10 = newC2SPacket(90);
      rdyS10.writeU8(1);
      c2.send(rdyS10);
      await c1.waitForOpcode(107);
      c1.send(newC2SPacket(93));
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);

      c1.clearOpcode(152);
      c1.clearOpcode(159);
      const popS10 = newC2SPacket(113);
      popS10.writeU8((0x4 << 4) | 1);
      popS10.writeU16(60);
      popS10.writeU16(60);
      popS10.writeU8(0);
      c1.send(popS10);
      const r152S10 = await c1.waitForOpcode(152);
      expect(r152S10.readU8()).toBe(1);
      expect(r152S10.readU8()).toBe(0);
      const r159S10 = await c1.waitForOpcode(159);
      expect(r159S10.readU8()).toBe(1);
      expect(r159S10.readU8()).toBe(4); // 5 -> 4 lives!

      c1.clearOpcode(148);
      c1.send(newC2SPacket(120));
      await c1.waitForOpcode(148);

      // ======================================================================
      // 5. `CChattingStage` (`Stage 17` 12-Seat Café Room `0x004B6418` on `category = 128` Channel!)
      //    Verifies `CExchangeLobbyStrategy::sub_4CAC9F -> S->C 79 (sub_4CABE3)`, 12-slot `S->C 83`,
      //    2-byte `S->C 109` (`0x004B20F6`), 6-byte `S->C 115` (`0x004B17D9`), and `S->C 117` Host Exit!
      // ======================================================================
      const cafeCfg = createDefaultConfig({
        sqlitePath: ":memory:",
        gatewayTcpPort: 0,
        gatewayUdpPort: 0,
        channelTcpPort: 0,
        channelUdpPort: 0,
        guildTcpPort: 0,
        adminHttpPort: 0,
        channels: [
          {
            id: 1,
            name: "浪漫聊天咖啡廳",
            category: 128, // Triggers `CExchangeLobbyStrategy` + `Stage 17: CChattingStage`!
            minLv: 1,
            maxLv: 99,
            maxUsers: 200,
          },
        ],
      });
      const cafeServer = new BnbTwV22Server(cafeCfg);
      await cafeServer.start();
      const cafeHost = new SimulatedBnbClient();
      const cafeGuest = new SimulatedBnbClient();
      try {
        const loginCafe = async (cl: SimulatedBnbClient, id: string) => {
          await cl.connect("127.0.0.1", cafeServer.config.gatewayTcpPort);
          const c0 = newC2SPacket(0);
          c0.writeU32(cafeServer.assets.fxdynimginfoSsd.c2sHash);
          c0.writeU32(cafeServer.assets.csysstrSsd.c2sHash);
          c0.writeU32(cafeServer.assets.multisvrSsd.c2sHash);
          c0.writeU32(cafeServer.assets.filterstrSsd.c2sHash);
          cl.send(c0);
          await cl.waitForOpcode(53);

          const c2Pkt = newC2SPacket(2);
          c2Pkt.writeU8(1);
          c2Pkt.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
          c2Pkt.writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
          c2Pkt.writeZeros(16);
          c2Pkt.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
          cl.send(c2Pkt);
          const r4 = await cl.waitForOpcode(4);
          r4.readU8();
          r4.readU16();
          r4.readU8();
          r4.readU32();
          r4.readU32();
          r4.readU32();
          r4.readU32();
          const nick = r4.readStr();
          r4.readU8();
          const skey = r4.readU32();
          cl.close();

          await cl.connect("127.0.0.1", cafeServer.config.channelTcpPort);
          const c6 = newC2SPacket(6);
          c6.writeU8(1);
          c6.writeStr(nick);
          c6.writeU32(skey);
          c6.writeU32(skey);
          c6.writeU8(0);
          c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
          c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
          cl.send(c6);
          await cl.waitForOpcode(13);
          return nick;
        };

        const hostNick = await loginCafe(cafeHost, "咖啡廳店長");
        await loginCafe(cafeGuest, "咖啡廳貴賓");

        // Create 12-seat Café room via `CExchangeLobbyStrategy::sub_4CAC9F` (`[u8 hasPw(0), str title, u8 localCnt(1), u8 bomber(0), u8 theme(3)]`)
        cafeHost.clearOpcode(79);
        cafeHost.clearOpcode(109);
        const mkCafe = newC2SPacket(75);
        mkCafe.writeU8(0); // hasPw = 0
        mkCafe.writeStr("午後陽光12人咖啡廳");
        mkCafe.writeU8(1); // localCnt = 1
        mkCafe.writeU8(0); // bomberPref = 0
        mkCafe.writeU8(3); // theme = 3
        cafeHost.send(mkCafe);

        // Verify `S->C 79` matches `CExchangeLobbyStrategy::sub_4CABE3` (`[u8(0), u8(1=Stage17), u16 dispIdx, u32 roomUid]`)!
        const r79Cafe = await cafeHost.waitForOpcode(79);
        expect(r79Cafe.readU8()).toBe(0);
        expect(r79Cafe.readU8()).toBe(1); // 1 -> Stage 17 (`CChattingStage`)!
        const cafeDispIdx = r79Cafe.readU16();
        const cafeRoomUid = r79Cafe.readU32();
        expect(r79Cafe.remaining).toBe(0);

        // Verify initial `S->C 109` in `CChattingStage` is EXACTLY 2 bytes (`[u16 themeId(3)]` `0x004B20F6`)!
        const r109CafeInit = await cafeHost.waitForOpcode(109);
        expect(r109CafeInit.readU16()).toBe(3);
        expect(r109CafeInit.remaining).toBe(0);

        // Guest inspects 12-seat Café room via `C->S 67 -> S->C 83` (`CExchangeLobbyStrategy::sub_4CAE5C` 12 slots)!
        cafeGuest.clearOpcode(83);
        const qCafe67 = newC2SPacket(67);
        qCafe67.writeU16(cafeDispIdx);
        qCafe67.writeU32(cafeRoomUid);
        cafeGuest.send(qCafe67);
        const r83Cafe = await cafeGuest.waitForOpcode(83);
        expect(r83Cafe.readU8()).toBe(1);
        expect(r83Cafe.readU8()).toBe(1); // seat 0 occupied
        r83Cafe.readU8();
        expect(r83Cafe.readStr()).toBe(hostNick);
        r83Cafe.readU16();
        r83Cafe.readU8();
        r83Cafe.readU8();
        for (let i = 1; i < 12; i++) {
          expect(r83Cafe.readU8()).toBe(0); // seats 1..11 empty (`12` total slots!)
        }
        r83Cafe.readU32(); // mapId
        expect(r83Cafe.remaining).toBe(0);

        // Guest joins Café room (`C->S 76 -> S->C 80 [u8(0), u8(1), u16 dispIdx, u8(0)]`)!
        cafeGuest.clearOpcode(80);
        const jCafe = newC2SPacket(76);
        jCafe.writeU16(cafeDispIdx);
        jCafe.writeU32(cafeRoomUid);
        jCafe.writeU8(0);
        jCafe.writeU8(1);
        jCafe.writeU8(0);
        cafeGuest.send(jCafe);
        const r80Cafe = await cafeGuest.waitForOpcode(80);
        expect(r80Cafe.readU8()).toBe(0);
        expect(r80Cafe.readU8()).toBe(1); // non-zero -> Stage 17 (`CChattingStage`)!
        expect(r80Cafe.readU16()).toBe(cafeDispIdx);
        expect(r80Cafe.readU8()).toBe(0);

        // Host changes Café theme (`C->S 87 [u16(5)] -> 2-byte S->C 109 [u16(5)]`)!
        cafeGuest.clearOpcode(109);
        const chTheme = newC2SPacket(87);
        chTheme.writeU16(5);
        cafeHost.send(chTheme);
        const r109Theme = await cafeGuest.waitForOpcode(109);
        expect(r109Theme.readU16()).toBe(5);
        expect(r109Theme.remaining).toBe(0); // Strictly 2 bytes!

        // Guest moves & strikes pose (`C->S 95 [u8(1), u8(6), u8(8), u16(4)] -> 6-byte S->C 115 [u8(1), u8(6), u8(1), u8(8), u16(4)]` `0x004B17D9`)!
        cafeHost.clearOpcode(115);
        const mvCafe = newC2SPacket(95);
        mvCafe.writeU8(1); // slot 1
        mvCafe.writeU8(6); // seatX
        mvCafe.writeU8(8); // seatY
        mvCafe.writeU16(4); // poseId
        cafeGuest.send(mvCafe);
        const r115Cafe = await cafeHost.waitForOpcode(115);
        expect(r115Cafe.readU8()).toBe(1);
        expect(r115Cafe.readU8()).toBe(6);
        expect(r115Cafe.readU8()).toBe(1); // subAct = 1
        expect(r115Cafe.readU8()).toBe(8);
        expect(r115Cafe.readU16()).toBe(4);
        expect(r115Cafe.remaining).toBe(0); // Strictly 6 bytes!

        // Host exits Café room (`C->S 83`) -> Guest receives `S->C 117 []` (`"ChatRoomMasterExit"` `0x004B609B`)!
        cafeGuest.clearOpcode(117);
        cafeHost.send(newC2SPacket(83));
        const r117Exit = await cafeGuest.waitForOpcode(117);
        expect(r117Exit.remaining).toBe(0);
        expect(cafeServer.world.roomsByChannel.get(1)!.size).toBe(0);
      } finally {
        cafeHost.close();
        cafeGuest.close();
        cafeServer.stop();
      }
    } finally {
      c1.close();
      c2.close();
      c3.close();
    }
  });

  test("15. Wave 9 Binary Audit: 2P Split-Screen (C->S 2/6/31), Bonus & Multi-Stage (S->C 166 + C->S 129/130), Pet/Telemetry (135/143/148), Hedgehog Mode 11, Guild War & Survival S->C 148 + AI Bots (n2_3=2), TW Quest (C->S 303 -> S->C 248), Couple Ring 2-Byte Accept + S->C 256, and Grade Notice (C->S 294 -> S->C 241)", async () => {
    const dualClient = new SimulatedBnbClient();
    const pA = new SimulatedBnbClient();
    const pB = new SimulatedBnbClient();

    const loginSingle = async (cl: SimulatedBnbClient, id: string) => {
      await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
      const p2 = newC2SPacket(2);
      p2.writeU8(1);
      p2.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
      p2.writeKeyStr("pw1234", KEY_STR_SEEDS.LOGIN_PW);
      cl.send(p2);
      const r4 = await cl.waitForOpcode(4);
      expect(r4.readU8()).toBe(0);
      r4.readU16();
      expect(r4.readU8()).toBe(1);
      r4.readU32();
      r4.readU32();
      r4.readU32();
      const uid = r4.readU32();
      const nick = r4.readStr();
      r4.readU8();
      const skey = r4.readU32();
      cl.close();

      await cl.connect("127.0.0.1", server.config.channelTcpPort);
      const c6 = newC2SPacket(6);
      c6.writeU8(1);
      c6.writeStr(nick);
      c6.writeU32(skey);
      c6.writeU32(skey);
      c6.writeU8(0);
      c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
      c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      cl.send(c6);
      await cl.waitForOpcode(13);
      return { uid, nick, skey };
    };

    try {
      // ======================================================================
      // 1. 2P Local Split-Screen (`1P + 2P` 同機雙人 `C->S 2` `acctCnt=2` + `C->S 6` `0x005D893D` `cnt=2`)
      // ======================================================================
      await dualClient.connect("127.0.0.1", server.config.gatewayTcpPort);
      const p2Dual = newC2SPacket(2);
      p2Dual.writeU8(2); // 1P + 2P on same PC!
      p2Dual.writeKeyStr("split_1p", KEY_STR_SEEDS.LOGIN_ID);
      p2Dual.writeKeyStr("pw1234", KEY_STR_SEEDS.LOGIN_PW);
      p2Dual.writeKeyStr("split_2p", KEY_STR_SEEDS.LOGIN_ID);
      p2Dual.writeKeyStr("pw1234", KEY_STR_SEEDS.LOGIN_PW);
      dualClient.send(p2Dual);

      const r4Dual = await dualClient.waitForOpcode(4);
      expect(r4Dual.readU8()).toBe(0);
      r4Dual.readU16();
      expect(r4Dual.readU8()).toBe(2); // 2 accounts returned!

      const readLoginAcct = () => {
        r4Dual.readU32();
        r4Dual.readU32();
        r4Dual.readU32();
        const uid = r4Dual.readU32();
        const nick = r4Dual.readStr();
        r4Dual.readU8();
        const skey = r4Dual.readU32();
        r4Dual.readStr();
        r4Dual.readU32();
        r4Dual.readU8();
        r4Dual.readU16();
        r4Dual.readU8();
        r4Dual.readU8();
        r4Dual.readU8();
        r4Dual.readU32();
        r4Dual.readU16();
        return { uid, nick, skey };
      };
      const acct1P = readLoginAcct();
      const acct2P = readLoginAcct();
      expect(acct1P.nick).not.toBe(acct2P.nick);
      dualClient.close();

      // Connect to ChannelServer using `sub_5D893D` (`cnt = 2`, 2 × `[str, u32 skeyA, u32 skeyB] + 9B PE CRC`)!
      await dualClient.connect("127.0.0.1", server.config.channelTcpPort);
      const c6Dual = newC2SPacket(6);
      c6Dual.writeU8(2);
      c6Dual.writeStr(acct1P.nick);
      c6Dual.writeU32(acct1P.skey);
      c6Dual.writeU32(acct1P.skey);
      c6Dual.writeStr(acct2P.nick);
      c6Dual.writeU32(acct2P.skey);
      c6Dual.writeU32(acct2P.skey);
      c6Dual.writeU8(0);
      c6Dual.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
      c6Dual.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      dualClient.send(c6Dual);

      const r16First = await dualClient.waitForOpcode(16);
      expect(r16First.readU8()).toBe(0); // 1P local slot = 0
      const r16Second = await dualClient.waitForOpcode(16);
      expect(r16Second.readU8()).toBe(1); // 2P local slot = 1!
      await dualClient.waitForOpcode(13);

      // Create room with 2P Split-Screen -> automatically occupies Slot 0 (1P Host) AND Slot 1 (2P)!
      dualClient.clearOpcode(79);
      const mkDual = newC2SPacket(75);
      mkDual.writeStr("同機雙人2P房");
      mkDual.writeStr("");
      mkDual.writeU8(0); // gameMode = 0
      mkDual.writeU8(8); // slotCnt = 8
      for (let i = 0; i < 8; i++) mkDual.writeU8(0);
      dualClient.send(mkDual);
      await dualClient.waitForOpcode(79);

      const dualSess = server.world.sessionsByUid.get(acct1P.uid)!;
      const dualRoom = server.world.roomsByChannel.get(dualSess.channelId)!.get(dualSess.roomNo)!;
      expect(dualRoom.slots[0]!.user?.uid).toBe(acct1P.uid);
      expect(dualRoom.slots[0]!.localPlayerIdx).toBe(0);
      expect(dualRoom.slots[1]!.user?.uid).toBe(acct2P.uid);
      expect(dualRoom.slots[1]!.localPlayerIdx).toBe(1);

      // Leave room (`C->S 83`) to keep channel clean for next subtests
      dualClient.send(newC2SPacket(83));
      await dualClient.waitForOpcode(13);

      // ======================================================================
      // 2. Native TW Quest Log (`C->S 303` Direct + `C->S 318` Shop Tunnel -> `S->C 248`)
      //    & Couple Ring 2-Byte Accept Bugfix (`C->S 304/305/306` ⇄ `S->C 251/252/253/254/256`)
      // ======================================================================
      const uA = await loginSingle(pA, "wave9_alpha");
      const uB = await loginSingle(pB, "wave9_bravo");

      // Test `C->S 303 [u8(0)]` (`CQuestWnd` TW native quest query) -> `S->C 248`
      pA.clearOpcode(248);
      const q303 = newC2SPacket(303);
      q303.writeU8(0);
      pA.send(q303);
      const r248Direct = await pA.waitForOpcode(248);
      expect(r248Direct.readU8()).toBe(0); // localIdx = 0
      expect(r248Direct.readU32()).toBeGreaterThanOrEqual(101);
      const qCnt = r248Direct.readU32();
      expect(qCnt).toBeGreaterThanOrEqual(3);
      expect(r248Direct.remaining).toBe(qCnt * 28);

      // Also test `C->S 318` Shop-Tunnel-wrapped `C->S 303` (`sub_5AA68F`) -> `S->C 248`!
      pA.clearOpcode(248);
      const inner303 = newC2SPacket(303);
      inner303.writeU8(0);
      const inner303Bytes = inner303.toPayloadBytes();
      const wrap318 = newC2SPacket(318);
      wrap318.writeU32(inner303Bytes.length);
      wrap318.writeRaw(inner303Bytes);
      pA.send(wrap318);
      const r248Tunneled = await pA.waitForOpcode(248);
      expect(r248Tunneled.readU8()).toBe(0);

      // Test `C->S 315` (`[u32 basketId, u8 localIdx]` -> `S->C 259`) + `C->S 308 []` Close + `C->S 310` + `C->S 338`
      pA.clearOpcode(259);
      const p315 = newC2SPacket(315);
      p315.writeU32(2);
      p315.writeU8(0);
      pA.send(p315);
      const r259 = await pA.waitForOpcode(259);
      expect(r259.readU32()).toBeGreaterThan(0);
      const sessA = server.world.sessionsByUid.get(uA.uid)!;
      expect(sessA.lastGachaponPreview?.itemIdx).toBe(2);

      pA.send(newC2SPacket(308));
      const p310 = newC2SPacket(310);
      p310.writeU8(0);
      pA.send(p310);
      pA.send(newC2SPacket(338));
      await new Promise((res) => setTimeout(res, 25));
      expect(sessA.lastGachaponPreview).toBeNull();
      expect(sessA.giftNoticeAcked).toBe(true);
      expect(sessA.lastStageTelemetryAtMs).toBeGreaterThan(0);

      // Test Couple Proposal Rejection (`C->S 304 -> S->C 251 -> C->S 305 [u8(0), u8(0)] -> S->C 253 [0, 3, responderNick]`)!
      pB.clearOpcode(251);
      pA.clearOpcode(253);
      const prop1 = newC2SPacket(304);
      prop1.writeU8(0); // localIdx = 0
      prop1.writeStr(uB.nick);
      prop1.writeStr("先測試拒絕流程！");
      pA.send(prop1);
      const r251First = await pB.waitForOpcode(251);
      expect(r251First.readU8()).toBe(0);
      expect(r251First.readStr()).toBe(uA.nick);

      const rej305 = newC2SPacket(305);
      rej305.writeU8(0); // localPlayerIdx = 0
      rej305.writeU8(0); // accept = 0 (Decline!)
      pB.send(rej305);
      const r253Rej = await pA.waitForOpcode(253);
      expect(r253Rej.readU8()).toBe(0);
      expect(r253Rej.readU8()).toBe(3); // rejection code
      expect(r253Rej.readStr()).toBe(uB.nick);

      // Test Real `CA.exe` 2-Byte Couple Accept (`C->S 305 [u8 localIdx(0), u8 accept(1)]` `0x005B9FF0`) -> `S->C 252` + `S->C 256` Partner Card!
      pB.clearOpcode(251);
      pA.clearOpcode(252);
      pB.clearOpcode(252);
      pA.clearOpcode(256);
      pB.clearOpcode(256);
      const prop2 = newC2SPacket(304);
      prop2.writeU8(0);
      prop2.writeStr(uB.nick);
      prop2.writeStr("願意結為情侶嗎？");
      pA.send(prop2);
      await pB.waitForOpcode(251);

      const acc305 = newC2SPacket(305);
      acc305.writeU8(0); // localPlayerIdx = 0 (previously misread as accept=0!)
      acc305.writeU8(1); // accept = 1 (YES!)
      pB.send(acc305);

      const r252A = await pA.waitForOpcode(252);
      expect(r252A.readU8()).toBe(0);
      expect(r252A.readU8()).toBe(12); // CoupleCreated!
      expect(r252A.readStr()).toBe(uA.nick);
      expect(r252A.readStr()).toBe(uB.nick);
      expect(r252A.readU8()).toBeGreaterThanOrEqual(1);

      // Verify `S->C 256` (`0x004B96F3` -> `sub_4A527F` -> `sub_4A4FBD` `CCoupleInfo` Partner Card)!
      const r256A = await pA.waitForOpcode(256);
      expect(r256A.readU8()).toBe(1); // has couple partner!
      expect(r256A.readStr()).toBe(uB.nick);
      r256A.readU8(); // sex
      r256A.readU8(); // level
      r256A.readU32(); // exp
      r256A.readU16(); // grade
      r256A.readU32(); // wins
      r256A.readU32(); // draws
      r256A.readU32(); // losses
      r256A.readU32(); // lucci
      r256A.readU8(); // vip
      r256A.readU16(); // ladder
      r256A.readU16();
      r256A.readU16();
      r256A.readU16();
      expect(r256A.readU32()).toBeGreaterThanOrEqual(1); // ringType
      expect(r256A.readU8()).toBe(1); // partnerOnline = 1!
      expect(r256A.remaining).toBe(0);

      // Test Breakup (`C->S 306 [u8(0)]`) -> `pA` gets `S->C 254 [0]` and `pB` gets `S->C 253 [0, 2, uA.nick]` (`"LeaveCouple"`)!
      pA.clearOpcode(254);
      pB.clearOpcode(253);
      const brk306 = newC2SPacket(306);
      brk306.writeU8(0);
      pA.send(brk306);
      expect((await pA.waitForOpcode(254)).readU8()).toBe(0);
      const r253Leave = await pB.waitForOpcode(253);
      expect(r253Leave.readU8()).toBe(0);
      expect(r253Leave.readU8()).toBe(2); // n2 == 2 -> `"LeaveCouple"`!
      expect(r253Leave.readStr()).toBe(uA.nick);

      // Test `C->S 31` (`0x005D8494` Add 2P dynamically in Lobby) -> `S->C 16` (`lp = 1`)!
      pB.clearOpcode(16);
      const add2p = newC2SPacket(31);
      add2p.writeU8(1);
      add2p.writeKeyStr("bravo_sub2p", KEY_STR_SEEDS.LOGIN_ID);
      add2p.writeKeyStr("pw1234", KEY_STR_SEEDS.LOGIN_PW);
      pB.send(add2p);
      const r16Sub = await pB.waitForOpcode(16);
      expect(r16Sub.readU8()).toBe(1); // localPlayerIdx = 1!
      // Keep `pB` as 1P for subsequent 1v1 Guild War & Hedgehog tests
      server.world.sessionsByUid.get(uB.uid)!.accounts.splice(1);

      // ======================================================================
      // 3. Multi-Stage Progression & Bonus Coin Stage (`S->C 166` `0x004F59E4` ⇄ `C->S 129 / 130`),
      //    Pet/Quick-Box Rescue (`C->S 143` `0x00587967`), Stat Telemetry (`C->S 135` `0x004EA8FA`),
      //    and AI Computer Bot (`n2_3 == 2` `"AIName"` in `S->C 148`!)
      // ======================================================================
      pA.clearOpcode(79);
      const mkCoop = newC2SPacket(75);
      mkCoop.writeStr("多關卡與AI電腦測試");
      mkCoop.writeStr("");
      mkCoop.writeU8(14); // `CStageClearComponent` (`gameMode = 14`)
      mkCoop.writeU8(8); // slotCnt = 8
      for (let i = 0; i < 8; i++) mkCoop.writeU8(0);
      pA.send(mkCoop);
      const r79Coop = await pA.waitForOpcode(79);
      expect(r79Coop.readU8()).toBe(0);

      const coopRoom = server.world.roomsByChannel.get(sessA.channelId)!.get(sessA.roomNo)!;
      coopRoom.maxStages = 2; // Enable 2-stage auto progression!

      // Add an AI Computer Opponent (`isAiBot = true`, `n2_3 = 2` in `S->C 148`)!
      pA.clearOpcode(102);
      const botSlot = server.world.addAiBotToRoom(coopRoom, 1);
      expect(botSlot).not.toBeNull();
      expect(botSlot!.isAiBot).toBe(true);
      await pA.waitForOpcode(102);

      // Start match (`C->S 93 -> S->C 113`)
      pA.clearOpcode(113);
      pA.send(newC2SPacket(93));
      await pA.waitForOpcode(113);

      // Send `C->S 111` (Ready Ack), `C->S 135` (`5 × u32` Stat Telemetry), and `C->S 148` (`[u8, u32, u8]` Relay Ack)
      pA.send(newC2SPacket(111));
      const p135 = newC2SPacket(135);
      for (let k = 1; k <= 5; k++) p135.writeU32(k * 100);
      pA.send(p135);
      const p148Ack = newC2SPacket(148);
      p148Ack.writeU8(0);
      p148Ack.writeU32(uA.uid);
      p148Ack.writeU8(7);
      pA.send(p148Ack);
      await new Promise((res) => setTimeout(res, 25));
      expect(coopRoom.match!.players.get(0)!.clientReadyAck).toBe(true);
      expect(coopRoom.match!.players.get(0)!.statTelemetry).toEqual([100, 200, 300, 400, 500]);
      expect(coopRoom.match!.lastResultAck?.subCode).toBe(7);

      // Trap Slot 0 in a water-bubble and rescue via `C->S 143` (`0x00587967` Pet/Quick-Box Skill)!
      coopRoom.match!.players.get(0)!.trapped = true;
      coopRoom.match!.players.get(0)!.trappedSinceMs = Date.now();
      pA.clearOpcode(144);
      const p143 = newC2SPacket(143);
      p143.writeStr("pet_angel");
      p143.writeU8(0); // slotIdx = 0
      p143.writeU8(1); // boxIdx = 1
      pA.send(p143);
      const r144Pet = await pA.waitForOpcode(144);
      expect(r144Pet.readU8()).toBe((0x7 << 4) | 0); // PlayerRevive!
      expect(coopRoom.match!.players.get(0)!.trapped).toBe(false);

      // Trigger Bonus Coin Stage (`S->C 166` Mode `1` `CGOBonusGlyph` `0x004F588D` + `S->C 170` Coin Bags -> `C->S 129 [u8(1)]`)!
      pA.clearOpcode(166);
      pA.clearOpcode(170);
      expect(server.world.triggerBonusStage(coopRoom)).toBe(true);
      const r166Bonus = await pA.waitForOpcode(166);
      expect(r166Bonus.readU8()).toBe(1); // Mode 1 = Enter Bonus Stage!
      r166Bonus.readU32(); // newRngSeed
      expect(r166Bonus.readU16()).toBeGreaterThan(0); // bonusMapId
      for (let i = 0; i < 8; i++) r166Bonus.readU8(); // 8 slot flags
      expect(r166Bonus.remaining).toBe(0);
      await pA.waitForOpcode(170); // Bonus Lucci Coin Bag!

      const ack129 = newC2SPacket(129);
      ack129.writeU8(1);
      pA.send(ack129);
      await new Promise((res) => setTimeout(res, 20));
      expect(coopRoom.match!.bonusStageAckSlots?.has(0)).toBe(true);

      // Return from Bonus Stage (`S->C 166` Mode `0` `sub_4F439E`: `[u8(0), u32 rngSeed]`)!
      pA.clearOpcode(166);
      expect(server.world.returnFromBonusStage(coopRoom)).toBe(true);
      const r166Return = await pA.waitForOpcode(166);
      expect(r166Return.readU8()).toBe(0);
      r166Return.readU32();
      expect(r166Return.remaining).toBe(0);

      // Defeat Stage 1 monsters -> automatically advances to Stage 2 via `S->C 166` Mode `2` (`CGOStageChangeGlyph` -> `C->S 130`)!
      pA.clearOpcode(166);
      for (const mon of coopRoom.match!.monsters.values()) {
        for (let hit = 0; hit < 5; hit++) {
          const hitPkt = newC2SPacket(137);
          hitPkt.writeU16(mon.monsterUid);
          pA.send(hitPkt);
        }
      }
      const r166Stage2 = await pA.waitForOpcode(166);
      expect(r166Stage2.readU8()).toBe(2); // Mode 2 = Stage Change!
      r166Stage2.readU32(); // newRngSeed
      expect(r166Stage2.readU16()).toBeGreaterThan(0); // nextMapId
      expect(r166Stage2.readU8()).toBe(2); // Stage 2!
      expect(r166Stage2.remaining).toBe(0);

      const ack130 = newC2SPacket(130);
      ack130.writeU8(1);
      pA.send(ack130);
      await new Promise((res) => setTimeout(res, 20));
      expect(coopRoom.match!.nextStageAckSlots?.has(0)).toBe(true);

      // Settle match (`C->S 153`) and verify AI Bot Slot 1 encodes `n2_3 == 2` (`[u8(2), u8 res, u8 kills, u8 saves, u16 bonus]`)!
      pA.clearOpcode(148);
      const stageClear = newC2SPacket(153);
      stageClear.writeU8(0).writeU8(0).writeU8(0);
      pA.send(stageClear);
      const r148Ai = await pA.waitForOpcode(148);
      r148Ai.readU8();
      r148Ai.readU8();
      expect(r148Ai.readU8()).toBe(0); // normal non-guild result
      r148Ai.readU8();
      r148Ai.readU8();
      // Slot 0 = Human (`n2_3 == 1`, 33 bytes after `n2_3`)
      expect(r148Ai.readU8()).toBe(1);
      r148Ai.readRaw(33);
      // Slot 1 = AI Bot (`n2_3 == 2`, 5 bytes after `n2_3`: `[u8 res, u8 kills, u8 saves, u16 bonus]`)!
      expect(r148Ai.readU8()).toBe(2);
      r148Ai.readU8();
      r148Ai.readU8();
      r148Ai.readU8();
      expect(r148Ai.readU16()).toBe(0);
      for (let s = 2; s < 8; s++) {
        expect(r148Ai.readU8()).toBe(0);
      }
      expect(r148Ai.remaining).toBe(0);

      // Leave coop room (`C->S 83`) and test `C->S 294 [] -> S->C 241` (`CLobbyStage` Grade/Ladder Promotion Notice `0x004C5FB4`)!
      pA.send(newC2SPacket(83));
      await pA.waitForOpcode(13);
      pA.clearOpcode(241);
      pA.send(newC2SPacket(294));
      const r241 = await pA.waitForOpcode(241);
      expect(r241.readStr().length).toBeGreaterThan(0);
      expect(r241.readU32()).toBeGreaterThanOrEqual(1); // newGrade
      r241.readU32(); // prevGrade
      expect(r241.readU32()).toBeGreaterThan(0); // totalExp
      r241.readU32(); // gradeDelta
      r241.readU32(); // ladderPoint
      r241.readU32(); // ladderDelta
      expect(r241.readU32()).toBeGreaterThan(0); // bonusLucci
      expect(r241.remaining).toBe(0);

      // ======================================================================
      // 4. `CHedgehogComponent` (`gameMode = 11` `0x004FFB32`) & Official Guild War
      //    (`CGOGameResultGuildSurvival` `0x00507DE4` on `gameMode = 10` -> `isGuildWarResult = 1` + `[u8 rank, u8 combo]`)!
      // ======================================================================
      const gAlpha = server.db.createGuild(uA.uid, "烈焰騎士團", "紅方公會", "必勝")!;
      const gBravo = server.db.createGuild(uB.uid, "冰霜守護團", "藍方公會", "必勝")!;
      expect(gAlpha).not.toBeNull();
      expect(gBravo).not.toBeNull();
      server.world.sessionsByUid.get(uA.uid)!.accounts[0] = server.db.getAccountByUid(uA.uid)!;
      server.world.sessionsByUid.get(uB.uid)!.accounts[0] = server.db.getAccountByUid(uB.uid)!;

      // Verify `C->S 284` (`CNexonClubDlg`) returns `S->C 243` Guild Roster!
      pA.clearOpcode(243);
      pA.send(newC2SPacket(284));
      const r243Club = await pA.waitForOpcode(243);
      expect(r243Club.readU8()).toBe(15);
      expect(r243Club.readU8()).toBe(1);

      // Create `gameMode = 11` (`CHedgehogComponent`) room first, test Hedgehog bubble prick!
      pA.clearOpcode(79);
      const mkHedge = newC2SPacket(75);
      mkHedge.writeStr("刺蝟變身公會戰");
      mkHedge.writeStr("");
      mkHedge.writeU8(11); // `CHedgehogComponent` (`gameMode = 11`)!
      mkHedge.writeU8(8);
      for (let i = 0; i < 8; i++) mkHedge.writeU8(0);
      pA.send(mkHedge);
      const r79Hedge = await pA.waitForOpcode(79);
      expect(r79Hedge.readU8()).toBe(0);
      const hDispIdx = r79Hedge.readU16();
      const hRoomUid = r79Hedge.readU32();

      const jB = newC2SPacket(76);
      jB.writeU16(hDispIdx);
      jB.writeU32(hRoomUid);
      jB.writeU8(0);
      jB.writeU8(1);
      jB.writeU8(0);
      pB.send(jB);
      await pB.waitForOpcode(80);

      // Ready `pB` & start Hedgehog Guild War!
      pA.clearOpcode(107);
      const rdyB = newC2SPacket(90);
      rdyB.writeU8((1 << 4) | 1);
      pB.send(rdyB);
      await pA.waitForOpcode(107);

      pA.clearOpcode(113);
      pB.clearOpcode(113);
      pA.send(newC2SPacket(93));
      await pA.waitForOpcode(113);
      await pB.waitForOpcode(113);

      const gwRoom = server.world.roomsByChannel.get(sessA.channelId)!.get(sessA.roomNo)!;
      // Trap Slot 1 (`pB`) at `(100, 100)`, then move Slot 0 (`pA`) onto `(100, 100)` -> Hedgehog prick pops `pB` & triggers Guild War win!
      gwRoom.match!.players.get(1)!.trapped = true;
      gwRoom.match!.players.get(1)!.trappedSinceMs = Date.now();
      gwRoom.match!.players.get(1)!.pixelX = 100;
      gwRoom.match!.players.get(1)!.pixelY = 100;

      pA.clearOpcode(148);
      const mvPrick = newC2SPacket(113);
      mvPrick.writeU8((0x3 << 4) | 0); // Move sub-op
      mvPrick.writeU16(100);
      mvPrick.writeU16(100);
      mvPrick.writeU8(2);
      pA.send(mvPrick);

      const r148Gw = await pA.waitForOpcode(148);
      r148Gw.readU8(); // v96
      expect(r148Gw.readU8()).toBe(1); // Team 1 (`gAlpha`) wins!
      expect(r148Gw.readU8()).toBe(1); // Byte 2 == 1 -> `CGOGameResultGuild` (`0x00455E65`)!
      expect(server.db.getGuildById(gAlpha.id)?.points).toBe(30); // +30 Guild War Points!

      // Switch room to `gameMode = 10` (`CSurvivalComponent` -> `CGOGameResultGuildSurvival::sub_507DE4` `0x00507DE4`)
      // and verify BOTH `isGuildWarResult === 1` AND `[u8 survivalRank, u8 comboCount]` per occupied human slot!
      gwRoom.gameMode = 10;

      pA.clearOpcode(107);
      const rdyB2 = newC2SPacket(90);
      rdyB2.writeU8((1 << 4) | 1);
      pB.send(rdyB2);
      await pA.waitForOpcode(107);

      pA.clearOpcode(113);
      pA.send(newC2SPacket(93));
      await pA.waitForOpcode(113);

      pA.clearOpcode(148);
      pA.send(newC2SPacket(120)); // Settle via time-up
      const r148SurvGw = await pA.waitForOpcode(148);
      r148SurvGw.readU8();
      r148SurvGw.readU8();
      expect(r148SurvGw.readU8()).toBe(1); // `CGOGameResultGuildSurvival`!
      r148SurvGw.readU8();
      r148SurvGw.readU8();
      // Slot 0: `n2_3 == 1` + 33B base + 2B `[u8 rank(1), u8 combo]`
      expect(r148SurvGw.readU8()).toBe(1);
      r148SurvGw.readRaw(33);
      expect(r148SurvGw.readU8()).toBe(1); // rank 1
      r148SurvGw.readU8(); // combo
      // Slot 1: `n2_3 == 1` + 33B base + 2B `[u8 rank(2), u8 combo]`
      expect(r148SurvGw.readU8()).toBe(1);
      r148SurvGw.readRaw(33);
      expect(r148SurvGw.readU8()).toBe(2); // rank 2
      r148SurvGw.readU8(); // combo
      for (let s = 2; s < 8; s++) {
        expect(r148SurvGw.readU8()).toBe(0);
      }
      expect(r148SurvGw.remaining).toBe(0);

      // Verify GM HTTP `/api/room-control` (`add_bot` + `toggle_guild_war`) & zero unhandled opcodes!
      const rcBotResp = await fetch(
        `http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            channelId: sessA.channelId,
            roomNo: sessA.roomNo,
            action: "add_bot",
            botName: "GM測試AI",
            team: 2,
          }),
        },
      );
      expect(rcBotResp.status).toBe(200);
      const rcBotJson = (await rcBotResp.json()) as { ok: boolean; slotIdx: number };
      expect(rcBotJson.ok).toBe(true);
      expect(rcBotJson.slotIdx).toBe(2);

      expect([...server.router.unhandledOpcodes]).toEqual([]);
    } finally {
      dualClient.close();
      pA.close();
      pB.close();
    }
  });

  test("16. Wave 10 Binary Audit: CLobbyStageGuild (cat=77 S->C 239 + C->S 79 -> S->C 88/79 + sub_4BF37C S->C 82/85), CGameStage S->C 144 (0x3/0xD Shield, 0x8/0xC/0xE Needles, 0xF RescueCoin, 0x9 Spring, 0x4 Scatter) + Traps/Drops (146/180/181) + Ghost (158) + Airplane (169) + Sync (150->114) + Kick (190/191), CEvent2004Component (S->C 131 + S->C 148), CKartComponent (CGOTileLap Lap Race), & Social/Market (249/226/234/267/278/288)", async () => {
    // ========================================================================
    // Part A: Dedicated `CLobbyStageGuild` (`category === 77`) Server Verification
    //   - `S->C 239 []` (`0x004C12AD` `*(this+6499)=1`) on Guild Channel Lobby Entry
    //   - `C->S 79` (`0x004C070B` `CCreateGuildSessionDialog`) -> `S->C 88 [u8(8)]` when guildless
    //   - Guild creation -> `C->S 79` -> `S->C 79` + `S->C 87` + `S->C 82 / 85` with `sub_4BF37C`!
    // ========================================================================
    const guildServer = new BnbTwV22Server(
      createDefaultConfig({
        gatewayTcpPort: 0,
        gatewayUdpPort: 0,
        channelTcpPort: 0,
        channelUdpPort: 0,
        guildTcpPort: 0,
        adminHttpPort: 0,
        sqlitePath: ":memory:",
        channels: [
          { id: 1, name: "官方公會爭霸頻道", category: 77, maxUsers: 200, minLv: 1, maxLv: 99 },
        ],
      }),
    );
    await guildServer.start();
    const gClientA = new SimulatedBnbClient();
    const gClientB = new SimulatedBnbClient();
    try {
      const loginGuildCh = async (cl: SimulatedBnbClient, id: string) => {
        await cl.connect("127.0.0.1", guildServer.config.gatewayTcpPort);
        const p2 = newC2SPacket(2);
        p2.writeU8(1);
        p2.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
        p2.writeKeyStr("pw1234", KEY_STR_SEEDS.LOGIN_PW);
        cl.send(p2);
        const r4 = await cl.waitForOpcode(4);
        expect(r4.readU8()).toBe(0);
        r4.readU16();
        r4.readU8();
        r4.readU32();
        r4.readU32();
        r4.readU32();
        const uid = r4.readU32();
        const nick = r4.readStr();
        r4.readU8();
        const skey = r4.readU32();
        cl.close();

        await cl.connect("127.0.0.1", guildServer.config.channelTcpPort);
        const c6 = newC2SPacket(6);
        c6.writeU8(1);
        c6.writeStr(nick);
        c6.writeU32(skey);
        c6.writeU32(skey);
        c6.writeU8(0);
        c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
        c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
        cl.send(c6);
        await cl.waitForOpcode(13);
        // Must receive `S->C 239 []` (`0x004C12AD`) unlocking `CCreateGuildSessionDialog`!
        const r239 = await cl.waitForOpcode(239);
        expect(r239.remaining).toBe(0);
        return { uid, nick };
      };

      const gUserA = await loginGuildCh(gClientA, "gw_leader_a");
      const gUserB = await loginGuildCh(gClientB, "gw_watcher_b");

      // Guildless `C->S 79` (`CCreateGuildSessionDialog`) on `category === 77` -> `S->C 88 [u8(8)]`!
      gClientA.clearOpcode(88);
      const mkGwFail = newC2SPacket(79);
      mkGwFail.writeStr("無公會建房測試");
      mkGwFail.writeU8(1); // 4v4
      mkGwFail.writeU8(1); // localCnt = 1
      mkGwFail.writeU8(0); // bomberId = 0
      mkGwFail.writeU8(0); // gameMode = 0
      mkGwFail.writeU32(0); // mapId = 0
      gClientA.send(mkGwFail);
      const r88 = await gClientA.waitForOpcode(88);
      expect(r88.readU8()).toBe(8); // `"DontHaveTMItemCreate"`

      // Enroll `gUserA` in an official Guild and retry `C->S 79`!
      guildServer.db.createGuild(gUserA.uid, "皇家騎士團", "榮耀公會", "歡迎參加公會爭霸戰");
      const refreshedGA = guildServer.db.getAccountByUid(gUserA.uid)!;
      refreshedGA.guildMark = 777;
      const gSessA = guildServer.world.sessionsByUid.get(gUserA.uid)!;
      gSessA.accounts[0] = refreshedGA;

      gClientA.clearOpcode(79);
      gClientA.clearOpcode(87);
      gClientB.clearOpcode(82);
      const mkGwOk = newC2SPacket(79);
      mkGwOk.writeStr("皇家騎士公會戰");
      mkGwOk.writeU8(1); // 4v4 (`maxPlayers = 8`)
      mkGwOk.writeU8(1); // localCnt = 1
      mkGwOk.writeU8(3); // bomberId = 3
      mkGwOk.writeU8(0); // gameMode = 0
      mkGwOk.writeU32(guildServer.assets.getDefaultMap().mapId);
      gClientA.send(mkGwOk);

      const r79Gw = await gClientA.waitForOpcode(79);
      expect(r79Gw.readU8()).toBe(0); // ok
      expect(r79Gw.readU16()).toBe(0); // dispIdx = 0
      const gwRoomUid = r79Gw.readU32();
      expect(gwRoomUid).toBeGreaterThan(0);

      // `CPrepareStageGuild` `S->C 87` (`u32` framing)
      const r87Gw = await gClientA.waitForOpcode(87);
      expect(r87Gw.readU32()).toBe(1);

      // `CLobbyStageGuild` `S->C 82` (`0x004BF7E1` -> `sub_4BF37C`) received by lobby watcher `gClientB`!
      const r82Gw = await gClientB.waitForOpcode(82);
      expect(r82Gw.readU16()).toBe(0); // dispIdx
      expect(r82Gw.readU32()).toBe(gwRoomUid);
      expect(r82Gw.readStr()).toBe("皇家騎士公會戰");
      r82Gw.readU8(); // curPlayers
      expect(r82Gw.readU8()).toBe(8); // maxPlayers (4v4)
      r82Gw.readU8(); // inGame
      r82Gw.readU16(); // roomNo
      r82Gw.readU8(); // hasPw
      r82Gw.readU8(); // gameMode
      r82Gw.readU8(); // subRule
      r82Gw.readU32(); // mapId
      r82Gw.readU8(); // allowWatch
      // Verify `sub_4BF37C` trailing Guild Roster `[u32 guildCnt(1), u32 memberCnt(1), u32 guildMark(777)]`!
      expect(r82Gw.readU32()).toBe(1);
      expect(r82Gw.readU32()).toBe(1);
      expect(r82Gw.readU32()).toBe(777);
      expect(r82Gw.remaining).toBe(0);

      // Also verify `C->S 80 -> S->C 85` (`0x004BF881` -> `sub_4BF37C`) on `CLobbyStageGuild`!
      gClientB.clearOpcode(85);
      const p80Req = newC2SPacket(80);
      p80Req.writeU16(0);
      gClientB.send(p80Req);
      const r85Gw = await gClientB.waitForOpcode(85);
      expect(r85Gw.readU16()).toBe(0);
      expect(r85Gw.readU32()).toBe(gwRoomUid);
      expect(r85Gw.readU8()).toBe(0x1f);
      r85Gw.readU8();
      r85Gw.readU16();
      r85Gw.readU32();
      r85Gw.readU8();
      r85Gw.readU8();
      expect(r85Gw.readStr()).toBe("皇家騎士公會戰");
      expect(r85Gw.readU32()).toBe(1); // guildCnt = 1
      expect(r85Gw.readU32()).toBe(1); // memberCnt = 1
      expect(r85Gw.readU32()).toBe(777); // guildMark = 777
      expect(r85Gw.remaining).toBe(0);
      expect(gUserB.uid).toBeGreaterThan(0);
    } finally {
      gClientA.close();
      gClientB.close();
      guildServer.stop();
    }

    // ========================================================================
    // Part B: `CGameStage` Full `S->C 144` (`0x3/0xD` Shield, `0x8/0xC/0xE` Needles,
    //   `0xF` `CGORescueCoinEffect`, `0x9` Spring, `0x4` Scatter), Obstacle Traps (`146/180/181`),
    //   Ghost Mode (`158`), Airplane Supply Drop (`169`), Stage Sync (`150->114`), & Kick (`190/191`)
    // ========================================================================
    const wA = new SimulatedBnbClient();
    const wB = new SimulatedBnbClient();
    const loginMain = async (cl: SimulatedBnbClient, id: string) => {
      await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
      const p2 = newC2SPacket(2);
      p2.writeU8(1);
      p2.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
      p2.writeKeyStr("pw1234", KEY_STR_SEEDS.LOGIN_PW);
      cl.send(p2);
      const r4 = await cl.waitForOpcode(4);
      r4.readU8();
      r4.readU16();
      r4.readU8();
      r4.readU32();
      r4.readU32();
      r4.readU32();
      const uid = r4.readU32();
      const nick = r4.readStr();
      r4.readU8();
      const skey = r4.readU32();
      cl.close();

      await cl.connect("127.0.0.1", server.config.channelTcpPort);
      const c6 = newC2SPacket(6);
      c6.writeU8(1);
      c6.writeStr(nick);
      c6.writeU32(skey);
      c6.writeU32(skey);
      c6.writeU8(0);
      c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
      c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      cl.send(c6);
      await cl.waitForOpcode(13);
      return { uid, nick };
    };

    try {
      const uWA = await loginMain(wA, "wave10_hero");
      const uWB = await loginMain(wB, "wave10_rival");
      const sWA = server.world.sessionsByUid.get(uWA.uid)!;

      // Create 2P room & start match
      wA.clearOpcode(79);
      const mk10 = newC2SPacket(75);
      mk10.writeStr("第十波全機制驗證房");
      mk10.writeStr("");
      mk10.writeU8(0);
      mk10.writeU8(8);
      for (let i = 0; i < 8; i++) mk10.writeU8(0);
      wA.send(mk10);
      await wA.waitForOpcode(79);

      wB.clearOpcode(80);
      const jn10 = newC2SPacket(76);
      jn10.writeU16(sWA.roomNo);
      jn10.writeStr("");
      jn10.writeU8(0);
      wB.send(jn10);
      await wB.waitForOpcode(80);

      wA.clearOpcode(107);
      const rdyB = newC2SPacket(90);
      rdyB.writeU8((1 << 4) | 1);
      wB.send(rdyB);
      await wA.waitForOpcode(107);

      wA.clearOpcode(113);
      wB.clearOpcode(113);
      wA.send(newC2SPacket(93));
      await wA.waitForOpcode(113);
      await wB.waitForOpcode(113);

      const room10 = server.world.roomsByChannel.get(sWA.channelId)!.get(sWA.roomNo)!;
      const match10 = room10.match!;
      const rt0 = match10.players.get(0)!;
      const rt1 = match10.players.get(1)!;

      // 1) `ItemShield` (`C->S 113` `0x3 [u8(1)]` -> `S->C 144` `0x3`) absorbs bomb blast -> emits `S->C 144` `0xD`!
      rt0.pixelX = 60;
      rt0.pixelY = 60;
      wB.clearOpcode(144);
      const shOn = newC2SPacket(113);
      shOn.writeU8((0x3 << 4) | 0);
      shOn.writeU16(60);
      shOn.writeU16(60);
      shOn.writeU8(1); // shield on!
      wA.send(shOn);
      const r144ShOn = await wB.waitForOpcode(144);
      expect(r144ShOn.readU8()).toBe((0x3 << 4) | 0);
      r144ShOn.readU16();
      r144ShOn.readU16();
      expect(r144ShOn.readU8()).toBe(1);
      expect(rt0.shieldUntilMs).toBeGreaterThan(Date.now());

      // Detonate a bomb directly on `(1, 1)` where `rt0` stands (`60, 60`)!
      wA.clearOpcode(144);
      wB.clearOpcode(144);
      const testBomb = {
        bombUid: 901,
        ownerSlot: 1,
        ownerUid: uWB.uid,
        tileX: 1,
        tileY: 1,
        power: 2,
        flags: 0,
        placedAtMs: Date.now(),
        explodeAtMs: Date.now(),
      };
      match10.bombs.set(901, testBomb);
      server.world.detonateBombsImmediate(room10, [testBomb], Date.now());
      expect(rt0.trapped).toBe(false); // Shield absorbed the blast!
      expect(rt0.shieldUntilMs).toBe(0);
      const r144ShOff = await wA.waitForOpcode(144);
      expect(r144ShOff.readU8()).toBe((0xd << 4) | 0); // `0xD` Shield Expire!
      await wB.waitForOpcode(144);

      // 2) `ItemCpNiddle` (`0xC` Couple Ring Rescue), `ItemSJNeedle*` (`0xE` Special Needle), `ItemNiddle` (`0x8`), `Spring` (`0x9`), & `ItemRescueCoin` (`0xF`)
      rt1.trapped = true;
      wB.clearOpcode(144);
      const cpRescue = newC2SPacket(113);
      cpRescue.writeU8((0xc << 4) | 0); // savior = slot 0
      cpRescue.writeU16(rt1.pixelX);
      cpRescue.writeU16(rt1.pixelY);
      cpRescue.writeU8(1); // trappedPartnerSlot = 1
      cpRescue.writeU32(5501); // usedItemUid
      wA.send(cpRescue);
      const r144Cp = await wB.waitForOpcode(144);
      expect(r144Cp.readU8()).toBe((0xc << 4) | 0);
      r144Cp.readU16();
      r144Cp.readU16();
      expect(r144Cp.readU8()).toBe(1);
      expect(r144Cp.readU32()).toBe(5501);
      expect(rt1.trapped).toBe(false);
      expect(rt0.saves).toBe(1);

      // `0xE` Special Character Needle (`ItemSJNeedle*`)
      rt0.trapped = true;
      wB.clearOpcode(144);
      const sjNeedle = newC2SPacket(113);
      sjNeedle.writeU8((0xe << 4) | 0);
      sjNeedle.writeU16(60);
      sjNeedle.writeU16(60);
      sjNeedle.writeU8(2); // sfxIdx
      sjNeedle.writeU8(1); // shieldFlag
      wA.send(sjNeedle);
      const r144Sj = await wB.waitForOpcode(144);
      expect(r144Sj.readU8()).toBe((0xe << 4) | 0);
      r144Sj.readU16();
      r144Sj.readU16();
      expect(r144Sj.readU8()).toBe(2);
      expect(r144Sj.readU8()).toBe(1);
      expect(rt0.trapped).toBe(false);

      // `0x8` Standard Needle (`ItemNiddle`)
      rt0.trapped = true;
      rt0.needleCnt = 2;
      wB.clearOpcode(144);
      const stdNeedle = newC2SPacket(113);
      stdNeedle.writeU8((0x8 << 4) | 0);
      stdNeedle.writeU16(60);
      stdNeedle.writeU16(60);
      wA.send(stdNeedle);
      expect((await wB.waitForOpcode(144)).readU8()).toBe((0x8 << 4) | 0);
      expect(rt0.trapped).toBe(false);
      expect(rt0.needleCnt).toBe(1);

      // `0x9` `Spring` (`#117`) Warp Jump (`[u8 dstRowY, u8 dstColX, u8 packedDistDir]`)
      wB.clearOpcode(144);
      const springJump = newC2SPacket(113);
      springJump.writeU8((0x9 << 4) | 0);
      springJump.writeU16(60);
      springJump.writeU16(60);
      springJump.writeU8(4); // dstRowY = 4 -> py = 180
      springJump.writeU8(6); // dstColX = 6 -> px = 260
      springJump.writeU8(0x23); // dist=2, dir=3
      wA.send(springJump);
      const r144Spring = await wB.waitForOpcode(144);
      expect(r144Spring.readU8()).toBe((0x9 << 4) | 0);
      expect(rt0.pixelX).toBe(260);
      expect(rt0.pixelY).toBe(180);

      // `0xF` `ItemRescueCoin` (`CGORescueCoinEffect` `0x0044EB32` -> `0x004F267E` `case 0xFu`) REVIVES & UNTRAPS!
      rt0.trapped = true;
      wB.clearOpcode(144);
      const rescueCoin = newC2SPacket(113);
      rescueCoin.writeU8((0xf << 4) | 0);
      rescueCoin.writeU16(260);
      rescueCoin.writeU16(180);
      rescueCoin.writeU8(0); // freeUsed = 0
      rescueCoin.writeU8(1); // reason
      rescueCoin.writeU8(1); // consumeCoin = 1
      rescueCoin.writeU32(9901); // coinItemUid
      wA.send(rescueCoin);
      const r144Coin = await wB.waitForOpcode(144);
      expect(r144Coin.readU8()).toBe((0xf << 4) | 0);
      r144Coin.readU16();
      r144Coin.readU16();
      expect(r144Coin.readU8()).toBe(1); // consumeCoin = 1
      expect(r144Coin.readU32()).toBe(9901);
      expect(r144Coin.remaining).toBe(0);
      expect(rt0.alive).toBe(true); // MUST stay alive (bugfix verified)!
      expect(rt0.trapped).toBe(false);

      // 3) Obstacle Trap (`C->S 121` `0x40` -> `S->C 146` `0x004EEB75`), Boss Trap (`C->S 118` subOp=2 -> `S->C 181`),
      //    Boss Throw (`C->S 118` subOp=4 -> `S->C 180`), & Soul Drop (`C->S 141` `b0>=16 -> S->C 181`)!
      // Pick guaranteed empty tile `(1, 1)` where `blockGrid` is cleared
      match10.blockGrid[1 * match10.width + 1] = 0xffffffff;
      wB.clearOpcode(146);
      const trap121 = newC2SPacket(121);
      trap121.writeU8(0x40 | 2); // Banana/Trap flag
      trap121.writeU8(1); // rowY = 1
      trap121.writeU8(1); // colX = 1
      wA.send(trap121);
      const r146 = await wB.waitForOpcode(146);
      expect(r146.readU8()).toBe(0x42);
      expect(r146.readU8()).toBe(1);
      expect(r146.readU8()).toBe(1);
      expect(match10.traps.has("1,1")).toBe(true);

      wB.clearOpcode(181);
      const bossTrap118 = newC2SPacket(118);
      bossTrap118.writeU8(0); // slot 0
      bossTrap118.writeU8(2); // subOp = 2 (`sub_4EA457`)
      bossTrap118.writeU8(108); // ItemTrap
      bossTrap118.writeU8(2); // rowY = 2
      bossTrap118.writeU8(3); // colX = 3
      wA.send(bossTrap118);
      const r181Trap = await wB.waitForOpcode(181);
      expect(r181Trap.readU8()).toBe(0);
      expect(r181Trap.readU8()).toBe(108);
      expect(r181Trap.readU8()).toBe(2);
      expect(r181Trap.readU8()).toBe(3);

      wB.clearOpcode(180);
      const bossThrow118 = newC2SPacket(118);
      bossThrow118.writeU8(0);
      bossThrow118.writeU8(4); // subOp = 4
      bossThrow118.writeU8(7);
      bossThrow118.writeU8(3);
      bossThrow118.writeU8(4);
      wA.send(bossThrow118);
      const r180 = await wB.waitForOpcode(180);
      expect(r180.readU8()).toBe(0);
      expect(r180.readU8()).toBe(7);

      wB.clearOpcode(181);
      const soulDrop141 = newC2SPacket(141);
      soulDrop141.writeU8(0x80 | 2); // `0x0058585E` Soul drops Skate (#2)
      soulDrop141.writeU8(4); // rowY = 4
      soulDrop141.writeU8(5); // colX = 5
      wA.send(soulDrop141);
      const r181Soul = await wB.waitForOpcode(181);
      expect(r181Soul.readU8()).toBe(0);
      expect(r181Soul.readU8()).toBe(2);
      expect(r181Soul.readU8()).toBe(4);
      expect(r181Soul.readU8()).toBe(5);
      expect(match10.drops.get("5,4")?.itemTypeId).toBe(2);

      // 4) Airplane Supply Drop (`POST /api/room-control` `airplane_drop` -> `S->C 169` `"Game/AirPlane1"`)
      //    & Stage Object Sync Probe (`stage_sync_probe` -> `S->C 150 []` -> `C->S 114`)!
      wA.clearOpcode(169);
      const airResp = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "airplane_drop",
          channelId: sWA.channelId,
          roomNo: sWA.roomNo,
          count: 4,
        }),
      });
      expect(airResp.status).toBe(200);
      const r169 = await wA.waitForOpcode(169);
      expect(r169.readU8()).toBe(0); // planeIdx = 0
      r169.readU32(); // dropTickMs
      const airCnt = r169.readU8();
      expect(airCnt).toBeGreaterThanOrEqual(1);
      expect(r169.remaining).toBe(airCnt * 4);

      wA.clearOpcode(150);
      const syncResp = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "stage_sync_probe",
          channelId: sWA.channelId,
          roomNo: sWA.roomNo,
        }),
      });
      expect(syncResp.status).toBe(200);
      const r150 = await wA.waitForOpcode(150);
      expect(r150.remaining).toBe(0);

      // Exercise this server's u32-pair parser; 0x0050EA21 actually writes u8 pairs.
      // This synthetic payload does not establish client compatibility.
      const c114 = newC2SPacket(114);
      c114.writeU16(10);
      c114.writeU16(20);
      c114.writeU16(2);
      c114.writeU32(1001);
      c114.writeU32(3);
      c114.writeU32(1002);
      c114.writeU32(1);
      wA.send(c114);
      await Bun.sleep(20);
      expect(match10.lastStageSyncSnapshot?.objects).toHaveLength(2);
      expect(match10.lastStageSyncSnapshot?.objects[0]).toEqual({ id: 1001, state: 3 });

      // 5) Enable Ghost Mode (`toggle_ghost`) + Live Network Kick (`S->C 190`) + Pop Kill with Scatter (`0x4`) -> `S->C 158` (`"RebirthToGhost"`) + `S->C 148`!
      await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "toggle_ghost",
          channelId: sWA.channelId,
          roomNo: sWA.roomNo,
        }),
      });
      expect(room10.ghostMode).toBe(true);

      wA.clearOpcode(158);
      wA.clearOpcode(148);
      const popGhost = newC2SPacket(113);
      popGhost.writeU8((0x4 << 4) | 1); // Slot 1 popped by Slot 0 with 2 scattered items!
      popGhost.writeU16(100);
      popGhost.writeU16(100);
      popGhost.writeU8(0); // killer = 0
      popGhost.writeU8(2); // scatterCnt = 2
      popGhost.writeU8(2);
      popGhost.writeU8(2);
      popGhost.writeU8(0); // Bomb
      popGhost.writeU8(3);
      popGhost.writeU8(2);
      popGhost.writeU8(1); // Potion
      wA.send(popGhost);

      const r158 = await wA.waitForOpcode(158);
      expect(r158.readU8()).toBe(1); // Slot 1 reborn as `CGOGhost`!
      await wA.waitForOpcode(148);

      // ======================================================================
      // Part C: `CEvent2004Component` (`gameMode = 3, subRule = 3` on `Event00` `#113`)
      //   - `S->C 113` trailing `CEventManager::sub_5CA65A` (`[u8(1), u8(1), u8(1), u32(2004), str("Event2004")]`)
      //   - Gift Box Pickup (`#24` `ItemPresentEvent`) -> `S->C 131 [str winnerNick]` (`0x004FF169`)
      //   - `CGOGameResultEvent2004` (`+164=0x00455957` = **0 extra bytes** per human slot in `S->C 148`)!
      // ======================================================================
      const eventMap = server.assets.getMapByStem("Event00") ?? server.assets.maps[113]!;
      room10.gameMode = 3;
      room10.subRule = 3;
      room10.mapId = eventMap.mapId;
      room10.ghostMode = false;
      room10.activeEvents = [{ eventId: 2004, eventCode: "Event2004" }];

      wA.clearOpcode(107);
      const rdyB2 = newC2SPacket(90);
      rdyB2.writeU8((1 << 4) | 1);
      wB.send(rdyB2);
      await wA.waitForOpcode(107);

      wA.clearOpcode(113);
      wB.clearOpcode(113);
      wA.send(newC2SPacket(93));
      const r113Ev = await wA.waitForOpcode(113);
      await wB.waitForOpcode(113);
      // Verify `sub_5CA65A` tail (`18` bytes: `[u8(1), u8(1), u8(1), u32(2004), str("Event2004")]`) at the end of `S->C 113`!
      r113Ev.readRaw(r113Ev.remaining - 18);
      expect(r113Ev.readU8()).toBe(1); // hasActiveEvents = 1
      expect(r113Ev.readU8()).toBe(1); // eventCnt = 1
      expect(r113Ev.readU8()).toBe(1); // eventActive = 1
      expect(r113Ev.readU32()).toBe(2004); // eventId = 2004
      expect(r113Ev.readStr()).toBe("Event2004");
      expect(r113Ev.remaining).toBe(0);
      room10.activeEvents = undefined;

      // Pick up Event Gift Box `#24` (`ItemPresentEvent`) -> `S->C 131 [str winnerNick]`!
      wB.clearOpcode(131);
      const pickEv = newC2SPacket(141);
      pickEv.writeU8(0); // slotIdx = 0
      pickEv.writeU8(16); // cellIdx
      pickEv.writeU8(24); // `#24` `ItemPresentEvent`
      wA.send(pickEv);
      const r131 = await wB.waitForOpcode(131);
      expect(r131.readStr()).toBe(uWA.nick);
      expect(r131.remaining).toBe(0);

      // Test Anti-Cheat Eviction (`kick_hack` -> `S->C 191 [u8(1)]`) -> settles `CGOGameResultEvent2004` (`S->C 148`)!
      wA.clearOpcode(191);
      wA.clearOpcode(148);
      wB.clearOpcode(190);
      await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "kick_bad_network",
          channelId: sWA.channelId,
          roomNo: sWA.roomNo,
          slotIdx: 1,
        }),
      });
      expect((await wB.waitForOpcode(190)).remaining).toBe(0); // `"BadNetwork"`

      // Re-revive slot 1 briefly to also verify `kick_hack` (`S->C 191`) + `CGOGameResultEvent2004` 0-extra-byte `S->C 148`!
      const r148Ev = await wA.waitForOpcode(148);
      expect(r148Ev.readU8()).toBe(0); // isMvpEnabled = 0
      expect(r148Ev.readU8()).toBe(1); // winTeamByte = 1
      expect(r148Ev.readU8()).toBe(0); // isGuildWarResult = 0
      expect(r148Ev.readU8()).toBe(1); // bannerType = 1
      expect(r148Ev.readU8()).toBe(0); // pad = 0
      expect(r148Ev.readU8()).toBe(1); // Slot 0 human
      r148Ev.readRaw(33); // 33B base + 0 extra bytes (`CGOGameResultEvent2004` `+164=0x00455957`)!
      expect(r148Ev.readU8()).toBe(1); // Slot 1 human
      r148Ev.readRaw(33);
      for (let s = 2; s < 8; s++) expect(r148Ev.readU8()).toBe(0);
      expect(r148Ev.remaining).toBe(0);

      // ======================================================================
      // Part D: `CKartComponent` (`gameMode = 1, subRule = 1` on real `Kart02` `#122`)
      //   - Extracts real `LapTile01..04` (`#616..#623`) from `Fx.idd` `floorGrid`
      //   -Completes 2 full laps (`1 -> 2 -> 3 -> 4` × 2) -> settles `S->C 148`!
      // ======================================================================
      const kartMap = server.assets.getMapByStem("Kart02") ?? server.assets.maps[122]!;
      room10.gameMode = 1;
      room10.subRule = 1;
      room10.mapId = kartMap.mapId;
      room10.targetLaps = 2;

      wA.clearOpcode(107);
      const rdyB3 = newC2SPacket(90);
      rdyB3.writeU8((1 << 4) | 1);
      wB.send(rdyB3);
      await wA.waitForOpcode(107);

      wA.clearOpcode(113);
      wB.clearOpcode(113);
      wA.send(newC2SPacket(93));
      await wA.waitForOpcode(113);
      await wB.waitForOpcode(113);

      const kartMatch = room10.match!;
      expect(kartMatch.kartCheckpointTiles!.size).toBeGreaterThanOrEqual(4);

      // Locate one tile coordinate `(x, y)` for each checkpoint `1, 2, 3, 4`
      const cpCoords: Array<{ x: number; y: number }> = [];
      for (let cp = 1; cp <= 4; cp++) {
        const found = [...kartMatch.kartCheckpointTiles!.entries()].find(([, v]) => v === cp)!;
        const [xs, ys] = found[0].split(",");
        cpCoords.push({ x: Number(xs), y: Number(ys) });
      }

      // Also verify `kick_hack` (`S->C 191`) packet emission without ending match early:
      // Drive Slot 0 across `LapTile01 -> LapTile02 -> LapTile03 -> LapTile04` for 2 laps!
      wA.clearOpcode(31);
      wA.clearOpcode(148);
      for (let lap = 1; lap <= 2; lap++) {
        for (const pt of cpCoords) {
          const mv = newC2SPacket(113);
          mv.writeU8((0x1 << 4) | 0);
          mv.writeU16(pt.x * 40 + 20);
          mv.writeU16(pt.y * 40 + 20);
          wA.send(mv);
        }
      }
      const rLapChat = await wA.waitForOpcode(31);
      rLapChat.readU8();
      rLapChat.readU8();
      expect(rLapChat.readStr().includes("[競速]")).toBe(true);
      const r148Kart = await wA.waitForOpcode(148);
      expect(r148Kart.readU8()).toBeGreaterThanOrEqual(0);

      // Verify `kick_hack` (`S->C 191 [u8 slotIdx]` `"BannedByHack2"`) broadcast!
      wA.clearOpcode(191);
      await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "kick_hack",
          channelId: sWA.channelId,
          roomNo: sWA.roomNo,
          slotIdx: 1,
        }),
      });
      const r191 = await wA.waitForOpcode(191);
      expect(r191.readU8()).toBe(1);
      expect(r191.remaining).toBe(0);

      // ======================================================================
      // Part E: Social, Colored Notice & UserMarket Expiration
      //   (`S->C 249`, `S->C 226`, `S->C 234`, `S->C 267`, `S->C 278`, `S->C 288`)
      // ======================================================================
      // 1) `S->C 249` Full-RGB Colored Notice
      wA.clearOpcode(249);
      await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "rgb_notice",
          message: "第十波全彩系統公告測試！",
          fgRgb: 0x00ff8800,
          bgRgb: 0x00112233,
        }),
      });
      const r249 = await wA.waitForOpcode(249);
      expect(r249.readStr()).toBe("第十波全彩系統公告測試！");
      expect(r249.readU32()).toBe(0x00ff8800);
      expect(r249.readU32()).toBe(0x00112233);

      // 2) `S->C 226` + `S->C 234` `"Zzang"` Champion Badge
      wA.clearOpcode(226);
      wB.clearOpcode(234);
      await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "zzang_badge",
          nickname: uWA.nick,
          markType: 3,
        }),
      });
      const r226 = await wA.waitForOpcode(226);
      expect(r226.readU8()).toBe(1);
      expect(r226.readStr()).toBe(uWA.nick);
      expect(r226.readU32()).toBe(3);
      const r234 = await wB.waitForOpcode(234);
      expect(r234.readStr()).toBe(uWA.nick);
      expect(r234.readU32()).toBe(3);

      // 3) `S->C 267` `CGameIdListDlg` Player Prefix Search (`/searchid wave10_`)
      wA.clearOpcode(267);
      const chatSearch = newC2SPacket(21);
      chatSearch.writeU16(0);
      chatSearch.writeU32(0);
      chatSearch.writeStr("/searchid wave10_");
      chatSearch.writeU8(0);
      wA.send(chatSearch);
      const r267 = await wA.waitForOpcode(267);
      expect(r267.readU8()).toBe(1);
      const idCnt = r267.readU32();
      expect(idCnt).toBeGreaterThanOrEqual(2);
      expect(r267.readStr()).toBe("搜尋：wave10_");

      // 4) `S->C 288 []` `"ToggleItemUnlimited"`
      wA.clearOpcode(288);
      await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "toggle_unlimited", nickname: uWA.nick }),
      });
      expect((await wA.waitForOpcode(288)).remaining).toBe(0);

      // 5) `S->C 278` (`0x004C5863` `"UMItemExpired1"`) UserMarket Listing Expiration & Inventory Restoration!
      const granted = server.db.grantUserItem(uWA.uid, 1, "balloon_heart", 1, 0, "市場測試氣球", 0);
      const listing = server.db.listMarketItem(uWA.uid, granted.itemUid, 2500)!;
      expect(listing).not.toBeNull();
      wA.clearOpcode(278);
      const expResp = await fetch(`http://127.0.0.1:${server.config.adminHttpPort}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "expire_market", listingUid: listing.listingUid }),
      });
      expect(expResp.status).toBe(200);
      const r278 = await wA.waitForOpcode(278);
      expect(r278.readStr()).toBe(uWA.nick);
      expect(r278.readU32()).toBe(1); // 1 expired item reclaimed!
      expect(r278.readU32()).toBeGreaterThan(0); // shopItemId
      expect(r278.remaining).toBe(0);
      expect(
        server.db.getUserItems(uWA.uid).some((it) => it.itemCode === "balloon_heart"),
      ).toBe(true);

      expect([...server.router.unhandledOpcodes]).toEqual([]);
    } finally {
      wA.close();
      wB.close();
    }
  });

  test("17. Wave 11 Cross-Audit Gap Closure: ObjectTable Map Collision & 319-Map fixedDrops, Real Room Exit (78) vs QuickJoin (77), Channel Return (13->75, 9->76), Lobby Locks (64->69, 80->66, 68->70+71, 69->65, 73, 74->89), Prepare Locks (84->93, 96->108, 93->112, 82, 105), Kart HUD/Finish (128->164, 127), Bula (138/139/140), Bomb Hazard (109->137), Post-Match Return (148->153), Dual-Shop Mirror & NAT MTUDP Auto-Bind", async () => {
    // ========================================================================
    // Part A: All 319 Official Maps `ObjectTable -> TileInfoList` Collision & `fixedDrops` Aliases
    // ========================================================================
    let totalBlockCells = 0;
    for (const m of server.assets.maps) {
      for (const bVal of m.blockGrid) {
        if (bVal === 0xffffffff) continue;
        totalBlockCells++;
        expect(bVal).toBeLessThan(server.assets.tileInfos.length);
      }
      for (const fd of m.fixedDrops) {
        const lc = fd.itemCode.toLowerCase();
        if (lc !== "item/itembubble" && lc !== "item/bubble" && lc !== "item/itembomb") {
          expect(fd.itemTypeId).toBeGreaterThan(0);
        }
      }
    }
    expect(totalBlockCells).toBe(31748);

    const village00 = server.assets.getMapByStem("Village00")!;
    expect(village00).toBeDefined();
    // Verify Village00 contains both `hard` walls (HouseRed/Blue/Yellow, Tree00) and `soft` boxes (BoxOrange/Red)
    let villageHard = 0;
    let villageSoft = 0;
    for (const bVal of village00.blockGrid) {
      const col = server.assets.getTileCollisionType(bVal);
      if (col.kind === "hard") villageHard++;
      else if (col.kind === "soft") villageSoft++;
    }
    expect(villageHard).toBeGreaterThan(15);
    expect(villageSoft).toBeGreaterThan(40);

    const kart02 = server.assets.getMapByStem("Kart02")!;
    expect(
      kart02.fixedDrops.some((d) => server.assets.fieldItems[d.itemTypeId]?.spritePath === "Item/ItemKart"),
    ).toBe(true);

    // ========================================================================
    // Part B: Lobby Dual-Pagination Locks (`64->69`, `80->66`), Guild Cache (`69->65`),
    //   FindUser Lock (`68->70+71`), Bomber Save (`73`), Ladder (`74->89`) & Channel Return (`13->75`, `9->76`)
    // ========================================================================
    const cA = new SimulatedBnbClient();
    const cB = new SimulatedBnbClient();
    const shopSock = new SimulatedBnbClient();
    const loginWave11 = async (cl: SimulatedBnbClient, id: string) => {
      await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
      const p2 = newC2SPacket(2);
      p2.writeU8(1);
      p2.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
      p2.writeKeyStr("pw1234", KEY_STR_SEEDS.LOGIN_PW);
      cl.send(p2);
      const r4 = await cl.waitForOpcode(4);
      r4.readU8();
      r4.readU16();
      r4.readU8();
      r4.readU32();
      r4.readU32();
      r4.readU32();
      const uid = r4.readU32();
      const nick = r4.readStr();
      r4.readU8();
      const skey = r4.readU32();
      cl.close();

      await cl.connect("127.0.0.1", server.config.channelTcpPort);
      const c6 = newC2SPacket(6);
      c6.writeU8(1);
      c6.writeStr(nick);
      c6.writeU32(skey);
      c6.writeU32(skey);
      c6.writeU8(0);
      c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
      c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      cl.send(c6);
      await cl.waitForOpcode(13);
      return { uid, nick, skey };
    };

    try {
      const uA = await loginWave11(cA, "wave11_host");
      const uB = await loginWave11(cB, "wave11_guest");
      const guildW11 = server.db.createGuild(uA.uid, "第十一波公會", "交叉驗證公會", "歡迎")!;
      expect(guildW11).not.toBeNull();

      // 1) `C->S 64 [u16 pageIdx]` -> `S->C 69 [u16 pageIdx, u8 cnt, ...]` (`0x004A5114` unlocks `*(this + 1016)`)
      cA.clearOpcode(69);
      const p64 = newC2SPacket(64);
      p64.writeU16(0);
      cA.send(p64);
      const r69 = await cA.waitForOpcode(69);
      expect(r69.readU16()).toBe(0);
      expect(r69.readU8()).toBeGreaterThanOrEqual(2);

      // 2) `C->S 80 [u16 pageIdx]` -> `S->C 66 [u16 pageIdx, u8 cnt, ...]` (`0x004A51B5` unlocks `*(this + 2030)`)
      cA.clearOpcode(66);
      const p80 = newC2SPacket(80);
      p80.writeU16(0);
      cA.send(p80);
      const r66 = await cA.waitForOpcode(66);
      expect(r66.readU16()).toBe(0);
      expect(r66.readU8()).toBeGreaterThanOrEqual(2);

      // 3) `C->S 69 [u32 guildId]` (`0x004A0321`) -> `S->C 65 [u32 guildId, str guildName, u16 guildMark]` (`0x0049F066`)
      cB.clearOpcode(65);
      const p69Guild = newC2SPacket(69);
      p69Guild.writeU32(guildW11.id);
      cB.send(p69Guild);
      const r65 = await cB.waitForOpcode(65);
      expect(r65.readU32()).toBe(guildW11.id);
      expect(r65.readStr()).toBe("第十一波公會");
      expect(r65.readU16()).toBe(guildW11.mark);
      expect(r65.remaining).toBe(0);

      // 4) `C->S 68 [str nick]` -> emits BOTH `S->C 70` AND `S->C 71` (`0x004ACB63` unlocks `*(this + 1558)`)
      cA.clearOpcode(70);
      cA.clearOpcode(71);
      const p68 = newC2SPacket(68);
      p68.writeStr(uB.nick);
      cA.send(p68);
      const r70 = await cA.waitForOpcode(70);
      expect(r70.readU32()).toBe(uB.uid);
      const r71 = await cA.waitForOpcode(71);
      expect(r71.readU8()).toBe(1);
      expect(r71.readStr()).toBe(uB.nick);

      // 5) `C->S 73 [u8(1), u8 bomberId(5)]` & `C->S 74 [u8(0), u8(0)] -> S->C 89` & `C->S 12` SysInfo
      const p73 = newC2SPacket(73);
      p73.writeU8(1);
      p73.writeU8(5);
      cA.send(p73);

      cA.clearOpcode(89);
      const p74 = newC2SPacket(74);
      p74.writeU8(0);
      p74.writeU8(0);
      cA.send(p74);
      const r89 = await cA.waitForOpcode(89);
      expect(r89.readU8()).toBe(0);
      expect(r89.readU32()).toBeGreaterThanOrEqual(0);
      expect(server.db.getAccountByUid(uA.uid)?.defaultBomber).toBe(5);

      const p12Sys = newC2SPacket(12);
      p12Sys.writeU8(1);
      p12Sys.writeStr("CPU");
      p12Sys.writeStr("RAM");
      p12Sys.writeStr("OS");
      p12Sys.writeStr("GPU");
      p12Sys.writeStr("DRV");
      p12Sys.writeU32(0x12345678);
      p12Sys.writeU32(15);
      cA.send(p12Sys);

      // 6) Return to Channel Select (`C->S 13 [] -> S->C 75` `0x004B94A6`, then `C->S 9 [u32 skey] -> S->C 76` `0x004B945F`)
      cB.clearOpcode(75);
      cB.send(newC2SPacket(13));
      const r75 = await cB.waitForOpcode(75);
      expect(r75.readU32()).toBe(0);
      expect(r75.remaining).toBe(0);

      cB.clearOpcode(76);
      const p9Skey = newC2SPacket(9);
      p9Skey.writeU32(uB.skey);
      cB.send(p9Skey);
      const r76 = await cB.waitForOpcode(76);
      expect(r76.readU32()).toBe(uB.skey);
      expect(r76.readU8()).toBe(1);
      expect(r76.remaining).toBeGreaterThan(10);

      // Re-enter Channel 1 Lobby on `cB`
      const c6Re = newC2SPacket(6);
      c6Re.writeU8(1);
      c6Re.writeStr(uB.nick);
      c6Re.writeU32(uB.skey);
      c6Re.writeU32(uB.skey);
      c6Re.writeU8(0);
      c6Re.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
      c6Re.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      cB.send(c6Re);
      await cB.waitForOpcode(13);

      // ======================================================================
      // Part C: Real QuickJoin (`C->S 77`), Prepare Locks (`84->93`, `96->108`, `93->112`),
      //   Shop Return to Room (`82`), Player Report (`105`), Standalone `:3850` Shop Mirror,
      //   Kart HUD/Finish (`128->164`, `127->148`), Post-Match Return (`148->153`) & Room Exit (`78`)
      // ======================================================================
      cA.clearOpcode(79);
      const mkW11 = newC2SPacket(75);
      mkW11.writeStr("第十一波競速房");
      mkW11.writeStr("");
      mkW11.writeU8(0);
      mkW11.writeU8(8);
      for (let i = 0; i < 8; i++) mkW11.writeU8(0);
      cA.send(mkW11);
      const r79Create = await cA.waitForOpcode(79);
      expect(r79Create.readU8()).toBe(0);
      const dispIdx = r79Create.readU16();
      const roomUid = r79Create.readU32();

      // `cB` joins via real `CA.exe` `C->S 77 [u8 localCnt(1), u8 bomberPref(3), u8 modeFilter(0xff)]`!
      cB.clearOpcode(80);
      const qj77 = newC2SPacket(77);
      qj77.writeU8(1);
      qj77.writeU8(3);
      qj77.writeU8(0xff);
      cB.send(qj77);
      const r80Qj = await cB.waitForOpcode(80);
      expect(r80Qj.readU8()).toBe(0);
      const bSlot = r80Qj.readU8();
      expect(bSlot).toBe(1);

      // Unready `C->S 93` from host -> emits `S->C 112 [u8(2)]` unlocking `*(this + 1988) == 3`!
      cA.clearOpcode(112);
      cA.send(newC2SPacket(93));
      const r112Unready = await cA.waitForOpcode(112);
      expect(r112Unready.readU8()).toBe(2);

      // `CRoomOptionDialog` `C->S 84 [str title, str pw, u8 mode, u8 subOpt]` -> broadcasts `S->C 93` (`0x004D6BC2`)!
      cB.clearOpcode(93);
      const opt84 = newC2SPacket(84);
      opt84.writeStr("卡丁車決賽房");
      opt84.writeStr("");
      opt84.writeU8(6); // Kart mode
      opt84.writeU8(2);
      cA.send(opt84);
      const r93Opt = await cB.waitForOpcode(93);
      expect(r93Opt.readStr()).toBe("卡丁車決賽房");
      expect(r93Opt.readStr()).toBe("");
      expect(r93Opt.readU8()).toBe(6);
      expect(r93Opt.readU8()).toBe(2);

      // `C->S 96 [u8 slotIdx, u8 val]` -> broadcasts `S->C 108 [u8 slotIdx, u16 val]` (`0x004D05C1` unlocks `*(this + 1988) == 8`)!
      cA.clearOpcode(108);
      const p96 = newC2SPacket(96);
      p96.writeU8(0);
      p96.writeU8(3);
      cA.send(p96);
      const r108 = await cA.waitForOpcode(108);
      expect(r108.readU8()).toBe(0);
      expect(r108.readU16()).toBe(3);

      // Standalone `:3850` Shop TCP Socket can no longer bind `uA` by nickname
      // (fail-closed `C->S 38`), so the shop->main mirror never starts and `cA`
      // never enters Shop. `C->S 82 [u16 dispIdx, u32 roomUid]` still returns
      // `cA` cleanly to `StageId.Prepare`!
      cA.clearOpcode(17);
      await shopSock.connect("127.0.0.1", server.config.guildTcpPort);
      const p38 = newC2SPacket(38);
      p38.writeU8(0);
      p38.writeU8(1);
      p38.writeStr(uA.nick);
      p38.writeU32(uA.skey);
      shopSock.send(p38);
      shopSock.send(newC2SPacket(14).writeU32(0x5a17).writeU32(0));
      expect((await shopSock.waitForOpcode(18)).readU32()).toBe(0x5a17);
      await expect(shopSock.waitForOpcode(224, 150)).rejects.toThrow();
      await expect(cA.waitForOpcode(17, 150)).rejects.toThrow();

      cA.clearOpcode(109);
      const ret82 = newC2SPacket(82);
      ret82.writeU16(dispIdx);
      ret82.writeU32(roomUid);
      cA.send(ret82);
      await cA.waitForOpcode(109);

      // Player Report Dialog `C->S 105 [str targetNick, u16(1022), u8(3), str reason]` (`0x00476AD6`)
      cA.clearOpcode(21);
      const rep105 = newC2SPacket(105);
      rep105.writeStr(uB.nick);
      rep105.writeU16(1022);
      rep105.writeU8(3);
      rep105.writeStr("測試檢舉紀錄");
      cA.send(rep105);
      const r21Rep = await cA.waitForOpcode(21);
      expect(r21Rep.readStr().includes(uB.nick)).toBe(true);
      expect(server.db.getRecentPlayerReports(5)[0]?.targetNickname).toBe(uB.nick);

      // Ready `cB` and start Kart match via `C->S 93 [u32 resolvedMapId(kart02.mapId), ...]` (`0x004DF2EC`)!
      cA.clearOpcode(107);
      const rdyB = newC2SPacket(90);
      rdyB.writeU8((bSlot << 4) | 1);
      cB.send(rdyB);
      await cA.waitForOpcode(107);

      cA.clearOpcode(113);
      cB.clearOpcode(113);
      const st93 = newC2SPacket(93);
      st93.writeU32(kart02.mapId);
      st93.writeU32(0);
      st93.writeU8(0);
      st93.writeU32(kart02.mapId);
      st93.writeU8(1);
      st93.writeU8(1);
      st93.writeU32(0);
      cA.send(st93);
      await cA.waitForOpcode(113);
      await cB.waitForOpcode(113);

      const sA = server.world.sessionsByUid.get(uA.uid)!;
      const roomKart = server.world.roomsByChannel.get(sA.channelId)!.get(sA.roomNo)!;
      expect(roomKart.mapId).toBe(kart02.mapId);

      // Test NAT Pure-`MTUDPBase` movement datagram auto-binding (`inner = [0x01, slotIdx(0), u16BE(0), slot(0), dir(2), px(200), py(240)]`)!
      const udpSock = await Bun.udpSocket({ binaryType: "buffer" });
      try {
        const inner = new Uint8Array([0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0xc8, 0x00, 0xf0]);
        const framed = encodeMtUdpFrame(inner);
        udpSock.send(Buffer.from(framed), server.config.channelUdpPort, "127.0.0.1");
        await Bun.sleep(25);
        expect(roomKart.match?.players.get(0)?.pixelX).toBe(200);
        expect(roomKart.match?.players.get(0)?.pixelY).toBe(240);
      } finally {
        udpSock.close();
      }

      // `CKartComponent` `C->S 128 [u8 slot(0), u8 completedLaps(2), u8 nextCp(3)]` -> `S->C 164` (`17` bytes)!
      cB.clearOpcode(164);
      const k128 = newC2SPacket(128);
      k128.writeU8(0);
      k128.writeU8(2);
      k128.writeU8(3);
      cA.send(k128);
      const r164 = await cB.waitForOpcode(164);
      expect(r164.remaining).toBe(17);
      expect(r164.readU8()).toBe(1);
      expect(r164.readU8()).toBe(1); // slot 0 rank = 1!
      expect(r164.readU8()).toBe(2); // slot 0 completedLaps = 2!

      // `CKartComponent` `C->S 127 [u8 slot(0)]` (`0x004EA2F2` Finish Line) -> settles via `S->C 148` (does NOT kick to Lobby!)
      cA.clearOpcode(148);
      const k127 = newC2SPacket(127);
      k127.writeU8(0);
      cA.send(k127);
      await cA.waitForOpcode(148);
      expect(sA.roomNo).toBe(roomKart.roomNo); // Still in room!

      // Client sends `C->S 148` scoreboard ack -> broadcasts `S->C 153 [u8(0), u8 gameMode]` (`0x004F2D1A` Return to Prepare)!
      cA.clearOpcode(153);
      cB.clearOpcode(153);
      const ack148 = newC2SPacket(148);
      ack148.writeU8(0);
      ack148.writeU32(uA.uid);
      ack148.writeU8(0);
      cA.send(ack148);
      const r153A = await cA.waitForOpcode(153);
      expect(r153A.readU8()).toBe(0); // 0 = Stage 12 CPrepareStage
      expect(r153A.readU8()).toBe(6); // gameMode = 6
      expect(r153A.remaining).toBe(0);
      await cB.waitForOpcode(153);

      // ======================================================================
      // Part D: `CBulaComponent` (`138->178`, `139+drops->179`, `140->148`),
      //   `CGOBomb` Hazard (`109->137`), Real Room Exit (`C->S 78 []` -> Lobby) & Respawn Disconnect
      // ======================================================================
      const bulaMap = server.assets.getMapByStem("Bula00")!;
      const optBula = newC2SPacket(84);
      optBula.writeStr("塗地決戰房");
      optBula.writeStr("");
      optBula.writeU8(2); // Bula mode
      optBula.writeU8(0);
      cA.send(optBula);
      await cA.waitForOpcode(93);

      cA.clearOpcode(107);
      const rdyB2 = newC2SPacket(90);
      rdyB2.writeU8((bSlot << 4) | 1);
      cB.send(rdyB2);
      await cA.waitForOpcode(107);

      cA.clearOpcode(113);
      cB.clearOpcode(113);
      const stBula = newC2SPacket(93);
      stBula.writeU32(bulaMap.mapId);
      cA.send(stBula);
      await cA.waitForOpcode(113);
      await cB.waitForOpcode(113);

      // `CGOBomb` Hazard Detonation `C->S 109` -> `S->C 137` (`0x004EC8CB`)
      cB.clearOpcode(137);
      const hz109 = newC2SPacket(109);
      hz109.writeU16(77);
      hz109.writeU8(3);
      hz109.writeU8(3);
      hz109.writeU16(0);
      cA.send(hz109);
      const r137 = await cB.waitForOpcode(137);
      expect(r137.readU8()).toBe(1);
      expect(r137.readU16()).toBe(77);
      expect(r137.readU8()).toBe(0);
      expect(r137.readU32()).toBe(0x0f0f0f0f);

      // `CBulaComponent` `C->S 138` -> `S->C 178` & `C->S 139` (with bonus drop) -> `S->C 179` & `C->S 140` -> `S->C 148`
      cB.clearOpcode(178);
      const b138 = newC2SPacket(138);
      b138.writeU8(0);
      b138.writeU8(2);
      b138.writeU8(2);
      b138.writeU8(2);
      b138.writeU8(3);
      b138.writeU8(2);
      cA.send(b138);
      const r178 = await cB.waitForOpcode(178);
      expect(r178.readU8()).toBe(2);
      expect(r178.readU8()).toBe(2);
      expect(r178.readU8()).toBe(2);
      expect(r178.readU8()).toBe(0);

      cB.clearOpcode(179);
      const b139 = newC2SPacket(139);
      b139.writeU8(0);
      b139.writeU8(1);
      b139.writeU8(4);
      b139.writeU8(4);
      b139.writeU8(1); // 1 bonus drop!
      b139.writeU8(2); // Skate
      b139.writeU8(4);
      b139.writeU8(4);
      cA.send(b139);
      const r179 = await cB.waitForOpcode(179);
      expect(r179.readU8()).toBe(0);
      expect(r179.readU8()).toBe(1);
      expect(r179.readU8()).toBe(4);
      expect(r179.readU8()).toBe(4);
      expect(r179.readU8()).toBe(10);
      expect(r179.readU8()).toBe(1); // 1 bonus drop echoed!
      expect(r179.readU8()).toBe(2);

      cA.clearOpcode(148);
      const b140 = newC2SPacket(140);
      b140.writeU8(0);
      cA.send(b140);
      await cA.waitForOpcode(148);

      // Real `CA.exe` Room Exit `C->S 78 []` (`0x005AA580`): `cB` leaves room -> returns to Lobby (`roomNo === 0`, `S->C 16` + `cA` gets `S->C 103`)!
      cA.clearOpcode(103);
      cB.clearOpcode(16);
      cB.send(newC2SPacket(78));
      const r103Leave = await cA.waitForOpcode(103);
      expect(r103Leave.readU8()).toBe(bSlot);
      await cB.waitForOpcode(16);
      expect(server.world.sessionsByUid.get(uB.uid)?.roomNo).toBe(0);

      expect([...server.router.unhandledOpcodes]).toEqual([]);
    } finally {
      shopSock.close();
      cA.close();
      cB.close();
    }
  });

  test("18. Wave 12 Deep Binary Audit & S->C Protocol/Gameplay Verification (29, 70, 78/262, 84, 104/107/108, 116, 118/119, 124, 136, 151, 167/168, 173/174, 185, 206/207/237, 213, 269, C->S 65/66/104/153/273)", async () => {
    const c1 = new SimulatedBnbClient();
    const c2 = new SimulatedBnbClient();
    const loginWave12 = async (cl: SimulatedBnbClient, id: string) => {
      await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
      const p2 = newC2SPacket(2);
      p2.writeU8(1);
      p2.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
      p2.writeKeyStr("pw1234", KEY_STR_SEEDS.LOGIN_PW);
      cl.send(p2);
      const r4 = await cl.waitForOpcode(4);
      r4.readU8();
      r4.readU16();
      r4.readU8();
      r4.readU32();
      r4.readU32();
      r4.readU32();
      const uid = r4.readU32();
      const nick = r4.readStr();
      r4.readU8();
      const skey = r4.readU32();
      cl.close();

      await cl.connect("127.0.0.1", server.config.channelTcpPort);
      const c6 = newC2SPacket(6);
      c6.writeU8(1);
      c6.writeStr(nick);
      c6.writeU32(skey);
      c6.writeU32(skey);
      c6.writeU8(0);
      c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
      c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      cl.send(c6);
      await cl.waitForOpcode(13);
      return { uid, nick, skey };
    };

    try {
      const u1 = await loginWave12(c1, "wave12_host");
      const u2 = await loginWave12(c2, "wave12_guest");

      // 1) Verify Channel Entry Subsystem Init (`S->C 207`, `S->C 237`, `S->C 206` SmartStream)
      const r207 = await c1.waitForOpcode(207);
      expect(r207.readU8()).toBe(1);
      expect(r207.readU32()).toBe(0);
      expect(r207.readU8()).toBe(1); // macroLevel
      expect(r207.readU16()).toBe(100);
      expect(r207.readU32()).toBe(1000);
      expect(r207.readU8()).toBe(4);

      const r237 = await c1.waitForOpcode(237);
      expect(r237.readU16()).toBe(2);
      expect(r237.readU16()).toBe(1);
      expect(r237.readU16()).toBe(1);
      expect(r237.readU16()).toBe(0);
      expect(r237.readU16()).toBe(0);

      const r206 = await c1.waitForOpcode(206);
      const questStream = new SmartStreamReader(unpackSmartStreamContainer(r206.readSmartStreamContainer()).inner);
      expect(questStream.readU16LE()).toBe(2);
      expect(questStream.readU32LE()).toBe(101);
      expect(questStream.readU32LE()).toBe(5);
      expect(questStream.readU32LE()).toBe(1);
      expect(questStream.readStrLE()).toBe("水球達人挑戰");

      // 2) Real `CMyPageDialog::sub_547FE0` (`0x00547FE0`) 10-field `C->S 65` Bio Update
      const p65Real = newC2SPacket(65);
      p65Real.writeU8(0); // lpIdx
      p65Real.writeStr("王小明"); // realName
      p65Real.writeStr("19950815"); // birth
      p65Real.writeU8(1); // showFlag
      p65Real.writeStr("桃園中學"); // school
      p65Real.writeU8(1); // sex
      p65Real.writeStr("桃園市"); // region
      p65Real.writeU16(0); // reserved
      p65Real.writeStr("第十二波十欄位真實自我介紹！"); // bio
      p65Real.writeU8(1); // openFlag
      c1.send(p65Real);

      // 3) Real `CStage::sub_4BABA0` (`0x004BABA0`) Double-Click User `C->S 66 [str nick, u8 mode]` -> `S->C 70` + `S->C 66`
      c2.clearOpcode(70);
      c2.clearOpcode(66);
      const p66Click = newC2SPacket(66);
      p66Click.writeStr(u1.nick);
      p66Click.writeU8(0);
      c2.send(p66Click);
      const r70From66 = await c2.waitForOpcode(70);
      expect(r70From66.readU32()).toBe(u1.uid);
      await c2.waitForOpcode(66);
      expect(server.db.getAccountByUid(u1.uid)?.bioText).toBe("第十二波十欄位真實自我介紹！");

      // 4) `C->S 322 [str nick, str club]` -> `S->C 213` `"NXClubHasChanged"` & `C->S 323` -> `S->C 269 [1] + S->C 282`
      c1.clearOpcode(213);
      const p322Club = newC2SPacket(322);
      p322Club.writeStr(u1.nick);
      p322Club.writeStr("爆爆王星光家族");
      c1.send(p322Club);
      const r213 = await c1.waitForOpcode(213);
      expect(r213.readU8()).toBe(1);
      expect(r213.readU8()).toBe(0);
      expect(r213.readStr()).toBe("爆爆王星光家族");

      c1.clearOpcode(269);
      c1.clearOpcode(282);
      const p323Mkt = newC2SPacket(323);
      c1.send(p323Mkt);
      expect((await c1.waitForOpcode(269)).readU8()).toBe(1);
      await c1.waitForOpcode(282);

      // Exit UserMarket back to Lobby (`C->S 321` exit is `C->S 273 [1, 0]` when `roomNo === 0`)
      c1.clearOpcode(13);
      const exitMkt = newC2SPacket(273);
      exitMkt.writeU8(1);
      exitMkt.writeU8(0);
      c1.send(exitMkt);
      await c1.waitForOpcode(13);

      // 5) Practice Mode (`Stage 19` `CPrepareStagePractice`):
      //    `C->S 81` -> `C->S 86 [u8(1)]` toggle Practice AI Bot (`S->C 107` + `S->C 104`) -> `C->S 96 [1, 1]` (`S->C 108 [1, 2]`) -> `C->S 96 [1, 0]` (`S->C 108 [1, 1]`)
      c1.clearOpcode(81);
      c1.send(newC2SPacket(81));
      const r81 = await c1.waitForOpcode(81);
      expect(r81.readU8()).toBe(0);

      c1.clearOpcode(107);
      c1.clearOpcode(104);
      const togglePracSlot = newC2SPacket(86);
      togglePracSlot.writeU8(1); // open Slot 1 -> spawns Practice AI Bot!
      c1.send(togglePracSlot);
      const r107PracOpen = await c1.waitForOpcode(107);
      expect(r107PracOpen.readU8()).toBe((1 << 4) | 0); // closedBit === 0 (open = Practice Bot active!)
      expect(r107PracOpen.readU16()).toBe(1); // initial handicap = 1
      expect(r107PracOpen.remaining).toBe(0);

      const r104PracBot = await c1.waitForOpcode(104);
      expect(r104PracBot.readU8()).toBe(1);
      r104PracBot.readRaw(3);
      expect(r104PracBot.readU8()).toBe(1); // hasPracticeBot === 1
      expect(r104PracBot.readU16()).toBe(1); // handicap === 1
      expect(r104PracBot.remaining).toBe(0);

      // Click `+` on Practice AI Bot Slot 1 (`C->S 96 [1, 1]` -> `S->C 108 [1, 2]`)
      c1.clearOpcode(108);
      const plus96 = newC2SPacket(96);
      plus96.writeU8(1);
      plus96.writeU8(1);
      c1.send(plus96);
      const r108Plus = await c1.waitForOpcode(108);
      expect(r108Plus.readU8()).toBe(1);
      expect(r108Plus.readU16()).toBe(2);

      // Click `-` on Practice AI Bot Slot 1 (`C->S 96 [1, 0]` -> `S->C 108 [1, 1]`)
      c1.clearOpcode(108);
      const minus96 = newC2SPacket(96);
      minus96.writeU8(1);
      minus96.writeU8(0);
      c1.send(minus96);
      const r108Minus = await c1.waitForOpcode(108);
      expect(r108Minus.readU8()).toBe(1);
      expect(r108Minus.readU16()).toBe(1);

      // Close Slot 1 (`C->S 86 [1]` -> 1-byte `S->C 107 [((1<<4)|1)]`, NO `u16`!)
      c1.clearOpcode(107);
      const closePracSlot = newC2SPacket(86);
      closePracSlot.writeU8(1);
      c1.send(closePracSlot);
      const r107PracClose = await c1.waitForOpcode(107);
      expect(r107PracClose.readU8()).toBe((1 << 4) | 1);
      expect(r107PracClose.remaining).toBe(0);

      // Leave Practice Room (`C->S 83` -> Lobby)
      c1.clearOpcode(13);
      c1.send(newC2SPacket(83));
      await c1.waitForOpcode(13);

      // 6) Café Chat Room (`Stage 17` `CChattingStage`):
      //    Verify `S->C 84` (`0x004C1C0A` Café Room Card) + 4-byte `S->C 104` (`0x004B2BF3`) + `S->C 107` (`0x004B22AE`)!
      c2.clearOpcode(84);
      const mkCafe = newC2SPacket(75);
      mkCafe.writeStr("波浪十二咖啡廳");
      mkCafe.writeStr(""); // no pw
      mkCafe.writeU8(0); // mode
      mkCafe.writeU8(12); // slotCnt === 12 -> 12-seat Café (`isChatRoom = true`)!
      for (let i = 0; i < 12; i++) mkCafe.writeU8(0);
      mkCafe.writeU8(2); // sceneId (`subRule = 2`)
      mkCafe.writeU32(0);
      c1.send(mkCafe);
      await c1.waitForOpcode(79);

      const r84Cafe = await c2.waitForOpcode(84);
      r84Cafe.readU16(); // dispIdx
      const cafeRoomUid = r84Cafe.readU32();
      expect(r84Cafe.readStr()).toBe("波浪十二咖啡廳");
      expect(r84Cafe.readU8()).toBe(1); // curPlayers
      expect(r84Cafe.readU8()).toBe(12); // maxPlayers (12-seat Café)
      expect(r84Cafe.readU8()).toBe(2); // cafeSceneId
      expect(r84Cafe.readU8()).toBe(0); // state
      expect(r84Cafe.readU8()).toBe(0); // hasPw
      r84Cafe.readU32(); // flags
      r84Cafe.readU8(); // subRule
      expect(r84Cafe.remaining).toBe(0);

      // Toggle Café Seat 3 closed (`C->S 86 [3]` -> `S->C 107` 1B + `S->C 104` exact 4B!)
      c1.clearOpcode(107);
      c1.clearOpcode(104);
      const cafeToggle = newC2SPacket(86);
      cafeToggle.writeU8(3);
      c1.send(cafeToggle);
      const r107Cafe = await c1.waitForOpcode(107);
      expect(r107Cafe.readU8()).toBe((3 << 4) | 1);
      expect(r107Cafe.remaining).toBe(0);
      const r104Cafe = await c1.waitForOpcode(104);
      expect(r104Cafe.remaining).toBe(4); // Exact 4-byte `CChattingStage` `S->C 104`!
      expect(r104Cafe.readU8()).toBe(3);
      r104Cafe.readRaw(3);
      expect(r104Cafe.remaining).toBe(0);

      // Unprivileged c2 can no longer force-close c1's room via C->S 104.
      const cafeNo = server.world.sessionsByUid.get(u1.uid)!.roomNo;
      const admClose = newC2SPacket(104);
      admClose.writeU16(0).writeU32(cafeRoomUid).writeU8(0);
      c2.send(admClose);
      c2.clearOpcode(18);
      const barrierClose = newC2SPacket(14);
      barrierClose.writeU32(0x1040).writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      c2.send(barrierClose);
      expect((await c2.waitForOpcode(18)).readU32()).toBe(0x1040);
      expect(server.world.sessionsByUid.get(u1.uid)!.roomNo).toBe(cafeNo);
      expect(server.world.roomsByChannel.get(1)!.get(cafeNo)?.roomUid).toBe(cafeRoomUid);
      // The owner exits normally so subsequent scenarios can create a room.
      c1.clearOpcode(13);
      c1.send(newC2SPacket(83));
      await c1.waitForOpcode(13);

      // 7) Normal Room: dirty-equipment batch, rejected room moderation, ladder, and 2P.
      c1.clearOpcode(79);
      const mkNorm = newC2SPacket(75);
      mkNorm.writeStr("不當房名測試");
      mkNorm.writeStr("9999"); // pw = "9999"
      mkNorm.writeU8(3); // PvE Monster Mode (`gameMode = 3`)
      mkNorm.writeU8(8); // 8 slots
      for (let i = 0; i < 8; i++) mkNorm.writeU8(0);
      mkNorm.writeU8(0);
      mkNorm.writeU32(server.assets.getDefaultMap().mapId);
      c1.send(mkNorm);
      const r79Norm = await c1.waitForOpcode(79);
      expect(r79Norm.readU8()).toBe(0);
      const normDispIdx = r79Norm.readU16();
      const normRoomUid = r79Norm.readU32();
      const normRoomNo = server.world.sessionsByUid.get(u1.uid)!.roomNo;

      // Attach a 2P local account on `c1` session to verify `[1, 1]` (`2P` choosing `Dao = 1`) in `C->S 89` & `C->S 103`!
      const acct2P = server.db.authenticateOrAutoCreate("wave12_2p", "pw1234", true).account!;
      const sess1 = server.world.sessionsByUid.get(u1.uid)!;
      sess1.accounts[1] = acct2P;
      const roomNorm = server.world.roomsByChannel.get(sess1.channelId)!.get(normRoomNo)!;
      const slot2P = roomNorm.slots[1]!;
      slot2P.sessionId = sess1.sessionId;
      slot2P.localPlayerIdx = 1;
      slot2P.user = acct2P;
      slot2P.bomberId = 4;

      c1.clearOpcode(106);
      const p89TwoP = newC2SPacket(89);
      p89TwoP.writeU8(1); // localIdx = 1 (2P)
      p89TwoP.writeU8(1); // bomberId = 1 (Dao)
      c1.send(p89TwoP);
      const r106TwoP = await c1.waitForOpcode(106);
      expect(r106TwoP.readU8()).toBe(1); // MUST update Slot 1 (2P), NOT Slot 0!
      expect(r106TwoP.readU8()).toBe(1);

      c1.clearOpcode(198);
      const p103TwoP = newC2SPacket(103);
      p103TwoP.writeU8(1); // localIdx = 1 (2P)
      p103TwoP.writeU8(1); // defaultBomber = 1 (Dao)
      c1.send(p103TwoP);
      expect((await c1.waitForOpcode(198)).readU32()).toBe(1);
      expect(server.db.getAccountByUid(acct2P.uid)?.defaultBomber).toBe(1);

      // Remove temporary 2P slot before `c2` joins
      slot2P.sessionId = null;
      slot2P.localPlayerIdx = 0;
      slot2P.user = null;
      sess1.accounts.splice(1, 1);

      // Non-GM room moderation commands are disabled; title and password
      // remain unchanged after a TCP heartbeat confirms dispatch ordering.
      for (const command of [1, 2]) {
        const packet = newC2SPacket(104);
        packet.writeU16(normDispIdx).writeU32(normRoomUid).writeU8(command);
        c2.send(packet);
      }
      c2.clearOpcode(18);
      const barrierReset = newC2SPacket(14);
      barrierReset.writeU32(0x1041).writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      c2.send(barrierReset);
      expect((await c2.waitForOpcode(18)).readU32()).toBe(0x1041);
      expect(roomNorm.title).toBe("不當房名測試");
      expect(roomNorm.password).toBe("9999");

      c2.clearOpcode(80);
      const join76 = newC2SPacket(76);
      join76.writeU16(normDispIdx);
      join76.writeU32(normRoomUid);
      join76.writeU8(1); // password remains required
      join76.writeStr("9999");
      join76.writeU8(1);
      join76.writeU8(0);
      c2.send(join76);
      expect((await c2.waitForOpcode(80)).readU8()).toBe(0);

      // `C->S 273` (`sub_5816F4`) Dirty-Equip Batch inside a Room (`subOp = 2` equip + `subOp = 1` LeaveShop preserving `roomNo > 0`!)
      const shopCat0 = server.db.getShopCatalog()[0]!;
      const eqItemW12 = server.db.grantUserItem(u1.uid, shopCat0.category, shopCat0.itemCode, 1, 0, "第十二波裝備", 0);
      c1.clearOpcode(78);
      c1.clearOpcode(262);
      c2.clearOpcode(121);
      const p273Equip = newC2SPacket(273);
      p273Equip.writeU8(2); // subOp=2 (ApplyEquip)
      p273Equip.writeU8(0); // lp=0
      p273Equip.writeU16(1); // 1 dirty slot
      p273Equip.writeU8(5); // 1-based slot 5 (`0`-based index `4` in `S->C 78/262`)
      p273Equip.writeU32(eqItemW12.itemUid);
      c1.send(p273Equip);

      const r78W12 = await c1.waitForOpcode(78);
      expect(r78W12.readU32()).toBe(2); // starter slot 1 (0-based 0) preserved + newly equipped slot 5 (0-based 4)!
      expect(r78W12.readU8()).toBe(0);
      r78W12.readU32();
      r78W12.readStr();
      expect(r78W12.readU8()).toBe(4); // 5 - 1 = 4
      expect(r78W12.readU32()).toBe(eqItemW12.itemUid);
      expect(r78W12.readStr()).toBe(shopCat0.itemCode);

      const r262W12 = await c1.waitForOpcode(262);
      expect(r262W12.readU32()).toBe(2);
      r262W12.readU8();
      r262W12.readU32();
      r262W12.readStr();
      expect(r262W12.readU8()).toBe(4);
      expect(r262W12.readU32()).toBe(eqItemW12.itemUid);
      await c2.waitForOpcode(121);

      // `subOp = 1` (LeaveShop) while seated in Room MUST preserve `sess1.roomNo === normRoomNo`!
      const p273LeaveInRoom = newC2SPacket(273);
      p273LeaveInRoom.writeU8(1);
      p273LeaveInRoom.writeU8(0);
      p273LeaveInRoom.writeU16(1);
      p273LeaveInRoom.writeU8(0); // 0 = unequip `eqItemW12` while keeping starter slot 1!
      p273LeaveInRoom.writeU32(eqItemW12.itemUid);
      p273LeaveInRoom.writeU8(1);
      p273LeaveInRoom.writeU8(0);
      c1.clearOpcode(78);
      c1.send(p273LeaveInRoom);
      expect((await c1.waitForOpcode(78)).readU32()).toBe(1); // starter slot 1 still equipped, `eqItemW12` unequipped!
      expect(sess1.roomNo).toBe(normRoomNo);

      // A non-host cannot queue or cancel the host's room.
      const originalQueueState = roomNorm.ladderQueued;
      for (const command of ["/ladder", "/laddercancel"]) {
        c2.clearOpcode(21);
        const attempt = newC2SPacket(21);
        attempt.writeU16(0).writeU32(0).writeStr(command).writeU8(0);
        c2.send(attempt);
        expect((await c2.waitForOpcode(21)).readStr()).toContain("只有房主");
        expect(roomNorm.ladderQueued).toBe(originalQueueState);
      }

      // `/ladder` -> `S->C 118` (`"LadderWait"`) & `/laddercancel` -> `S->C 119` (`"LadderCancel"`)
      c2.clearOpcode(118);
      const chatLad = newC2SPacket(21);
      chatLad.writeU16(0);
      chatLad.writeU32(0);
      chatLad.writeStr("/ladder");
      chatLad.writeU8(0);
      c1.send(chatLad);
      expect((await c2.waitForOpcode(118)).remaining).toBe(0);
      expect(roomNorm.ladderQueued).toBe(true);
      c2.clearOpcode(21);
      const rejectCancel = newC2SPacket(21);
      rejectCancel.writeU16(0).writeU32(0).writeStr("/laddercancel").writeU8(0);
      c2.send(rejectCancel);
      expect((await c2.waitForOpcode(21)).readStr()).toContain("只有房主");
      expect(roomNorm.ladderQueued).toBe(true);

      c2.clearOpcode(119);
      const chatLadCancel = newC2SPacket(21);
      chatLadCancel.writeU16(0);
      chatLadCancel.writeU32(0);
      chatLadCancel.writeStr("/laddercancel");
      chatLadCancel.writeU8(0);
      c1.send(chatLadCancel);
      expect((await c2.waitForOpcode(119)).remaining).toBe(0);

      // GM `/api/room-control` Global & Prepare Actions (`event_popup -> S->C 29`, `user_restrict -> S->C 185`, `item_restrict -> S->C 124`)
      const baseHttp = `http://127.0.0.1:${server.httpServer!.port}`;
      c1.clearOpcode(29);
      const res29 = await fetch(`${baseHttp}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "event_popup", title: "週年慶活動", message: "上線送好禮！" }),
      });
      expect((await res29.json()).ok).toBe(true);
      const r29 = await c1.waitForOpcode(29);
      expect(r29.readStr()).toBe("週年慶活動");
      expect(r29.readStr()).toBe("上線送好禮！");
      expect(r29.readU16()).toBe(1);

      c2.clearOpcode(185);
      const res185 = await fetch(`${baseHttp}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "user_restrict", nickname: u2.nick, reasonCode: 1022, days: 3 }),
      });
      expect((await res185.json()).ok).toBe(true);
      const r185 = await c2.waitForOpcode(185);
      expect(r185.readU16()).toBe(1022);
      expect(r185.readU8()).toBe(3);

      c1.clearOpcode(124);
      const res124 = await fetch(`${baseHttp}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "item_restrict", channelId: sess1.channelId, roomNo: normRoomNo, code: 3 }),
      });
      expect((await res124.json()).ok).toBe(true);
      expect((await c1.waitForOpcode(124)).readU8()).toBe(3);

      // 8) Start PvE Match (`C->S 86` 5B) -> Verify `C->S 108 -> S->C 136`, `bonus_stage -> S->C 167`, `next_stage -> S->C 168 + 174`, `cluster_drop -> S->C 151`, `floor_rle -> S->C 173`, `C->S 153` 3B!
      const rdyC2 = newC2SPacket(90);
      rdyC2.writeU8((1 << 4) | 1);
      c2.send(rdyC2);
      await c1.waitForOpcode(107);

      c1.clearOpcode(113);
      c2.clearOpcode(113);
      const start86 = newC2SPacket(86);
      start86.writeU8(0);
      start86.writeU32(0);
      c1.send(start86);
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);

      // `c1` sends `C->S 108` -> `c2` receives `S->C 136 [u8(0)]`!
      c2.clearOpcode(136);
      c1.send(newC2SPacket(108));
      expect((await c2.waitForOpcode(136)).readU8()).toBe(0);

      // `bonus_stage` -> `S->C 166` + `S->C 167` (`0x004EE4DF` `"Mp3/Bonus"` + `CGOBonusGlyph`)!
      c1.clearOpcode(167);
      const resBonus = await fetch(`${baseHttp}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "bonus_stage", channelId: sess1.channelId, roomNo: normRoomNo }),
      });
      expect((await resBonus.json()).ok).toBe(true);
      const r167 = await c1.waitForOpcode(167);
      r167.readU32(); // seed
      expect(r167.readU8()).toBe(3); // 3 coin specs

      // `next_stage` -> `S->C 166` + `S->C 168` (`0x004F4461` `CGOStageChangeGlyph`) + `S->C 174` (`0x004EA592` timer sync)!
      c1.clearOpcode(168);
      c1.clearOpcode(174);
      const resNext = await fetch(`${baseHttp}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "next_stage", channelId: sess1.channelId, roomNo: normRoomNo }),
      });
      expect((await resNext.json()).ok).toBe(true);
      const r168 = await c1.waitForOpcode(168);
      r168.readU32(); // seed
      expect(r168.readU32()).toBe(2); // stageNo = 2
      r168.readU32(); // mapId
      expect(r168.readU8()).toBe(1);
      const r174 = await c1.waitForOpcode(174);
      expect(r174.readU16()).toBeGreaterThan(0);

      // `cluster_drop` -> `S->C 151` (`0x004F24A6`) & `floor_rle` -> `S->C 173` (`0x004EE764`)
      c1.clearOpcode(151);
      const res151 = await fetch(`${baseHttp}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "cluster_drop", channelId: sess1.channelId, roomNo: normRoomNo, count: 3 }),
      });
      expect((await res151.json()).ok).toBe(true);
      const r151 = await c1.waitForOpcode(151);
      r151.readU16(); // srcPx
      r151.readU16(); // srcPy
      expect(r151.readU8()).toBe(1); // 1 group
      expect(r151.readU8()).toBe(3); // 3 items

      c1.clearOpcode(173);
      const res173 = await fetch(`${baseHttp}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "floor_rle", channelId: sess1.channelId, roomNo: normRoomNo }),
      });
      expect((await res173.json()).ok).toBe(true);
      const r173 = await c1.waitForOpcode(173);
      expect(r173.readU32()).toBeGreaterThan(0); // width
      expect(r173.readU32()).toBeGreaterThan(0); // height

      // Real 3-byte `C->S 153 [u8 slotIdx, u8 stageCount, u8 clearGrade]` (`0x0050E735` `CStageClearComponent`) -> settles PvE match (`S->C 148`)!
      c1.clearOpcode(148);
      const p153Clear = newC2SPacket(153);
      p153Clear.writeU8(0); // slotIdx = 0
      p153Clear.writeU8(2); // stageCount = 2
      p153Clear.writeU8(1); // clearGrade = S
      c1.send(p153Clear);
      await c1.waitForOpcode(148);

      expect([...server.router.unhandledOpcodes]).toEqual([]);
    } finally {
      c1.close();
      c2.close();
    }
  });

  test("19. Wave 13 Complete CA.exe.c S->C Audit (15, 19, 20, 22, 26, 27, 28, 33, 34, 48, 49, 57, 58, 67, 123, 129, 133, 186, 187, 188, 211, 220, 227..230, 233, 240, 260, 265->320, 268, 283, 289) & 2-Room Automatic Ladder Matchmaking", async () => {
    const c1 = new SimulatedBnbClient();
    const c2 = new SimulatedBnbClient();
    const baseHttp = `http://127.0.0.1:${server.config.adminHttpPort}`;

    const loginWave13 = async (cl: SimulatedBnbClient, id: string) => {
      await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
      const p2 = newC2SPacket(2);
      p2.writeU8(1);
      p2.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID);
      p2.writeKeyStr("pw1234", KEY_STR_SEEDS.LOGIN_PW);
      cl.send(p2);
      const r4 = await cl.waitForOpcode(4);
      r4.readU8();
      r4.readU16();
      r4.readU8();
      r4.readU32();
      r4.readU32();
      r4.readU32();
      const uid = r4.readU32();
      const nick = r4.readStr();
      r4.readU8();
      const skey = r4.readU32();
      cl.close();

      await cl.connect("127.0.0.1", server.config.channelTcpPort);
      const c6 = newC2SPacket(6);
      c6.writeU8(1);
      c6.writeStr(nick);
      c6.writeU32(skey);
      c6.writeU32(skey);
      c6.writeU8(0);
      c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
      c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      cl.send(c6);
      await cl.waitForOpcode(13);
      return { uid, nick, skey };
    };

    try {
      const u1 = await loginWave13(c1, "wave13_alpha");
      const u2 = await loginWave13(c2, "wave13_bravo");

      // Prepare Guild, Best-Friend, and Pet (`category = 11`) data, then re-enter Channel 1 cleanly
      server.db.createGuild(u1.uid, "波浪十三聖殿", "Top Guild", "Welcome");
      server.db.addFriend(u1.uid, u2.uid, "摯友");
      server.db.grantUserItem(u1.uid, 11, "pet001", 1, 0, "Starter Pet", 0);
      server.db.addCurrency(u1.uid, 25000, 500, 100);

      c1.close();
      for (const op of [20, 240, 268, 211, 188, 13]) c1.clearOpcode(op);
      await loginWave13(c1, "wave13_alpha");

      // 1) Verify Channel Entry Wave 13 Caches: `S->C 20`, `S->C 240`, `S->C 268`, `S->C 211`, `S->C 188`!
      const r20 = await c1.waitForOpcode(20);
      const gCnt = r20.readU8();
      expect(gCnt).toBeGreaterThanOrEqual(1);
      expect(gCnt).toBeLessThanOrEqual(10);
      expect(r20.readU32()).toBeGreaterThan(0); // guildId
      expect(r20.readU16()).toBeGreaterThan(0); // guildMark

      const r240 = await c1.waitForOpcode(240);
      expect(r240.readU8()).toBe(1); // 1 Best-Friend card (`u2`)
      expect(r240.readStr()).toBe(u2.nick);

      const r268 = await c1.waitForOpcode(268);
      expect(r268.readU8()).toBe(1); // 1 local player
      const petCnt = r268.readU32();
      expect(petCnt).toBeGreaterThanOrEqual(1);
      expect(r268.readU32()).toBeGreaterThan(0); // petItemUid
      expect(r268.readU32()).toBeGreaterThan(0); // petShopId
      expect(r268.readU32()).toBeGreaterThanOrEqual(1); // petExpOrLevel

      const r211 = await c1.waitForOpcode(211);
      expect(r211.readU32()).toBe(1); // primary catalogVer
      const pStockCnt = r211.readU8();
      for (let i = 0; i < pStockCnt; i++) {
        r211.readU32();
        r211.readRaw(16);
      }
      expect(r211.readU32()).toBe(1); // secondary catalogVer
      const sStockCnt = r211.readU8();
      for (let i = 0; i < sStockCnt; i++) {
        r211.readU32();
        r211.readRaw(16);
      }
      expect(r211.remaining).toBe(0);

      const r188 = await c1.waitForOpcode(188);
      expect(r188.readU8()).toBe(1);
      expect(r188.readU32()).toBeGreaterThanOrEqual(1);

      // 2) `CUserPageDialog` Live 73×155 Paperdoll (`C->S 289 -> S->C 220` `0x00544049`) + Lobby `S->C 67` (`0x004C192A`)
      c1.clearOpcode(220);
      const openMyPage = newC2SPacket(289);
      openMyPage.writeStr(u1.nick);
      c1.send(openMyPage);
      const r220 = await c1.waitForOpcode(220);
      expect(r220.readU8()).toBe(2);
      expect(r220.readU8()).toBe(0);
      r220.readU16(); // bomber
      expect(r220.readU8()).toBe(1);
      r220.readU16(); // sex
      expect(r220.readU16()).toBeGreaterThanOrEqual(1); // level
      r220.readU8(); // hasCouple
      const eqCnt220 = r220.readU16();
      for (let i = 0; i < eqCnt220; i++) r220.readU32();
      expect(r220.readU16()).toBe(0);
      expect(r220.remaining).toBe(0);

      // Close Shop in Lobby (`roomNo === 0`, `C->S 273 [subOp=1]`) -> emits `S->C 13 [0]` + `S->C 67 []` (`0x004C192A`)!
      const u1Items = server.db.getUserItems(u1.uid);
      c1.clearOpcode(67);
      c1.clearOpcode(19);
      c1.clearOpcode(186);
      const closeLobbyShop = newC2SPacket(273);
      closeLobbyShop.writeU8(1); // subOp = 1 (LeaveShop)
      closeLobbyShop.writeU8(0); // lp = 0
      closeLobbyShop.writeU16(1); // 1 dirty equip change -> triggers `S->C 19` + `S->C 186`!
      closeLobbyShop.writeU8(2); // slot 2
      closeLobbyShop.writeU32(u1Items[0]!.itemUid);
      closeLobbyShop.writeU8(1);
      closeLobbyShop.writeU8(0);
      c1.send(closeLobbyShop);

      const r67 = await c1.waitForOpcode(67);
      expect(r67.remaining).toBe(0);
      const r19 = await c1.waitForOpcode(19);
      expect(r19.readU8()).toBe(1); // 1 local player
      r19.readU16(); // grade
      r19.readU8();
      expect(r19.readU32()).toBe(u1.uid);
      r19.readU8();
      r19.readU8(); // sex
      expect(r19.readU32()).toBeGreaterThan(0); // lucci
      r19.readU32(); // exp
      r19.readU8(); // level
      r19.readU32(); // ladderPt
      r19.readU8(); // bomber
      r19.readU16(); // wins
      r19.readU8(); // draws
      r19.readU8(); // losses
      expect(r19.readStr()).toBe(u1.nick);
      r19.readU8();
      r19.readU8();
      expect(r19.remaining).toBe(0);

      const r186 = await c1.waitForOpcode(186);
      expect(r186.readU32()).toBe(0); // lpIdx = 0
      expect(r186.readU32()).toBeGreaterThan(0); // lucci

      // 3) Server-Wide Gachapon Jackpot Broadcast (`C->S 312 -> S->C 257 + S->C 58` `"GachaponItemPrize%d"` `0x004A8537`)
      c1.clearOpcode(257);
      c1.clearOpcode(58);
      c2.clearOpcode(58);
      const spin312 = newC2SPacket(312);
      spin312.writeU8(0);
      spin312.writeU32(1001);
      spin312.writeU32(1);
      c1.send(spin312);
      await c1.waitForOpcode(257);
      const r58OnC2 = await c2.waitForOpcode(58);
      expect(r58OnC2.readU32()).toBeGreaterThan(0); // gachaShopId
      expect(r58OnC2.readU32()).toBeGreaterThan(0); // prizeShopItemId
      expect(r58OnC2.readStr()).toBe(u1.nick);
      expect(r58OnC2.readStr().length).toBeGreaterThan(0);
      expect(r58OnC2.remaining).toBe(0);

      // 4) 1-on-1 Trade (`CExchangeStage`): `S->C 129` (`0x0055AA90` `2 × CSlotAccessoryPacket`) & `S->C 34` (`0x0055B6DB` `"NCFailed"`)
      c2.clearOpcode(73);
      const invTrade = newC2SPacket(70);
      invTrade.writeU8(0);
      invTrade.writeStr(u2.nick);
      c1.send(invTrade);
      await c2.waitForOpcode(73);

      c1.clearOpcode(129);
      c2.clearOpcode(129);
      const accTrade = newC2SPacket(70);
      accTrade.writeU8(1);
      accTrade.writeStr(u1.nick);
      c2.send(accTrade);

      const r129C1 = await c1.waitForOpcode(129);
      const r129C2 = await c2.waitForOpcode(129);
      expect(r129C1.remaining).toBeGreaterThanOrEqual(18); // 2 × CSlotAccessoryPacket (>= 9B each)
      expect(r129C2.remaining).toBeGreaterThanOrEqual(18);

      // Trigger `CExchangeStage` error notice (`C->S 100 [255, 7]` -> `S->C 34 [u8(7)]` `"NCFailed"`)
      c1.clearOpcode(34);
      const errTrade = newC2SPacket(100);
      errTrade.writeU8(255);
      errTrade.writeU8(7);
      c1.send(errTrade);
      const r34 = await c1.waitForOpcode(34);
      expect(r34.readU8()).toBe(7);
      expect(r34.remaining).toBe(0);

      // Leave `CExchangeStage` (`C->S 106` -> Lobby)
      c1.clearOpcode(13);
      c2.clearOpcode(13);
      c1.send(newC2SPacket(106));
      c2.send(newC2SPacket(106));
      await c1.waitForOpcode(13);
      await c2.waitForOpcode(13);

      // 5) Prepare Room Shop/MyRoom Lock `*(this + 1988) == 9` Unlock (`S->C 48` + `S->C 260`), Captain (`S->C 187`),
      //    Session Stats (`S->C 133`), & Real-Time 2-Room Automatic Ladder Matchmaking (`S->C 118 -> Merge + S->C 119 + Auto S->C 113`)!
      c1.clearOpcode(79);
      c1.clearOpcode(133);
      c1.clearOpcode(187);
      const mkRoomA = newC2SPacket(75);
      mkRoomA.writeStr("天梯紅隊備戰室");
      mkRoomA.writeStr("");
      mkRoomA.writeU8(12); // Captain Mode (`gameMode = 12`) -> emits `S->C 187`!
      mkRoomA.writeU8(8);
      for (let i = 0; i < 8; i++) mkRoomA.writeU8(0);
      mkRoomA.writeU8(0);
      mkRoomA.writeU32(server.assets.getDefaultMap().mapId);
      c1.send(mkRoomA);
      await c1.waitForOpcode(79);

      const r133Join = await c1.waitForOpcode(133);
      expect(r133Join.remaining).toBe(16); // Fixed `8 × [u8 statA, u8 statB]`

      // Change room info (`C->S 84` `CRoomOptionDialog`) in Captain Mode -> broadcasts `S->C 187 [u8(0)]`!
      c1.clearOpcode(187);
      const edit84 = newC2SPacket(84);
      edit84.writeStr("天梯紅隊隊長房");
      edit84.writeStr("");
      edit84.writeU8(12); // Captain Mode
      edit84.writeU8(0);
      c1.send(edit84);
      const r187 = await c1.waitForOpcode(187);
      expect(r187.readU8()).toBe(0); // slot 0 = Captain!
      expect(r187.remaining).toBe(0);

      // Close MyRoom inside Prepare Room (`C->S 273 [subOp=4]`) -> unlocks `*(this + 1988) == 9` via `S->C 48 []` + `S->C 260 [0]`!
      c1.clearOpcode(48);
      c1.clearOpcode(260);
      const closeRoomMyRoom = newC2SPacket(273);
      closeRoomMyRoom.writeU8(4); // subOp = 4 (CloseMyRoom)
      closeRoomMyRoom.writeU8(0);
      closeRoomMyRoom.writeU16(0);
      closeRoomMyRoom.writeU8(1);
      closeRoomMyRoom.writeU8(0);
      c1.send(closeRoomMyRoom);
      const r48 = await c1.waitForOpcode(48);
      expect(r48.remaining).toBe(0);
      const r260 = await c1.waitForOpcode(260);
      expect(r260.readU8()).toBe(0);
      expect(r260.remaining).toBe(0);

      // `c2` creates Room B in the same channel!
      c2.clearOpcode(79);
      const mkRoomB = newC2SPacket(75);
      mkRoomB.writeStr("天梯藍隊挑戰室");
      mkRoomB.writeStr("");
      mkRoomB.writeU8(12);
      mkRoomB.writeU8(8);
      for (let i = 0; i < 8; i++) mkRoomB.writeU8(0);
      mkRoomB.writeU8(0);
      mkRoomB.writeU32(server.assets.getDefaultMap().mapId);
      c2.send(mkRoomB);
      await c2.waitForOpcode(79);

      const sendSlash = (cl: SimulatedBnbClient, cmd: string) => {
        const w = newC2SPacket(21);
        w.writeU16(0);
        w.writeU32(0);
        w.writeStr(cmd);
        w.writeU8(0);
        cl.send(w);
      };

      // Room A (`c1`) enters `/ladder` -> receives `S->C 118 []` (`"LadderWait"`)
      c1.clearOpcode(118);
      sendSlash(c1, "/ladder");
      const r118Wait = await c1.waitForOpcode(118);
      expect(r118Wait.remaining).toBe(0);

      // Room B (`c2`) enters `/ladder` -> AUTOMATICALLY PAIRS Room A vs Room B, emits `S->C 119` + `S->C 133`, and LAUNCHES `S->C 113`!
      for (const op of [119, 133, 113]) {
        c1.clearOpcode(op);
        c2.clearOpcode(op);
      }
      sendSlash(c2, "/ladder");
      await c1.waitForOpcode(119);
      await c2.waitForOpcode(119);
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);

      const sess1AfterLadder = server.world.sessionsByUid.get(u1.uid)!;
      const sess2AfterLadder = server.world.sessionsByUid.get(u2.uid)!;
      expect(sess1AfterLadder.roomNo).toBe(sess2AfterLadder.roomNo);
      const ladderRoom = server.world.roomsByChannel.get(sess1AfterLadder.channelId)!.get(sess1AfterLadder.roomNo)!;
      expect(ladderRoom.inGame).toBe(true);
      expect(ladderRoom.slots.find((s) => s.user?.uid === u1.uid)?.team).toBe(1); // Red
      expect(ladderRoom.slots.find((s) => s.user?.uid === u2.uid)?.team).toBe(2); // Blue

      // Trigger `ladder_alert` via `/api/room-control` -> `S->C 22 [u8(1), u32(20)]` (`"AlertLosingChannelConnection_Ladder"`)
      c1.clearOpcode(22);
      const resLadderAlert = await fetch(`${baseHttp}/api/room-control`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "ladder_alert",
          channelId: sess1AfterLadder.channelId,
          roomNo: sess1AfterLadder.roomNo,
          code: 20,
        }),
      });
      expect((await resLadderAlert.json()).ok).toBe(true);
      const r22 = await c1.waitForOpcode(22);
      expect(r22.readU8()).toBe(1);
      expect(r22.readU32()).toBe(20);
      expect(r22.remaining).toBe(0);

      // 6) Verify Chat Console, Zzang Modes, Server Schedule, Guild-Only, Dynamic Resource & Security Echo
      //    (`S->C 15, 26, 27, 28, 33, 49, 57, 123, 227, 228, 229, 230, 233, 265->320, 283, 289`)!
      c1.clearOpcode(57);
      sendSlash(c1, "/servertime");
      const r57 = await c1.waitForOpcode(57);
      expect(r57.remaining).toBe(14 * 4); // 14 × i32 (`OPEN/CLOSE/RANKGEN/FROZE/SERVER TIME`)

      c1.clearOpcode(27);
      sendSlash(c1, "/goldflag 黃金王者");
      const r27 = await c1.waitForOpcode(27);
      expect(r27.readU8()).toBe(21); // `"eventGoldFlag"`
      expect(r27.readStr()).toBe("黃金王者");

      c1.clearOpcode(26);
      sendSlash(c1, "/chatkey WaitPlease");
      const r26 = await c1.waitForOpcode(26);
      expect(r26.readStr()).toBe("WaitPlease");
      expect(r26.readU8()).toBe(1);

      c1.clearOpcode(28);
      sendSlash(c1, "/chatline 系統測試訊息28");
      const r28 = await c1.waitForOpcode(28);
      expect(r28.readStr()).toBe("系統測試訊息28");

      c1.clearOpcode(49);
      sendSlash(c1, "/whisperline 密語回顯49");
      const r49 = await c1.waitForOpcode(49);
      expect(r49.readStr()).toBe("密語回顯49");

      c1.clearOpcode(15);
      sendSlash(c1, "/guildonly");
      const r15 = await c1.waitForOpcode(15);
      expect(r15.remaining).toBe(0);

      c1.clearOpcode(33);
      sendSlash(c1, "/dynres 77 TW22BLOB");
      const r33 = await c1.waitForOpcode(33);
      expect(r33.readU32()).toBe(77);
      expect(r33.readU16()).toBe(1);
      const blobLen = r33.readU32();
      expect(new TextDecoder().decode(r33.readRaw(blobLen))).toBe("TW22BLOB");

      c1.clearOpcode(123);
      sendSlash(c1, "/flag123 3");
      const r123 = await c1.waitForOpcode(123);
      expect(r123.readU8()).toBe(1);
      expect(r123.readU8()).toBe(0);
      expect(r123.readU8()).toBe(3);

      c1.clearOpcode(227);
      sendSlash(c1, "/zzangmode err");
      expect((await c1.waitForOpcode(227)).readU8()).toBe(1);

      c1.clearOpcode(228);
      sendSlash(c1, `/zzangmode ongame ${u2.nick}`);
      const r228 = await c1.waitForOpcode(228);
      expect(r228.readU8()).toBe(0);
      expect(r228.readStr()).toBe(u2.nick);

      c1.clearOpcode(229);
      sendSlash(c1, `/zzangmode fromzzang ${u2.nick}`);
      const r229 = await c1.waitForOpcode(229);
      expect(r229.readU8()).toBe(0);
      expect(r229.readStr()).toBe(u2.nick);

      c1.clearOpcode(230);
      sendSlash(c1, `/zzangmode normal ${u2.nick}`);
      const r230 = await c1.waitForOpcode(230);
      expect(r230.readU8()).toBe(0);
      expect(r230.readStr()).toBe(u2.nick);

      c1.clearOpcode(233);
      sendSlash(c1, `/zzangmode school ${u2.nick}`);
      const r233 = await c1.waitForOpcode(233);
      expect(r233.readStr()).toBe(u2.nick);
      expect(r233.readU8()).toBe(2);
      expect(r233.readU8()).toBe(1);

      // Dynamic VM Probe (`S->C 265`, `S->C 283`, `S->C 289`) + Client Echo `C->S 320` (`0x004BB408`)!
      for (const op of [265, 283, 289]) c1.clearOpcode(op);
      sendSlash(c1, "/vmprobe");
      const r265 = await c1.waitForOpcode(265);
      const tokA = r265.readU32();
      const echoLabel = r265.readStr();
      const tokB = r265.readU32();
      expect(tokA).toBe(0x12345678);
      expect(echoLabel).toBe("TW_V22_ECHO");
      expect(tokB).toBe(0x9abcdef0);

      const r283 = await c1.waitForOpcode(283);
      expect(r283.readU16()).toBe(0);
      expect(r283.readU32()).toBe(0x20261203);

      const r289 = await c1.waitForOpcode(289);
      expect(r289.readU8()).toBe(1);

      // Echo `C->S 320 [u32 tokA, str echoLabel, u32 tokB]` exactly like `CA.exe` `0x004BB408`!
      const echo320 = newC2SPacket(320);
      echo320.writeU32(tokA);
      echo320.writeStr(echoLabel);
      echo320.writeU32(tokB);
      c1.send(echo320);
      await Bun.sleep(25);
      expect(sess1AfterLadder.lastSecurityEcho).toEqual({
        tokenA: 0x12345678,
        label: "TW_V22_ECHO",
        tokenB: 0x9abcdef0,
      });

      expect([...server.router.unhandledOpcodes]).toEqual([]);
    } finally {
      c1.close();
      c2.close();
    }
  });

  test("20. Wave 14 Complete CA.exe.c S->C Audit (5, 6, 11, 50, 52, 59, 61, 62, 125, 149, 175, 215, 264, 286), CUserItemMan S->C 63 Catalog Sprites, Quest Claim (44->248) & Coupon Roulette (285->214)", async () => {
    const loginCl = new SimulatedBnbClient();
    const c1 = new SimulatedBnbClient();
    const c2 = new SimulatedBnbClient();
    const baseHttp = `http://127.0.0.1:${server.config.adminHttpPort}`;

    try {
      // ----------------------------------------------------------------------
      // 1) `CLoginStage` + `CNewUserDlg` + `CFindPasswdDlg` + `CPermissionMan`
      // ----------------------------------------------------------------------
      await loginCl.connect("127.0.0.1", server.config.gatewayTcpPort);

      // C->S 27 (`0x00565BB5`): Client Locale / Region Code Report `[u8(8)]` (Taiwan `CNation = 8`)
      const p27 = newC2SPacket(27);
      p27.writeU8(8);
      loginCl.send(p27);

      // C->S 3 (`0x00496754`): Check Duplicate Login-ID -> `S->C 5 [u8 status]` (`0` = Available)
      loginCl.clearOpcode(5);
      const p3Avail = newC2SPacket(3);
      p3Avail.writeStr("wave14_hero");
      loginCl.send(p3Avail);
      const r5Avail = await loginCl.waitForOpcode(5);
      expect(r5Avail.readU8()).toBe(0);
      expect(r5Avail.remaining).toBe(0);

      // C->S 32 (`0x004967CC`): Check SSN / Pre-Registration -> `S->C 62 [u8 status]`
      loginCl.clearOpcode(62);
      const p32Ok = newC2SPacket(32);
      p32Ok.writeStr("王小爆");
      p32Ok.writeStr("A123456789");
      loginCl.send(p32Ok);
      const r62Ok = await loginCl.waitForOpcode(62);
      expect(r62Ok.readU8()).toBe(0);

      loginCl.clearOpcode(62);
      const p32Bad = newC2SPacket(32);
      p32Bad.writeStr("王小爆");
      p32Bad.writeStr("invalid");
      loginCl.send(p32Bad);
      const r62Bad = await loginCl.waitForOpcode(62);
      expect(r62Bad.readU8()).toBe(1);

      // C->S 4 (`0x00496901`): Register New Account -> `S->C 6 [u8(0)]` (`CNewUserSuccessDlg`)
      loginCl.clearOpcode(6);
      const p4Reg = newC2SPacket(4);
      p4Reg.writeStr("wave14_hero");
      p4Reg.writeStr("old_pw_14");
      p4Reg.writeStr("波浪十四勇者");
      p4Reg.writeStr("王小爆");
      p4Reg.writeU8(1);
      loginCl.send(p4Reg);
      const r6Ok = await loginCl.waitForOpcode(6);
      expect(r6Ok.readU8()).toBe(0);

      // Duplicate C->S 3 now returns `status = 1` (`"ErrAlreadyId"`) & duplicate C->S 4 returns `status = 1`
      loginCl.clearOpcode(5);
      const p3Dup = newC2SPacket(3);
      p3Dup.writeStr("wave14_hero");
      loginCl.send(p3Dup);
      expect((await loginCl.waitForOpcode(5)).readU8()).toBe(1);

      loginCl.clearOpcode(6);
      const p4Dup = newC2SPacket(4);
      p4Dup.writeStr("wave14_hero");
      p4Dup.writeStr("old_pw_14");
      p4Dup.writeStr("波浪十四勇者");
      loginCl.send(p4Dup);
      expect((await loginCl.waitForOpcode(6)).readU8()).toBe(1);

      // C->S 5 -> `S->C 11` (`0x00567B0F`, TW `perm(17) == 1` includes `u8 perm17Mode = 0`)
      loginCl.clearOpcode(11);
      const p5Info = newC2SPacket(5);
      p5Info.writeStr("爆爆王台灣版 v22");
      loginCl.send(p5Info);
      const r11 = await loginCl.waitForOpcode(11);
      expect(r11.readStr()).toBe("爆爆王台灣版 v22");
      expect(r11.readU16()).toBe(1);
      expect(r11.readU16()).toBe(22);
      expect(r11.readU16()).toBe(0);
      expect(r11.readU8()).toBe(0); // TW perm(17) == 1 `n2 = 0`!
      const noticeCnt = r11.readU16();
      expect(noticeCnt).toBe(2);
      for (let i = 0; i < noticeCnt; i++) {
        r11.readU8();
        expect(r11.readU8()).toBe(1);
        expect(r11.readStr().length).toBeGreaterThan(0);
      }
      expect(r11.readU16()).toBe(0);
      expect(r11.remaining).toBe(0);

      // C->S 29 & C->S 46 (`CFindPasswdDlg` -> `S->C 61` `0x00567CCD`, TW `perm(13) == 0`)
      loginCl.clearOpcode(61);
      const p29Missing = newC2SPacket(29);
      p29Missing.writeStr("no_such_user_14");
      loginCl.send(p29Missing);
      const r61Missing = await loginCl.waitForOpcode(61);
      expect(r61Missing.readU8()).toBe(1); // `"NCNotExistUser"`
      expect(r61Missing.remaining).toBe(0);

      loginCl.clearOpcode(61);
      const p46Found = newC2SPacket(46);
      p46Found.writeStr("wave14_hero");
      p46Found.writeStr("王小爆");
      loginCl.send(p46Found);
      const r61Found = await loginCl.waitForOpcode(61);
      expect(r61Found.readU8()).toBe(0); // `"ShowPasswd"`
      expect(r61Found.readStr()).toBe("wave14_hero");
      expect(r61Found.readStr().length).toBeGreaterThan(0);
      expect(r61Found.remaining).toBe(0);

      // C->S 34 retains the server lookup; C->S 36 is disabled pending a verified, authenticated flow.
      loginCl.clearOpcode(59);
      const p34Verify = newC2SPacket(34);
      p34Verify.writeStr("wave14_hero");
      loginCl.send(p34Verify);
      const r59Verify = await loginCl.waitForOpcode(59);
      expect(r59Verify.readU8()).toBe(0);
      expect(r59Verify.readStr()).toContain("完成");

      loginCl.clearOpcode(59);
      const p36Reset = newC2SPacket(36);
      p36Reset.writeStr("wave14_hero");
      p36Reset.writeStr("old_pw_14");
      p36Reset.writeStr("new_pw_14");
      loginCl.send(p36Reset);
      const r59Reset = await loginCl.waitForOpcode(59);
      expect(r59Reset.readU8()).toBe(1);
      expect(r59Reset.readStr()).toContain("尚未開放");
      expect(server.db.authenticateOrAutoCreate("wave14_hero", "new_pw_14", false).status).toBe(1);

      // C->S 40 (`0x00422405`) -> `S->C 50` (`0x004A27CB` `CPermissionMan` `19`-byte record: `[u32 permGroupId, 15 × u8]`)
      loginCl.clearOpcode(50);
      const p40 = newC2SPacket(40);
      p40.writeU8(0);
      loginCl.send(p40);
      const r50 = await loginCl.waitForOpcode(50);
      expect(r50.remaining).toBe(19);
      expect(r50.readU32()).toBe(1);
      for (let i = 0; i < 15; i++) {
        expect(r50.readU8()).toBe(1);
      }
      expect(r50.remaining).toBe(0);

      // The original password still works (`C->S 2 -> S->C 4 + S->C 52`).
      loginCl.clearOpcode(4);
      loginCl.clearOpcode(52);
      const p2Login = newC2SPacket(2);
      p2Login.writeU8(1);
      p2Login.writeKeyStr("wave14_hero", KEY_STR_SEEDS.LOGIN_ID);
      p2Login.writeKeyStr("old_pw_14", KEY_STR_SEEDS.LOGIN_PW);
      loginCl.send(p2Login);
      const r4Hero = await loginCl.waitForOpcode(4);
      expect(r4Hero.readU8()).toBe(0);
      r4Hero.readU16();
      r4Hero.readU8();
      r4Hero.readU32();
      r4Hero.readU32();
      r4Hero.readU32();
      const heroUid = r4Hero.readU32();
      const heroNick = r4Hero.readStr();
      expect(heroNick).toBe("波浪十四勇者");
      r4Hero.readU8();
      const heroSkey = r4Hero.readU32();

      // Verify `S->C 52` (`CSelectServerStage::sub_4B9D05` `0x004B9D05` `[u32 lpIdx, u32 bonusPt]`)!
      const r52 = await loginCl.waitForOpcode(52);
      expect(r52.readU32()).toBe(0); // lp = 0
      expect(r52.readU32()).toBe(2000); // starter bonusPt
      expect(r52.remaining).toBe(0);
      loginCl.close();

      // ----------------------------------------------------------------------
      // 2) Channel Entry (`S->C 63` 12-Item Catalog + Owned Sprites, `S->C 286`, `S->C 264`)
      // ----------------------------------------------------------------------
      expect(server.db.getShopCatalog().length).toBe(12);
      await c1.connect("127.0.0.1", server.config.channelTcpPort);
      const c6Hero = newC2SPacket(6);
      c6Hero.writeU8(1);
      c6Hero.writeStr(heroNick);
      c6Hero.writeU32(heroSkey);
      c6Hero.writeU32(heroSkey);
      c6Hero.writeU8(0);
      c6Hero.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
      c6Hero.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      c1.send(c6Hero);

      const r63 = await c1.waitForOpcode(63);
      const totalCUserItems = r63.readU16();
      // 2 starter items + 12 catalog definitions = 14 entries registered in `dword_929C70` (`CUserItemMan`)!
      expect(totalCUserItems).toBeGreaterThanOrEqual(14);

      await c1.waitForOpcode(13);
      const r286 = await c1.waitForOpcode(286);
      expect(r286.remaining).toBe(0); // `0B` Channel Greeting Refresh!

      const r264 = await c1.waitForOpcode(264);
      expect(r264.readU8()).toBe(0); // lp = 0
      expect(r264.readU8()).toBeLessThanOrEqual(100); // gauge %
      expect(r264.readStr()).toBe("");
      expect(r264.readU8()).toBe(0);
      expect(r264.remaining).toBe(0);

      // Connect second player `c2` for 2-player Rabbit & Soul gameplay tests
      await c2.connect("127.0.0.1", server.config.gatewayTcpPort);
      const p2Rival = newC2SPacket(2);
      p2Rival.writeU8(1);
      p2Rival.writeKeyStr("wave14_rival", KEY_STR_SEEDS.LOGIN_ID);
      p2Rival.writeKeyStr("pw1234", KEY_STR_SEEDS.LOGIN_PW);
      c2.send(p2Rival);
      const r4Rival = await c2.waitForOpcode(4);
      r4Rival.readU8();
      r4Rival.readU16();
      r4Rival.readU8();
      r4Rival.readU32();
      r4Rival.readU32();
      r4Rival.readU32();
      r4Rival.readU32();
      const rivalNick = r4Rival.readStr();
      r4Rival.readU8();
      const rivalSkey = r4Rival.readU32();
      c2.close();

      await c2.connect("127.0.0.1", server.config.channelTcpPort);
      const c6Rival = newC2SPacket(6);
      c6Rival.writeU8(1);
      c6Rival.writeStr(rivalNick);
      c6Rival.writeU32(rivalSkey);
      c6Rival.writeU32(rivalSkey);
      c6Rival.writeU8(0);
      c6Rival.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
      c6Rival.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      c2.send(c6Rival);
      await c2.waitForOpcode(13);

      // ----------------------------------------------------------------------
      // 3) `CQuestDlg` (`C->S 44 -> S->C 186 + S->C 248` Quest #101 Reward Claim)
      // ----------------------------------------------------------------------
      // Open Quest Log via `C->S 303` first, then claim Quest #101 (`+1500` Lucci, `+120` EXP) via `C->S 44`!
      c1.clearOpcode(248);
      const p303Init = newC2SPacket(303);
      p303Init.writeU8(0);
      c1.send(p303Init);
      await c1.waitForOpcode(248);

      const lucciBeforeQuest = server.db.getAccountByUid(heroUid)!.lucci;
      c1.clearOpcode(186);
      c1.clearOpcode(248);
      const p44Claim = newC2SPacket(44);
      p44Claim.writeU8(0); // lp = 0
      p44Claim.writeU32(101); // Quest #101 (pre-seeded complete & claimable!)
      p44Claim.writeU32(0); // rewardSlot
      c1.send(p44Claim);

      const r186Quest = await c1.waitForOpcode(186);
      expect(r186Quest.readU32()).toBe(0);
      expect(r186Quest.readU32()).toBe(lucciBeforeQuest + 1500);
      const r248Quest = await c1.waitForOpcode(248);
      expect(r248Quest.readU8()).toBe(0);
      r248Quest.readU32(); // activeQuestId
      expect(r248Quest.readU32()).toBe(3); // 3 quests in log (101, 102, 103)

      // ----------------------------------------------------------------------
      // 4) `CExchangeCouponDlg` (`C->S 285 -> S->C 214`) & Pet Delete (`C->S 283 -> S->C 215`)
      // ----------------------------------------------------------------------
      c1.clearOpcode(214);
      c1.clearOpcode(264);
      c1.send(newC2SPacket(285));
      const r214Spin = await c1.waitForOpcode(214);
      expect(r214Spin.readU32()).toBe(2); // Lucci Coin Pocket!
      const spinCoins = r214Spin.readU32();
      expect([100, 200, 500]).toContain(spinCoins);
      expect(r214Spin.readU32()).toBeGreaterThan(lucciBeforeQuest + 1500);
      const r264Spin = await c1.waitForOpcode(264);
      expect(r264Spin.readU8()).toBe(0);
      r264Spin.readU8();
      expect(r264Spin.readStr()).toContain("金幣袋");

      // Grant a Pet (`category = 11`, `"pet_panda"`) and resell/delete via `C->S 283` -> emits `S->C 212 + S->C 215`!
      const grantedPet = server.db.grantUserItem(heroUid, 11, "pet_panda", 1, 0, "圓滾滾熊貓寵物", 0);
      c1.clearOpcode(212);
      c1.clearOpcode(215);
      const p283Pet = newC2SPacket(283);
      p283Pet.writeU32(grantedPet.itemUid);
      p283Pet.writeU32(0);
      c1.send(p283Pet);

      const r212Pet = await c1.waitForOpcode(212);
      expect(r212Pet.readU8()).toBe(0);
      const r215Pet = await c1.waitForOpcode(215);
      expect(r215Pet.readU32()).toBe(grantedPet.itemUid);
      expect(r215Pet.remaining).toBe(0);

      // ----------------------------------------------------------------------
      // 5) GM `/api/room-control` (`permission_sync`, `bonus_gauge`, `channel_greeting`)
      // ----------------------------------------------------------------------
      c1.clearOpcode(50);
      const gmPermRes = await (
        await fetch(`${baseHttp}/api/room-control`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "permission_sync", permGroupId: 7 }),
        })
      ).json();
      expect(gmPermRes.ok).toBe(true);
      const r50Gm = await c1.waitForOpcode(50);
      expect(r50Gm.readU32()).toBe(7);

      c1.clearOpcode(264);
      const gmGaugeRes = await (
        await fetch(`${baseHttp}/api/room-control`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "bonus_gauge", gauge: 95, message: "全服紅利衝刺！" }),
        })
      ).json();
      expect(gmGaugeRes.ok).toBe(true);
      const r264Gm = await c1.waitForOpcode(264);
      expect(r264Gm.readU8()).toBe(0);
      expect(r264Gm.readU8()).toBe(95);
      expect(r264Gm.readStr()).toBe("全服紅利衝刺！");

      c1.clearOpcode(286);
      const gmGreetRes = await (
        await fetch(`${baseHttp}/api/room-control`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "channel_greeting" }),
        })
      ).json();
      expect(gmGreetRes.ok).toBe(true);
      expect((await c1.waitForOpcode(286)).remaining).toBe(0);

      // ----------------------------------------------------------------------
      // 6) `CGameStage` (`S->C 125`, `S->C 149` `type=4` & `type=14`, `S->C 175` `25B` `CGOInnerSoul`)
      // ----------------------------------------------------------------------
      // Create Rabbit-Catch Room (`gameMode = 4`) -> test `S->C 125`, `S->C 149` (`type=4` & `type=14`), and GM `S->C 175`!
      c1.clearOpcode(79);
      const mkRab = newC2SPacket(75);
      mkRab.writeStr("第十四波抓兔與靈魂測試房");
      mkRab.writeStr("");
      mkRab.writeU8(4); // Rabbit-Catch Mode (`CRabbitCatchComponent`)
      mkRab.writeU8(8);
      for (let i = 0; i < 8; i++) mkRab.writeU8(0);
      c1.send(mkRab);
      const r79Rab = await c1.waitForOpcode(79);
      expect(r79Rab.readU8()).toBe(0);
      const rabDisp = r79Rab.readU16();
      const rabRoomNo = rabDisp + 1;
      const rabUid = r79Rab.readU32();

      const jRab = newC2SPacket(76);
      jRab.writeU16(rabDisp);
      jRab.writeU32(rabUid);
      jRab.writeU8(0);
      jRab.writeU8(1);
      jRab.writeU8(0);
      c2.send(jRab);
      await c2.waitForOpcode(80);

      const rdyRab = newC2SPacket(90);
      rdyRab.writeU8(1);
      c2.send(rdyRab);
      await c1.waitForOpcode(107);

      c1.clearOpcode(155);
      c1.send(newC2SPacket(93));
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);
      const r155Init = await c1.waitForOpcode(155);
      expect(r155Init.readU16()).toBe(0xffff);
      const rabInitY = r155Init.readU16();
      const rabInitX = r155Init.readU16();

      // `C->S 111` -> `S->C 125 [u8 slotIdx]` (`0x005ECBF0`)
      c1.clearOpcode(125);
      c2.send(newC2SPacket(111));
      const r125 = await c1.waitForOpcode(125);
      expect(r125.readU8()).toBe(1); // slot 1 (`c2`)
      expect(r125.remaining).toBe(0);

      // Slot 0 walks onto `(rabInitX, rabInitY)` (`C->S 113` `subOp = 0xE`) -> picks up Rabbit & fires `S->C 149 [u16(4), u16(0), u16(4)]`!
      c1.clearOpcode(149);
      const walkRab = newC2SPacket(113);
      walkRab.writeU8((0xe << 4) | 0);
      walkRab.writeU16(rabInitX);
      walkRab.writeU16(rabInitY);
      walkRab.writeU8(0);
      walkRab.writeU8(1);
      c1.send(walkRab);
      const r149Pickup = await c1.waitForOpcode(149);
      expect(r149Pickup.readU16()).toBe(4);
      expect(r149Pickup.readU16()).toBe(0);
      expect(r149Pickup.readU16()).toBe(4);

      // Trap Rabbit Carrier (`slot 0`) via `C->S 113` `subOp = 0x2` -> steals Rabbit to Slot 1 & fires `S->C 149 [u16(4), u16(1), u16(4)]`!
      c1.clearOpcode(149);
      const trapCarrier = newC2SPacket(113);
      trapCarrier.writeU8((0x2 << 4) | 0);
      trapCarrier.writeU16(rabInitX);
      trapCarrier.writeU16(rabInitY);
      trapCarrier.writeU32(1); // trapped by slot 1 -> transfers Rabbit & fires `S->C 149 [u16(4), u16(1), u16(4)]`!
      trapCarrier.writeU32(4500);
      c1.send(trapCarrier);
      const r149Rabbit = await c1.waitForOpcode(149);
      expect(r149Rabbit.readU16()).toBe(4); // `CRabbitCatchComponent` (`type = 4`)
      expect(r149Rabbit.readU16()).toBe(1);
      expect(r149Rabbit.readU16()).toBe(4); // stateCode = 4
      expect(r149Rabbit.remaining).toBe(0);

      // `C->S 114` (`CStageClearComponent` Stage Object Sync) -> emits `S->C 149` (`type = 14` `[u16(14), u8(0), u8(4)]`)!
      c1.clearOpcode(149);
      const p114Sync = newC2SPacket(114);
      p114Sync.writeU16(1);
      p114Sync.writeU16(0);
      p114Sync.writeU16(1);
      p114Sync.writeU32(100);
      p114Sync.writeU32(1);
      c1.send(p114Sync);
      const r149Stage = await c1.waitForOpcode(149);
      expect(r149Stage.readU16()).toBe(14); // `CStageClearComponent` (`type = 14`)
      expect(r149Stage.readU8()).toBe(0);
      expect(r149Stage.readU8()).toBe(4);
      expect(r149Stage.remaining).toBe(0);

      // GM `/api/room-control` `component_script` (`S->C 149`) & `spawn_sync_obj` (`S->C 175` `25B` `CGOInnerSoul`)
      c1.clearOpcode(149);
      const gmScriptRes = await (
        await fetch(`${baseHttp}/api/room-control`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            action: "component_script",
            channelId: 1,
            roomNo: rabRoomNo,
            componentTypeId: 14,
            triggerIdx: 2,
            stateCode: 8,
          }),
        })
      ).json();
      expect(gmScriptRes.ok).toBe(true);
      const r149Gm = await c1.waitForOpcode(149);
      expect(r149Gm.readU16()).toBe(14);
      expect(r149Gm.readU8()).toBe(2);
      expect(r149Gm.readU8()).toBe(8);

      c1.clearOpcode(175);
      const gmSoulRes = await (
        await fetch(`${baseHttp}/api/room-control`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            action: "spawn_sync_obj",
            channelId: 1,
            roomNo: rabRoomNo,
            slotIdx: 1,
            classTypeId: 1,
          }),
        })
      ).json();
      expect(gmSoulRes.ok).toBe(true);
      const r175Gm = await c1.waitForOpcode(175);
      expect(r175Gm.remaining).toBe(25);
      expect(r175Gm.readU16()).toBeGreaterThan(0); // objId
      expect(r175Gm.readU8()).toBe(1); // ownerSlotIdx = 1
      expect(r175Gm.readU16()).toBe(1); // `1 = CGOInnerSoul`
      expect(r175Gm.readRaw(20).byteLength).toBe(20);
      expect(r175Gm.remaining).toBe(0);

      // End Rabbit match, switch to Normal Mode (`gameMode = 0`), and verify natural Player Death (`subOp = 0x0`) auto-spawns `S->C 175`!
      c1.clearOpcode(148);
      c1.send(newC2SPacket(120));
      await c1.waitForOpcode(148);

      for (const cl of [c1, c2]) {
        cl.send(newC2SPacket(83));
        await cl.waitForOpcode(13);
      }

      c1.clearOpcode(79);
      const mkNorm = newC2SPacket(75);
      mkNorm.writeStr("第十四波自然陣亡靈魂測試房");
      mkNorm.writeStr("");
      mkNorm.writeU8(0); // Normal Mode -> death spawns `S->C 175` `CGOInnerSoul`!
      mkNorm.writeU8(8);
      for (let i = 0; i < 8; i++) mkNorm.writeU8(0);
      c1.send(mkNorm);
      const r79Norm = await c1.waitForOpcode(79);
      expect(r79Norm.readU8()).toBe(0);
      const normDisp = r79Norm.readU16();
      const normUid = r79Norm.readU32();

      const jNorm = newC2SPacket(76);
      jNorm.writeU16(normDisp);
      jNorm.writeU32(normUid);
      jNorm.writeU8(0);
      jNorm.writeU8(1);
      jNorm.writeU8(0);
      c2.send(jNorm);
      await c2.waitForOpcode(80);

      const rdyNorm = newC2SPacket(90);
      rdyNorm.writeU8(1);
      c2.send(rdyNorm);
      await c1.waitForOpcode(107);

      c1.send(newC2SPacket(93));
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);

      c1.clearOpcode(175);
      c1.clearOpcode(148);
      const dieNorm = newC2SPacket(113);
      dieNorm.writeU8((0x0 << 4) | 1); // `subOp = 0x0` (Player Death on slot 1)
      dieNorm.writeU16(200);
      dieNorm.writeU16(160);
      dieNorm.writeU8(0); // killer = slot 0
      dieNorm.writeU8(0); // cause = 0
      dieNorm.writeU8(0); // dropCnt = 0
      c2.send(dieNorm);

      const r175Auto = await c1.waitForOpcode(175);
      expect(r175Auto.remaining).toBe(25);
      expect(r175Auto.readU16()).toBe(101); // `100 + slotIdx(1)`
      expect(r175Auto.readU8()).toBe(1);
      expect(r175Auto.readU16()).toBe(1); // `CGOInnerSoul`
      r175Auto.readRaw(20);
      expect(r175Auto.remaining).toBe(0);

      await c1.waitForOpcode(148);
      expect([...server.router.unhandledOpcodes]).toEqual([]);
    } finally {
      loginCl.close();
      c1.close();
      c2.close();
    }
  });

  test("21. Wave 15 Complete CGameMsgCache (108/110/111/112/120/134/142), CGORabbit NPC (C->S 119 subOp=0..4 -> S->C 149 + 155), Super Room Badge (S->C 134), MTUDP (op=2/3/4) & Shop/Profile Polish (277/292/295/317)", async () => {
    const c1 = new SimulatedBnbClient();
    const c2 = new SimulatedBnbClient();
    const baseHttp = `http://127.0.0.1:${server.config.adminHttpPort}`;
    let udp1: Bun.udp.Socket<"buffer"> | null = null;
    let udp2: Bun.udp.Socket<"buffer"> | null = null;

    const loginAndEnterChannel = async (
      cl: SimulatedBnbClient,
      loginId: string,
    ): Promise<{ uid: number; nick: string; skey: number }> => {
      await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
      const p2 = newC2SPacket(2);
      p2.writeU8(1);
      p2.writeKeyStr(loginId, KEY_STR_SEEDS.LOGIN_ID);
      p2.writeKeyStr("pw1234", KEY_STR_SEEDS.LOGIN_PW);
      cl.send(p2);
      const r4 = await cl.waitForOpcode(4);
      expect(r4.readU8()).toBe(0);
      r4.readU16();
      r4.readU8();
      r4.readU32();
      r4.readU32();
      r4.readU32();
      const uid = r4.readU32();
      const nick = r4.readStr();
      r4.readU8();
      const skey = r4.readU32();
      cl.close();

      await cl.connect("127.0.0.1", server.config.channelTcpPort);
      const c6 = newC2SPacket(6);
      c6.writeU8(1);
      c6.writeStr(nick);
      c6.writeU32(skey);
      c6.writeU32(skey);
      c6.writeU8(0);
      c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
      c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
      cl.send(c6);
      await cl.waitForOpcode(13);
      return { uid, nick, skey };
    };

    try {
      const u1 = await loginAndEnterChannel(c1, "wave15_alpha");
      const u2 = await loginAndEnterChannel(c2, "wave15_bravo");

      // ----------------------------------------------------------------------
      // 1) Profile Bio (`C->S 292 -> S->C 222`), Shop Refresh (`C->S 277/295`), & Shop Close Unlock (`C->S 317 -> S->C 67/48`)
      // ----------------------------------------------------------------------
      c1.clearOpcode(222);
      const p292 = newC2SPacket(292);
      p292.writeU8(0);
      p292.writeStr("第十五波全快取封包驗證完成！");
      c1.send(p292);
      const r222 = await c1.waitForOpcode(222);
      expect(r222.readStr()).toBe("第十五波全快取封包驗證完成！");

      c1.clearOpcode(197);
      const p277 = newC2SPacket(277);
      p277.writeU8(0);
      c1.send(p277);
      await c1.waitForOpcode(197);

      c1.clearOpcode(197);
      const p295 = newC2SPacket(295);
      p295.writeU8(0);
      c1.send(p295);
      await c1.waitForOpcode(197);

      // Enter Channel Shop (`C->S 316 -> S->C 0`) then close (`C->S 317 [u8(1)] -> S->C 67` Lobby Busy Unlock)
      c1.clearOpcode(0);
      const p316 = newC2SPacket(316);
      p316.writeU8(11);
      c1.send(p316);
      await c1.waitForOpcode(0);

      const p38 = newC2SPacket(38);
      p38.writeU8(0);
      p38.writeU8(1);
      p38.writeStr(u1.nick);
      p38.writeU32(u1.skey);
      c1.send(p38);
      await c1.waitForOpcode(224);

      c1.clearOpcode(67);
      const p317Lobby = newC2SPacket(317);
      p317Lobby.writeU8(1);
      c1.send(p317Lobby);
      expect((await c1.waitForOpcode(67)).remaining).toBe(0);

      // ----------------------------------------------------------------------
      // 2) `S->C 134` (`CSessionStage::sub_4B7DF2` `0x004B7DF2` -> `j[2014]` Super Room Crown Badge)
      // ----------------------------------------------------------------------
      c1.clearOpcode(134);
      const mkRm = newC2SPacket(75);
      mkRm.writeStr("第十五波超級房與快取實戰");
      mkRm.writeStr("");
      mkRm.writeU8(4); // Rabbit-Catch Mode (`CRabbitCatchComponent` + `CGORabbit`)
      mkRm.writeU8(8);
      for (let i = 0; i < 8; i++) mkRm.writeU8(0);
      c1.send(mkRm);
      const r79 = await c1.waitForOpcode(79);
      expect(r79.readU8()).toBe(0);
      const rmDisp = r79.readU16();
      const rmUid = r79.readU32();
      const rmNo = rmDisp + 1;

      const r134Init = await c1.waitForOpcode(134);
      expect(r134Init.readU8()).toBe(0); // non-VIP default = 0
      expect(r134Init.remaining).toBe(0);

      // `c2` joins room -> also receives `S->C 134 [u8(0)]`
      c2.clearOpcode(134);
      const jRm = newC2SPacket(76);
      jRm.writeU16(rmDisp);
      jRm.writeU32(rmUid);
      jRm.writeU8(0);
      jRm.writeU8(1);
      jRm.writeU8(0);
      c2.send(jRm);
      await c2.waitForOpcode(80);
      expect((await c2.waitForOpcode(134)).readU8()).toBe(0);

      // A player cannot change room privileges through /superroom; the
      // explicitly enabled HTTP admin API is used only by this isolated test.
      c2.clearOpcode(21);
      const chatSuper = newC2SPacket(21);
      chatSuper.writeU16(0).writeU32(0).writeStr("/superroom").writeU8(0);
      c2.send(chatSuper);
      expect((await c2.waitForOpcode(21)).readStr()).toContain("已停用");
      const roomBeforeAdmin = server.world.roomsByChannel.get(1)!.get(rmNo)!;
      expect(roomBeforeAdmin.isSuperRoom).toBe(false);
      c1.clearOpcode(134);
      c2.clearOpcode(134);
      const gmSuperOn = await (await fetch(`${baseHttp}/api/gm/super-room`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ channelId: 1, roomNo: rmNo, enabled: true }),
      })).json();
      expect(gmSuperOn.ok).toBe(true);
      expect(gmSuperOn.isSuperRoom).toBe(true);
      expect((await c1.waitForOpcode(134)).readU8()).toBe(1);
      expect((await c2.waitForOpcode(134)).readU8()).toBe(1);

      // Toggle Super Room OFF via GM HTTP `POST /api/gm/super-room` -> broadcasts `S->C 134 [u8(0)]`
      c1.clearOpcode(134);
      const gmSuperOff = await (
        await fetch(`${baseHttp}/api/gm/super-room`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ channelId: 1, roomNo: rmNo, enabled: false }),
        })
      ).json();
      expect(gmSuperOff.ok).toBe(true);
      expect(gmSuperOff.isSuperRoom).toBe(false);
      expect((await c1.waitForOpcode(134)).readU8()).toBe(0);

      // Also verify `C->S 317 [u8(1)]` inside `CPrepareStage` emits `S->C 48 []` Room UI Unlock!
      c1.clearOpcode(48);
      const p317Room = newC2SPacket(317);
      p317Room.writeU8(1);
      c1.send(p317Room);
      expect((await c1.waitForOpcode(48)).remaining).toBe(0);

      // Grant VIP item (`"superroom_pass"`) to `u2`, have `c1` leave & rejoin -> host migration broadcasts `S->C 134 [u8(1)]`!
      server.db.grantUserItem(u2.uid, 20, "superroom_pass", 1, 0, "超級房通行證", 0);
      c2.clearOpcode(134);
      c1.send(newC2SPacket(78));
      await c1.waitForOpcode(13);
      expect((await c2.waitForOpcode(134)).readU8()).toBe(1);

      // `c1` rejoins `c2`'s Super Room (`slot 0 = c1` or `slot 1`) -> receives `S->C 134 [u8(1)]`!
      c1.clearOpcode(134);
      const jBack = newC2SPacket(76);
      jBack.writeU16(rmDisp);
      jBack.writeU32(rmUid);
      jBack.writeU8(0);
      jBack.writeU8(1);
      jBack.writeU8(0);
      c1.send(jBack);
      await c1.waitForOpcode(80);
      expect((await c1.waitForOpcode(134)).readU8()).toBe(1);

      // Ready `c1` (guest) and start match via `c2` (host)!
      const rdy1 = newC2SPacket(90);
      rdy1.writeU8(0);
      c1.send(rdy1);
      await c2.waitForOpcode(107);

      c2.send(newC2SPacket(93));
      await c1.waitForOpcode(113);
      await c2.waitForOpcode(113);

      const roomModel = server.world.roomsByChannel.get(1)!.get(rmNo)!;
      const match = roomModel.match!;
      const slotOfC1 = roomModel.slots.find((s) => s.user?.uid === u1.uid)!.slotIdx;
      const slotOfC2 = roomModel.slots.find((s) => s.user?.uid === u2.uid)!.slotIdx;

      // Clear map grid around `(2..10, 2..8)` so kicks, pushes, darts, and throws have clean deterministic lanes
      for (let ry = 2; ry <= 8; ry++) {
        for (let cx = 2; cx <= 10; cx++) {
          match.blockGrid[ry * match.width + cx] = 0xffffffff;
        }
      }

      // ----------------------------------------------------------------------
      // 3) Full `CGameMsgCache` (`0x004E8A8A..0x004E9399`) Real-Client `CA.exe` Wire Schemas
      // ----------------------------------------------------------------------

      // 3A: `C->S 107` (`sub_4E8AEF` with `flags & 0x20` custom fuse `8000ms`) + `C->S 108` (`sub_4E8DC1` `9B` Shoe Bomb Kick -> `S->C 139`)
      c2.clearOpcode(138);
      const p107 = newC2SPacket(107);
      p107.writeU8(slotOfC1);
      p107.writeU32(u1.uid);
      p107.writeU8(3); // colX = 3
      p107.writeU8(4); // rowY = 4
      p107.writeU8(2); // power = 2
      p107.writeU8(0x20); // extended fuse flag!
      p107.writeU8(1);
      p107.writeU8(2);
      p107.writeU8(3);
      p107.writeU16(8000); // 8s fuse so we can kick & dart-pierce it!
      c1.send(p107);
      const r138 = await c2.waitForOpcode(138);
      expect(r138.readU8()).toBe(slotOfC1);
      const placedBombUid = r138.readU32();
      expect(placedBombUid).toBeGreaterThan(0);

      // Kick bomb from `(3, 4)` -> `(7, 4)` via 9-byte `C->S 108` (`sub_4E8DC1`: `[u8 (((dir+4)<<4)|slot), u16 bombUid, u8 srcX, u8 srcY, u8 dstX, u8 dstY, u16 distMs]`)
      c2.clearOpcode(139);
      const p108Kick = newC2SPacket(108);
      const kickTag = ((3 + 4) << 4) | (slotOfC1 & 0x0f); // dir=3 (Right) -> n3 = 7 > 3 (`sub_442542`)
      p108Kick.writeU8(kickTag);
      p108Kick.writeU16(placedBombUid);
      p108Kick.writeU8(3);
      p108Kick.writeU8(4);
      p108Kick.writeU8(7);
      p108Kick.writeU8(4);
      p108Kick.writeU16(1000);
      c1.send(p108Kick);
      const r139Kick = await c2.waitForOpcode(139);
      expect(r139Kick.readU8()).toBe(kickTag);
      expect(r139Kick.readU16()).toBe(placedBombUid);
      expect(r139Kick.readU8()).toBe(7);
      expect(r139Kick.readU8()).toBe(4);
      expect(match.bombs.get(placedBombUid)?.tileX).toBe(7);
      expect(match.bombs.get(placedBombUid)?.tileY).toBe(4);

      // 3B: `C->S 110` (`sub_4E8D41` `6B` `PushBox` Slide -> `S->C 140`, WITHOUT ejecting player to Lobby!)
      match.blockGrid[5 * match.width + 3] = 10; // place pushable tile at `(colX=3, rowY=5)`
      c2.clearOpcode(140);
      const p110Push = newC2SPacket(110);
      p110Push.writeU8(2); // blockSubType
      p110Push.writeU8(5); // srcRowY
      p110Push.writeU8(3); // srcColX
      p110Push.writeU8(5); // dstRowY
      p110Push.writeU8(4); // dstColX
      p110Push.writeU8(slotOfC1);
      c1.send(p110Push);
      const r140Push = await c2.waitForOpcode(140);
      expect(r140Push.readU8()).toBe(2);
      expect(r140Push.readU8()).toBe(5);
      expect(r140Push.readU8()).toBe(3);
      expect(r140Push.readU8()).toBe(5);
      expect(r140Push.readU8()).toBe(4);
      expect(r140Push.readU8()).toBe(slotOfC1);
      expect(match.blockGrid[5 * match.width + 3]).toBe(0xffffffff);
      expect(match.blockGrid[5 * match.width + 4]).toBe(10);

      // 3C: `C->S 111` (`sub_4E8BEA` `3B` Field Item Pickup -> `S->C 141` `0x004ECAAA` clears `CGameMsgCache + 12058`!)
      match.drops.set("4,4", { dropUid: 44, tileX: 4, tileY: 4, itemTypeId: 5 }); // Dart pickup (`5`)
      c2.clearOpcode(141);
      const p111Pick = newC2SPacket(111);
      p111Pick.writeU8(slotOfC1);
      p111Pick.writeU8(44); // dropUid
      p111Pick.writeU8(5); // Dart
      c1.send(p111Pick);
      const r141Pick = await c2.waitForOpcode(141);
      expect(r141Pick.readU8()).toBe(slotOfC1);
      expect(r141Pick.readU8()).toBe(44);
      expect(r141Pick.readU8()).toBe(5);
      expect(match.drops.has("4,4")).toBe(false);
      expect(match.players.get(slotOfC1)!.dartCnt).toBeGreaterThanOrEqual(2);

      // 3D: `C->S 112` (`sub_4E8C5B` `3B` Tile-Coord Trap Trigger -> `S->C 142` `0x004EB01C` clears `CGameMsgCache + 12378`!)
      match.traps.set("6,5", { ownerSlot: slotOfC1, tileX: 6, tileY: 5, flagsOrType: 0x81, placedAtMs: Date.now() });
      c2.clearOpcode(142);
      const p112Trap = newC2SPacket(112);
      p112Trap.writeU8(slotOfC2);
      p112Trap.writeU8(5); // rowY = 5
      p112Trap.writeU8(6); // colX = 6
      c2.send(p112Trap);
      const r142Trap = await c2.waitForOpcode(142);
      expect(r142Trap.readU8()).toBe(slotOfC2);
      expect(r142Trap.readU8()).toBe(5);
      expect(r142Trap.readU8()).toBe(6);
      expect(match.traps.has("6,5")).toBe(false);

      // 3E: `C->S 120` (`sub_4E8CCC` `8B` `CGODart` Throw -> `S->C 145` + pierces kicked bomb at `(7, 4)` without settling match!)
      c2.clearOpcode(145);
      c2.clearOpcode(137);
      const p120Dart = newC2SPacket(120);
      p120Dart.writeU8(0);
      p120Dart.writeU16(2 * 40 + 20); // start tileX = 2
      p120Dart.writeU16(4 * 40 + 20); // start tileY = 4
      p120Dart.writeU8(3); // Right -> hits bomb at `(7, 4)`!
      p120Dart.writeU16(slotOfC1);
      c1.send(p120Dart);
      const r145Dart = await c2.waitForOpcode(145);
      expect(r145Dart.readU8()).toBe(0);
      expect(r145Dart.readU16()).toBe(100);
      expect(r145Dart.readU16()).toBe(180);
      expect(r145Dart.readU8()).toBe(3);
      expect(r145Dart.readU16()).toBe(slotOfC1);
      expect(match.finished).toBe(false);
      expect(match.bombs.has(placedBombUid)).toBe(false); // Pierced & detonated immediately!

      // 3F: `C->S 134` (`sub_4E8E54` <- `sub_4EDA3C` `8B` Mount / Obstacle Throw -> `S->C 171` `0x004EC561` `6B`)
      match.players.get(slotOfC1)!.mountType = 1;
      c2.clearOpcode(171);
      const p134Throw = newC2SPacket(134);
      p134Throw.writeU8((2 << 4) | (slotOfC1 & 0x0f)); // dir=2, slot=slotOfC1
      p134Throw.writeU8(6); // Owl itemTypeId
      p134Throw.writeU8(4); // srcRowY
      p134Throw.writeU8(5); // srcColX
      p134Throw.writeU8(4); // dstRowY
      p134Throw.writeU8(8); // dstColX
      p134Throw.writeU16(2); // bounceSteps
      c1.send(p134Throw);
      const r171 = await c2.waitForOpcode(171);
      expect(r171.remaining).toBe(6);
      expect(r171.readU8()).toBe((2 << 4) | (slotOfC1 & 0x0f));
      expect(r171.readU8()).toBe(6);
      expect(r171.readU8()).toBe(4);
      expect(r171.readU8()).toBe(5);
      expect(r171.readU8()).toBe(4);
      expect(r171.readU8()).toBe(8);
      expect(match.players.get(slotOfC1)!.mountType).toBe(0);
      expect(match.drops.get("8,4")?.itemTypeId).toBe(6);

      // 3G: `C->S 142` (`sub_4E8A8A` <- `sub_4ED954` & `CGOHedgehog::sub_500BC9` `4B` Mount Dismount -> `S->C 181` `0x004EEC85` `4B`)
      match.players.get(slotOfC1)!.mountType = 2;
      match.players.get(slotOfC1)!.isHedgehog = true;
      c2.clearOpcode(181);
      const p142Dismount = newC2SPacket(142);
      p142Dismount.writeU8(slotOfC1);
      p142Dismount.writeU8(7); // Turtle mount itemTypeId
      p142Dismount.writeU8(6); // dstRowY
      p142Dismount.writeU8(9); // dstColX
      c1.send(p142Dismount);
      const r181 = await c2.waitForOpcode(181);
      expect(r181.remaining).toBe(4);
      expect(r181.readU8()).toBe(slotOfC1);
      expect(r181.readU8()).toBe(7);
      expect(r181.readU8()).toBe(6);
      expect(r181.readU8()).toBe(9);
      expect(match.players.get(slotOfC1)!.mountType).toBe(0);
      expect(match.players.get(slotOfC1)!.isHedgehog).toBe(false);
      expect(match.drops.get("9,6")?.itemTypeId).toBe(7);

      // ----------------------------------------------------------------------
      // 4) `C->S 119` (`CGORabbit` `0x00522107..0x005223AF` `subOp = 0..4` -> `S->C 149` `CGORabbit::sub_522E6C` + `S->C 155`)
      // ----------------------------------------------------------------------

      // `subOp = 3` (`0x00522107` Hop Pattern): `[u16(3), u16 pattern(2), u32 objId(77), u16 colX(5), u16 rowY(6)]` -> `S->C 149 [4, 77, 1, 5, 6, 2]`
      c2.clearOpcode(149);
      const rabHop = newC2SPacket(119);
      rabHop.writeU16(3);
      rabHop.writeU16(2);
      rabHop.writeU32(77);
      rabHop.writeU16(5);
      rabHop.writeU16(6);
      c1.send(rabHop);
      const r149Hop = await c2.waitForOpcode(149);
      expect(r149Hop.readU16()).toBe(4);
      expect(r149Hop.readU16()).toBe(77);
      expect(r149Hop.readU16()).toBe(1);
      expect(r149Hop.readU16()).toBe(5);
      expect(r149Hop.readU16()).toBe(6);
      expect(r149Hop.readU16()).toBe(2);
      expect(r149Hop.remaining).toBe(0);

      // `subOp = 1` (`0x005222B5` Idle Land): `[u16(1), u32 objId(77), u16 colX(6), u16 rowY(6)]` -> `S->C 149 [4, 77, 2, 6, 6]`
      c2.clearOpcode(149);
      const rabIdle = newC2SPacket(119);
      rabIdle.writeU16(1);
      rabIdle.writeU32(77);
      rabIdle.writeU16(6);
      rabIdle.writeU16(6);
      c1.send(rabIdle);
      const r149Idle = await c2.waitForOpcode(149);
      expect(r149Idle.readU16()).toBe(4);
      expect(r149Idle.readU16()).toBe(77);
      expect(r149Idle.readU16()).toBe(2);
      expect(r149Idle.readU16()).toBe(6);
      expect(r149Idle.readU16()).toBe(6);
      expect(r149Idle.remaining).toBe(0);

      // `subOp = 4` (`0x00522252` Flee / Alert): `[u16(4), u32 objId(77), u16 colX(7), u16 rowY(6)]` -> `S->C 149 [4, 77, 3, 7, 6]`
      c2.clearOpcode(149);
      const rabFlee = newC2SPacket(119);
      rabFlee.writeU16(4);
      rabFlee.writeU32(77);
      rabFlee.writeU16(7);
      rabFlee.writeU16(6);
      c1.send(rabFlee);
      const r149Flee = await c2.waitForOpcode(149);
      expect(r149Flee.readU16()).toBe(4);
      expect(r149Flee.readU16()).toBe(77);
      expect(r149Flee.readU16()).toBe(3);
      expect(r149Flee.readU16()).toBe(7);
      expect(r149Flee.readU16()).toBe(6);
      expect(r149Flee.remaining).toBe(0);

      // `subOp = 0` (`0x005223AF` Catch Rabbit): `[u16(0), u16(1), u32 objId(77), u32 catcherSlot, u16 colX(7), u16 rowY(6)]`
      // -> `S->C 149 [4, 77, 4, 7, 6, u32(catcherSlot)]` + `S->C 155` Rabbit-Catch HUD increment!
      c2.clearOpcode(149);
      c2.clearOpcode(155);
      const rabCatch = newC2SPacket(119);
      rabCatch.writeU16(0);
      rabCatch.writeU16(1);
      rabCatch.writeU32(77);
      rabCatch.writeU32(slotOfC1);
      rabCatch.writeU16(7);
      rabCatch.writeU16(6);
      c1.send(rabCatch);
      const r149Catch = await c2.waitForOpcode(149);
      expect(r149Catch.readU16()).toBe(4);
      expect(r149Catch.readU16()).toBe(77);
      expect(r149Catch.readU16()).toBe(4);
      expect(r149Catch.readU16()).toBe(7);
      expect(r149Catch.readU16()).toBe(6);
      expect(r149Catch.readU32()).toBe(slotOfC1);
      expect(r149Catch.remaining).toBe(0);

      const r155Catch = await c2.waitForOpcode(155);
      expect(r155Catch.readU16()).toBe(slotOfC1);
      r155Catch.readU16();
      r155Catch.readU16();
      r155Catch.readU16();
      expect(r155Catch.readU16()).toBeGreaterThanOrEqual(1);

      // `subOp = 2` (`0x0052230E` Despawn Rabbit): `[u16(2), u16 objId(77)]` -> `S->C 149 [4, 77, 7]`
      c2.clearOpcode(149);
      const rabDespawn = newC2SPacket(119);
      rabDespawn.writeU16(2);
      rabDespawn.writeU16(77);
      c1.send(rabDespawn);
      const r149Despawn = await c2.waitForOpcode(149);
      expect(r149Despawn.readU16()).toBe(4);
      expect(r149Despawn.readU16()).toBe(77);
      expect(r149Despawn.readU16()).toBe(7);
      expect(r149Despawn.remaining).toBe(0);

      // ----------------------------------------------------------------------
      // 5) `MTUDP` `CGameStage::sub_4ECF93` (`0x004ECF93`) `udpOp = 2, 3, 4` Relay & Movement Sync
      // ----------------------------------------------------------------------
      const relayedToP2: Uint8Array[] = [];
      udp1 = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
      udp2 = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_sock, buf) {
            const dec = decodeMtUdpFrame(new Uint8Array(buf));
            if (dec) relayedToP2.push(new Uint8Array(dec));
          },
        },
      });
      server.channelUdp!.registerPeerEndpoint(u1.uid, "127.0.0.1", udp1.port);
      server.channelUdp!.registerPeerEndpoint(u2.uid, "127.0.0.1", udp2.port);

      // `udpOp = 2` (`0x004E8FDD`, `11` bytes): `[0x01, slot, u16_BE(2), key, ((sub<<4)|slot), dir, u16_BE px(332), u16_BE py(244)]`
      const op2Inner = new Uint8Array(11);
      const op2Dv = new DataView(op2Inner.buffer);
      op2Inner[0] = 0x01;
      op2Inner[1] = slotOfC1;
      op2Dv.setUint16(2, 2, false);
      op2Inner[4] = 0x5a;
      op2Inner[5] = (1 << 4) | (slotOfC1 & 0x0f);
      op2Inner[6] = 2;
      op2Dv.setUint16(7, 332, false);
      op2Dv.setUint16(9, 244, false);
      udp1.send(encodeMtUdpFrame(op2Inner), server.config.channelUdpPort, "127.0.0.1");

      const waitUdp = async (pred: () => boolean, ms = 1000) => {
        const deadline = Date.now() + ms;
        while (Date.now() < deadline) {
          if (pred()) return;
          await Bun.sleep(10);
        }
      };
      await waitUdp(() => match.players.get(slotOfC1)!.pixelX === 332);
      expect(match.players.get(slotOfC1)!.pixelX).toBe(332);
      expect(match.players.get(slotOfC1)!.pixelY).toBe(244);

      // `udpOp = 3` (`0x004E9554`, `28` bytes): 20Hz packed `u32_LE` (`slot | (px<<4) | (py<<14) | (dir<<24)`) + 16B path
      const op3Inner = new Uint8Array(28);
      const op3Dv = new DataView(op3Inner.buffer);
      op3Inner[0] = 0x01;
      op3Inner[1] = slotOfC1;
      op3Dv.setUint16(2, 3, false);
      op3Inner[4] = 0xa5;
      const packedV28 = ((slotOfC1 & 0x0f) | ((416 & 0x3ff) << 4) | ((288 & 0x3ff) << 14) | (3 << 24)) >>> 0;
      op3Dv.setUint32(5, packedV28, true); // little-endian `sub_697640(&v28, 4)`!
      op3Inner[27] = 1;
      udp1.send(encodeMtUdpFrame(op3Inner), server.config.channelUdpPort, "127.0.0.1");

      await waitUdp(() => match.players.get(slotOfC1)!.pixelX === 416);
      expect(match.players.get(slotOfC1)!.pixelX).toBe(416);
      expect(match.players.get(slotOfC1)!.pixelY).toBe(288);

      // `udpOp = 4` (`0x0057928D -> 0x00579EA0` `CSyncGameObject` P2P `27` bytes): `[0x01, slot, u16_BE(4), key, u16_BE syncObjId, raw(20)]`
      const prevSyncCnt = server.channelUdp!.totalSyncObjPacketsIn;
      const op4Inner = new Uint8Array(27);
      const op4Dv = new DataView(op4Inner.buffer);
      op4Inner[0] = 0x01;
      op4Inner[1] = slotOfC1;
      op4Dv.setUint16(2, 4, false);
      op4Inner[4] = 0x11;
      op4Dv.setUint16(5, 100 + slotOfC1, false);
      udp1.send(encodeMtUdpFrame(op4Inner), server.config.channelUdpPort, "127.0.0.1");

      await waitUdp(() => server.channelUdp!.totalSyncObjPacketsIn > prevSyncCnt && relayedToP2.length >= 3);
      expect(server.channelUdp!.totalSyncObjPacketsIn).toBeGreaterThan(prevSyncCnt);
      expect(relayedToP2.some((pkt) => new DataView(pkt.buffer, pkt.byteOffset, pkt.byteLength).getUint16(2, false) === 4)).toBe(true);

      // Settle match cleanly via `0`-byte `C->S 120` & assert zero unhandled opcodes!
      c1.clearOpcode(148);
      c1.send(newC2SPacket(120));
      await c1.waitForOpcode(148);
      expect([...server.router.unhandledOpcodes]).toEqual([]);
    } finally {
      udp1?.close();
      udp2?.close();
      c1.close();
      c2.close();
    }
  });

  // ===================== Wave 16 — Closed-Set Protocol Completion (Suite #22) =====================

  async function wave16Login(
    nick: string,
    pw: string,
  ): Promise<{ cl: SimulatedBnbClient; id: string; key: number; uid: number }> {
    const cl = new SimulatedBnbClient();
    await cl.connect("127.0.0.1", server.config.gatewayTcpPort);
    const c0 = newC2SPacket(0);
    c0.writeU32(server.assets.fxdynimginfoSsd.c2sHash);
    c0.writeU32(server.assets.csysstrSsd.c2sHash);
    c0.writeU32(server.assets.multisvrSsd.c2sHash);
    c0.writeU32(server.assets.filterstrSsd.c2sHash);
    cl.send(c0);
    await cl.waitForOpcode(53);

    const login = newC2SPacket(2);
    login.writeU8(1);
    login.writeKeyStr(nick, KEY_STR_SEEDS.LOGIN_ID);
    login.writeKeyStr(pw, KEY_STR_SEEDS.LOGIN_PW);
    login.writeZeros(16);
    login.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
    cl.send(login);
    const r4 = await cl.waitForOpcode(4);
    expect(r4.readU8()).toBe(0);
    r4.readU16(); // authMask
    r4.readU8(); // playerCount
    r4.readU32(); // wins
    r4.readU32(); // draws
    r4.readU32(); // losses
    r4.readU32(); // uid
    const id = r4.readStr();
    r4.readU8(); // sex
    const key = r4.readU32();

    cl.send(newC2SPacket(9));
    await cl.waitForOpcode(10);
    await cl.waitForOpcode(12);
    const c10 = newC2SPacket(10);
    c10.writeU32(0);
    cl.send(c10);
    await cl.waitForOpcode(7);
    cl.close();

    await cl.connect("127.0.0.1", server.config.channelTcpPort);
    const c6 = newC2SPacket(6);
    c6.writeU8(1);
    c6.writeStr(id);
    c6.writeU32(key);
    c6.writeU32(key);
    c6.writeU8(0);
    c6.writeU32(TW_CONSTANTS.PE_CRC_SECTIONS_DISK);
    c6.writeU32(TW_CONSTANTS.PE_CRC_TEXT_DISK);
    cl.send(c6);
    await cl.waitForOpcode(16);
    await cl.waitForOpcode(63);
    await cl.waitForOpcode(13);
    await cl.waitForOpcode(263);

    return { cl, id, key, uid: server.db.getAccountByNickname(nick)!.uid };
  }

  async function wave16StartMatch(
    c1: SimulatedBnbClient,
    c2: SimulatedBnbClient,
    c1Uid: number,
    c2Uid: number,
  ): Promise<{ room: any; p2Slot: number }> {
    const createRm = newC2SPacket(75);
    createRm.writeStr("W16 測試房");
    createRm.writeStr("");
    createRm.writeU8(0);
    createRm.writeU8(8);
    for (let i = 0; i < 8; i++) createRm.writeU8(0);
    c1.send(createRm);
    expect((await c1.waitForOpcode(79)).readU8()).toBe(0);

    const chgChar = newC2SPacket(89);
    chgChar.writeU8(0);
    chgChar.writeU8(2);
    c1.send(chgChar);
    const r106 = await c1.waitForOpcode(106);
    expect(r106.readU8()).toBe(0);

    const joinRm = newC2SPacket(76);
    joinRm.writeU16(1);
    joinRm.writeU32(0);
    joinRm.writeU8(0);
    joinRm.writeU8(1);
    joinRm.writeU8(1);
    c2.send(joinRm);
    const r80 = await c2.waitForOpcode(80);
    expect(r80.readU8()).toBe(0);
    const p2Slot = r80.readU8();
    expect(p2Slot).toBe(1);

    const rdy = newC2SPacket(90);
    rdy.writeU8((p2Slot << 4) | 1);
    c2.send(rdy);
    await c1.waitForOpcode(104);

    const startPkt = newC2SPacket(86);
    startPkt.writeU8(1);
    startPkt.writeU32(0);
    c1.send(startPkt);
    await c1.waitForOpcode(113);
    await c2.waitForOpcode(113);

    c1.send(newC2SPacket(108));
    c2.send(newC2SPacket(108));
    await c1.waitForOpcode(135);
    await c2.waitForOpcode(135);

    let room: any = null;
    for (const chMap of server.world.roomsByChannel.values()) {
      for (const rm of chMap.values()) {
        if (rm.match && rm.match.players.size >= 2) {
          const uids = [...rm.match.players.values()].map((p: any) => p.uid);
          if (uids.includes(c1Uid) && uids.includes(c2Uid)) {
            room = rm;
            break;
          }
        }
      }
      if (room) break;
    }
    expect(room).not.toBeNull();
    return { room: room!, p2Slot };
  }

  test("22.1 CA.exe closed-set protocol closure: 178 C->S · 242 S->C · 5 MTUDP (100%)", () => {
    const cov = getProtocolCoverageSummary();
    expect(cov.c2sClientTotal).toBe(178);
    expect(cov.c2sClientImplemented).toBe(178);
    expect(cov.c2sTotalHandled).toBe(178 + SERVER_COMPAT_C2S_OPCODES.length);
    expect(cov.s2cClientTotal).toBe(242);
    expect(cov.s2cClientImplemented).toBe(242);
    expect(cov.s2cActiveBuilders + cov.s2cOptInModalBuilders + cov.s2cNoopAckBuilders).toBe(242);
    expect(cov.mtUdpTotal).toBe(5);
    expect(cov.mtUdpImplemented).toBe(5);
    expect(cov.closurePercent).toBe(100);

    expect(CA_EXE_C2S_OPCODES.length).toBe(178);
    expect(CA_EXE_S2C_OPCODES.length).toBe(242);
    expect(MTUDP_OPCODE_CATALOG.length).toBe(5);
    expect([...OPT_IN_MODAL_S2C_OPCODES].sort((a, b) => a - b)).toEqual([201, 287]);
    expect([...NOOP_ACK_S2C_OPCODES].sort((a, b) => a - b)).toEqual([14, 55]);
  });

  test("22.2 /api/protocol exposes the full closed-set registry over HTTP", async () => {
    const res = await fetch(
      `http://127.0.0.1:${server.config.adminHttpPort}/api/protocol`,
    );
    const body = (await res.json()) as any;
    expect(body.ok).toBe(true);
    expect(body.coverageVerification).toBe("catalog-only");
    expect(body.coverage.c2sClientTotal).toBe(178);
    expect(body.coverage.s2cClientTotal).toBe(242);
    expect(body.coverage.mtUdpTotal).toBe(5);
    expect(body.s2c.implemented.length).toBe(242);
    expect(body.c2s.clientImplemented.length).toBe(178);
    expect(body.mtudp.implemented.length).toBe(5);
    expect(body.c2s.keyHighlights.length).toBeGreaterThan(20);
    const base = `http://127.0.0.1:${server.config.adminHttpPort}`;
    const html = await (await fetch(base + "/")).text();
    expect(html).toContain("清單統計（非覆蓋率驗證）");
    expect(html).toContain("並非處理器、建構器或實際客戶端相容性的完整驗證");
    const status = await (await fetch(base + "/api/status")).json() as any;
    expect(status.packetDispatchErrors).toEqual(Object.fromEntries(server.router.failedOpcodes));
    expect(status.unhandledOpcodes).toEqual(Object.fromEntries(server.router.unhandledOpcodes));
    const catalogRes = await fetch(base + "/api/protocol/catalog");
    expect(catalogRes.status).toBe(200);
    const catalog = await catalogRes.json() as any;
    expect(catalog.c2s.length).toBe(187);
    expect(catalog.s2c.length).toBe(245);
    expect(catalog.subcommands.length).toBe(140);
    const lookup = await fetch(base + "/api/protocol/lookup?namespace=C2S&opcode=100");
    expect(lookup.status).toBe(200);
    const found = await lookup.json() as any;
    expect(found.entry).toEqual(catalog.c2s.find((entry: any) => entry.opcode === 100));
    expect(found.subcommands).toEqual(catalog.subcommands.filter((entry: any) => entry.direction === "C2S" && entry.opcode === 100));
    expect(found.subcommands.some((entry: any) => entry.selectorId === "exchange-action" && entry.value === 5)).toBe(true);
    const probe = await (await fetch(base + "/api/protocol/lookup?namespace=UDP_SERVER_PROBE&opcode=5")).json() as any;
    expect(probe.entry).toEqual(catalog.udpServerProbe.find((entry: any) => entry.opcode === 5));
    expect(probe.subcommands).toEqual([]);
    for (const query of ["namespace=UDP_P2P&opcode=5", "namespace=C2S&opcode=65535"]) {
      expect((await fetch(base + "/api/protocol/lookup?" + query)).status).toBe(404);
    }
    for (const query of ["namespace=c2s&opcode=100", "namespace=C2S&opcode=-1", "namespace=C2S&opcode=1.5", "namespace=C2S&opcode=65536", "namespace=C2S&opcode=", "namespace=C2S&opcode=0x64"]) {
      expect((await fetch(base + "/api/protocol/lookup?" + query)).status).toBe(400);
    }
    expect(catalog.subcommands.some((entry: any) => entry.direction === "S2C" && entry.opcode === 144 && entry.value === 5)).toBe(true);
    expect(catalog.udpP2p.map((entry: any) => entry.opcode)).toEqual([0, 1, 2, 3, 4]);
    expect(catalog.udpServerProbe.map((entry: any) => entry.opcode)).toEqual([2, 5]);
    const c29 = catalog.c2s.find((entry: any) => entry.opcode === 29);
    expect(c29.name).toContain("NexonClub");
    expect(c29.clientAudit.scope).toBe("selected-client-callsites-only");
    expect(c29.clientAudit.sources[0].address).toBe("0x0046BABD");
  });

  test("22.3 C->S 47 (CCheckSSNDlg) → S->C 62 status code", async () => {
    const { cl } = await wave16Login("W16C", "pw");
    cl.clearOpcode(62);
    const ok = newC2SPacket(47);
    ok.writeStr("王小爆");
    ok.writeStr("A123456789");
    cl.send(ok);
    const r62ok = await cl.waitForOpcode(62);
    expect(r62ok.readU8()).toBe(0);

    cl.clearOpcode(62);
    const bad = newC2SPacket(47);
    bad.writeStr("王小爆");
    bad.writeStr("invalid");
    cl.send(bad);
    const r62bad = await cl.waitForOpcode(62);
    expect(r62bad.readU8()).toBe(1);
    cl.close();
  });

  test("22.4 C->S 27 guild emblem (6B) → S->C 33 (560B CDataI16Dyn) & 1B locale preserved", async () => {
    const { cl } = await wave16Login("W16D", "pw");
    cl.clearOpcode(33);
    const p27 = newC2SPacket(27);
    p27.writeU32(777);
    p27.writeU16(3);
    cl.send(p27);
    const r33 = await cl.waitForOpcode(33);
    expect(r33.readU32()).toBe(777);
    expect(r33.readU16()).toBe(3);
    expect(r33.readU32()).toBe(560); // CDataI16Dyn byteLen
    const px = r33.readRaw(560);
    expect(px.byteLength).toBe(560);
    const dv = new DataView(px.buffer, px.byteOffset, px.byteLength);
    expect(dv.getUint32(0, true)).toBe(1); // frameCount
    expect(dv.getUint32(8, true)).toBe(16); // width
    expect(dv.getUint32(44, true)).toBe(512); // pixelByteLen

    // 1B locale report must not crash or emit a malformed packet
    cl.clearOpcode(27);
    const p27b = newC2SPacket(27);
    p27b.writeU8(2);
    cl.send(p27b);
    cl.close();
  });

  test("22.5 C->S 28 guild-emblem branch (non-inventory guild id) → S->C 33", async () => {
    const { cl, uid } = await wave16Login("W16E", "pw");
    let guild: any = null;
    for (let i = 0; i < 12 && !guild; i++) {
      const g = server.db.createGuild(uid, `W16Guild${i}`, "desc", "notice");
      if (g && !server.db.getUserItems(uid).some((it: any) => it.itemUid === g.id)) {
        guild = g;
      }
    }
    expect(guild).not.toBeNull();
    cl.clearOpcode(33);
    const p28 = newC2SPacket(28);
    p28.writeU32(guild!.id);
    p28.writeU16(guild!.mark);
    cl.send(p28);
    const r33b = await cl.waitForOpcode(33);
    expect(r33b.readU32()).toBe(guild!.id);
    expect(r33b.readU16()).toBe(guild!.mark);
    expect(r33b.readU32()).toBe(560);
    cl.close();
  });

  test("22.6 In-Match C->S 113 subOp 0x3 (shield) + 0x6 (forced elimination) → S->C 144 / S->C 148", async () => {
    const a = await wave16Login("W16FA", "pw");
    const b = await wave16Login("W16FB", "pw");
    const { room } = await wave16StartMatch(a.cl, b.cl, a.uid, b.uid);

    // subOp 0x3: ItemShield activate — 2 trailing bytes [rescuerOr255, shieldFlag], S->C 144 echoes only shieldFlag (1 byte)
    a.cl.clearOpcode(144);
    b.cl.clearOpcode(144);
    const sh = newC2SPacket(113);
    sh.writeU8((0x3 << 4) | 0);
    sh.writeU16(60);
    sh.writeU16(60);
    sh.writeU8(0); // rescuerOr255
    sh.writeU8(1); // shieldFlag = on
    a.cl.send(sh);
    const r144s = await b.cl.waitForOpcode(144);
    expect(r144s.readU8()).toBe((0x3 << 4) | 0);
    r144s.readU16();
    r144s.readU16();
    expect(r144s.readU8()).toBe(1);
    expect(room.match.players.get(0).shieldUntilMs).toBeGreaterThan(Date.now());

    // Trap player 2 first, then force-eliminate via subOp 0x6 (sub_44D9BC sudden-death pop)
    a.cl.clearOpcode(144);
    b.cl.clearOpcode(144);
    const trap = newC2SPacket(113);
    trap.writeU8((0x2 << 4) | 1);
    trap.writeU16(200);
    trap.writeU16(200);
    trap.writeU32(0xff);
    trap.writeU32(4500);
    a.cl.send(trap);
    await b.cl.waitForOpcode(144);

    a.cl.clearOpcode(144);
    b.cl.clearOpcode(144);
    const pop6 = newC2SPacket(113);
    pop6.writeU8((0x6 << 4) | 1);
    pop6.writeU16(200);
    pop6.writeU16(200);
    a.cl.send(pop6);
    const r144e = await b.cl.waitForOpcode(144);
    expect(r144e.readU8()).toBe((0x6 << 4) | 1); // 0x61
    expect(room.match.players.get(1).alive).toBe(false);
    expect(room.match.players.get(1).trapped).toBe(false);

    // Eliminating the only opponent completes the match → S->C 148 settlement
    await a.cl.waitForOpcode(148);
    await b.cl.waitForOpcode(148);
    a.cl.close();
    b.cl.close();
  });

  test("22.7 /zzang is disabled; /pm remains a local response", async () => {
    const { cl } = await wave16Login("W16G", "pw");
    try {
      const zz = newC2SPacket(21);
      zz.writeU16(0).writeU32(0).writeStr("/zzang").writeU8(0);
      cl.send(zz);
      expect((await cl.waitForOpcode(21)).readStr()).toContain("已停用");

      cl.clearOpcode(228);
      const pm = newC2SPacket(21);
      pm.writeU16(0).writeU32(0).writeStr("/pm 目標玩家").writeU8(0);
      cl.send(pm);
      const r228b = await cl.waitForOpcode(228);
      expect(r228b.readU8()).toBe(0);
      expect(r228b.readStr()).toBe("目標玩家");
    } finally { cl.close(); }
  });

  test("22.8 Final S->C builders produce wire-accurate byte layouts (14, 40..46, 55, 201, 287, 33 I16Dyn)", () => {
    expect(buildNoopAckPacketS2C14().length).toBe(2);
    expect(buildNoopAckPacketS2C55().length).toBe(2);
    expect(buildMaintenanceNoticePacketS2C40("維護公告").length).toBeGreaterThan(10);
    expect(buildEKeyChallengePacketS2C41([{ modeFlag: 0, challengeSeed: 123 }, { modeFlag: 1, challengeSeed: 456 }]).length).toBe(13);
    expect(buildEKeyVerifyResultPacketS2C42(1024, [1, 0]).length).toBe(7);
    expect(buildEKeyErrorPacketS2C43(1).length).toBe(3);
    expect(buildIdCheckStatusPacketS2C44(0).length).toBe(3);
    expect(buildRegisterStatusPacketS2C45(0).length).toBe(3);
    expect(buildCredentialRecoveryResultPacketS2C46(3, "vpw", "a1", "a2").length).toBe(16);
    expect(buildBillingBrowserPacketS2C201("http://pay.example").length).toBe(2 + 2 + 18);
    expect(buildNexonClubModalPacketS2C287(2).length).toBe(3);
    expect(buildZzangBadgePacketS2C226(1, "W16G", 2).length).toBeGreaterThan(2);
    expect(buildZzangModeResultPacketS2C228to230(228, 0, "W16G").length).toBe(2 + 1 + (2 + 4));
    expect(buildZzangRoomUpdatePacketS2C234("W16G", 2).length).toBeGreaterThan(2);

    // Guild emblem I16Dyn payload is exactly 560 bytes with the correct CDataI16Dyn header
    const emblem = buildGuildEmblemI16DynPayload();
    expect(emblem.byteLength).toBe(560);
    const dv = new DataView(emblem.buffer, emblem.byteOffset, emblem.byteLength);
    expect(dv.getUint32(0, true)).toBe(1); // frameCount
    expect(dv.getUint32(4, true)).toBe(0); // reserved
    expect(dv.getUint32(8, true)).toBe(16); // width
    expect(dv.getUint32(12, true)).toBe(16); // height
    expect(dv.getUint32(44, true)).toBe(512); // pixelByteLen
    expect(buildGuildEmblemDynI16PacketS2C33(777, 3, emblem).length).toBe(2 + 4 + 2 + 4 + 560);
  });
});
