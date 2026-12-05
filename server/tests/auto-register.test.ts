import { describe, expect, spyOn, test } from "bun:test";
import { KEY_STR_SEEDS } from "../src/crypto/cipher.ts";
import { PacketReader, PacketWriter } from "../src/crypto/packet-io.ts";
import { GameDatabase } from "../src/db/database.ts";
import { StageId } from "../src/models/types.ts";
import { handleAuthPacket } from "../src/handlers/auth-handler.ts";
import { BnbTwV22Server } from "../src/server.ts";
import { newC2SPacket, SimulatedBnbClient } from "../src/net/client-simulator.ts";
import type { PlayerSession, WorldState } from "../src/models/world-state.ts";

const opcodes = [2, 11, 31, 33, 6] as const;

function readerFor(opcode: number, id: string): PacketReader {
  const packet = new PacketWriter(undefined, 0);
  if (opcode === 6) {
    packet.writeU8(1).writeStr(id).writeU32(0);
  } else if (opcode === 11) {
    packet.writeKeyStr(`GI=${id}`, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.BEANFUN_EXT);
  } else {
    packet.writeU8(1);
    if (opcode === 33) packet.writeU8(1);
    packet.writeKeyStr(id, KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
  }
  return new PacketReader(packet.toPayloadBytes(), 0);
}

function fixture(db: GameDatabase, autoRegister: boolean, role: "login" | "channel" = "login") {
  const sent: PacketWriter[] = [];
  let disconnected = false;
  const session = {
    role,
    stageId: StageId.Login,
    accounts: [],
    sendPacket: (packet: PacketWriter) => sent.push(packet),
    disconnect: () => { disconnected = true; },
  } as unknown as PlayerSession;
  const world = {
    config: { autoRegister },
    db,
    assets: { validAvatarAssets: new Set<string>() },
    verifySessionToken: () => null,
  } as unknown as WorldState;
  return { session, world, sent, get disconnected() { return disconnected; } };
}

describe("auto-registration configuration", () => {
  test("disabled prevents unknown accounts in all five automatic creation paths", () => {
    const db = new GameDatabase(":memory:");
    try {
      for (const opcode of opcodes) {
        const id = `disabled-${opcode}`;
        const f = fixture(db, false, opcode === 6 ? "channel" : "login");
        expect(handleAuthPacket(f.session, opcode, readerFor(opcode, id), f.world)).toBe(true);
        expect(db.getAccountByLoginId(id)).toBeNull();
        expect(f.session.accounts).toHaveLength(0);
        if (opcode === 6) expect(f.disconnected).toBe(true);
        if (opcode === 2 || opcode === 11 || opcode === 33) expect(f.sent).toHaveLength(1);
      }
      // Explicit registration is a different operation from automatic creation.
      expect(db.registerNewAccount("explicit-registration", "pw").status).toBe(0);
    } finally { db.close(); }
  });

  test("each path forwards the configured value to the database", () => {
    const db = new GameDatabase(":memory:");
    const auth = spyOn(db, "authenticateOrAutoCreate").mockImplementation(() => ({ status: 2 }));
    try {
      for (const enabled of [true, false]) {
        for (const opcode of opcodes) {
          const f = fixture(db, enabled, opcode === 6 ? "channel" : "login");
          const id = `forward-${opcode}`;
          expect(handleAuthPacket(f.session, opcode, readerFor(opcode, id), f.world)).toBe(true);
          expect(auth).toHaveBeenCalledTimes(1);
          expect(auth.mock.calls[0]![0]).toBe(id);
          expect(auth.mock.calls[0]![2]).toBe(enabled);
          auth.mockClear();
        }
      }
    } finally { auth.mockRestore(); db.close(); }
  });
  test("live password login respects disabled and enabled auto-registration", async () => {
    for (const autoRegister of [false, true]) {
      const server = new BnbTwV22Server({
        autoRegister, bindHost: "127.0.0.1", publicIp: "127.0.0.1",
        gatewayTcpPort: 0, gatewayUdpPort: 0, channelTcpPort: 0, channelUdpPort: 0,
        guildTcpPort: 0, adminHttpPort: -1, sqlitePath: ":memory:",
      });
      const client = new SimulatedBnbClient();
      try {
        await server.start();
        await client.connect("127.0.0.1", server.config.gatewayTcpPort);
        const request = newC2SPacket(2);
        request.writeU8(1).writeKeyStr("test-login", KEY_STR_SEEDS.LOGIN_ID).writeKeyStr("pw", KEY_STR_SEEDS.LOGIN_PW);
        client.send(request);
        const response = await client.waitForOpcode(4);
        expect(response.readU8()).toBe(autoRegister ? 0 : 2);
        expect(!!server.db.getAccountByLoginId("test-login")).toBe(autoRegister);
        expect(server.router.failedOpcodes.size).toBe(0);
      } finally { client.close(); server.stop(); }
    }
  });

});
