import { describe, expect, mock, test } from "bun:test";
import { handleAdminRequest } from "../src/admin/admin-handler.ts";
import { ADMIN_CORS_HEADERS, type AdminContext } from "../src/admin/context.ts";
import { handleProtocolRequest } from "../src/admin/protocol-routes.ts";
import { handleRoomControl } from "../src/admin/room-control.ts";
import { PacketReader, type PacketWriter } from "../src/crypto/packet-io.ts";
import { opcodeCatalog } from "../src/protocol/catalog.ts";

const base = "http://test.invalid";
const request = (path: string, init?: RequestInit) => new Request(base + path, init);
const jsonPost = (body: unknown) => request("/api/room-control", {
  method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
});

describe("extracted admin routes", () => {
  test("protocol routes preserve namespace validation, unknowns, and legacy method behavior", async () => {
    const route = (path: string, method = "GET") => {
      const req = request(path, { method });
      return handleProtocolRequest(req, new URL(req.url), ADMIN_CORS_HEADERS);
    };
    const catalog = route("/api/protocol/catalog")!;
    expect(catalog.status).toBe(200);
    expect(await catalog.json()).toEqual(opcodeCatalog);
    expect(catalog.headers.get("access-control-allow-origin")).toBe("*");
    const found = route("/api/protocol/lookup?namespace=C2S&opcode=117")!;
    const result = await found.json() as any;
    expect(result.entry.opcode).toBe(117);
    expect(result.subcommands.map((e: any) => e.value).sort((a: number, b: number) => a - b)).toEqual([0, 1, 2, 8, 9, 10]);
    expect(route("/api/protocol/lookup?namespace=C2S&opcode=01")!.status).toBe(400);
    expect(route("/api/protocol/lookup?namespace=C2S&opcode=65536")!.status).toBe(400);
    expect(route("/api/protocol/lookup?namespace=UDP_P2P&opcode=5")!.status).toBe(404);
    expect(route("/api/protocol/catalog", "POST")).toBeNull();
    expect(route("/unrelated")).toBeNull();
    // The historical summary accepts POST; extraction must not silently change it.
    const legacy = route("/api/protocol", "POST")!;
    expect((await legacy.json() as any).coverageVerification).toBe("catalog-only");
  });

  test("OPTIONS, unknown paths and protocol routes can be handled without server state", async () => {
    const unused = {} as AdminContext;
    const options = await handleAdminRequest(request("/api/anything", { method: "OPTIONS" }), unused, () => 0);
    expect(options.status).toBe(204);
    expect(options.headers.get("access-control-allow-origin")).toBe("*");
    const catalog = await handleAdminRequest(request("/api/protocol/catalog"), unused, () => 0);
    expect((await catalog.json() as any).c2s.length).toBe(opcodeCatalog.c2s.length);
    expect((await handleAdminRequest(request("/unknown"), unused, () => 0)).status).toBe(404);
  });

  test("room-control keeps global and per-room paths, payload and errors", async () => {
    const room = {};
    const broadcastRoom = mock((_room: unknown, _packet: PacketWriter) => {});
    const broadcastColoredNotice = mock((_msg: string, _fg: number, _bg: number) => 2);
    const world = {
      roomsByChannel: new Map([[3, new Map([[7, room]])]]),
      broadcastRoom,
      broadcastColoredNotice,
    };
    const server = { world, db: {} } as unknown as Pick<AdminContext, "world" | "db">;
    const notice = await handleRoomControl(jsonPost({ action: "rgb_notice", message: " hello ", fgRgb: 12, bgRgb: 34 }), server, ADMIN_CORS_HEADERS);
    expect(await notice.json()).toEqual({ ok: true, action: "rgb_notice", delivered: 2, message: "hello", fgRgb: 12, bgRgb: 34 });
    expect(broadcastColoredNotice).toHaveBeenCalledWith("hello", 12, 34);
    const roomMsg = await handleRoomControl(jsonPost({ action: "admin_room_msg", channelId: 3, roomNo: 7, code: 999 }), server, ADMIN_CORS_HEADERS);
    expect(await roomMsg.json()).toEqual({ ok: true, action: "admin_room_msg", channelId: 3, roomNo: 7, code: 255 });
    expect(broadcastRoom).toHaveBeenCalledTimes(1);
    const reader = new PacketReader(broadcastRoom.mock.calls[0]![1].toPayloadBytes(), 3);
    expect(reader.readU16()).toBe(184);
    expect(reader.readU8()).toBe(255);
    expect(reader.remaining).toBe(0);
    const missing = await handleRoomControl(jsonPost({ action: "game_ping", channelId: 3, roomNo: 8 }), server, ADMIN_CORS_HEADERS);
    expect(missing.status).toBe(404);
    const unknown = await handleRoomControl(jsonPost({ action: "not-a-real-action", channelId: 3, roomNo: 7 }), server, ADMIN_CORS_HEADERS);
    expect(unknown.status).toBe(400);
    const invalid = await handleRoomControl(request("/api/room-control", { method: "POST", body: "{" }), server, ADMIN_CORS_HEADERS);
    expect(invalid.status).toBe(400);
  });
});
