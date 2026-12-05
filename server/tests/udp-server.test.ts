import { describe, expect, test } from "bun:test";
import { crc8BnB } from "../src/crypto/crc.ts";
import { decodeMtUdpFrame, encodeMtUdpFrame, MAX_MTUDP_INNER_BYTES, MtUdpRelayServer } from "../src/net/udp-server.ts";

// Independent bitwise CRC-8 (poly 0x07), not the production lookup table.
function referenceCrc(bytes: Uint8Array): number {
  let crc = 0;
  for (const byte of bytes) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) crc = ((crc << 1) ^ ((crc & 0x80) ? 0x07 : 0)) & 0xff;
  }
  return crc;
}

describe("MTUDP frames", () => {
  test("client and legacy probe vectors are distinct and strictly selectable", () => {
    for (const [op, clientCrc, legacyCrc] of [[2, 0xb3, 0x0e], [5, 0xa6, 0x1b]]) {
      const inner = Uint8Array.of(0, op!);
      const client = Uint8Array.of(3, 0, op!, clientCrc!);
      const legacy = Uint8Array.of(3, 0, op!, legacyCrc!);
      expect(referenceCrc(client.subarray(0, -1))).toBe(clientCrc!);
      expect(referenceCrc(client)).toBe(0);
      expect(crc8BnB(client)).toBe(0);
      expect(encodeMtUdpFrame(inner, "client")).toEqual(client);
      expect(encodeMtUdpFrame(inner)).toEqual(legacy);
      expect(decodeMtUdpFrame(client)).toEqual(inner);
      expect(decodeMtUdpFrame(legacy)).toEqual(inner);
      expect(decodeMtUdpFrame(client, "legacy")).toBeNull();
      expect(decodeMtUdpFrame(legacy, "client")).toBeNull();
    }
  });

  test("all representable lengths round trip; oversized or damaged frames fail", () => {
    for (let length = 0; length <= MAX_MTUDP_INNER_BYTES; length++) {
      const inner = Uint8Array.from({ length }, (_, i) => (i * 31 + length) & 255);
      for (const mode of ["client", "legacy"] as const) {
        const frame = encodeMtUdpFrame(inner, mode);
        expect(frame[0]).toBe(length + 1);
        expect(frame.at(-1)).toBe(referenceCrc(mode === "client" ? frame.subarray(0, -1) : inner));
        expect(decodeMtUdpFrame(frame, mode)).toEqual(inner);
        const bad = frame.slice();
        bad[bad.length - 1]! ^= 1;
        expect(decodeMtUdpFrame(bad, mode)).toBeNull();
      }
    }
    expect(() => encodeMtUdpFrame(new Uint8Array(255))).toThrow(RangeError);
    expect(decodeMtUdpFrame(Uint8Array.of())).toBeNull();
    expect(decodeMtUdpFrame(Uint8Array.of(2, 0))).toBeNull();
    const frame = encodeMtUdpFrame(Uint8Array.of(0, 2), "client");
    expect(decodeMtUdpFrame(Uint8Array.from([...frame, ...frame]))).toBeNull();
  });

  test("UDP listener echoes both reviewed-client and legacy probe frames", async () => {
    const relay = new MtUdpRelayServer("test", 0, () => []);
    await relay.start("127.0.0.1");
    let resolveFrame: ((data: Uint8Array) => void) | undefined;
    const peer = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: {
      data(_socket, data) { resolveFrame?.(Uint8Array.from(data)); },
    } });
    try {
      for (const frame of [Uint8Array.of(3, 0, 2, 0xb3), Uint8Array.of(3, 0, 5, 0xa6), Uint8Array.of(3, 0, 2, 0x0e), Uint8Array.of(3, 0, 5, 0x1b)]) {
        let timeout: ReturnType<typeof setTimeout> | undefined;
        try {
          const received = new Promise<Uint8Array>((resolve, reject) => {
            resolveFrame = resolve;
            timeout = setTimeout(() => reject(new Error("UDP echo timed out")), 1000);
          });
          peer.send(frame, relay.boundPort, "127.0.0.1");
          expect(await received).toEqual(frame);
        } finally { clearTimeout(timeout); resolveFrame = undefined; }
      }
    } finally { peer.close(); relay.stop(); }
  });
});

describe("UDP endpoint index", () => {
  test("rebinding removes the old reverse entry and preserves room association", () => {
    const relay = new MtUdpRelayServer("test", 0, () => []);
    relay.bindPlayerRoom(1, "2:3");
    relay.registerPeerEndpoint(1, "192.0.2.1", 1000);
    relay.registerPeerEndpoint(1, "192.0.2.2", 2000);
    expect(relay.uidByAddrKey.has("192.0.2.1:1000")).toBe(false);
    expect(relay.uidByAddrKey.get("192.0.2.2:2000")).toBe(1);
    expect(relay.peersByUid.get(1)?.roomKey).toBe("2:3");
    relay.removePeer(1);
    expect(relay.uidByAddrKey.size).toBe(0);
    expect(relay.peersByUid.size).toBe(0);
  });

  test("shared endpoint reverse lookup is last-writer-wins; removing an older UID preserves it", () => {
    const relay = new MtUdpRelayServer("test", 0, () => []);
    relay.registerPeerEndpoint(1, "192.0.2.1", 1000);
    relay.registerPeerEndpoint(2, "192.0.2.1", 1000);
    relay.registerPeerEndpoint(1, "192.0.2.2", 2000);
    expect(relay.uidByAddrKey.get("192.0.2.1:1000")).toBe(2);
    expect(relay.peersByUid.get(2)?.port).toBe(1000);
    relay.registerPeerEndpoint(1, "192.0.2.1", 1000);
    relay.removePeer(2);
    expect(relay.uidByAddrKey.get("192.0.2.1:1000")).toBe(1);
    relay.removePeer(1);
    relay.removePeer(1);
    expect(relay.uidByAddrKey.size).toBe(0);
  });
});
