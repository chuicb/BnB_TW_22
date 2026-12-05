import { describe, expect, test } from "bun:test";
import { classifyUdpDatagram, encodeMtUdpFrame } from "../src/net/udp-framing.ts";
import { MtUdpRelayServer, type UdpMovementUpdate } from "../src/net/udp-server.ts";

function relayPacket(source: number, destination: number, inner: Uint8Array): Buffer {
  const frame = encodeMtUdpFrame(inner, "client");
  const packet = Buffer.alloc(8 + frame.length);
  packet.writeUInt32BE(source, 0);
  packet.writeUInt32BE(destination, 4);
  packet.set(frame, 8);
  return packet;
}

function raw(op: number, uid: number, tail: number[] = []): Buffer {
  const packet = Buffer.alloc(5 + tail.length);
  packet[0] = op;
  packet.writeUInt32LE(uid, 1);
  packet.set(tail, 5);
  return packet;
}

// Invoke the same datagram callback synchronously with a recording socket.
// This makes negative-path assertions independent of network timing.
function harness(relay: MtUdpRelayServer) {
  const sent: { data: Buffer; port: number; address: string }[] = [];
  const socket = { send(data: Uint8Array, port: number, address: string) {
    sent.push({ data: Buffer.from(data), port, address });
    return data.length;
  } } as unknown as Bun.udp.Socket<"buffer">;
  const callback = relay as unknown as { handleDatagram(socket: Bun.udp.Socket<"buffer">, data: Buffer, port: number, address: string): void };
  return { sent, receive(data: Uint8Array, port = 9999, address = "192.0.2.9") {
    callback.handleDatagram(socket, Buffer.from(data), port, address);
  } };
}

describe("UDP classification precedence", () => {
  test("parses frame, header, raw bind and raw relay with the correct byte order and offset", () => {
    const inner = Uint8Array.of(1, 0, 0, 0);
    const frame = encodeMtUdpFrame(inner, "client");
    expect(classifyUdpDatagram(frame)).toEqual({ kind: "mtudp", inner });
    const relay = relayPacket(0x02010203, 0x10203040, inner);
    // The first byte also looks like a raw bind; the valid header takes priority.
    const backing = Buffer.concat([Buffer.from([77, 88]), relay, Buffer.from([99])]);
    expect(classifyUdpDatagram(backing.subarray(2, -1))).toEqual({
      kind: "legacy-relay", sourceUid: 0x02010203, destinationUid: 0x10203040, inner,
    });
    expect(classifyUdpDatagram(raw(2, 0x12345678, [9, 8]))).toEqual({ kind: "legacy-bind", uid: 0x12345678 });
    expect(classifyUdpDatagram(raw(5, 0x12345678, [9]))).toEqual({ kind: "legacy-raw-relay", uid: 0x12345678 });
    expect(classifyUdpDatagram(Uint8Array.of(3, 0, 2, 0))).toBeNull();
    expect(classifyUdpDatagram(Uint8Array.of(2, 1, 2, 3))).toBeNull();
    expect(classifyUdpDatagram(Uint8Array.of())).toBeNull();
  });

  test("an invalid six-byte MTUDP-looking frame overlaps a legacy raw relay", () => {
    const frame = encodeMtUdpFrame(Uint8Array.of(1, 2, 3, 4), "client");
    expect(classifyUdpDatagram(frame)?.kind).toBe("mtudp");
    const damaged = frame.slice();
    damaged[5]! ^= 1;
    expect(classifyUdpDatagram(damaged)).toEqual({ kind: "legacy-raw-relay", uid: 0x04030201 });
  });

  test("frame-only applies shape precedence, accepts both CRCs, and skips fallback", () => {
    const inner = Uint8Array.of(0, 2);
    for (const mode of ["client", "legacy"] as const) {
      expect(classifyUdpDatagram(encodeMtUdpFrame(inner, mode), "frame-only")).toEqual({ kind: "mtudp", inner });
    }
    const damaged = encodeMtUdpFrame(Uint8Array.of(1, 2, 3, 4), "client");
    damaged[5]! ^= 1;
    expect(classifyUdpDatagram(damaged, "frame-only")).toBeNull();
    expect(classifyUdpDatagram(raw(2, 42), "frame-only")).toBeNull();
    expect(classifyUdpDatagram(raw(5, 42, [0, 0]), "frame-only")).toBeNull();
    expect(classifyUdpDatagram(relayPacket(1, 7, inner), "frame-only")).toBeNull();
    const validFrameAlsoShapedLikeRaw = encodeMtUdpFrame(Uint8Array.of(1, 2, 3, 4), "client");
    expect(validFrameAlsoShapedLikeRaw[0]).toBe(5);
    expect(classifyUdpDatagram(validFrameAlsoShapedLikeRaw, "frame-only")?.kind).toBe("mtudp");
  });

  test("a valid whole frame that also has a valid legacy header keeps frame precedence", () => {
    const inner = Uint8Array.of(0, 2);
    let overlap: Buffer | undefined;
    for (let lowByte = 0; lowByte < 256; lowByte++) {
      const candidate = relayPacket(0x0b000000 | lowByte, 0, inner);
      if (classifyUdpDatagram(candidate)?.kind === "mtudp") { overlap = candidate; break; }
    }
    expect(overlap).toBeDefined();
    expect(classifyUdpDatagram(overlap!.subarray(8))?.kind).toBe("mtudp");
    expect(classifyUdpDatagram(overlap!, "frame-only")?.kind).toBe("mtudp");
  });

  test("a malformed header frame can fall through to raw binding", () => {
    const packet = relayPacket(0x02010203, 7, Uint8Array.of(1, 0, 0, 0));
    expect(classifyUdpDatagram(packet)?.kind).toBe("legacy-relay");
    packet[packet.length - 1]! ^= 1;
    expect(classifyUdpDatagram(packet)).toEqual({ kind: "legacy-bind", uid: 0x00030201 });
  });
});

describe("UDP dispatch behavior (not authentication)", () => {
  test("client frame is forwarded to room peers with original bytes and records movement", () => {
    const updates: UdpMovementUpdate[] = [];
    const relay = new MtUdpRelayServer("test", 0, () => [1, 2, 3], update => updates.push(update));
    relay.bindPlayerRoom(1, "1:5");
    relay.registerPeerEndpoint(1, "192.0.2.1", 1001);
    relay.registerPeerEndpoint(2, "192.0.2.2", 1002);
    relay.bindPlayerRoom(3, "1:5"); // not registered: no send
    const h = harness(relay);
    const frame = encodeMtUdpFrame(Uint8Array.of(1, 0, 0, 0, 0, 2, 1, 64, 0, 240), "client");
    h.receive(frame, 1001, "192.0.2.1");
    expect(updates).toEqual([{ senderUid: 1, roomKey: "1:5", slotIdx: 0, pixelX: 320, pixelY: 240 }]);
    expect(h.sent).toEqual([{ data: Buffer.from(frame), address: "192.0.2.2", port: 1002 }]);
    expect(relay.totalPacketsIn).toBe(1);
    expect(relay.totalPacketsOut).toBe(1);
  });

  test("frame-only avoids fallback side effects while forwarding valid framed movement", () => {
    const updates: UdpMovementUpdate[] = [];
    const relay = new MtUdpRelayServer("test", 0, () => [1, 2], update => updates.push(update), undefined, { datagramMode: "frame-only" });
    relay.registerPeerEndpoint(1, "192.0.2.1", 1001);
    relay.registerPeerEndpoint(2, "192.0.2.2", 1002);
    const h = harness(relay);
    const damaged = encodeMtUdpFrame(Uint8Array.of(1, 2, 3, 4), "client"); damaged[5]! ^= 1;
    const badHeader = relayPacket(0x02010203, 2, Uint8Array.of(1, 0, 0, 0)); badHeader[badHeader.length - 1]! ^= 1;
    for (const packet of [damaged, badHeader, raw(2, 77), raw(5, 77), relayPacket(77, 2, Uint8Array.of(4, 8))]) h.receive(packet);
    expect(h.sent).toHaveLength(0);
    expect(relay.peersByUid.has(77)).toBe(false);
    expect(relay.peersByUid.has(0x04030201)).toBe(false);
    expect(relay.peersByUid.has(0x00030201)).toBe(false);
    const frame = encodeMtUdpFrame(Uint8Array.of(1, 0, 0, 0, 0, 2, 1, 64, 0, 240), "client");
    h.receive(frame, 1001, "192.0.2.1");
    expect(h.sent).toEqual([{ data: Buffer.from(frame), address: "192.0.2.2", port: 1002 }]);
    expect(updates).toHaveLength(1);
    expect(relay.totalPacketsIn).toBe(6);
    expect(relay.totalPacketsOut).toBe(1);
  });

  test("frame-only still permits address-and-slot sender guessing; it is not authentication", () => {
    const relay = new MtUdpRelayServer("test", 0, () => [1, 2], undefined, () => 1, { datagramMode: "frame-only" });
    relay.registerPeerEndpoint(2, "192.0.2.2", 1002);
    const h = harness(relay);
    const frame = encodeMtUdpFrame(Uint8Array.of(1, 0, 0, 0, 0, 2, 1, 64, 0, 240), "client");
    h.receive(frame);
    expect(relay.peersByUid.get(1)?.address).toBe("192.0.2.9");
    expect(h.sent).toEqual([{ data: Buffer.from(frame), address: "192.0.2.2", port: 1002 }]);
  });

  test("legacy header unicast currently trusts its source and allows a target outside the room", () => {
    const relay = new MtUdpRelayServer("test", 0, () => []);
    relay.registerPeerEndpoint(7, "192.0.2.7", 1007);
    const h = harness(relay);
    const frame = encodeMtUdpFrame(Uint8Array.of(4, 8), "client");
    h.receive(relayPacket(1, 7, Uint8Array.of(4, 8)));
    expect(relay.peersByUid.get(1)?.address).toBe("192.0.2.9");
    expect(h.sent).toEqual([{ data: Buffer.from(frame), address: "192.0.2.7", port: 1007 }]);
  });

  test("legacy header broadcast skips sender and missing endpoints", () => {
    const relay = new MtUdpRelayServer("test", 0, () => [1, 2, 3]);
    relay.registerPeerEndpoint(2, "192.0.2.2", 1002);
    const h = harness(relay);
    const inner = Uint8Array.of(4, 8);
    h.receive(relayPacket(1, 0, inner));
    expect(h.sent).toEqual([{ data: Buffer.from(encodeMtUdpFrame(inner, "client")), address: "192.0.2.2", port: 1002 }]);
    expect(relay.totalPacketsOut).toBe(1);
  });

  test("invalid legacy-header checksum may still trigger a raw bind response", () => {
    const relay = new MtUdpRelayServer("test", 0, () => []);
    const h = harness(relay);
    const packet = relayPacket(0x02010203, 7, Uint8Array.of(1, 0, 0, 0));
    packet[packet.length - 1]! ^= 1;
    h.receive(packet);
    expect(relay.peersByUid.get(0x00030201)?.address).toBe("192.0.2.9");
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0]!.data[0]).toBe(2);
    expect(relay.totalPacketsIn).toBe(1);
    expect(relay.totalPacketsOut).toBe(1);
  });

  test("unsupported and short shapes are ignored; zero UID bind still receives a reply", () => {
    const relay = new MtUdpRelayServer("test", 0, () => []);
    const h = harness(relay);
    for (const packet of [Uint8Array.of(3, 0, 2, 0), Uint8Array.of(5, 1, 2), Uint8Array.of(1)]) h.receive(packet);
    expect(h.sent).toHaveLength(0);
    expect(relay.peersByUid.size).toBe(0);
    h.receive(raw(2, 0));
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0]!.data.readUInt32LE(1)).toBe(0);
    expect(relay.peersByUid.size).toBe(0);
  });

  test("raw bind and raw relay act on self-reported UID; malformed six-byte frame reaches relay", () => {
    const uid = 0x04030201;
    const relay = new MtUdpRelayServer("test", 0, id => id === uid ? [uid, 7] : []);
    relay.registerPeerEndpoint(7, "192.0.2.7", 1007);
    const h = harness(relay);
    h.receive(raw(2, uid), 1234, "192.0.2.5");
    expect(relay.peersByUid.get(uid)?.address).toBe("192.0.2.5");
    expect(h.sent[0]!.data).toEqual(Buffer.from([2, 1, 2, 3, 4, 192, 0, 2, 5, 4, 210]));
    const damaged = encodeMtUdpFrame(Uint8Array.of(1, 2, 3, 4), "client");
    damaged[5]! ^= 1;
    h.receive(damaged);
    expect(relay.peersByUid.get(uid)?.address).toBe("192.0.2.9");
    expect(h.sent[1]).toEqual({ data: Buffer.from(damaged), address: "192.0.2.7", port: 1007 });
    expect(relay.totalPacketsOut).toBe(2);
  });
});
