import { describe, expect, test } from "bun:test";
import { PacketWriter, tryDecodePacketFrame } from "../src/crypto/packet-io.ts";
import { ClientPacketCodec, SimulatedBnbClient } from "../src/net/client-simulator.ts";

describe("test client correctness", () => {
  test("degree 1 and 3 writers preserve already-encoded fields when wrapped as degree 2", () => {
    for (const degree of [1, 3] as const) {
      const client = new ClientPacketCodec();
      const writer = new PacketWriter(21, degree).writeU8(5).writeU16(1234).writeStr("測試");
      const frame = client.encodeClientPacket(writer);
      const decoded = tryDecodePacketFrame(frame, 2, 0, 40, "C2S")!;
      expect(decoded.opcode).toBe(21);
      expect(decoded.reader.readU8()).toBe(5);
      expect(decoded.reader.readU16()).toBe(1234);
      expect(decoded.reader.readStr()).toBe("測試");
    }
  });

  test("degree 0 cannot be safely converted without field layout; sequence is unchanged", () => {
    const client = new ClientPacketCodec();
    expect(() => client.encodeClientPacket(new PacketWriter(21, 0).writeU16(1234))).toThrow("field schema");
    expect(client.c2sSeq).toBe(40);
  });

  test("timeout waiters are removed instead of accumulating", async () => {
    const client = new SimulatedBnbClient();
    await Promise.all([
      expect(client.waitForOpcode(21, 80)).rejects.toThrow("Timed out"),
      expect(client.waitForOpcode(22, 80)).rejects.toThrow("Timed out"),
    ]);
    // Check the resource invariant rather than merely observing the timeout.
    const internals = client as unknown as { waiters: unknown[] };
    expect(internals.waiters).toHaveLength(0);
  });
});
