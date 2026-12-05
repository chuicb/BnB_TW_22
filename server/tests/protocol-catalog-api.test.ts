import { describe, expect, test } from "bun:test";
import raw from "../src/protocol/opcode-catalog.json";
import {
  getCatalogOpcode, getCatalogSubcommands, isOpcodeNamespace,
  matchCatalogSubcommands, opcodeCatalog, ServerExchangeAction,
  type OpcodeNamespace,
} from "../src/protocol/catalog.ts";

describe("typed source-derived protocol catalog", () => {
  test("indexes every entry in its own namespace and keeps the complete JSON", () => {
    expect(opcodeCatalog).toEqual(raw);
    const lists = [
      ["C2S", opcodeCatalog.c2s], ["S2C", opcodeCatalog.s2c],
      ["UDP_P2P", opcodeCatalog.udpP2p], ["UDP_SERVER_PROBE", opcodeCatalog.udpServerProbe],
    ] as const;
    for (const [space, entries] of lists) {
      for (const entry of entries) expect(getCatalogOpcode(space, entry.opcode)).toBe(entry);
    }
    expect(getCatalogOpcode("C2S", 100)).not.toEqual(getCatalogOpcode("S2C", 100));
    expect(getCatalogOpcode("UDP_P2P", 5)).toBeUndefined();
    expect(getCatalogOpcode("UDP_SERVER_PROBE", 5)).toBeDefined();
    for (const bad of [-1, 65536, 1.5, NaN, Infinity]) expect(getCatalogOpcode("C2S", bad)).toBeUndefined();
    expect(isOpcodeNamespace("c2s")).toBe(false);
    expect(isOpcodeNamespace("C2S")).toBe(true);
    expect(getCatalogOpcode("unknown" as OpcodeNamespace, 1)).toBeUndefined();
  });

  test("all subcommands round-trip through explicit selector and value", () => {
    for (const entry of opcodeCatalog.subcommands) {
      const direction = entry.direction as "C2S" | "S2C";
      expect(getCatalogSubcommands(direction, entry.opcode)).toContain(entry);
      expect(matchCatalogSubcommands(direction, entry.opcode, entry.selectorId, entry.value)).toContain(entry);
      expect(matchCatalogSubcommands(direction, entry.opcode, "wrong-context", entry.value)).toEqual([]);
    }
    expect(getCatalogSubcommands("C2S", 65535)).toEqual([]);
    expect(getCatalogSubcommands("S2C", 100)).toEqual([]);
    expect(getCatalogSubcommands("C2S", -1)).toEqual([]);
  });

  test("equality, range, selector context and bounds are respected", () => {
    const match = (value: number) => matchCatalogSubcommands("C2S", 72, "friend-op", value);
    expect(match(0).map(e => e.value)).toEqual([0]);
    expect(match(1).map(e => e.value)).toEqual([1]);
    expect(match(2).map(e => e.operator)).toEqual(["gte"]);
    expect(match(255).map(e => e.value)).toEqual([2]);
    for (const n of [-1, 256, 1.1, NaN, Infinity]) expect(match(n)).toEqual([]);
    const practice = (v: number) => matchCatalogSubcommands("S2C", 107, "practice-slot-low-nibble", v);
    const ordinary = (v: number) => matchCatalogSubcommands("S2C", 107, "normal-chat-slot-low-bit", v);
    expect(practice(0).map(e => e.operator)).toEqual(["eq"]);
    for (const n of [1, 2, 15]) expect(practice(n).map(e => e.operator)).toEqual(["gte"]);
    expect(practice(16)).toEqual([]);
    expect(ordinary(0).map(e => e.value)).toEqual([0]);
    expect(ordinary(1).map(e => e.value)).toEqual([1]);
    expect(ordinary(2)).toEqual([]);
    expect(practice(0)[0]!.selectorId).not.toBe(ordinary(0)[0]!.selectorId);
    const bombTail = (v: number) => matchCatalogSubcommands("C2S", 109, "bomb-trailing-u16-server-branch", v);
    expect(bombTail(0).map(e => e.operator)).toEqual(["eq"]);
    for (const n of [1, 300, 65535]) expect(bombTail(n).map(e => e.operator)).toEqual(["gte"]);
    expect(bombTail(65536)).toEqual([]);
    const npcEvent = (v: number) => matchCatalogSubcommands("C2S", 117, "game-npc-event-u16-after-object", v);
    for (const n of [0, 1, 2, 8, 9, 10]) expect(npcEvent(n)).toHaveLength(1);
    // Not documented does not mean invalid or absent from the client protocol.
    for (const n of [3, 4, 5, 6, 7, 65535, 65536]) expect(npcEvent(n)).toEqual([]);
    const bombStatus = (v: number) => matchCatalogSubcommands("S2C", 137, "bomb-entry-status", v);
    expect(bombStatus(0).map(e => e.value)).toEqual([0]);
    expect(bombStatus(1).map(e => e.value)).toEqual([1]);
    for (const n of [2, 255]) expect(bombStatus(n).map(e => e.operator)).toEqual(["gte"]);
    expect(bombStatus(256)).toEqual([]);
    const component = (n: number) => matchCatalogSubcommands("S2C", 149, "game-component-type-u16", n);
    const stageClear = (n: number) => matchCatalogSubcommands("S2C", 149, "stage-clear-object-state-byte-peek", n);
    expect(component(4)).toHaveLength(1);
    expect(component(14)).toHaveLength(1);
    expect(component(5)).toEqual([]);
    for (const n of [0, 1, 2, 3, 4, 8, 9, 10]) expect(stageClear(n)).toHaveLength(1);
    for (const n of [5, 6, 7, 11, 255, 256]) expect(stageClear(n)).toEqual([]);
    const rabbit4 = matchCatalogSubcommands("S2C", 149, "rabbit-script-subop", 4);
    expect(rabbit4).toHaveLength(1);
    expect(new Set([component(4)[0]!.selectorId, stageClear(4)[0]!.selectorId, rabbit4[0]!.selectorId]).size).toBe(3);
    expect(matchCatalogSubcommands("S2C", 149, "rabbit-script-subop", 1)).toHaveLength(1);
    expect(matchCatalogSubcommands("S2C", 149, "rabbit-script-subop", 65536)).toEqual([]);
    expect(matchCatalogSubcommands("S2C", 183, "timebomb-server-subop-le32", 3)).toHaveLength(1);
    expect(matchCatalogSubcommands("S2C", 183, "timebomb-server-subop-le32", 0x100000000)).toEqual([]);
    expect(matchCatalogSubcommands("S2C", 126, "exchange-status", 14)).toEqual([]);
    expect(matchCatalogSubcommands("S2C", 127, "exchange-status", 14)).toHaveLength(1);
    expect(ServerExchangeAction).toEqual({ RESET: 0, CANCEL_LOCK: 1, CONFIRM: 2, SUBMIT_OFFER: 3, ERROR_NOTICE: 255 });
  });

  test("returned indexed data and nested evidence cannot be mutated", () => {
    expect(Object.isFrozen(opcodeCatalog)).toBe(true);
    expect(Object.isFrozen(opcodeCatalog.c2s)).toBe(true);
    const entries = getCatalogSubcommands("C2S", 100);
    expect(Object.isFrozen(entries)).toBe(true);
    expect(Object.isFrozen(entries[0])).toBe(true);
    expect(Object.isFrozen(entries[0]!.evidence)).toBe(true);
  });
});
