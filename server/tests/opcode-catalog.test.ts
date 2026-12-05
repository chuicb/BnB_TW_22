import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, test } from "bun:test";
import catalog from "../src/protocol/opcode-catalog.json";
import {
  CA_EXE_C2S_OPCODES,
  CA_EXE_S2C_OPCODES,
  MTUDP_OPCODE_CATALOG,
  SERVER_COMPAT_C2S_OPCODES,
} from "../src/protocol/opcodes.ts";

const root = resolve(import.meta.dir, "../..");
const linesByFile = new Map<string, string[]>();
function sourceLine(reference: string): string {
  const match = /^(server\/src\/.+\.ts):(\d+)$/.exec(reference);
  if (!match) throw new Error(`Invalid source reference: ${reference}`);
  const file = match[1]!;
  let lines = linesByFile.get(file);
  if (!lines) {
    lines = readFileSync(resolve(root, file), "utf8").split("\n");
    linesByFile.set(file, lines);
  }
  const line = lines[Number(match[2]) - 1];
  if (line === undefined) throw new Error(`Stale source reference: ${reference}`);
  return line;
}

describe("traceable opcode catalog", () => {
  test("enumerates the complete union without duplicates and keeps directions separate", () => {
    for (const list of [catalog.c2s, catalog.s2c, catalog.udpP2p, catalog.udpServerProbe]) {
      expect(new Set(list.map(e => e.opcode)).size).toBe(list.length);
      expect(list.map(e => e.opcode)).toEqual([...list.map(e => e.opcode)].sort((a, b) => a - b));
      expect(list.every(e => e.name.length > 0 && e.key.length > 0)).toBe(true);
    }
    expect(catalog.c2s.filter(e => e.inRegistry).map(e => e.opcode)).toEqual([...CA_EXE_C2S_OPCODES]);
    expect(catalog.c2s.filter(e => e.inCompatList).map(e => e.opcode)).toEqual([...SERVER_COMPAT_C2S_OPCODES]);
    expect(catalog.s2c.filter(e => e.inRegistry).map(e => e.opcode)).toEqual([...CA_EXE_S2C_OPCODES]);
    expect(catalog.udpP2p.map(e => e.opcode)).toEqual(MTUDP_OPCODE_CATALOG.map(e => e.udpOp));
    expect(catalog.udpServerProbe.map(e => e.opcode)).toEqual([2, 5]);
    expect(catalog.udpServerProbe[0]!.namespace).not.toBe(catalog.udpP2p[2]!.namespace);
    expect(catalog.c2s).toHaveLength(187);
    expect(catalog.s2c).toHaveLength(245);
  });

  test("preserves documented disagreements instead of silently resolving them", () => {
    expect(catalog.s2c.filter(e => e.inSpec && !e.inRegistry).map(e => e.opcode)).toEqual([1, 53, 266]);
    expect(catalog.s2c.filter(e => e.inRegistry && !e.inSpec).map(e => e.opcode)).toEqual([55, 131, 287]);
    const c32 = catalog.c2s.find(e => e.opcode === 32)!;
    expect(c32.name).toContain("CEKeyDlg");
    expect(c32.knownDisagreement).toContain("尚非 EKey");
    expect(catalog.c2s.find(e => e.opcode === 117)!.serverCases).toHaveLength(2);
    expect(catalog.c2s.find(e => e.opcode === 6)!.clientAudit!.server).toContain("提示比對失敗仍查詢帳號");
    expect(catalog.c2s.find(e => e.opcode === 6)!.clientAudit!.server).toContain("作頻道選擇提示");
    expect(catalog.c2s.find(e => e.opcode === 104)!.knownDisagreement).toContain("停用");
    expect(catalog.c2s.find(e => e.opcode === 337)!.knownDisagreement).toContain("vipFlag");
    expect(catalog.c2s.find(e => e.opcode === 21)!.clientAudit!.server).toContain("仍未充分檢查");
    expect(catalog.c2s.find(e => e.opcode === 153)!.knownDisagreement).toContain("未充分驗證");
    expect(catalog.s2c.find(e => e.opcode === 153)!.knownDisagreement ?? "").not.toContain("未充分驗證");
    expect(catalog.c2s.find(e => e.opcode === 8)!.clientAudit!.wire).toContain("Crash_CA.dmp");
    expect(catalog.c2s.find(e => e.opcode === 10)!.clientAudit!.server).toContain("不一致");
    expect(catalog.c2s.find(e => e.opcode === 12)!.clientAudit!.wire).toContain("5 個 str、2 個 u32");
    expect(catalog.c2s.find(e => e.opcode === 34)!.clientAudit!.server).toContain("不一致");
    expect(catalog.c2s.find(e => e.opcode === 38)!.clientAudit!.server).toContain("不驗證");
    expect(catalog.s2c.find(e => e.opcode === 243)!.knownDisagreement).toContain("日期");
    expect(catalog.c2s.find(e => e.opcode === 108)!.clientAudit!.wire).toContain("虛擬方法");
    expect(catalog.s2c.find(e => e.opcode === 107)!.knownDisagreement).toContain("練習");
    expect(catalog.c2s.find(e => e.opcode === 109)!.clientAudit!.wire).toContain("300");
    expect(catalog.c2s.find(e => e.opcode === 114)!.clientAudit!.wire).toContain("2 個 u8");
    expect(catalog.c2s.find(e => e.opcode === 114)!.knownDisagreement).toContain("結算");
    expect(catalog.c2s.find(e => e.opcode === 116)!.knownDisagreement).toContain("次序相反");
    expect(catalog.c2s.find(e => e.opcode === 117)!.clientAudit!.wire).toContain("8/9/10");
    expect(catalog.s2c.find(e => e.opcode === 150)!.knownDisagreement).toContain("逐筆 2 個 u8");
    expect(catalog.s2c.find(e => e.opcode === 137)!.knownDisagreement).toContain("才讀 u32");
    expect(catalog.s2c.find(e => e.opcode === 149)!.knownDisagreement).toContain("兔子分支");
    expect(catalog.notice).toContain("not verified");
  });

  test("spot-checked client evidence still contains the referenced packet constructors", () => {
    const client = readFileSync(resolve(root, "CA.exe.c"), "utf8");
    const body = (name: string, next: string) => {
      const start = client.indexOf(name);
      expect(start).toBeGreaterThanOrEqual(0);
      const end = client.indexOf(next, start + name.length);
      expect(end).toBeGreaterThan(start);
      return client.slice(start, end);
    };
    const login = body("void __thiscall sub_5D8BD8(", "//----- (005D8E12)");
    expect(login).toContain("possible_ctor_or_dtor_2(v17, 2, 2u)");
    const ekey = body("void __thiscall sub_55FB0B(", "//----- (0055");
    expect(ekey).toContain("possible_ctor_or_dtor_2(v10, 32)");
    const ekeyLogin = body("void __thiscall sub_561394(", "//----- (00561689)");
    expect(ekeyLogin).toContain("possible_ctor_or_dtor_1(v16, 33, 2u)");
    const realName = body("void __thiscall sub_493A3F(", "//----- (0049");
    expect(realName).toContain("n47 = 47");
    expect(realName).toContain("CSendPacket::sub_6956C0(v15, (int)v19)");
    expect(realName).toContain("CSendPacket::sub_6956C0(v15, (int)v20)");
  });

  test("every reviewed client callsite retains its marked source range and evidence anchors", () => {
    const clientLines = readFileSync(resolve(root, "CA.exe.c"), "utf8").split("\n");
    const reviewed = catalog.c2s.filter(entry => entry.clientAudit !== null);
    expect(reviewed.map(entry => entry.opcode)).toEqual([0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 20, 21, 27, 28, 29, 31, 32, 33, 34, 35, 36, 37, 38, 40, 44, 46, 47, 72, 100, 108, 109, 114, 115, 116, 117, 297, 298, 299, 300, 301]);
    for (const entry of reviewed) {
      const audit = entry.clientAudit!;
      expect(entry.nameBasis).toBe("client-decompiled-partial");
      expect(audit.scope).toBe("selected-client-callsites-only");
      expect(audit.wire.length).toBeGreaterThan(0);
      expect(audit.server.length).toBeGreaterThan(0);
      for (const source of audit.sources) {
        expect(source.path).toBe("CA.exe.c");
        expect(clientLines[source.startLine - 1]).toContain(source.address.slice(2));
        const text = clientLines.slice(source.startLine - 1, source.endLine).join("\n");
        for (const anchor of source.anchors) expect(text).toContain(anchor);
      }
    }
  });

  test("subcommand entries retain direction, selector, distinct values and source evidence", () => {
    const entries = catalog.subcommands;
    expect(entries).toHaveLength(140);
    const keys = entries.map(e => `${e.direction}:${e.opcode}:${e.selector}:${e.operator}:${e.value}`);
    expect(new Set(keys).size).toBe(keys.length);
    const values = (direction: string, opcode: number) =>
      entries.filter(e => e.direction === direction && e.opcode === opcode).map(e => e.value).sort((a, b) => a - b);
    expect(values("S2C", 107)).toEqual([0, 0, 1, 1]);
    expect(values("C2S", 109)).toEqual([0, 1]);
    expect(values("S2C", 137)).toEqual([0, 1, 2]);
    expect(values("C2S", 113)).toEqual(Array.from({length: 16}, (_, i) => i));
    expect(values("S2C", 144)).toEqual(Array.from({length: 16}, (_, i) => i));
    expect(values("C2S", 117)).toEqual([0, 1, 2, 8, 9, 10]);
    expect(entries.find(e => e.direction === "C2S" && e.opcode === 117 && e.value === 2)!.selectorId).toBe("game-npc-event-u16-after-object");
    expect(entries.find(e => e.direction === "C2S" && e.opcode === 117 && e.value === 0)!.observation).toContain("暫不處理");
    expect(values("C2S", 118)).toEqual([1, 2, 3, 4]);
    expect(values("C2S", 119)).toEqual([0, 1, 2, 3, 4]);
    expect(values("C2S", 146)).toEqual([1, 2, 3, 4, 5, 6]);
    expect(values("C2S", 273)).toEqual([0, 1, 2, 4]);
    const s149 = (selector: string) => entries.filter(e => e.direction === "S2C" && e.opcode === 149 && e.selectorId === selector).map(e => e.value).sort((a,b) => a-b);
    expect(s149("game-component-type-u16")).toEqual([4, 14]);
    expect(s149("rabbit-script-subop")).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(s149("stage-clear-object-state-byte-peek")).toEqual([0, 1, 2, 3, 4, 8, 9, 10]);
    expect(values("C2S", 100)).toEqual([0, 1, 2, 3, 5, 255]);
    expect(values("C2S", 298)).toEqual([0, 1]);
    expect(values("S2C", 126)).toEqual(Array.from({length: 18}, (_, i) => i + 1));
    expect(values("S2C", 127)).toEqual(Array.from({length: 18}, (_, i) => i + 1));
    expect(values("S2C", 242)).toEqual([10, 11, 12, 13, 14, 17]);
    expect(values("S2C", 243)).toEqual([15]);
    expect(entries.find(e => e.direction === "C2S" && e.opcode === 100 && e.value === 5)!.observation).toContain("未專門處理");
    expect(entries.find(e => e.direction === "S2C" && e.opcode === 243 && e.value === 15)!.observation).toContain("u8 count");
    expect(entries.find(e => e.direction === "S2C" && e.opcode === 127 && e.value === 14)!.observation).toContain("重複扣稅");
    expect(entries.find(e => e.direction === "C2S" && e.opcode === 72 && e.value === 2)!.operator).toBe("gte");
    expect(entries.find(e => e.direction === "C2S" && e.opcode === 113 && e.value === 5)!.observation).toContain("不可視為對稱");
    expect(entries.find(e => e.direction === "C2S" && e.opcode === 146 && e.value === 5)!.observation).toContain("兩者不同");
    for (const e of entries) {
      const parent = e.direction === "C2S" ? catalog.c2s : catalog.s2c;
      expect(parent.some(p => p.opcode === e.opcode)).toBe(true);
      expect(e.name.length).toBeGreaterThan(0);
      expect(e.evidence.length).toBeGreaterThan(0);
      for (const ref of e.evidence) {
        let lines = linesByFile.get(ref.path);
        if (!lines) {
          lines = readFileSync(resolve(root, ref.path), "utf8").split("\n");
          linesByFile.set(ref.path, lines);
        }
        expect(ref.startLine).toBeGreaterThan(0);
        expect(ref.endLine).toBeGreaterThanOrEqual(ref.startLine);
        expect(ref.endLine).toBeLessThanOrEqual(lines.length);
        if (ref.path === "CA.exe.c") expect(lines[ref.startLine - 1]).toContain(ref.scope);
        const block = lines.slice(ref.startLine - 1, ref.endLine).join("\n");
        for (const anchor of ref.anchors) expect(block).toContain(anchor);
      }
    }
  });

  test("static handler, builder and literal-writer references still point to the named code", () => {
    for (const entry of catalog.c2s) {
      for (const ref of entry.serverCases) {
        expect(sourceLine(ref)).toMatch(new RegExp(`\\bcase ${entry.opcode}:`));
      }
    }
    for (const entry of catalog.s2c) {
      for (const ref of entry.serverLiteralWriters) {
        expect(sourceLine(ref)).toMatch(new RegExp(`new PacketWriter\\(\\s*${entry.opcode}\\s*[,)]`));
      }
      for (const builder of entry.serverBuilders) {
        expect(sourceLine(builder.source)).toContain(`function ${builder.name}(`);
      }
    }
  });
});
