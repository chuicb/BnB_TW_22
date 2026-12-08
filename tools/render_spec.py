#!/usr/bin/env python3
"""Assemble docs/BnB_TW_22_協定規格書.md from hand-verified chapters + protocol/opcodes.json."""
from __future__ import annotations

import json
import os
import re
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def norm_arg(a: str) -> str:
    if a is None:
        return "?"
    s = str(a)
    s = re.sub(r"&pkt\[frame[+-]?\d*\]", "&local", s)
    s = re.sub(r"\[pkt\[frame[+-]?\d*\]\]", "[local]", s)
    s = re.sub(r"var\(frame[+-]\d+\)", "local", s)
    s = re.sub(r"\[stage_this\+\d+\]", "[stage+off]", s)
    s = s.replace("[*u32(dword_929A7C)+64032]", "localSlot")
    s = s.replace("[*u32(dword_929A74)+368]", "[g+368]")
    s = s.replace("[*u32(dword_974D8C)+24]", "pingCounter")
    s = s.replace("*u8(byte_96EDC4)", "keyState")
    return s


def fmt_c2s_fields(fields: list) -> str:
    if not fields:
        return "（空負載，僅 opcode）"
    parts = []
    depth = 0
    for f in fields:
        t = f["type"]
        args = [norm_arg(x) for x in f.get("args", [])]
        conds = f.get("conds") or []
        cs = f" `if {', '.join(conds)}`" if conds else ""
        if t == "loop_begin":
            parts.append("**⟳ 迴圈開始**" + cs)
            depth += 1
            continue
        if t == "loop_end":
            depth = max(0, depth - 1)
            parts.append("**⟲ 迴圈結束**")
            continue
        indent = "↳ " if depth else ""
        if t in ("w_u8", "w_u16", "w_u32", "w_u64"):
            val = args[0] if args else "?"
            if re.match(r"^(0x[0-9A-Fa-f]+|\d+)$", val):
                parts.append(f"{indent}`{t[2:]}`(**{val}**){cs}")
            else:
                parts.append(f"{indent}`{t[2:]}`({val}){cs}")
        elif t == "w_raw":
            n = args[1] if len(args) > 1 else "?"
            if isinstance(n, str) and n.startswith("0x"):
                n = str(int(n, 16))
            elif n == "local":
                n = "len"
            parts.append(f"{indent}`raw[{n}]`{cs}")
        elif t == "w_str":
            parts.append(f"{indent}`str`{cs}")
        elif t == "w_encstr":
            seed = args[1] if len(args) > 1 else "?"
            parts.append(f"{indent}`encstr(seed={seed})`{cs}")
        elif t == "w_ss":
            parts.append(f"{indent}`smartstream`{cs}")
        elif t.startswith("at_"):
            parts.append(f"{indent}`{t}`({', '.join(args)}){cs}")
        else:
            parts.append(f"{indent}`{t}`({', '.join(args)}){cs}")
    return " → ".join(parts)


def c2s_variant_key(fields: list) -> str:
    # Key ignoring local stack buffer names, so identical wire layouts collapse into one row
    out = []
    for f in fields:
        t = f["type"]
        args = [norm_arg(x) for x in f.get("args", [])]
        if t in ("w_str", "w_raw", "w_ss"):
            args = args[1:] if t == "w_raw" else []
        out.append((t, tuple(args), tuple(f.get("conds") or [])))
    return json.dumps(out, ensure_ascii=False)


def fmt_s2c_fields(fields: list) -> str:
    if not fields:
        return "（空負載，僅 u16 opcode）"
    parts = []
    for f in fields:
        t = f["type"]
        det = f.get("detail", "")
        conds = f.get("conds") or []
        if t == "raw" and det:
            m = re.search(r"'(\d+)'\]\s*$", det)
            if m:
                t = f"raw[{m.group(1)}]"
        note = ""
        if det.startswith(" -> this"):
            note = " `" + re.sub(r"this(0x[0-9a-fA-F]+)", r"this+\1", det[5:]) + "`"
        cs = f" `if {' && '.join(conds)}`" if conds else ""
        parts.append(f"`{t}`{note}{cs}")
    return " → ".join(parts)


def s2c_variant_key(fields: list) -> str:
    out = []
    for f in fields:
        t = f["type"]
        det = f.get("detail", "")
        if t == "raw" and det:
            m = re.search(r"'(\d+)'\]\s*$", det)
            if m:
                t = f"raw[{m.group(1)}]"
        member = det if det.startswith(" -> this") else ""
        out.append((t, member, tuple(f.get("conds") or [])))
    return json.dumps(out, ensure_ascii=False)


def short_stage(s: str) -> str:
    return s.replace("Stage", "").replace("_TCP", "").replace("Dialog_0x", "Dlg:")


def render(db: dict) -> str:
    ops = db["opcodes"]
    active = sorted(int(k) for k in ops.keys())
    lines = []

    # Chapter 8: C->S
    lines.append("## 8. C→S（客戶端 → 伺服器）完整封包目錄\n")
    lines.append(
        "> 以下由 `protocol/opcodes.json` 自動渲染。除特別標明 `UDP` 或 `Connect` 外，"
        "皆為 **TCP Normal Mode 2**（欄位已含 Mode 2 純量 XOR；整段再經 `ctr` 滾動 XOR 與 CRC-8）。\n"
        "> 僅因區域變數棧位址不同而產生的重複變體已自動合併；`local` 表示客戶端區域變數（如輸入框文字、計算結果）。\n"
    )
    c2s_ops = [op for op in active if ops[str(op)]["c2s"]]

    # Summary table
    lines.append("### 8.1 C→S 總覽表\n")
    lines.append("| Op (Dec) | Hex | 傳輸 | 名稱 / 說明 | 發送點數 | 主要欄位（第一變體） |")
    lines.append("|---:|---:|---|---|---:|---|")
    for op in c2s_ops:
        entries = ops[str(op)]["c2s"]
        protos = "/".join(e["proto"] for e in entries)
        names = "; ".join(dict.fromkeys(f"[{e['proto']}] {e['name']}" + (f"：{e['desc']}" if e["desc"] else "") for e in entries))
        nsites = sum(e.get("site_count", 0) for e in entries)
        vlay = next((e["verified_layout"] for e in entries if e.get("verified_layout")), None)
        if vlay is not None:
            first_f = ", ".join(f"`{x}`" for x in vlay["fields"][:4]) or "（空負載，僅 opcode）"
        else:
            first_f = fmt_c2s_fields(entries[0]["variants"][0]["fields"]) if entries[0]["variants"] else "?"
        if len(first_f) > 110:
            first_f = first_f[:107] + "…"
        names = names.replace("|", r"\|")
        first_f = first_f.replace("|", r"\|")
        lines.append(f"| {op} | `0x{op:02X}` | {protos} | {names} | {nsites} | {first_f} |")
    lines.append("")

    # Detail sections
    lines.append("### 8.2 C→S 逐封包欄位明細\n")
    for op in c2s_ops:
        obj = ops[str(op)]
        lines.append(f"#### C→S {op} (`0x{op:02X}`)\n")
        for e in obj["c2s"]:
            mode_txt = "plain BE" if e["proto"] == "UDP" else ("Mode 2" if e.get("default_mode") == 2 else "依變體")
            lines.append(f"- **協定／名稱**：`{e['proto']}` · **{e['name']}**（{mode_txt}，共 {e['site_count']} 個發送點）")
            if e["desc"]:
                lines.append(f"- **說明**：{e['desc']}")
            if e.get("owner_classes"):
                lines.append(f"- **RTTI 類別歸屬**：{', '.join('`' + c + '`' for c in e['owner_classes'])}")
            if e.get("verified_layout"):
                vl = e["verified_layout"]
                # A layout may omit `func` when the receiver could not be located in the dump.
                if vl.get("func"):
                    lines.append(f"- **人工審計線路版面（TW，`{vl['func']}`）**：")
                else:
                    lines.append("- **人工審計線路版面（TW，接收者未在本次 dump 中定位）**：")
                lines.append("  ```text\n  " + ("\n  ".join(vl["fields"]) if vl["fields"] else "(empty payload)") + "\n  ```")
                if vl.get("note"):
                    lines.append(f"  - 備註：{vl['note']}")
            merged = {}
            for v in e["variants"]:
                k = c2s_variant_key(v["fields"])
                if k not in merged:
                    merged[k] = {"rep": v, "callers": [], "sites": [], "modes": set()}
                for c in v.get("callers", []):
                    if c not in merged[k]["callers"]:
                        merged[k]["callers"].append(c)
                for st in v.get("sites", []):
                    if st not in merged[k]["sites"]:
                        merged[k]["sites"].append(st)
                merged[k]["modes"].update(v.get("modes", []))
            for i, mv in enumerate(merged.values(), 1):
                rep = mv["rep"]
                modes = sorted(mv["modes"])
                mtxt = f"Modes={modes}" if modes and modes != [2] else ""
                lines.append(f"- **變體 {i}** {mtxt}：{fmt_c2s_fields(rep['fields'])}")
                cl = ", ".join(f"`{c}`" for c in mv["callers"][:6])
                if len(mv["callers"]) > 6:
                    cl += f" 等 {len(mv['callers'])} 處"
                lines.append(f"  - 呼叫者：{cl}")
        if obj.get("csys_hints"):
            hs = "；".join(f"`{h['key']}`（{h['text'][:24]}）" for h in obj["csys_hints"][:4])
            lines.append(f"- **系統字串線索**：{hs}")
        lines.append("")

    # Dynamic C2S
    dyn = db.get("dynamic_c2s", [])
    if dyn:
        lines.append("### 8.3 動態 Opcode 發送點（`op` 於執行期決定）\n")
        lines.append("| 函式位址 | 函式簽名 | opcode 運算式 | 寫入數 | 已發送 |")
        lines.append("|---|---|---|---:|---|")
        for d in dyn:
            lines.append(f"| `{d['func']}` | `{d['sig']}` | `{d['op_expr']}` | {d['writes']} | {d['sent']} |")
        lines.append("\n---\n")

    # Chapter 9: S->C
    lines.append("## 9. S→C（伺服器 → 客戶端）完整封包目錄\n")
    lines.append(
        "> `stages` 欄位列出在自身的 `OnPacket` switch 中**直接處理**該 opcode 的 Stage（未列出者代表走父類別 fallback 至 `CStage` 或不被當前 Stage 處理）。\n"
        "> `Dlg:XXXX` 代表由 `CStage::LABEL_14` 全域對話框分派器處理；`TemplatePacket` 代表由 `CPacketCreatorImpl` 模板工廠反序列化。\n"
    )
    s2c_ops = [op for op in active if ops[str(op)]["s2c"]]

    lines.append("### 9.1 S→C 總覽表\n")
    lines.append("| Op (Dec) | Hex | 名稱 / 說明 | 處理 Stage / 對話框 | 主要欄位（最完整變體摘要） |")
    lines.append("|---:|---:|---|---|---|")
    for op in s2c_ops:
        entries = ops[str(op)]["s2c"]
        tcp_entries = [e for e in entries if e["proto"] == "TCP"]
        udp_entries = [e for e in entries if e["proto"] == "UDP"]
        show = tcp_entries or udp_entries
        e = show[0]
        proto_tag = "TCP" if tcp_entries else "UDP"
        name = e["name"] + (f"：{e['desc']}" if e["desc"] else "")
        stg_set = []
        for ee in show:
            for s in ee.get("stages", []):
                if s not in stg_set:
                    stg_set.append(s)
            for v in ee["variants"]:
                for s in v.get("stages", []):
                    if short_stage(s) not in stg_set and "Dialog" in s or ("Template" in s and short_stage(s) not in stg_set):
                        stg_set.append(short_stage(s))
        stgs = ", ".join(short_stage(s) for s in stg_set[:6]) or "CStage(fallback)"
        if e.get("verified_layout") is not None:
            first_f = ", ".join(f"`{x}`" for x in e["verified_layout"]["fields"][:3]) or "（空負載，僅 u16 opcode）"
        else:
            first_f = fmt_s2c_fields(e["variants"][0]["fields"]) if e["variants"] else "?"
        if len(first_f) > 100:
            first_f = first_f[:97] + "…"
        name = name.replace("|", r"\|")
        first_f = first_f.replace("|", r"\|")
        lines.append(f"| {op} | `0x{op:02X}` | [{proto_tag}] {name} | {stgs} | {first_f} |")
    lines.append("")

    lines.append("### 9.2 S→C 逐封包欄位明細\n")
    for op in s2c_ops:
        obj = ops[str(op)]
        lines.append(f"#### S→C {op} (`0x{op:02X}`)\n")
        for e in obj["s2c"]:
            lines.append(f"- **協定／名稱**：`{e['proto']}` · **{e['name']}**")
            if e["desc"]:
                lines.append(f"- **說明**：{e['desc']}")
            if e.get("stages"):
                lines.append(f"- **直接處理 Stage**：{', '.join('`' + s + '`' for s in e['stages'])}")
            if obj.get("s2c_handler_classes"):
                lines.append(f"- **處理函式所屬類別**：{', '.join('`' + c + '`' for c in obj['s2c_handler_classes'])}")
            if e.get("verified_layout"):
                vl = e["verified_layout"]
                lines.append(f"- **人工審計線路版面（TW，`{vl['func']}`）**：")
                lines.append("  ```text\n  " + ("\n  ".join(vl["fields"]) if vl["fields"] else "(empty payload)") + "\n  ```")
                if vl.get("note"):
                    lines.append(f"  - 備註：{vl['note']}")
            merged = {}
            for v in e["variants"]:
                k = s2c_variant_key(v["fields"])
                if k not in merged:
                    merged[k] = {"rep": v, "origins": []}
                for s in v.get("stages", []):
                    if s not in merged[k]["origins"]:
                        merged[k]["origins"].append(s)
            for i, mv in enumerate(merged.values(), 1):
                rep = mv["rep"]
                origins = ", ".join(short_stage(s) for s in mv["origins"][:5])
                lines.append(f"- **變體 {i}**（{len(rep['fields'])} 個讀取點；來源：{origins}）：")
                if op == 70 and len(rep["fields"]) > 20:
                    lines.append("")
                    lines.append("  | # | 型別 | 目的結構體成員 | PC | 條件 |")
                    lines.append("  |---:|---|---|---|---|")
                    for f in rep["fields"]:
                        det = ("`" + re.sub(r"this(0x[0-9a-fA-F]+)", r"this+\1", f.get("detail", "")[4:]) + "`") if f.get("detail", "").startswith(" -> ") else (f.get("detail") or "—")
                        cs = " && ".join(f.get("conds") or []) or "—"
                        lines.append(f"  | {f['idx']} | `{f['type']}` | {det or '—'} | `{f['pc']}` | `{cs}` |")
                    lines.append("")
                else:
                    fl = fmt_s2c_fields(rep["fields"])
                    lines.append(f"  {fl}")
        if obj.get("csys_hints"):
            hs = "；".join(f"`{h['key']}`（{h['text'][:30]}）" for h in obj["csys_hints"][:5] if h["key"])
            if hs:
                lines.append(f"- **系統字串線索**：{hs}")
        lines.append("")

    return "\n".join(lines)


def build_full(db: dict, intro: str, outro: str) -> str:
    """Assemble the complete document exactly as it should be written to disk."""
    toc = (
        "## 目錄\n\n"
        "1. [架構總覽與連線生命週期](#1-架構總覽與連線生命週期)\n"
        "2. [TCP 線路層：封包標頭、Check Byte 與四種模式](#2-tcp-線路層封包標頭check-byte-與四種模式-已驗證)\n"
        "3. [資料型別、位元組序與密碼學原語](#3-資料型別位元組序與密碼學原語-已驗證)\n"
        "4. [COSmartStream 與 ssi1 資源容器](#4-cosmartstream-與-ssi1-資源容器-已驗證)\n"
        "5. [UDP 子協定（MTUDP / CUDPPeerMan）](#5-udp-子協定mtudp--cudppeerman-已驗證)\n"
        "6. [握手、登入與分流逐封包詳解](#6-握手登入與分流逐封包詳解-已驗證)\n"
        "7. [台版地區與功能開關對封包的影響](#7-台版地區與功能開關對封包的影響-已驗證)\n"
        "8. [C→S 完整封包目錄](#8-cs客戶端--伺服器完整封包目錄)\n"
        "9. [S→C 完整封包目錄](#9-sc伺服器--客戶端完整封包目錄)\n"
        "10. [重要複合結構深入解析](#10-重要複合結構深入解析)\n"
        "11. [參考實作使用指南與驗證結果](#11-參考實作使用指南與驗證結果)\n"
        "12. [已知限制、動態 Opcode 與後續建議](#12-已知限制動態-opcode-與後續建議)\n\n---\n\n"
    )
    # insert TOC after credibility table (before ## 1.)
    idx = intro.index("## 1. 架構總覽")
    full = intro[:idx] + toc + intro[idx:] + "\n---\n\n" + render(db) + "\n" + outro
    return "\n".join(line.rstrip() for line in full.splitlines()) + "\n"


def main() -> None:
    with open(os.path.join(ROOT, "protocol", "opcodes.json"), encoding="utf-8") as fp:
        db = json.load(fp)
    with open(os.path.join(ROOT, "tools", "spec_intro.md"), encoding="utf-8") as fp:
        intro = fp.read()
    with open(os.path.join(ROOT, "tools", "spec_outro.md"), encoding="utf-8") as fp:
        outro = fp.read()
    full = build_full(db, intro, outro)
    os.makedirs(os.path.join(ROOT, "docs"), exist_ok=True)
    out_path = os.path.join(ROOT, "docs", "BnB_TW_22_協定規格書.md")
    with open(out_path, "w", encoding="utf-8") as fp:
        fp.write(full)
    print(f"Wrote {out_path}: {len(full):,} chars, {full.count(chr(10)):,} lines")


if __name__ == "__main__":
    main()
