#!/usr/bin/env python3
"""
BnB TW — Wire Frame / PCAP / Log Inspector (stdlib only)
========================================================
Decodes CA.exe wire frames using bnb_codec + protocol/opcodes.json + bnb_resources.

Examples:
  # Decode hex frame(s) (S->C post-Stage-A Normal mode 3)
  python3 server/bnb_inspect.py --hex "eb0096ca..." --dir s2c --mode 3 --key-a 0x5c

  # Decode a Wireshark/tcpdump capture (.pcap or .pcapng), incl. TCP reassembly & UDP
  python3 server/bnb_inspect.py capture.pcap --port 8510 --resync

  # Decode Frida / x64dbg hex logs from stdin
  cat frida.log | python3 server/bnb_inspect.py --dir c2s --mode 2

  # Machine-readable JSON output
  python3 server/bnb_inspect.py capture.pcap --json > decoded.json
"""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import os
import re
import socket
import struct
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bnb_codec as bc
import bnb_resources as br

REPO_ROOT = br.REPO_ROOT


# ===========================================================================
# 1. Payload field decoding (verified specials + opcodes.json backtracking)
# ===========================================================================

_COND_RE = re.compile(r"f#(\d+)\([^)]*\)\s*(==|!=|<=|>=|<|>)\s*(.+)")
# consolidate.clean_conds now emits `not(<pred>)` for the false edge of a branch instead of
# dropping the `!`. Recognise it here, or every negated read would be evaluated backwards.
_NEG_RE = re.compile(r"^\s*not\((.*)\)\s*$")


def _parse_int(tok: str) -> Optional[int]:
    tok = tok.strip().rstrip(")")
    if re.fullmatch(r"0x[0-9A-Fa-f]+", tok):
        return int(tok, 16)
    if re.fullmatch(r"-?\d+", tok):
        return int(tok)
    return None


def _eval_cond(expr: str, values: Dict[int, Any]) -> Optional[bool]:
    """Return True/False if decidable, None if RHS references runtime client memory."""
    neg = _NEG_RE.match(expr)
    if neg:
        inner = _eval_cond(neg.group(1), values)
        return None if inner is None else (not inner)
    m = _COND_RE.search(expr)
    if not m:
        return None
    ref = int(m.group(1))
    op_s = m.group(2)
    rhs_s = m.group(3).strip()
    if ref not in values:
        return None
    lhs = values[ref]
    if isinstance(lhs, (bytes, str)):
        return None
    rhs = _parse_int(rhs_s)
    if rhs is None:
        # e.g. [*u32(dword_929A7C)+64032] (localSlot) -> unknown at rest
        if rhs_s in ("0", "1"):
            rhs = int(rhs_s)
        else:
            return None
    if op_s == "==":
        return lhs == rhs
    if op_s == "!=":
        return lhs != rhs
    if op_s == "<":
        return lhs < rhs
    if op_s == ">":
        return lhs > rhs
    if op_s == "<=":
        return lhs <= rhs
    if op_s == ">=":
        return lhs >= rhs
    return None


def _identify_smartstream(op: int, payload: bytes) -> Optional[str]:
    try:
        if op == 2:
            d = br.decode_csysstr(payload)
            return f"csysstr ({len(d)} strings)"
        if op == 1:
            d = br.decode_multisvr(payload)
            return f"multisvr ({len(d['groups'])} groups, {len(d['servers'])} servers: {d['servers']})"
        if op == 53:
            d = br.decode_filterstr(payload)
            return f"filterstr ({len(d)} banned words)"
        if op in (10, 76):
            d = br.decode_channel_list(payload)
            return f"channel2 ({len(d)} channels: {[c['name'] for c in d[:4]]})"
        if op == 200:
            d = br.decode_stringtable(payload)
            return f"stringtable ({len(d)} items)"
        if op == 210:
            d = br.decode_packagemap(payload)
            return f"packagemap ({len(d)} entries)"
        if op == 193:
            n = struct.unpack_from("<H", payload, 0)[0]
            return f"fxstock ({n} shop items)"
        if len(payload) >= 2:
            n = struct.unpack_from("<H", payload, 0)[0]
            if 0 < n < 1000:
                try:
                    st = br.decode_stringtable(payload)
                    return f"stringtable ({len(st)} items)"
                except Exception:
                    pass
    except Exception:
        return None
    return None


class PayloadDecoder:
    def __init__(self, db_path: Optional[str] = None):
        path = db_path or os.path.join(REPO_ROOT, "protocol", "opcodes.json")
        with open(path, "r", encoding="utf-8") as fp:
            self.ops: Dict[str, Any] = json.load(fp).get("opcodes", {})

    def decode(self, op: int, payload: bytes, mode: int, direction: str,
               is_connect: bool = False) -> Dict[str, Any]:
        special = self._decode_special(op, payload, mode, direction, is_connect)
        if special is not None:
            return special
        entry = self.ops.get(str(op), {})
        group_key = "c2s" if direction == "c2s" else "s2c"
        candidates = [e for e in entry.get(group_key, []) if e.get("proto") != "UDP"]
        if mode == 0 and entry.get(group_key):
            udp_c = [e for e in entry[group_key] if e.get("proto") == "UDP"]
            if udp_c:
                candidates = udp_c + candidates
        best = None
        for e in candidates:
            for v in e.get("variants", []):
                res = self._walk_variant(v["fields"], payload, mode)
                if res is None:
                    continue
                rem = len(payload) - res["consumed"]
                score = (rem == 0, -rem)
                if best is None or score > best[0]:
                    best = (score, res, e.get("name", ""))
                    if rem == 0:
                        break
            if best and best[0][0]:
                break
        if best is None:
            # No variant walked to completion: show the longest partial prefix across variants.
            partial_best = None
            for e in candidates:
                for v in e.get("variants", []):
                    res = self._walk_variant(v["fields"], payload, mode)
                    if res is not None and (partial_best is None or res["consumed"] > partial_best[0]["consumed"]):
                        partial_best = (res, e.get("name", f"OP_{op}"))
            if partial_best is not None:
                res, name = partial_best
                res["name"] = name
                res["total"] = len(payload)
                return res
            return {
                "name": (candidates[0]["name"] if candidates else f"OP_{op}"),
                "fields": [], "consumed": 0, "total": len(payload),
                "raw_payload_hex": payload.hex(), "note": "no matching layout in opcodes.json",
            }
        _, res, name = best
        res["name"] = name
        res["total"] = len(payload)
        if res["consumed"] < len(payload):
            res["trailing_hex"] = payload[res["consumed"]:].hex()
        return res

    def _walk_variant(self, fields: List[Dict[str, Any]], payload: bytes, mode: int) -> Optional[Dict[str, Any]]:
        # Backtracking walk so fields gated on unknown runtime conditions (e.g. localSlot) can be skipped/taken.
        memo_fail = set()

        def rec(i: int, pos: int, values: Dict[int, Any], out: List[Dict[str, Any]]) -> Optional[Tuple[int, List[Dict[str, Any]]]]:
            if i >= len(fields):
                return pos, out
            key = (i, pos)
            if key in memo_fail:
                return None
            f = fields[i]
            t = f["type"]
            conds = f.get("conds") or []
            must_skip = False
            unknown_cond = False
            for c in conds:
                ev = _eval_cond(c, values)
                if ev is False:
                    must_skip = True
                    break
                if ev is None:
                    unknown_cond = True
            if must_skip:
                r = rec(i + 1, pos, values, out)
                if r is None:
                    memo_fail.add(key)
                return r

            parsed = self._read_one(f, payload, pos, mode)
            if parsed is None:
                if unknown_cond:
                    r = rec(i + 1, pos, values, out)
                    if r is not None:
                        return r
                memo_fail.add(key)
                return None
            new_pos, item = parsed
            values2 = dict(values)
            values2[f.get("idx", item["idx"])] = item.get("num")
            out2 = out + [item]
            r_take = rec(i + 1, new_pos, values2, out2)
            r_skip = rec(i + 1, pos, values, out) if unknown_cond else None
            r = r_take
            if r_skip is not None and (r_take is None or r_skip[0] > r_take[0]):
                r = r_skip
            if r is None:
                memo_fail.add(key)
            return r

        # Assign synthetic indices for C2S fields (which have no idx)
        norm_fields = []
        for idx, f in enumerate(fields, 1):
            g = dict(f)
            g.setdefault("idx", idx)
            norm_fields.append(g)
        ans = rec(0, 0, {}, [])
        if ans is not None:
            pos, items = ans
            return {"fields": items, "consumed": pos}
        # Truncated packet: decode as much of the prefix as possible and report where it stopped.
        pos, items, values = 0, [], {}
        for f in norm_fields:
            if any(_eval_cond(c, values) is False for c in (f.get("conds") or [])):
                continue
            parsed = self._read_one(f, payload, pos, mode)
            if parsed is None:
                return {
                    "fields": items, "consumed": pos,
                    "error": f"underflow/mismatch at field #{f['idx']} ({f['type']}) offset {pos}/{len(payload)}",
                }
            pos, item = parsed
            values[f["idx"]] = item.get("num")
            items.append(item)
        return {"fields": items, "consumed": pos}

    def _read_one(self, f: Dict[str, Any], payload: bytes, pos: int, mode: int):
        r = bc.PacketReader(payload[pos:], mode)
        t = f["type"]
        idx = f.get("idx", 0)
        member = f.get("detail", "")
        if member.startswith(" -> "):
            member = member[4:]
        try:
            if t in ("u8", "w_u8"):
                v = r.u8()
                disp: Any = v
                args = f.get("args") or []
                if args and _parse_int(str(args[0])) is not None:
                    disp = f"{v} (const {args[0]})"
                item = {"idx": idx, "type": "u8", "value": disp, "num": v}
            elif t in ("u16", "w_u16"):
                v = r.u16()
                item = {"idx": idx, "type": "u16", "value": v, "num": v}
            elif t in ("u32", "w_u32"):
                v = r.u32()
                item = {"idx": idx, "type": "u32", "value": f"{v} (0x{v:08X})", "num": v}
            elif t in ("u64", "w_u64"):
                v = r.u64()
                item = {"idx": idx, "type": "u64", "value": f"{v} (0x{v:016X})", "num": v}
            elif t in ("str", "w_str", "cpstr"):
                raw = r.string_bytes()
                txt = raw.decode("cp950", errors="replace")
                item = {"idx": idx, "type": "str", "value": txt, "num": None}
            elif t in ("encstr", "w_encstr"):
                args = f.get("args") or []
                seed = _parse_int(str(args[1])) if len(args) > 1 else 0x11223344
                if seed is None:
                    seed = 0x11223344
                raw = r.encstring_bytes(seed)
                item = {"idx": idx, "type": f"encstr(0x{seed:08X})",
                        "value": raw.decode("cp950", errors="replace"), "num": None}
            elif t in ("smartstream", "w_ss", "ss"):
                raw = r.smartstream()
                item = {"idx": idx, "type": "smartstream", "value": f"<{len(raw)}B decompressed>",
                        "smartstream_len": len(raw), "num": len(raw)}
            elif t in ("raw", "w_raw"):
                n = None
                if t == "raw":
                    m = re.search(r"'(\d+)'\]\s*$", f.get("detail", ""))
                    if m:
                        n = int(m.group(1))
                    member = ""
                else:
                    args = f.get("args") or []
                    if len(args) > 1:
                        n = _parse_int(str(args[1]))
                if n is None:
                    n = len(payload) - pos  # consume rest for dynamic trailing raw block
                if n < 0 or r.remaining < n:
                    return None
                raw = r.raw(n)
                item = {"idx": idx, "type": f"raw[{n}]", "value": raw.hex(), "num": None}
            elif t in ("loop_begin", "loop_end") or t.startswith("at_"):
                return pos, {"idx": idx, "type": t, "value": "", "num": None}
            else:
                return None
        except bc.PacketCodecError:
            return None
        if member:
            item["member"] = member
        if f.get("conds"):
            item["cond"] = " && ".join(f["conds"])
        return pos + r.pos, item

    # -----------------------------------------------------------------------
    # Hand-verified layouts (TW region=8: Feat(6)=F, Feat(9)=T, Feat(17)=T)
    # -----------------------------------------------------------------------
    def _decode_special(self, op: int, payload: bytes, mode: int, direction: str,
                        is_connect: bool) -> Optional[Dict[str, Any]]:
        r = bc.PacketReader(payload, mode)
        out: List[Dict[str, Any]] = []

        def add(name: str, typ: str, val: Any, num: Any = None):
            out.append({"idx": len(out) + 1, "name": name, "type": typ,
                        "value": val, "num": val if num is None and isinstance(val, int) else num})

        try:
            if is_connect and direction == "s2c":
                st = r.u8()
                add("status", "u8", st)
                if st != 0:
                    return None
                a3 = r.i16(); add("a3", "i16", a3)
                a4 = r.i16(); add("a4", "i16", a4)
                key_a = r.u32(); add("newKeyA", "u32", f"{key_a} (0x{key_a:08X})", key_a)
                add("msg", "str", r.string())
                if a4 not in (-1, -2):
                    ext = r.u8(); add("extFlag", "u8", ext)
                    if ext == 1:
                        add("ext.u8", "u8", r.u8())
                        add("ext.msg", "str", r.string())
                        add("ext.val", "u32", r.u32())
                        add("ext.bool", "u8", r.u8())  # Region(4)=F, Feat(5)=F in TW
                return self._finish("StageA_ServerHello (sub_5D86DD)", out, r, payload, {"key_a": key_a & 0xFF, "next_s2c_mode": 3})

            if direction == "s2c" and op in (189, 2, 1, 53):
                names = {189: "Sync_fxdynimginfo", 2: "Sync_csysstr", 1: "Sync_multisvr", 53: "Sync_filterstr"}
                has = r.u8(); add("hasUpdate", "u8", has)
                if has:
                    raw = r.smartstream()
                    kind = _identify_smartstream(op, raw) or "unknown SmartStream"
                    add("smartstream", "smartstream", f"<{len(raw)}B: {kind}>", len(raw))
                return self._finish(names[op], out, r, payload)

            if direction == "s2c" and op == 4:
                code = r.u8(); add("code", "u8", code)
                if code == 0:
                    add("loginKeyVer", "u16", r.u16())
                    n_acct = r.u8(); add("accountCount", "u8", n_acct)
                    if n_acct > 2:
                        return None
                    for i in range(n_acct):
                        p = f"acct[{i}]"
                        add(p + ".f12", "u32", r.u32())
                        ip_v = r.u32(); add(p + ".ip", "u32", socket.inet_ntoa(struct.pack("<I", ip_v)), ip_v)
                        add(p + ".portOrSvc", "u32", r.u32())
                        uid_v18 = r.u32()
                        add(p + ".uid_v18", "u32", uid_v18)
                        add(p + ".accountId", "str", r.string())
                        add(p + ".f21", "u8", r.u8())
                        v23 = r.u32()
                        add(p + ".v23_nonZero", "u32", f"{v23} (0x{v23:08X}, MUST != 0)", v23)
                        add(p + ".nickOrToken", "str", r.string())
                        add(p + ".f26", "u32", r.u32())
                        add(p + ".f28", "u8", r.u8())
                        add(p + ".f30", "u16", r.u16())
                        add(p + ".f31", "u8", r.u8())
                        add(p + ".f33", "u8", r.u8())
                        add(p + ".f35", "u8", r.u8())
                        add(p + ".f37", "u32", r.u32())
                        add(p + ".f39", "u16", r.u16())
                    for g in ("g72", "g73", "g89", "g368"):
                        add(g, "u8", r.u8())
                    add("g512", "u16", r.u16())
                    add("g668", "u8", r.u8())
                    cnt = r.u32(); add("Feat9.count", "u32", cnt)
                    if cnt > 10000:
                        return None
                    for i in range(cnt):
                        p = f"Feat9[{i}]"
                        add(p + ".id", "u32", r.u32())
                        add(p + ".groupId", "u16", r.u16())
                        add(p + ".flagA", "u8", r.u8())
                        add(p + ".name", "str", r.string())
                        add(p + ".flagB", "u8", r.u8())
                elif code == 4:
                    add("lock.u8", "u8", r.u8())
                    add("lock.month", "u16", r.u16())
                    add("lock.day", "u16", r.u16())
                elif code == 5:
                    n = r.u8(); add("cn.count", "u8", n)
                    for i in range(n):
                        add(f"cn[{i}]", "u8", r.u8())
                return self._finish("Login_Result (sub_567400/566E08)", out, r, payload)

            if direction == "s2c" and op == 7:
                code = r.u8()
                err_names = {0: "ErrCannotConnect", 2: "PremiumRecommend", 4: "ErrVersionMisMatch",
                             5: "ErrServerNotActive", 11: "ErrCheckingServer"}
                add("code", "u8", f"{code} ({err_names[code]})" if code in err_names else code, code)
                if code not in err_names:
                    add("worldOrType", "u8", r.u8())
                    add("channelRaw", "u32", r.u32())
                    ip_v = r.u32(); add("serverIp", "u32(inet_aton)", socket.inet_ntoa(struct.pack("<I", ip_v)), ip_v)
                    add("serverPort", "u16", r.u16())
                return self._finish("Server_RedirectResult (sub_56C0C8)", out, r, payload)

            if direction == "s2c" and op in (10, 76):
                if op == 76:
                    hv = r.u32(); add("hashEcho", "u32", f"0x{hv:08X}", hv)
                has = r.u8(); add("hasUpdate", "u8", has)
                if has:
                    raw = r.smartstream()
                    kind = _identify_smartstream(op, raw) or "channel2 LE payload"
                    add("smartstream", "smartstream", f"<{len(raw)}B: {kind}>", len(raw))
                return self._finish("Channel_ListPush (sub_5D42CF)" if op == 10 else "Channel_ListReply (sub_4B945F)", out, r, payload)

            if direction == "s2c" and op == 12:
                n = r.u16(); add("channelCount", "u16", n)
                if n > 64 or r.remaining != 2 * n:
                    return None  # CLoginStage overrides op 12 with a different layout
                stats = [r.u16() & 0xFF for _ in range(n)]

                def _mode_desc(v: int) -> str:
                    tags = []
                    if 43 <= v <= 71:
                        tags.append("std8")
                    if 44 <= v <= 70:
                        tags.append("detail3")
                    if 50 <= v <= 65:
                        tags.append("gradeCheck")
                    if v in (60, 66, 76):
                        tags.append("LB_Img3")
                    if v == 78:
                        tags.append("LB_Img2")
                    return f"{v}({','.join(tags)})" if tags else str(v)

                add("channelModes", "u16[]", [_mode_desc(v) for v in stats], stats)
                return self._finish("Channel_StatusList (sub_5D4139/56AB92)", out, r, payload)

            if direction == "s2c" and op == 16:
                add("w1", "u8", r.u8()); add("w2", "u8", r.u8())
                add("a", "u32", r.u32()); add("b", "u32", r.u32())
                for nm in ("fxstockVer", "stringtableVer", "packagemapVer"):
                    v = r.u32(); add(nm, "u32", f"0x{v:08X}", v)
                add("channelName", "str", r.string())
                n = r.u32()
                add("slotCount", "u32",
                    f"{n} (OOB >12: overruns fixed 12x28B vector!)" if n > 12 else n, n)
                if n > 64:
                    return None
                for i in range(n):
                    ps = r.u8()
                    add(f"slot[{i}].pageSlot", "u8",
                        f"{ps} (OOB >=12: 28*{ps} write overrun!)" if ps >= 12 else ps, ps)
                    add(f"slot[{i}].uid", "u32", r.u32())
                    add(f"slot[{i}].nick", "str", r.string())
                return self._finish("Lobby_EnterInfo (sub_4BB82A; stays stage 10 until S->C 13)", out, r, payload)

            if direction == "s2c" and op == 13:
                # CStage::sub_4B96B1 via vtbl+192: TW Feat(22)=T reads u8 -> sub_5A5A92(j, v)
                v = r.u8(); add("tabFlags", "u8", f"{v} (div10={v//10}, mod10={v%10})", v)
                return self._finish("Lobby_StageSwitch11 (vtbl+192 -> sub_4B96B1/56A9DA)", out, r, payload)

            if direction == "s2c" and op == 78:
                # CLobbyStage user list (sub_5935DC): same tail as S->C 16; fixed 12x28B vector.
                n = r.u32()
                add("userCount", "u32",
                    f"{n} (OOB >12: overruns fixed 12x28B vector!)" if n > 12 else n, n)
                if n > 64:
                    return None
                for i in range(n):
                    ps = r.u8()
                    add(f"user[{i}].pageSlot", "u8",
                        f"{ps} (OOB >=12: 28*{ps} write overrun!)" if ps >= 12 else ps, ps)
                    add(f"user[{i}].uid", "u32", r.u32())
                    add(f"user[{i}].nick", "str", r.string())
                return self._finish("Lobby_UserList (sub_5935DC; <=12 entries, pageSlot 0..11)", out, r, payload)

            if direction == "s2c" and op == 20:
                n = r.u8(); add("count", "u8", f"{n} (only i<10 stored)" if n > 10 else n, n)
                if n > 64:
                    return None
                for i in range(n):
                    add(f"rank[{i}].score", "u32", r.u32())
                    add(f"rank[{i}].id", "u16", r.u16())
                return self._finish("Ranking_TopN (sub_4B9D2B; stage-10 C->S 40 reply)", out, r, payload)

            if direction == "s2c" and op in (193, 200, 210):
                raw = r.smartstream()
                kind = _identify_smartstream(op, raw)
                if kind is None:
                    return None
                add("smartstream", "smartstream", f"<{len(raw)}B: {kind}>", len(raw))
                names = {193: "Sync_Fxstock (sub_4B95B0)", 200: "Sync_Stringtable (sub_4B95F7)",
                         210: "Sync_Packagemap (sub_4B966A)"}
                return self._finish(names[op], out, r, payload)

            if direction == "s2c" and op == 21:
                s1 = r.string(); add("lineOrPrefix", "str", s1)
                if s1.startswith("//") and r.remaining > 1:
                    add("message", "str", r.string())
                add("goldColorFlag", "u8", r.u8())
                return self._finish("Chat_Broadcast (sub_4B070C)", out, r, payload)

            if direction == "s2c" and op == 24:
                code = r.u8(); add("code", "u8", code)
                if code == 0:
                    add("nick", "str", r.string())
                return self._finish("Chat_WhisperNotify (sub_4AE106)", out, r, payload)

            if direction == "s2c" and op == 79:
                code = r.u8(); add("code", "u8", code)
                if code == 0:
                    add("roomNo", "u16", r.u16())  # NOT chief_slot! Indexes 180B room table.
                    add("roomId", "u32", r.u32())
                    add("mode", "u8", r.u8())
                    add("f2002", "u8", r.u8())
                    add("f2014", "u8", r.u8())
                return self._finish("Room_CreateResult (sub_4C3F09/4CCE53 -> stage 12)", out, r, payload)

            if direction == "s2c" and op == 82:
                add("roomNo", "u16", r.u16())
                add("roomId", "u32", r.u32())
                add("title", "str", r.string())
                add("hasPassword", "u8", r.u8())
                add("f20", "u8", r.u8())
                add("started", "u8", r.u8())
                mid = r.u16(); add("mapId", "u16", f"{mid} ({self._map_name(mid) or '?'})", mid)
                add("mode", "u8", r.u8())
                add("f2002", "u8", r.u8())
                add("curPlayers", "u8", r.u8())
                add("mapGroup", "u32", r.u32())
                add("fTail", "u8", r.u8())
                return self._finish("Lobby_RoomUpsert (sub_4C1E57 -> sub_4C1B1B)", out, r, payload)

            if direction == "s2c" and op == 85:
                add("roomNo", "u16", r.u16())
                add("roomId", "u32", r.u32())
                mask = r.u8(); add("mask", "u8", f"0x{mask:02X}", mask)
                # Exact read order in sub_4C32E4: 01, 02, 04, 08, 20, 10, 40, 80
                if mask & 0x01:
                    add("m01.started", "u8", r.u8())
                if mask & 0x02:
                    mid = r.u16(); add("m02.mapId", "u16", f"{mid} ({self._map_name(mid) or '?'})", mid)
                    add("m02.mapGroup", "u32", r.u32())
                if mask & 0x04:
                    add("m04.mode", "u8", r.u8())
                if mask & 0x08:
                    add("m08.f2002", "u8", r.u8())
                if mask & 0x20:
                    add("m20.hasPassword", "u8", r.u8())
                if mask & 0x10:
                    add("m10.title", "str", r.string())
                if mask & 0x40:
                    add("m40.f39", "u8", r.u8())
                if mask & 0x80:
                    add("m80.title", "str", r.string())
                    add("m80.hasPassword", "u8", r.u8())
                    add("m80.curPlayers", "u8", r.u8())
                    add("m80.zero", "u8", r.u8())
                return self._finish("Lobby_RoomMaskedUpdate (sub_4C3ED0 -> sub_4C32E4)", out, r, payload)

            if direction == "s2c" and op == 86:
                add("roomNo", "u16", r.u16())
                add("roomId", "u32", r.u32())
                return self._finish("Lobby_RoomRemove (sub_4C2722 -> sub_4C20E9: clears inUse iff roomId matches)", out, r, payload)

            if direction == "s2c" and op in (80, 81):
                code = r.u8()
                if op == 80:
                    jerrs = {0: "OK->stage12", 1: "WrongPassword",
                             2: "CantJoinRoom(full/started/cross-channel)"}
                    add("code", "u8", f"{code} ({jerrs[code]})" if code in jerrs else code, code)
                    return self._finish("Room_JoinResult (sub_4C77C2; also C->S 67 fail)", out, r, payload)
                add("code", "u8", code)
                return self._finish("Room_EnterCheckResult", out, r, payload)

            if direction == "s2c" and op == 93:
                add("title", "str", r.string())
                add("password", "str", r.string())
                add("mode", "u8", r.u8())
                add("f2002", "u8", r.u8())
                return self._finish("Room_InfoChanged (sub_4D6BC2)", out, r, payload)

            if direction == "s2c" and op == 104:
                slot = r.u8(); add("slot", "i8", slot - 256 if slot >= 128 else slot)
                bits = r.raw(3)
                add("slotBits", "raw[3]", f"ready={bits[0]&1} char={bits[1]&0x3F} color={bits[2]&0x1F} ({bits.hex()})")
                add("chiefSlot", "u8", r.u8())
                return self._finish("Room_MemberFlags (sub_4D9D08)", out, r, payload)

            if direction == "s2c" and op == 105:
                b1 = r.u8(); add("slotColor1", "u8", f"slot={b1 >> 4} color={b1 & 0xF}", b1)
                add("chief", "u8", r.u8())
                b2 = r.u8(); add("slotColor2", "u8", f"slot={b2 >> 4} color={b2 & 0xF}", b2)
                return self._finish("Room_TeamColorResult (sub_4D4434)", out, r, payload)

            if direction == "s2c" and op == 106:
                add("slot", "u8", r.u8()); add("charOrTeam", "u8", r.u8()); add("extra", "u8", r.u8())
                return self._finish("Room_SlotCharResult (sub_4D35DA)", out, r, payload)

            if direction == "s2c" and op == 107:
                b = r.u8(); add("slotReady", "u8", f"slot={b >> 4} ready={b & 1}", b)
                return self._finish("Room_ReadyResult (sub_4D2888)", out, r, payload)

            if direction == "c2s" and op == 5:
                add("world", "u8", r.u8())
                add("channelIndexInWorld", "u32", r.u32())
                return self._finish("Channel_Select (sub_56AF39)", out, r, payload)

            if direction == "c2s" and op == 6:
                n = r.u8(); add("accountCount", "u8", n)
                if not (1 <= n <= 2):
                    return None
                for i in range(n):
                    add(f"acct[{i}].id", "str", r.string())
                    add(f"acct[{i}].uid_v18", "u32", r.u32())
                    add(f"acct[{i}].v23", "u32", r.u32())
                add("flag", "u8", r.u8())
                add("clientLocalSk1", "u32", f"0x{r.u32():08X}")  # dword_92AAEC+888 (NOT from S->C 4)
                add("clientLocalSk2", "u32", f"0x{r.u32():08X}")  # dword_92AAEC+892
                return self._finish("Channel_TransferAuth (sub_5D893D; ticket=(acct0, uid0))", out, r, payload)

            if direction == "c2s" and op == 9:
                v = r.u32(); add("localChannelAdler32", "u32", f"0x{v:08X}", v)
                return self._finish("Channel_HashQuery (sub_566E08)", out, r, payload)

            if direction == "c2s" and op == 16:
                add("message", "str", r.string())
                return self._finish("Chat_Public (sub_4AD598)", out, r, payload)

            if direction == "c2s" and op == 20:
                add("targetNick", "str", r.string())
                add("message", "str", r.string())
                return self._finish("Chat_Whisper (sub_4AD598)", out, r, payload)

            if direction == "c2s" and op == 40:
                add("zero", "u8", r.u8())
                return self._finish("MapUnlock_Request (CSelectServerStage::sub_56DBA5 -> sub_4A29A1)", out, r, payload)

            if direction == "c2s" and op == 64:
                add("startRoomNo", "u16", r.u16())
                return self._finish("Lobby_RoomPageReq (CLobbyStage::sub_4C99DC / sub_4A48F2)", out, r, payload)

            if direction == "c2s" and op == 80:
                add("startUserIdx", "u16", r.u16())
                return self._finish("Lobby_UserPageReq (CLobbyStage::sub_4C99DC -> sub_4A496F)", out, r, payload)

            if direction == "c2s" and op == 75:
                add("title", "str", r.string())
                pwd = r.string(); add("password", "str", "*" * len(pwd) if pwd else "")
                add("mode", "u8", r.u8())
                n = r.u8(); add("nLocal", "u8", n)
                if n > 2:
                    return None
                for i in range(n):
                    add(f"local[{i}].charOr12", "u8", r.u8())
                add("f2002", "u8", r.u8())
                add("mapGroup", "u32", r.u32())
                return self._finish("Room_CreateDialog (CCreateDlg -> sub_4CD379)", out, r, payload)

            if direction == "c2s" and op == 67:
                add("roomNo", "u16", r.u16())
                add("roomId", "u32", r.u32())
                return self._finish("Lobby_QuickJoin (CLobbyStage::sub_4C50C4 -> S->C 80)", out, r, payload)

            if direction == "c2s" and op == 76:
                add("roomNo", "u16", r.u16())
                add("roomId", "u32", r.u32())
                if r.remaining == 0:
                    return self._finish("Lobby_JoinRoom (sub_4C4D93 passwordless -> S->C 80)", out, r, payload)
                if r.remaining == 1:
                    add("mode128Flag", "u8", r.u8())
                    return self._finish("Lobby_JoinRoom (sub_4C4D93 passwordless, mode==128)", out, r, payload)
                # CSessionPasswdDlg needs >=2B str length + 1B nAcc (+ nAcc bytes).
                pwd = r.string(); add("password", "str", "*" * len(pwd) if pwd else "")
                n = r.u8(); add("nAcc", "u8", n)
                if n > 2 or r.remaining < n:
                    return None
                for i in range(n):
                    add(f"acc[{i}].charOr12", "u8", r.u8())
                return self._finish("Lobby_JoinRoom (CSessionPasswdDlg sub_4C7D37 -> S->C 80)", out, r, payload)

            if direction == "c2s" and op == 81:
                n = r.u8(); add("nPlayers", "u8", n)
                if not (1 <= n <= 2):
                    return None
                for i in range(n):
                    add(f"player[{i}].charOr12", "u8", r.u8())
                v = r.u32(); add("createFlags", "u32", f"0x{v:08X}", v)
                return self._finish("Room_CreateNormal (sub_4CCCE2)", out, r, payload)

            if direction == "c2s" and op == 86:
                add("flag", "u8", r.u8())
                v = r.u32(); add("mapGroupCookie", "u32", f"0x{v:08X}", v)
                return self._finish("Room_ReadyOrStartReq (sub_4D5B2F)", out, r, payload)

            if direction == "c2s" and op == 88:
                b = r.u8()
                add("slot", "u8(hi)", b >> 4)
                add("colorOrTeam", "u8(lo)", b & 0xF)
                return self._finish("Room_SetTeamColor (sub_4D2A67)", out, r, payload)

            if direction == "c2s" and op == 89:
                add("slot", "u8", r.u8())
                add("charOrValue", "u8", r.u8())
                return self._finish("Room_SetSlotOrChar (sub_4D0813)", out, r, payload)

            if direction == "c2s" and op == 90:
                b = r.u8()
                add("slot", "u8(hi)", b >> 4)
                add("ready", "u8(bit0)", b & 1)
                return self._finish("Room_ReadyToggle (sub_4D2BB8)", out, r, payload)

            if direction == "c2s" and op == 93:
                if r.remaining >= 18:
                    add("mapGroupIdx", "u32", r.u32())
                    add("mapSubIdx", "u32", r.u32())
                    add("zero", "u8", r.u8())
                    add("curMapGroup", "u32", r.u32())
                    add("teamFlag", "u8", r.u8())
                    v = r.u32(); add("mapGroupCookie", "u32", f"0x{v:08X}", v)
                else:
                    v = r.u32(); add("mapGroupCookie", "u32", f"0x{v:08X}", v)
                return self._finish("Room_GameStart (sub_4D5DB1/4DF2EC)", out, r, payload)

            if direction == "c2s" and op == 87:
                mid = r.u16(); add("mapId", "u16", f"{mid} ({self._map_name(mid) or '?'})", mid)
                add("mapGroup", "u32", r.u32())
                return self._finish("Room_SelectMap (sub_4D1E59 chief-only -> S->C 109)", out, r, payload)

            if direction == "c2s" and op == 95:
                add("slot", "u8", r.u8())
                add("a3", "u8", r.u8())
                add("a4", "u8", r.u8())
                add("a5", "u16", r.u16())
                return self._finish("Prepare_SlotGridAction (sub_4D2716)", out, r, payload)

            if direction == "c2s" and op == 145:
                add("ack", "u8", r.u8())
                return self._finish("Game_LoadReadyAck (sub_4EA141 reply)", out, r, payload)

            if direction == "c2s" and op == 149:
                add("peerSlot", "u8", r.u8())
                return self._finish("Game_UdpFallbackNotify (sub_57BEF6: u8 peerSlot)", out, r, payload)

            if direction == "c2s" and op == 147:
                add("peerSlot", "u8", r.u8())
                add("elapsedMs", "u32", r.u32())
                add("mode", "u8", r.u8())
                return self._finish("Game_UdpTimeoutReport (sub_57BEF6: u8 peerSlot, u32 ms, u8 mode)", out, r, payload)

            # ------------------------------------------------------------------
            # Stage 13 (CGameStage) TCP game-control / relay negotiation
            # ------------------------------------------------------------------
            if direction == "s2c" and op == 125:
                add("peerSlot", "u8", r.u8())
                return self._finish("Game_EnableRelayToPeer (sub_4F672F:125 -> sub_5ECBF0)", out, r, payload)

            if direction == "c2s" and op in (129, 130):
                add("ack", "u8", r.u8())
                nm = "Game_BonusAck (sub_4F588D)" if op == 129 else "Game_StageChangeAck (sub_4F574C)"
                return self._finish(nm, out, r, payload)

            if direction == "c2s" and op == 126:
                add("ghostSlot", "u8", r.u8())
                return self._finish(
                    "Game_GhostContact (sub_4F3D22 @0x4F3F4F: untrapped player overlaps "
                    "this_6[16095]+8+2500*ghostSlot ('Game/Ghost' pool from S->C 156/157, "
                    "anim!=0&&!=17) by >=400px^2; one-way C->S, NO S->C 126 in CGameStage; "
                    "client then breaks ride + sends 113 act=2, or (no ride) dies via 113 act=4)",
                    out, r, payload)

            if direction == "c2s" and op == 113:
                b0 = r.u8()
                act = b0 >> 4
                add("slot", "u8", b0 & 0x0F)
                add("action", "u8", act)
                add("x", "u16", r.u16())
                add("y", "u16", r.u16())
                if act in (1, 2):
                    add("tileVal", "u32", r.u32())
                    add("tick", "u32", r.u32())
                elif act == 3:
                    add("targetSlot", "u8", r.u8())
                    add("flag", "u8", r.u8())
                elif act == 4:
                    add("targetSlot", "u8", r.u8())
                    cnt = r.u8(); add("count", "u8", cnt)
                    for i in range(cnt):
                        add(f"items[{i}].row", "u8", r.u8())
                        add(f"items[{i}].col", "u8", r.u8())
                        add(f"items[{i}].instId", "u8", r.u8())
                elif act == 0:
                    add("activeUsed", "u8", r.u8()); add("typeId", "u8", r.u8())
                    cash = r.u8(); add("cashUsed", "u8", cash)
                    if cash > 0 and r.remaining >= 4:
                        add("msgId", "u32", r.u32())
                elif act == 5:
                    cnt = r.u8(); add("count", "u8", cnt)
                    for i in range(cnt):
                        add(f"members[{i}].slot", "u8", r.u8())
                        add(f"members[{i}].x", "u16", r.u16())
                        add(f"members[{i}].y", "u16", r.u16())
                elif act == 9:
                    add("row", "u8", r.u8()); add("col", "u8", r.u8())
                    pk = r.u8(); add("packed", "u8", f"hi={pk >> 4},lo={pk & 0xF}", pk)
                elif act == 12:
                    add("targetSlot", "u8", r.u8())
                    add("msgId", "u32", r.u32())
                elif act == 14:
                    add("skinIdx", "u8", r.u8()); add("flag", "u8", r.u8())
                elif act == 15:
                    add("remaining", "u8", r.u8())
                    add("itemType", "u8", r.u8())
                    v9 = r.u8(); add("v9", "u8", v9)
                    if v9 > 0:
                        add("msgId", "u32", r.u32())
                        lidx = r.u8(); add("localIdx", "u8", lidx)
                        if lidx != 255:
                            add("text", "str", r.string())
                elif act not in (2, 6, 7, 8, 10, 11, 13):
                    return None
                return self._finish(
                    "Game_PlayerAction (sub_4F3C7B/4EDB76/4EDF1F/4F3D22/4EE839 -> S->C 144; bomb place is op107)",
                    out, r, payload)

            if direction == "c2s" and op == 107:
                add("slot", "u8", r.u8())
                add("bombId", "u32", r.u32())
                add("row", "u8", r.u8())
                add("col", "u8", r.u8())
                add("bombType", "u8", r.u8())
                fl = r.u8()
                add("power", "u8", fl & 0x0F)
                add("flags", "u8", f"0x{fl:02X} (0x20=punchThrow,0x40=remote/special,0x80=pierce)", fl)
                if fl & 0x20:
                    add("row2", "u8", r.u8())
                    add("col2", "u8", r.u8())
                    add("moveVal", "u8", r.u8())
                    add("extra10", "u16", r.u16())
                return self._finish("Game_BombPlace (sub_4E8AEF -> S->C 138 with server bombKey)", out, r, payload)

            if direction == "c2s" and op == 123:
                add("row", "u8", r.u8())
                add("col", "u8", r.u8())
                sd = r.u8()
                dirs = {0: "L", 1: "U", 2: "R", 3: "D"}
                add("slot", "u8(hi)", sd >> 4)
                add("dir", "u8(lo)", f"{sd & 0xF} ({dirs.get(sd & 0xF, 'INVALID>=4')})", sd & 0xF)
                return self._finish(
                    "Game_DrillBox (sub_44B65D, ItemDrill 118 f2=27 -> S->C 154 ALL incl. sender; NO S->C 123!)",
                    out, r, payload)

            if direction == "c2s" and op == 125:
                vals = [r.u8() for _ in range(4)]
                for i, v in enumerate(vals):
                    add(f"v{i}", "u8", v)
                return self._finish("Game_BoxBreakDiag (sub_4E8E54 4B variant; dedup/log only)", out, r, payload)

            if direction == "c2s" and op == 108:
                b0 = r.u8()
                add("slot", "u8", b0 & 0x0F); add("a", "u8", b0 >> 4)
                add("b", "u16", r.u16())
                for i in range(4):
                    add(f"v{i}", "u8", r.u8())
                add("c", "u16", r.u16())
                return self._finish("Game_SlotEvent10 (sub_4E8DC1)", out, r, payload)

            if direction == "c2s" and op == 109:
                add("bombKey", "u16", r.u16())
                add("row", "u8", r.u8())
                add("col", "u8", r.u8())
                add("delayMs", "u16", r.u16())
                return self._finish("Game_BombHitOrStuck (sub_443339 / dart prediction, delayMs; 0 -> S->C 137 kind=1)", out, r, payload)

            if direction == "c2s" and op == 110:
                add("objKey", "u8", r.u8())
                add("fromRow", "u8", r.u8())
                add("fromCol", "u8", r.u8())
                add("toRow", "u8", r.u8())
                add("toCol", "u8", r.u8())
                add("slot", "u8", r.u8())
                return self._finish("Game_PushGroundObject (sub_4E8D41 -> S->C 140 to ALL incl sender)", out, r, payload)

            if direction == "c2s" and op == 111:
                add("slot", "u8", r.u8())
                add("instId", "u8", r.u8())  # == CItemSpotOwner pool index   # CGOItem+84 == CItemSpotOwner pool index
                add("typeId", "u8", r.u8())    # CGOItem+96
                return self._finish(
                    "Game_ItemPickupRequest (sub_4E8BEA <- sub_4E91BC <- sub_4EF031; retries 200ms until S->C 141)",
                    out, r, payload)

            if direction == "c2s" and op == 112:
                add("slot", "u8", r.u8())
                add("row", "u8", r.u8())
                add("col", "u8", r.u8())
                return self._finish("Game_BombKickTouch (sub_4E8C5B: this+49516 row BEFORE this+49520 col)", out, r, payload)

            if direction == "c2s" and op == 120:
                add("zero", "u8", r.u8())
                add("x", "u16", r.u16())
                add("y", "u16", r.u16())
                add("dirOrVal", "u8", r.u8())
                add("dist", "u16", r.u16())
                return self._finish("Game_DartThrow (sub_4E8CCC -> S->C 145 to OTHER members)", out, r, payload)

            if direction == "c2s" and op == 134:
                b0 = r.u8()
                add("slot", "u8", b0 & 0x0F); add("a", "u8", b0 >> 4)
                for i in range(5):
                    add(f"v{i}", "u8", r.u8())
                add("b", "u16", r.u16())
                return self._finish("Game_SlotEvent9 (sub_4E8E54)", out, r, payload)

            if direction == "c2s" and op == 138:
                add("slot", "u8", r.u8())
                cnt = r.u8(); add("count", "u8", cnt)
                for i in range(cnt):
                    add(f"pairs[{i}].a", "u8", r.u8())
                    add(f"pairs[{i}].b", "u8", r.u8())
                return self._finish("Game_SlotPairBatch (sub_4E9C99, 100ms flush)", out, r, payload)

            if direction == "c2s" and op == 131:
                cnt = r.u8(); add("count", "u8", cnt)
                for i in range(cnt):
                    add(f"entries[{i}].slot", "u8", r.u8())
                    add(f"entries[{i}].y", "u8", r.u8())
                    add(f"entries[{i}].x", "u8", r.u8())
                return self._finish("Game_TrapSyncList (sub_4F1525 / sub_4F17A1)", out, r, payload)

            if direction == "c2s" and op == 136:
                add("objId", "u16", r.u16())
                add("state20", "raw[20]", r.raw(20).hex())
                return self._finish("Game_ComponentSync20 (sub_578D03)", out, r, payload)

            if direction == "c2s" and op == 137:
                add("objId", "u16", r.u16())
                add("param", "u32", r.u32())
                return self._finish("Game_DestroyObject (sub_579EE3)", out, r, payload)

            if direction == "c2s" and op == 141:
                for i in range(3):
                    add(f"v{i + 1}", "u8", r.u8())
                return self._finish("Game_ComponentEvent3 (sub_58585E)", out, r, payload)

            if direction == "c2s" and op == 142:
                add("slot", "u8", r.u8())
                add("instId", "u8", r.u8())  # == CItemSpotOwner pool index
                add("row", "u8", r.u8())
                add("col", "u8", r.u8())
                return self._finish(
                    "Game_CarriedItemScatter (sub_4E8A8A <- sub_4E89B1 <- sub_4ED954 GreenDevil/Survival "
                    "/ CGOHedgehog::sub_500BC9; sub_586C9A released 1 owned item -> S->C 181)",
                    out, r, payload)

            if direction == "c2s" and op == 143:
                add("text", "str", r.string())
                add("kind", "u8", r.u8())
                add("emoticon", "u8", r.u8())
                return self._finish("Game_MacroChat (sub_587967)", out, r, payload)

            if direction == "c2s" and op == 148:
                add("slot", "u8", r.u8())
                add("uid", "u32", r.u32())
                add("code", "u8", r.u8())
                return self._finish("Game_DesyncReport (sub_4EAB99: 1=op138, 2=op140)", out, r, payload)

            if direction == "s2c" and op == 137:
                cnt = r.u8(); add("count", "u8", cnt)
                for i in range(cnt):
                    add(f"bombs[{i}].bombKey", "u16", r.u16())
                    kind = r.u8(); add(f"bombs[{i}].kind", "u8", f"{kind} ({'detonate' if kind == 1 else 'update'})", kind)
                    if kind == 0:
                        add(f"bombs[{i}].val", "u32", r.u32())
                return self._finish("Game_BombBatchUpdate (sub_4EC8CB <- sub_4E0EC2 bomb+112)", out, r, payload)

            if direction == "s2c" and op == 138:
                add("kind", "u8", r.u8())
                add("bombId", "u32", r.u32())
                add("t0", "u32", r.u32())
                add("t1", "u32", r.u32())
                add("row", "u8", r.u8())
                add("col", "u8", r.u8())
                add("bombType", "u8", r.u8())
                fl = r.u8()
                add("power", "u8", fl & 0x0F)
                add("flags", "u8", f"0x{fl:02X} (b5=kick/throw,b6=BombSprite,b7)", fl)
                if fl & 0x20:
                    add("row2", "u8", r.u8())
                    add("col2", "u8", r.u8())
                    add("moveVal", "u8", r.u8())
                add("bombKey", "u16", r.u16())
                add("extra10", "u16", r.u16())
                sub = r.u8(); add("sub", "u8", sub)
                if sub in (1, 2):
                    add("subVal", "u8", r.u8())
                return self._finish("Game_BombPlaceAck (sub_4EC331 -> CBombOwner vtbl+56)", out, r, payload)

            if direction == "s2c" and op == 139:
                b0 = r.u8()
                act = b0 >> 4
                add("slot", "u8", b0 & 0x0F)
                add("act", "u8", f"{act} ({'kickDir' if act <= 3 else 'throw/punch ' + str(act - 4)})", act)
                add("bombKey", "u16", r.u16())
                add("row", "u8", r.u8())
                add("col", "u8", r.u8())
                return self._finish("Game_BombKickThrow (sub_4EC6AE)", out, r, payload)

            if direction == "s2c" and op in (140, 171):
                if op == 140:
                    add("objKey", "u8", r.u8())
                    add("fromRow", "u8", r.u8())
                    add("fromCol", "u8", r.u8())
                    add("toRow", "u8", r.u8())
                    add("toCol", "u8", r.u8())
                    add("slot", "u8", r.u8())
                    return self._finish("Game_PushGroundObjectAck (sub_4EC806 -> sub_4E7716)", out, r, payload)
                vals = [r.u8() for _ in range(6)]
                for i, v in enumerate(vals):
                    add(f"v{i + 1}", "u8", v)
                return self._finish("Game_ComponentState6 (sub_4EC561)", out, r, payload)

            if direction == "s2c" and op == 141:
                add("slot", "u8", r.u8())
                add("instId", "u8", r.u8())  # == CItemSpotOwner pool index
                add("typeId", "u8", r.u8())
                if r.remaining == 2:
                    mult = r.u8()
                    add("multiplier", "u8",
                        f"{mult} (ZERO -> Lucci x0! use 1)" if mult == 0 else mult, mult)
                    add("pcroomFlag", "u8", r.u8())
                elif r.remaining:
                    add("attrTail", f"raw[{r.remaining}]",
                        f"{r.raw(r.remaining).hex()} (sub_5879E3 reads +2B (mult,pcroom) when f1==0 & f2 in 97/99)")
                return self._finish("Game_ItemPickedUp (sub_4ECAAA -> sub_5879E3/sub_587F30)", out, r, payload)

            if direction == "s2c" and op == 142:
                add("slot", "u8", r.u8())
                add("row", "u8", r.u8())
                add("col", "u8", r.u8())
                return self._finish("Game_TileBreak (sub_4EB01C)", out, r, payload)

            if direction == "s2c" and op == 144:
                b0 = r.u8()
                act = b0 >> 4
                add("slot", "u8", b0 & 0x0F)
                add("action", "u8", act)
                add("px", "u16", r.u16())
                add("py", "u16", r.u16())
                if act == 0:
                    add("b", "u8", r.u8()); add("a", "u8", r.u8()); add("flag", "u8", r.u8())
                elif act == 3:
                    add("flag", "u8", r.u8())
                elif act == 4:
                    add("targetSlot", "u8", r.u8())
                    cnt = r.u8(); add("count", "u8", cnt)
                    for i in range(cnt):
                        add(f"items[{i}].row", "u8", r.u8())
                        add(f"items[{i}].col", "u8", r.u8())
                        add(f"items[{i}].instId", "u8", r.u8())
                elif act == 5:
                    cnt = r.u8(); add("count", "u8", cnt)
                    for i in range(cnt):
                        add(f"members[{i}].slot", "u8", r.u8())
                        add(f"members[{i}].x", "u16", r.u16())
                        add(f"members[{i}].y", "u16", r.u16())
                elif act == 9:
                    add("row", "u8", r.u8()); add("col", "u8", r.u8()); add("packed", "u8", r.u8())
                elif act == 12:
                    add("targetSlot", "u8", r.u8())
                    if r.remaining >= 4:
                        add("msgId (sender only)", "u32", r.u32())
                elif act == 14:
                    add("sndId", "u8", r.u8()); add("flag", "u8", r.u8())
                elif act == 15:
                    if r.remaining:  # sender only: u8 hasVal (+ u32 msgId if hasVal != 0)
                        hv = r.u8(); add("hasVal (sender only)", "u8", hv)
                        if hv != 0 and r.remaining >= 4:
                            add("msgId (sender only)", "u32", r.u32())
                elif act not in (1, 2, 6, 7, 8, 10, 11, 13):
                    return None
                return self._finish("Game_PlayerActionBroadcast (sub_4F267E, mirror of C->S 113)", out, r, payload)

            if direction == "s2c" and op == 145:
                fl = r.u8(); add("flag", "u8", fl)
                if fl == 0:
                    add("x", "u16", r.u16())
                    add("y", "u16", r.u16())
                    add("dirOrVal", "u8", r.u8())
                    add("dist", "u16", r.u16())
                return self._finish("Game_DartSpawn (sub_4EA9CC -> CGODart)", out, r, payload)

            if direction == "s2c" and op == 151:
                add("a", "u16", r.u16())
                add("b", "u16", r.u16())
                groups = r.u8(); add("groups", "u8", groups)
                for gi in range(groups):
                    cc = r.u8(); add(f"group[{gi}].cellCnt", "u8", cc)
                    add(f"group[{gi}].attrKey", "u16", r.u16())
                    for ci in range(cc):
                        add(f"group[{gi}].cell[{ci}].instId", "u8", r.u8())
                        add(f"group[{gi}].cell[{ci}].col", "u8", r.u8())
                        add(f"group[{gi}].cell[{ci}].row", "u8", r.u8())
                return self._finish("Game_ItemBatchDrop (sub_4F24A6; cell order instId,col,row)", out, r, payload)

            if direction == "s2c" and op == 154:
                add("row", "u8", r.u8())
                add("col", "u8", r.u8())
                sv = r.u8()
                d = sv & 0x0F
                dirs = {0: "L", 1: "U", 2: "R", 3: "D"}
                add("slot", "u8(hi)", sv >> 4)
                add("dir", "u8(lo)", f"{d} ({dirs.get(d, '?')}, player anim {d + 35})", d)
                return self._finish(
                    "Game_DrillBoxAck (sub_4ECD11; reply to C->S 123: sub_45DA62 box dmg/break + itemSeed drop)",
                    out, r, payload)

            if direction == "s2c" and op == 156:
                add("ghostSlot", "u8", r.u8())
                tf = r.u8()
                add("slotFlags", "u8", f"0x{tf:02X} (low4=ownerSlot, b7=spawn)", tf)
                if tf & 0x80:
                    add("row", "u8", r.u8()); add("col", "u8", r.u8())
                return self._finish("Game_GhostSlotSync (sub_4ECDDB -> sub_456811 'Game/Ghost')", out, r, payload)

            if direction == "s2c" and op == 157:
                add("ghostSlot", "u8", r.u8())
                return self._finish(
                    "Game_GhostSlotEnd (sub_4ECEF0: ghost[ghostSlot] vtbl+88(anim=17), sfx 35; "
                    "if !sub_4567CE clear UDP peer map this+3*ghost.ownerSlot+16058 = -1)",
                    out, r, payload)

            if direction == "s2c" and op == 165:
                add("slot", "u8", r.u8())
                add("x", "u16", r.u16())
                add("y", "u16", r.u16())
                return self._finish("Game_PlayerWarp (sub_4EAC12)", out, r, payload)

            if direction == "s2c" and op == 167:
                add("val", "u32", r.u32())
                cnt = r.u8(); add("count", "u8", cnt)
                for i in range(cnt):
                    add(f"slots[{i}]", "u8", r.u8())
                return self._finish("Game_BonusSlots (sub_4EE4DF)", out, r, payload)

            if direction == "s2c" and op == 170:
                add("typeId", "u8", r.u8())
                add("instId", "u8", r.u8())
                add("a", "u32", r.u32())
                add("b", "u32", r.u32())
                add("x", "u8", r.u8())
                add("y", "u8", r.u8())
                return self._finish("Game_ObjectSpawn12 (sub_4EAA9C)", out, r, payload)

            if direction == "s2c" and op == 173:
                add("a", "u32", r.u32())
                add("b", "u32", r.u32())
                add("dropRate", "u8", r.u8())
                cnt = r.u8(); add("count", "u8", cnt)
                for i in range(cnt):
                    add(f"drop[{i}].typeId", "u8", r.u8())
                    add(f"drop[{i}].weightCnt", "u8", r.u8())
                return self._finish("Game_DropTable (sub_4EE764 -> sub_4EB37A 100-slot pool)", out, r, payload)

            if direction == "s2c" and op == 174:
                add("val", "u16", r.u16())
                return self._finish("Game_TimerOrCounter16 (sub_4EA592)", out, r, payload)

            if direction == "s2c" and op == 158:
                add("slot", "u8", r.u8())
                return self._finish(
                    "Game_PlayerDeath (sub_4F13F5 -> sub_4E0C44 -> CGOBomber::sub_44A253: anim 43, "
                    "+50416=1 dead flag, RebirthToGhost event)",
                    out, r, payload)

            if direction == "s2c" and op == 180:
                add("instId", "u8", r.u8())  # == CItemSpotOwner pool index
                add("typeId", "u8", r.u8())
                add("row", "u8", r.u8())
                add("col", "u8", r.u8())
                return self._finish("Game_ItemSpawnAtCell (sub_4EAC86 -> sub_4E2338; [poolIdx,typeId,row,col])",
                                    out, r, payload)

            if direction == "s2c" and op == 181:
                add("slot", "u8", r.u8())
                add("instId", "u8", r.u8())  # == CItemSpotOwner pool index
                add("row", "u8", r.u8())
                add("col", "u8", r.u8())
                return self._finish(
                    "Game_CarriedItemScatterSpawn (sub_4EEC85 -> sub_4E2234; broadcast of C->S 142)",
                    out, r, payload)

            if direction == "s2c" and op == 146:
                fl = r.u8()
                add("slot", "u8", fl & 0x0F)
                add("flags", "u8", f"0x{fl:02X} (b6,b7)", fl)
                add("tileX", "u8", r.u8())
                add("tileY", "u8", r.u8())
                return self._finish("Game_MapObjectState (sub_4EEB75)", out, r, payload)

            if direction == "s2c" and op == 149:
                add("componentId", "u16", r.u16())
                if r.remaining:
                    add("componentPayload", f"raw[{r.remaining}]", r.raw(r.remaining).hex())
                return self._finish("Game_ComponentDispatch (sub_4EB0BB -> component vtbl+100)", out, r, payload)

            if direction == "s2c" and op == 166:
                m = r.u8(); add("mode", "u8", m)
                add("tick", "u32", r.u32())
                if m == 1:
                    add("mapOrId", "u16", r.u16())
                    add("scores[8]", "raw[8]", r.raw(8).hex())
                elif 2 <= m <= 5:
                    add("mapOrId", "u16", r.u16())
                    add("subMode", "u8", r.u8())
                elif m != 0:
                    return None
                return self._finish("Game_SubRoundTransition (sub_4F59E4 -> C->S 129/130)", out, r, payload)

            if direction == "s2c" and op == 190:
                return self._finish("Game_BadNetworkKick (sub_4F054D: empty -> 'BadNetwork')", out, r, payload)

            if direction == "s2c" and op == 191:
                add("slot", "u8", r.u8())
                return self._finish("BannedByHackKick (sub_4F0621 / sub_4AD3CA: u8 slot -> 'BannedByHack2')",
                                    out, r, payload)

            if direction == "s2c" and op == 153:
                kind = r.u8()
                add("resultKind", "u8", f"{kind} (-> stage {19 if kind == 3 else 12})", kind)
                add("v93", "u8", r.u8())
                for i in range(3):
                    emp = r.u8(); add(f"slot[{i}].empty", "u8", emp)
                    if emp == 0:
                        return None  # full CUser branch only needed on custom/settlement variants
                    bits = r.raw(3)
                    add(f"slot[{i}].slotBits", "raw[3]", bits.hex())
                return self._finish("Game_RoundSettle (sub_4F2D1A -> stage 12)", out, r, payload)

            if direction == "s2c" and op == 109:
                mid = r.u16()
                local = self._map_name(mid)
                add("mapId", "u16", f"{mid} ({local})" if local else mid, mid)
                add("mapGroup", "u32", r.u32())
                return self._finish("Room_MapInfo (sub_4D27E4)", out, r, payload)

            if direction == "s2c" and op == 112:
                code = r.u8()
                errs = {0: "Accept/DisableStart", 1: "CantDecideMap", 2: "AllMustReady",
                        3: "SmallPlayerNo", 4: "SmallMapPlayer", 5: "SmallTeamNo",
                        6: "TeamDoesntMatch", 7: "PremiumOnly", 9: "GradeOrItemCheck"}
                add("code", "u8", f"{code} ({errs[code]})" if code in errs else code, code)
                return self._finish("Room_GameStartFail (sub_4D9F26)", out, r, payload)

            if direction == "s2c" and op == 113:
                for s in range(8):
                    empty = r.u8()
                    p = f"slot[{s}]"
                    add(p + ".empty", "u8", empty)
                    if empty:
                        add(p + ".slotBits", "raw[3]", r.raw(3).hex())
                    else:
                        add(p + ".uid", "u32", r.u32())
                        add(p + ".nick", "str", r.string())
                        for nm, fn in (("grade", r.u8), ("f48", r.u8), ("exp", r.u32), ("f84", r.u16),
                                       ("lucci", r.u32), ("f120", r.u32), ("f108", r.u32), ("f72", r.u32),
                                       ("f144", r.u8), ("win", r.u16), ("f192", r.u16),
                                       ("f204", r.u16), ("f216", r.u16)):
                            add(p + "." + nm, fn.__name__, fn())
                        bits = r.raw(3)
                        add(p + ".slotBits", "raw[3]",
                            f"{bits.hex()} (ready={bits[0]&1}, chief={(bits[0]>>2)&1}, char={bits[1]&0x3F}, team={bits[2]&0x1F})")
                        add(p + ".f40", "u8", r.u8())
                        add(p + ".Feat15.str", "str", r.string())
                        add(p + ".Feat15.u32", "u32", r.u32())
                        n1 = r.u8()
                        if n1:
                            r.u8()
                            for j in range(n1):
                                r.u8(); r.u16()
                        n2 = r.u8()
                        if n2:
                            r.u8()
                            for j in range(n2):
                                r.u32(); r.u32(); r.u32()
                        r.u8(); r.u8(); r.u8(); r.u32()
                        n3 = r.u8()
                        for _ in range(n3):
                            r.u32(); r.u32(); r.u32()
                        add(p + ".accessories", "CSlotAccessoryPacket", f"n1={n1}, n2={n2}, n3={n3}", 0)
                add("itemSeed", "u32(CItemBoxOwner LCG)", f"0x{(v := r.u32()):08X}", v)
                mid = r.u16()
                local = self._map_name(mid)
                add("mapId", "u16", f"{mid} ({local})" if local else mid, mid)
                mname = r.string()
                add("mapName", "str", mname)
                if local is not None:
                    ok = local.startswith(mname)
                    add("mapNameValid", "check(sub_4E7DCE)",
                        f"{'OK' if ok else 'MISMATCH -> InvalidMapReturnToLobby'} ({mname!r} vs {local!r})",
                        int(ok))
                add("mapGroup", "u32", r.u32())
                add("f2002", "u8", r.u8())
                add("f2041", "u8", r.u8())
                nspawn = r.u8(); add("spawnCount", "u8", nspawn)
                if nspawn > 64:
                    return None
                for j in range(nspawn):
                    sl, spawn_idx, char_id, team, disc, val = (
                        r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u32())
                    add(f"spawn[{j}]", "9B",
                        f"slot={sl} spawnIdx(f561)={spawn_idx} charId(f489)={char_id} "
                        f"team(f525)={team} val={val:#x}", sl)
                has_esfn = r.u8(); add("hasEsfn", "u8", has_esfn)
                if has_esfn:
                    raw = r.smartstream()
                    add("esfnSmartstream", "smartstream", f"<{len(raw)}B esfn.ssd>", len(raw))
                return self._finish("Game_LoadMap (sub_4D9F8A)", out, r, payload)

            if direction == "s2c" and op == 135:
                add("clockSeed", "u32(CGameClock+20)", f"0x{(v := r.u32()):08X}", v)
                add("localSlot", "u32", r.u32())
                add("timer1Sec", "u32", r.u32())
                add("timer2Sec", "u32", r.u32())
                add("f16188", "u32", r.u32())
                add("flag", "u8", r.u8())
                rip = r.u32()
                add("relayIp", "u32(inet_aton)",
                    socket.inet_ntoa(struct.pack("<I", rip)) if rip else "0.0.0.0 (disabled)", rip)
                add("relayPort", "u16", r.u16())
                add("udpMode", "u8", r.u8())
                for k in range(10):
                    present = r.u8()
                    add(f"peer[{k}].present", "u8", present)
                    if present:
                        cands = []
                        for c in range(3):
                            ipn = r.u32()
                            port = r.u16()
                            cands.append(f"{socket.inet_ntoa(struct.pack('>I', ipn))}:{port}")
                        add(f"peer[{k}].candidates", "3x(ipNet,u16)", cands)
                return self._finish("Game_RoundStart (sub_4F2065)", out, r, payload)

            if direction == "s2c" and op in (5, 6):
                add("code", "u8", r.u8())
                return self._finish("CheckId_Result" if op == 5 else "Register_Result", out, r, payload)

            if direction == "c2s" and op == 0:
                for i, nm in enumerate(("ver_fxdynimginfo", "ver_csysstr", "ver_multisvr", "clientBuild")):
                    v = r.u32(); add(nm, "u32", f"0x{v:08X}", v)
                return self._finish("StageB_ClientHello (sub_5A1E40)", out, r, payload)

            if direction == "c2s" and op == 31:
                n = r.u8(); add("count", "u8", n)
                if not (1 <= n <= 2):
                    return None
                for i in range(n):
                    add(f"acct[{i}].id", "encstr(0x11223344)", r.encstring_bytes(0x11223344).decode("cp950", "replace"))
                    add(f"acct[{i}].secret", "encstr(0x44332211)", r.encstring_bytes(0x44332211).decode("cp950", "replace"))
                return self._finish("Login_AccountList (sub_5D8494)", out, r, payload)

            if direction == "c2s" and op == 11:
                add("giBlob", "encstr(0x11223344)", r.encstring_bytes(0x11223344).decode("cp950", "replace"))
                add("token", "encstr(0xAABBCCDD)", r.encstring_bytes(0xAABBCCDD).decode("cp950", "replace"))
                add("mac16", "raw[16]", r.raw(16).hex())
                add("loginFlag", "u32", r.u32())
                return self._finish("Login_WebTokenAuth (sub_5D85A0)", out, r, payload)

            if direction == "c2s" and op == 14:
                add("timeGetTime", "u32", r.u32())
                if r.remaining >= 4:
                    add("counter", "u32", r.u32())
                return self._finish("Ping_KeepAlive (sub_5AA9CC)", out, r, payload)

        except (bc.PacketCodecError, struct.error, OSError):
            return None
        return None

    def _map_name(self, map_id: int) -> Optional[str]:
        if not hasattr(self, "_maps"):
            try:
                self._maps = {int(m["map_id"]): str(m["name"]) for m in br.load_map_table()}
            except Exception:
                self._maps = {}
        return self._maps.get(map_id)

    @staticmethod
    def _finish(name: str, fields: List[Dict[str, Any]], r: bc.PacketReader,
                payload: bytes, meta: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        consumed = len(payload) - r.remaining
        res: Dict[str, Any] = {
            "name": name, "fields": fields, "consumed": consumed, "total": len(payload),
            "verified_layout": True,
        }
        if r.remaining:
            # A verified layout with leftover bytes means our assumption (e.g. op 0 vs UDP) was wrong.
            if name.startswith(("StageB", "Login_", "Ping_")):
                return None
            res["trailing_hex"] = payload[consumed:].hex()
        if meta:
            res["meta"] = meta
        return res


# ===========================================================================
# 2. Stream frame decoder (state machine + optional mid-stream resync)
# ===========================================================================

def _safe_peek_length(buf: bytes, mode: int, is_connect: bool = False) -> Optional[int]:
    """peek_frame_length now raises PacketCodecError on impossible lengths (>1 MiB / < op_len).
    Stream re-synchronization treats those as 'not a frame header here' instead of crashing."""
    try:
        return bc.peek_frame_length(buf, mode, is_connect=is_connect)
    except bc.PacketCodecError:
        return None


@dataclass
class DirectionStream:
    direction: str                       # 'c2s' | 's2c'
    state: bc.SocketCipherState
    mode: int                            # preferred frame mode
    is_connect: bool = False
    buf: bytearray = field(default_factory=bytearray)
    auto_mode: bool = True
    resync: bool = False
    frame_count: int = 0


class SessionInspector:
    """Tracks one TCP connection (or standalone hex stream) in both directions."""

    def __init__(self, decoder: PayloadDecoder, s2c_mode: int = 0, c2s_mode: int = 2,
                 key_a: Optional[int] = None, auto_mode: bool = True, resync: bool = False):
        self.decoder = decoder
        self.auto_mode = auto_mode
        self.s2c = DirectionStream("s2c", bc.SocketCipherState(is_server=False), s2c_mode,
                                   is_connect=(s2c_mode == 0), auto_mode=auto_mode, resync=resync)
        self.c2s = DirectionStream("c2s", bc.SocketCipherState(is_server=True), c2s_mode,
                                   is_connect=False, auto_mode=auto_mode, resync=resync)
        if key_a is not None:
            self.s2c.state.set_key_a(key_a)
            self.c2s.state.set_key_a(key_a)
        self.saw_stage_a = False

    def _sync_key(self):
        if self.s2c.state.synced:
            self.c2s.state.key_a = self.s2c.state.key_a
            self.c2s.state.synced = True

    def feed(self, direction: str, data: bytes, ts: Optional[float] = None,
             label: str = "") -> List[Dict[str, Any]]:
        st = self.s2c if direction == "s2c" else self.c2s
        st.buf.extend(data)
        results = []
        while st.buf:
            self._sync_key()
            attempt = self._try_parse_one(st)
            if attempt is None:
                break
            frame, pkt, used_mode, used_conn, note = attempt
            del st.buf[:len(frame)]
            st.mode = used_mode
            st.is_connect = used_conn
            st.frame_count += 1
            dec = self.decoder.decode(pkt.opcode, pkt.payload, used_mode, direction, used_conn)
            meta = dec.get("meta") or {}
            if "key_a" in meta:
                self.s2c.state.set_key_a(meta["key_a"])
                self.c2s.state.set_key_a(meta["key_a"])
            if "next_s2c_mode" in meta and direction == "s2c":
                self.s2c.mode = meta["next_s2c_mode"]
                self.s2c.is_connect = False
                self.saw_stage_a = True
            rec = {
                "ts": ts, "label": label, "direction": direction,
                "mode": used_mode, "framing": "Connect" if used_conn else "Normal",
                "opcode": pkt.opcode, "opcode_hex": f"0x{pkt.opcode:02X}",
                "ctr": pkt.ctr, "check_byte": f"0x{pkt.check_byte:02X}",
                "wire_len": len(frame), "payload_len": len(pkt.payload),
                "decoded": dec,
            }
            if note:
                rec["note"] = note
            results.append(rec)
        return results

    def _try_parse_one(self, st: DirectionStream):
        if len(st.buf) < 3:
            return None
        # 1. Preferred (mode, framing): if header declares a plausible frame that has not fully
        #    arrived yet, WAIT for more bytes instead of misparsing a prefix as another mode.
        pref_total = _safe_peek_length(bytes(st.buf), st.mode, st.is_connect)
        if pref_total is not None and pref_total <= 0x1FFFE and pref_total > len(st.buf):
            if not st.auto_mode or st.frame_count > 0 or st.direction == "s2c":
                return None

        if not st.auto_mode:
            modes, conns = [st.mode], [st.is_connect]
        else:
            # Avoid checksum-less mode 0 except for the initial expected framing.
            modes = list(dict.fromkeys([st.mode, 3, 2, 1]))
            if st.mode == 0:
                modes = [st.mode, 3, 2, 1]
            conns = [st.is_connect]
            if st.frame_count == 0:
                conns = [st.is_connect, not st.is_connect]

        for conn in conns:
            for m in modes:
                total = _safe_peek_length(bytes(st.buf), m, conn)
                if total is None or total > len(st.buf) or total > 0x1FFFE:
                    continue
                frame = bytes(st.buf[:total])
                trial = copy.copy(st.state)
                try:
                    pkt = bc.parse_frame(frame, m, trial, is_connect=conn)
                except bc.PacketCodecError:
                    if st.resync and not conn and m == st.mode:
                        found = self._try_resync(st, frame, m)
                        if found is not None:
                            pkt, k = found
                            st.state.ctr_r = (40 + 3 * (k + 1)) & 0xFFFFFFFF
                            return frame, pkt, m, conn, f"resynced ctr=40+3*{k} ({40 + 3 * k})"
                    continue
                st.state.ctr_r = trial.ctr_r
                st.state.key_a = trial.key_a
                st.state.synced = trial.synced
                note = f"auto mode={m} {'Connect' if conn else 'Normal'}" if (m != st.mode or conn != st.is_connect) else ""
                return frame, pkt, m, conn, note
        return None

    def _try_resync(self, st: DirectionStream, frame: bytes, mode: int):
        lay = bc._layout(mode, False)
        blen = len(frame) - lay.overhead
        if blen < 2:
            return None
        enc_body = frame[lay.body_off:lay.body_off + blen]
        chk = frame[0]
        # O(1) check-byte solve: ctr = 40 + 3*k, and 3 * 171 == 1 (mod 256).
        # ((key_a + k2) ^ (kX + 40 + 3*k)) & 0xFF == chk  =>  unique k mod 256.
        if st.direction == "s2c" and not st.state.synced:
            k_residues = range(0, 256)
        else:
            kx = st.state.k1 if st.direction == "c2s" else st.state.k0
            target = (chk ^ ((st.state.key_a + st.state.k2) & 0xFF)) & 0xFF
            k0_res = ((target - ((kx + 40) & 0xFF)) * 171) & 0xFF
            k_residues = (k0_res,)
        for r0 in k_residues:
            for k in range(r0, 50000, 256):
                ctr = 40 + 3 * k
                body = bc.rolling_xor_decrypt(enc_body, ctr)
                if mode == 1:
                    trailer = struct.unpack_from(">I", frame, len(frame) - 4)[0]
                    if bc.crc32_bnb(ctr, body) != trailer:
                        continue
                elif mode in (2, 3):
                    if bc.crc8_bnb(ctr & 0xFF, body) != frame[-1]:
                        continue
                else:
                    continue
                op = bc.decode_u16(body[:2], mode)
                if op > 344:
                    continue
                pkt = bc.DecodedPacket(opcode=op, body=body, payload=body[2:], mode=mode,
                                       is_connect=False, ctr=ctr, check_byte=chk, raw_frame=frame)
                return pkt, k
        return None


# ===========================================================================
# 3. UDP decoder
# ===========================================================================

def decode_udp_datagram(decoder: PayloadDecoder, data: bytes, ts: Optional[float] = None,
                        label: str = "", direction: str = "c2s") -> List[Dict[str, Any]]:
    out = []
    try:
        frames = bc.udp_decode_datagram(data)
    except bc.PacketCodecError as exc:
        return [{"ts": ts, "label": label, "transport": "UDP", "error": str(exc), "raw_hex": data.hex()}]
    for fr in frames:
        rec: Dict[str, Any] = {"ts": ts, "label": label, "transport": "UDP", "direction": direction,
                               "wire_len": len(fr) + 2}
        # Server-relay fallback prefix (CUDPPeer::sub_5EC374 once peer+76==1 via local C->S 149
        # sub_5ECBF0 or S->C 125, with relayIp != 0): [u32 BE my_uid][u32 BE peer_uid][raw inner].
        # Before fallback (peer+76==0), real TW clients send RAW inner frames directly.
        # Raw inner layouts:
        #   type 0: [0, 0|1, targetSlot]  (3B hole punch — byte1 is a FLAG, not senderSlot!)
        #   type 1: [1, senderSlot, u16 BE op, payload...]
        #   type 4: [4]                   (1B keepalive, sub_5EC943 -> sub_5ECA51; NO pong;
        #                                  9B total when carrying the 8B relay prefix)
        suid = tuid = None
        if len(fr) >= 9 and fr[8] in (0, 1, 4):
            inner = fr[8:]
            if fr[0] in (0, 4):
                suid, tuid = struct.unpack_from(">II", fr, 0)
                fr = inner
            elif fr[0] == 1:
                # Real TW traffic is raw: prefer direct when it decodes byte-exact.
                exact_pref = False
                if inner[0] == 0 and len(inner) == 3:
                    exact_pref = True
                elif inner[0] == 4 and len(inner) == 1:
                    exact_pref = True
                elif inner[0] == 1 and len(inner) >= 4:
                    pop = struct.unpack_from(">H", inner, 2)[0]
                    pd = decoder.decode(pop, inner[4:], 0, direction, False)
                    exact_pref = pd["consumed"] == pd["total"] and "error" not in pd
                exact_direct = False
                if len(fr) >= 4:
                    dop = struct.unpack_from(">H", fr, 2)[0]
                    dd = decoder.decode(dop, fr[4:], 0, direction, False)
                    exact_direct = dd["consumed"] == dd["total"] and "error" not in dd
                if exact_pref and not exact_direct:
                    suid, tuid = struct.unpack_from(">II", fr, 0)
                    fr = inner
            else:
                suid, tuid = struct.unpack_from(">II", fr, 0)
                fr = inner
        if suid is not None:
            rec["relay_sender_uid"] = suid
            rec["relay_target_token"] = tuid
        ptype = fr[0] if fr else None
        if ptype == 0 and len(fr) >= 3:
            rec["peer_type"] = "HolePunch"
            rec["punch_flag"] = fr[1] & 1
            rec["target_slot"] = fr[2]
        elif ptype == 1 and len(fr) >= 4:
            rec["peer_type"] = "Game"
            rec["sender_slot"] = rec["peer_slot"] = fr[1]
            op = struct.unpack_from(">H", fr, 2)[0]
            rec["opcode"] = op
            rec["opcode_hex"] = f"0x{op:02X}"
            rec["decoded"] = decoder.decode(op, fr[4:], 0, direction, False)
        elif ptype == 4 and len(fr) == 1:
            rec["peer_type"] = "KeepAlive"
        else:
            rec["peer_type"] = f"Unknown({ptype})"
            rec["payload_hex"] = fr.hex()
        out.append(rec)
    return out


# ===========================================================================
# 4. Pure-stdlib PCAP / PCAPNG + IPv4/TCP/UDP reader
# ===========================================================================

@dataclass
class CapturedSegment:
    ts: float
    src: str
    sport: int
    dst: str
    dport: int
    proto: int                  # 6=TCP, 17=UDP
    seq: int
    flags: int
    payload: bytes


def _raw_eth_type(pkt: bytes) -> Optional[int]:
    if not pkt:
        return None
    ver = pkt[0] >> 4
    if ver == 4:
        return 0x0800
    if ver == 6:
        return 0x86DD
    return None


def _parse_link_packet(linktype: int, pkt: bytes) -> Optional[Tuple[int, bytes]]:
    if linktype == 1:  # Ethernet (incl. 802.1Q / QinQ VLAN tags)
        if len(pkt) < 14:
            return None
        eth_type = struct.unpack_from(">H", pkt, 12)[0]
        off = 14
        tags = 0
        while eth_type in (0x8100, 0x88A8, 0x9100) and len(pkt) >= off + 4 and tags < 4:
            eth_type = struct.unpack_from(">H", pkt, off + 2)[0]
            off += 4
            tags += 1
        if eth_type not in (0x0800, 0x86DD):
            return None
        return eth_type, pkt[off:]
    if linktype in (12, 101):  # DLT_RAW (OpenBSD=12 / tcpdump LINKTYPE_RAW=101): sniff IP version
        et = _raw_eth_type(pkt)
        return (et, pkt) if et is not None else None
    if linktype == 228:  # LINKTYPE_IPV4
        return 0x0800, pkt
    if linktype == 229:  # LINKTYPE_IPV6
        return 0x86DD, pkt
    if linktype == 113:  # Linux SLL
        if len(pkt) < 16:
            return None
        return struct.unpack_from(">H", pkt, 14)[0], pkt[16:]
    if linktype == 276:  # Linux SLL2
        if len(pkt) < 20:
            return None
        return struct.unpack_from(">H", pkt, 0)[0], pkt[20:]
    if linktype in (0, 108):  # BSD NULL (host-endian AF) / LOOP (BE AF)
        if len(pkt) < 4:
            return None
        fam_le, fam_be = struct.unpack_from("<I", pkt, 0)[0], struct.unpack_from(">I", pkt, 0)[0]
        fams = {fam_le, fam_be} if linktype == 0 else {fam_be}
        if 2 in fams:
            return 0x0800, pkt[4:]
        if fams & {10, 24, 28, 30}:  # AF_INET6 across Linux/BSD/Darwin
            return 0x86DD, pkt[4:]
        et = _raw_eth_type(pkt[4:])
        return (et, pkt[4:]) if et is not None else None
    return None


def _parse_l4(proto: int, l4: bytes, ts: float, src: str, dst: str) -> Optional[CapturedSegment]:
    if proto == 6 and len(l4) >= 20:
        sport, dport, seq = struct.unpack_from(">HHI", l4, 0)
        doff = (l4[12] >> 4) * 4
        if doff < 20 or len(l4) < doff:
            return None
        flags = l4[13]
        return CapturedSegment(ts, src, sport, dst, dport, proto, seq, flags, l4[doff:])
    if proto == 17 and len(l4) >= 8:
        sport, dport, ulen = struct.unpack_from(">HHH", l4, 0)
        payload = l4[8:min(len(l4), ulen)] if ulen >= 8 else l4[8:]
        return CapturedSegment(ts, src, sport, dst, dport, proto, 0, 0, payload)
    return None


def _parse_inet(eth_type: int, data: bytes, ts: float) -> Optional[CapturedSegment]:
    if not data:
        return None
    ver = data[0] >> 4
    if (eth_type == 0x0800 or (eth_type not in (0x0800, 0x86DD) and ver == 4)) and ver == 4:
        if len(data) < 20:
            return None
        ihl = (data[0] & 0xF) * 4
        if ihl < 20 or len(data) < ihl:
            return None
        total_len = struct.unpack_from(">H", data, 2)[0]
        frag = struct.unpack_from(">H", data, 6)[0]
        if frag & 0x1FFF:  # non-first fragment: no L4 header present
            return None
        proto = data[9]
        src = socket.inet_ntoa(data[12:16])
        dst = socket.inet_ntoa(data[16:20])
        end = min(len(data), total_len) if total_len >= ihl else len(data)
        return _parse_l4(proto, data[ihl:end], ts, src, dst)
    if (eth_type == 0x86DD or (eth_type not in (0x0800, 0x86DD) and ver == 6)) and ver == 6:
        if len(data) < 40:
            return None
        plen = struct.unpack_from(">H", data, 4)[0]
        nh = data[6]
        src = socket.inet_ntop(socket.AF_INET6, data[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, data[24:40])
        end = min(len(data), 40 + plen) if plen else len(data)  # plen==0: jumbogram/snapshot
        off = 40
        # Bounded walk over IPv6 extension headers (Hop-by-Hop/Routing/DstOpts/Fragment/AH).
        for _ in range(8):
            if nh in (6, 17):
                return _parse_l4(nh, data[off:end], ts, src, dst)
            if nh in (0, 43, 60):
                if off + 2 > end:
                    return None
                nxt, hlen = data[off], (data[off + 1] + 1) * 8
            elif nh == 44:  # Fragment header: fixed 8B; skip non-first fragments
                if off + 8 > end:
                    return None
                nxt = data[off]
                frag_off = struct.unpack_from(">H", data, off + 2)[0] >> 3
                if frag_off:
                    return None
                hlen = 8
            elif nh == 51:  # AH: (payloadLen + 2) * 4
                if off + 2 > end:
                    return None
                nxt, hlen = data[off], (data[off + 1] + 2) * 4
            else:
                return None
            if hlen <= 0 or off + hlen > end:
                return None
            nh, off = nxt, off + hlen
        return None
    return None


def iter_capture_packets(blob: bytes) -> Iterator[CapturedSegment]:
    if len(blob) < 4:
        return
    magic = blob[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(blob)
        return
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\x2b\xa1"):
        endian, ns = "<", magic == b"\x4d\x3c\x2b\xa1"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian, ns = ">", magic == b"\xa1\xb2\x3c\x4d"
    else:
        raise ValueError("Not a pcap/pcapng file (bad magic)")
    if len(blob) < 24:
        return
    linktype = struct.unpack_from(endian + "I", blob, 20)[0] & 0xFFFF
    off = 24
    div = 1e9 if ns else 1e6
    while off + 16 <= len(blob):
        ts_s, ts_f, incl, _orig = struct.unpack_from(endian + "IIII", blob, off)
        off += 16
        pkt = blob[off:off + incl]
        off += incl
        lp = _parse_link_packet(linktype, pkt)
        if lp:
            seg = _parse_inet(lp[0], lp[1], ts_s + ts_f / div)
            if seg:
                yield seg


def _iter_pcapng(blob: bytes) -> Iterator[CapturedSegment]:
    off = 0
    endian = "<"
    ifaces: List[Tuple[int, float]] = []  # (linktype, ts_divisor)
    while off + 12 <= len(blob):
        btype_raw = blob[off:off + 4]
        if btype_raw == b"\x0a\x0d\x0d\x0a":
            if off + 16 > len(blob):
                break
            bom = blob[off + 8:off + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            ifaces = []
        btype, blen = struct.unpack_from(endian + "II", blob, off)
        if blen < 12 or off + blen > len(blob):
            break
        body = blob[off + 8:off + blen - 4]
        if btype == 1 and len(body) >= 8:  # IDB
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            div = 1e6
            # options start at +8
            ooff = 8
            while ooff + 4 <= len(body):
                ocode, olen = struct.unpack_from(endian + "HH", body, ooff)
                oval = body[ooff + 4:ooff + 4 + olen]
                if ocode == 9 and len(oval) >= 1:  # if_tsresol
                    v = oval[0]
                    div = float(2 ** (v & 0x7F)) if (v & 0x80) else float(10 ** v)
                if ocode == 0:
                    break
                ooff += 4 + ((olen + 3) & ~3)
            ifaces.append((linktype, div))
        elif btype == 6 and len(body) >= 20:  # EPB
            ifid, ts_hi, ts_lo, cap_len, _orig = struct.unpack_from(endian + "IIIII", body, 0)
            if ifid < len(ifaces):
                linktype, div = ifaces[ifid]
                ts = ((ts_hi << 32) | ts_lo) / div
                lp = _parse_link_packet(linktype, body[20:20 + cap_len])
                if lp:
                    seg = _parse_inet(lp[0], lp[1], ts)
                    if seg:
                        yield seg
        elif btype == 3 and len(body) >= 4 and ifaces:  # SPB
            linktype, _ = ifaces[0]
            orig_len = struct.unpack_from(endian + "I", body, 0)[0]
            lp = _parse_link_packet(linktype, body[4:4 + min(orig_len, len(body) - 4)])
            if lp:
                seg = _parse_inet(lp[0], lp[1], 0.0)
                if seg:
                    yield seg
        off += blen


# ===========================================================================
# 5. TCP reassembly + capture processing
# ===========================================================================

@dataclass
class TCPFlow:
    client: Tuple[str, int]
    server: Tuple[str, int]
    inspector: SessionInspector
    next_seq: Dict[str, Optional[int]] = field(default_factory=lambda: {"c2s": None, "s2c": None})
    pending: Dict[str, Dict[int, bytes]] = field(default_factory=lambda: {"c2s": {}, "s2c": {}})


def process_capture(segs: Iterator[CapturedSegment], decoder: PayloadDecoder, server_port: Optional[int] = None,
                    resync: bool = False) -> List[Dict[str, Any]]:
    flows: Dict[Tuple[Tuple[str, int], Tuple[str, int]], TCPFlow] = {}
    udp_endpoints: Dict[Tuple[str, int], str] = {}
    records: List[Dict[str, Any]] = []

    def get_dir(seg: CapturedSegment) -> Optional[Tuple[str, TCPFlow]]:
        a, b = (seg.src, seg.sport), (seg.dst, seg.dport)
        if (a, b) in flows:
            return "c2s", flows[(a, b)]
        if (b, a) in flows:
            return "s2c", flows[(b, a)]
        if server_port is not None:
            if seg.dport == server_port:
                cli, srv = a, b
            elif seg.sport == server_port:
                return None  # wait for client SYN/data to establish
            else:
                return None
        else:
            # Heuristic: client ephemeral port >= 1024 connects to server port < 1024 or 8000..9999, or first SYN
            if seg.flags & 0x02 and not (seg.flags & 0x10):  # SYN
                cli, srv = a, b
            elif seg.flags & 0x12 == 0x12:  # SYN-ACK without SYN seen
                return None
            elif seg.sport >= 1024 and seg.sport > seg.dport:
                cli, srv = a, b
            else:
                cli, srv = b, a
        fl = TCPFlow(cli, srv, SessionInspector(decoder, s2c_mode=0, c2s_mode=2, auto_mode=True, resync=resync))
        flows[(cli, srv)] = fl
        udp_endpoints[cli] = "c2s"
        return ("c2s" if (a, b) == (cli, srv) else "s2c"), fl

    for seg in segs:
        if seg.proto == 17:
            if server_port is not None and seg.dport not in range(9200, 9999) and seg.sport not in range(9200, 9999):
                if server_port not in (seg.sport, seg.dport) and (server_port + 1) not in (seg.sport, seg.dport):
                    continue
            direction = "c2s" if 9200 <= seg.sport <= 9998 else "s2c"
            lbl = f"{seg.src}:{seg.sport} -> {seg.dst}:{seg.dport}"
            records.extend(decode_udp_datagram(decoder, seg.payload, seg.ts, lbl, direction))
            continue

        got = get_dir(seg)
        if got is None:
            continue
        direction, fl = got
        lbl = f"{fl.client[0]}:{fl.client[1]} -> {fl.server[0]}:{fl.server[1]}"
        if seg.flags & 0x04:  # RST
            fl.next_seq[direction] = None
            fl.pending[direction].clear()
            continue
        if not seg.payload:
            continue
        seq = seg.seq
        ns = fl.next_seq[direction]
        if ns is None:
            fl.next_seq[direction] = (seq + len(seg.payload)) & 0xFFFFFFFF
            payload = seg.payload
        else:
            diff = (seq - ns) & 0xFFFFFFFF
            if diff == 0:
                fl.next_seq[direction] = (ns + len(seg.payload)) & 0xFFFFFFFF
                payload = seg.payload
                # drain any queued out-of-order segments
                while fl.next_seq[direction] in fl.pending[direction]:
                    nxt = fl.pending[direction].pop(fl.next_seq[direction])
                    fl.next_seq[direction] = (fl.next_seq[direction] + len(nxt)) & 0xFFFFFFFF
                    payload += nxt
            elif diff > 0x7FFFFFFF:
                # Retransmission / overlap: trim already-seen prefix
                overlap = (ns - seq) & 0xFFFFFFFF
                if overlap >= len(seg.payload):
                    continue
                payload = seg.payload[overlap:]
                fl.next_seq[direction] = (ns + len(payload)) & 0xFFFFFFFF
            else:
                # Future out-of-order segment: queue it
                if seq not in fl.pending[direction] or len(seg.payload) > len(fl.pending[direction][seq]):
                    fl.pending[direction][seq] = seg.payload
                if len(fl.pending[direction]) > 64:
                    # Large gap (capture drop): jump to earliest queued segment and allow resync
                    first_seq = min(fl.pending[direction], key=lambda s: (s - ns) & 0xFFFFFFFF)
                    payload = fl.pending[direction].pop(first_seq)
                    fl.next_seq[direction] = (first_seq + len(payload)) & 0xFFFFFFFF
                    fl.inspector.s2c.buf.clear() if direction == "s2c" else fl.inspector.c2s.buf.clear()
                else:
                    continue
        records.extend(fl.inspector.feed(direction, payload, seg.ts, lbl))
    return records


# ===========================================================================
# 6. Hex / text log ingestion & formatting
# ===========================================================================

_DIR_PREFIX = re.compile(r"^\s*(?:(?:\[|\()?([cs]\s*(?:->|→|:)\s*[sc]|send|recv|sent|received|TX|RX)(?:\]|\))?[:\s-]*)", re.I)


def parse_hex_text(text: str, default_dir: str) -> List[Tuple[str, bytes]]:
    """Extract (direction, bytes) records from raw hex, Frida logs, or x64dbg dumps."""
    cleaned_lines = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        d = default_dir
        m = _DIR_PREFIX.match(line)
        if m:
            tag = m.group(1).lower().replace(" ", "")
            if tag.startswith("c") or tag in ("send", "sent", "tx"):
                d = "c2s"
            elif tag.startswith("s") or tag in ("recv", "received", "rx"):
                d = "s2c"
            line = line[m.end():]
        # x64dbg hexdump: '00000000  0F 00 A5 ...  |ascii|' or '[0xADDR] 0f00...'
        line = re.sub(r"^\[?0x[0-9a-fA-F]{6,16}\]?[:\s]+", "", line)
        if "  " in line and "|" in line:
            line = line.split("|", 1)[0]
        # remove byte offsets at line start like '0000: '
        line = re.sub(r"^[0-9a-fA-F]{4,8}:\s+", "", line)
        line = re.sub(r"^[0-9a-fA-F]{8}\s{2,}(?=[0-9a-fA-F]{2}(?:\s|$))", "", line)
        tokens = re.findall(r"[0-9a-fA-F]{2}", re.sub(r"0x([0-9a-fA-F]{2})", r"\1", line))
        if not tokens:
            continue
        # Verify leftover non-hex chars aren't meaningful words (other than separators)
        cleaned_lines.append((d, bytes(int(t, 16) for t in tokens)))
    return cleaned_lines


def format_record(rec: Dict[str, Any], index: int) -> str:
    lines = []
    if rec.get("transport") == "UDP":
        head = f"#{index} UDP {rec.get('direction', '?')} {rec.get('label', '')} ({rec.get('wire_len', 0)}B)"
        if "error" in rec:
            return head + f"  ERROR: {rec['error']}"
        if "opcode" in rec:
            head += f" [peer={rec.get('peer_type')} slot={rec.get('peer_slot')}] op={rec['opcode']} ({rec['opcode_hex']})"
        lines.append(head)
    else:
        ts_s = f"{rec['ts']:.6f} " if rec.get("ts") is not None else ""
        head = (f"#{index} {ts_s}{rec['direction'].upper()} {rec['framing']} m={rec['mode']} "
                f"op={rec['opcode']} ({rec['opcode_hex']}) ctr={rec['ctr']} chk={rec['check_byte']} "
                f"wire={rec['wire_len']}B payload={rec['payload_len']}B")
        if rec.get("label"):
            head += f"  [{rec['label']}]"
        lines.append(head)
    dec = rec.get("decoded")
    if dec:
        has_err = "error" in dec
        status = ("ERROR" if has_err else "OK") if dec.get("consumed") == dec.get("total") else f"PARTIAL {dec.get('consumed')}/{dec.get('total')}B"
        verified = " [verified]" if dec.get("verified_layout") else ""
        lines.append(f"  ├─ {dec.get('name', '?')} ({status}){verified}")
        fs = [f for f in dec.get("fields", []) if f.get("value") != "" or f.get("type") not in ("loop_begin", "loop_end")]
        tails = []
        if "error" in dec:
            tails.append(f"!! {dec['error']}")
        if "trailing_hex" in dec:
            th = dec["trailing_hex"]
            tails.append(f"trailing ({len(th) // 2}B): {th[:96]}{'…' if len(th) > 96 else ''}")
        if "raw_payload_hex" in dec:
            rh = dec["raw_payload_hex"]
            tails.append(f"raw ({len(rh) // 2}B): {rh[:96]}{'…' if len(rh) > 96 else ''}")
        if "note" in dec:
            tails.append(f"note: {dec['note']}")
        total_rows = len(fs) + len(tails)
        row_i = 0
        for i, f in enumerate(fs):
            row_i += 1
            branch = "└─" if row_i == total_rows else "├─"
            label = f.get("name") or f.get("member") or f"#{f.get('idx', i + 1)}"
            extra = f"  ; if {f['cond']}" if f.get("cond") else ""
            lines.append(f"  │  {branch} {label}: {f.get('type')} = {f.get('value')!r}{extra}")
        for t in tails:
            row_i += 1
            branch = "└─" if row_i == total_rows else "├─"
            lines.append(f"  │  {branch} {t}")
    elif "payload_hex" in rec:
        lines.append(f"  └─ payload: {rec['payload_hex'][:96]}")
    if rec.get("note"):
        lines.append(f"  └─ {rec['note']}")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="BnB TW wire frame / pcap / pcapng inspector")
    ap.add_argument("input", nargs="?", help=".pcap/.pcapng file or hex/log text file ('-' for stdin)")
    ap.add_argument("--hex", dest="hex_str", help="Hex frame string(s) to decode directly")
    ap.add_argument("--dir", choices=("c2s", "s2c"), default="s2c", help="Default direction for hex/log input")
    ap.add_argument("--mode", default="auto", help="Frame mode: auto, 0, 1, 2, 3 (default: auto; s2c starts Connect m0)")
    ap.add_argument("--connect", action="store_true", help="Force Connect (u8 opcode) framing for hex input")
    ap.add_argument("--key-a", type=lambda s: int(s, 0), default=None, help="Known keyA (e.g. 0x5c)")
    ap.add_argument("--port", type=int, default=None, help="Server TCP port filter for pcap files")
    ap.add_argument("--resync", action="store_true", help="Search ctr=40+3k when check byte/CRC mismatch (mid-stream captures)")
    ap.add_argument("--json", action="store_true", help="Emit JSON array instead of text tree")
    args = ap.parse_args()

    decoder = PayloadDecoder()
    records: List[Dict[str, Any]] = []

    if args.hex_str is not None:
        text = args.hex_str
        chunks = parse_hex_text(text, args.dir)
        by_dir: Dict[str, bytearray] = {"c2s": bytearray(), "s2c": bytearray()}
        # Keep per-direction concatenated bytes so multiple frames in one hex string split cleanly
        insp = SessionInspector(decoder, s2c_mode=0 if (args.connect or args.mode == "auto") else 3, c2s_mode=2,
                                key_a=args.key_a, auto_mode=(args.mode == "auto"), resync=args.resync)
        if args.mode != "auto":
            m = int(args.mode)
            insp.s2c.mode = m; insp.c2s.mode = m
        if args.connect:
            insp.s2c.is_connect = True; insp.c2s.is_connect = True
        elif args.mode == "auto":
            insp.s2c.is_connect = True  # Stage A arrives as Connect m0
        for d, b in chunks:
            records.extend(insp.feed(d, b))
    elif args.input:
        blob = sys.stdin.buffer.read() if args.input == "-" else open(args.input, "rb").read()
        if blob[:4] in (b"\x0a\x0d\x0d\x0a", b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\x2b\xa1",
                        b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            records = process_capture(iter_capture_packets(blob), decoder, args.port, args.resync)
        else:
            insp = SessionInspector(decoder, s2c_mode=0 if (args.connect or args.mode == "auto") else 3, c2s_mode=2,
                                    key_a=args.key_a, auto_mode=(args.mode == "auto"), resync=args.resync)
            if args.mode != "auto":
                m = int(args.mode)
                insp.s2c.mode = m; insp.c2s.mode = m
                insp.s2c.is_connect = args.connect; insp.c2s.is_connect = args.connect
            else:
                insp.s2c.is_connect = True
            for d, b in parse_hex_text(blob.decode("latin-1"), args.dir):
                records.extend(insp.feed(d, b))
    else:
        ap.print_help()
        return

    if args.json:
        print(json.dumps(records, ensure_ascii=False, indent=2))
    else:
        if not records:
            print("No complete frames decoded (check --mode / --key-a / --resync).")
        for i, rec in enumerate(records, 1):
            print(format_record(rec, i))


if __name__ == "__main__":
    main()
