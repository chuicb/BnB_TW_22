#!/usr/bin/env python3
"""Mechanical four-category inventory for the TS port of server/emu_server.py.

Regenerates the *candidate* lists behind the audit doc's 缺失/有疑慮/硬編碼/未實作
sections. Every list this prints is a set of hypotheses, not findings: each entry still
has to be read against the oracle. The point is that the scrub is reproducible instead
of being retyped from memory with a slightly different grep each round.

Usage:  python3 tools/audit-inventory.py [--section NAME ...]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TS = ROOT / "ts" / "src"
ORACLE = ROOT / "server" / "emu_server.py"


def ts_sources():
    for p in sorted(TS.rglob("*.ts")):
        yield p, p.read_text(encoding="utf-8")


def camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(w[:1].upper() + w[1:] for w in rest)


def section_stale_maps() -> list[str]:
    """Map/Set fields that are built but never read (or written but never read)."""
    out = []
    for path, src in ts_sources():
        for m in re.finditer(
            r"(?:private|readonly|protected)\s+(?:readonly\s+)?([A-Za-z][A-Za-z0-9_]*)\s*=\s*new (Map|Set)",
            src,
        ):
            name = m.group(1)
            # A field is read if any .get/.has/.values/.keys/.entries/.size/iteration/delete
            # touches it. Across files too, since these are public fields on exported classes.
            pat = re.compile(r"\b" + re.escape(name) + r"\b(?!\s*=)")
            uses = 0
            for _p, other in ts_sources():
                uses += len(re.findall(r"\." + re.escape(name) + r"\.(get|has|values|keys|entries|size|delete|clear)\(", other))
                uses += len(re.findall(r"of this\." + re.escape(name) + r"\b", other))
            # subtract the one declaration assignment itself
            if uses == 0:
                out.append(f"{path.relative_to(ROOT)}:{src[: m.start()].count(chr(10)) + 1} {name}")
    return out


def section_oracle_constants() -> list[str]:
    """Oracle UPPER_CASE numeric constants whose name appears nowhere in TS."""
    oracle = ORACLE.read_text(encoding="utf-8")
    blob = "\n".join(s for _p, s in ts_sources())
    out = []
    for m in re.finditer(r"^([A-Z][A-Z0-9_]{3,})\s*=\s*(\d+(?:\.\d+)?)", oracle, re.M):
        if m.group(1) not in blob:
            out.append(f"{m.group(1)} = {m.group(2)}")
    return out


def section_oracle_attrs() -> list[str]:
    """`self.X` state on the oracle that TS never names, under snake or camel spelling."""
    oracle = ORACLE.read_text(encoding="utf-8")
    blob = "\n".join(s for _p, s in ts_sources())
    names = set()
    for m in re.finditer(r"\bself\.([a-z][a-z0-9_]{3,})\s*(?::[^=]+)?=", oracle):
        names.add(m.group(1))
    return sorted(n for n in names if n not in blob and camel(n) not in blob)


def section_unsigned_widths() -> dict[str, list[str]]:
    """Non-literal u8()/u16() arguments: candidates for silent truncation."""
    out = {"u8": [], "u16": []}
    for path, src in ts_sources():
        if "wire/" in str(path):
            continue
        for width in ("u8", "u16"):
            for m in re.finditer(r"\." + width + r"\(([^)\n]{1,60})\)", src):
                arg = m.group(1).strip()
                if re.fullmatch(r"(0x[0-9a-fA-F]+|\d+)", arg):
                    continue
                line = src[: m.start()].count("\n") + 1
                out[width].append(f"{path.relative_to(ROOT)}:{line} {arg}")
    return out


SECTIONS = {
    "stale-maps": section_stale_maps,
    "oracle-constants": section_oracle_constants,
    "oracle-attrs": section_oracle_attrs,
    "unsigned-widths": section_unsigned_widths,
}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--section", action="append", choices=sorted(SECTIONS))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    wanted = args.section or list(SECTIONS)
    result = {name: SECTIONS[name]() for name in wanted}
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    for name, value in result.items():
        print(f"== {name}")
        if isinstance(value, dict):
            for k, v in value.items():
                print(f"  [{k}] {len(v)} candidates")
                for line in v:
                    print(f"    {line}")
        elif value:
            print(f"  {len(value)} candidates")
            for line in value:
                print(f"    {line}")
        else:
            print("  none")
    print("\nEach entry is a hypothesis: read it against server/emu_server.py before", file=sys.stderr)
    print("calling it a defect. See docs/盤點_缺失與疑慮.md §108.4.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
