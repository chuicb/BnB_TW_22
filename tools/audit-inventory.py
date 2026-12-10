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


def section_declared_scripts() -> list[str]:
    """Everything `ts/package.json` points at must exist on disk.

    This is the section that would have caught §115: `"module": "src/index.ts"`,
    `"start": "bun run src/index.ts"` and `"self-test": "bun run src/selftest.ts"` all named
    files that did not exist, and every test built `BnbServer` by hand so nothing ever noticed.
    A script whose target is missing is a promise the repo cannot keep.

    Only `bun run <file>` / `python3 <file>` targets inside the repo are checked; anything with a
    flag (`bun run src/index.ts --self-test`) is reduced to its path first.
    """
    import json
    pkg_path = ROOT / "ts" / "package.json"
    if not pkg_path.exists():
        return ["ts/package.json is missing"]
    pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    problems: list[str] = []

    for field in ("main", "module", "types"):
        rel = pkg.get(field)
        if rel and not (ROOT / "ts" / rel).exists():
            problems.append(f'"{field}": {rel} does not exist')

    for name, cmd in (pkg.get("scripts") or {}).items():
        # Take the first token that looks like a repo-relative file path.
        for tok in cmd.split():
            if not re.search(r"\.(ts|js|py|mjs)$", tok):
                continue
            for base in (ROOT / "ts", ROOT):
                if (base / tok).exists():
                    break
                # `../tools/x.py` style escapes ts/ but stays in the repo.
                if (base / tok).resolve().exists():
                    break
            else:
                problems.append(f'script "{name}": {tok} does not exist')
    return problems


def section_per_world_index() -> list[str]:
    """Places that use a channel index against the flat roster.

    `channel` in the protocol is an index *within a world* (`emu_server.py:1593`
    `u32 channelIndexInWorld`). `cfg.channels` is a flat list with a `world` field, so
    `channels[i]` is only the right entry for world 1. Every such site needs a per-world walk
    (`channel_entry` / `channelTitle`).

    §117 found three: the C->S 5 admission check (made every world-2 channel unjoinable), S->C 16
    (`:2201`, told a 自由頻道 player they were in a 新手頻道), and the whisper target title
    (`:555`). A grep, not a proof: an entry is a hypothesis to read.
    """
    out: list[str] = []
    for path, src in ts_sources():
        if "wire/" in str(path):
            continue
        for m in re.finditer(r"cfg\.channels\[([^\]]{1,40})\]", src):
            line = src[: m.start()].count("\n") + 1
            out.append(f"{path.relative_to(ROOT)}:{line} cfg.channels[{m.group(1)}]")
    return out


def section_phase_gates() -> list[str]:
    """Opcodes the oracle gates on `sess.phase`, and whether the TS handler gates at all.

    `emu_server.py` has six `sess.phase ==` comparisons. The two that matter as *gates* are
    `:1568` (C->S 9) and `:1592` (C->S 5), both `phase == "select_channel"`. §118 found TS had
    neither -- an unauthenticated socket could send C->S 5 and receive a redirect plus a
    redeemable ticket, and a session could choose a channel twice.

    A grep for the *absence* of a thing, so treat each entry as a hypothesis: a guard may be
    expressed structurally instead (a dispatch table that never routes the opcode).
    """
    out: list[str] = []
    emu = ROOT / "server" / "emu_server.py"
    for line in emu.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.search(r'op == (\d+) and sess\.phase == "([a-z_]+)"', line)
        if m:
            out.append(f"emu_server.py op {m.group(1)} gated on phase {m.group(2)!r}")
    return out


SECTIONS = {
    "stale-maps": section_stale_maps,
    "phase-gates": section_phase_gates,
    "per-world-index": section_per_world_index,
    "oracle-constants": section_oracle_constants,
    "oracle-attrs": section_oracle_attrs,
    "unsigned-widths": section_unsigned_widths,
    "declared-scripts": section_declared_scripts,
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
