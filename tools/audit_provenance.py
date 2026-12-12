#!/usr/bin/env python3
"""Audit provenance comments on a subset of numeric module constants.

The failure this prevents is specific and has already happened twice in this repo: a constant
with a plausible name and a plausible value gets cited later as if the client required it, when
in fact somebody chose it. `MAX_CHAT_CHARS = 160` sat for many rounds as "the client's chat
limit" until §139.124 reviewed the chat paths without finding such a client constant. The
cp950 `str` has a u16 byte length and is also subject to packet framing.

Rule: a numeric constant must be immediately preceded (same line `#`, or a comment line/block
directly above) by a comment that says either
  * where the number comes from (a `sub_XXXXXX`, an opcode, a spec section, "client", ...), or
  * that it is a local choice, using one of the words in CHOICE_WORDS.

Anything else is reported. This is a shape-based heuristic, not semantic verification: it
cannot tell a true provenance from a false one. It covers only unindented assignments with
3+ character upper-case names and simple numeric expressions matched by NUM; annotations,
short names, other expressions, class attributes and local variables are outside its scope.
A shared comment can also describe only part of a family, so zero findings proves neither
complete coverage nor correct provenance.
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
NUM = re.compile(r"^([A-Z][A-Z0-9_]{2,})\s*=\s*(?:[-+]?(?:0[xX][\da-fA-F_]+|\d[\d_.]*)(?:\s*(?:<<|>>|[/*+|&-])\s*(?:0[xX][\da-fA-F_]+|\d[\d_.]*))*)\s*$")
CHOICE_WORDS = (
    "chosen", "not a protocol", "no upstream", "self-chosen", "emulator's choice",
    "no client counterpart", "not derived", "made up", "synthetic",
)


def strip_assignment(value: str) -> str:
    """Drop a trailing `# comment` so a comment cannot be mistaken for the value."""
    return value.split("#", 1)[0].rstrip()


def check(path: pathlib.Path) -> list[tuple[int, str, str]]:
    lines = path.read_text(encoding="utf-8").split("\n")
    out = []
    for i, line in enumerate(lines):
        m = NUM.match(strip_assignment(line))
        if not m:
            continue
        name = m.group(1)
        if name in ("REPO_ROOT", "OPCODES"):     # derived paths / loads, not numbers
            continue
        inline = line.split("#", 1)[1].strip() if "#" in line[line.index("="):] else ""
        # comment block directly above (contiguous `#` lines, allowing one shared block for a
        # dict whose `{` is on the assignment line)
        # A "paragraph" is the comment block plus the run of constant assignments under it,
        # with no blank line anywhere inside. That is the convention this repo actually uses
        # (`# item typeIds ...` followed by eleven `TYPE_ID_*` lines), so membership in the
        # paragraph is what counts -- not a comment per line.
        #
        # The shape that IS reported is the one that hides an undated number: a constant whose
        # paragraph has no comment at all, i.e. it sits after a blank line or after code.
        above: list[str] = []
        j = i - 1
        while j >= 0:
            st = lines[j].strip()
            if st.startswith("#"):
                above.insert(0, st.lstrip("#").strip())
                j -= 1
                continue
            if NUM.match(strip_assignment(lines[j])):
                j -= 1
                continue
            break                    # blank line or code: the paragraph ends here
        text = " ".join([inline] + above).lower()
        if not text:
            out.append((i + 1, name, "no comment at all"))
            continue
        low = text
        has_choice = any(w in low for w in CHOICE_WORDS)
        has_source = bool(re.search(r"sub_[0-9a-f]{6}|§|\bop\s*\d+|\bc->?s\b|\bs->?c\b|"
                                    r"spec|l\d{3,}|client|retail|packet|archive|header",
                                    low))
        if not (has_choice or has_source):
            out.append((i + 1, name, "comment states neither a source nor 'chosen'"))
    return out


def main() -> int:
    targets = [ROOT / "server" / "emu_server.py"] + sorted((ROOT / "server").glob("bnb_*.py"))
    total = 0
    for f in targets:
        if not f.exists():
            continue
        bad = check(f)
        total += len(bad)
        for line, name, why in bad:
            print(f"{f.relative_to(ROOT)}:{line}  {name}  -- {why}")
    print(f"\n{total} numeric constant(s) without stated provenance")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
