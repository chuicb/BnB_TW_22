#!/usr/bin/env python3
"""Report module constants that no test mentions.

This exists because of a pattern that bit this project three times: a value can be
transcribed correctly, surrounded by passing round-trip tests, and still be unverified --
because a round trip uses the constant twice and stays self-consistent however wrong it is.
The ROLL_STEP typo survived that way, and DROP_TABLE_SIZE was in the same state until a
sabotage finally revealed that flipping it left the whole suite green.

A constant counts as "covered" when its name appears in the test sources. That is a weak
signal -- it proves the constant is referenced, not that its value is pinned -- so treat a
name in the output as "worth a look", and a name missing from the output as "nothing even
mentions it". The valuable direction is the second one.

A second, stronger check was added after round 9. `CHANNEL_FIELDS` was referenced by the
decoder and by a test, so it looked covered -- while the hand-written encoder ignored it
entirely. Being named is not being *used*. The audit therefore also counts how many times
each constant appears in its own module beyond the definition line, and reports the ones
that appear exactly once: defined, named in a test perhaps, but never read by the code that
supposedly owns it. Those are documentation pretending to be implementation.

Usage:  python3 tools/audit_constants.py [--fail-on-gaps] [--show-unread]
"""
from __future__ import annotations

import ast
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "server")

# Names that carry no transcribable value: environment paths and pure layout descriptors.
IGNORED = {"REPO_ROOT", "MASK32"}


def module_constants(path: str) -> list[str]:
    """Top-level UPPER_CASE names bound to a literal or a tuple of literals."""
    tree = ast.parse(open(path, encoding="utf-8").read())
    out: list[str] = []
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name):
            continue
        name = target.id
        if not name.isupper() or name in IGNORED:
            continue
        if isinstance(node.value, (ast.Constant, ast.Tuple)):
            out.append(name)
    return out


def read_counts(path: str, names: list[str]) -> dict[str, int]:
    """How many times each name occurs in its own module, excluding the definition line."""
    import re
    src = open(path, encoding="utf-8").read()
    out: dict[str, int] = {}
    for name in names:
        hits = re.findall(rf"\b{name}\b", src)
        out[name] = len(hits) - 1   # minus the definition itself
    return out


def main() -> int:
    modules = sorted(
        f[:-3] for f in os.listdir(SERVER) if f.startswith("bnb_") and f.endswith(".py")
    )
    test_src = ""
    for f in os.listdir(SERVER):
        if f.startswith("test_") and f.endswith(".py"):
            test_src += open(os.path.join(SERVER, f), encoding="utf-8").read()

    show_unread = "--show-unread" in sys.argv
    total = gaps = 0
    unread_total = 0
    for mod in modules:
        path = os.path.join(SERVER, f"{mod}.py")
        consts = module_constants(path)
        missing = [c for c in consts if c not in test_src]
        counts = read_counts(path, consts)
        unread = [c for c in consts if counts.get(c, 0) <= 0]
        total += len(consts)
        gaps += len(missing)
        unread_total += len(unread)
        status = "OK" if not missing else ", ".join(missing)
        print(f"{mod:16} {len(consts):3} constants   {status}")
        if show_unread and unread:
            print(f"{'':16}     defined but never read in {mod}: {', '.join(unread)}")

    print(f"\n{total} constants, {gaps} not mentioned by any test")
    print(f"{unread_total} constants defined but never read by their own module")
    if "--fail-on-gaps" in sys.argv and gaps:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
