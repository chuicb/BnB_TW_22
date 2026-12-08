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

Usage:  python3 tools/audit_constants.py [--fail-on-gaps]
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


def main() -> int:
    modules = sorted(
        f[:-3] for f in os.listdir(SERVER) if f.startswith("bnb_") and f.endswith(".py")
    )
    test_src = ""
    for f in os.listdir(SERVER):
        if f.startswith("test_") and f.endswith(".py"):
            test_src += open(os.path.join(SERVER, f), encoding="utf-8").read()

    total = gaps = 0
    for mod in modules:
        consts = module_constants(os.path.join(SERVER, f"{mod}.py"))
        missing = [c for c in consts if c not in test_src]
        total += len(consts)
        gaps += len(missing)
        status = "OK" if not missing else ", ".join(missing)
        print(f"{mod:16} {len(consts):3} constants   {status}")

    print(f"\n{total} constants, {gaps} not mentioned by any test")
    if "--fail-on-gaps" in sys.argv and gaps:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
