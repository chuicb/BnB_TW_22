#!/usr/bin/env python3
"""Inventory of protocol gaps: what the spec documents vs what the server implements.

Three questions, answered from the artifacts rather than from memory:

  1. Which C->S opcodes does the reference server dispatch, and which does it not?
  2. Of the ones it does not, how many even have a *name* (semantics investigated) versus
     still being bare `TCP_C2S_<N>` placeholders (field layout known, meaning not)?
  3. Which named opcodes are silently absorbed by the catch-all logger?

The distinction that matters is 1 vs 2. "Not dispatched" is not automatically a defect:
this server deliberately does not invent replies for opcodes that have no defined S->C
answer (marketplace, guild, cash shop), and it logs those rather than dropping them. What
*would* be a defect is a named, well-understood request that the server ignores by falling
through to `_log_unhandled` -- that is what question 3 finds.

Usage:  python3 tools/audit_coverage.py [--verbose]
"""
from __future__ import annotations

import ast
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "server")
OPCODES = os.path.join(ROOT, "protocol", "opcodes.json")


def dispatched_opcodes(tree: ast.AST) -> set[int]:
    """Opcodes the server can react to, counting every dispatch form we have seen.

    `if op == N` and `if op in (a, b, c)` are the obvious ones. The form that has burned
    this project before is `if op in self.<collection>`, where the set is a dict or tuple
    assigned elsewhere in the same class -- a scan that only matches `== <literal>` reports
    those opcodes as unimplemented when they are in fact handled.
    """
    found: set[int] = set()

    # Collections assigned to self.<name> whose keys/elements are opcode literals.
    collections: dict[str, set[int]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute):
                    vals: set[int] = set()
                    if isinstance(node.value, ast.Dict):
                        for k in node.value.keys:
                            if isinstance(k, ast.Constant) and isinstance(k.value, int):
                                vals.add(k.value)
                    elif isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                        for e in node.value.elts:
                            if isinstance(e, ast.Constant) and isinstance(e.value, int):
                                vals.add(e.value)
                    if vals:
                        collections[target.attr] = vals

    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare):
            continue
        if not (isinstance(node.left, ast.Name) and node.left.id == "op"):
            continue
        for cmp_ in node.comparators:
            if isinstance(cmp_, ast.Constant) and isinstance(cmp_.value, int):
                found.add(cmp_.value)
            elif isinstance(cmp_, (ast.Tuple, ast.Set, ast.List)):
                for e in cmp_.elts:
                    if isinstance(e, ast.Constant) and isinstance(e.value, int):
                        found.add(e.value)
            elif isinstance(cmp_, ast.Attribute) and cmp_.attr in collections:
                found |= collections[cmp_.attr]
    return found


def main() -> int:
    db = json.load(open(OPCODES, encoding="utf-8"))["opcodes"]
    tree = ast.parse(open(os.path.join(SERVER, "emu_server.py"), encoding="utf-8").read())
    handled = dispatched_opcodes(tree)

    c2s = {int(k) for k, v in db.items() if v.get("c2s")}
    missing = sorted(c2s - handled)

    def entry_name(n: int) -> str:
        entries = db[str(n)].get("c2s") or []
        return entries[0].get("name", "") if entries else ""

    named = [n for n in missing if not entry_name(n).startswith("TCP_C2S_")]
    generic = [n for n in missing if entry_name(n).startswith("TCP_C2S_")]

    print(f"documented C->S opcodes        {len(c2s):4}")
    print(f"dispatched by emu_server       {len(c2s & handled):4}")
    print(f"not dispatched                 {len(missing):4}")
    print(f"  - still unnamed TCP_C2S_<N>  {len(generic):4}   (layout known, meaning not)")
    print(f"  - named but not dispatched   {len(named):4}   <-- review each of these")

    if named:
        print("\nnamed-but-undispatched:")
        for n in named:
            print(f"  op {n:<4} {entry_name(n)}")

    if "--verbose" in sys.argv and generic:
        print(f"\nunnamed (first 40): {generic[:40]}")

    # A named opcode that merely reaches the catch-all is the actionable defect.
    return 1 if named else 0


if __name__ == "__main__":
    raise SystemExit(main())
