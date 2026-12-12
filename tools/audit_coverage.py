#!/usr/bin/env python3
"""Heuristic inventory of C->S opcode numbers against Python comparison literals.

The AST scan does not establish dispatch, reachability, protocol direction, stage, field
layout, or semantics. Other comparisons (including UDP and non-dispatch checks) can produce
false positives; dynamic dispatch and unmatched forms can produce false negatives. An opcode
without a name also does not imply a verified layout. Inspect candidates manually, and do not
interpret the counts as implementation percentages or a complete list of missing features.

Usage: python3 tools/audit_coverage.py [--verbose]
Exit 1 when named candidates require review; this is not proof they are unimplemented.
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
    """Collect matching AST literals; matches are not proof of actual TCP dispatch."""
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

    print(f"documented C->S opcode numbers       {len(c2s):4}")
    print(f"matched Python AST heuristic         {len(c2s & handled):4}")
    print(f"not matched (review candidates)      {len(missing):4}")
    print(f"  - generic TCP_C2S_<N> names        {len(generic):4}   (layout may be unverified)")
    print(f"  - other names                      {len(named):4}   (not proof of missing dispatch)")
    print("AST matches can include non-TCP comparisons and do not prove reachability or implementation.")

    if named:
        print("\nnamed unmatched candidates:")
        for n in named:
            print(f"  op {n:<4} {entry_name(n)}")

    if "--verbose" in sys.argv and generic:
        print(f"\nunnamed (first 40): {generic[:40]}")

    # Nonzero means review is needed, not that the candidates are confirmed defects.
    return 1 if named else 0


if __name__ == "__main__":
    raise SystemExit(main())
