#!/usr/bin/env python3
"""Mechanically find assertions that cannot fail, and tests that cannot assert.

Eight rounds of this audit found "an assertion that cannot fail" **by hand**, one at a time,
always in a different shape (§139.32 wrong stream, §139.37 missing golden field, §139.42
lowercase-vs-lowercase, §139.43 counter-vs-itself, §139.45 boundary frame, §139.46 an earlier
guard absorbing the test, §139.51 an unwitnessed witness, §139.54 an unreproducible number).
Finding them one at a time is how seven of them were missed for dozens of rounds.

This tool finds the *mechanically detectable* subset. It is deliberately conservative: every
hit is a hypothesis that still has to be read, but a hit is never a false negative, and the
categories below are exactly the ones with no legitimate use.

  no-assertion        a test body containing no expect/assert at all
  tautology           expect(X).toBe(X) / .toEqual(X) with identical argument text
  self-compare        expect(a).toBeGreaterThanOrEqual(a) -- true for any value
  constant-condition  expect(true).toBe(true), expect(1).toBeTruthy()
  skipped             test.skip / test.todo / .only (a .only silently disables every sibling)
  always-defined      expect(<boolean-ish>).toBeDefined() / .not.toBeUndefined()

`always-defined` is here because it kept being found by hand (§139.70 in a test written *while
fixing* the previous one). `toBeDefined()` exists for `undefined`-able values; on a `boolean`
it is true by construction, and the call reads as a real assertion. The check fires only when
the receiver is *literally* a literal (true/false/comparison/call) or a `boolean`-annotated
local -- a bare identifier may legitimately be optional, so those stay for review.

What it can NOT find, and therefore does not excuse (recorded so the limit is explicit):
  * an assertion on a value that was already guaranteed by the line above
  * a test that reaches an earlier guard than the one it means to exercise (§139.46)
  * a boundary input that both the correct and the mutated code accept (§139.45)
Those need the mutation method: delete the code, watch the test go red.

Usage:  python3 tools/audit_assertions.py [--verbose]
Exit:   0 if nothing found, 1 if any hit (so it can gate CI).
"""
from __future__ import annotations

import argparse
import ast
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TS_TESTS = os.path.join(ROOT, "ts", "test")
PY_TESTS = os.path.join(ROOT, "server")


def _ts_test_bodies(src: str):
    """Yield (name, line, body) for each `test("name", ...)` via brace matching."""
    for m in re.finditer(r"\btest\(\s*(['\"`])(.+?)\1", src):
        name = m.group(2)
        try:
            i = src.index("{", m.end())
        except ValueError:
            continue
        depth = 0
        for j in range(i, len(src)):
            if src[j] == "{":
                depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0:
                    break
        yield name, src[: m.start()].count("\n") + 1, src[i : j + 1]


def scan_ts() -> list[tuple[str, str, int, str]]:
    hits: list[tuple[str, str, int, str]] = []
    if not os.path.isdir(TS_TESTS):
        return hits
    for fname in sorted(os.listdir(TS_TESTS)):
        if not fname.endswith(".ts"):
            continue
        path = os.path.join(TS_TESTS, fname)
        with open(path, encoding="utf-8") as fh:
            src = fh.read()

        # skipped / focused
        for m in re.finditer(r"\b(test|describe|it)\.(skip|todo|only)\(", src):
            hits.append((fname, m.group(2), src[: m.start()].count("\n") + 1,
                         f"{m.group(1)}.{m.group(2)}()"))

        if not fname.endswith(".test.ts"):
            continue

        for name, line, body in _ts_test_bodies(src):
            if not re.search(r"\bexpect\(|\bassert|\btoThrow|\.rejects|\.resolves|fail\(", body):
                hits.append((fname, "no-assertion", line, name[:70]))

        # tautologies: identical argument text on both sides
        for m in re.finditer(r"expect\((.*?)\)\s*\.(toBe|toEqual|toStrictEqual)\((.*?)\)\s*;",
                             src, re.S):
            a, b = m.group(1).strip(), m.group(3).strip()
            # `len(a) > 0`, not `> 2`: a single-character identifier like `x` is a perfectly
            # good tautology, and length-gating it was a false negative in this tool's own
            # first version (found by injecting a probe, not by reading it).
            if a == b and len(a) > 0:
                hits.append((fname, "tautology", src[: m.start()].count("\n") + 1,
                             f"expect({a[:40]}).{m.group(2)}({b[:40]})"))

        # self-comparison with an ordering operator
        for m in re.finditer(
            r"expect\(([^;]*?)\)\s*\.(toBeGreaterThanOrEqual|toBeLessThanOrEqual)\(([^;]*?)\)\s*;",
            src, re.S
        ):
            a, b = m.group(1).strip(), m.group(3).strip()
            ta = re.findall(r"[A-Za-z_$][\w$.]*", a)
            tb = re.findall(r"[A-Za-z_$][\w$.]*", b)
            if ta and tb and ta[-1] == tb[-1]:
                hits.append((fname, "self-compare", src[: m.start()].count("\n") + 1,
                             f"{a[:40]} {m.group(2)} {b[:40]}"))

        # always-defined: a definedness assertion on something that cannot be undefined
        # `[^()]*(?:\([^()]*\)[^()]*)*` -- a receiver with balanced parens only. A lazy
        # `.+?` ran across `)` boundaries and swallowed a whole arrow function, reporting
        # `expect(() => g.placeBomb({...}).toBeDefined()` on `expect(blocked).toBeDefined()`.
        for m in re.finditer(
            r"expect\(([^()]*(?:\([^()]*\)[^()]*)*)\)\s*\.(?:not\.)?toBeDefined\(\)", src
        ):
            expr = m.group(1).strip()
            literal = re.match(r"^(true|false|!|.+(?:===|!==|==|!=|>=|<=|>|<))", expr) is not None
            if literal:
                hits.append((fname, "always-defined", src[: m.start()].count("\n") + 1,
                             f"expect({expr[:50]}).toBeDefined()"))
                continue
            ident = re.match(r"^([A-Za-z_$][\w$]*)$", expr)
            if ident is not None:
                name = re.escape(ident.group(1))
                # `let x: boolean = ...` -- a boolean is never `undefined`.
                if re.search(rf"\b{name}\s*:\s*boolean\b", src) is not None:
                    hits.append((fname, "always-defined",
                                 src[: m.start()].count("\n") + 1,
                                 f"expect({expr}).toBeDefined() (declared boolean)"))
                    continue
                # `const x = <comparison>` -- inferred boolean, equally never `undefined`.
                # Missed by the first version, which only looked at annotations.
                #
                # Guarded against the false positive the probe found: `const f = arr.find(p)`
                # matches `=>` or `<=` inside the callback and *is* genuinely optional, so a
                # receiver with `?.` or a `.find(`/`.at(` call is excluded. A hit stays a
                # hypothesis; a false positive that trains the reader to ignore the tool is
                # worse than a miss.
                init = re.search(rf"\b(?:const|let|var)\s+{name}\s*=\s*([^;\n]*)", src)
                if (init is not None
                        and re.search(r"(===|!==|==|!=|>=|<=|>|<)", init.group(1)) is not None
                        and not re.search(r"\?\.|\.find\(|\.at\(|\.get\(|\bas\s", init.group(1))):
                    hits.append((fname, "always-defined",
                                 src[: m.start()].count("\n") + 1,
                                 f"expect({expr}).toBeDefined() (initialised from a comparison)"))

        # constant conditions
        for m in re.finditer(r"expect\((true|false|\d+)\)\s*\.(toBe|toEqual|toBeTruthy|"
                             r"toBeFalsy|toBeDefined)\((.*?)\)", src):
            hits.append((fname, "constant-condition", src[: m.start()].count("\n") + 1,
                         m.group(0)[:60]))
    return hits


def scan_py() -> list[tuple[str, str, int, str]]:
    hits: list[tuple[str, str, int, str]] = []
    for fname in sorted(os.listdir(PY_TESTS)):
        if not (fname.startswith("test_") and fname.endswith(".py")):
            continue
        path = os.path.join(PY_TESTS, fname)
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef) or not node.name.startswith("test"):
                continue
            decs = [ast.unparse(d) for d in node.decorator_list]
            for d in decs:
                if "skip" in d or "expectedFailure" in d:
                    hits.append((fname, d.split("(")[0], node.lineno, node.name))
            calls = [n for n in ast.walk(node) if isinstance(n, ast.Call)]
            has = any(isinstance(c.func, ast.Attribute) and c.func.attr.startswith("assert")
                      for c in calls)
            has = has or any(isinstance(n, ast.Assert) for n in ast.walk(node))
            # `self.fail(` also counts
            has = has or any(isinstance(c.func, ast.Attribute) and c.func.attr == "fail"
                             for c in calls)
            if not has:
                hits.append((fname, "no-assertion", node.lineno, node.name))
    return hits


# Known-acceptable hits, by (file, kind, name). Each needs a reason, and the reason has to
# be a *method*, not a shrug: these two assert by letting an unexpected exception propagate,
# which fails the test exactly as an assertion would. Without this list the tool exits 1
# forever, which means its "can gate CI" claim in the docstring would be false -- a tool that
# always complains is a tool nobody reads.
ALLOWED: set[tuple[str, str, str]] = {
    ("test_bnb_codec.py", "no-assertion",
     "test_parse_frame_never_raises_unexpected_exceptions"),
    ("test_bnb_codec.py", "no-assertion",
     "test_udp_decode_datagram_never_raises_unexpected_exceptions"),
}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--no-allowlist", action="store_true",
                    help="report every hit, including the documented assertion-by-exception tests")
    args = ap.parse_args(argv)

    hits = scan_ts() + scan_py()
    if not args.no_allowlist:
        hits = [h for h in hits if (h[0], h[1], h[3]) not in ALLOWED]
    if not hits:
        print("audit_assertions: no mechanically-detectable unfalsifiable assertions")
        return 0
    by_kind: dict[str, list] = {}
    for h in hits:
        by_kind.setdefault(h[1], []).append(h)
    for kind in sorted(by_kind):
        print(f"== {kind} ({len(by_kind[kind])})")
        for fname, _k, line, detail in by_kind[kind]:
            print(f"    {fname}:{line}  {detail}")
    print(f"\n{len(hits)} hit(s). Each is a hypothesis: read it before calling it a defect.")
    print("Categories this tool CANNOT find are listed in its docstring -- they still need")
    print("the mutation method (delete the code, watch the test go red).")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
