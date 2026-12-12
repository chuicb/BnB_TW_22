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

**`ts/` is covered too, and it needed one methodological change.** Until §132 this script
walked `server/*.py` only, so both of its totals described the reference implementation and
said nothing about the port -- 155 constants lived in `ts/src` with no audit at all. The
"own module" rule does NOT transfer: Python keeps a constant's readers in the same module, but
`ts/src/wire/constants.ts` is an import-only module whose eleven constants are read all over
the tree. Applying the local rule there produced eleven false positives. So for TypeScript the
read count is taken over the whole of `ts/src` instead of one file, which is the narrower
question that actually matters ("is anything reading this at all?"). §131's
`audit-inventory.py` `dead-constants` section answers the same question; this script is the
one people already run, so it should not be the one that stays silent. "Unread in ts/src"
does not prove an exported API is unused by external consumers; inspect candidates before
removing them, and do not add artificial reads merely to make this heuristic gate green.

Also unlike Python, a TypeScript constant's value may be *derived* (`OPCODES.length`,
`STATUS_FRAME_MS / 1000`) rather than a literal; those are reported as `(derived)` in the
listing rather than skipped, because a derived constant can still be unread.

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


TS_SRC = os.path.join(ROOT, "ts", "src")
TS_TEST = os.path.join(ROOT, "ts", "test")

# TypeScript constants whose value the port legitimately derives rather than copies, or whose
# name is deliberately exported for API reasons. None currently; kept so the shape is documented.
TS_IGNORED: set[str] = set()


def _strip_ts_comments(src: str) -> str:
    """Remove // and /* */ comments.

    Load-bearing, not cosmetic: this project has repeatedly mistaken a constant *mentioned in
    prose* for one that is read. §130 found a comment naming its own safety net; §132 found a
    comment citing a test file that did not exist. A name inside a comment is not a reader.
    """
    import re
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def ts_modules() -> list[tuple[str, str, list[str]]]:
    """(display name, source, constant names) for every ts/src module that declares any."""
    import re
    out: list[tuple[str, str, list[str]]] = []
    for dirpath, _dirnames, filenames in os.walk(TS_SRC):
        for fn in sorted(filenames):
            if not fn.endswith(".ts"):
                continue
            path = os.path.join(dirpath, fn)
            code = _strip_ts_comments(open(path, encoding="utf-8").read())
            names = [
                m.group(1)
                for m in re.finditer(
                    r"^(?:export )?const ([A-Z][A-Z0-9_]+)\s*(?::[^=]+)?=", code, re.M
                )
                if m.group(1) not in TS_IGNORED
            ]
            if names:
                rel = os.path.relpath(path, os.path.join(ROOT, "ts")).replace(os.sep, "/")
                out.append((rel, code, names))
    return out


def audit_ts(show_unread: bool) -> tuple[int, int, int]:
    """Constants in ts/src, how many no ts test names, and how many nothing in ts/src reads."""
    import re
    if not os.path.isdir(TS_SRC):
        return (0, 0, 0)
    test_src = ""
    if os.path.isdir(TS_TEST):
        for fn in sorted(os.listdir(TS_TEST)):
            if fn.endswith(".ts"):
                test_src += _strip_ts_comments(open(os.path.join(TS_TEST, fn), encoding="utf-8").read())

    mods = ts_modules()
    # Every .ts under ts/src, not just the ones that declare constants. Reading only the
    # declaring modules made XOR_U8/XOR_U16/XOR_U64/ROLL_INIT_XOR/ROLL_STEP look unread: they
    # live in wire/constants.ts and are consumed by wire/primitives.ts, which declares no
    # constants of its own and was therefore absent from this join. Five false positives, and
    # a false positive in a "never read" list is the expensive direction -- it trains people
    # to ignore the list.
    all_code: list[str] = []
    for dirpath, _dirnames, filenames in os.walk(TS_SRC):
        for fn in sorted(filenames):
            if fn.endswith(".ts"):
                all_code.append(
                    _strip_ts_comments(open(os.path.join(dirpath, fn), encoding="utf-8").read())
                )
    whole_src = "\n".join(all_code)

    # A name mention is the *weakest* form of coverage and, for TypeScript, frequently a false
    # negative: a private constant like `WIN_EXP` is exercised through `applyRound()`, whose
    # tests assert `exp === 100` without ever naming the constant. §133 found five such
    # entries in db/accounts.ts -- 100/20/50/500/1000, every one of them pinned by a test that
    # spells the number out -- and the tool had been reporting them as untested.
    #
    # So the ts/ figure is reported as "not *named* by any test", never as "untested", and a
    # module whose constants are private and consumed through a public API is labelled as such.
    # Counting a literal would need the value, and a value can legitimately appear in several
    # places; see the §133 entry for why that was not attempted.
    total = gaps = unread_total = 0
    for name, code, consts in mods:
        missing = [c for c in consts if not re.search(rf"\b{re.escape(c)}\b", test_src)]
        # Whole-tree read count minus the definition line. See the docstring: the per-module
        # rule from the Python side does not transfer.
        unread = [
            c for c in consts
            if len(re.findall(rf"\b{re.escape(c)}\b", whole_src)) - 1 <= 0
        ]
        total += len(consts)
        gaps += len(missing)
        unread_total += len(unread)
        status = "OK" if not missing else ", ".join(missing)
        print(f"{name:24} {len(consts):3} constants   {status}")
        if show_unread and unread:
            print(f"{'':24}     defined but never read in ts/src: {', '.join(unread)}")
    return (total, gaps, unread_total)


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

    print(f"\nserver/*.py: {total} constants, {gaps} not mentioned by any test")
    print(f"server/*.py: {unread_total} constants defined but never read by their own module")

    # Same two questions for the port. Reported separately rather than summed: the languages
    # have different module conventions, and a combined total would invite reading one number
    # as if it described the whole project -- which is the §130 lesson.
    ts_total, ts_gaps, ts_unread = audit_ts(show_unread)
    if ts_total:
        print(f"\nts/src:      {ts_total} constants, {ts_gaps} not named by any test")
        print(f"ts/src:      {ts_unread} constants never read anywhere in ts/src")
        print("ts/src:      (a private constant exercised through a public method is covered")
        print("             without being named -- that list is a to-review set, not a gap list)")

    # `--fail-on-gaps` used to consult only `gaps`/`ts_gaps` -- "a name no test mentions" --
    # and ignore the two `unread` counters below it. So the detection this tool advertises
    # ("defined but never read") could report a hit and still exit 0, and it did: a constant
    # injected as dead was printed in the summary and the exit code stayed 0. Being named by a
    # test is a weak signal (the docstring says so); *never being read* is the strong one, and
    # it was the one that could not gate.
    #
    # Only the *unread* counters are fatal. `gaps` ("a name no test mentions") is the
    # to-review set: 44 TS constants are in it on a clean tree and every one of them is read by
    # production code, so making that fatal would mean the flag can never be green and would be
    # skipped -- which is how a gate becomes decoration (§139.59).
    #
    # Unread is different in kind: a constant nothing reads carries no information at all.
    if "--fail-on-gaps" in sys.argv and (unread_total or ts_unread):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
