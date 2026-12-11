#!/usr/bin/env python3
"""Compare oracle and TS MTUDP relay traces, order-faithfully.

This is the comparator behind the "differential: 0/701" figure quoted throughout
`docs/盤點_缺失與疑慮.md`. It lived only in a scratch directory until §139.22, and the
version that did had a blind spot worth recording:

    norm(sends)   = sorted(sends)      # a SET of destinations
    payloads      = sorted(payloads)   # a SET of payloads

Sorting the two lists *independently* compares multisets, which cannot see which
payload went to which peer. 380 of 4467 steps have more than one send and 233 have
duplicate destinations, so the blind spot was reachable: deliberately reversing the
payload order in 222 scenarios still produced "0 of 701 differ".

Both producers emit `sends` and `payloads` as *parallel, ordered* lists
(`tools/gen_udp_vectors.py`, `run_oracle.py`), so the pairing is recoverable. This
comparator uses it, and keeps the set comparison as a secondary check so a mere
reordering is reported differently from a wrong pairing.

Usage:  python3 tools/diff_udp_traces.py ORACLE.json TS.json [--quiet]
"""
from __future__ import annotations

import argparse
import json
import sys


def paired(step: dict) -> list[tuple[tuple, str]]:
    """(destination, payload) pairs, in send order -- the thing a sorted diff loses."""
    return [(tuple(s), p) for s, p in zip(step["sends"], step["payloads"])]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("oracle")
    ap.add_argument("ts")
    ap.add_argument("--quiet", action="store_true", help="only print the summary line")
    args = ap.parse_args(argv)

    with open(args.oracle, encoding="utf-8") as fh:
        oracle = json.load(fh)
    with open(args.ts, encoding="utf-8") as fh:
        ts = json.load(fh)

    # `bound`/`positions` are keyed by member. Producers that know about rooms write
    # "room:slot"; the older oracle harness wrote a bare "slot" because it only ever ran one
    # room. Normalise the bare form to the room it must have meant (room 1, the default) so a
    # key-shape difference is not reported as a behavioural one. A *real* room mistake still
    # shows up, because the multi-room corpora produce both slots and the collision is what
    # they exist to catch.
    def _rooms(doc: dict) -> dict:
        for entry in doc.values():
            for field in ("bound", "positions"):
                table = entry.get(field)
                if isinstance(table, dict):
                    entry[field] = {
                        (k if ":" in str(k) else f"1:{k}"): v for k, v in table.items()
                    }
        return doc

    oracle = _rooms(oracle)
    ts = _rooms(ts)

    diffs = 0
    for name in oracle:
        a, b = oracle[name], ts.get(name)
        if b is None:
            print(f"!! {name}: missing on TS side")
            diffs += 1
            continue
        problems: list[str] = []
        for i, (sa, sb) in enumerate(zip(a["trace"], b["trace"])):
            if sorted(map(tuple, sa["sends"])) != sorted(map(tuple, sb["sends"])):
                problems.append(f"  step {i}: destinations differ")
            # Order-faithful: catches a swapped payload AND a duplicated send.
            if paired(sa) != paired(sb):
                problems.append(f"  step {i} pairing: oracle={paired(sa)}  ts={paired(sb)}")
        if len(a["trace"]) != len(b["trace"]):
            problems.append(f"  trace length {len(a['trace'])} vs {len(b['trace'])}")
        for key in ("bound", "positions"):
            if a[key] != b[key]:
                problems.append(f"  {key}: oracle={a[key]}  ts={b[key]}")
        # Cache state, when both sides emit it. Output-only comparison cannot see a
        # cache-scope mistake until a *later* frame consumes the stale entry -- every relay
        # defect §139.9-.11 found was exactly that shape, and §139.26 found another one
        # (a punch cached before attribution was committed on the punch path but not the
        # action path) that no send trace had ever shown.
        for step_i, (sa, sb) in enumerate(zip(a["trace"], b["trace"])):
            for key in ("pending", "last"):
                if key in sa and key in sb and sa[key] != sb[key]:
                    problems.append(f"  step {step_i} cache {key}: oracle={sa[key]}  ts={sb[key]}")
        if problems:
            diffs += 1
            if not args.quiet:
                print(f"== {name}")
                print("\n".join(problems))
    print(f"{diffs} scenario(s) differ out of {len(oracle)}")
    return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main())
