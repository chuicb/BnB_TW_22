#!/usr/bin/env python3
"""Build .re_cache/callers_map.json: direct `call rel32` reverse edges across CA.exe .text."""
import bisect
import collections
import json
import os

from capstone.x86 import X86_OP_IMM

from core import ROOT, funcs, md, read_bytes

CACHE_DIR = os.environ.get("BNB_RE_CACHE", os.path.join(ROOT, ".re_cache"))
os.makedirs(CACHE_DIR, exist_ok=True)


def main() -> None:
    addrs = sorted(funcs.keys())
    data = read_bytes(0x401000, 0x7A1000 - 0x401000)
    rev = collections.defaultdict(set)
    for ins in md.disasm(data, 0x401000):
        if ins.id == 0:
            continue
        if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == X86_OP_IMM:
            t = ins.operands[0].imm
            if 0x401000 <= t < 0x7A1000:
                i = bisect.bisect_right(addrs, ins.address) - 1
                if i >= 0:
                    rev[t].add(addrs[i])
    out = {f"0x{k:X}": [f"0x{v:X}" for v in sorted(vs)] for k, vs in rev.items()}
    path = os.path.join(CACHE_DIR, "callers_map.json")
    with open(path, "w") as fp:
        json.dump(out, fp)
    print(f"{path}: {len(out)} callees, {sum(len(v) for v in out.values())} direct call edges")


if __name__ == "__main__":
    main()
