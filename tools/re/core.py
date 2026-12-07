import os
import re, json, struct, bisect
import pefile, capstone
from capstone.x86 import *

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
pe = pefile.PE(f'{ROOT}/CA.exe')
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True
md.skipdata = True

SEC_RANGES = []
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode()
    SEC_RANGES.append((name, IMAGE_BASE + s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

def va_to_off(va):
    rva = va - IMAGE_BASE
    for name, sva, vsize, roff, rsize in SEC_RANGES:
        if sva <= va < sva + rsize:
            return roff + (va - sva)
    return None

def read_bytes(va, size):
    off = va_to_off(va)
    if off is None: return None
    return pe.__data__[off:off+size]

def read_u32(va):
    b = read_bytes(va, 4)
    return struct.unpack('<I', b)[0] if b and len(b) == 4 else None

def read_cstr(va, max_len=512):
    off = va_to_off(va)
    if off is None: return None
    data = pe.__data__
    end = data.find(b'\x00', off, off + max_len)
    if end == -1: return None
    raw = data[off:end]
    try:
        return raw.decode('cp950')
    except UnicodeDecodeError:
        return raw.decode('cp950', errors='replace')

# Parse CA.exe.c functions
lines = open(f'{ROOT}/CA.exe.c', encoding='utf-8', errors='replace').read().splitlines()
funcs = {}
func_addrs = []
func_lines = []
i = 0
while i < len(lines):
    m = re.match(r'//----- \(([0-9A-F]{8})\)', lines[i])
    if m:
        addr = int(m.group(1), 16)
        start = i
        j = i + 1
        sig = lines[j] if j < len(lines) else ''
        # signature may span multiple lines until '{'
        while j < len(lines) and lines[j].strip() != '{':
            sig += ' ' + lines[j].strip()
            j += 1
        # find matching closing brace at column 0
        while j < len(lines) and lines[j] != '}':
            j += 1
        body = None  # lazy
        funcs[addr] = {'addr': addr, 'line': start+1, 'end_line': j+1, 'sig': sig.strip(), 'code': body}
        func_addrs.append(addr)
        func_lines.append(start+1)
        i = j
    i += 1

# Deduplicate/sort (some addrs might be aliases; keep first or longest)
seen = {}
for a, fl in zip(func_addrs, func_lines):
    if a not in seen or (funcs[a]['end_line'] - funcs[a]['line']) > (seen[a][1] - seen[a][0]):
        seen[a] = (fl, funcs[a]['end_line'])
uniq_addrs = sorted(seen.keys())
uniq_starts = [seen[a][0] for a in uniq_addrs]

def find_func(addr):
    idx = bisect.bisect_right(uniq_addrs, addr) - 1
    if idx < 0: return None
    fa = uniq_addrs[idx]
    f = funcs[fa]
    # make sure addr isn't way past function end (rough check: next func or 0x4000)
    return f

# Also build a precise function boundary map from .text prologues / symbols
# Use CA.exe.c addrs + any call/jmp targets discovered
all_code_targets = set(uniq_addrs)

# Global names from comments: // XXXXXX: using guessed type ... name
global_names = {}
for l in lines:
    m = re.match(r'// ([0-9A-F]{5,8}): using guessed type .*?([A-Za-z_]\w*(?:::\w+)*)(\[.*\])?;', l)
    if m:
        global_names[int(m.group(1), 16)] = m.group(2)

# Known meaningful globals we've identified (will expand)
NAMED_GLOBALS = {
    0x974D78: 'g_RegionConfig',
    0x92E2E8: 'g_NetworkFacade',
    0x92E6F0: 'g_UDPPeerMan',
    0x9731E8: 'g_MTUDP_Direct',
    0x929D6C: 'g_MainSystem',
    0x92A8AC: 'g_MainWnd',
    0x92E708: 'g_GamePacketDispatcher',
    0x974D98: 'g_GeneralPacketDispatcher',
    0x974D80: 'g_NetSyncMan',
    0x92AAF8: 'g_DynamicImgContext',
    0x92D9EC: 'g_MultiServer',
    0x929D68: 'g_StringMan',
    0x9299F0: 'g_Config',
    0x92E2EC: 'g_MyPageDialog',
    0x92E2F0: 'g_CoupleWnd',
    0x92E6F8: 'g_UserMarketRelated',
    0x92DBEC: 'g_QuestRelated',
    0x92E6EC: 'g_ServerConnector',
    0x92E704: 'g_LadderRestrict',
}

def func_code(addr):
    f = funcs.get(addr)
    if not f: return ''
    if f['code'] is None:
        f['code'] = '\n'.join(lines[f['line']-1:f['end_line']])
    return f['code']

def gname(va):
    if va in NAMED_GLOBALS: return NAMED_GLOBALS[va]
    if va in global_names: return global_names[va]
    return f"g_{va:08X}"

_ins_cache = {}
def disasm_range(start_va, end_va):
    key = (start_va, end_va)
    if key in _ins_cache: return _ins_cache[key]
    b = read_bytes(start_va, end_va - start_va)
    if not b: return []
    res = list(md.disasm(b, start_va))
    return res

def disasm_func(fa, max_size=0x8000):
    f = funcs.get(fa)
    # determine end by next function start in uniq_addrs
    idx = bisect.bisect_right(uniq_addrs, fa)
    end = uniq_addrs[idx] if idx < len(uniq_addrs) else fa + max_size
    if end - fa > max_size or end - fa <= 0:
        end = fa + max_size
    return disasm_range(fa, end), end


_loop_cache = {}

def natural_loops(fa):
    """Compute basic-block dominators and natural loops for function `fa`.

    Returns dict with:
      - 'leader': {pc: block_leader_pc}
      - 'backedges': {(from_pc, header_pc): frozenset(loop_block_leaders)}
    A backward jump `pc -> t` (t <= pc) is a true loop backedge iff `t` dominates
    `pc`. Backward jumps to shared if/else epilogues do NOT satisfy this and are
    excluded, avoiding false LOOP markers on diamond control flow.
    """
    if fa in _loop_cache:
        return _loop_cache[fa]
    insns, fend = disasm_func(fa)
    if not insns or len(insns) > 6000:
        res = {'leader': {}, 'backedges': {}}
        _loop_cache[fa] = res
        return res
    addrs = {x.address for x in insns}
    next_pc = {x.address: x.address + x.size for x in insns}
    leaders = {fa}
    edges = {}
    for x in insns:
        pc = x.address
        nx = next_pc[pc]
        mn = x.mnemonic
        succs = []
        if mn.startswith('j'):
            if nx in addrs:
                leaders.add(nx)
            if mn == 'jmp':
                if x.operands and x.operands[0].type == X86_OP_IMM:
                    t = x.operands[0].imm
                    if t in addrs:
                        leaders.add(t)
                        succs.append(t)
            else:
                if x.operands and x.operands[0].type == X86_OP_IMM:
                    t = x.operands[0].imm
                    if t in addrs:
                        leaders.add(t)
                        succs.append(t)
                if nx in addrs:
                    succs.append(nx)
        elif mn in ('ret', 'retn', 'retf', 'ud2', 'int3', 'hlt'):
            pass
        else:
            if nx in addrs:
                succs.append(nx)
        edges[pc] = succs
    sorted_leaders = sorted(leaders)
    leader_of = {}
    blast = {}
    for x in insns:
        idx = bisect.bisect_right(sorted_leaders, x.address) - 1
        ld = sorted_leaders[idx]
        leader_of[x.address] = ld
        blast[ld] = x.address

    # Block-level CFG
    bsucc = {ld: set() for ld in sorted_leaders}
    bpred = {ld: set() for ld in sorted_leaders}
    for ld, last_pc in blast.items():
        for s in edges.get(last_pc, []):
            sl = leader_of[s]
            bsucc[ld].add(sl)
            bpred[sl].add(ld)

    all_b = set(sorted_leaders)
    dom = {ld: (set(all_b) if ld != fa else {fa}) for ld in sorted_leaders}
    changed = True
    while changed:
        changed = False
        for ld in sorted_leaders:
            if ld == fa:
                continue
            ps = bpred[ld]
            if ps:
                new_d = {ld} | set.intersection(*(dom[p] for p in ps))
            else:
                new_d = {ld}
            if new_d != dom[ld]:
                dom[ld] = new_d
                changed = True

    backedges = {}
    for x in insns:
        pc = x.address
        if not x.mnemonic.startswith('j') or not x.operands or x.operands[0].type != X86_OP_IMM:
            continue
        t = x.operands[0].imm
        if t not in addrs or t > pc:
            continue
        hb = leader_of[t]
        lb = leader_of[pc]
        if hb == t and hb in dom[lb]:
            # Natural loop body: hb plus all blocks that can reach lb without passing hb,
            # restricted to blocks dominated by hb.
            body = {hb, lb}
            work = [lb] if lb != hb else []
            while work:
                n = work.pop()
                for p in bpred[n]:
                    if p not in body and hb in dom[p]:
                        body.add(p)
                        work.append(p)
            backedges[(pc, t)] = frozenset(body)

    res = {'leader': leader_of, 'backedges': backedges, 'dom': dom}
    _loop_cache[fa] = res
    return res

if __name__ == '__main__':
    print("Functions indexed:", len(uniq_addrs))
    print("Global names:", len(global_names))
