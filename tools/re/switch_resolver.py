import os
import sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
CACHE_DIR = os.environ.get('BNB_RE_CACHE', os.path.join(REPO_ROOT, '.re_cache'))
os.makedirs(CACHE_DIR, exist_ok=True)
sys.path.insert(0, HERE)
from core import *
from capstone.x86 import *

REG_MAP = {
    'eax': 'eax', 'ax': 'eax', 'al': 'eax', 'ah': 'eax',
    'ebx': 'ebx', 'bx': 'ebx', 'bl': 'ebx', 'bh': 'ebx',
    'ecx': 'ecx', 'cx': 'ecx', 'cl': 'ecx', 'ch': 'ecx',
    'edx': 'edx', 'dx': 'edx', 'dl': 'edx', 'dh': 'edx',
    'esi': 'esi', 'si': 'esi', 'edi': 'edi', 'di': 'edi',
    'ebp': 'ebp', 'bp': 'ebp', 'esp': 'esp', 'sp': 'esp',
}

# Known read functions on CReceivedPacketBase / CReceivedPacketConnect
READ_FUNCS = {
    0x6974B0: 'ReadU8', 0x6977E0: 'ReadU8',
    0x697510: 'ReadU16', 0x697840: 'ReadU16',
    0x697580: 'ReadU32', 0x6978B0: 'ReadU32',
    0x6975E0: 'ReadU64', 0x697910: 'ReadU64',
    0x697640: 'ReadBytes',
    0x697660: 'ReadSmartStream', 0x697360: 'ReadSmartStream',
    0x698270: 'ReadString', 0x698350: 'ReadString',
    0x697680: 'Read8xU16',
    0x6976F0: 'Read6xU16_U32',
    0x696670: 'PeekU8', 0x6966B0: 'PeekU16', 0x6966F0: 'PeekU32',
    0x698000: 'ReadStringAt', 0x697D90: 'ReadStringAt',
    0x697420: 'InitFromBuffer',
}

COND_FUNCS = {
    0x5CDBF2: 'RegionMask', 0x5CDBD9: 'RegionMask',
    0x5CEA88: 'FeatureFlag',
}

DISPATCH_INSNS = {'mov', 'movzx', 'movsx', 'lea', 'sub', 'add', 'dec', 'inc', 'cmp', 'test', 'nop', 'and', 'xor', 'push', 'pop'}

def eval_val(v, op):
    if v is None: return None
    k = v[0]
    if k == 'op':
        return (op + v[1]) & 0xFFFFFFFF
    if k == 'const':
        return v[1] & 0xFFFFFFFF
    return None

def s32(x):
    return x - 0x100000000 if x & 0x80000000 else x

def get_op_val(ins, opnd, regs):
    if opnd.type == X86_OP_REG:
        rn = ins.reg_name(opnd.reg)
        base = REG_MAP.get(rn)
        if base is None: return ('unknown',)
        v = regs.get(base, ('unknown',))
        if rn in ('ax','bx','cx','dx','si','di'):
            if v[0] == 'op': return ('op16', v[1])
            if v[0] == 'const': return ('const', v[1] & 0xFFFF)
        if rn in ('al','bl','cl','dl'):
            if v[0] == 'const': return ('const', v[1] & 0xFF)
            return ('unknown',)
        return v
    if opnd.type == X86_OP_IMM:
        return ('const', opnd.imm & 0xFFFFFFFF)
    if opnd.type == X86_OP_MEM:
        mem = opnd.mem
        if mem.index == 0 and mem.base in (X86_REG_EBP, X86_REG_ESP):
            return regs.get(f"stk:{ins.reg_name(mem.base)}:{mem.disp}", ('unknown',))
    return ('unknown',)

def eval_val2(v, op):
    if v is None: return None
    if v[0] == 'op': return (op + v[1]) & 0xFFFFFFFF
    if v[0] == 'op16': return (op + v[1]) & 0xFFFF
    if v[0] == 'const': return v[1] & 0xFFFFFFFF
    return None

def filter_range(lo, hi, lhs, rhs, pred):
    """Keep op in [lo..hi] such that pred(eval(lhs,op), eval(rhs,op)) is True.
    Since lhs/rhs are affine in op with small biases in [0..65535], evaluate over split points."""
    # Collect candidate intervals: breakpoints where op+bias wraps 32-bit or 16-bit (won't happen for small biases except negative bias)
    pts = {lo, hi + 1}
    for v in (lhs, rhs):
        if v and v[0] in ('op', 'op16'):
            b = -v[1]
            pts.add(b); pts.add(b + 1)
            if v[0] == 'op16':
                for k in range(-2, 3):
                    pts.add(k * 0x10000 - v[1]); pts.add(k * 0x10000 - v[1] + 1)
    # If one side is op+bias and other is const C, add C - bias and C - bias + 1
    for va, vb in ((lhs, rhs), (rhs, lhs)):
        if va and vb and va[0] in ('op', 'op16') and vb[0] == 'const':
            c = vb[1]
            for k in (-0x100000000, 0, 0x100000000):
                if va[0] == 'op16':
                    for m in (-0x10000, 0, 0x10000):
                        p0 = (c + k + m) - va[1]
                        pts.add(p0); pts.add(p0 + 1)
                else:
                    p0 = (c + k) - va[1]
                    pts.add(p0); pts.add(p0 + 1)
    pts = sorted(p for p in pts if lo <= p <= hi + 1)
    out = []
    for a, b in zip(pts, pts[1:]):
        if a >= b: continue
        mid = (a + b - 1) // 2
        if pred(eval_val2(lhs, mid), eval_val2(rhs, mid)):
            out.append((a, b - 1))
    # merge adjacent
    merged = []
    for a, b in out:
        if merged and merged[-1][1] + 1 == a:
            merged[-1] = (merged[-1][0], b)
        else:
            merged.append((a, b))
    return merged

def resolve_switch(func_addr, func_end, read_addr=0x697510, stop_addrs=(), matched0=False):
    insns, _ = disasm_func(func_addr)
    insns = [x for x in insns if x.address < func_end]
    start_idx = None
    for idx, ins in enumerate(insns):
        if ins.mnemonic == 'call' and ins.operands and ins.operands[0].type == X86_OP_IMM and ins.operands[0].imm == read_addr:
            start_idx = idx + 1
            break
    if start_idx is None:
        return {'error': 'no ReadU16 call found', 'leaves': []}

    leaves = []  # list of (lo, hi, entry_addr, kind)
    visited = set()

    def step(pc, lo, hi, regs, flags, depth, matched=False):
        if lo > hi or depth > 500:
            return
        while True:
            if lo > hi: return
            if lo == hi: matched = True
            state_key = (pc, lo, hi, matched, tuple(sorted((k, v) for k, v in regs.items() if v[0] != 'unknown')))
            if state_key in visited:
                return
            visited.add(state_key)
            if pc in stop_addrs:
                if matched: leaves.append((lo, hi, pc, 'stop_target'))
                return
            b = read_bytes(pc, 16)
            if not b: return
            ins = next(md.disasm(b, pc, count=1), None)
            if ins is None: return
            mn = ins.mnemonic
            ops = ins.operands

            if pc >= func_end and pc != func_addr:
                if matched: leaves.append((lo, hi, pc, 'tail_outside'))
                return

            if mn.startswith('j') and mn != 'jmp':
                if not ops or ops[0].type != X86_OP_IMM:
                    return
                target = ops[0].imm
                fall = pc + ins.size
                t_ranges, f_ranges = [(lo, hi)], [(lo, hi)]
                if flags:
                    fkind = flags[0]
                    if fkind in ('cmp', 'sub'):
                        lhs, rhs = flags[1], flags[2]
                        if mn in ('je', 'jz'):
                            t_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: a==b)
                            f_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: a!=b)
                        elif mn in ('jne', 'jnz'):
                            t_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: a!=b)
                            f_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: a==b)
                        elif mn in ('ja', 'jnbe'):
                            t_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: a>b)
                            f_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: a<=b)
                        elif mn in ('jae', 'jnb', 'jnc'):
                            t_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: a>=b)
                            f_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: a<b)
                        elif mn in ('jb', 'jnae', 'jc'):
                            t_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: a<b)
                            f_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: a>=b)
                        elif mn in ('jbe', 'jna'):
                            t_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: a<=b)
                            f_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: a>b)
                        elif mn in ('jg', 'jnle'):
                            t_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: s32(a)>s32(b))
                            f_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: s32(a)<=s32(b))
                        elif mn in ('jge', 'jnl'):
                            t_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: s32(a)>=s32(b))
                            f_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: s32(a)<s32(b))
                        elif mn in ('jl', 'jnge'):
                            t_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: s32(a)<s32(b))
                            f_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: s32(a)>=s32(b))
                        elif mn in ('jle', 'jng'):
                            t_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: s32(a)<=s32(b))
                            f_ranges = filter_range(lo, hi, lhs, rhs, lambda a,b: s32(a)>s32(b))
                    elif fkind == 'alu':
                        lhs = flags[1]
                        zero = ('const', 0)
                        if mn in ('je', 'jz'):
                            t_ranges = filter_range(lo, hi, lhs, zero, lambda a,b: a==0)
                            f_ranges = filter_range(lo, hi, lhs, zero, lambda a,b: a!=0)
                        elif mn in ('jne', 'jnz'):
                            t_ranges = filter_range(lo, hi, lhs, zero, lambda a,b: a!=0)
                            f_ranges = filter_range(lo, hi, lhs, zero, lambda a,b: a==0)
                # If neither side narrowed the range and flags had unknown op, stop dispatch -> leaf!
                if t_ranges == [(lo, hi)] and f_ranges == [(lo, hi)]:
                    if matched: leaves.append((lo, hi, pc, 'unknown_cond'))
                    return
                for a, b in t_ranges:
                    step(target, a, b, dict(regs), flags, depth + 1, matched or (a == b and lo != hi))
                # continue fallthrough
                if not f_ranges:
                    return
                lo, hi = f_ranges[0]
                for a, b in f_ranges[1:]:
                    step(fall, a, b, dict(regs), flags, depth + 1, matched or (a == b and lo != hi))
                if lo == hi: matched = True
                pc = fall
                continue

            if mn == 'jmp':
                if ops[0].type == X86_OP_IMM:
                    t = ops[0].imm
                    if t == 0x4BDBF5:
                        if matched: leaves.append((lo, hi, pc, 'fallback_CStage'))
                        return
                    if func_addr <= t < func_end:
                        pc = t
                        continue
                    else:
                        if matched: leaves.append((lo, hi, pc, 'jmp_outside'))
                        return
                elif ops[0].type == X86_OP_MEM:
                    mem = ops[0].mem
                    if mem.index != 0 and mem.scale == 4:
                        rn = REG_MAP.get(ins.reg_name(mem.index))
                        v = regs.get(rn, ('unknown',))
                        if v[0] == 'const':
                            dst = read_u32((mem.disp & 0xFFFFFFFF) + v[1] * 4)
                            if dst and 0x401000 <= dst < 0x7A2000:
                                step(dst, lo, hi, dict(regs), flags, depth + 1, matched)
                            return
                        if v[0] in ('op', 'op16'):
                            bias = v[1]
                            table_va = mem.disp & 0xFFFFFFFF
                            for op in range(lo, hi + 1):
                                idx = (op + bias) & 0xFFFF if v[0] == 'op16' else (op + bias) & 0xFFFFFFFF
                                if idx > 0x4000: continue
                                dst = read_u32(table_va + idx * 4)
                                if dst and 0x401000 <= dst < 0x7A2000:
                                    step(dst, op, op, dict(regs), flags, depth + 1, True)
                            return
                if matched: leaves.append((lo, hi, pc, 'unknown_jmp'))
                return

            if mn == 'ret':
                if matched: leaves.append((lo, hi, pc, 'ret'))
                return

            is_stack_spill = False
            if mn == 'mov' and ops and ops[0].type == X86_OP_MEM and ops[0].mem.base in (X86_REG_EBP, X86_REG_ESP):
                is_stack_spill = True
            if mn == 'call' or (mn in DISPATCH_INSNS and ops and ops[0].type == X86_OP_MEM and mn not in ('cmp', 'test') and not is_stack_spill):
                # Entered actual handler body!
                kind = 'handler'
                if mn == 'call' and ops[0].type == X86_OP_IMM:
                    if ops[0].imm == 0x4BDBF5:
                        kind = 'fallback_CStage'
                if matched: leaves.append((lo, hi, pc, kind))
                return

            if mn not in DISPATCH_INSNS:
                if matched: leaves.append((lo, hi, pc, 'other_insn'))
                return

            # Sparse switch level-1 byte table: movzx r32, byte ptr [r + table_va]
            if mn == 'movzx' and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM and ops[1].size == 1:
                mem = ops[1].mem
                if mem.index == 0 and mem.base not in (X86_REG_EBP, X86_REG_ESP) and mem.base != 0:
                    base_v = regs.get(REG_MAP.get(ins.reg_name(mem.base)), ('unknown',))
                    tbl_va = mem.disp & 0xFFFFFFFF
                    if base_v[0] in ('op', 'op16') and va_to_off(tbl_va) is not None:
                        dst = REG_MAP.get(ins.reg_name(ops[0].reg))
                        groups = {}
                        for op in range(lo, hi + 1):
                            idx = (op + base_v[1]) & (0xFFFF if base_v[0] == 'op16' else 0xFFFFFFFF)
                            if idx > 0x4000: continue
                            bb = read_bytes(tbl_va + idx, 1)
                            if bb:
                                groups.setdefault(bb[0], []).append(op)
                        for bval, oplist in groups.items():
                            # group ops into contiguous ranges
                            r0 = oplist[0]; prev = oplist[0]
                            regs2 = dict(regs); regs2[dst] = ('const', bval)
                            for o in oplist[1:] + [None]:
                                if o is not None and o == prev + 1:
                                    prev = o; continue
                                step(pc + ins.size, r0, prev, dict(regs2), flags, depth + 1, matched)
                                if o is not None:
                                    r0 = o; prev = o
                        return

            if mn in ('push', 'pop'):
                pc += ins.size
                continue

            # Pure register dispatch instruction
            if mn == 'mov' and ops[0].type == X86_OP_MEM and ops[0].mem.base in (X86_REG_EBP, X86_REG_ESP):
                mem = ops[0].mem
                regs[f"stk:{ins.reg_name(mem.base)}:{mem.disp}"] = get_op_val(ins, ops[1], regs)
            elif mn in ('mov', 'movzx', 'movsx') and ops[0].type == X86_OP_REG:
                dst = REG_MAP.get(ins.reg_name(ops[0].reg))
                src = get_op_val(ins, ops[1], regs)
                if mn == 'movzx' and src[0] == 'op16':
                    src = ('op', src[1])
                if mn == 'movsx' and src[0] == 'op16':
                    src = ('op_signed16', src[1])
                regs[dst] = src
            elif mn == 'lea' and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM:
                dst = REG_MAP.get(ins.reg_name(ops[0].reg))
                mem = ops[1].mem
                if mem.index == 0 and mem.base != 0:
                    base_v = regs.get(REG_MAP.get(ins.reg_name(mem.base)), ('unknown',))
                    if base_v[0] == 'op':
                        regs[dst] = ('op', base_v[1] + mem.disp)
                    else:
                        regs[dst] = ('unknown',)
                else:
                    regs[dst] = ('unknown',)
            elif mn == 'cmp' or mn == 'test':
                lhs = get_op_val(ins, ops[0], regs)
                rhs = get_op_val(ins, ops[1], regs)
                flags = ('cmp', lhs, rhs) if mn == 'cmp' else ('cmp', ('const', eval_val2(lhs, 0) & eval_val2(rhs, 0) if lhs[0]=='const' and rhs[0]=='const' else 0), ('const', 0))
                if mn == 'test':
                    # test reg, reg
                    if ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
                        flags = ('cmp', lhs, ('const', 0))
                    else:
                        flags = None
            elif mn in ('sub', 'add', 'dec', 'inc', 'xor', 'and'):
                if ops[0].type == X86_OP_REG:
                    dst = REG_MAP.get(ins.reg_name(ops[0].reg))
                    old = regs.get(dst, ('unknown',))
                    if mn == 'dec':
                        rhs = ('const', 1)
                        new_v = ('op', old[1] - 1) if old[0] == 'op' else (('const', old[1]-1) if old[0]=='const' else ('unknown',))
                        flags = ('sub', old, rhs)
                    elif mn == 'inc':
                        rhs = ('const', 1)
                        new_v = ('op', old[1] + 1) if old[0] == 'op' else (('const', old[1]+1) if old[0]=='const' else ('unknown',))
                        flags = ('alu', new_v)
                    elif mn == 'xor':
                        if ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
                            new_v = ('const', 0)
                        else:
                            new_v = ('unknown',)
                        flags = ('alu', new_v)
                    else:
                        rhs = get_op_val(ins, ops[1], regs)
                        delta = rhs[1] if rhs[0] == 'const' else None
                        if delta is not None and mn in ('sub', 'add', 'and'):
                            d = -delta if mn == 'sub' else delta
                            if mn == 'and':
                                if delta == 0xFFFF and old[0] == 'op':
                                    new_v = ('op', old[1]) if old[1] >= 0 else ('unknown',)
                                else:
                                    new_v = ('unknown',)
                            elif old[0] == 'op':
                                new_v = ('op', old[1] + d)
                            elif old[0] == 'const':
                                new_v = ('const', (old[1] + d) & 0xFFFFFFFF)
                            else:
                                new_v = ('unknown',)
                            flags = ('sub', old, rhs) if mn == 'sub' else ('alu', new_v)
                        else:
                            new_v = ('unknown',)
                            flags = None
                    regs[dst] = new_v
                else:
                    flags = None
            pc += ins.size

    start_pc = insns[start_idx].address
    step(start_pc, 0, 0xFFFF, {'eax': ('op', 0)}, None, 0, matched0)
    return {'leaves': leaves}

def scan_handler_block(entry_addr, func_end, max_ins=300):
    """Linearly follow a handler block (following unconditional jumps inside func, stopping at ret or jmp to epilogue/shared tail)
    and collect direct calls / reads / region checks / vtable calls."""
    calls = []
    reads = []
    conds = []
    strings = []
    pc = entry_addr
    visited = set()
    steps = 0
    while steps < max_ins and pc < func_end:
        if pc in visited: break
        visited.add(pc)
        steps += 1
        b = read_bytes(pc, 16)
        ins = next(md.disasm(b, pc, count=1), None)
        if ins is None: break
        mn = ins.mnemonic
        ops = ins.operands
        if mn == 'ret':
            break
        if mn == 'jmp' and ops and ops[0].type == X86_OP_IMM:
            t = ops[0].imm
            # Follow jmp forward within function unless it's a backward jump (loop end -> stop to avoid re-reading)
            if pc < t < func_end:
                # Check if target is shared epilogue: if it just pops regs and rets, stop
                pc = t
                continue
            else:
                break
        if mn == 'call' and ops:
            if ops[0].type == X86_OP_IMM:
                t = ops[0].imm
                fname = funcs[t]['sig'].split('(')[0].split()[-1] if t in funcs else f'sub_{t:06X}'
                # look back for pushed string constants
                calls.append((pc, t, fname))
                if t in READ_FUNCS:
                    reads.append((pc, READ_FUNCS[t]))
                if t in COND_FUNCS:
                    # find preceding push imm
                    b2 = read_bytes(max(0x401000, pc - 12), 12)
                    imm = None
                    for pi in md.disasm(b2, max(0x401000, pc - 12)):
                        if pi.address < pc and pi.mnemonic == 'push' and pi.operands[0].type == X86_OP_IMM:
                            imm = pi.operands[0].imm
                    conds.append((pc, COND_FUNCS[t], imm))
            elif ops[0].type == X86_OP_MEM and ops[0].mem.base != 0:
                calls.append((pc, ops[0].mem.disp, f'vtbl+{ops[0].mem.disp}'))
        pc += ins.size
    # dedupe preserving order
    seen_r = set(); ureads = []
    for r in reads:
        if r not in seen_r: seen_r.add(r); ureads.append(r)
    return {'calls': calls, 'reads': ureads, 'conds': conds}

if __name__ == '__main__':
    import json
    vts = json.load(open(os.path.join(CACHE_DIR, 'vftables.json')))
    stage_names = ['CStage','CChatStage','CChattingStage','CCreditStage','CSessionStage','CLobbyStage','CPrepareStage','CPrepareStageGuild','CPrepareStagePractice','CGameStage','CShopStageNew','CExchangeStage','CLoginStage','CSelectServerStage','CUserMarketStage']
    entries = []
    for vt in vts:
        if vt['demangled'] in stage_names and vt['offset'] == 0:
            entries.append((vt['demangled'], 'TCP', vt['slots'][184//4]))
            entries.append((vt['demangled'], 'UDP', vt['slots'][232//4]))
    seen = set()
    results = {}
    for cls, proto, addr in entries:
        if (proto, addr) in seen: continue
        seen.add((proto, addr))
        f = funcs.get(addr)
        if not f:
            print(f"Missing func 0x{addr:X}")
            continue
        # find func_end from uniq_addrs
        idx = bisect.bisect_right(uniq_addrs, addr)
        fend = uniq_addrs[idx] if idx < len(uniq_addrs) else addr + 0x8000
        res = resolve_switch(addr, fend)
        op_map = {}
        for lo, hi, entry, kind in res['leaves']:
            info = scan_handler_block(entry, fend)
            for op in range(lo, hi+1):
                op_map[op] = {'entry': f'0x{entry:X}', 'kind': kind, 'reads': [r[1] for r in info['reads']],
                              'calls': [f"{c[2]}@0x{c[1]:X}" if isinstance(c[1], int) and c[1] > 0x1000 else str(c[2]) for c in info['calls'][:8]],
                              'conds': info['conds']}
        results[f'{cls}_{proto}_0x{addr:X}'] = {'addr': f'0x{addr:X}', 'opcodes': op_map}
        print(f"{cls:22s} {proto} 0x{addr:06X}: {len(op_map)} opcodes -> {sorted(op_map.keys())}")
    with open(os.path.join(CACHE_DIR, 'stage_dispatch.json'), 'w') as fp:
        json.dump(results, fp, indent=1)

    # Global dialog forwarders (CStage::LABEL_14 resets pkt+28=0; dispatchers use if/else-if compare chains)
    dialog_res = {}
    for dfa in (0x5E3AC9, 0x484668, 0x549E03, 0x5447F0, 0x46C2AD, 0x5C279C):
        idx = bisect.bisect_right(uniq_addrs, dfa)
        fend = uniq_addrs[idx] if idx < len(uniq_addrs) else dfa + 0x4000
        res = resolve_switch(dfa, fend, matched0=True)
        op_map = {}
        for lo, hi, entry, kind in res['leaves']:
            # Dialog forwarders use `if (op == N)` chains sharing a common fallthrough tail;
            # skip the default leaf spanning thousands of unmatched opcodes.
            if hi != lo:
                continue
            for op in range(lo, hi + 1):
                op_map[op] = f'0x{entry:x}'
        dialog_res[f'0x{dfa:06X}'] = op_map
        print(f"Dialog 0x{dfa:06X}: {len(op_map)} opcodes -> {sorted(op_map.keys())[:40]}")
    with open(os.path.join(CACHE_DIR, 'dialog_dispatch.json'), 'w') as fp:
        json.dump(dialog_res, fp, indent=1)
