import os
import resource
resource.setrlimit(resource.RLIMIT_AS, (1536*1024*1024, 1536*1024*1024))
import sys, json, bisect
HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
CACHE_DIR = os.environ.get('BNB_RE_CACHE', os.path.join(REPO_ROOT, '.re_cache'))
os.makedirs(CACHE_DIR, exist_ok=True)
sys.path.insert(0, HERE)
from core import *
from send_scanner import CTOR_RESET, WRITERS, SENDERS, vtbl_name
from switch_resolver import REG_MAP
from capstone.x86 import *

TW_FEATURES = {0,1,2,7,9,10,11,14,15,16,17,19,20,21,22,24,29,30,31,33,34,35}
DTORS = {0x57B5D0, 0x6955A0, 0x57B6D6, 0x6958E0}

def fmt_expr(e):
    if e is None: return '?'
    if isinstance(e, int):
        if 0x912000 <= e < 0x9D0000:
            return gname(e)
        if e > 0x401000 and e < 0x7A2000:
            return f"sub_{e:X}" if e in funcs else f"code_{e:X}"
        return f'0x{e:X}' if e > 9 or e < 0 else str(e)
    if isinstance(e, tuple) and len(e) == 2 and e[0] in ('frame', 'esp'):
        return f"&pkt[{e[0]}{e[1]:+d}]"
    return str(e)

class State:
    __slots__ = ('regs', 'stack', 'esp_args', 'mem', 'packets', 'next_pid', 'esp_delta', 'ebp_based', 'esp_base', 'flags', 'loops')
    def __init__(self):
        self.regs = {r: None for r in ('eax','ebx','ecx','edx','esi','edi','ebp','esp')}
        self.stack = []
        self.esp_args = {}
        self.mem = {}
        self.packets = {}
        self.next_pid = 1
        self.esp_delta = 0
        self.ebp_based = False
        self.esp_base = 0
        self.flags = None
        self.loops = {}
    def clone(self):
        s = State.__new__(State)
        s.regs = dict(self.regs)
        s.stack = list(self.stack)
        s.esp_args = dict(self.esp_args)
        s.mem = dict(self.mem)
        s.packets = {k: {**v, 'writes': list(v['writes'])} for k, v in self.packets.items()}
        s.next_pid = self.next_pid
        s.esp_delta = self.esp_delta
        s.ebp_based = self.ebp_based
        s.esp_base = self.esp_base
        s.flags = self.flags
        s.loops = dict(self.loops)
        return s

def mem_key(ins, mem, st):
    if mem.index != 0:
        # handle [reg + reg*scale + disp] if both const
        ib = st.regs.get(REG_MAP.get(ins.reg_name(mem.index)))
        bb = st.regs.get(REG_MAP.get(ins.reg_name(mem.base))) if mem.base else 0
        if isinstance(ib, int) and isinstance(bb, int):
            return ('abs', (bb + ib * mem.scale + mem.disp) & 0xFFFFFFFF)
        return None
    if mem.base in (X86_REG_EBP, X86_REG_ESP):
        if mem.base == X86_REG_EBP:
            if not st.ebp_based and st.regs.get('ebp') is None:
                st.ebp_based = True; st.regs['ebp'] = 'frame'
            if st.ebp_based:
                return ('frame', mem.disp)
        else:
            return ('frame', mem.disp + 4 + st.esp_delta)
    if mem.base == 0:
        return ('abs', mem.disp & 0xFFFFFFFF)
    rn = ins.reg_name(mem.base)
    bv = st.regs.get(rn)
    if isinstance(bv, tuple) and len(bv) == 2 and bv[0] in ('frame', 'esp'):
        return (bv[0], bv[1] + mem.disp)
    if isinstance(bv, tuple) and len(bv) == 2 and bv[0] == 'pktref':
        return ('pktmem', bv[1], mem.disp)
    if isinstance(bv, int):
        return ('abs', (bv + mem.disp) & 0xFFFFFFFF)
    if bv is not None:
        return ('deref', f"{fmt_expr(bv)}{mem.disp:+d}" if mem.disp else f"{fmt_expr(bv)}")
    return None

def read_op(ins, op, st):
    if op.type == X86_OP_IMM:
        return op.imm
    if op.type == X86_OP_REG:
        rn = ins.reg_name(op.reg)
        if op.size == 4:
            return st.regs.get(rn)
        base = REG_MAP.get(rn, rn)
        v = st.regs.get(base)
        if isinstance(v, int):
            return v & 0xFFFF if op.size == 2 else (v & 0xFF if rn[-1] == 'l' else (v >> 8) & 0xFF)
        return v
    if op.type == X86_OP_MEM:
        k = mem_key(ins, op.mem, st)
        if k is None: return None
        if k[0] == 'abs':
            a = k[1]
            if 0x912000 <= a < 0x9D0000:
                sz = {1: 'u8', 2: 'u16', 4: 'u32'}.get(op.size, '')
                return f"*{sz}({gname(a)})"
            s = read_cstr(a, 64)
            if s and s.isprintable() and len(s) >= 2:
                return f'"{s}"'
            return f"data_{a:X}"
        if k in st.mem:
            return st.mem[k]
        if k[0] == 'pktmem':
            if k[2] == 0:
                return ('vtbl', k[1])
            if k[2] == 20:
                return f"pkt{k[1]}.opcode"
            return f"pkt{k[1]}.field_{k[2]:X}"
        if k[0] == 'deref':
            return f"[{k[1]}]"
        return f"var({k[0]}{k[1]:+d})"
    return None

def write_op(ins, op, val, st):
    if op.type == X86_OP_REG:
        rn = ins.reg_name(op.reg)
        if op.size == 4:
            st.regs[rn] = val
        else:
            base = REG_MAP.get(rn, rn)
            old = st.regs.get(base)
            if isinstance(val, int):
                if op.size == 2:
                    st.regs[base] = ((old & 0xFFFF0000) | (val & 0xFFFF)) if isinstance(old, int) else (val & 0xFFFF)
                elif rn[-1] == 'l':
                    st.regs[base] = ((old & 0xFFFFFF00) | (val & 0xFF)) if isinstance(old, int) else (val & 0xFF)
                else:  # ah/bh/ch/dh
                    st.regs[base] = ((old & 0xFFFF00FF) | ((val & 0xFF) << 8)) if isinstance(old, int) else None
            else:
                st.regs[base] = None
    elif op.type == X86_OP_MEM:
        if op.mem.base == X86_REG_ESP and op.mem.index == 0 and 0 <= op.mem.disp <= 64:
            st.esp_args[op.mem.disp] = val
        k = mem_key(ins, op.mem, st)
        if k is not None:
            st.mem[k] = val


# Known stack-argument counts (excludes `this` in ECX); trims callee-saved register pushes
# that precede the real outgoing argument in inlined helpers.
WRITER_ARITY = {
    'w_u8': 1, 'w_u16': 1, 'w_u32': 1, 'w_u64': 1,
    'w_str': 1, 'w_cpstr': 2, 'w_ss': 1, 'w_raw': 2, 'w_encstr': 2,
    'at_u8': 2, 'at_u16': 2, 'at_u32': 2, 'at_u64': 2, 'at_str': 2, 'at_raw': 3,
    'reset(op)': 1, 'reset(op,mode)': 2, 'reset': 1,
}

def fmt_wargs(name, cargs):
    wargs = [fmt_expr(a) for a in reversed(cargs)]
    n = WRITER_ARITY.get(name)
    return wargs[:n] if n is not None else wargs

def collect_cargs(st, max_n=8):
    """Collect outgoing stack args in push-order [argN, ..., arg1, arg0].
    Supports both `push` and MSVC `mov [esp+disp], val` outgoing-slot writes."""
    out = []
    for i in range(max_n):
        if 4 * i in st.esp_args:
            out.append(st.esp_args[4 * i])
        elif not st.esp_args and i < len(st.stack):
            out.append(st.stack[-1 - i])
        else:
            break
    return list(reversed(out))  # push-order [argN, ..., arg1, arg0], matching st.stack

def clear_cargs(st, nargs):
    n = 4 * nargs
    st.esp_args = {k - n: v for k, v in st.esp_args.items() if k >= n and k - n <= 64}
    st.esp_delta += n
    st.stack = []

def step_simple(ins, st):
    mn = ins.mnemonic; ops = ins.operands
    if mn == 'push':
        v = read_op(ins, ops[0], st) if ops else None
        st.stack.append(v)
        st.esp_delta -= 4
        st.esp_args = {k + 4: val for k, val in st.esp_args.items() if k + 4 <= 64}
        st.esp_args[0] = v
    elif mn == 'pop':
        v = st.esp_args.pop(0, None)
        if v is None and st.stack:
            v = st.stack[-1]
        if st.stack: st.stack.pop()
        st.esp_delta += 4
        st.esp_args = {k - 4: val for k, val in st.esp_args.items() if k >= 4}
        if ops: write_op(ins, ops[0], v, st)
    elif mn == 'lea' and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM:
        k = mem_key(ins, ops[1].mem, st)
        if k is not None:
            write_op(ins, ops[0], k if k[0] in ('frame','esp','deref','pktmem') else k[1], st)
        else:
            write_op(ins, ops[0], None, st)
    elif mn in ('mov', 'movzx', 'movsx'):
        if mn == 'mov' and ops[0].type == X86_OP_REG and ins.reg_name(ops[0].reg) == 'ebp' and ops[1].type == X86_OP_REG and ins.reg_name(ops[1].reg) == 'esp':
            st.ebp_based = True; st.regs['ebp'] = 'frame'
        else:
            write_op(ins, ops[0], read_op(ins, ops[1], st), st)
    elif mn == 'test':
        a, b = read_op(ins, ops[0], st), read_op(ins, ops[1], st)
        st.flags = ('z', (a & b) if isinstance(a, int) and isinstance(b, int) else None)
    elif mn == 'cmp':
        a, b = read_op(ins, ops[0], st), read_op(ins, ops[1], st)
        st.flags = ('cmp', a, b)
    elif mn == 'xor' and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
        write_op(ins, ops[0], 0, st)
    elif mn in ('add', 'sub', 'inc', 'dec', 'and', 'or', 'xor', 'shl', 'shr', 'sar', 'imul', 'neg', 'not'):
        if ops and ops[0].type == X86_OP_REG:
            rn = ins.reg_name(ops[0].reg)
            if rn == 'esp':
                if len(ops) > 1 and ops[1].type == X86_OP_IMM:
                    d = ops[1].imm if mn == 'sub' else (-ops[1].imm if mn == 'add' else 0)
                    st.esp_delta -= d
                    if mn == 'add' and d < 0:
                        up = -d
                        st.esp_args = {k - up: val for k, val in st.esp_args.items() if k >= up}
                        n = up // 4
                        st.stack = st.stack[:-n] if 0 < n <= len(st.stack) else []
                    elif mn == 'sub' and 0 < d <= 64:
                        st.esp_args = {k + d: val for k, val in st.esp_args.items() if k + d <= 64}
                    elif mn == 'sub' and d > 64:
                        st.esp_args = {}
            else:
                old = st.regs.get(REG_MAP.get(rn, rn))
                if isinstance(old, int) and len(ops) > 1 and ops[1].type == X86_OP_IMM:
                    v = ops[1].imm
                    if mn == 'add': st.regs[rn] = old + v
                    elif mn == 'sub': st.regs[rn] = old - v
                    elif mn == 'shl': st.regs[rn] = old << v
                    elif mn == 'imul': st.regs[rn] = old * v
                    else: st.regs[REG_MAP.get(rn, rn)] = None
                elif mn == 'inc' and isinstance(old, int):
                    st.regs[rn] = old + 1
                elif mn == 'dec' and isinstance(old, int):
                    st.regs[rn] = old - 1
                else:
                    st.regs[REG_MAP.get(rn, rn)] = None
    elif mn == 'call':
        t = ops[0].imm if ops and ops[0].type == X86_OP_IMM else None
        if t in WRITERS or t in SENDERS or t in CTOR_RESET or t in DTORS:
            clear_cargs(st, len(collect_cargs(st)))
        st.regs['eax'] = f"ret({funcs[t]['sig'].split('(')[0].split()[-1] if t in funcs else hex(t)})" if t else None
        st.regs['ecx'] = None; st.regs['edx'] = None

def build_initial_state(insns, idx_ctor):
    st = State()
    st.regs['ecx'] = 'this_arg'
    for i in range(5):
        st.mem[('frame', 8 + 4*i)] = f'arg{i+1}'
    return st, 0

def find_packet(v, st, all_packets):
    if isinstance(v, tuple):
        if len(v) == 2:
            if v[0] == 'pktref' and v[1] in all_packets:
                return v, all_packets[v[1]]
            if v[0] in ('frame', 'esp', 'deref') and v in st.packets:
                pk = st.packets[v]
                return ('pktref', pk['id']), pk
        elif len(v) == 3 and v[0] == 'pktmem' and v[1] in all_packets:
            return ('pktref', v[1]), all_packets[v[1]]
    return None, None

class Ctx:
    def __init__(self, all_packets):
        self.all_packets = all_packets
        self.budget = [1500]
        self.backedges = {}
        self.visited = {}
        self.send_wrappers = set(SENDERS)

def make_sub_state(child_fa, this_val, cargs, all_packets):
    st = State()
    st.regs['ecx'] = this_val
    for i in range(8):
        st.mem[('frame', 8 + 4*i)] = cargs[-1 - i] if len(cargs) > i else f'carg{i+1}'
    st.mem[('frame', 4)] = 'caller_ret'
    return st

def run_cfg(fa, start_pc, st0, conds0, ctx, depth=0, inline_target=None):
    insns, fend = disasm_func(fa)
    budget = ctx.budget
    work = [(start_pc, st0, conds0)]
    call_stack = []  # (return_pc, caller_state, caller_fa, caller_fend)

    while (work or call_stack) and budget[0] > 0:
        if not work:
            ret_pc, caller_st, fa, fend = call_stack.pop()
            work = [(ret_pc, caller_st, [])]
            continue
        pc, st, conds = work.pop()
        bsteps = 0
        while bsteps < 200 and budget[0] > 0:
            budget[0] -= 1; bsteps += 1
            if pc >= fend or pc < fa:
                break
            wprog = tuple(sorted((p['id'], len(p['writes']), p['sent']) for p in st.packets.values()))
            key = (fa, depth, pc, wprog)
            if ctx.visited.get(key, 0) >= 2:
                break
            ctx.visited[key] = ctx.visited.get(key, 0) + 1
            b = read_bytes(pc, 16)
            if not b: break
            ins = next(md.disasm(b, pc, count=1), None)
            if ins is None: break
            mn = ins.mnemonic; ops = ins.operands

            if mn == 'call' and ops:
                this_v2 = st.regs.get('ecx')
                cargs = collect_cargs(st)
                k2, p2 = find_packet(this_v2, st, ctx.all_packets)
                t = ops[0].imm if ops[0].type == X86_OP_IMM else None

                if ops[0].type == X86_OP_MEM:
                    mem = ops[0].mem
                    if mem.index == 0 and mem.base != 0:
                        rn = ins.reg_name(mem.base)
                        vt = st.regs.get(rn)
                        tp = p2
                        if isinstance(vt, tuple) and len(vt) == 2 and vt[0] == 'vtbl' and vt[1] in ctx.all_packets:
                            tp = ctx.all_packets[vt[1]]
                        if tp is not None and 24 <= mem.disp <= 100:
                            vname = vtbl_name(mem.disp)
                            wargs = fmt_wargs(vname, cargs)
                            if mem.disp in (96, 100):
                                tp['sent'] = True
                                ctx.all_packets[tp['id']]['sent'] = True
                                tp['send_calls'].append((pc, vname, wargs, list(conds)))
                            elif 32 <= mem.disp <= 92:
                                tp['writes'].append((pc, vname, wargs, list(conds)))
                            elif mem.disp in (24, 28):
                                if cargs:
                                    new_id = max(ctx.all_packets.keys()) + 1
                                    npk = {'id': new_id, 'proto': tp['proto'], 'op': cargs[-1],
                                           'mode': cargs[-2] if (mem.disp == 24 and len(cargs) >= 2) else tp['mode'],
                                           'ctor_pc': pc, 'ctor_kind': vname, 'this_key': tp['this_key'],
                                           'writes': [], 'send_calls': [], 'events': [], 'sent': False}
                                    ctx.all_packets[new_id] = npk
                                    for kk, vv in list(st.packets.items()):
                                        if vv['id'] == tp['id']:
                                            st.packets[kk] = npk
                                    tp = npk
                            tp['events'].append((pc, vname, wargs, list(conds), fa))
                            clear_cargs(st, len(cargs))
                            st.regs['eax'] = None; st.regs['ecx'] = None; st.regs['edx'] = None
                            pc += ins.size; continue

                if t is not None:
                    if t in CTOR_RESET:
                        nproto, nkind = CTOR_RESET[t]
                        if p2 is not None and nkind != 'default_ctor' and cargs:
                            new_id = max(ctx.all_packets.keys()) + 1
                            npk = {'id': new_id, 'proto': nproto, 'op': cargs[-1],
                                   'mode': cargs[-2] if len(cargs) >= 2 else p2['mode'],
                                   'ctor_pc': pc, 'ctor_kind': nkind, 'this_key': str(k2),
                                   'writes': [], 'send_calls': [], 'events': [], 'sent': False}
                            st.packets = {k: v for k, v in st.packets.items() if v['id'] != p2['id']}
                            if isinstance(this_v2, tuple) and len(this_v2) == 2 and this_v2[0] in ('frame','esp','deref'):
                                st.packets[this_v2] = npk
                            ctx.all_packets[new_id] = npk
                            clear_cargs(st, len(cargs))
                            st.regs['eax'] = None; st.regs['ecx'] = None; st.regs['edx'] = None
                            pc += ins.size; continue
                        elif p2 is None and isinstance(this_v2, tuple) and len(this_v2) == 2 and this_v2[0] in ('frame','esp','deref'):
                            new_id = max(ctx.all_packets.keys()) + 1
                            npk = {'id': new_id, 'proto': nproto, 'op': cargs[-1] if cargs else None,
                                   'mode': cargs[-2] if len(cargs) >= 2 else None,
                                   'ctor_pc': pc, 'ctor_kind': nkind, 'this_key': str(this_v2),
                                   'writes': [], 'send_calls': [], 'events': [], 'sent': False}
                            st.packets[this_v2] = npk
                            ctx.all_packets[new_id] = npk
                            clear_cargs(st, len(cargs))
                            st.regs['eax'] = None; st.regs['ecx'] = None; st.regs['edx'] = None
                            pc += ins.size; continue
                    elif t in WRITERS and p2 is not None:
                        wname = WRITERS[t]
                        wargs = fmt_wargs(wname, cargs)
                        p2['writes'].append((pc, wname, wargs, list(conds)))
                        p2['events'].append((pc, wname, wargs, list(conds), fa))
                        clear_cargs(st, len(cargs))
                        st.regs['eax'] = None; st.regs['ecx'] = None; st.regs['edx'] = None
                        pc += ins.size; continue
                    elif t in ctx.send_wrappers:
                        targets = [p2] if p2 is not None else []
                        for a in cargs:
                            _, ap = find_packet(a, st, ctx.all_packets)
                            if ap is not None and ap not in targets:
                                targets.append(ap)
                        for tp in targets:
                            tp['sent'] = True
                            ctx.all_packets[tp['id']]['sent'] = True
                            tp['send_calls'].append((pc, SENDERS.get(t, f'sendwrap_{t:X}'), [fmt_expr(x) for x in reversed(cargs)], list(conds)))
                            tp['events'].append((pc, 'SEND', [], list(conds), fa))
                        clear_cargs(st, len(cargs))
                        st.regs['eax'] = None; st.regs['ecx'] = None; st.regs['edx'] = None
                        pc += ins.size; continue
                    elif t in DTORS and p2 is not None:
                        p2['events'].append((pc, 'dtor', [], list(conds), fa))
                        st.packets = {k: v for k, v in st.packets.items() if v['id'] != p2['id']}
                        st.regs['eax'] = None; st.regs['ecx'] = None; st.regs['edx'] = None
                        pc += ins.size; continue
                    elif t in (0x5CDBF2, 0x5CDBD9):
                        m = cargs[-1] if cargs else None
                        val = bool(m & 8) if isinstance(m, int) else None
                        st.regs['eax'] = (1 if val else 0) if val is not None else None
                        st.regs['ecx'] = None; st.regs['edx'] = None
                        pc += ins.size; continue
                    elif t == 0x5CEA88:
                        m = cargs[-1] if cargs else None
                        val = (m in TW_FEATURES) if isinstance(m, int) else None
                        st.regs['eax'] = (1 if val else 0) if val is not None else None
                        st.regs['ecx'] = None; st.regs['edx'] = None
                        pc += ins.size; continue
                    else:
                        # Inline if packet passed as this or any arg, and depth allows
                        pkt_args = [(i, a) for i, a in enumerate(cargs) if find_packet(a, st, ctx.all_packets)[1] is not None]
                        child_size = (uniq_addrs[bisect.bisect_right(uniq_addrs, t)] - t) if t in funcs and bisect.bisect_right(uniq_addrs, t) < len(uniq_addrs) else 99999
                        if depth < 2 and t in funcs and child_size < 0x1000 and (p2 is not None or pkt_args):
                            sub_this = k2 if p2 is not None else 'this_arg'
                            sub_st = make_sub_state(t, sub_this, cargs, ctx.all_packets)
                            sub_st.packets = dict(st.packets)
                            call_stack.append((pc + ins.size, st, fa, fend))
                            # switch current linear walk into callee!
                            fa = t
                            fend = uniq_addrs[bisect.bisect_right(uniq_addrs, t)] if bisect.bisect_right(uniq_addrs, t) < len(uniq_addrs) else t + 0x1000
                            pc = t
                            st = sub_st
                            conds = conds + [f'in_{t:X}']
                            depth += 1
                            continue
                        st.regs['eax'] = f"ret({funcs[t]['sig'].split('(')[0].split()[-1] if t in funcs else hex(t)})"
                        st.stack = []
                st.regs['ecx'] = None; st.regs['edx'] = None
                pc += ins.size; continue

            if mn.startswith('j'):
                if mn == 'jmp':
                    if ops[0].type == X86_OP_IMM:
                        t = ops[0].imm
                        if t in ctx.send_wrappers and st.packets:
                            # tail call to sender!
                            for p in st.packets.values():
                                p['sent'] = True
                                p['send_calls'].append((pc, f'tail_{SENDERS[t]}', [], list(conds)))
                            break
                        if fa <= t < fend:
                            if t <= pc:
                                is_loop = (pc, t) in natural_loops(fa)['backedges']
                                bk = (fa, pc, t)
                                cnt = st.loops.get(bk, 0) + 1
                                st.loops[bk] = cnt
                                if cnt > 2:
                                    break
                                if is_loop and cnt == 1:
                                    for p in st.packets.values():
                                        p['events'].append((pc, f'LOOP->{t:X}', [], list(conds), fa))
                            pc = t; continue
                    break
                else:
                    t = ops[0].imm
                    if not (fa <= t < fend):
                        pc += ins.size; continue
                    if t <= pc:
                        is_loop = (pc, t) in natural_loops(fa)['backedges']
                        bk = (fa, pc, t)
                        cnt = st.loops.get(bk, 0) + 1
                        st.loops[bk] = cnt
                        if cnt <= 2:
                            if is_loop and cnt == 1:
                                for p in st.packets.values():
                                    p['events'].append((pc, f'LOOP->{t:X}', [], list(conds), fa))
                            pc = t; continue
                        pc += ins.size; continue
                    else:
                        fl = st.flags
                        taken = None
                        if fl and fl[0] == 'z' and fl[1] is not None:
                            if mn in ('je', 'jz'): taken = (fl[1] == 0)
                            elif mn in ('jne', 'jnz'): taken = (fl[1] != 0)
                        elif fl and fl[0] == 'cmp' and isinstance(fl[1], int) and isinstance(fl[2], int):
                            a, b = fl[1] & 0xFFFFFFFF, fl[2] & 0xFFFFFFFF
                            sa = a - 0x100000000 if a & 0x80000000 else a
                            sb = b - 0x100000000 if b & 0x80000000 else b
                            if mn in ('je', 'jz'): taken = (a == b)
                            elif mn in ('jne', 'jnz'): taken = (a != b)
                            elif mn == 'jg': taken = (sa > sb)
                            elif mn == 'jge': taken = (sa >= sb)
                            elif mn == 'jl': taken = (sa < sb)
                            elif mn == 'jle': taken = (sa <= sb)
                            elif mn == 'ja': taken = (a > b)
                            elif mn == 'jae': taken = (a >= b)
                            elif mn == 'jb': taken = (a < b)
                            elif mn == 'jbe': taken = (a <= b)
                        if taken is True:
                            pc = t; continue
                        if taken is False:
                            pc += ins.size; continue
                        if len(work) < 20:
                            work.append((t, st.clone(), (conds + [f'{mn}@{pc:X}'])[-4:]))
                        pc += ins.size; continue

            if mn == 'ret':
                if call_stack:
                    ret_pc, caller_st, fa, fend = call_stack.pop()
                    # propagate packet sent/writes already in all_packets (shared objects)
                    # rebind caller stack keys to same packet objects
                    caller_st.regs['eax'] = None
                    for kk, vv in list(caller_st.packets.items()):
                        if vv['id'] in ctx.all_packets:
                            caller_st.packets[kk] = ctx.all_packets[vv['id']]
                    st = caller_st
                    depth -= 1
                    pc = ret_pc
                    continue
                break
            step_simple(ins, st)
            if mn not in ('pop', 'nop', 'test', 'cmp', 'mov', 'movzx', 'movsx', 'lea', 'push'):
                st.flags = None
            pc += ins.size

def trace_from_ctor(fa, insns, idx_ctor, fend):
    target = insns[idx_ctor].operands[0].imm
    proto, kind = CTOR_RESET[target]
    st0, _ = build_initial_state(insns, 0)
    kstart = max(0, idx_ctor - 24)
    for j in range(kstart, idx_ctor):
        pj = insns[j]
        if pj.mnemonic.startswith('j') or pj.mnemonic in ('call', 'ret'):
            kstart = j + 1
    for pre in insns[kstart:idx_ctor]:
        step_simple(pre, st0)
    ctor_ins = insns[idx_ctor]
    this_v = st0.regs.get('ecx')
    args = collect_cargs(st0)
    op_v = args[-1] if args else None
    mode_v = args[-2] if len(args) >= 2 else None
    pk_key = this_v
    if not (isinstance(pk_key, tuple) and len(pk_key) == 2 and pk_key[0] in ('frame', 'esp', 'deref')):
        pk_key = ('str_this', str(pk_key)) if pk_key is not None else ('unknown_this', hex(ctor_ins.address))
    pk = {'id': 1, 'proto': proto, 'op': op_v, 'mode': mode_v, 'ctor_pc': ctor_ins.address,
          'ctor_kind': kind, 'this_key': str(pk_key), 'writes': [], 'send_calls': [], 'events': [], 'sent': False}
    st0.packets = {pk_key: pk}
    st0.mem[pk_key] = ('vtbl', 1)
    clear_cargs(st0, len(args))
    st0.regs['eax'] = ('pktref', 1)
    st0.regs['ecx'] = None; st0.regs['edx'] = None
    ctx = Ctx({1: pk})
    run_cfg(fa, ctor_ins.address + ctor_ins.size, st0, [], ctx)
    return ctx.all_packets

if __name__ == '__main__':
    sites = json.load(open(os.path.join(CACHE_DIR, 'send_sites.json')))
    out = {}
    op_summary = {}
    total = 0
    for fa_hex in sorted(sites.keys(), key=lambda x: int(x, 16)):
        fa = int(fa_hex, 16)
        if fa in (0x57B757, 0x57B769, 0x578B32): continue
        insns, fend = disasm_func(fa)
        pc_to_idx = {x.address: i for i, x in enumerate(insns)}
        f_packs = {}
        ordered = sorted(sites[fa_hex], key=lambda ct: (1 if CTOR_RESET.get(int(ct[1], 16), ('', ''))[1].startswith('reset') else 0, int(ct[0], 16)))
        covered_pcs = set()
        for call_hex, t_hex in ordered:
            cpc = int(call_hex, 16); t = int(t_hex, 16)
            if t not in CTOR_RESET: continue
            if CTOR_RESET[t][1].startswith('reset') and cpc in covered_pcs:
                continue
            idx = pc_to_idx.get(cpc)
            if idx is None: continue
            pks = trace_from_ctor(fa, insns, idx, fend)
            for pid, p in pks.items():
                if p['writes'] or p['sent']:
                    covered_pcs.add(p['ctor_pc'])
                f_packs[f'{cpc:X}_{pid}'] = p
                total += 1
                op_summary.setdefault((p['proto'], fmt_expr(p['op'])), []).append((fa, cpc, len(p['writes']), p['sent']))
        if f_packs:
            out[hex(fa)] = {'line': funcs[fa]['line'], 'sig': funcs[fa]['sig'], 'packets': f_packs}
    print(f"Functions: {len(out)}, Total packet instances: {total}")
    with open(os.path.join(CACHE_DIR, 'c2s_packets.json'), 'w') as fp:
        json.dump(out, fp, indent=1)
    def sort_key(item):
        op = item[0][1]
        try: v = int(op, 0)
        except: v = 99999
        return (item[0][0], v, op)
    for (proto, op), lst in sorted(op_summary.items(), key=sort_key):
        resolved = sum(1 for x in lst if x[2] > 0 or x[3])
        print(f"  {proto:8s} op={op:10s} sites={len(lst):2d} (traced={resolved:2d}) e.g. {[hex(x[0]) for x in lst[:4]]}")
