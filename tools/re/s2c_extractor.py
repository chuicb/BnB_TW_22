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
from switch_resolver import REG_MAP
import c2s_extractor2 as c2
from capstone.x86 import *

TW_FEATURES = c2.TW_FEATURES

READ_MAP = {
    0x6974B0: ('u8', 1), 0x6977E0: ('u8', 1),
    0x697510: ('u16', 2), 0x697840: ('u16', 2),
    0x697580: ('u32', 4), 0x6978B0: ('u32', 4),
    0x6975E0: ('u64', 8), 0x697910: ('u64', 8),
    0x697640: ('raw', 0),
    0x697660: ('smartstream', 0), 0x697360: ('ss_connect', 0),
    0x698270: ('str', 0), 0x698290: ('str', 0),
    0x698330: ('cpstr', 0), 0x698350: ('cpstr', 0),
    0x697D90: ('str', 0), 0x698000: ('cpstr', 0),
    0x697EF0: ('encstr', 0), 0x698160: ('cpencstr', 0),
    0x697680: ('8xu16', 16),
    0x6976F0: ('6xu16+u32', 16),
}
HELPER_READS = {
    0x43672B: ('str_pkt', 0),
    0x436747: ('raw_pkt', 0),
}

vts = json.load(open(os.path.join(CACHE_DIR, 'vftables.json')))
stage_vfts = {}
for vt in vts:
    if vt['offset'] == 0 and vt['num_slots'] >= 79:
        stage_vfts[vt['demangled']] = vt['slots']

STAGE_ONPACKET = {}  # func_addr -> (stage_name, proto)
sd = json.load(open(os.path.join(CACHE_DIR, 'stage_dispatch.json')))
for k, v in sd.items():
    cls, proto = k.split('_')[0], k.split('_')[1]
    STAGE_ONPACKET[int(v['addr'], 16)] = (cls, proto, k)

BROADCAST_TAIL = {
    0x5E3AC9: 'Broadcast_MyPage',
    0x549E03: 'Broadcast_Couple',
    0x5447F0: 'Broadcast_GuildOrBasket',
    0x46C2AD: 'Broadcast_QuestOrMessage',
    0x5C279C: 'Broadcast_UserMarket',
}

_THUNK_CACHE = {}


def _is_pure_thunk(fa):
    """True when `fa`'s whole body is a prologue plus `jmp <imm>` (no calls, no returns)."""
    if fa in _THUNK_CACHE:
        return _THUNK_CACHE[fa]
    ok = False
    if fa in funcs:
        insns, end = disasm_func(fa)
        body = [i for i in insns if i.address < min(end, fa + 24)]
        if body and body[-1].mnemonic == 'jmp' and body[-1].operands[0].type == X86_OP_IMM:
            ok = not any(i.mnemonic in ('call', 'ret') for i in body)
    _THUNK_CACHE[fa] = ok
    return ok


class RCtx:
    def __init__(self, cls, proto, op):
        self.cls = cls
        self.proto = proto
        self.op = op
        self.slots = stage_vfts.get(cls, stage_vfts['CStage'])
        self.budget = [700]
        self.visited = {}
        self.backedges = {}
        self.reads = []      # (pc, idx, type, dest_or_ret, conds, note)
        self.events = []     # strings, messages, side-effect calls
        self.field_count = 0
        self.opcode_read_done = False
        self.breadcrumbs = [f'{cls}:{proto}']

    def next_field(self, typ):
        self.field_count += 1
        return ('fld', self.field_count, typ)

def fmt_fld(v):
    if v is None: return '?'
    if isinstance(v, tuple):
        if v[0] == 'fld': return f'f#{v[1]}({v[2]})'
        if v[0] == 'pktref': return 'pkt'
        if v[0] == 'vtbl': return 'stage_vtbl'
    return c2.fmt_expr(v)

def setup_recv_state(fa):
    st = c2.State()
    st.regs['ecx'] = 'stage_this'
    st.mem[('frame', 8)] = ('pktref', 1)
    st.mem[('frame', 12)] = 'arg2'
    st.mem[('frame', 16)] = 'arg3'
    st.mem[('frame', 4)] = 'caller_ret'
    return st, fa

def case_start(insns, entry_pc, fa):
    idx = next((i for i, x in enumerate(insns) if x.address == entry_pc), None)
    if idx is None: return entry_pc
    k = idx
    for _ in range(10):
        if k == 0: break
        prev = insns[k-1]
        if prev.address < fa: break
        if prev.mnemonic not in ('push', 'mov', 'movzx', 'lea'):
            break
        if prev.mnemonic == 'mov' and prev.operands[0].type == X86_OP_MEM:
            break
        k -= 1
    return insns[k].address

def trace_recv(cls, proto, op, fa, entry_pc):
    ctx = RCtx(cls, proto, op)
    st0, start_pc = setup_recv_state(fa)
    insns0, fend0 = disasm_func(fa)
    entry_pc = case_start(insns0, entry_pc, fa)
    # Linearly execute from start_pc until first call to ReadU16 (or entry_pc)
    pc_lin = start_pc
    for _ in range(60):
        if pc_lin >= entry_pc: break
        ii = next((x for x in insns0 if x.address == pc_lin), None)
        if ii is None:
            bb = read_bytes(pc_lin, 16)
            ii = next(md.disasm(bb, pc_lin, count=1), None) if bb else None
            if ii is None: break
        if ii.mnemonic == 'call':
            break
        if ii.mnemonic.startswith('j') or ii.mnemonic == 'ret':
            break
        c2.step_simple(ii, st0)
        pc_lin += ii.size
    ctx.opcode_read_done = True
    if st0.regs.get('eax') is None: st0.regs['eax'] = ('vtbl', 'stage')
    if st0.regs.get('ecx') is None: st0.regs['ecx'] = 'stage_this'
    work = [(fa, fend0, entry_pc, st0, [])]
    call_stack = []  # (fa, fend, ret_pc, caller_st, caller_conds, depth)
    depth = 0
    strings_seen = []

    while (work or call_stack) and ctx.budget[0] > 0:
        if not work:
            fa, fend, pc, st, conds, depth = call_stack.pop()
            work = [(fa, fend, pc, st, conds)]
            continue
        fa, fend, pc, st, conds = work.pop()
        bsteps = 0
        while bsteps < 250 and ctx.budget[0] > 0:
            ctx.budget[0] -= 1; bsteps += 1
            if pc < fa or pc >= fend:
                break
            rprog = (ctx.field_count, len(ctx.events))
            key = (fa, depth, pc, rprog)
            if ctx.visited.get(key, 0) >= 2:
                break
            ctx.visited[key] = ctx.visited.get(key, 0) + 1
            b = read_bytes(pc, 16)
            if not b: break
            ins = next(md.disasm(b, pc, count=1), None)
            if ins is None: break
            mn = ins.mnemonic; ops = ins.operands

            # Track recent string literal lea/mov for message extraction
            if mn in ('lea', 'mov') and len(ops) == 2 and ops[1].type == X86_OP_MEM and ops[1].mem.base == 0 and ops[1].mem.index == 0:
                s = read_cstr(ops[1].mem.disp & 0xFFFFFFFF, 120)
                if s and len(s) >= 2 and s.isprintable():
                    strings_seen.append(s)
            elif mn == 'push' and ops and ops[0].type == X86_OP_IMM:
                s = read_cstr(ops[0].imm & 0xFFFFFFFF, 120)
                if s and len(s) >= 2 and s.isprintable() and not s.startswith('.?'):
                    strings_seen.append(s)

            if mn == 'call' and ops:
                this_v = st.regs.get('ecx')
                cargs = list(st.stack)
                st.stack = []
                is_pkt_this = (this_v == ('pktref', 1))
                t = ops[0].imm if ops[0].type == X86_OP_IMM else None

                if ops[0].type == X86_OP_MEM:
                    mem = ops[0].mem
                    if mem.index == 0 and mem.base != 0:
                        rn = ins.reg_name(mem.base)
                        vt = st.regs.get(rn)
                        if vt == ('vtbl', 'stage') and 0 <= mem.disp // 4 < len(ctx.slots):
                            t = ctx.slots[mem.disp // 4]
                            this_v = 'stage_this'
                            is_pkt_this = False
                            ctx.events.append((pc, f'vt_call+{mem.disp}->0x{t:X}', list(conds)))
                        elif vt == ('vtbl', 'stage'):
                            break

                if t is not None:
                    if 0x626BC0 <= t <= 0x626C40 or (t in funcs and '__EH_prolog' in funcs[t]['sig']):
                        st.ebp_based = True; st.regs['ebp'] = 'frame'; st.esp_delta = 0; st.stack = []
                        pc += ins.size; continue
                    if t in STAGE_ONPACKET:
                        # Chained stage fallback! e.g. CPrepareStagePractice -> CPrepareStage -> CStage
                        # cursor was reset to 0; opcode will be re-read
                        ncls, nproto, nkey = STAGE_ONPACKET[t]
                        ctx.slots = stage_vfts.get(ncls, stage_vfts['CStage'])
                        ctx.breadcrumbs.append(f'{ncls}:{nproto}')
                        fa = t
                        insns_c, fend_c = disasm_func(t)
                        st2, pc2 = setup_recv_state(t)
                        pc_lin = pc2
                        for _ in range(60):
                            ii = next((x for x in insns_c if x.address == pc_lin), None)
                            if ii is None or ii.mnemonic in ('call','ret') or ii.mnemonic.startswith('j'):
                                break
                            c2.step_simple(ii, st2)
                            pc_lin += ii.size
                        fend = fend_c
                        ent = sd[nkey]['opcodes'].get(str(ctx.op), {}).get('entry')
                        if ent is None:
                            break
                        ctx.opcode_read_done = True
                        st = st2; pc = case_start(insns_c, int(ent, 16), t); conds = []
                        continue

                    if t in READ_MAP:
                        # Check if 'this' is pkt (direct ecx or in member like CPacket: this+16 / this+20)
                        if True:
                            typ, sz = READ_MAP[t]
                            if t in (0x697510, 0x697840) and not ctx.opcode_read_done:
                                ctx.opcode_read_done = True
                                st.regs['eax'] = ctx.op
                                st.regs['ecx'] = None; st.regs['edx'] = None
                                pc += ins.size; continue
                            f = ctx.next_field(typ)
                            extra = ''
                            if typ in ('raw', 'str', 'smartstream'):
                                extra = f" args={[fmt_fld(a) for a in reversed(cargs)]}"
                            ctx.reads.append((pc, f[1], typ, extra, list(conds)))
                            if sz in (1, 2, 4):
                                st.regs['eax'] = f
                            else:
                                st.regs['eax'] = cargs[-1] if cargs else f
                            st.regs['ecx'] = None; st.regs['edx'] = None
                            pc += ins.size; continue

                    if t in HELPER_READS:
                        typ, sz = HELPER_READS[t]
                        dst = next((x for x in reversed(cargs) if isinstance(x, (str, tuple)) and not isinstance(x, int)), None)
                        sz_arg = next((x for x in cargs if isinstance(x, int) and 0 < x <= 64), None)
                        dstr = fmt_fld(dst)
                        if isinstance(dst, tuple) and len(dst) == 2 and dst[0] == 'deref':
                            m_off = re.search(r'stage_this([+-]\d+)', str(dst[1]))
                            if m_off:
                                dstr = f"this{int(m_off.group(1)):#x}"
                        if typ == 'raw_pkt':
                            if isinstance(sz_arg, int):
                                typ = {1: 'u8', 2: 'u16', 4: 'u32', 8: 'u64'}.get(sz_arg, f'raw[{sz_arg}]')
                            else:
                                typ = 'raw[?]'
                        elif typ == 'str_pkt':
                            typ = 'str'
                        f = ctx.next_field(typ)
                        ctx.reads.append((pc, f[1], typ, f" -> {dstr}", list(conds)))
                        st.regs['eax'] = f
                        st.regs['ecx'] = None; st.regs['edx'] = None
                        pc += ins.size; continue

                    if t in (0x5CDBF2, 0x5CDBD9):
                        m = cargs[-1] if cargs else None
                        val = bool(m & 8) if isinstance(m, int) else None
                        st.regs['eax'] = (1 if val else 0) if val is not None else None
                        st.regs['ecx'] = None; st.regs['edx'] = None
                        if val is not None:
                            conds = conds + [f"Region({m})={'T' if val else 'F'}"]
                        pc += ins.size; continue
                    if t == 0x5CEA88:
                        m = cargs[-1] if cargs else None
                        val = (m in TW_FEATURES) if isinstance(m, int) else None
                        st.regs['eax'] = (1 if val else 0) if val is not None else None
                        st.regs['ecx'] = None; st.regs['edx'] = None
                        if val is not None:
                            conds = conds + [f"Feat({m})={'T' if val else 'F'}"]
                        pc += ins.size; continue

                    if t in BROADCAST_TAIL:
                        # Shared tail dispatcher: packet cursor reset to 0, handled by global subsystem
                        ctx.events.append((pc, BROADCAST_TAIL[t], list(conds)))
                        st.regs['eax'] = None; st.regs['ecx'] = None; st.regs['edx'] = None
                        pc += ins.size; continue

                    # Inline decision:
                    # - if pkt passed as this or arg
                    # - OR if this is stage_this (a helper method on stage handling the packet)
                    pkt_in_args = any(a == ('pktref', 1) for a in cargs)
                    stage_this_call = (this_v == 'stage_this')
                    child_size = (uniq_addrs[bisect.bisect_right(uniq_addrs, t)] - t) if t in funcs and bisect.bisect_right(uniq_addrs, t) < len(uniq_addrs) else 99999
                    # Skip STL / string / UI boilerplate from inlining
                    sig = funcs[t]['sig'] if t in funcs else ''
                    is_boring = any(x in sig for x in ('stlp_std::', 'CString', 'sub_402738', 'sub_40234B', 'CObject::', 'j__malloc', 'j__free'))
                    if depth < 4 and t in funcs and 0 < child_size < 0x5000 and t not in READ_MAP and not is_boring:
                        sub_st = c2.make_sub_state(t, 'pkt' if is_pkt_this else ('stage_this' if stage_this_call else this_v), cargs, {})
                        # Replace pkt args with pktref
                        arg_base = 8 if sub_st.ebp_based else 4
                        for i, a in enumerate(reversed(cargs)):
                            if a == ('pktref', 1):
                                sub_st.mem[('frame', arg_base + 4*i)] = ('pktref', 1)
                        if is_pkt_this:
                            sub_st.regs['ecx'] = ('pktref', 1)
                        # mark stage_this loads: when read_op sees [stage_this+0] -> ('vtbl','stage')
                        call_stack.append((fa, fend, pc + ins.size, st, conds, depth))
                        fa = t; fend = t + child_size
                        c_insns2, _ = disasm_func(t)
                        pc2 = t
                        if len(c_insns2) >= 3 and c_insns2[0].mnemonic == 'push' and c_insns2[1].mnemonic == 'mov' and c_insns2[2].mnemonic == 'call':
                            pc2 = c_insns2[2].address + c_insns2[2].size
                        else:
                            for xi in c_insns2[:15]:
                                if xi.mnemonic == 'push' or (xi.mnemonic == 'mov' and xi.operands[0].type == X86_OP_REG and xi.reg_name(xi.operands[0].reg) == 'ebp') or (xi.mnemonic == 'sub' and xi.operands[0].type == X86_OP_REG and xi.reg_name(xi.operands[0].reg) == 'esp'):
                                    pc2 = xi.address + xi.size
                                    if xi.mnemonic == 'sub' and xi.operands[0].type == X86_OP_REG and xi.reg_name(xi.operands[0].reg) == 'esp':
                                        break
                                else:
                                    break
                        st = sub_st; pc = pc2; depth += 1
                        fname = sig.split('(')[0].split()[-1]
                        ctx.breadcrumbs.append(fname)
                        continue

                    # Non-inlined call: record interesting strings / message IDs
                    fname = sig.split('(')[0].split()[-1] if sig else f'sub_{t:X}'
                    if strings_seen:
                        ctx.events.append((pc, f'{fname} strs={strings_seen[-3:]}', list(conds)))
                        strings_seen = []
                    elif fname in ('sub_5CFDA3', 'sub_5AAA5C', 'sub_46EF40', 'sub_66C560'):
                        ctx.events.append((pc, f'{fname}({[fmt_fld(a) for a in reversed(cargs)]})', list(conds)))
                    st.regs['eax'] = None

                st.regs['ecx'] = None; st.regs['edx'] = None
                pc += ins.size; continue

            if mn.startswith('j'):
                if mn == 'jmp':
                    if ops[0].type == X86_OP_IMM:
                        t = ops[0].imm
                        if 0x4BDC71 <= t <= 0x4BDCF8:
                            ctx.events.append((pc, 'LABEL_14_Broadcast', list(conds)))
                            break
                        if t in STAGE_ONPACKET and t != fa:
                            pass
                        elif depth < 6 and (t in funcs or _is_pure_thunk(fa)) and (not (fa <= t < fend)):
                            # Tail-call into another function.
                            #
                            # The `_is_pure_thunk(fa)` escape hatch exists for one shape: a
                            # handler whose entire body is `mov/jmp <target>` (sub_4B9E20 is
                            # `mov ecx,[dword_929D78]; jmp 0x5947D6`). Hex-Rays gave that
                            # target no marker of its own, so it is in no function table, and
                            # requiring `t in funcs` made the trace `break` exactly one hop
                            # before every reader call. S->C 268 is the proof: it recorded 0
                            # fields while 0x5947D6 reads `u8 count` and then count x u32x3.
                            # The hatch is deliberately narrower than "follow any unknown
                            # target" -- that wider form silently re-routed 204/93/188.
                            nst, npc = setup_recv_state(t)
                            nst.regs['ecx'] = st.regs.get('ecx')
                            ab = 8
                            if st.stack:
                                nst.mem[('frame', ab)] = st.stack[-1]
                            fa = t
                            fend = uniq_addrs[bisect.bisect_right(uniq_addrs, t)] if bisect.bisect_right(uniq_addrs, t) < len(uniq_addrs) else t + 0x4000
                            st, pc = nst, npc
                            ctx.breadcrumbs.append(f'tail->0x{t:X}')
                            continue
                        if t in STAGE_ONPACKET and t != fa:
                            ncls, nproto, _ = STAGE_ONPACKET[t]
                            ctx.slots = stage_vfts.get(ncls, stage_vfts['CStage'])
                            ctx.breadcrumbs.append(f'{ncls}:{nproto}(tail)')
                            fa = t
                            insns_c, fend_c = disasm_func(t)
                            st2, pc2 = setup_recv_state(t)
                            pc_lin = pc2
                            for _ in range(60):
                                ii = next((x for x in insns_c if x.address == pc_lin), None)
                                if ii is None or ii.mnemonic in ('call','ret') or ii.mnemonic.startswith('j'):
                                    break
                                c2.step_simple(ii, st2)
                                pc_lin += ii.size
                            fend = fend_c
                            ent = sd[nkey]['opcodes'].get(str(ctx.op), {}).get('entry')
                            if ent is None:
                                break
                            ctx.opcode_read_done = True
                            st, pc, conds = st2, case_start(insns_c, int(ent, 16), t), []
                            continue
                        if fa <= t < fend:
                            if t <= pc:
                                is_loop = (pc, t) in natural_loops(fa)['backedges']
                                bk = (fa, pc, t)
                                cnt = st.loops.get(bk, 0) + 1
                                st.loops[bk] = cnt
                                if cnt > 2:
                                    break
                                if is_loop and cnt == 1:
                                    ctx.events.append((pc, f'LOOP->{t:X}', list(conds)))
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
                                ctx.events.append((pc, f'LOOP->{t:X}', list(conds)))
                            pc = t; continue
                        pc += ins.size; continue
                    else:
                        fl = st.flags
                        taken = None
                        cdesc = None
                        if fl and fl[0] == 'z':
                            zv = fl[1]
                            if isinstance(zv, int):
                                if mn in ('je', 'jz'): taken = (zv == 0)
                                elif mn in ('jne', 'jnz'): taken = (zv != 0)
                            elif isinstance(zv, tuple) and zv[0] == 'fld':
                                cdesc = f"{fmt_fld(zv)}==0" if mn in ('je','jz') else f"{fmt_fld(zv)}!=0"
                            elif mn in ('je', 'jz'): cdesc = f"Z@{pc-3:X}"
                            elif mn in ('jne', 'jnz'): cdesc = f"NZ@{pc-3:X}"
                        elif fl and fl[0] == 'cmp':
                            a, b = fl[1], fl[2]
                            if isinstance(a, int) and isinstance(b, int):
                                ua, ub = a & 0xFFFFFFFF, b & 0xFFFFFFFF
                                sa = ua - 0x100000000 if ua & 0x80000000 else ua
                                sb = ub - 0x100000000 if ub & 0x80000000 else ub
                                if mn in ('je', 'jz'): taken = (ua == ub)
                                elif mn in ('jne', 'jnz'): taken = (ua != ub)
                                elif mn == 'jg': taken = (sa > sb)
                                elif mn == 'jge': taken = (sa >= sb)
                                elif mn == 'jl': taken = (sa < sb)
                                elif mn == 'jle': taken = (sa <= sb)
                                elif mn == 'ja': taken = (ua > ub)
                                elif mn == 'jae': taken = (ua >= ub)
                                elif mn == 'jb': taken = (ua < ub)
                                elif mn == 'jbe': taken = (ua <= ub)
                            else:
                                opmap = {'je':'==','jz':'==','jne':'!=','jnz':'!=','jg':'>','jge':'>=','jl':'<','jle':'<=','ja':'>u','jae':'>=u','jb':'<u','jbe':'<=u'}
                                sym = opmap.get(mn, mn)
                                # if left is fld or right is fld, orient fld on left
                                if isinstance(b, tuple) and b[0] == 'fld' and not (isinstance(a, tuple) and a[0] == 'fld'):
                                    rev = {'==':'==','!=':'!=','>':'<','>=':'<=','<':'>','<=':'>=','>u':'<u','>=u':'<=u','<u':'>u','<=u':'>=u'}
                                    cdesc = f"{fmt_fld(b)}{rev.get(sym,sym)}{fmt_fld(a)}"
                                else:
                                    cdesc = f"{fmt_fld(a)}{sym}{fmt_fld(b)}"
                        if taken is True:
                            pc = t; continue
                        if taken is False:
                            pc += ins.size; continue
                        # explore both with condition labels; follow fallthrough first, push taken
                        t_conds = (conds + [cdesc])[-6:] if cdesc else conds
                        f_conds = (conds + [f"!({cdesc})"])[-6:] if cdesc else conds
                        if len(work) < 24:
                            work.append((fa, fend, t, st.clone(), t_conds))
                        conds = f_conds
                        pc += ins.size; continue

            if mn == 'ret':
                if call_stack:
                    fa, fend, pc, st, conds, depth = call_stack.pop()
                    st.regs['eax'] = None
                    continue
                break

            # Custom step: intercept [stage_this + 0] read to produce ('vtbl','stage')
            if mn in ('mov',) and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM:
                mk = c2.mem_key(ins, ops[1].mem, st)
                if mk == ('deref', 'stage_this'):
                    c2.write_op(ins, ops[0], ('vtbl', 'stage'), st)
                    pc += ins.size; continue
                if isinstance(mk, tuple) and len(mk) == 3 and mk[0] == 'pktmem':
                    if mk[2] == 0x18:
                        c2.write_op(ins, ops[0], 'pkt.size', st)
                        pc += ins.size; continue
                    if mk[2] == 0x1C:
                        c2.write_op(ins, ops[0], 'pkt.pos', st)
                        pc += ins.size; continue

            c2.step_simple(ins, st)
            if mn not in ('pop', 'nop', 'test', 'cmp', 'mov', 'movzx', 'movsx', 'lea', 'push'):
                st.flags = None
            pc += ins.size
    return {
        'op': op, 'entry': f'0x{fa:X}', 'reads': ctx.reads, 'events': ctx.events,
        'breadcrumbs': ctx.breadcrumbs, 'budget_left': ctx.budget[0]
    }

if __name__ == '__main__':
    # Resolve unique (cls, proto) root functions from stage_vfts
    targets = []
    for cls in ['CStage','CLoginStage','CSelectServerStage','CSessionStage','CLobbyStage','CChatStage','CChattingStage',
                'CPrepareStage','CPrepareStageGuild','CPrepareStagePractice','CGameStage','CShopStageNew',
                'CExchangeStage','CUserMarketStage','CCreditStage','CSlotStage']:
        if cls not in stage_vfts: continue
        targets.append((cls, 'TCP', stage_vfts[cls][184//4]))
        targets.append((cls, 'UDP', stage_vfts[cls][232//4]))
    # Map (proto, fa) -> op list from sd
    fa_to_ops = {}
    fa_to_sdkey = {}
    for k, v in sd.items():
        cls, proto = k.split('_')[0], k.split('_')[1]
        fa = int(v['addr'], 16)
        fa_to_ops.setdefault((proto, fa), set()).update(int(o) for o in v['opcodes'].keys())
        fa_to_sdkey[(proto, fa)] = k

    all_s2c = {}
    for cls, proto, fa in targets:
        ops = sorted(fa_to_ops.get((proto, fa), set()))
        if not ops: continue
        cls_res = {}
        for op in ops:
            ent = int(sd[fa_to_sdkey[(proto, fa)]]['opcodes'][str(op)]['entry'], 16)
            r = trace_recv(cls, proto, op, fa, ent)
            cls_res[op] = r
        all_s2c[f'{cls}_{proto}'] = cls_res
        with open(os.path.join(CACHE_DIR, 's2c_packets.json'), 'w') as fp:
            json.dump(all_s2c, fp, indent=1)
        with_reads = sum(1 for r in cls_res.values() if r['reads'])
        print(f"{cls:22s} {proto} 0x{fa:06X}: {len(cls_res)} ops, {with_reads} with field reads", flush=True)
    # Template CPacket<T> deserializers
    tpl = {}
    for op, dfa in ((70, 0x4368BF), (183, 0x4379BA)):
        insns_t, _ = disasm_func(dfa)
        tpl[op] = trace_recv('CPacketTemplate', 'TCP', op, dfa, dfa)
    all_s2c['TemplatePacket_TCP'] = tpl
    dd = json.load(open(os.path.join(CACHE_DIR, 'dialog_dispatch.json')))
    for fa_hex, opmap in dd.items():
        dfa = int(fa_hex, 16)
        dres = {}
        for op_s, ent_hex in opmap.items():
            dres[int(op_s)] = trace_recv(f'Dialog_{fa_hex}', 'TCP', int(op_s), dfa, int(ent_hex, 16))
        all_s2c[f'Dialog_{fa_hex}_TCP'] = dres
        with open(os.path.join(CACHE_DIR, 's2c_packets.json'), 'w') as fp:
            json.dump(all_s2c, fp, indent=1)
        print(f"Dialog {fa_hex:8s}           : {len(dres)} ops, {sum(1 for r in dres.values() if r['reads'])} with reads", flush=True)
    print(f"TemplatePacket_TCP       : 2 ops (70: {len(tpl[70]['reads'])} reads, 183: {len(tpl[183]['reads'])} reads)", flush=True)
    with open(os.path.join(CACHE_DIR, 's2c_packets.json'), 'w') as fp:
        json.dump(all_s2c, fp, indent=1)
