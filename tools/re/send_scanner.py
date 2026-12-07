import os
import sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
CACHE_DIR = os.environ.get('BNB_RE_CACHE', os.path.join(REPO_ROOT, '.re_cache'))
os.makedirs(CACHE_DIR, exist_ok=True)
sys.path.insert(0, HERE)
from core import *
from capstone.x86 import *

CTOR_RESET = {
    0x57B5F4: ('TCP', 'ctor(op,mode)'),
    0x57B628: ('TCP', 'ctor(op)'),
    0x57B65B: ('TCP', 'ctor(op)'),
    0x57B5A4: ('TCP', 'default_ctor'),
    0x695CF0: ('BASE0', 'ctor(op)'),
    0x695D70: ('BASE', 'ctor(op,mode)'),
    0x57B68E: ('TCP', 'reset(op)'),
    0x57B69C: ('TCP', 'reset(op)'),
    0x695DF0: ('BASE', 'reset(op,mode)'),
    0x6955B0: ('BASE', 'reset(op)'),
    0x57B6AA: ('UDP', 'default_ctor'),
    0x57B6FA: ('UDP', 'ctor(op)'),
    0x57B72D: ('UDP', 'reset(op)'),
    0x6968C0: ('CONNECT', 'ctor(op)'),
    0x696940: ('CONNECT', 'ctor(op,mode)'),
    0x6969C0: ('CONNECT', 'reset(op,mode)'),
    0x6958F0: ('CONNECT', 'reset(op)'),
    0x695DF0: ('BASE', 'reset(op,mode)'),
}
WRITERS = {
    0x695630: 'w_u8', 0x695650: 'w_u16', 0x695670: 'w_u32', 0x695690: 'w_u64',
    0x6956C0: 'w_str', 0x6956E0: 'w_encstr', 0x695710: 'w_raw', 0x695740: 'w_ss',
    0x6957E0: 'w_7xu16_u32', 0x695760: 'w_8xu16',
    0x695970: 'c_u8', 0x695990: 'c_u16', 0x6959B0: 'c_u32', 0x6959D0: 'c_u64',
    0x695A00: 'c_str', 0x695A20: 'c_encstr', 0x695A50: 'c_raw', 0x695A80: 'c_ss',
    0x696210: 'w_raw_vt', 0x6962A0: 'w_ss_vt', 0x6979B0: 'w_str_vt', 0x697AD0: 'w_encstr_vt',
    0x695FE0: 'w_u8_vt', 0x696070: 'w_u16_vt', 0x696100: 'w_u32_vt', 0x696190: 'w_u64_vt',
    0x696B90: 'c_u8_vt', 0x696C20: 'c_u16_vt', 0x696CB0: 'c_u32_vt', 0x696D40: 'c_u64_vt',
    0x697BA0: 'c_str_vt', 0x697CC0: 'c_encstr_vt', 0x696DC0: 'c_raw_vt', 0x696E50: 'c_ss_vt',
}
SENDERS = {
    0x57B757: 'queueSend', 0x57B769: 'sendNow',
    0x5D842A: 'queueSend_facade', 0x5D8407: 'sendNow_facade',
    0x5D8174: 'channel_send_throttled',
    0x57B792: 'udpBroadcast', 0x57B7A0: 'udpBroadcast',
    0x699B50: 'sock_queueSend', 0x699E70: 'sock_sendNormal', 0x699F40: 'sock_sendConnect',
    0x5ECA87: 'udpMan_broadcast', 0x5ECB1E: 'udpMan_unicast',
}

# vtable map for CSendPacket / CSendPacketBase / CSendPacketConnect / CSendPacketUDP
def vtbl_name(offset):
    m = {
        24: 'init(op,mode)', 28: 'resetKeepMode(op)',
        32: 'w_u8', 36: 'w_u16', 40: 'w_u32', 44: 'w_u64',
        48: 'w_str', 52: 'w_encstr', 56: 'w_raw', 60: 'w_ss',
        64: 'at_u8', 68: 'at_u16', 72: 'at_u32', 76: 'at_u64',
        80: 'at_str', 84: 'at_encstr', 88: 'at_raw', 92: 'at_ss',
        96: 'queueSend', 100: 'sendNow',
    }
    return m.get(offset, f'vt+{offset}')

ALL_TARGETS = set(CTOR_RESET) | set(WRITERS) | set(SENDERS)

if __name__ == '__main__':
    text_start = 0x401000
    text_size = 0x3A0B94
    b = read_bytes(text_start, text_size)
    # Fast scan for E8 rel32 call instructions, then verify with capstone if needed
    # Better: linear disassembly with skipdata, verify insn boundaries
    sites_by_func = {}
    for ins in md.disasm(b, text_start):
        if ins.address in funcs:
            cur_fa = ins.address
        if ins.mnemonic == 'call' and ins.operands and ins.operands[0].type == X86_OP_IMM:
            t = ins.operands[0].imm
            if t in ALL_TARGETS:
                f = find_func(ins.address)
                fa = f['addr'] if f else 0
                sites_by_func.setdefault(fa, []).append((ins.address, t))
    print(f"Functions touching send/writer/ctor primitives: {len(sites_by_func)}")
    ctor_funcs = []
    writer_only_funcs = []
    for fa, lst in sorted(sites_by_func.items()):
        has_ctor = any(t in CTOR_RESET for _, t in lst)
        has_writer = any(t in WRITERS for _, t in lst)
        has_send = any(t in SENDERS for _, t in lst)
        sig = funcs[fa]['sig'][:80] if fa in funcs else '?'
        if has_ctor:
            ctor_funcs.append(fa)
        else:
            writer_only_funcs.append((fa, has_writer, has_send))
    print(f"  Functions calling CTOR/RESET directly: {len(ctor_funcs)}")
    print(f"  Functions calling only WRITER/SENDER (helpers taking pkt* arg): {len(writer_only_funcs)}")
    for fa, hw, hs in writer_only_funcs:
        print(f"    helper 0x{fa:06X} (L{funcs[fa]['line']}) writer={hw} send={hs} : {funcs[fa]['sig'][:90]}")
    with open(os.path.join(CACHE_DIR, 'send_sites.json'), 'w') as fp:
        json.dump({hex(k): [(hex(a), hex(t)) for a, t in v] for k, v in sites_by_func.items()}, fp, indent=1)
