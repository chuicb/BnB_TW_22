import sys
import os
import json, re, sys, bisect
from capstone.x86 import X86_OP_IMM
from collections import defaultdict
HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
CACHE_DIR = os.environ.get('BNB_RE_CACHE', os.path.join(REPO_ROOT, '.re_cache'))
os.makedirs(CACHE_DIR, exist_ok=True)
sys.path.insert(0, HERE)
from core import funcs, func_code, md, read_bytes

OUT_DIR = os.path.join(REPO_ROOT, 'protocol')

# Hand-verified semantic names for handshake / login / session / core packets.
NAMES = {
    'C2S': {
        0: ('Handshake_ClientHello', 'TCP 握手：用戶端資源/版本雜湊（4×u32，sub_5A1E40）'),
        2: ('Handshake_Phase2', '連線階段封包 2（sub_5D8BD8）'),
        5: ('Channel_SelectOrAction', '選擇頻道/伺服器操作（依發送點）'),
        6: ('Channel_TransferAuth', '多帳號(1P/2P)登入/分流轉移驗證：帳號清單 + SessionKey（sub_5D893D）'),
        7: ('CrashInfo_Or_ServerReq', '上傳 CA_Crash_info.nfo（str）或伺服器請求'),
        9: ('PostLogin_EnterSelect', '登入成功後進入選伺服器（u32 sub_5D3C81，sub_566E08 尾端）'),
        10: ('Login_CheckIdOrKick', '帶 str：檢查帳號可用性（對應 S→C 5）；空負載：確認踢除重複登入（sub_567400 code 2）'),
        11: ('Login_WebTokenAuth', '單帳號網頁登入 GI= token 驗證（sub_5D85A0）'),
        12: ('Login_RegisterAccount', '註冊新帳號（u8=1 + 5×str + 2×u32，對應 S→C 6）'),
        13: ('Lobby_StageEnter', '進入 Lobby/Session 階段通知（空負載，sub_4BF661/0x4C1944）'),
        14: ('Ping_KeepAlive', '心跳（u32 timeGetTime, u32 counter，sub_5AA9CC）'),
        31: ('Handshake_AccountList', '帳號清單（u8 count≤2，每筆 encStr(0x11223344)+encStr(0x44332211)，sub_5D8494）'),
        70: ('UserInfo_Request', '查詢玩家個人資訊（u8 type=2, str 暱稱/帳號 → S→C 70 PUserInfoResult）'),
        146: ('PTimebombClient', '時間炸彈活動（C→S，u8 cmd...）'),
        265: ('Challenge265_Internal', '內部觸發'),
        278: ('Resource_TableRequest', '請求伺服器下發 fxstock/stringtable/packagemap（空負載，sub_59449A）'),
        320: ('Challenge265_Reply', '回覆 S→C 265（u32, str, u32，sub_4BB408）'),
        333: ('Challenge284_Reply', '回覆 S→C 284（u32，sub_4BAE58）'),
    },
    'S2C': {
        0: ('Stage_Virt180_Or_UDP0', '基底槽 +180 / UDP 遊戲同步 0'),
        1: ('Handshake_StageB_1', '握手第二階段切換後封包 1（sub_5D7E8E）'),
        2: ('Handshake_StageB_2', '握手第二階段（sub_5D00B9）/ UDP 登入同步'),
        4: ('Login_Result', '登入結果（0=成功+頻道清單, 1=帳密錯誤, 2=重複登入, 3=未知失敗, 4=鎖定）'),
        5: ('Login_CheckIdResult', '註冊檢查帳號可用性（0=可用, 1=已存在, 2=檢查中錯誤）'),
        6: ('Login_RegisterIdResult', '註冊帳號結果（0=成功, 1=已存在, 2=註冊失敗）'),
        7: ('Channel_ConnectResult', '頻道連線結果（預設成功：u8 world, u32 ch, u32 ip, u16 port）'),
        11: ('Login_WorldServerList', '世界/伺服器群組清單'),
        12: ('Login_NickOrNotice', '暱稱/提示回覆'),
        13: ('Stage_Virt192', 'Stage 虛擬槽 +192'),
        14: ('Stage_Virt200', 'Stage 虛擬槽 +200'),
        15: ('Stage_Common_15', '通用狀態封包 15'),
        19: ('Stage_Virt220', 'Stage 虛擬槽 +220'),
        21: ('Chat_Or_Stage_Msg', '聊天/系統訊息（依 Stage；常見為 str, str, u8 或 str, u8）'),
        22: ('Stage_Virt212', 'Stage 虛擬槽 +212'),
        32: ('Stage_Virt224', 'Stage 虛擬槽 +224'),
        33: ('Stage_Virt216', 'Stage 虛擬槽 +216'),
        34: ('Quest_Dialog_34', '任務/訊息對話框廣播（sub_46C2AD）'),
        48: ('Room_ListOrUpdate', '房間列表/狀態更新'),
        52: ('SelectServer_Ping', '選伺服器 Ping 回覆（u32）'),
        53: ('Handshake_StageB_53', '握手第二階段（sub_5C8BE3）'),
        59: ('Login_Extra_59', '登入階段額外資訊（u8, str）'),
        60: ('Login_Extra_60', '登入階段額外資訊（u32, str）'),
        61: ('Login_Extra_61', '登入階段通知（無負載）'),
        70: ('PUserInfoResult', '玩家個人資訊查詢結果（CPacket 模板，~130 欄位）'),
        102: ('Buddy_List', '好友名單'),
        103: ('Buddy_Update', '好友狀態更新'),
        183: ('PTimebombServer', '時間炸彈活動（S→C 模板封包：u32 type, [u32 val]）'),
        185: ('Stage_Virt296', 'Stage 虛擬槽 +296'),
        189: ('Handshake_DynamicImgInfo', '下發 fxdynimginfo.ssd 動態圖片資源'),
        198: ('Couple_Shop_198', '情侶/商城對話框廣播'),
        213: ('Stage_Virt240', 'Stage 虛擬槽 +240'),
        220: ('GuildBasket_220', '公會/彩蛋籃對話框廣播（sub_5447F0）'),
        232: ('Stage_Virt248', 'Stage 虛擬槽 +248'),
        246: ('MyPage_246', '個人資訊窗廣播（sub_5E369D）'),
        257: ('UserMarket_Dialog_257', '拍賣中心對話框廣播'),
        260: ('Stage_Virt300', 'Stage 虛擬槽 +300（u8）'),
        265: ('Challenge_265', '伺服器挑戰（u32, str, u32 → 客戶端自動回 C→S 320）'),
        268: ('Packet_268', 'sub_4B9E20'),
        278: ('Resource_TablePush', '下發資源表（fxstock.ini / stringtable.ini / packagemap.ini）'),
        281: ('Empty_Notify_281', '空通知（sub_4B8F3F）'),
        284: ('Challenge_284', '伺服器挑戰（無負載 → 客戶端自動回 C→S 333）'),
        289: ('Region32_Only_289', '僅 Feat(32) 啟用（TW 關閉）'),
    }
}


def clean_conds(conds):
    out = []
    for c in conds or []:
        if not isinstance(c, str):
            continue
        if c.startswith('!') and len(c) > 1:
            c = c[1:-1] if c[1] == '(' and c[-1] == ')' else c[1:]
        if 'f#' in c or c.startswith('Feat(') or c.startswith('Region(') or 'LOOP' in c:
            out.append(c)
    return list(dict.fromkeys(out))


def extract_c2s_layout(p):
    """Turn raw event/write trace into compact field list with loop markers."""
    evs = p.get('events') or []
    fields = []
    loop_start = None
    seen_pc_counts = defaultdict(int)
    for ev in evs:
        pc, name, args = ev[0], ev[1], (ev[2] if len(ev) > 2 else [])
        conds = clean_conds(ev[3] if len(ev) > 3 else [])
        if name.startswith('LOOP->'):
            loop_start = len(fields)
            fields.append({'type': 'loop_begin', 'target': name[6:], 'conds': conds})
            seen_pc_counts.clear()
            continue
        if name.startswith('SEND') or 'queueSend' in name or name.startswith('send_'):
            break
        if name.startswith('w_') or name.startswith('at_') or name.startswith('ctor') or name.startswith('reset'):
            seen_pc_counts[(pc, name)] += 1
            if seen_pc_counts[(pc, name)] > 1 and loop_start is not None:
                continue
            if name.startswith('w_') or name.startswith('at_'):
                fields.append({'type': name, 'args': [str(a) for a in args], 'pc': f'0x{pc:X}', 'conds': conds})
    if loop_start is not None:
        fields.append({'type': 'loop_end'})
    if not fields:
        # fallback to writes list dedup by pc
        seen = set()
        for w in p.get('writes', []):
            pc, name, args = w[0], w[1], w[2]
            if (pc, name) in seen:
                continue
            seen.add((pc, name))
            fields.append({'type': name, 'args': [str(a) for a in args], 'pc': f'0x{pc:X}', 'conds': clean_conds(w[3])})
    return fields


def extract_s2c_layout(r):
    fields = []
    loop_depth = 0
    ev_by_pc = {}
    for ev in r.get('events', []):
        if str(ev[1]).startswith('LOOP->'):
            loop_depth += 1
    seen = defaultdict(int)
    for rd in r.get('reads', []):
        pc, idx, typ, extra, conds = rd
        cc = clean_conds(conds)
        # dedup identical (pc, typ, extra) revisits from shared branch tails
        key = (pc, typ, extra)
        seen[key] += 1
        if seen[key] > 1:
            continue
        if typ == 'raw[?]':
            for back in range(1, 5):
                bb = read_bytes(pc - back * 8, back * 8)
                found = None
                if bb:
                    for ii in md.disasm(bb, pc - back * 8):
                        if ii.address >= pc: break
                        if ii.mnemonic == 'call': break
                        if ii.mnemonic == 'push' and ii.operands and ii.operands[0].type == X86_OP_IMM:
                            found = ii.operands[0].imm
                if found in (1, 2, 4, 8):
                    typ = {1: 'u8', 2: 'u16', 4: 'u32', 8: 'u64'}[found]
                    break
        f = {'idx': idx, 'type': typ, 'pc': f'0x{pc:X}'}
        if extra:
            f['detail'] = extra
        if cc:
            f['conds'] = cc
        fields.append(f)
    return fields


def handler_csys_hints(fa, depth=0, seen=None):
    if seen is None:
        seen = set()
    if fa in seen or fa not in funcs or depth > 1:
        return []
    seen.add(fa)
    code = func_code(fa)
    keys = list(dict.fromkeys(re.findall(r'sub_402738\([^;]*?"([A-Za-z_0-9]+)"', code)))
    if depth < 1:
        for m in re.finditer(r'\bsub_([0-9A-F]{6})\(\s*\w+\s*,\s*\w+\s*\)', code):
            keys += handler_csys_hints(int(m.group(1), 16), depth + 1, seen)
    return list(dict.fromkeys(keys))[:8]


def main():
    c2s_raw = json.load(open(os.path.join(CACHE_DIR, 'c2s_packets.json')))
    s2c_raw = json.load(open(os.path.join(CACHE_DIR, 's2c_packets.json')))
    sd = json.load(open(os.path.join(CACHE_DIR, 'stage_dispatch.json')))
    csys = json.load(open(os.path.join(REPO_ROOT, 'protocol', 'csysstr.json')))
    csys_norm = {k[1:]: v for k, v in csys.items()}

    ops = {i: {'opcode': i, 'hex': f'0x{i:02X}', 'c2s': [], 's2c': []} for i in range(0, 345)}
    dynamic_c2s = []

    # C2S
    c2s_groups = defaultdict(list)
    for fa_hex, fobj in c2s_raw.items():
        fa = int(fa_hex, 16)
        for pk_key, p in fobj['packets'].items():
            if not p['sent'] and not p['writes']:
                continue
            op = p['op']
            if isinstance(op, int) and 0 <= op <= 344:
                c2s_groups[(p['proto'], op)].append((fa, p))
            else:
                dynamic_c2s.append({'func': fa_hex, 'sig': fobj['sig'][:100], 'op_expr': str(op),
                                    'writes': len(p['writes']), 'sent': p['sent']})

    for (proto, op), items in sorted(c2s_groups.items(), key=lambda x: (x[0][0], x[0][1])):
        # group distinct layouts
        variants = {}
        for fa, p in items:
            lay = extract_c2s_layout(p)
            sig = json.dumps([(f['type'], tuple(f.get('args', []))) for f in lay])
            if sig not in variants:
                variants[sig] = {'fields': lay, 'sites': [], 'modes': set(), 'sent_count': 0}
            variants[sig]['sites'].append(f'0x{fa:X}')
            csig = funcs[fa]['sig'].split('(')[0].strip() if fa in funcs else fa_hex
            variants[sig].setdefault('callers', [])
            cs_full = f"{csig}@0x{fa:X}"
            if cs_full not in variants[sig]['callers']:
                variants[sig]['callers'].append(cs_full)
            if p['sent']:
                variants[sig]['sent_count'] += 1
            if isinstance(p.get('mode'), int):
                variants[sig]['modes'].add(p['mode'])
        name, desc = (f'UDP_C2S_{op}', '遊戲 UDP 上行（Mode 0 plain BE）') if proto == 'UDP' else NAMES['C2S'].get(op, (f'{proto}_C2S_{op}', ''))
        entry = {
            'proto': proto, 'name': name, 'desc': desc,
            'default_mode': 0 if proto == 'UDP' else (2 if proto in ('TCP', 'BASE') else None),
            'site_count': len(items),
            'variants': []
        }
        for v in sorted(variants.values(), key=lambda x: -x['sent_count']):
            entry['variants'].append({
                'modes': sorted(v['modes']),
                'sites': v['sites'][:12],
                'callers': v.get('callers', [])[:10],
                'fields': v['fields']
            })
        ops[op]['c2s'].append(entry)

    # S2C
    s2c_by_op = defaultdict(list)
    for stage_key, opmap in s2c_raw.items():
        if stage_key.endswith('_UDP') and 'CStage_UDP' in stage_key:
            continue
        proto = 'UDP' if stage_key.endswith('_UDP') else 'TCP'
        for op_s, r in opmap.items():
            op = int(op_s)
            lay = extract_s2c_layout(r)
            if not lay:
                continue
            s2c_by_op[(proto, op)].append((stage_key, r['entry'], lay, r.get('events', [])))

    # Also record stage coverage per opcode (even if 0 field reads)
    stage_cov = defaultdict(set)
    for k, v in sd.items():
        parts = k.split('_')
        cls, proto = parts[0], parts[1]
        if cls == 'CSlotStage':
            continue
        for op_s in v['opcodes']:
            stage_cov[(proto, int(op_s))].add(cls)

    for (proto, op), items in sorted(s2c_by_op.items()):
        variants = {}
        for stage_key, ent, lay, evs in items:
            sig = json.dumps([(f['type'], f.get('detail', ''), tuple(f.get('conds', []))) for f in lay])
            if sig not in variants:
                variants[sig] = {'fields': lay, 'stages': [], 'entry': ent}
            variants[sig]['stages'].append(stage_key)
        name, desc = (f'UDP_S2C_{op}', '遊戲 UDP 下行（Mode 0 plain BE）') if proto == 'UDP' else NAMES['S2C'].get(op, (f'{proto}_S2C_{op}', ''))
        entry = {
            'proto': proto, 'name': name, 'desc': desc,
            'stages': sorted(stage_cov.get((proto, op), set())),
            'variants': sorted(variants.values(), key=lambda v: -len(v['fields']))
        }
        ops[op]['s2c'].append(entry)

    # Empty-payload S2C opcodes (handled in switches but read 0 fields)
    for (proto, op), stgs in sorted(stage_cov.items()):
        if proto == 'UDP':
            continue
        if not any(e['proto'] == 'TCP' for e in ops[op]['s2c']):
            name, desc = NAMES['S2C'].get(op, (f'TCP_S2C_{op}_NoPayload', ''))
            ops[op]['s2c'].append({
                'proto': 'TCP', 'name': name, 'desc': desc or '僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送',
                'stages': sorted(stgs), 'variants': [{'fields': [], 'stages': sorted(stgs)}]
            })

    # Attach csysstr hints from stage dispatch direct handler calls
    for op_i, obj in ops.items():
        hints = []
        for k, v in sd.items():
            info = v['opcodes'].get(str(op_i))
            if not info:
                continue
            for c in info['calls']:
                m = re.search(r'@0x([0-9A-Fa-f]+)$', c)
                if m:
                    hfa = int(m.group(1), 16)
                    if hfa not in (0x697510, 0x4BDBF5):
                        hints += handler_csys_hints(hfa)
        hints = list(dict.fromkeys(hints))[:10]
        if hints:
            obj['csys_hints'] = [{'key': h, 'text': csys_norm.get(h, '')[:80]} for h in hints]

    # Handshake specials
    handshake_extra = {
        'stage_a_s2c_connect': {
            'func': '0x5D86DD',
            'fields': [
                {'type': 'u8', 'name': 'status'},
                {'type': 'i16', 'name': 'a3'},
                {'type': 'i16', 'name': 'a4', 'note': '-1/-2 abort'},
                {'type': 'u32', 'name': 'newKeyA'},
                {'type': 'str', 'name': 'msg'},
                {'type': 'u8', 'name': 'ext_flag', 'conds': ['status==1 && region_gate']},
                {'type': 'str', 'name': 'ext_str', 'conds': ['status==1 && region_gate']},
                {'type': 'u32', 'name': 'ext_u32', 'conds': ['status==1 && region_gate']},
            ]
        },
        'stage_b_c2s_0': {
            'func': '0x5A1E40',
            'fields': [
                {'type': 'u32', 'name': 'dynImgCtx_ver', 'detail': '[*g_DynamicImgContext+8]'},
                {'type': 'u32', 'name': 'stringMan_ver', 'detail': '[*g_StringMan+88]'},
                {'type': 'u32', 'name': 'multiServer_ver', 'detail': '[*g_MultiServer+108]'},
                {'type': 'u32', 'name': 'client_build_ver', 'detail': 'ret(sub_5C8224)'},
            ]
        },
        'login_op4_success_tail': {
            'func': '0x566E08',
            'fields': [
                {'type': 'u16', 'name': 'login_key_or_ver'},
                {'type': 'u8', 'name': 'account_count', 'note': '必須等於 C→S 31 送出的帳號數（1P=1, 2P=2）'},
                {'type': 'loop', 'count': 'account_count', 'fields': [
                    'u32 f12', 'u32 f14', 'u32 f16', 'u32 session_key1(f18)', 'str account_id(f19)',
                    'u8 f21', 'u32 session_key2(f23)', 'str f24', 'u32 f26', 'u8 f28', 'u16 f30',
                    'u8 f31', 'u8 f33', 'u8 f35', 'u32 f37', 'u16 f39'
                ]},
                {'type': 'u8', 'name': 'g72'},
                {'type': 'u8', 'name': 'g73'},
                {'type': 'u8', 'name': 'g89'},
                {'type': 'u8', 'name': 'g368'},
                {'type': 'u16', 'name': 'g512'},
                {'type': 'u8', 'name': 'g668'},
                {'type': 'u32', 'name': 'tw_feat9_count', 'conds': ['Feat(9)=T (TW)']},
                {'type': 'loop', 'count': 'tw_feat9_count', 'conds': ['Feat(9)=T (TW)'],
                 'fields': ['u32 id', 'u16 group', 'u8 f13', 'str name', 'u8 f15']},
            ]
        }
    }

    # TW build: Region(4)=CN is False -> remove CN-only member this+0x134 from op 70
    for e in ops[70]['s2c']:
        for var in e['variants']:
            var['fields'] = [f for f in var['fields'] if 'this0x134' not in f.get('detail', '')]
    # Infer remaining raw[?] widths in template packet from struct member stride
    for e in ops[70]['s2c']:
        for var in e['variants']:
            fl = var['fields']
            offs = []
            for f in fl:
                m = re.search(r'this0x([0-9a-fA-F]+)', f.get('detail', ''))
                offs.append(int(m.group(1), 16) if m else None)
            for i, f in enumerate(fl):
                if f['type'] == 'raw[?]' and offs[i] is not None:
                    nxt = next((o for o in offs[i+1:] if o is not None and o > offs[i]), None)
                    delta = (nxt - offs[i]) if nxt else 4
                    f['type'] = {1: 'u8', 2: 'u16', 4: 'u32', 8: 'u64'}.get(delta, 'u32')
    result = {
        'build': 'BnB Crazy Arcade TW (CA.exe, base 7ce85f0)',
        'region': {'id': 8, 'name': 'taiwan', 'codepage': 950},
        'tw_features_true': [0, 1, 2, 7, 9, 10, 11, 14, 15, 16, 17, 19, 20, 21, 22, 24, 29, 30, 31, 33, 34, 35],
        'opcodes': {str(k): v for k, v in ops.items() if v['c2s'] or v['s2c'] or v.get('csys_hints')},
        'dynamic_c2s': dynamic_c2s,
        'handshake_details': handshake_extra,
    }
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(f'{OUT_DIR}/opcodes.json', 'w', encoding='utf-8') as fp:
        json.dump(result, fp, ensure_ascii=False, indent=1)

    n_c2s = sum(1 for v in ops.values() if v['c2s'])
    n_s2c = sum(1 for v in ops.values() if v['s2c'])
    both = sum(1 for v in ops.values() if v['c2s'] and v['s2c'])
    named_c = sum(1 for v in ops.values() for e in v['c2s'] if not re.match(r'^(TCP|BASE|UDP)_C2S_\d+$', e['name']))
    named_s = sum(1 for v in ops.values() for e in v['s2c'] if not re.match(r'^(TCP|UDP)_S2C_\d+', e['name']))
    print(f"opcodes.json written: {len(result['opcodes'])} active opcodes; C2S={n_c2s}, S2C={n_s2c}, bidir={both}; named C2S={named_c}, named S2C={named_s}")


if __name__ == '__main__':
    main()
