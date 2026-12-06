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
        16: ('Chat_Public', '公開聊天/一般喇叭（str msg，經 filterstr 過濾；防洗頻累計 6 次禁言 30 秒 CantChat30Sec，sub_4AD598）'),
        20: ('Chat_Whisper', '密語（str 目標暱稱, str msg，sub_4AD598；本地回顯 sender -> target : msg）'),
        21: ('Room_Invite', '邀請入房（u16 roomNo, u32 roomId, str 目標暱稱, [u8 flag]，CChattingStage::sub_4B4F83 / CPrepareStage::sub_4DB16C）'),
        31: ('Handshake_AccountList', '帳號清單（u8 count≤2，每筆 encStr(0x11223344)+encStr(0x44332211)，sub_5D8494）'),
        67: ('Lobby_QuickJoin', '大廳斜線指令快速進房（u16 roomNo, u32 roomId，CLobbyStage::sub_4C50C4）'),
        70: ('UserInfo_Request', '查詢玩家個人資訊（u8 type=2, str 暱稱/帳號 → S→C 70 PUserInfoResult）'),
        71: ('User_WhereIs', '查詢好友/玩家所在位置（u8，sub_4A63C9 → S→C 71）'),
        72: ('Chat_MegaphoneColor', '彩色喇叭（u8 1..5 喇叭種類, u8 15=喇叭道具類型, str msg，sub_4A3E36；無庫存彈 CNoSpeakerDlg）'),
        76: ('Lobby_JoinRoom', '加入房間（u16 roomNo, u32 roomId, [u8 128旗標]，sub_4C4D93）'),
        79: ('Room_UpdateSetting', '房長修改房間設定（str, u8, u8 count…，sub_4C070B）'),
        80: ('Lobby_RoomAction80', '大廳房間操作（u16，sub_4A496F）'),
        81: ('Room_CreateOrEnterNormal', '一般大廳建立/進入房間（u8 玩家數 + 每玩家配備檢查，CNormalLobbyStrategy::sub_4CCCE2）'),
        91: ('Room_BanVoteStart', '發起強制退場投票（u32 目標UID, u8 原因，sub_4B4A3E / sub_4DAE65；SureToBan）'),
        92: ('Room_BanVoteCast', '強制退場投票表決（u32 目標UID, u8 是否同意，sub_4B3310；BanAgree）'),
        94: ('Room_SetTitle', '修改房間名稱（str 房名，InvalidRoomName / CurseWarnMsg）'),
        97: ('Chat_SecondaryTab', '第二聊天分頁訊息（str msg，sub_4AD598）'),
        136: ('Game_MapAction', '地圖腳本動作同步（u16 actionType, raw[20]，sub_578D03；CMapActionCreateScriptObj 等）'),
        137: ('Game_ObjInteract', '遊戲物件/NPC/外魂互動（u16 objId, u32 arg，sub_579EE3）'),
        141: ('Game_ObjGridSync', '遊戲物件（魂/怪物）格點移動同步（u8 objIdx, u8 y, u8 x，sub_58585E）'),
        142: ('Game_TileUpdate', '地圖格子/道具狀態更新（u8 slot, u8 b1, u8 b2, u8 b3，sub_4E8A8A）'),
        143: ('Game_ItemEvent', '遊戲道具事件/黃金旗（str itemKey 如 Item/ItemGoldFlag, u8 idx, u8 val，sub_587967）'),
        145: ('Game_LoadReadyAck', '回覆 S→C 182 遊戲載入/開局確認（u8=1，sub_4EA141）'),
        146: ('PTimebombClient', '時間炸彈活動（C→S，u8 cmd...）'),
        147: ('Game_UdpFallbackSync', 'UDP 對等節點逾時回退 TCP（u8 peerInfo, u32 elapsedMs, u8 flag，CUDPPeerMan::sub_57BEF6）'),
        148: ('Game_PlayerStateEvent', '角色受困/死亡/復活等狀態事件（u8 slot(-1=自己), u32 uid, u8 code(0/5/7…)，sub_4EAB99）'),
        150: ('Room_GameStartAck', '準備室開局確認（空負載，CPrepareStage::sub_4D2D9E → sub_4D18B3）'),
        265: ('Challenge265_Internal', '內部觸發'),
        278: ('Resource_TableRequest', '請求伺服器下發 fxstock/stringtable/packagemap（空負載，sub_59449A）'),
        320: ('Challenge265_Reply', '回覆 S→C 265（u32, str, u32，sub_4BB408）'),
        333: ('Challenge284_Reply', '回覆 S→C 284（u32，sub_4BAE58）'),
    },
    'S2C': {
        0: ('Stage_Virt180_Or_UDP0', '基底槽 +180 / UDP 遊戲同步 0'),
        1: ('Sync_multisvr', 'Stage B 資源同步：multisvr 伺服器群組清單（u8 hasUpdate + SmartStream，sub_5D7E8E）'),
        2: ('Sync_csysstr', 'Stage B 資源同步：csysstr 系統字串表（u8 hasUpdate + SmartStream，sub_5D00B9）/ UDP 登入同步'),
        4: ('Login_Result', '登入結果（0=成功+頻道清單, 1=帳密錯誤, 2=重複登入, 3=未知失敗, 4=鎖定）'),
        5: ('Login_CheckIdResult', '註冊檢查帳號可用性（0=可用, 1=已存在, 2=檢查中錯誤）'),
        6: ('Login_RegisterIdResult', '註冊帳號結果（0=成功, 1=已存在, 2=註冊失敗）'),
        7: ('Channel_ConnectResult', '頻道連線結果（預設成功：u8 world, u32 ch, u32 ip, u16 port）'),
        11: ('Login_WorldServerList', '世界/伺服器群組清單'),
        12: ('Login_NickOrNotice', '暱稱/提示回覆'),
        13: ('Stage_Virt192', 'Stage 虛擬槽 +192'),
        14: ('Stage_Virt200', 'Stage 虛擬槽 +200'),
        15: ('Stage_Common_15', '通用狀態封包 15'),
        16: ('Lobby_EnterInfo', '進入大廳完成資訊（u8 world, u8 ch, 6×u32, str 暱稱…；切換 stage=14，sub_4BB82A；注意與 C→S 16 聊天不同）'),
        17: ('Stage_Enter16', '切換至 stage 16（無負載，sub_4B96E5）'),
        19: ('Stage_Virt220', 'Stage 虛擬槽 +220'),
        20: ('Ranking_Top10', '排行榜前 10 名（u8 n × (u32, u16)，sub_4B9D2B；注意與 C→S 20 密語不同）'),
        21: ('Chat_Broadcast', '聊天/系統廣播（sub_4B070C：str from；若 from 以 "//" 開頭再讀 str msg；u8 colorFlag≠0 為金黃公告）'),
        22: ('Stage_Virt212', 'Stage 虛擬槽 +212'),
        24: ('Chat_WhisperNotify', '密語通知/不在同頻道（u8 code, str nick，sub_4AE106；NotInSameChannel）'),
        25: ('Room_InviteNotify', '房間邀請/邀請房已解散通知（ReceiveInvite / RoomDestroyed / ReceiveInviteExchange）'),
        27: ('Event_Notice', '活動公告（u8, str，sub_4AC9BE；eventGoldFlag / eventCoupon）'),
        32: ('Stage_Virt224', 'Stage 虛擬槽 +224'),
        33: ('Stage_Virt216', 'Stage 虛擬槽 +216'),
        34: ('Quest_Dialog_34', '任務/訊息對話框廣播（sub_46C2AD）'),
        48: ('Room_ListOrUpdate', '房間列表/狀態更新'),
        52: ('SelectServer_Ping', '選伺服器 Ping 回覆（u32）'),
        53: ('Sync_filterstr', 'Stage B 資源同步：filterstr 禁語過濾表（u8 hasUpdate + SmartStream，sub_5C8BE3）'),
        59: ('Login_Extra_59', '登入階段額外資訊（u8, str）'),
        60: ('Login_Extra_60', '登入階段額外資訊（u32, str）'),
        61: ('Login_Extra_61', '登入階段通知（無負載）'),
        70: ('PUserInfoResult', '玩家個人資訊查詢結果（CPacket 模板，~130 欄位）'),
        71: ('User_WhereIsResult', '玩家位置查詢結果（u8 state，sub_4ACB63：LoginServer / UsingChannelWaitRoom / UsingGameNow / Exchange / Practice）'),
        79: ('Room_CreateResult', '建立房間結果（u8 code；SameRoomExist / NoEmptySlot / CantCreateRoom / NoAuthority）'),
        80: ('Room_JoinResult', '加入房間結果（u8 code；WrongPassword / CantJoinRoom / InvalidGrade / InvalidLucci）'),
        81: ('Room_EnterCheckResult', '進房裝備/等級檢查結果（u8 code；DontHaveTMItemJoin / InvalidGachapon / InvalidLucci / InvalidGrade）'),
        93: ('Room_TitleChanged', '房間名稱/資訊變更通知（str, str；RoomInfoChanged）'),
        102: ('Buddy_List', '好友名單'),
        103: ('Buddy_Update', '好友狀態更新'),
        110: ('Room_BanVotePrompt', '彈出強制退場投票（u32, str，sub_4D54B1；BanAgree）'),
        111: ('Room_BanVoteResult', '強制退場投票結果（u8 code，sub_4DCA51；SendBanMsg / ProcessBanMsg / BanUser / CannotBan / BanReflect）'),
        113: ('Room_GameStartFail', '開局失敗/地圖無效返回大廳（無負載，sub_4D9F8A；InvalidMapReturnToLobby）'),
        116: ('Room_ChiefAbuseWarning', '濫用房主權限警告（u8, u16；BanChiefWarning / BanChiefOddSlotWarning / BanChiefNoPlay）'),
        117: ('Room_KickNoChief', '無房主導致離開房間（無負載；BanCauseNoChief）'),
        118: ('Ladder_MatchWait', '天梯配對等待（無負載，sub_4D62E7；LadderWait）'),
        119: ('Ladder_MatchCancel', '天梯配對取消（無負載，sub_4D639F；LadderCancel）'),
        120: ('Event_BonusRates', '活動倍率通知（u8，sub_4AA868；eventExpUp / eventNiceLucciUp / ImperialLoseBonus / ImperialUpgradeRoom）'),
        124: ('Room_StartCheckFail', '開局檢查失敗（u8 code，sub_4D645F；InvalidTMItem / InvalidGachapon / InvalidLucci / InvalidGrade）'),
        182: ('Game_LoadReadyReq', '遊戲載入/開局確認請求（無負載 → 客戶端回 C→S 145 u8=1，CGameStage::sub_4F672F）'),
        183: ('PTimebombServer', '時間炸彈活動（S→C 模板封包：u32 type, [u32 val]）'),
        185: ('Stage_Virt296', 'Stage 虛擬槽 +296'),
        189: ('Sync_fxdynimginfo', 'Stage B 資源同步：fxdynimginfo.ssd 動態圖片資源（u8 hasUpdate；TW 無此檔故為 0）'),
        191: ('AntiHack_Kick', '外掛偵測斷線通知（u8 code，sub_4AD3CA；BannedByHack / BannedByHack2）'),
        198: ('Couple_Shop_198', '情侶/商城對話框廣播'),
        213: ('Stage_Virt240', 'Stage 虛擬槽 +240'),
        220: ('GuildBasket_220', '公會/彩蛋籃對話框廣播（sub_5447F0）'),
        231: ('Room_PasswordChangeResult', '房間密碼變更結果（u8 code，sub_4D3FD6；PwdChangedSuccess / PwdChangeFailed）'),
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


def load_func_owners():
    """Map function address -> demangled C++ class name from RTTI vftables,
    then propagate unambiguous class ownership up to 2 caller levels via callers_map.json."""
    vt_path = os.path.join(CACHE_DIR, 'vftables.json')
    owners = {}
    if os.path.exists(vt_path):
        for vt in json.load(open(vt_path)):
            cls = vt.get('demangled', '')
            if vt.get('offset') != 0 or not cls:
                continue
            for slot in vt.get('slots', []):
                if isinstance(slot, int) and slot >= 0x401000:
                    owners.setdefault(slot, cls)
    cm_path = os.path.join(CACHE_DIR, 'callers_map.json')
    if os.path.exists(cm_path):
        rev = json.load(open(cm_path))
        for _ in range(2):
            added = 0
            for k, callers in rev.items():
                fa = int(k, 16)
                if fa in owners:
                    continue
                cand = {owners[int(c, 16)] for c in callers if int(c, 16) in owners}
                # Only propagate when all owning callers agree on a single class
                # (excludes shared network/string helpers).
                if len(cand) == 1:
                    owners[fa] = next(iter(cand))
                    added += 1
            if not added:
                break
    return owners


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
    csys_exact = dict(csys)
    csys_norm = {k.lower(): v for k, v in csys.items()}
    func_owners = load_func_owners()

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
            proto = p['proto']
            # CSendPacketBase::ctor_2 (0x695D70, mode=2) is sent via CClientSocket::sub_578B32
            # -> sub_699E70 -> sub_695E20: Normal (u16 opcode) framing, never Connect.
            if proto == 'BASE':
                proto = 'TCP'
            if isinstance(op, int) and 0 <= op <= 344:
                c2s_groups[(proto, op)].append((fa, p))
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
            csig = funcs[fa]['sig'].split('(')[0].strip() if fa in funcs else f'sub_{fa:X}'
            owner = func_owners.get(fa)
            variants[sig].setdefault('owners', [])
            if owner and owner not in variants[sig]['owners']:
                variants[sig]['owners'].append(owner)
            variants[sig].setdefault('callers', [])
            cs_full = f"{owner + '::' if owner and '::' not in csig else ''}{csig}@0x{fa:X}"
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
        entry_owners = sorted({func_owners[fa] for fa, _p in items if fa in func_owners})
        if entry_owners:
            entry['owner_classes'] = entry_owners
        c2s_h = []
        for fa, _p in items:
            c2s_h += handler_csys_hints(fa)
        c2s_h = list(dict.fromkeys(c2s_h))[:10]
        if c2s_h:
            entry['csys_hints'] = [
                {'key': h, 'text': (csys_exact.get(h) or csys_norm.get(h.lower(), ''))[:80]}
                for h in c2s_h
            ]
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
                        if hfa in func_owners:
                            obj.setdefault('s2c_handler_classes', set()).add(func_owners[hfa])
        if 's2c_handler_classes' in obj:
            obj['s2c_handler_classes'] = sorted(obj.pop('s2c_handler_classes'))
        hints = list(dict.fromkeys(hints))[:10]
        if hints:
            obj['csys_hints'] = [{'key': h, 'text': (csys_exact.get(h) or csys_norm.get(h.lower(), ''))[:80]} for h in hints]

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
