#!/usr/bin/env python3
"""Build a traceable opcode inventory from the checked-in specification and source.

This is an index, not a protocol verifier. Comments, builder names and the spec
are independent claims; a lexical hit does not prove a wire schema or behavior.
Run from any directory; --check verifies that generated files are up to date.
"""
from __future__ import annotations
import json
import re
import sys
from pathlib import Path
from opcode_subcommands import collect as collect_subcommands

ROOT = Path(__file__).resolve().parents[2]
SPEC = ROOT / 'BNB_TW_V22_SERVER_SPEC.md'
REGISTRY = ROOT / 'server/src/protocol/opcodes.ts'
JSON_FILE = ROOT / 'server/src/protocol/opcode-catalog.json'
DOC_FILE = ROOT / 'server/OPCODE_CATALOG.md'


def catalog_set(name: str) -> set[int]:
    text = REGISTRY.read_text(encoding='utf-8')
    array = text.split('export const ' + name + ':', 1)[1].split('] as const', 1)[0].split('= [', 1)[1]
    return {int(value) for value in re.findall(r'\b\d+\b', array)}


def table(chapter: int) -> dict[int, dict[str, str]]:
    text = SPEC.read_text(encoding='utf-8')
    section = text.split(f'### {chapter}.1', 1)[1].split(f'### {chapter}.2', 1)[0]
    rows = {}
    for line in section.splitlines():
        match = re.match(r'^\| `(\d+)` \(`0x[0-9A-F]+`\) \| (.*) \| (.*) \|$', line)
        if match:
            num = int(match.group(1))
            if num in rows:
                raise ValueError(f'duplicate spec opcode {chapter}: {num}')
            rows[num] = {'second': match.group(2).strip().replace('\\|', '|'),
                         'third': match.group(3).strip().replace('\\|', '|')}
    return rows


def code_sources():
    cases: dict[int, list[str]] = {}
    writers: dict[int, list[str]] = {}
    builders: dict[int, list[dict[str, str]]] = {}
    comments: dict[int, list[dict[str, str]]] = {}
    files = sorted((ROOT / 'server/src').rglob('*.ts'))
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        lines = path.read_text(encoding='utf-8').splitlines()
        for i, line in enumerate(lines, 1):
            case = re.match(r'^    case (\d+):', line)
            if case and rel.startswith('server/src/handlers/'):
                cases.setdefault(int(case.group(1)), []).append(f'{rel}:{i}')
            # A literal allocation only; indirect construction, parameters, and calls are not enumerated.
            write = re.search(r'\bnew PacketWriter\(\s*(\d+)\s*[,)]', line)
            if write and not rel.endswith('/net/client-simulator.ts'):
                writers.setdefault(int(write.group(1)), []).append(f'{rel}:{i}')
            fn = re.search(r'\bfunction\s+(\w*S2C(\d+)(?:(or|to)(\d+))?\w*)\s*\(', line)
            if fn:
                name, first, kind, last = fn.groups()
                nums = [int(first)]
                if last:
                    nums += list(range(int(first) + 1, int(last) + 1)) if kind == 'to' else [int(last)]
                for n in nums:
                    builders.setdefault(n, []).append({'name': name, 'source': f'{rel}:{i}'})
            comment = re.match(r'^\s*//\s*(?:\d+\.\s*)?S->C\s+(\d+)(?!\d)\s*(.*)$', line)
            if comment:
                n = int(comment.group(1))
                body = comment.group(2).strip(' :—-')
                if body:
                    comments.setdefault(n, []).append({'text': body, 'source': f'{rel}:{i}'})
    return cases, writers, builders, comments


def plain(text: str) -> str:
    return re.sub(r'\s+', ' ', text.replace('`', '')).strip()


def builder_name(name: str) -> str:
    name = re.sub(r'^(build|send)', '', name)
    return re.sub(r'(Packet)?S2C\d+(?:(?:or|to)\d+)?$', '', name) or name


MANUAL_C2S = {
    0: '客戶端快取雜湊同步（TCP）',
    1: '伺服器相容指令 1（用途待確認；§6.1 所列為 UDP）',
    3: '舞台子視窗查詢（TCP 用途待確認）',
    15: '頻道選擇／導向（伺服器）', 18: '通用保持連線／系統處理（實際用途待確認）',
    47: '實名／序號預檢（伺服器）', 124: '對戰飛鏢事件（伺服器）',
    255: '通用保持連線／系統處理（實際用途待確認）', 319: '進入自由市場（伺服器）',
}
MANUAL_S2C = {
    0: '商城隧道握手', 1: 'multisvr.ssd 同步', 2: 'csysstr.ssd 同步',
    7: '頻道伺服器導向', 9: '伺服器時間／保持連線回應（伺服器）',
    10: '頻道清單', 12: '頻道人數', 13: '進入大廳',
    16: '玩家與裝備資料同步', 17: '進入商城', 18: '心跳回應',
    21: '聊天訊息', 23: '密語訊息', 24: '密語失敗／目標狀態', 25: '房間邀請',
    31: '對戰系統訊息（伺服器）', 32: '系統公告', 53: 'filterstr.ssd 同步',
    117: '聊天室房主離開（可能依階段變化）', 266: '關卡最終完成通知（伺服器）',
}
# Working labels transcribed from the server's literal writer call sites; these
# describe observed code paths, not verified client semantics. Multi-use
# opcodes keep multiple labels instead of picking a single universal meaning.
MANUAL_S2C.update({
    60: '離線郵件清單', 69: '大廳等候玩家分頁', 73: '交易邀請／回覆',
    75: '返回伺服器選單／到期道具資訊', 76: '頻道清單與連線資料', 77: '大聲公／公告',
    79: '建立房間結果', 80: '加入房間結果', 81: '練習房建立結果',
    82: '頻道房間清單', 84: '聊天房間列表項目', 85: '房間預覽',
    86: '房間從列表移除', 88: '公會房建立結果', 89: '本機玩家天梯分數',
    93: '房間設定變更', 99: '離開房間／階段轉換', 102: '房間玩家資料',
    103: '房間玩家離開／房主狀態', 105: '房間席位隊伍／狀態',
    106: '角色變更結果', 109: '房間地圖／佈景變更', 110: '投票踢人請求',
    111: '投票踢人結果／狀態', 112: '房間開始／準備錯誤',
    114: '房間名稱更新', 115: '聊天房座位／姿勢更新',
    120: '怪物擊殺獎勵通知（子類型）', 121: '席位裝備資料同步',
    122: '玩家表情', 126: '交易確認狀態', 127: '交易狀態通知',
    128: '交易中的金幣與物品', 130: '交易密碼／身分驗證結果',
    131: '活動禮物／獲勝通知', 137: '水球狀態／引爆', 138: '放置水球',
    139: '移動／踢水球', 140: '地圖方塊移動', 142: '地圖效果／坐騎事件',
    144: '對戰玩家狀態事件', 145: '飛鏢事件', 146: '地圖陷阱事件',
    148: '對戰結果', 150: '關卡同步請求', 152: '生存模式擊殺／死亡統計',
    154: '突死落下障礙物', 155: '兔子模式計數', 156: '重生位置',
    157: '玩家重生', 158: '玩家變幽靈', 159: '生存模式剩餘生命／重生時間',
    160: '關卡完成／評級', 161: '關卡玩家獎勵', 165: '取得金幣袋',
    170: '金幣袋狀態', 171: '場地道具投擲／散落',
    176: 'P2P 備援狀態', 177: 'P2P 延遲', 178: 'Bula 領地更新',
    179: 'Bula 模式事件', 180: '地圖物件事件', 181: '場地道具／坐騎事件',
    182: '遊戲心跳探測', 184: '房間管理狀態', 189: 'fxdynimginfo.ssd 同步',
    190: '網路品質警告／移出', 191: '防作弊警告／移出',
    193: 'fxstock.ini 同步', 194: '商城背包清單', 196: '穿戴部位同步',
    197: '背包物品同步', 198: '角色變更', 199: '商城續期結果',
    200: 'stringtable.ini 同步', 202: '道具刪除結果', 203: '禮物保管箱',
    204: '序號兌換結果', 205: 'fxdynmapinfo.ssd 同步', 210: 'packagemap.ini 同步',
    212: '道具回售結果', 214: '金幣獎勵通知', 221: '玩家屬性／外觀',
    222: '個人介紹／簽名', 231: '房間設定同步', 232: '現金餘額',
    235: '紅利／里程點數', 238: '禮物購買結果', 239: '公會頻道功能開啟',
    242: '寄信／建立公會結果', 243: '郵件／公會成員清單',
    244: '刪除郵件／加入公會結果', 245: '清空郵件／退出公會結果',
    246: '未讀郵件通知', 250: '情侶資料', 251: '情侶邀請',
    252: '情侶建立結果', 253: '情侶狀態／邀請結果', 254: '解除情侶結果',
    255: '轉蛋卡片結果', 257: '轉蛋購買結果', 258: '任務／轉蛋清單',
    259: '獎勵領取／轉蛋預覽', 261: '商城進入結果', 263: '頻道商城模式／快取雜湊',
    269: '進入自由市場', 270: '市場可上架數量', 271: '市場待領金額',
    272: '市場商品列表', 273: '市場上架結果', 274: '市場撤銷上架結果',
    275: '市場搜尋結果', 276: '市場收益提領結果', 277: '市場購買／背包回復結果',
    279: '市場商品售出通知', 280: '市場商品移除清單',
    281: '地區探測請求', 282: '市場待結算清單', 284: '防作弊探測請求',
    288: '無限道具開關',
})

# These few examples were also checked against the decompiled client text.
# They do not certify the rest of the catalog or the server implementation.
CLIENT_EVIDENCE = {
    2: 'CA.exe.c:439542-439625, sub_5D8BD8：建構 opcode 2，寫入帳號數與登入欄位。',
    32: 'CA.exe.c:329999-330095, sub_55FB0B：建構 opcode 32，寫入數量並逐項寫 str、u8、u32。',
    33: 'CA.exe.c:331393-331540, sub_561394：建構 opcode 33，寫入數量、隨機位元組及每組 keyStr、keyStr、str、u8。',
    47: 'CA.exe.c:151578-151588, sub_493A3F：建構 opcode 47，寫入兩個字串。',
}

# Manually reviewed C->S client call sites. Each shape covers only the listed
# routines/branches; the opcode may have other senders not reviewed yet.
CLIENT_AUDIT = {
    0: {
        'name': '客戶端快取雜湊同步（TCP）',
        'wire': '4 × u32，且在 sub_5CDBF2(4) 非零時再寫入第 5 個 u32。',
        'server': '依序讀取最多 4 個 u32 並回應快取資料，第 5 個欄位目前不解析。',
        'evidence': [('005A1E40', ['possible_ctor_or_dtor_2(v6, 0)', 'if ( sub_5CDBF2(4) != 0 )', 'sub_695670(v6, *(_DWORD *)(dword_92D9EC + 112))'])],
    },
    2: {
        'name': '主登入／同機多帳號認證',
        'wire': 'u8 數量；每組依條件為 keyStr 帳密，或 u32 長度加 raw；帳密分支另可能附 str、u8；最後 raw(16)、u32。',
        'server': '目前僅按每組 keyStr 帳密解析，再讀取末尾 raw(16)、u32；條件分支尚未覆蓋。只在登入角色連線處理，頻道與商城連線忽略（客戶端建包限登入路由）。',
        'evidence': [('005D8BD8', ['possible_ctor_or_dtor_2(v17, 2, 2u)', 'if ( sub_5CDBD9(2) )', 'if ( sub_5CDBD9(4) )', 'sub_695710(v17, v19, 16)'])],
    },
    3: {
        'name': '帳號 ID 檢查／對話框查詢',
        'wire': 'sub_496AA6 為 str、u8；sub_498367 為 str。',
        'server': '讀取一個 str，未使用第一路徑所帶的 u8。',
        'evidence': [('00496AA6', ['possible_ctor_or_dtor_2(v15, 3)', 'sub_6956C0(v15, (int)v19)', 'sub_695630(v15, v17)']),
                     ('00498367', ['possible_ctor_or_dtor_2(v18, 3)', 'sub_6956C0(v18, v13)'])],
    },
    4: {
        'name': '新帳號／使用者對話框提交',
        'wire': 'sub_496D15 依旗標寫入 u8 開頭及多組 str/u8；sub_4985CD 寫入 5 個 str 和 u8。不同分支不可合併為單一固定結構。',
        'server': '固定讀取 str、str、str、str、u8，與上述分支不一致；尚未證明可互通。',
        'evidence': [('00496D15', ['possible_ctor_or_dtor_2(v29, 4)', 'if ( sub_5CDBF2(4) != 0 )', 'sub_695630(v29, 2)']),
                     ('004985CD', ['possible_ctor_or_dtor_2(v25, 4)', 'sub_6956C0(v25, (int)(this + 1156))', 'sub_695630(v25, v19)'])],
    },
    5: {
        'name': '伺服器／頻道切換請求',
        'wire': 'u8、u32；sub_5CEA88(6) 非零時再寫入 u16。',
        'server': '作為可選伺服器名稱字串並回覆 S→C 11，與已檢視的客戶端分支不同。',
        'evidence': [('0056AF39', ['possible_ctor_or_dtor_2(v76, 5)', 'sub_695630(v76, v67)', 'sub_695670(v76, v68)', 'if ( sub_5CEA88(6) != 0 )', 'sub_695650(v76, v73)'])],
    },
    20: {
        'name': '聊天對象／訊息提交',
        'wire': '兩個 str；寫入目標及文字的語意由 sub_4AD598 的聊天上下文推定。',
        'server': '按目標及訊息兩個字串作密語處理；舊規格表的好友清單名稱不符此呼叫點。',
        'evidence': [('004AD598', ['possible_ctor_or_dtor_2(v42, 20)', 'sub_6956C0(v42, (int)(this_2 + 1959))', 'sub_6956C0(v42, (int)n6)'])],
    },
    27: {
        'name': '動態公會圖示資料請求',
        'wire': 'u32、u16；圖示 ID／版本的含意來自呼叫上下文，仍屬語意推定。',
        'server': '6B 分支以公會 ID／版本處理；另有 1B 地區分支，此呼叫點未證明該分支。',
        'evidence': [('0059A700', ['possible_ctor_or_dtor_2(v4, 27)', 'sub_695670(v4, a1)', 'sub_695650(v4, a2)']),
                     ('0059CE8B', ['"Etc/GuildIcon"', 'sub_59A700(v15, v16)'])],
    },
    28: {
        'name': '動態圖示資料版本回報',
        'wire': 'u32、u16；呼叫者在接收的版本高於原始版本時呼叫；確切協定用途仍待驗證。',
        'server': '以物品 UID 裝備／公會 ID 判斷分支；與客戶端該圖示版本呼叫點的用途可能不同。',
        'evidence': [('0059B5A2', ['possible_ctor_or_dtor_2(v2, 28)', 'sub_695670(v2, a1)', 'sub_695650(v2, a2)']),
                     ('0059D0D4', ['if ( (int)a3 > v8[18] )', 'sub_59B5A2(a2, (int)a3)'])],
    },
    29: {
        'name': 'NexonClub 對話框提交',
        'wire': '兩個 str；第二個字串依 sub_5CDBF2(64) 條件可使用 MD5 處理後的值。',
        'server': '當作帳號復原並回 S→C 61；與 NexonClub 對話框呼叫點不一致。',
        'evidence': [('0046BABD', ['possible_ctor_or_dtor_2(v6, 29)', 'sub_6956C0(v6, v2)', 'if ( sub_5CDBF2(64) != 0 )', 'sub_6956C0(v6, v4)']),
                     ('0046C265', ['CNexonClubDlg::sub_46C265', 'sub_46BABD(this)'])],
    },
    32: {
        'name': 'CEKeyDlg 動態密碼挑戰回覆',
        'wire': 'u8 數量，接著每項 str、u8、u32。',
        'server': '當作兩個字串的身分預檢並回 S→C 62，並未處理此 EKey 負載。',
        'evidence': [('0055FB0B', ['possible_ctor_or_dtor_2(v10, 32)', 'sub_695630(v10, v3)', 'sub_6956C0(v10, v8)', 'sub_695630(v10, (unsigned __int8)n3[v5])', 'sub_695670(v10, v12[v5++])'])],
    },
    33: {
        'name': 'CEKeyDlg 動態密碼登入提交',
        'wire': 'u8 數量、u8 隨機值，每項 keyStr、keyStr、str、u8。',
        'server': '讀數量、隨機值及每組 keyStr 帳密；未消耗各組後面的 str、u8，雙帳號解析可能錯位。只在登入角色連線處理（CLoginStageChina 分派 eKey 挑戰時建構），頻道與商城連線忽略。',
        'evidence': [('00561394', ['possible_ctor_or_dtor_1(v16, 33, 2u)', 'sub_695630(v16, n2)', 'sub_695630(v16, *(int *)v22)', 'sub_6956E0(v16, (int)v15, 287454020)', 'sub_6956E0(v16, (int)v12, 1144201745)', 'sub_6956C0(v16, (int)v13)', 'sub_695630(v16, n0xB_0[n277])'])],
    },
    40: {
        'name': '權限管理器初始化',
        'wire': 'u8(0)，sub_4A29A1 以 sub_57B68E 指定 opcode 40。',
        'server': '讀取可選 u8 並回傳 S→C 50；舊規格表將其命名為個人設定變更。',
        'evidence': [('004A29A1', ['sub_57B68E(v1, 40)', 'sub_695630(v1, 0)']),
                     ('004A29EC', ['CPermissionMan::possible_ctor_or_dtor_0'])],
    },
    44: {
        'name': '任務視窗選擇／操作',
        'wire': 'u8、u32、u32；具體數值意義需進一步核對。',
        'server': '解讀成玩家索引、任務 ID、獎勵位置並執行領取；欄位業務意義未完全驗證。',
        'evidence': [('00551AE2', ['CQuestWnd::sub_551AE2', 'possible_ctor_or_dtor_2(v16, 44)', 'sub_695630(v16, *((unsigned __int8 *)this + 304))', 'sub_695670(v16, v12)', 'sub_695670(v16, n0x14)'])],
    },
    46: {
        'name': '找回密碼對話框提交',
        'wire': '3 個 str；第二個字串依 sub_5CDBF2(64) 條件可使用 MD5 處理後的值。',
        'server': '按三個字串尋找帳號並回 S→C 61；與此呼叫點的欄位數量一致，業務語意尚需驗證。',
        'evidence': [('00495C32', ['possible_ctor_or_dtor_2(v8, 46)', 'sub_6956C0(v8, v3)', 'if ( sub_5CDBF2(64) != 0 )', 'sub_6956C0(v8, v6)']),
                     ('00495D4F', ['CFindPasswordDlg::possible_ctor_or_dtor_0'])],
    },
    47: {
        'name': '實名／序號檢查對話框提交',
        'wire': '兩個 str；建構參數由區域變數 n47 指定。',
        'server': '按兩個字串處理，並僅以字面值 invalid 判定失敗；不是完整身分驗證。',
        'evidence': [('00493A3F', ['n47 = 47', 'possible_ctor_or_dtor_2(v15, n47)', 'sub_6956C0(v15, (int)v19)', 'sub_6956C0(v15, (int)v20)'])],
    },
}


# Additional selected client callsites: login, session handoff, social and shop.
CLIENT_AUDIT.update({
    6: {
        'name': '連線帳號／頻道交接',
        'wire': '5D8879：u8 count、每項 str/u32；5D893D：u8 count、每項 str/u32/u32，後接 u8/u32/u32；5D8A3F：u8 count、每項 str/u32，後接 u8。5D893D 第一、第二 u32 分別取自 5D92A8/5D92F2，與 566E08 讀取 S→C 4 後以 5D92B6/5D9300 寫入的兩個欄位對應。',
        'server': '伺服器 S→C 4 的兩欄為 uid、session key；符合 5D893D 結構的交接現在以 nickname、uid 及第二欄 key 作頻道選擇提示，2P 要求目標一致。預設相容模式完整格式提示比對失敗仍查詢帳號（啟用 autoRegister 時可自動建立）並可能進入預設頻道；短形式僅在符合已觀察結構且所有帳號提示指向不同 UID 與相同目標時使用舊式 token 提示；客戶端短形式該欄取自 UID 位置，是否為 token 未獲證實，且短形式與截斷的完整形式可能無法區分。數量仍限制為 1–2，缺少要處理的帳號字串或 u32 的初次交接在自動建帳前斷線；初次交接帳號解析與建帳共用資料庫交易，無法載入、停權或 UID 重複則拒絕並回滾此次建帳及道具，但交易不涵蓋後續大廳與網路操作。同連線重入僅在頻道選頻階段、無房間且帳號索引和順序不變、帳號未停權時處理；strict PE 錯誤在自動建帳前拒絕，但短形式無 PE 欄位仍可通過。預設模式初次交接現在另加角色與階段閘門：僅頻道連線且 stage=Login 才解析，證據為所有客户端發送點（0x004C55BA 內聯、sub_5D893D 經 0x0056C0C8、sub_5D8A3F 經 0x004B3BF9/0x004B7B3E；sub_5D8879 無文字呼叫點）都在關閉舊 socket、以頻道表重設路由並重連成功（sub_5AC031 -> sub_5D847C -> sub_5D82E1）之後才在非空 socket 檢查下建包。預設模式比對不強制且無到期或消耗。實驗性嚴格模式只接受完整格式、檢查同批 1P/2P 的 nickname/UID/key 與目標及停權，120 秒內一次性整批消耗；短格式及同連線重入不支援。無速率限制、其他入口未保護，也未驗證實機相容，不可公開部署。',
        'evidence': [('005D8879', ['possible_ctor_or_dtor_2(v6, 6, 2u)', 'sub_695630(v6, v2)', 'sub_6956C0(v6, (int)v7)', 'sub_695670(v6, v5)']),
                     ('005D893D', ['possible_ctor_or_dtor_2(v9, 6, 2u)', 'sub_6956C0(v9, (int)v10)', 'sub_695670(v9, v7)', 'sub_695670(v9, v8)', 'sub_695630(v9, *(unsigned __int8 *)(this + 8))', 'sub_695670(v9, a2)', 'sub_695670(v9, a3)']),
                     ('005D8A3F', ['possible_ctor_or_dtor_2(v7, 6, 2u)', 'sub_6956C0(v7, (int)v8)', 'sub_695670(v7, v6)', 'sub_695630(v7, a2)']),
                     ('00566E08', ['v18 = sub_697580(a2)', 'sub_5D92B6(n0xB_3, (int)i, v18)', 'v23 = sub_697580(a2)', 'sub_5D9300(n0xB_5, (int)i, v23)']),
                     ('005D92A8', ['return *(this + a2 + 95)']),
                     ('005D92B6', ['*(this + i + 95) = a3']),
                     ('005D92F2', ['return *(this + a2 + 97)']),
                     ('005D9300', ['*(this + i + 97) = a3'])],
    },
    7: {
        'name': '客戶端當機文字資訊通報',
        'wire': '兩個呼叫點均發送一個 str，內容分別讀取 CA_Crash_info.nfo 與 Crash_CA.dmp.log。',
        'server': '被通用分支接收並直接返回，未讀取或保存當機文字。',
        'evidence': [('005A885A', ['"CA_Crash_info.nfo"', 'possible_ctor_or_dtor_2(v3, 7)', 'sub_6956C0(v3, (int)v2)']),
                     ('005D090B', ['"Crash_CA.dmp"', 'possible_ctor_or_dtor_2(v2, 7)', 'sub_6956C0(v2, (int)v1)'])],
    },
    8: {
        'name': '客戶端當機檔案通報',
        'wire': '5D06FA：u8(1)、u32 長度、raw(長度)；5D137C：u8(0)、u32。兩路徑均處理 Crash_CA.dmp。',
        'server': '不解析當機報告，僅回覆 S→C 9 的時間值；不是完整檔案接收實作。',
        'evidence': [('005D06FA', ['"Crash_CA.dmp"', 'possible_ctor_or_dtor_2(v4, 8)', 'sub_695630(v4, 1)', 'sub_695670(v4, NumberOfBytesRead)', 'sub_695710(v4, (int)lpValueName, NumberOfBytesRead)']),
                     ('005D137C', ['"Crash_CA.dmp"', 'possible_ctor_or_dtor_2(v2, 8)', 'sub_695630(v2, 0)', 'sub_695670(v2, v6)'])],
    },
    9: {
        'name': '伺服器／頻道資料請求',
        'wire': '已檢視的三個呼叫點均寫入一個 u32；數值業務意義待核對。',
        'server': '把 u32 視為 sessionKey，回傳頻道清單及人數，非零時另回 S→C 76。',
        'evidence': [('004B94A6', ['possible_ctor_or_dtor_2(v3, 9)', 'sub_695670(v3, v1)']),
                     ('00566E08', ['possible_ctor_or_dtor_2(v56, 9)', 'sub_695670(v56, v50)']),
                     ('005B21B5', ['possible_ctor_or_dtor_2(v32, 9)', 'sub_695670(v32, v30)'])],
    },
    10: {
        'name': '登入階段伺服器／頻道選擇',
        'wire': '563721、5B2878 各寫入 str；567400 發送空負載。',
        'server': '將負載作為整數頻道索引解析，空負載選用預設頻道；含字串的呼叫點與此解析不一致。選頻不再替換已發出的 key；僅所有記錄均屬該登入連線時更新目標，其他情況仍回成功但不更新。C→S 6 完整格式匹配時可選對頻道，但失敗仍可能放行至預設頻道；頻道重入尚待修復。',
        'evidence': [('00563721', ['possible_ctor_or_dtor_2(v88, 10)', 'sub_6956C0(v88, (int)v74)']),
                     ('00567400', ['possible_ctor_or_dtor_2(v48, 10)', 'sub_57B757(v48)']),
                     ('005B2878', ['possible_ctor_or_dtor_2(v8, 10)', 'sub_6956C0(v8, (int)v9)'])],
    },
    11: {
        'name': 'Beanfun Web 憑證登入',
        'wire': 'keyStr(seed 0x11223344)、keyStr(seed 0xAABBCCDD)、raw(16)、u32；第一個字串的構造包含 GI=。',
        'server': '將兩個字串作本地帳號／密碼使用並可自動建帳；沒有對外 Beanfun token 驗證。只在登入角色連線處理，頻道與商城連線忽略。',
        'evidence': [('005D85A0', ['"GI="', 'possible_ctor_or_dtor_2(v8, 11, 2u)', 'sub_6956E0(v8, (int)v11, 287454020)', 'sub_6956E0(v8, (int)v12, -1430532899)', 'sub_695710(v8, v9, 16)', 'sub_695670(v8, a4)'])],
    },
    12: {
        'name': '客戶端系統資訊收集結果',
        'wire': 'u8 狀態；成功時接 5 個 str、2 個 u32，失敗時僅 u8(0)。',
        'server': '讀取狀態與最多 5 個 str、2 個 u32 後丟棄資料；未保存或驗證。',
        'evidence': [('004C667A', ['possible_ctor_or_dtor_2(v7, 12)', 'CUserSystemInfoCollector::possible_ctor_or_dtor', 'sub_695630(v7, 1)', 'sub_6956C0(v7, (int)v14)', 'sub_6956C0(v7, (int)v19)', 'sub_6956C0(v7, (int)v20)', 'sub_6956C0(v7, (int)v18)', 'sub_6956C0(v7, (int)v17)', 'sub_695670(v7, v5)', 'sub_695670(v7, v2)', 'sub_695630(v7, 0)'])],
    },
    13: {
        'name': '大廳返回頻道選單',
        'wire': '兩個大廳呼叫點均送出空負載。',
        'server': '空負載分支移出房間、切換至選單並發送 S→C 75；另有非空的相容分支。',
        'evidence': [('004BF661', ['CLobbyStageGuild::sub_4BF661', 'possible_ctor_or_dtor_2(v0, 13)', 'sub_57B757(v0)']),
                     ('004C1944', ['CLobbyStage::sub_4C1944', 'possible_ctor_or_dtor_2(v0, 13)', 'sub_57B757(v0)'])],
    },
    14: {
        'name': '客戶端心跳與數值回報',
        'wire': 'u32 timeGetTime、u32 全域狀態值；後者是否固定為磁碟 PE CRC 需另行追蹤。',
        'server': '讀取兩個 u32，依 strictPeCrc 選擇驗證並回傳 S→C 18。',
        'evidence': [('005AA9CC', ['Time = timeGetTime()', 'v3 = *(_DWORD *)(dword_974D8C + 24)', 'possible_ctor_or_dtor_2(v5, 14)', 'sub_695670(v5, Time)', 'sub_695670(v5, v3)'])],
    },
    16: {
        'name': '玩家名稱查詢（好友操作後）',
        'wire': '已檢視的 4A3E36 先送 opcode 72，重設為 16 後寫入一個 str；可能另有其他呼叫點。',
        'server': '讀取名稱並回覆玩家查詢結果 S→C 71。',
        'evidence': [('004A3E36', ['possible_ctor_or_dtor_3(v21, 72)', 'sub_57B68E((int *)v21, 16)', 'sub_6956C0(v21, (int)v24)'])],
    },
    21: {
        'name': '聊天文字提交',
        'wire': '聊天房路徑為 u16/u32/str/u8(1)，備戰室路徑為 u16/u32/str；不代表所有聊天階段分支。',
        'server': '讀取 u16/u32/str，再視剩餘長度讀 u8；多個管理測試指令已停用，天梯指令限房主連線，其他指令及封包仍未充分檢查。',
        'evidence': [('004B4F83', ['CChattingStage::sub_4B4F83', 'possible_ctor_or_dtor_2(v54, 21)', 'sub_695650(v54, v35)', 'sub_695670(v54, (int)j[92])', 'sub_6956C0(v54, (int)v64)', 'sub_695630(v54, 1)']),
                     ('004DB16C', ['CPrepareStage::sub_4DB16C', 'possible_ctor_or_dtor_2(v50, 21)', 'sub_695650(v50, v31)', 'sub_695670(v50, (int)j[92])', 'sub_6956C0(v50, (int)v60)'])],
    },
    31: {
        'name': '同機多帳號憑證提交',
        'wire': 'u8 count，每項 keyStr(seed 0x11223344)、keyStr(seed 0x44332211)。',
        'server': '讀取 1–2 組帳密，驗證成功後補入 session.accounts；停權帳號拒絕。刻意不設角色閘門：建包器 0x005D8494 有 login 路由守衛但反編譯無呼叫點，既有 E2E 建模為大廳 2P 追加，真實發送情境未定。',
        'evidence': [('005D8494', ['possible_ctor_or_dtor_2(v5, 31, 2u)', 'sub_695630(v5, i_1)', 'sub_6956E0(v5, (int)v7, 287454020)', 'sub_6956E0(v5, (int)v6, 1144201745)'])],
    },
    34: {
        'name': '使用者對話框 ID／PT ID 檢查',
        'wire': '兩條路徑均為 u8 分支（0 或 1）、str。',
        'server': '共用 34–36 的字串解析分支，將首個 u8 當作 str 長度開頭，與已檢視負載不一致。',
        'evidence': [('0049A5CA', ['possible_ctor_or_dtor_2(v13, 34)', 'sub_695630(v13, 0)', 'sub_6956C0(v13, (int)v17)', '"DescID"']),
                     ('0049A7F4', ['possible_ctor_or_dtor_2(v13, 34)', 'sub_695630(v13, 1)', 'sub_6956C0(v13, (int)v17)', '"DescPTID"'])],
    },
    35: {
        'name': '新使用者／PT 對話框提交',
        'wire': '依序 5 個 str、u8、2 個 str；各字串業務意義需另核對。',
        'server': '共用 34–36 的字串解析分支，僅讀取最多 3 個字串，未處理剩餘欄位。',
        'evidence': [('0049AB07', ['possible_ctor_or_dtor_2(v18, 35)', 'sub_6956C0(v18, v14)', 'sub_6956C0(v18, v15)', 'sub_6956C0(v18, v16)', 'sub_6956C0(v18, (int)&a2)', 'sub_6956C0(v18, (int)&a8)', 'sub_695630(v18, v17)', 'sub_6956C0(v18, (int)v20)', 'sub_6956C0(v18, (int)v21)'])],
    },
    36: {
        'name': '新使用者／PT 對話框字串提交',
        'wire': '2 個 str，接著一個 u8；各欄位語意待確認。',
        'server': '舊實作未經認證即可更新任意密碼；現一律回覆 S→C 59 失敗，不再更新。密碼變更不可用，客戶端欄位語意仍待確認。',
        'evidence': [('0049B6E4', ['possible_ctor_or_dtor_2(v27, 36)', 'sub_6956C0(v27, v22)', 'sub_6956C0(v27, v23)', 'sub_695630(v27, v24)'])],
    },
    37: {
        'name': '獨立商城連線請求（舊路徑）',
        'wire': 'u8(11)、u32(0)；相同函式在另一分支發送 C→S 316。',
        'server': '忽略負載，回覆 S→C 36 的商城位址。',
        'evidence': [('00529AFB', ['possible_ctor_or_dtor_2(v6, 37)', 'sub_695630(v6, 11)', 'sub_695670(v6, 0)', 'possible_ctor_or_dtor_3(v6, 316)'])],
    },
    38: {
        'name': '商城連線身分資料',
        'wire': 'u8 mode、u8 count、每組 str/u32、u8、u32；可由 sub_5AA68F 傳送，另有 C→S 318 分支。',
        'server': '解析 mode、count 及 str/u32；不驗證該 u32，也未處理尾端 u8/u32。該字串與 u32 一律不作為身分證據：連線若無已附加帳號則拒絕入場，不依字串綁定帳號；商城入場只接受既有頻道交接帳號，獨立商城埠因此無可用驗證流程，遊戲內 C→S 316/318 直通隧道為支援路徑。商城／自由市場階段生命週期封包（C→S 269/316/317/319/321/324/325/328）同樣要求已附加帳號，未附加帳號的連線不能開啟隧道或偽造 Shop／UserMarket 階段。',
        'evidence': [('00529D8E', ['possible_ctor_or_dtor_2(v7, 38)', 'sub_695630(v7, *(this + 8))', 'sub_695630(v7, v2)', 'sub_6956C0(v7, (int)v9)', 'sub_695670(v7, v5)', 'sub_695630(v7, *(this + 28))', 'sub_695670(v7, *(_DWORD *)(dword_92AAF4 + 8))', 'sub_5AA68F((_DWORD *)dword_929D6C, (int)v7)'])],
    },
    72: {
        'name': '好友操作與群組設定',
        'wire': 'u8/u8/str；相同函式隨後以該名稱發送 C→S 16。具體子操作意義須依呼叫參數驗證。',
        'server': '讀取兩個 u8 和 str，依首欄增刪好友並回傳清單；子操作語意尚待完整比對。',
        'evidence': [('004A3E36', ['possible_ctor_or_dtor_3(v21, 72)', 'sub_695630(v21, a1)', 'sub_695630(v21, a8)', 'sub_6956C0(v21, (int)v24)', 'sub_57B68E((int *)v21, 16)'])],
    },
})


# Messenger and lobby callsites; server-only guild branches remain separate.
CLIENT_AUDIT.update({
    100: {
        'name': '交易舞台動作提交',
        'wire': '00558142 發送 u8 n3；n3=3 時再呼叫 sub_55CF70 寫報價資料。00558278 依交易對話框回傳值送 5 或 2。',
        'server': '處理 0/1、2、3、255；未專門處理所檢視客戶端送出的 5。伺服器將 2 視為交易確認，但客戶端對話框選擇及階段語意仍須細查。',
        'evidence': [('00558142', ['possible_ctor_or_dtor_3(v4, 100)', 'sub_695630(v4, n3)', 'if ( n3 == 3 )', 'sub_55CF70(']),
                     ('00558278', ['CExchangeDlg::possible_ctor_or_dtor_0', 'sub_558142(this, 5)', 'sub_558142(this, 2)'])],
    },
    108: {
        'name': '水球移動事件（選定客戶端快取路徑）／伺服器載入就緒分支',
        'wire': 'sub_4E8DC1 經 sub_57B69C 初始化 108，再用虛擬方法 +32/+36 依序寫 tag、16 位欄位、4 個 byte 欄位、16 位欄位；寬度依現有寫入器與參數型別推定，vtable 仍須獨立核對。sub_4EE238 將水球移動參數排入此快取。',
        'server': '至少 9 bytes 作移動水球並送 S→C 139；不足 9 bytes 作載入就緒，沒有據此證明該客戶端函式會送空負載。',
        'evidence': [('004E8DC1', ['sub_57B69C(this + 13006, 108)', '*v4 + 32', '*v4 + 36', 'n0xBa & 0xF', 'v3 + 14']),
                     ('004E8968', ['*(this + 8 * a2 + 12811) = p_n0xE', '*(this + 8 * a2 + 12817) = n1000']),
                     ('004EE238', ['sub_4E8968(this_1 + 2994, a3, n3 + 4', '1000)']),
                     ('004E9399', ['sub_4E8DC1(this, n0xBa)']),
                     ('00695DF0', ['*(int (__stdcall **)(int))(v3 + 36)', 'return v4(n3)'])],
    },
    109: {
        'name': '水球位置／狀態回報',
        'wire': '已檢視呼叫點發送 u16、u8、u8、u16；尾值有 0、300 或運算值，具體語意待確認。',
        'server': '將尾值零／非零分支處理，缺少完整 u16 時預設零；非零低四位再放入 S→C 139 tag 高四位，與客戶端該值的完整語意未證實一致。',
        'evidence': [('00443339', ['possible_ctor_or_dtor_3(v20, 109)', 'sub_695650(v20, v14)', 'sub_695630(v20, v15)', 'sub_695630(v20, v16)', 'sub_695650(v20, 0)']),
                     ('004EE238', ['possible_ctor_or_dtor_3(v12, 109)', 'sub_695650(v12, v10)', 'sub_695630(v12, n0xC)', 'sub_695630(v12, n0xE)', 'sub_695650(v12, 300)']),
                     ('0044846F', ['possible_ctor_or_dtor_3(v16, 109)', 'v8 = 2 * (100 - v7)', 'sub_695650(v16, v8)']),
                     ('0044B172', ['possible_ctor_or_dtor_3(v15, 109)', 'v13 = 1200 * i / 1000 - 2 *', 'sub_695650(v15, v13)']),
                     ('004F0C84', ['possible_ctor_or_dtor_3(v56, 109)', 'sub_695650(v56, 0)'])],
    },
    114: {
        'name': '闖關元件物件清單回報（已檢視呼叫點）',
        'wire': '0050F105 對 150 分支呼叫 0050EA21；後者在地圖物件上下文成立時送 u16、u16、u16 count，逐筆寫 2 個 u8。數值業務語意尚待確認。',
        'server': '至少 6 bytes 時讀 3 個 u16，逐筆卻按 2 個 u32 解析，與已檢視客戶端的 2 個 u8 不一致；短於 6 bytes 的負載現在忽略、不再觸發結算；其餘分支的階段、模式及權限檢查仍待審核。',
        'evidence': [('0050F105', ['sub_697510(n43) - 150', 'sub_50EA21(this, (int)n43)']),
                     ('0050EA21', ['possible_ctor_or_dtor_3(v5, 114)', 'if ( this_6[16095] != -76484 )', 'sub_695650(v5, *(this + 186))', 'sub_695650(v5, *(this + 188))', 'sub_695650(v5, ((char *)v7 - v6) >> 3)', 'sub_695630(v5, *v3)', 'sub_695630(v5, v4)', 'sub_57B757(v5)'])],
    },
    115: {
        'name': 'NPC 物件事件 115（選定客戶端路徑）',
        'wire': '005193BA、0051C412 分別寫 u16 物件虛擬方法結果與 u16 參數，欄位用途尚待核實。',
        'server': '在 Game 階段以簡化方式按怪物 ID 與席位處理，要求席位屬於傳送 session 且存在於 match，仍可自行偽造攻擊；事件語意及客戶端相容性未證實。',
        'evidence': [('005193BA', ['possible_ctor_or_dtor_3(v7, 115)', 'sub_695650(v7, v3)', 'sub_695650(v7, a2)']),
                     ('0051C412', ['possible_ctor_or_dtor_3(v6, 115)', 'sub_695650(v6, v3)', 'sub_695650(v6, n32)'])],
    },
    116: {
        'name': 'NPC 物件事件 116（選定客戶端路徑）',
        'wire': '00518C4F 寫 u8 物件虛擬方法結果與 u16 參數，欄位用途尚待核實。',
        'server': '在 Game 階段以簡化方式按 u8 怪物 ID 與 u16 席位處理，要求席位屬於傳送 session 且存在於 match，仍可自行偽造攻擊；語意未證實。舊規格表將欄位次序寫反。',
        'evidence': [('00518C4F', ['possible_ctor_or_dtor_3(v4, 116)', 'sub_695630(v4, v3)', 'sub_695650(v4, a2)'])],
    },
    117: {
        'name': 'NPC／地圖腳本物件事件（選定客戶端路徑）／伺服器非對戰巨集',
        'wire': '0051FFA0、0045B999 發 u16、u16(0)、str；0051F5CD 的 1 後接 u8，8/9/10 後接兩個 u16；0051D5C5 的 2 後接 u32、u16；來源物件完整 32 位欄位等於 6 時再接兩個 u16。其他呼叫點的運算值待驗證。',
        'server': 'Game 階段不處理此封包，不再將事件錯當傷害；真正的腳本事件功能尚未實作。非 Game 階段 room-handler 當巨集文字，尚未證明符合所有客戶端路徑。',
        'evidence': [('0045B999', ['possible_ctor_or_dtor_3(v6, 117)', 'sub_695650(v6, 0)', 'sub_6956C0(v6, (int)v7)']),
                     ('0051FFA0', ['possible_ctor_or_dtor_3(v8, 117)', 'sub_695650(v8, 0)', 'sub_6956C0(v8, *(this + 3) + v5)']),
                     ('0051D5C5', ['possible_ctor_or_dtor_3(v24, 117)', 'sub_695650(v24, 2)', 'sub_695670(v24, dword_970B50)', 'if ( *(_DWORD *)(this + 12) == 6 )']),
                     ('0051F5CD', ['possible_ctor_or_dtor_3(v11, 117)', 'sub_695650(v11, 1)', 'sub_695650(v11, 8)', 'sub_695650(v11, 9)', 'sub_695650(v11, 10)']),
                     ('0051BBDA', ['sub_4409E5(v8, 4)', 'possible_ctor_or_dtor_3(v7, 117)', 'sub_43827E((int)v8)', 'sub_695650(v7, v4)'])],
    },
    297: {
        'name': '訊息對話框文字提交',
        'wire': '004810F3 發送 3 個 str；由訊息文字長度與錯誤提示上下文推定為訊息提交。',
        'server': '以第一字串是否等於目前使用者及第二字串是否為有效目標區分寄信／建立公會；此分流不是客戶端呼叫點已證實的完整用途。',
        'evidence': [('004810F3', ['"DonotHaveMsg"', 'possible_ctor_or_dtor_3(v20, 297)', 'sub_6956C0(v20, this + 9360)', 'sub_6956C0(v20, (int)v24)', 'sub_6956C0(v20, (int)v25)'])],
    },
    298: {
        'name': '訊息／通知資料請求',
        'wire': '0047F58F 發送 str、u8(0)；005E415C 發送 str、u8(1)，依本機帳號數可發送多次。',
        'server': '帶字串時讀入並忽略該 u8，按目前帳號載入郵件；另將空負載視為公會名冊請求。1 的客戶端語意及該分支相容性待查。',
        'evidence': [('0047F58F', ['possible_ctor_or_dtor_3(v2, 298)', 'sub_6956C0(v2, (int)this + 9360)', 'sub_695630(v2, 0)']),
                     ('005E415C', ['possible_ctor_or_dtor_3(v4, 298)', 'sub_6956C0(v4, (int)v5)', 'sub_695630(v4, 1)', 'while ( v1 < v0 )'])],
    },
    299: {
        'name': '訊息對話框項目操作',
        'wire': '0047FDCB 發送 str、u32，後者從目前選取的列表資料取出；具體 ID 語意依 UI 上下文推定。',
        'server': '有足夠剩餘資料時讀 u32 並刪除郵件；否則把首字串作公會名稱並嘗試加入。',
        'evidence': [('0047FDCB', ['possible_ctor_or_dtor_3(v6, 299)', 'sub_6956C0(v6, (int)(this + 2340))', 'sub_695670(v6, *(_DWORD *)(80 * v5 + *(this + 2337)))'])],
    },
    300: {
        'name': '訊息對話框批次操作',
        'wire': '0047F5F7 發送一個 str，並清除目前對話框的選取狀態。',
        'server': '有字串時清除目前帳號所有郵件；空負載另作退出公會。客戶端欄位的具體身分語意待查。',
        'evidence': [('0047F5F7', ['possible_ctor_or_dtor_3(v2, 300)', 'sub_6956C0(v2, (int)(this + 2340))', '*(this + 46) = -1'])],
    },
    301: {
        'name': '大廳條件式空通知',
        'wire': 'CLobbyStage::sub_4C99DC 特定條件下發送空負載；僅依該呼叫點不能確定用途。',
        'server': '空負載關閉 shopTunnelOpen；非空字串則更新公會公告。兩者的客戶端語意與相容性尚未確認。',
        'evidence': [('004C99DC', ['CLobbyStage::sub_4C99DC', 'if ( sub_5CDBF2(1) != 0 )', 'possible_ctor_or_dtor_3(v60, 301)', 'sub_57B757(v60)'])],
    },
})


def client_audit_sections():
    """Resolve addresses to source ranges and fail if a reviewed anchor vanished."""
    text = (ROOT / 'CA.exe.c').read_text(encoding='utf-8', errors='replace')
    markers = list(re.finditer(r'^//----- \(([0-9A-F]{8})\) -+', text, re.MULTILINE))
    offsets = {m.group(1): (m.start(), markers[i + 1].start() if i + 1 < len(markers) else len(text))
               for i, m in enumerate(markers)}
    results = {}
    for opcode, audit in CLIENT_AUDIT.items():
        refs = []
        for address, needles in audit['evidence']:
            start, end = offsets[address]
            section = text[start:end]
            for needle in needles:
                if needle not in section:
                    raise ValueError(f'client audit anchor missing: C2S {opcode} {address} {needle}')
            refs.append({'address': '0x' + address, 'path': 'CA.exe.c',
                         'startLine': text.count('\n', 0, start) + 1,
                         'endLine': text.count('\n', 0, end), 'anchors': needles})
        results[opcode] = {'scope': 'selected-client-callsites-only', 'wire': audit['wire'],
                           'server': audit['server'], 'sources': refs}
    return results


CONFLICTS = {
    0: '所檢視的客戶端呼叫點條件性寫入第 5 個 u32，伺服器只解析 4 個。',
    1: '規格 §6.1 的 1 是 UDP；伺服器 TCP case 1 僅作通用保持連線處理。',
    2: '客戶端有條件式非帳密／OTP 欄位，伺服器目前只解析帳密分支。',
    3: '一條客戶端路徑附帶 u8，伺服器僅讀取 str。',
    4: '客戶端依分支寫入多種結構，伺服器按固定格式讀取。',
    5: '規格表：重連／憑證；auth-handler：伺服器資訊請求。',
    20: 'CA.exe.c 的已檢視呼叫點為聊天上下文的兩個 str；舊規格表稱好友清單刷新。',
    21: '多個未認證管理聊天指令已停用，天梯指令限房主連線，其他指令及封包尚未全面審核。',
    27: 'CA.exe.c 直接呼叫點屬動態公會圖示；舊規格表稱消耗品。伺服器 1B 分支未由該呼叫點驗證。',
    28: 'CA.exe.c 的已檢視呼叫點屬動態圖示版本分支；舊規格表稱裝備，伺服器另分流裝備／公會圖示。',
    29: 'CA.exe.c 的已檢視呼叫點為 NexonClub 兩字串提交；舊規格稱廣播，伺服器作帳號復原。',
    32: 'CA.exe.c 發送 EKey 回覆；舊版規格 §6.1 欄位與反編譯結果不一致；現已修正。auth-handler：姓名／序號預檢，尚非 EKey 處理。',
    33: 'CA.exe.c 發送 EKey 回覆；舊版規格 §6.1 欄位與反編譯結果不一致；現已修正。auth-handler：帳密登入。',
    34: '舊規格稱角色名稱；已檢視客戶端為 ID／PT ID 對話框，伺服器按字串解析，欄位格式不同。',
    35: '舊規格稱建立角色；已檢視客戶端為使用者對話框提交，伺服器未消費所有欄位。',
    36: '已檢視客戶端為兩字串與 u8；舊伺服器的未認證密碼更新已停用，一律回覆失敗。實際語意與合法密碼變更流程仍待確認。',
    40: 'CA.exe.c 的已檢視呼叫點為權限管理器初始化；舊規格稱個人設定變更。',
    44: 'CA.exe.c 的已檢視呼叫點為任務視窗；舊規格稱道具交換／合成。伺服器欄位業務語意仍待驗證。',
    46: 'CA.exe.c 找回密碼對話框的已檢視呼叫點有 3 個字串；舊規格稱活動序號且記為 4 個字串。',
    78: '規格表：快速配對；程式註解及 room-handler：離開房間／返回大廳。',
    100: '客戶端對話框可送子碼 5 或 2；伺服器未專門處理 5，並將 2 作最終確認。',
    104: '舊版伺服器的房間管理操作未驗證 GM 權限，現已停用所有 C→S 104；合法管理功能與客戶端相容性未確認。',
    108: '舊規格將 4E8DC1 誤記為空的載入就緒；該函式實際寫入多個欄位。伺服器以長度分流短封包載入就緒與水球移動。',
    109: '已檢視客戶端尾端 u16 有 0、300 和計算值；伺服器以零／非零分支，並把低四位放入 S→C 139 tag，意義未證實相容。',
    110: '規格表：離開對戰；game-handler 依內容另處理推方塊。',
    111: '規格表：開始確認；game-handler 依內容另處理場地道具。',
    112: '規格表：心跳；game-handler 依內容另處理地圖磚塊事件。',
    113: '不要假定與 S→C 144 完全對稱：例如子碼 5 的伺服器輸出與客戶端接收格式不同。',
    114: '客戶端已檢視的清單每筆為 2 個 u8，伺服器按 2 個 u32 讀取；短於 6 bytes 的負載不再觸發結算；其餘分支的階段／模式／權限檢查仍待審核。',
    116: '已檢視呼叫點的格式是 u8、u16，舊規格表次序相反；欄位語意待確認。',
    117: '已檢視客戶端對戰物件事件的第二個 u16 有 0/1/2/8/9/10；Server Game 階段暫不處理，未實作腳本事件；非 Game 階段另按巨集處理。',
    118: '舊規格將 4EA3CD 與 4EA457 的子碼對調；選定呼叫點分別寫 4 與 2。',
    146: '子碼 5 的客戶端 u32 業務意義待釐清；舊規格稱剩餘毫秒，伺服器視為新持有者。',
    153: '不足 3 bytes 的負載不再觸發結算；完整負載仍可能在未充分驗證權限或對局狀態下觸發結算。',
    297: '已檢視客戶端為訊息文字提交；伺服器依字串與目標另分流建立公會。',
    298: '客戶端有 str/u8(0) 及 str/u8(1) 兩種；伺服器忽略後者旗標，另將空負載作公會名冊。',
    299: '所檢視呼叫點為訊息列表 str/u32 操作；伺服器另有公會加入分支。',
    300: '所檢視呼叫點為訊息對話框 str 操作；伺服器另有空負載退出公會分支。',
    301: '已檢視大廳呼叫點為條件式空通知，伺服器按關閉商城隧道處理；用途待確認。',
    337: '舊伺服器以預設為 1 的 vipFlag 當 GM 權限，處分分支可封鎖其他玩家；現一律忽略 337，包含原本已忽略的商城稽核形式。',
}

S2C_CONFLICTS = {
    107: '練習階段低半位為 0 時客戶端額外讀 u16；伺服器 C→S 90 可產生低半位 0 的單 byte，若送至練習接收路徑可能不足，須驗證可達性。一般準備與聊天階段解析不同。',
    126: '交易舞台先讀一個 u8，再將後續資料交給交易狀態子碼處理；不可推廣到其他階段。',
    127: '交易舞台按狀態子碼處理，準備室等其他階段可能另有不同格式；子碼 14 的金額語意仍有差異。',
    137: 'CGameStage 逐筆狀態為 0 時才讀 u32；伺服器在一條路徑發送固定 0x0f0f0f0f，欄位用途未核實。',
    149: '元件 4 的通用 builder 可能只送 [4,id,4]；若物件解析進入兔子分支 4，還會讀 2 個 u16、1 個 u32。元件 14 在物件解析後窺讀保存偏移的 u8；動態路徑及相容性待驗證。',
    150: '已檢視的闖關元件分派 150 後呼叫 50EA21 發 C→S 114，回報逐筆 2 個 u8；與伺服器按逐筆 2 個 u32 的解析不同，並非結果面板明細。',
    240: '舊規格 §7.2 稱情侶狀態；已檢視 4A522B 為計數與逐筆名片解析，伺服器輸出好友名片。',
    242: '訊息對話框已檢視 10–14、17；伺服器另以 0/1 回公會結果，不證明該路徑可處理。',
    243: '訊息對話框子碼 15 的 u8 count 和日期欄位與舊規格的公會/u16 count 描述不同；伺服器也用同子碼輸出公會資料。',
    244: '已檢視訊息對話框讀 u8 後重新請求列表；伺服器也用於公會結果，其他路徑待驗證。',
    245: '已檢視訊息對話框讀 u8 後重新請求列表；伺服器也用於公會結果，其他路徑待驗證。',
}

UDP = [
    (0, 'P2P_00_MovementPackedOrCoordinates', 'P2P 移動座標（封包支援兩種解析路徑）'),
    (1, 'P2P_01_MovementFrame', 'P2P 移動座標幀'),
    (2, 'P2P_02_ActionPosition', 'P2P 動作／座標幀'),
    (3, 'P2P_03_PackedMovementHistory', 'P2P 壓縮移動／路徑歷史'),
    (4, 'P2P_04_NetSyncObject', 'P2P 物件同步／中繼'),
]


def build():
    cclient = catalog_set('CA_EXE_C2S_OPCODES')
    compat = catalog_set('SERVER_COMPAT_C2S_OPCODES')
    sclient = catalog_set('CA_EXE_S2C_OPCODES')
    cspec, sspec = table(6), table(7)
    audits = client_audit_sections()
    cases, writers, builders, comments = code_sources()
    c2s = []
    for n in sorted(cclient | compat | cspec.keys()):
        row = cspec.get(n)
        label = CLIENT_AUDIT[n]['name'] if n in audits else (MANUAL_C2S[n] if n in (0, 1, 3) else (plain(row['third']) if row else MANUAL_C2S.get(n, '用途待確認')))
        c2s.append({'opcode': n, 'key': f'C2S_{n:03d}', 'name': label,
                    'nameBasis': ('client-decompiled-partial' if n in audits else ('spec-server-curated' if n in (0, 1, 3) else ('spec-6.1' if row else ('server-manual' if n in MANUAL_C2S else 'unknown')))),
                    'inRegistry': n in cclient, 'inCompatList': n in compat,
                    'inSpec': bool(row), 'specSenderAndShape': plain(row['second']) if row else None,
                    'specDescription': plain(row['third']) if row else None, 'clientEvidence': CLIENT_EVIDENCE.get(n),
                    'clientAudit': audits.get(n),
                    'serverCases': cases.get(n, []), 'knownDisagreement': CONFLICTS.get(n)})
    s2c = []
    for n in sorted(sclient | sspec.keys()):
        row = sspec.get(n)
        fns = builders.get(n, [])
        notes = comments.get(n, [])
        if n in MANUAL_S2C:
            name, basis = MANUAL_S2C[n], 'server-manual'
        elif fns:
            name, basis = ' / '.join(dict.fromkeys(builder_name(x['name']) for x in fns)), 'server-builder-name'
        elif notes:
            name, basis = plain(notes[0]['text']), 'server-comment'
        else:
            name, basis = f'S2C_{n:03d}（用途待確認）', 'unknown'
        s2c.append({'opcode': n, 'key': f'S2C_{n:03d}', 'name': name, 'nameBasis': basis,
                    'inRegistry': n in sclient, 'inSpec': bool(row),
                    'specClientRoutes': plain(row['second']) if row else None,
                    'specClientReads': plain(row['third']) if row else None,
                    'serverBuilders': fns, 'serverLiteralWriters': writers.get(n, []),
                    'serverComments': notes[:3], 'knownDisagreement': S2C_CONFLICTS.get(n)})
    udp = [{'opcode': n, 'key': key, 'name': name, 'namespace': 'p2p-inner-u16-be',
            'source': 'server/src/net/udp-server.ts:parseCGameStageUdpMovement'} for n, key, name in UDP]
    probes = [{'opcode': n, 'key': f'UDP_PROBE_{n:02d}', 'name': label,
               'namespace': 'server-probe-u16-be', 'source': 'server/src/net/udp-server.ts:handleDatagram'}
              for n, label in [(2, '伺服器延遲／登入探測回顯'), (5, '伺服器天梯解鎖探測回顯')]]
    return {'formatVersion': 1,
            'notice': 'Names are source-derived working labels, not verified official names or compatibility guarantees.',
            'c2s': c2s, 's2c': s2c, 'udpP2p': udp, 'udpServerProbe': probes,
            'subcommands': collect_subcommands()}


def doc(data):
    c2s, s2c = data['c2s'], data['s2c']
    out = ['# BnB TW v22 Opcode 命名與來源索引', '',
           '> 自動產生；修改 `server/tools/generate-opcode-catalog.py` 或來源後重建。名稱是工作名稱，不是官方名稱或相容性保證。', '',
           '## 如何閱讀', '',
           '- **方向與命名空間不能混用**：C→S、S→C、P2P UDP、伺服器 UDP 探測各自獨立；同一數字不代表同一功能。',
           '- C→S 已抽查者採反編譯呼叫點的工作名稱，其他優先引用規格 §6.1；S→C 優先使用伺服器工作名稱。`待確認` 保留未知用途。這些不是官方名稱，也未逐項實機驗證。',
           '- 規格來源為 `BNB_TW_V22_SERVER_SPEC.md` §6.1/§7.1，來源自身可能過時或互相衝突；原始 CA.exe 需另行核驗。程式位置是靜態搜尋結果，不保證路由可到達或語意正確。',
           '- C→S `清單` 指程式的 CA_EXE_C2S_OPCODES，`相容` 指 SERVER_COMPAT_C2S_OPCODES；它們是現有分類，不代表已證明不屬於客戶端。',
           '- 機器可讀完整資料（含封包欄位、候選函式與來源位置）：`server/src/protocol/opcode-catalog.json`；HTTP：`GET /api/protocol/catalog`。', '',
           '## 已知差異與限制', '',
           '- S→C：規格表有 `1, 53, 266` 而程式清單沒有；程式清單有 `55, 131, 287` 而規格表沒有。兩者合併列出，不判定孰對。',
           '- C→S：規格 §6.1 有 `1, 2, 11, 31` 而客戶端清單沒有（`1` 在規格表為 UDP 描述）；客戶端清單有 `47` 而規格表沒有。另列伺服器相容清單。',
           '- C→S 已知差異見下表；未標記差異不表示已核對。',
           '- UDP 預設 compat 先試完整 frame、再試舊 relay header、最後試 raw bind/relay；格式可重疊，CRC 失敗可能落入無認證 raw 路徑。可選 frame-only 關閉 fallback，但無法認證身分，可能影響舊功能。',
           '- UDP 外框：`0x00693100` CRC 含長度 byte、`0x00693D00` 可迭代多 frame；Server 兼收舊 CRC(inner)，但只處理單一 frame。`0x005EC374` 的 8-byte 資料在 frame 內，Server 舊 relay header 在 frame 外，相容性未驗證。UDP UID／目標未充分認證。',
           '- 既有 `MTUDP_OPCODE_CATALOG` 的名稱／欄位與 `udp-server.ts` 的解析不一致（尤其 op 0）。此索引以伺服器目前的解析路徑命名，仍需真實封包確認。伺服器探測 op 2/5 不屬於 P2P op 2/5。',
           '- 子碼表分開記錄方向、外層 opcode、判別欄位及階段；已列子碼並非全部子碼，無資料不代表沒有。名稱所據（僅伺服器／客戶端局部／兩者）和來源可在 JSON 查詢。',
           '- 部分 C→S 已直接抽查 `CA.exe.c` 特定呼叫點，詳見下節與 JSON `clientAudit`；不代表窮盡全部發送分支，亦不保證伺服器相容或已實機驗證。',
           '- 靜態掃描只收集四空格縮排的 handler `case`、數字字面量 `PacketWriter`、名稱含 `S2C` 的函式，可能漏掉間接分派、其他建構方式或條件分支。', '',
           '## 客戶端呼叫點直接抽查', '',
           '欄位只描述列出的函式與條件分支，未涵蓋其他可能使用同 opcode 的呼叫點。行號來自反編譯文字；仍須以實際封包或客戶端核驗。', '',
           '| ID | 客戶端已檢視的欄位 | 對照目前伺服器 | 反編譯來源 |', '|---|---|---|---|']
    def cell(x):
        return str(x or '—').replace('|', '\\|').replace('\n', ' ')
    for e in c2s:
        audit = e['clientAudit']
        if audit:
            refs = ', '.join(f"{r['path']}:{r['startLine']}-{r['endLine']} ({r['address']})" for r in audit['sources'])
            out.append('| '+ ' | '.join(map(cell, [e['key'], audit['wire'], audit['server'], refs])) + ' |')
    out += ['', f"## 子 opcode／命令索引（{len(data['subcommands'])} 個已整理分支）", '',
            '以下僅列已整理分支；條件與來源限定在所標示的函式／handler，不能推定其他階段和未列值。各方向子碼互不等同；例如 C→S 113 與 S→C 144 不保證鏡像。來源與原始 anchor 一併保存在 JSON。', '',
            '| 方向與外層 | 判別欄位 | 值 | 工作名稱（依據） | 所檢視的行為與限制 | 來源 |', '|---|---|---|---|---|---|']
    for e in data['subcommands']:
        refs = ', '.join(f"{r['path']}:{r['startLine']}-{r['endLine']}" + (f" (0x{r['scope']})" if r['path'] == 'CA.exe.c' else '') for r in e['evidence'])
        value = (('≥' if e['operator'] == 'gte' else '') + str(e['value']))
        out.append('| ' + ' | '.join(map(cell, [f"{e['direction']}_{e['opcode']:03d}", e['selector'], value, e['name'] + ' [' + e['nameBasis'] + ']', e['observation'], refs])) + ' |')
    out += ['', f'## C→S（{len(c2s)} 個聯集項目）', '', '| ID | 工作名稱（來源） | 清單 | 靜態 handler 位置 | 已知差異 |', '|---|---|---|---|---|']
    for e in c2s:
        flags = ', '.join(flag for flag, b in [('清單', e['inRegistry']), ('相容', e['inCompatList']), ('§6.1', e['inSpec'])] if b)
        out.append('| '+ ' | '.join(map(cell,[e['key'], e['name']+' ['+e['nameBasis']+']', flags, ', '.join(e['serverCases']), e['knownDisagreement']]))+' |')
    out += ['', f'## S→C（{len(s2c)} 個聯集項目）', '', '| ID | 工作名稱（來源） | 清單 | 客戶端規格路由 | 靜態 builder／寫入位置 | 已知差異 |', '|---|---|---|---|---|---|']
    for e in s2c:
        flags = ', '.join(flag for flag, b in [('清單', e['inRegistry']), ('§7.1', e['inSpec'])] if b)
        loc = ', '.join(f"{b['name']} @ {b['source']}" for b in e['serverBuilders'])
        if not loc: loc = ', '.join(e['serverLiteralWriters'][:3])
        out.append('| '+ ' | '.join(map(cell,[e['key'],e['name']+' ['+e['nameBasis']+']',flags,e['specClientRoutes'],loc,e['knownDisagreement']]))+' |')
    out += ['', '## MTUDP：P2P 內層（`u16 BE`）', '', '| ID | 工作名稱 | 原始碼 |', '|---|---|---|']
    for e in data['udpP2p']:
        out.append('| '+ ' | '.join(map(cell,[e['key'],e['name'],e['source']]))+' |')
    out += ['', '## MTUDP：伺服器探測（獨立命名空間）', '', '| ID | 工作名稱 | 原始碼 |', '|---|---|---|']
    for e in data['udpServerProbe']:
        out.append('| '+ ' | '.join(map(cell,[e['key'],e['name'],e['source']]))+' |')
    return '\n'.join(out) + '\n'


def main():
    data = build()
    files = {JSON_FILE: json.dumps(data, ensure_ascii=False, indent=2)+'\n', DOC_FILE: doc(data)}
    if '--check' in sys.argv:
        stale = [str(p.relative_to(ROOT)) for p, content in files.items() if not p.exists() or p.read_text(encoding='utf-8') != content]
        if stale:
            print('Out of date:', ', '.join(stale), file=sys.stderr)
            return 1
        print('Opcode catalog is up to date')
        return 0
    for path, content in files.items():
        path.write_text(content, encoding='utf-8')
        print(f'Wrote {path.relative_to(ROOT)}')
    print('Counts:', *(f'{k}={len(data[k])}' for k in ('c2s', 's2c', 'udpP2p', 'udpServerProbe')))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
