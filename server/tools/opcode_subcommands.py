"""Curated subcommand evidence; labels describe only the cited paths, not official protocol names."""
from __future__ import annotations
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Every reference is confined to a client decompilation function or a single
# top-level server opcode case. Assertions catch stale or misattributed anchors.
def client(address, *anchors):
    return ('client', 'CA.exe.c', address, list(anchors))

def handler(file, opcode, *anchors):
    return ('handler', 'server/src/handlers/' + file + '-handler.ts', opcode, list(anchors))

def builder(name, *anchors):
    return ('builder', 'server/src/models/types.ts', name, list(anchors))

def method(path, name, *anchors):
    return ('method', path, name, list(anchors))


# Stable selector identities are deliberately separate from human-readable
# prose: callers must choose a packet context rather than guessing by value.
SELECTORS = {
    ('C2S', 72): ('friend-op', 0xff),
    ('C2S', 100): ('exchange-action', 0xff),
    ('C2S', 109): ('bomb-trailing-u16-server-branch', 0xffff),
    ('C2S', 113): ('game-player-tag-high-nibble', 0x0f),
    ('C2S', 117): ('game-npc-event-u16-after-object', 0xffff),
    ('C2S', 118): ('game-bomb-subop', 0xff),
    ('C2S', 119): ('rabbit-client-subop', 0xffff),
    ('C2S', 146): ('timebomb-client-subop', 0xff),
    ('C2S', 273): ('shop-equip-subop', 0xff),
    ('C2S', 298): ('message-request-flag', 0xff),
    ('S2C', 126): ('exchange-status-after-prefix', 0xff),
    ('S2C', 127): ('exchange-status', 0xff),
    ('S2C', 137): ('bomb-entry-status', 0xff),
    ('S2C', 144): ('game-player-tag-high-nibble', 0x0f),
    ('S2C', 149): ('rabbit-script-subop', 0xffff),
    ('S2C', 183): ('timebomb-server-subop-le32', 0xffffffff),
    ('S2C', 242): ('message-dialog-result', 0xff),
    ('S2C', 243): ('message-dialog-list-kind', 0xff),
}

# Some outer opcodes have stage-specific selectors; do not collapse these
# into the single default selector per (direction, opcode).
CONTEXT_SELECTORS = {
    ('S2C', 107, 'practice'): ('practice-slot-low-nibble', 0x0f),
    ('S2C', 107, 'normal-chat'): ('normal-chat-slot-low-bit', 1),
    ('S2C', 149, 'component'): ('game-component-type-u16', 0xffff),
    ('S2C', 149, 'stage-clear'): ('stage-clear-object-state-byte-peek', 0xff),
}


def collect():
    entries = []
    def add(direction, opcode, selector, value, name, observation, refs, basis, operator='eq', context=None):
        selector_id, max_value = (CONTEXT_SELECTORS[(direction, opcode, context)] if context is not None
                                  else SELECTORS[(direction, opcode)])
        if not 0 <= value <= max_value or operator not in ('eq', 'gte'):
            raise ValueError(f'invalid subcommand selector: {direction} {opcode} {value}')
        entries.append(dict(direction=direction, opcode=opcode, selector=selector,
                            selectorId=selector_id, selectorMax=max_value,
                            operator=operator, value=value, name=name, observation=observation,
                            nameBasis=basis, evidence=refs))

    # C2S observations describe the handler; the 144 receiver is independent
    # evidence and must not be used to assume the C2S sender has the same shape.
    actions = [
      ('陣亡處理', '讀取 3 個 u8；dropCnt 非零時可讀 u32，更新陣亡狀態。'),
      ('狀態資料轉送', '有 8 bytes 時讀取兩個 u32，否則逐 byte 轉送。'),
      ('受困狀態', '讀取兩個可缺省的 u32，設定受困並輸出兩個 u32。'),
      ('解除受困／護盾', '支援 1 byte 或 2 bytes 輸入，輸出 1 byte。'),
      ('水泡破裂／掉落', '讀取 killer、count 與三 byte 掉落項目；更新狀態。'),
      ('飛鏢操作（伺服器解讀）', '伺服器讀取兩個 u8 與兩個 u16 並送 144，另送 145；144 的客戶端接收分支卻是 count 與 count×(u8,u16,u16)，不可視為對稱。'),
      ('強制淘汰', '不讀額外欄位，更新生存狀態並廣播。'),
      ('救援／脫困', '與 8 共用處理，更新受困與針數。'),
      ('救援／脫困', '與 7 共用處理，更新受困與針數。'),
      ('跳躍／位置操作', '讀取三個 u8，更新位置並轉送。'),
      ('狀態效果 A', '不解析額外欄位，廣播共同前綴。'),
      ('狀態效果 B', '不解析額外欄位，廣播共同前綴。'),
      ('目標救援', '讀取 u8、u32；目標脫困並輸出。'),
      ('護盾到期', '清除伺服器護盾時間，逐 byte 轉送餘下資料。'),
      ('特殊針效果', '讀取兩個 u8，更新受困與護盾並轉送。'),
      ('救援硬幣效果', '接受短型或三個 u8 開頭的長型，產生簡化回覆。'),
    ]
    rcv = [
      ('玩家陣亡事件', '特定角色狀態成立時讀取 3 個 u8；不在此函式直接讀取 seed。'),
      ('角色狀態更新', '依角色狀態呼叫 sub_44AF53；其內部欄位未於此表展開。'),
      ('角色狀態觸發 2', '此分支直接呼叫角色 vtable +200，無直接尾欄位讀取。'),
      ('角色狀態觸發 3', '直接讀取一個 u8，交給角色 vtable +204。'),
      ('水泡破裂／散落', '先讀一個 u8，再讀 count，接 count×3 個 u8。'),
      ('多角色座標／狀態事件', '讀 u8 count，再依 count 讀 u8、u16、u16；與伺服器的飛鏢輸出格式不同。'),
      ('角色強制狀態事件', '直接呼叫 sub_44D9BC，無直接尾欄位讀取。'),
      ('角色救援事件 7', '依角色狀態呼叫 vtable +192，無直接尾欄位讀取。'),
      ('角色救援事件 8', '依角色狀態呼叫 vtable +176，無直接尾欄位讀取。'),
      ('位置跳躍事件', '讀取 3 個 u8，第三個拆成高低半 byte。'),
      ('角色狀態效果 A', '呼叫 sub_448372，無直接尾欄位讀取。'),
      ('角色狀態效果 B', '呼叫 sub_4483E9，無直接尾欄位讀取。'),
      ('雙人針效果', '先讀 u8 目標；本地玩家條件成立時跳至共用尾段讀 u32。'),
      ('角色狀態解除', '呼叫 vtable +204 並傳入 0，無直接尾欄位讀取。'),
      ('角色特效與狀態', '直接讀 2 個 u8。'),
      ('救援硬幣效果', '本地玩家時條件性讀 u8，非零再讀 u32；其他角色路徑不讀尾欄位。'),
    ]
    for n,(name,obs) in enumerate(actions):
        add('C2S',113,'tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16）',n,name,obs,
            [handler('game',113,f'case 0x{n:x}:')], 'server-handler-only')
    for n,(name,obs) in enumerate(rcv):
        ca_case = f'case {n}u:' if n < 10 else f'case 0x{n:X}u:'
        add('S2C',144,'tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16）',n,name,obs,
            [client('004F267E',ca_case)], 'client-receiver-partial')

    bomb = [
      (1,'水球操作 1','先寫 slot、1，再寫 4 個 u8；伺服器按位置、威力與旗標處理。','004EA34D','sub_695630(v6, 1)'),
      (2,'水球／地圖事件 2','先寫 slot、2，再寫 a5、a4、a3；伺服器依狀態分流水球移動或地圖事件。','004EA457','sub_695630(v5, 2)'),
      (3,'特殊水球操作 3','先寫 slot、3，再寫 4 個 u8、u16、2 個 u8；伺服器按特殊水球處理。','004EA4E1','sub_695630(v10, 3)'),
      (4,'水球／地圖事件 4','先寫 slot、4，再寫 a5、a4、a3；伺服器依狀態分流水球移動或地圖事件。','004EA3CD','sub_695630(v5, 4)'),
    ]
    for n,name,obs,addr,needle in bomb:
        add('C2S',118,'第 2 個 u8（第 1 個為 slot）',n,name,obs,[client(addr,'possible_ctor_or_dtor_3(',needle),handler('game',118,'const subOp = r.readU8()')], 'selected-client-sender-and-server')
    # Only the in-game client object-event path: the same opcode is handled
    # separately outside Game by the server, so callers must choose context.
    npc_events = [
      (0,'腳本文字事件','後接 str；兩個已檢視呼叫點。', [('0045B999','sub_695650(v6, 0)','sub_6956C0(v6, (int)v7)'), ('0051FFA0','sub_695650(v8, 0)','sub_6956C0(v8, *(this + 3) + v5)')]),
      (1,'地圖物件狀態事件 1','後接 u8，欄位業務語意待確認。', [('0051F5CD','sub_695650(v11, 1)','sub_695630(v11, *(unsigned __int8 *)(this + 16))')]),
      (2,'物件動作事件 2','後接 u32、u16；來源物件完整 32 位欄位等於 6 時再接 2 個 u16。', [('0051D5C5','sub_695650(v24, 2)','sub_695670(v24, dword_970B50)','if ( *(_DWORD *)(this + 12) == 6 )')]),
      (8,'地圖物件狀態事件 8','後接 2 個 u16，欄位業務語意待確認。', [('0051F5CD','sub_695650(v11, 8)','sub_695650(v11, *(unsigned __int16 *)(this + 40))','sub_695650(v11, *(unsigned __int16 *)(this + 44))')]),
      (9,'地圖物件狀態事件 9','後接 2 個 u16，欄位業務語意待確認。', [('0051F5CD','sub_695650(v11, 9)','sub_695650(v11, *(unsigned __int16 *)(this + 32))','sub_695650(v11, *(unsigned __int16 *)(this + 36))')]),
      (10,'地圖物件狀態事件 10','後接 2 個 u16，欄位業務語意待確認。', [('0051F5CD','sub_695650(v11, 10)','sub_695650(v11, *(unsigned __int16 *)(this + 48))','sub_695650(v11, *(unsigned __int16 *)(this + 52))')]),
    ]
    for n,name,obs,refs in npc_events:
        add('C2S',117,'對戰物件路徑：首個 u16 後的 u16 事件值',n,name,
            obs+' Server 在 Game 階段暫不處理此封包；腳本事件功能尚未實作。',
            [client(addr,'possible_ctor_or_dtor_3(',*anchors) for addr,*anchors in refs] + [handler('game',117,'case 117:', 'return true;')],
            'selected-client-sender-and-server')
    rabbit = [
      (0,'兔子捕獲事件','005223AF 送子碼 0 與多個參數；伺服器更新得分並送 149/155。','005223AF','(v3, 0)'),
      (1,'兔子落地／狀態事件','005222B5 送子碼 1；伺服器回 149 子碼 2。','005222B5','(v4, 1)'),
      (2,'兔子移除事件','0052230E 送子碼 2；伺服器回 149 子碼 7。','0052230E','(v2, 2)'),
      (3,'兔子跳躍事件','00522107 送子碼 3 與隨機 pattern；伺服器回 149 子碼 1。','00522107','(this + 108, 3)'),
      (4,'兔子警戒／移動事件','00522252 送子碼 4；伺服器回 149 子碼 3。','00522252','(v2, 4)'),
    ]
    for n,name,obs,addr,needle in rabbit:
        add('C2S',119,'u16 子碼（width 由既有程式與規格推定，虛擬寫入函式待獨立驗證）',n,name,obs,
            [client(addr,'sub_57B69C(this + 108, 119)',needle),handler('game',119,f'case {n}:')], 'selected-client-sender-and-server')
    timebomb = [
      (1,'未決定狀態計時回報','客戶端在時間差條件 > 20000 時送 1；伺服器啟動輪盤。','0050BBF1','sub_695630(v2, 1)','case 1:'),
      (2,'決定中狀態計時回報','客戶端在時間差條件 > 3000 時送 2；伺服器停止輪盤。','0050BA30','sub_695630(v4, 2)','case 2:'),
      (3,'定時炸彈參數提交','客戶端另寫 u8 a1；伺服器將其作偏好席位、停止輪盤。具體語意待釐清。','0050977F','sub_695630(v1, a1)','case 3:'),
      (4,'定時炸彈狀態事件','已檢視呼叫點只寫 4；伺服器引爆持有者。','0050AA67','sub_695630(v13, 4)','case 4:'),
      (5,'定時炸彈目標狀態回報','客戶端寫 u32 *(this+5)；伺服器解讀為新持有者席位，舊規格稱剩餘毫秒，兩者不同。','0050B6D7','sub_695670(v8, *(this + 5))','case 5:'),
      (6,'定時炸彈字串事件','客戶端寫 str a1；伺服器讀取後不處理。','00509822','sub_6956C0(v1, a1)','case 6:'),
    ]
    for n,name,obs,addr,needle,case in timebomb:
        add('C2S',146,'第 1 個 u8',n,name,obs,[client(addr,'possible_ctor_or_dtor_3(',needle),handler('game',146,case)], 'selected-client-sender-and-server')
    shop = [(0,'購物操作／異動清單','0053614A'),(1,'離開商城','005363A0'),(2,'套用裝備異動','0053C550'),(4,'關閉個人小屋','0054467A')]
    for n,name,addr in shop:
        add('C2S',273,'第 1 個 u8',n,name,'所列客戶端呼叫點寫入子碼與本機玩家值，再呼叫 sub_5816F4；1、4 另附兩個 u8。伺服器依異動項更新裝備，1／4 再處理返回。',
            [client(addr,'possible_ctor_or_dtor_3(',f', {n})','sub_5816F4('),client('005816F4','v17','*a2 + 68'),handler('shop-social',273,'const subOp =')], 'selected-client-sender-and-server')
    for n,name,obs in [(0,'重設交易（伺服器）','與 1 共用分支，清除報價及確認狀態。'),(1,'取消交易鎖定（伺服器）','與 0 共用分支，清除報價及確認狀態。'),(2,'交易狀態操作 2','伺服器視為確認；客戶端交易對話框回傳值不是 3 時送出 2，不能逕定兩者語意相同。'),(3,'提交交易報價','客戶端 n3=3 時附加報價資料；伺服器讀取金額、數量和物品資料。'),(255,'錯誤提示（伺服器）','讀可選 u8 並送 S→C 34。')]:
        anchor = {0: 'ServerExchangeAction.RESET', 1: 'ServerExchangeAction.CANCEL_LOCK', 2: 'ServerExchangeAction.CONFIRM', 3: 'ServerExchangeAction.SUBMIT_OFFER', 255: 'ServerExchangeAction.ERROR_NOTICE'}[n]
        refs = [handler('room',100,anchor)]
        if n == 2: refs += [client('00558142','sub_695630(v4, n3)'),client('00558278','sub_558142(this, 2)')]
        if n == 3: refs += [client('00558142','if ( n3 == 3 )','sub_55CF70('),client('0055B374','n2 = 3','sub_558142(this, n2)')]
        add('C2S',100,'交易房第 1 個 u8',n,name,obs,refs,'selected-client-sender-and-server' if n in (2,3) else 'server-handler-only')
    add('C2S',100,'交易房第 1 個 u8',5,'交易對話框結果 5',
        '客戶端對話框回傳值為 3 時送出 5，發送函式對 5 不附報價；伺服器未專門處理此值，語意與完整流程待確認。',
        [client('00558142','sub_695630(v4, n3)','if ( n3 == 3 )'),client('00558278','if ( n3 == 3 )','sub_558142(this, 5)'),handler('room',100,'const action = r.readU8()')],
        'selected-client-sender-and-server')
    for n,addr,anchor,observation in [
        (0,'0047F58F','sub_695630(v2, 0)','訊息對話框發送 str 後寫 0。'),
        (1,'005E415C','sub_695630(v4, 1)','通知路徑逐帳號發送 str 後寫 1。')]:
        add('C2S',298,'str 後的 u8',n,'訊息／通知請求旗標 '+str(n),
            observation+' 伺服器讀取該欄位後不區分，均按目前帳號讀取郵件；語意及相容性待確認。',
            [client(addr,'possible_ctor_or_dtor_3(',anchor),handler('shop-social',298,'if (r.remaining >= 1) r.readU8()')],
            'selected-client-sender-and-server')
    for n,operator,name in [(0,'eq','新增好友（伺服器）'),(1,'eq','新增好友（伺服器）'),(2,'gte','刪除好友（伺服器；值 2 以上）')]:
        add('C2S',72,'第 1 個 u8',n,name,'伺服器將 0/1 視為新增、2 以上視為刪除；客戶端子碼語意尚未核對。',
            [handler('shop-social',72,'if (op <= 1)')], 'server-handler-only', operator)
    for n,name,obs in [
        (1,'兔子跳躍／位置','接收端讀 3 個 u16，呼叫 sub_52218E。'),
        (2,'兔子狀態 2','接收端讀 2 個 u16，呼叫 sub_52291D。'),
        (3,'兔子狀態 3','接收端讀 2 個 u16，切換物件狀態。'),
        (4,'兔子捕獲狀態','接收端讀 2 個 u16、1 個 u32，切換物件狀態。'),
        (5,'兔子狀態 5','接收端讀 2 個 u16。'),
        (6,'兔子狀態 6','接收端設定狀態欄位，無直接尾欄位讀取。'),
        (7,'兔子移除狀態','接收端依條件移除／停用物件。')]:
        if n == 4:
            obs += ' 通用 component builder 亦可產出 [4, id, 4] 而沒有尾欄；只有當物件解析實際進入此兔子分支時才可能欠缺資料，不能證明所有 type 4 都是兔子。'
        refs=[client('004EB0BB','sub_697510(n8)'),client('00523BE5','sub_697510(a1)','(*(_DWORD *)n4 + 48)'),client('00522E6C','sub_697510(n0xC) - 1'),
              builder('buildRabbitNpcScriptPacketS2C149','w.writeU16(subOp)')]
        if n == 4:
            refs += [client('00522E6C','n0xC_1 = sub_697510(n0xC)','n0xC_2 = sub_697510(n0xC)','sub_697580(n0xC)'),
                     builder('buildGameComponentScriptPacketS2C149','w.writeU16(componentTypeId)','w.writeU16(stateCode & 0xffff)'),
                     method('server/src/models/world-state.ts','updateRabbitOnStateChange','buildGameComponentScriptPacketS2C149(4, slotIdx, 4)'),
                     client('00697510','if ( (unsigned int)(v2 + 2) > *(this + 6) )','return 0;'),
                     client('00697580','if ( (unsigned int)(v2 + 4) > *(this + 6) )','return 0;')]
        add('S2C',149,'componentType=4、物件 id u16 之後的 u16（僅所檢視兔子物件路徑）',n,name,obs,
            refs, 'client-receiver-and-server-builder-partial')

    # The component type is a separate selector from the nested object state.
    for n,name,ctor,detail in [
      (4,'兔子捕獲元件分派','CRabbitCatchComponent::possible_ctor_or_dtor_0',
       '元件 4 讀取 u16 物件識別，找到物件後呼叫其虛擬解析方法；不能只依 type=4 假定所有物件都是兔子或認定尾欄一致。'),
      (14,'闖關元件分派','CStageClearComponent::possible_ctor_or_dtor_0',
       '元件 14 的所檢視路徑讀取 u8 物件索引、查找物件並呼叫其虛擬解析器；之後從保存的偏移讀狀態 byte，並非獨立順序消費。')]:
        add('S2C',149,'CGameStage 元件分派的第一個 u16',n,name,detail,
            [client('004EB0BB','v3 = sub_697510(n8)','(*(_DWORD *)v7 + 104)','(*(_DWORD *)v7 + 100)'),
             client('004F8260',f'case {n}:',ctor),
             client('0052421A' if n == 4 else '0050ED26',f'CComponent::possible_ctor_or_dtor({"this" if n == 4 else "(_DWORD *)this"}, {n})'),
             builder('buildGameComponentScriptPacketS2C149','w.writeU16(componentTypeId)')],
            'client-component-factory-and-server-builder-partial',context='component')

    # In the stage-clear path the byte is peeked at the position saved before
    # the object's virtual parser, not sequentially consumed by this method.
    for n, callback, anchor, description in [
      (0,9,'if ( n4 == 0 )','觸發回呼 9，另呼叫 sub_50D939。'),
      (1,1,'v13 = n4 - 1','與 9 走共用分支，觸發回呼 1 與條件式 sub_50D4A8。'),
      (2,8,'v14 = v13 - 1','觸發回呼 8。'),
      (3,14,'if ( v14 == 1 )','觸發回呼 14。'),
      (4,4,'if ( n4 != 4 )','觸發回呼 4，並依狀態與物件類型條件執行回呼 17／18 等。'),
      (8,11,'v18 = n4 - 8','與 10 走共用分支，觸發回呼 11。'),
      (9,1,'v19 = v18 - 1','與 1 走共用分支，觸發回呼 1 與條件式 sub_50D4A8。'),
      (10,11,'if ( v19 != 1 )','與 8 走共用分支，觸發回呼 11。'),
    ]:
        add('S2C',149,'type=14、u8 物件索引後保存偏移處的 u8（僅闖關物件存在時）',n,
            f'闖關物件狀態 {n}／腳本回呼 {callback}',
            '找到 CMapScriptStageClear 與對應物件後先呼叫物件虛擬解析器，再窺讀保存偏移的 u8。'+description+' 回呼語意及物件額外消耗欄位未完整確認；越界窺讀返回 0，不表示收到 0。',
            [client('0050E3F0','v3 = (unsigned __int8)sub_6974B0(a2)','a2 = (_DWORD *)v2[7]','(*(_DWORD *)v10 + 48)','n4 = sub_696670(v2, (int)a2)',anchor),
             client('00696670','if ( (unsigned int)(a2 + 1) > *(this + 6) )','return 0;'),
             builder('buildGameComponentScriptPacketS2C149','w.writeU8(triggerIdx & 0xff)','w.writeU8(stateCode & 0xff)')],
            'client-receiver-and-server-builder-partial',context='stage-clear')
    for n,name,obs in [(1,'輪盤開始','寫 u32LE(1)。'),(2,'輪盤結果','寫 u32LE(2)、u32LE targetSlot。'),(3,'持有者更新','寫 u32LE(3)、u32LE targetSlot。')]:
        add('S2C',183,'第 1 個 u32LE',n,name,obs,[builder('buildTimebombPacketS2C183','w.writeU32LE(subOp)','w.writeU32LE(targetSlot >>> 0)')], 'server-builder-only')
    # Same opcode and byte, but the practice receiver tests the complete low
    # nibble whereas the normal/chat receivers use only bit 0. Never infer a
    # stage from this byte or call a raw byte the selector value.
    practice = [
      (0, 'eq', '練習階段席位狀態 0（附加數值）', '低半位等於 0 時再讀 u16，並呼叫 sub_5A59DF。伺服器 C→S 86 的練習模式 builder 在席位 open 時寫 u16 等級；C→S 90 另可能送只有一個 byte、低半位為 0 的 107。若練習階段收到後者，接收端會嘗試多讀 u16；實際可達性需驗證。'),
      (1, 'gte', '練習階段席位狀態非 0', '低半位 1–15 時不讀 u16；客戶端仍以最低位更新狀態，但以整個低半位是否為 0 決定分支。伺服器 builder 所示關閉分支使用 1；其他值語意未確認。'),
    ]
    for n,op,name,obs in practice:
        add('S2C',107,'練習準備階段首 u8 的低 4 bits（高 4 bits 為席位）',n,name,obs,
            [client('004DCF07','else if ( n124 == 107 )','(*this + 356)'),
             client('004D0B76','v8 = v2 & 0xF','n0xC = v2 >> 4','if ( v8 == 0 )','sub_697510((_DWORD *)a2)'),
             builder('buildRoomSlotOpenTogglePacketS2C107','room.gameMode === 15 && closedBit === 0','w.writeU16('),
             handler('room',90,'const p107 = new PacketWriter(107)','slot.ready ? 1 : 0')],
            'client-receiver-and-selected-server',op,context='practice')
    for n,name in [(0,'一般準備／聊天階段席位狀態位 0'),(1,'一般準備／聊天階段席位狀態位 1')]:
        add('S2C',107,'一般準備／聊天階段首 u8 的最低 bit（高 4 bits 為席位）',n,name,
            '兩個已檢視接收函式用最低位更新席位資料，均不在該函式額外讀 u16；其他低位元不是此 selector，意義未確認。不能套用到練習階段。',
            [client('004D2888','v5 = sub_6974B0(a2)','(v5 ^ n7) & 1','v5 >> 4'),
             client('004B22AE','i_3 = sub_6974B0(i)','(i_3 ^ n7) & 1','i_3 >> 4'),
             client('004B6418','sub_4B22AE(this, i)'),
             builder('buildRoomSlotOpenTogglePacketS2C107','w.writeU8(((slot.slotIdx & 0x0f) << 4) | closedBit)'),
             handler('room',90,'const p107 = new PacketWriter(107)','slot.ready ? 1 : 0')],
            'client-receiver-and-selected-server',context='normal-chat')

    # The last client u16 is not proven to be an enum: one sender emits 300
    # and others emit calculated values. These are SERVER branch descriptions.
    add('C2S',109,'u16 bomb ID、兩個 u8 之後的 u16（伺服器分支）',0,
        '水球狀態 0（伺服器立即引爆路徑）',
        '客戶端 00443339 與 004F0C84 發送 0；伺服器發 S→C 137/0，有水球時觸發立即引爆。尾欄缺少 2 bytes 時伺服器也預設為 0，與實際收到 0 不同。',
        [client('00443339','possible_ctor_or_dtor_3(v20, 109)','sub_695650(v20, 0)'),
         client('004F0C84','possible_ctor_or_dtor_3(v56, 109)','sub_695650(v56, 0)'),
         handler('game',109,'const action = r.remaining >= 2 ? r.readU16() : 0','if (action === 0)','world.detonateBombsImmediate')],
        'selected-client-sender-and-server')
    add('C2S',109,'u16 bomb ID、兩個 u8 之後的 u16（伺服器分支）',1,
        '水球狀態非零（伺服器位置更新路徑）',
        '伺服器將所有非零值視為同一分支，更新已有水球位置並發 S→C 137/1；另把尾欄低 4 bits 放入 S→C 139 tag 高位。004EE238 寫 300，0044846F 與 0044B172 寫計算值；不可斷言此 u16 是有限的子命令枚舉或已證明相容。',
        [client('004EE238','possible_ctor_or_dtor_3(v12, 109)','sub_695650(v12, 300)'),
         client('0044846F','possible_ctor_or_dtor_3(v16, 109)','sub_695650(v16, v8)'),
         client('0044B172','possible_ctor_or_dtor_3(v15, 109)','sub_695650(v15, v13)'),
         handler('game',109,'const p137 = new PacketWriter(137)','p137.writeU8(1); // 1 = snap/re-arm landed bomb','(action & 0x0f) << 4')],
        'selected-client-sender-and-server', 'gte')
    for n, op, name, obs in [
      (0,'eq','水球狀態 0（附加 u32）','接收端每筆讀 u16 和 u8；值 0 再讀 u32，並在物件可用時呼叫 sub_4E6AB4。伺服器 C→S 109 的零值路徑輸出 0 與 0x0f0f0f0f；該 u32 的完整意義未核實。'),
      (1,'eq','水球狀態 1','接收端不讀附加 u32；物件可用時執行位置與狀態更新。伺服器 C→S 109 非零路徑輸出 1。'),
      (2,'gte','其他水球狀態值（已檢視接收端）','接收端不讀附加 u32，沒有執行值 0 或 1 的專屬分支，但仍可能執行共同的物件查找與狀態檢查；用途未確認。'),
    ]:
        refs=[client('004F672F','sub_4EC8CB((int **)this, n8)'),
              client('004EC8CB','i_1 = (unsigned __int8)sub_6974B0(n8)','v4 = (void *)(unsigned __int16)sub_697510(n8)','v26 = sub_6974B0(n8)','if ( v26 == 0 )','p_n0xC = (int *)sub_697580(n8)','if ( v26 == 1 )')]
        if n == 0: refs.append(handler('game',109,'p137.writeU8(0)','p137.writeU32(0x0f0f0f0f)'))
        if n == 1: refs.append(handler('game',109,'p137.writeU8(1); // 1 = snap/re-arm landed bomb'))
        add('S2C',137,'CGameStage 清單逐筆 u16 ID 後的 u8',n,name,obs,refs,
            'client-receiver-and-selected-server' if n < 2 else 'client-receiver-partial',op)

    # 126/127 are distinct outer opcodes in CExchangeStage. 126 consumes a
    # leading byte in sub_55C14B before reaching the same 1..18 handler.
    exchange = [
      (1,'交易解鎖','ExUnlocked','str'),
      (2,'請對方解鎖','ExUnlockPlzInvite','無直接欄位讀取'),
      (3,'等待解鎖','ExUnlockWait','無直接欄位讀取'),
      (4,'交易內容確認','ExConfirm','str'),
      (5,'等待確認','ExWaitToConfirm','無直接欄位讀取'),
      (6,'交易取消','ExCanceled','str'),
      (7,'交易重設','ExReset','str'),
      (8,'對方按下交易','ExExchangePressed','str'),
      (9,'等待交易','ExWaitExchange','無直接欄位讀取'),
      (10,'交易成功對話框',None,'依角色數呼叫 sub_55D805；內部結構未展開'),
      (11,'交易者離開','ExLeaved','無直接欄位讀取'),
      (12,'交易者加入','ExJoined','無直接欄位讀取'),
      (13,'交易錯誤重設','ExResetOnError','無直接欄位讀取'),
      (14,'交易稅結果','ExLucciTax','str、u32、u32'),
      (15,'交易數量超限','ExExceededLimit','無直接欄位讀取'),
      (16,'物品已持有','ExAlreadyHave','無直接欄位讀取'),
      (17,'交易金額錯誤','ExIllegalLucci','無直接欄位讀取'),
      (18,'對方背包已滿','FullOfItemBagOfOpposite','無直接欄位讀取'),
    ]
    for opcode in (126,127):
        for n,name,locale,fields in exchange:
            anchors=[f'case {n}:'] + ([f'"{locale}"'] if locale else ['sub_55D805(this_1, i)'])
            refs=[client('0055C714','v9 = v8 - 10','sub_55C14B(this, i)','sub_559DCC(this, i)'),client('00559DCC',*anchors)]
            if opcode == 126:
                refs.append(client('0055C14B','sub_6974B0(i)','sub_559DCC(this, i)'))
            # Client fields are only the reads visible in the helper. Server
            # cases below show some emissions, not exhaustive routing.
            used = {126:{4}, 127:{1,7,8,9,13,14,15,17}}[opcode]
            if n in used:
                refs.append(handler('room',101,'p127.writeU8(1)') if opcode == 127 and n == 1 else
                            handler('room',100,'p126.writeU8(4)' if opcode == 126 else
                                    {7:'p127.writeU8(7)',8:'pPartner.writeU8(8)',9:'pSelf.writeU8(9)',13:'pErr.writeU8(13)',14:'pDone.writeU8(14)',15:'pErr.writeU8(15)',17:'pErr.writeU8(17)'}[n]))
            detail='直接讀取：'+fields+'；僅描述交易舞台該接收分支，不排除其他階段用途。'
            if n == 14:
                refs.append(client('00559DCC','v35 = n0x10000000_3 - (_DWORD)n0x10000000_2'))
                if opcode == 127:
                    refs.append(handler('room',100,'pDone.writeU32(netLucci)','pDone.writeU32(taxLucci)','txRes.netToA ?? 0, txRes.taxFromB'))
                    refs.append(method('server/src/db/database.ts','executePlayerTrade','const netToA = lucciFromB - taxFromB'))
                detail+=' 客戶端以第 1 個 u32 減第 2 個 u32 作顯示參數。'
                if opcode == 127:
                    detail+=' 伺服器先送已扣稅淨額，再送稅額，顯示可能重複扣稅。'
            selector='交易舞台的子碼 u8' if opcode == 127 else '交易舞台先讀 u8，再讀子碼 u8'
            add('S2C',opcode,selector,n,name,detail,refs,'client-receiver-and-selected-server' if n in used else 'client-receiver-partial')

    # The nested subtraction in the SMS handler represents values 10..14,17.
    sms = [(10,'訊息發送成功','MessageSuccess'),(11,'收件 ID 錯誤','WrongIDForSMS'),
           (12,'不能傳訊給自己','CannotSendMsgMySelf'),(13,'訊息長度錯誤','WrongLengthSMS'),
           (14,'收件者信箱已滿','ReceiverMsgBoxFull'),(17,'金額不足','NotEnoughLucci')]
    for n,name,locale in sms:
        refs=[client('00484668','sub_697510(a2) - 242','sub_4838E8(this, a2)'),
              client('004838E8','sub_6974B0(a2) - 10',f'"{locale}"')]
        if n in (10,14): refs.append(handler('shop-social',297,f'p242.writeU8({n})'))
        add('S2C',242,'訊息對話框路徑第 1 個 u8',n,name,
            '接收端使用連續減法分支；名稱取自本分支文字資源鍵。伺服器也把 0/1 用於公會結果，不代表此訊息對話框會處理它們。',
            refs,'client-receiver-and-selected-server' if n in (10,14) else 'client-receiver-partial')
    add('S2C',243,'訊息對話框路徑第 1 個 u8',15,'訊息信箱清單',
        '已檢視訊息對話框讀 u8 count，逐筆讀 u32、兩個 str、四個 u16、u8，四個 u16 用於月日時間顯示。伺服器同子碼另送公會資料，將等位置填為等級／勝負；不能證明該接收路徑支援公會名冊。',
        [client('00484668','sub_484465(this, a2)'),client('00484465','sub_6974B0(a2) == 15','%02d/%02d %02d:%02d'),
         handler('shop-social',298,'p243.writeU8(15)','dt.getUTCMonth()','m.account.grade','m.account.wins')],
        'client-receiver-and-selected-server')
    return resolve(entries)


def resolve(entries):
    cache = {}
    out = []
    for entry in entries:
        refs = []
        for kind,path,scope,anchors in entry['evidence']:
            if path not in cache:
                cache[path] = (ROOT/path).read_text(encoding='utf-8',errors='replace')
            text = cache[path]
            if kind == 'client':
                start_match = re.search(r'^//----- \(' + re.escape(scope) + r'\) -+', text, re.M)
                if not start_match: raise ValueError(f'missing client address {scope}')
                start = start_match.start()
                end_match = re.search(r'^//----- \([0-9A-F]{8}\) -+', text[start_match.end():], re.M)
                end = start_match.end() + end_match.start() if end_match else len(text)
            elif kind == 'handler':
                m = re.search(r'^    case ' + str(scope) + r':',text,re.M)
                if not m: raise ValueError(f'missing handler case {path}:{scope}')
                start = m.start()
                end_match = re.search(r'^    (?:case \d+:|default:)',text[m.end():],re.M)
                end = m.end()+end_match.start() if end_match else len(text)
            elif kind == 'method':
                m = re.search(r'^  public ' + re.escape(scope) + r'\(',text,re.M)
                if not m: raise ValueError(f'missing method {scope}')
                start = m.start()
                end_match = re.search(r'^  }[ \t]*$',text[m.end():],re.M)
                if not end_match: raise ValueError(f'missing end of {scope}')
                end = m.end()+end_match.end()
            else:
                m = re.search(r'^export function ' + re.escape(scope) + r'\(',text,re.M)
                if not m: raise ValueError(f'missing builder {scope}')
                start = m.start()
                end_match = re.search(r'^}',text[m.end():],re.M)
                if not end_match: raise ValueError(f'missing end of {scope}')
                end = m.end()+end_match.end()
            block=text[start:end]
            for anchor in anchors:
                if anchor not in block: raise ValueError(f'missing {path}:{scope} anchor {anchor!r}')
            ref = {'path':path, 'startLine':text.count('\n',0,start)+1,'endLine':text.count('\n',0,end)+1, 'anchors':anchors, 'scope':str(scope)}
            refs.append(ref)
        out.append({**entry,'evidence':refs})
    return out
