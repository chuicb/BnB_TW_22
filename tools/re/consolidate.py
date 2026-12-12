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
from core import funcs, func_code, md, read_bytes, natural_loops, find_func

OUT_DIR = os.path.join(REPO_ROOT, 'protocol')

# Hand-verified semantic names for handshake / login / session / core packets.
NAMES = {
    'C2S': {
        68: ('Chat_MacroSlotSave', '巨集／自動回覆槽位儲存（多為 str + u8；sub_53DEEA 先送 C→S 290，再送 68，條件成立時另送 C→S 293）'),
        98: ('Room_DetailInfoRequest', '房間詳細資訊請求（sub_4B8E1D：u8，對應 S→C 83 Room_DetailInfoResult）'),
        100: ('Room_SlotInfoRequest', '準備室槽位資訊請求（sub_558142：u8 n3 + u32(this+4120) + u8 sub_55CDA8()）'),
        101: ('Room_MemberNameRequest', '準備室成員名稱請求（sub_55B5B0：單一 str）'),
        104: ('Lobby_RoomSlotUpdate', '房內槽位狀態變更（sub_4BE3C5：u16(this+520) + u32(this+524) + u8 a2）'),
        105: ('Lobby_PermissionChange', '房內權限/期間設定變更（sub_476AD6：str(this+6284) + u16 + u8 + str(sub_4641FF)；字串 ChoosePeriod / ChoosePermission / InsertReason）'),
        114: ('Game_SpawnObjectBatch', '對局物件生成批次（sub_50EA21：u16(this+372) + u16(this+376) + u16 n + n×{u8,u8}）'),
        117: ('Game_MapObjStateSync', '地圖動作物件狀態同步（u16 objKey + u16 actionCode + 依 actionCode 而異的尾段；RTTI：CMapActionObjState / CMapActionSay / CScriptObject / CGONpcIceMon）'),
        118: ('Game_TileActionBatch', '地圖格動作批次（第二個 u8 為 kind 1/2/3/4，各自不同尾段；sub_4EA34D 等四支）'),
        119: ('Game_SelfStateSync', '自身格位狀態同步（sub_522252：u16 4 + u32 + u16(x/40) + u16(y/40)；走 sub_57B69C reset-op 而非 ctor）'),
        121: ('Room_SlotMoveRequest', '房內槽位搬移／交換（sub_44B89A：三個 u8 槽位索引）'),
        122: ('Room_SlotDeniedNotice', '操作被拒通知（sub_44E413：u8 charId(this+45936) + str；呼叫端 sub_587178 在使用道具超過 99 個時送出）'),
        135: ('Game_ScoreSnapshot', '分數快照（sub_4EA8FA：五個 u32，每個皆為 double×10000.0 的定點化值，伺服器須以同一倍率還原）'),
        139: ('Game_ItemBoxOpenGrid', '破箱格點清單（sub_4FAF56：u8 a6 + u8 cnt + cnt×{u8,u8} + u8 cnt2 + cnt2×{u8,u8,u8}；兩段可變長度，自動抽取器只抓到第一段）'),
        153: ('Game_RoundSettleReport', '回合結算回報（sub_50E705：取地圖 owner → sub_4E1292 找第一個 uid!=0 的玩家 → u8(this+45900) + u8 + u8 sub_44525F(+20)）'),
        277: ('Shop_LeaveRequest', '離開商店（sub_589D78，空負載直接送出；呼叫端 sub_52B00A：sub_5CDBD9(65) 為假即送，否則僅在 sub_5D9366 取得空字串時送）'),
        283: ('Shop_SellItem', '商店賣出道具（sub_58BFE0：SureToSellThis 確認框 → u32 charId(char+8) + u32 itemIdx；先驗 sellPrice/2 + fee <= 上限，超過則 CantSellOverLucci 而不送包）'),
        297: ('Sms_SendRequest', 'CSmsDlg 訊息送出請求（sub_4810F3：通過對象、空訊息、長度與禁詞檢查後，'
                                 'CSendPacket 建立 opcode 297，三次 sub_6956C0 寫入 str，再由 sub_57B757 送出；'
                                 '失敗分支顯示 DonotHaveMsg、MsgLengthTooLong、CannotSendMsgMySelf 或 CurseWarnMsg，'
                                 '不送該封包；訊息長度比較為 0xC8 bytes）。【已修正】舊稱「密語失敗提示」並掛在 '
                                 'S→C，無法由此發送路徑支持；實際為 C→S 請求。'),
        303: ('Room_EventTooltipAction', '活動提示框動作（CStage::sub_4BB107：u8 n + n×u8；字串 GlobalUI/Glob_EventToolTip / BuyItem / BuyItemPeriodChanger）'),
        307: ('Gachapon_DrawRequest', '轉蛋機抽獎請求（CGachaponDlg::sub_5C3330：u32；字串 GachaponCouponNotFound / ItemBagLimitOver）'),
        312: ('Basket_OpenLottery', '抽獎籃開獎（sub_5C1CBD：u8 + u32×4；字串 BasketDlgBreakingEgg / BasketDlgBagIsFull / BasketDlgNoHaveHammer / BasketDlgNoHaveBasket）'),
        315: ('Basket_CloseRequest', '抽獎籃關閉請求（sub_5BF4F8：u32 + u8(this+172)）'),
        322: ('Chat_BuddyNameSearch', '好友名稱搜尋（CChatStage::sub_4B0A63：兩個 str；字串 NoSearchResult / DbErrOrNotExistId）'),
        326: ('UserMarket_UseTicket', '拍賣中心使用交易券（sub_5753E3：u32 charId + u32；字串 UMConfirmUseMarketTicket / UserMarketTicket / GoToShopToBuy）'),
        327: ('UserMarket_StopSelling', '拍賣中心下架（sub_56EE29：UMConfirmStopSelling 確認後送 u32）'),
        330: ('UserMarket_BuyItem', '拍賣中心購買（sub_577C7E：u32；失敗字串 UMErrNotEnoughLucci）'),
        0: ('Handshake_ClientHello', 'TCP 握手：用戶端資源/版本雜湊（4×u32，sub_5A1E40）'),
        2: ('Handshake_Phase2', '連線階段封包 2（sub_5D8BD8）'),
        3: ('NewUser_CheckId', '新手註冊視窗檢查帳號 ID（str accountId [+ u8]，CNewUserDlg::sub_498367 / sub_496AA6；NotValidID2 / ErrWrongId）'),
        4: ('NewUser_RegisterSubmit', '新手註冊視窗送出註冊資料（CNewUserDlg::sub_4985CD：5×str + u8；CNewUserDlgChina::sub_496D15：u8 step(1/2) + str…）'),
        5: ('Channel_Select', '選擇要進入的頻道（u8 world, u32 channel，CSelectServerStage::sub_56AF39；台版 Feat(6)=F 無尾端 u16 → S→C 7）'),
        6: ('Channel_TransferAuth', '導向重連後在 stage 10 驗證（收到 S→C 7 並完成新連線 Stage A 後立即送出，無 Stage B）：頻道版 sub_5D893D = u8 n × {str acct, u32 uid_v18, u32 v23}（來自 S→C 4 的 v18/v23）+ u8 flag + u32 localSk1 + u32 localSk2（尾兩個 u32 來自 dword_92AAEC+888/892，非 S→C 4 下發）；伺服器以 (acct[0], uid_v18[0]) 核銷導向票券後回 S→C 16 + S→C 13；房間版 CLobbyStage::sub_4C55BA = u8 n × {str acct, u32 k1}'),
        7: ('CrashInfo_Or_ServerReq', '上傳 CA_Crash_info.nfo（str，sub_5A885A / sub_5D090B）；注意選頻道是 C→S 5，不是 op 7'),
        8: ('Channel_PongReply', '回覆 S→C 9（sub_5D06FA / sub_5D137C：u8 hasBlob(1/0), u32 len, [raw[len]]）'),
        9: ('Channel_HashQuery', '回報本地 channel2_%03d%s.ssd 的 Adler32(init=0)（u32 sub_5D3C81 → 伺服器回 S→C 76；於 S→C 4 尾端或收到 S→C 75 時送出）'),
        10: ('Login_CheckIdOrKick', '帶 str：檢查帳號可用性（對應 S→C 5）；空負載：確認踢除重複登入（sub_567400 code 2）'),
        11: ('Login_WebTokenAuth', '單帳號網頁登入 GI= token 驗證（sub_5D85A0）'),
        12: ('Login_RegisterAccount', '註冊新帳號（u8=1 + 5×str + 2×u32，對應 S→C 6）'),
        13: ('Lobby_StageEnter', '進入 Lobby/Session 階段通知（空負載，sub_4BF661/0x4C1944）'),
        14: ('Ping_KeepAlive', '背景心跳（u32 timeGetTime, u32 counter=[*dword_974D8C+24]，sub_5AA9CC；亦標誌前一批切 Stage 封包已處理完畢）'),
        16: ('Chat_Public', '公開聊天/一般喇叭（str msg，經 filterstr 過濾；防洗頻累計 6 次禁言 30 秒 CantChat30Sec，sub_4AD598）'),
        20: ('Chat_Whisper', '密語（str 目標暱稱, str msg，sub_4AD598；本地回顯 sender -> target : msg；僅同 (world, channel) 在線玩家可送達，跨頻道/離線回 S→C 24 [u8 0, str nick] NotInSameChannel）'),
        21: ('Room_Invite', '邀請入房（u16 roomNo, u32 roomId, str 目標暱稱, [u8 flag]，CChattingStage::sub_4B4F83 / CPrepareStage::sub_4DB16C）'),
        31: ('Handshake_AccountList', '帳號清單（u8 count≤2，每筆 encStr(0x11223344)+encStr(0x44332211)，sub_5D8494）'),
        40: ('MapUnlock_Request', 'stage 10 CSelectServerStage OnEnter（sub_56DBA5 → sub_4A29A1）即送出（u8(0)，早於 S→C 16/13！先清空地圖解鎖表 sub_4A2776 → 伺服器僅回 S→C 50 + S→C 20 Top10；stage 10 無聊天窗 handler，歡迎 S→C 21 延至 stage 11 OnEnter C→S 64/80/301；切勿回 S→C 78/82/85/86，stage 10 會直接丟棄）'),
        64: ('Lobby_RoomPageReq', 'CLobbyStage OnEnter（sub_4C99DC → sub_4A48F2）請求同房間 channel 目錄分頁（u16 startRoomNo，0=從頭 → S→C 82 × N，每頁 50 房 [start, start+50)，各 (world, channel) 擁有獨立 room_no 空間）'),
        67: ('Lobby_QuickJoin', '大廳斜線指令快速進房（u16 roomNo, u32 roomId，CLobbyStage::sub_4C50C4）'),
        70: ('UserInfo_Request', '查詢玩家個人資訊（u8 type=2, str 暱稱/帳號 → S→C 70 PUserInfoResult）'),
        71: ('User_WhereIs', '查詢玩家所在位置（sub_4A63C9 → S→C 71）。【已修正】sub_4A63C9 簽名為 '
                            'void __stdcall sub_4A63C9(int a1)，直接以 CSendPacketBase::sub_695630 寫入 a1，'
                            '並非「localAccountIdx」。三個呼叫端：CSelectUserDlg（選角對話框，索引經 sub_5D949D '
                            '驗證範圍）、以及兩處僅在 sub_59DBD9()==128（頻道模式）時才發送的分支。因此此 u8 '
                            '欄位只在頻道模式 128 存在，語意為「選取的目標索引」，確切對應關係尚未確立。'),
        72: ('Chat_MegaphoneColor', '彩色喇叭（u8 1..5 喇叭種類, u8 15=喇叭道具類型, str msg，sub_4A3E36；無庫存彈 CNoSpeakerDlg）'),
        75: ('Room_CreateDialog', '一般大廳建房對話框 CCreateDlg 送出（CNormalLobbyStrategy::sub_4CD379：str title, str password, u8 mode, u8 nLocal × u8 charOr12, u8 f2002, u32 mapGroup → S→C 79；非房長建房是 C→S 81）'),
        76: ('Lobby_JoinRoom', '加入房間（sub_4C4D93 無密碼房：u16 roomNo, u32 roomId, [u8 if mode==128]；sub_4C7D37 密碼對話框 CSessionPasswdDlg：u16 roomNo, u32 roomId, [u8 if mode==128], str password, u8 nAcc × u8 charOr12 → S→C 80）'),
        78: ('Room_LeaveOrResultConfirm', '準備室離房或結算畫面確認（空負載，sub_5AA580；客戶端本地切 stage 11 並觸發 CLobbyStage OnEnter 重送 64+80+301 → 伺服器回 S→C 78 在線名單，對同房成員廣播 103 離開+104 或房空時 86）'),
        79: ('Room_UpdateSetting', '房長修改房間設定（str, u8, u8 count…，sub_4C070B）'),
        80: ('Lobby_UserPageReq', 'CLobbyStage OnEnter（sub_4C99DC → sub_4A496F）請求同頻道在線玩家分頁（u16 startUserIdx → S→C 78 sub_5935DC 名單；每頁硬上限 12 筆、pageSlot 0..11，否則覆寫 12×28B 固定陣列）'),
        81: ('Room_CreateNormal', '一般大廳快速/舊版建立房間（u8 nPlayers × u8 charOr12 + u32 createFlags，CNormalLobbyStrategy::sub_4CCCE2 → S→C 79）'),
        87: ('Room_SelectMap', '準備室房長選圖（u16 mapId, u32 mapGroup，sub_4D1E59 → S→C 109 + Lobby 85 mask 0x02）'),
        88: ('Room_SetTeamColor', '準備室換隊/服裝色（u8 (slot<<4)|(color&0xF)，CPrepareStage::sub_4D2A67 / sub_4B8475，等待態=6 → S→C 105；隊制圖 raw[2]>=2 限 color<team_count，FFA 圖 raw[2]==1 為服裝色 0..7〔sub_4D315F/sub_4D4434〕，局內敵我另由 S→C 113 spawn b3 effective_team 決定）'),
        89: ('Room_SetSlotOrChar', '準備室換槽位/角色（u8 slot, u8 charId，CPrepareStage::sub_4D2AFD，等待態=5 → S→C 106；伺服器校驗 0<=charId<len(BomberAttr)=11（即 0..10），12=隨機角色由伺服器解析為單一有效 id 廣播，其餘越界值拒絕，不可直接 &0x3F 以免 sub_4F5263 讀 408*charId 越界）'),
        90: ('Room_ReadyToggle', '準備室準備/取消準備（u8 (slot<<4)|(ready&0xF)，CPrepareStage::sub_4D2BB8，等待態=2 → S→C 107）'),
        91: ('Room_BanVoteStart', '發起強制退場投票（u32 目標UID, u8 原因，sub_4B4A3E / sub_4DAE65；SureToBan）'),
        92: ('Room_BanVoteCast', '強制退場投票表決（u32 目標UID, u8 是否同意，sub_4B3310；BanAgree）'),
        94: ('Room_SetTitle', '修改房間名稱（str 房名，InvalidRoomName / CurseWarnMsg → S→C 93 + Lobby 85 mask 0x10）'),
        95: ('Prepare_SlotGridAction', '準備室槽位格點動作（u8 slot, u8 a3, u8 a4, u16 a5，CPrepareStageGuild::sub_4D2716；注意 CGameStage/CItemBoxOwner 另有同號 C→S 95 變體）'),
        97: ('Chat_SecondaryTab', '第二聊天分頁訊息（str msg，sub_4AD598）'),
        107: ('Game_BombPlace', '對局放置/踢丟水球請求（sub_4E8AEF ← sub_4E9399 200ms flush；u8 slot, u32 bombId, u8 row(≤12), u8 col(≤14), u8 bombType, u8 flags(low4=power, 0x80=pierce 穿透, 0x40=遙控/特殊球, 0x20=拳套丟球)；若 0x20 加 u8 row2,u8 col2,u8 moveVal,u16 extra10 → 9B/14B；普通放置已本地預測(bombKey=-1)，踢丟未執行；伺服器核對發送者鄰近格(Chebyshev≤1)、非硬牆/箱/同格活球、0x20 須持拳套且擁有該活球，依 Attr/BomberAttr + 已拾取道具校驗同場水球上限並以權威火力覆寫 low4，指派 bombKey 後對全員廣播 S→C 138）'),
        108: ('Game_SlotEvent10', '對局槽位事件佇列（sub_4E8DC1 ← sub_4E9399：u8 slot|a<<4, u16 b, 4×u8, u16 c → 9B）'),
        109: ('Game_BombHitOrStuck', '水球中飛鏢提前引爆或撞牆卡住上報（CGOBomb::sub_443339 / 發鏢預測：u16 bombKey, u8 row, u8 col, u16 delayMs(毫秒，0=立即引爆；飛鏢預測送 2*(100-lag) 或 1200*distPx/1000 - 2*lag) → 6B；立即發送 sub_57B757；delay==0 時伺服器對全員回 S→C 137 kind=1）'),
        110: ('Game_PushGroundObject', '推地面可動物件請求（sub_4E8D41 ← sub_4E88BC 同一狀態連續 >5 幀防抖：6×u8=[objKey,fromRow,fromCol,toRow,toCol,slot]；發送端未本地執行；伺服器核對玩家緊鄰起點、每箱 ≥0.15s 冷卻、objKey 與目標可走/無玩家佔格後，對含發送者的全員廣播 S→C 140 原樣 6B）'),
        111: ('Game_ItemPickupRequest', '一般地面道具拾取請求（sub_4EF031 → sub_4E91BC 每槽 10 筆去重佇列 → sub_4E8BEA 每 200ms flush：u8 slot, u8 instId(=CGOItem+84=CItemSpotOwner 250 池索引 poolIdx 0..249), u8 typeId(=CGOItem+96, ItemAttr 索引) → 3B；客戶端未在本地套用效果，會重送直到收到 S→C 141）'),
        112: ('Game_BombKickTouch', '碰撞/踢水球接觸上報（sub_4E8C5B ← sub_4E9236 ← sub_4EF031：u8 slot, u8 row(this+49516), u8 col(this+49520) → 3B，每槽最多 10 筆去重佇列；sub_4E8C5B 先寫 -8=row 再寫 -4=col，row 在前，與 S→C 139 同序！伺服器須核對發送者存活未受困、具 Shoe 或 Superman、水球緊鄰且踢向下一格非實體阻擋，依 GAME_DIRS 0=L,1=U,2=R,3=D 預測停球格後對全員廣播 S→C 139 起點格）'),
        113: ('Game_PlayerAction', '對局角色狀態動作（非放水球！放水球是 C→S 107；亦非拾取道具！拾取是 C→S 111。表頭 u8 slot|act<<4, u16 px, u16 py：act=0 道具使用[C→S 尾段 u8 activeUsed,u8 typeId,u8 cashUsed,(u32 msgId if cashUsed>0)]：sub_44E498 先跑 sub_586205 再以 sub_57B757 立即送出；伺服器須【先驗證全部扣抵再一次扣】（active 對 active_type/count、cash 對 cash_items[typeId]），任一不足即整個丟棄，未付款不得授予飛鏢/遙控額度、解毒或 shield_pending；唯一例外是 Drill：123 已先扣→尾隨 act=0 只清 pre_deducted；act=1 坐騎被炸毀(sub_44AF53) +u32 tileVal,u32 tick；act=2 進水球受困(sub_44DA8F, anim 56) +u32 tileVal,u32 tick；act=3 脫離水球存活：自救針 sub_4F3C7B 送 [255, flag=1]、同隊碰撞救援 sub_4F3D22 由被困者送 [rescuerSlot, flag=0]；act=4 死亡噴裝上報：被困者被敵方碰撞或 >=200 tick 逾時(sub_4F3D22) 或 NPC/模式擊殺(sub_4EE839/sub_51A86B) 送 [killerSlot|255, u8 n, n×{u8 row, u8 col, u8 instId}](sub_586BC9 60% 噴出 f7==0 持有物, sub_4E1424 序列化)；act=5 批次傳送；act=6 勝利姿勢；act=8 移動 SetPos（0x80|slot，無尾段）；act=9 移動 SetPos+sub_4470E1（0x90|slot，尾段 3×u8 [a,b,(hi<<4)|lo]，共 8B）；act=10 護盾展開（0xA0|slot，無尾段，須先拾取 ItemShield 91 取得 shield_pending）；act=11 護盾擋下並消耗（0xB0|slot，無尾段，須 shield active；非移動鏡像）；act=12 情侶針(sub_44E8A1, ItemAttr f2=45→94，發送者須存活未受困、目標同隊且受困；表頭 px,py 是【目標】座標！尾段僅 [u8 targetSlot,u32 msgId]，現金字串另走 op22)；act=13 受困者脫困無尾段（其他端 S→C 144 act=13 呼叫 vft+204(v,0)）；act=14 造型針(sub_449AAA, f2=46→95..105，須受困且本地已 vtbl+204(self,1)) [sndIdx,flag]；act=15 復活幣特效(sub_44EB32, f2=47→106，【非自救！】須發送者存活【未受困】且 ::j[2002]==14 房間模式且有 anim==1 情侶隊友；[remaining≤1,itemType=106,v9,(u32 msgId,u8 localIdx,[str text 僅 localIdx!=255]) if v9>0])）'),
        120: ('Game_DartThrow', '對局發射飛鏢（sub_4E8CCC ← sub_4E8A2B：u8 0, u16 x, u16 y, u8 dirOrVal, u16 dist → 8B；發射端已本地建立 CGODart；伺服器核對存活未受困、結算中拒收及有效 Dart 使用額度後，轉 S→C 145 時排除發送者以免雙重飛鏢）'),
        123: ('Game_DrillBox', '對局鑽地機破箱請求（sub_44B65D：本地玩家 !sub_446157、+46304==0、vtbl+128!=0，依面向 dir=vtbl+168 經 sub_4E324F 取相鄰格；目標為 HP==1 FixedBox(vtbl+84==1) 或 MovableBox(sub_4E3C56) 時播音效 34 並立即 sub_57B757 送出 [u8 row, u8 col, u8 (slot<<4)|dir] → 3B；客戶端【不在本地破箱】，等待伺服器對【全員含發送者】回 S→C 154 sub_4ECD11 同 3B 才播 dir+35 鑽地動畫、減箱 HP／殘血播 sub_45DA62(anim 14)／破箱由 itemSeed 本地生寶；CGameStage 無 S→C 123 handler，嚴禁回 S→C 123；伺服器核對 slot nibble、dir<4、相鄰活箱、ItemDrill 118（含 act=0 pre_deduct 額度不重扣）後以 damage_box -1 HP 仲裁，破箱保留新生掉寶且不再發 142/151/181）'),
        125: ('Game_BoxBreakDiag', '對局箱子互動診斷上報（sub_4E8E54 佇列變體：4×u8；伺服器同房去重記錄，不與 S→C 125 Game_EnableRelayToPeer 混淆）'),
        126: ('Game_GhostContact', '未受困玩家接觸幽靈槽通知（sub_4F3D22 非受困分支 @0x4F3F4F，全 binary 唯一發送點：u8 ghostSlot(0..7)，索引 this_6[16095]+8+2500*ghostSlot 的 8 槽 "Game/Ghost" 池（S→C 156 sub_4ECDDB→sub_456811("Game/Ghost") 建立 / 157 sub_4ECEF0 設 anim=17 消散；佔用且 anim!=0&&!=17、非 33-tick 脫困無敵 sub_446BF6(+46164)、anim∉{1,2,26}、重疊面積 >=400px²）；【單向 C→S】CGameStage::sub_4F672F 無 S→C 126，無 255 揮空、無 targetSlot、不扣針；本地端有坐騎(vtbl+252!=0)則 vtbl+200(sub_44DA8F) 並送 113 act=2 進水球，無坐騎則直接 sub_4EACF6+sub_586BC9 噴裝並送 113 act=4 [killer=255,...] 立即死亡；救人/戳殺由被困者送 113 act=3/4）'),
        134: ('Game_SlotEvent9', '對局槽位事件佇列（sub_4E8E54 ← sub_4E9399：u8 slot|a<<4, 5×u8, u16 b → 8B）'),
        138: ('Game_SlotPairBatch', '對局槽位成對事件批次（sub_4E9C99 ← sub_4E9D39 100ms flush：u8 slot, u8 count, count×{u8 a, u8 b} → 2+2n B）'),
        129: ('Game_BonusAck', '回覆 S→C 166 mode==1 獎勵/加分結算初始化完成（sub_4F588D：u8=1）'),
        130: ('Game_StageChangeAck', '回覆 S→C 166 mode 2..5 小回合/模式切換初始化完成（sub_4F574C：u8=1）'),
        131: ('Game_TrapSyncList', '對局陷阱/受困格點批次同步（sub_4F1525 / sub_4F17A1：u8 n, n×{u8 slot, u8 y, u8 x}）'),
        136: ('Game_MapAction', '地圖腳本/元件動作同步（u16 actionType, raw[20]，sub_578D03 → CSendPacket::sub_695710 固定 20B）'),
        137: ('Game_ObjDestroy', '遊戲腳本物件銷毀通知（u16 objId, u32 nParam，sub_579EE3；Destroyed object called destroy again 防重入）'),
        141: ('Game_ObjGridSync', '遊戲腳本物件格點同步（3×u8，sub_58585E）'),
        142: ('Game_CarriedItemScatter', '噴出一件持有道具至隨機空格（非拾取！綠惡魔 sub_587178 eff=12 / 生存變鬼 sub_50692C → sub_4ED954、刺蝟坐騎受擊 CGOHedgehog::sub_500BC9：本地 sub_586C9A 將一件 f7==0 持有池項目 owner 設 0x80000000，sub_4E154E 隨機挑非自身空格，經 sub_4E89B1 → sub_4E8A8A 送 [u8 slot, u8 instId(poolIdx), u8 row, u8 col]（row 在前！）→ 伺服器須於 greendevil_allow 時間窗內核對池持有權、以 col-major + Fisher-Yates 重排無效目標格後對全員廣播 S→C 181）'),
        143: ('Game_MacroChat', '對局快捷訊息/表情（sub_587967 ← sub_587EDD：str text(sub_449BE1 查表), u8 kind, u8 emoticon）'),
        145: ('Game_LoadReadyAck', '回覆 S→C 182 遊戲載入/開局確認（u8=1，sub_4EA141）'),
        146: ('PTimebombClient', '時間炸彈活動（C→S，u8 cmd...）'),
        147: ('Game_UdpTimeoutReport', 'UDP 對等節點逾時回報 HIWORD==1（u8 peerSlot, u32 elapsedMs, u8 udpMode，CUDPPeerMan::sub_57BEF6；本地未開中繼，伺服器須向雙方補 S→C 125）'),
        149: ('Game_UdpFallbackNotify', 'UDP 打洞逾時回退通知 HIWORD==0（u8 peerSlot，sub_57BEF6；客戶端已本地呼叫 sub_5ECBF0(peerSlot) 開啟向該 peer 的 8B 前綴 UDP 中繼，伺服器僅需對 peerSlot 補 S→C 125(senderSlot)）'),
        86: ('Room_ReadyOrStartReq', '非房長在準備室按主按鈕 0xDAC（sub_4DBB9B → sub_4D5B2F：u8 flag, u32 mapGroupCookie；CChattingStage::sub_4B2350 為單 u8 變體）'),
        93: ('Room_GameStart', '房長按「遊戲開始」按鈕 0xDAC（sub_4DBB9B → sub_4D5DB1 → sub_4DF2EC + u32 mapGroupCookie；經 sub_5D8174 節流發送，客戶端進入等待態 3 並停用按鈕；失敗回 S→C 112(code!=0)，成功回 S→C 109 + 113 載圖）'),
        96: ('Practice_StartOrSlotCfg', '練習模式準備室設定/開始（CPrepareStagePractice::sub_4D0627：u8 idx(按鈕 3600/3700 系列), u8 isRandom；僅在場 ≤2 人時發送）'),
        148: ('Game_SyncErrorReport', '對局狀態校驗失敗/不同步回報（sub_4EAB99：u8 slot(255=-1 自己), u32 uid(j[141+slot] 或自己 UID), u8 code；例如 S→C 138 kind>10 報 code=1、S→C 140 sub_4E7716 失敗報 code=2；與 S→C 148 擊殺面板完全不同）'),
        150: ('Room_GameStartAck', '準備室開局確認（空負載，CPrepareStage::sub_4D2D9E → sub_4D18B3）'),
        276: ('Sync_RequestFxstock', 'S→C 16 中 fxstock.ini 版本不符或缺檔時請求下發（空負載，sub_594353 → S→C 193）'),
        278: ('Sync_RequestStringtable', 'S→C 16 中 stringtable.ini 版本不符或缺檔時請求下發（空負載，sub_59449A → S→C 200）'),
        281: ('Sync_RequestPackagemap', 'S→C 16 中 packagemap.ini 版本不符或缺檔時請求下發（空負載，sub_5943FB → S→C 210）'),
        296: ('Lobby_InitPull296', '大廳進入時的無負載初始化拉取（CLobbyStage::sub_4A49D8）。'
              'CSendPacket(296) 後直接 sub_57B757，中間無任何 writer，故負載為空；不期待 S→C 回應，伺服器僅記錄。'),
        301: ('Lobby_ChannelInfoPull', '大廳頻道資訊拉取（CLobbyStage::sub_4C99DC，位於 sub_5CDBF2(1) 功能閘門之後）。'
              '同樣是 CSendPacket(301) 後直接 sub_57B757，負載為空；後續由客戶端本地的 LoadingChannelInfo 流程接手，伺服器僅記錄。'),
        320: ('Challenge265_Reply', '回覆 S→C 265（u32, str, u32，sub_4BB408）'),
        329: ('UserMarket_ExchangeLucci', '拍賣中心兌換 Lucci 遊戲幣（u8 type, u32 amount；CUserMarketStage::sub_573F64 彈出 CChangeLucciDlg 後 atol 送出）'),
        333: ('Challenge284_Reply', '回覆 S→C 284（u32，sub_4BAE58）'),
    },
    'S2C': {
        0: ('Stage_Virt180_Or_UDP0', '基底槽 +180 / UDP 遊戲同步 0'),
        1: ('Sync_multisvr', 'Stage B 資源同步：multisvr 伺服器群組清單（u8 hasUpdate + SmartStream，sub_5D7E8E）'),
        2: ('Sync_csysstr', 'Stage B 資源同步：csysstr 系統字串表（u8 hasUpdate + SmartStream，sub_5D00B9）/ UDP 登入同步'),
        4: ('Login_Result', '登入結果（sub_566E08：0=成功+帳號槽資料+台版 Feat(9) 尾段, 1=帳密錯誤, 2=重複登入, 3=未知失敗, 4=鎖定；成功迴圈內 v18=UID（sub_5D92B6，C→S 6 回傳）、v23≠0（sub_5D9300，任一為 0 會清空登入態）、v24=暱稱）'),
        5: ('Login_CheckIdResult', '註冊檢查帳號可用性（0=可用, 1=已存在, 2=檢查中錯誤）'),
        6: ('Login_RegisterIdResult', '註冊帳號結果（0=成功, 1=已存在, 2=註冊失敗）'),
        7: ('Server_RedirectResult', '導向結果（CSelectServerStage::sub_56C0C8 / CLobbyStage::sub_4C55BA）：u8 code（0=ErrCannotConnect, 2=PremiumRecommend, 4=ErrVersionMisMatch, 5=ErrServerNotActive, 11=ErrCheckingServer，其餘=成功）；成功續讀 u8 world, u32 ch, u32 ipLE(inet_aton 原始位元組), u16 port'),
        9: ('Channel_PingChallenge', '頻道/大廳挑戰心跳（u32 val，CStage::sub_4B8D42 → sub_5D06FA 回 C→S 8）'),
        10: ('Channel_ListPush', '主動下發頻道清單（CStage::sub_5D42CF：u8 hasUpdate；為 1 續讀 smartstream(channel2_%03d%s.ssd)，為 0 讀本地快取；隨後 sub_5D82C4）'),
        11: ('Login_WorldServerList', '世界/伺服器群組清單'),
        12: ('Channel_StatusList', '頻道模式/狀態陣列（CStage::sub_5D4139 / CSelectServerStage::sub_56AB92 → sub_5D4025：u16 count 須等於頻道數，count × u16 BE 取低 8 位元存入混淆欄位 +0xC014，由 sub_59DBD9 讀出。非「0=開放」！填 0 會使 sub_59DC29() 為假、破壞 8 人準備室 UI 並跳過 S→C 113 槽位迴圈。43..71=標準 8 人頻道(sub_59DC29，一般可進填 43)；44..70=房間詳細資訊只讀 3 槽(sub_59DC63)；50..65=需檢查段位限制(sub_56A20C → sub_56ADD6)；60/66/76=LB_Img 3；78=LB_Img 2；77、108、128 為特殊模式；CLoginStage 覆寫為註冊/提示）'),
        13: ('Lobby_StageSwitch11', 'CStage::sub_4BDBF5 op 13 → vtbl+192：CSelectServerStage::sub_56A9DA 在 *(this+5163)==2 時呼叫 CStage::sub_4B96B1（台版 Feat(22)=T 讀 u8 tabFlags → sub_5A5A92(j, v) → 切換 stage=11 CLobbyStage）；v=0 會清空 j[2009..2011]'),
        14: ('Stage_Virt200', 'Stage 虛擬槽 +200'),
        15: ('Stage_Common_15', '通用狀態封包 15'),
        16: ('Lobby_EnterInfo', '頻道驗證(C→S 6)後大廳資訊（CStage::sub_4BB82A；只填資料並設 j[1998]=14 大廳策略，【不切 Stage】！須接 S→C 13 才切 stage 11）：u8 w1, u8 w2, u32 a, u32 b, u32 fxstockVer, u32 stringtableVer, u32 packagemapVer, str channelName, [Feat(23)=F 台版無], u32 slotCount(≤12) × {u8 pageSlot(0..11), u32 uid, str nick}（sub_5935DC：固定 12×28B 陣列，28*pageSlot 無邊界檢查，超過 12 筆或 pageSlot≥12 會越界寫入；僅列同 (world, channel) 在線名單）'),
        17: ('Stage_Enter16', '切換至 stage 16（無負載，sub_4B96E5）'),
        19: ('Stage_Virt220', 'Stage 虛擬槽 +220'),
        20: ('Ranking_TopN', 'Top-10 排行榜（sub_4B9D2B：u8 n × {u32 score, u16 id}；僅 i<10 寫入 sub_49F113；隨 stage 10 C→S 40 以真實 profile EXP 排序下發；注意與 C→S 20 密語不同）'),
        21: ('Chat_Broadcast', '聊天/系統廣播（sub_4B070C：str from；若 from 以 "//" 開頭再讀 str msg；u8 colorFlag≠0 為金黃公告）'),
        22: ('Stage_Virt212', 'Stage 虛擬槽 +212'),
        24: ('Chat_WhisperNotify', '密語通知/不在同頻道（u8 code, str nick，sub_4AE106；NotInSameChannel）'),
        25: ('Room_InviteNotify', '房間邀請/邀請房已解散通知（ReceiveInvite / RoomDestroyed / ReceiveInviteExchange）'),
        27: ('Event_Notice', '活動公告（u8, str，sub_4AC9BE；eventGoldFlag / eventCoupon）'),
        32: ('Stage_Virt224', 'Stage 虛擬槽 +224'),
        33: ('Stage_Virt216', 'Stage 虛擬槽 +216'),
        34: ('Quest_Dialog_34', '任務/訊息對話框廣播（sub_46C2AD）'),
        48: ('ShopServer_Redirect', '商店伺服器導向（CStage::sub_4B9CED → sub_529E8D：u8 ok；若 ok 續讀 u8, u32, u32 ipLE, u16 port，失敗彈 CannotConnectToShopServer；非房間清單）'),
        50: ('Lobby_MapUnlockList', '大廳地圖/模式解鎖清單（CStage::sub_4A27CB：讀至封包結束，每筆 u32 id + 15×u8，對應 C→S 40 清空後重建）'),
        52: ('SelectServer_Ping', '選伺服器 Ping 回覆（u32）'),
        53: ('Sync_filterstr', 'Stage B 資源同步：filterstr 禁語過濾表（u8 hasUpdate + SmartStream，sub_5C8BE3）'),
        59: ('Login_Extra_59', '登入階段額外資訊（u8, str）'),
        60: ('Login_Extra_60', '登入階段額外資訊（u32, str）'),
        61: ('Login_Extra_61', '登入階段通知（無負載）'),
        70: ('PUserInfoResult', '玩家個人資訊查詢結果（CPacket 模板，~130 欄位）'),
        71: ('User_WhereIsResult', '玩家位置查詢結果（sub_4ACB63：u8 found；若 found!=0 續讀 str nick, '
                                  'u8 state, u32, str, i16 where, str）。【已修正】state 實際為 switch(v5) 的 '
                                  'case 1 / 10 / 11，非先前記載的 1..6：case 1 → "LoggedToLoginServer2"；'
                                  'case 11 → "LoggedToBnBShopServer2"；case 10 且 where==-1 → '
                                  '"UsingChannelWaitRoom"（在頻道等待室大廳）；case 10 且 where==-2 → '
                                  '"UsingGameNow"。where（i16，sub_697510）為 -1 表等待室大廳，其他值配合 '
                                  'state 10 表房間號。'),
        75: ('Channel_HashRequest', '要求客戶端回報本地 channel2 版本（CStage::sub_4B94A6：sub_5D9F0B 讀取玩家/會話資訊後自動送 C→S 9(u32 localHash)）'),
        76: ('Channel_ListReply', 'C→S 9 的回應（CStage::sub_4B945F：u32 hashEcho 必須等於 sub_5D3C81() 收包當下值（+48140 僅在 sub_5D3BFC 重算，S→C 10 寫檔不改它，故應原樣 echo C→S 9 的值），相符才呼叫 sub_5D42CF 讀 u8 hasUpdate [+ smartstream] 並 sub_5D82C4）'),
        78: ('Lobby_UserList', '頻道在線玩家名單（sub_5935DC：u32 count(≤12) × {u8 pageSlot(0..11), u32 uid, str nick}；回應 C→S 80 自 startUserIdx 起最多 12 人及 C→S 78 離房回大廳；與 S→C 16 尾段共用格式；固定 12×28B 陣列，count>12 或 pageSlot≥12 會越界寫入；僅同 (world, channel)）'),
        79: ('Room_CreateResult', '建立房間結果（CLobbyStage::sub_4C3F09：u8 code；0=成功→CNormalLobbyStrategy::sub_4CCE53 讀 u16 roomNo（非 chief_slot！索引 180B 房間表）, u32 roomId, u8 mode, u8 f2002, u8 f2014 並切 stage=12；93+102+104 須延後至下一批發送；1..8 錯誤無額外負載：SameRoomExist/NoEmptySlot/CantCreateRoom/NoAuthority/InvalidGradeCreate/InvalidLucciCreate/DontHaveTMItemCreate）'),
        80: ('Room_JoinResult', '加入房間結果（CLobbyStage::sub_4C77C2：u8 code；0=成功→切 stage=12，無額外負載，93+102+104 須延後至下一批；1=WrongPassword, 2=CantJoinRoom(已滿/已開局/跨頻道房間或頻道額滿), 其他=InvalidGrade / InvalidLucci 等；op67 快速進房失敗亦回 S→C 80，不可誤用 roomId 回退匹配同房號的他頻道房間）'),
        81: ('Room_EnterCheckResult', '進房裝備/等級檢查結果（u8 code；0 成功切 stage=12；DontHaveTMItemJoin / InvalidGachapon / InvalidLucci / InvalidGrade）'),
        82: ('Lobby_RoomUpsert', '大廳房間目錄新增/完整更新（CLobbyStage::sub_4C1E57 → sub_4C1B1B：u16 roomNo, u32 roomId, str title, u8 hasPassword, u8 f20, u8 started, u16 mapId, u8 mode, u8 f2002, u8 curPlayers, u32 mapGroup, u8 fTail；僅 stage 11 處理，stage 10 會丟棄！C→S 64 分頁每頁 50 房 [start, start+50)，僅同 (world, channel)）'),
        85: ('Lobby_RoomMaskedUpdate', '大廳房間遮罩更新（CLobbyStage::sub_4C3ED0 → sub_4C32E4：u16 roomNo, u32 roomId, u8 mask；嚴格依 01(started:u8)→02(mapId:u16,mapGroup:u32)→04(mode:u8)→08(f2002:u8)→20(hasPwd:u8)→10(title:str)→40(f39:u8)→80(title:str,hasPwd:u8,curPlayers:u8,zero:u8) 順序讀取）'),
        86: ('Lobby_RoomRemove', '大廳房間移除（sub_4C2722 → sub_4C20E9：u16 roomNo, u32 roomId；roomId 相符才清空目錄 inUse 旗標；注意與 C→S 86 準備室按鈕不同）'),
        83: ('Room_DetailInfoResult', '房間詳細資訊彈窗（CLobbyStage::sub_4C3DEB → CNormalLobbyStrategy::sub_4CD139：u8 ok，0=NotValidRoomInfo；1 → N×{u8 present [+ u8 slot, str nick, u16, u8, u8]} + u32，其中 N = sub_59DC63() ? 3 : 8，即頻道模式 44..70 為 3 槽，其餘（如 43/71）為 8 槽）'),
        88: ('Room_SetTeamColorResult', '準備室換隊/服裝色的結果（sub_4C4B28，CLobbyStage；C→S 88 的回應）：u8 code，0=無事，1=成功，2/3/4/6/7 為失敗原因（對應字串 NoEmptySlot / DontHaveTMItemCreate / CantCreateRoom 等，走 sub_5CFDA3 彈窗）。整支沒有第二次 reader，故負載恰為 1 byte。'),
        93: ('Room_InfoChanged', '準備室房名/密碼/模式變更（CPrepareStage::sub_4DA6E0 → sub_4D6BC2：str title, str pwd, u8 mode, u8 f2002；RoomInfoChanged）'),
        102: ('Session_SlotFullState', '槽位成員完整狀態（CSlotStage::sub_4B89E4 = CSetPlayerOnPreparePacket；CChatStage 覆寫為好友名單 Buddy_List；CLobbyStage 覆寫 vtbl+328）'),
        103: ('Session_MemberDelta', '成員進出/更新（CPrepareStage::sub_4D4154 ← CSessionStage::sub_4B789B 讀 i8 slot(<0 離開), u32 uid, u8 banFlag，再讀 u16, u8 slot|0x80；CChatStage 覆寫為好友狀態更新 Buddy_Update）'),
        104: ('Room_MemberFlags', '準備室槽位旗標（CPrepareStage::sub_4D9D08：i8 slot, raw[3] bitfield(ready/team/char/color), u8 chief）'),
        105: ('Room_TeamColorResult', '回覆 C→S 88（CPrepareStage::sub_4D4434：u8 (slot<<4)|color, u8 chief, u8 (slot2<<4)|color2，高 4 位元 15=無第二槽）'),
        106: ('Room_SlotCharResult', '回覆 C→S 89（CPrepareStage::sub_4D35DA：u8 slot, u8 charOrTeam, u8 extra）'),
        107: ('Room_ReadyResult', '回覆 C→S 90（CPrepareStage::sub_4D2888：u8 (slot<<4)|ready，清除等待態 2）'),
        110: ('Room_BanVotePrompt', '彈出強制退場投票（u32, str，sub_4D54B1；BanAgree）'),
        111: ('Room_BanVoteResult', '強制退場投票結果（u8 code，sub_4DCA51；SendBanMsg / ProcessBanMsg / BanUser / CannotBan / BanReflect）'),
        109: ('Room_MapInfo', '準備室目前地圖/地圖群組（CPrepareStage::sub_4D27E4：u16 mapId, u32 mapGroup；更新 j+96 / i_4 並依等待態恢復房長按鈕）'),
        112: ('Room_GameStartFail', '開局請求(C→S 93；非房長按開始亦回 code=2)結果（CPrepareStage::sub_4D9F26：若等待態==3 先清為 0；u8 code：0=通過並保持按鈕停用；失敗→sub_4D47D5 彈出對應原因並重新啟用按鈕：1=CantDecideMap(無有效地圖), 2=AllMustReady(非房長或有人未 Ready), 3=SmallPlayerNo(人數不足), 4=SmallMapPlayer(地圖人數上限不足), 5=SmallTeamNo(全員同隊/單隊), 6=TeamDoesntMatch(隊伍分配不符地圖隊數), 7=PremiumOnly；地圖 header raw[2]==1 為 FFA，effective_team(slot)=slot，隊制圖則取隊色 &0x1F）'),
        113: ('Game_LoadMap', '準備室→遊戲載入地圖（CPrepareStage::sub_4D9F8A：若 sub_59DC29()（頻道模式 43..71）先讀 8 槽 {u8 empty；!=0 僅 raw[3]；==0 讀 u32 uid + CUser(sub_4A42E8) + raw[3] + u8 + [Feat15: str,u32] + CSlotAccessoryPacket}；接著讀 u32 itemSeed(j[1746]，CItemBoxOwner LCG 種子 sub_58605B/585B7F 預分配破箱道具), u16 mapId, str mapName（須為 sub_4E7DCE(dword_96EB1C, mapId) 前綴：Fx.idx 中 Map/ 條目去掉 "Map/"，如 mapId=298 → "Village00"，否則彈 InvalidMapReturnToLobby 回 stage 11）, u32 mapGroup(sub_4DD5CF()==1 → j[2040]), u8 f2002(::j[2002] 房間模式旗標，來自建房 op75，==14 才允許 act=15 復活幣；非 .i16 w[2]), u8 f2041, u8 n, n×{u8 slot, u8 spawnIdx(f561=sub_4D1F8F→sub_4F5263 索引 map+128+8*spawnIdx 出生點，4 出生點圖槽位 4..7 必須 slot%nspawn < nspawn), u8 charId(f489=sub_4D1F55，索引 BomberAttr 408*charId), u8 team(f525=sub_4D1F72→CGOBomber+92，決定 sub_4F3D22 同隊救人 vs 敵隊戳破), u8 discarded, u32 val(>=0 才對玩家呼叫 sub_4A43EF)}；隨後檢查 sub_4D2A35(k)=1 對 k=0..7 全成立（佔用槽 charId!=-1、空槽 charId==-1），再讀 u8 hasEsfn [+ smartstream(esfn.ssd → sub_5CA65A)]，成功切 stage 13 CGameStage）'),
        114: ('Room_NoticeString', '準備室提示字串（sub_4D56AA：str，超過 22 bytes 截斷至 21，寫入 j+99）'),
        115: ('Room_SlotExtraState', '準備室槽位額外狀態（sub_4D2190：u8 slot, u8, u8, u8, u16, u8）'),
        135: ('Game_RoundStart', '回合開始與 UDP 中繼/Peer 表（CGameStage::sub_4F2065：u32 clockSeed(CGameClock+20 @ map+209188，非掉寶種子), u32 localSlot, u32 timer1Sec, u32 timer2Sec, u32 f16188, u8 flag, u32 relayIpLE(經 htonl 後為 in_addr，同 S→C 7 位元組序), u16 relayPort, u8 udpMode, 固定 10×{u8 present [+ 3×{u32 ipNet(直接傳 sub_693B50，不再 htonl，即網路位元組序 u32), u16 port}]}；生成 CGOStartGlyph START 動畫、重設 UDP 序號表為 255）'),
        136: ('Game_PlayerLoadDone', '標記槽位完成載入（sub_4EA206：u8 slot → this[16024+slot]=1）'),
        157: ('Game_GhostSlotEnd', '對局幽靈槽消散/玩家離局（舊誤名 Game_PlayerDisconnect；sub_4ECEF0：u8 ghostSlot → 取 this_6[16095]+8+2500*ghostSlot，若 active(+8)!=0：vtbl+88(ghost, 17) 設消散動畫、播音效事件 35；若 !sub_4567CE(ghost)（非無主本地幽靈）則依 ghost+104(ownerSlot) 清 UDP peer 映射 this+3*ownerSlot+16058=-1；伺服器於對局中玩家離房/斷線時對其 slot 下發）'),
        158: ('Game_PlayerDeath', '角色真正死亡/變幽靈（CGameStage::sub_4F13F5 → sub_4E0C44 → CGOBomber::sub_44A253：u8 slot；全程式唯一將 player+50416 設為 1 死亡旗標之路徑！設 anim 43、計算幽靈復活需求 sub_5857C6/(rand()%2+2)、sub_444A39(p,1) 停用碰撞，並在生存模式 dword_929D68!=0 時觸發 RebirthToGhost UI 事件；一般戳破水球流程為先收 S→C 144 act=4 噴裝/記擊殺，再收 158 真正死亡）'),
        116: ('Room_ChiefAbuseWarning', '濫用房主權限警告（u8, u16；BanChiefWarning / BanChiefOddSlotWarning / BanChiefNoPlay）'),
        117: ('Room_KickNoChief', '無房主導致離開房間（無負載；兩個 stage 各有自己的 handler，'
                               '兩者都不讀任何封包欄位，都只用 sub_5CFDA3 彈出字串 BanCauseNoChief）：'
                               'CChattingStage 的 n117==117 → sub_4B3B1F，'
                               'CPrepareStage 的 sub_4DCF07 在 n124==117 時呼叫 sub_4D620D（call 位址 0x4DD034）。'),
        118: ('Ladder_MatchWait', '天梯配對等待（無負載）。【已修正】原以 sub_4D62E7 作為 handler 不正確：'
                                '該函式不讀取任何封包欄位（無 sub_6974B0/697510/697580/698270），而是收到後執行的'
                                '本地 UI 反應——設定狀態 *(this+1988)=7 並顯示畫面字串 "LadderWait"。'
                                '字串本身佐證了語意，但真正的 S→C 118 接收點尚未定位。'),
        119: ('Ladder_MatchCancel', '天梯配對取消（無負載，sub_4D639F；LadderCancel）'),
        120: ('Event_BonusRates', '活動倍率通知（u8，sub_4AA868；eventExpUp / eventNiceLucciUp / ImperialLoseBonus / ImperialUpgradeRoom）'),
        124: ('Room_StartCheckFail', '開局檢查失敗（u8 code，sub_4D645F；InvalidTMItem / InvalidGachapon / InvalidLucci / InvalidGrade）'),
        125: ('Game_EnableRelayToPeer', '開啟對指定槽位的伺服器 UDP 中繼（僅 CGameStage::sub_4F672F case 125：u8 peerSlot → sub_5ECBF0(time, peerSlot)；relayIp!=0 時設 CUDPPeer+76=1，之後 sub_5EC374 改送 [u32BE myUid][u32BE peerUid][raw inner] 至中繼端點）'),
        137: ('Game_BombBatchUpdate', '水球批次引爆/屬性更新（sub_4EC8CB：u8 n, n×{u16 bombKey(sub_4E0EC2 比對 bomb+112), u8 kind, [if kind==0: u32 val]}；kind==1 立即引爆 sub_442387(bomb,-1)，kind==0 走 sub_4E6AB4 破磚/連鎖）'),
        138: ('Game_BombPlaceAck', '權威水球放置/綁定回應（sub_4EC331：u8 kind(0..7=玩家槽位,8=CBombOwner,9=NotBomber,>10 回報 C→S 148 code=1), u32 bombId, u32 t0, u32 t1(vtbl+64 目前為 no-op), u8 row(≤12), u8 col(≤14), u8 bombType, u8 flags(low4=power,b7,b6=使用Bomb/Bomb貼圖,b5=後接3×u8), [if b5: u8 row2,u8 col2,u8 moveVal], u16 bombKey(v13[1]), u16 extra10(v13[10]), u8 sub(v13[11]), [if sub==1|2: u8 subVal] → 22B + 3B(b5) + 1B(sub)；自己收到 isLocal==0 時把預測水球綁上 bombKey）'),
        139: ('Game_BombKickThrow', '踢球/丟球權威同步（sub_4EC6AE：u8 slot|(act<<4), u16 bombKey, u8 row, u8 col → 5B；act 0..3 為踢球方向 sub_4425CF 並播放踢球動作，act>=4 為丟球/拳套 sub_442542(...,act-4)）'),
        140: ('Game_PushGroundObjectAck', '推地面物件權威移動（sub_4EC806：6×u8 → sub_4E7716 移動地面物件並清理舊格點；必須含發送者，因 C→S 110 發送端未本地執行；失敗回報 C→S 148(slot, code=2)）'),
        141: ('Game_ItemPickedUp', '道具拾取權威確認（回應 C→S 111，對全員廣播；sub_4ECAAA → sub_5879E3 / sub_587F30 / sub_587178：u8 slot, u8 instId(poolIdx), u8 typeId(ItemAttr 244B 索引)；當 f1==0 且 CItemAttr f2(類別)∈{97 Treasure,99 Lucci} 時 sub_5879E3 再讀 2B (multiplier, pcroomFlag)（一般 Lucci 必須補 (1,0)，補 (0,0) 會使 sub_447E6C 金額乘 0！f2=98 Alphabet 不讀尾 2B）；長度不符回報 desync code=3；拾取者清除 111 佇列並套用能力，其他端移除同 instId 地面 CGOItem 並鏡像該玩家數值）'),
        142: ('Game_TileBreak', '破壞指定格點方塊（sub_4EB01C：u8 slot, u8 row, u8 col → 3B；清除 map+76676+4*(row+15*col) 方塊，為空回報 desync code=4；普通爆炸破磚由客戶端本地確定性模擬）'),
        144: ('Game_PlayerActionBroadcast', '對局角色動作廣播（sub_4F267E：u8 slot|act<<4, u16 px, u16 py + act 分支。act=1/2/6/7/8/10/11/13 無尾段（act=1 sub_44AF53 不讀 reader；act=8 SetPos+vft+156/176、act=10 sub_448372 護盾展開、act=11 sub_4483E9 護盾擋下消耗、act=13 vft+204(v,0) 脫困皆 0B 尾段）；act=9 讀 3×u8 [b0,b1,b2] → SetPos + sub_4470E1(v, b2>>4, b2&0xF, b0, b1)；act=0 讀 3B；act=3 讀 u8 flag → vftable+204(p,flag)=sub_44A18B 脫困存活（flag!=0 給 33 tick 無敵）；act=4 讀 [killerSlot, u8 n, n×{u8 row,u8 col,u8 instId}]：記 killer 擊殺 sub_4F18E1(killer,5)、對每筆呼叫 sub_4E2234 從死者位置噴出地面道具、播音效 28、sub_4EB218 通知元件（仍須再接 S→C 158 才會設死亡旗標）；act=12 全員讀 u8 targetSlot → 對【target】呼叫 vtbl+204(target,1) 並在 sender 上生成 CGOCoupleNiddleEffect，僅 slot 本人(sub_446195) 再讀 u32 msgId；act=15 全員播 CGORescueCoinEffect 讀 0B，僅本人再讀 u8 hasVal [+u32 msgId if hasVal!=0]）'),
        145: ('Game_DartSpawn', '飛鏢生成/狀態（sub_4EA9CC：u8 flag；flag==1 為 1B 控制(如開局前 reset)；flag==0 後接 u16 x,u16 y,u8 a,u16 b 共 8B 建立 CGODart，對應 C→S 120，排除發送者）'),
        146: ('Game_MapObjectState', '對局地圖物件狀態（sub_4EEB75：u8 slot|flags(b6,b7), u8 row, u8 col → sub_45E46C）'),
        151: ('Game_ItemBatchDrop', '道具批次掉落表（sub_4F24A6：u16 a, u16 b, u8 groups；每組 u8 cellCnt, u16 attrKey；若 cellCnt>0 每格 {u8 instId, u8 col, u8 row}（col 在前！））'),
        154: ('Game_DrillBoxAck', '鑽地機破箱權威回應（CGameStage::sub_4F672F case 154 → sub_4ECD11：u8 row, u8 col, u8 (slot<<4)|dir → 3B；回應 C→S 123 sub_44B65D 並對【全員含發送者】廣播：sub_4462EB 檢查格點→FixedBox vtbl+84≥1 播 sub_45DA62 殘血/破箱動畫並由 itemSeed 本地生寶、MovableBox 重錨 (40*col,40*row+39)+sub_45DB25、對 player(slot) 播 vtbl+88(dir+35) 鑽地動畫；CGameStage 無 S→C 123 handler，切勿回 123；亦不再發 142/151/181）'),
        156: ('Game_GhostSlotSync', '對局幽靈池槽位建立/同步（舊誤名 Game_TeamFlagSync；sub_4ECDDB：u8 ghostSlot(0..7), i8 slotFlags(low4=ownerSlot, bit7=1 表示需生成)，bit7=1 時再讀 u8 row, u8 col（row 在前！px=40*col, py=40*row+39）→ 2B/4B；寫 this+64232+12*ownerSlot=ghostSlot，bit7=1 時呼叫 sub_456811 載入 "Game/Ghost" 於 this_6[16095]+8+2500*ghostSlot，否則僅更新 +104=ownerSlot 與 +92=v12）'),
        165: ('Game_PlayerWarp', '對局角色座標強制同步（sub_4EAC12：u8 slot, u16 x, u16 y → 5B）'),
        167: ('Game_BonusSlots', '對局獎勵槽位通知（sub_4EE4DF：u32 val, u8 n, n×u8 slots）'),
        170: ('Game_ObjectSpawn12', '生成地面物件實例（sub_4EAA9C：u8 typeId, u8 instId, u32 a, u32 b, u8 x, u8 y → 12B）'),
        173: ('Game_DropTable', '對局道具掉落機率表（sub_4EE764：u32 a, u32 b, u8 dropRate, u8 n, n×{u8 typeId, u8 weightCnt} → 100 格掉落池 sub_4EB37A / sub_585FF0）'),
        174: ('Game_TimerOrCounter16', '對局 16 位元計時/計數（sub_4EA592：u16 val → 2B）'),
        180: ('Game_ItemSpawnAtCell', '指定格點生成道具（sub_4EAC86 → sub_4E2338：u8 instId(poolIdx), u8 typeId, u8 row, u8 col → 4B；row 在 col 前）'),
        181: ('Game_CarriedItemScatterSpawn', '持有道具噴出落地（C→S 142 的廣播回應，非拾取！sub_4EEC85 → sub_4E2234：u8 slot, u8 instId(poolIdx 0..249), u8 row(≤12), u8 col(≤14) → 4B；sub_58575B 將池項目設 active=1, owner=0x80000000，sub_458500 從 player(slot) 目前像素位置拋向 (40*col, 40*row+39)，typeId 由池內 +8 查得 sub_585731；不可對普通破箱掉落發送，破箱掉落已由 itemSeed 在本地 sub_458500 生成）'),
        148: ('Game_KillResultPanel', '對局擊殺/結算資訊面板（CGameStage vtbl+344 = sub_4F2F8B；欄位已逐項核實，見 verified_layout。絕非 C→S 148 的鏡像）'),
        149: ('Game_ComponentDispatch', '對局元件事件轉發（sub_4EB0BB：u16 componentId，比對元件 vtbl+104，命中則將剩餘 reader 交給元件 vtbl+100 解析，長度依元件而異）'),
        153: ('Game_RoundSettle', '回合結算並回準備室（CGameStage::sub_4F2D1A：u8 resultKind(==3 切 stage 19 結算畫面；!=3 直接切 stage 12), u8 f93, 最多 3×{u8 empty [if empty!=0: raw[3] slotBits]}；不可與切 stage 12 後的準備室同步同批；下一批須完整重建 8 槽：93 → 102(全部佔用槽) → 104(全部佔用槽) → 103(全部空槽) → 104(房長) → 109(map,group)；並於回合結算更新 profile（勝 wins+1/exp+100/lucci+50*max(1,mult)/grade=max(grade,1+exp//1000)，敗 losses+1/exp+20）且下一局重抽 itemSeed）'),
        166: ('Game_SubRoundTransition', '小回合結算/獎勵/模式切換（sub_4F59E4：u8 mode, u32 stateSeed(寫入 this+64032)；mode==0 無尾段；mode==1 加 u16 id + raw[8] 並回 C→S 129(u8=1)；mode 2..5 加 u16 id + u8 subMode(sub_4F574C 內讀) 並回 C→S 130(u8=1)）'),
        171: ('Game_ComponentState6', '對局元件 6 位元組狀態（sub_4EC561：6×u8）'),
        182: ('Game_LoadReadyReq', '遊戲載入/開局確認請求（空負載，CGameStage::sub_4F672F → 客戶端回 C→S 145 u8=1；僅 stage 13 CGameStage 處理，不可與 S→C 113 同 TCP 讀取批次發送，須等 C→S 14 或短延遲後單獨發送）'),
        183: ('PTimebombServer', '時間炸彈活動（S→C 模板封包：u32 type, [u32 val]）'),
        185: ('Stage_Virt296', 'Stage 虛擬槽 +296'),
        189: ('Sync_fxdynimginfo', 'Stage B 資源同步：fxdynimginfo.ssd 動態圖片資源（u8 hasUpdate；TW 無此檔故為 0）'),
        190: ('Game_BadNetworkDialog', '對局網路異常提示並離開（CGameStage::sub_4F054D：無負載，彈 BadNetwork → sub_4EAFC2）'),
        191: ('AntiHack_Kick', '外掛偵測斷線通知（u8 slot，大廳 sub_4AD3CA / 對局 sub_4F0621 皆讀單一 u8 slot 查 j[153+slot] 玩家名，記錄 BannedByHack2 / BannedByHack 並彈窗回大廳）'),
        193: ('Sync_Fxstock', '下發 fxstock.ini 商城道具表（CStage::sub_4B95B0 → sub_593FF6：直接為 smartstream，無 hasUpdate byte；內層 u16 count × ShopItem，0=空表）'),
        200: ('Sync_Stringtable', '下發 stringtable.ini 道具說明表（CStage::sub_4B95F7 → sub_594136：直接為 smartstream，無 hasUpdate byte；內層 u16 n × {u32 id, str text}；CShopStageNew 另有不同 op 200）'),
        210: ('Sync_Packagemap', '下發 packagemap.ini 地圖套裝表（CStage::sub_4B966A → sub_59426D：直接為 smartstream，無 hasUpdate byte；內層 u16 n × 4×u32）'),
        198: ('Couple_Shop_198', '情侶/商城對話框廣播'),
        213: ('Stage_Virt240', 'Stage 虛擬槽 +240'),
        220: ('GuildBasket_220', '公會/彩蛋籃對話框廣播（sub_5447F0）'),
        231: ('Room_PasswordChangeResult', '房間密碼變更結果（u8 code，sub_4D3FD6；PwdChangedSuccess / PwdChangeFailed）'),
        232: ('Stage_Virt248', 'Stage 虛擬槽 +248'),
        246: ('MyPage_246', '個人資訊窗廣播（sub_5E369D）'),
        257: ('UserMarket_Dialog_257', '拍賣中心對話框廣播'),
        260: ('Stage_Virt300', 'Stage 虛擬槽 +300（u8）'),
        265: ('Challenge_265', '伺服器挑戰（u32, str, u32 → 客戶端自動回 C→S 320）'),
        268: ('Packet_268_CountedU32Triples', '計數型三元組封包（u8 count，count×{u32,u32,u32}，sub_4B9E20 → sub_5832DB）'),
        278: ('UserMarket_ItemExpiredNotice', '拍賣物品到期通知（CLobbyStage::sub_4C5863：str accountOrNick, u32, u32…；UMItemExpired1 / UMItemExpired2；CShopStageNew/CUserMarketStage::sub_539A17；注意 stringtable 下發是 S→C 200，非 278）'),
        281: ('Empty_Notify_281', '空通知（sub_4B8F3F）'),
        284: ('Challenge_284', '伺服器挑戰（無負載 → 客戶端自動回 C→S 333）'),
        289: ('Region32_Only_289', '僅 Feat(32) 啟用（TW 關閉）'),
    }
}


def clean_conds(conds):
    """Strip the negation wrapper from an extractor condition WITHOUT losing the negation.

    s2c_extractor labels the false edge of every branch as `!(<pred>)` and the true edge as
    `<pred>`, so 4,061 of the 4,667 raw conditions are negated. This used to do `c[1:-1]`,
    which drops `!` and the closing paren but keeps the opening one, turning
    `!(f#2(u8)<=0)` into `(f#2(u8)<=0)` -- an unbalanced string whose remaining operator is
    the *inverse* of the branch it describes. `render_spec.py` printed it verbatim and
    `bnb_inspect._eval_cond` matched the bare `<=` in it, so a field gated by `field>0` was
    skipped whenever the field was 0. Keep the negation and mark it, rather than dropping it:
    `!` is information, and `not(expr)` is still parseable by the existing evaluator.
    """
    out = []
    for c in conds or []:
        if not isinstance(c, str):
            continue
        if c.startswith('!') and len(c) > 1:
            inner = c[1:]
            if inner.startswith('(') and inner.endswith(')'):
                inner = inner[1:-1]
            c = f'not({inner})'
        if 'f#' in c or c.startswith('Feat(') or c.startswith('Region(') or 'LOOP' in c:
            out.append(c)
    return list(dict.fromkeys(out))


def _containing_loops(fa, pc):
    nl = natural_loops(fa)
    ld = nl['leader'].get(pc)
    if ld is None:
        return []
    found = [(len(body), hdr, body) for (bpc, hdr), body in nl['backedges'].items() if ld in body]
    # Outermost (largest block set) first; deterministic tie-break by header address.
    found.sort(key=lambda x: (-x[0], x[1]))
    return found


def extract_c2s_layout(p):
    """Turn raw event/write trace into compact field list with dominator-verified loop markers.

    Loop begin/end markers bracket the actual natural-loop basic blocks (so pre-loop
    headers and post-loop tails stay outside), and per-(pc,name,args) dedup collapses
    branch reconvergence at shared epilogues without inventing false loops.
    """
    evs = p.get('events') or []
    fields = []
    loop_stack = []  # [{'fa': fa, 'header': hdr, 'body': frozenset(leaders)}]
    fa_stack = []
    seen_exact = set()
    seen_in_loop = set()
    for ev in evs:
        pc, name, args = ev[0], ev[1], (ev[2] if len(ev) > 2 else [])
        conds = clean_conds(ev[3] if len(ev) > 3 else [])
        if name.startswith('SEND') or 'queueSend' in name or name.startswith('send_'):
            break
        if not (name.startswith('w_') or name.startswith('at_')):
            continue
        sargs = tuple(str(a) for a in args)
        if len(ev) > 4 and isinstance(ev[4], int):
            fa = ev[4]
        else:
            fobj = find_func(pc)
            fa = fobj['addr'] if fobj else None
        if fa is not None:
            if not fa_stack:
                fa_stack.append(fa)
            elif fa != fa_stack[-1]:
                if fa in fa_stack:
                    while fa_stack and fa_stack[-1] != fa:
                        popped = fa_stack.pop()
                        while loop_stack and loop_stack[-1]['fa'] == popped:
                            loop_stack.pop()
                            fields.append({'type': 'loop_end'})
                else:
                    fa_stack.append(fa)
            ld = natural_loops(fa)['leader'].get(pc)
            while loop_stack and loop_stack[-1]['fa'] == fa and ld not in loop_stack[-1]['body']:
                loop_stack.pop()
                fields.append({'type': 'loop_end'})
            open_hdrs = {x['header'] for x in loop_stack if x['fa'] == fa}
            for _sz, hdr, body in _containing_loops(fa, pc):
                if hdr not in open_hdrs:
                    loop_stack.append({'fa': fa, 'header': hdr, 'body': body})
                    fields.append({'type': 'loop_begin', 'target': f'{hdr:X}', 'conds': conds})
                    open_hdrs.add(hdr)
        if (pc, name, sargs) in seen_exact or (loop_stack and (pc, name) in seen_in_loop):
            continue
        seen_exact.add((pc, name, sargs))
        if loop_stack:
            seen_in_loop.add((pc, name))
        fields.append({'type': name, 'args': list(sargs), 'pc': f'0x{pc:X}', 'conds': conds})
    while loop_stack:
        loop_stack.pop()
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
            # `writes` only records *recognised* writer calls. A packet built entirely from
            # inline byte stores (sub_4E8BEA / sub_4E8C5B queue the payload into a caller-owned
            # buffer, then a helper sends it) has writes==[] while still being a real opcode.
            # Dropping those silently deleted C->S 111 from every rebuild even though
            # VERIFIED_LAYOUTS still cited 0x4E8BEA. Keep anything we can name or verify.
            if not p['sent'] and not p['writes'] and op not in NAMES['C2S']:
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

        UDP_C2S_NAMES = {
        0: ('GameUdp_MoveState0', 'CGameStage UDP 上行 0（sub_4E9554，總長 8B 含 u16 op）：u8(localSlot^peerByte(slot)), raw[4] packedState(LE), u8 seq(byte_96EDC4++)'),
        1: ('GameUdp_ActionSync1', 'CGameStage UDP 上行 1（sub_4E9554，總長 13B）：u8 localSlot, u8 slot, u8 peerByte(slot), u8 act, u16 x, u16 y, u8, u8, u8'),
        2: ('GameUdp_TileSync2', 'CGameStage UDP 上行 2（sub_4E8FDD，總長 9B）：u8 localSlot, u8((slot<<4)|(f4&0xF)), u8 f8, u16 x, u16 y'),
        3: ('GameUdp_MoveStateEx3', 'CGameStage UDP 上行 3（sub_4E9554，總長 26B）：u8 srcCheck, raw[4] packedState, raw[16], u8, u8, u8 seq'),
        4: ('GameUdp_MsgCache4', 'CGameStage UDP 上行 4（sub_57928D ≥50ms）：u8 localSlot, u16(obj+104)&0xFFFF + vtbl+136 虛擬編碼'),
    }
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
        name, desc = UDP_C2S_NAMES.get(op, (f'UDP_C2S_{op}', '遊戲 UDP 上行（Mode 0 plain BE）')) if proto == 'UDP' else NAMES['C2S'].get(op, (f'{proto}_C2S_{op}', ''))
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
    UDP_S2C_NAMES = {
        0: ('GameUdp_MoveState0', 'CGameStage UDP 0（sub_4ECF93，總長 8B 含 u16 op）：u8 srcCheck(localSlot^peerByte(slot)), raw[4] packedState(LE u32: slot|x<<4|y<<14|act<<24), u8 seq → sub_448A7C/sub_4449A5；CLoginStage 無此 op'),
        1: ('GameUdp_ActionSync1', 'CGameStage UDP 1（總長 13B）：u8 srcSlot(==sender localSlot), u8 slot, u8 peerByte(slot), u8 act, u16 x, u16 y, u8 f28, u8 f32, u8 f36'),
        2: ('GameUdp_TileSync2', 'CGameStage UDP 2（總長 9B）：u8 srcSlot, u8 slotNibble, u8 attr, u16 x, u16 y → sub_457A5B；注意 CLoginStage UDP 2（sub_565CC6）為登入階段 UDP 檢查'),
        3: ('GameUdp_MoveStateEx3', 'CGameStage UDP 3（總長 26B）：u8 srcCheck, raw[4] packedState, raw[16] extra(v3+48), u8 f64, u8 f68, u8 seq → sub_448D9A'),
        4: ('GameUdp_MsgCache4', 'CGameStage UDP 4（sub_57A288 → CGameMsgCache / sub_579EA0）：u8 senderSlot(==localSlot), u16 objId + vtbl+132 虛擬編解碼'),
    }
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
        name, desc = UDP_S2C_NAMES.get(op, (f'UDP_S2C_{op}', '遊戲 UDP 下行（Mode 0 plain BE）')) if proto == 'UDP' else NAMES['S2C'].get(op, (f'{proto}_S2C_{op}', ''))
        entry = {
            'proto': proto, 'name': name, 'desc': desc,
            'stages': sorted(stage_cov.get((proto, op), set())),
            'variants': sorted(variants.values(), key=lambda v: -len(v['fields']))
        }
        ops[op]['s2c'].append(entry)

    # Empty-payload S2C opcodes (handled in switches but read 0 fields, or comparison-chain
    # UDP dispatchers like CGameStage::sub_4ECF93 that switch_resolver maps to a shared tail).
    for (proto, op), stgs in sorted(stage_cov.items()):
        if not any(e['proto'] == proto for e in ops[op]['s2c']):
            if proto == 'UDP':
                name, desc = UDP_S2C_NAMES.get(op, (f'UDP_S2C_{op}', f'UDP 下行（stage={"/".join(sorted(stgs))}）'))
            else:
                name, desc = NAMES['S2C'].get(op, (f'TCP_S2C_{op}_NoPayload', ''))
                desc = desc or '僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送'
            ops[op]['s2c'].append({
                'proto': proto, 'name': name, 'desc': desc,
                'stages': sorted(stgs), 'variants': [{'fields': [], 'stages': sorted(stgs)}]
            })

    # C->S 0 opens a fixed bootstrap round whose four packets are NOT dispatched through a
    # stage switch: sub_5A1E40 drains them in a straight-line sub_5D80FF / sub_. It is the only
    # consumer for 189 -> 2 -> 1 -> 53, so s2c_extractor (which walks switch tables) never sees
    # them, and every rebuild dropped op 53 entirely while keeping ops 1/2 only because they
    # happen to collide with UDP opcodes 1/2.
    S2C_BOOTSTRAP_CHAIN = {
        # op: (handler, layout, note)
        2: ('0x5D00B9', ['u8 hasUpdate', 'if hasUpdate!=0: smartstream(csysstr.ssd inner payload)'],
            'csysstr 系統字串表。sub_5D00B9：sub_6974B0 讀 u8 hasUpdate，非 0 時 sub_697660 讀 smartstream。'),
        1: ('0x5D7E8E', ['u8 hasUpdate', 'if hasUpdate!=0: smartstream(multisvr.ssd inner payload)'],
            'multisvr 伺服器群組清單。sub_5D7E8E：同樣 u8 hasUpdate + smartstream，並以 sub_6989C0 落檔 multisvr.ssd / multisvrn.ssd。'),
        53: ('0x5C8BE3', ['u8 hasUpdate', 'if hasUpdate!=0: smartstream(filterstr.ssd inner payload)'],
             'filterstr 禁語過濾表。sub_5C8BE3：u8 hasUpdate + smartstream，交 sub_5C89D7 解析。'),
    }
    for op_num, (fn, fields, note) in S2C_BOOTSTRAP_CHAIN.items():
        name, desc = NAMES['S2C'].get(op_num, (f'TCP_S2C_{op_num}', ''))
        existing = [e for e in ops[op_num]['s2c'] if e['proto'] == 'TCP']
        if existing:
            for e in existing:
                e['name'], e['desc'] = name, desc or e['desc']
        else:
            ops[op_num]['s2c'].append({
                'proto': 'TCP', 'name': name, 'desc': desc, 'stages': ['CStage'],
                'variants': [{'fields': [], 'stages': ['CStage'], 'entry': fn}],
            })
        for e in ops[op_num]['s2c']:
            if e['proto'] == 'TCP':
                e['verified_layout'] = {'func': fn, 'fields': fields, 'note': note}
                # The auto extractor produced NO variant for these (they are not reached
                # through a stage switch), so bnb_inspect would have nothing to walk and
                # would fall back to dumping the payload. Give it the concrete shape the
                # handler reads: one u8, then an optional smartstream that is only present
                # when that u8 is non-zero (sub_6974B0 / sub_697660).
                if not any((v.get('fields') or []) for v in e.get('variants', [])):
                    e['variants'] = [{
                        'fields': [
                            {'idx': 1, 'type': 'u8', 'detail': 'hasUpdate: 1 = 續接 smartstream'},
                            {'idx': 2, 'type': 'smartstream', 'detail': '僅 hasUpdate==1 時存在'},
                        ],
                        'stages': ['CStage'], 'entry': fn,
                    }]
    for e in ops[88]['s2c']:
        if e['proto'] == 'TCP':
            e['name'], e['desc'] = NAMES['S2C'][88]
            e['verified_layout'] = {'func': '0x4C4B28', 'fields': ['u8 code'],
                                    'note': 'CLobbyStage::sub_4C4B28 只呼叫一次 sub_6974B0，其後全為 code 分支。'}
            # The extractor's `entry` for 88 comes from the dispatch slot and resolves to
            # CDialogWnd::sub_6A0780 -- UI code, not a handler. The reader is sub_4C4B28, so
            # pin the entry to it unconditionally (a stale 0x6A0780 is exactly what
            # test_documented_s2c_entries_point_at_packet_handlers_not_ui_helpers catches).
            if not any((v.get('fields') or []) for v in e.get('variants', [])):
                e['variants'] = [{'fields': [{'idx': 1, 'type': 'u8', 'detail': 'code'}],
                                  'stages': ['CLobbyStage'], 'entry': '0x4C4B28'}]
            for v in e['variants']:
                v['entry'] = '0x4C4B28'

    # ── Hand-audited content that no extractor can derive ──────────────────────────────
    # Everything below used to live ONLY in protocol/opcodes.json. Each rebuild silently
    # reverted it, and nothing failed: the four wire tests that read these fields went red
    # only because a full rebuild was finally run against the committed file. Sourcing them
    # here is what makes the JSON reproducible instead of merely committed.
    S2C_MANUAL_FIELDS = {
        0: {'variants': [[{'idx': 1, 'type': 'u16', 'pc': '0x52A25F'},
                          {'idx': 2, 'type': 'u16', 'pc': '0x52A266'},
                          {'idx': 3, 'type': 'u32', 'pc': '0x52A26D'},
                          {'idx': 4, 'type': 'str', 'pc': '0x52A27A', 'detail': " args=['&pkt[frame-40]']"},
                          {'idx': 5, 'type': 'u8', 'pc': '0x52A281'}]],
            'desc': '基底槽 +180 / UDP 遊戲同步 0【低信度】此為「虛擬槽」條目：op 0 在 S→C 主要由 UDP 遊戲同步使用，TCP 側是否真有 5 欄位負載未經證實；原 entry 0x69E5F0 經查為 std::map 查找（紅黑樹遍歷），非封包處理函式，已移除。'},
        17: {'desc': '切換至 stage 16（無負載）。【已修正】原引用 sub_4B96E5 有誤：該函式本體僅一行 return sub_5AAA5C(dword_929D6C, 16)，是呼叫端的 stage 切換動作，並非封包處理函式；真正的 S→C 17 接收點尚未定位。'},
        48: {'variants': [[{'idx': 1, 'type': 'u8', 'pc': '0x529E8D'}],
                          [{'idx': 1, 'type': 'u8', 'pc': '0x529E8D'}, {'idx': 2, 'type': 'u8'},
                           {'idx': 3, 'type': 'u32'}, {'idx': 4, 'type': 'u32'}, {'idx': 5, 'type': 'u16'}]],
             'var_stages': 'CShopStage_TCP'},
        81: {'variants': [[{'idx': 1, 'type': 'u8', 'pc': '0x4C4658'}]],
             'var_stages': 'CLobbyStage_TCP', 'var_entry': '0x4C4635',
             'desc': '進房裝備/等級檢查結果（u8 code；0 成功切 stage=12；DontHaveTMItemJoin / InvalidGachapon / InvalidLucci / InvalidGrade）。【RE】handler 為 sub_4C4635，開頭即 `sub_6974B0(*(a2+116))` 讀單一 u8 錯誤碼（sub_6974B0 為 u8 讀取器，回傳 char），非 0 時依碼帶出對應 CSystemString。錯誤碼名稱序列 InvalidGrade/InvalidLucci/InvalidGachapon/DontHaveTMItemJoin 已於 CA.exe 二進位中以連續字串表形式確認。模擬器目前不送出此封包（無 TM 道具/轉蛋等前置條件）。'},
        103: {'variants': [[{'idx': 1, 'type': 'u8', 'pc': '0x4B78B4'}, {'idx': 2, 'type': 'u32', 'pc': '0x4B78BD'},
                            {'idx': 3, 'type': 'u8', 'pc': '0x4B78C7'}],
                           [{'idx': 1, 'type': 'u8', 'pc': '0x536611'}, {'idx': 2, 'type': 'u32', 'pc': '0x53661A'}],
                           [{'idx': 1, 'type': 'u8', 'pc': '0x4B789B'}, {'idx': 2, 'type': 'u32'},
                            {'idx': 3, 'type': 'u8'}, {'idx': 4, 'type': 'u16', 'pc': '0x4D4154'},
                            {'idx': 5, 'type': 'u8'}]],
              'var_stages': ['CSessionStage_TCP/CSlotStage_TCP', 'CShopStageNew_TCP', 'CPrepareStage_TCP'],
              # variant 3 has no entry: its reader lives in CPrepareStage and was never pinned
              # to a dispatcher slot, so leaving it absent keeps that gap visible.
              'var_entries': ['0x40277A', '0x43827E', None]},
        109: {'variants': [[{'idx': 1, 'type': 'u16', 'pc': '0x4B20FD'}, {'idx': 2, 'type': 'u32'}]],
              'var_stages': 'CChattingStage_TCP/CPrepareStage_TCP', 'var_entry': '0x43827E'},
        119: {'desc': '天梯配對取消（無負載）。【已修正】原以 sub_4D639F 作為 handler 不正確：該函式不讀取任何封包欄位（無 sub_6974B0/697510/697580/698270），而是收到後執行的本地 UI 反應——設定狀態 *(this+1988)=7 並顯示畫面字串 "LadderCancel"。字串本身佐證了語意，但真正的 S→C 119 接收點尚未定位。'},
        166: {'variants': [[{'idx': 1, 'type': 'u8', 'pc': '0x4F59E4'}, {'idx': 2, 'type': 'u32'}],
                           [{'idx': 1, 'type': 'u8'}, {'idx': 2, 'type': 'u32'}, {'idx': 3, 'type': 'u16'},
                            {'idx': 4, 'type': 'raw'}],
                           [{'idx': 1, 'type': 'u8'}, {'idx': 2, 'type': 'u32'}, {'idx': 3, 'type': 'u16'},
                            {'idx': 4, 'type': 'u8'}]],
               'var_stages': 'CGameStage_TCP'},
        213: {'variants': [[{'idx': 1, 'type': 'u8', 'pc': '0x4BC34D'}, {'idx': 2, 'type': 'u8', 'pc': '0x4BC357'},
                            {'idx': 3, 'type': 'str', 'pc': '0x4BC37F', 'detail': " args=['&pkt[frame-40]']",
                             'conds': ['f#1(u8)!=0']}]],
              'var_stages': 'CStage_TCP', 'var_entry': '0x4BC337',
              # conds is written here, not taken from the extractor: the committed JSON had
              # "(f#1(u8)==0" -- an unbalanced string *and* the inverted predicate. sub_4BC337
              # reads the string only inside `if (v1 != 0)`, so != is what the code says.
              'desc': 'Stage 虛擬槽 +240【已修正】原 entry 0x69FEE0 實為 CDialogWnd::possible_ctor_or_dtor（UI 建構子），非封包 handler；改為欄位位址 0x4BC34D 所屬的 CStage::sub_4BC337。'},
        268: {'variants': [[{'idx': 1, 'type': 'u8', 'detail': 'count'},
                            {'idx': 2, 'type': 'u32*3', 'detail': 'count 個 {u32,u32,u32}，共 12B/項'}]],
              'var_stages': 'CStage',
              'desc': '可變長度清單：u8 count，接著 count 個 {u32 a, u32 b, u32 c}。【已修正】原僅標註 sub_4B9E20，實測該函式以 sub_6974B0 讀 u8 count，再迴圈呼叫 sub_5832DB；後者以 sub_697580 讀 u32 定項數，每項再讀 3 個 u32（共 12 位元組），逐項餵給 sub_582E93。故此封包並非無負載。'},
        281: {'desc': '空通知（無負載）。【已修正】原引用的 sub_4B8F3F 實為 C→S 332 的發送端：CSendPacket::possible_ctor_or_dtor_3(v1, 332) 建構 opcode 332，負載由 sub_4B8B1B 決定（依 sub_5CDBD9(flag) 回傳 163/1/36/22/13/4/0 之一）。該函式不是 S→C 281 的接收點，原歸屬有誤。'},
    }
    # `entry` for these came from a field address, not from a dispatcher: the code we point at
    # is the *reader* location, and the function containing it is not necessarily a handler
    # (op 0's 0x69E5F0 turned out to be std::map lookup). Marking them keeps the doubt visible
    # instead of letting a field address read as a verified dispatch target.
    ENTRY_UNVERIFIED = {0, 17, 118, 119}
    for op_num in ENTRY_UNVERIFIED:
        for e in ops[op_num]['s2c']:
            if e['proto'] == 'TCP':
                for v in e.get('variants', []):
                    v['entry_unverified'] = True
    for op_num, spec in S2C_MANUAL_FIELDS.items():
        for e in ops[op_num]['s2c']:
            if e['proto'] != 'TCP':
                continue
            if 'desc' in spec:
                e['desc'] = spec['desc']
            if 'variants' in spec:
                stages = spec.get('var_stages', 'CStage_TCP')
                stg = stages if isinstance(stages, list) else [stages]
                e['variants'] = [{'fields': f, 'stages': (stg[i] if len(stg) > i else stg[-1]).split('/')}
                                 for i, f in enumerate(spec['variants'])]
                if spec.get('var_entry'):
                    e['variants'][0]['entry'] = spec['var_entry']
                for vi, ve in enumerate(spec.get('var_entries', [])):
                    if ve and vi < len(e['variants']):
                        e['variants'][vi]['entry'] = ve
                if op_num in ENTRY_UNVERIFIED:
                    for v in e['variants']:
                        v['entry_unverified'] = True

    C2S_MANUAL_FIELDS = {
        13: {'payload_note': 'sub_4C1944 is a pure CSendPacket site (ctor 13 -> sub_57B757); '
                             'the peer reads no fields.'},
        150: {'payload_note': 'sub_4D2D9E calls CStage::sub_4B8F0E + sub_4879BC without reading '
                              'the payload; empty by design.'},
        111: {'variants': [[{'idx': 1, 'type': 'u8', 'pc': '0x4E8BEA'}, {'idx': 2, 'type': 'u8'},
                            {'idx': 3, 'type': 'u8'}]], 'var_stages': 'CGameStage_TCP'},
        112: {'variants': [[{'idx': 1, 'type': 'u8', 'pc': '0x4E8C5B'}, {'idx': 2, 'type': 'u8'},
                            {'idx': 3, 'type': 'u8'}]], 'var_stages': 'CGameStage_TCP'},
    }
    for op_num, spec in C2S_MANUAL_FIELDS.items():
        for e in ops[op_num]['c2s']:
            if e['proto'] != 'TCP':
                continue
            if 'payload_note' in spec:
                e['payload_note'] = spec['payload_note']
            if 'variants' in spec:
                e['variants'] = [{'fields': spec['variants'][0], 'stages': [spec['var_stages']]}]

    # Every name in the hand-written tables must end up in the output. The reverse used to be
    # untested: 296/301/268 were renamed straight into protocol/opcodes.json by hand, so the
    # next full rebuild reverted them to placeholders with no error anywhere.
    emitted = set()
    for obj in ops.values():
        for side in ('c2s', 's2c'):
            emitted.update(e['name'] for e in obj[side])
    orphans = [(side, n) for side in ('C2S', 'S2C') for n in NAMES[side].values() for _ in [0]
               if n[0] not in emitted]
    if orphans:
        raise SystemExit('NAMES entries that never reach the output: ' + repr(orphans))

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
                    'u32 f12', 'u32 f14', 'u32 f16', 'u32 uid_v18 (sub_5D92B6, echoed in C2S 6)', 'str account_id(f19)',
                    'u8 f21', 'u32 v23_nonZero (sub_5D9300; 0 for ANY acct clears login state via sub_5D941A)', 'str nickname(f24, sub_5D9332)', 'u32 f26', 'u8 f28', 'u16 f30',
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

    # Manually audited TW wire layouts (virtual-dispatch / template readers that CFG tracing
    # cannot see through `vtbl+NNN` calls). Attached alongside raw extractor variants.
    VERIFIED_LAYOUTS = {
        ('C2S', 5): {'func': '0x56AF39', 'fields': ['u8 world', 'u32 channelIndexInWorld'],
                     'note': 'Feat(6)=F in TW: no trailing u16'},
        ('C2S', 6): {'func': '0x5D893D', 'fields': [
            'u8 acctCount', 'acctCount * {str accountId, u32 uid_v18 (from S2C 4 v18), u32 v23 (from S2C 4 v23)}',
            'u8 flag', 'u32 clientLocalSk1 ([dword_92AAEC+888])', 'u32 clientLocalSk2 ([dword_92AAEC+892])'],
            'note': 'Sent in stage 10 right after Stage A on redirected channel server (no Stage B). Trailing two u32 are client-local state, NOT S2C 4 session keys. Server matches ticket by (acct[0], uid_v18[0]) and replies S2C 16 + S2C 13(u8). Room-server variant 0x4C55BA omits per-acct v23 and trailing fields.'},
        # C2S 9's receiver could not be located in the dump. An earlier revision attributed
        # it to 0x566E08, but that is CLoginStage's S2C-4 *login result* parser (it reads 14
        # fields, u16/u8/u32..., not a single u32). The single-u32 shape below comes from the
        # client *sender* (sub_5D3C81 is a getter returning +48140, not a parser) and from
        # emu_server's echo behaviour, which the S2C 76 round-trip confirms. `func` is omitted
        # rather than pointed at an unrelated function.
        ('C2S', 9): {'fields': ['u32 localChannelAdler32'],
                     'note': 'receiver not located in this dump; the single u32 is the client '
                             'sender shape, confirmed by the S2C 76 hashEcho round-trip'},
        ('C2S', 14): {'func': '0x5AA9CC', 'fields': ['u32 timeGetTime', 'u32 counter ([*dword_974D8C+24])'],
                      'note': '4B short form (single u32) also occurs; 8B full heartbeat marks end of the client batch that processed a stage-switch packet.'},
        ('C2S', 40): {'func': '0x56DBA5/0x4A29A1', 'fields': ['u8 zero'],
                      'note': 'Sent by CSelectServerStage OnEnter in stage 10 (before S2C 16/13). Reply with S2C 50 + S2C 20 (Top-10 profile EXP) ONLY; stage 10 has no chat-window UI, so defer the welcome S2C 21 to _mark_lobby_ready on stage-11 C2S 64/80/301. NEVER send S2C 82/78/85/86 here (stage 10 drops them).'},
        ('C2S', 64): {'func': '0x4C99DC/0x4A48F2', 'fields': ['u16 startRoomNo'],
                      'note': 'CLobbyStage OnEnter sends 64(0) + 80(0) + [296/301]; marks lobby_ready once S2C 13 switched to stage 11. Room directory is scoped per (world, channel) with independent room_no allocators, paged 50 rooms per request [startRoomNo, startRoomNo+50).'},
        ('C2S', 75): {'func': '0x4CD379', 'fields': [
            'str title', 'str password', 'u8 mode', 'u8 nLocal (1..2)', 'nLocal * u8 charOr12', 'u8 f2002', 'u32 mapGroup'],
            'note': 'CCreateDlg normal-lobby create path (CExchange/CLadder/CMission variants at 0x4CAC9F/0x4CB60D/0x4CC28E share the dialog layout). Reply S2C 79, defer 93+102+104 to next batch.'},
        ('C2S', 76): {'func': '0x4C4D93/0x4C7D37', 'fields': [
            'u16 roomNo', 'u32 roomId', '[u8 flag if channelMode==128]',
            'password-dialog variant (0x4C7D37): str password, u8 nAcc (1..2), nAcc * u8 charOr12'],
            'note': '0x4C4D93 joins passwordless rooms directly; 0x4C7D37 comes from CSessionPasswdDlg. Reply S2C 80 (1=WrongPassword, 2=CantJoinRoom, 0=stage 12 + deferred sync).'},
        ('C2S', 78): {'func': '0x5AA580', 'fields': [],
                      'note': 'Empty payload: prepare-room leave OR result-screen confirm. Client locally enters stage 11 (OnEnter re-sends 64+80); reply S2C 78 user list to self, 103+104 to remaining room members, or S2C 86 if room became empty.'},
        ('C2S', 80): {'func': '0x4C99DC/0x4A496F', 'fields': ['u16 startUserIdx'],
                      'note': 'Reply S2C 78 (sub_5935DC same-(world,channel) user list) with at most 12 entries starting at startUserIdx; pageSlot MUST be 0..11 because sub_5935DC writes 28*pageSlot into a fixed 12x28B vector without bounds checks.'},
        ('C2S', 95): {'func': '0x4D2716', 'fields': ['u8 slot', 'u8 a3', 'u8 a4', 'u16 a5'],
                      'note': 'Prepare-stage variant (CChattingStage 0x4B1A3A same 5B); CGameStage/CItemBoxOwner also use C2S 95 with other layouts.'},
        ('C2S', 107): {'func': '0x4E8AEF', 'fields': [
            'u8 slot', 'u32 bombId', 'u8 row (0..12)', 'u8 col (0..14)', 'u8 bombType',
            'u8 flags (low4=power, 0x80=pierce, 0x40=remote/special, 0x20=punch throw)',
            'if flags&0x20: u8 row2, u8 col2, u8 moveVal, u16 extra10'],
            'note': '9B base / 14B with 0x20. Flushed by sub_4E9399 every 200ms (or forced). Normal place is locally predicted with bombKey=-1; throw (0x20) is NOT executed locally. Server validates sender Chebyshev distance <=1 to placement cell, no hard wall/box/live bomb, alive & untrapped & !round_ending; 0x20 requires Punch + owned live bomb at source; 0x40 remote bomb requires remote credit (typeId 119 RemoteBomb, f2=28; HollowBomb is 114 with f2=33). Enforces live_bomb_count(slot) < PlayerLoadout.bombs (BomberAttr init_bombs + picked ItemBomb, capped at max_bombs<=10), overrides low4 power with authoritative PlayerLoadout.power (sub_43866E reads CBombOwner+2 bombs vs sub_438581 live count; sub_43876E reads CBombOwner+5 power), assigns bombKey and broadcasts S2C 138 to ALL members (including sender).'},
        ('C2S', 108): {'func': '0x4E8DC1', 'fields': [
            'u8 slotAct (low4=slot, hi4=a)', 'u16 b', 'u8 v0', 'u8 v1', 'u8 v2', 'u8 v3', 'u16 c'],
            'note': '9B per-slot queue flushed by sub_4E9399.'},
        ('C2S', 109): {'func': '0x443339', 'fields': ['u16 bombKey (bomb+112)', 'u8 row', 'u8 col', 'u16 delayMs (0=detonate now)'],
                       'note': '6B sent immediately (sub_57B757) when a moving/thrown bomb gets stuck (delayMs=0 via sub_443339) or at dart-throw prediction time (delayMs = 2*(100-lag) or 1200*distPx/1000 - 2*lag, in MILLISECONDS). Server accepts only live bombs from the owner, a recent kicker/thrower (<=5s) or a recent dart thrower (ACTIVE_CREDIT_TTL); delayMs==0 -> snapshot chain blast -> batched S2C 137 kind=1; delayMs>0 -> schedules min(3000, delayMs) ms replacing the fallback fuse. Reference server also runs a 3.5s fallback fuse (--fuse-fallback, 0=disable) cancelled on detonation/round end.'},
        ('C2S', 110): {'func': '0x4E8D41/0x4E88BC/0x4EE0B1', 'fields': [
            'u8 objKey (cell obj +20)', 'u8 fromRow', 'u8 fromCol', 'u8 toRow', 'u8 toCol', 'u8 slot'],
            'note': '6B. Sent only after >5 consecutive identical push frames (anti-jitter). Client did NOT move the object locally: server must broadcast S2C 140 (same 6B) to ALL members including sender. Server validates against .i16 MovableBox list (sub_4E7716/sub_4E3C56): matching objKey at (fromRow,fromCol), Manhattan dist 1, target in bounds & not static wall / occupied by box, bomb or player. Pre-assigned (instId,typeId) moves with the box.'},
        ('C2S', 111): {'func': '0x4E8BEA/0x4E91BC/0x4EF031', 'fields': [
            'u8 slot', 'u8 instId (== CGOItem+84 == CItemSpotOwner poolIdx 0..249)', 'u8 typeId (== CGOItem+96, ItemAttr index)'],
            'note': '3B NORMAL GROUND ITEM PICKUP request (sub_4EF031 collision -> sub_4E91BC 10-entry per-slot dedup queue -> sub_4E8BEA 200ms flush). Client does NOT apply the item locally and retries until S2C 141 arrives. Server atomically claims live ground instId with matching typeId (first-come-first-served, proximity <=1 cell), applies ItemAttr effect to PlayerLoadout (capped by BomberAttr) and broadcasts S2C 141 to ALL.'},
        ('C2S', 112): {'func': '0x4E8C5B/0x4E9236/0x4EF031', 'fields': ['u8 slot', 'u8 row (stage+49516)', 'u8 col (stage+49520)'],
                       'note': '3B per-slot 10-entry dedup queue when colliding/kicking a bomb. sub_4E8C5B writes -8=row (stage+49516) FIRST, then -4=col (stage+49520): ROW BEFORE COL (same order as S2C 139). Server requires alive untrapped kicker with Shoe or Superman, a live bomb at (row,col) adjacent to the kicker, and non-solid next cell. Infers kick dir via GAME_DIRS: 0=Left,1=Up,2=Right,3=Down (dir^2 = opposite); predicts rest cell internally (solid cells & other live bombs block) and broadcasts S2C 139 (with the START cell) to ALL.'},
        ('C2S', 113): {'func': '0x4F3C7B/0x4EDB76/0x4EDF1F/0x4F3D22/0x4EE839/0x44E498', 'fields': [
            'u8 slotAct (low4=slot, hi4=act)', 'u16 px', 'u16 py',
            'if act==0: u8 b, u8 a, u8 flag [+ u32 msgId if flag>0 (sub_44E498)]',
            'if act in {1,2}: u32 tileVal, u32 tick (act=1 ride broken sub_44AF53; act=2 ENTER bubble sub_44DA8F)',
            'if act==3: u8 rescuerSlot (255=self), u8 flag (1=self needle sub_4F3C7B; 0=teammate touch sub_4F3D22 sent by VICTIM after local vftable+204)',
            'if act==4: u8 killerSlot (255=timeout/NPC/none), u8 count, count * {u8 row, u8 col, u8 instId(poolIdx)} (sub_586BC9 60% scatter of owned f7==0 items + sub_4E1424)',
            'if act==5: u8 count, count * {u8 slot, u16 x, u16 y}',
            'if act==9: u8 row, u8 col, u8 packed',
            'if act==12: u8 targetSlot, u32 msgId (base px,py are TARGET pos per sub_44E8A1; cash text goes via separate op22)',
            'if act==14: u8 sndIdx (sound sndIdx+133), u8 flag',
            'if act==15: u8 remaining (<=1), u8 itemType (106 RescueCoin), u8 v9 [, if v9>0: u32 msgId, u8 localIdx, (str text ONLY if localIdx!=255)]',
            'if act in {6,7,8,10,11,13}: (no tail)'],
            'note': 'Player state action — balloon place is C2S 107, ground pickup is C2S 111! ItemAttr.fields[2] use-action dispatch (sub_586205): f2=23->ItemNiddle 86 (act=3 flag=1 target=255, requires trapped); f2=45->ItemCpNiddle 94 (act=12, requires alive UNTRAPPED sender + trapped same-team couple target); f2=46->skin needles 95..105 (act=14, requires trapped); f2=47->ItemRescueCoin 106 (act=15, requires alive UNTRAPPED sender && ::j[2002]==14; NOT self-revive!). typeId 120 Pin has f2=11 (sub_44B89A ground trap), NOT a needle! act=3 relays 1B flag to OTHERS (self needle flag=1 requires typeId 86 & target=255; teammate touch flag=0 requires same effective_team within <=64px; FFA maps raw[2]==1 use effective_team(slot)=slot). act=8 (0x80|slot) is SetPos (0B tail); act=9 (0x90|slot) carries 3B -> SetPos + sub_4470E1; act=10 (0xA0|slot) applies ItemShield 91 (f2=29) ONLY after act=0 armed shield_pending; act=11 (0xB0|slot, sub_4483E9) consumes an ACTIVE shield hit (NOT a movement mirror). act=4 is VICTIM DEATH report: victim already ran sub_586BC9 + sub_4EACF6 locally (which NEVER deduct bombs/power/stats!) but did NOT spawn ground items or set dead flag; server validates ownership (f7==0) & relocates invalid cells WITHOUT stat deduction, then broadcasts S2C 144 act=4 + S2C 158 to ALL and checks round outcome.'},
        ('C2S', 120): {'func': '0x4E8CCC/0x4E8A2B', 'fields': ['u8 zero', 'u16 x', 'u16 y', 'u8 dirOrVal', 'u16 dist'],
                       'note': '8B dart throw (ItemAttr f2=21 -> typeId 84 Dart). Sender already spawned CGODart locally: server requires alive untrapped sender, !round_ending and a valid Dart credit (granted by act=0 / pre-deduct), then relays as S2C 145 (u8 0 + these 8B) to OTHER members only.'},
        ('C2S', 123): {'func': '0x44B65D', 'fields': ['u8 row', 'u8 col', 'u8 slotDir ((slot<<4)|(dir&0xF))'],
                       'note': '3B Drill box-break request (ItemAttr f2=27 -> typeId 118 ItemDrill, sub_586205 -> sub_44B65D). Sent immediately (sub_57B757) when adjacent cell along facing dir=vtbl+168 holds an HP==1 FixedBox (vtbl+84==1) or MovableBox; client plays sfx 34 but does NOT break the box locally. Server validates slot nibble==sess.slot, dir<4, adjacency, live box and Drill charge (honoring act=0 pre_deduct credit without double-consuming), applies damage_box(-1 HP) — KEEPING any freshly spawned pre-assigned drop on break — and broadcasts S2C 154 (NOT 123!) [row,col,(slot<<4)|dir] to ALL including sender. Never emit 142/151/181 for the resulting drop.'},
        ('C2S', 125): {'func': '0x4E8E54', 'fields': ['u8 a2', 'u8 a3', 'u8 slot', 'u8 a4'],
                       'note': '4B box-interaction diagnostic variant queued by sub_4E8E54; deduped & logged per room. Unrelated to S2C 125 Game_EnableRelayToPeer.'},
        ('C2S', 134): {'func': '0x4E8E54', 'fields': [
            'u8 slotAct (low4=slot, hi4=a)', 'u8 v0', 'u8 v1', 'u8 v2', 'u8 v3', 'u8 v4', 'u16 b'],
            'note': '8B per-slot queue flushed by sub_4E9399.'},
        ('C2S', 138): {'func': '0x4E9C99', 'fields': ['u8 slot', 'u8 count', 'count * {u8 a, u8 b}'],
                       'note': '2+2n B flushed by sub_4E9D39 every 100ms.'},
        ('C2S', 126): {'func': '0x4F3D22', 'fields': ['u8 ghostSlot (0..7)'],
                       'note': 'ONE-WAY ghost contact notification @0x4F3F4F (only sender in CA.exe): alive untrapped local player (vtbl+144=sub_449D34: !sub_446BF6(+46164 33-tick invuln) && anim not in {1,2,26}) overlaps one of the 8 x 2500B "Game/Ghost" objects at this_6[16095]+8 (spawned by S2C 156 sub_4ECDDB -> sub_456811("Game/Ghost"), ended by S2C 157 sub_4ECEF0 anim=17; active anim!=0 && !=17) by >=400 px^2. CGameStage::sub_4F672F has NO S2C 126 handler; there is NO targetSlot/whiff/needle. Mounted client (vtbl+252!=0) runs vtbl+200(sub_44DA8F) + sends C2S 113 act=2; unmounted client goes straight to LABEL_54 (sub_4EACF6 + sub_586BC9 scatter) and sends C2S 113 act=4 [killer=255,...]. Server validates ghostSlot<8 & sender alive/untrapped and logs only.'},
        ('C2S', 129): {'func': '0x4F588D', 'fields': ['u8 ack (==1)'], 'note': 'Reply after S2C 166 mode==1 bonus setup.'},
        ('C2S', 130): {'func': '0x4F574C', 'fields': ['u8 ack (==1)'], 'note': 'Reply after S2C 166 mode 2..5 stage-change setup.'},
        ('C2S', 131): {'func': '0x4F1525/0x4F17A1', 'fields': ['u8 count', 'count * {u8 slot, u8 y, u8 x}']},
        ('C2S', 136): {'func': '0x578D03', 'fields': ['u16 actionType', 'raw[20] actionData (sub_695710)']},
        ('C2S', 137): {'func': '0x579EE3', 'fields': ['u16 objId', 'u32 nParam']},
        ('C2S', 141): {'func': '0x58585E', 'fields': ['u8 a1', 'u8 a2', 'u8 a3']},
        ('C2S', 142): {'func': '0x4E8A8A/0x4E89B1/0x4ED954/0x500BC9', 'fields': [
            'u8 slot', 'u8 instId (owned poolIdx released by sub_586C9A)', 'u8 row', 'u8 col'],
            'note': '4B carried-item scatter (GreenDevil eff=12 / Survival ghost sub_50692C / CGOHedgehog::sub_500BC9). Row BEFORE col (sub_4E154E writes out[0]=col,out[1]=row; caller passes v12[1],v12[0]). Server checks picked_owner[instId]==slot, ItemAttr f7==0, target walkable/item-free/bomb-free & != sender cell, releases pool ownership ONLY (sub_586C9A NEVER deducts stats) and broadcasts S2C 181 [slot,instId,row,col] to ALL. NEVER echo as S2C 142.'},
        ('C2S', 143): {'func': '0x587967', 'fields': ['str text', 'u8 kind', 'u8 emoticon']},
        ('C2S', 147): {'func': '0x57BEF6', 'fields': ['u8 peerSlot', 'u32 elapsedMs', 'u8 udpMode'],
                       'note': 'HIWORD==1 (state 3 exceeded 1000*udpMode ms without UDP traffic): client did NOT run sub_5ECBF0 locally; server must enable BOTH directions via S2C 125 (deduped).'},
        ('C2S', 148): {'func': '0x4EAB99', 'fields': ['u8 slot (255=-1 self)', 'u32 uid (self uid if slot==255 else j[141+slot])', 'u8 code'],
                       'note': 'Desync/validation report from RX handlers (e.g. S2C 138 kind>10 -> code=1; S2C 140 sub_4E7716 fail -> code=2). NOT mirrored by S2C 148.'},
        ('C2S', 149): {'func': '0x57BEF6', 'fields': ['u8 peerSlot'],
                       'note': 'HIWORD==0 (punch state 2 timeout >6s): client ALREADY ran sub_5ECBF0(peerSlot) locally (sender->peer active); server only sends S2C 125(senderSlot) to peerSlot to complete peer->sender.'},
        ('S2C', 7): {'func': '0x56C0C8', 'fields': [
            'u8 code', 'if code not in {0,2,4,5,11}: u8 world, u32 channel, u32 ipLE(inet_aton), u16 port']},
        ('S2C', 9): {'func': '0x4B8D42', 'fields': ['u32 challenge'],
                     'note': 'u32 read by sub_697580 inside sub_4B8D42, which calls '
                             'sub_5D06FA to send the C->S 8 response '
                             '(u8 hasBlob, u32 len, raw[len]); see §139.123.'},
        ('S2C', 10): {'func': '0x5D42CF/0x5D3E91', 'fields': ['u8 hasUpdate', 'if hasUpdate==1: smartstream(channel2 LE payload)']},
        ('C2S', 86): {'func': '0x4D5B2F', 'fields': ['u8 flag', 'u32 mapGroupCookie ([*dword_96EB20 + 136])']},
        ('C2S', 87): {'func': '0x4D1E59', 'fields': ['u16 mapId', 'u32 mapGroup'],
                      'note': 'Chief-only map select in prepare room (0x4B247D is CChattingStage variant). Broadcast S2C 109 in room + S2C 85(mask=0x02) to lobby.'},
        ('C2S', 88): {'func': '0x4D2A67', 'fields': ['u8 (slot<<4)|(color&0xF)']},
        ('C2S', 89): {'func': '0x4D2AFD', 'fields': ['u8 slot', 'u8 charId (0..10 valid BomberAttr rows; 12=random; others rejected)'],
                      'note': 'Server must validate against Attr/BomberAttr row count (11 rows -> 0..10), resolve 12 (random) to ONE concrete row via server RNG before S2C 106/113, and reject out-of-range ids (never mask with &0x3F: sub_4F5263 indexes dword_929A78 + 408*charId directly).'},
        ('C2S', 90): {'func': '0x4D2BB8', 'fields': ['u8 (slot<<4)|(ready&1)']},
        ('C2S', 93): {'func': '0x4D5DB1/0x4DF2EC', 'fields': [
            'if mapGroupIdx(n8) != -1: {u32 mapGroupIdx, u32 mapSubIdx(sub_4DDB1E), u8 zero, u32 curMapGroup(this+15), u8 teamFlag(!sub_4DEAF7)',
            '  [if j[1959]!=0: u8 mapCrcKind (1=none/event; 0=custom map) + if mapCrcKind==0: u32 mapAdler32(sub_668E80)]}',
            'u32 mapGroupCookie ([*dword_96EB20 + 136])'],
            'note': 'Sent via sub_5D8174 (200ms throttle) when chief clicks button 0xDAC; client enters wait-state 3.'},
        ('C2S', 96): {'func': '0x4D0627', 'fields': ['u8 idx (btn 3700+i → i,0 or 3600+i → i,1)', 'u8 isRandomOrPractice']},
        ('S2C', 4): {'func': '0x566E08', 'fields': [
            'u8 code', 'if code==0: u16 loginKeyOrVer, u8 acctCount (== C2S 31 count)',
            'acctCount * {u32 v12, u32 ipLE(v14), u32 port(v16), u32 uid_v18, str accountId(v19), u8 v21, u32 v23 (!=0), str nick(v24), u32 v26, u8 v28, u16 v30, u8 v31, u8 v33, u8 v35, u32 v37, u16 v39}',
            'u8 g72, u8 g73, u8 g89, u8 g368, u16 g512, u8 g668',
            'Feat(9)=T (TW): u32 n, n * {u32 id, u16 group, u8 f13, str name, u8 f15}'],
            'note': 'v18 is the real UID (sub_5D92B6 -> C2S 6 / MTUDP sender_uid); v23 must be non-zero for every account or sub_5D941A clears the login state.'},
        ('S2C', 12): {'func': '0x5D4139/0x56AB92', 'fields': ['u16 count (== channelCount)', 'count * u16 mode (BE, low byte stored: 43 = normal 8-slot open)'],
                      'note': 'NOT 0=open! Low byte feeds sub_59DBD9(); 43..71 enables sub_59DC29() (8-slot prepare UI + S2C 113 slot loop).'},
        ('S2C', 13): {'func': '0x4B96B1/0x56A9DA', 'fields': ['u8 tabFlags (TW Feat(22)=T)'],
                      'note': 'vtbl+192 override in CSelectServerStage (sub_56A9DA) runs when *(this+5163)==2: reads u8 (TW), calls sub_5A5A92(j, v) [v=0 zeroes j[2009..2011]], then sub_5AAA5C(mgr, 11). Send AFTER S2C 16; S2C 16 alone does NOT switch stage.'},
        ('S2C', 16): {'func': '0x4BB82A', 'fields': [
            'u8 w1', 'u8 w2', 'u32 a', 'u32 b',
            'u32 fxstockVer', 'u32 stringtableVer', 'u32 packagemapVer', 'str channelName',
            'u32 slotCount (<=12)', 'slotCount * {u8 pageSlot (0..11), u32 uid, str nick} (sub_5935DC)'],
            'note': 'TW Feat(23)=F: no 0x5B988A block. Sets lobby strategy j[1998]=14 (NOT stage 14 — CLobbyStage is stage 11, CShopStageNew is 14). Must be followed by S2C 13(u8) to enter stage 11 CLobbyStage. sub_5935DC allocates a FIXED 12x28B vector (sub_59331B(v2,12,...)) and writes 28*pageSlot with NO bounds check: count<=12 and pageSlot in 0..11 are memory-safety requirements; list same-(world,channel) occupants only.'},
        ('S2C', 20): {'func': '0x4B9D2B', 'fields': ['u8 n (<=10 stored)', 'n * {u32 score, u16 uidOrRank}'],
                      'note': 'sub_4B9D2B loops i<n reading {u32,u16} but only stores i<10 via sub_49F113. Sent on stage-10 C2S 40 from real profiles sorted by (-exp, uid)[:10].'},
        ('S2C', 78): {'func': '0x5935DC', 'fields': ['u32 count (<=12)', 'count * {u8 pageSlot (0..11), u32 uid, str nick}'],
                      'note': 'Channel user list page (reply to C2S 80 / C2S 78); identical to the tail of S2C 16. Fixed 12x28B vector with unchecked 28*pageSlot write: never exceed 12 entries or pageSlot 0..11. Same (world, channel) only.'},
        ('S2C', 82): {'func': '0x4C1E57/0x4C1B1B', 'fields': [
            'u16 roomNo', 'u32 roomId', 'str title', 'u8 hasPassword', 'u8 f20', 'u8 started',
            'u16 mapId', 'u8 mode', 'u8 f2002', 'u8 curPlayers', 'u32 mapGroup', 'u8 fTail'],
            'note': 'CLobbyStage (stage 11) room directory upsert; dropped if received in stage 10.'},
        ('S2C', 85): {'func': '0x4C3ED0/0x4C32E4', 'fields': [
            'u16 roomNo', 'u32 roomId', 'u8 mask',
            'if mask&0x01: u8 started',
            'if mask&0x02: u16 mapId, u32 mapGroup',
            'if mask&0x04: u8 mode',
            'if mask&0x08: u8 f2002',
            'if mask&0x20: u8 hasPassword',
            'if mask&0x10: str title',
            'if mask&0x40: u8 f39',
            'if mask&0x80: str title, u8 hasPassword, u8 curPlayers, u8 zero'],
            'note': 'Wire order is FIXED as 01, 02, 04, 08, 20, 10, 40, 80 (note 0x20 BEFORE 0x10!).'},
        ('S2C', 86): {'func': '0x4C2722/0x4C20E9', 'fields': ['u16 roomNo', 'u32 roomId']},
        ('S2C', 153): {'func': '0x4F2D1A', 'fields': [
            'u8 resultKind (3 -> stage 19 result screen; else -> stage 12)', 'u8 f93',
            'up to 3 * {u8 empty, [if empty!=0: raw[3] slotBits]}'],
            'note': 'Defer prepare rebuild (and lobby 85) until after the client processes 153 and returns to stage 12. Rebuild ALL 8 slots on the next batch: 93 -> 102(all occupied) -> 104(all occupied) -> 103(all empty slots) -> 104(chief) -> 109(map,group). Update profiles on settlement: winner wins+1, exp+100, lucci+50*max(1,mult), grade=max(grade,1+exp//1000); non-winner losses+1, exp+20; fresh itemSeed next round.'},
        ('S2C', 21): {'func': '0x4B070C', 'fields': [
            'str lineOrPrefix', 'if lineOrPrefix startswith "//" and remaining>0: str message', 'u8 goldColorFlag'],
            'note': 'Normal chat packs "nick : message" into the single first str.'},
        ('S2C', 24): {'func': '0x4AE106', 'fields': ['u8 code', 'if code==0: str nick (NotInSameChannel)']},
        ('S2C', 48): {'func': '0x529E8D', 'fields': ['u8 ok', 'if ok==1: u8 f, u32 arg, u32 ipLE(inet_aton), u16 port']},
        ('S2C', 71): {'func': '0x4ACB63',
                      # state enum read off sub_4ACB63: 1 and 11 are the two server-login states,
                      # 10 is the channel wait room and is exactly the case that carries where==-1.
                      'fields': ['u8 found', 'if found!=0: str nick, u8 state{1,10,11}, u32 f, str s1, i16 where, str s2'],
                      'state_enum': {'1': 'LoggedToLoginServer2', '10': 'UsingChannelWaitRoom(where==-1)',
                                     '11': 'LoggedToBnBShopServer2'}},
        ('S2C', 50): {'func': '0x4A27CB', 'fields': ['until EOF: {u32 mapId, u8 flags[15]}']},
        ('S2C', 76): {'func': '0x4B945F', 'fields': [
            'u32 hashEcho (== client local channel2 Adler32 at RX time)',
            'if match: u8 hasUpdate, [if hasUpdate==1: smartstream(channel2 LE payload)]']},
        ('S2C', 79): {'func': '0x4C3F09/0x4CCE53', 'fields': [
            'u8 code', 'if code==0: u16 roomNo (180B room-table index, NOT chief slot), u32 roomId, u8 mode, u8 f2002, u8 f2014'],
            'note': 'Switches client to stage 12 (CPrepareStage); 93+102+104 MUST be sent in a later TCP batch.'},
        ('S2C', 80): {'func': '0x4C77C2', 'fields': ['u8 code (0 = enter stage 12; 1 = WrongPassword; 2 = CantJoinRoom [full/started/cross-channel or channel full])'],
                      'note': 'Used by C2S 76 and C2S 67 quick-join failures too. Explicit roomId from another channel MUST fail with code=2 (never fall back to same room_no in local channel). On 0, existing room members need immediate 102/104(+85 mask 0x80); new member needs 93+102+104 deferred to next batch.'},
        ('S2C', 83): {'func': '0x4C3DEB/0x4CD139', 'fields': [
            'u8 ok', 'if ok==1: N * {u8 present, [if present!=0: u8 slot, str nick, u16 level, u8 team, u8 char]}, u32 roomInfo  (N = 3 if channelMode in 44..70 else 8)']},
        ('S2C', 93): {'func': '0x4D6BC2', 'fields': ['str title', 'str password', 'u8 mode', 'u8 f2002']},
        ('S2C', 102): {'func': '0x4376E4/0x437337/0x437484/0x4A42E8', 'fields': [
            'u8 slot', 'u32 uid', 'u8 f16', 'u8 f20', 'u8 f36', 'u8 fUnused', 'if f16!=0: u8 f32',
            'raw[3] slotBits',
            'CUser(sub_4A42E8): str nick, u8 grade, u8 f48, u32 f60, u16 f84, u32 f96, u32 f120, u32 f108, u32 f72, u8 f144, u16, u16 f192, u16 f204, u16 f216',
            'u32 f43F7', 'u8 f40',
            'Feat(15)=T (TW): str guildOrBuddy, u32 f252',
            'CSlotAccessoryPacket: u8 n1, [if n1>0: u8, n1*{u8,u16}], u8 n2, [if n2>0: u8, n2*{u32,u32,u32}], u8, u8, u8, u32, u8 n3, [if n3>0: n3*{u32,u32,u32}]']},
        ('S2C', 103): {'func': '0x4D4154/0x4B789B', 'fields': ['i8 slot (<0 = leave)', 'u32 uid', 'u8 banFlag', 'u16 f', 'u8 slotFlags (bit7 set)']},
        ('S2C', 104): {'func': '0x4D9D08', 'fields': ['i8 slot', 'raw[3] slotBits', 'u8 chief']},
        ('S2C', 105): {'func': '0x4D4434', 'fields': ['u8 (slot<<4)|color', 'u8 chief', 'u8 (slot2<<4)|color2 (hi=15 none)']},
        ('S2C', 106): {'func': '0x4D35DA', 'fields': ['u8 slot', 'u8 charId (resolved valid row 0..10)', 'u8 extra (0)']},
        ('S2C', 107): {'func': '0x4D2888', 'fields': ['u8 (slot<<4)|ready']},
        ('S2C', 109): {'func': '0x4D27E4', 'fields': ['u16 mapId', 'u32 mapGroup']},
        ('S2C', 112): {'func': '0x4D9F26', 'fields': ['u8 code (0=accept/disable start btn; fail -> dialog sub_4D47D5: 1=CantDecideMap, 2=AllMustReady [also non-chief], 3=SmallPlayerNo, 4=SmallMapPlayer, 5=SmallTeamNo [single team], 6=TeamDoesntMatch, 7=PremiumOnly)'],
                       'note': 'Team checks use effective_team(slot): FFA maps (.i16 header raw[2]==1) treat each slot as its own team; team maps use member team/color. Non-chief C2S 93 replies code=2.'},
        ('S2C', 113): {'func': '0x4D9F8A', 'fields': [
            'if sub_59DC29() [channelMode 43..71]: 8 * {u8 empty; if empty!=0: raw[3] slotBits; else: u32 uid, CUser(sub_4A42E8: str nick,u8,u8,u32,u16,u32,u32,u32,u32,u8,u16,u16,u16,u16), raw[3] slotBits, u8 f40, [Feat15=T: str,u32], CSlotAccessoryPacket(0x437484)}',
            'u32 itemSeed (j[1746]; CItemBoxOwner LCG seed for deterministic pre-assigned box drops)', 'u16 mapId', 'str mapName (prefix of Fx.idx Map/<name> without "Map/", e.g. mapId=298 -> "Village00")',
            'u32 mapGroup (sub_4DD5CF()==1 -> j[2040])', 'u8 f2002', 'u8 f2041',
            'u8 spawnCount', 'spawnCount * {u8 slot, u8 spawnIdx (f561 -> map+128+8*spawnIdx, MUST be < nspawn), u8 charId (f489, !=-1 iff occupied; BomberAttr row 0..10), u8 team (f525 -> CGOBomber+92), u8 discarded, u32 val (use -1 on empty slots to skip sub_4A43EF)}',
            '[gate: sub_4D2A35(k)==1 for all k=0..7]', 'u8 hasEsfn', 'if hasEsfn!=0: smartstream(esfn.ssd)'],
            'note': 'Prepare(stage 12) -> Game(stage 13) map load. Empty all-accessory CSlotAccessoryPacket = 7 zero bytes. Send spawnCount=8: occupied -> (slot, slot % nspawn, member.char_id, member.team, 0, 0); empty -> (slot, 0xFF, 0xFF, 0xFF, 0, 0xFFFFFFFF). Maps like Village00 have nspawn=4 for 8 slots: spawnIdx MUST be slot % nspawn (<4) or sub_4F5263 reads map+128+8*idx OOB; charId indexes dword_929A78+408*charId; team sets CGOBomber+92 used by sub_4F3D22 teammate-rescue vs enemy-pop. f2002 -> ::j[2002] (==14 enables C2S 113 act=15 RescueCoin). itemSeed seeds MSVC LCG ((214013*s+2531011)>>16)&0x7FFF: server builds 32,768-entry 0xFF type table from Attr/ItemAttr weights + .i16 overrides (poolCount<125) and row-major pre-assigns (instId,typeId) to boxes/spots (server/bnb_sim.py).'},
        ('S2C', 114): {'func': '0x4D56AA', 'fields': ['str notice (truncated to 21 bytes if >22)']},
        ('S2C', 115): {'func': '0x4D2190', 'fields': ['u8 slot', 'u8 f1', 'u8 f2', 'u8 f3', 'u16 f4', 'u8 f5']},
        ('S2C', 117): {'func': '0x4B3B1F/0x4D620D', 'fields': [],
                      'note': '兩個 stage 各有自己的 handler：CChattingStage 的 n117==117 → sub_4B3B1F；'
                              'CPrepareStage 的 sub_4DCF07 在 n124==117 時呼叫 sub_4D620D（call 位址 0x4DD034）。'
                              '兩者都不讀任何封包欄位，都只用 sub_5CFDA3 彈出字串 BanCauseNoChief。'},
        ('S2C', 135): {'func': '0x4F2065', 'fields': [
            'u32 clockSeed (CGameClock+20 @ map+209188; NOT the drop seed)', 'u32 localSlot', 'u32 timer1Sec (*1000)', 'u32 timer2Sec (*1000)', 'u32 f16188', 'u8 flag (!=0 -> 30 ticks)',
            'u32 relayIpLE (htonl before sub_693B50, same byte order as S2C 7)', 'u16 relayPort', 'u8 udpMode',
            '10 * {u8 present, [if present!=0: 3 * {u32 ipNet (network-order u32, NO htonl), u16 port}]}'],
            'note': 'Spawns CGOStartGlyph, sets localSlot (this+64032), resets per-slot UDP seq to 255. Include server ip:udpPort in candidate addrs so sub_5EC595 accepts relayed datagrams. arg0 clockSeed initializes CGameClock (map+209188+20), independent of itemSeed in S2C 113.'},
        ('S2C', 125): {'func': '0x4F672F:125/0x5ECBF0', 'fields': ['u8 peerSlot'],
                       'note': 'CGameStage ONLY (dropped in stages 10/11/12). Calls sub_5ECBF0(time, peerSlot): if relayIp!=0, sets CUDPPeer+76=1 so sub_5EC374 sends [u32BE myUid][u32BE peerUid][raw inner] to (relayIp, relayPort).'},
        ('S2C', 136): {'func': '0x4EA206', 'fields': ['u8 slot']},
        ('S2C', 137): {'func': '0x4EC8CB', 'fields': [
            'u8 count', 'count * {u16 bombKey, u8 kind, [if kind==0: u32 val]}'],
            'note': 'sub_4E0EC2 looks up bomb+112 == bombKey across all 10 owners x 114 slots. kind==1 detonates immediately (sub_442387(bomb,-1)); kind==0 runs sub_4E6AB4(map,bomb,val). Client sub_4E6AB4 expands ALL chained bombs against ONE blocker snapshot (visited=1 flame chains bombs & burns items, visited=2 stops ray on wall/box), breaks boxes after the wave (sub_5868BD) and locally spawns their pre-assigned drops: do NOT also send 142/151/181 for normal blast box-breaks. Batch up to 255 entries per S2C 137.'},
        ('S2C', 138): {'func': '0x4EC331', 'fields': [
            'u8 kind (0..7=player slot, 8=CBombOwner, 9=NotBomber; >10 -> C2S 148 code=1)',
            'u32 bombId (v13[0])', 'u32 t0', 'u32 t1 (vtbl+64 no-op)',
            'u8 row (v13[2], <=12)', 'u8 col (v13[3], <=14)', 'u8 bombType (v13[7])',
            'u8 flags (low4=power v13[4], b7=v13[5], b6=v13[6] Bomb/Bomb sprite, b5=kick/throw)',
            'if flags&0x20: u8 row2, u8 col2, u8 moveVal',
            'u16 bombKey (v13[1], -1 in local prediction until assigned)',
            'u16 extra10 (v13[10] initial anim)', 'u8 sub (v13[11])',
            'if sub==1: u8 subVal1 (v13[12])', 'if sub==2: u8 subVal2 (v13[13])'],
            'note': 'Base 22B + 3B if flags&0x20 + 1B if sub in {1,2}. Places bomb at pixel (x=40*col, y=40*row+39). For sender (isLocal==0) binds predicted bombId to bombKey.'},
        ('S2C', 139): {'func': '0x4EC6AE', 'fields': [
            'u8 slotAct (low4=kicker slot, hi4=act: 0..3 kick dir sub_4425CF, >=4 throw/punch sub_442542(act-4))',
            'u16 bombKey', 'u8 row (kick START cell)', 'u8 col (kick START cell)'],
            'note': 'dir 0=Left,1=Up,2=Right,3=Down (sub_4425CF); act>=4 is punch/throw with dir=act-4. row/col is the kick START (contact) cell: sub_4425CF(bomb,row,col,dir) re-anchors the bomb there and slides it frame-by-frame (sub_4428F7) until blocked. Server also predicts the rest cell internally (solid cells & other live bombs block) for blast arbitration. Broadcast to ALL members including sender.'},
        ('S2C', 140): {'func': '0x4EC806/0x4E7716', 'fields': [
            'u8 objKey', 'u8 fromRow', 'u8 fromCol', 'u8 toRow', 'u8 toCol', 'u8 slot'],
            'note': '6B mirror of C2S 110 -> sub_4E7716 moves ground object (must include sender); returns 0 -> client sends C2S 148(slot, code=2).'},
        ('S2C', 141): {'func': '0x4ECAAA/0x5879E3/0x587F30', 'fields': [
            'u8 slot', 'u8 instId (poolIdx 0..249)', 'u8 typeId (CItemAttr index, stride 244B)',
            'if CItemAttr.fields[1]==0 and fields[2] in {97 Treasure, 99 Lucci}: u8 multiplier (1=normal), u8 pcroomFlag (0=normal) (mismatch -> C2S 148 code=3)'],
            'note': 'Authoritative pickup grant for C2S 111, broadcast to ALL. Picker clears its sub_4E91BC retry queue and runs sub_587F30 -> sub_587178 (all 4 effects f3..f6 for cat=1; active replace if f1>0; ride autofill by name1 via sub_4490D0). For Lucci (f2=99) / Treasure (f2=97), sub_5879E3 reads (multiplier, pcroomFlag) and passes them to sub_447E6C: sending (0,0) multiplies the Lucci award by ZERO — normal rooms MUST send (1,0). f2=98 (Alphabet) reads NO extra bytes. Peers remove CGOItem(instId) and mirror player(slot) stats.'},
        ('S2C', 142): {'func': '0x4EB01C', 'fields': ['u8 slot', 'u8 row', 'u8 col'],
                       'note': '3B break tile at map+76676+4*(row+15*col); null tile -> sub_4EAB99(slot,4) desync. Reserved for non-blast forced breaks (e.g. boss/skill): normal blast already breaks boxes locally inside sub_4E6AB4/sub_5868BD, so echoing 142 for a blast-broken box triggers desync code=4.'},
        ('S2C', 144): {'func': '0x4F267E', 'fields': [
            'u8 slotAct (low4=slot, hi4=act)', 'u16 px', 'u16 py',
            'if act==0: u8 b, u8 a, u8 flag',
            'if act==1: (NO tail! sub_44AF53 arg2 is EDI old-state, NOT reader)',
            'if act==2: (NO tail: SetPos + vftable+200 = sub_44DA8F enter bubble)',
            'if act==3: u8 flag (SetPos + vftable+204 = sub_44A18B escape ALIVE; flag!=0 -> 33-tick invuln +46164)',
            'if act==4: u8 killerSlot, u8 count, count * {u8 row, u8 col, u8 instId(poolIdx)}',
            'if act==5: u8 count, count * {u8 slot, u16 x, u16 y}',
            'if act==9: u8 b0, u8 b1, u8 b2 (SetPos + sub_4470E1(v5, b2>>4, b2&0xF, b0, b1); 8B total)',
            'if act==12: u8 targetSlot [+ u32 msgId ONLY on sender client (sub_446195 -> LABEL_59, NO hasVal byte!)]',
            'if act==14: u8 sndId (sound sndId+133), u8 flag (escape bubble)',
            'if act==15: 0B on peers (CGORescueCoinEffect + sound 141); ONLY on sender: u8 hasVal [+ u32 msgId if hasVal!=0]',
            'if act in {6,7,8,10,11,13}: (no tail; act=8 SetPos+vft+156/176; act=10 sub_448372 shield ON; act=11 sub_4483E9 shield hit/consume; act=13 = vftable+204(v5,0) escape without SetPos)'],
            'note': 'Server re-pack of C2S 113 (plus server-initiated act=4 from --bubble-timeout). act=1/2/13/14 go to OTHERS (sender already acted locally; act=1/2 strip 8B C2S tail); act=3 drops rescuerSlot (2B -> 1B) to OTHERS; act=12 goes to ALL (incl. target so target runs vtbl+204(target,1)) with u32 msgId ONLY on sender; act=15 goes to ALL (peers 5B base -> CGORescueCoinEffect + sound 141; sender additionally u8 v9 [+u32 msgId if v9>0]). act=4 MUST go to ALL (even with count=0) followed by S2C 158: credits killer via sub_4F18E1(killer,5), spawns scattered items via sub_4E2234, plays sound 28 and notifies components. act=0 strips optional trailing u32 msgId.'},
        ('S2C', 145): {'func': '0x4EA9CC', 'fields': [
            'u8 flag', 'if flag==0: u16 x, u16 y, u8 dirOrVal, u16 dist'],
            'note': '1B if flag!=0 (e.g. pre-start reset flag=1); 9B total if flag==0 (spawns CGODart). Mirror C2S 120 to OTHER members only.'},
        ('S2C', 151): {'func': '0x4F24A6', 'fields': [
            'u16 a', 'u16 b', 'u8 groups',
            'groups * {u8 cellCnt, u16 attrKey, [if cellCnt>0: cellCnt * {u8 instId, u8 col, u8 row}]}'],
            'note': 'Batch item drop; NOTE per-cell order is instId, col, row (col BEFORE row). Aborts the whole packet if target cell already has an item. Do NOT send for normal box-break drops (pre-assigned via itemSeed and spawned locally by sub_458500 on break).'},
        ('S2C', 154): {'func': '0x4F672F:154/0x4ECD11', 'fields': ['u8 row', 'u8 col', 'u8 slotDir (hi4=slot, low4=dir 0..3)'],
                       'note': 'Authoritative Drill reply to C2S 123 (sub_44B65D), broadcast to ALL including sender. sub_4ECD11: sub_4462EB(map,row,col) gate -> FixedBox sub_446258 with vtbl+84>=1 runs sub_45DA62 (damage anim 14 / break + itemSeed drop locally); MovableBox sub_4E3C56 re-anchors to (40*col, 40*row+39) + sub_45DB25; player(slot)=sub_4E0949(ctx,hi4) plays vtbl+88(dir+35). CGameStage has NO S2C 123 case: replying 123 is silently dropped. Do NOT send 142/151/181 for the broken box drop.'},
        ('S2C', 165): {'func': '0x4EAC12', 'fields': ['u8 slot', 'u16 x', 'u16 y']},
        ('S2C', 167): {'func': '0x4EE4DF', 'fields': ['u32 val', 'u8 count', 'count * u8 slot']},
        ('S2C', 170): {'func': '0x4EAA9C', 'fields': ['u8 typeId', 'u8 instId', 'u32 a', 'u32 b', 'u8 x', 'u8 y']},
        ('S2C', 173): {'func': '0x4EE764/0x4EB37A', 'fields': [
            'u32 a', 'u32 b', 'u8 dropRate', 'u8 count', 'count * {u8 typeId, u8 weightCnt}'],
            'note': 'Fills 100-entry drop table rolled by sub_585FF0.'},
        ('S2C', 174): {'func': '0x4EA592', 'fields': ['u16 val']},
        ('S2C', 180): {'func': '0x4EAC86/0x4E2338', 'fields': ['u8 instId (poolIdx)', 'u8 typeId', 'u8 row', 'u8 col'],
                       'note': '4B direct item spawn at cell (row BEFORE col); sub_585715 binds typeId, sub_5856C8 sets (row,col), sub_458500 spawns CGOItem.'},
        ('S2C', 181): {'func': '0x4EEC85/0x4E2234', 'fields': ['u8 slot', 'u8 instId (poolIdx 0..249)', 'u8 row (<=12)', 'u8 col (<=14)'],
                       'note': '4B carried-item scatter spawn (broadcast of C2S 142, NOT pickup!). Validates row<=12 && col<=14, empty walkable cell; sub_58575B marks pool active=1/owner=0x80000000, sub_5856C8 sets cell, sub_585731 reads typeId from pool+8, sub_458500 throws item from player(slot) pos to (40*col, 40*row+39), sound 55 on local slot. Never send for normal blast box-breaks.'},
        ('S2C', 146): {'func': '0x4EEB75', 'fields': ['u8 slotFlags (low4=slot, b6, b7)', 'u8 tileX', 'u8 tileY']},
        ('S2C', 149): {'func': '0x4EB0BB', 'fields': ['u16 componentId', 'remaining bytes: component-specific (vtbl+100)']},
        ('S2C', 166): {'func': '0x4F59E4/0x4F574C', 'fields': [
            'u8 mode', 'u32 stateSeed (-> this+64032)',
            'if mode==1: u16 id, raw[8] scores (-> C2S 129 u8=1)',
            'if mode in 2..5: u16 id, u8 subMode (read inside sub_4F574C -> C2S 130 u8=1)'],
            'note': 'mode==0: 5B total (sub_4F439E, no ack).'},
        ('S2C', 171): {'func': '0x4EC561', 'fields': ['u8 v1', 'u8 n0xF9', 'u8 n0xC_1', 'u8 n0xE_2', 'u8 n0xC', 'u8 n0xE_1']},
        ('S2C', 191): {'func': '0x4F0621/0x4AD3CA', 'fields': ['u8 slot'],
                       'note': 'Reads u8 slot -> nick j[153+slot], logs BannedByHack2/BannedByHack and returns to lobby (sub_4EAFC2).'},
        ('S2C', 156): {'func': '0x4ECDDB', 'fields': [
            'u8 ghostSlot (0..7)', 'i8 slotFlags (low4=ownerSlot, bit7=1 -> spawn)',
            'if slotFlags < 0 (bit7=1): u8 row, u8 col (ROW FIRST: px=40*col, py=40*row+39)'],
            'note': '2B (bit7=0: update ghost+104=ownerSlot & ghost+92=uidByte only) or 4B (bit7=1: sub_456811 spawns "Game/Ghost" at this_6[16095]+8+2500*ghostSlot). Also records this+64232+12*ownerSlot = ghostSlot.'},
        ('S2C', 157): {'func': '0x4ECEF0', 'fields': ['u8 ghostSlot (0..7)'],
                       'note': 'Ends ghost[ghostSlot] (this_6[16095]+8+2500*ghostSlot): if active(+8)!=0 -> vtbl+88(ghost, 17) fade-out anim + sfx 35; if !sub_4567CE(ghost) clears UDP peer map this+3*ghost[26](ownerSlot)+16058 = -1. Server sends on mid-game player leave/disconnect.'},
        ('S2C', 158): {'func': '0x4F13F5/0x4E0C44/0x44A253', 'fields': ['u8 slot'],
                       'note': 'REAL DEATH: sub_44A253 is the ONLY function in CA.exe that sets player+50416 (this+12604)=1! Sets anim 43, computes ghost-revive item quota sub_5857C6/(rand()%2+2), detaches mount (sub_447651), deactivates collider sub_444A39(p,1); fires RebirthToGhost UI message when survival component dword_929D68!=0. Send AFTER S2C 144 act=4 on every bubble pop death.'},
        ('C2S', 145): {'func': '0x4EA141', 'fields': ['u8 ack (==1, reply to S2C 182)']},
        ('S2C', 182): {'func': '0x4F672F', 'fields': [], 'note': 'Empty payload; client switches to stage 13 (CGameStage), loads map, then auto-replies C2S 145(u8=1).'},
        ('S2C', 148): {'func': '0x4F2F8B', 'fields': [
            'u8 a (read first, unused for dispatch)',
            'u8 b (read second, unused for dispatch)',
            'u8 panelKind',
            'if panelKind == 1: u8 slot, u8 ignored   (CGOGameResultGuildSurvival path, j[2002]==10)',
            'loop (12 slots, j=612/4 iterations):',
            '  u8 entryKind',
            '  if entryKind == 2: u8 x3, u16 (solo/ALT path)',
            '  else: u32 a, u8 b, u8 c, u8 d, u8 e, u32 f, u8 g, u32 h, u32 i, u16 j2, u8 k',
            '        [, u8 extra if sub_5CEA88(9) != 0]',
            '  then per-entry tail: u16, u16, u32'],
            'note': 'CGameStage vtbl+344. Three leading u8 before any branch; panelKind selects the guild-survival (1) or standard scoreboard layout. The 12-entry loop is sub_6974B0(entryKind) with two distinct bodies -- entryKind==2 is the short three-u8 + u16 form. Reconstructed by reading the reader calls in order; no field here is inferred from a name.'},
        ('S2C', 190): {'func': '0x4F054D', 'fields': []},
        ('C2S', 71): {'func': '0x4A63C9', 'sites': ['0x4A63C9'],
                      'fields': ['u8 a1  (僅頻道模式 128；sub_695630 直接寫入)'],
                      'callers': ['CSelectUserDlg (line 199359)', 'channel-mode branch (line 197226)', 'line 176114'],
                      },
        ('S2C', 268): {'func': '0x4B9E20', 'helper': '0x5832DB',
                       'fields': ['u8 count', 'count x {u32 a, u32 b, u32 c}'],
                       'note': 'sub_4B9E20 reads u8 count (sub_6974B0), then loops count times through '
                               'sub_5832DB, which reads three u32s (sub_697580) and appends them.'},
        ('S2C', 193): {'func': '0x4B95B0', 'fields': ['smartstream(fxstock.ini LE payload) — NO hasUpdate byte']},
        ('S2C', 200): {'func': '0x4B95F7', 'fields': ['smartstream(stringtable.ini LE payload) — NO hasUpdate byte']},
        ('S2C', 210): {'func': '0x4B966A', 'fields': ['smartstream(packagemap.ini LE payload) — NO hasUpdate byte']},
    }
    UDP_VERIFIED_LAYOUTS = {
        ('C2S', 0): {'func': '0x4E9554', 'fields': ['u8 (localSlot ^ peerByte(slot))', 'raw[4] packedState LE (slot|x<<4|y<<14|act<<24)', 'u8 seq']},
        ('C2S', 1): {'func': '0x4E9554', 'fields': ['u8 localSlot', 'u8 slot', 'u8 peerByte(slot)', 'u8 act', 'u16 x', 'u16 y', 'u8 f28', 'u8 f32', 'u8 f36']},
        ('C2S', 2): {'func': '0x4E8FDD', 'fields': ['u8 localSlot', 'u8 ((slot<<4)|(attr&0xF))', 'u8 f8', 'u16 x', 'u16 y']},
        ('C2S', 3): {'func': '0x4E9554', 'fields': ['u8 srcCheck', 'raw[4] packedState LE', 'raw[16] extra', 'u8 f64', 'u8 f68', 'u8 seq']},
        ('C2S', 4): {'func': '0x57928D', 'fields': ['u8 localSlot', 'u16 objId', 'vtbl+136 virtual payload']},
        ('S2C', 0): {'func': '0x4ECF93', 'fields': ['u8 srcCheck', 'raw[4] packedState LE', 'u8 seq'], 'note': 'total inner UDP len incl op = 8; anti-replay drop if seq<=last && last-seq<10'},
        ('S2C', 1): {'func': '0x4ECF93', 'fields': ['u8 srcSlot (==sender localSlot)', 'u8 slot', 'u8 peerByte(slot)', 'u8 act', 'u16 x', 'u16 y', 'u8 f28', 'u8 f32', 'u8 f36'], 'note': 'total len = 13'},
        ('S2C', 2): {'func': '0x4ECF93', 'fields': ['u8 srcSlot (==sender localSlot)', 'u8 slotNibble', 'u8 attr', 'u16 x', 'u16 y'], 'note': 'total len = 9; CGameStage only (CLoginStage UDP 2 is unrelated)'},
        ('S2C', 3): {'func': '0x4ECF93', 'fields': ['u8 srcCheck', 'raw[4] packedState LE', 'raw[16] extra', 'u8 f64', 'u8 f68', 'u8 seq'], 'note': 'total len = 26'},
        ('S2C', 4): {'func': '0x57A288/0x579EA0', 'fields': ['u8 senderSlot (==localSlot)', 'u16 objId', 'vtbl+132 virtual payload']},
    }
    for (direction, op_num), vlay in VERIFIED_LAYOUTS.items():
        key = 'c2s' if direction == 'C2S' else 's2c'
        if not any(ent['proto'] == 'TCP' for ent in ops[op_num][key]):
            name, desc = NAMES[direction].get(op_num, (f'TCP_{direction}_{op_num}', ''))
            ops[op_num][key].append({
                'proto': 'TCP', 'name': name, 'desc': desc, 'stages': [], 'site_count': 0,
                'default_mode': 2, 'variants': [{'fields': [], 'stages': []}],
            })
        for ent in ops[op_num][key]:
            if ent['proto'] == 'TCP':
                ent['verified_layout'] = vlay
    for (direction, op_num), vlay in UDP_VERIFIED_LAYOUTS.items():
        key = 'c2s' if direction == 'C2S' else 's2c'
        for ent in ops[op_num][key]:
            if ent['proto'] == 'UDP':
                ent['verified_layout'] = vlay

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
