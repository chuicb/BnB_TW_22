
---

## 10. 重要複合結構深入解析

### 10.1 S→C op 70：`PUserInfoResult`（`PUserInfoResult::sub_4368BF`） [已驗證]

- **觸發**：C→S op 70（`u8 type`（常見為 `2`）+ `str targetName`）。
- **分派**：不走 Stage switch，而是由 `CMainWnd::sub_5AF30E` 的 `CPacketCreatorImpl<PUserInfoResult, enGameServerPacket, 70>` 產生，跳過 2B opcode 後呼叫 `vft+12`（`0x4368BF`）。
- **讀取原語**：全部透過 `sub_436747(pkt, dst, size)`（POD 固定長度：`1/2/4` bytes，依 Mode 純量 XOR）與 `sub_43672B(pkt, cstr)`（`str`）。
- **首欄位開關**：第一個 `u32`（寫入 `this+0x24`）若為 **`0`，整個封包到此結束**（查無資料／失敗）；若非 `0`，才繼續讀取後續所有欄位。
- **台版條件**：
  - `this+0x1C == 1` 時才讀 `this+0x20`（`u8`）。
  - 中國專用 `Region(4)` 字串（`this+0x134`）在台版**不讀**。
  - `Feat(9)=True`（台版成立）：讀取 **固定 10 次**迴圈，每次 `{ u32 (this+0xD8+i*4), u8 (this+0x100+i), u32 (this+0x10C+i*4) }`（每輪 9 bytes，共 90 bytes）。
  - `this+0x1E0`（`u32`）若非 `0`，才讀後續 3×`u32` 等擴充區塊。

> 完整逐欄位（含 `this+偏移` 目的成員位址與條件）請見第 9 章 op 70 條目與 `protocol/opcodes.json`（`opcodes["70"].s2c[0].variants[0]`）。

### 10.2 時間炸彈活動：op 146（C→S）與 op 183（S→C） [已驗證]

- **RTTI 模板名稱**：
  - `CPacket<PTimebombClient, enum enGameServerPacket, 0x92>`（十進位 **146**，C→S）
  - `CPacket<PTimebombServer, enum enGameServerPacket, 0xB7>`（十進位 **183**，S→C）
- **C→S 146**（7 個發送點，`sub_50AA67` / `sub_50B7D0` 等）：以 `u8 cmd` 開頭；常見變體為 `w_u8(4)`（單一子指令）或 `w_u8(3), w_u8(arg1)`。
- **S→C 183**（`PTimebombServer::sub_4379BA`）：
  ```text
  u32 type                              ; this+0x1C
  if ((type - 2) <= 1)                  ; 即 type == 2 或 type == 3（無號比較）
      u32 value                         ; this+0x20
  ```
  （註：`CGameStage` switch 中另有 op 146 的 S→C case，讀取 3×`u8`；實務上以全域模板工廠優先攔截 op 183。）

### 10.3 槽位成員狀態（CSessionStage / CSlotStage）與好友名單：S→C op 102 / 103 [已驗證]

**同一組 opcode 在聊天系與會話系 Stage 中各自覆寫虛擬槽位**，切勿混用：
- **`CSessionStage`（`0x4B7DF2`）op 102 → `vtbl+328`、op 103 → `vtbl+336`**：
  - 在 **`CPrepareStage` / `CSlotStage`** 中，`vtbl+328 = CSlotStage::sub_4B89E4`：解析**單一筆** `CSetPlayerOnPreparePacket`（`0x4376E4` = `CSetPlayerPacket` `0x437337` + `CSlotAccessoryPacket` `0x437484`），內含槽位、`uid`、`raw[3] slotBits`、`CUser` 摘要（`sub_4A42E8`：`str nick` + 等級/經驗/Lucci 等 13 個純量）、台版 `Feat(15)=True` 的 `str + u32`，以及三段配件/道具計數陣列（完整欄位見 §9.2 op 102 `verified_layout`）。
  - `CPrepareStage::vtbl+336 = sub_4D4154`：先由 `CSessionStage::sub_4B789B` 讀取 `i8 slot`（`<0` 表離開）、`u32 uid`、`u8 banFlag`（`LeaveObserver` / `BannedBySuperChief`），再讀 `u16`、`u8 slotFlags`（bit7 旗標）。
- **`CChatStage` / `CLobbyStage`**：op 102 / 103 覆寫為好友名單／好友狀態更新（`Buddy_List` / `Buddy_Update`；`CLobbyStage::vtbl+328 = sub_4C224D`、`vtbl+336 = sub_4C11E8`）。

### 10.4 資源表同步：Stage B（189/2/1/53）、頻道表（10/76）與大廳三表（193/200/210）[已驗證]

| 時機 | 版本比對位置 | 客戶端索取（C→S） | 伺服器下發（S→C） | 外層格式 |
|---|---|---|---|---|
| **Stage B** | C→S 0 的 4×u32（第 4 個為 clientBuild） | **0** | **189 / 2 / 1 / 53** | `u8 hasUpdate` [+ `smartstream`]（op 53 無客戶端版本槽，恆下發） |
| **選頻道** | `channel2_%03d%s.ssd` 的 Adler32 | **9**（u32 hash） | **10**（主動推播）/ **76**（回應 op 9） | **10**：`u8 hasUpdate` [+ `smartstream`]；**76**：`u32 hashEcho` + `u8 hasUpdate` [+ `smartstream`] |
| **進大廳** | S→C 16 內的 3 個 u32 版本 | **276**（fxstock） | **193**（`sub_4B95B0`） | **直接 `smartstream`，無 `hasUpdate`** |
| **進大廳** | 同上 | **278**（stringtable，`sub_59449A`） | **200**（`sub_4B95F7`） | **直接 `smartstream`，無 `hasUpdate`** |
| **進大廳** | 同上 | **281**（packagemap，`sub_5943FB`） | **210**（`sub_4B966A`） | **直接 `smartstream`，無 `hasUpdate`** |

- **S→C 278 不是資源下發**：大廳中的 S→C 278（`CLobbyStage::sub_4C5863`）是拍賣物品到期通知（`UMItemExpired1` / `UMItemExpired2`：`str, u32, u32…`）。
- **S→C 48 不是房間清單**：`CStage::sub_4B9CED → sub_529E8D` 是**商店伺服器導向**（`CannotConnectToShopServer`：`u8 ok`，為 1 續讀 `u8, u32, u32 ipLE, u16 port`）。
- **S→C 83 是房間詳細資訊彈窗**（`CRoomDetailInfoDialog`），非房間清單。
- **編碼差異提醒**：網路封包本體是 **Big-Endian + Mode 純量 XOR**；但 **`COSmartStream` 解壓後的內容（`CISmartStream`）是 Little-Endian 且不做純量 XOR**（`sub_6995F0` LE u16、`sub_699610` LE u32、`sub_6997B0` LE u32 長度字串）。實作資源下發時切勿混用兩種位元組序。

### 10.5 聊天、喇叭、房間與開局核心封包配對 [已驗證]

以下配對均直接核對 `CChatStage` / `CLobbyStage` / `CChattingStage` / `CPrepareStage` / `CGameStage` 的發送端與接收端反編譯碼（**注意 C→S 與 S→C 同號 opcode 語意完全不同**）：

| 功能 | C→S（客戶端發送，Normal Mode 2） | S→C（伺服器下發，Normal Mode 3） |
|---|---|---|
| **地圖解鎖（stage 10 OnEnter）** | **40**：`u8 0`（`CSelectServerStage::sub_56DBA5 → sub_4A29A1`，重連進 stage 10 時即送） | 僅回 **50**：至 EOF 每筆 `u32 mapId + 15×u8`（`sub_4A27CB`）＋ **20**：Top-10 `u8 n × {u32 score, u16 id}`（`sub_4B9D2B` 僅存 `i<10`，依真實 `UserProfile` `(-exp, uid)` 排序）。**不可回 78/82/85/86（stage 10 丟棄）**；stage 10 無聊天窗，歡迎 **21** 延至 stage 11 `64/80/301` |
| **進大廳（stage 10 → 11）** | **6**：`u8 n × {str acct, u32 uid_v18, u32 v23} + u8 flag + u32 localSk1 + u32 localSk2`（`sub_5D893D`） | **16**：`u8×2, u32×7, str chName, u32 n(≤12) × {u8 pageSlot(0..11), u32 uid, str nick}`（`sub_4BB82A`，**不切 Stage**；`sub_5935DC` 為**固定 12×28B 陣列**，`28*pageSlot` 無邊界檢查，僅列同 `(world, channel)`）→ 緊接 **13**：`u8 tabFlags`（`vtbl+192 → sub_56A9DA → sub_4B96B1 → stage 11`）。op6 以 `(acct[0], uid_v18[0])` **一次性核銷**導向票券；缺票／重放／過期／`v23==0` 直接斷線 |
| **大廳房間目錄 / 在線名單（stage 11 OnEnter）** | `CLobbyStage::sub_4C99DC` 自動送 **64**：`u16 startRoomNo`（→ `sub_4A48F2`）＋ **80**：`u16 startUserIdx`（→ `sub_4A496F`）＋ `[301]` | **82**：`u16 roomNo, u32 roomId, str title, u8 hasPwd, u8 f20, u8 started, u16 mapId, u8 mode, u8 f2002, u8 cur, u32 group, u8 fTail`（`0x4C1E57→sub_4C1B1B`；各 `(world, channel)` **獨立 `room_no` 空間**，每頁 **50 房** `[start, start+50)`）；**78**：自 `startUserIdx` 起同頻道最多 **12 人**，`u32 n(≤12) × {u8 pageSlot(0..11), u32 uid, str nick}`（`sub_5935DC`）；首次 `lobby_ready` 補歡迎 **21** |
| **房間目錄增量 / 移除** | （伺服器主動推播給大廳旁觀者） | **85**：`u16 roomNo, u32 roomId, u8 mask` + 依 **`01`(started:u8)→`02`(mapId:u16,group:u32)→`04`(mode:u8)→`08`(f2002:u8)→`20`(hasPwd:u8)→`10`(title:str)→`40`(f39:u8)→`80`(title:str,hasPwd:u8,cur:u8,0:u8)** 順序（`0x4C3ED0→sub_4C32E4`）；**86**：`u16 roomNo, u32 roomId`（`0x4C2722→sub_4C20E9`，roomId 相符才清 inUse） |
| **公開聊天 / 一般喇叭** | **16**：`str msg`（先經 `sub_5C8E49` filterstr 過濾；`sub_4AD598` 防洗頻：連續 ≥4 次警告 `DontAbuse`，≥6 次鎖 30 秒 `CantChat30Sec`） | **21**：`str from`；若 `from` 以 `"//"` 開頭再讀 `str msg`；`u8 colorFlag`（`sub_4B070C`，`colorFlag != 0` 用 `RGB(255,216,0)` 金黃色） |
| **彩色喇叭（喇叭道具類型 15）** | **72**：`u8 kind(1..5)`, `u8 15`, `str msg`（`sub_4A3E36`；檢查道具庫存，不足彈 `CNoSpeakerDlg`） | 同走 **21** 聊天廣播 |
| **密語（Whisper）** | **20**：`str targetNick`, `str msg`（`sub_4AD598`，本地回顯 `sender -> target : msg`；伺服器消毒 ≤160 字元，前導 `/` 先補空白再截斷） | 目標於**同一 `(world, channel)`** 在線以 **21** 轉送；跨頻道／離線回 **24**：`u8 code(0)`, `str nick`（`sub_4AE106`；`NotInSameChannel`）。op16 大廳聊天僅送同頻道 `lobby_ready` 且不在房內者；房內 op16 僅送同房成員 |
| **查詢玩家位置** | **71**：`u8`（`sub_4A63C9`） | **71**：`u8 found`；若 `found!=0` 續讀 `str nick, u8 state(1..6), u32, str, u16, str`（`sub_4ACB63`：`LoggedToLoginServer2` / `LoggedToBnBShopServer2` / `UsingChannelWaitRoom` / `UsingGameNow` / `Exchange` / `Practice`） |
| **邀請入房** | **21**：`u16 roomNo`, `u32 roomId`, `str targetNick`, `[u8 1]`（`CChattingStage::sub_4B4F83` / `CPrepareStage::sub_4DB16C`；`CantInviteSelf` / `RoomLeaderOnly`） | **25**：房間邀請／房已解散通知（`ReceiveInvite` / `RoomDestroyed` / `ReceiveInviteExchange`） |
| **加入 / 快速進房** | **76**（無密碼 `sub_4C4D93`）：`u16 roomNo, u32 roomId, [u8 if mode==128]`；**76**（密碼窗 `CSessionPasswdDlg` `sub_4C7D37`）：另接 `str pwd, u8 nAcc × u8 charOr12`；**67**：`u16 roomNo, u32 roomId`（斜線指令） | **80**：`u8 code`（**0**=切 stage 12；**1**=`WrongPassword`；**2**=`CantJoinRoom` 已滿/已開局/頻道滿/**跨頻道 `roomId`**〔op67 失敗同回 80；顯式跨頻道 `roomId` 絕不回退匹配本頻道同 `room_no` 房間〕；其他=`InvalidGrade`/`InvalidLucci`）；**81**：`u8 code`（裝備檢查 `DontHaveTMItemJoin` 等）；成功後對新房員**延後一批**補 **93 + 102 + 104**，對既有房員立即補其 **102 + 104** 並對大廳推 **85(0x80)** |
| **建立房間 / 改房名** | **75**（`CCreateDlg` 一般建房，`sub_4CD379`）：`str title, str pwd, u8 mode, u8 nLocal × u8 charOr12, u8 f2002, u32 mapGroup`；**81**（舊版/快速建房 `sub_4CCCE2`）：`u8 nPlayers × u8 charOr12 + u32 createFlags`；**94**：`str title`（`InvalidRoomName`） | **79**：`u8 code`（`0` 成功續讀 **`u16 roomNo`（房間表索引，非 chief_slot！）**, `u32 roomId, u8 mode, u8 f2002, u8 f2014` 切 stage 12；`1..8` 錯誤無額外負載）；**93**：`str title, str pwd, u8 mode, u8 f2002`（`sub_4D6BC2`；`RoomInfoChanged`）＋大廳 **85(0x10)** |
| **準備室槽位／換隊／準備** | **88**：`u8 (slot<<4)\|color`（`sub_4D2A67`）；**89**：`u8 slot, u8 charId`（`sub_4D2AFD`；有效列 `0..10`，`12`=隨機由伺服器解析為單一有效 id，越界拒絕）；**90**：`u8 (slot<<4)\|ready`（`sub_4D2BB8`）；**95**：`u8 slot, u8 a3, u8 a4, u16 a5`（`sub_4D2716`） | **105**：`u8 (slot<<4)\|color, u8 chief, u8 (slot2<<4)\|color2`（`sub_4D4434`）；**106**：`u8 slot, u8 charId(已解析 0..10), u8 extra=0`（`sub_4D35DA`）；**107**：`u8 (slot<<4)\|ready`（`sub_4D2888`）；成員完整狀態 **102**、槽位旗標 **104**（`i8 slot, raw[3], u8 chief`） |
| **投票踢人（強制退場）** | **91**：`u32 targetUid`, `u8 reason`（`sub_4B4A3E` / `sub_4DAE65`）；**92**：`u32 targetUid`, `u8 agree`（`sub_4B3310`） | **110**：`u32`, `str`（彈出投票窗 `sub_4D54B1`）；**111**：`u8 code`（`BanUser` / `CannotBan` / `BanReflect`） |
| **準備室開局與遊戲載入** | **93**（房長開始鈕 `0xDAC`：`[u32 mapGroupIdx, u32 mapSubIdx, u8 0, u32 curMapGroup, u8 teamFlag, …] + u32 mapGroupCookie`，`sub_4D5DB1 → sub_4DF2EC`）；**86**（非房長主按鈕：`u8 flag, u32 cookie`）；**87**（選圖：`u16 mapId, u32 group`，`sub_4D1E59` → **109** + 大廳 **85(0x02)**）；**96**（練習：`u8 idx, u8 flag`）；**145**：`u8(1)`（載圖完成回應 S→C 182）；**150**：空負載（`sub_4D2D9E`） | 失敗回 **112**：`u8 code`（1=`CantDecideMap`, 2=`AllMustReady`〔含**非房長**按 93〕, 3=`SmallPlayerNo`, 4=`SmallMapPlayer`〔`.i16 raw[5]` 人數上限〕, 5=`SmallTeamNo`〔全員同 `effective_team`〕, 6=`TeamDoesntMatch`, 7=`PremiumOnly`）；`.i16 raw[2]==1` 為 **FFA**（`effective_team(s)=s`，如 Village00 298），`raw[2]>=2` 為隊制（如 ExVillage02 72=2 隊、Camp01 18=4 隊）；**op87** 換圖先夾取越界隊色，對每名變更成員**先發 104 再發 109**。成功**第 1 批**下發 **109**（`u16 mapId, u32 group`）→ **113 `Game_LoadMap`**（非空！8 槽 `CUser` 摘要＋每局**新抽 `itemSeed`**＋`mapId/mapName`＋`spawnCount=8×9B (slot, slot%nspawn, charId, effective_team, 0, val)`＋`f2002(::j[2002])`＋`hasEsfn[+ss]`，切 stage 13，詳 §7.4）＋大廳 **85(0x01)**；**第 2 批**（等 C→S 14 或 ~250ms 後）才發 **182**（空，僅 stage 13 處理）；每次 C→S 145 廣播 **136**（`u8 slot`），收齊全員後下發 **135 `Game_RoundStart`**（seed, localSlot, 計時, MTUDP relayIpLE/port + 10×3 候選位址）；對局中斷線／離房下發 **157 `Game_GhostSlotEnd`**（`u8 ghostSlot`，`sub_4ECEF0`：幽靈池設 `anim=17` 消散並清對應 `ownerSlot` UDP 映射）；**124**：`u8 code`（`InvalidTMItem` / `InvalidGrade`） |
| **UDP 逾時 / 伺服器中繼協商** | **149**：`u8 peerSlot`（打洞逾時，本地已開 `sub_5ECBF0`）；**147**：`u8 peerSlot, u32 elapsedMs, u8 udpMode`（收包逾時，本地未開；皆 `sub_57BEF6`） | 以 `Room.relay_links` 去重補齊有向邊：**149** 僅對 `peerSlot` 發 **125(`u8 senderSlot`)**；**147** 對雙方各發 **125(`u8 peerSlot`)**（僅 stage 13 處理）。啟用後雙方改發 `[myUidBE][peerUidBE][raw inner]` UDP 副本至伺服器，伺服器剝 8B 前綴後轉發 raw inner（詳 §5.3）。嚴重斷線另可發 **190**（空，`BadNetwork` 離局）／**191**（`u8 slot`） |
| **對局權威鏡像與控制封包**（詳 §5(5b)、§7.5） | **107**：放水球（9B／`b5` 14B，`sub_4E8AEF`）；**109**：水球卡牆／中鏢（6B `[u16 bombKey,row,col,u16 delayMs]`，**毫秒**）；**110**：推地面物件（6B，未本地執行）；**111**：地面道具拾取請求（3B `[slot,instId,typeId]`，未本地套用）；**112**：踢球接觸（3B `[slot,row,col]`，`sub_4E8C5B` **row 在前**）；**113**：角色動作（`u8 slot\|act<<4, u16 px, u16 py`＋依 act 尾段：`act=0` 主動道具核銷／`pre_deducted`、`act=2` 進水球、`act=3` 脫困存活 `[rescuerSlot\|255,flag]`、`act=4` 受害者死亡噴裝 `[killer\|255,n×{row,col,instId}]`、`act=8` SetPos 0B、`act=9` SetPos+3B `sub_4470E1`、`act=10` 護盾生效 0B、`act=11` 護盾消耗 0B、`act=12` 情侶針 94、`act=14` 造型針 95..105、`act=15` 復活幣 106 特效〔**非自救**〕）；**120**：飛鏢（8B，已本地建立）；**123**：**鑽地機破箱** 3B `[row,col,(slot<<4)+dir]`（`sub_44B65D`，高 4 位元 `slot`、低 4 位元 `dir`，ItemDrill 118 / `f2=27`，未本地破箱）；**125**：箱子互動診斷 4B（`sub_4E8E54`）；**108 / 134 / 138**：槽位佇列 9B / 8B / `2+2n` B；**126**：未受困者接觸 `Game/Ghost` 幽靈槽 `u8 ghostSlot(0..7)`（`sub_4F3D22 @0x4F3F4F`，重疊 ≥400px²，**單向、無對局 S→C、不扣針**；有坐騎→113 act=2，無坐騎→113 act=4 立即死）；**129 / 130**：`u8 ack(=1)`；**131**：`u8 n × {slot,y,x}`；**136**：`u16, raw[20]`；**137**：`u16, u32`；**141**：3B；**142**：持有物噴出 4B `[slot,instId,row,col]`（綠惡魔／生存／刺蝟，**不扣能力**）；**143**：`str, u8, u8`；**148**：`u8 slot(255=自己), u32 uid, u8 code`（`sub_4EAB99`） | 權威鏡像：**107→138**（全員，22B＋選配，Chebyshev≤1、`BomberAttr` 水球上限＋權威火力覆寫＋指派 `bombKey`；`0x80`=穿透、`0x40`=遙控須額度、`0x20`=拳套丟自有球）；**109→137**（僅球主／≤5s 踢球者／近期發鏢者；`delayMs==0` 立即引爆，`>0` 以 `min(3000,delayMs)`ms 排程）；**110→140**（全員含發送者，同 6B；緊鄰＋每箱 0.15s 冷卻）；**111→141**（全員，先到先吃＋能力鏡像，`f1==0 && f2∈{97,99}` 補 **`(mult,pcroom)=(1,0)`**，`(0,0)` 會令 Lucci×0，`f2=98` 無尾段）；**112→139**（全員，`slot\|dir<<4, bombKey, row, col`）；**120→145**（須 Dart 額度，**排除發送者**，`u8 0`＋8B）；**123→154**（**全員含發送者**同 3B，`sub_4ECD11` 播 `dir+35`＋`sub_45DA62`；多耐久箱 `-1 HP`，破箱**保留** `itemSeed` 掉寶；**嚴禁回 S→C 123** 或補 142/151/181）；**125**：同房去重記錄；**126**：校驗 `ghostSlot<8` 與存活未受困後僅記錄（不轉發）；**142→181**（須 `greendevil_allow` 窗內，col-major Fisher-Yates 重排，僅釋出池所有權）；**113→144**（`act=0/1/2/6/7/8/9/10/11/13/14` 給**其他端**〔`act=1/2` 去 8B 尾段；`act=9` 保留 3B；`act=10` 須 Shield 91 `shield_pending`、`act=11` 須 `shield` 生效中並消耗〕；`act=3` 須受困，2B→1B 給其他端，`flag=1` 須持 86 且 `target=255`、`flag=0` 須同 `effective_team` ≤64px；`act=4` 敵隊 ≤96px 或逾時，仲裁噴裝不扣能力→**全員** `144 act=4`＋**158** 真正死亡；`act=12` 存活未受困者持 94 救同 `effective_team` 受困者→**全員**收 `[target]`、本人補 `u32 msgId`；`act=15` 須 `f2002==14` 且存活未受困持 106→其他端 5B、本人 `+v9[+msgId]`，不修改死亡／受困集合）。下發事件：**142** 強制破磚 3B（非爆炸／非 Drill 破箱用）、**151** 批次掉寶（每格 `{instId,col,row}`）、**154**（Drill 權威回應 `sub_4ECD11`）／**156/157/158/165/167/170/173/174/180/181**（**156**=幽靈池同步 `[ghostSlot, slotFlags(b7=生成, low4=ownerSlot), (row,col) if b7]`、**157**=幽靈消散＋清 UDP 映射 `[ghostSlot]`、158=真正死亡 `sub_44A253`、180=定格生成 `[instId,typeId,row,col]`、181=持有物噴出 `[slot,instId,row,col]`）；**146** 地圖物件、**149** `u16 componentId`＋元件自解析、**166** 小回合切換（→ **129/130**）、**171** 6B 狀態。注意 **S→C 148**（`sub_4F2F8B`）為擊殺面板，與 C→S 148 **完全不同** |
| **回合結算 / 離房回大廳** | **113 act=4**／**`--bubble-timeout` 逾時**（最後存活觸發自動結算）；**78**：空負載（`sub_5AA580`；準備室離房或結算確認，客戶端本地切 stage 11 並重送 64+80） | 存活 `effective_team`（FFA 為存活人數）`≤1` 時設 `round_ending`、擋下 107/110/111/112/120/123/126/142，並結算 `UserProfile`（勝 `wins+1, exp+100, lucci+50*max(1,mult), grade=max(grade,1+exp//1000)`；敗 `losses+1, exp+20`），待 `round_end_delay`（預設 4.0s）後；回合結束**第 1 批**發 **153**：`u8 resultKind(==3→stage 19；!=3→stage 12), u8 f93, ≤3×{u8 empty[+raw[3]]}`（`sub_4F2D1A`）＋大廳 **85(0x81)** 並清空 `relay_links`，**第 2 批完整重建 8 槽**：**93 → 102(全部佔用槽) → 104(全部佔用槽) → 103(全部空槽) → 104(房長) → 109(map,group)**；收到 **78** 時對本人回 **78** 在線名單，對其餘房員發 **103**（`i8 -1, u32 uid, u8 0, u16 0, u8 0x80\|oldSlot`）＋ **104**（房長移交首位成員；對局中離房發 **157**）；房空對大廳發 **86** |
| **天梯配對 / 外掛斷線** | — | **118**：空（`LadderWait`）；**119**：空（`LadderCancel`）；**191**：`u8 slot`（大廳 `sub_4AD3CA`／對局 `sub_4F0621` 查 `j[153+slot]` 玩家名，`BannedByHack` / `BannedByHack2`） |

> **同 TCP 批次禁忌（`[P0]`）**：以下切 Stage 封包**絕對不可**與後續新 Stage 封包在同一次 TCP 寫入中發出，否則客戶端會在舊 Stage 分派整批而丟棄後段（`emu_server.py` 以 `need_prepare_sync` 於下次 C→S 14／準備室操作時補發，182 另設 250ms 保底計時器）：
> - `S→C 79(code=0)` / `S→C 80(code=0)` / `S→C 81(code=0)`（→ stage 12） **✕** 同批 `93 + 102 + 104`
> - `S→C 113`（→ stage 13） **✕** 同批 `182`
> - `S→C 153`（→ stage 12） **✕** 同批 `93 + 102 + 104`
> - stage 10 的 `C→S 40` **✕** 回 `78 / 82 / 85 / 86`

> **聊天斜線指令分派**：以 `/` 開頭的輸入先交給各 Stage 的 `vft+280`（`CChatStage::sub_4AEE8E` → `CChattingStage::sub_4B4F83` / `CLobbyStage::sub_4C50C4` / `CPrepareStage::sub_4DB16C`）。基底 `CChatStage` 指令（`/ignore`、`/autoready`、`/help` 等）多為純本地操作不發封包；房間相關指令（邀請、踢人、改房名、快速進房）才會觸發上表 C→S 封包。

---

## 11. 參考實作使用指南與驗證結果

### 11.1 目錄結構

```text
protocol/
  opcodes.json        # 298 個有效 opcode 的雙向變體、verified_layout、RTTI 類別歸屬與 csysstr 線索
  csysstr.json        # 5,335 條繁中系統字串（由 csysstr.ssd 解出）
  stringtable.json    # 114 筆道具/資源字串（由 stringtable.ini 解出）
  filterstr.json      # 30 筆禁語過濾規則（由 filterstr.ssd 解出）
server/
  bnb_codec.py        # 完整線路編解碼器（純 Python 標準庫；含 TCP m0..3、CRC8/32、Adler32、MTUDP 封框）
  bnb_resources.py    # CISmartStream LE 資源讀寫器 + Fx.idx v15 鏈式 XOR 解碼 / 319 張地圖表
  bnb_map.py          # CData 串流密碼/CRC32 + Fx.idd mmap 唯讀倉儲 + .i16 地圖/ObjectTable/TileInfo 解碼（319/319 通過）
  bnb_sim.py          # ItemAttr(含 60% 噴裝率/ships)/BomberAttr 解析 + PlayerLoadout/apply_pickup/release_item(no-op 不扣能力)/use_action_type_ids/consume_active + CItemBoxOwner LCG 預分配掉寶 + 單快照十字連鎖爆破 + 滑行停球格預測
  emu_server.py       # 三埠 asyncio 參考伺服器（登入 :8510/tcp + 頻道/大廳/準備室/開局 :8520/tcp + MTUDP 中繼 :8521/udp）
  bnb_inspect.py      # 封包檢視器（hex / log / pcap / pcapng、TCP 重組、自動模式、重同步、113/135/MTUDP 精確解碼）
  test_bnb_codec.py   # 17 項線路/密碼學單元測試（含獨立手算 golden frames、邊界與 >1 MiB 拒絕）
  test_bnb_resources.py # 8 項資源容器單元測試（含 channel2 客戶端特例、packagemap、esfn 與 Fx.idx 地圖表）
  test_bnb_map.py     # 7 項 .i16 地圖單元測試（CRC/1–3B 尾加解密往返、ObjectTable/TileInfo、raw[2] 隊數/raw[5] 人數上限/多耐久箱 HP、Village00/Camp01/ExVillage02、全 319 圖 CRC+EOF+出生點掃描、毀損密文拒絕）
  test_bnb_inspect.py # 10 項檢視器端到端測試（分片、亂序重傳、中途重同步、113 地圖名門檻、8B 中繼與 9B 前綴 keepalive、大廳目錄與對局 TCP C→S 67/76 雙變體/107–113/120/123/125/126/129–131/134/136–138/141–143/147–149、S→C 20/78/80/125/137–142/144–146/149/151/153/154 Drill/156/165–167/170/171/173/174/180/181/190/191 逐位元組消耗、12×28B pageSlot 越界與 Lucci (0,0) 警示、IPv6 延伸標頭/RAW/NULL PCAP 與非首片略過）
  test_bnb_sim.py     # 14 項確定性對局規則測試（ItemAttr 解析/前綴查表、LCG 掉落池上限 125、Village00 golden drops、319 圖 instId 連續性、GAME_DIRS 與多形狀連鎖快照/多 HP 箱/植物燒寶、滑行阻擋、BomberAttr 列序與水球/火力欄位、apply_pickup 全效果與坐騎自動補藥/主動替換/Lucci/問號/Potion/Shield、release_item 噴裝不扣能力、ItemAttr.f2 分派查表含 Drill 27/Dart 21/Shield 29 與 120 Pin 非針）
  test_emu_server.py  # 40 項多客戶端全流程測試（無魔術後門的真實登入/導向/一次性 op6 票券錯誤路徑、資源協商、stage 10 僅 50+20 嚴禁 82/78 守衛、CCreateDlg 75/密碼房 76、離房房長移交、112 codes 1/2/5 與非房長拒絕、FFA 服裝色 0..7 與 4 隊/2 隊圖 op88/op87 夾隊先 104 後 109＋FFA CUser 色號與 spawn effective_team 分離、113→延後 182→145→135、8 槽 spawnIdx=slot%nspawn/charId/effective_team 與 op89 char_id 邊界/12 隨機解析、FFA effective_team、107→138 Chebyshev/球數/火力/0x20 拳套/0x40 遙控、109 權限與引爆、110→140 緊鄰/冷卻/推箱、112→139 Shoe/Superman/row-first 踢球、111→141 防偽造/防雙吃/BomberAttr 上限/Lucci (1,0)、120→145 Dart 額度、123→154 Drill 多 HP 箱/pre_deduct 不重扣/破箱保留掉寶、Camp01 HP=2 StrongBox02 逐波扣血＋連鎖燒寶（無 142/151/181）、map 72 2v2 同隊救援 act=3 ≤64px/敵隊 act=4 ≤96px 噴裝不扣能力＋142→181 greendevil_allow＋126 幽靈接觸＋--bubble-timeout、act=0/8/9/10/11 兩段式 Shield 與 act=12/13/14/15 守衛及 sender-only 重打包、153 後完整 8 槽重建＋profile 勝敗獎勵＋次局新 itemSeed、(world,channel) 房號/目錄/聊天/密語/跨頻道 76/67 隔離、78 固定 12 人分頁、TX 背壓/RX 上限/聊天 ≤160 消毒、fallback 引信、MTUDP 補集消除/權威綁定/同 NAT 3 人 UDP、solo/auto-start/no-udp）
tools/
  render_spec.py      # 由 opcodes.json 重新產生本文件第 8、9 章完整表格
  spec_intro.md       # 本文件第 1～7 章源稿
  spec_outro.md       # 本文件第 10～12 章源稿
  re/                 # 可重現逆向工程管線（Capstone + pefile）
docs/
  BnB_TW_22_協定規格書.md
```

### 11.2 執行測試與啟動伺服器

```bash
# 1. 全部單元測試（僅需 Python 3 標準庫；共 96 項）
python3 -m unittest discover -s server -p 'test_*.py'
# 或個別執行：
python3 server/test_bnb_codec.py       # 17/17 OK
python3 server/test_bnb_resources.py   # 8/8 OK
python3 server/test_bnb_map.py         # 7/7 OK（319/319 張 .i16 解密 + CRC + EOF + 出生點無硬牆掃描）
python3 server/test_bnb_inspect.py     # 10/10 OK（含 Drill 123/154、76 雙變體、78 pageSlot 越界、Lucci (1,0)、IPv6 PCAP）
python3 server/test_bnb_sim.py         # 14/14 OK（含 319/319 張圖 itemSeed 預分配掉寶、GAME_DIRS、多形狀連鎖爆破、BomberAttr 與道具拾取/噴裝能力鏡像）
python3 server/test_emu_server.py      # 41/41 OK（含真實登入/導向/op6 票券守衛、FFA 服裝色 0..7 vs 隊制圖 op87 夾隊 104→109 與 spawn effective_team 分離、112 codes、Camp01 HP=2 箱逐波扣血、123→154 Drill 多 HP/pre_deduct/保留掉寶、兩段式 Shield 91 act=0/10/11、map 72 同隊救援與敵方戳殺、153 後 8 槽重建與勝敗獎勵/次局新 seed、(world,channel) 隔離與跨頻道 76/67 拒絕、78 固定 12 人分頁、act=0 全有全無（未付款不得給飛鏢/遙控額度、解毒、shield_pending、且不得部分扣除）、騎乘中拾取不得消耗地面道具、綠惡魔噴裝窗口只遞減不延長與 round_ending 期間道具類 act 鎖（含 op109 引信重排／op110 推箱／op112 踢球、回合計時器在 round_ending 期間 no-op）、準備室延遲同步計時器合併（每人僅 1 個 handle，離房取消、clear_empty 不被降級）、背壓/RX/聊天消毒、fallback 引信、三人同 NAT UDP、MTUDP 打洞快取上限、聊天權杖桶、連線數上限、檔案快取上限、聊天前綴注入之位元組層窮舉驗證）
# 註：負面測試與 --self-test 會在 stderr 印出預期內的 `WARNING:bnb.emu:... rejected: ...`（如 op90 越權、op120 無 Dart 額度）

# 2. 參考伺服器端到端自我對拍（雙客戶端以真實 Stage 10→11→12→13 守衛走完 登入→選頻道→導向重連(16+13)→大廳(40/64/80/82/78)→CCreateDlg 75 建房→76 進房→112 失敗→準備→93 開局→109+113→延後 182→145→136/135→MTUDP 3B 打洞補集消除/type-1 轉發/CRC8 丟棄/1B keepalive 無 pong/149→125 中繼協商與 147 去重→Village00 .i16 硬牆與出生點 107→138（火力覆寫與球數上限）/110 拒絕/120→145/109→137/111→141 拾取/142→181 噴裝不扣火力/113 未受困 act=3 拒絕→無針受困 act=3 拒絕→act=13 脫困→持 86 針 act=3 自救存活→act=4 受害者死亡噴裝重排→158→延遲 153 自動結算回房→完整 8 槽 93/102/104/103/104/109→重新 Ready 開第二局（新 itemSeed）→78 離房 157/153→86 移除；Village00 為 FFA，effective_team=slot；TCP/UDP 均綁定 port 0）
python3 server/emu_server.py --self-test

# 3. 啟動參考伺服器（同進程監聽登入 :8510/tcp、頻道/大廳/開局 :8520/tcp、MTUDP 中繼 :8521/udp；--login-ip / --redirect-ip 指定對外 IP）
python3 server/emu_server.py --host 0.0.0.0 --port 8510 --game-port 8520 --udp-port 8521 --login-ip 127.0.0.1

# 選用旗標：
#   --map-id 298        預設 Fx.idx 地圖（298=Village00, 18=Camp01, 318=Xmas19；自動帶出正確 mapName）
#   --allow-solo        允許單人開局（預設人數 <2 回 S->C 112 code 3 SmallPlayerNo）
#   --auto-start        所有非房長玩家 Ready 後自動開局
#   --no-udp            停用 MTUDP 中繼（S->C 135 relayIp=0, udpMode=0）
#   --no-force-sync     僅在客戶端資源版本不同時下發 Stage B 資源
#   --fuse-fallback 3.5 客戶端未送 C->S 109 時的保底引信秒數（預設 3.5；0 = 停用，完全依賴客戶端回報）
#   --bubble-timeout 7.5 受困玩家 AFK 未送 C->S 113 act=4 時由伺服器補戳水球（144 act=4 + 158）的秒數（預設 7.5；0 = 停用）

# 4. 重新渲染規格書
python3 tools/render_spec.py

# 5. 重新執行逆向管線（需 /tmp/bnb_venv/bin/pip install capstone pefile；請【依序】執行，避免平行 OOM 漏掉 callers_map.json）
PY=/tmp/bnb_venv/bin/python
$PY tools/re/parse_vftables.py
$PY tools/re/build_callers_map.py
$PY tools/re/switch_resolver.py
$PY tools/re/send_scanner.py
$PY tools/re/c2s_extractor2.py
$PY tools/re/s2c_extractor.py
$PY tools/re/consolidate.py
python3 tools/render_spec.py
```

### 11.3 最小發送／接收範例

```python
import bnb_codec as bc

# 客戶端發送心跳 op 14（Normal Mode 2）
cli = bc.SocketCipherState(is_server=False)
cli.set_key_a(0x5C)
frame = bc.PacketWriter(14, mode=2).u32(0x01020304).u32(1).build(cli)
# 第一包（未設 keyA 時）check byte 為 0x0F；設 keyA=0x5C, ctrS=40 時為 ((0x5C+0xE7)^(0xC0+40))&0xFF

# 伺服器端串流重組
srv = bc.SocketCipherState(is_server=True)
srv.set_key_a(0x5C)
total = bc.peek_frame_length(frame, mode=2, is_connect=False)
pkt = bc.parse_frame(frame[:total], mode=2, state=srv)
r = bc.PacketReader(pkt.payload, mode=2)
assert pkt.opcode == 14 and r.u32() == 0x01020304 and r.u32() == 1
```

### 11.4 封包檢視器 `server/bnb_inspect.py` 使用指南

`bnb_inspect.py` 可直接把封包 hex dump、Frida / x64dbg log 或 Wireshark `.pcap` / `.pcapng` 解成樹狀欄位（純標準庫，自動讀取 `protocol/opcodes.json` 與 `protocol/csysstr.json`）：

```bash
# 1. 解單一封包 hex（自動判斷方向/模式；初始包 ctr=40, keyA=0）
python3 server/bnb_inspect.py --hex 0f00a563117aa39997326def303eb4 --dir c2s --mode 2

# 2. 解完整連線 log（每行含 C->S / S->C 與 hex；auto 模式自動追蹤 Stage A keyA 與 RX Mode 0->3 切換）
python3 server/bnb_inspect.py session.log

# 3. 解 Wireshark pcap / pcapng（內建 TCP 序號重組、亂序重排、重傳去重；只取指定 port 的 TCP 流與全部 UDP）
python3 server/bnb_inspect.py capture.pcapng --port 8510 --key-a 0x5C

# 4. 從會話中途開始錄製（遺失前 N 包）：--resync 自動搜尋 ctr=40+3k 使 check-byte 與 CRC 同時吻合
python3 server/bnb_inspect.py midstream.pcap --mode 3 --key-a 0x5C --resync

# 5. 輸出機器可讀 JSON
python3 server/bnb_inspect.py capture.pcap --json > decoded.json
```

輸出範例（每個欄位標出型別、值與條件；截斷封包回傳最長已解碼前綴並標示 `PARTIAL` 與 underflow 欄位偏移）：

```text
#2 C2S Normal m=2 op=0 (0x00) ctr=40 chk=0xAB wire=23B payload=16B
  ├─ StageB_ClientHello (sub_5A1E40) (OK) [verified]
  │  ├─ ver_fxdynimginfo: u32 = '0x00000000'
  │  ├─ ver_csysstr: u32 = '0x4C234FF1'
  │  ├─ ver_multisvr: u32 = '0x00000000'
  │  └─ clientBuild: u32 = '0x00000016'
#7 C2S Normal m=2 op=31 (0x1F) ctr=43 chk=0xA8 wire=20B payload=13B
  ├─ Login_AccountList (sub_5D8494) (OK) [verified]
  │  ├─ count: u8 = 1
  │  ├─ acct[0].id: encstr(0x11223344) = 'tester'
  │  └─ acct[0].secret: encstr(0x44332211) = 'pw'
```

> **內建精確解碼器（`[verified]`）**：
> - **握手／登入**：Stage A（S→C Connect 0）、C→S 0、S→C 189/2/1/53（自動解開 SmartStream 並統計 `csysstr`/`multisvr`/`filterstr` 筆數）、C→S 31 / 11（自動還原 `encstr`）、C→S 14（支援 4B 短心跳與 8B 完整心跳）、S→C 4（含 `uid_v18` / `v23_nonZero` 標註與 `Feat(9)` 尾段）、S→C 5/6（註冊結果）。
> - **選頻道／導向**：C→S 5、C→S 9、S→C 7（含錯誤碼字串與 `inet_aton` 位元序 IP）、S→C 10 / 76（解開 `channel2` 頻道表）、S→C 12（`u16[]` 頻道狀態，附 `sub_59DC29` 判定）。
> - **大廳／準備室**：C→S 6（`uid_v18` / `v23` 票券欄位）、16（公開聊天）、20（密語）、S→C 16（`Lobby_EnterInfo`）＋ **13**（`tabFlags` → stage 11）、**20**（Top-10）、C→S **40 / 64 / 67 / 75 / 76（無密碼 `sub_4C4D93` 0B/1B 與 `CSessionPasswdDlg` 雙變體）/ 78 / 80 / 81 / 86 / 87 / 88 / 89 / 90 / 93 / 95**、S→C 193 / 200 / 210（`fxstock` / `stringtable` / `packagemap`）、S→C 21 / 24 / **78（標出 `count>12` 或 `pageSlot≥12` 之 12×28B 越界）/ 79 / 80（1=WrongPassword, 2=CantJoinRoom）/ 81 / 82 / 85（固定遮罩序 01,02,04,08,20,10,40,80）/ 86** / 93 / 104 / 105 / 106 / 107 / 109 / **112（codes 1..7,9）**。
> - **遊戲／MTUDP**：S→C **113**（`Fx.idx` 地圖名前綴與出生點 `sub_4D2A35` 門檻交叉檢查）、**125**、**135**、136、**137 / 138 / 139 / 140 / 141（Lucci +2B `multiplier==0` 警示）/ 142 / 144 / 145 / 146 / 149 / 151 / 154（`Game_DrillBoxAck`：`row,col,slot,dir`＋`anim dir+35`）/ 156 / 165 / 166 / 167 / 170 / 171 / 173 / 174 / 180 / 181 / 190 / 191**、**153**、**157**、**158**；C→S **107 / 108 / 109 / 110 / 111 / 112 / 113**（依高 nibble 動作分支，含 `act=0` 現金尾 `u32 msgId`）/ **120 / 123（`Game_DrillBox`）/ 125（`Game_BoxBreakDiag`）/ 126 / 129 / 130 / 131 / 134 / 136 / 137 / 138 / 141 / 142 / 143 / 145 / 147 / 148 / 149**；UDP datagram 自動區分 **raw 3B `[0,flag,targetSlot]` 打洞**、**type-1 `[1,senderSlot,op,...]`**、**1B `[4]` keepalive** 與 **8B 中繼前綴**（含 **9B** 前綴 keepalive）。PCAP／PCAPNG 支援 Ethernet（VLAN/QinQ）、RAW IP（版本 nibble）、DLT 228/229、Linux SLL/SLL2、BSD NULL/LOOP，**IPv4 與 IPv6**（有界延伸標頭走訪，略過非首片分片）。
>
> 其餘 opcode 使用 `opcodes.json` 符號追蹤變體進行條件分支探索（未知條件自動比較 take/skip 兩分支，取消耗長度最合理者）。

### 11.5 與真實客戶端對接前的檢查清單

1. **GameGuard / NMCO（nProtect）**：`GameGuard.des`、`nmco3.dll`、`NMCOSrv.exe`、`NDA.dll`、`NPA.dll`、`DWK.dll` 會監控客戶端行程與記憶體；純協定模擬器與客戶端對接時，若官方伺服器會下發反外掛挑戰或客戶端偵測到異常伺服器憑證／DNS，需另行處理（本規格書不包含繞過防作弊之內容）。
2. **`CATW.ini`（320 bytes）**：內容為高熵二進位（非 `ssi1`）。對 `CA.exe`、`Patcher.exe`、`NewPatcher.exe`、`WFC.exe` 掃描皆**無 `"CATW.ini"` 字串引用**；`CA.exe` 中位於 `0x7C3600` 的 `"CATW"` 是傳給 nProtect GameMon 的識別字串，與該檔無關。實測連線 IP/Port 請以 DNS／Hosts 指向模擬登入伺服器，並確認 `emu_server.py --login-ip` 與 `multisvr` 內的 IP 為客戶端可路由位址。
3. **網頁登入 `GI=` Token**：台版透過官網啟動帶入參數；若直接執行 `CA.exe`，需確認命令列參數解析（`sub_5D85A0` 中的 `GI=` 字串來源）或以測試用 token 餵給模擬伺服器。
4. **TX/RX 模式與 Stage B 順序**：
   - Stage A 必須用 **Connect Mode 0** 且**結尾一定要附 `u8 extFlag`（通常 `0`）**。
   - Stage B 必須依序發送 **189 → 2 → 1 → 53**，全部使用 **Normal Mode 3**；每包為 `u8 hasUpdate`（若 `hasUpdate=0` 表示本地版本已吻合，不帶 SmartStream）。若伺服器資源版本與客戶端相同則送 `0` 即可大幅加速進入登入。
   - 進入遊戲階段後，客戶端發送（C→S）固定為 **Normal Mode 2**，接收（S→C）固定為 **Normal Mode 3**。
5. **頻道伺服器重連（stage 10 → 11）**：收到 S→C 7 成功後，客戶端關閉登入連線並連往 `(serverIp, serverPort)`；新連線**必須再送一次 Stage A（Connect Mode 0）**，之後客戶端停留在 **stage 10 `CSelectServerStage`**（**不送 Stage B op 0**）：
   - OnEnter 會送 **C→S 40**：只回 **`50 + 20`（Top-10）**，**絕不可回 78/82/85/86**；stage 10 尚無聊天窗，歡迎 **21** 等到 stage 11 OnEnter 的 **64/80/301** 再發。
   - 收到 **C→S 6**（以 `(acct[0], uid_v18[0])` **一次性核銷**票券）後，依序回 **S→C 16**（台版 `Feat(23)=F`，不可插入額外 byte；**不切 Stage**；同頻道名單 **`count≤12` 且 `pageSlot∈0..11`**，否則覆寫 `sub_5935DC` 的 12×28B 固定陣列）＋ **S→C 13（`u8 0`）** 才切換至 **stage 11 `CLobbyStage`**。
   - 進入 stage 11 後，OnEnter 自動送 **C→S 64(0) + 80(0) + [301]**；此時才回同 `(world, channel)` 房間目錄 **82**（每頁 50 房 `[start, start+50)`）與在線名單 **78**（自 `startUserIdx` 起最多 12 人），並能隨時回應 **C→S 276 / 278 / 281 → S→C 193 / 200 / 210**（僅 `smartstream`，無 `hasUpdate`）。
6. **真實守衛驅動的錯誤路徑（已移除所有魔術值後門）**：`emu_server.py` **不再**提供 `badpass`／`dup`／`world=96..99`／`createFlags=0xDEAD` 等硬編碼觸發值；錯誤碼一律由真實狀態檢查產生：
   - **S→C 4 `code=1`**：主帳號為空白／純空白或含控制字元（op31／op11）。一般合法帳號自動建立伺服器生命週期 `UserProfile`（核發真實遞增 `uid` 與非零 `v23`）。
   - **S→C 7 `code=0`（`ErrCannotConnect`）**：C→S 5 的 `world` 不存在、`channel` 超出該 world 頻道數，或目標 `(world, channel)` **即時在線人數已達 `capacity`**（預設每頻道 300）。
   - **op6 直接斷線**：導向票券不存在、**重放**、過期，或回傳 `v23 == 0`。
   - **S→C 80 `code=1` / `2`**：C→S 76（或 op67）密碼不符 → `1`（`WrongPassword`）；房滿、已開局、目標頻道已滿，或**顯式指定他頻道 `roomId`**（即使本頻道有相同 `room_no` 也**不**回退誤進）→ `2`（`CantJoinRoom`）。
7. **準備室 → 開局三項必過門檻**（任一失敗都會彈 `InvalidMapReturnToLobby` 或卡載入）：
   - S→C 12 頻道模式低 byte 必須落在 **43..71**（`emu_server.py` 預設 **43**），不可填 0，否則 `sub_59DC29()` 為 False 導致 113 跳過 8 槽迴圈。
   - S→C 113 的 `str mapName` 必須是 `Fx.idx` 對應 `mapId` 地圖名的非空前綴（由 `bnb_resources.load_map_table()` 自動查表，如 298→`Village00`），且 `spawnCount=8` 必須讓 `j[489+3*k] != -1` 恰好對應佔用槽（空槽 `0xFF`、`val=0xFFFFFFFF`）；佔用槽 spawn `b3` 送 **`effective_team(slot)`**（FFA `raw[2]==1` 為 `slot`；隊制為隊色，op87 換圖夾取後**先 104 再 109**）。**勿與準備室色號混用**：FFA 下 `CUser` bits byte2／op88／S→C 105 是**服裝色 `0..7`**（`sub_4D315F` 一般模式回傳 `slot`、`sub_4D4434` 更新外觀色），同服裝色的玩家在局內仍是不同 `effective_team`（互為敵方）。
   - S→C 113 的 `CUser` 摘要（`sub_4A42E8`）**不含** S→C 102 才有的尾端 `u32 f43F7`；S→C 135 的 `relayIp` 是 **LE u32（`htonl`）**，而 10×3 候選位址的 IP 是 **BE u32（網路序）**。
8. **Stage 批次邊界（最常見的卡死根因）**：客戶端會在舊 Stage 把同一次 TCP 讀到的所有封包分派完畢才切換 Stage。因此 **`79/80(0)` 後的 `93+102+104`**、**`113` 後的 `182`**、**`153` 後的完整 8 槽重建（`93→102(佔用)→104(佔用)→103(空槽)→104(房長)→109`）** 都必須拆到下一批（等 C→S 14 心跳或 event-loop turn；`182` 另加 `load_request_delay=0.25s` 保底）。MTUDP 打洞包是 **3B `[0,flag,targetSlot]`**（byte 1 非 senderSlot，須靠補集消除或等 type-1 綁定），keepalive 是 **1B `[4]` 且不回 pong**。
9. **對局權威實作不可回退的四點**：
   - **Drill**：C→S **123** `[row,col,(slot<<4)|dir]` → **S→C 154**（**全員含發送者**）；`CGameStage` **沒有** S→C 123 handler。多 HP 箱每次 `-1 HP`；破箱時 `damage_box` 已生成 `itemSeed` 掉寶，**不可再 pop `item_cells` 或發 142/151/181**；`act=0` 已預扣者用 `pre_deducted` 額度不重扣。
   - **Lucci 拾取**：S→C **141** 在 `f1==0 && f2∈{97,99}` 時尾接 **`(multiplier, pcroomFlag)`**，一般房送 **`(1, 0)`**（`(0,0)` 會讓 `sub_447E6C` 金額乘 0）；`f2=98` 不讀尾 2B。
   - **移動 vs 護盾**：`act=8`（`0x80|slot`，0B）／`act=9`（`0x90|slot`，**3B** → `sub_4470E1`）是位置同步；`act=10`（`sub_448372`）須先由 `act=0` 使用 **ItemShield 91** 武裝 `shield_pending`；`act=11`（`sub_4483E9`）是**護盾擋下消耗**，非移動鏡像。
   - **連線衛生**：TX 佇列 `>1 MiB` 停讀、`≤256 KiB` 復讀、`>8 MiB` 斷線；RX 緩衝上限 `MAX_RX_BUFFER = 2 * MAX_FRAME_BYTES`；聊天消毒後 **≤160 字元**（前導 `/` **先**補空白**再**截斷）。

---

## 12. 已知限制、動態 Opcode 與後續建議

### 12.1 自動追蹤覆蓋率

| 項目 | 數量 | 說明 |
|---|---:|---|
| C→S 發送函式（`send_sites.json`） | **287** | 掃描 `.text` 所有 `CSendPacket` ctor / reset 呼叫點（`send_scanner.py` 含 `0x5D8174` 節流包裝追蹤；`c2s_extractor2.py` 每點預算 1500 步 → **284 funcs / 401 packets**） |
| S→C Stage / Dialog / Template 條目 | **344**（含各 Stage 重複 fallback 視角） | 合併後涵蓋 **232 個 S→C opcode**；6 個對話框轉發器精確覆蓋 **19 個 op** |
| 有效 opcode 總數（0..338 稀疏） | **298** | C→S 181 / S→C 232；雙向皆用 **115** 個、僅 C→S **66** 個、僅 S→C **117** 個（C→S 111/112 全走 `sub_57B69C` 重用封包，由人工 capstone 審計補入） |
| 直接呼叫反查圖（`callers_map.json`） | **15,498** callees / **70,810** edges | 對全 `.text` 掃描 `call rel32` 建立 |
| C→S 具明確 RTTI 類別歸屬之 TCP opcode | **132**（共 180 個 TCP C→S 變體） | vftable 直接歸屬 + 2 層無歧義反向 BFS 傳播，多類別衝突者不傳播（**須有 `callers_map.json`**；缺失時 `consolidate.py` 會容錯降級為僅直接歸屬，重建管線請依序執行勿平行 OOM） |
| 人工考證語意命名 | **C→S 80 項 / S→C 119 項** | 涵蓋握手、登入、頻道清單、導向重連（16+13）、資源同步、聊天、喇叭、大廳房間目錄（64/80→82/78、85、86）、CCreateDlg 建房（75）與密碼進房（76）／快速進房（67）、準備室、投票踢人、開局載圖與 112 錯誤碼、回合開始、中繼協商（149/147→125）、對局權威鏡像與物件事件（C→S 107–113/120/**123→S→C 154 Drill**/134/138 ↔ S→C 137–142/144/145/151/**154 `Game_DrillBoxAck`**/156/165/167/170/173/174/180/181）、對局控制/不同步回報（**125** 箱子診斷／126/129–131/136–143/148）、回合結算（153）與 8 槽重建、離房（78/103/157） |
| 人工審計線路版面（`verified_layout`） | **TCP C→S 43 個 / TCP S→C 67 個 / UDP 雙向 10 項** | 補齊 `vtbl+NNN` 虛擬分派（如 S→C 13 `vtbl+192`、82 `vtbl+340`、85 `vtbl+348`）、間接 writer（如 C→S 93 `sub_4DF2EC`）、`sub_57B69C` 對局事件佇列、C→S 123／S→C 154 Drill、S→C 16/78 固定 12×28B 分頁、S→C 141 Lucci `(mult,pcroom)`，以及以 capstone 還原 Hex-Rays 省略之 struct 陣列寫入（S→C 138 `v13[0..13]`）與 `CPacket` 模板讀取器使 CFG 追蹤不可見的台版精確欄位 |

### 12.2 需要注意的語意陷阱

1. **Opcode 不是全域單向命名空間**：同一個數字（例如 `7`、`12`、`21`、`22`、`48`、`99`、`102..117`、`146`、`199`、`261`、`278`）在不同方向與不同 Stage 代表完全不同的結構。**必須以 `(方向, 傳輸層 TCP/UDP, 當前 Stage, opcode)` 四元組分派**。
2. **迴圈展開與互斥分支**：符號執行器對迴圈回邊設有上限（1 次），因此在第 8、9 章中：
   - C→S 以 `loop_begin … loop_end` 明確標出迴圈寫入段（如 op 31、op 75）。
   - S→C 若同一欄位 PC 被多個分支重複走訪會去重；帶有 `f#N` 條件的欄位表示「僅當前面第 N 個讀取欄位滿足條件時才存在」。
3. **`at_*`（vft `+64..+92`）與 `w_*`（vft `+32..+60`）**：`w_*` 是順序追加（內部以目前游標 `pkt+24` 呼叫 `at_*(pos, …)` 再推進游標）。若追蹤結果出現 `at_*`，表示該處直接指定寫入偏移，需以 `args` 第一個參數（游標位置）為準。
4. **動態 opcode（`op=?`）**：`c2s_extractor2.py` 加入 `State.esp_args`（獨立追蹤 `[esp+disp]` outgoing args，並在 `add esp, N` 正向下移）後，TCP 動態 opcode 已**全部歸零**（補回 TCP op 3/4 註冊流程與 op 329 拍賣兌換 Lucci）；以目前管線（Capstone 5.x）重建後 **`dynamic_c2s = 0`**（284 funcs / 401 packets），UDP 0..4 雙向另由 `UDP_VERIFIED_LAYOUTS`（含 `sub_4E9554` / `sub_4ECF93` 10 項）給出逐位元組定義。若要補考證其餘僅符號追蹤的商城／公會／拍賣封包業務語意，可用 x64dbg / Frida hook `0x57B628`、`0x57B757`、`0x5AA68F` 錄製真實 `(opcode, mode, body)`，並直接以 `server/bnb_inspect.py` 解析。
5. **少量未命名欄位語意**：第 8、9 章中名稱為 `TCP_C2S_<N>` / `TCP_S2C_<N>` 者，其**欄位型別、順序與台版分支條件皆已從機器碼精確提取**，僅業務命名尚未逐一人工考據；可搭配每筆列出的 `呼叫者位址 / 類別` 與 `csysstr 線索` 在 `CA.exe.c` 中對照（函式位址即為 `//----- (00XXXXXX) -----` 標頭）。
