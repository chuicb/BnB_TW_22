# BnB TW v22 Opcode 命名與來源索引

> 自動產生；修改 `server/tools/generate-opcode-catalog.py` 或來源後重建。名稱是工作名稱，不是官方名稱或相容性保證。

## 如何閱讀

- **方向與命名空間不能混用**：C→S、S→C、P2P UDP、伺服器 UDP 探測各自獨立；同一數字不代表同一功能。
- C→S 已抽查者採反編譯呼叫點的工作名稱，其他優先引用規格 §6.1；S→C 優先使用伺服器工作名稱。`待確認` 保留未知用途。這些不是官方名稱，也未逐項實機驗證。
- 規格來源為 `BNB_TW_V22_SERVER_SPEC.md` §6.1/§7.1，來源自身可能過時或互相衝突；原始 CA.exe 需另行核驗。程式位置是靜態搜尋結果，不保證路由可到達或語意正確。
- C→S `清單` 指程式的 CA_EXE_C2S_OPCODES，`相容` 指 SERVER_COMPAT_C2S_OPCODES；它們是現有分類，不代表已證明不屬於客戶端。
- 機器可讀完整資料（含封包欄位、候選函式與來源位置）：`server/src/protocol/opcode-catalog.json`；HTTP：`GET /api/protocol/catalog`。

## 已知差異與限制

- S→C：規格表有 `1, 53, 266` 而程式清單沒有；程式清單有 `55, 131, 287` 而規格表沒有。兩者合併列出，不判定孰對。
- C→S：規格 §6.1 有 `1, 2, 11, 31` 而客戶端清單沒有（`1` 在規格表為 UDP 描述）；客戶端清單有 `47` 而規格表沒有。另列伺服器相容清單。
- C→S 已知差異見下表；未標記差異不表示已核對。
- UDP 預設 compat 先試完整 frame、再試舊 relay header、最後試 raw bind/relay；格式可重疊，CRC 失敗可能落入無認證 raw 路徑。可選 frame-only 關閉 fallback，但無法認證身分，可能影響舊功能。
- UDP 外框：`0x00693100` CRC 含長度 byte、`0x00693D00` 可迭代多 frame；Server 兼收舊 CRC(inner)，但只處理單一 frame。`0x005EC374` 的 8-byte 資料在 frame 內，Server 舊 relay header 在 frame 外，相容性未驗證。UDP UID／目標未充分認證。
- 既有 `MTUDP_OPCODE_CATALOG` 的名稱／欄位與 `udp-server.ts` 的解析不一致（尤其 op 0）。此索引以伺服器目前的解析路徑命名，仍需真實封包確認。伺服器探測 op 2/5 不屬於 P2P op 2/5。
- 子碼表分開記錄方向、外層 opcode、判別欄位及階段；已列子碼並非全部子碼，無資料不代表沒有。名稱所據（僅伺服器／客戶端局部／兩者）和來源可在 JSON 查詢。
- 部分 C→S 已直接抽查 `CA.exe.c` 特定呼叫點，詳見下節與 JSON `clientAudit`；不代表窮盡全部發送分支，亦不保證伺服器相容或已實機驗證。
- 靜態掃描只收集四空格縮排的 handler `case`、數字字面量 `PacketWriter`、名稱含 `S2C` 的函式，可能漏掉間接分派、其他建構方式或條件分支。

## 客戶端呼叫點直接抽查

欄位只描述列出的函式與條件分支，未涵蓋其他可能使用同 opcode 的呼叫點。行號來自反編譯文字；仍須以實際封包或客戶端核驗。

| ID | 客戶端已檢視的欄位 | 對照目前伺服器 | 反編譯來源 |
|---|---|---|---|
| C2S_000 | 4 × u32，且在 sub_5CDBF2(4) 非零時再寫入第 5 個 u32。 | 依序讀取最多 4 個 u32 並回應快取資料，第 5 個欄位目前不解析。 | CA.exe.c:389973-390042 (0x005A1E40) |
| C2S_002 | u8 數量；每組依條件為 keyStr 帳密，或 u32 長度加 raw；帳密分支另可能附 str、u8；最後 raw(16)、u32。 | 目前僅按每組 keyStr 帳密解析，再讀取末尾 raw(16)、u32；條件分支尚未覆蓋。只在登入角色連線處理，頻道與商城連線忽略（客戶端建包限登入路由）。 | CA.exe.c:439541-439643 (0x005D8BD8) |
| C2S_003 | sub_496AA6 為 str、u8；sub_498367 為 str。 | 讀取一個 str，未使用第一路徑所帶的 u8。 | CA.exe.c:153800-153938 (0x00496AA6), CA.exe.c:154900-155040 (0x00498367) |
| C2S_004 | sub_496D15 依旗標寫入 u8 開頭及多組 str/u8；sub_4985CD 寫入 5 個 str 和 u8。不同分支不可合併為單一固定結構。 | 固定讀取 str、str、str、str、u8，與上述分支不一致；尚未證明可互通。 | CA.exe.c:153939-154130 (0x00496D15), CA.exe.c:155041-155210 (0x004985CD) |
| C2S_005 | u8、u32；sub_5CEA88(6) 非零時再寫入 u16。 | 作為可選伺服器名稱字串並回覆 S→C 11，與已檢視的客戶端分支不同。 | CA.exe.c:339254-340092 (0x0056AF39) |
| C2S_006 | 5D8879：u8 count、每項 str/u32；5D893D：u8 count、每項 str/u32/u32，後接 u8/u32/u32；5D8A3F：u8 count、每項 str/u32，後接 u8。5D893D 第一、第二 u32 分別取自 5D92A8/5D92F2，與 566E08 讀取 S→C 4 後以 5D92B6/5D9300 寫入的兩個欄位對應。 | 伺服器 S→C 4 的兩欄為 uid、session key；符合 5D893D 結構的交接現在以 nickname、uid 及第二欄 key 作頻道選擇提示，2P 要求目標一致。預設相容模式完整格式提示比對失敗仍查詢帳號（啟用 autoRegister 時可自動建立）並可能進入預設頻道；短形式僅在符合已觀察結構且所有帳號提示指向不同 UID 與相同目標時使用舊式 token 提示；客戶端短形式該欄取自 UID 位置，是否為 token 未獲證實，且短形式與截斷的完整形式可能無法區分。數量仍限制為 1–2，缺少要處理的帳號字串或 u32 的初次交接在自動建帳前斷線；初次交接帳號解析與建帳共用資料庫交易，無法載入、停權或 UID 重複則拒絕並回滾此次建帳及道具，但交易不涵蓋後續大廳與網路操作。同連線重入僅在頻道選頻階段、無房間且帳號索引和順序不變、帳號未停權時處理；strict PE 錯誤在自動建帳前拒絕，但短形式無 PE 欄位仍可通過。預設模式初次交接現在另加角色與階段閘門：僅頻道連線且 stage=Login 才解析，證據為所有客户端發送點（0x004C55BA 內聯、sub_5D893D 經 0x0056C0C8、sub_5D8A3F 經 0x004B3BF9/0x004B7B3E；sub_5D8879 無文字呼叫點）都在關閉舊 socket、以頻道表重設路由並重連成功（sub_5AC031 -> sub_5D847C -> sub_5D82E1）之後才在非空 socket 檢查下建包。預設模式比對不強制且無到期或消耗。實驗性嚴格模式只接受完整格式、檢查同批 1P/2P 的 nickname/UID/key 與目標及停權，120 秒內一次性整批消耗；短格式及同連線重入不支援。無速率限制、其他入口未保護，也未驗證實機相容，不可公開部署。 | CA.exe.c:439390-439424 (0x005D8879), CA.exe.c:439425-439465 (0x005D893D), CA.exe.c:439466-439500 (0x005D8A3F), CA.exe.c:335863-336158 (0x00566E08), CA.exe.c:439862-439867 (0x005D92A8), CA.exe.c:439868-439874 (0x005D92B6), CA.exe.c:439887-439892 (0x005D92F2), CA.exe.c:439893-439899 (0x005D9300) |
| C2S_007 | 兩個呼叫點均發送一個 str，內容分別讀取 CA_Crash_info.nfo 與 Crash_CA.dmp.log。 | 被通用分支接收並直接返回，未讀取或保存當機文字。 | CA.exe.c:395982-396016 (0x005A885A), CA.exe.c:432806-432839 (0x005D090B) |
| C2S_008 | 5D06FA：u8(1)、u32 長度、raw(長度)；5D137C：u8(0)、u32。兩路徑均處理 Crash_CA.dmp。 | 不解析當機報告，僅回覆 S→C 9 的時間值；不是完整檔案接收實作。 | CA.exe.c:432708-432755 (0x005D06FA), CA.exe.c:433296-433329 (0x005D137C) |
| C2S_009 | 已檢視的三個呼叫點均寫入一個 u32；數值業務意義待核對。 | 把 u32 視為 sessionKey，回傳頻道清單及人數，非零時另回 S→C 76。 | CA.exe.c:184501-184537 (0x004B94A6), CA.exe.c:335863-336158 (0x00566E08), CA.exe.c:404623-404775 (0x005B21B5) |
| C2S_010 | 563721、5B2878 各寫入 str；567400 發送空負載。 | 將負載作為整數頻道索引解析，空負載選用預設頻道；含字串的呼叫點與此解析不一致。選頻不再替換已發出的 key；僅所有記錄均屬該登入連線時更新目標，其他情況仍回成功但不更新。C→S 6 完整格式匹配時可選對頻道，但失敗仍可能放行至預設頻道；頻道重入尚待修復。 | CA.exe.c:333196-333778 (0x00563721), CA.exe.c:336159-336521 (0x00567400), CA.exe.c:404950-404999 (0x005B2878) |
| C2S_011 | keyStr(seed 0x11223344)、keyStr(seed 0xAABBCCDD)、raw(16)、u32；第一個字串的構造包含 GI=。 | 將兩個字串作本地帳號／密碼使用並可自動建帳；沒有對外 Beanfun token 驗證。只在登入角色連線處理，頻道與商城連線忽略。 | CA.exe.c:439256-439321 (0x005D85A0) |
| C2S_012 | u8 狀態；成功時接 5 個 str、2 個 u32，失敗時僅 u8(0)。 | 讀取狀態與最多 5 個 str、2 個 u32 後丟棄資料；未保存或驗證。 | CA.exe.c:196135-196228 (0x004C667A) |
| C2S_013 | 兩個大廳呼叫點均送出空負載。 | 空負載分支移出房間、切換至選單並發送 S→C 75；另有非空的相容分支。 | CA.exe.c:190120-190134 (0x004BF661), CA.exe.c:192014-192029 (0x004C1944) |
| C2S_014 | u32 timeGetTime、u32 全域狀態值；後者是否固定為磁碟 PE CRC 需另行追蹤。 | 讀取兩個 u32，依 strictPeCrc 選擇驗證並回傳 S→C 18。 | CA.exe.c:397933-397963 (0x005AA9CC) |
| C2S_016 | 已檢視的 4A3E36 先送 opcode 72，重設為 16 後寫入一個 str；可能另有其他呼叫點。 | 讀取名稱並回覆玩家查詢結果 S→C 71。 | CA.exe.c:165678-165794 (0x004A3E36) |
| C2S_020 | 兩個 str；寫入目標及文字的語意由 sub_4AD598 的聊天上下文推定。 | 按目標及訊息兩個字串作密語處理；舊規格表的好友清單名稱不符此呼叫點。 | CA.exe.c:173968-174435 (0x004AD598) |
| C2S_021 | 聊天房路徑為 u16/u32/str/u8(1)，備戰室路徑為 u16/u32/str；不代表所有聊天階段分支。 | 讀取 u16/u32/str，再視剩餘長度讀 u8；多個管理測試指令已停用，天梯指令限房主連線，其他指令及封包仍未充分檢查。 | CA.exe.c:180488-181020 (0x004B4F83), CA.exe.c:212633-213139 (0x004DB16C) |
| C2S_027 | u32、u16；圖示 ID／版本的含意來自呼叫上下文，仍屬語意推定。 | 6B 分支以公會 ID／版本處理；另有 1B 地區分支，此呼叫點未證明該分支。 | CA.exe.c:383094-383116 (0x0059A700), CA.exe.c:385674-385796 (0x0059CE8B) |
| C2S_028 | u32、u16；呼叫者在接收的版本高於原始版本時呼叫；確切協定用途仍待驗證。 | 以物品 UID 裝備／公會 ID 判斷分支；與客戶端該圖示版本呼叫點的用途可能不同。 | CA.exe.c:384096-384110 (0x0059B5A2), CA.exe.c:385797-385864 (0x0059D0D4) |
| C2S_029 | 兩個 str；第二個字串依 sub_5CDBF2(64) 條件可使用 MD5 處理後的值。 | 當作帳號復原並回 S→C 61；與 NexonClub 對話框呼叫點不一致。 | CA.exe.c:119931-119978 (0x0046BABD), CA.exe.c:120353-120362 (0x0046C265) |
| C2S_031 | u8 count，每項 keyStr(seed 0x11223344)、keyStr(seed 0x44332211)。 | 讀取 1–2 組帳密，驗證成功後補入 session.accounts；停權帳號拒絕。刻意不設角色閘門：建包器 0x005D8494 有 login 路由守衛但反編譯無呼叫點，既有 E2E 建模為大廳 2P 追加，真實發送情境未定。 | CA.exe.c:439212-439255 (0x005D8494) |
| C2S_032 | u8 數量，接著每項 str、u8、u32。 | 當作兩個字串的身分預檢並回 S→C 62，並未處理此 EKey 負載。 | CA.exe.c:329998-330093 (0x0055FB0B) |
| C2S_033 | u8 數量、u8 隨機值，每項 keyStr、keyStr、str、u8。 | 讀數量、隨機值及每組 keyStr 帳密；未消耗各組後面的 str、u8，雙帳號解析可能錯位。只在登入角色連線處理（CLoginStageChina 分派 eKey 挑戰時建構），頻道與商城連線忽略。 | CA.exe.c:331392-331533 (0x00561394) |
| C2S_034 | 兩條路徑均為 u8 分支（0 或 1）、str。 | 共用 34–36 的字串解析分支，將首個 u8 當作 str 長度開頭，與已檢視負載不一致。 | CA.exe.c:156450-156570 (0x0049A5CA), CA.exe.c:156571-156691 (0x0049A7F4) |
| C2S_035 | 依序 5 個 str、u8、2 個 str；各字串業務意義需另核對。 | 共用 34–36 的字串解析分支，僅讀取最多 3 個字串，未處理剩餘欄位。 | CA.exe.c:156739-156799 (0x0049AB07) |
| C2S_036 | 2 個 str，接著一個 u8；各欄位語意待確認。 | 舊實作未經認證即可更新任意密碼；現一律回覆 S→C 59 失敗，不再更新。密碼變更不可用，客戶端欄位語意仍待確認。 | CA.exe.c:157228-157460 (0x0049B6E4) |
| C2S_037 | u8(11)、u32(0)；相同函式在另一分支發送 C→S 316。 | 忽略負載，回覆 S→C 36 的商城位址。 | CA.exe.c:285202-285246 (0x00529AFB) |
| C2S_038 | u8 mode、u8 count、每組 str/u32、u8、u32；可由 sub_5AA68F 傳送，另有 C→S 318 分支。 | 解析 mode、count 及 str/u32；不驗證該 u32，也未處理尾端 u8/u32。該字串與 u32 一律不作為身分證據：連線若無已附加帳號則拒絕入場，不依字串綁定帳號；商城入場只接受既有頻道交接帳號，獨立商城埠因此無可用驗證流程，遊戲內 C→S 316/318 直通隧道為支援路徑。商城／自由市場階段生命週期封包（C→S 269/316/317/319/321/324/325/328）同樣要求已附加帳號，未附加帳號的連線不能開啟隧道或偽造 Shop／UserMarket 階段。 | CA.exe.c:285368-285420 (0x00529D8E) |
| C2S_040 | u8(0)，sub_4A29A1 以 sub_57B68E 指定 opcode 40。 | 讀取可選 u8 並回傳 S→C 50；舊規格表將其命名為個人設定變更。 | CA.exe.c:164403-164418 (0x004A29A1), CA.exe.c:164419-164427 (0x004A29EC) |
| C2S_044 | u8、u32、u32；具體數值意義需進一步核對。 | 解讀成玩家索引、任務 ID、獎勵位置並執行領取；欄位業務意義未完全驗證。 | CA.exe.c:317869-318000 (0x00551AE2) |
| C2S_046 | 3 個 str；第二個字串依 sub_5CDBF2(64) 條件可使用 MD5 處理後的值。 | 按三個字串尋找帳號並回 S→C 61；與此呼叫點的欄位數量一致，業務語意尚需驗證。 | CA.exe.c:153133-153186 (0x00495C32), CA.exe.c:153187-153221 (0x00495D4F) |
| C2S_047 | 兩個 str；建構參數由區域變數 n47 指定。 | 按兩個字串處理，並僅以字面值 invalid 判定失敗；不是完整身分驗證。 | CA.exe.c:151482-151604 (0x00493A3F) |
| C2S_072 | u8/u8/str；相同函式隨後以該名稱發送 C→S 16。具體子操作意義須依呼叫參數驗證。 | 讀取兩個 u8 和 str，依首欄增刪好友並回傳清單；子操作語意尚待完整比對。 | CA.exe.c:165678-165794 (0x004A3E36) |
| C2S_100 | 00558142 發送 u8 n3；n3=3 時再呼叫 sub_55CF70 寫報價資料。00558278 依交易對話框回傳值送 5 或 2。 | 處理 0/1、2、3、255；未專門處理所檢視客戶端送出的 5。伺服器將 2 視為交易確認，但客戶端對話框選擇及階段語意仍須細查。 | CA.exe.c:323741-323760 (0x00558142), CA.exe.c:323801-323824 (0x00558278) |
| C2S_108 | sub_4E8DC1 經 sub_57B69C 初始化 108，再用虛擬方法 +32/+36 依序寫 tag、16 位欄位、4 個 byte 欄位、16 位欄位；寬度依現有寫入器與參數型別推定，vtable 仍須獨立核對。sub_4EE238 將水球移動參數排入此快取。 | 至少 9 bytes 作移動水球並送 S→C 139；不足 9 bytes 作載入就緒，沒有據此證明該客戶端函式會送空負載。 | CA.exe.c:225599-225624 (0x004E8DC1), CA.exe.c:225335-225354 (0x004E8968), CA.exe.c:230439-230486 (0x004EE238), CA.exe.c:225992-226074 (0x004E9399), CA.exe.c:561765-561779 (0x00695DF0) |
| C2S_109 | 已檢視呼叫點發送 u16、u8、u8、u16；尾值有 0、300 或運算值，具體語意待確認。 | 將尾值零／非零分支處理，缺少完整 u16 時預設零；非零低四位再放入 S→C 139 tag 高四位，與客戶端該值的完整語意未證實一致。 | CA.exe.c:84764-84870 (0x00443339), CA.exe.c:230439-230486 (0x004EE238), CA.exe.c:89108-89171 (0x0044846F), CA.exe.c:91111-91209 (0x0044B172), CA.exe.c:232562-232923 (0x004F0C84) |
| C2S_114 | 0050F105 對 150 分支呼叫 0050EA21；後者在地圖物件上下文成立時送 u16、u16、u16 count，逐筆寫 2 個 u8。數值業務語意尚待確認。 | 至少 6 bytes 時讀 3 個 u16，逐筆卻按 2 個 u32 解析，與已檢視客戶端的 2 個 u8 不一致；短於 6 bytes 的負載現在忽略、不再觸發結算；其餘分支的階段、模式及權限檢查仍待審核。 | CA.exe.c:259245-259279 (0x0050F105), CA.exe.c:258955-258996 (0x0050EA21) |
| C2S_115 | 005193BA、0051C412 分別寫 u16 物件虛擬方法結果與 u16 參數，欄位用途尚待核實。 | 在 Game 階段以簡化方式按怪物 ID 與席位處理，要求席位屬於傳送 session 且存在於 match，仍可自行偽造攻擊；事件語意及客戶端相容性未證實。 | CA.exe.c:269070-269098 (0x005193BA), CA.exe.c:271977-271999 (0x0051C412) |
| C2S_116 | 00518C4F 寫 u8 物件虛擬方法結果與 u16 參數，欄位用途尚待核實。 | 在 Game 階段以簡化方式按 u8 怪物 ID 與 u16 席位處理，要求席位屬於傳送 session 且存在於 match，仍可自行偽造攻擊；語意未證實。舊規格表將欄位次序寫反。 | CA.exe.c:268494-268510 (0x00518C4F) |
| C2S_117 | 0051FFA0、0045B999 發 u16、u16(0)、str；0051F5CD 的 1 後接 u8，8/9/10 後接兩個 u16；0051D5C5 的 2 後接 u32、u16；來源物件完整 32 位欄位等於 6 時再接兩個 u16。其他呼叫點的運算值待驗證。 | Game 階段不處理此封包，不再將事件錯當傷害；真正的腳本事件功能尚未實作。非 Game 階段 room-handler 當巨集文字，尚未證明符合所有客戶端路徑。 | CA.exe.c:105560-105599 (0x0045B999), CA.exe.c:275456-275491 (0x0051FFA0), CA.exe.c:272959-273111 (0x0051D5C5), CA.exe.c:274848-274945 (0x0051F5CD), CA.exe.c:271458-271487 (0x0051BBDA) |
| C2S_297 | 004810F3 發送 3 個 str；由訊息文字長度與錯誤提示上下文推定為訊息提交。 | 以第一字串是否等於目前使用者及第二字串是否為有效目標區分寄信／建立公會；此分流不是客戶端呼叫點已證實的完整用途。 | CA.exe.c:137021-137228 (0x004810F3) |
| C2S_298 | 0047F58F 發送 str、u8(0)；005E415C 發送 str、u8(1)，依本機帳號數可發送多次。 | 帶字串時讀入並忽略該 u8，按目前帳號載入郵件；另將空負載視為公會名冊請求。1 的客戶端語意及該分支相容性待查。 | CA.exe.c:135453-135467 (0x0047F58F), CA.exe.c:450284-450336 (0x005E415C) |
| C2S_299 | 0047FDCB 發送 str、u32，後者從目前選取的列表資料取出；具體 ID 語意依 UI 上下文推定。 | 有足夠剩餘資料時讀 u32 並刪除郵件；否則把首字串作公會名稱並嘗試加入。 | CA.exe.c:135934-135963 (0x0047FDCB) |
| C2S_300 | 0047F5F7 發送一個 str，並清除目前對話框的選取狀態。 | 有字串時清除目前帳號所有郵件；空負載另作退出公會。客戶端欄位的具體身分語意待查。 | CA.exe.c:135468-135483 (0x0047F5F7) |
| C2S_301 | CLobbyStage::sub_4C99DC 特定條件下發送空負載；僅依該呼叫點不能確定用途。 | 空負載關閉 shopTunnelOpen；非空字串則更新公會公告。兩者的客戶端語意與相容性尚未確認。 | CA.exe.c:198555-199274 (0x004C99DC) |

## 子 opcode／命令索引（140 個已整理分支）

以下僅列已整理分支；條件與來源限定在所標示的函式／handler，不能推定其他階段和未列值。各方向子碼互不等同；例如 C→S 113 與 S→C 144 不保證鏡像。來源與原始 anchor 一併保存在 JSON。

| 方向與外層 | 判別欄位 | 值 | 工作名稱（依據） | 所檢視的行為與限制 | 來源 |
|---|---|---|---|---|---|
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 0 | 陣亡處理 [server-handler-only] | 讀取 3 個 u8；dropCnt 非零時可讀 u32，更新陣亡狀態。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 1 | 狀態資料轉送 [server-handler-only] | 有 8 bytes 時讀取兩個 u32，否則逐 byte 轉送。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 2 | 受困狀態 [server-handler-only] | 讀取兩個可缺省的 u32，設定受困並輸出兩個 u32。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 3 | 解除受困／護盾 [server-handler-only] | 支援 1 byte 或 2 bytes 輸入，輸出 1 byte。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 4 | 水泡破裂／掉落 [server-handler-only] | 讀取 killer、count 與三 byte 掉落項目；更新狀態。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 5 | 飛鏢操作（伺服器解讀） [server-handler-only] | 伺服器讀取兩個 u8 與兩個 u16 並送 144，另送 145；144 的客戶端接收分支卻是 count 與 count×(u8,u16,u16)，不可視為對稱。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 6 | 強制淘汰 [server-handler-only] | 不讀額外欄位，更新生存狀態並廣播。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 7 | 救援／脫困 [server-handler-only] | 與 8 共用處理，更新受困與針數。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 8 | 救援／脫困 [server-handler-only] | 與 7 共用處理，更新受困與針數。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 9 | 跳躍／位置操作 [server-handler-only] | 讀取三個 u8，更新位置並轉送。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 10 | 狀態效果 A [server-handler-only] | 不解析額外欄位，廣播共同前綴。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 11 | 狀態效果 B [server-handler-only] | 不解析額外欄位，廣播共同前綴。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 12 | 目標救援 [server-handler-only] | 讀取 u8、u32；目標脫困並輸出。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 13 | 護盾到期 [server-handler-only] | 清除伺服器護盾時間，逐 byte 轉送餘下資料。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 14 | 特殊針效果 [server-handler-only] | 讀取兩個 u8，更新受困與護盾並轉送。 | server/src/handlers/game-handler.ts:551-919 |
| C2S_113 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 15 | 救援硬幣效果 [server-handler-only] | 接受短型或三個 u8 開頭的長型，產生簡化回覆。 | server/src/handlers/game-handler.ts:551-919 |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 0 | 玩家陣亡事件 [client-receiver-partial] | 特定角色狀態成立時讀取 3 個 u8；不在此函式直接讀取 seed。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 1 | 角色狀態更新 [client-receiver-partial] | 依角色狀態呼叫 sub_44AF53；其內部欄位未於此表展開。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 2 | 角色狀態觸發 2 [client-receiver-partial] | 此分支直接呼叫角色 vtable +200，無直接尾欄位讀取。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 3 | 角色狀態觸發 3 [client-receiver-partial] | 直接讀取一個 u8，交給角色 vtable +204。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 4 | 水泡破裂／散落 [client-receiver-partial] | 先讀一個 u8，再讀 count，接 count×3 個 u8。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 5 | 多角色座標／狀態事件 [client-receiver-partial] | 讀 u8 count，再依 count 讀 u8、u16、u16；與伺服器的飛鏢輸出格式不同。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 6 | 角色強制狀態事件 [client-receiver-partial] | 直接呼叫 sub_44D9BC，無直接尾欄位讀取。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 7 | 角色救援事件 7 [client-receiver-partial] | 依角色狀態呼叫 vtable +192，無直接尾欄位讀取。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 8 | 角色救援事件 8 [client-receiver-partial] | 依角色狀態呼叫 vtable +176，無直接尾欄位讀取。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 9 | 位置跳躍事件 [client-receiver-partial] | 讀取 3 個 u8，第三個拆成高低半 byte。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 10 | 角色狀態效果 A [client-receiver-partial] | 呼叫 sub_448372，無直接尾欄位讀取。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 11 | 角色狀態效果 B [client-receiver-partial] | 呼叫 sub_4483E9，無直接尾欄位讀取。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 12 | 雙人針效果 [client-receiver-partial] | 先讀 u8 目標；本地玩家條件成立時跳至共用尾段讀 u32。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 13 | 角色狀態解除 [client-receiver-partial] | 呼叫 vtable +204 並傳入 0，無直接尾欄位讀取。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 14 | 角色特效與狀態 [client-receiver-partial] | 直接讀 2 個 u8。 | CA.exe.c:233889-234141 (0x004F267E) |
| S2C_144 | tag byte 高 4 bits（低 4 bits 為 slot；後接 u16/u16） | 15 | 救援硬幣效果 [client-receiver-partial] | 本地玩家時條件性讀 u8，非零再讀 u32；其他角色路徑不讀尾欄位。 | CA.exe.c:233889-234141 (0x004F267E) |
| C2S_118 | 第 2 個 u8（第 1 個為 slot） | 1 | 水球操作 1 [selected-client-sender-and-server] | 先寫 slot、1，再寫 4 個 u8；伺服器按位置、威力與旗標處理。 | CA.exe.c:227077-227099 (0x004EA34D), server/src/handlers/game-handler.ts:327-455 |
| C2S_118 | 第 2 個 u8（第 1 個為 slot） | 2 | 水球／地圖事件 2 [selected-client-sender-and-server] | 先寫 slot、2，再寫 a5、a4、a3；伺服器依狀態分流水球移動或地圖事件。 | CA.exe.c:227120-227141 (0x004EA457), server/src/handlers/game-handler.ts:327-455 |
| C2S_118 | 第 2 個 u8（第 1 個為 slot） | 3 | 特殊水球操作 3 [selected-client-sender-and-server] | 先寫 slot、3，再寫 4 個 u8、u16、2 個 u8；伺服器按特殊水球處理。 | CA.exe.c:227141-227170 (0x004EA4E1), server/src/handlers/game-handler.ts:327-455 |
| C2S_118 | 第 2 個 u8（第 1 個為 slot） | 4 | 水球／地圖事件 4 [selected-client-sender-and-server] | 先寫 slot、4，再寫 a5、a4、a3；伺服器依狀態分流水球移動或地圖事件。 | CA.exe.c:227099-227120 (0x004EA3CD), server/src/handlers/game-handler.ts:327-455 |
| C2S_117 | 對戰物件路徑：首個 u16 後的 u16 事件值 | 0 | 腳本文字事件 [selected-client-sender-and-server] | 後接 str；兩個已檢視呼叫點。 Server 在 Game 階段暫不處理此封包；腳本事件功能尚未實作。 | CA.exe.c:105560-105600 (0x0045B999), CA.exe.c:275456-275492 (0x0051FFA0), server/src/handlers/game-handler.ts:1326-1334 |
| C2S_117 | 對戰物件路徑：首個 u16 後的 u16 事件值 | 1 | 地圖物件狀態事件 1 [selected-client-sender-and-server] | 後接 u8，欄位業務語意待確認。 Server 在 Game 階段暫不處理此封包；腳本事件功能尚未實作。 | CA.exe.c:274848-274946 (0x0051F5CD), server/src/handlers/game-handler.ts:1326-1334 |
| C2S_117 | 對戰物件路徑：首個 u16 後的 u16 事件值 | 2 | 物件動作事件 2 [selected-client-sender-and-server] | 後接 u32、u16；來源物件完整 32 位欄位等於 6 時再接 2 個 u16。 Server 在 Game 階段暫不處理此封包；腳本事件功能尚未實作。 | CA.exe.c:272959-273112 (0x0051D5C5), server/src/handlers/game-handler.ts:1326-1334 |
| C2S_117 | 對戰物件路徑：首個 u16 後的 u16 事件值 | 8 | 地圖物件狀態事件 8 [selected-client-sender-and-server] | 後接 2 個 u16，欄位業務語意待確認。 Server 在 Game 階段暫不處理此封包；腳本事件功能尚未實作。 | CA.exe.c:274848-274946 (0x0051F5CD), server/src/handlers/game-handler.ts:1326-1334 |
| C2S_117 | 對戰物件路徑：首個 u16 後的 u16 事件值 | 9 | 地圖物件狀態事件 9 [selected-client-sender-and-server] | 後接 2 個 u16，欄位業務語意待確認。 Server 在 Game 階段暫不處理此封包；腳本事件功能尚未實作。 | CA.exe.c:274848-274946 (0x0051F5CD), server/src/handlers/game-handler.ts:1326-1334 |
| C2S_117 | 對戰物件路徑：首個 u16 後的 u16 事件值 | 10 | 地圖物件狀態事件 10 [selected-client-sender-and-server] | 後接 2 個 u16，欄位業務語意待確認。 Server 在 Game 階段暫不處理此封包；腳本事件功能尚未實作。 | CA.exe.c:274848-274946 (0x0051F5CD), server/src/handlers/game-handler.ts:1326-1334 |
| C2S_119 | u16 子碼（width 由既有程式與規格推定，虛擬寫入函式待獨立驗證） | 0 | 兔子捕獲事件 [selected-client-sender-and-server] | 005223AF 送子碼 0 與多個參數；伺服器更新得分並送 149/155。 | CA.exe.c:277652-277676 (0x005223AF), server/src/handlers/game-handler.ts:919-1010 |
| C2S_119 | u16 子碼（width 由既有程式與規格推定，虛擬寫入函式待獨立驗證） | 1 | 兔子落地／狀態事件 [selected-client-sender-and-server] | 005222B5 送子碼 1；伺服器回 149 子碼 2。 | CA.exe.c:277586-277605 (0x005222B5), server/src/handlers/game-handler.ts:919-1010 |
| C2S_119 | u16 子碼（width 由既有程式與規格推定，虛擬寫入函式待獨立驗證） | 2 | 兔子移除事件 [selected-client-sender-and-server] | 0052230E 送子碼 2；伺服器回 149 子碼 7。 | CA.exe.c:277605-277621 (0x0052230E), server/src/handlers/game-handler.ts:919-1010 |
| C2S_119 | u16 子碼（width 由既有程式與規格推定，虛擬寫入函式待獨立驗證） | 3 | 兔子跳躍事件 [selected-client-sender-and-server] | 00522107 送子碼 3 與隨機 pattern；伺服器回 149 子碼 1。 | CA.exe.c:277465-277499 (0x00522107), server/src/handlers/game-handler.ts:919-1010 |
| C2S_119 | u16 子碼（width 由既有程式與規格推定，虛擬寫入函式待獨立驗證） | 4 | 兔子警戒／移動事件 [selected-client-sender-and-server] | 00522252 送子碼 4；伺服器回 149 子碼 3。 | CA.exe.c:277564-277586 (0x00522252), server/src/handlers/game-handler.ts:919-1010 |
| C2S_146 | 第 1 個 u8 | 1 | 未決定狀態計時回報 [selected-client-sender-and-server] | 客戶端在時間差條件 > 20000 時送 1；伺服器啟動輪盤。 | CA.exe.c:255971-255989 (0x0050BBF1), server/src/handlers/game-handler.ts:1876-1921 |
| C2S_146 | 第 1 個 u8 | 2 | 決定中狀態計時回報 [selected-client-sender-and-server] | 客戶端在時間差條件 > 3000 時送 2；伺服器停止輪盤。 | CA.exe.c:255860-255887 (0x0050BA30), server/src/handlers/game-handler.ts:1876-1921 |
| C2S_146 | 第 1 個 u8 | 3 | 定時炸彈參數提交 [selected-client-sender-and-server] | 客戶端另寫 u8 a1；伺服器將其作偏好席位、停止輪盤。具體語意待釐清。 | CA.exe.c:253765-253780 (0x0050977F), server/src/handlers/game-handler.ts:1876-1921 |
| C2S_146 | 第 1 個 u8 | 4 | 定時炸彈狀態事件 [selected-client-sender-and-server] | 已檢視呼叫點只寫 4；伺服器引爆持有者。 | CA.exe.c:254870-254929 (0x0050AA67), server/src/handlers/game-handler.ts:1876-1921 |
| C2S_146 | 第 1 個 u8 | 5 | 定時炸彈目標狀態回報 [selected-client-sender-and-server] | 客戶端寫 u32 *(this+5)；伺服器解讀為新持有者席位，舊規格稱剩餘毫秒，兩者不同。 | CA.exe.c:255628-255685 (0x0050B6D7), server/src/handlers/game-handler.ts:1876-1921 |
| C2S_146 | 第 1 個 u8 | 6 | 定時炸彈字串事件 [selected-client-sender-and-server] | 客戶端寫 str a1；伺服器讀取後不處理。 | CA.exe.c:253806-253821 (0x00509822), server/src/handlers/game-handler.ts:1876-1921 |
| C2S_273 | 第 1 個 u8 | 0 | 購物操作／異動清單 [selected-client-sender-and-server] | 所列客戶端呼叫點寫入子碼與本機玩家值，再呼叫 sub_5816F4；1、4 另附兩個 u8。伺服器依異動項更新裝備，1／4 再處理返回。 | CA.exe.c:295757-295785 (0x0053614A), CA.exe.c:358833-358894 (0x005816F4), server/src/handlers/shop-social-handler.ts:423-506 |
| C2S_273 | 第 1 個 u8 | 1 | 離開商城 [selected-client-sender-and-server] | 所列客戶端呼叫點寫入子碼與本機玩家值，再呼叫 sub_5816F4；1、4 另附兩個 u8。伺服器依異動項更新裝備，1／4 再處理返回。 | CA.exe.c:295813-295842 (0x005363A0), CA.exe.c:358833-358894 (0x005816F4), server/src/handlers/shop-social-handler.ts:423-506 |
| C2S_273 | 第 1 個 u8 | 2 | 套用裝備異動 [selected-client-sender-and-server] | 所列客戶端呼叫點寫入子碼與本機玩家值，再呼叫 sub_5816F4；1、4 另附兩個 u8。伺服器依異動項更新裝備，1／4 再處理返回。 | CA.exe.c:300883-301019 (0x0053C550), CA.exe.c:358833-358894 (0x005816F4), server/src/handlers/shop-social-handler.ts:423-506 |
| C2S_273 | 第 1 個 u8 | 4 | 關閉個人小屋 [selected-client-sender-and-server] | 所列客戶端呼叫點寫入子碼與本機玩家值，再呼叫 sub_5816F4；1、4 另附兩個 u8。伺服器依異動項更新裝備，1／4 再處理返回。 | CA.exe.c:307428-307467 (0x0054467A), CA.exe.c:358833-358894 (0x005816F4), server/src/handlers/shop-social-handler.ts:423-506 |
| C2S_100 | 交易房第 1 個 u8 | 0 | 重設交易（伺服器） [server-handler-only] | 與 1 共用分支，清除報價及確認狀態。 | server/src/handlers/room-handler.ts:1056-1289 |
| C2S_100 | 交易房第 1 個 u8 | 1 | 取消交易鎖定（伺服器） [server-handler-only] | 與 0 共用分支，清除報價及確認狀態。 | server/src/handlers/room-handler.ts:1056-1289 |
| C2S_100 | 交易房第 1 個 u8 | 2 | 交易狀態操作 2 [selected-client-sender-and-server] | 伺服器視為確認；客戶端交易對話框回傳值不是 3 時送出 2，不能逕定兩者語意相同。 | server/src/handlers/room-handler.ts:1056-1289, CA.exe.c:323741-323761 (0x00558142), CA.exe.c:323801-323825 (0x00558278) |
| C2S_100 | 交易房第 1 個 u8 | 3 | 提交交易報價 [selected-client-sender-and-server] | 客戶端 n3=3 時附加報價資料；伺服器讀取金額、數量和物品資料。 | server/src/handlers/room-handler.ts:1056-1289, CA.exe.c:323741-323761 (0x00558142), CA.exe.c:326189-326303 (0x0055B374) |
| C2S_100 | 交易房第 1 個 u8 | 255 | 錯誤提示（伺服器） [server-handler-only] | 讀可選 u8 並送 S→C 34。 | server/src/handlers/room-handler.ts:1056-1289 |
| C2S_100 | 交易房第 1 個 u8 | 5 | 交易對話框結果 5 [selected-client-sender-and-server] | 客戶端對話框回傳值為 3 時送出 5，發送函式對 5 不附報價；伺服器未專門處理此值，語意與完整流程待確認。 | CA.exe.c:323741-323761 (0x00558142), CA.exe.c:323801-323825 (0x00558278), server/src/handlers/room-handler.ts:1056-1289 |
| C2S_298 | str 後的 u8 | 0 | 訊息／通知請求旗標 0 [selected-client-sender-and-server] | 訊息對話框發送 str 後寫 0。 伺服器讀取該欄位後不區分，均按目前帳號讀取郵件；語意及相容性待確認。 | CA.exe.c:135453-135468 (0x0047F58F), server/src/handlers/shop-social-handler.ts:1341-1390 |
| C2S_298 | str 後的 u8 | 1 | 訊息／通知請求旗標 1 [selected-client-sender-and-server] | 通知路徑逐帳號發送 str 後寫 1。 伺服器讀取該欄位後不區分，均按目前帳號讀取郵件；語意及相容性待確認。 | CA.exe.c:450284-450337 (0x005E415C), server/src/handlers/shop-social-handler.ts:1341-1390 |
| C2S_072 | 第 1 個 u8 | 0 | 新增好友（伺服器） [server-handler-only] | 伺服器將 0/1 視為新增、2 以上視為刪除；客戶端子碼語意尚未核對。 | server/src/handlers/shop-social-handler.ts:1253-1274 |
| C2S_072 | 第 1 個 u8 | 1 | 新增好友（伺服器） [server-handler-only] | 伺服器將 0/1 視為新增、2 以上視為刪除；客戶端子碼語意尚未核對。 | server/src/handlers/shop-social-handler.ts:1253-1274 |
| C2S_072 | 第 1 個 u8 | ≥2 | 刪除好友（伺服器；值 2 以上） [server-handler-only] | 伺服器將 0/1 視為新增、2 以上視為刪除；客戶端子碼語意尚未核對。 | server/src/handlers/shop-social-handler.ts:1253-1274 |
| S2C_149 | componentType=4、物件 id u16 之後的 u16（僅所檢視兔子物件路徑） | 1 | 兔子跳躍／位置 [client-receiver-and-server-builder-partial] | 接收端讀 3 個 u16，呼叫 sub_52218E。 | CA.exe.c:227880-227904 (0x004EB0BB), CA.exe.c:279206-279241 (0x00523BE5), CA.exe.c:278323-278439 (0x00522E6C), server/src/models/types.ts:2297-2321 |
| S2C_149 | componentType=4、物件 id u16 之後的 u16（僅所檢視兔子物件路徑） | 2 | 兔子狀態 2 [client-receiver-and-server-builder-partial] | 接收端讀 2 個 u16，呼叫 sub_52291D。 | CA.exe.c:227880-227904 (0x004EB0BB), CA.exe.c:279206-279241 (0x00523BE5), CA.exe.c:278323-278439 (0x00522E6C), server/src/models/types.ts:2297-2321 |
| S2C_149 | componentType=4、物件 id u16 之後的 u16（僅所檢視兔子物件路徑） | 3 | 兔子狀態 3 [client-receiver-and-server-builder-partial] | 接收端讀 2 個 u16，切換物件狀態。 | CA.exe.c:227880-227904 (0x004EB0BB), CA.exe.c:279206-279241 (0x00523BE5), CA.exe.c:278323-278439 (0x00522E6C), server/src/models/types.ts:2297-2321 |
| S2C_149 | componentType=4、物件 id u16 之後的 u16（僅所檢視兔子物件路徑） | 4 | 兔子捕獲狀態 [client-receiver-and-server-builder-partial] | 接收端讀 2 個 u16、1 個 u32，切換物件狀態。 通用 component builder 亦可產出 [4, id, 4] 而沒有尾欄；只有當物件解析實際進入此兔子分支時才可能欠缺資料，不能證明所有 type 4 都是兔子。 | CA.exe.c:227880-227904 (0x004EB0BB), CA.exe.c:279206-279241 (0x00523BE5), CA.exe.c:278323-278439 (0x00522E6C), server/src/models/types.ts:2297-2321, CA.exe.c:278323-278439 (0x00522E6C), server/src/models/types.ts:2209-2224, server/src/models/world-state.ts:1041-1103, CA.exe.c:562945-562978 (0x00697510), CA.exe.c:562978-563011 (0x00697580) |
| S2C_149 | componentType=4、物件 id u16 之後的 u16（僅所檢視兔子物件路徑） | 5 | 兔子狀態 5 [client-receiver-and-server-builder-partial] | 接收端讀 2 個 u16。 | CA.exe.c:227880-227904 (0x004EB0BB), CA.exe.c:279206-279241 (0x00523BE5), CA.exe.c:278323-278439 (0x00522E6C), server/src/models/types.ts:2297-2321 |
| S2C_149 | componentType=4、物件 id u16 之後的 u16（僅所檢視兔子物件路徑） | 6 | 兔子狀態 6 [client-receiver-and-server-builder-partial] | 接收端設定狀態欄位，無直接尾欄位讀取。 | CA.exe.c:227880-227904 (0x004EB0BB), CA.exe.c:279206-279241 (0x00523BE5), CA.exe.c:278323-278439 (0x00522E6C), server/src/models/types.ts:2297-2321 |
| S2C_149 | componentType=4、物件 id u16 之後的 u16（僅所檢視兔子物件路徑） | 7 | 兔子移除狀態 [client-receiver-and-server-builder-partial] | 接收端依條件移除／停用物件。 | CA.exe.c:227880-227904 (0x004EB0BB), CA.exe.c:279206-279241 (0x00523BE5), CA.exe.c:278323-278439 (0x00522E6C), server/src/models/types.ts:2297-2321 |
| S2C_149 | CGameStage 元件分派的第一個 u16 | 4 | 兔子捕獲元件分派 [client-component-factory-and-server-builder-partial] | 元件 4 讀取 u16 物件識別，找到物件後呼叫其虛擬解析方法；不能只依 type=4 假定所有物件都是兔子或認定尾欄一致。 | CA.exe.c:227880-227904 (0x004EB0BB), CA.exe.c:238691-238779 (0x004F8260), CA.exe.c:279554-279631 (0x0052421A), server/src/models/types.ts:2209-2224 |
| S2C_149 | CGameStage 元件分派的第一個 u16 | 14 | 闖關元件分派 [client-component-factory-and-server-builder-partial] | 元件 14 的所檢視路徑讀取 u8 物件索引、查找物件並呼叫其虛擬解析器；之後從保存的偏移讀狀態 byte，並非獨立順序消費。 | CA.exe.c:227880-227904 (0x004EB0BB), CA.exe.c:238691-238779 (0x004F8260), CA.exe.c:259028-259080 (0x0050ED26), server/src/models/types.ts:2209-2224 |
| S2C_149 | type=14、u8 物件索引後保存偏移處的 u8（僅闖關物件存在時） | 0 | 闖關物件狀態 0／腳本回呼 9 [client-receiver-and-server-builder-partial] | 找到 CMapScriptStageClear 與對應物件後先呼叫物件虛擬解析器，再窺讀保存偏移的 u8。觸發回呼 9，另呼叫 sub_50D939。 回呼語意及物件額外消耗欄位未完整確認；越界窺讀返回 0，不表示收到 0。 | CA.exe.c:258584-258712 (0x0050E3F0), CA.exe.c:562199-562216 (0x00696670), server/src/models/types.ts:2209-2224 |
| S2C_149 | type=14、u8 物件索引後保存偏移處的 u8（僅闖關物件存在時） | 1 | 闖關物件狀態 1／腳本回呼 1 [client-receiver-and-server-builder-partial] | 找到 CMapScriptStageClear 與對應物件後先呼叫物件虛擬解析器，再窺讀保存偏移的 u8。與 9 走共用分支，觸發回呼 1 與條件式 sub_50D4A8。 回呼語意及物件額外消耗欄位未完整確認；越界窺讀返回 0，不表示收到 0。 | CA.exe.c:258584-258712 (0x0050E3F0), CA.exe.c:562199-562216 (0x00696670), server/src/models/types.ts:2209-2224 |
| S2C_149 | type=14、u8 物件索引後保存偏移處的 u8（僅闖關物件存在時） | 2 | 闖關物件狀態 2／腳本回呼 8 [client-receiver-and-server-builder-partial] | 找到 CMapScriptStageClear 與對應物件後先呼叫物件虛擬解析器，再窺讀保存偏移的 u8。觸發回呼 8。 回呼語意及物件額外消耗欄位未完整確認；越界窺讀返回 0，不表示收到 0。 | CA.exe.c:258584-258712 (0x0050E3F0), CA.exe.c:562199-562216 (0x00696670), server/src/models/types.ts:2209-2224 |
| S2C_149 | type=14、u8 物件索引後保存偏移處的 u8（僅闖關物件存在時） | 3 | 闖關物件狀態 3／腳本回呼 14 [client-receiver-and-server-builder-partial] | 找到 CMapScriptStageClear 與對應物件後先呼叫物件虛擬解析器，再窺讀保存偏移的 u8。觸發回呼 14。 回呼語意及物件額外消耗欄位未完整確認；越界窺讀返回 0，不表示收到 0。 | CA.exe.c:258584-258712 (0x0050E3F0), CA.exe.c:562199-562216 (0x00696670), server/src/models/types.ts:2209-2224 |
| S2C_149 | type=14、u8 物件索引後保存偏移處的 u8（僅闖關物件存在時） | 4 | 闖關物件狀態 4／腳本回呼 4 [client-receiver-and-server-builder-partial] | 找到 CMapScriptStageClear 與對應物件後先呼叫物件虛擬解析器，再窺讀保存偏移的 u8。觸發回呼 4，並依狀態與物件類型條件執行回呼 17／18 等。 回呼語意及物件額外消耗欄位未完整確認；越界窺讀返回 0，不表示收到 0。 | CA.exe.c:258584-258712 (0x0050E3F0), CA.exe.c:562199-562216 (0x00696670), server/src/models/types.ts:2209-2224 |
| S2C_149 | type=14、u8 物件索引後保存偏移處的 u8（僅闖關物件存在時） | 8 | 闖關物件狀態 8／腳本回呼 11 [client-receiver-and-server-builder-partial] | 找到 CMapScriptStageClear 與對應物件後先呼叫物件虛擬解析器，再窺讀保存偏移的 u8。與 10 走共用分支，觸發回呼 11。 回呼語意及物件額外消耗欄位未完整確認；越界窺讀返回 0，不表示收到 0。 | CA.exe.c:258584-258712 (0x0050E3F0), CA.exe.c:562199-562216 (0x00696670), server/src/models/types.ts:2209-2224 |
| S2C_149 | type=14、u8 物件索引後保存偏移處的 u8（僅闖關物件存在時） | 9 | 闖關物件狀態 9／腳本回呼 1 [client-receiver-and-server-builder-partial] | 找到 CMapScriptStageClear 與對應物件後先呼叫物件虛擬解析器，再窺讀保存偏移的 u8。與 1 走共用分支，觸發回呼 1 與條件式 sub_50D4A8。 回呼語意及物件額外消耗欄位未完整確認；越界窺讀返回 0，不表示收到 0。 | CA.exe.c:258584-258712 (0x0050E3F0), CA.exe.c:562199-562216 (0x00696670), server/src/models/types.ts:2209-2224 |
| S2C_149 | type=14、u8 物件索引後保存偏移處的 u8（僅闖關物件存在時） | 10 | 闖關物件狀態 10／腳本回呼 11 [client-receiver-and-server-builder-partial] | 找到 CMapScriptStageClear 與對應物件後先呼叫物件虛擬解析器，再窺讀保存偏移的 u8。與 8 走共用分支，觸發回呼 11。 回呼語意及物件額外消耗欄位未完整確認；越界窺讀返回 0，不表示收到 0。 | CA.exe.c:258584-258712 (0x0050E3F0), CA.exe.c:562199-562216 (0x00696670), server/src/models/types.ts:2209-2224 |
| S2C_183 | 第 1 個 u32LE | 1 | 輪盤開始 [server-builder-only] | 寫 u32LE(1)。 | server/src/models/types.ts:694-701 |
| S2C_183 | 第 1 個 u32LE | 2 | 輪盤結果 [server-builder-only] | 寫 u32LE(2)、u32LE targetSlot。 | server/src/models/types.ts:694-701 |
| S2C_183 | 第 1 個 u32LE | 3 | 持有者更新 [server-builder-only] | 寫 u32LE(3)、u32LE targetSlot。 | server/src/models/types.ts:694-701 |
| S2C_107 | 練習準備階段首 u8 的低 4 bits（高 4 bits 為席位） | 0 | 練習階段席位狀態 0（附加數值） [client-receiver-and-selected-server] | 低半位等於 0 時再讀 u16，並呼叫 sub_5A59DF。伺服器 C→S 86 的練習模式 builder 在席位 open 時寫 u16 等級；C→S 90 另可能送只有一個 byte、低半位為 0 的 107。若練習階段收到後者，接收端會嘗試多讀 u16；實際可達性需驗證。 | CA.exe.c:214006-214185 (0x004DCF07), CA.exe.c:204258-204292 (0x004D0B76), server/src/models/types.ts:1436-1447, server/src/handlers/room-handler.ts:697-736 |
| S2C_107 | 練習準備階段首 u8 的低 4 bits（高 4 bits 為席位） | ≥1 | 練習階段席位狀態非 0 [client-receiver-and-selected-server] | 低半位 1–15 時不讀 u16；客戶端仍以最低位更新狀態，但以整個低半位是否為 0 決定分支。伺服器 builder 所示關閉分支使用 1；其他值語意未確認。 | CA.exe.c:214006-214185 (0x004DCF07), CA.exe.c:204258-204292 (0x004D0B76), server/src/models/types.ts:1436-1447, server/src/handlers/room-handler.ts:697-736 |
| S2C_107 | 一般準備／聊天階段首 u8 的最低 bit（高 4 bits 為席位） | 0 | 一般準備／聊天階段席位狀態位 0 [client-receiver-and-selected-server] | 兩個已檢視接收函式用最低位更新席位資料，均不在該函式額外讀 u16；其他低位元不是此 selector，意義未確認。不能套用到練習階段。 | CA.exe.c:205988-206003 (0x004D2888), CA.exe.c:178220-178235 (0x004B22AE), CA.exe.c:181526-181678 (0x004B6418), server/src/models/types.ts:1436-1447, server/src/handlers/room-handler.ts:697-736 |
| S2C_107 | 一般準備／聊天階段首 u8 的最低 bit（高 4 bits 為席位） | 1 | 一般準備／聊天階段席位狀態位 1 [client-receiver-and-selected-server] | 兩個已檢視接收函式用最低位更新席位資料，均不在該函式額外讀 u16；其他低位元不是此 selector，意義未確認。不能套用到練習階段。 | CA.exe.c:205988-206003 (0x004D2888), CA.exe.c:178220-178235 (0x004B22AE), CA.exe.c:181526-181678 (0x004B6418), server/src/models/types.ts:1436-1447, server/src/handlers/room-handler.ts:697-736 |
| C2S_109 | u16 bomb ID、兩個 u8 之後的 u16（伺服器分支） | 0 | 水球狀態 0（伺服器立即引爆路徑） [selected-client-sender-and-server] | 客戶端 00443339 與 004F0C84 發送 0；伺服器發 S→C 137/0，有水球時觸發立即引爆。尾欄缺少 2 bytes 時伺服器也預設為 0，與實際收到 0 不同。 | CA.exe.c:84764-84871 (0x00443339), CA.exe.c:232562-232924 (0x004F0C84), server/src/handlers/game-handler.ts:278-327 |
| C2S_109 | u16 bomb ID、兩個 u8 之後的 u16（伺服器分支） | ≥1 | 水球狀態非零（伺服器位置更新路徑） [selected-client-sender-and-server] | 伺服器將所有非零值視為同一分支，更新已有水球位置並發 S→C 137/1；另把尾欄低 4 bits 放入 S→C 139 tag 高位。004EE238 寫 300，0044846F 與 0044B172 寫計算值；不可斷言此 u16 是有限的子命令枚舉或已證明相容。 | CA.exe.c:230439-230487 (0x004EE238), CA.exe.c:89108-89172 (0x0044846F), CA.exe.c:91111-91210 (0x0044B172), server/src/handlers/game-handler.ts:278-327 |
| S2C_137 | CGameStage 清單逐筆 u16 ID 後的 u8 | 0 | 水球狀態 0（附加 u32） [client-receiver-and-selected-server] | 接收端每筆讀 u16 和 u8；值 0 再讀 u32，並在物件可用時呼叫 sub_4E6AB4。伺服器 C→S 109 的零值路徑輸出 0 與 0x0f0f0f0f；該 u32 的完整意義未核實。 | CA.exe.c:237007-237222 (0x004F672F), CA.exe.c:229196-229294 (0x004EC8CB), server/src/handlers/game-handler.ts:278-327 |
| S2C_137 | CGameStage 清單逐筆 u16 ID 後的 u8 | 1 | 水球狀態 1 [client-receiver-and-selected-server] | 接收端不讀附加 u32；物件可用時執行位置與狀態更新。伺服器 C→S 109 非零路徑輸出 1。 | CA.exe.c:237007-237222 (0x004F672F), CA.exe.c:229196-229294 (0x004EC8CB), server/src/handlers/game-handler.ts:278-327 |
| S2C_137 | CGameStage 清單逐筆 u16 ID 後的 u8 | ≥2 | 其他水球狀態值（已檢視接收端） [client-receiver-partial] | 接收端不讀附加 u32，沒有執行值 0 或 1 的專屬分支，但仍可能執行共同的物件查找與狀態檢查；用途未確認。 | CA.exe.c:237007-237222 (0x004F672F), CA.exe.c:229196-229294 (0x004EC8CB) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 1 | 交易解鎖 [client-receiver-partial] | 直接讀取：str；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 2 | 請對方解鎖 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 3 | 等待解鎖 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 4 | 交易內容確認 [client-receiver-and-selected-server] | 直接讀取：str；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B), server/src/handlers/room-handler.ts:1056-1289 |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 5 | 等待確認 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 6 | 交易取消 [client-receiver-partial] | 直接讀取：str；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 7 | 交易重設 [client-receiver-partial] | 直接讀取：str；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 8 | 對方按下交易 [client-receiver-partial] | 直接讀取：str；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 9 | 等待交易 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 10 | 交易成功對話框 [client-receiver-partial] | 直接讀取：依角色數呼叫 sub_55D805；內部結構未展開；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 11 | 交易者離開 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 12 | 交易者加入 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 13 | 交易錯誤重設 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 14 | 交易稅結果 [client-receiver-partial] | 直接讀取：str、u32、u32；僅描述交易舞台該接收分支，不排除其他階段用途。 客戶端以第 1 個 u32 減第 2 個 u32 作顯示參數。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B), CA.exe.c:325133-325745 (0x00559DCC) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 15 | 交易數量超限 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 16 | 物品已持有 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 17 | 交易金額錯誤 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_126 | 交易舞台先讀 u8，再讀子碼 u8 | 18 | 對方背包已滿 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), CA.exe.c:326954-326964 (0x0055C14B) |
| S2C_127 | 交易舞台的子碼 u8 | 1 | 交易解鎖 [client-receiver-and-selected-server] | 直接讀取：str；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), server/src/handlers/room-handler.ts:1035-1056 |
| S2C_127 | 交易舞台的子碼 u8 | 2 | 請對方解鎖 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC) |
| S2C_127 | 交易舞台的子碼 u8 | 3 | 等待解鎖 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC) |
| S2C_127 | 交易舞台的子碼 u8 | 4 | 交易內容確認 [client-receiver-partial] | 直接讀取：str；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC) |
| S2C_127 | 交易舞台的子碼 u8 | 5 | 等待確認 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC) |
| S2C_127 | 交易舞台的子碼 u8 | 6 | 交易取消 [client-receiver-partial] | 直接讀取：str；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC) |
| S2C_127 | 交易舞台的子碼 u8 | 7 | 交易重設 [client-receiver-and-selected-server] | 直接讀取：str；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), server/src/handlers/room-handler.ts:1056-1289 |
| S2C_127 | 交易舞台的子碼 u8 | 8 | 對方按下交易 [client-receiver-and-selected-server] | 直接讀取：str；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), server/src/handlers/room-handler.ts:1056-1289 |
| S2C_127 | 交易舞台的子碼 u8 | 9 | 等待交易 [client-receiver-and-selected-server] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), server/src/handlers/room-handler.ts:1056-1289 |
| S2C_127 | 交易舞台的子碼 u8 | 10 | 交易成功對話框 [client-receiver-partial] | 直接讀取：依角色數呼叫 sub_55D805；內部結構未展開；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC) |
| S2C_127 | 交易舞台的子碼 u8 | 11 | 交易者離開 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC) |
| S2C_127 | 交易舞台的子碼 u8 | 12 | 交易者加入 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC) |
| S2C_127 | 交易舞台的子碼 u8 | 13 | 交易錯誤重設 [client-receiver-and-selected-server] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), server/src/handlers/room-handler.ts:1056-1289 |
| S2C_127 | 交易舞台的子碼 u8 | 14 | 交易稅結果 [client-receiver-and-selected-server] | 直接讀取：str、u32、u32；僅描述交易舞台該接收分支，不排除其他階段用途。 客戶端以第 1 個 u32 減第 2 個 u32 作顯示參數。 伺服器先送已扣稅淨額，再送稅額，顯示可能重複扣稅。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), server/src/handlers/room-handler.ts:1056-1289, CA.exe.c:325133-325745 (0x00559DCC), server/src/handlers/room-handler.ts:1056-1289, server/src/db/database.ts:1455-1559 |
| S2C_127 | 交易舞台的子碼 u8 | 15 | 交易數量超限 [client-receiver-and-selected-server] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), server/src/handlers/room-handler.ts:1056-1289 |
| S2C_127 | 交易舞台的子碼 u8 | 16 | 物品已持有 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC) |
| S2C_127 | 交易舞台的子碼 u8 | 17 | 交易金額錯誤 [client-receiver-and-selected-server] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC), server/src/handlers/room-handler.ts:1056-1289 |
| S2C_127 | 交易舞台的子碼 u8 | 18 | 對方背包已滿 [client-receiver-partial] | 直接讀取：無直接欄位讀取；僅描述交易舞台該接收分支，不排除其他階段用途。 | CA.exe.c:327241-327365 (0x0055C714), CA.exe.c:325133-325745 (0x00559DCC) |
| S2C_242 | 訊息對話框路徑第 1 個 u8 | 10 | 訊息發送成功 [client-receiver-and-selected-server] | 接收端使用連續減法分支；名稱取自本分支文字資源鍵。伺服器也把 0/1 用於公會結果，不代表此訊息對話框會處理它們。 | CA.exe.c:139759-139794 (0x00484668), CA.exe.c:139087-139440 (0x004838E8), server/src/handlers/shop-social-handler.ts:1274-1341 |
| S2C_242 | 訊息對話框路徑第 1 個 u8 | 11 | 收件 ID 錯誤 [client-receiver-partial] | 接收端使用連續減法分支；名稱取自本分支文字資源鍵。伺服器也把 0/1 用於公會結果，不代表此訊息對話框會處理它們。 | CA.exe.c:139759-139794 (0x00484668), CA.exe.c:139087-139440 (0x004838E8) |
| S2C_242 | 訊息對話框路徑第 1 個 u8 | 12 | 不能傳訊給自己 [client-receiver-partial] | 接收端使用連續減法分支；名稱取自本分支文字資源鍵。伺服器也把 0/1 用於公會結果，不代表此訊息對話框會處理它們。 | CA.exe.c:139759-139794 (0x00484668), CA.exe.c:139087-139440 (0x004838E8) |
| S2C_242 | 訊息對話框路徑第 1 個 u8 | 13 | 訊息長度錯誤 [client-receiver-partial] | 接收端使用連續減法分支；名稱取自本分支文字資源鍵。伺服器也把 0/1 用於公會結果，不代表此訊息對話框會處理它們。 | CA.exe.c:139759-139794 (0x00484668), CA.exe.c:139087-139440 (0x004838E8) |
| S2C_242 | 訊息對話框路徑第 1 個 u8 | 14 | 收件者信箱已滿 [client-receiver-and-selected-server] | 接收端使用連續減法分支；名稱取自本分支文字資源鍵。伺服器也把 0/1 用於公會結果，不代表此訊息對話框會處理它們。 | CA.exe.c:139759-139794 (0x00484668), CA.exe.c:139087-139440 (0x004838E8), server/src/handlers/shop-social-handler.ts:1274-1341 |
| S2C_242 | 訊息對話框路徑第 1 個 u8 | 17 | 金額不足 [client-receiver-partial] | 接收端使用連續減法分支；名稱取自本分支文字資源鍵。伺服器也把 0/1 用於公會結果，不代表此訊息對話框會處理它們。 | CA.exe.c:139759-139794 (0x00484668), CA.exe.c:139087-139440 (0x004838E8) |
| S2C_243 | 訊息對話框路徑第 1 個 u8 | 15 | 訊息信箱清單 [client-receiver-and-selected-server] | 已檢視訊息對話框讀 u8 count，逐筆讀 u32、兩個 str、四個 u16、u8，四個 u16 用於月日時間顯示。伺服器同子碼另送公會資料，將等位置填為等級／勝負；不能證明該接收路徑支援公會名冊。 | CA.exe.c:139759-139794 (0x00484668), CA.exe.c:139656-139759 (0x00484465), server/src/handlers/shop-social-handler.ts:1341-1390 |

## C→S（187 個聯集項目）

| ID | 工作名稱（來源） | 清單 | 靜態 handler 位置 | 已知差異 |
|---|---|---|---|---|
| C2S_000 | 客戶端快取雜湊同步（TCP） [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:342 | 所檢視的客戶端呼叫點條件性寫入第 5 個 u32，伺服器只解析 4 個。 |
| C2S_001 | 伺服器相容指令 1（用途待確認；§6.1 所列為 UDP） [spec-server-curated] | 相容, §6.1 | server/src/handlers/auth-handler.ts:1016 | 規格 §6.1 的 1 是 UDP；伺服器 TCP case 1 僅作通用保持連線處理。 |
| C2S_002 | 主登入／同機多帳號認證 [client-decompiled-partial] | 相容, §6.1 | server/src/handlers/auth-handler.ts:399 | 客戶端有條件式非帳密／OTP 欄位，伺服器目前只解析帳密分支。 |
| C2S_003 | 帳號 ID 檢查／對話框查詢 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:862 | 一條客戶端路徑附帶 u8，伺服器僅讀取 str。 |
| C2S_004 | 新帳號／使用者對話框提交 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:876 | 客戶端依分支寫入多種結構，伺服器按固定格式讀取。 |
| C2S_005 | 伺服器／頻道切換請求 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:893 | 規格表：重連／憑證；auth-handler：伺服器資訊請求。 |
| C2S_006 | 連線帳號／頻道交接 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:660 | — |
| C2S_007 | 客戶端當機文字資訊通報 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:1017 | — |
| C2S_008 | 客戶端當機檔案通報 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:1018 | — |
| C2S_009 | 伺服器／頻道資料請求 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:591 | — |
| C2S_010 | 登入階段伺服器／頻道選擇 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:609 | — |
| C2S_011 | Beanfun Web 憑證登入 [client-decompiled-partial] | 相容, §6.1 | server/src/handlers/auth-handler.ts:443 | — |
| C2S_012 | 客戶端系統資訊收集結果 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:1019 | — |
| C2S_013 | 大廳返回頻道選單 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:610 | — |
| C2S_014 | 客戶端心跳與數值回報 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:572 | — |
| C2S_015 | 頻道選擇／導向（伺服器） [server-manual] | 相容 | server/src/handlers/auth-handler.ts:611 | — |
| C2S_016 | 玩家名稱查詢（好友操作後） [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:2023 | — |
| C2S_018 | 通用保持連線／系統處理（實際用途待確認） [server-manual] | 相容 | server/src/handlers/auth-handler.ts:1020 | — |
| C2S_020 | 聊天對象／訊息提交 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:2048 | CA.exe.c 的已檢視呼叫點為聊天上下文的兩個 str；舊規格表稱好友清單刷新。 |
| C2S_021 | 聊天文字提交 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:473 | 多個未認證管理聊天指令已停用，天梯指令限房主連線，其他指令及封包尚未全面審核。 |
| C2S_022 | 角色表情符號 (Emotion) 觸發廣播（共 7 處呼叫點） [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:516 | — |
| C2S_027 | 動態公會圖示資料請求 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:907 | CA.exe.c 直接呼叫點屬動態公會圖示；舊規格表稱消耗品。伺服器 1B 分支未由該呼叫點驗證。 |
| C2S_028 | 動態圖示資料版本回報 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/room-handler.ts:780 | CA.exe.c 的已檢視呼叫點屬動態圖示版本分支；舊規格表稱裝備，伺服器另分流裝備／公會圖示。 |
| C2S_029 | NexonClub 對話框提交 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:921 | CA.exe.c 的已檢視呼叫點為 NexonClub 兩字串提交；舊規格稱廣播，伺服器作帳號復原。 |
| C2S_031 | 同機多帳號憑證提交 [client-decompiled-partial] | 相容, §6.1 | server/src/handlers/auth-handler.ts:483 | — |
| C2S_032 | CEKeyDlg 動態密碼挑戰回覆 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:940 | CA.exe.c 發送 EKey 回覆；舊版規格 §6.1 欄位與反編譯結果不一致；現已修正。auth-handler：姓名／序號預檢，尚非 EKey 處理。 |
| C2S_033 | CEKeyDlg 動態密碼登入提交 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:540 | CA.exe.c 發送 EKey 回覆；舊版規格 §6.1 欄位與反編譯結果不一致；現已修正。auth-handler：帳密登入。 |
| C2S_034 | 使用者對話框 ID／PT ID 檢查 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:967 | 舊規格稱角色名稱；已檢視客戶端為 ID／PT ID 對話框，伺服器按字串解析，欄位格式不同。 |
| C2S_035 | 新使用者／PT 對話框提交 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:968 | 舊規格稱建立角色；已檢視客戶端為使用者對話框提交，伺服器未消費所有欄位。 |
| C2S_036 | 新使用者／PT 對話框字串提交 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:961 | 已檢視客戶端為兩字串與 u8；舊伺服器的未認證密碼更新已停用，一律回覆失敗。實際語意與合法密碼變更流程仍待確認。 |
| C2S_037 | 獨立商城連線請求（舊路徑） [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:819 | — |
| C2S_038 | 商城連線身分資料 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:290 | — |
| C2S_040 | 權限管理器初始化 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:985 | CA.exe.c 的已檢視呼叫點為權限管理器初始化；舊規格稱個人設定變更。 |
| C2S_044 | 任務視窗選擇／操作 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:996 | CA.exe.c 的已檢視呼叫點為任務視窗；舊規格稱道具交換／合成。伺服器欄位業務語意仍待驗證。 |
| C2S_046 | 找回密碼對話框提交 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/auth-handler.ts:922 | CA.exe.c 找回密碼對話框的已檢視呼叫點有 3 個字串；舊規格稱活動序號且記為 4 個字串。 |
| C2S_047 | 實名／序號檢查對話框提交 [client-decompiled-partial] | 清單 | server/src/handlers/auth-handler.ts:949 | — |
| C2S_064 | 查詢指定頻道詳細資訊 [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:1135 | — |
| C2S_065 | 個人小屋 (MyRoom) 裝潢與個人檔案儲存 (0x5495CD) [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:1096 | — |
| C2S_066 | 查詢玩家詳細個人檔案（觸發伺服器回傳 S->C 70 PUserInfoResult） [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:2073 | — |
| C2S_067 | 大廳分頁請求 / 房間區段捲動 ([u16 page_idx, u32 filter_mask]) [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:539 | — |
| C2S_068 | 進入/重整指定玩家之個人小屋與背包資料 [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:961 | — |
| C2S_069 | 點擊玩家 UID 查詢簡要狀態 ([u32 uid]) [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:999 | — |
| C2S_070 | 密語 (/w) 或尋找玩家位置 ([u8 cmd_type, str target_id]) [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:824 | — |
| C2S_071 | 大廳模式篩選分頁切換 [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:1030 | — |
| C2S_072 | 好友操作與群組設定 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1253 | — |
| C2S_073 | 角色穿戴部位批次變更 [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:1157 | — |
| C2S_074 | P2P / NAT 連線輔助狀態回報 [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:1172 | — |
| C2S_075 | 建立遊戲房間（含房名 str、密碼 str、席位陣列，4 種變體詳見 6.2） [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:582 | — |
| C2S_076 | 加入指定房間（含密碼房與單機雙人席位請求，詳見 6.2） [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:677 | — |
| C2S_077 | 觀戰進房 / 隊伍批次進房請求 [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:1185 | — |
| C2S_078 | 快速配對 (Quick Join) 請求 [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:775 | 規格表：快速配對；程式註解及 room-handler：離開房間／返回大廳。 |
| C2S_079 | 條件篩選進房 / 建立特殊配對房（詳見 6.2） [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:711 | — |
| C2S_080 | 懸停/點擊房號查詢房間內成員預覽 ([u16 room_no] -> S->C 65) [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:1053 | — |
| C2S_081 | 大廳批次邀請 / 快速組隊請求（詳見 6.2） [spec-6.1] | 清單, §6.1 | server/src/handlers/lobby-handler.ts:795 | — |
| C2S_082 | 商城 / 自由市場物品詳情查詢 [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1014 | — |
| C2S_083 | 離開當前階段返回上一層 (LeaveStage) [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:411 | — |
| C2S_084 | 備戰室房主修改房名與房間密碼 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:439 | — |
| C2S_086 | 備戰室開關席位格子（開放/封閉）或強制踢出玩家 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:498 | — |
| C2S_087 | 備戰室房主更換地圖 ([u16 map_id, (u32 sub_mode)]) [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:606 | — |
| C2S_088 | 備戰室更換角色編號（0..9 對應 C00..C09，10 為隨機 C10） [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:633 | — |
| C2S_089 | 備戰室更換隊伍顏色 ([u8 local_idx, u8 team_color]) [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:675 | — |
| C2S_090 | 備戰室切換準備狀態 (Ready / Cancel Ready) [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:697 | — |
| C2S_091 | 備戰室轉移房主 / 邀請回覆 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:806 | — |
| C2S_092 | 備戰室橫幅 / 任務難度設定 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:1302 | — |
| C2S_093 | 備戰室指定特殊規則旗標 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:895 | — |
| C2S_094 | 房間內指令 / 房主開始遊戲或隊伍訊息 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:917 | — |
| C2S_095 | 備戰室/對戰快捷巨集動作或音效廣播 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:941 | — |
| C2S_096 | 備戰室 AI 陪練 / 障礙物配置變更 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:1382 | — |
| C2S_097 | 公會/好友批次名單同步 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:982 | — |
| C2S_098 | 觀戰席切換請求 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:1356 | — |
| C2S_099 | 備戰室穿戴特效/功能道具組同步（詳見 6.2） [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:736 | — |
| C2S_100 | 交易舞台動作提交 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/room-handler.ts:1056 | 客戶端對話框可送子碼 5 或 2；伺服器未專門處理 5，並將 2 作最終確認。 |
| C2S_101 | 交換階段對話或取消交易原因 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:1035 | — |
| C2S_103 | 個人小屋拜訪權限切換 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:998 | — |
| C2S_104 | 舊規格稱進房邀請回覆；舊 Server 房間管理分支未驗證權限，現一律停用，客戶端語意待核實 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:1443 | 舊版伺服器的房間管理操作未驗證 GM 權限，現已停用所有 C→S 104；合法管理功能與客戶端相容性未確認。 |
| C2S_105 | 系統檢舉不當言行封包 (0x476AD6) [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:1418 | — |
| C2S_106 | 動態圖示快取 (fxdynimginfo) 重新請求 [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:1289 | — |
| C2S_107 | **放置水球 (PlaceBomb, 0x4E8AEF)**（詳見 6.2） [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:203 | — |
| C2S_108 | 水球移動事件（選定客戶端快取路徑）／伺服器載入就緒分支 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/game-handler.ts:167 | 舊規格將 4E8DC1 誤記為空的載入就緒；該函式實際寫入多個欄位。伺服器以長度分流短封包載入就緒與水球移動。 |
| C2S_109 | 水球位置／狀態回報 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/game-handler.ts:278 | 已檢視客戶端尾端 u16 有 0、300 和計算值；伺服器以零／非零分支，並把低四位放入 S→C 139 tag，意義未證實相容。 |
| C2S_110 | 離開對戰返回備戰室請求 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:455 | 規格表：離開對戰；game-handler 依內容另處理推方塊。 |
| C2S_111 | 對戰開始計時器同步確認 (GameStartAck) [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:503 | 規格表：開始確認；game-handler 依內容另處理場地道具。 |
| C2S_112 | 對戰每秒幀同步心跳 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:504 | 規格表：心跳；game-handler 依內容另處理地圖磚塊事件。 |
| C2S_113 | **對戰核心玩家動作多工封包（子動作碼和方向性差異詳見來源索引；不可假定與 S->C 144 鏡像對稱）** [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:551 | 不要假定與 S→C 144 完全對稱：例如子碼 5 的伺服器輸出與客戶端接收格式不同。 |
| C2S_114 | 闖關元件物件清單回報（已檢視呼叫點） [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/game-handler.ts:1810 | 客戶端已檢視的清單每筆為 2 個 u8，伺服器按 2 個 u32 讀取；短於 6 bytes 的負載不再觸發結算；其餘分支的階段／模式／權限檢查仍待審核。 |
| C2S_115 | NPC 物件事件 115（選定客戶端路徑） [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/game-handler.ts:1334 | — |
| C2S_116 | NPC 物件事件 116（選定客戶端路徑） [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/game-handler.ts:1335 | 已檢視呼叫點的格式是 u8、u16，舊規格表次序相反；欄位語意待確認。 |
| C2S_117 | NPC／地圖腳本物件事件（選定客戶端路徑）／伺服器非對戰巨集 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/game-handler.ts:1326, server/src/handlers/room-handler.ts:1019 | 已檢視客戶端對戰物件事件的第二個 u16 有 0/1/2/8/9/10；Server Game 階段暫不處理，未實作腳本事件；非 Game 階段另按巨集處理。 |
| C2S_118 | 玩家受困水泡 (Trapped) / 窒息死亡 (Die) / 隊友救援 (Save) 上報 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:327 | 舊規格將 4EA3CD 與 4EA457 的子碼對調；選定呼叫點分別寫 4 與 2。 |
| C2S_119 | 劇本模式 (Scenario) 關卡觸發器完成 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:919 | — |
| C2S_120 | 平手 (Draw) / 時間歸零同步請求 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1010 | — |
| C2S_121 | 使用快捷欄消耗道具（針、盾牌、雷達、飛鏢等） [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1039 | — |
| C2S_122 | 觸發特殊道具字串事件 (0x44E413) [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1125 | — |
| C2S_123 | 搭乘坐騎 / 受擊脫離坐騎（貓頭鷹、烏龜、飛碟、坦克等） [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1139 | — |
| C2S_124 | 對戰飛鏢事件（伺服器） [server-manual] | 相容 | server/src/handlers/game-handler.ts:1191 | — |
| C2S_125 | 傳送門 / 水管移動或彈簧跳躍事件 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1216 | — |
| C2S_126 | 復活模式 (ReBirth) 重生請求 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1244 | — |
| C2S_127 | 結束單人練習關卡 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1262 | — |
| C2S_128 | 推動可移動方塊 (MovableBox) [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1291 | — |
| C2S_129 | 寶藏/搶包模式 (CBulaComponent) 拾取寶物 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1734 | — |
| C2S_130 | 寶藏/搶包模式交付得分 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1745 | — |
| C2S_131 | 水柱炸毀軟磚與生成掉落物清單上報（詳見 6.2） [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1353 | — |
| C2S_132 | 場內批次拋出道具（玩家死亡爆裝 / 寶箱噴發，詳見 6.2） [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1379 | — |
| C2S_133 | 場內金幣 (Lucci) 拾取結算上報 (0x50CC40) [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1514 | — |
| C2S_134 | 觀戰者結算同步確認 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1416 | — |
| C2S_135 | 對戰防作弊記憶體能力值摘要上報 (0x4EA8FA) [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:537 | — |
| C2S_136 | 抓兔子 / 特殊模式 20-byte 狀態雜湊上報 (0x578D03) [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1589 | — |
| C2S_137 | 特殊模式分數/獎勵事件 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1590 | — |
| C2S_138 | 批次地圖方塊狀態同步 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1591 | — |
| C2S_139 | 怪物模式關卡波次完整狀態同步 (0x4FAF56) [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1592 | — |
| C2S_140 | 怪物掉落寶箱開啟請求 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1593 | — |
| C2S_141 | 角色特殊動作同步 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1452 | — |
| C2S_142 | 請求強制全場狀態重同步 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1484 | — |
| C2S_143 | 寵物 (Pet) 技能觸發上報 (0x587967) [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1756 | — |
| C2S_144 | 生存模式 (CSurvivalComponent) / 闖關模式 (CStageClearComponent) 立即重生請求 ("SomeoneResurecction" -> 回應 S->C 156 + 157 + 159) [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1547 | — |
| C2S_145 | 生存模式縮圈/淘汰確認 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1582 | — |
| C2S_146 | 定時炸彈模式 (CTimebombComponent) 6 種控制子封包（詳見 6.2） [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1876 | 子碼 5 的客戶端 u32 業務意義待釐清；舊規格稱剩餘毫秒，伺服器視為新持有者。 |
| C2S_147 | UDP P2P 連線逾時 / RTT 診斷回報 (CUDPPeerMan) [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1854 | — |
| C2S_148 | 遊戲內中繼狀態更新 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1788 | — |
| C2S_149 | 請求伺服器切換為 UDP Relay 中繼模式 [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1865 | — |
| C2S_150 | 結算畫面結束返回備戰室確認 (ReturnToRoom) [spec-6.1] | 清單, §6.1 | server/src/handlers/room-handler.ts:412 | — |
| C2S_153 | 回應 S->C 266 之隊伍過關/復活狀態回報 (0x50E705) [spec-6.1] | 清單, §6.1 | server/src/handlers/game-handler.ts:1835 | 不足 3 bytes 的負載不再觸發結算；完整負載仍可能在未充分驗證權限或對局狀態下觸發結算。 |
| C2S_255 | 通用保持連線／系統處理（實際用途待確認） [server-manual] | 相容 | server/src/handlers/auth-handler.ts:1021 | — |
| C2S_261 | 客戶端熱鍵與偏好設定同步請求 [spec-6.1] | 清單, §6.1 | server/src/handlers/auth-handler.ts:833 | — |
| C2S_269 | 進入商城查詢樂豆點數 (Cash) 與保管箱 (SEND_SHOP) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:355 | — |
| C2S_270 | **商城單一商品購買請求 (CShopStageNew -> 回應 S->C 199 [u8(0), raw(8) VariantTime] 0x0058EBFE)** [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:538 | — |
| C2S_271 | **背包持有道具刪除請求 ("SureToDelete" -> 回應 S->C 202 [u8(2), u32 deleted_uid, u32(0)] 0x00547038)** [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:573 | — |
| C2S_273 | 商城試穿 / 預覽與離開商城 (sub_op = 1 -> S->C 13) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:423 | — |
| C2S_274 | 商城/個人小屋單一紙娃娃欄位穿脫 (-> S->C 78 + 196) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:404 | — |
| C2S_275 | **對話框氣泡道具自訂文字刻印 (CShopTextDlg -> 寫入 UserItem.memo +108)** [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:663 | — |
| C2S_276 | 查詢商城購物車 (SEND_SHOP) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:330 | — |
| C2S_277 | 查詢商城持有道具欄 (SEND_SHOP) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:365 | — |
| C2S_278 | 查詢商城收禮紀錄 (SEND_SHOP) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:339 | — |
| C2S_279 | **商城贈送禮物結帳 -> 回應 S->C 238 [str target, u32 shop_id, raw(8) nowVT, u8(0\|23), raw(8) expVT] (0x00537B1C)** [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:682 | — |
| C2S_280 | **商城優惠序號兌換 ("UseItemCoupon" -> 回應 S->C 204 0x0053A6F1；嚴禁回傳開啟網頁之 S->C 201)** [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:506 | — |
| C2S_281 | 離開商城通知 (SEND_SHOP) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:347 | — |
| C2S_282 | 請求更新動態地圖清單 (fxdynmapinfo.ssd -> 回應 S->C 205) [spec-6.1] | 清單, §6.1 | server/src/handlers/auth-handler.ts:391 | — |
| C2S_283 | **背包道具 50% Lucci 折價回收 ("SureToSellThis" -> 回應 S->C 212 [u8(0), str name, u32 uid, u32(0), u32 refund] 0x00546D3F)** [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:628 | — |
| C2S_284 | CNexonClubDlg 俱樂部綁定 / 變更請求 (0x4BCB70) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:2113 | — |
| C2S_285 | 商城 VIP / 套餐清單查詢 (SEND_SHOP) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:373 | — |
| C2S_286 | 優惠券欄位 / 禮盒開啟請求 (CCouponSlotWnd 0x005B621F) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:2099 | — |
| C2S_288 | 商城購物車多筆批次結帳（隨後伴隨 C->S 337 ["/sc", "UpdateFxItem"] 稽核通知） [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:734 | — |
| C2S_289 | CMyPageDialogBase 開啟個人頁面查詢 (-> S->C 224 + 248) 或全服大聲公廣播 (-> S->C 77) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1950 | — |
| C2S_290 | 個人資訊視窗 (CUserInfoDlg) 查詢目標 3D 紙娃娃與勝敗場次 -> 回應 S->C 221 (0x0053E0E5) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1867 | — |
| C2S_292 | CMyPageDialog 儲存玩家自訂自我介紹文字（持久化於 accounts.bio_text，連動 C->S 293 -> S->C 222） [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1912 | — |
| C2S_293 | 個人資訊視窗 (CUserInfoDlg) 查詢目標自介 / 公會與情侶簽名 -> 回應 S->C 222 (0x0053EC90) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1929 | — |
| C2S_294 | 大廳頻道公告重新查詢 [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:2135 | — |
| C2S_295 | 商城推薦商品分頁請求 (SEND_SHOP) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:366 | — |
| C2S_296 | 查詢離線訊息 / 郵件匣 [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1651 | — |
| C2S_297 | 訊息對話框文字提交 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1274 | 已檢視客戶端為訊息文字提交；伺服器依字串與目標另分流建立公會。 |
| C2S_298 | 訊息／通知資料請求 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1341 | 客戶端有 str/u8(0) 及 str/u8(1) 兩種；伺服器忽略後者旗標，另將空負載作公會名冊。 |
| C2S_299 | 訊息對話框項目操作 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1390 | 所檢視呼叫點為訊息列表 str/u32 操作；伺服器另有公會加入分支。 |
| C2S_300 | 訊息對話框批次操作 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1433 | 所檢視呼叫點為訊息對話框 str 操作；伺服器另有空負載退出公會分支。 |
| C2S_301 | 大廳條件式空通知 [client-decompiled-partial] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1458 | 已檢視大廳呼叫點為條件式空通知，伺服器按關閉商城隧道處理；用途待確認。 |
| C2S_302 | 情侶系統狀態查詢 [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1473 | — |
| C2S_303 | 商城活動簽到 / 頁面請求 [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1666 | — |
| C2S_304 | 情侶戒指求婚 / 紀念日留言操作 (0x5BA82D) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1494 | — |
| C2S_305 | 情侶求婚申請回覆（接受 / 拒絕） [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1525 | — |
| C2S_306 | 解除情侶關係請求 [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1612 | — |
| C2S_307 | **幸運抽獎卡翻牌 ("RollingGachaponCard%d" -> 回應 S->C 255 0x0053BBD8 SmartStream 單筆獎品 + 4 組卡池展示)** [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:781 | — |
| C2S_308 | 關閉幸運抽獎卡 / 樂爆轉蛋視窗通知 (SEND_SHOP) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:850 | — |
| C2S_309 | **商城組合包 / 時效道具續期購買 (-> S->C 199 [u8(0), raw(8) VariantTime])** [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:539 | — |
| C2S_310 | 商城禮物盒清理通知 [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:2156 | — |
| C2S_311 | 開啟任務日誌 "OnShowQuest" -> 回應 S->C 248 (0x00551D3C, 28B QuestRecord[] 依 questId 遞減排序) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1675 | — |
| C2S_312 | 樂爆轉蛋機 (CGachaponDlg / "BasketDlgDefault00") 投券抽獎 -> 回應 S->C 257 (SmartStream 單筆 ShopItem) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1693 | — |
| C2S_313 | 樂爆轉蛋機 (CGachaponDlg) 查詢卡池清單 -> 回應 S->C 258 [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1799 | — |
| C2S_314 | 樂爆轉蛋機 (CGachaponDlg) 查詢首頁預覽大獎 -> 回應 S->C 259 [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1800 | — |
| C2S_315 | 樂爆轉蛋機 (CGachaponDlg) 切換指定卡池預覽獎項 -> 回應 S->C 259 [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1801 | — |
| C2S_316 | 開啟遊戲內商城隧道請求（台灣版 perm(16)==1，觸發伺服器回傳 S->C 0） [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:874 | — |
| C2S_317 | 關閉遊戲內商城隧道通知 (0x529A40) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:894 | — |
| C2S_318 | 商城隧道封包外層容器（承載所有 SEND_SHOP 封包，詳見 6.2） [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:909 | — |
| C2S_319 | 進入自由市場（伺服器） [server-manual] | 相容 | server/src/handlers/shop-social-handler.ts:1902 | — |
| C2S_320 | 自由市場快速上架 / 憑證提交 (0x4BB408 -> 回應 S->C 273) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1041 | — |
| C2S_321 | 進入自由市場 (CUserMarketStage 0x00574380) -> 回應 S->C 270 + 271 + 272 [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:940 | — |
| C2S_322 | 查詢自由市場離線售出結算摘要 -> 回應 S->C 282 (0x004BAD83) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1208 | — |
| C2S_323 | 查詢自由市場未領取銷售收益明細 -> 回應 S->C 282 (0x004BAD83) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1231 | — |
| C2S_324 | 進入/離開自由市場狀態同步 (0x5722B3) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:941 | — |
| C2S_325 | 自由市場分類瀏覽翻頁請求 (0x570B4D -> 回應 S->C 272) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:972 | — |
| C2S_326 | 自由市場登錄販售商品 (CRegisterItemDlg -> 回應 S->C 273 [u16 err, u32 item_uid]) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1042 | — |
| C2S_327 | 自由市場取消上架 / 取回商品 (0x56EE29 -> 回應 S->C 274 + 277 + 280) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1151 | — |
| C2S_328 | 自由市場關鍵字/賣家搜尋商品 (0x56EF5B -> 回應 S->C 275) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:998 | — |
| C2S_329 | 自由市場領取已售出 Lucci 款項 (CChangeLucciDlg -> 回應 S->C 276 [u16 err, u32 new_lucci, u32 remain]) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1078 | — |
| C2S_330 | 自由市場一口價購買商品 (0x577C7E -> 買家 S->C 277 + 280、賣家 S->C 279 + 271) [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:1107 | — |
| C2S_332 | 全域狀態校驗回應 (0x4B8F3F) [spec-6.1] | 清單, §6.1 | server/src/handlers/auth-handler.ts:846 | — |
| C2S_333 | 動態 Shellcode 虛擬機執行結果上報（回應 S->C 284） [spec-6.1] | 清單, §6.1 | server/src/handlers/auth-handler.ts:854 | — |
| C2S_337 | GM 處分視窗提交；Server 現一律忽略 337，包含商城稽核形式，合法處分暫停 [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:2019 | 舊伺服器以預設為 1 的 vipFlag 當 GM 權限，處分分支可封鎖其他玩家；現一律忽略 337，包含原本已忽略的商城稽核形式。 |
| C2S_338 | 離開階段附加通知（僅 perm(32)!=0 時發送；台灣版 perm(32)==0 不觸發） [spec-6.1] | 清單, §6.1 | server/src/handlers/shop-social-handler.ts:2163 | — |

## S→C（245 個聯集項目）

| ID | 工作名稱（來源） | 清單 | 客戶端規格路由 | 靜態 builder／寫入位置 | 已知差異 |
|---|---|---|---|---|---|
| S2C_000 | 商城隧道握手 [server-manual] | 清單, §7.1 | ShopTunnel(vt+180), CStage:VSLOT+180(0x4B9CE2) | server/src/handlers/shop-social-handler.ts:883 | — |
| S2C_001 | multisvr.ssd 同步 [server-manual] | §7.1 | SyncInit(0x5A1E40) | server/src/handlers/auth-handler.ts:369 | — |
| S2C_002 | csysstr.ssd 同步 [server-manual] | 清單, §7.1 | SyncInit(0x5A1E40) | server/src/handlers/auth-handler.ts:359 | — |
| S2C_004 | LoginSuccess [server-builder-name] | 清單, §7.1 | CLoginStageChina:0x563721 ; CLoginStage:0x567400 ; CWebLoginProc:0x5B2878 | sendLoginSuccessS2C4 @ server/src/handlers/auth-handler.ts:54 | — |
| S2C_005 | CheckLoginIdResult [server-builder-name] | 清單, §7.1 | CLoginStageChina:0x5628E2 ; CLoginStage:0x566975 | buildCheckLoginIdResultPacketS2C5 @ server/src/models/types.ts:2023 | — |
| S2C_006 | RegisterAccountResult [server-builder-name] | 清單, §7.1 | CLoginStageChina:0x562B2C ; CLoginStage:0x5690F0 | buildRegisterAccountResultPacketS2C6 @ server/src/models/types.ts:2036 | — |
| S2C_007 | 頻道伺服器導向 [server-manual] | 清單, §7.1 | CChattingStage:0x4B3BF9 ; CSessionStage:0x4B7B3E ; CLobbyStage:0x4C55BA ; CExchangeStage:0x4B7B3E ; CSelectServerStage:0x56C0C8 | server/src/handlers/auth-handler.ts:649 | — |
| S2C_009 | 伺服器時間／保持連線回應（伺服器） [server-manual] | 清單, §7.1 | CStage:0x4B8D42 | server/src/handlers/auth-handler.ts:1023 | — |
| S2C_010 | 頻道清單 [server-manual] | 清單, §7.1 | CStage:0x5D42CF ; CWebLoginProc:0x5D42CF | server/src/handlers/auth-handler.ts:39 | — |
| S2C_011 | LoginServerInfo [server-builder-name] | 清單, §7.1 | CLoginStageChina:0x56442A ; CLoginStage:0x567B0F ; CWebLoginProc:0x5B2978 | buildLoginServerInfoPacketS2C11 @ server/src/models/types.ts:2047 | — |
| S2C_012 | 頻道人數 [server-manual] | 清單, §7.1 | CStage:0x5D4139 ; CLoginStageChina:0x5623C3 ; CLoginStage:0x565E9A ; CSelectServerStage:0x56AB92 ; CWebLoginProc:0x5B2576 | server/src/handlers/auth-handler.ts:46 | — |
| S2C_013 | 進入大廳 [server-manual] | 清單, §7.1 | CStage:VSLOT+192(0x4B96B1) | server/src/handlers/auth-handler.ts:201, server/src/handlers/shop-social-handler.ts:494 | — |
| S2C_014 | NoopAck [server-builder-name] | 清單, §7.1 | CStage:VSLOT+200() | buildNoopAckPacketS2C14 @ server/src/models/types.ts:2407 | — |
| S2C_015 | GuildUserOnlyPopup [server-builder-name] | 清單, §7.1 | CLobbyStage:0x4C5DE7 ; CSelectServerStage:0x56C786 | buildGuildUserOnlyPopupPacketS2C15 @ server/src/models/types.ts:1491 | — |
| S2C_016 | 玩家與裝備資料同步 [server-manual] | 清單, §7.1 | CStage:0x4BB82A | server/src/admin/admin-handler.ts:266, server/src/handlers/auth-handler.ts:161, server/src/handlers/auth-handler.ts:507 | — |
| S2C_017 | 進入商城 [server-manual] | 清單, §7.1 | CStage:0x4B96E5 | server/src/handlers/shop-social-handler.ts:318, server/src/handlers/shop-social-handler.ts:358 | — |
| S2C_018 | 心跳回應 [server-manual] | 清單, §7.1 | CStage:INLINE@0x4BDBF5 | server/src/handlers/auth-handler.ts:583 | — |
| S2C_019 | LocalPlayerProfileSync [server-builder-name] | 清單, §7.1 | CStage:VSLOT+220(0x4BA3BA) | buildLocalPlayerProfileSyncPacketS2C19 @ server/src/models/types.ts:1500 | — |
| S2C_020 | TopGuildEmblemCache [server-builder-name] | 清單, §7.1 | CStage:0x4B9D2B | buildTopGuildEmblemCachePacketS2C20 @ server/src/models/types.ts:1530 | — |
| S2C_021 | 聊天訊息 [server-manual] | 清單, §7.1 | CChatStage:0x4B070C ; CSessionStage:0x4B719E ; CGameStage:0x4F4D49 ; CExchangeStage:0x4B719E | server/src/handlers/lobby-handler.ts:77, server/src/handlers/lobby-handler.ts:491, server/src/handlers/lobby-handler.ts:500 | — |
| S2C_022 | LadderDisconnectAlert [server-builder-name] | 清單, §7.1 | CStage:VSLOT+212(0x4BB98F) | buildLadderDisconnectAlertPacketS2C22 @ server/src/models/types.ts:1548 | — |
| S2C_023 | 密語訊息 [server-manual] | 清單, §7.1 | CChatStage:0x4A8727 ; CGameStage:0x4F4F4B | server/src/handlers/lobby-handler.ts:835, server/src/handlers/shop-social-handler.ts:2056 | — |
| S2C_024 | 密語失敗／目標狀態 [server-manual] | 清單, §7.1 | CChatStage:0x4AE106 | server/src/handlers/lobby-handler.ts:840, server/src/handlers/shop-social-handler.ts:2061 | — |
| S2C_025 | 房間邀請 [server-manual] | 清單, §7.1 | CLobbyStage:0x4C7D37 | server/src/handlers/lobby-handler.ts:1037 | — |
| S2C_026 | ChatStageKeyedNotice [server-builder-name] | 清單, §7.1 | CChatStage:0x4AC937 | buildChatStageKeyedNoticePacketS2C26 @ server/src/models/types.ts:1566 | — |
| S2C_027 | ChatGoldFlagNotice [server-builder-name] | 清單, §7.1 | CChatStage:0x4AC9BE | buildChatGoldFlagNoticePacketS2C27 @ server/src/models/types.ts:1580 | — |
| S2C_028 | ChatConsoleLine [server-builder-name] | 清單, §7.1 | CChatStage:0x4AA81D | buildChatConsoleLinePacketS2C28 @ server/src/models/types.ts:1594 | — |
| S2C_029 | EventNoticePopup [server-builder-name] | 清單, §7.1 | CLobbyStage:0x4C5EB3 | buildEventNoticePopupPacketS2C29 @ server/src/models/types.ts:1173 | — |
| S2C_031 | 對戰系統訊息（伺服器） [server-manual] | 清單, §7.1 | CChatStage:0x4AE20E | server/src/models/world-state.ts:1673 | — |
| S2C_032 | 系統公告 [server-manual] | 清單, §7.1 | CStage:VSLOT+224(0x4BBAE1) ; CLobbyStage:VSLOT+224(0x4C5CD4) | server/src/models/world-state.ts:370, server/src/models/world-state.ts:383 | — |
| S2C_033 | DynamicResourceBlob / GuildEmblemDynI16 [server-builder-name] | 清單, §7.1 | CStage:VSLOT+216(0x4B8D5F) | buildDynamicResourceBlobPacketS2C33 @ server/src/models/types.ts:1604, buildGuildEmblemDynI16PacketS2C33 @ server/src/models/types.ts:2390 | — |
| S2C_034 | ExchangeErrorNotice [server-builder-name] | 清單, §7.1 | CExchangeStage:0x55B6DB ; CGlobalSub_46C2AD:0x46BBB1 | buildExchangeErrorNoticePacketS2C34 @ server/src/models/types.ts:1621 | — |
| S2C_040 | MaintenanceNotice [server-builder-name] | 清單, §7.1 | CLoginStageChina:0x5643A0 | buildMaintenanceNoticePacketS2C40 @ server/src/models/types.ts:2418 | — |
| S2C_041 | EKeyChallenge [server-builder-name] | 清單, §7.1 | CLoginSub_5616A5:0x55FB0B | buildEKeyChallengePacketS2C41 @ server/src/models/types.ts:2435 | — |
| S2C_042 | EKeyVerifyResult [server-builder-name] | 清單, §7.1 | CLoginSub_5616A5:0x561394 | buildEKeyVerifyResultPacketS2C42 @ server/src/models/types.ts:2453 | — |
| S2C_043 | EKeyError [server-builder-name] | 清單, §7.1 | CLoginSub_5616A5:0x561689 | buildEKeyErrorPacketS2C43 @ server/src/models/types.ts:2473 | — |
| S2C_044 | IdCheckStatus [server-builder-name] | 清單, §7.1 | CLoginStageChina:0x562D42 | buildIdCheckStatusPacketS2C44 @ server/src/models/types.ts:2483 | — |
| S2C_045 | RegisterStatus [server-builder-name] | 清單, §7.1 | CLoginStageChina:0x562F8E | buildRegisterStatusPacketS2C45 @ server/src/models/types.ts:2493 | — |
| S2C_046 | CredentialRecoveryResult [server-builder-name] | 清單, §7.1 | CLoginStageChina:0x563359 | buildCredentialRecoveryResultPacketS2C46 @ server/src/models/types.ts:2506 | — |
| S2C_048 | RoomUiUnlock [server-builder-name] | 清單, §7.1 | CChattingStage:VSLOT+228(0x4B1331) ; CSessionStage:VSLOT+228(0x4B71A3) ; CLobbyStage:VSLOT+228(0x4C1314) ; CPrepareStage:VSLOT+228(0x4D1878) | buildRoomUiUnlockPacketS2C48 @ server/src/models/types.ts:1631 | — |
| S2C_049 | WhisperEchoLine [server-builder-name] | 清單, §7.1 | CChatStage:0x4ABB7B | buildWhisperEchoLinePacketS2C49 @ server/src/models/types.ts:1639 | — |
| S2C_050 | PermissionManSync [server-builder-name] | 清單, §7.1 | CStage:0x4A27CB | buildPermissionManSyncPacketS2C50 @ server/src/models/types.ts:2075 | — |
| S2C_052 | SelectServerBonusSync [server-builder-name] | 清單, §7.1 | CSelectServerStage:0x4B9D05 | buildSelectServerBonusSyncPacketS2C52 @ server/src/models/types.ts:2092 | — |
| S2C_053 | filterstr.ssd 同步 [server-manual] | §7.1 | SyncInit(0x5A1E40) | server/src/handlers/auth-handler.ts:379 | — |
| S2C_055 | NoopAck [server-builder-name] | 清單 | — | buildNoopAckPacketS2C55 @ server/src/models/types.ts:2410 | — |
| S2C_057 | ServerScheduleReport [server-builder-name] | 清單, §7.1 | CChatStage:0x4A9D9E | buildServerScheduleReportPacketS2C57 @ server/src/models/types.ts:1650 | — |
| S2C_058 | GachaponJackpotBroadcast [server-builder-name] | 清單, §7.1 | CChatStage:0x4A8537 | buildGachaponJackpotBroadcastPacketS2C58 @ server/src/models/types.ts:1684 | — |
| S2C_059 | LoginAccountDialogNotice [server-builder-name] | 清單, §7.1 | CLoginStage:0x565F02 | buildLoginAccountDialogNoticePacketS2C59 @ server/src/models/types.ts:2106 | — |
| S2C_060 | 離線郵件清單 [server-manual] | 清單, §7.1 | CStage:0x5D9F0B | server/src/handlers/shop-social-handler.ts:1654 | — |
| S2C_061 | LoginFindPasswordResult [server-builder-name] | 清單, §7.1 | CLoginStage:0x567CCD | buildLoginFindPasswordResultPacketS2C61 @ server/src/models/types.ts:2123 | — |
| S2C_062 | CheckSsnResult [server-builder-name] | 清單, §7.1 | CLoginSub_4944F3:0x494079 | buildCheckSsnResultPacketS2C62 @ server/src/models/types.ts:2141 | — |
| S2C_063 | CatalogAndInventoryUserItemMan [server-builder-name] | 清單, §7.1 | CStage:0x4B9654 ; CWebLoginProc:0x598BEC | buildCatalogAndInventoryUserItemManPacketS2C63 @ server/src/models/types.ts:2153 | — |
| S2C_065 | GuildCacheInfo [server-builder-name] | 清單, §7.1 | CStage:0x4B976C | buildGuildCacheInfoPacketS2C65 @ server/src/models/types.ts:1085 | — |
| S2C_066 | FriendRoster [server-builder-name] | 清單, §7.1 | CStage:0x4A51B5 | sendFriendRosterS2C66 @ server/src/handlers/shop-social-handler.ts:45 | — |
| S2C_067 | LobbyBusyUnlock [server-builder-name] | 清單, §7.1 | CLobbyStage:0x4C192A | buildLobbyBusyUnlockPacketS2C67 @ server/src/models/types.ts:1702 | — |
| S2C_069 | 大廳等候玩家分頁 [server-manual] | 清單, §7.1 | CStage:0x4A5114 | server/src/handlers/lobby-handler.ts:1019, server/src/handlers/lobby-handler.ts:1143 | — |
| S2C_070 | UserInfoResult [server-builder-name] | 清單, §7.1 | CPacketFactory_92E710:PUserInfoResult | buildUserInfoResultPacketS2C70 @ server/src/models/types.ts:754 | — |
| S2C_071 | FindUser [server-builder-name] | 清單, §7.1 | CChatStage:0x4ACB63 ; CShopSub_54055D:0x5403BB ; CShopSub_54D634:0x54D47F | buildFindUserPacketS2C71 @ server/src/models/types.ts:709 | — |
| S2C_073 | 交易邀請／回覆 [server-manual] | 清單, §7.1 | CChatStage:VSLOT+320(0x4AF840) | server/src/handlers/lobby-handler.ts:851, server/src/handlers/lobby-handler.ts:858, server/src/handlers/lobby-handler.ts:869 | — |
| S2C_075 | 返回伺服器選單／到期道具資訊 [server-manual] | 清單, §7.1 | CStage:0x4B94A6 | server/src/handlers/auth-handler.ts:619 | — |
| S2C_076 | 頻道清單與連線資料 [server-manual] | 清單, §7.1 | CStage:0x4B945F | server/src/handlers/auth-handler.ts:596 | — |
| S2C_077 | 大聲公／公告 [server-manual] | 清單, §7.1 | CChatStage:0x4A9245 | server/src/models/world-state.ts:454 | — |
| S2C_078 | EquippedSlots [server-builder-name] | 清單, §7.1 | CStage:0x4B990D | buildEquippedSlotsPacketS2C78or262 @ server/src/models/types.ts:1155 | — |
| S2C_079 | 建立房間結果 [server-manual] | 清單, §7.1 | CLobbyStage:0x4C3F09 | server/src/handlers/lobby-handler.ts:447, server/src/handlers/lobby-handler.ts:645, server/src/handlers/lobby-handler.ts:657 | — |
| S2C_080 | 加入房間結果 [server-manual] | 清單, §7.1 | CLobbyStage:0x4C77C2 | server/src/handlers/lobby-handler.ts:329, server/src/handlers/lobby-handler.ts:335, server/src/handlers/lobby-handler.ts:344 | — |
| S2C_081 | 練習房建立結果 [server-manual] | 清單, §7.1 | CLobbyStage:0x4C4635 | server/src/handlers/lobby-handler.ts:812 | — |
| S2C_082 | 頻道房間清單 [server-manual] | 清單, §7.1 | CLobbyStage:VSLOT+340(0x4BF7E1,0x4C1E57) | server/src/models/types.ts:604 | — |
| S2C_083 | RoomDetail [server-builder-name] | 清單, §7.1 | CLobbyStage:0x4C3DEB | buildRoomDetailPacketS2C83 @ server/src/models/types.ts:659 | — |
| S2C_084 | 聊天房間列表項目 [server-manual] | 清單, §7.1 | CLobbyStage:VSLOT+344(0x4BF831,0x4C1E90) | server/src/models/types.ts:591 | — |
| S2C_085 | 房間預覽 [server-manual] | 清單, §7.1 | CLobbyStage:VSLOT+348(0x4BF881,0x4C3ED0) | server/src/handlers/lobby-handler.ts:1074 | — |
| S2C_086 | 房間從列表移除 [server-manual] | 清單, §7.1 | CLobbyStage:0x4C2722 | server/src/models/world-state.ts:730, server/src/models/world-state.ts:752, server/src/models/world-state.ts:2404 | — |
| S2C_087 | PrepareStageGuild [server-builder-name] | 清單, §7.1 | CPrepareStageGuild:0x4CF9D8 | buildPrepareStageGuildPacketS2C87 @ server/src/handlers/lobby-handler.ts:52 | — |
| S2C_088 | 公會房建立結果 [server-manual] | 清單, §7.1 | CLobbyStage:0x4C4B28 | server/src/handlers/lobby-handler.ts:717, server/src/handlers/lobby-handler.ts:743 | — |
| S2C_089 | 本機玩家天梯分數 [server-manual] | 清單, §7.1 | CStage:0x4B992F | server/src/handlers/lobby-handler.ts:1177 | — |
| S2C_093 | 房間設定變更 [server-manual] | 清單, §7.1 | CPrepareStage:0x4DA6E0 | server/src/handlers/room-handler.ts:464 | — |
| S2C_099 | 離開房間／階段轉換 [server-manual] | 清單, §7.1 | CStage:0x4B9D81 ; CShopStageNew:0x536E2E ; CUserMarketStage:0x57271B | server/src/admin/room-control.ts:348, server/src/handlers/room-handler.ts:425, server/src/handlers/room-handler.ts:587 | — |
| S2C_102 | 房間玩家資料 [server-manual] | 清單, §7.1 | CChattingStage:VSLOT+328(0x4B89E4) ; CSessionStage:VSLOT+328(0x4B71EE,0x4B89E4) ; CExchangeStage:VSLOT+328(0x4B89E4) | server/src/models/types.ts:629 | — |
| S2C_103 | 房間玩家離開／房主狀態 [server-manual] | 清單, §7.1 | CChattingStage:VSLOT+336(0x4B2CD1) ; CSessionStage:VSLOT+336(0x4B789B) ; CShopStageNew:0x53660B ; CExchangeStage:VSLOT+336(0x55948F) | server/src/handlers/room-handler.ts:572, server/src/models/world-state.ts:783 | — |
| S2C_104 | RoomSlotSync [server-builder-name] | 清單, §7.1 | CChattingStage:VSLOT+352(0x4B45B9) ; CPrepareStagePractice:VSLOT+352(0x4D0980) ; CPrepareStage:VSLOT+352(0x4D9D08) ; CGameStage:0x4EAA5E ; CExchangeStage:VSLOT+352(0x5587CA) | buildRoomSlotSyncPacketS2C104 @ server/src/models/types.ts:1406 | — |
| S2C_105 | 房間席位隊伍／狀態 [server-manual] | 清單, §7.1 | CChattingStage:0x4B2138 ; CPrepareStage:0x4D4434 ; CExchangeStage:0x4B858E | server/src/handlers/room-handler.ts:666, server/src/handlers/room-handler.ts:1370 | — |
| S2C_106 | 角色變更結果 [server-manual] | 清單, §7.1 | CChattingStage:VSLOT+340(0x4B21E6) ; CPrepareStagePractice:VSLOT+340(0x4D089D) ; CPrepareStage:VSLOT+340(0x4D35DA) ; CExchangeStage:VSLOT+340(0x557D5E) | server/src/handlers/room-handler.ts:688 | — |
| S2C_107 | RoomSlotOpenToggle [server-builder-name] | 清單, §7.1 | CChattingStage:0x4B22AE ; CPrepareStagePractice:VSLOT+356(0x4D0B76) ; CPrepareStage:VSLOT+356(0x4D2888) | buildRoomSlotOpenTogglePacketS2C107 @ server/src/models/types.ts:1436 | 練習階段低半位為 0 時客戶端額外讀 u16；伺服器 C→S 90 可產生低半位 0 的單 byte，若送至練習接收路徑可能不足，須驗證可達性。一般準備與聊天階段解析不同。 |
| S2C_108 | PracticeHandicap [server-builder-name] | 清單, §7.1 | CPrepareStagePractice:0x4D05C1 | buildPracticeHandicapPacketS2C108 @ server/src/models/types.ts:1453 | — |
| S2C_109 | 房間地圖／佈景變更 [server-manual] | 清單, §7.1 | CChattingStage:0x4B20F6 ; CPrepareStage:0x4D27E4 | server/src/handlers/lobby-handler.ts:265, server/src/handlers/room-handler.ts:614, server/src/handlers/room-handler.ts:625 | — |
| S2C_110 | 投票踢人請求 [server-manual] | 清單, §7.1 | CChattingStage:0x4B3310 ; CPrepareStage:0x4D54B1 | server/src/handlers/room-handler.ts:880 | — |
| S2C_111 | 投票踢人結果／狀態 [server-manual] | 清單, §7.1 | CChattingStage:0x4B5F62 ; CPrepareStage:0x4DCA51 | server/src/handlers/room-handler.ts:831, server/src/handlers/room-handler.ts:854, server/src/handlers/room-handler.ts:862 | — |
| S2C_112 | 房間開始／準備錯誤 [server-manual] | 清單, §7.1 | CPrepareStage:0x4D9F26 | server/src/handlers/room-handler.ts:127, server/src/handlers/room-handler.ts:908 | — |
| S2C_113 | StartMatch [server-builder-name] | 清單, §7.1 | CPrepareStage:0x4D9F8A | buildStartMatchPacketS2C113 @ server/src/handlers/room-handler.ts:38 | — |
| S2C_114 | 房間名稱更新 [server-manual] | 清單, §7.1 | CChattingStage:0x4B3509 ; CPrepareStage:0x4D56AA ; CExchangeStage:0x559947 | server/src/admin/room-control.ts:274, server/src/handlers/lobby-handler.ts:275, server/src/handlers/room-handler.ts:475 | — |
| S2C_115 | 聊天房座位／姿勢更新 [server-manual] | 清單, §7.1 | CChattingStage:0x4B17D9 ; CPrepareStage:0x4D2190 ; CGameStage:0x4EA184 ; CExchangeStage:0x557A68 | server/src/handlers/lobby-handler.ts:284, server/src/handlers/room-handler.ts:955, server/src/handlers/room-handler.ts:970 | — |
| S2C_116 | HostAfkWarning [server-builder-name] | 清單, §7.1 | CChattingStage:0x4B359C ; CPrepareStage:0x4D573D ; CShopStageNew:0x538951 ; CExchangeStage:0x5599DA | buildHostAfkWarningPacketS2C116 @ server/src/models/types.ts:1194 | — |
| S2C_117 | 聊天室房主離開（可能依階段變化） [server-manual] | 清單, §7.1 | CChattingStage:0x4B3B1F ; CPrepareStage:0x4D620D | server/src/models/world-state.ts:741 | — |
| S2C_118 | LadderWait [server-builder-name] | 清單, §7.1 | CPrepareStage:0x4D62E7 | buildLadderWaitPacketS2C118 @ server/src/models/types.ts:1205 | — |
| S2C_119 | LadderCancel [server-builder-name] | 清單, §7.1 | CPrepareStage:0x4D639F | buildLadderCancelPacketS2C119 @ server/src/models/types.ts:1210 | — |
| S2C_120 | 怪物擊殺獎勵通知（子類型） [server-manual] | 清單, §7.1 | CChatStage:0x4AA868 | server/src/models/world-state.ts:1129 | — |
| S2C_121 | 席位裝備資料同步 [server-manual] | 清單, §7.1 | CChattingStage:0x4B4780 | server/src/handlers/room-handler.ts:761, server/src/handlers/shop-social-handler.ts:458 | — |
| S2C_122 | 玩家表情 [server-manual] | 清單, §7.1 | CStage:0x4BB3AE | server/src/handlers/game-handler.ts:1130, server/src/handlers/lobby-handler.ts:522 | — |
| S2C_123 | LocalPlayerFlagSync [server-builder-name] | 清單, §7.1 | CStage:0x4B956B | buildLocalPlayerFlagSyncPacketS2C123 @ server/src/models/types.ts:1710 | — |
| S2C_124 | ItemRestrict [server-builder-name] | 清單, §7.1 | CPrepareStage:0x4D645F | buildItemRestrictPacketS2C124 @ server/src/models/types.ts:1215 | — |
| S2C_125 | GameSlotHeartbeat [server-builder-name] | 清單, §7.1 | CGameStage:INLINE@0x4F672F | buildGameSlotHeartbeatPacketS2C125 @ server/src/models/types.ts:2192 | — |
| S2C_126 | 交易確認狀態 [server-manual] | 清單, §7.1 | CExchangeStage:0x55C14B | server/src/handlers/room-handler.ts:1134 | 交易舞台先讀一個 u8，再將後續資料交給交易狀態子碼處理；不可推廣到其他階段。 |
| S2C_127 | 交易狀態通知 [server-manual] | 清單, §7.1 | CExchangeStage:0x559DCC | server/src/handlers/lobby-handler.ts:948, server/src/handlers/room-handler.ts:1048, server/src/handlers/room-handler.ts:1079 | 交易舞台按狀態子碼處理，準備室等其他階段可能另有不同格式；子碼 14 的金額語意仍有差異。 |
| S2C_128 | 交易中的金幣與物品 [server-manual] | 清單, §7.1 | CExchangeStage:0x5578FF | server/src/handlers/room-handler.ts:1123, server/src/handlers/room-handler.ts:1147, server/src/handlers/room-handler.ts:1215 | — |
| S2C_129 | ExchangeAccessories [server-builder-name] | 清單, §7.1 | CExchangeStage:0x55AA90 | buildExchangeAccessoriesPacketS2C129 @ server/src/models/types.ts:1726 | — |
| S2C_130 | 交易密碼／身分驗證結果 [server-manual] | 清單, §7.1 | CExchangeStage:0x55B611 | server/src/handlers/room-handler.ts:1043 | — |
| S2C_131 | 活動禮物／獲勝通知 [server-manual] | 清單 | — | server/src/handlers/game-handler.ts:131 | — |
| S2C_133 | SessionSlotStats [server-builder-name] | 清單, §7.1 | CSessionStage:0x4B722D | buildSessionSlotStatsPacketS2C133 @ server/src/models/types.ts:1738 | — |
| S2C_134 | SuperRoomFlag [server-builder-name] | 清單, §7.1 | CSessionStage:INLINE@0x4B7DF2 | buildSuperRoomFlagPacketS2C134 @ server/src/models/types.ts:2283 | — |
| S2C_135 | GameInit [server-builder-name] | 清單, §7.1 | CGameStage:0x4F2065 | buildGameInitPacketS2C135 @ server/src/handlers/room-handler.ts:98 | — |
| S2C_136 | StageLoadedReady [server-builder-name] | 清單, §7.1 | CGameStage:0x4EA206 | buildStageLoadedReadyPacketS2C136 @ server/src/models/types.ts:1222 | — |
| S2C_137 | 水球狀態／引爆 [server-manual] | 清單, §7.1 | CGameStage:0x4EC8CB | server/src/handlers/game-handler.ts:293, server/src/handlers/game-handler.ts:308 | CGameStage 逐筆狀態為 0 時才讀 u32；伺服器在一條路徑發送固定 0x0f0f0f0f，欄位用途未核實。 |
| S2C_138 | 放置水球 [server-manual] | 清單, §7.1 | CGameStage:0x4EC331 | server/src/handlers/game-handler.ts:252, server/src/handlers/game-handler.ts:388, server/src/models/world-state.ts:1879 | — |
| S2C_139 | 移動／踢水球 [server-manual] | 清單, §7.1 | CGameStage:0x4EC6AE | server/src/handlers/game-handler.ts:185, server/src/handlers/game-handler.ts:317, server/src/handlers/game-handler.ts:417 | — |
| S2C_140 | 地圖方塊移動 [server-manual] | 清單, §7.1 | CGameStage | server/src/handlers/game-handler.ts:478, server/src/handlers/game-handler.ts:1072 | — |
| S2C_141 | applyFieldItemPickupAndBroadcast [server-builder-name] | 清單, §7.1 | CGameStage | applyFieldItemPickupAndBroadcastS2C141 @ server/src/handlers/game-handler.ts:69 | — |
| S2C_142 | 地圖效果／坐騎事件 [server-manual] | 清單, §7.1 | CGameStage | server/src/handlers/game-handler.ts:102, server/src/handlers/game-handler.ts:519, server/src/handlers/game-handler.ts:1182 | — |
| S2C_144 | 對戰玩家狀態事件 [server-manual] | 清單, §7.1 | CPracticeComponent:0x506182, CGameStage | server/src/handlers/game-handler.ts:112, server/src/handlers/game-handler.ts:581, server/src/handlers/game-handler.ts:592 | — |
| S2C_145 | 飛鏢事件 [server-manual] | 清單, §7.1 | CGameStage | server/src/handlers/game-handler.ts:791, server/src/handlers/game-handler.ts:1021, server/src/handlers/game-handler.ts:1202 | — |
| S2C_146 | 地圖陷阱事件 [server-manual] | 清單, §7.1 | CPracticeComponent:0x505E8C, CGameStage | server/src/handlers/game-handler.ts:1099 | — |
| S2C_148 | 對戰結果 [server-manual] | 清單, §7.1 | CGameStage:VSLOT+344 | server/src/models/world-state.ts:2182 | — |
| S2C_149 | GameComponentScript / RabbitNpcScript [server-builder-name] | 清單, §7.1 | CGameStage | buildGameComponentScriptPacketS2C149 @ server/src/models/types.ts:2209, buildRabbitNpcScriptPacketS2C149 @ server/src/models/types.ts:2297 | 元件 4 的通用 builder 可能只送 [4,id,4]；若物件解析進入兔子分支 4，還會讀 2 個 u16、1 個 u32。元件 14 在物件解析後窺讀保存偏移的 u8；動態路徑及相容性待驗證。 |
| S2C_150 | 關卡同步請求 [server-manual] | 清單, §7.1 | CStageClearComponent:0x50F105 -> 0x50EA21 | server/src/models/world-state.ts:1752 | 已檢視的闖關元件分派 150 後呼叫 50EA21 發 C→S 114，回報逐筆 2 個 u8；與伺服器按逐筆 2 個 u32 的解析不同，並非結果面板明細。 |
| S2C_151 | ClusterDrop [server-builder-name] | 清單, §7.1 | CGameStage | buildClusterDropPacketS2C151 @ server/src/models/types.ts:1232 | — |
| S2C_152 | 生存模式擊殺／死亡統計 [server-manual] | 清單, §7.1 | CSurvivalComponent:0x507072 | server/src/models/world-state.ts:1021 | — |
| S2C_153 | ReturnToPrepare [server-builder-name] | 清單, §7.1 | CGameStage:0x4F2D1A | buildReturnToPreparePacketS2C153 @ server/src/models/types.ts:1101 | — |
| S2C_154 | 突死落下障礙物 [server-manual] | 清單, §7.1 | CGameStage | server/src/models/world-state.ts:2033 | — |
| S2C_155 | 兔子模式計數 [server-manual] | 清單, §7.1 | CRabbitCatchComponent:INLINE@0x523C6A | server/src/handlers/game-handler.ts:951, server/src/handlers/room-handler.ts:363, server/src/models/world-state.ts:1069 | — |
| S2C_156 | 重生位置 [server-manual] | 清單, §7.1 | CGameStage | server/src/handlers/game-handler.ts:1232, server/src/handlers/game-handler.ts:1561, server/src/models/world-state.ts:1952 | — |
| S2C_157 | 玩家重生 [server-manual] | 清單, §7.1 | CGameStage | server/src/handlers/game-handler.ts:1237, server/src/handlers/game-handler.ts:1253, server/src/handlers/game-handler.ts:1566 | — |
| S2C_158 | 玩家變幽靈 [server-manual] | 清單, §7.1 | CGameStage | server/src/models/world-state.ts:1564 | — |
| S2C_159 | 生存模式剩餘生命／重生時間 [server-manual] | 清單, §7.1 | CSurvivalComponent:0x50676D | server/src/handlers/game-handler.ts:1571, server/src/models/world-state.ts:1029 | — |
| S2C_160 | 關卡完成／評級 [server-manual] | 清單, §7.1 | CStageClearComponent:0x50EFA6 | server/src/handlers/game-handler.ts:1707, server/src/models/world-state.ts:1140 | — |
| S2C_161 | 關卡玩家獎勵 [server-manual] | 清單, §7.1 | CStageClearComponent:0x50EDF7 | server/src/handlers/game-handler.ts:1714, server/src/models/world-state.ts:1147 | — |
| S2C_164 | KartStandings [server-builder-name] | 清單, §7.1 | CGameStage | buildKartStandingsPacketS2C164 @ server/src/models/types.ts:1121 | — |
| S2C_165 | 取得金幣袋 [server-manual] | 清單, §7.1 | CPrepareStage:0x4D2C53, CGameStage | server/src/handlers/game-handler.ts:1530 | — |
| S2C_166 | StageTransition [server-builder-name] | 清單, §7.1 | CGameStage | buildStageTransitionPacketS2C166 @ server/src/models/types.ts:860 | — |
| S2C_167 | BonusCoinStage [server-builder-name] | 清單, §7.1 | CGameStage | buildBonusCoinStagePacketS2C167 @ server/src/models/types.ts:1261 | — |
| S2C_168 | NextStageTransition [server-builder-name] | 清單, §7.1 | CGameStage | buildNextStageTransitionPacketS2C168 @ server/src/models/types.ts:1281 | — |
| S2C_169 | AirplaneSupplyDrop [server-builder-name] | 清單, §7.1 | CGameStage | buildAirplaneSupplyDropPacketS2C169 @ server/src/models/types.ts:979 | — |
| S2C_170 | 金幣袋狀態 [server-manual] | 清單, §7.1 | CGameStage | server/src/models/world-state.ts:1389 | — |
| S2C_171 | 場地道具投擲／散落 [server-manual] | 清單, §7.1 | CPracticeComponent:0x5060C4, CGameStage | server/src/handlers/game-handler.ts:1400, server/src/handlers/game-handler.ts:1439 | — |
| S2C_173 | FloorRleSync [server-builder-name] | 清單, §7.1 | CGameStage | buildFloorRleSyncPacketS2C173 @ server/src/models/types.ts:1298 | — |
| S2C_174 | MatchTimerSync [server-builder-name] | 清單, §7.1 | CGameStage | buildMatchTimerSyncPacketS2C174 @ server/src/models/types.ts:1318 | — |
| S2C_175 | NetSyncSpawnObject [server-builder-name] | 清單, §7.1 | CNetSyncMan:INLINE@0x57B430 | buildNetSyncSpawnObjectPacketS2C175 @ server/src/models/types.ts:2231 | — |
| S2C_176 | P2P 備援狀態 [server-manual] | 清單, §7.1 | CNetSyncMan:INLINE@0x57B430 | server/src/handlers/game-handler.ts:1868 | — |
| S2C_177 | P2P 延遲 [server-manual] | 清單, §7.1 | CNetSyncMan:INLINE@0x57B430 | server/src/handlers/game-handler.ts:1858 | — |
| S2C_178 | Bula 領地更新 [server-manual] | 清單, §7.1 | CBulaComponent:0x4F88AD | server/src/handlers/game-handler.ts:1616, server/src/handlers/room-handler.ts:375 | — |
| S2C_179 | Bula 模式事件 [server-manual] | 清單, §7.1 | CBulaComponent:0x4F93D6 | server/src/handlers/game-handler.ts:1655, server/src/models/world-state.ts:983 | — |
| S2C_180 | 地圖物件事件 [server-manual] | 清單, §7.1 | CGameStage | server/src/handlers/game-handler.ts:440 | — |
| S2C_181 | 場地道具／坐騎事件 [server-manual] | 清單, §7.1 | CPracticeComponent:0x50602D, CGameStage | server/src/handlers/game-handler.ts:432, server/src/handlers/game-handler.ts:1468, server/src/handlers/game-handler.ts:1503 | — |
| S2C_182 | 遊戲心跳探測 [server-manual] | 清單, §7.1 | CGameStage | server/src/admin/room-control.ts:55 | — |
| S2C_183 | Timebomb [server-builder-name] | 清單, §7.1 | CPacketFactory_92E710:PTimebombServer | buildTimebombPacketS2C183 @ server/src/models/types.ts:694 | — |
| S2C_184 | 房間管理狀態 [server-manual] | 清單, §7.1 | CChattingStage:0x4B2BF3 ; CPrepareStage:0x4D6E1B, CGameStage | server/src/admin/room-control.ts:44, server/src/admin/room-control.ts:334 | — |
| S2C_185 | UserRestrictNotice [server-builder-name] | 清單, §7.1 | CStage:VSLOT+296(0x4BC508) ; CChattingStage:VSLOT+296(0x4B4041) | buildUserRestrictNoticePacketS2C185 @ server/src/models/types.ts:1329 | — |
| S2C_186 | LocalPlayerPointSync [server-builder-name] | 清單, §7.1 | CStage:0x4B93FD | buildLocalPlayerPointSyncPacketS2C186 @ server/src/models/types.ts:1754 | — |
| S2C_187 | CaptainSlotAssign [server-builder-name] | 清單, §7.1 | CSessionStage:0x4B72A9 | buildCaptainSlotAssignPacketS2C187 @ server/src/models/types.ts:1768 | — |
| S2C_188 | AvatarStorageSync [server-builder-name] | 清單, §7.1 | CStage:0x4B9DAB | buildAvatarStorageSyncPacketS2C188 @ server/src/models/types.ts:1779 | — |
| S2C_189 | fxdynimginfo.ssd 同步 [server-manual] | 清單, §7.1 | SyncInit(0x5A1E40), CStage:0x49E093 | server/src/handlers/auth-handler.ts:349 | — |
| S2C_190 | 網路品質警告／移出 [server-manual] | 清單, §7.1 | CGameStage | server/src/models/world-state.ts:1771 | — |
| S2C_191 | 防作弊警告／移出 [server-manual] | 清單, §7.1 | CChatStage:0x4AD3CA, CGameStage | server/src/models/world-state.ts:1775 | — |
| S2C_193 | fxstock.ini 同步 [server-manual] | 清單, §7.1 | CStage:0x4B95B0 | server/src/handlers/shop-social-handler.ts:332 | — |
| S2C_194 | 商城背包清單 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/shop-social-handler.ts:175 | — |
| S2C_196 | 穿戴部位同步 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/shop-social-handler.ts:194 | — |
| S2C_197 | 背包物品同步 [server-manual] | 清單, §7.1 | CStage | server/src/admin/admin-handler.ts:289, server/src/handlers/room-handler.ts:1270, server/src/handlers/shop-social-handler.ts:256 | — |
| S2C_198 | 角色變更 [server-manual] | 清單, §7.1 | CShopStageNew:0x53885C ; CMyRoom_549E03:0x546BE3 | server/src/handlers/room-handler.ts:1010 | — |
| S2C_199 | 商城續期結果 [server-manual] | 清單, §7.1 | CShopStageNew:0x5382EA ; CMyRoom_549E03:0x5493D8 ; CQuestSub_5C279C:0x5BEE4D | server/src/handlers/shop-social-handler.ts:559, server/src/handlers/shop-social-handler.ts:613, server/src/handlers/shop-social-handler.ts:767 | — |
| S2C_200 | stringtable.ini 同步 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/shop-social-handler.ts:340 | — |
| S2C_201 | BillingBrowser [server-builder-name] | 清單, §7.1 | CShopStageNew:0x58C8EA ; CMyRoom_549E03:0x58C8EA | buildBillingBrowserPacketS2C201 @ server/src/models/types.ts:2526 | — |
| S2C_202 | 道具刪除結果 [server-manual] | 清單, §7.1 | CMyRoom_549E03:0x547038 | server/src/handlers/shop-social-handler.ts:582 | — |
| S2C_203 | 禮物保管箱 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/shop-social-handler.ts:215 | — |
| S2C_204 | 序號兌換結果 [server-manual] | 清單, §7.1 | CShopStageNew:0x53A6F1 | server/src/handlers/shop-social-handler.ts:515 | — |
| S2C_205 | fxdynmapinfo.ssd 同步 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/auth-handler.ts:392 | — |
| S2C_206 | DynamicQuestCatalog [server-builder-name] | 清單, §7.1 | CStage | buildDynamicQuestCatalogPacketS2C206 @ server/src/models/types.ts:1343 | — |
| S2C_207 | ChannelMacroConfig [server-builder-name] | 清單, §7.1 | CStage | buildChannelMacroConfigPacketS2C207 @ server/src/models/types.ts:1363 | — |
| S2C_210 | packagemap.ini 同步 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/shop-social-handler.ts:348 | — |
| S2C_211 | DualStockCatalog [server-builder-name] | 清單, §7.1 | CStage | buildDualStockCatalogPacketS2C211 @ server/src/models/types.ts:1814 | — |
| S2C_212 | 道具回售結果 [server-manual] | 清單, §7.1 | CMyRoom_549E03:0x546D3F | server/src/handlers/shop-social-handler.ts:640 | — |
| S2C_213 | ClubChanged [server-builder-name] | 清單, §7.1 | CStage:VSLOT+240 | buildClubChangedPacketS2C213 @ server/src/models/types.ts:1386 | — |
| S2C_214 | 金幣獎勵通知 [server-manual] | 清單, §7.1 | CShopStageNew:0x5396F0 | server/src/handlers/game-handler.ts:1537, server/src/handlers/shop-social-handler.ts:382 | — |
| S2C_215 | PetDeleteSync [server-builder-name] | 清單, §7.1 | CShopStageNew | buildPetDeleteSyncPacketS2C215 @ server/src/models/types.ts:2255 | — |
| S2C_220 | UserPagePaperdoll [server-builder-name] | 清單, §7.1 | CShopSub_5447F0:0x544049 | buildUserPagePaperdollPacketS2C220 @ server/src/models/types.ts:1844 | — |
| S2C_221 | 玩家屬性／外觀 [server-manual] | 清單, §7.1 | CShopSub_54055D:0x53E0E5 | server/src/handlers/shop-social-handler.ts:1876 | — |
| S2C_222 | 個人介紹／簽名 [server-manual] | 清單, §7.1 | CShopSub_54055D:0x53EC90 | server/src/handlers/shop-social-handler.ts:1920, server/src/handlers/shop-social-handler.ts:1941 | — |
| S2C_224 | ShopLoginResult [server-builder-name] | 清單, §7.1 | CMyRoom_549E03:0x5493B7, CStage | sendShopLoginResultS2C224 @ server/src/handlers/shop-social-handler.ts:136 | — |
| S2C_226 | ZzangBadge [server-builder-name] | 清單, §7.1 | CChatStage:0x4A83B3 | buildZzangBadgePacketS2C226 @ server/src/models/types.ts:1058 | — |
| S2C_227 | ZzangChangeError [server-builder-name] | 清單, §7.1 | CChatStage:0x4A7C9F | buildZzangChangeErrorPacketS2C227 @ server/src/models/types.ts:1868 | — |
| S2C_228 | ZzangModeResult [server-builder-name] | 清單, §7.1 | CChatStage:0x4A7DA0 | buildZzangModeResultPacketS2C228to230 @ server/src/models/types.ts:1879 | — |
| S2C_229 | ZzangModeResult [server-builder-name] | 清單, §7.1 | CChatStage:0x4A7F72 | buildZzangModeResultPacketS2C228to230 @ server/src/models/types.ts:1879 | — |
| S2C_230 | ZzangModeResult [server-builder-name] | 清單, §7.1 | CChatStage:0x4A8144 | buildZzangModeResultPacketS2C228to230 @ server/src/models/types.ts:1879 | — |
| S2C_231 | 房間設定同步 [server-manual] | 清單, §7.1 | CPrepareStage:0x4D3FD6 | server/src/handlers/room-handler.ts:480, server/src/handlers/room-handler.ts:987 | — |
| S2C_232 | 現金餘額 [server-manual] | 清單, §7.1 | CStage:VSLOT+248 | server/src/admin/admin-handler.ts:283, server/src/handlers/auth-handler.ts:180, server/src/handlers/auth-handler.ts:524 | — |
| S2C_233 | SchoolZzangResult [server-builder-name] | 清單, §7.1 | CChatStage:0x4A8CBB | buildSchoolZzangResultPacketS2C233 @ server/src/models/types.ts:1894 | — |
| S2C_234 | ZzangRoomUpdate [server-builder-name] | 清單, §7.1 | CChatStage:0x4A84B5 | buildZzangRoomUpdatePacketS2C234 @ server/src/models/types.ts:1074 | — |
| S2C_235 | 紅利／里程點數 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/auth-handler.ts:185, server/src/handlers/auth-handler.ts:529, server/src/handlers/shop-social-handler.ts:230 | — |
| S2C_237 | ShopFlagTable [server-builder-name] | 清單, §7.1 | CStage | buildShopFlagTablePacketS2C237 @ server/src/models/types.ts:1467 | — |
| S2C_238 | 禮物購買結果 [server-manual] | 清單, §7.1 | CShopStageNew:0x537B1C | server/src/handlers/shop-social-handler.ts:692 | — |
| S2C_239 | 公會頻道功能開啟 [server-manual] | 清單, §7.1 | CLobbyStage:0x4C12AD | server/src/handlers/auth-handler.ts:262 | — |
| S2C_240 | BestFriendCards [server-builder-name] | 清單, §7.1 | CStage | buildBestFriendCardsPacketS2C240 @ server/src/models/types.ts:1911 | 舊規格 §7.2 稱情侶狀態；已檢視 4A522B 為計數與逐筆名片解析，伺服器輸出好友名片。 |
| S2C_241 | GradeNotice [server-builder-name] | 清單, §7.1 | CLobbyStage:0x4C5FB4 | buildGradeNoticePacketS2C241 @ server/src/models/types.ts:925 | — |
| S2C_242 | 寄信／建立公會結果 [server-manual] | 清單, §7.1 | 訊息對話框 0x484668:0x4838E8 | server/src/handlers/shop-social-handler.ts:1289, server/src/handlers/shop-social-handler.ts:1317 | 訊息對話框已檢視 10–14、17；伺服器另以 0/1 回公會結果，不證明該路徑可處理。 |
| S2C_243 | 郵件／公會成員清單 [server-manual] | 清單, §7.1 | 訊息對話框 0x484668:0x484465 | server/src/handlers/shop-social-handler.ts:1322, server/src/handlers/shop-social-handler.ts:1349, server/src/handlers/shop-social-handler.ts:1370 | 訊息對話框子碼 15 的 u8 count 和日期欄位與舊規格的公會/u16 count 描述不同；伺服器也用同子碼輸出公會資料。 |
| S2C_244 | 刪除郵件／加入公會結果 [server-manual] | 清單, §7.1 | 訊息對話框 0x484668:0x47F653 | server/src/handlers/shop-social-handler.ts:1396, server/src/handlers/shop-social-handler.ts:1407, server/src/handlers/shop-social-handler.ts:1466 | 已檢視訊息對話框讀 u8 後重新請求列表；伺服器也用於公會結果，其他路徑待驗證。 |
| S2C_245 | 清空郵件／退出公會結果 [server-manual] | 清單, §7.1 | 訊息對話框 0x484668:0x47F66A | server/src/handlers/shop-social-handler.ts:1438, server/src/handlers/shop-social-handler.ts:1449 | 已檢視訊息對話框讀 u8 後重新請求列表；伺服器也用於公會結果，其他路徑待驗證。 |
| S2C_246 | 未讀郵件通知 [server-manual] | 清單, §7.1 | CNMSub_5E3AC9:0x5E369D | server/src/handlers/auth-handler.ts:236, server/src/handlers/shop-social-handler.ts:1304 | — |
| S2C_248 | QuestLog [server-builder-name] | 清單, §7.1 | CRankSub_552332:INLINE@0x552332, CStage | sendQuestLogPacketS2C248 @ server/src/handlers/shop-social-handler.ts:82 | — |
| S2C_249 | ColoredNotice [server-builder-name] | 清單, §7.1 | CChatStage:0x4A743C | buildColoredNoticePacketS2C249 @ server/src/models/types.ts:1002 | — |
| S2C_250 | 情侶資料 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/shop-social-handler.ts:1478 | — |
| S2C_251 | 情侶邀請 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/shop-social-handler.ts:1507 | — |
| S2C_252 | 情侶建立結果 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/shop-social-handler.ts:1576, server/src/handlers/shop-social-handler.ts:1584 | — |
| S2C_253 | 情侶狀態／邀請結果 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/shop-social-handler.ts:1517, server/src/handlers/shop-social-handler.ts:1602, server/src/handlers/shop-social-handler.ts:1639 | — |
| S2C_254 | 解除情侶結果 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/shop-social-handler.ts:1627 | — |
| S2C_255 | 轉蛋卡片結果 [server-manual] | 清單, §7.1 | CShopStageNew:0x53BBD8 | server/src/handlers/shop-social-handler.ts:787, server/src/handlers/shop-social-handler.ts:799, server/src/handlers/shop-social-handler.ts:834 | — |
| S2C_256 | CouplePartnerCardSync / CouplePartnerCard [server-builder-name] | 清單, §7.1 | CStage | sendCouplePartnerCardSyncS2C256 @ server/src/handlers/shop-social-handler.ts:66, buildCouplePartnerCardPacketS2C256 @ server/src/models/types.ts:890 | — |
| S2C_257 | 轉蛋購買結果 [server-manual] | 清單, §7.1 | CQuestSub_5C279C:0x5C23DB | server/src/handlers/shop-social-handler.ts:1703, server/src/handlers/shop-social-handler.ts:1719, server/src/handlers/shop-social-handler.ts:1755 | — |
| S2C_258 | 任務／轉蛋清單 [server-manual] | 清單, §7.1 | CQuestSub_5C279C:0x5C261E | server/src/handlers/shop-social-handler.ts:1783, server/src/handlers/shop-social-handler.ts:1807 | — |
| S2C_259 | 獎勵領取／轉蛋預覽 [server-manual] | 清單, §7.1 | CQuestSub_5C279C:0x5C0289 | server/src/handlers/shop-social-handler.ts:1831, server/src/handlers/shop-social-handler.ts:1848 | — |
| S2C_260 | StageLocalRefresh [server-builder-name] | 清單, §7.1 | CStage:VSLOT+300(u8) | buildStageLocalRefreshPacketS2C260 @ server/src/models/types.ts:1938 | — |
| S2C_261 | 商城進入結果 [server-manual] | 清單, §7.1 | CChattingStage:0x4B9E08 ; CLobbyStage:0x4C133B ; CPrepareStage:0x4D18EA ; CUserMarketStage:0x57224C | server/src/handlers/auth-handler.ts:839 | — |
| S2C_262 | EquippedSlots [server-builder-name] | 清單, §7.1 | CMyRoom_549E03:0x54466F | buildEquippedSlotsPacketS2C78or262 @ server/src/models/types.ts:1155 | — |
| S2C_263 | 頻道商城模式／快取雜湊 [server-manual] | 清單, §7.1 | CLobbyStage:INLINE@0x4C86A2 | server/src/handlers/auth-handler.ts:206 | — |
| S2C_264 | ChatBonusGaugeNotice [server-builder-name] | 清單, §7.1 | CChatStage:INLINE@0x4B0A63 | buildChatBonusGaugeNoticePacketS2C264 @ server/src/models/types.ts:2265 | — |
| S2C_265 | SecurityEchoChallenge [server-builder-name] | 清單, §7.1 | CStage | buildSecurityEchoChallengePacketS2C265 @ server/src/models/types.ts:1948 | — |
| S2C_266 | 關卡最終完成通知（伺服器） [server-manual] | §7.1 | CStageClearComponent:0x50E705 | server/src/handlers/game-handler.ts:1726 | — |
| S2C_267 | GameIdList [server-builder-name] | 清單, §7.1 | CChatStage:INLINE@0x4B0A63 | buildGameIdListPacketS2C267 @ server/src/models/types.ts:1035 | — |
| S2C_268 | PetInventorySync [server-builder-name] | 清單, §7.1 | CStage | buildPetInventorySyncPacketS2C268 @ server/src/models/types.ts:1964 | — |
| S2C_269 | 進入自由市場 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/shop-social-handler.ts:1235, server/src/handlers/shop-social-handler.ts:1905 | — |
| S2C_270 | 市場可上架數量 [server-manual] | 清單, §7.1 | CUserMarketStage:0x5725C0 | server/src/handlers/shop-social-handler.ts:955, server/src/handlers/shop-social-handler.ts:1068, server/src/handlers/shop-social-handler.ts:1198 | — |
| S2C_271 | 市場待領金額 [server-manual] | 清單, §7.1 | CUserMarketStage:0x5725A4 | server/src/handlers/shop-social-handler.ts:959, server/src/handlers/shop-social-handler.ts:1095, server/src/handlers/shop-social-handler.ts:1140 | — |
| S2C_272 | 市場商品列表 [server-manual] | 清單, §7.1 | CUserMarketStage:0x57226C | server/src/handlers/shop-social-handler.ts:965, server/src/handlers/shop-social-handler.ts:991 | — |
| S2C_273 | 市場上架結果 [server-manual] | 清單, §7.1 | CUserMarketStage:0x5734F0 | server/src/handlers/shop-social-handler.ts:1062 | — |
| S2C_274 | 市場撤銷上架結果 [server-manual] | 清單, §7.1 | CUserMarketStage:0x5736F5 | server/src/handlers/shop-social-handler.ts:1175 | — |
| S2C_275 | 市場搜尋結果 [server-manual] | 清單, §7.1 | CUserMarketStage:0x57175A | server/src/handlers/shop-social-handler.ts:1006 | — |
| S2C_276 | 市場收益提領結果 [server-manual] | 清單, §7.1 | CUserMarketStage:0x57388F | server/src/handlers/shop-social-handler.ts:1089 | — |
| S2C_277 | 市場購買／背包回復結果 [server-manual] | 清單, §7.1 | CUserMarketStage:0x573991 | server/src/handlers/shop-social-handler.ts:1113, server/src/handlers/shop-social-handler.ts:1181 | — |
| S2C_278 | MarketExpiredNotice [server-builder-name] | 清單, §7.1 | CLobbyStage:0x4C5863 ; CShopStageNew:0x539A17 ; CUserMarketStage:0x539A17 | buildMarketExpiredNoticePacketS2C278 @ server/src/models/types.ts:1018 | — |
| S2C_279 | 市場商品售出通知 [server-manual] | 清單, §7.1 | CLobbyStage:0x4C5AF3 ; CShopStageNew:0x539C8B ; CUserMarketStage:0x539C8B | server/src/handlers/shop-social-handler.ts:1132 | — |
| S2C_280 | 市場商品移除清單 [server-manual] | 清單, §7.1 | CUserMarketStage:0x572277 | server/src/handlers/shop-social-handler.ts:1121, server/src/handlers/shop-social-handler.ts:1189 | — |
| S2C_281 | 地區探測請求 [server-manual] | 清單, §7.1 | CStage | server/src/admin/global-control.ts:137 | — |
| S2C_282 | 市場待結算清單 [server-manual] | 清單, §7.1 | CStage | server/src/handlers/shop-social-handler.ts:1219, server/src/handlers/shop-social-handler.ts:1240 | — |
| S2C_283 | DynamicVmProbe [server-builder-name] | 清單, §7.1 | CStage | buildDynamicVmProbePacketS2C283 @ server/src/models/types.ts:1985 | — |
| S2C_284 | 防作弊探測請求 [server-manual] | 清單, §7.1 | CStage | server/src/admin/global-control.ts:139 | — |
| S2C_286 | ChatChannelGreeting [server-builder-name] | 清單, §7.1 | CChatStage:0x5D9F21 | buildChatChannelGreetingPacketS2C286 @ server/src/models/types.ts:2327 | — |
| S2C_287 | NexonClubModal [server-builder-name] | 清單 | — | buildNexonClubModalPacketS2C287 @ server/src/models/types.ts:2536 | — |
| S2C_288 | 無限道具開關 [server-manual] | 清單, §7.1 | CChatStage:0x4A6D37 | server/src/admin/global-control.ts:93 | — |
| S2C_289 | NexonModuleState [server-builder-name] | 清單, §7.1 | CStage | buildNexonModuleStatePacketS2C289 @ server/src/models/types.ts:2005 | — |

## MTUDP：P2P 內層（`u16 BE`）

| ID | 工作名稱 | 原始碼 |
|---|---|---|
| P2P_00_MovementPackedOrCoordinates | P2P 移動座標（封包支援兩種解析路徑） | server/src/net/udp-server.ts:parseCGameStageUdpMovement |
| P2P_01_MovementFrame | P2P 移動座標幀 | server/src/net/udp-server.ts:parseCGameStageUdpMovement |
| P2P_02_ActionPosition | P2P 動作／座標幀 | server/src/net/udp-server.ts:parseCGameStageUdpMovement |
| P2P_03_PackedMovementHistory | P2P 壓縮移動／路徑歷史 | server/src/net/udp-server.ts:parseCGameStageUdpMovement |
| P2P_04_NetSyncObject | P2P 物件同步／中繼 | server/src/net/udp-server.ts:parseCGameStageUdpMovement |

## MTUDP：伺服器探測（獨立命名空間）

| ID | 工作名稱 | 原始碼 |
|---|---|---|
| UDP_PROBE_02 | 伺服器延遲／登入探測回顯 | server/src/net/udp-server.ts:handleDatagram |
| UDP_PROBE_05 | 伺服器天梯解鎖探測回顯 | server/src/net/udp-server.ts:handleDatagram |
