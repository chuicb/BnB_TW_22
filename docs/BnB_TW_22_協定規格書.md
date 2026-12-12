# 爆爆王（BnB / Crazy Arcade）台版 22 通訊協定逆向工程規格書

> **分析標的**：`CA.exe`（5,591,040 bytes，PE ImageBase `0x400000`）與 Hex-Rays 反編譯檔 `CA.exe.c`（commit `7ce85f0`）
> **版本地區**：台灣（`extracted/Fx/XML/init.txt`：`<nation name="taiwan"/>`，`couple=1`，`quest=1`；Region ID = **8**，字碼頁 **CP950 / Big5**）
> **涵蓋範圍**：TCP 四種封包模式（Mode 0/1/2/3）、Connect/Normal 雙標頭、Check-Byte 與 `keyA` 同步狀態機、滾動 XOR 加密、CRC-32 / CRC-8 / Adler-32、`COSmartStream`（zlib）、`ssi1` 資源容器、Nexon `Fx.idx` 歸檔索引（319 張地圖對照表）、MTUDP 封框與打洞／補集消除中繼、Stage 批次邊界（切 Stage 封包與新 Stage 封包不可同 TCP 批次）、兩階段握手、登入／頻道清單／導向重連（stage 10 `16+13` → stage 11）／大廳資源同步與房間目錄（82/85/86）／準備室槽位／開局載圖與回合開始、頻道隔離（`(world, channel)` 獨立房號／目錄 50 房分頁／在線名單固定 12×28B 分頁／同頻道聊天與密語）／準備室槽位／開局檢查錯誤碼（112 code 1..7）與 FFA／隊制 `effective_team`／載圖與回合開始、對局權威水球／推物件／踢球／飛鏢／鑽地機破箱／道具拾取與能力值／噴裝／兩段式護盾與水球救援死亡仲裁（107→138、109→137、110→140、111→141〔Lucci 尾 2B `(mult,pcroom)=(1,0)`〕、112→139、113→144/158〔act=0/2/3/4/8/9/10/11/12/13/14/15〕、120→145、**123→154 Drill（非 123！）**、125 箱子診斷去重、126 單向幽靈接觸通知（無對局 S→C）、142→181）、多耐久箱逐波扣血與結算回房完整 8 槽重建（153 → 93/102/104/103/104/109）、逐局重抽 `itemSeed` 與玩家檔案勝敗獎勵、Session RX／TX 背壓與聊天消毒，以及 **299 個有效 opcode**（C→S 181 個、S→C 233 個、雙向共用 115 個）的逐欄位追蹤結果。
> **配套交付物**：
> - `protocol/opcodes.json`：機器可讀的完整雙向 opcode 定義（含發送點、呼叫者簽名、RTTI 類別歸屬 `owner_classes`、Stage 覆蓋範圍、欄位型別與條件，以及虛擬函式／模板封包的 `verified_layout` 人工審計版面；已人工考證命名 **C→S 82 / S→C 122** 個條目、人工審計線路版面 **TCP C→S 44 / TCP S→C 74 / UDP 10** 項；TCP C→S 具 RTTI `owner_classes` **132 / 180**，`dynamic_c2s` **0**）
> - `protocol/csysstr.json`：由 `csysstr.ssd` 解出的 **5,335 條**繁中系統字串對照表
> - `protocol/stringtable.json` / `protocol/filterstr.json`：由 `stringtable.ini`（**114** 筆）與 `filterstr.ssd`（**30** 筆禁語）解出的資源表
> - `server/bnb_codec.py`：零第三方依賴的完整 Python 線路／密碼學／SmartStream 編解碼器
> - `server/bnb_resources.py`：`CISmartStream` LE 資源讀寫器（`csysstr` / `stringtable` / `filterstr` / `multisvr` / `channel2` / `packagemap` / `esfn`）、`Fx.idx` v15 鏈式 XOR 解碼與地圖表（319 張 `mapId` → 名稱）與 Stage B 封包產生器
> - `server/bnb_map.py`：`CData` 串流密碼／CRC-32（MSB-first `0x04C11DB7`）與 `.i16` 地圖完整解碼器（`ObjectTable`／`TileInfoList`／15×13 三層格網／出生點／地圖腳本／道具權重／Bonus 寶物點），`mmap` 唯讀 `Fx.idd`，319/319 張地圖 CRC 與 EOF 全數通過
> - `server/bnb_sim.py`：純函式確定性對局規則（`Attr/ItemAttr` 131 項權重表解析、`sub_58667F` 名稱查表、`CItemBoxOwner` MSVC LCG 32,768 格預分配掉寶 `plan_map_drops`、`sub_4E6AB4` 單阻擋快照連鎖爆破 `compute_blast`（十字／射線／環形／`(2p+1)²` 方形、多耐久箱 `hit_blocker_cells`、植物燒毀旗標）、`GAME_DIRS=((0,-1),(-1,0),(0,1),(1,0))`（`0=L,1=U,2=R,3=D`，`dir^2` 反向）與 `slide_destination` 滑行停球格預測；`Attr/BomberAttr` 11 角色能力上下限 `BomberCatalog`、`PlayerLoadout` 能力鏡像、`apply_pickup`（`sub_587178`／坐騎自動補主動道具 `sub_4490D0`）、`release_item` 噴裝釋出池所有權（RE 確認 `sub_586BC9/586C9A` **不扣能力值**）、依 `ItemAttr.f[2]` 查表 `use_action_type_ids()` 與 `consume_active` 主動道具扣次；319/319 圖 `instId` 連續且 `<125`）
> - `server/emu_server.py`：可啟動的三埠 `asyncio` 參考伺服器（登入 `:8510/tcp` + 頻道／大廳／準備室／開局 `:8520/tcp` + MTUDP 遊戲中繼 `:8521/udp`；涵蓋 Stage A/B、登入 `v18=UID/v23≠0`、頻道清單、導向重連 `16+13`、三項大廳資源表、聊天／密語／位置查詢、房間目錄 `82/85/86`、CCreateDlg 建房 `75`／密碼進房 `76`／換隊／準備、112 開局檢查、`109+113` 後延後 `182` 載圖、`145→135` 回合開始、對局權威鏡像仲裁（`107→138` 指派 `bombKey`＋同 `bombId` 冪等、`109→137` 立即引爆去重、`110→140` 推 MovableBox 含發送者（`.i16` 硬牆／`objKey`／曼哈頓距 1／緊鄰推箱者／每箱 0.15s 冷卻／玩家佔格仲裁）、`112→139`（C→S `[slot,row,col]` **row 在前**；須持 Shoe 或 Superman 且緊鄰活球、踢向下一格非實體）依 `GAME_DIRS`（`0=L,1=U,2=R,3=D`）推斷踢球方向並預測停球格、`120→145` 需 Dart 額度且排除發送者、**`123→154` 鑽地機破箱**（`ItemDrill 118 / f2=27`，含發送者全員回 S→C **154**，多耐久箱 `-1 HP`，破箱保留 `itemSeed` 掉寶且不發 142/151/181）、`125` 箱子診斷去重、`111→141` 地面道具先到先吃與 `BomberAttr` 上限能力鏡像（Lucci／Treasure `f1==0 && f2∈{97,99}` 補 `(mult,pcroom)`＝一般房 **`(1,0)`**，`(0,0)` 會令金額乘 0；107 校驗 Chebyshev≤1、水球數上限、`0x20` 拳套丟自有球、`0x40` 遙控額度並覆寫權威火力；op89 `char_id` 限定 `0..10`，`12` 隨機由伺服器解析）、`142→181` 綠惡魔時間窗內持有物噴出（col-major Fisher-Yates 重排，**不扣能力**）、`126` 未受困者接觸 `Game/Ghost` 幽靈槽 `0..7` 單向通知（不扣針、無 S→C）、`113→144` 動作重打包（`act=0` 主動道具核銷／`pre_deducted` 額度／Potion 88／Shield 91 武裝 `shield_pending`；`act=2` 進水球；`act=3` 脫困存活〔`flag=1` 自救針 86 `target=255`；`flag=0` 同 `effective_team` ≤64px〕；`act=4` 受害者死亡噴裝仲裁〔敵隊 ≤96px 或逾時，不扣能力〕→全員 `144 act=4`＋`158`；`act=8` SetPos／`act=9` +3B `sub_4470E1`；`act=10` 護盾生效、`act=11` 護盾擋下消耗；`act=12` 情侶針 94；`act=13` 受困脫困；`act=14` 造型針 95..105；`act=15` 復活幣 106〔**非自救**，須存活未受困且 `f2002==14`〕）與 `--bubble-timeout` 逾時補戳；`.i16` `raw[2]==1` 為 FFA（`effective_team(s)=s`），隊制取隊色並於 op87 換圖夾取隊數（先對變更者發 104 再發 109）；S→C 113 9B 出生點 tuple 為 `(slot, slot%nspawn, char_id, effective_team, 0, 0)`；每局重抽 `itemSeed` 重現 `CItemBoxOwner` 預分配掉寶、單快照連鎖逐波扣箱血／燒寶與 3.5s fallback 引信 `--fuse-fallback`）、依 `effective_team` 判定最後存活並延遲結算 `153`、更新 `UserProfile`（勝 `wins+1, exp+100, lucci+50*max(1,mult), grade=max(grade,1+exp//1000)`；敗 `losses+1, exp+20`）且下一批完整重建 8 槽 `93→102(佔用)→104(佔用)→103(空槽)→104(房長)→109`、離房 `78→103/104/86`、MTUDP 3B 打洞補發＋補集消除／type-1 權威綁定轉發／1B keepalive 不回 pong、`(world, channel)` 頻道隔離（獨立房號、容量、50 房目錄分頁、12 人在線分頁、同頻道聊天／密語）、op6 一次性票券核銷（缺票／重放／過期／`v23==0` 斷線）、TX 背壓（1 MiB 停讀／256 KiB 復讀／8 MiB 中止）、負載截斷與串流失步的分級處理（`drain_frames` 只把 handler 的 `PacketCodecError` 視為**單一封包**問題並丟棄該包，連線存活；框架／校驗碼失敗仍視為串流失步而斷線，兩者語意嚴格區分）、RX 上限與聊天消毒（≤160 字元，前導 `/` 先補空白再截斷）、聊天權杖桶（`CHAT_BURST=5` 次後每 `0.4s` 補一次；`op16` 會依觀眾數 N 放大成 N 個 S→C 21，故必須限流；`op20` 共用同一桶）、同時連線數上限（`MAX_SESSIONS=512`，超出即關閉新連線）、C→S 3/4/12 註冊（`NewUser_CheckId`→S→C 5、`RegisterSubmit`/`Login_RegisterAccount`→S→C 6）、C→S 70 玩家資訊（S→C 70 為固定 48 欄位模板 `0x4368BF`，兩個選用分支因特徵表指標恆為 NULL 而不序列化）、C→S 21 邀請→S→C 25、72 彩色喇叭（金色 21）、79 房長改設定→S→C 93、91/92 強制退場投票、95 準備室格點→S→C 104、97 第二聊天分頁、146/320/329/333 活動與拍賣（記錄不回應）、C→S 10 帳號可用性／踢除確認（帶 str 與空負載兩種變體皆回 S→C 5，`CLoginStage::sub_567400`）、**C→S 93 的地圖提示為權威**（`[mapGroupIdx, mapSubIdx, 0, curMapGroup, teamFlag, (crcKind[, mapAdler32])] + cookie`，經 `Attr/MapGroup` 的 `sub_4DDB1E` 解析後**在開局檢查前套用**；越界索引保留原圖並記錄，不靜默替換）、房間總數上限 `MAX_ROOMS=500`（集中在 `create_room()`，`op75`／`op81` 皆受約束，超限回 `79 code=3`）、大廳名單廣播一次性排序（每頻道只排序一次，非每接收者一次）、玩家檔案快取上限（`MAX_PROFILES=10000`，是**軟限**：溢出時先淘汰**離線**帳號的 LRU 資料列，線上者一律保留 UID／勝敗／Lucci——實測線上帳號數超過上限時，上限被允許超出而非淘汰線上資料，因為淘汰線上列等同損毀戰績；批量淘汰 `max(excess, cap//10)` 攤還成本，已驗證 20 次連線/斷線循環與 3 輪對局中雙 `transport.abort()` 後 timer、room、session、ticket 全數歸零且不累積）、**競態免疫的架構保證**（`dispatch_channel` 與 8 個 `call_later` 回呼全部 0 `await`，因此狀態更新不可被打斷，event loop 無法在半套用狀態下交錯另一個封包或 timer；所有延遲回呼一律以 `room_id` 查表而非持有 `Room`/`Session` 參照，並在 `room is None`／`started`／`round_started`／`round_ending` 不符時靜默返回；兩者各有測試以 AST 靜態檢查與執行期惰性驗證鎖定）、Stage 批次邊界延遲同步；無 `badpass`／`dup`／world 96..99／`0xDEAD` 魔術後門；含 `--self-test`、`--allow-solo`、`--auto-start`、`--map-id`、`--fuse-fallback`、`--bubble-timeout`）
> - `server/bnb_inspect.py`：封包檢視器（支援 hex / Frida log / `.pcap` / `.pcapng`，TCP 串流重組、完整緩衝 `peek_frame_length`、自動模式切換、中途重同步，S→C 4/13/16/20/78/79/80/82/85/86/112/113/125/135/137–142/144–146/149/151/153/154(`Game_DrillBoxAck`)/156/158/165–167/170/171/173/174/180/181/190/191 與 C→S 6/16/20/40/64/67/75/76(無密碼與密碼窗兩變體)/78/80/87/95/107–113/120/123(`Game_DrillBox`)/125/126/129–131/134/136–138/141–143/145/147–149 精確解碼、12×28B `pageSlot` 越界與 Lucci `(0,0)` 歸零警示、`Fx.idx` 地圖名交叉驗證、MTUDP raw 3B 打洞／type-1／1B keepalive 與 8B 中繼前綴（含 9B keepalive）辨識；PCAP／PCAPNG 支援 Ethernet（含 VLAN/QinQ）、RAW IP（依版本 nibble）、DLT 228/229、Linux SLL/SLL2、BSD NULL/LOOP，**IPv4 與 IPv6**（有界延伸標頭走訪，略過非首片分片））
> - **測試套件**：`test_bnb_codec.py`（**22/22**，含亂數輸入穩健性與 RE 常數逐值驗算）、`test_bnb_resources.py`（**12/12**）、`test_bnb_map.py`（**9/9**）、`test_bnb_inspect.py`（**10/10**）、`test_bnb_sim.py`（**19/19**）、`test_emu_server.py`（**62/62**）、`test_spec_consistency.py`（**7/7**，交叉核對本文件內的數字宣稱與 `protocol/opcodes.json`／真實資料檔），共 **141/141** 全部通過；`emu_server.py --self-test` 通過

## 可信度標記說明

本文件嚴格區分「逆向事實」與「語意推定」，避免把猜測當成協定事實：

| 標記 | 意義 |
|---|---|
| **[已驗證]** | 直接核對反編譯碼／反組譯中的 writer/reader 呼叫順序、常數與分支條件；線路格式與密碼學皆屬此類，並有 Python 對拍測試。 |
| **[符號追蹤]** | 由控制流符號執行器（`c2s_extractor2.py` / `s2c_extractor.py`）跨函式追蹤 `CSendPacket` writer 與 `CReceivedPacket` reader 所得；**欄位型別與讀寫順序精確**，但來源暫存器可能顯示為 `?`/`var(...)`。 |
| **[推定]** | 依據呼叫者類別（如 `CShopStageNew`）、UI 對話框、`csysstr` 字串鍵名或前後封包配對推斷的業務語意；未經實際封包錄製驗證。 |

---

## 目錄

1. [架構總覽與連線生命週期](#1-架構總覽與連線生命週期)
2. [TCP 線路層：封包標頭、Check Byte 與四種模式](#2-tcp-線路層封包標頭check-byte-與四種模式-已驗證)
3. [資料型別、位元組序與密碼學原語](#3-資料型別位元組序與密碼學原語-已驗證)
4. [COSmartStream 與 ssi1 資源容器](#4-cosmartstream-與-ssi1-資源容器-已驗證)
5. [UDP 子協定（MTUDP / CUDPPeerMan）](#5-udp-子協定mtudp--cudppeerman-已驗證)
6. [握手、登入與分流逐封包詳解](#6-握手登入與分流逐封包詳解-已驗證)
7. [台版地區與功能開關對封包的影響](#7-台版地區與功能開關對封包的影響-已驗證)
8. [C→S 完整封包目錄](#8-cs客戶端--伺服器完整封包目錄)
9. [S→C 完整封包目錄](#9-sc伺服器--客戶端完整封包目錄)
10. [重要複合結構深入解析](#10-重要複合結構深入解析)
11. [參考實作使用指南與驗證結果](#11-參考實作使用指南與驗證結果)
12. [已知限制、動態 Opcode 與後續建議](#12-已知限制動態-opcode-與後續建議)

---

## 1. 架構總覽與連線生命週期

### 1.1 階段（Stage）狀態機 [已驗證]

客戶端以 `CMainSystem`（全域指標 `dword_929D6C`）管理 Stage 切換。TCP 收包入口為 `CMainWnd::sub_5AF822`，分派順序如下：

1. **通用工廠 `sub_5AF34A`**：查表 `dword_975868[op]`（Connect/特殊封包）。
2. **遊戲工廠 `sub_5AF30E`**：查表 `dword_92E710[op]`。在 `.text` 中僅有兩個 `CPacketCreatorImpl` 靜態註冊：
   - **op 70**（`PUserInfoResult`，註冊於 `sub_4B9F03` → `0x92E828`）
   - **op 183**（`PTimebombServer`，註冊於 `sub_509A92` → `0x92E9EC`）
   反序列化時將 `pkt+20 = stream`、`pkt+24 = 2`（mode 2），跳過 2-byte opcode 後呼叫 `pkt.vft+12`（`PUserInfoResult::sub_4368BF` / `PTimebombServer::sub_4379BA`）。
3. **目前 Stage 的 `vft+184`（TCP OnPacket）**：各 Stage 先以 `ReadU16` 讀出 opcode（游標 +2），進入自身的比較樹／跳表；未處理的 opcode 會將 `pkt+28`（讀取游標）重置為 `0`，再逐層 fallback 至父類別（例如 `CPrepareStagePractice → CPrepareStage → CChatStage → CStage::sub_4BDBF5`）。
4. **`CStage::LABEL_14` 對話框廣播**：`CStage` 處理完（或遇到未識別 opcode）後，若對應子系統視窗存在，會再次將 `pkt+28 = 0` 並把**同一個封包從頭轉發**給五大全域對話框分派器：
   - `sub_5E3AC9`（個人資訊窗 MyPage；op 246 → `sub_5E369D`，其餘轉 `sub_484668`：ops **242, 243, 244, 245**）
   - `sub_549E03`（情侶／相關視窗：ops **198, 199, 200, 201, 202, 212, 224, 262**）
   - `sub_5447F0`（公會／彩蛋籃：op **220**）
   - `sub_46C2AD`（任務／訊息：op **34**）
   - `sub_5C279C`（個人商店／拍賣相關，台版 `Feat(22)=True`：ops **199, 257, 258, 259**）

UDP S→C 則由 `CMainWnd::sub_5AEC9B` 呼叫 Stage 的 `vft+232`：僅 `CGameStage::sub_4ECF93`（ops 0..4）、`CLoginStage::sub_565CC6`（op 2）有覆寫，其餘繼承 `CStage::sub_4B9743`（op 5）。

#### Stage ID 單一命名空間與「TCP 批次邊界」[已驗證 · 實作關鍵]

切換入口為 `sub_5AAA5C(mgr, stageId)`（寫入 `mgr+16` 待切換 ID）。主迴圈 `sub_5A9EA7 → sub_5AA3F4` 在兩次收包批次之間檢查待切換 ID，直接以 **`sub_5AEF3F(id)` 工廠**建立新 Stage、銷毀舊 Stage，並呼叫新 Stage 的 **`vft+160`（OnEnter）**；**沒有任何 ID 轉譯表**：

| Stage ID | RTTI 類別 | 進入觸發 | OnEnter 自動發送 |
|---:|---|---|---|
| 0 / 1 | `CLoginStage` 系 | 啟動／登入 | — |
| 3 | Credit | — | — |
| **10** | `CSelectServerStage` | 選頻道；**導向重連後仍停留於 stage 10（`*(this+5163)==2`）** | `sub_56DBA5` → **C→S 40**（`u8 0`，地圖解鎖請求） |
| **11** | `CLobbyStage` | **S→C 13**（`u8`）經 `vtbl+192` → `sub_56A9DA` → `sub_4B96B1` | `sub_4C99DC` → **C→S 64(0) + 80(0) + [296/301]** |
| **12** | `CPrepareStage` | S→C 79(code=0) / 80(code=0) / 81(code=0) / 153(kind≠3) | — |
| **13** | `CGameStage` | S→C 113（`sub_4D9F8A` 通過地圖名與出生點門檻後） | 載圖中；收到 **S→C 182** 後回 **C→S 145(1)** |
| **14** | `CShopStageNew` | 商店（非大廳！） | — |
| 16 | （`sub_4B96E5`） | S→C 17 | — |
| 17 | `CChattingStage` | 聊天室 | — |
| 19 | 結算畫面 | S→C 153（`resultKind==3`） | 確認時送 C→S 78 |

> **三個最容易踩死的陷阱**：
> 1. **整個 TCP 讀取批次都在「進入該批次時的 Stage」內分派完畢**。若伺服器把「觸發切 Stage 的封包」與「新 Stage 才能吃的封包」塞進同一次 `recv()` 可讀到的資料中（例如 `79 + 93 + 102 + 104`、`113 + 182`、`153 + 93`），後面的封包會被**舊 Stage 丟棄或以錯誤語意解析**。切 Stage 封包發出後，必須等客戶端下一次上行（如背景心跳 **C→S 14**）或一個 event-loop turn／短延遲後，再發送新 Stage 的狀態包（`emu_server.py` 的**可靠** flush 點是客戶端下一顆 **C→S 14 心跳**——RE 已確認該 timer 在主迴圈 `nextStage` 套用之後才觸發，是安全點；`prepare_sync_delay=0.25s` 只是**完全不送心跳的客戶端**的 fallback，刻意不共用 `load_request_delay`（後者是載圖 fallback，測試會縮到 0.04s，共用會讓 `153` 與 `93/102/104` 撞回同一批次）。斷線 `end_round` 路徑同樣受此保護：先發 `157` 幽靈槽，再延後 `153` 的 prepare 鏡像）。
> 2. **`j[1998]`（`j + 7992`）不是 Stage ID**：`CStage::sub_4BB82A`（S→C 16）結尾的 `j[1998] = 14` 設定的是**大廳策略（Lobby Strategy）**（14 = 一般大廳 `CNormalLobbyStrategy`）。S→C 16 **不會切換 Stage**；必須緊接發送 **S→C 13（`u8 tabFlags`）** 才會切到 **stage 11 `CLobbyStage`**。
> 3. **stage 10 不認識大廳房間目錄**：`CStage::sub_4BDBF5` 沒有 op 82 handler，stage 10 收到 78/82/85/86 會直接丟棄。因此回應 stage 10 的 **C→S 40** 時只送 `50 + 20`（stage 10 尚無聊天窗，歡迎公告 `21` 延至 stage 11 OnEnter 的 `C→S 64/80/301`）；房間目錄 `82` 必須等 stage 11 的 **C→S 64** 才發送。

### 1.2 連線拓撲 [已驗證 + 推定]

```
[NewPatcher / 網頁登入取得 GI= Token]
        │
        ▼ TCP 連線（Login Server）
┌─────────────────┐   Stage A (S→C Connect 封包: newKeyA)
│  CLoginStage    │ ◄──────────────────────────────────────
│  (0x569420)     │   Stage B: C→S 0 (4×u32 版本) → S→C 189,2,1,53
└─────────────────┘   C→S 31 (帳號清單) / C→S 11 (GI Token 驗證)
        │             S→C 4 (code=0 + 帳號/UID(v18)/v23(≠0)/暱稱 + 台版 Feat(9) 尾段)
        ▼             S→C 10 (channel2 頻道表 SmartStream) + S→C 12 (u16 頻道狀態陣列)
┌─────────────────┐   C→S 9 (本地 channel2 Adler32) → S→C 76 (hashEcho + 頻道表) + S→C 12
│ CSelectServer   │   C→S 5 (u8 world, u32 ch) 選擇頻道 → S→C 7 (code, [world, ch, ipLE, port])
│  (0x56D2FB)     │   收到 S→C 7 成功後：sub_5AA9A8 斷開目前 socket → sub_5D828F 設定目標
└─────────────────┘   → sub_5AC031 → sub_5D8ED4 連線至頻道伺服器 (IP, Port)
        │
        ▼ TCP 重連（Channel / Game Server）
┌─────────────────┐   Stage A 重做一次（S→C Connect m0 配發新 keyA），【不做 Stage B】
│ CSelectServer   │   OnEnter 即送 C→S 40 (u8 0) → S→C 50 (地圖解鎖) + 20 (排行)，不送 21
│  (stage 10,     │   C→S 6 (帳號 + v18 UID + v23 轉移驗證) → S→C 16 (Lobby_EnterInfo, 不切 Stage)
│  *(this+5163)=2)│   接著 S→C 13 (u8 tabFlags) → vtbl+192 (sub_56A9DA) → 切換 stage=11
└─────────────────┘   版本不符送 C→S 276/278/281 → S→C 193/200/210（僅 smartstream）
        │
        ▼
┌─────────────────┐   CLobbyStage (11): OnEnter 送 C→S 64(0)+80(0)+[301] → S→C 82×N + 78 + 21 (歡迎)
│ CLobbyStage     │   建房 CCreateDlg 75 (或 81) → S→C 79 (切 12)；進房 76/67 → S→C 80 (切 12)
│ CSessionStage   │ ──► CPrepareStage (12): 下一批才送 S→C 93 (房名) + 102 (成員) + 104 (槽位旗標)
│  CChatStage     │ ──► CGameStage (13): S→C 113 切 13；下一批才送 S→C 182 → C→S 145 → S→C 135
└─────────────────┘   全程背景心跳：C→S 14 (u32 timeGetTime [, u32 counter])；S→C 9 → C→S 8
```

---

## 2. TCP 線路層：封包標頭、Check Byte 與四種模式 [已驗證]

> 對應客戶端函式：`CClientSocket::ctor (0x5789C0)`、`CPacketSocket::sub_699A30 / 699A50 / 699A70 / 699A90 / 699AB0`、`sub_699F40 → sub_695E20`（Normal 組包）、`sub_699E70 → sub_6969F0`（Connect 組包）、`sub_699C50 → sub_6965C0 + sub_6963B0`（Normal 解包）、`sub_699D60 → sub_697150 + sub_696F60`（Connect 解包）。

### 2.1 Socket 初始參數

`CClientSocket` 建構時呼叫：
- `CPacketSocket::sub_699A30(this, 0x66, 0xC0, 0xE7)` → `k0 = 0x66`（`+40`）、`k1 = 0xC0`（`+44`）、`k2 = 0xE7`（`+48`）
- `CPacketSocket::sub_699A50(this, 40, 40, 3, 3)` → `ctrR = 40`（`+52`）、`ctrS = 40`（`+56`）、`stepR = 3`（`+60`）、`stepS = 3`（`+64`）
- `keyA = 0`（`+36`），`synced = 0`（`+120`，用戶端尚未從伺服器第一包學到 `keyA`）
- 接收緩衝上限 `0x1FFFE`（131,070 bytes），發送緩衝 `0xC000`（49,152 bytes）
- **TX 與 RX 模式互相獨立**：
  - **接收（RX）模式**存在 `CPacketSocket+0x20`，由 `sub_6999F0`（vft `+28`）設定，**初始為 Mode 0**；收到 Stage A（`sub_5D86DD`）後設為 **Mode 3**，S→C op 2（`sub_5A1E40` 內）再次確認設為 **Mode 3**。
  - **發送（TX）模式**存在每個 `CSendPacket` 物件的 `+0x1C`，由建構函式 `0x695D70` 預設為 **Mode 2**。因此進入遊戲階段後，真實客戶端是 **C→S 用 Mode 2、S→C 用 Mode 3**！

### 2.2 Check Byte（`buf[0]`）與 `keyA` 同步狀態機

所有 TCP 封包的第 0 個 byte 為 **Check Byte**，不參與長度計算，也不被滾動 XOR 加密：

- **客戶端發送（C→S，`sub_699A90`）**：
  ```
  chk_send = ((keyA + k2) ^ (k1 + ctrS)) & 0xFF    ; 當 ctrS != 0（預設從 40 開始，恆成立）
           =  k1 & 0xFF                            ; 僅當 ctrS == 0
  ```
  **首包 golden value**：`keyA=0, k1=0xC0, k2=0xE7, ctrS=40(0x28)` → `(0xE7) ^ (0xE8) = 0x0F`。
- **客戶端接收（S→C，`sub_699AB0` + `sub_699A70`）**：
  - 若 `synced == 0`（連線後收到的第一個 S→C 封包）：**不檢查錯誤**，直接反推 `keyA` 並設 `synced = 1`：
    ```
    keyA = ((chk ^ ((k0 + ctrR) & 0xFF)) - k2) & 0xFF
    ```
  - 若 `synced != 0`：驗證 `chk == ((keyA + k2) ^ (k0 + ctrR)) & 0xFF`（`ctrR == 0` 時預期值為 `k0`），不符則回傳錯誤碼 6。
- **計數器推進**：每**成功組裝／成功解析並驗證**一個完整封包後，對應方向的計數器 `ctr += 3`（32-bit 整數遞增；Check Byte 計算只取低 8 bit，但**滾動 XOR 與 CRC 使用完整 32-bit `ctr`**）。
- **伺服器視角**：與未修改客戶端對接時，伺服器發送（S→C）須使用客戶端接收公式 `((keyA+k2) ^ (k0+ctrSrvS)) & 0xFF`；伺服器接收（C→S）須驗證 `((keyA+k2) ^ (k1+ctrSrvR)) & 0xFF`。伺服器在送第一包前自行選定 `keyA`，並設為已同步。
- 當收到長度超過 `recvMax`（`0x1FFFE`）或 check byte 不符時，`CClientSocket::sub_578A59/578A8C` 會以錯誤碼 `3, 5, 6, 7` 回報。Stage A（`sub_5D86DD`）讀出 `newKeyA` 後會呼叫 `sub_699A10`（vft `+32`）設定 `keyA = newKeyA & 0xFF` 並標記 `synced = 1`，同時將 RX 模式切換為 **Mode 3**。
- **中途重同步（Mid-stream Resync）**：因 `step = 3` 且 `3 × 171 ≡ 1 (mod 256)`，若已知 `keyA` 與模式（1/2/3），可枚舉 `ctr ∈ {40 + 3k}`（利用模逆 `171` 由 check byte 在 O(1) 過濾至每 256 個僅 1 個候選）並驗證滾動 XOR 後的 CRC 找回計數器。Mode 0 無 CRC，無法可靠重同步。`server/bnb_inspect.py --resync` 已實作。

### 2.3 Normal 封包（`CSendPacket`，2-byte Big-Endian opcode）

| Offset | Mode 0（純 BE） | Mode 1（XOR + CRC32） | Mode 2（XOR + CRC8，**C→S 遊戲預設**） | Mode 3（XOR + CRC8 + 32-bit 長度，**S→C 遊戲預設**） |
|---:|---|---|---|---|
| `0` | `chk` (1B) | `chk` (1B) | `chk` (1B) | `chk` (1B) |
| `1` | `gap` (1B，保留/未用) | `gap` (1B) | `gap` (1B) | `gap` (1B) |
| `2..` | `BE16(bodyLen)` @2 | `BE16(bodyLen ^ 0xA569)` @2 | `BE16(bodyLen ^ 0xA569)` @2 | `BE32(bodyLen ^ 0x96CA5395)` @2 |
| Body 起點 | `@4` | `@4` | `@4` | `@6` |
| Body 內容（純量階段） | `BE16(op)` + plain BE 欄位（`ctr!=0` 時 op 經置換表） | `BE16(op ^ 0xA569)` + 純量 XOR 欄位 | `BE16(op ^ 0xA569)` + 純量 XOR 欄位 | `BE16(op ^ 0xA569)` + 純量 XOR 欄位 |
| Body 線路加密 | 無 | `RollingXorEnc(body, ctr)` | `RollingXorEnc(body, ctr)` | `RollingXorEnc(body, ctr)` |
| Trailer | 無 | **`BE32(crc32_bnb(ctr, body))`**（**純 BE32，不 XOR**，`sub_669030`） | `u8 crc8_bnb(ctr & 0xFF, body)` | `u8 crc8_bnb(ctr & 0xFF, body)` |
| 總長度 `N` | `4 + bodyLen` | `8 + bodyLen` | `5 + bodyLen` | `7 + bodyLen` |
| 最小合法長度 | `6`（含 2B op） | `10` | `7` | `9` |

> **極重要：Opcode 也先做純量 XOR，再參與滾動 XOR 與 CRC** [已驗證]
> 發送端 `CSendPacket::sub_695650` 寫入 opcode 時呼叫的是虛擬槽 `vft+68`（`at_u16(0, op)`）；接收端 `sub_697510` 亦經 `sub_6693C0`（`BE16 ^ 0xA569`）還原。因此在 Mode 1/2 中，**body 的前 2 bytes 是 `op ^ 0xA569` 而非原始 `op`**，CRC 亦涵蓋此已 XOR 的 opcode。Connect 封包同理為 `u8 op ^ 0x5A`。若只對欄位做純量 XOR 而漏掉 opcode，自寫的編解碼器彼此對拍會通過，但**真實客戶端會解出錯誤 opcode（差 `0xA569`）**。
>
> **其他重要提醒**：
> 1. Mode 1 尾端 CRC-32 由 `sub_669030` 寫入，是**純 Big-Endian u32**（不要套用 `^0x96CA5395`）。
> 2. **Mode 3 的基本型別（含 opcode、u8/u16/u32/u64）與 raw block 一樣做純量 XOR**，與 Mode 2 完全相同；兩者**唯一差別是長度欄寬度**（Mode 3 為 32-bit `^0x96CA5395`，`sub_669250`）、**body 起點 `@6`** 與 **總長度 `7 + bodyLen`**。Body 仍做滾動 XOR、尾端仍為 CRC-8。
>
>    RE 依據：每個型別的寫入器／讀取器都走同一個三分支（`v6 = mode; if (v6 != 0) { if ((unsigned)(v6-1) <= 2) <XOR 版>; else <純版>; } else <純版>;`），故 **mode 1/2/3 一律走 XOR 版，只有 mode 0 是純版**。
>
>    | 型別 | 寫入器 | 讀取器 |
>    |---|---|---|
>    | u8 | `sub_695FE0` | `sub_6974B0` |
>    | u16 | `sub_696070` | `sub_6966B0` |
>    | u32 | `sub_696100` | `sub_6966F0` |
>    | u64 | `sub_696190` | `sub_6967D0` |
>    | raw block | `sub_696210` → `sub_6692F0`（4/2/1 分塊） | `sub_696770` → `sub_669490`（4/2/1 分塊） |
>    | connect op（u8） | `sub_6969C0` / `sub_6969F0` | `sub_6963B0` |
>
>    框架層交叉印證：`sub_695E20` 的 `case 2` 用 `sub_669230`（`^0xA569`）寫 u16 長度、`case 3` 用 `sub_669250`（`^0x96CA5395`）寫 u32 長度，兩者對 body 用的是**同一個** `sub_695B00` 滾動密碼。若 mode 3 欄位真的不做純量 XOR，同一條讀取路徑就會與 mode 2 產生不相容的 body。
>
>    > 本節先前版本誤記為「Mode 3 不做純量 XOR（同 Mode 0）」，與同節「Opcode 也先做純量 XOR」自相矛盾；已依上表 RE 證據更正。
> 3. Mode 0/1/2 長度欄為 16-bit（`bodyLen ≤ 65,535`）；Mode 3 為 32-bit（上限 `0x1FFFE`）。例如壓縮後的 `csysstr` Stage B 封包 body 長達 **82,473 B**，**只能用 Mode 3 傳送**，用 Mode 2 會溢出。

> **純量 XOR 常數的 RE 出處（逐值核對，勿憑記憶轉寫）**：五個常數各自獨立，**不是彼此的嵌套或延伸**（`XOR_U16` 的低位是 `0x69`，與 `XOR_U8=0x5A` 無關；`XOR_U32` 的低 16 位是 `0x5395`，也非 `XOR_U16`）。
>
> | 常數 | 值 | 寫入端 | 讀取端 |
> |---|---:|---|---|
> | `XOR_U8` | `0x5A` | `sub_669220` `*a1 = a2 ^ 0x5A` | `sub_6693B0` `return *a1 ^ 0x5A` |
> | `XOR_U16` | `0xA569` | `sub_669230` `*a1 = (a2 ^ 0xA569) >> 8`，`a1[1] = a2 ^ 0x69` | `sub_6693C0` |
> | `XOR_U32` | `0x96CA5395` | `sub_669250` `*a1 = (a2 ^ 0x96CA5395) >> 24` | — |
> | `XOR_U64` | `0x71B18589` | `sub_669280`：僅 bytes 4..7 做 XOR，低半部原樣通過 | — |
> | `ROLL_INIT_XOR` | `0x53351D9C` | `sub_695B00` `v7 = a4 ^ 0x53351D9C` | `sub_695BA0` |
> | `ROLL_STEP` | `1674226915`（`0x63CAACE3`） | `sub_695B00` `v7 -= 1674226915`（**RE 以十進位書寫**） | `sub_695BA0` |
>
> `ROLL_STEP` 曾在本專案被誤轉寫為 `0x63C72463`（`1673995363`，差 231552）。該錯誤之所以存活，是因為**所有既有 golden 向量都只加密 1 個 word**——此時只有 `ROLL_INIT_XOR` 參與，`ROLL_STEP` 完全不作用；8 位元組以上的 payload 才會自第 4 位元組起偏離真實客戶端。驗證方式：以 RE 算術獨立重算整個轉換（不呼叫實作），並用 16/20 位元組向量比對。

**Golden Frame（初始 C→S Normal Mode 2，`ctr=40`，`keyA=0`，`chk=0x0F`）**：
- op **14** + `u32(12345)`（8B 負載，截斷心跳）：`0f 00 a56f 117aa399c6cb 04`（共 11B）
  - `len = 6 ^ 0xA569 = 0xA56F`；純量階段 body = `a567 96ca63ac`（`14^0xA569 = 0xA567`，`12345^0x96CA5395 = 0x96CA63AC`）
  - 滾動 XOR（`seed=40`）後 = `11 7a a3 99 c6 cb`；CRC-8（poly `0x07`, init `40`）= `0x04`
- op **14** + `u32(12345)` + `u32(7)`（完整心跳）：`0f 00 a563 117aa39997326def30 3eb4`（共 15B）

### 2.4 Connect 封包（`CSendPacketConnect`，1-byte opcode，無 gap byte）

用於連線初始階段（如 **Stage A S→C op 0**）。注意：**`CSendPacketBase`（`sub_57B628` / `sub_57B68E`）仍是 Normal u16-opcode 封包**，不是 Connect 封包；登入階段的 C→S op 0/2/6/9/11/31 全部使用 Normal（u16 opcode）：

| 項目 | Mode 0 | Mode 1 | Mode 2 | Mode 3 |
|---|---|---|---|---|
| `buf[0]` | `chk` | `chk` | `chk` | `chk` |
| 長度欄位置 | `BE16(bodyLen)` @1 | `BE16(bodyLen ^ 0xA569)` @1 | `BE16(bodyLen ^ 0xA569)` @1 | `BE32(bodyLen ^ 0x96CA5395)` @1 |
| Body 起點 | `@3` | `@3` | `@3` | `@5` |
| Trailer | 無 | `BE32(crc32_bnb(ctr, body))` | `u8 crc8_bnb(ctr, body)` | `u8 crc8_bnb(ctr, body)` |
| 總長度 `N` | `3 + bodyLen` | `7 + bodyLen` | `4 + bodyLen` | `6 + bodyLen` |

### 2.5 Mode 0 的 Opcode 置換表（`byte_923D10` / `byte_924D10`）

在 Mode 0 且 `ctr != 0` 時，客戶端會對 opcode 的每個 byte 做 `sub_69A0E0(keyA, b) = byte_923D10[256*keyA + b]`（發送）與 `sub_69A100(keyA, b) = byte_924D10[256*keyA + b]`（接收）。
對 `.text` 全段做 xref 掃描，**這兩個 4KB BSS 表在 `CA.exe` 內沒有任何寫入點**（全為 0），且遊戲 TCP 預設使用 Mode 2（UDP 內層雖為 Mode 0，但不經 `CPacketSocket` 標頭轉換器）。因此一般實作不需建表；若未來由外部 DLL 填入置換表，可在 `SocketCipherState.op_enc_table / op_dec_table` 掛入。

---

## 3. 資料型別、位元組序與密碼學原語 [已驗證]

### 3.1 純量編碼（依封包 Mode 決定是否 XOR）

`uses_scalar_xor = (mode in (1, 2))`。所有多byte整數在線路上皆為 **Big-Endian**：

| 型別 | Mode 0 / 3 | Mode 1 / 2 |
|---|---|---|
| **Normal opcode**（`u16`） | `BE16(op)` | `BE16(op ^ 0xA569)` |
| **Connect opcode**（`u8`） | `op` | `op ^ 0x5A` |
| `u8` | `v` | `v ^ 0x5A` |
| `u16` / `i16` | `BE16(v)` | `BE16(v ^ 0xA569)` |
| `u32` / `i32` | `BE32(v)` | `BE32(v ^ 0x96CA5395)` |
| `u64` | `BE64(v)` | `BE64(v ^ 0x71B18589)` |

### 3.2 Raw Block（`w_raw` / `sub_695710` ↔ `sub_697640`）

以**主機 Little-Endian 記憶體區塊**為單位轉換（x86 客戶端直接寫結構體／byte 陣列）：
- **Mode 0 / 3**：原樣複製 bytes。
- **Mode 1 / 2**：
  - 每 4 bytes 一組：視為 LE u32 `w`，輸出 `BE32(w ^ 0x96CA5395)`（等效於將該 4 bytes **反序**後逐byte XOR `95 53 CA 96`）。
  - 剩餘 2 bytes：視為 LE u16 `h`，輸出 `BE16(h ^ 0xA569)`。
  - 剩餘 1 byte：`b ^ 0x5A`。
- **解碼**並非對合函數（involution）：必須將線路上的 BE32 讀出、XOR 後以 **LE32** 寫回主機記憶體（`server/bnb_codec.py: decode_raw_block` 已正確實作並有測試）。

### 3.3 滾動 XOR 加密器（`sub_695B00` 加密 / `sub_695BA0` 解密）

用於：
1. TCP Mode 1/2/3 的整個 Body（含 opcode 與所有已做純量 XOR 的欄位位元組），**seed = 當前封包的 `ctrS` / `ctrR`**（初值 40，每包 +3）。
2. `EncString` 加密字串內容，seed = 呼叫者指定常數（如 `0x11223344`、`0x44332211`、`0xAABBCCDD`）。

將輸入切為 `n = len >> 2` 個 **Little-Endian u32** 與 `tail = len & 3` 個尾端 byte：

```text
s = (seed ^ 0x53351D9C) & 0xFFFFFFFF
若 n >= 1:
    c[0] = p[0] ^ s
    對 i = 1 .. n-1:
        s = (s - 1674226915) & 0xFFFFFFFF       ; 0x63CAACE3 (RE spells it in decimal)
        c[i] = p[i] ^ p[i-1] ^ s
    last = p[n-1]                                ; 注意：取「明文」最後一個 LE u32！
否則 (n == 0):
    last = seed ^ 0x53351D9C
對 j = 0 .. tail-1:
    c[4n + j] = p[4n + j] ^ ((last >> (8*j)) & 0xFF)
```

解密時：`p[0] = c[0] ^ s`；`p[i] = c[i] ^ p[i-1] ^ s`；尾端 byte 同樣使用**解密後的明文** `p[n-1]` 的 LE bytes 做 XOR（`sub_695BA0` 中 `v11 = a2[v4-1]`，`a2` 為明文輸出緩衝）。

### 3.4 校验和演算法總表

| 名稱 | 函式位址 | 多項式 / 參數 | 初始值 | 反射 / 最終 XOR | 計算範圍 | 線路輸出 |
|---|---|---|---|---|---|---|
| **BnB CRC-32** | `sub_668E80` | `0x04C11DB7`（MSB-first，同 CRC-32/MPEG-2 表） | `seed = ctr`（完整 32-bit） | 無反射、無最終 XOR | **滾動 XOR 之前（已完成純量 XOR）的 Body**（含已 XOR opcode） | Mode 1 尾端 **純 BE32** |
| **BnB CRC-8** | `sub_668F90` | `0x07`（MSB-first，`crc = tbl[crc ^ b]`） | `seed & 0xFF`（TCP 為 `ctr & 0xFF`；UDP 為 `0`） | 無反射、無最終 XOR | TCP：**滾動 XOR 之前（已完成純量 XOR）的 Body**；UDP：`len` byte + payload | Mode 2/3 尾端 1B；UDP 尾端 1B |
| **Adler-32** | `sub_658610` | `mod 65521 (0xFFF1)`，每 5552 bytes 取模 | 由呼叫者給定（`ssi1` 用 **`0`**；空指標回傳 `1`） | 標準 Adler-32 | `ssi1`：整個 `COSmartStream` 緩衝（自 `0x18` 起） | `ssi1+4` 處 **LE u32** |

- Golden 檢查值：`crc32_bnb(0xFFFFFFFF, b"123456789") == 0x0376E6E7`；`crc8_bnb(0, b"123456789") == 0xF4`。
- UDP 接收端檢查整段 `crc8_bnb(0, [len] + payload + [crc]) == 0` 即為合法。

### 3.5 字串型別（台版一律 CP950 / Big5，無結尾 `NUL`）

| 寫法 | 線路格式 | 說明 |
|---|---|---|
| `str`（`w_str` / `sub_6956C0` ↔ `sub_698270/698290`） | `u16 len`（依 Mode 純量 XOR） + `raw_block(bytes, mode)` | 長度為 byte 數（Big5 中文字佔 2 bytes） |
| `cpstr`（`sub_698000/698330/698350`） | 同上，但讀出後依 `cp` 參數轉碼（如 UTF-16 內部字串） | 用於跨語系／Unicode 視窗字串 |
| `encstr`（`sub_6956E0` ↔ `sub_697EF0/698160`） | `u16 len`（依 Mode 純量 XOR） + `rolling_xor_encrypt(rawBytes, seed)` | **不做 raw_block XOR**；直接對原始 CP950 bytes 做滾動 XOR |

---

## 4. COSmartStream 與 `ssi1` 資源容器 [已驗證]

### 4.1 內層 COSmartStream（`sub_6985C0` / `sub_6984C0` / `sub_6991E0`）

```text
[0x18]                       ; 1B magic（十進位 24）
[u32 LE bodyLen]             ; 4B，等於 1 + 後續區段長度；總內層長度 innerLen = 5 + bodyLen
[flag: u8]
  flag == 0x00: [payload(bodyLen - 1 bytes)]                 ; 未壓縮（rawLen == 0 或壓縮不划算）
  flag == 0x01: [u32 LE rawLen][zlib 壓縮流 (level 9)]       ; 僅當 rawLen != 0 且 compLen + 4 < rawLen
```

### 4.2 封包內嵌寫法（`w_ss` ↔ `sub_697660 → sub_6967D0 / sub_6966F0`）

- **Mode 0**：直接寫入內層 `[0x18 ...]`（共 `innerLen` bytes）。
- **Mode 1 / 2 / 3**：先寫入 **`BE32(innerLen ^ 0x96CA5395)`**（注意：**Mode 3 此外層長度也會 XOR**，這是 `sub_6966F0` 與一般 `w_u32` 不同之處），後接 `innerLen` bytes 的內層 `[0x18 ...]`。

### 4.3 本地 `ssi1` 檔案格式（`stringtable.ini`、`csysstr.ssd`、`fxstock.ini`、`packagemap.ini`、`esfn.ssd`、`filterstr.ssd`）

```text
"ssi1" (4B ASCII) + [u32 LE adler32_bnb(seed=0, smartstream_bytes)] + [COSmartStream 內層緩衝]
```

解壓後的 `COSmartStream` 負載使用 **`CISmartStream` Little-Endian 原語**（`sub_6995D0` = u8；`sub_6995F0` = LE u16；`sub_699610` = LE u32；`sub_6997B0` = `u32 LE len` + bytes，讀入 `std::string` 時以第一個 `NUL` 截斷）。`server/bnb_resources.py` 提供雙向讀寫器。版本是編碼 body 的 hash，而非解碼 payload；不同壓縮器或客戶端重寫快取可產生不同值，見資產層 §4.2。各資源結構如下：

| 資源 | 磁碟檔 | 解壓後 LE 結構 | 本 build 數量 / 大小 | 本地編碼 body 版本 `adler32_bnb(0, body)` |
|---|---|---|---|---|
| `csysstr` | `csysstr.ssd`（82,481 B） | `u16 n` × `{ str key, str val }` | **5,335** 筆；226,599 B（壓縮後內層 **82,473 B**） | `0xE734D04F` |
| `stringtable` | `stringtable.ini`（3,961 B） | `u16 n` × `{ u32 id, str text }` | **114** 筆；9,801 B | `0x6683B836` |
| `filterstr` | `filterstr.ssd`（173 B） | `u16 n` × `{ u8 flag, str word, str replacement }` | **30** 筆；410 B | `0x000E496D` |
| `multisvr` | 由 S→C op 1 下發（無本地 `.ssd`） | `u8 nGrp` × `{ str grpName, str desc, u32 val }; u16 nSvr` × `{ u32 ipLE, u16 port, u8 flag }; u8 defaultGrp` | 依伺服器組態（`emu_server.py` 預設 1 群組 / 1 伺服器） | 對傳送的 SmartStream 編碼 body 計算 Adler-32 |
| `fxdynimginfo` | `fxdynimginfo.ssd`（**本 build 不存在**） | 動態圖片資源表 | 無 → S→C 189 送 `hasUpdate=0` | `0`（本地版本 `[dword_92AAF8+8] = 0`） |
| `esfn`（彩蛋籃相關資源） | `esfn.ssd`（39 B） | 開頭 `u8 1` + `u32 len=8` + `"Basket00"`；後續 12 B 的結構未確認（見資產層記錄 §8.1） | 25 B | `0x491E0722` |

- **`csysstr`**：`CStringMan::sub_5CFE6C` 讀入後經 `sub_6682F0` 正規化鍵名（原始鍵首字元常帶分類前綴如 `?`、`2`、`!`）。已完整匯出至 `protocol/csysstr.json`。
- **`stringtable`**：在 S→C 16 比對版本不符時，客戶端發送 **C→S 278** 空封包向伺服器索取新版（**S→C 200**，直接為 `smartstream`，無 `hasUpdate`；詳見 §7.3）。
- **`multisvr` IP 位元組序陷阱**：`u32 ipLE` 在 `CISmartStream` 中以 LE 讀入，例如 `127.0.0.1` 在 payload 中的 4 bytes 為 **`7F 00 00 01`**（對應整數 `0x0100007F`），後接 `port = 8510 (0x213E)` LE bytes `3E 21`、`flag = 08`。

---

## 5. UDP 子協定（MTUDP / CUDPPeerMan） [已驗證]

### 5.1 Port 配置
- 客戶端本機綁定（`sub_692A60`）：**`9200 + rand() % 799`**（即 9200..9998）。
- 伺服器 UDP Port = **該頻道 TCP Port + 1**（`sub_5A2042 → sub_5B206F`）。

### 5.2 Datagram 封框（`sub_693100` 發送 / MTUDP 接收迴圈 L456630）

一個 UDP datagram 可串接多個 frame，每個 frame 為：

```text
[len: u8 = payloadLen + 1] [payload (0..254 bytes)] [crc: u8 = crc8_bnb(0, [len] + payload)]
```

- 單一 frame 線路總長 = `payloadLen + 2` bytes（`len` 最大值 `0xFF`，即 payload ≤ 254B）。
- 若 payload 超過 254B，`sub_693100` 印出 `"Request to send too long udp packet"` 並回傳錯誤碼 2。

### 5.3 CUDPPeerMan 前綴、伺服器中繼 8B 前綴協商（149/147/125）與內層遊戲封包

進入 `CUDPPeerManBase`（`sub_5EC943` 接收、`sub_5ECA87` 廣播、`sub_5ECB1E` 單播）的 raw payload **沒有統一的 2-byte 前綴**，長度依首 byte `type` 而定：

| `type` | 線上格式（raw inner） | 發送端 / 接收端行為 |
|---:|---|---|
| `0` | **`00 flag targetSlot`**（**3 bytes**；`flag ∈ {0,1}`） | 發送端：`CUDPPeerClient::sub_5EC195`（flag=0）／`sub_5EC1FF`（flag=1），第 3 byte 為 `*(this+124)`＝**目標 peer 槽位**（閒置／未連通時每 >500ms 重送）。**注意 byte 1 是 flag，不是 senderSlot！**接收端 `sub_5EC943` 只讀 byte 1 嘗試對應 peer，故真正綁定槽位必須靠 type 1。 |
| `1` | **`01 senderSlot` + `BE16(opcode)` + Mode 0 欄位** | 發送端：`sub_5ECB1E` 寫 `[1, *(peerMan+1900)=localSlot]`。接收端：`sub_5EC595` 驗證來源後剝除前 2 bytes，交給 `sub_5AA5BF` → Stage `vft+232`。**這是伺服器據以權威綁定 `(endpoint → senderSlot)` 的唯一可靠依據。** |
| `4` | **`04`**（**1 byte** keepalive） | 接收端：`sub_5EC943`（`v6-1 == 3`）呼叫 `vtbl+36` → `CUDPPeerManBase::sub_5ECA51`，**僅執行 `*(this+476) = timeGetTime()` 就返回，完全不回送 pong！**（伺服器同樣只需刷新存活時間，**不可回 pong**，以免客戶端再次觸發無意義處理。） |

**伺服器中繼回退 8B 前綴（`CUDPPeer::sub_5EC374`）**：台版客戶端**沒有把 UDP 遊戲包封進 TCP 的隧道信封**（對 `0x5ECA62` 反組譯確認 TCP 路徑只送原始 UDP payload 給對等端）。當 P2P 打洞失敗或對等 UDP 中斷時，回退機制是「**TCP 控制封包協商（149/147/125） → 改發帶 8B 前綴的 UDP 中繼副本**」。當 `*(peer+76) != 0` 且已設定 `relayIp`（`peerMan+1884 != 0`）時，客戶端會向 `(*(peer+64), *(peer+68))`＝`(relayIp, relayPort)` 發送前置 8 bytes 的 UDP 副本（兩個 u32 由 `sub_669030` 寫為 **Big-Endian**）：

```text
[my_uid: u32 BE] [peer_uid: u32 BE] [raw inner...]
```

伺服器收到後**必須剝除這 8 bytes**，把後面的 **raw inner** 重新以 `sub_693D70` 封框（CRC-8）轉交給 `peer_uid`——因為接收端 `sub_5EC943` 只認得以 `0 / 1 / 4` 開頭的 raw inner。

**中繼協商狀態機（`CUDPPeerMan::sub_57BEF6` / `sub_5ECBF0`）**：

| 觸發 | 客戶端本地動作 | 發出的 TCP 封包 | 伺服器應補齊的有向中繼邊 |
|---|---|---|---|
| 打洞狀態 2 逾時（`HIWORD==0`） | **已**呼叫 `sub_5ECBF0(peerSlot)`（自己 → peer 已開） | **C→S 149**：`u8 peerSlot` | 僅需向 `peerSlot` 發 **S→C 125：`u8 senderSlot`**（補齊 peer → 自己） |
| 收包狀態 3 逾 `1000×udpMode` ms（`HIWORD==1`） | **未**呼叫 `sub_5ECBF0` | **C→S 147**：`u8 peerSlot, u32 elapsedMs, u8 udpMode` | 向回報者發 **125(peerSlot)**、向對端發 **125(senderSlot)**（雙向都補） |
| 收到 **S→C 125**（僅 stage 13 `CGameStage::sub_4F672F` 處理） | `sub_5ECBF0(time, peerSlot)`：若 `relayIp!=0`，設 `CUDPPeer+76 = 1` | —（無 TCP 回應） | — |

`emu_server.py` 以 `Room.relay_links: set[(from_slot, to_slot)]` 記錄已啟用的有向邊，重複的 147/149 自動去重（不會重發 125），在 `send_round_start`／`end_round` 清空，玩家中途離房時剪除相關邊；無效的 `peerSlot`（自己、空槽）直接忽略。

- `my_uid` 與 `sub_5D92B6` 同源（**S→C op 4 的 `v18` UID**）；`peer_uid` 為目標槽位 UID（`j[141+slot]`），`0` 表示廣播給全房其他成員。
- **前綴判別與防冒充（已修復 raw 誤判）**：raw type-1 遊戲包的第 9 byte（payload 內）也可能恰好為 `0/1/4`，不能單憑 `fr[8]` 剝前綴。`emu_server.py` 僅在 `cand_uid` **等於已綁定端點的 UID**（或同 IP 在局成員的 UID）時才剝除 8B 前綴；若已綁定端點卻填同房**其他人**的 UID（同 NAT 冒充），整包丟棄；`peer_uid` 若非 `0` 且非同房其他成員（含指向自己），同樣丟棄且不污染 `last_punch`。帶 8B 前綴的 keepalive 總長為 **9 bytes**（`8 + 1`），與 type-0 打洞（≥11B）一併支援。
- **離線檢視器啟發式**：`bnb_inspect.py` 無房間狀態，僅在帶前綴解碼恰好耗盡而直連解碼不成立（或首 byte 非 `0/1/4`、或 `len==9 && fr[8]==4`）時剝除 8B 前綴。
- **候選位址白名單**：`sub_5EC595` 只接受來自 S→C 135 各 peer 3 組候選 `(ip, port)` 的 UDP 封包；因此 S→C 135 的每個佔用槽位都應填入 `(serverIp, udpPort)`。
- **打洞路由（補集消除）**：type-0 打洞包不帶 senderSlot。若來源 endpoint 已由 type-1 綁定則直接轉發給 `targetSlot`；否則同房至多 8 人，`targetSlot` 若恰只有 1 個尚未收到打洞的其他槽位，即可唯一補集推得發送者（`emu_server.py` 的 `pending_punch` / `_resolve_pending`），且每次學到新打洞都會重跑解析並快取 `last_punch[uid][targetSlot]` 供後連線對端重放。

內層遊戲封包為 **Normal Mode 0（純 Big-Endian、無外層 TCP 標頭、無滾動 XOR、無純量 XOR）**：`BE16(opcode)` 後直接接 plain 欄位。

### 5.4 UDP Opcode 欄位（`[已驗證]` C→S writer 追蹤）

以下「總長」包含 `BE16(opcode)`（不含 `[type, slot]` 與 UDP 封框）：

| Op | 方向 | 發送／處理函式 | 總長 | 欄位（不含 u16 opcode） |
|---:|---|---|---:|---|
| 0 | C→S / S→C | `sub_4E9554` / `sub_4ECF93` | **8 B** | `u8 (localSlot ^ peerByte(n))`（S→C 首 byte 為 srcCheck）, `raw[4] packedState`（**LE** u32：`slot\|x<<4\|y<<14\|act<<24`）, `u8 seq`（S→C 防重放：`seq<=last && last-seq<10` 丟棄） |
| 1 | C→S | `sub_4E9554` | **13 B** | `u8 localSlot`, `u8 slot`, `u8 peerByte(slot)`, `u8 act`, `u16 x`, `u16 y`, `u8 f28`, `u8 f32`, `u8 f36` |
| 1 | S→C | `sub_4ECF93` | **13 B** | `u8 srcSlot(==localSlot)` 後接同上 10B |
| 2 | C→S / S→C | `sub_4E8FDD` / `sub_4ECF93` | **9 B** | `u8 localSlot/srcSlot`, `u8 ((slot<<4)\|(attr&0xF))`, `u8 attr`, `u16 x`, `u16 y`（放水球／地格同步） |
| 3 | C→S / S→C | `sub_4E9554` / `sub_4ECF93` | **26 B** | `u8 srcCheck`, `raw[4] packedState LE`, `raw[16] extra`, `u8 f64`, `u8 f68`, `u8 seq` |
| 4 | C→S | `sub_57928D`, `sub_579AA2` | 變動 | `u8 localSlot`, `u16 objId`, `vtbl+136` 虛擬負載 |
| 4 | S→C | `sub_57A288 / sub_579EA0` | 變動 | `u8 senderSlot(==localSlot)`, `u16 objId`, `vtbl+132` 虛擬負載 |
| 2 | S→C | `CLoginStage::sub_565CC6` | — | 登入階段 UDP 測試回覆（與遊戲 op 2 不同 Stage） |
| 5 | S→C | `CStage::sub_4B9743` | — | 通用 UDP 控制 |

> 發送節流：UDP 佇列超過 **200 ms** 未 flush 會強制送出；keepalive 間隔 **≥ 1000 ms**。

---

## 6. 握手、登入與分流逐封包詳解 [已驗證]

### 6.1 Stage A：伺服器問候（S→C Connect，`sub_5D86DD`）

伺服器發送此封包時使用 **Connect Mode 0**（因客戶端初始 RX 為 Mode 0；Mode 0 下 `str` 長度為純 BE16、字元不做 raw XOR）。客戶端以 Connect reader（`0x6977E0/697840/6978B0`）依序讀取：

| # | 型別 | 名稱 | 條件 / 說明 |
|---:|---|---|---|
| 1 | `u8` | `status` | 通常為 `0` |
| 2 | `i16` | `a3` | |
| 3 | `i16` | `a4` | 若為 `-1` 或 `-2` 則中止連線 |
| 4 | `u32` | `newKeyA` | 用於更新 socket `keyA`（低 8 bit 參與 Check Byte） |
| 5 | `str` | `msg` | 系統訊息／公告 |
| 6 | `u8` | `extFlag` | **無條件必讀**（即使 `status == 0` 也必須附上！通常送 `0`） |
| 7 | `u8` | `extByte` | 僅 `extFlag == 1` 時讀取 |
| 8 | `str` | `extStr` | 僅 `extFlag == 1` 時讀取 |
| 9 | `u32` | `extVal` | 僅 `extFlag == 1` 時讀取 |
| 10 | `u8` | `extBool` | `extFlag == 1` 尾段（中間穿插 Region/Feat 條件欄位） |

完成後呼叫 **`sub_6999F0(conn, 3)`（RX → Mode 3）** 與 **`sub_699A10(conn, newKeyA & 0xFF)`（設定 `keyA` 並標記已同步）**。

### 6.2 Stage B：版本交換與資源同步（`sub_5A1E40`）

1. **C→S op 0**（**Normal Mode 2**，TX 預設即為 2）：寫入 **4 × `u32`**：
   - `vers[0] = dword_92AAF8[2]`：**`fxdynimginfo` 版本**（對應 S→C **189**；台版無檔 → `0`）
   - `vers[1] = *(dword_929D68 + 88)`：**`csysstr` 版本**（對應 S→C **2**）
   - `vers[2] = *(dword_92D9EC + 108)`：**`multisvr` 版本**（對應 S→C **1**）
   - `vers[3] = sub_5C8224(dword_974D94) = *(filterMgr + 68)`：**`filterstr` 版本**（對應 S→C **53**）
   - `[僅 Region(4)=True（中國）] vers[4] = *(dword_92D9EC + 112)`：台版 `Region(4)=False`，**不寫入**（恆為 4 個 u32）。
2. 客戶端隨即以 `sub_5D80FF(conn, pkt, 10000, 100)` **依序同步阻塞**接收以下 4 包（每包逾時 10 秒，**opcode 順序必須完全一致**，否則跳至失敗分支）：
   - **S→C op 189** → `sub_49E093`（`fxdynimginfo`）
   - **S→C op 2** → `sub_5D00B9`（`csysstr`），隨後再次呼叫 `vft+28(conn, 3)` 確保 RX = Mode 3
   - **S→C op 1** → `sub_5D7E8E`（`multisvr`；僅 `Region(4)` 會在尾端多讀 1 個 `u8`，台版無）
   - **S→C op 53** → `sub_5C8BE3`（`filterstr`）
3. **4 包 S→C 均為 Normal Mode 3**，格式統一為：
   ```text
   u8 hasUpdate                        ; 0 = 本地已是最新（到此結束）；1 = 後接 smartstream
   if hasUpdate == 1:
       smartstream                     ; Mode 3 外層仍為 BE32(innerLen ^ 0x96CA5395) + [0x18 ...]
                                       ; 解壓後為上表 4.3 的 CISmartStream LE payload
   ```
   > **為何必須用 Mode 3？** `csysstr` 壓縮後內層為 **82,473 bytes**（加 opcode、`hasUpdate` 與外層長度後 body 為 82,482 bytes），超過 Mode 2 的 16-bit `bodyLen` 上限（65,535），且客戶端在 Stage A 後已將 RX 切為 Mode 3。`emu_server.py` 全程以 Mode 3 發送 S→C，並以 `bnb_codec.PacketCodecError` 防止誤用 Mode 2 造成 u16 溢出。

### 6.3 登入驗證（C→S）

客戶端依登入途徑發送以下封包（均由 `sub_5D842A` 送入 socket）：

- **C→S op 31**（`sub_5D8494`，Mode 2）— 帳號清單（1P=1 帳號，2P=2 帳號）：
  ```text
  u8 count (1..2)
  repeat count:
      encstr account_or_token  (seed = 0x11223344)
      encstr password          (seed = 0x44332211)
  ```
- **C→S op 11**（`sub_5D85A0`，Mode 2）— 單帳號（`accountCount == 1`）網頁登入 `GI=` 驗證：
  ```text
  encstr ("GI=" + … + ";" + token)  (seed = 0x11223344)
  encstr token                      (seed = 0xAABBCCDD)
  raw[16]                           ; 16-byte 雜湊/MAC（不經字串長度前綴）
  u32 loginFlag
  ```
- **C→S op 2**（`sub_5D8BD8`）、**C→S op 6**（`sub_5D8879 / 5D8A3F / 5D893D`）：階段／多帳號轉移驗證（詳見 6.6）。
- **C→S op 10**：
  - 帶 `str`：檢查新帳號 ID 是否可用（對應 **S→C op 5**）。
  - 空負載：收到 **S→C op 4 code=2**（重複登入）且玩家於對話框確認踢除後發送（`sub_567400`）。
- **C→S op 12**：`u8(=1)` + `5 × str` + `2 × u32`（註冊新帳號資料，對應 **S→C op 6**）。
- **C→S op 7**：其中 `sub_5A885A` 會讀取 `%WINDIR%\CA_Crash_info.nfo` 並以 `str` 上傳後刪除該檔。

### 6.4 S→C op 4：登入結果（`sub_567400` → 成功時 `sub_566E08`）

第一個欄位為 `u8 code`：

| `code` | 系統字串鍵 | 繁中顯示文字 | 後續欄位 |
|---:|---|---|---|
| `0` | — | **登入成功** | 進入 `sub_566E08`（台版 `Feat(6)=False`，不讀 2×u8；見下方完整結構） |
| `1` | `ErrLoginNotRegistered` | 帳號或密碼錯誤，如已申請中文暱稱，遊戲帳號請使用暱稱登入。 | 無 |
| `2` | `ErrLoginAlready` / `ReqDisconn` | 帳號已在使用中，要中斷連線嗎？ | 無（確認後回送 C→S 10） |
| `3` | `ErrLoginUnknown` | 登入失敗 | 無 |
| `4` | `ErrLoginConnectionForbidden(Until)` | 這個帳號目前是鎖定狀態，%d月%d號後將會解除鎖定 | `u8`, `u16 month`, `u16 day` |
| `5` | （`CNewUserDlgChina`） | 中國版新手註冊視窗 | `u8 count`, `count × u8`（台版不使用） |

**`code == 0` 成功負載（`sub_566E08`，台版已驗證欄位序）**：

```text
u16 loginKeyVer                         ; sub_5D9EE9(dword_9299F0, v)
u8  accountCount                        ; 必須等於 C→S 31 的 count，否則顯示 ErrLoginUnknown
repeat accountCount:
    u32 f12                             ; sub_5ED36F
    u32 f14                             ; sub_5ED389（IP/主機值）
    u32 f16                             ; sub_5ED3F2（Port/服務值）
    u32 uid_v18                         ; sub_5D92B6：真實玩家 UID（C→S 6 回傳；MTUDP sender_uid 同源）
    str accountId                       ; sub_5D92DB
    u8  f21                             ; sub_5D93E6
    u32 v23_nonZero                     ; sub_5D9300：【任一帳號為 0 會觸發 sub_5D941A 清空登入態！】建議填 idx+1
    str nickname_v24                    ; sub_5D9332：玩家暱稱
    u32 f26                             ; sub_5ED327
    u8  f28                             ; sub_561F62
    u16 f30                             ; sub_5ED30E
    u8  f31                             ; sub_5ED2DC
    u8  f33                             ; sub_5D943F
    u8  f35                             ; sub_5D9459
    u32 f37                             ; sub_5D9425
    u16 f39                             ; sub_5D9272
u8  g72, g73, g89, g368                 ; 4 × u8 全域設定（dword_9299F0）
u16 g512
u8  g668
; [僅韓版 Region(1)=True 才有多一個 u8；台版無]
; ── 注意：客戶端在讀最後一段「之前」先排入 C→S 9（u32 sub_5D3C81），隨後才讀 Feat(9) 尾段 ──
[台版 Feat(9)=True → sub_5D9F00 → sub_5CC5C1]:
    u32 entryCount
    repeat entryCount:
        u32 id
        u16 groupId
        u8  flagA
        str name
        u8  flagB
```

> **實作陷阱**：`CSendPacket(9)` 的程式碼雖然寫在 `sub_5D9F00(dword_9299F0, a2)` **之前**，但 `sub_5D9F00` 仍在同一個 op 4 的封包緩衝內繼續讀取 `entryCount` 與陣列。因此**伺服器必須在 op 4 封包尾端補上這段 Feat(9) 資料（至少補 `u32(0)`）**，否則客戶端會發生 buffer underflow！`server/emu_server.py` 已正確附上並以 byte-exact 消耗測試驗證。

### 6.5 其他登入／選服階段封包

- **S→C op 5**（`sub_566975`，檢查 ID 結果）：`u8 code`（`0`=可用 `ErrIdOk`，`1`=已存在 `ErrAlreadyId`，`2`=檢查錯誤 `ErrInCheckingId`）。
- **S→C op 6**（`sub_5690F0`，註冊結果）：`u8 code`（`0`=成功並彈出 `CNewUserSuccessDlg`，`1`=`ErrAlreadyId`，`2`=`ErrInRegisteringId`）。
- **S→C op 11**（`sub_567B0F`，世界／伺服器群組清單）：
  ```text
  str worldName
  u16 a, u16 b, u16 c                    ; sub_5A272A
  ; 台版 Feat(17)=True:
  u8 extType                             ; ==1: 2×str（sub_5B9A4B / 5B9A83）；==2: u16（sub_5B9972）
  u16 serverCount
  repeat serverCount:
      u8  serverNo
      u8  status
      str serverName                     ; sub_5A9074
  u16 trailing
  ```
- **S→C op 7**（`CSelectServerStage::sub_56C0C8`，連線頻道結果）：
  - `u8 code`：`0`=`ErrCannotConnect`、`2`=`PremiumRecommend`、`4`=`ErrVersionMisMatch`（版本不符）、`5`=`ErrServerNotActive`、`11`=`ErrCheckingServer`。
  - **其他值（通常為 `1`）＝成功分流**，接著讀取：
    ```text
    u8  worldOrType                      ; LOBYTE(v33)
    u32 channelRaw                       ; 客戶端轉型為 (unsigned __int16)v34（取低 16 bit）
    u32 serverIp                         ; x86 in_addr：線上 4 bytes 須等於 inet_aton(ip)，以 BE writer 寫入時須用 <I unpack（見 §7.3）
    u16 serverPort                       ; 為 0 或 IP 為 0 視為 ErrCannotConnect
    ```
  - 成功後客戶端斷開舊連線（`sub_5AA9A8`），呼叫 `sub_5D828F(conn, world, channel16, ip, port)`，連線成功（`sub_5AC031`）立即送出 **C→S op 6**。

### 6.6 C→S op 6：分流／多帳號轉移驗證（`sub_5D893D` / `5D8879` / `5D8A3F`）

三個變體皆以 `CSendPacketBase(op=6, mode=2)` 建立：

- **`sub_5D8879`（單把 key 變體）**：
  ```text
  u8 accountCount
  repeat accountCount: { str accountId; u32 key1 }
  ```
- **`sub_5D8A3F(conn, a2)`**：同上，尾端再加 `u8 a2`。
- **`sub_5D893D(conn, sk1, sk2)`（選服分流後在 stage 10 使用）**：
  ```text
  u8 accountCount
  repeat accountCount: { str accountId; u32 uid_v18; u32 v23 }   ; 讀自 sub_5D92A8 / sub_5D92EC（S→C 4 的 v18/v23）
  u8 localFlag                          ; *(conn + 8)，送出後清零
  u32 clientLocalSk1                    ; 呼叫者傳入 (dword_92AAEC + 888) —— 客戶端本地值，非 S→C 4 欄位
  u32 clientLocalSk2                    ; (dword_92AAEC + 892)
  ```
  > 伺服器端不應假設尾端兩個 `u32` 與 S→C 4 的欄位相等；可靠關聯鍵為 **`(accountId[0], uid_v18[0])`**（`emu_server.py` 於登入成功時簽發 60 秒單次票券，C→S 6 核對後即 `pop`）。

### 6.7 心跳與自動挑戰回覆

- **C→S op 14**（`CMainSystem::sub_5AA9CC`）：`u32 timeGetTime()` + `u32 *(dword_974D8C + 24)`。透過 `sub_57B757` 發送，若目前 Stage 為 14 或 `dword_92E2EC != 0` 也會經 `sub_5AA68F` 發送。
- **S→C op 265 → C→S op 320**（`sub_4BB408`）：S→C 265 帶 `u32 v1, str s, u32 v2`；客戶端不經玩家操作，立即原樣回送 **C→S 320**：`u32 v1, str s, u32 v2`。
- **S→C op 284 → C→S op 333**（`sub_4BAE58`）：S→C 284 **無負載**；客戶端建立 `sub_4451E5` 物件並呼叫 `sub_5F2818`，回送 **C→S 333**：`u32 sub_4A237F(obj)`。

---

## 7. 台版地區與功能開關對封包的影響 [已驗證]

### 7.1 地區位元遮罩（`sub_5CDBD9` / `sub_5CDBF2`）

判斷式為 `(g_region & mask) != 0`：

| Bit 值 | 地區 | 字碼頁 |
|---:|---|---:|
| `1` | 韓國 KR | 949 |
| `2` | 日本 JP | 932 |
| `4` | 中國 CN | 936 |
| **`8`** | **台灣 TW（本 build）** | **950** |
| `16` | 國際 EN | 1252（預設） |
| `32` | 泰國 TH | — |
| `64` | 越南 VN | 1258 |

例如 `Region(72) = 64|8`（台灣＋越南）在台版為 **True**；`Region(4)`（中國）與 `Region(2)`（日本）在台版為 **False**。
> 注意：`sub_5A1E40`（C→S op 0 第 5 個 u32、S→C op 1 尾端 u8）與 `PUserInfoResult` 中的 `sub_5CDBF2(4)` 判斷的是 **Region(4)（中國地區遮罩）**，不是 `Feat(4)`；兩者在台版皆為 False。

### 7.2 XML 功能開關（`sub_5CEA88(id)` ← `extracted/Fx/XML/init.txt` 的 `<nation name="taiwan"/>`）

在台版回傳 **True** 的功能 ID 集合：
```text
{0, 1, 2, 7, 9, 10, 11, 14, 15, 16, 17, 19, 20, 21, 22, 24, 29, 30, 31, 33, 34, 35}
```
其餘（包含 **`6` = False**、**`32` = False**）皆為 False。對線路格式的直接影響：
- `Feat(6)=False`：S→C op 4 成功分支**不讀**額外 2×u8。
- `Feat(9)=True`：S→C op 4 尾端有 `sub_5CC5C1` 陣列；S→C op 70 有 10 筆 `(u32, u8, u32)` 迴圈。
- `Feat(15)=True`：S→C op 102（好友名單）每筆含額外 `str` + `u32`。
- `Feat(17)=True`：S→C op 11 在 3×u16 之後有 `u8 extType` 區塊。
- `Feat(22)=True`：啟用 `LABEL_14` 的拍賣／個人商店轉發 `sub_5C279C`（ops 199, 257..259）。
- `Feat(32)=False`：S→C op 289 的分支在台版完全不執行（**台版伺服器不應依賴 op 289**）。
- `Feat(23)=False`：S→C op 16（`Lobby_EnterInfo`）在 `str channelName` 後**不讀** `sub_5B988A` 區塊。

### 7.3 登入後流程：頻道清單、導向重連與大廳初始化 [已驗證]

本節依接收端反編譯碼整理，並以合成 bytes 測試；尚未由實際客戶端端到端驗證。

#### (1) 頻道清單同步：S→C 10 / 12 與 C→S 9 ↔ S→C 76

客戶端頻道清單管理器為 `dword_92E6EC`（最多 **64** 個頻道），磁碟快取檔名為 `channel2_%03d%s.ssd`（`sub_5D3BFC`）。

```text
S→C 10 (CStage::sub_5D42CF → sub_5D3E91):          ; 任何 Stage 皆可由 CStage fallback 接收
  u8 hasUpdate
  if hasUpdate == 1: smartstream(channel2 LE)      ; 寫入 channel2_??.ssd 並解析
  else:                                            ; 直接從本地 channel2_??.ssd 讀取
  隨後自動呼叫 sub_5D82C4 更新目前 world/channel 目標索引

channel2 LE 內層 (sub_5D3D3F):
  u16 count
  count * {
    str name (u32 LE length, <=32B), u16 f37900, u8 f41996, u8 capacity, u16 world,
    u8 f46092, u8 populationRaw, u8 f48144, u8 f52240, u16 f56336, u16 f60432
  }
  ; 客戶端特例：若 (populationRaw & 0xFF)//5 == 1 且 capacity == 10：
  ;   populationRaw 低 8 位元改為 %5，capacity 改為 18

S→C 12 (CStage::sub_5D4139 / CSelectServerStage::sub_56AB92):
  u16 count                                        ; CStage 版本要求 count == 頻道總數
  count * u16 status                               ; 注意！sub_697510 是 2-byte BE，客戶端只存低 8 位元

C→S 9 (於 S→C 4 解析期間或收到 S→C 75 時送出):
  u32 localChannelAdler32                          ; sub_5D3C81 = *(dword_92E6E8 + 48140)

S→C 76 (CStage::sub_4B945F):
  u32 hashEcho
  if hashEcho == sub_5D3C81():                     ; 比對「收包當下」的 +48140！
      <同 S→C 10 的 u8 hasUpdate [+ smartstream]> + sub_5D82C4
```

> **頻道表寬度**：`sub_5D3D3F` 依序呼叫 `sub_6997B0`、`sub_6995F0`、
> 兩次 `sub_6995D0`、`sub_6995F0`、四次 `sub_6995D0`、兩次 `sub_6995F0`。
> 後者分別讀 4-byte 字串長度、2 bytes 與 1 byte；舊版 Python 四欄誤用 u32，
> TS 還誤用 2-byte 名稱長度。容量最大 255 是編碼上限而非原廠容量；本模擬器
> 預設 255 是政策，非由缺失的 channel2 檔證明。欄位業務語義及實際互通仍待驗證。

> **實作陷阱（`hashEcho`）**：`+48140` 只在 `sub_5D3BFC`（進入選頻道 Stage 時開檔）計算；S→C 10 寫入新檔**不會**更新 `+48140`。因此 S→C 76 必須**原樣 echo C→S 9 送來的 `u32`**，不能改成伺服器端的新 Adler32，否則客戶端會因 `v2 != result` 直接略過後面的 `hasUpdate + smartstream`，造成後續封包錯位！

#### (2) 選擇頻道與導向：C→S 5 → S→C 7 → 重連 Stage A → C→S 6

```text
C→S 5 (CSelectServerStage::sub_56AF39):            ; 注意：選頻道是 op 5，不是 op 7！
  u8 world                                         ; LOBYTE(sub_44525F(...))
  u32 channelIndexInWorld                          ; sub_5D40F5（同分類中之前的數量）
  ; 台版 Feat(6)=False：沒有尾端 u16

S→C 7 (CSelectServerStage::sub_56C0C8):
  u8 code
  ; 錯誤碼（後面完全無負載）：0=ErrCannotConnect, 2=PremiumRecommend,
  ;   4=ErrVersionMisMatch, 5=ErrServerNotActive, 11=ErrCheckingServer
  ; 其他任何值（例如 1）視為成功，續讀：
  u8 worldOrType                                   ; 寫入 socket+12（不可為 0xFE/-2）
  u32 channel                                      ; 客戶端取低 16 bits
  u32 serverIpLE                                   ; 直接作為 in_addr 傳給 connect()！線上位元組 = inet_aton(ip)
  u16 serverPort                                   ; BE u16 → htons

[客戶端關閉登入 socket → TCP 連線至 (serverIp, serverPort)]
S→C Stage A (Connect Mode 0):                      ; sub_5AC031 → sub_5D8ED4 → sub_5D8E9F → sub_5D86DD
  ; 重新配發 newKeyA，RX 切回 Mode 3；【頻道連線不做 Stage B】

C→S 6 (sub_5D893D，stage 10 下 Stage A 成功後立即送出):
  u8 accountCount                                  ; sub_5D949D (1P=1, 2P=2)
  accountCount * { str accountId, u32 uid_v18, u32 v23 }
                                                   ; ↑ 由 sub_5D92A8 / sub_5D92EC 讀回，即 S→C 4 的 v18(UID) 與 v23(≠0)
  u8 flag                                          ; *(socket+8)
  u32 clientLocalSk1                               ; dword_92AAEC+888（客戶端本地狀態，非 S→C 4 下發！）
  u32 clientLocalSk2                               ; dword_92AAEC+892
  ; 伺服器應以 (accountId[0], uid_v18[0]) 核對登入時簽發的 60 秒單次導向票券。
  ; 註：CLobbyStage::sub_4C55BA（遊戲房二次導向）送的 op 6 變體為
  ;     u8 n * { str accountId, u32 key1 }，無 v23 與尾端三欄。
```

> **IP 位元組序陷阱**：`PacketWriter.u32` 在 Mode 2/3 先以 Big-Endian 寫出（再做 `^0x96CA5395` 純量 XOR）。若直接對 `inet_ntohl` 結果呼叫 `w.u32()`，線上 4 bytes 會被反轉（例如 `127.0.0.1` 變成 `1.0.0.127`）。正確做法：`w.u32(struct.unpack("<I", socket.inet_aton(ip))[0])`。

#### (3) 進入大廳：stage 10 `C→S 40` ＋ `C→S 6 → S→C 16 + S→C 13` → stage 11 `OnEnter 64+80`

```text
; ── 時間點 A：stage 10 CSelectServerStage OnEnter（sub_56DBA5 → sub_4A29A1）──
; 可能在 C→S 6 之前、同批或之後抵達（取決於重連時 OnEnter 與 FD_CONNECT 的先後）
C→S 40: u8(0)
  → 僅回 S→C 50（地圖解鎖表：讀至 EOF，每筆 u32 mapId + 15×u8）
        + S→C 20（Top-10：u8 n × {u32 score, u16 uidOrRank}，sub_4B9D2B 僅存 i<10）
  → 【嚴禁在此回 S→C 78/82/85/86！】stage 10 無這些 handler，會直接丟棄；
    stage 10 亦無聊天窗，歡迎 S→C 21 延至時間點 C 的 C→S 64/80/301（_mark_lobby_ready）再發。

; ── 時間點 B：stage 10 收到 C→S 6，核銷票券後同批依序下發 ──
S→C 16 (CStage::sub_4BB82A，Lobby_EnterInfo):
  u8 w1, u8 w2                                     ; sub_5ED2DC / sub_5ED196
  u32 a, u32 b                                     ; sub_5ED2F2 / sub_5ED522（b 會被 0..max 夾取，填 0 恆安全）
  u32 fxstockVer                                   ; sub_594353：不符 → 客戶端送 C→S 276
  u32 stringtableVer                               ; sub_59449A：不符 → 客戶端送 C→S 278（本地檔編碼 body 為 0x6683B836）
  u32 packagemapVer                                ; sub_5943FB：不符 → 客戶端送 C→S 281
  str channelName                                  ; sub_4411A7 頻道標題
  ; 台版 Feat(23)=False：無 sub_5B988A 區塊
  u32 slotCount (<=12)                             ; sub_5935DC：固定 12×28B 陣列，僅同 (world, channel)
  slotCount * { u8 pageSlot(0..11), u32 uid, str nick }
  ; 【記憶體安全】sub_5935DC 以 28*pageSlot 直接寫入且無邊界檢查：count>12 或 pageSlot>=12 即越界！
  ; 僅設定大廳策略 j[1998]=14，【不切換 Stage】

S→C 13 (CStage::sub_4BDBF5 op 13 → vtbl+192):
  u8 tabFlags                                      ; 台版 Feat(22)=True 讀 u8（0=一般大廳分頁）
  ; CSelectServerStage::sub_56A9DA 檢查 *(this+5163)==2 → CStage::sub_4B96B1
  ;   → sub_5A5A92(j, tabFlags)（0 會清空 j[2009..2011]）→ sub_5AAA5C(mgr, 11)

; ── 時間點 C：批次結束，主迴圈切換至 stage 11 CLobbyStage，OnEnter(sub_4C99DC) 自動送出 ──
C→S 64: u16 startRoomNo(0)   → 同 (world, channel) 房號落於 [start, start+50) 者回 S→C 82；
                                 並標記 lobby_ready=True（首次補發歡迎 S→C 21）
C→S 80: u16 startUserIdx(0)  → 自 startUserIdx 起取同頻道最多 12 人回 S→C 78（pageSlot=0..11）
C→S 301（依策略附加）        → 同樣可標記 lobby_ready=True

S→C 193 / 200 / 210 (回應 C→S 276 / 278 / 281):
  ; sub_4B95B0 / sub_4B95F7 / sub_4B966A：直接呼叫 sub_697660 讀取 smartstream！
  ; 【沒有 Stage B 的 u8 hasUpdate 前綴！】多送一個 byte 會導致 SmartStream 長度解碼失敗。
  ;   193: fxstock.ini     (sub_593FF6: u16 n，n=0 為合法空表並標記就緒)
  ;   200: stringtable.ini (sub_594136: u16 n * {u32 id, str text})
  ;   210: packagemap.ini  (sub_59426D / sub_5886A9: u16 n * {4 * u32})
```

### 7.4 準備室 → 遊戲載入與開局（Prepare → Loading → RoundStart）[已驗證]

#### (1) 頻道模式值（S→C 12 低 byte）——開局前的隱藏前置條件

`sub_5D4139` 將 S→C 12 的每個 `u16` 取低 byte 存入頻道表，之後 `sub_59DBD9(v)` 決定大廳與準備室行為：

| 低 byte 範圍 / 值 | 客戶端行為 |
|---|---|
| **43..71** | `sub_59DC29()` 回傳 **True**：啟用標準 **8 槽**準備室 UI，且 **S→C 113 會讀取 8 個槽位迴圈** |
| 44..70 | 大廳 S→C 83（`CRoomDetailInfoDialog`）改讀 **3** 個槽位（否則 8 個） |
| 50..65 | 頻道段位／等級進場檢查 |
| 60, 66, 76 | 頻道圖示 `LB_Img` index = 3；78 → index = 2 |

> **實作陷阱**：S→C 12 **絕對不可填 `0`**！`0` 會使 `sub_59DC29()` 為 False，導致準備室槽位異常，且 S→C 113 會**跳過整個 8 槽迴圈**而從錯誤位移讀取 `mapId`，隨即觸發 `InvalidMapReturnToLobby` 被踢回大廳。`emu_server.py` 一律下發 **`CHANNEL_MODE_NORMAL = 43`**。

#### (2) 開局時序與狀態轉移

```text
[非房長] 按主按鈕 → C→S 86 (u8 flag, u32 mapGroupCookie)   ──► 房內廣播 S→C 107 ((slot<<4)|ready)
         或 C→S 90 (u8 (slot<<4)|ready)                    ──► 房內廣播 S→C 107
[換隊/角色] C→S 88 ((slot<<4)|color) / C→S 89 (slot, val)  ──► S→C 105 / S→C 106
[選地圖]   C→S 87 (u16 mapId, u32 mapGroup)

[房長] 按「遊戲開始」(0xDAC) → C→S 93:
         [if mapGroupIdx != -1: u32 mapGroupIdx, u32 mapSubIdx, u8 0, u32 curMapGroup, u8 teamFlag
                                [, if j[1959]: u8 mapCrcKind (+ if kind==0: u32 mapAdler32)]]
         u32 mapGroupCookie
           │
           ├─ 檢查失敗 ──► S→C 112 (u8 code != 0) → 彈出 csysstr 對話框（見下表），留在 stage 12
           └─ 檢查通過 ──► 對大廳旁觀者廣播 S→C 85 (mask=0x01, started=1)
                         [第 1 批] 房內廣播 S→C 109 (u16 mapId, u32 mapGroup)
                                   房內廣播 S→C 113 (Game_LoadMap：8 槽 + 地圖 + 出生點 + esfn.ssd；切 stage 13)
                         ── 等待客戶端上行（C→S 14 心跳）或 ~250ms 後 ──
                         [第 2 批] 房內廣播 S→C 182 (空負載；僅 CGameStage 處理！若與 113 同批會被 stage 12 丟棄而永遠收不到 145)
                                     │
         每位客戶端載圖完成 ──► C→S 145 (u8 ack=1)
                                     ├─► 房內廣播 S→C 136 (u8 slot；sub_4EA206 標記該槽載入完成)
                                     │
         伺服器收齊全員 145 ──► 房內廣播 S→C 135 (Game_RoundStart：seed, localSlot, 計時, MTUDP 位址)
                                     │
                                     ▼  CGOStartGlyph 開場動畫 → TCP 遊戲控制 + UDP op 0..4 即時同步

[對局中斷線] TCP 斷開 / 離房 ──► 房內其餘成員收 S→C 157 (u8 ghostSlot；sub_4ECEF0 將 "Game/Ghost" 池槽設 anim=17 消散，若 !sub_4567CE 則依 ghost+104=ownerSlot 清 UDP peer 表)
         【切勿在 stage 13 發送準備室專用的 S→C 103/104（同號 op 在遊戲中語意不同）】
[回合結束]   時間到 / 存活 <2 人（未開 --allow-solo）
         [第 1 批] S→C 153 (u8 resultKind!=3 → 切回 stage 12) + 大廳 S→C 85 (mask=0x81)
         [第 2 批] 等 C→S 14 後補發準備室同步 S→C 93 + 102×N + 104×N（不可與 153 同批）
[準備室離房] C→S 78 (空負載，sub_5AA580；客戶端本地切 stage 11)
         → 本人收 S→C 78 在線名單；其餘房員收 S→C 103(slot=-1) + 104×N（房長離開由首位成員接任）
         → 若房間變空，對大廳廣播 S→C 86 (u16 roomNo, u32 roomId)
```

#### (3) S→C 112 `Room_GameStartFail` 錯誤碼（`sub_4D9F26` → `sub_4D47D5`）

| code | 對話框 / 語意 |
|---:|---|
| `0` | 接受／停用開始按鈕（不彈錯誤） |
| `1` | `CantDecideMap`（無法開啟此地圖） |
| `2` | `AllMustReady`（請等候所有玩家準備完成） |
| `3` | `SmallPlayerNo`（人數不足，至少 2 人） |
| `4` | `SmallMapPlayer`（地圖人數限制） |
| `5` | `SmallTeamNo`（隊伍人數不足） |
| `6` | `TeamDoesntMatch`（隊伍分配不符） |
| `7` | `PremiumOnly`（僅限付費／特定頻道） |
| `8` | `IsNotLadderMap`（非天梯地圖） |
| `9` | 綜合檢查（`IsNotGradeOK` / `InvalidTMItem` 等段位或裝備限制） |

#### (4) S→C 113 `Game_LoadMap`（`sub_4D9F8A`，台版 `Feat(15)=True`）的兩道客戶端硬門檻

完整欄位順序（第 9.2 章 op 113 `verified_layout` 亦收錄）：

```text
if sub_59DC29():  ; 頻道模式 43..71
  8 × {
    u8 empty
    if empty != 0: raw[3] slotBits
    else:
      u32 uid
      CUser(sub_4A42E8): str nick, u8 grade, u8 f48, u32 exp, u16 f84,
                         u32 lucci, u32 f120, u32 f108, u32 f72, u8 f144,
                         u16 win, u16 f192, u16 f204, u16 f216   ; 【注意：沒有 op 102 的尾端 u32 f43F7！】
      raw[3] slotBits          ; b0 bit0=ready, bit2=chief; b1&0x3F=char; b2&0x1F=team
      u8 f40
      str guildOrBuddy, u32 f252
      CSlotAccessoryPacket     ; 全空為 7 個 0x00 byte
  }
u32 itemSeed                     ; 寫入 j[1746] → CItemBoxOwner LCG 掉寶種子（sub_58605B/585B7F）
u16 mapId
str mapName
u32 mapGroup
u8 f2002                          ; ::j[2002] 房間模式旗標（來自 op75；==14 才允許 act=15 復活幣）
u8 f2041
u8 spawnCount
spawnCount × { u8 slot, u8 spawnIdx, u8 charId, u8 team, u8 discard, u32 val }
                                 ; spawnIdx→f561(sub_4D1F8F)、charId→f489(sub_4D1F55)、team→f525(sub_4D1F72)
u8 hasEsfn
if hasEsfn != 0: smartstream(esfn.ssd 內層 25B)
```

1. **地圖名稱前綴門檻（`strncmp`）**：客戶端以 `mapId` 查 `sub_4E7DCE(mapId)`（對應 `Fx.idx` 中 `Map/<Name>.i16`），執行 `strncmp(rxMapName, localName, strlen(rxMapName)) == 0`。**`rxMapName` 必須是本地地圖名的前綴且不可為空**（例如 `mapId=298 → "Village00"`、`18 → "Camp01"`、`318 → "Xmas19"`）；若填錯或填 `"Map/Village00"`，客戶端彈出 `InvalidMapReturnToLobby` 退回大廳。
2. **9B 出生點 tuple 語意與槽位門檻（`sub_4D2A35(k)==1`，k=0..7）**：客戶端逐一檢查 `f489(charId) != -1` 恰好對應槽位是否佔用，並在 `sub_4F5263` 以 `(slot, charId, team, spawns[spawnIdx].row, spawns[spawnIdx].col, "Slot%02d")` 呼叫 `CBombOwner::sub_44CAC6`：
   - `b1 = spawnIdx`：直接索引 `map+128 + 8*spawnIdx`（`v4[2*spawnIdx+19153/19154]`），**必須 `< nspawn`**（如 `Village00` 僅 4 個出生點，槽位 4..7 若填 `s` 會越界！）。
   - `b2 = charId`：索引 `dword_929A78 + 408*charId`（`BomberAttr` 11 列 → `0..10`），決定外觀、初始能力與頭像。
   - `b3 = team`：寫入 `CGOBomber+92`，在 `sub_4F3D22` 與受困者比較以決定**同隊救人（act=3 flag=0）或敵隊戳破（act=4）**。伺服器須送 **`effective_team(s)`**：`.i16` 頭 `raw[2] == 1` 為**個人戰 FFA**（如 Village00 298，`effective_team(s) = s`，全員互為敵隊）；`raw[2] >= 2` 為**隊制**（如 ExVillage02 72 為 2 隊、Camp01 18 為 4 隊），取槽位隊色並於房長 **op87 換圖**時依地圖隊數夾取——每個被改隊的成員**先收 S→C 104，再收 S→C 109**。
   - **正確送法**：`spawnCount = 8`；佔用槽送 `(s, s % nspawn, member.char_id, effective_team(s), 0, 0)`，空槽送 `(s, 0xFF, 0xFF, 0xFF, 0, 0xFFFFFFFF)`。空槽的 `val` 必須為 `-1`，否則會以 `NULL` 進入 `sub_4A43EF`。

#### (5) S→C 135 `Game_RoundStart`（`sub_4F2065`）——同封包內兩種 IP 位元組序

```text
u32 clockSeed                    ; 寫入 CGameClock+20（map+209188）；【非掉寶種子！】
u32 localSlot                    ; 寫入 g_Game+64032（各客戶端不同！）
u32 timer1Sec, u32 timer2Sec     ; 客戶端 ×1000 轉毫秒
u32 f16188
u8 flag                          ; !=0 → 30 ticks
u32 relayIpLE                    ; 【inet_aton 的 LE u32！】先經 htonl 再交 sub_693B50（同 S→C 7）
u16 relayPort                    ; BE u16（預設 8521）
u8 udpMode
10 × { u8 present, [if present!=0: 3 × { u32 ipNet, u16 port }] }
                                 ; 【候選 ipNet 是網路序 BE u32，沒有 htonl！】不可與 relayIpLE 混用
```

- 收到 135 會生成 `CGOStartGlyph`、設定 `localSlot`，並將各槽 UDP 序號重置為 **255**。
- 若 `relayIpLE == 0`（伺服器以 `--no-udp` 關閉中繼），`emu_server.py` 將 10 個 peer 全部標為 `present=0`、`udpMode=0`。

#### (5b) 對局權威 TCP 鏡像協定（Stage 13 `CGameStage`）

經由 `sub_4F3D22 → sub_4EDB76 → sub_4EF031 / sub_4EEF1F → sub_4E8947 → sub_4E9D81` 的逐幀呼叫鏈反查，對局每 200ms（`sub_4E9399`）與 100ms（`sub_4E9D39`）透過 `sub_57B69C(sock, op)`（即 `CSendPacketBase::sub_695DF0(sock, op, 2u)`）發出下列 TCP 請求。**注意：正常按空白鍵放水球走 C→S 107，不是 C→S 113 `act=3`！**

**格點座標系（行優先，stride = 15）**：
- 標準地圖為 `row ∈ 0..12`（13 列，垂直）× `col ∈ 0..14`（15 欄，水平），實際有效寬高存於 `ctx+76520`（寬）／`ctx+76532`（高）。
- 像素 ↔ 格點（`sub_44388F` / `sub_4460BB` / `sub_449C1D`）：物件像素 `(x = 40*col, y = 40*row + 39)`；玩家格點 `row = (py - 15) // 40`、`col = (px + 20) // 40`；cell 陣列位移為 **`15*row + col`**（row-major！`sub_4462EB(map,row,col)`；方塊指標表 `map+76676 + 4*(15*row+col)`，`sub_43D325` 檢查 `row<=12 && col<=14` 後取 `this[278 + 15*row + col]`；`CGOItem`／爆破格結構在 `map+79160 + 168*(15*row+col)`）。注意 `sub_4E1424` 外層迴圈掃寬度（`+76520`=15, col）、內層掃高度（`+76532`=13, row），寫出時仍為 `{row, col, instId}`。

| C→S | 發送端是否已本地預測 | 伺服器回應（S→C） | 廣播對象與仲裁重點 |
|---:|---|---|---|
| **107** 放水球（`0x4E8AEF`） | 普通放置：**已預測**（`bombKey=-1`）<br>丟球（`flags&0x20`）：**未執行** | **138**（`0x4EC331`）：22B 基礎（`0x20` +3B，`sub∈{1,2}` +1B），補上 `u16 bombKey` | **全員（含發送者）**；`flags`：`low4=power`、**`0x80`=穿透 pierce**、**`0x40`=遙控／特殊球**（池上限 114；須遙控額度）、**`0x20`=拳套丟球**（須 Punch 且擁有該活球，尾接 `row2,col2,moveVal,extra10`）。以 `(slot,bombId)` 去重冪等、核對發送者距放置格 **Chebyshev ≤ 1**、拒絕越界／`.i16` 靜態硬牆／**未破箱子（`room.is_solid`，含 MovableBox 推移後位置）**／同格活水球／受困死亡或結算中放球／**超過 `PlayerLoadout.bombs` 同場上限**，並以 **`PlayerLoadout.power` 覆寫客戶端 `low4` 火力**；發送者收到後以 `isLocal==0` 把預測水球綁定到 `bombKey`（`CGOBomb+112`） |
| **109** 中鏢／卡牆（`0x443339`） | 本地已預測卡牆／中鏢 | `delayMs==0` → **137** `[1, u16 bombKey, u8 kind=1]` 立即引爆 | **全員**；第 4 欄 `u16 delayMs` 為**毫秒**（卡牆送 `0`；發鏢時預測命中送 `2*(100-lag)` 或 `1200*distPx/1000 - 2*lag`）。僅球主、≤5s 內踢球／丟球者或 `ACTIVE_CREDIT_TTL` 內發鏢者有權上報；`delayMs==0` 時同一 `bombKey` 只引爆一次，觸發單快照連鎖波次並批次回 **137**（≤255 筆）；`delayMs>0` 以 `min(3000, delayMs)` ms 排程；未送 109 時伺服器有 `--fuse-fallback`（預設 3.5s，`0` 關閉）保底引爆 |
| **110** 推地面物件（`0x4E8D41`） | **未執行**（連續 >5 幀同狀態防抖入隊） | **140**（`0x4EC806 → sub_4E7716`）：原樣 6B `[objKey,fromRow,fromCol,toRow,toCol,slot]` | **全員（含發送者）**；若漏發給發送者，其本地物件永遠不動；以 `.i16` MovableBox 清單（`sub_4E7716 → sub_4E3C56`）核對起點 `objKey`、曼哈頓距離 1、**推箱者緊鄰起點**、**每箱 ≥0.15s 冷卻**、目標非硬牆／非 OOB／無箱無水球無玩家，不符即拒絕；FixedBox 不可推；成功後該箱的預分配 `(instId,typeId)` 隨箱移至目標格 |
| **112** 踢球接觸（`0x4E8C5B`） | **未執行**（僅入隊 `[slot, row, col]`，**row 在前**！`sub_4E8C5B` 先寫 `stage+49516=row` 再寫 `stage+49520=col`） | **139**（`0x4EC6AE`）：`[u8 slot\|(dir<<4), u16 bombKey, u8 row, u8 col]` | **全員（含發送者）**；`dir` 列舉為 **`0=左, 1=上, 2=右, 3=下`**（`sub_4425CF`；`act>=4` 為拳套丟球 `act-4`），由最近 UDP op 2 或 113 回報的玩家像素位置推斷（**`GAME_DIRS=((0,-1),(-1,0),(0,1),(1,0))`**，`dir^2` 為反向）；`row,col` 為**踢球起點（接觸格）**——客戶端 `sub_4425CF(bomb,row,col,dir)` 會將水球重錨於此並逐幀滑行（`sub_4428F7`）直到受阻；伺服器另以 `slide_destination` 內部預測**停球格**（遇硬牆／活箱／其他活球停下）供後續爆破仲裁；**未持踢鞋 Shoe／Superman、未緊鄰該活球、玩家死亡／受困或前方緊鄰實體格時拒絕** |
| **120** 發射飛鏢（`0x4E8CCC`） | **已建立 `CGODart`**（命中水球另發 109） | **145**（`0x4EA9CC`）：`u8 0` + 原樣 8B | **僅其他成員**；若回發給發送者會出現雙重飛鏢；伺服器須核對發送者存活未受困、非結算中，且具 **Dart 使用額度**（`ItemAttr f2=21 → typeId 84`，由 `act=0`／`pre_deducted` 核銷授予） |
| **123** 鑽地機破箱（`0x44B65D`） | **未破箱**（僅播音效 34；`sub_586205` 於成功回 1 後接送 `act=0`） | **154**（`0x4F672F:154→sub_4ECD11`）：原樣 **`[row, col, (slot<<4)\\|dir]`** 3B | **全員（含發送者）**；`ItemDrill 118`（`f2=27`）。`sub_44B65D` 對面向相鄰格的 **HP==1 FixedBox**（`vtbl+84==1`）或 **MovableBox** 立即發送。伺服器核對高 nibble==`sess.slot`、`dir<4`、相鄰活箱與 Drill 次數（`act=0` 已預扣者用 `pre_deducted` 額度**不重扣**），`damage_box(-1 HP)`：殘血由客戶端播 `sub_45DA62`（anim 14）；破箱**保留** `damage_box` 剛生成的 `itemSeed` 掉寶（不可再 `pop(item_cells)`！），各端由 154 本地生寶，**不發 142/151/181**。**`CGameStage` 無 S→C 123 case，回 123 會被直接丟棄！** |
| **125** 箱子互動診斷（`0x4E8E54` 變體） | 4×`u8` 診斷 | 無專用對局回應 | 同房去重記錄；**不可與 S→C 125 `Game_EnableRelayToPeer`（`u8 peerSlot`）混淆** |
| **111** 拾取地面道具（`0x4E8BEA←0x4E91BC←0x4EF031`） | **未套用效果**（每 200ms 重送直到收到 141） | **141**（`0x4ECAAA→sub_5879E3`）：`[slot, instId, typeId]`（`f1==0 && f2∈{97,99}` 補 **`(multiplier, pcroomFlag)`**，一般房 **`(1,0)`** 共 5B） | **全員（含發送者）**；先到先吃原子認領（須存活未受困、`typeId` 相符、距離 ≤1 格），重複／已燒毀／偽造 `instId` 直接忽略；更新 `PlayerLoadout`（炸彈／火力／溜冰鞋／主動道具／坐騎自動補藥／Lucci）。**Lucci 尾 2B 絕不可補 `(0,0)`**：`sub_5879E3` 傳給 `sub_447E6C` 會使金額乘 `multiplier`，`0` 會把金幣歸零；`f2=98`（Alphabet）**不讀**尾 2B |
| **142** 噴出持有道具（`0x4E8A8A←0x4E89B1←0x4ED954/0x500BC9`） | 本地已將持有池 `owner=0x80000000`，未生成地面物件 | **181**（`0x4EEC85→sub_4E2234`）：`[slot, instId, row, col]`（無效格由伺服器重排） | **全員**；綠惡魔（eff 12，須在拾取開啟的 `greendevil_allow` 時間窗內，且**每次噴裝消耗窗口 1.5s、絕不延長或重置**，舊 `min(deadline, now+1.5)` 會讓新窗口完全不受節流）／生存變鬼／刺蝟坐騎受擊噴出 1 件 `f7==0` 持有物；驗證 `picked_owner[instId]==slot`、目標格可走且無道具／水球且非自身格（無效格以 **col-major + Fisher-Yates** 重排），**僅釋出池所有權、不扣能力值**（`sub_586C9A` 不減水球／火力／溜冰鞋／主動道具）；**嚴禁回 S→C 142** |
| **126** 接觸幽靈槽（`0x4F3D22` 非受困分支 `@0x4F3F4F`） | 發送者已本地反應：**有坐騎** → 破坐騎＋另送 `113 act=2` 進水球；**無坐騎** → `sub_4EACF6`＋噴裝＋另送 `113 act=4 [255,...]` 立即死亡 | **無對局 S→C 126**（`CGameStage::sub_4F672F` 無此 case；僅記錄） | **單向 C→S `[u8 ghostSlot(0..7)]`**：未受困存活且非 33-tick 脫困無敵（`!sub_446BF6(+46164)`、`anim∉{1,2,26}`）玩家與 `this_6[16095]+8+2500*ghostSlot`（**`"Game/Ghost"` 8 槽幽靈池**：S→C 156 `sub_4ECDDB→sub_456811` 建立／157 `sub_4ECEF0` 設 `anim=17` 消散；活動條件 `anim≠0&&≠17`）重疊 **≥400px²** 時發送（全 binary 唯一發送點）。**不是**用針戳水球：無 `targetSlot`、無 `255` 揮空、不扣針、不救人／戳殺！ |
| **113** 角色動作（`0x4F3C7B/0x4F3D22/0x4EE839` 等） | `act=1/2/3/4` 發送端已本地執行自身動畫（`act=4` 已扣持有池但未生地面物件、未設死亡旗標） | **144**（`0x4F267E`）；`act=4` 另接 **158**（`0x4F13F5`） | 見下方 §7.5 狀態機：`act=2` 進水球、`act=3` 脫困**存活**（C→S `[rescuerSlot,flag]` 2B→S→C `[flag]` 1B 給其他端）、`act=4` **受害者死亡上報**（`[killerSlot|255, n, n×{row,col,instId}]` → 驗證持有權與 `f7==0`、無效格伺服器重排 → **全員**收 `144 act=4`＋`158` → 最後存活判定）、`act=12` 情侶針 94（存活未受困救同隊受困者，全員收 `[target]`、僅本人補 `u32 msgId`）、`act=14` 造型針 95..105（受困者本地已脫困→其他端收 `[sndIdx,flag]`）、`act=15` 復活幣 106（**非自救**，須存活未受困且 `f2002==14`；其他端 5B、本人 `+v9[+msgId]`）。其餘已核實分支：`act=8`（`0x80\\|slot`）SetPos 0B 尾段、`act=9`（`0x90\\|slot`）**3B 尾段** → SetPos＋`sub_4470E1(v,b2>>4,b2&0xF,b0,b1)`、`act=10`（`0xA0\\|slot`）`sub_448372` 護盾生效（須先由 `act=0` 使用 **ItemShield 91** 武裝 `shield_pending`）、`act=11`（`0xB0\\|slot`）`sub_4483E9` **護盾擋下並消耗**（須護盾生效中，**不是移動鏡像**） |

> **爆炸、破磚與掉寶的分工**：客戶端在 `sub_4E6AB4` / `sub_5868BD` 對整波連鎖水球使用**同一份阻擋快照**擴散（`visited=1` 火焰：連鎖其他水球並燒毀格上道具與非阻擋植物；`visited=2` 首個硬牆／箱子阻斷射線，波末才結算箱子）。**多耐久箱（HP = `ObjectTable d[1] or 1`，如 Camp01 `StrongBox02` HP=2）每一波只扣 1 HP**：（`hit_blocker_cells` 每格一次）未破者由客戶端本地播殘血動畫（anim 14）；而**後續波次引爆會燒毀先前波次置出的掉寶**。破箱後以 S→C 113 `itemSeed` 預分配的 `(instId,typeId)` **本地生成道具（`sub_458500`）**，不發送 C→S。**伺服器嚴禁對普通爆炸破箱（或 123→154 鑽地破箱）再發 S→C 142（已破箱會觸發 `sub_4EAB99(slot,4)` desync）或 S→C 151（目標格已有道具會中止整包）或 181**。`emu_server.py` 以 `bnb_sim.compute_blast` 在伺服器端同步重現同一波次，更新 `room.boxes` / `room.items`，作為 107/110/112 阻擋與 111 拾取／142、113 act=4 噴裝仲裁依據。**所有線路上的 `instId`（0..249）皆等於 `CItemSpotOwner` 250 格池索引 `poolIdx`（`CGOItem+84`）**；`typeId` 為 `CItemAttr`（`dword_929D70`，244B stride）索引（`0`=ItemBomb 水球+1、`1`=ItemFire 水柱+1、`2`=ItemRoller 溜冰鞋+1、`3`=ItemShoe 踢鞋），**不是** `ownerSlot`。格點欄位順序：**僅 S→C 151**（每格 `{instId, col, row}`）為 **col 在 row 前**；C→S 112 `[slot,row,col]`（`sub_4E8C5B`）、S→C 139、C→S 142、S→C 144 act=4、S→C 180 `[instId,typeId,row,col]`、S→C 181 `[slot,instId,row,col]` 皆為 **row 在前**。

#### (6) `Fx.idx` v15 歸檔索引解密（`server/bnb_resources.py`）

`*.idx` 為 Nexon 鏈式 XOR 加密索引，解密函式 `sub_673110`（`bnb_resources.nx_idx_decrypt`）。**各 archive 的 IV 是硬編碼字面值，由呼叫端傳入**（`sub_6749C0` 的第 3 參數）：

| Archive | IV | RE 呼叫點 |
|---|---:|---|
| `Fx` | `0x719CAB30` | `sub_6749C0(v1, "Fx", 0x719CAB30u)` |
| `CharTE` | `0x05B201FC` | `sub_6749C0(dword_9C79A8, "CharTE", 0x5B201FCu)` |
| `EmoTE` | `0x05B201FC` | `sub_6749C0(dword_9C79A8, "EmoTE", 0x5B201FCu)` |

- 鏈式規則：`plain[0] = IV ^ cipher[0]`、`plain[i] = plain[i-1] ^ cipher[i]`（`i ≥ 1`）。
- **尾端 1..3 bytes**：第 `j` byte 為 `plain[4n+j] = cipher[4n+j] ^ ((plain[4n-1] >> (8*j)) & 0xFF)`。因此 **`.idx` 長度不必然為 4 的倍數**：實測 `Fx.idx` 159,897 B（`%4 = 1`）、`CharTE.idx` 153,659 B（`%4 = 3`）、`EmoTE.idx` 134,829 B（`%4 = 1`）。本文件舊版曾誤稱「檔尾有 4 bytes 終止標記、總長必為 4 的倍數」，該敘述與三份真實檔案皆不符，已更正。
- **IV 與首字關係的陷阱**：因 `plain[0] = IV ^ cipher[0]`，若把 `IV` 預設為 `cipher_u32[0]`，則 `plain[0]` **恆等於 0**，此時 `plain[0] == 0` 的 header 檢查是**空檢查**、不具鑑別力（IV 完全沒被驗證）。三個 archive 剛好都滿足 `cipher_u32[0] == IV`（`Fx` 為 `0x719CAB30`、`CharTE`/`EmoTE` 為 `0x05B201FC`），故該假設在實務上可行，但仍應以 RE 字面值明確傳入。
- 解出 `u32 entryCount`：`Fx` 3,948、`CharTE` 3,046、`EmoTE` 3,005；每筆為 `u32 nameLen` + name + **16 bytes（4×u32：`a`,`b`,`c`,`flags`）**。`load_map_table()` 從中提取 **319 張地圖**（`mapId` 0..318 → `name` / `file`）。

#### (7) `.i16` 地圖二進位格式、`CData` 密碼與權威碰撞／結算整合（`server/bnb_map.py`）

##### (7.1) `Fx.idx` 條目尾屬性與 `CData` 串流密碼（`CData::sub_674590` / `sub_6731A0` / `sub_668E80`）

`Fx.idx` 每筆路徑後的 16 bytes 為 `(u32 a, u32 b, u32 c, u32 flags)`：

| 欄位 | 意義 |
|---|---|
| `a` | 在 **`Fx.idd`**（89 MB）中的密文位元組偏移（**不是** `extracted/Fx/*.i16`；後者已被預先以 `flags` 逐 u32 XOR 過） |
| `b` | 解密前後相同的位元組長度 |
| `c` | 解密種子 `key`；`c == 0` 表示明文（未加密） |
| `flags` | **明文 CRC-32**（`MSB-first`、多項式 `0x04C11DB7`、初值 0、無最終 XOR；`"123456789"` → `0x89A1897F`；`emu_server` 以 `seed=key` 計算，`sub_6731A0` 在讀檔路徑以 `seed=0` 校驗）。`flags ∈ {0, 1}` 時略過校驗 |

`CData` 區塊密碼（每次最多處理一個 `CData` 檔案，索引 `i` 由 0 起算）：
- 對每個 LE u32 密文 `S[i]` 產生明文 `D[i]`：
  - `D[0] = key ^ S[0] ^ 0x9C6C95CE`
  - `D[i] = D[i-1] ^ S[i] ^ (i*i*(i+966)*(i+2020)) ^ 0x9C6C95CE`（`i ≥ 1`，u32 wrap）
- **尾部 1..3 bytes（不可自反！）**：第 `j` byte（`j = 0..rem-1`）的密文為 `raw[4n+j] = plain[4n+j] ^ ((D[n-1] >> (8*j)) & 0xFF)`——注意 XOR 的是**前一個明文 u32 `D[n-1]`** 的低位元組，因此解密不可直接對密文尾再跑一次相同函式；`bnb_map.cdata_encrypt` 為其精確逆運算。
- 實測 `Fx.idd[a:a+b]` 對 **319 / 319 張地圖** 解密後 CRC 全數吻合（載入全部 319 張約 2.8 秒）。

> **驗證方式與一個必須警惕的盲點**：`cdata_crypt` 與 `cdata_encrypt` 共用 `0x9C6C95CE` 與 `poly(i)`，因此「解密後再加密得到原密文」的**往返測試對常數錯誤完全免疫**。實測將 `poly` 的 `966` 改為 `967`，往返測試仍 `OK`，只有依 RE 手算的向量才報錯。本專案已補上兩層獨立驗證：
> 1. **逐值斷言** `CDAT_XOR_CONST == 0x9C6C95CE`、`CRC32_POLY == 0x04C11DB7`。
> 2. **手算向量**：不呼叫 `cdata_crypt` 的迴圈，直接依 `sub_6731A0` 展開 `D[0..2]` 比對位元組。
> 3. **獨立實作交叉比對**：以位元級（非查表）CRC 與另行展開的 XOR 鏈重算全部 **3948** 筆索引項，其中 `key != 0` 的 **323** 筆真實密文解密後 CRC 與索引 `flags` 全數吻合（`bad = 0`）；其餘 3625 筆 `key == 0`，為明文直通（`read_cdata` 於 `key == 0` 時直接回傳 `raw`，不進入解密），故不參與 CRC 校驗。

##### (7.2) `.i16` 檔案版面（`sub_4E5845`，`CISmartStream` LE 原語）

> **順序陷阱**：**15×13 格網在道具權重表與 `<mapscript>` 之前**，且所有物件 ID 解析都必須先查 `ObjectTable`（目錄後面還接著 ~308 KB 以 `resource_id` 位元組偏移定址的 action bodies，**不是**尾端垃圾）。

```text
u32 version
u8  playerHint
u8  mapMode                         ; raw[2] = 隊伍數：1 = FFA 個人戰（effective_team=slot），>=2 = 隊制
u16 w[?]                            ; 固定頭表：raw[5] = max_players（地圖人數上限，供 S→C 112 code=4 檢查）；
                                    ;   w[11] 為 time_base_ms - 108（如 59892 → 60000ms），
                                    ;   w[15..18] 為 header_tail，其後接寬高 TValue 等
TValue<i32> width(=15), height(=13) ; TValue<T> = i32 value + u8 dirty 封裝（sub_43827E 讀取）
TValue list spawns                  ; u32 n；n × { TValue col, TValue row }（col=x/40, row=y/40）
u8  groundLink[15*13]               ; 先讀 195B 地面連結表
u8  groundIds[195]                  ; 地面 tile 索引
u16 objIds[195]                     ; 15×13 物件 tile_id（索引 ObjectTable）；【格網在這裡！】
u32 nItemWeights × { u8 itemType, u16 weight } + drop_scale
TValue list itemSpots               ; Bonus 地圖固定掉寶點（如 Bonus01 = 129 點）
str mapScript                       ; u32 len + bytes（可 >256B；如 Hidden02 的 <mapscript> XML = 7,767B）
[mapMode / 特殊區段尾資料]          ; 如 sub_57B10A region 每筆尾段為 14B (u8,u8,i32,i32,i32)
```

- **`ObjectTable`**：目錄含 **1,187 筆**模板（如 `BoxOrange`=`220`、`StrongBox02`=`1004`、Village00 噴泉／房屋=`240/242`），每筆含 `resource_id`（指向目錄後 action body 的位元組偏移）、`kind` 與參數陣列 `d[]`：
  - **靜態硬牆**：`kind ∈ {1, 2}` 的非箱硬體，或 `kind == 0 && d[6] != 0`；`kind == 1` 以**左下角 anchor `(row,col)`** 佔用 `rows = row-h+1..row`、`cols = col..col+w-1`。
  - **箱子耐久與可推**：HP = **`d[1] or 1`**（如 Camp01 `(2,6)` `StrongBox02` **HP=2**，每波爆炸或每次 Drill 僅扣 1 HP）；可推旗標 = **`d[2] != 0`**。
  - **`kind == 3` 植物／特殊元件**：`d[1]`=可否行走、`d[2]`=滑行時是否阻擋、`d[3]`=爆炸是否阻擋／燒毀。
- **`TileInfoList`**：定義各 `tile_id` 的行走／穿越屬性，供 `MapData.passable_cells` 與 `no_walk_cells` 使用。
- **靜態硬牆 `static_cells`**：`kind == 1`（Static）物件以其**左下角 anchor `(row, col)`** 佔用 `rows = row-h+1 .. row`、`cols = col .. col+w-1`。
- **箱子分類**：
  - **FixedBox**：`kind == 2 && d[2] == 0`（例：Village00 `BoxOrange(220)`）。`sub_4E8BEA..4E8E54` 由客戶端爆炸時**本地直接破磚，不發 C→S**；放水球可貼著 FixedBox 放置。
  - **MovableBox**：`kind == 2 && d[2] != 0`（例：Camp01 `StrongBox02(1004)`）。線路 `objKey` 為**以 row-major 掃描 MovableBox 的 0,1,2,… 序號**（非 tile_id！），`sub_4E7716 → sub_4E3C56` 在目標格掃描 MovableBox list。
- **全圖健全性掃描**：319 張地圖中，出生點越界 **0** 筆、出生點落在硬牆 **0** 筆。
  - **Village00 (`298`)**：95 格靜態硬牆、70 個 FixedBox、0 個 MovableBox；出生點 `(col,row) = [(13,11),(1,11),(1,1),(13,1)]`（slot 0 像素 `(520,479)`）；中央噴泉 `(6..8, 6..8)` 為硬牆。
  - **Camp01 (`18`)**：`raw[2]=4`（4 隊隊制）；20 格靜態硬牆、87 個箱子（含 **18 個 MovableBox**）；`StrongBox02` 位於 `(2,6)`（**HP=2**），可往 `(2,5)`、`(2,4)` 推。
  - **ExVillage02 (`72`)**：`raw[2]=2`、`raw[5]=8`（標準 2 隊 8 人圖），外側自由欄 `col ∈ {0,1,2,12,13,14}`，適合驗證同隊救援 `act=3 flag=0` 與敵隊戳殺 `act=4`。

##### (7.3) `emu_server.py` 權威整合與自動勝負結算（S→C 153）

- **載圖與狀態重置**：開局（`send_round_start`）由 `MapRepository` 載入 `Room.map_data`，`reset_round_state(md, item_seed, catalog)` 以 `plan_map_drops` 將所有 **FixedBox + MovableBox** 種入 `room.boxes[(row,col)] = BoxState(..., inst_id, type_id)`（無道具為 `-1`），MovableBox 另種入 `ground_objects`，初始地面 `ItemSpot` 種入 `room.items`；回合結束取消全部引信並清空 `map_data`。
- **實體阻擋判定 `is_solid(row, col)`**：網格越界（`0..12 × 0..14`）、落在 `map_data.static_cells`，或該格仍有未破箱子（`room.boxes`）。`is_hard_blocked` 則僅含越界與靜態硬牆。
  - **107**：起點及 `b5` 目標格不得 `is_solid` 或已有活水球；放球成功排入 fallback 引信（`--fuse-fallback` 預設 3.5s，結算／引爆時取消）。
  - **109 / 引爆波次 `_explode_wave`**：以 `compute_blast` 單快照展開連鎖（支援十字／射線／環形／方形火力形狀；op109 僅接受球主、≤5s 內踢球／丟球者或近期發鏢者，`delayMs==0` 立即引爆、`>0` 以 `min(3000, delayMs)` ms 取代保底引信）→ 取消所有被引爆水球的引信 → 燒毀火焰格地面道具與非阻擋植物 → 對 `hit_blocker_cells` 內每個箱子呼叫 `damage_box(-1 HP)`：**`rem_hp > 0` 保留箱子**（客戶端本地播 anim 14），**`destroyed` 才激活**其預分配 `(inst_id,type_id)`（同波被火焰覆蓋的新掉寶不立即燒毀，與客戶端 `sub_5868BD` 時序一致）→ 批次廣播 S→C 137（≤255 筆）。
  - **123 鑽地機 `_handle_drill_box`**：同樣走 `damage_box(-1 HP)`；**僅在 `not destroyed` 時清除殘留地面道具**，破箱時**絕不可 `pop(item_cells)`**（會刪掉剛生成的掉寶）；對全員（含發送者）回 **S→C 154 `[row,col,(slot<<4)|dir]`**，不再呼叫額外掉寶廣播。
  - **110**：必須存在對應 `objKey` 的 MovableBox 於 `(fromRow,fromCol)`、單步相鄰、目標格非 `is_solid`／無水球／**無存活玩家佔格**（依 `cell_of_px` 判定），成功後同步搬移 `ground_objects` 與 `room.boxes`（含預分配道具）。
  - **112**：踢球者須存活且未受困，水球朝踢球方向（`0=L,1=U,2=R,3=D`）的前一格不得 `is_solid`；以 `slide_destination` 預測停球格（遇實體格或其他活球停止）更新伺服器內部水球座標，並對全員廣播 139（線路上攜帶的是踢球**起點** `(row,col)`）。

##### (7.4) `CItemBoxOwner` 確定性預分配掉寶（`server/bnb_sim.py`）

- **屬性來源 `Attr/ItemAttr`**（`sub_588213`，`esfn.ssd`／`Fx.idd` 內字串為明文，`sub_585655` 僅在 RAM 做 XOR）：檔頭 `3×i32 (f0, f1, nShips=12)` → `nShips × {i32 id, str name, 8×i32}` → 直到 EOF 每筆 `{str name1, str iconName, 8×i32 fields}`（RAM stride 244B，`fields[0]` 為全域權重）。共 **131 種**道具，權重總和 **12,928**（例：`0=Item/ItemBomb(3650)`、`1=Item/ItemFire(2800)`、`2=Item/ItemRoller(2000)`、`3=Item/ItemShoe(150)`、`10=SuperMan`、`87=Scanner` 在 `j+7836!=0` 時被抑制）。`sub_58667F` 查表**只比對 `name1`**，雙邊剝除 `"Item/Item"`（9B）或 `"Item/"`（5B）前綴後取首筆命中。
- **PRNG**：MSVC LCG `state = (214013*state + 2531011) & 0xFFFFFFFF`，`rand15 = (state >> 16) & 0x7FFF`，初值為 **S→C 113 `itemSeed`**（`j[1746]`）。**S→C 135 arg0 是 `CGameClock+20`（`clockSeed`），與掉寶無關**。
- **32,768B `0xFF` 掉落池**（`sub_585B7F`）：每個 `typeId` 的份數 `count = mapOverride if mapOverride != -1 else int(weight * drop_scale / 100.0)`；一旦 `poolCount >= 125` 即停止裝填（`instId` 上限 124），寫入時若 `pos + count > 0x7FFF` 亦停止。隨機選起點後在池中向後找到第一個非 `0xFF` 的槽位並改寫為 `0xFF`（無放回抽樣）。
- **指派順序**（row-major 掃描地圖）：
  - **FixedBox / MovableBox**（`sub_586B82`）：依 `<mapscript>` 或預設 `chance=100` 判定是否含寶；`chance==100` 不消耗 LCG，`chance<100` 時 `(chance-1) > 0x62` 直接終止掃描。優先呼叫 `sub_58605B`（耗 1 次 LCG），未命中才 fallback `sub_585B7F`。
  - **空格 `ItemSpot`**（如 Bonus01）：直接呼叫 `sub_58605B`（miss 不 fallback），並消耗對應 LCG 步數。
- **全圖驗證**：319/319 張地圖的 `instId` 皆為唯一且連續 `0..next_inst_id-1`（最大值 124）。例如 `seed=0x12345678` 時：Village00 共 23 個預分配道具（`(3,3)→inst 0 / type 1 Fire`、`(3,9)→inst 1 / type 0 Bomb`），Camp01 共 43 個（`(3,3)→inst 0 / type 1`）。
- **角色初始能力 `Attr/BomberAttr`**：詳 §7.5（`f3/f4` 為初始／最大**水球數**、`f5/f6` 為初始／最大**火力**，由 `CBombOwner::sub_43866E`(+2) 與 `sub_43876E`(+5) 交叉驗證）。
- **最後存活自動結算 `_check_round_outcome()` 與玩家檔案獎勵**：
  - 開局時快照 `had_multiple_players`（`--allow-solo` 或單人局不自動結算）；`team_mode` 直接取自 `.i16` `raw[2] != 1`，`alive_teams = {effective_team(s) for s in alive_slots()}`。
  - `C→S 113 act=4`（受害者死亡）或 `--bubble-timeout` 逾時戳破標記死亡（廣播 `144 act=4`＋`158`）後：**隊制**於存活 `effective_team` 數 `≤ 1` 時結算；**FFA 個人戰**於存活人數 `≤ 1` 時結算。（`act=3`／`act=10`／`act=12..15` 都不是死亡，不直接結算！）
  - **檔案結算**：勝者 `wins += 1`、`exp += 100`、`lucci += 50 * max(1, lucci_multiplier)`、`grade = max(grade, 1 + exp // 1000)`；非勝者 `losses += 1`、`exp += 20`。這些值直接驅動 `CUser`（102/113）與 stage-10 **S→C 20 Top-10**（`(-exp, uid)` 前 10 名）。
  - 觸發時設 `round_ending = True`、取消回合計時器、**拒收後續 107/109/110/111/112/120/123/126/142**（另含道具類 `act=0/10/12/14/15`；回合計時器 `_on_round_deadline` 於 `round_ending` 期間亦為 no-op，延遲 153 回呼 `_finish_delayed_round_end` 觸發時自清 `round_end_handle`），先讓 **S→C 144 act=4＋158** 送達，再經 `round_end_delay`（預設 **4.0 秒**，讓死亡／勝利動畫播完）呼叫 `end_round("round_decided")` → **第 1 批 `153(0,0)`＋大廳 `85(0x81)`**；**第 2 批（切 stage 12 後）完整重建 8 槽**：`93 → 102(全部佔用槽) → 104(全部佔用槽) → 103(全部空槽) → 104(房長) → 109(mapId, mapGroup)`。下次開局於 `start_game` **重新抽 `itemSeed`**，不重用上一局種子。
  - 對局中玩家 `C→S 78` 離房：廣播 `157(slot)` 後，若剩 `< 2` 人**立即** `end_round`，否則重跑 `_check_round_outcome()`（隊制整隊退光亦會自動結算）。
  - **Session 背壓與輸入衛生**：TX 緩衝 `> 1 MiB` 暫停讀取、`≤ 256 KiB` 恢復、`> 8 MiB` 中止連線；RX 除 `bc.MAX_FRAME_BYTES` 單封包上限外，另以 `MAX_RX_BUFFER = 2 * bc.MAX_FRAME_BYTES` 限制在途緩衝；聊天 `sanitize_chat_text` 去控制碼、去前後空白，**前導 `/` 先補一個空白再截斷至 `max_chars`（≤160）**，避免截斷後再補字造成 161 字元。
  - **延遲同步計時器合併**：準備室狀態延遲送出（`load_request_delay`）在 `Session` 上僅保留**單一** `prepare_sync_handle`，重複排程會取消舊 handle（避免 12 人反覆 ready 累積無上限 `TimerHandle` 並在離房後仍持有 Session）；`clear_empty`（153 後 8 槽重建）以 OR 合併，永不因後續普通同步而降級；`leave_room`／斷線一律取消，flush 時再以即時 `room_id` 重查房間；房間層級的延遲 S→C 182 (`load_flush_handle`) 同樣納入 `cancel_round_handles()`，最後一人離房即取消，不留殘存計時器。

##### (7.5) 道具效果、角色能力上限、`CItemSpotOwner` 250 池與水球／死亡狀態機（Milestone 2）

**1. `CItemAttr`（244B RAM stride，`dword_929D70`）欄位語意**

磁碟每筆 `{XOR64 name1(+20), XOR64 iconName(+84), 8×CVarInt fields(+148+12*k)}`，`fields[0..7]` 語意如下：

| 欄位 | 意義 | 備註 |
|---|---|---|
| `f0` | 全域掉落權重 | 總和 12,928；供 32,768B 掉落池裝填 |
| `f1` | 主動道具持有數上限 | **`> 0` 即主動道具**：`sub_44BA5F` **直接取代**手上主動道具，數量設為 `f1`（如 `86 ItemNiddle`×1、`120 Pin`×3、`84 Dart`×3） |
| `f2` | 類別（被動）／主動使用分派（`f1>0`） | 被動：`1`=即時效果（**依序評估 `f3..f6` 四個效果碼**）；`2`=坐騎（`sub_585800`×4＋`sub_4490D0` 依 `name1` 自動補主動道具）；`97`=Treasure、`98`=Alphabet 收集計數；`99`=Lucci 金幣增減（增量=`f3`，下限 0）。主動（`f1>0`）：`sub_586205` 依 `f2` 分派使用行為（見下表） |
| `f3..f6` | 效果碼／參數 | `f2==1` 時為 4 個效果碼（0=無效果）；`f2∈{97,98,99}` 時 `f3` 為計數／金額 |
| `f7` | 死亡／噴裝保留旗標 | **`f7 != 0` 不會被噴出**：`sub_586BC9`（死亡 60% 噴裝）與 `sub_586C9A`（單件噴裝）皆只挑 `f7==0`（如 RedDevil 112、Lucci/Treasure 皆 `f7=1`） |

- **`Attr/ItemAttr` 檔頭**：`(60, 0, 12)` → **`pickup_chance = 60`（%）**，死亡時每件 `f7==0` 持有物以 `rand()%100 < 60` 決定是否噴出；後接 12 組船艦表 `ships`。
- **`f2==1` 即時效果碼（`sub_587178`）**：
  - `1`=水球數 +1（`CBombOwner+2`，`sub_43866E`，上限 `max_bombs`）
  - `2`=火力 +1（`CBombOwner+5`，`sub_43876E`，上限 `max_power`）
  - `3`=溜冰鞋（速度）+1（上限 `max_speed`）
  - `4`=踢鞋 Shoe（`sub_447A85`）、`5`=拳套 Punch（`sub_447AD7`）
  - `6`=火力直接補滿 MaxPower（`sub_4387B3`）
  - `7`=Hollow、`8/9`=Skeleton0/1（自動補 `88 Potion`×3）、`10`=Moonwalk、`11`=Superman（廣播清負面）、`12`=**GreenDevil**（呼叫 `sub_4ED954` → 噴出一件持有物並發 C→S 142）
  - `15`=Skate、`16`=PowerShield、`17`=Goggle、`19`=Camouflage、`21`=QuestionMark（空手時隨機給一種主動道具）、`99`=活動收集物
  - 例：`112 RedDevil = [4,3,3,3]`（踢鞋＋速度 +3，且 `f7=1` 不掉落）。
- **坐騎／變身自動補主動道具（`sub_4490D0` 比對 `name1`，非 `iconName`）**：`Turtle0/Octopus0`→`110 Can`；`RailCar`→`111 Motor`；`AirshipBroken`→`109 Spanner`；`Kart/Kart0`→`127 Nitro`；`Skeleton0/1`→`88 Potion`（僅在空手 `active_type<0` 時填入）。
- **主動道具 `f2` 使用分派（`sub_586205`；伺服器依 `ItemCatalog.use_action_type_ids(f2)` 校驗）**：
  - `f2=11` → `sub_44B89A` **地面陷阱／香蕉**（`107 Bond`×3、`108 Trap`×2、**`120 Pin`×3**、`121..124 Banana1/2/3/8`）：**120 Pin 不是針！** 不可拿來脫困或救人。
  - `f2=21` → **飛鏢**（**`84 Item/ItemDart`×3**）：使用後經 `act=0`／`pre_deducted` 取得 Dart 額度；**C→S 120** 須存活未受困且具有效額度 → **S→C 145 排除發送者**。
  - `f2=25` → **解毒藥水**（**`88 Potion`×3**）：`act=0` 核銷後於伺服器端 `cure_negative` 清除負面狀態。
  - `f2=26` → **彈簧**（**`117 Spring`**，`sub_44B432`）；`f2=33` → **穿透水球**（**`114 HollowBomb`**，對應放球 `0x80` pierce）。
  - `f2=27` → `sub_44B65D` **鑽地機**（**`118 ItemDrill`**）：相鄰 HP==1 FixedBox 或 MovableBox → **C→S 123 `[row,col,(slot<<4)|dir]`**；伺服器核銷（`act=0` 預扣走 `pre_deducted` 不重扣）、`damage_box(-1 HP)`，**全員含發送者回 S→C 154**。
  - `f2=28` → **遙控水球**（**`119 RemoteBomb`**，`sub_44B7A3`）：授予遙控額度供 `107 flags&0x40`／`act=0` 核對。
  - `f2=29` → **護盾**（ItemAttr `f2=29` 含 **`91 ItemShield`** 與 **`125 Blind`**）：**兩段式**——`act=0` 先核銷並武裝 `shield_pending`（記 `f3` 毫秒數）；**`act=10`（`sub_448372`）**才把 `shield_pending` 轉為生效 `shield`；火焰命中後 **`act=11`（`sub_4483E9`，於 `sub_4EDB76` 立即 `sub_57B757` 送出）** 消耗一次護盾（須 `shield` 生效中，不可未開盾直接送 `act=11`）。
  - **主動道具線路先後（RE 核對）**：`CGOBomber::sub_44E498` 先呼 `sub_586205`，再以 **`sub_57B757` 立即送 113 `act=0`**。**Drill** `sub_44B65D` 在 `sub_586205` 內**立即**送 **123** → 線路為 **`123 → act=0`**，故由 123 先扣道具並記 `pre_deducted[(slot, usedTypeId)]`，尾隨 `act=0` 不重扣；**Dart** `sub_44B172 → sub_4E8A2B` 與 **Remote** `sub_44B7A3 → sub_4E8851` 只登記槽位（`sub_4E8A5D` ≥200ms 才 flush）→ 線路為 **`act=0 → 120 / 107|0x40`**，故由 `act=0` 先授 `active_credits` 供後到封包核銷。
  - `f2=23` → `sub_448348 → sub_4F3C7B` **自救針**（**`86 Item/ItemNiddle`×1**）：須受困（`sub_443C2E`），本地 `vtbl+204(self,1)` 後送 **C→S 113 act=3 `[255, flag=1]`**。
  - `f2=45` → `sub_44E8A1` **情侶針**（**`94 Item/ItemCpNiddle`×1**）：須發送者**存活且未受困**（`+50416==0 && !sub_443C2E && vtbl+252==0`）、目標**同隊且受困**且情侶字串相符；表頭 `px,py` 寫**目標**座標，尾段僅 `[u8 targetSlot, u32 msgId]`（現金字串另走 **op 22**）→ **act=12**。
  - `f2=46` → `sub_449AAA` **造型針**（**`95..105`** SJNeedle1..7／CokeNeedle／Needle_Bazzi/Marid/Uni 各 ×1）：須**受困**，本地 `vtbl+204(self,1)` 後送 **act=14 `[sndIdx, flag=1]`**。
  - `f2=47` → `sub_44EB32` **復活幣特效**（**`106 Item/ItemRescueCoin`×1**）：須發送者**未受困**（`!sub_443C2E`）且 **`::j[2002]==14`**（S→C 113 `room.f2002`，非 `.i16 w[2]`）且有 `anim==1` 情侶隊友；**不是自救／復活自己！** 送 **act=15** 後各端只生成 `CGORescueCoinEffect(sender)`＋音效 141。

**2. `Attr/BomberAttr`（11 列，RAM stride 408B）**

磁碟每列為 `str name + 10×i32`：

| 索引 | 名稱 | 意義 | 客戶端讀取點 |
|---|---|---|---|
| `[0]` | `camp` | 陣營（0=一般、1=海盜、2=特殊） | `v3+320` |
| `[1]` / `[2]` | `init_speed` / `max_speed` | 惡魔／變身基礎速度與溜冰鞋上限 | `sub_5C67D9` / `sub_5C67F6`（上限 `sub_5C6C9D`） |
| `[3]` / `[4]` | **`init_bombs` / `max_bombs`** | **初始／最大水球數**（loader 夾至 ≤10） | `sub_5C6813` / `sub_5C6830`（`sub_5C6CAB`）；`sub_43866E` 讀 `CBombOwner+2` 與 `sub_438581` 在場球數比較 |
| `[5]` / `[6]` | **`init_power` / `max_power`** | **初始／最大火力（水柱格數）** | `sub_5C684D` / `sub_5C686A`（`sub_5C6CB9`）；`sub_43876E` 讀 `CBombOwner+5` |
| `[7..9]` | `(10, 100, rollerFrames)` | 保留／UI 常數與每級溜冰鞋幀數 | — |

> **磁碟列序 ≠ 角色編號字尾**：檔案列序為 `C00, C01, C03, C05, C04, C06, C02, C07, C08, C09, C10`，但線路／UI 的 `char_id` **直接以 `408 * char_id` 索引列**（例如 `char_id=6` 就是第 6 列 `Character/C02`：1 球、初始火力 2）。回合開始重置（`0x50A672`）會將溜冰鞋級數 `player+45960` 設為 **1**（而非 `init_speed`）。

| `char_id`（列） | 角色 | camp | 水球 初始/上限 | 火力 初始/上限 | 溜冰鞋上限 |
|---:|---|---:|---:|---:|---:|
| 0 | `C00` | 0 | 1 / 10 | 1 / 7 | 7 |
| 1 | `C01` | 0 | 2 / 7 | 1 / 9 | 8 |
| 2 | `C03` | 0 | 1 / 8 | 1 / 5 | 8 |
| 3 | `C05` | 0 | 1 / 10 | 1 / 8 | 8 |
| 4 | `C04` | 0 | 2 / 9 | 1 / 6 | 8 |
| 5 | `C06` | 0 | 1 / 6 | 1 / 7 | 9 |
| 6 | `C02` | 0 | 1 / 6 | **2** / 7 | 8 |
| 7 | `C07` | 0 | 1 / 9 | **2** / 8 | 8 |
| 8 | `C08` | 1 | **3** / 9 | **3** / 7 | 9 |
| 9 | `C09` | 1 | **3** / 9 | **3** / 8 | 9 |
| 10 | `C10` | 2 | 2 / 9 | 1 / 7 | 9 |

`emu_server.py` 以 `PlayerLoadout.from_bomber()` 在開局依各槽 `char_id`（op89 限定 `0..10`，`12` 隨機由伺服器解析）建立權威能力，111→141 拾取呼叫 `apply_pickup`（**騎乘時 `sub_587F30` 只指派池所有權並回 0、不套用任何效果**，因此伺服器對騎乘中的拾取**不得移除地面道具**，僅回 141 讓客戶端停止 200ms 重送；舊行為會讓騎乘玩家走過即永久刪除道具）；142→181 與 113 act=4 噴裝**僅釋出 `picked_owner` 池所有權，不扣任何能力值**（RE：`sub_586BC9`／`sub_586C9A` 只改池 `ownerUid`，`sub_4EACF6→vtbl+196(sub_44A0C8)` 只清坐騎/動畫與通知元件、不設 `+12604=1`，皆不扣水球/火力/溜冰鞋/主動道具；`bnb_sim.release_item` 保留為 no-op 鉤子）；107 放球以 `live_bomb_count(slot) < bombs` 把關並用 `power` 覆寫 S→C 138 `low4`。

**3. `CItemSpotOwner`（`map+20016`）250 格道具池**

池基底在 `owner+50204`，共 **250 筆 × 20B**：

| 偏移 | 名稱 | 讀寫函式 |
|---:|---|---|
| `+0` | `active`（0/1） | `sub_5857A5`；`sub_58575B`/`sub_585780` 設 1 |
| `+4` | `ownerUid`（玩家 `uid/slot`；**`0x80000000`** = 已釋出／地面／噴出中） | `sub_586BC9` / `sub_586C9A` 比對並改寫 `0x80000000` |
| `+8` | **`typeId`**（`CItemAttr` 索引） | `sub_585731` 讀取（`idx>249` 或 `poolCount<=idx<125` 回 -1）；`sub_585715` 寫入 |
| `+12` | **`col`** | `sub_5856C8(pool, idx, col, row)` 寫入；`sub_5856EA` 第二輸出 |
| `+16` | **`row`** | `sub_5856C8` 寫入；`sub_5856EA` 第一輸出（`sub_458500` 據此設像素 `(40*col, 40*row+39)`） |

- 破箱預分配道具佔用 `0 .. next_inst_id-1`（`< 125`）；**線路上的 `instId` 就是這個池索引 `poolIdx`**，`sub_458500` 以 `sub_437FB8(item+84, poolIdx)`、`sub_437FB8(item+96, typeId)` 建立 `CGOItem`。
- 可噴裝目標格（`sub_4E10A1`，供 `sub_4E1424`／`sub_4E154E` 使用）：**排除玩家自身所在格**、硬牆／箱子、已有道具或有水球的格子；死亡多件噴裝（`sub_4E1424`）以 `sub_4E1377` 依距離排序取前 `n` 格。

**4. 水球受困 → 救援／自救 → 戳破死亡 完整狀態機（含主動針類與復活幣特效）**

```text
[火焰命中無護盾；或有坐騎撞到幽靈（先送單向 C→S 126 [ghostSlot 0..7]，無 S→C；無坐騎撞幽靈直接走右側 act=4 死亡）]
   ──C→S 113 act=2 [u32 tileVal,u32 tick] (sub_44DA8F)──▶ TRAPPED (anim 56; +46568=0)
                                                          │ S→C 144 act=2 (0B 尾段 → 其他端 vtbl+200=sub_44DA8F)
   ┌────────────────────┬─────────────────────────┬─────────────────────────┬───────────────────┐
   │ <200 tick 同隊碰到 │ 受困者用 86 自救針      │ 受困者用 95..105 造型針 │ ≥200 tick 逾時 / 敵隊碰到(≤96px) / NPC
   │ (同 effective_team │                         │                         │
   │  且距離 ≤64px)     │                         │                         │
   │ (受害者 sub_4F3D22)│ (f2=23, sub_4F3C7B)     │ (f2=46, sub_449AAA)     │ (受害者 sub_4F3D22/sub_4EE839)
   ▼                    ▼                         ▼                         ▼
 C→S 113 act=3         C→S 113 act=3              C→S 113 act=14            本地 sub_586BC9(60%, f7==0) + sub_4EACF6
 [rescuerSlot, flag=0] [255, flag=1]              [sndIdx, flag=1]          （僅釋出池，【不扣能力】）
 已本地 vtbl+204(self,0) 已本地 vtbl+204(self,1)   已本地 vtbl+204(self,1)    C→S 113 act=4 [killer|255,n,{row,col,instId}...]
   ▼                    ▼                         ▼                         ▼
 S→C 144 act=3 [0]     S→C 144 act=3 [1]          S→C 144 act=14 [sndIdx,1]  伺服器驗證持有權/重排無效格（不扣能力）→【全員】：
 給【其他端】           給【其他端】(扣 86×1)      給【其他端】(扣 95..105×1)  ① S→C 144 act=4（記 killer、sub_4E2234 生地面物、音效28）
   │                    │ (+46164=33 tick 無敵)   │                          ② S→C 158 [slot] → sub_4E0C44 → sub_44A253
   │  （另：act=13 無尾段受困脫困 → 其他端 5B；存活未受困隊友可用 94 情侶針送 act=12 →【全員】含目標脫困，本人 +u32 msgId）
   └──────────────▶ ALIVE（存活，不結算）◀─────────┘                          │（唯一設 player+50416=1！anim 43）
                                                                              ▼
                                                                            DEAD → _check_round_outcome() → 延遲 S→C 153

【獨立特效，非死亡分支！】存活且【未受困】玩家在 f2002==14 房間持 106 復活幣（f2=47, sub_44EB32）：
   C→S 113 act=15 [remaining≤1, 106, v9, (u32 msgId, u8 localIdx, [str 僅 localIdx!=255]) if v9>0]
   → 伺服器扣 106×1（不修改 dead_slots / trapped_slots！）
   → S→C 144 act=15：其他端 5B；本人 5B+[v9, (u32 msgId if v9>0)] → 全員生成 CGORescueCoinEffect + 音效 141

【移動與護盾（皆給其他端 S→C 144）】
   act=8 (0x80|slot)  0B 尾段 → SetPos + vft+156/176
   act=9 (0x90|slot) +3B [b0,b1,b2] → SetPos + sub_4470E1(v, b2>>4, b2&0xF, b0, b1)
   act=10 (0xA0|slot) 0B 尾段 → sub_448372：act=0(ItemShield 91) 武裝 shield_pending → shield 生效
   act=11 (0xB0|slot) 0B 尾段 → sub_4483E9：擋下一次火焰並【消耗 shield】（非移動鏡像！）
```

> **道具核銷為「全有全無」（sub_44E498 授權）**：客戶端只有在本地確實持有該主動道具／現金數時才會走到 `sub_57B757`，因此伺服器對 `act=0` 必須**先驗證全部請求的扣抵**（`activeUsed` 對 `active_type/active_count`、`cashUsed` 對 `cash_items[typeId]`）**再一次扣除**；任一不足即整個請求丟棄，**不得**先扣主動道具才發現現金不足，也不得在未付款時授予飛鏢／遙控額度、解毒或 `shield_pending`（否則可偽造免費道具）。唯一例外是 Drill 的 `pre_deducted`：`123` 已先扣，尾隨 `act=0` 只清標記不重扣。
>
> **回合結束鎖（`round_ending`，S→C 153 前的 `round_end_delay`）**：此時本地對局已結束，`sub_44E498` 不再執行，因此 `act=0/10/12/14/15` 一律丟棄；C→S **109（重排引信／立即引爆）**、110（推箱）、112（踢球）、107/120/123 亦一律丟棄，任何在回合決定後重播的棋盤變更都不會被套用（不得武裝護盾、不得核銷道具、不得救人／吃救援幣）；`act=1/2/3/4/13` 等已在途的氣泡／火焰反應與 `act=8/9` 位置同步仍可重播並轉發 S→C 144，避免客戶端殘留動畫不同步。

> **FFA 與隊制判定（準備室服裝色 ≠ 局內隊號）**：所有「同隊／敵隊」與勝負比較一律用 `effective_team(slot)`——`.i16` `raw[2]==1`（如 Village00 298）為 FFA，`effective_team(slot)=slot`，任何其他玩家皆為敵方；要測「同隊碰撞救人 vs 敵隊戳殺」必須使用 `raw[2]>=2` 的隊制圖（如 ExVillage02 72）。注意準備室 `slot_bits` byte2／op88／S→C 105 在 FFA 圖是**服裝色 `0..7`**（`sub_4D315F` 一般模式回傳 `slot`、`sub_4D4434` 只更新外觀色），**不可在 FFA 鎖成 0**，也不可把服裝色誤當局內隊號寫進 S→C 113 出生 tuple b3；只有 `raw[2]>=2` 隊制圖才在 op87／op88 限制色號 `< team_count`（op87 夾取變更者**先 104 後 109**）。

- **推翻的早期假說（實作時切勿回退）**：
  - `sub_446157` 是 `IsRemote`（`player+45936 < 0`），`sub_446195` 才是本地操作玩家（`0 <= +45936 < 2`）；不是「是否騎乘坐騎」。
  - `act=3` **不是死亡**，而是脫困存活；`act=4` 不是批次拾取道具，而是死亡噴裝（地面道具拾取一律走 **C→S 111 → S→C 141**）。
  - **C→S 126 不是「用針戳水球」**：它是 `sub_4F3D22` 非受困分支撞上 8×2500B **`Game/Ghost` 幽靈池**（S→C 156 `sub_4ECDDB→sub_456811` 建立／157 `sub_4ECEF0` 設 `anim=17` 消散；舊誤名 `Game_TeamFlagSync` / `Game_PlayerDisconnect`）重疊 ≥400px² 的單向通知，沒有對局 S→C 126，也不扣針；有坐騎只破坐騎並進水球（act=2），無坐騎直接死亡（act=4 killer=255）。
  - **act=15 不是自救復活**：`sub_44EB32` 明確要求 `!sub_443C2E(this)`（發送者未受困）且 `::j[2002]==14`，S→C 144 case 15 只播 `CGORescueCoinEffect`，不會清除死亡／受困旗標。
  - **噴裝不扣能力**：`sub_586BC9`／`sub_586C9A` 只把 `CItemSpotOwner` 持有權改為 `0x80000000`，從不扣水球／火力／溜冰鞋／踢鞋／拳套／主動道具數量。
  - **C→S 123 Drill 的回應是 S→C 154，不是 123**：`CGameStage::sub_4F672F` case 154 → `sub_4ECD11`；S→C 123 只有基底 `CStage` 條目，對局收到會丟棄。破箱時 `damage_box` 已生成預分配掉寶，**不可再 `pop(item_cells)` 或補發 142/151/181**。
  - **S→C 141 Lucci 尾 2B 是 `(multiplier, pcroomFlag)`**：一般房必須為 **`(1, 0)`**；舊稿 `(0, 0)` 會把 `sub_447E6C` 金幣乘成 0。
  - **`act=11` 是護盾消耗（`sub_4483E9`），不是移動**：移動為 `act=8`（0B）／`act=9`（3B）；護盾展開為 `act=10`（`sub_448372`），且須先由 `act=0` 使用 ItemShield 91。
  - 若受困玩家 AFK／斷線未送 `act=4`，`emu_server.py` 以 `--bubble-timeout`（預設 **7.5 秒**，`0` 停用）在伺服器端補跑 `_pop_trapped_player`（同樣對全員發 `144 act=4`＋`158` 並結算）。

---

---

## 8. C→S（客戶端 → 伺服器）完整封包目錄

> 以下由 `protocol/opcodes.json` 自動渲染。除特別標明 `UDP` 或 `Connect` 外，皆為 **TCP Normal Mode 2**（欄位已含 Mode 2 純量 XOR；整段再經 `ctr` 滾動 XOR 與 CRC-8）。
> 僅因區域變數棧位址不同而產生的重複變體已自動合併；`local` 表示客戶端區域變數（如輸入框文字、計算結果）。

### 8.1 C→S 總覽表

| Op (Dec) | Hex | 傳輸 | 名稱 / 說明 | 發送點數 | 主要欄位（第一變體） |
|---:|---:|---|---|---:|---|
| 0 | `0x00` | TCP/UDP | [TCP] Handshake_ClientHello：TCP 握手：用戶端資源/版本雜湊（4×u32，sub_5A1E40）; [UDP] GameUdp_MoveState0：CGameStage UDP 上行 0（sub_4E9554，總長 8B 含 u16 op）：u8(localSlot^peerByte(slot)), raw[4] packedState(LE), u8 seq(byte_96EDC4++) | 3 | `u8 (localSlot ^ peerByte(slot))`, `raw[4] packedState LE (slot\|x<<4\|y<<14\|act<<24)`, `u8 seq` |
| 1 | `0x01` | UDP | [UDP] GameUdp_ActionSync1：CGameStage UDP 上行 1（sub_4E9554，總長 13B）：u8 localSlot, u8 slot, u8 peerByte(slot), u8 act, u16 x, u16 y, u8, u8, u8 | 1 | `u8 localSlot`, `u8 slot`, `u8 peerByte(slot)`, `u8 act` |
| 2 | `0x02` | TCP/UDP | [TCP] Handshake_Phase2：連線階段封包 2（sub_5D8BD8）; [UDP] GameUdp_TileSync2：CGameStage UDP 上行 2（sub_4E8FDD，總長 9B）：u8 localSlot, u8((slot<<4)\|(f4&0xF)), u8 f8, u16 x, u16 y | 2 | `u8 localSlot`, `u8 ((slot<<4)\|(attr&0xF))`, `u8 f8`, `u16 x` |
| 3 | `0x03` | TCP/UDP | [TCP] NewUser_CheckId：新手註冊視窗檢查帳號 ID（str accountId [+ u8]，CNewUserDlg::sub_498367 / sub_496AA6；NotValidID2 / ErrWrongId）; [UDP] GameUdp_MoveStateEx3：CGameStage UDP 上行 3（sub_4E9554，總長 26B）：u8 srcCheck, raw[4] packedState, raw[16], u8, u8, u8 seq | 4 | `u8 srcCheck`, `raw[4] packedState LE`, `raw[16] extra`, `u8 f64` |
| 4 | `0x04` | TCP/UDP | [TCP] NewUser_RegisterSubmit：新手註冊視窗送出註冊資料（CNewUserDlg::sub_4985CD：5×str + u8；CNewUserDlgChina::sub_496D15：u8 step(1/2) + str…）; [UDP] GameUdp_MsgCache4：CGameStage UDP 上行 4（sub_57928D ≥50ms）：u8 localSlot, u16(obj+104)&0xFFFF + vtbl+136 虛擬編碼 | 6 | `u8 localSlot`, `u16 objId`, `vtbl+136 virtual payload` |
| 5 | `0x05` | TCP | [TCP] Channel_Select：選擇要進入的頻道（u8 world, u32 channel，CSelectServerStage::sub_56AF39；台版 Feat(6)=F 無尾端 u16 → S→C 7） | 1 | `u8 world`, `u32 channelIndexInWorld` |
| 6 | `0x06` | TCP | [TCP] Channel_TransferAuth：導向重連後在 stage 10 驗證（收到 S→C 7 並完成新連線 Stage A 後立即送出，無 Stage B）：頻道版 sub_5D893D = u8 n × {str acct, u32 uid_v18, u32 v23}（來自 S→C 4 的 v18/v23）+ u8 flag + u32 localSk1 + u32 localSk2（尾兩個 u32 來自 dword_92AAEC+888/892，非 S→C 4 下發）；伺服器以 (acct[0], uid_v18[0]) 核銷導向票券後回 S→C 16 + S→C 13；房間版 CLobbyStage::sub_4C55BA = u8 n × {str acct, u32 k1} | 4 | `u8 acctCount`, `acctCount * {str accountId, u32 uid_v18 (from S2C 4 v18), u32 v23 (from S2C 4 v23)}`, `u8 … |
| 7 | `0x07` | TCP | [TCP] CrashInfo_Or_ServerReq：上傳 CA_Crash_info.nfo（str，sub_5A885A / sub_5D090B）；注意選頻道是 C→S 5，不是 op 7 | 2 | `str` |
| 8 | `0x08` | TCP | [TCP] Channel_PongReply：回覆 S→C 9（sub_5D06FA / sub_5D137C：u8 hasBlob(1/0), u32 len, [raw[len]]） | 2 | `u8`(**1**) → `u32`(local) → `raw[len]` |
| 9 | `0x09` | TCP | [TCP] Channel_HashQuery：回報本地 channel2_%03d%s.ssd 的 Adler32(init=0)（u32 sub_5D3C81 → 伺服器回 S→C 76；於 S→C 4 尾端或收到 S→C 75 時送出） | 4 | `u32 localChannelAdler32` |
| 10 | `0x0A` | TCP | [TCP] Login_CheckIdOrKick：帶 str：檢查帳號可用性（對應 S→C 5）；空負載：確認踢除重複登入（sub_567400 code 2） | 7 | **⟳ 迴圈開始** → ↳ `str` → **⟲ 迴圈結束** |
| 11 | `0x0B` | TCP | [TCP] Login_WebTokenAuth：單帳號網頁登入 GI= token 驗證（sub_5D85A0） | 1 | `encstr(seed=0x11223344)` → `encstr(seed=0xAABBCCDD)` → `raw[16]` → `u32`(arg3) |
| 12 | `0x0C` | TCP | [TCP] Login_RegisterAccount：註冊新帳號（u8=1 + 5×str + 2×u32，對應 S→C 6） | 1 | `u8`(**1**) → `str` → `str` → `str` → `str` → `str` → `u32`(ret(sub_4A0462)) → `u32`(?) |
| 13 | `0x0D` | TCP | [TCP] Lobby_StageEnter：進入 Lobby/Session 階段通知（空負載，sub_4BF661/0x4C1944） | 2 | （空負載，僅 opcode） |
| 14 | `0x0E` | TCP | [TCP] Ping_KeepAlive：背景心跳（u32 timeGetTime, u32 counter=[*dword_974D8C+24]，sub_5AA9CC；亦標誌前一批切 Stage 封包已處理完畢） | 1 | `u32 timeGetTime`, `u32 counter ([*dword_974D8C+24])` |
| 16 | `0x10` | TCP | [TCP] Chat_Public：公開聊天/一般喇叭（str msg，經 filterstr 過濾；防洗頻累計 6 次禁言 30 秒 CantChat30Sec，sub_4AD598） | 2 | `str` |
| 20 | `0x14` | TCP | [TCP] Chat_Whisper：密語（str 目標暱稱, str msg，sub_4AD598；本地回顯 sender -> target : msg；僅同 (world, channel) 在線玩家可送達，跨頻道/離線回 S→C 24 [u8 0, str nick] NotInSameChannel） | 1 | `str` → `str` |
| 21 | `0x15` | TCP | [TCP] Room_Invite：邀請入房（u16 roomNo, u32 roomId, str 目標暱稱, [u8 flag]，CChattingStage::sub_4B4F83 / CPrepareStage::sub_4DB16C） | 4 | `u16`(ret(sub_4B1695)) → `u32`([g+368]) → `str` → `u8`(**1**) |
| 22 | `0x16` | TCP | [TCP] TCP_C2S_22 | 12 | **⟳ 迴圈開始** → ↳ `u8`(ret(sub_43827E)) → ↳ `str` → **⟲ 迴圈結束** |
| 27 | `0x1B` | TCP | [TCP] TCP_C2S_27 | 1 | `u32`(arg1) → `u16`(arg2) |
| 28 | `0x1C` | TCP | [TCP] TCP_C2S_28 | 1 | `u32`(arg1) → `u16`(arg2) |
| 29 | `0x1D` | TCP | [TCP] TCP_C2S_29 | 1 | `str` → `str` |
| 31 | `0x1F` | TCP | [TCP] Handshake_AccountList：帳號清單（u8 count≤2，每筆 encStr(0x11223344)+encStr(0x44332211)，sub_5D8494） | 1 | `u8`(?) → **⟳ 迴圈開始** → ↳ `encstr(seed=0x11223344)` → ↳ `encstr(seed=0x44332211)` → **⟲ 迴圈結束** |
| 32 | `0x20` | TCP | [TCP] TCP_C2S_32 | 1 | `u8`(?) → **⟳ 迴圈開始** → ↳ `str` → ↳ `u8`(?) → ↳ `u32`(?) → **⟲ 迴圈結束** |
| 33 | `0x21` | TCP | [TCP] TCP_C2S_33 | 1 | `u8`(?) → `u8`(?) → **⟳ 迴圈開始** → ↳ `encstr(seed=0x11223344)` → ↳ `encstr(seed=0x44332211)` → ↳ `str` → ↳ `u… |
| 34 | `0x22` | TCP | [TCP] TCP_C2S_34 | 2 | `u8`(?) → `str` |
| 35 | `0x23` | TCP | [TCP] TCP_C2S_35 | 1 | `str` → `str` → `str` → `str` → `str` → `u8`(?) → `str` → `str` |
| 36 | `0x24` | TCP | [TCP] TCP_C2S_36 | 1 | `str` → `str` → `u8`(?) |
| 37 | `0x25` | TCP | [TCP] TCP_C2S_37 | 1 | `u8`(**0xB**) → `u32`(**0**) |
| 38 | `0x26` | TCP | [TCP] TCP_C2S_38 | 1 | `u8`(?) → `u8`(?) → **⟳ 迴圈開始** → ↳ `str` → ↳ `u32`(ret(sub_5D92A8)) → **⟲ 迴圈結束** → `u8`(?) → `u32`([*u32(dw… |
| 40 | `0x28` | TCP | [TCP] MapUnlock_Request：stage 10 CSelectServerStage OnEnter（sub_56DBA5 → sub_4A29A1）即送出（u8(0)，早於 S→C 16/13！先清空地圖解鎖表 sub_4A2776 → 伺服器僅回 S→C 50 + S→C 20 Top10；stage 10 無聊天窗 handler，歡迎 S→C 21 延至 stage 11 OnEnter C→S 64/80/301；切勿回 S→C 78/82/85/86，stage 10 會直接丟棄） | 1 | `u8 zero` |
| 44 | `0x2C` | TCP | [TCP] TCP_C2S_44 | 1 | `u8`(?) → `u32`(?) → `u32`(?) |
| 46 | `0x2E` | TCP | [TCP] TCP_C2S_46 | 1 | `str` → `str` → `str` |
| 47 | `0x2F` | TCP | [TCP] TCP_C2S_47 | 1 | `str` → `str` |
| 64 | `0x40` | TCP | [TCP] Lobby_RoomPageReq：CLobbyStage OnEnter（sub_4C99DC → sub_4A48F2）請求同房間 channel 目錄分頁（u16 startRoomNo，0=從頭 → S→C 82 × N，每頁 50 房 [start, start+50)，各 (world, channel) 擁有獨立 room_no 空間） | 1 | `u16 startRoomNo` |
| 65 | `0x41` | TCP | [TCP] TCP_C2S_65 | 1 | `u8`(?) → `str` → `str` → `u8`(?) → `str` → `u8`(?) → `str` → `u16`(**0**) → `str` → `u8`(ret(sub_543D38)) |
| 66 | `0x42` | TCP | [TCP] TCP_C2S_66 | 7 | `str` → `u8`(**0**) |
| 67 | `0x43` | TCP | [TCP] Lobby_QuickJoin：大廳斜線指令快速進房（u16 roomNo, u32 roomId，CLobbyStage::sub_4C50C4） | 2 | `u16`(ret(sub_4B1695)) → `u32`(?) |
| 68 | `0x44` | TCP | [TCP] Chat_MacroSlotSave：巨集／自動回覆槽位儲存（多為 str + u8；sub_53DEEA 先送 C→S 290，再送 68，條件成立時另送 C→S 293） | 4 | `str` |
| 69 | `0x45` | TCP | [TCP] TCP_C2S_69 | 1 | `u32`(arg1) |
| 70 | `0x46` | TCP | [TCP] UserInfo_Request：查詢玩家個人資訊（u8 type=2, str 暱稱/帳號 → S→C 70 PUserInfoResult） | 4 | `u8`(**0**) → `str` |
| 71 | `0x47` | TCP | [TCP] User_WhereIs：查詢玩家所在位置（sub_4A63C9 → S→C 71）。【已修正】sub_4A63C9 簽名為 void __stdcall sub_4A63C9(int a1)，直接以 CSendPacketBase::sub_695630 寫入 a1，並非「localAccountIdx」。三個呼叫端：CSelectUserDlg（選角對話框，索引經 sub_5D949D 驗證範圍）、以及兩處僅在 sub_59DBD9()==128（頻道模式）時才發送的分支。因此此 u8 欄位只在頻道模式 128 存在，語意為「選取的目標索引」，確切對應關係尚未確立。 | 1 | `u8 a1  (僅頻道模式 128；sub_695630 直接寫入)` |
| 72 | `0x48` | TCP | [TCP] Chat_MegaphoneColor：彩色喇叭（u8 1..5 喇叭種類, u8 15=喇叭道具類型, str msg，sub_4A3E36；無庫存彈 CNoSpeakerDlg） | 1 | `u8`(arg1) → `u8`(local) → `str` |
| 73 | `0x49` | TCP | [TCP] TCP_C2S_73 | 2 | `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(ret(sub_4879BC)) → **⟲ 迴圈結束** |
| 74 | `0x4A` | TCP | [TCP] TCP_C2S_74 | 1 | `u8`(arg1) → `u8`(arg2) |
| 75 | `0x4B` | TCP | [TCP] Room_CreateDialog：一般大廳建房對話框 CCreateDlg 送出（CNormalLobbyStrategy::sub_4CD379：str title, str password, u8 mode, u8 nLocal × u8 charOr12, u8 f2002, u32 mapGroup → S→C 79；非房長建房是 C→S 81） | 5 | `str title`, `str password`, `u8 mode`, `u8 nLocal (1..2)` |
| 76 | `0x4C` | TCP | [TCP] Lobby_JoinRoom：加入房間（sub_4C4D93 無密碼房：u16 roomNo, u32 roomId, [u8 if mode==128]；sub_4C7D37 密碼對話框 CSessionPasswdDlg：u16 roomNo, u32 roomId, [u8 if mode==128], str password, u8 nAcc × u8 charOr12 → S→C 80） | 2 | `u16 roomNo`, `u32 roomId`, `[u8 flag if channelMode==128]`, `password-dialog variant (0x4C7D37): str passw… |
| 77 | `0x4D` | TCP | [TCP] TCP_C2S_77 | 1 | `u8`(arg1) → **⟳ 迴圈開始** → ↳ `u8`(?) → **⟲ 迴圈結束** → `u8`(?) |
| 78 | `0x4E` | TCP | [TCP] Room_LeaveOrResultConfirm：準備室離房或結算畫面確認（空負載，sub_5AA580；客戶端本地切 stage 11 並觸發 CLobbyStage OnEnter 重送 64+80+301 → 伺服器回 S→C 78 在線名單，對同房成員廣播 103 離開+104 或房空時 86） | 1 | （空負載，僅 opcode） |
| 79 | `0x4F` | TCP | [TCP] Room_UpdateSetting：房長修改房間設定（str, u8, u8 count…，sub_4C070B） | 1 | `str` → `u8`(arg2) → `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(**0xC**) → **⟲ 迴圈結束** → `u8`(arg3) → `u32`(ret(sub_4DF1D3)) |
| 80 | `0x50` | TCP | [TCP] Lobby_UserPageReq：CLobbyStage OnEnter（sub_4C99DC → sub_4A496F）請求同頻道在線玩家分頁（u16 startUserIdx → S→C 78 sub_5935DC 名單；每頁硬上限 12 筆、pageSlot 0..11，否則覆寫 12×28B 固定陣列） | 1 | `u16 startUserIdx` |
| 81 | `0x51` | TCP | [TCP] Room_CreateNormal：一般大廳快速/舊版建立房間（u8 nPlayers × u8 charOr12 + u32 createFlags，CNormalLobbyStrategy::sub_4CCCE2 → S→C 79） | 1 | `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(**0xC**) → **⟲ 迴圈結束** → `u32`(ret(sub_4DF1D3)) |
| 82 | `0x52` | TCP | [TCP] TCP_C2S_82 | 2 | `u16`(ret(sub_4B1695)) → `u32`([*u32(dword_929A74)+7880]) |
| 83 | `0x53` | TCP | [TCP] TCP_C2S_83 | 2 | （空負載，僅 opcode） |
| 84 | `0x54` | TCP | [TCP] TCP_C2S_84 | 2 | `str` → `str` → `u8`(arg3) → `u8`(arg4) |
| 86 | `0x56` | TCP | [TCP] Room_ReadyOrStartReq：非房長在準備室按主按鈕 0xDAC（sub_4DBB9B → sub_4D5B2F：u8 flag, u32 mapGroupCookie；CChattingStage::sub_4B2350 為單 u8 變體） | 2 | `u8 flag`, `u32 mapGroupCookie ([*dword_96EB20 + 136])` |
| 87 | `0x57` | TCP | [TCP] Room_SelectMap：準備室房長選圖（u16 mapId, u32 mapGroup，sub_4D1E59 → S→C 109 + Lobby 85 mask 0x02） | 2 | `u16 mapId`, `u32 mapGroup` |
| 88 | `0x58` | TCP | [TCP] Room_SetTeamColor：準備室換隊/服裝色（u8 (slot<<4)\|(color&0xF)，CPrepareStage::sub_4D2A67 / sub_4B8475，等待態=6 → S→C 105；隊制圖 raw[2]>=2 限 color<team_count，FFA 圖 raw[2]==1 為服裝色 0..7〔sub_4D315F/sub_4D4434〕，局內敵我另由 S→C 113 spawn b3 effective_team 決定） | 2 | `u8 (slot<<4)\|(color&0xF)` |
| 89 | `0x59` | TCP | [TCP] Room_SetSlotOrChar：準備室換槽位/角色（u8 slot, u8 charId，CPrepareStage::sub_4D2AFD，等待態=5 → S→C 106；伺服器校驗 0<=charId<len(BomberAttr)=11（即 0..10），12=隨機角色由伺服器解析為單一有效 id 廣播，其餘越界值拒絕，不可直接 &0x3F 以免 sub_4F5263 讀 408*charId 越界） | 3 | `u8 slot`, `u8 charId (0..10 valid BomberAttr rows; 12=random; others rejected)` |
| 90 | `0x5A` | TCP | [TCP] Room_ReadyToggle：準備室準備/取消準備（u8 (slot<<4)\|(ready&0xF)，CPrepareStage::sub_4D2BB8，等待態=2 → S→C 107） | 2 | `u8 (slot<<4)\|(ready&1)` |
| 91 | `0x5B` | TCP | [TCP] Room_BanVoteStart：發起強制退場投票（u32 目標UID, u8 原因，sub_4B4A3E / sub_4DAE65；SureToBan） | 2 | `u32`(?) → `u8`(ret(sub_5A6483)) |
| 92 | `0x5C` | TCP | [TCP] Room_BanVoteCast：強制退場投票表決（u32 目標UID, u8 是否同意，sub_4B3310；BanAgree） | 2 | `u32`(local) → `u8`(**0**) |
| 93 | `0x5D` | TCP | [TCP] Room_GameStart：房長按「遊戲開始」按鈕 0xDAC（sub_4DBB9B → sub_4D5DB1 → sub_4DF2EC + u32 mapGroupCookie；經 sub_5D8174 節流發送，客戶端進入等待態 3 並停用按鈕；失敗回 S→C 112(code!=0)，成功回 S→C 109 + 113 載圖） | 1 | `if mapGroupIdx(n8) != -1: {u32 mapGroupIdx, u32 mapSubIdx(sub_4DDB1E), u8 zero, u32 curMapGroup(this+15), … |
| 94 | `0x5E` | TCP | [TCP] Room_SetTitle：修改房間名稱（str 房名，InvalidRoomName / CurseWarnMsg → S→C 93 + Lobby 85 mask 0x10） | 3 | `str` |
| 95 | `0x5F` | TCP | [TCP] Prepare_SlotGridAction：準備室槽位格點動作（u8 slot, u8 a3, u8 a4, u16 a5，CPrepareStageGuild::sub_4D2716；注意 CGameStage/CItemBoxOwner 另有同號 C→S 95 變體） | 6 | `u8 slot`, `u8 a3`, `u8 a4`, `u16 a5` |
| 96 | `0x60` | TCP | [TCP] Practice_StartOrSlotCfg：練習模式準備室設定/開始（CPrepareStagePractice::sub_4D0627：u8 idx(按鈕 3600/3700 系列), u8 isRandom；僅在場 ≤2 人時發送） | 1 | `u8 idx (btn 3700+i → i,0 or 3600+i → i,1)`, `u8 isRandomOrPractice` |
| 97 | `0x61` | TCP | [TCP] Chat_SecondaryTab：第二聊天分頁訊息（str msg，sub_4AD598） | 1 | `str` |
| 98 | `0x62` | TCP | [TCP] Room_DetailInfoRequest：房間詳細資訊請求（sub_4B8E1D：u8，對應 S→C 83 Room_DetailInfoResult） | 1 | `u8`(arg1) |
| 99 | `0x63` | TCP | [TCP] TCP_C2S_99 | 1 | `u8`(local) → `u16`(?) → `u32`([local]) → `u32`([local+4]) → `u32`([local+8]) → `u32`(?) → `u32`(?) → `u32`(?) |
| 100 | `0x64` | TCP | [TCP] Room_SlotInfoRequest：準備室槽位資訊請求（sub_558142：u8 n3 + u32(this+4120) + u8 sub_55CDA8()） | 1 | `u8`(arg1) → `u32`([this_arg+20]) → `u8`(ret(sub_55CDA8)) |
| 101 | `0x65` | TCP | [TCP] Room_MemberNameRequest：準備室成員名稱請求（sub_55B5B0：單一 str） | 1 | `str` |
| 103 | `0x67` | TCP | [TCP] TCP_C2S_103 | 1 | `u8`(?) → `u8`(ret(sub_5ED23E)) |
| 104 | `0x68` | TCP | [TCP] Lobby_RoomSlotUpdate：房內槽位狀態變更（sub_4BE3C5：u16(this+520) + u32(this+524) + u8 a2） | 1 | `u16`([this_arg+520]) → `u32`([this_arg+524]) → `u8`(arg1) |
| 105 | `0x69` | TCP | [TCP] Lobby_PermissionChange：房內權限/期間設定變更（sub_476AD6：str(this+6284) + u16 + u8 + str(sub_4641FF)；字串 ChoosePeriod / ChoosePermission / InsertReason） | 1 | `str` → `u16`(local) → `u8`(local) → `str` |
| 106 | `0x6A` | TCP | [TCP] TCP_C2S_106 | 1 | （空負載，僅 opcode） |
| 107 | `0x6B` | TCP | [TCP] Game_BombPlace：對局放置/踢丟水球請求（sub_4E8AEF ← sub_4E9399 200ms flush；u8 slot, u32 bombId, u8 row(≤12), u8 col(≤14), u8 bombType, u8 flags(low4=power, 0x80=pierce 穿透, 0x40=遙控/特殊球, 0x20=拳套丟球)；若 0x20 加 u8 row2,u8 col2,u8 moveVal,u16 extra10 → 9B/14B；普通放置已本地預測(bombKey=-1)，踢丟未執行；伺服器核對發送者鄰近格(Chebyshev≤1)、非硬牆/箱/同格活球、0x20 須持拳套且擁有該活球，依 Attr/BomberAttr + 已拾取道具校驗同場水球上限並以權威火力覆寫 low4，指派 bombKey 後對全員廣播 S→C 138） | 11 | `u8 slot`, `u32 bombId`, `u8 row (0..12)`, `u8 col (0..14)` |
| 108 | `0x6C` | TCP | [TCP] Game_SlotEvent10：對局槽位事件佇列（sub_4E8DC1 ← sub_4E9399：u8 slot\|a<<4, u16 b, 4×u8, u16 c → 9B） | 1 | `u8 slotAct (low4=slot, hi4=a)`, `u16 b`, `u8 v0`, `u8 v1` |
| 109 | `0x6D` | TCP | [TCP] Game_BombHitOrStuck：水球中飛鏢提前引爆或撞牆卡住上報（CGOBomb::sub_443339 / 發鏢預測：u16 bombKey, u8 row, u8 col, u16 delayMs(毫秒，0=立即引爆；飛鏢預測送 2*(100-lag) 或 1200*distPx/1000 - 2*lag) → 6B；立即發送 sub_57B757；delay==0 時伺服器對全員回 S→C 137 kind=1） | 7 | `u16 bombKey (bomb+112)`, `u8 row`, `u8 col`, `u16 delayMs (0=detonate now)` |
| 110 | `0x6E` | TCP | [TCP] Game_PushGroundObject：推地面可動物件請求（sub_4E8D41 ← sub_4E88BC 同一狀態連續 >5 幀防抖：6×u8=[objKey,fromRow,fromCol,toRow,toCol,slot]；發送端未本地執行；伺服器核對玩家緊鄰起點、每箱 ≥0.15s 冷卻、objKey 與目標可走/無玩家佔格後，對含發送者的全員廣播 S→C 140 原樣 6B） | 1 | `u8 objKey (cell obj +20)`, `u8 fromRow`, `u8 fromCol`, `u8 toRow` |
| 111 | `0x6F` | TCP | [TCP] Game_ItemPickupRequest：一般地面道具拾取請求（sub_4EF031 → sub_4E91BC 每槽 10 筆去重佇列 → sub_4E8BEA 每 200ms flush：u8 slot, u8 instId(=CGOItem+84=CItemSpotOwner 250 池索引 poolIdx 0..249), u8 typeId(=CGOItem+96, ItemAttr 索引) → 3B；客戶端未在本地套用效果，會重送直到收到 S→C 141） | 1 | `u8 slot`, `u8 instId (== CGOItem+84 == CItemSpotOwner poolIdx 0..249)`, `u8 typeId (== CGOItem+96, ItemAtt… |
| 112 | `0x70` | TCP | [TCP] Game_BombKickTouch：碰撞/踢水球接觸上報（sub_4E8C5B ← sub_4E9236 ← sub_4EF031：u8 slot, u8 row(this+49516), u8 col(this+49520) → 3B，每槽最多 10 筆去重佇列；sub_4E8C5B 先寫 -8=row 再寫 -4=col，row 在前，與 S→C 139 同序！伺服器須核對發送者存活未受困、具 Shoe 或 Superman、水球緊鄰且踢向下一格非實體阻擋，依 GAME_DIRS 0=L,1=U,2=R,3=D 預測停球格後對全員廣播 S→C 139 起點格） | 1 | `u8 slot`, `u8 row (stage+49516)`, `u8 col (stage+49520)` |
| 113 | `0x71` | TCP | [TCP] Game_PlayerAction：對局角色狀態動作（非放水球！放水球是 C→S 107；亦非拾取道具！拾取是 C→S 111。表頭 u8 slot\|act<<4, u16 px, u16 py：act=0 道具使用[C→S 尾段 u8 activeUsed,u8 typeId,u8 cashUsed,(u32 msgId if cashUsed>0)]：sub_44E498 先跑 sub_586205 再以 sub_57B757 立即送出；伺服器須【先驗證全部扣抵再一次扣】（active 對 active_type/count、cash 對 cash_items[typeId]），任一不足即整個丟棄，未付款不得授予飛鏢/遙控額度、解毒或 shield_pending；唯一例外是 Drill：123 已先扣→尾隨 act=0 只清 pre_deducted；act=1 坐騎被炸毀(sub_44AF53) +u32 tileVal,u32 tick；act=2 進水球受困(sub_44DA8F, anim 56) +u32 tileVal,u32 tick；act=3 脫離水球存活：自救針 sub_4F3C7B 送 [255, flag=1]、同隊碰撞救援 sub_4F3D22 由被困者送 [rescuerSlot, flag=0]；act=4 死亡噴裝上報：被困者被敵方碰撞或 >=200 tick 逾時(sub_4F3D22) 或 NPC/模式擊殺(sub_4EE839/sub_51A86B) 送 [killerSlot\|255, u8 n, n×{u8 row, u8 col, u8 instId}](sub_586BC9 60% 噴出 f7==0 持有物, sub_4E1424 序列化)；act=5 批次傳送；act=6 勝利姿勢；act=8 移動 SetPos（0x80\|slot，無尾段）；act=9 移動 SetPos+sub_4470E1（0x90\|slot，尾段 3×u8 [a,b,(hi<<4)\|lo]，共 8B）；act=10 護盾展開（0xA0\|slot，無尾段，須先拾取 ItemShield 91 取得 shield_pending）；act=11 護盾擋下並消耗（0xB0\|slot，無尾段，須 shield active；非移動鏡像）；act=12 情侶針(sub_44E8A1, ItemAttr f2=45→94，發送者須存活未受困、目標同隊且受困；表頭 px,py 是【目標】座標！尾段僅 [u8 targetSlot,u32 msgId]，現金字串另走 op22)；act=13 受困者脫困無尾段（其他端 S→C 144 act=13 呼叫 vft+204(v,0)）；act=14 造型針(sub_449AAA, f2=46→95..105，須受困且本地已 vtbl+204(self,1)) [sndIdx,flag]；act=15 復活幣特效(sub_44EB32, f2=47→106，【非自救！】須發送者存活【未受困】且 ::j[2002]==14 房間模式且有 anim==1 情侶隊友；[remaining≤1,itemType=106,v9,(u32 msgId,u8 localIdx,[str text 僅 localIdx!=255]) if v9>0])） | 23 | `u8 slotAct (low4=slot, hi4=act)`, `u16 px`, `u16 py`, `if act==0: u8 b, u8 a, u8 flag [+ u32 msgId if flag… |
| 114 | `0x72` | TCP | [TCP] Game_SpawnObjectBatch：對局物件生成批次（sub_50EA21：u16(this+372) + u16(this+376) + u16 n + n×{u8,u8}） | 1 | `u16`([this_arg+372]) → `u16`([this_arg+376]) → `u16`(?) → **⟳ 迴圈開始** → ↳ `u8`([local]) → ↳ `u8`([local+4])… |
| 115 | `0x73` | TCP | [TCP] TCP_C2S_115 | 4 | `u16`(?) → `u16`(arg1) |
| 116 | `0x74` | TCP | [TCP] TCP_C2S_116 | 1 | `u8`([this_arg]) → `u16`(arg1) |
| 117 | `0x75` | TCP | [TCP] Game_MapObjStateSync：地圖動作物件狀態同步（u16 objKey + u16 actionCode + 依 actionCode 而異的尾段；RTTI：CMapActionObjState / CMapActionSay / CScriptObject / CGONpcIceMon） | 21 | `u16`(?) → `u16`(**0xA**) → `u16`(?) → `u16`(?) |
| 118 | `0x76` | TCP | [TCP] Game_TileActionBatch：地圖格動作批次（第二個 u8 為 kind 1/2/3/4，各自不同尾段；sub_4EA34D 等四支） | 4 | `u8`(arg1) → `u8`(**1**) → `u8`(arg2) → `u8`(arg5) → `u8`(arg4) → `u8`(arg3) |
| 119 | `0x77` | TCP | [TCP] Game_SelfStateSync：自身格位狀態同步（sub_522252：u16 4 + u32 + u16(x/40) + u16(y/40)；走 sub_57B69C reset-op 而非 ctor） | 5 | `u16`(**1**) → `u32`([this_arg]) → `u16`(arg4) → `u16`(arg5) |
| 120 | `0x78` | TCP | [TCP] Game_DartThrow：對局發射飛鏢（sub_4E8CCC ← sub_4E8A2B：u8 0, u16 x, u16 y, u8 dirOrVal, u16 dist → 8B；發射端已本地建立 CGODart；伺服器核對存活未受困、結算中拒收及有效 Dart 使用額度後，轉 S→C 145 時排除發送者以免雙重飛鏢） | 1 | `u8 zero`, `u16 x`, `u16 y`, `u8 dirOrVal` |
| 121 | `0x79` | TCP | [TCP] Room_SlotMoveRequest：房內槽位搬移／交換（sub_44B89A：三個 u8 槽位索引） | 1 | `u8`(arg4) → `u8`(?) → `u8`(?) |
| 122 | `0x7A` | TCP | [TCP] Room_SlotDeniedNotice：操作被拒通知（sub_44E413：u8 charId(this+45936) + str；呼叫端 sub_587178 在使用道具超過 99 個時送出） | 1 | `u8`(ret(sub_43827E)) → `str` |
| 123 | `0x7B` | TCP | [TCP] Game_DrillBox：對局鑽地機破箱請求（sub_44B65D：本地玩家 !sub_446157、+46304==0、vtbl+128!=0，依面向 dir=vtbl+168 經 sub_4E324F 取相鄰格；目標為 HP==1 FixedBox(vtbl+84==1) 或 MovableBox(sub_4E3C56) 時播音效 34 並立即 sub_57B757 送出 [u8 row, u8 col, u8 (slot<<4)\|dir] → 3B；客戶端【不在本地破箱】，等待伺服器對【全員含發送者】回 S→C 154 sub_4ECD11 同 3B 才播 dir+35 鑽地動畫、減箱 HP／殘血播 sub_45DA62(anim 14)／破箱由 itemSeed 本地生寶；CGameStage 無 S→C 123 handler，嚴禁回 S→C 123；伺服器核對 slot nibble、dir<4、相鄰活箱、ItemDrill 118（含 act=0 pre_deduct 額度不重扣）後以 damage_box -1 HP 仲裁，破箱保留新生掉寶且不再發 142/151/181） | 1 | `u8 row`, `u8 col`, `u8 slotDir ((slot<<4)\|(dir&0xF))` |
| 125 | `0x7D` | TCP | [TCP] Game_BoxBreakDiag：對局箱子互動診斷上報（sub_4E8E54 佇列變體：4×u8；伺服器同房去重記錄，不與 S→C 125 Game_EnableRelayToPeer 混淆） | 1 | `u8 a2`, `u8 a3`, `u8 slot`, `u8 a4` |
| 126 | `0x7E` | TCP | [TCP] Game_GhostContact：未受困玩家接觸幽靈槽通知（sub_4F3D22 非受困分支 @0x4F3F4F，全 binary 唯一發送點：u8 ghostSlot(0..7)，索引 this_6[16095]+8+2500*ghostSlot 的 8 槽 "Game/Ghost" 池（S→C 156 sub_4ECDDB→sub_456811("Game/Ghost") 建立 / 157 sub_4ECEF0 設 anim=17 消散；佔用且 anim!=0&&!=17、非 33-tick 脫困無敵 sub_446BF6(+46164)、anim∉{1,2,26}、重疊面積 >=400px²）；【單向 C→S】CGameStage::sub_4F672F 無 S→C 126，無 255 揮空、無 targetSlot、不扣針；本地端有坐騎(vtbl+252!=0)則 vtbl+200(sub_44DA8F) 並送 113 act=2 進水球，無坐騎則直接 sub_4EACF6+sub_586BC9 噴裝並送 113 act=4 [killer=255,...] 立即死亡；救人/戳殺由被困者送 113 act=3/4） | 1 | `u8 ghostSlot (0..7)` |
| 127 | `0x7F` | TCP | [TCP] TCP_C2S_127 | 1 | `u8`(arg1) |
| 128 | `0x80` | TCP | [TCP] TCP_C2S_128 | 3 | `u8`(ret(sub_43827E)) → `u8`(?) → `u8`(?) |
| 129 | `0x81` | TCP | [TCP] Game_BonusAck：回覆 S→C 166 mode==1 獎勵/加分結算初始化完成（sub_4F588D：u8=1） | 1 | `u8 ack (==1)` |
| 130 | `0x82` | TCP | [TCP] Game_StageChangeAck：回覆 S→C 166 mode 2..5 小回合/模式切換初始化完成（sub_4F574C：u8=1） | 1 | `u8 ack (==1)` |
| 131 | `0x83` | TCP | [TCP] Game_TrapSyncList：對局陷阱/受困格點批次同步（sub_4F1525 / sub_4F17A1：u8 n, n×{u8 slot, u8 y, u8 x}） | 2 | `u8 count`, `count * {u8 slot, u8 y, u8 x}` |
| 132 | `0x84` | TCP | [TCP] TCP_C2S_132 | 1 | `u8`(?) → `u16`(arg4) → `u16`(arg3) → `u8`(arg1) → `u16`(local) → **⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(?) → **⟲ … |
| 133 | `0x85` | TCP | [TCP] TCP_C2S_133 | 1 | `u8`(?) → `u32`(?) → `u32`(?) → **⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(?) → **⟲ 迴圈結束** |
| 134 | `0x86` | TCP | [TCP] Game_SlotEvent9：對局槽位事件佇列（sub_4E8E54 ← sub_4E9399：u8 slot\|a<<4, 5×u8, u16 b → 8B） | 1 | `u8 slotAct (low4=slot, hi4=a)`, `u8 v0`, `u8 v1`, `u8 v2` |
| 135 | `0x87` | TCP | [TCP] Game_ScoreSnapshot：分數快照（sub_4EA8FA：五個 u32，每個皆為 double×10000.0 的定點化值，伺服器須以同一倍率還原） | 1 | `u32`(ret(0x628406)) → `u32`(ret(0x628406)) → `u32`(ret(0x628406)) → `u32`(ret(0x628406)) → `u32`(ret(0x628… |
| 136 | `0x88` | TCP | [TCP] Game_MapAction：地圖腳本/元件動作同步（u16 actionType, raw[20]，sub_578D03 → CSendPacket::sub_695710 固定 20B） | 1 | `u16 actionType`, `raw[20] actionData (sub_695710)` |
| 137 | `0x89` | TCP | [TCP] Game_ObjDestroy：遊戲腳本物件銷毀通知（u16 objId, u32 nParam，sub_579EE3；Destroyed object called destroy again 防重入） | 1 | `u16 objId`, `u32 nParam` |
| 138 | `0x8A` | TCP | [TCP] Game_SlotPairBatch：對局槽位成對事件批次（sub_4E9C99 ← sub_4E9D39 100ms flush：u8 slot, u8 count, count×{u8 a, u8 b} → 2+2n B） | 1 | `u8 slot`, `u8 count`, `count * {u8 a, u8 b}` |
| 139 | `0x8B` | TCP | [TCP] Game_ItemBoxOpenGrid：破箱格點清單（sub_4FAF56：u8 a6 + u8 cnt + cnt×{u8,u8} + u8 cnt2 + cnt2×{u8,u8,u8}；兩段可變長度，自動抽取器只抓到第一段） | 1 | `u8`(local) → `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(?) → **⟲ 迴圈結束** → `u8`(?) → `u8`([local+8]) → `u8`(… |
| 140 | `0x8C` | TCP | [TCP] TCP_C2S_140 | 1 | `u8`(?) |
| 141 | `0x8D` | TCP | [TCP] Game_ObjGridSync：遊戲腳本物件格點同步（3×u8，sub_58585E） | 1 | `u8 a1`, `u8 a2`, `u8 a3` |
| 142 | `0x8E` | TCP | [TCP] Game_CarriedItemScatter：噴出一件持有道具至隨機空格（非拾取！綠惡魔 sub_587178 eff=12 / 生存變鬼 sub_50692C → sub_4ED954、刺蝟坐騎受擊 CGOHedgehog::sub_500BC9：本地 sub_586C9A 將一件 f7==0 持有池項目 owner 設 0x80000000，sub_4E154E 隨機挑非自身空格，經 sub_4E89B1 → sub_4E8A8A 送 [u8 slot, u8 instId(poolIdx), u8 row, u8 col]（row 在前！）→ 伺服器須於 greendevil_allow 時間窗內核對池持有權、以 col-major + Fisher-Yates 重排無效目標格後對全員廣播 S→C 181） | 1 | `u8 slot`, `u8 instId (owned poolIdx released by sub_586C9A)`, `u8 row`, `u8 col` |
| 143 | `0x8F` | TCP | [TCP] Game_MacroChat：對局快捷訊息/表情（sub_587967 ← sub_587EDD：str text(sub_449BE1 查表), u8 kind, u8 emoticon） | 1 | `str text`, `u8 kind`, `u8 emoticon` |
| 144 | `0x90` | TCP | [TCP] TCP_C2S_144 | 2 | `u8`(?) |
| 145 | `0x91` | TCP | [TCP] Game_LoadReadyAck：回覆 S→C 182 遊戲載入/開局確認（u8=1，sub_4EA141） | 1 | `u8 ack (==1, reply to S2C 182)` |
| 146 | `0x92` | TCP | [TCP] PTimebombClient：時間炸彈活動（C→S，u8 cmd...） | 7 | `u8`(**4**) |
| 147 | `0x93` | TCP | [TCP] Game_UdpTimeoutReport：UDP 對等節點逾時回報 HIWORD==1（u8 peerSlot, u32 elapsedMs, u8 udpMode，CUDPPeerMan::sub_57BEF6；本地未開中繼，伺服器須向雙方補 S→C 125） | 1 | `u8 peerSlot`, `u32 elapsedMs`, `u8 udpMode` |
| 148 | `0x94` | TCP | [TCP] Game_SyncErrorReport：對局狀態校驗失敗/不同步回報（sub_4EAB99：u8 slot(255=-1 自己), u32 uid(j[141+slot] 或自己 UID), u8 code；例如 S→C 138 kind>10 報 code=1、S→C 140 sub_4E7716 失敗報 code=2；與 S→C 148 擊殺面板完全不同） | 1 | `u8 slot (255=-1 self)`, `u32 uid (self uid if slot==255 else j[141+slot])`, `u8 code` |
| 149 | `0x95` | TCP | [TCP] Game_UdpFallbackNotify：UDP 打洞逾時回退通知 HIWORD==0（u8 peerSlot，sub_57BEF6；客戶端已本地呼叫 sub_5ECBF0(peerSlot) 開啟向該 peer 的 8B 前綴 UDP 中繼，伺服器僅需對 peerSlot 補 S→C 125(senderSlot)） | 1 | `u8 peerSlot` |
| 150 | `0x96` | TCP | [TCP] Room_GameStartAck：準備室開局確認（空負載，CPrepareStage::sub_4D2D9E → sub_4D18B3） | 1 | （空負載，僅 opcode） |
| 153 | `0x99` | TCP | [TCP] Game_RoundSettleReport：回合結算回報（sub_50E705：取地圖 owner → sub_4E1292 找第一個 uid!=0 的玩家 → u8(this+45900) + u8 + u8 sub_44525F(+20)） | 1 | `u8`(?) → `u8`(?) → `u8`(ret(sub_44525F)) |
| 261 | `0x105` | TCP | [TCP] TCP_C2S_261 | 1 | （空負載，僅 opcode） |
| 269 | `0x10D` | TCP | [TCP] TCP_C2S_269 | 3 | `u8`(**1**) |
| 270 | `0x10E` | TCP | [TCP] TCP_C2S_270 | 2 | `u32`(ret(sub_43827E)) → `u32`(carg5) |
| 271 | `0x10F` | TCP | [TCP] TCP_C2S_271 | 1 | `u32`(ret(sub_57D9C6)) → `u32`(local) |
| 273 | `0x111` | TCP | [TCP] TCP_C2S_273 | 7 | `u8`(**0**) → `u8`(?) → `u16`(**0**) → **⟳ 迴圈開始** → **⟳ 迴圈開始** → ↳ `u8`(ret(sub_44525F)) → ↳ `u32`(ret(sub_… |
| 274 | `0x112` | TCP | [TCP] TCP_C2S_274 | 12 | **⟳ 迴圈開始** → ↳ `u8`(arg1) → ↳ `u8`(?) → ↳ `u32`(**0**) → ↳ `str` → **⟲ 迴圈結束** |
| 275 | `0x113` | TCP | [TCP] TCP_C2S_275 | 1 | `u8`([*u32(dword_929A74)+7000]) |
| 276 | `0x114` | TCP | [TCP] Sync_RequestFxstock：S→C 16 中 fxstock.ini 版本不符或缺檔時請求下發（空負載，sub_594353 → S→C 193） | 1 | （空負載，僅 opcode） |
| 277 | `0x115` | TCP | [TCP] Shop_LeaveRequest：離開商店（sub_589D78，空負載直接送出；呼叫端 sub_52B00A：sub_5CDBD9(65) 為假即送，否則僅在 sub_5D9366 取得空字串時送） | 1 | （空負載，僅 opcode） |
| 278 | `0x116` | TCP | [TCP] Sync_RequestStringtable：S→C 16 中 stringtable.ini 版本不符或缺檔時請求下發（空負載，sub_59449A → S→C 200） | 1 | （空負載，僅 opcode） |
| 279 | `0x117` | TCP | [TCP] TCP_C2S_279 | 2 | `u32`(ret(sub_43827E)) → `str` → `str` → `str` → `u8`(?) |
| 280 | `0x118` | TCP | [TCP] TCP_C2S_280 | 2 | `str` → `str` |
| 281 | `0x119` | TCP | [TCP] Sync_RequestPackagemap：S→C 16 中 packagemap.ini 版本不符或缺檔時請求下發（空負載，sub_5943FB → S→C 210） | 1 | （空負載，僅 opcode） |
| 282 | `0x11A` | TCP | [TCP] TCP_C2S_282 | 1 | （空負載，僅 opcode） |
| 283 | `0x11B` | TCP | [TCP] Shop_SellItem：商店賣出道具（sub_58BFE0：SureToSellThis 確認框 → u32 charId(char+8) + u32 itemIdx；先驗 sellPrice/2 + fee <= 上限，超過則 CantSellOverLucci 而不送包） | 1 | `u32`(ret(sub_43827E)) → `u32`(arg2) |
| 284 | `0x11C` | TCP | [TCP] TCP_C2S_284 | 3 | `u8`(local) → `str` → `str` |
| 285 | `0x11D` | TCP | [TCP] TCP_C2S_285 | 2 | （空負載，僅 opcode） |
| 286 | `0x11E` | TCP | [TCP] TCP_C2S_286 | 1 | `u32`(local) |
| 288 | `0x120` | TCP | [TCP] TCP_C2S_288 | 1 | `u32`([this_arg+112664]) → `u32`(?) → **⟳ 迴圈開始** → ↳ `u32`(ret(sub_43827E)) → ↳ `u32`(ret(sub_43827E)) → ↳ … |
| 289 | `0x121` | TCP | [TCP] TCP_C2S_289 | 1 | `str` |
| 290 | `0x122` | TCP | [TCP] TCP_C2S_290 | 1 | `str` |
| 292 | `0x124` | TCP | [TCP] TCP_C2S_292 | 2 | `u8`(?) → `str` |
| 293 | `0x125` | TCP | [TCP] TCP_C2S_293 | 1 | `str` |
| 294 | `0x126` | TCP | [TCP] TCP_C2S_294 | 1 | （空負載，僅 opcode） |
| 295 | `0x127` | TCP | [TCP] TCP_C2S_295 | 1 | `u8`([this_arg+112664]) |
| 296 | `0x128` | TCP | [TCP] Lobby_InitPull296：大廳進入時的無負載初始化拉取（CLobbyStage::sub_4A49D8）。CSendPacket(296) 後直接 sub_57B757，中間無任何 writer，故負載為空；不期待 S→C 回應，伺服器僅記錄。 | 1 | （空負載，僅 opcode） |
| 297 | `0x129` | TCP | [TCP] Sms_SendRequest：CSmsDlg 訊息送出請求（sub_4810F3：通過對象、空訊息、長度與禁詞檢查後，CSendPacket 建立 opcode 297，三次 sub_6956C0 寫入 str，再由 sub_57B757 送出；失敗分支顯示 DonotHaveMsg、MsgLengthTooLong、CannotSendMsgMySelf 或 CurseWarnMsg，不送該封包；訊息長度比較為 0xC8 bytes）。【已修正】舊稱「密語失敗提示」並掛在 S→C，無法由此發送路徑支持；實際為 C→S 請求。 | 1 | `str` → `str` → `str` |
| 298 | `0x12A` | TCP | [TCP] TCP_C2S_298 | 5 | **⟳ 迴圈開始** → ↳ `str` → ↳ `u8`(**1**) → **⟲ 迴圈結束** |
| 299 | `0x12B` | TCP | [TCP] TCP_C2S_299 | 1 | `str` → `u32`(?) |
| 300 | `0x12C` | TCP | [TCP] TCP_C2S_300 | 1 | `str` |
| 301 | `0x12D` | TCP | [TCP] Lobby_ChannelInfoPull：大廳頻道資訊拉取（CLobbyStage::sub_4C99DC，位於 sub_5CDBF2(1) 功能閘門之後）。同樣是 CSendPacket(301) 後直接 sub_57B757，負載為空；後續由客戶端本地的 LoadingChannelInfo 流程接手，伺服器僅記錄。 | 1 | （空負載，僅 opcode） |
| 302 | `0x12E` | TCP | [TCP] TCP_C2S_302 | 1 | （空負載，僅 opcode） |
| 303 | `0x12F` | TCP | [TCP] Room_EventTooltipAction：活動提示框動作（CStage::sub_4BB107：u8 n + n×u8；字串 GlobalUI/Glob_EventToolTip / BuyItem / BuyItemPeriodChanger） | 7 | **⟳ 迴圈開始** → ↳ `u8`(?) → **⟲ 迴圈結束** |
| 304 | `0x130` | TCP | [TCP] TCP_C2S_304 | 1 | `u8`(arg1) → `str` → `str` |
| 305 | `0x131` | TCP | [TCP] TCP_C2S_305 | 1 | `u8`(?) → `u8`(arg2) |
| 306 | `0x132` | TCP | [TCP] TCP_C2S_306 | 1 | `u8`(arg1) |
| 307 | `0x133` | TCP | [TCP] Gachapon_DrawRequest：轉蛋機抽獎請求（CGachaponDlg::sub_5C3330：u32；字串 GachaponCouponNotFound / ItemBagLimitOver） | 1 | `u32`(ret(sub_43827E)) |
| 308 | `0x134` | TCP | [TCP] TCP_C2S_308 | 2 | （空負載，僅 opcode） |
| 310 | `0x136` | TCP | [TCP] TCP_C2S_310 | 3 | **⟳ 迴圈開始** → ↳ `u8`(local) → **⟲ 迴圈結束** |
| 311 | `0x137` | TCP | [TCP] TCP_C2S_311 | 1 | （空負載，僅 opcode） |
| 312 | `0x138` | TCP | [TCP] Basket_OpenLottery：抽獎籃開獎（sub_5C1CBD：u8 + u32×4；字串 BasketDlgBreakingEgg / BasketDlgBagIsFull / BasketDlgNoHaveHammer / BasketDlgNoHaveBasket） | 1 | `u8`(?) → `u32`([ret(sub_5BF2CB)+8]) → `u32`([ret(sub_5BF2CB)+4]) → `u32`([ret(sub_5BF2CB)]) → `u32`(?) |
| 313 | `0x139` | TCP | [TCP] TCP_C2S_313 | 1 | （空負載，僅 opcode） |
| 314 | `0x13A` | TCP | [TCP] TCP_C2S_314 | 1 | `u8`(?) |
| 315 | `0x13B` | TCP | [TCP] Basket_CloseRequest：抽獎籃關閉請求（sub_5BF4F8：u32 + u8(this+172)） | 1 | `u32`([ret(sub_5BF2CB)]) → `u8`([this_arg+172]) |
| 316 | `0x13C` | TCP | [TCP] TCP_C2S_316 | 1 | `u8`(?) |
| 317 | `0x13D` | TCP | [TCP] TCP_C2S_317 | 1 | `u8`(arg1) |
| 318 | `0x13E` | TCP | [TCP] TCP_C2S_318 | 3 | （空負載，僅 opcode） |
| 320 | `0x140` | TCP | [TCP] Challenge265_Reply：回覆 S→C 265（u32, str, u32，sub_4BB408） | 1 | `u32`(?) → `str` → `u32`(?) |
| 321 | `0x141` | TCP | [TCP] TCP_C2S_321 | 1 | `u8`(ret(sub_5D949D)) → `u8`(?) |
| 322 | `0x142` | TCP | [TCP] Chat_BuddyNameSearch：好友名稱搜尋（CChatStage::sub_4B0A63：兩個 str；字串 NoSearchResult / DbErrOrNotExistId） | 1 | `str` → `str` |
| 323 | `0x143` | TCP | [TCP] TCP_C2S_323 | 1 | `u8`(?) → `u8`([*u32(dword_929C70)+8]) |
| 324 | `0x144` | TCP | [TCP] TCP_C2S_324 | 1 | `u8`(?) |
| 325 | `0x145` | TCP | [TCP] TCP_C2S_325 | 1 | `u8`(**3**) → `u8`(?) → `u16`(?) → `u8`(?) |
| 326 | `0x146` | TCP | [TCP] UserMarket_UseTicket：拍賣中心使用交易券（sub_5753E3：u32 charId + u32；字串 UMConfirmUseMarketTicket / UserMarketTicket / GoToShopToBuy） | 1 | `u32`(ret(sub_43827E)) → `u32`(?) |
| 327 | `0x147` | TCP | [TCP] UserMarket_StopSelling：拍賣中心下架（sub_56EE29：UMConfirmStopSelling 確認後送 u32） | 1 | `u32`(local) |
| 328 | `0x148` | TCP | [TCP] TCP_C2S_328 | 1 | `str` → `u16`(?) → `u8`(?) |
| 329 | `0x149` | TCP | [TCP] UserMarket_ExchangeLucci：拍賣中心兌換 Lucci 遊戲幣（u8 type, u32 amount；CUserMarketStage::sub_573F64 彈出 CChangeLucciDlg 後 atol 送出） | 1 | `u8`(?) → `u32`(?) |
| 330 | `0x14A` | TCP | [TCP] UserMarket_BuyItem：拍賣中心購買（sub_577C7E：u32；失敗字串 UMErrNotEnoughLucci） | 1 | `u32`(?) |
| 332 | `0x14C` | TCP | [TCP] TCP_C2S_332 | 1 | `u32`(ret(sub_4B8B1B)) |
| 333 | `0x14D` | TCP | [TCP] Challenge284_Reply：回覆 S→C 284（u32，sub_4BAE58） | 1 | `u32`(ret(sub_4A237F)) |
| 337 | `0x151` | TCP | [TCP] TCP_C2S_337 | 6 | `str` → `str` |
| 338 | `0x152` | TCP | [TCP] TCP_C2S_338 | 1 | （空負載，僅 opcode） |

### 8.2 C→S 逐封包欄位明細

#### C→S 0 (`0x00`)

- **協定／名稱**：`TCP` · **Handshake_ClientHello**（Mode 2，共 1 個發送點）
- **說明**：TCP 握手：用戶端資源/版本雜湊（4×u32，sub_5A1E40）
- **變體 1** ：`u32`([*u32(g_DynamicImgContext)+8]) → `u32`([*u32(g_StringMan)+88]) → `u32`([*u32(g_MultiServer)+108]) → `u32`(ret(sub_5C8224))
  - 呼叫者：`int sub_5A1E40@0x5A1E40`
- **協定／名稱**：`UDP` · **GameUdp_MoveState0**（plain BE，共 2 個發送點）
- **說明**：CGameStage UDP 上行 0（sub_4E9554，總長 8B 含 u16 op）：u8(localSlot^peerByte(slot)), raw[4] packedState(LE), u8 seq(byte_96EDC4++)
- **人工審計線路版面（TW，`0x4E9554`）**：
  ```text
  u8 (localSlot ^ peerByte(slot))
  raw[4] packedState LE (slot|x<<4|y<<14|act<<24)
  u8 seq
  ```
- **變體 1** ：`u8`(?) → `raw[4]` → `u8`(keyState)
  - 呼叫者：`void __thiscall sub_4E9554@0x4E9554`

#### C→S 1 (`0x01`)

- **協定／名稱**：`UDP` · **GameUdp_ActionSync1**（plain BE，共 1 個發送點）
- **說明**：CGameStage UDP 上行 1（sub_4E9554，總長 13B）：u8 localSlot, u8 slot, u8 peerByte(slot), u8 act, u16 x, u16 y, u8, u8, u8
- **人工審計線路版面（TW，`0x4E9554`）**：
  ```text
  u8 localSlot
  u8 slot
  u8 peerByte(slot)
  u8 act
  u16 x
  u16 y
  u8 f28
  u8 f32
  u8 f36
  ```
- **變體 1** ：`u8`(localSlot) → `u8`(?) → `u8`(?) → `u8`(?) → `u16`(?) → `u16`(?) → `u8`(?) → `u8`(?) → `u8`(?)
  - 呼叫者：`void __thiscall sub_4E9554@0x4E9554`

#### C→S 2 (`0x02`)

- **協定／名稱**：`TCP` · **Handshake_Phase2**（Mode 2，共 1 個發送點）
- **說明**：連線階段封包 2（sub_5D8BD8）
- **RTTI 類別歸屬**：`CLoginStage`
- **變體 1** ：`u8`(?) → **⟳ 迴圈開始** → ↳ `encstr(seed=0x11223344)` → ↳ `encstr(seed=0x44332211)` → **⟲ 迴圈結束** → `raw[16]` → `u32`(local)
  - 呼叫者：`CLoginStage::void __thiscall sub_5D8BD8@0x5D8BD8`
- **協定／名稱**：`UDP` · **GameUdp_TileSync2**（plain BE，共 1 個發送點）
- **說明**：CGameStage UDP 上行 2（sub_4E8FDD，總長 9B）：u8 localSlot, u8((slot<<4)|(f4&0xF)), u8 f8, u16 x, u16 y
- **RTTI 類別歸屬**：`CGOGhost`
- **人工審計線路版面（TW，`0x4E8FDD`）**：
  ```text
  u8 localSlot
  u8 ((slot<<4)|(attr&0xF))
  u8 f8
  u16 x
  u16 y
  ```
- **變體 1** ：`u8`(localSlot) → `u8`(?) → `u8`(?) → `u16`(?) → `u16`(?)
  - 呼叫者：`CGOGhost::void __thiscall sub_4E8FDD@0x4E8FDD`

#### C→S 3 (`0x03`)

- **協定／名稱**：`TCP` · **NewUser_CheckId**（Mode 2，共 2 個發送點）
- **說明**：新手註冊視窗檢查帳號 ID（str accountId [+ u8]，CNewUserDlg::sub_498367 / sub_496AA6；NotValidID2 / ErrWrongId）
- **RTTI 類別歸屬**：`CNewUserDlg`, `CNewUserDlgChina`
- **變體 1** ：`str` → `u8`(local)
  - 呼叫者：`CNewUserDlgChina::void __thiscall sub_496AA6@0x496AA6`
- **變體 2** ：`str`
  - 呼叫者：`CNewUserDlg::void __thiscall sub_498367@0x498367`
- **協定／名稱**：`UDP` · **GameUdp_MoveStateEx3**（plain BE，共 2 個發送點）
- **說明**：CGameStage UDP 上行 3（sub_4E9554，總長 26B）：u8 srcCheck, raw[4] packedState, raw[16], u8, u8, u8 seq
- **人工審計線路版面（TW，`0x4E9554`）**：
  ```text
  u8 srcCheck
  raw[4] packedState LE
  raw[16] extra
  u8 f64
  u8 f68
  u8 seq
  ```
- **變體 1** ：`u8`(?) → `raw[4]` → `raw[16]` → `u8`(?) → `u8`(?) → `u8`(keyState)
  - 呼叫者：`void __thiscall sub_4E9554@0x4E9554`

#### C→S 4 (`0x04`)

- **協定／名稱**：`TCP` · **NewUser_RegisterSubmit**（Mode 2，共 2 個發送點）
- **說明**：新手註冊視窗送出註冊資料（CNewUserDlg::sub_4985CD：5×str + u8；CNewUserDlgChina::sub_496D15：u8 step(1/2) + str…）
- **RTTI 類別歸屬**：`CNewUserDlg`, `CNewUserDlgChina`
- **變體 1** ：`u8`(**2**) → `str` → `u8`(?) → `str` → `u8`(?)
  - 呼叫者：`CNewUserDlgChina::void __thiscall sub_496D15@0x496D15`
- **變體 2** ：`str` → `str` → `str` → `str` → `str` → `u8`(?)
  - 呼叫者：`CNewUserDlg::void __thiscall sub_4985CD@0x4985CD`
- **協定／名稱**：`UDP` · **GameUdp_MsgCache4**（plain BE，共 4 個發送點）
- **說明**：CGameStage UDP 上行 4（sub_57928D ≥50ms）：u8 localSlot, u16(obj+104)&0xFFFF + vtbl+136 虛擬編碼
- **人工審計線路版面（TW，`0x57928D`）**：
  ```text
  u8 localSlot
  u16 objId
  vtbl+136 virtual payload
  ```
- **變體 1** ：`u8`(localSlot) → `u16`(?)
  - 呼叫者：`void __stdcall sub_57928D@0x57928D`, `bool __thiscall sub_579AA2@0x579AA2`
- **變體 2** ：`u8`(localSlot) → `u16`([[ret(sub_5F3CD0)+16]+104])
  - 呼叫者：`bool __thiscall sub_579AA2@0x579AA2`
- **系統字串線索**：`ErrLoginConnectionForbiddenUntil`（這個帳號目前是鎖定狀態，%d月%d號後將會解除鎖）；`ErrLoginConnectionForbidden`（此帳號無法連線）；`ErrLoginUnknown`（登入失敗）；`ErrLoginAlready`（帳號已在使用中，要中斷連線嗎？）

#### C→S 5 (`0x05`)

- **協定／名稱**：`TCP` · **Channel_Select**（Mode 2，共 1 個發送點）
- **說明**：選擇要進入的頻道（u8 world, u32 channel，CSelectServerStage::sub_56AF39；台版 Feat(6)=F 無尾端 u16 → S→C 7）
- **RTTI 類別歸屬**：`CSelectServerStage`
- **人工審計線路版面（TW，`0x56AF39`）**：
  ```text
  u8 world
  u32 channelIndexInWorld
  ```
  - 備註：Feat(6)=F in TW: no trailing u16
- **變體 1** ：`u8`(ret(sub_44525F)) → `u32`(ret(sub_5D40F5))
  - 呼叫者：`CSelectServerStage::void __thiscall sub_56AF39@0x56AF39`
- **系統字串線索**：`ErrInCheckingId`（帳號確認中發生錯誤）；`ErrAlreadyId`（已有此帳號）；`ErrIdOk`（可以使用的帳號）

#### C→S 6 (`0x06`)

- **協定／名稱**：`TCP` · **Channel_TransferAuth**（Mode 2，共 4 個發送點）
- **說明**：導向重連後在 stage 10 驗證（收到 S→C 7 並完成新連線 Stage A 後立即送出，無 Stage B）：頻道版 sub_5D893D = u8 n × {str acct, u32 uid_v18, u32 v23}（來自 S→C 4 的 v18/v23）+ u8 flag + u32 localSk1 + u32 localSk2（尾兩個 u32 來自 dword_92AAEC+888/892，非 S→C 4 下發）；伺服器以 (acct[0], uid_v18[0]) 核銷導向票券後回 S→C 16 + S→C 13；房間版 CLobbyStage::sub_4C55BA = u8 n × {str acct, u32 k1}
- **RTTI 類別歸屬**：`CChattingStage`, `CLobbyStageGuild`, `CSelectServerStage`
- **人工審計線路版面（TW，`0x5D893D`）**：
  ```text
  u8 acctCount
  acctCount * {str accountId, u32 uid_v18 (from S2C 4 v18), u32 v23 (from S2C 4 v23)}
  u8 flag
  u32 clientLocalSk1 ([dword_92AAEC+888])
  u32 clientLocalSk2 ([dword_92AAEC+892])
  ```
  - 備註：Sent in stage 10 right after Stage A on redirected channel server (no Stage B). Trailing two u32 are client-local state, NOT S2C 4 session keys. Server matches ticket by (acct[0], uid_v18[0]) and replies S2C 16 + S2C 13(u8). Room-server variant 0x4C55BA omits per-acct v23 and trailing fields.
- **變體 1** ：`u8`(ret(sub_5D949D)) → **⟳ 迴圈開始** → ↳ `str` → ↳ `u32`(ret(sub_5D92A8)) → **⟲ 迴圈結束**
  - 呼叫者：`CLobbyStageGuild::void __thiscall sub_4C55BA@0x4C55BA`, `void __thiscall sub_5D8879@0x5D8879`
- **變體 2** ：`u8`(ret(sub_5D949D)) → **⟳ 迴圈開始** → ↳ `str` → ↳ `u32`(ret(sub_5D92A8)) → ↳ `u32`(ret(sub_5D92F2)) → **⟲ 迴圈結束** → `u8`(?) → `u32`(arg1) → `u32`(arg2)
  - 呼叫者：`CSelectServerStage::void __thiscall sub_5D893D@0x5D893D`
- **變體 3** ：`u8`(ret(sub_5D949D)) → **⟳ 迴圈開始** → ↳ `str` → ↳ `u32`(ret(sub_5D92A8)) → **⟲ 迴圈結束** → `u8`(arg1)
  - 呼叫者：`CChattingStage::void __thiscall sub_5D8A3F@0x5D8A3F`
- **系統字串線索**：`ErrInRegisteringId`（申請帳號時發生錯誤）；`ErrAlreadyId`（已有此帳號）

#### C→S 7 (`0x07`)

- **協定／名稱**：`TCP` · **CrashInfo_Or_ServerReq**（Mode 2，共 2 個發送點）
- **說明**：上傳 CA_Crash_info.nfo（str，sub_5A885A / sub_5D090B）；注意選頻道是 C→S 5，不是 op 7
- **變體 1** ：`str`
  - 呼叫者：`void sub_5A885A@0x5A885A`, `void sub_5D090B@0x5D090B`
- **系統字串線索**：`ServerDisconneted`（與伺服器的連線中斷）；`CantConnectChannel`（無法連線至選擇的頻道）；`ConnFailedOnWait`（暫時性的無法連到伺服器.）；`errError`（發生錯誤）

#### C→S 8 (`0x08`)

- **協定／名稱**：`TCP` · **Channel_PongReply**（Mode 2，共 2 個發送點）
- **說明**：回覆 S→C 9（sub_5D06FA / sub_5D137C：u8 hasBlob(1/0), u32 len, [raw[len]]）
- **RTTI 類別歸屬**：`CStage`
- **變體 1** ：`u8`(**1**) → `u32`(local) → `raw[len]`
  - 呼叫者：`CStage::HANDLE __stdcall sub_5D06FA@0x5D06FA`
- **變體 2** ：`u8`(**0**) → `u32`(local)
  - 呼叫者：`void sub_5D137C@0x5D137C`

#### C→S 9 (`0x09`)

- **協定／名稱**：`TCP` · **Channel_HashQuery**（Mode 2，共 4 個發送點）
- **說明**：回報本地 channel2_%03d%s.ssd 的 Adler32(init=0)（u32 sub_5D3C81 → 伺服器回 S→C 76；於 S→C 4 尾端或收到 S→C 75 時送出）
- **RTTI 類別歸屬**：`CLoginStage`, `CLoginStageChina`, `CStage`
- **人工審計線路版面（TW，接收者未在本次 dump 中定位）**：
  ```text
  u32 localChannelAdler32
  ```
  - 備註：receiver not located in this dump; the single u32 is the client sender shape, confirmed by the S2C 76 hashEcho round-trip
- **變體 1** ：`u32`(ret(sub_5D3C81))
  - 呼叫者：`CStage::void __stdcall sub_4B94A6@0x4B94A6`, `CLoginStageChina::void __thiscall sub_563721@0x563721`, `CLoginStage::void __thiscall sub_566E08@0x566E08`, `void __thiscall sub_5B21B5@0x5B21B5`

#### C→S 10 (`0x0A`)

- **協定／名稱**：`TCP` · **Login_CheckIdOrKick**（Mode 2，共 7 個發送點）
- **說明**：帶 str：檢查帳號可用性（對應 S→C 5）；空負載：確認踢除重複登入（sub_567400 code 2）
- **RTTI 類別歸屬**：`CLoginStage`, `CLoginStageChina`
- **變體 1** ：**⟳ 迴圈開始** → ↳ `str` → **⟲ 迴圈結束**
  - 呼叫者：`CLoginStageChina::void __thiscall sub_563721@0x563721`, `void __thiscall sub_5B2878@0x5B2878`
- **變體 2** ：（空負載，僅 opcode）
  - 呼叫者：`CLoginStage::void __thiscall sub_567400@0x567400`

#### C→S 11 (`0x0B`)

- **協定／名稱**：`TCP` · **Login_WebTokenAuth**（Mode 2，共 1 個發送點）
- **說明**：單帳號網頁登入 GI= token 驗證（sub_5D85A0）
- **變體 1** ：`encstr(seed=0x11223344)` → `encstr(seed=0xAABBCCDD)` → `raw[16]` → `u32`(arg3)
  - 呼叫者：`void __thiscall sub_5D85A0@0x5D85A0`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）

#### C→S 12 (`0x0C`)

- **協定／名稱**：`TCP` · **Login_RegisterAccount**（Mode 2，共 1 個發送點）
- **說明**：註冊新帳號（u8=1 + 5×str + 2×u32，對應 S→C 6）
- **RTTI 類別歸屬**：`CLobbyStage`
- **變體 1** ：`u8`(**1**) → `str` → `str` → `str` → `str` → `str` → `u32`(ret(sub_4A0462)) → `u32`(?)
  - 呼叫者：`CLobbyStage::void sub_4C667A@0x4C667A`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）

#### C→S 13 (`0x0D`)

- **協定／名稱**：`TCP` · **Lobby_StageEnter**（Mode 2，共 2 個發送點）
- **說明**：進入 Lobby/Session 階段通知（空負載，sub_4BF661/0x4C1944）
- **RTTI 類別歸屬**：`CLobbyStage`, `CLobbyStageGuild`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`void CLobbyStageGuild::sub_4BF661@0x4BF661`, `void CLobbyStage::sub_4C1944@0x4C1944`

#### C→S 14 (`0x0E`)

- **協定／名稱**：`TCP` · **Ping_KeepAlive**（Mode 2，共 1 個發送點）
- **說明**：背景心跳（u32 timeGetTime, u32 counter=[*dword_974D8C+24]，sub_5AA9CC；亦標誌前一批切 Stage 封包已處理完畢）
- **人工審計線路版面（TW，`0x5AA9CC`）**：
  ```text
  u32 timeGetTime
  u32 counter ([*dword_974D8C+24])
  ```
  - 備註：4B short form (single u32) also occurs; 8B full heartbeat marks end of the client batch that processed a stage-switch packet.
- **變體 1** ：`u32`(?) → `u32`(pingCounter)
  - 呼叫者：`void __thiscall sub_5AA9CC@0x5AA9CC`

#### C→S 16 (`0x10`)

- **協定／名稱**：`TCP` · **Chat_Public**（Mode 2，共 2 個發送點）
- **說明**：公開聊天/一般喇叭（str msg，經 filterstr 過濾；防洗頻累計 6 次禁言 30 秒 CantChat30Sec，sub_4AD598）
- **RTTI 類別歸屬**：`CChatStage`
- **變體 1** ：`str`
  - 呼叫者：`CChatStage::int __cdecl sub_4A3E36@0x4A3E36`, `CChatStage::void __thiscall sub_4AD598@0x4AD598`

#### C→S 20 (`0x14`)

- **協定／名稱**：`TCP` · **Chat_Whisper**（Mode 2，共 1 個發送點）
- **說明**：密語（str 目標暱稱, str msg，sub_4AD598；本地回顯 sender -> target : msg；僅同 (world, channel) 在線玩家可送達，跨頻道/離線回 S→C 24 [u8 0, str nick] NotInSameChannel）
- **RTTI 類別歸屬**：`CChatStage`
- **變體 1** ：`str` → `str`
  - 呼叫者：`CChatStage::void __thiscall sub_4AD598@0x4AD598`

#### C→S 21 (`0x15`)

- **協定／名稱**：`TCP` · **Room_Invite**（Mode 2，共 4 個發送點）
- **說明**：邀請入房（u16 roomNo, u32 roomId, str 目標暱稱, [u8 flag]，CChattingStage::sub_4B4F83 / CPrepareStage::sub_4DB16C）
- **RTTI 類別歸屬**：`CChattingStage`, `CExchangeStage`, `CNMPopupDlg`, `CPrepareStageGuild`
- **變體 1** ：`u16`(ret(sub_4B1695)) → `u32`([g+368]) → `str` → `u8`(**1**)
  - 呼叫者：`int __thiscall CChattingStage::sub_4B4F83@0x4B4F83`
- **變體 2** ：`u16`(ret(sub_4B1695)) → `u32`([g+368]) → `str`
  - 呼叫者：`int __thiscall CPrepareStage::sub_4DB16C@0x4DB16C`, `CNMPopupDlg::void __thiscall sub_5E9F86@0x5E9F86`
- **變體 3** ：`u16`(ret(sub_4B1695)) → `u32`([g+368]) → `str` → `u8`(?)
  - 呼叫者：`int __thiscall CExchangeStage::sub_55AAF0@0x55AAF0`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）

#### C→S 22 (`0x16`)

- **協定／名稱**：`TCP` · **TCP_C2S_22**（Mode 2，共 12 個發送點）
- **RTTI 類別歸屬**：`CChattingStage`, `CPrepareStageGuild`
- **變體 1** ：**⟳ 迴圈開始** → ↳ `u8`(ret(sub_43827E)) → ↳ `str` → **⟲ 迴圈結束**
  - 呼叫者：`void __thiscall sub_44E8A1@0x44E8A1`
- **變體 2** ：`u8`(arg1) → `str`
  - 呼叫者：`CChattingStage::void __thiscall sub_4B2B37@0x4B2B37`, `CPrepareStageGuild::void __thiscall sub_4D3EED@0x4D3EED`, `int __thiscall CItemBoxOwner::sub_4EF58C@0x4EF58C`
- **變體 3** ：`u8`(local) → `str`
  - 呼叫者：`void __thiscall sub_4F18E1@0x4F18E1`
- **變體 4** ：`u8`(?) → `str`
  - 呼叫者：`void __thiscall CChattingStage::sub_4B3EB0@0x4B3EB0`, `void __thiscall CPrepareStage::sub_4D9A28@0x4D9A28`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### C→S 27 (`0x1B`)

- **協定／名稱**：`TCP` · **TCP_C2S_27**（Mode 2，共 1 個發送點）
- **變體 1** ：`u32`(arg1) → `u16`(arg2)
  - 呼叫者：`int __stdcall sub_59A700@0x59A700`
- **系統字串線索**：`eventGoldFlag`（恭喜%s獲得了黃金旗幟，詳細活動說明可以到官網查）；`eventCoupon`（）

#### C→S 28 (`0x1C`)

- **協定／名稱**：`TCP` · **TCP_C2S_28**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CChatStage`
- **變體 1** ：`u32`(arg1) → `u16`(arg2)
  - 呼叫者：`CChatStage::void __stdcall sub_59B5A2@0x59B5A2`

#### C→S 29 (`0x1D`)

- **協定／名稱**：`TCP` · **TCP_C2S_29**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CNexonClubDlg`
- **變體 1** ：`str` → `str`
  - 呼叫者：`CNexonClubDlg::void __thiscall sub_46BABD@0x46BABD`

#### C→S 31 (`0x1F`)

- **協定／名稱**：`TCP` · **Handshake_AccountList**（Mode 2，共 1 個發送點）
- **說明**：帳號清單（u8 count≤2，每筆 encStr(0x11223344)+encStr(0x44332211)，sub_5D8494）
- **變體 1** ：`u8`(?) → **⟳ 迴圈開始** → ↳ `encstr(seed=0x11223344)` → ↳ `encstr(seed=0x44332211)` → **⟲ 迴圈結束**
  - 呼叫者：`void __thiscall sub_5D8494@0x5D8494`

#### C→S 32 (`0x20`)

- **協定／名稱**：`TCP` · **TCP_C2S_32**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CLoginStageChina`
- **變體 1** ：`u8`(?) → **⟳ 迴圈開始** → ↳ `str` → ↳ `u8`(?) → ↳ `u32`(?) → **⟲ 迴圈結束**
  - 呼叫者：`CLoginStageChina::void __thiscall sub_55FB0B@0x55FB0B`

#### C→S 33 (`0x21`)

- **協定／名稱**：`TCP` · **TCP_C2S_33**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CLoginStageChina`
- **變體 1** ：`u8`(?) → `u8`(?) → **⟳ 迴圈開始** → ↳ `encstr(seed=0x11223344)` → ↳ `encstr(seed=0x44332211)` → ↳ `str` → ↳ `u8`(?) → **⟲ 迴圈結束**
  - 呼叫者：`CLoginStageChina::void __thiscall sub_561394@0x561394`

#### C→S 34 (`0x22`)

- **協定／名稱**：`TCP` · **TCP_C2S_34**（Mode 2，共 2 個發送點）
- **RTTI 類別歸屬**：`CNewUserWithPTDlg`
- **變體 1** ：`u8`(?) → `str`
  - 呼叫者：`CNewUserWithPTDlg::void __thiscall sub_49A5CA@0x49A5CA`, `CNewUserWithPTDlg::void __thiscall sub_49A7F4@0x49A7F4`
- **系統字串線索**：`NCFailed`（發生錯誤）；`NCStolenSSN`（）；`NCBlockByParentAuthen`（這是沒有父母許可的角色名稱。
請先經過父母的同意）；`NCBlockByWarning`（這個角色名稱曾被警告，
必須等到警告解除後才能使）

#### C→S 35 (`0x23`)

- **協定／名稱**：`TCP` · **TCP_C2S_35**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CLoginStageChina`
- **變體 1** ：`str` → `str` → `str` → `str` → `str` → `u8`(?) → `str` → `str`
  - 呼叫者：`CLoginStageChina::void __thiscall sub_49AB07@0x49AB07`

#### C→S 36 (`0x24`)

- **協定／名稱**：`TCP` · **TCP_C2S_36**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CNewUserWithPTDlg`
- **變體 1** ：`str` → `str` → `u8`(?)
  - 呼叫者：`CNewUserWithPTDlg::void __thiscall sub_49B6E4@0x49B6E4`

#### C→S 37 (`0x25`)

- **協定／名稱**：`TCP` · **TCP_C2S_37**（Mode 2，共 1 個發送點）
- **變體 1** ：`u8`(**0xB**) → `u32`(**0**)
  - 呼叫者：`int __thiscall sub_529AFB@0x529AFB`

#### C→S 38 (`0x26`)

- **協定／名稱**：`TCP` · **TCP_C2S_38**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CChattingStage`
- **變體 1** ：`u8`(?) → `u8`(?) → **⟳ 迴圈開始** → ↳ `str` → ↳ `u32`(ret(sub_5D92A8)) → **⟲ 迴圈結束** → `u8`(?) → `u32`([*u32(dword_92AAF4)+8])
  - 呼叫者：`CChattingStage::int __thiscall sub_529D8E@0x529D8E`

#### C→S 40 (`0x28`)

- **協定／名稱**：`TCP` · **MapUnlock_Request**（Mode 2，共 1 個發送點）
- **說明**：stage 10 CSelectServerStage OnEnter（sub_56DBA5 → sub_4A29A1）即送出（u8(0)，早於 S→C 16/13！先清空地圖解鎖表 sub_4A2776 → 伺服器僅回 S→C 50 + S→C 20 Top10；stage 10 無聊天窗 handler，歡迎 S→C 21 延至 stage 11 OnEnter C→S 64/80/301；切勿回 S→C 78/82/85/86，stage 10 會直接丟棄）
- **RTTI 類別歸屬**：`CSelectServerStage`
- **人工審計線路版面（TW，`0x56DBA5/0x4A29A1`）**：
  ```text
  u8 zero
  ```
  - 備註：Sent by CSelectServerStage OnEnter in stage 10 (before S2C 16/13). Reply with S2C 50 + S2C 20 (Top-10 profile EXP) ONLY; stage 10 has no chat-window UI, so defer the welcome S2C 21 to _mark_lobby_ready on stage-11 C2S 64/80/301. NEVER send S2C 82/78/85/86 here (stage 10 drops them).
- **變體 1** ：`u8`(**0**)
  - 呼叫者：`CSelectServerStage::void __thiscall sub_4A29A1@0x4A29A1`

#### C→S 44 (`0x2C`)

- **協定／名稱**：`TCP` · **TCP_C2S_44**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CQuestWnd`
- **變體 1** ：`u8`(?) → `u32`(?) → `u32`(?)
  - 呼叫者：`void __thiscall CQuestWnd::sub_551AE2@0x551AE2`

#### C→S 46 (`0x2E`)

- **協定／名稱**：`TCP` · **TCP_C2S_46**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CFindPasswordDlg`
- **變體 1** ：`str` → `str` → `str`
  - 呼叫者：`CFindPasswordDlg::void __thiscall sub_495C32@0x495C32`

#### C→S 47 (`0x2F`)

- **協定／名稱**：`TCP` · **TCP_C2S_47**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CCheckSSNDlg`
- **變體 1** ：`str` → `str`
  - 呼叫者：`CCheckSSNDlg::void __thiscall sub_493A3F@0x493A3F`

#### C→S 64 (`0x40`)

- **協定／名稱**：`TCP` · **Lobby_RoomPageReq**（Mode 2，共 1 個發送點）
- **說明**：CLobbyStage OnEnter（sub_4C99DC → sub_4A48F2）請求同房間 channel 目錄分頁（u16 startRoomNo，0=從頭 → S→C 82 × N，每頁 50 房 [start, start+50)，各 (world, channel) 擁有獨立 room_no 空間）
- **RTTI 類別歸屬**：`CLobbyStage`
- **人工審計線路版面（TW，`0x4C99DC/0x4A48F2`）**：
  ```text
  u16 startRoomNo
  ```
  - 備註：CLobbyStage OnEnter sends 64(0) + 80(0) + [296/301]; marks lobby_ready once S2C 13 switched to stage 11. Room directory is scoped per (world, channel) with independent room_no allocators, paged 50 rooms per request [startRoomNo, startRoomNo+50).
- **變體 1** ：`u16`(?)
  - 呼叫者：`CLobbyStage::int __thiscall sub_4A48F2@0x4A48F2`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）

#### C→S 65 (`0x41`)

- **協定／名稱**：`TCP` · **TCP_C2S_65**（Mode 2，共 1 個發送點）
- **變體 1** ：`u8`(?) → `str` → `str` → `u8`(?) → `str` → `u8`(?) → `str` → `u16`(**0**) → `str` → `u8`(ret(sub_543D38))
  - 呼叫者：`int __thiscall sub_5495CD@0x5495CD`

#### C→S 66 (`0x42`)

- **協定／名稱**：`TCP` · **TCP_C2S_66**（Mode 2，共 7 個發送點）
- **RTTI 類別歸屬**：`CChatStage`, `CCoupleProposeMsgDlg`, `CCreditStage`, `CGameIdListDlg`, `CRoomDetailInfoDialog`
- **變體 1** ：`str` → `u8`(**0**)
  - 呼叫者：`int __thiscall CGameIdListDlg::sub_465373@0x465373`, `int __thiscall CRoomDetailInfoDialog::sub_47E9F0@0x47E9F0`, `void __thiscall CCoupleProposeMsgDlg::sub_5BDD85@0x5BDD85`
- **變體 2** ：`str` → `u8`(**1**) → `u8`(?)
  - 呼叫者：`void __thiscall CStage::sub_4BC236@0x4BC236`, `void CStage::sub_4BC193@0x4BC193`
- **變體 3** ：`str` → `u8`(arg2)
  - 呼叫者：`void __stdcall CStage::sub_4BABA0@0x4BABA0`

#### C→S 67 (`0x43`)

- **協定／名稱**：`TCP` · **Lobby_QuickJoin**（Mode 2，共 2 個發送點）
- **說明**：大廳斜線指令快速進房（u16 roomNo, u32 roomId，CLobbyStage::sub_4C50C4）
- **RTTI 類別歸屬**：`CLobbyStageGuild`
- **變體 1** ：`u16`(ret(sub_4B1695)) → `u32`(?)
  - 呼叫者：`CLobbyStageGuild::void __thiscall sub_4C266D@0x4C266D`, `int __thiscall CLobbyStage::sub_4C50C4@0x4C50C4`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 68 (`0x44`)

- **協定／名稱**：`TCP` · **Chat_MacroSlotSave**（Mode 2，共 4 個發送點）
- **說明**：巨集／自動回覆槽位儲存（多為 str + u8；sub_53DEEA 先送 C→S 290，再送 68，條件成立時另送 C→S 293）
- **RTTI 類別歸屬**：`CChatStage`
- **變體 1** ：`str`
  - 呼叫者：`void __thiscall sub_53DEEA@0x53DEEA`, `void __thiscall sub_53DF86@0x53DF86`, `void __thiscall sub_54ABB7@0x54ABB7`, `void __thiscall CChatStage::sub_4AEB10@0x4AEB10`

#### C→S 69 (`0x45`)

- **協定／名稱**：`TCP` · **TCP_C2S_69**（Mode 2，共 1 個發送點）
- **變體 1** ：`u32`(arg1)
  - 呼叫者：`void __thiscall sub_4A0321@0x4A0321`

#### C→S 70 (`0x46`)

- **協定／名稱**：`TCP` · **UserInfo_Request**（Mode 2，共 4 個發送點）
- **說明**：查詢玩家個人資訊（u8 type=2, str 暱稱/帳號 → S→C 70 PUserInfoResult）
- **RTTI 類別歸屬**：`CChatStage`
- **變體 1** ：`u8`(**0**) → `str`
  - 呼叫者：`void __thiscall CChatStage::sub_4ABBDE@0x4ABBDE`
- **變體 2** ：`u8`(**2**) → `str`
  - 呼叫者：`void __thiscall CChatStage::sub_4AF840@0x4AF840`
- **變體 3** ：`u8`(?) → `str`
  - 呼叫者：`void __thiscall CChatStage::sub_4AF840@0x4AF840`

#### C→S 71 (`0x47`)

- **協定／名稱**：`TCP` · **User_WhereIs**（Mode 2，共 1 個發送點）
- **說明**：查詢玩家所在位置（sub_4A63C9 → S→C 71）。【已修正】sub_4A63C9 簽名為 void __stdcall sub_4A63C9(int a1)，直接以 CSendPacketBase::sub_695630 寫入 a1，並非「localAccountIdx」。三個呼叫端：CSelectUserDlg（選角對話框，索引經 sub_5D949D 驗證範圍）、以及兩處僅在 sub_59DBD9()==128（頻道模式）時才發送的分支。因此此 u8 欄位只在頻道模式 128 存在，語意為「選取的目標索引」，確切對應關係尚未確立。
- **RTTI 類別歸屬**：`CChatStage`
- **人工審計線路版面（TW，`0x4A63C9`）**：
  ```text
  u8 a1  (僅頻道模式 128；sub_695630 直接寫入)
  ```
- **變體 1** ：`u8`(arg1)
  - 呼叫者：`CChatStage::void __stdcall sub_4A63C9@0x4A63C9`
- **系統字串線索**：`LoggedToLoginServer2`（）；`LoggedToBnBShopServer2`（）；`UsingChannelWaitRoom`（目前位於頻道等待室）；`UsingGameNow`（%s玩家與[%s]連線中

）

#### C→S 72 (`0x48`)

- **協定／名稱**：`TCP` · **Chat_MegaphoneColor**（Mode 2，共 1 個發送點）
- **說明**：彩色喇叭（u8 1..5 喇叭種類, u8 15=喇叭道具類型, str msg，sub_4A3E36；無庫存彈 CNoSpeakerDlg）
- **RTTI 類別歸屬**：`CChatStage`
- **變體 1** ：`u8`(arg1) → `u8`(local) → `str`
  - 呼叫者：`CChatStage::int __cdecl sub_4A3E36@0x4A3E36`

#### C→S 73 (`0x49`)

- **協定／名稱**：`TCP` · **TCP_C2S_73**（Mode 2，共 2 個發送點）
- **RTTI 類別歸屬**：`CMyPageDialogBase`
- **變體 1** ：`u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(ret(sub_4879BC)) → **⟲ 迴圈結束**
  - 呼叫者：`void sub_4BABFF@0x4BABFF`
- **變體 2** ：`u8`(ret(sub_5D949D)) → **⟳ 迴圈開始** → ↳ `u8`(ret(sub_4879BC)) → **⟲ 迴圈結束**
  - 呼叫者：`CMyPageDialogBase::void __thiscall sub_54728B@0x54728B`

#### C→S 74 (`0x4A`)

- **協定／名稱**：`TCP` · **TCP_C2S_74**（Mode 2，共 1 個發送點）
- **變體 1** ：`u8`(arg1) → `u8`(arg2)
  - 呼叫者：`void __stdcall sub_5ED25A@0x5ED25A`

#### C→S 75 (`0x4B`)

- **協定／名稱**：`TCP` · **Room_CreateDialog**（Mode 2，共 5 個發送點）
- **說明**：一般大廳建房對話框 CCreateDlg 送出（CNormalLobbyStrategy::sub_4CD379：str title, str password, u8 mode, u8 nLocal × u8 charOr12, u8 f2002, u32 mapGroup → S→C 79；非房長建房是 C→S 81）
- **RTTI 類別歸屬**：`CExchangeLobbyStrategy`, `CLadderLobbyStrategy`, `CMissionLobbyStrategy`, `CNormalLobbyStrategy`
- **人工審計線路版面（TW，`0x4CD379`）**：
  ```text
  str title
  str password
  u8 mode
  u8 nLocal (1..2)
  nLocal * u8 charOr12
  u8 f2002
  u32 mapGroup
  ```
  - 備註：CCreateDlg normal-lobby create path (CExchange/CLadder/CMission variants at 0x4CAC9F/0x4CB60D/0x4CC28E share the dialog layout). Reply S2C 79, defer 93+102+104 to next batch.
- **變體 1** ：`u8`(arg3) → `str` → `str` → `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(**0xC**) → **⟲ 迴圈結束** → `u8`(?)
  - 呼叫者：`CExchangeLobbyStrategy::void __thiscall sub_4CAC9F@0x4CAC9F`
- **變體 2** ：`u8`(**0**) → `str` → `u8`(ret(sub_5D949D)) → **⟳ 迴圈開始** → ↳ `u8`(**0xC**) → **⟲ 迴圈結束**
  - 呼叫者：`CExchangeLobbyStrategy::void __thiscall sub_4CAC9F@0x4CAC9F`
- **變體 3** ：`str` → `str` → `u8`(arg3) → `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(**0xC**) → **⟲ 迴圈結束** → `u32`(ret(sub_4DF1D3))
  - 呼叫者：`CLadderLobbyStrategy::void __thiscall sub_4CB60D@0x4CB60D`
- **變體 4** ：`str` → `str` → `u8`(arg3) → `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(**0xC**) → **⟲ 迴圈結束** → `u8`(**0**) → `u32`(**0**)
  - 呼叫者：`CMissionLobbyStrategy::void __thiscall sub_4CC28E@0x4CC28E`
- **變體 5** ：`str` → `str` → `u8`(arg3) → `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(?) → **⟲ 迴圈結束** → `u8`(arg4) → `u32`(ret(sub_43827E))
  - 呼叫者：`CNormalLobbyStrategy::void __thiscall sub_4CD379@0x4CD379`

#### C→S 76 (`0x4C`)

- **協定／名稱**：`TCP` · **Lobby_JoinRoom**（Mode 2，共 2 個發送點）
- **說明**：加入房間（sub_4C4D93 無密碼房：u16 roomNo, u32 roomId, [u8 if mode==128]；sub_4C7D37 密碼對話框 CSessionPasswdDlg：u16 roomNo, u32 roomId, [u8 if mode==128], str password, u8 nAcc × u8 charOr12 → S→C 80）
- **RTTI 類別歸屬**：`CLobbyStageGuild`
- **人工審計線路版面（TW，`0x4C4D93/0x4C7D37`）**：
  ```text
  u16 roomNo
  u32 roomId
  [u8 flag if channelMode==128]
  password-dialog variant (0x4C7D37): str password, u8 nAcc (1..2), nAcc * u8 charOr12
  ```
  - 備註：0x4C4D93 joins passwordless rooms directly; 0x4C7D37 comes from CSessionPasswdDlg. Reply S2C 80 (1=WrongPassword, 2=CantJoinRoom, 0=stage 12 + deferred sync).
- **變體 1** ：`u16`(ret(sub_4B1695)) → `u32`(?) → `u8`(**1**) → `str` → `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(**0xC**) → **⟲ 迴圈結束**
  - 呼叫者：`CLobbyStageGuild::void __thiscall sub_4C4D93@0x4C4D93`
- **變體 2** ：`u16`(ret(sub_4B1695)) → `u32`([g+368]) → `u8`(?) → `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(**0xC**) → **⟲ 迴圈結束**
  - 呼叫者：`CLobbyStageGuild::void __thiscall sub_4C7D37@0x4C7D37`

#### C→S 77 (`0x4D`)

- **協定／名稱**：`TCP` · **TCP_C2S_77**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CLobbyStageGuild`
- **變體 1** ：`u8`(arg1) → **⟳ 迴圈開始** → ↳ `u8`(?) → **⟲ 迴圈結束** → `u8`(?)
  - 呼叫者：`CLobbyStageGuild::void __thiscall sub_4C83BA@0x4C83BA`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）

#### C→S 78 (`0x4E`)

- **協定／名稱**：`TCP` · **Room_LeaveOrResultConfirm**（Mode 2，共 1 個發送點）
- **說明**：準備室離房或結算畫面確認（空負載，sub_5AA580；客戶端本地切 stage 11 並觸發 CLobbyStage OnEnter 重送 64+80+301 → 伺服器回 S→C 78 在線名單，對同房成員廣播 103 離開+104 或房空時 86）
- **人工審計線路版面（TW，`0x5AA580`）**：
  ```text
  (empty payload)
  ```
  - 備註：Empty payload: prepare-room leave OR result-screen confirm. Client locally enters stage 11 (OnEnter re-sends 64+80); reply S2C 78 user list to self, 103+104 to remaining room members, or S2C 86 if room became empty.
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`void sub_5AA580@0x5AA580`

#### C→S 79 (`0x4F`)

- **協定／名稱**：`TCP` · **Room_UpdateSetting**（Mode 2，共 1 個發送點）
- **說明**：房長修改房間設定（str, u8, u8 count…，sub_4C070B）
- **變體 1** ：`str` → `u8`(arg2) → `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(**0xC**) → **⟲ 迴圈結束** → `u8`(arg3) → `u32`(ret(sub_4DF1D3))
  - 呼叫者：`void __thiscall sub_4C070B@0x4C070B`
- **系統字串線索**：`SameRoomExist`（已存在的房間名稱，請使用其他名稱）；`NoEmptySlot`（房間不足，無法建立遊戲房間，請稍後再試）；`CantCreateRoom`（無法建立房間，請稍後再試）；`NoAuthority`（沒有開設房間的權限）

#### C→S 80 (`0x50`)

- **協定／名稱**：`TCP` · **Lobby_UserPageReq**（Mode 2，共 1 個發送點）
- **說明**：CLobbyStage OnEnter（sub_4C99DC → sub_4A496F）請求同頻道在線玩家分頁（u16 startUserIdx → S→C 78 sub_5935DC 名單；每頁硬上限 12 筆、pageSlot 0..11，否則覆寫 12×28B 固定陣列）
- **RTTI 類別歸屬**：`CLobbyStage`
- **人工審計線路版面（TW，`0x4C99DC/0x4A496F`）**：
  ```text
  u16 startUserIdx
  ```
  - 備註：Reply S2C 78 (sub_5935DC same-(world,channel) user list) with at most 12 entries starting at startUserIdx; pageSlot MUST be 0..11 because sub_5935DC writes 28*pageSlot into a fixed 12x28B vector without bounds checks.
- **變體 1** ：`u16`(?)
  - 呼叫者：`CLobbyStage::int __thiscall sub_4A496F@0x4A496F`
- **系統字串線索**：`WrongPassword`（密碼錯誤，

無法進入房間）；`CantJoinRoom`（無法進入房間）；`InvalidGrade`（因您身上的LUCCI不足 因此無法開啟房間參加遊）；`InvalidLucci`（）

#### C→S 81 (`0x51`)

- **協定／名稱**：`TCP` · **Room_CreateNormal**（Mode 2，共 1 個發送點）
- **說明**：一般大廳快速/舊版建立房間（u8 nPlayers × u8 charOr12 + u32 createFlags，CNormalLobbyStrategy::sub_4CCCE2 → S→C 79）
- **RTTI 類別歸屬**：`CNormalLobbyStrategy`
- **變體 1** ：`u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(**0xC**) → **⟲ 迴圈結束** → `u32`(ret(sub_4DF1D3))
  - 呼叫者：`void __thiscall CNormalLobbyStrategy::sub_4CCCE2@0x4CCCE2`
- **系統字串線索**：`DontHaveTMItemJoin`（因為您身上沒有「指定道具」因此無法加入房間進行遊）；`InvalidGachapon`（）；`InvalidLucci`（）；`InvalidGrade`（因您身上的LUCCI不足 因此無法開啟房間參加遊）

#### C→S 82 (`0x52`)

- **協定／名稱**：`TCP` · **TCP_C2S_82**（Mode 2，共 2 個發送點）
- **RTTI 類別歸屬**：`CShopStageNew`, `CUserMarketStage`
- **變體 1** ：`u16`(ret(sub_4B1695)) → `u32`([*u32(dword_929A74)+7880])
  - 呼叫者：`CShopStageNew::void __stdcall sub_536E2E@0x536E2E`, `CUserMarketStage::void __stdcall sub_57271B@0x57271B`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 83 (`0x53`)

- **協定／名稱**：`TCP` · **TCP_C2S_83**（Mode 2，共 2 個發送點）
- **RTTI 類別歸屬**：`CStage`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CStage::void __stdcall sub_4B94A6@0x4B94A6`
- **系統字串線索**：`NotValidRoomInfo`（無效的房間，無法確認房間資料）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）

#### C→S 84 (`0x54`)

- **協定／名稱**：`TCP` · **TCP_C2S_84**（Mode 2，共 2 個發送點）
- **RTTI 類別歸屬**：`CPrepareStageGuild`
- **變體 1** ：`str` → `str` → `u8`(arg3) → `u8`(arg4)
  - 呼叫者：`CPrepareStageGuild::void __stdcall sub_4D688D@0x4D688D`
- **變體 2** ：`str` → `str`
  - 呼叫者：`void __stdcall sub_4D696C@0x4D696C`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 86 (`0x56`)

- **協定／名稱**：`TCP` · **Room_ReadyOrStartReq**（Mode 2，共 2 個發送點）
- **說明**：非房長在準備室按主按鈕 0xDAC（sub_4DBB9B → sub_4D5B2F：u8 flag, u32 mapGroupCookie；CChattingStage::sub_4B2350 為單 u8 變體）
- **RTTI 類別歸屬**：`CChattingStage`
- **人工審計線路版面（TW，`0x4D5B2F`）**：
  ```text
  u8 flag
  u32 mapGroupCookie ([*dword_96EB20 + 136])
  ```
- **變體 1** ：`u8`(local)
  - 呼叫者：`CChattingStage::void __thiscall sub_4B2350@0x4B2350`
- **變體 2** ：`u8`(local) → `u32`([*u32(dword_96EB20)+136])
  - 呼叫者：`void __thiscall sub_4D5B2F@0x4D5B2F`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 87 (`0x57`)

- **協定／名稱**：`TCP` · **Room_SelectMap**（Mode 2，共 2 個發送點）
- **說明**：準備室房長選圖（u16 mapId, u32 mapGroup，sub_4D1E59 → S→C 109 + Lobby 85 mask 0x02）
- **人工審計線路版面（TW，`0x4D1E59`）**：
  ```text
  u16 mapId
  u32 mapGroup
  ```
  - 備註：Chief-only map select in prepare room (0x4B247D is CChattingStage variant). Broadcast S2C 109 in room + S2C 85(mask=0x02) to lobby.
- **變體 1** ：`u16`(arg1)
  - 呼叫者：`void __thiscall sub_4B247D@0x4B247D`
- **變體 2** ：`u16`(arg1) → `u32`(ret(sub_4DF1D3))
  - 呼叫者：`void __thiscall sub_4D1E59@0x4D1E59`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 88 (`0x58`)

- **協定／名稱**：`TCP` · **Room_SetTeamColor**（Mode 2，共 2 個發送點）
- **說明**：準備室換隊/服裝色（u8 (slot<<4)|(color&0xF)，CPrepareStage::sub_4D2A67 / sub_4B8475，等待態=6 → S→C 105；隊制圖 raw[2]>=2 限 color<team_count，FFA 圖 raw[2]==1 為服裝色 0..7〔sub_4D315F/sub_4D4434〕，局內敵我另由 S→C 113 spawn b3 effective_team 決定）
- **人工審計線路版面（TW，`0x4D2A67`）**：
  ```text
  u8 (slot<<4)|(color&0xF)
  ```
- **變體 1** ：`u8`(?)
  - 呼叫者：`void __thiscall sub_4B8475@0x4B8475`, `void __thiscall sub_4D2A67@0x4D2A67`
- **系統字串線索**：`DontHaveTMItemCreate`（因為您身上沒有「指定道具」因此無法進行遊戲。）；`CantCreateRoom`（無法建立房間，請稍後再試）；`NoEmptySlot`（房間不足，無法建立遊戲房間，請稍後再試）；`NoSearchResult`（查詢結果不存在）

#### C→S 89 (`0x59`)

- **協定／名稱**：`TCP` · **Room_SetSlotOrChar**（Mode 2，共 3 個發送點）
- **說明**：準備室換槽位/角色（u8 slot, u8 charId，CPrepareStage::sub_4D2AFD，等待態=5 → S→C 106；伺服器校驗 0<=charId<len(BomberAttr)=11（即 0..10），12=隨機角色由伺服器解析為單一有效 id 廣播，其餘越界值拒絕，不可直接 &0x3F 以免 sub_4F5263 讀 408*charId 越界）
- **RTTI 類別歸屬**：`CChattingStage`, `CPrepareStageGuild`, `CPrepareStagePractice`
- **人工審計線路版面（TW，`0x4D2AFD`）**：
  ```text
  u8 slot
  u8 charId (0..10 valid BomberAttr rows; 12=random; others rejected)
  ```
  - 備註：Server must validate against Attr/BomberAttr row count (11 rows -> 0..10), resolve 12 (random) to ONE concrete row via server RNG before S2C 106/113, and reject out-of-range ids (never mask with &0x3F: sub_4F5263 indexes dword_929A78 + 408*charId directly).
- **變體 1** ：`u8`(arg1) → `u8`(arg2)
  - 呼叫者：`CChattingStage::void __thiscall sub_4B8065@0x4B8065`, `CPrepareStagePractice::void __thiscall sub_4D0813@0x4D0813`
- **變體 2** ：`u8`(?) → `u8`(arg2)
  - 呼叫者：`CPrepareStageGuild::void __thiscall sub_4D2AFD@0x4D2AFD`

#### C→S 90 (`0x5A`)

- **協定／名稱**：`TCP` · **Room_ReadyToggle**（Mode 2，共 2 個發送點）
- **說明**：準備室準備/取消準備（u8 (slot<<4)|(ready&0xF)，CPrepareStage::sub_4D2BB8，等待態=2 → S→C 107）
- **RTTI 類別歸屬**：`CChattingStage`
- **人工審計線路版面（TW，`0x4D2BB8`）**：
  ```text
  u8 (slot<<4)|(ready&1)
  ```
- **變體 1** ：`u8`(?)
  - 呼叫者：`CChattingStage::void __thiscall sub_4B84FF@0x4B84FF`, `void __thiscall sub_4D2BB8@0x4D2BB8`

#### C→S 91 (`0x5B`)

- **協定／名稱**：`TCP` · **Room_BanVoteStart**（Mode 2，共 2 個發送點）
- **說明**：發起強制退場投票（u32 目標UID, u8 原因，sub_4B4A3E / sub_4DAE65；SureToBan）
- **RTTI 類別歸屬**：`CChattingStage`, `CPrepareStageGuild`
- **變體 1** ：`u32`(?) → `u8`(ret(sub_5A6483))
  - 呼叫者：`CChattingStage::int __thiscall sub_4B4A3E@0x4B4A3E`, `CPrepareStageGuild::int __thiscall sub_4DAE65@0x4DAE65`

#### C→S 92 (`0x5C`)

- **協定／名稱**：`TCP` · **Room_BanVoteCast**（Mode 2，共 2 個發送點）
- **說明**：強制退場投票表決（u32 目標UID, u8 是否同意，sub_4B3310；BanAgree）
- **RTTI 類別歸屬**：`CChattingStage`, `CPrepareStage`
- **變體 1** ：`u32`(local) → `u8`(**0**)
  - 呼叫者：`CChattingStage::void __stdcall sub_4B3310@0x4B3310`, `CPrepareStage::void __stdcall sub_4D54B1@0x4D54B1`

#### C→S 93 (`0x5D`)

- **協定／名稱**：`TCP` · **Room_GameStart**（Mode 2，共 1 個發送點）
- **說明**：房長按「遊戲開始」按鈕 0xDAC（sub_4DBB9B → sub_4D5DB1 → sub_4DF2EC + u32 mapGroupCookie；經 sub_5D8174 節流發送，客戶端進入等待態 3 並停用按鈕；失敗回 S→C 112(code!=0)，成功回 S→C 109 + 113 載圖）
- **人工審計線路版面（TW，`0x4D5DB1/0x4DF2EC`）**：
  ```text
  if mapGroupIdx(n8) != -1: {u32 mapGroupIdx, u32 mapSubIdx(sub_4DDB1E), u8 zero, u32 curMapGroup(this+15), u8 teamFlag(!sub_4DEAF7)
    [if j[1959]!=0: u8 mapCrcKind (1=none/event; 0=custom map) + if mapCrcKind==0: u32 mapAdler32(sub_668E80)]}
  u32 mapGroupCookie ([*dword_96EB20 + 136])
  ```
  - 備註：Sent via sub_5D8174 (200ms throttle) when chief clicks button 0xDAC; client enters wait-state 3.
- **變體 1** ：`u32`([*u32(dword_96EB20)+136])
  - 呼叫者：`void __thiscall sub_4D5DB1@0x4D5DB1`
- **系統字串線索**：`RoomInfoChanged`（已更改遊戲房間設定）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### C→S 94 (`0x5E`)

- **協定／名稱**：`TCP` · **Room_SetTitle**（Mode 2，共 3 個發送點）
- **說明**：修改房間名稱（str 房名，InvalidRoomName / CurseWarnMsg → S→C 93 + Lobby 85 mask 0x10）
- **RTTI 類別歸屬**：`CChattingStage`, `CExchangeStage`, `CPrepareStageGuild`
- **變體 1** ：`str`
  - 呼叫者：`int __thiscall CChattingStage::sub_4B4F83@0x4B4F83`, `int __thiscall CPrepareStage::sub_4DB16C@0x4DB16C`, `int __thiscall CExchangeStage::sub_55AAF0@0x55AAF0`

#### C→S 95 (`0x5F`)

- **協定／名稱**：`TCP` · **Prepare_SlotGridAction**（Mode 2，共 6 個發送點）
- **說明**：準備室槽位格點動作（u8 slot, u8 a3, u8 a4, u16 a5，CPrepareStageGuild::sub_4D2716；注意 CGameStage/CItemBoxOwner 另有同號 C→S 95 變體）
- **RTTI 類別歸屬**：`CChattingStage`, `CPrepareStageGuild`
- **人工審計線路版面（TW，`0x4D2716`）**：
  ```text
  u8 slot
  u8 a3
  u8 a4
  u16 a5
  ```
  - 備註：Prepare-stage variant (CChattingStage 0x4B1A3A same 5B); CGameStage/CItemBoxOwner also use C2S 95 with other layouts.
- **變體 1** ：`u8`(?) → `u8`(arg2) → `u8`(arg3) → `u16`(arg4)
  - 呼叫者：`CChattingStage::void __thiscall sub_4B1A3A@0x4B1A3A`, `CPrepareStageGuild::void __thiscall sub_4D2716@0x4D2716`
- **變體 2** ：`u8`(arg2) → `u8`(ret(sub_43827E)) → `u8`(ret(sub_43827E)) → `u16`(ret(sub_43827E))
  - 呼叫者：`BOOL __thiscall CItemBoxOwner::sub_4EC003@0x4EC003`, `int __thiscall CItemBoxOwner::sub_4EF58C@0x4EF58C`
- **變體 3** ：`u8`(arg1) → `u8`(ret(sub_43827E)) → `u8`(ret(sub_43827E)) → `u16`(ret(sub_43827E))
  - 呼叫者：`void __thiscall sub_4F18E1@0x4F18E1`
- **變體 4** ：`u8`(?) → `u8`(ret(sub_43827E)) → `u8`(ret(sub_43827E)) → `u16`(ret(sub_43827E))
  - 呼叫者：`int __thiscall CItemBoxOwner::sub_557C57@0x557C57`

#### C→S 96 (`0x60`)

- **協定／名稱**：`TCP` · **Practice_StartOrSlotCfg**（Mode 2，共 1 個發送點）
- **說明**：練習模式準備室設定/開始（CPrepareStagePractice::sub_4D0627：u8 idx(按鈕 3600/3700 系列), u8 isRandom；僅在場 ≤2 人時發送）
- **RTTI 類別歸屬**：`CPrepareStagePractice`
- **人工審計線路版面（TW，`0x4D0627`）**：
  ```text
  u8 idx (btn 3700+i → i,0 or 3600+i → i,1)
  u8 isRandomOrPractice
  ```
- **變體 1** ：`u8`(arg1) → `u8`(arg2)
  - 呼叫者：`CPrepareStagePractice::void __thiscall sub_4D0627@0x4D0627`

#### C→S 97 (`0x61`)

- **協定／名稱**：`TCP` · **Chat_SecondaryTab**（Mode 2，共 1 個發送點）
- **說明**：第二聊天分頁訊息（str msg，sub_4AD598）
- **RTTI 類別歸屬**：`CChatStage`
- **變體 1** ：`str`
  - 呼叫者：`CChatStage::void __thiscall sub_4AD598@0x4AD598`

#### C→S 98 (`0x62`)

- **協定／名稱**：`TCP` · **Room_DetailInfoRequest**（Mode 2，共 1 個發送點）
- **說明**：房間詳細資訊請求（sub_4B8E1D：u8，對應 S→C 83 Room_DetailInfoResult）
- **變體 1** ：`u8`(arg1)
  - 呼叫者：`void __stdcall sub_4B8E1D@0x4B8E1D`

#### C→S 99 (`0x63`)

- **協定／名稱**：`TCP` · **TCP_C2S_99**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CChattingStage`
- **變體 1** ：`u8`(local) → `u16`(?) → `u32`([local]) → `u32`([local+4]) → `u32`([local+8]) → `u32`(?) → `u32`(?) → `u32`(?)
  - 呼叫者：`CChattingStage::void __thiscall sub_4B24F6@0x4B24F6`

#### C→S 100 (`0x64`)

- **協定／名稱**：`TCP` · **Room_SlotInfoRequest**（Mode 2，共 1 個發送點）
- **說明**：準備室槽位資訊請求（sub_558142：u8 n3 + u32(this+4120) + u8 sub_55CDA8()）
- **RTTI 類別歸屬**：`CExchangeStage`
- **變體 1** ：`u8`(arg1) → `u32`([this_arg+20]) → `u8`(ret(sub_55CDA8))
  - 呼叫者：`CExchangeStage::void __thiscall sub_558142@0x558142`

#### C→S 101 (`0x65`)

- **協定／名稱**：`TCP` · **Room_MemberNameRequest**（Mode 2，共 1 個發送點）
- **說明**：準備室成員名稱請求（sub_55B5B0：單一 str）
- **變體 1** ：`str`
  - 呼叫者：`void __stdcall sub_55B5B0@0x55B5B0`

#### C→S 103 (`0x67`)

- **協定／名稱**：`TCP` · **TCP_C2S_103**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CMyPageDialog`
- **變體 1** ：`u8`(?) → `u8`(ret(sub_5ED23E))
  - 呼叫者：`void __thiscall CMyPageDialog::sub_54467A@0x54467A`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 104 (`0x68`)

- **協定／名稱**：`TCP` · **Lobby_RoomSlotUpdate**（Mode 2，共 1 個發送點）
- **說明**：房內槽位狀態變更（sub_4BE3C5：u16(this+520) + u32(this+524) + u8 a2）
- **RTTI 類別歸屬**：`CAdminPopupDlg`
- **變體 1** ：`u16`([this_arg+520]) → `u32`([this_arg+524]) → `u8`(arg1)
  - 呼叫者：`CAdminPopupDlg::void __thiscall sub_4BE3C5@0x4BE3C5`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 105 (`0x69`)

- **協定／名稱**：`TCP` · **Lobby_PermissionChange**（Mode 2，共 1 個發送點）
- **說明**：房內權限/期間設定變更（sub_476AD6：str(this+6284) + u16 + u8 + str(sub_4641FF)；字串 ChoosePeriod / ChoosePermission / InsertReason）
- **RTTI 類別歸屬**：`CUserRestrictDlg`
- **變體 1** ：`str` → `u16`(local) → `u8`(local) → `str`
  - 呼叫者：`CUserRestrictDlg::void __thiscall sub_476AD6@0x476AD6`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 106 (`0x6A`)

- **協定／名稱**：`TCP` · **TCP_C2S_106**（Mode 2，共 1 個發送點）
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`void sub_49DC34@0x49DC34`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 107 (`0x6B`)

- **協定／名稱**：`TCP` · **Game_BombPlace**（Mode 2，共 11 個發送點）
- **說明**：對局放置/踢丟水球請求（sub_4E8AEF ← sub_4E9399 200ms flush；u8 slot, u32 bombId, u8 row(≤12), u8 col(≤14), u8 bombType, u8 flags(low4=power, 0x80=pierce 穿透, 0x40=遙控/特殊球, 0x20=拳套丟球)；若 0x20 加 u8 row2,u8 col2,u8 moveVal,u16 extra10 → 9B/14B；普通放置已本地預測(bombKey=-1)，踢丟未執行；伺服器核對發送者鄰近格(Chebyshev≤1)、非硬牆/箱/同格活球、0x20 須持拳套且擁有該活球，依 Attr/BomberAttr + 已拾取道具校驗同場水球上限並以權威火力覆寫 low4，指派 bombKey 後對全員廣播 S→C 138）
- **人工審計線路版面（TW，`0x4E8AEF`）**：
  ```text
  u8 slot
  u32 bombId
  u8 row (0..12)
  u8 col (0..14)
  u8 bombType
  u8 flags (low4=power, 0x80=pierce, 0x40=remote/special, 0x20=punch throw)
  if flags&0x20: u8 row2, u8 col2, u8 moveVal, u16 extra10
  ```
  - 備註：9B base / 14B with 0x20. Flushed by sub_4E9399 every 200ms (or forced). Normal place is locally predicted with bombKey=-1; throw (0x20) is NOT executed locally. Server validates sender Chebyshev distance <=1 to placement cell, no hard wall/box/live bomb, alive & untrapped & !round_ending; 0x20 requires Punch + owned live bomb at source; 0x40 remote bomb requires remote credit (typeId 119 RemoteBomb, f2=28; HollowBomb is 114 with f2=33). Enforces live_bomb_count(slot) < PlayerLoadout.bombs (BomberAttr init_bombs + picked ItemBomb, capped at max_bombs<=10), overrides low4 power with authoritative PlayerLoadout.power (sub_43866E reads CBombOwner+2 bombs vs sub_438581 live count; sub_43876E reads CBombOwner+5 power), assigns bombKey and broadcasts S2C 138 to ALL members (including sender).
- **變體 1** ：**⟳ 迴圈開始** → ↳ `u8`(arg1) → ↳ `u32`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u16`(?) → ↳ `u8`(?) → **⟲ 迴圈結束**
  - 呼叫者：`int __userpurge sub_4E8AEF@<eax>@0x4E8AEF`
- **變體 2** ：**⟳ 迴圈開始** → ↳ `u8`(arg1) → ↳ `u32`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u16`(?) → **⟲ 迴圈結束**
  - 呼叫者：`int __userpurge sub_4E8AEF@<eax>@0x4E8AEF`
- **變體 3** ：**⟳ 迴圈開始** → ↳ `u8`(arg1) → ↳ `u32`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → **⟲ 迴圈結束**
  - 呼叫者：`int __userpurge sub_4E8AEF@<eax>@0x4E8AEF`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 108 (`0x6C`)

- **協定／名稱**：`TCP` · **Game_SlotEvent10**（Mode 2，共 1 個發送點）
- **說明**：對局槽位事件佇列（sub_4E8DC1 ← sub_4E9399：u8 slot|a<<4, u16 b, 4×u8, u16 c → 9B）
- **人工審計線路版面（TW，`0x4E8DC1`）**：
  ```text
  u8 slotAct (low4=slot, hi4=a)
  u16 b
  u8 v0
  u8 v1
  u8 v2
  u8 v3
  u16 c
  ```
  - 備註：9B per-slot queue flushed by sub_4E9399.
- **變體 1** ：`u8`(?) → `u16`(?) → `u8`(?) → `u8`(?) → `u8`(?) → `u8`(?) → `u16`(?)
  - 呼叫者：`int __thiscall sub_4E8DC1@0x4E8DC1`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 109 (`0x6D`)

- **協定／名稱**：`TCP` · **Game_BombHitOrStuck**（Mode 2，共 7 個發送點）
- **說明**：水球中飛鏢提前引爆或撞牆卡住上報（CGOBomb::sub_443339 / 發鏢預測：u16 bombKey, u8 row, u8 col, u16 delayMs(毫秒，0=立即引爆；飛鏢預測送 2*(100-lag) 或 1200*distPx/1000 - 2*lag) → 6B；立即發送 sub_57B757；delay==0 時伺服器對全員回 S→C 137 kind=1）
- **RTTI 類別歸屬**：`CGOBomb`, `CGOBomber`, `CMapActionBomberBomb`
- **人工審計線路版面（TW，`0x443339`）**：
  ```text
  u16 bombKey (bomb+112)
  u8 row
  u8 col
  u16 delayMs (0=detonate now)
  ```
  - 備註：6B sent immediately (sub_57B757) when a moving/thrown bomb gets stuck (delayMs=0 via sub_443339) or at dart-throw prediction time (delayMs = 2*(100-lag) or 1200*distPx/1000 - 2*lag, in MILLISECONDS). Server accepts only live bombs from the owner, a recent kicker/thrower (<=5s) or a recent dart thrower (ACTIVE_CREDIT_TTL); delayMs==0 -> snapshot chain blast -> batched S2C 137 kind=1; delayMs>0 -> schedules min(3000, delayMs) ms replacing the fallback fuse. Reference server also runs a 3.5s fallback fuse (--fuse-fallback, 0=disable) cancelled on detonation/round end.
- **變體 1** ：**⟳ 迴圈開始** → ↳ `u16`(ret(sub_438168)) → ↳ `u8`(ret(sub_43827E)) → ↳ `u8`(ret(sub_43827E)) → ↳ `u16`(**0**) → **⟲ 迴圈結束**
  - 呼叫者：`CGOBomber::int __thiscall sub_44846F@0x44846F`
- **變體 2** ：`u16`(ret(sub_438168)) → `u8`(ret(sub_43827E)) → `u8`(ret(sub_43827E)) → `u16`(**0**)
  - 呼叫者：`int __thiscall CGOBomb::sub_443339@0x443339`
- **變體 3** ：`u16`(ret(sub_438168)) → `u8`(?) → `u8`(?) → `u16`(**0**)
  - 呼叫者：`int __thiscall sub_44B172@0x44B172`
- **變體 4** ：`u16`(ret(sub_438168)) → `u8`(arg3) → `u8`(arg4) → `u16`(**0x12C**)
  - 呼叫者：`void __thiscall sub_4EE238@0x4EE238`
- **變體 5** ：`u16`(ret(sub_438168)) → `u8`(ret(sub_43827E)) → `u8`(ret(sub_43827E)) → `u16`(?)
  - 呼叫者：`CMapActionBomberBomb::int *__thiscall sub_4F0C84@0x4F0C84`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 110 (`0x6E`)

- **協定／名稱**：`TCP` · **Game_PushGroundObject**（Mode 2，共 1 個發送點）
- **說明**：推地面可動物件請求（sub_4E8D41 ← sub_4E88BC 同一狀態連續 >5 幀防抖：6×u8=[objKey,fromRow,fromCol,toRow,toCol,slot]；發送端未本地執行；伺服器核對玩家緊鄰起點、每箱 ≥0.15s 冷卻、objKey 與目標可走/無玩家佔格後，對含發送者的全員廣播 S→C 140 原樣 6B）
- **人工審計線路版面（TW，`0x4E8D41/0x4E88BC/0x4EE0B1`）**：
  ```text
  u8 objKey (cell obj +20)
  u8 fromRow
  u8 fromCol
  u8 toRow
  u8 toCol
  u8 slot
  ```
  - 備註：6B. Sent only after >5 consecutive identical push frames (anti-jitter). Client did NOT move the object locally: server must broadcast S2C 140 (same 6B) to ALL members including sender. Server validates against .i16 MovableBox list (sub_4E7716/sub_4E3C56): matching objKey at (fromRow,fromCol), Manhattan dist 1, target in bounds & not static wall / occupied by box, bomb or player. Pre-assigned (instId,typeId) moves with the box.
- **變體 1** ：`u8`(?) → `u8`(?) → `u8`(?) → `u8`(?) → `u8`(?) → `u8`(arg3)
  - 呼叫者：`int __thiscall sub_4E8D41@0x4E8D41`
- **系統字串線索**：`BanAgree`（室長建議強制踢出 %s玩家，您同意嗎？）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）

#### C→S 111 (`0x6F`)

- **協定／名稱**：`TCP` · **Game_ItemPickupRequest**（Mode 2，共 1 個發送點）
- **說明**：一般地面道具拾取請求（sub_4EF031 → sub_4E91BC 每槽 10 筆去重佇列 → sub_4E8BEA 每 200ms flush：u8 slot, u8 instId(=CGOItem+84=CItemSpotOwner 250 池索引 poolIdx 0..249), u8 typeId(=CGOItem+96, ItemAttr 索引) → 3B；客戶端未在本地套用效果，會重送直到收到 S→C 141）
- **人工審計線路版面（TW，`0x4E8BEA/0x4E91BC/0x4EF031`）**：
  ```text
  u8 slot
  u8 instId (== CGOItem+84 == CItemSpotOwner poolIdx 0..249)
  u8 typeId (== CGOItem+96, ItemAttr index)
  ```
  - 備註：3B NORMAL GROUND ITEM PICKUP request (sub_4EF031 collision -> sub_4E91BC 10-entry per-slot dedup queue -> sub_4E8BEA 200ms flush). Client does NOT apply the item locally and retries until S2C 141 arrives. Server atomically claims live ground instId with matching typeId (first-come-first-served, proximity <=1 cell), applies ItemAttr effect to PlayerLoadout (capped by BomberAttr) and broadcasts S2C 141 to ALL.
- **變體 1** ：`u8`() → `u8`() → `u8`()
  - 呼叫者：
- **系統字串線索**：`SendBanMsg`（已寄送強制踢出的申請訊息給予其他玩家，

請等）；`ProcessBanMsg`（正在處理其他強制踢出的要求，請稍候到投票結束

）；`BanUser`（因過半數同意，所以強制踢出 %s玩家

）；`CannotBan`（同意人數未過半，不強制踢出%s玩家

）

#### C→S 112 (`0x70`)

- **協定／名稱**：`TCP` · **Game_BombKickTouch**（Mode 2，共 1 個發送點）
- **說明**：碰撞/踢水球接觸上報（sub_4E8C5B ← sub_4E9236 ← sub_4EF031：u8 slot, u8 row(this+49516), u8 col(this+49520) → 3B，每槽最多 10 筆去重佇列；sub_4E8C5B 先寫 -8=row 再寫 -4=col，row 在前，與 S→C 139 同序！伺服器須核對發送者存活未受困、具 Shoe 或 Superman、水球緊鄰且踢向下一格非實體阻擋，依 GAME_DIRS 0=L,1=U,2=R,3=D 預測停球格後對全員廣播 S→C 139 起點格）
- **人工審計線路版面（TW，`0x4E8C5B/0x4E9236/0x4EF031`）**：
  ```text
  u8 slot
  u8 row (stage+49516)
  u8 col (stage+49520)
  ```
  - 備註：3B per-slot 10-entry dedup queue when colliding/kicking a bomb. sub_4E8C5B writes -8=row (stage+49516) FIRST, then -4=col (stage+49520): ROW BEFORE COL (same order as S2C 139). Server requires alive untrapped kicker with Shoe or Superman, a live bomb at (row,col) adjacent to the kicker, and non-solid next cell. Infers kick dir via GAME_DIRS: 0=Left,1=Up,2=Right,3=Down (dir^2 = opposite); predicts rest cell internally (solid cells & other live bombs block) and broadcasts S2C 139 (with the START cell) to ALL.
- **變體 1** ：`u8`() → `u8`() → `u8`()
  - 呼叫者：
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### C→S 113 (`0x71`)

- **協定／名稱**：`TCP` · **Game_PlayerAction**（Mode 2，共 23 個發送點）
- **說明**：對局角色狀態動作（非放水球！放水球是 C→S 107；亦非拾取道具！拾取是 C→S 111。表頭 u8 slot|act<<4, u16 px, u16 py：act=0 道具使用[C→S 尾段 u8 activeUsed,u8 typeId,u8 cashUsed,(u32 msgId if cashUsed>0)]：sub_44E498 先跑 sub_586205 再以 sub_57B757 立即送出；伺服器須【先驗證全部扣抵再一次扣】（active 對 active_type/count、cash 對 cash_items[typeId]），任一不足即整個丟棄，未付款不得授予飛鏢/遙控額度、解毒或 shield_pending；唯一例外是 Drill：123 已先扣→尾隨 act=0 只清 pre_deducted；act=1 坐騎被炸毀(sub_44AF53) +u32 tileVal,u32 tick；act=2 進水球受困(sub_44DA8F, anim 56) +u32 tileVal,u32 tick；act=3 脫離水球存活：自救針 sub_4F3C7B 送 [255, flag=1]、同隊碰撞救援 sub_4F3D22 由被困者送 [rescuerSlot, flag=0]；act=4 死亡噴裝上報：被困者被敵方碰撞或 >=200 tick 逾時(sub_4F3D22) 或 NPC/模式擊殺(sub_4EE839/sub_51A86B) 送 [killerSlot|255, u8 n, n×{u8 row, u8 col, u8 instId}](sub_586BC9 60% 噴出 f7==0 持有物, sub_4E1424 序列化)；act=5 批次傳送；act=6 勝利姿勢；act=8 移動 SetPos（0x80|slot，無尾段）；act=9 移動 SetPos+sub_4470E1（0x90|slot，尾段 3×u8 [a,b,(hi<<4)|lo]，共 8B）；act=10 護盾展開（0xA0|slot，無尾段，須先拾取 ItemShield 91 取得 shield_pending）；act=11 護盾擋下並消耗（0xB0|slot，無尾段，須 shield active；非移動鏡像）；act=12 情侶針(sub_44E8A1, ItemAttr f2=45→94，發送者須存活未受困、目標同隊且受困；表頭 px,py 是【目標】座標！尾段僅 [u8 targetSlot,u32 msgId]，現金字串另走 op22)；act=13 受困者脫困無尾段（其他端 S→C 144 act=13 呼叫 vft+204(v,0)）；act=14 造型針(sub_449AAA, f2=46→95..105，須受困且本地已 vtbl+204(self,1)) [sndIdx,flag]；act=15 復活幣特效(sub_44EB32, f2=47→106，【非自救！】須發送者存活【未受困】且 ::j[2002]==14 房間模式且有 anim==1 情侶隊友；[remaining≤1,itemType=106,v9,(u32 msgId,u8 localIdx,[str text 僅 localIdx!=255]) if v9>0])）
- **RTTI 類別歸屬**：`CGOBomber`, `CGONpcBasicMon`, `CGOStageClearBomber`, `CGOSurvivalBomber`, `CGameStage`
- **人工審計線路版面（TW，`0x4F3C7B/0x4EDB76/0x4EDF1F/0x4F3D22/0x4EE839/0x44E498`）**：
  ```text
  u8 slotAct (low4=slot, hi4=act)
  u16 px
  u16 py
  if act==0: u8 b, u8 a, u8 flag [+ u32 msgId if flag>0 (sub_44E498)]
  if act in {1,2}: u32 tileVal, u32 tick (act=1 ride broken sub_44AF53; act=2 ENTER bubble sub_44DA8F)
  if act==3: u8 rescuerSlot (255=self), u8 flag (1=self needle sub_4F3C7B; 0=teammate touch sub_4F3D22 sent by VICTIM after local vftable+204)
  if act==4: u8 killerSlot (255=timeout/NPC/none), u8 count, count * {u8 row, u8 col, u8 instId(poolIdx)} (sub_586BC9 60% scatter of owned f7==0 items + sub_4E1424)
  if act==5: u8 count, count * {u8 slot, u16 x, u16 y}
  if act==9: u8 row, u8 col, u8 packed
  if act==12: u8 targetSlot, u32 msgId (base px,py are TARGET pos per sub_44E8A1; cash text goes via separate op22)
  if act==14: u8 sndIdx (sound sndIdx+133), u8 flag
  if act==15: u8 remaining (<=1), u8 itemType (106 RescueCoin), u8 v9 [, if v9>0: u32 msgId, u8 localIdx, (str text ONLY if localIdx!=255)]
  if act in {6,7,8,10,11,13}: (no tail)
  ```
  - 備註：Player state action — balloon place is C2S 107, ground pickup is C2S 111! ItemAttr.fields[2] use-action dispatch (sub_586205): f2=23->ItemNiddle 86 (act=3 flag=1 target=255, requires trapped); f2=45->ItemCpNiddle 94 (act=12, requires alive UNTRAPPED sender + trapped same-team couple target); f2=46->skin needles 95..105 (act=14, requires trapped); f2=47->ItemRescueCoin 106 (act=15, requires alive UNTRAPPED sender && ::j[2002]==14; NOT self-revive!). typeId 120 Pin has f2=11 (sub_44B89A ground trap), NOT a needle! act=3 relays 1B flag to OTHERS (self needle flag=1 requires typeId 86 & target=255; teammate touch flag=0 requires same effective_team within <=64px; FFA maps raw[2]==1 use effective_team(slot)=slot). act=8 (0x80|slot) is SetPos (0B tail); act=9 (0x90|slot) carries 3B -> SetPos + sub_4470E1; act=10 (0xA0|slot) applies ItemShield 91 (f2=29) ONLY after act=0 armed shield_pending; act=11 (0xB0|slot, sub_4483E9) consumes an ACTIVE shield hit (NOT a movement mirror). act=4 is VICTIM DEATH report: victim already ran sub_586BC9 + sub_4EACF6 locally (which NEVER deduct bombs/power/stats!) but did NOT spawn ground items or set dead flag; server validates ownership (f7==0) & relocates invalid cells WITHOUT stat deduction, then broadcasts S2C 144 act=4 + S2C 158 to ALL and checks round outcome.
- **變體 1** ：**⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u16`([ret(sub_4E0949)]) → ↳ `u16`([ret(sub_4E0949)]) → ↳ `u8`(local) → ↳ `u32`(ret(sub_43827E)) → **⟲ 迴圈結束**
  - 呼叫者：`void __thiscall sub_44E8A1@0x44E8A1`
- **變體 2** ：`u8`(?) → `u16`(?) → `u16`(?)
  - 呼叫者：`void __thiscall sub_449DEF@0x449DEF`, `CGameStage::int __thiscall sub_4EDB76@0x4EDB76`, `void __thiscall CGameStage::sub_4EDF1F@0x4EDF1F`
- **變體 3** ：`u8`(?) → `u16`(?) → `u16`(?) → `u32`(local) → `u32`(ret(sub_4E06CB))
  - 呼叫者：`CGameStage::int __thiscall sub_4EDB76@0x4EDB76`
- **變體 4** ：`u8`(?) → `u16`(?) → `u16`(?) → `u32`(arg1) → `u32`(ret(sub_4E06CB))
  - 呼叫者：`CGameStage::void __thiscall sub_4F3D22@0x4F3D22`
- **變體 5** ：`u8`(?) → `u16`(?) → `u16`(?) → `u8`(local) → `u8`(arg1) → `u8`(?) → `u32`(ret(sub_43827E))
  - 呼叫者：`int __thiscall CGOSurvivalBomber::sub_508BE0@0x508BE0`, `int __thiscall CGOStageClearBomber::sub_51D02B@0x51D02B`, `void __thiscall CGOBomber::sub_44E498@0x44E498`
- **變體 6** ：`u8`(?) → `u16`(?) → `u16`(?) → `u8`(ret(sub_43827E)) → `u8`(**1**)
  - 呼叫者：`BOOL __thiscall sub_449AAA@0x449AAA`
- **變體 7** ：`u8`(?) → `u16`(?) → `u16`(?) → `u8`(?) → `u8`(?) → `u8`(?)
  - 呼叫者：`int __thiscall sub_44B432@0x44B432`
- **變體 8** ：**⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u16`(?) → ↳ `u16`(?) → ↳ `u8`(local) → ↳ `u32`(ret(sub_43827E)) → **⟲ 迴圈結束**
  - 呼叫者：`void __thiscall sub_44E8A1@0x44E8A1`
- **變體 9** ：`u8`(?) → `u16`(?) → `u16`(?) → `u8`(local) → `u8`(arg1) → `u8`(?) → `u32`(ret(sub_43827E)) → `u8`(ret(sub_43827E)) → `str`
  - 呼叫者：`void __thiscall sub_44EB32@0x44EB32`
- **變體 10** ：`u8`(?) → `u16`(?) → `u16`(?) → `u8`(**0xFF**) → `u8`(ret(sub_586BC9)) → **⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → **⟲ 迴圈結束**
  - 呼叫者：`CGONpcBasicMon::void __thiscall sub_4EE839@0x4EE839`
- **變體 11** ：`u8`(?) → `u16`(?) → `u16`(?) → `u8`(**0xFF**) → `u8`(**1**)
  - 呼叫者：`CGameStage::void __thiscall sub_4F3C7B@0x4F3C7B`
- **變體 12** ：`u8`(?) → `u16`(?) → `u16`(?) → `u8`(local) → `u8`(ret(sub_586BC9)) → **⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → **⟲ 迴圈結束**
  - 呼叫者：`CGameStage::void __thiscall sub_4F3D22@0x4F3D22`
- **變體 13** ：`u8`(?) → `u16`(?) → `u16`(?) → `u8`(local) → `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → **⟲ 迴圈結束**
  - 呼叫者：`CGameStage::void __thiscall sub_4F3D22@0x4F3D22`
- **變體 14** ：`u8`(?) → `u16`(?) → `u16`(?) → `u8`(local) → `u8`(**0**)
  - 呼叫者：`CGameStage::void __thiscall sub_4F3D22@0x4F3D22`
- **系統字串線索**：`InvalidMapReturnToLobby`（不正確的地圖。回到等候室。）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### C→S 114 (`0x72`)

- **協定／名稱**：`TCP` · **Game_SpawnObjectBatch**（Mode 2，共 1 個發送點）
- **說明**：對局物件生成批次（sub_50EA21：u16(this+372) + u16(this+376) + u16 n + n×{u8,u8}）
- **RTTI 類別歸屬**：`CStageClearComponent`
- **變體 1** ：`u16`([this_arg+372]) → `u16`([this_arg+376]) → `u16`(?) → **⟳ 迴圈開始** → ↳ `u8`([local]) → ↳ `u8`([local+4]) → **⟲ 迴圈結束**
  - 呼叫者：`CStageClearComponent::void __thiscall sub_50EA21@0x50EA21`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 115 (`0x73`)

- **協定／名稱**：`TCP` · **TCP_C2S_115**（Mode 2，共 4 個發送點）
- **RTTI 類別歸屬**：`CGONpcAttackMon`, `CGONpcBasicMon`, `CGONpcIceMon`, `CGONpcPudadakMon`
- **變體 1** ：`u16`(?) → `u16`(arg1)
  - 呼叫者：`void __thiscall CGONpcAttackMon::sub_5193BA@0x5193BA`, `void __thiscall CGONpcBasicMon::sub_51A5D8@0x51A5D8`
- **變體 2** ：`u16`([this_arg]) → `u16`(arg1)
  - 呼叫者：`CGONpcIceMon::void __thiscall sub_51B4A0@0x51B4A0`, `CGONpcPudadakMon::void __thiscall sub_51C412@0x51C412`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 116 (`0x74`)

- **協定／名稱**：`TCP` · **TCP_C2S_116**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CGONpcAttackMon`
- **變體 1** ：`u8`([this_arg]) → `u16`(arg1)
  - 呼叫者：`void __thiscall CGONpcAttackMon::sub_518C4F@0x518C4F`
- **系統字串線索**：`BanChiefWarning`（室長長時間沒有開始遊戲，會在%d秒後自動退出房間）；`BanChiefOddSlotWarning`（如果室長沒有開啟雙數的遊戲人數，在%d秒後會自動）；`BanChiefNoPlay`（長時間沒有參與遊戲，將會自動退出此房間，請到其它）；`BanChiefOddSlot`（因房間內長時間遊戲人數為單數，將會自動退出此房間）

#### C→S 117 (`0x75`)

- **協定／名稱**：`TCP` · **Game_MapObjStateSync**（Mode 2，共 21 個發送點）
- **說明**：地圖動作物件狀態同步（u16 objKey + u16 actionCode + 依 actionCode 而異的尾段；RTTI：CMapActionObjState / CMapActionSay / CScriptObject / CGONpcIceMon）
- **RTTI 類別歸屬**：`CGONpcIceMon`, `CGONpcPudadakMon`, `CMapActionAttack`, `CMapActionObjState`, `CMapActionSay`
- **變體 1** ：`u16`(?) → `u16`(**0xA**) → `u16`(?) → `u16`(?)
  - 呼叫者：`int __thiscall CMapActionObjState::sub_51F5CD@0x51F5CD`
- **變體 2** ：`u16`(?) → `u16`(**8**) → `u16`(?) → `u16`(?)
  - 呼叫者：`int __thiscall CMapActionObjState::sub_51F5CD@0x51F5CD`
- **變體 3** ：`u16`(?) → `u16`(ret(sub_43827E))
  - 呼叫者：`void __thiscall CGONpcIceMon::sub_51BBDA@0x51BBDA`, `CGONpcPudadakMon::void __thiscall sub_51C5C4@0x51C5C4`, `CGONpcPudadakMon::void __thiscall sub_51C657@0x51C657`
- **變體 4** Modes=[22]：`u16`(?) → `u16`(**9**) → `u16`(?) → `u16`(?)
  - 呼叫者：`int __thiscall CMapActionObjState::sub_51F5CD@0x51F5CD`
- **變體 5** ：`u16`(?) → `u16`(**0**) → `str`
  - 呼叫者：`void __thiscall CScriptObject::sub_45B999@0x45B999`, `int __thiscall CMapActionSay::sub_51FFA0@0x51FFA0`
- **變體 6** ：`u16`(arg1) → `u16`(ret(sub_43827E))
  - 呼叫者：`CGONpcIceMon::void __cdecl sub_51B933@0x51B933`
- **變體 7** ：`u16`(?) → `u16`(**2**) → `u32`(*u32(dword_970B50)) → `u16`(?) → `u16`(?) → `u16`(?)
  - 呼叫者：`CMapActionAttack::void __thiscall sub_51D5C5@0x51D5C5`
- **變體 8** ：`u16`(?) → `u16`(**1**) → `u8`(?)
  - 呼叫者：`int __thiscall CMapActionObjState::sub_51F5CD@0x51F5CD`
- **系統字串線索**：`BanCauseNoChief`（擁有房間卡的房主退出了）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）

#### C→S 118 (`0x76`)

- **協定／名稱**：`TCP` · **Game_TileActionBatch**（Mode 2，共 4 個發送點）
- **說明**：地圖格動作批次（第二個 u8 為 kind 1/2/3/4，各自不同尾段；sub_4EA34D 等四支）
- **RTTI 類別歸屬**：`CGONpcAttackMon`, `CGOSealBomb`, `CMapActionAttack`
- **變體 1** ：`u8`(arg1) → `u8`(**1**) → `u8`(arg2) → `u8`(arg5) → `u8`(arg4) → `u8`(arg3)
  - 呼叫者：`CGONpcAttackMon::void __thiscall sub_4EA34D@0x4EA34D`
- **變體 2** ：`u8`(arg1) → `u8`(**4**) → `u8`(arg4) → `u8`(arg3) → `u8`(arg2)
  - 呼叫者：`CGOSealBomb::void __thiscall sub_4EA3CD@0x4EA3CD`
- **變體 3** ：`u8`(arg1) → `u8`(**2**) → `u8`(arg4) → `u8`(arg3) → `u8`(arg2)
  - 呼叫者：`CMapActionAttack::void __thiscall sub_4EA457@0x4EA457`
- **變體 4** ：`u8`(arg1) → `u8`(**3**) → `u8`(?) → `u8`(arg5) → `u8`(local) → `u8`(local) → `u16`(local) → `u8`(arg3) → `u8`(arg2)
  - 呼叫者：`void __thiscall sub_4EA4E1@0x4EA4E1`
- **系統字串線索**：`LadderWait`（正在搜尋對手中）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### C→S 119 (`0x77`)

- **協定／名稱**：`TCP` · **Game_SelfStateSync**（Mode 2，共 5 個發送點）
- **說明**：自身格位狀態同步（sub_522252：u16 4 + u32 + u16(x/40) + u16(y/40)；走 sub_57B69C reset-op 而非 ctor）
- **RTTI 類別歸屬**：`CGORabbit`
- **變體 1** ：`u16`(**1**) → `u32`([this_arg]) → `u16`(arg4) → `u16`(arg5)
  - 呼叫者：`int __thiscall sub_5222B5@0x5222B5`
- **變體 2** ：`u16`(**0**) → `u16`(**1**) → `u32`([this_arg]) → `u32`(arg4) → `u16`(ret(sub_45B24D)) → `u16`(ret(sub_45B215))
  - 呼叫者：`CGORabbit::int __thiscall sub_5223AF@0x5223AF`
- **變體 3** ：（空負載，僅 opcode）
  - 呼叫者：`int __thiscall sub_522107@0x522107`
- **變體 4** ：`u16`(**4**) → `u32`([this_arg]) → `u16`(ret(sub_45B24D)) → `u16`(ret(sub_45B215))
  - 呼叫者：`int __thiscall sub_522252@0x522252`
- **變體 5** ：`u16`(**2**) → `u16`([this_arg])
  - 呼叫者：`int __thiscall sub_52230E@0x52230E`
- **系統字串線索**：`LadderCancel`（沒有找到適合的對手）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### C→S 120 (`0x78`)

- **協定／名稱**：`TCP` · **Game_DartThrow**（Mode 2，共 1 個發送點）
- **說明**：對局發射飛鏢（sub_4E8CCC ← sub_4E8A2B：u8 0, u16 x, u16 y, u8 dirOrVal, u16 dist → 8B；發射端已本地建立 CGODart；伺服器核對存活未受困、結算中拒收及有效 Dart 使用額度後，轉 S→C 145 時排除發送者以免雙重飛鏢）
- **人工審計線路版面（TW，`0x4E8CCC/0x4E8A2B`）**：
  ```text
  u8 zero
  u16 x
  u16 y
  u8 dirOrVal
  u16 dist
  ```
  - 備註：8B dart throw (ItemAttr f2=21 -> typeId 84 Dart). Sender already spawned CGODart locally: server requires alive untrapped sender, !round_ending and a valid Dart credit (granted by act=0 / pre-deduct), then relays as S2C 145 (u8 0 + these 8B) to OTHER members only.
- **變體 1** ：`u8`(**0**) → `u16`(?) → `u16`(?) → `u8`(?) → `u16`(?)
  - 呼叫者：`DWORD __thiscall sub_4E8CCC@0x4E8CCC`
- **系統字串線索**：`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗）；`eventNiceLucciUp`（因打敗了使用購物商場道具的玩家，所以贈送Lucc）；`eventNiceExpUp`（因打敗了使用購物商場道具的玩家，所以贈送%d經驗）；`eventNiceWinUp`（因打敗了使用購物商場道具的玩家，所以獲勝時會在戰）

#### C→S 121 (`0x79`)

- **協定／名稱**：`TCP` · **Room_SlotMoveRequest**（Mode 2，共 1 個發送點）
- **說明**：房內槽位搬移／交換（sub_44B89A：三個 u8 槽位索引）
- **變體 1** ：`u8`(arg4) → `u8`(?) → `u8`(?)
  - 呼叫者：`int __thiscall sub_44B89A@0x44B89A`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### C→S 122 (`0x7A`)

- **協定／名稱**：`TCP` · **Room_SlotDeniedNotice**（Mode 2，共 1 個發送點）
- **說明**：操作被拒通知（sub_44E413：u8 charId(this+45936) + str；呼叫端 sub_587178 在使用道具超過 99 個時送出）
- **變體 1** ：`u8`(ret(sub_43827E)) → `str`
  - 呼叫者：`int __thiscall sub_44E413@0x44E413`

#### C→S 123 (`0x7B`)

- **協定／名稱**：`TCP` · **Game_DrillBox**（Mode 2，共 1 個發送點）
- **說明**：對局鑽地機破箱請求（sub_44B65D：本地玩家 !sub_446157、+46304==0、vtbl+128!=0，依面向 dir=vtbl+168 經 sub_4E324F 取相鄰格；目標為 HP==1 FixedBox(vtbl+84==1) 或 MovableBox(sub_4E3C56) 時播音效 34 並立即 sub_57B757 送出 [u8 row, u8 col, u8 (slot<<4)|dir] → 3B；客戶端【不在本地破箱】，等待伺服器對【全員含發送者】回 S→C 154 sub_4ECD11 同 3B 才播 dir+35 鑽地動畫、減箱 HP／殘血播 sub_45DA62(anim 14)／破箱由 itemSeed 本地生寶；CGameStage 無 S→C 123 handler，嚴禁回 S→C 123；伺服器核對 slot nibble、dir<4、相鄰活箱、ItemDrill 118（含 act=0 pre_deduct 額度不重扣）後以 damage_box -1 HP 仲裁，破箱保留新生掉寶且不再發 142/151/181）
- **人工審計線路版面（TW，`0x44B65D`）**：
  ```text
  u8 row
  u8 col
  u8 slotDir ((slot<<4)|(dir&0xF))
  ```
  - 備註：3B Drill box-break request (ItemAttr f2=27 -> typeId 118 ItemDrill, sub_586205 -> sub_44B65D). Sent immediately (sub_57B757) when adjacent cell along facing dir=vtbl+168 holds an HP==1 FixedBox (vtbl+84==1) or MovableBox; client plays sfx 34 but does NOT break the box locally. Server validates slot nibble==sess.slot, dir<4, adjacency, live box and Drill charge (honoring act=0 pre_deduct credit without double-consuming), applies damage_box(-1 HP) — KEEPING any freshly spawned pre-assigned drop on break — and broadcasts S2C 154 (NOT 123!) [row,col,(slot<<4)|dir] to ALL including sender. Never emit 142/151/181 for the resulting drop.
- **變體 1** ：`u8`(local) → `u8`(local) → `u8`(?)
  - 呼叫者：`int __thiscall sub_44B65D@0x44B65D`

#### C→S 125 (`0x7D`)

- **協定／名稱**：`TCP` · **Game_BoxBreakDiag**（Mode 2，共 1 個發送點）
- **說明**：對局箱子互動診斷上報（sub_4E8E54 佇列變體：4×u8；伺服器同房去重記錄，不與 S→C 125 Game_EnableRelayToPeer 混淆）
- **RTTI 類別歸屬**：`CGOBomb`
- **人工審計線路版面（TW，`0x4E8E54`）**：
  ```text
  u8 a2
  u8 a3
  u8 slot
  u8 a4
  ```
  - 備註：4B box-interaction diagnostic variant queued by sub_4E8E54; deduped & logged per room. Unrelated to S2C 125 Game_EnableRelayToPeer.
- **變體 1** ：`u8`(arg1) → `u8`(arg2) → `u8`(?) → `u8`(arg3)
  - 呼叫者：`CGOBomb::void __thiscall sub_4EE3C0@0x4EE3C0`

#### C→S 126 (`0x7E`)

- **協定／名稱**：`TCP` · **Game_GhostContact**（Mode 2，共 1 個發送點）
- **說明**：未受困玩家接觸幽靈槽通知（sub_4F3D22 非受困分支 @0x4F3F4F，全 binary 唯一發送點：u8 ghostSlot(0..7)，索引 this_6[16095]+8+2500*ghostSlot 的 8 槽 "Game/Ghost" 池（S→C 156 sub_4ECDDB→sub_456811("Game/Ghost") 建立 / 157 sub_4ECEF0 設 anim=17 消散；佔用且 anim!=0&&!=17、非 33-tick 脫困無敵 sub_446BF6(+46164)、anim∉{1,2,26}、重疊面積 >=400px²）；【單向 C→S】CGameStage::sub_4F672F 無 S→C 126，無 255 揮空、無 targetSlot、不扣針；本地端有坐騎(vtbl+252!=0)則 vtbl+200(sub_44DA8F) 並送 113 act=2 進水球，無坐騎則直接 sub_4EACF6+sub_586BC9 噴裝並送 113 act=4 [killer=255,...] 立即死亡；救人/戳殺由被困者送 113 act=3/4）
- **RTTI 類別歸屬**：`CGameStage`
- **人工審計線路版面（TW，`0x4F3D22`）**：
  ```text
  u8 ghostSlot (0..7)
  ```
  - 備註：ONE-WAY ghost contact notification @0x4F3F4F (only sender in CA.exe): alive untrapped local player (vtbl+144=sub_449D34: !sub_446BF6(+46164 33-tick invuln) && anim not in {1,2,26}) overlaps one of the 8 x 2500B "Game/Ghost" objects at this_6[16095]+8 (spawned by S2C 156 sub_4ECDDB -> sub_456811("Game/Ghost"), ended by S2C 157 sub_4ECEF0 anim=17; active anim!=0 && !=17) by >=400 px^2. CGameStage::sub_4F672F has NO S2C 126 handler; there is NO targetSlot/whiff/needle. Mounted client (vtbl+252!=0) runs vtbl+200(sub_44DA8F) + sends C2S 113 act=2; unmounted client goes straight to LABEL_54 (sub_4EACF6 + sub_586BC9 scatter) and sends C2S 113 act=4 [killer=255,...]. Server validates ghostSlot<8 & sender alive/untrapped and logs only.
- **變體 1** ：`u8`(local)
  - 呼叫者：`CGameStage::void __thiscall sub_4F3D22@0x4F3D22`
- **系統字串線索**：`SelectItemToExchange`（ ???? ??? ???? ????? ???）；`ExchangeStageTip2`（）；`ExchangeStageTip3`（）；`ExchangeStageTip4`（）

#### C→S 127 (`0x7F`)

- **協定／名稱**：`TCP` · **TCP_C2S_127**（Mode 2，共 1 個發送點）
- **變體 1** ：`u8`(arg1)
  - 呼叫者：`void __stdcall sub_4EA2F2@0x4EA2F2`
- **系統字串線索**：`ExUnlocked`（ %s??? ???? ?????.

）；`ExUnlockPlzInvite`（ ???? ??? ???????. ??? ?）；`ExUnlockWait`（ ???? ??? ???????. ???? ）；`ExConfirm`（%s玩家確認了要交換的道具）

#### C→S 128 (`0x80`)

- **協定／名稱**：`TCP` · **TCP_C2S_128**（Mode 2，共 3 個發送點）
- **RTTI 類別歸屬**：`CGOBomber`
- **變體 1** ：`u8`(ret(sub_43827E)) → `u8`(?) → `u8`(?)
  - 呼叫者：`CGOBomber::int __thiscall sub_44F803@0x44F803`, `int __thiscall sub_44FED9@0x44FED9`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### C→S 129 (`0x81`)

- **協定／名稱**：`TCP` · **Game_BonusAck**（Mode 2，共 1 個發送點）
- **說明**：回覆 S→C 166 mode==1 獎勵/加分結算初始化完成（sub_4F588D：u8=1）
- **RTTI 類別歸屬**：`CGameStage`
- **人工審計線路版面（TW，`0x4F588D`）**：
  ```text
  u8 ack (==1)
  ```
  - 備註：Reply after S2C 166 mode==1 bonus setup.
- **變體 1** ：`u8`(?)
  - 呼叫者：`CGameStage::void __thiscall sub_4F588D@0x4F588D`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### C→S 130 (`0x82`)

- **協定／名稱**：`TCP` · **Game_StageChangeAck**（Mode 2，共 1 個發送點）
- **說明**：回覆 S→C 166 mode 2..5 小回合/模式切換初始化完成（sub_4F574C：u8=1）
- **RTTI 類別歸屬**：`CGameStage`
- **人工審計線路版面（TW，`0x4F574C`）**：
  ```text
  u8 ack (==1)
  ```
  - 備註：Reply after S2C 166 mode 2..5 stage-change setup.
- **變體 1** ：`u8`(**1**)
  - 呼叫者：`CGameStage::void __thiscall sub_4F574C@0x4F574C`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）

#### C→S 131 (`0x83`)

- **協定／名稱**：`TCP` · **Game_TrapSyncList**（Mode 2，共 2 個發送點）
- **說明**：對局陷阱/受困格點批次同步（sub_4F1525 / sub_4F17A1：u8 n, n×{u8 slot, u8 y, u8 x}）
- **RTTI 類別歸屬**：`CGameStage`, `CMapActionAirplane`
- **人工審計線路版面（TW，`0x4F1525/0x4F17A1`）**：
  ```text
  u8 count
  count * {u8 slot, u8 y, u8 x}
  ```
- **變體 1** ：`u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(?) → ↳ `u8`(?) → **⟲ 迴圈結束**
  - 呼叫者：`CGameStage::void __thiscall sub_4F1525@0x4F1525`, `CMapActionAirplane::void __thiscall sub_4F17A1@0x4F17A1`

#### C→S 132 (`0x84`)

- **協定／名稱**：`TCP` · **TCP_C2S_132**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CMapActionBomb`
- **變體 1** ：`u8`(?) → `u16`(arg4) → `u16`(arg3) → `u8`(arg1) → `u16`(local) → **⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(?) → **⟲ 迴圈結束**
  - 呼叫者：`CMapActionBomb::void __thiscall sub_4F165D@0x4F165D`

#### C→S 133 (`0x85`)

- **協定／名稱**：`TCP` · **TCP_C2S_133**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CGOTileStaticLucci`
- **變體 1** ：`u8`(?) → `u32`(?) → `u32`(?) → **⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(?) → **⟲ 迴圈結束**
  - 呼叫者：`int __thiscall CGOTileStaticLucci::sub_50CC40@0x50CC40`

#### C→S 134 (`0x86`)

- **協定／名稱**：`TCP` · **Game_SlotEvent9**（Mode 2，共 1 個發送點）
- **說明**：對局槽位事件佇列（sub_4E8E54 ← sub_4E9399：u8 slot|a<<4, 5×u8, u16 b → 8B）
- **人工審計線路版面（TW，`0x4E8E54`）**：
  ```text
  u8 slotAct (low4=slot, hi4=a)
  u8 v0
  u8 v1
  u8 v2
  u8 v3
  u8 v4
  u16 b
  ```
  - 備註：8B per-slot queue flushed by sub_4E9399.
- **變體 1** ：`u8`(?) → `u8`(?) → `u8`(?) → `u8`(?) → `u8`(?) → `u8`(?) → `u16`(?)
  - 呼叫者：`int __thiscall sub_4E8E54@0x4E8E54`

#### C→S 135 (`0x87`)

- **協定／名稱**：`TCP` · **Game_ScoreSnapshot**（Mode 2，共 1 個發送點）
- **說明**：分數快照（sub_4EA8FA：五個 u32，每個皆為 double×10000.0 的定點化值，伺服器須以同一倍率還原）
- **變體 1** ：`u32`(ret(0x628406)) → `u32`(ret(0x628406)) → `u32`(ret(0x628406)) → `u32`(ret(0x628406)) → `u32`(ret(0x628406))
  - 呼叫者：`void sub_4EA8FA@0x4EA8FA`

#### C→S 136 (`0x88`)

- **協定／名稱**：`TCP` · **Game_MapAction**（Mode 2，共 1 個發送點）
- **說明**：地圖腳本/元件動作同步（u16 actionType, raw[20]，sub_578D03 → CSendPacket::sub_695710 固定 20B）
- **人工審計線路版面（TW，`0x578D03`）**：
  ```text
  u16 actionType
  raw[20] actionData (sub_695710)
  ```
- **變體 1** ：`u16`(arg1) → `raw[20]`
  - 呼叫者：`void __stdcall sub_578D03@0x578D03`

#### C→S 137 (`0x89`)

- **協定／名稱**：`TCP` · **Game_ObjDestroy**（Mode 2，共 1 個發送點）
- **說明**：遊戲腳本物件銷毀通知（u16 objId, u32 nParam，sub_579EE3；Destroyed object called destroy again 防重入）
- **人工審計線路版面（TW，`0x579EE3`）**：
  ```text
  u16 objId
  u32 nParam
  ```
- **變體 1** ：`u16`(arg1) → `u32`(arg2)
  - 呼叫者：`void __thiscall sub_579EE3@0x579EE3`

#### C→S 138 (`0x8A`)

- **協定／名稱**：`TCP` · **Game_SlotPairBatch**（Mode 2，共 1 個發送點）
- **說明**：對局槽位成對事件批次（sub_4E9C99 ← sub_4E9D39 100ms flush：u8 slot, u8 count, count×{u8 a, u8 b} → 2+2n B）
- **人工審計線路版面（TW，`0x4E9C99`）**：
  ```text
  u8 slot
  u8 count
  count * {u8 a, u8 b}
  ```
  - 備註：2+2n B flushed by sub_4E9D39 every 100ms.
- **變體 1** ：`u8`(arg1) → `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(?) → **⟲ 迴圈結束**
  - 呼叫者：`void __thiscall sub_4E9C99@0x4E9C99`

#### C→S 139 (`0x8B`)

- **協定／名稱**：`TCP` · **Game_ItemBoxOpenGrid**（Mode 2，共 1 個發送點）
- **說明**：破箱格點清單（sub_4FAF56：u8 a6 + u8 cnt + cnt×{u8,u8} + u8 cnt2 + cnt2×{u8,u8,u8}；兩段可變長度，自動抽取器只抓到第一段）
- **RTTI 類別歸屬**：`CBulaComponent`
- **變體 1** ：`u8`(local) → `u8`(?) → **⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(?) → **⟲ 迴圈結束** → `u8`(?) → `u8`([local+8]) → `u8`([local]) → `u8`([local+4]) → `u8`(?) → `u8`(?) → `u8`(?)
  - 呼叫者：`CBulaComponent::void __thiscall sub_4FAF56@0x4FAF56`

#### C→S 140 (`0x8C`)

- **協定／名稱**：`TCP` · **TCP_C2S_140**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CBulaComponent`
- **變體 1** ：`u8`(?)
  - 呼叫者：`CBulaComponent::int __thiscall sub_4FB764@0x4FB764`

#### C→S 141 (`0x8D`)

- **協定／名稱**：`TCP` · **Game_ObjGridSync**（Mode 2，共 1 個發送點）
- **說明**：遊戲腳本物件格點同步（3×u8，sub_58585E）
- **人工審計線路版面（TW，`0x58585E`）**：
  ```text
  u8 a1
  u8 a2
  u8 a3
  ```
- **變體 1** ：`u8`(arg1) → `u8`(arg2) → `u8`(arg3)
  - 呼叫者：`void __stdcall sub_58585E@0x58585E`

#### C→S 142 (`0x8E`)

- **協定／名稱**：`TCP` · **Game_CarriedItemScatter**（Mode 2，共 1 個發送點）
- **說明**：噴出一件持有道具至隨機空格（非拾取！綠惡魔 sub_587178 eff=12 / 生存變鬼 sub_50692C → sub_4ED954、刺蝟坐騎受擊 CGOHedgehog::sub_500BC9：本地 sub_586C9A 將一件 f7==0 持有池項目 owner 設 0x80000000，sub_4E154E 隨機挑非自身空格，經 sub_4E89B1 → sub_4E8A8A 送 [u8 slot, u8 instId(poolIdx), u8 row, u8 col]（row 在前！）→ 伺服器須於 greendevil_allow 時間窗內核對池持有權、以 col-major + Fisher-Yates 重排無效目標格後對全員廣播 S→C 181）
- **人工審計線路版面（TW，`0x4E8A8A/0x4E89B1/0x4ED954/0x500BC9`）**：
  ```text
  u8 slot
  u8 instId (owned poolIdx released by sub_586C9A)
  u8 row
  u8 col
  ```
  - 備註：4B carried-item scatter (GreenDevil eff=12 / Survival ghost sub_50692C / CGOHedgehog::sub_500BC9). Row BEFORE col (sub_4E154E writes out[0]=col,out[1]=row; caller passes v12[1],v12[0]). Server checks picked_owner[instId]==slot, ItemAttr f7==0, target walkable/item-free/bomb-free & != sender cell, releases pool ownership ONLY (sub_586C9A NEVER deducts stats) and broadcasts S2C 181 [slot,instId,row,col] to ALL. NEVER echo as S2C 142.
- **變體 1** ：`u8`(arg3) → `u8`(?) → `u8`(?) → `u8`(?)
  - 呼叫者：`int __thiscall sub_4E8A8A@0x4E8A8A`

#### C→S 143 (`0x8F`)

- **協定／名稱**：`TCP` · **Game_MacroChat**（Mode 2，共 1 個發送點）
- **說明**：對局快捷訊息/表情（sub_587967 ← sub_587EDD：str text(sub_449BE1 查表), u8 kind, u8 emoticon）
- **人工審計線路版面（TW，`0x587967`）**：
  ```text
  str text
  u8 kind
  u8 emoticon
  ```
- **變體 1** ：`str` → `u8`(arg1) → `u8`(arg2)
  - 呼叫者：`void __stdcall sub_587967@0x587967`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### C→S 144 (`0x90`)

- **協定／名稱**：`TCP` · **TCP_C2S_144**（Mode 2，共 2 個發送點）
- **RTTI 類別歸屬**：`CStageClearComponent`, `CSurvivalComponent`
- **變體 1** ：`u8`(?)
  - 呼叫者：`CSurvivalComponent::int __thiscall sub_506A9B@0x506A9B`, `CStageClearComponent::int __thiscall sub_50E5BE@0x50E5BE`

#### C→S 145 (`0x91`)

- **協定／名稱**：`TCP` · **Game_LoadReadyAck**（Mode 2，共 1 個發送點）
- **說明**：回覆 S→C 182 遊戲載入/開局確認（u8=1，sub_4EA141）
- **RTTI 類別歸屬**：`CGameStage`
- **人工審計線路版面（TW，`0x4EA141`）**：
  ```text
  u8 ack (==1, reply to S2C 182)
  ```
- **變體 1** ：`u8`(**1**)
  - 呼叫者：`CGameStage::void __stdcall sub_4EA141@0x4EA141`

#### C→S 146 (`0x92`)

- **協定／名稱**：`TCP` · **PTimebombClient**（Mode 2，共 7 個發送點）
- **說明**：時間炸彈活動（C→S，u8 cmd...）
- **RTTI 類別歸屬**：`CGOTimebombBomber`, `CTimebombDetermined`, `CTimebombDetermining`, `CTimebombNondetermined`
- **變體 1** ：`u8`(**4**)
  - 呼叫者：`CGOTimebombBomber::void __thiscall sub_50AA67@0x50AA67`, `CTimebombDetermined::void __thiscall sub_50B7D0@0x50B7D0`
- **變體 2** ：`u8`(**3**) → `u8`(arg1)
  - 呼叫者：`void __stdcall sub_50977F@0x50977F`
- **變體 3** ：`u8`(**6**) → `str`
  - 呼叫者：`void __stdcall sub_509822@0x509822`
- **變體 4** ：`u8`(**5**) → `u32`(?)
  - 呼叫者：`CTimebombDetermined::int __thiscall sub_50B6D7@0x50B6D7`
- **變體 5** ：`u8`(**2**)
  - 呼叫者：`void __thiscall CTimebombDetermining::sub_50BA30@0x50BA30`
- **變體 6** ：`u8`(**1**)
  - 呼叫者：`void __thiscall CTimebombNondetermined::sub_50BBF1@0x50BBF1`

#### C→S 147 (`0x93`)

- **協定／名稱**：`TCP` · **Game_UdpTimeoutReport**（Mode 2，共 1 個發送點）
- **說明**：UDP 對等節點逾時回報 HIWORD==1（u8 peerSlot, u32 elapsedMs, u8 udpMode，CUDPPeerMan::sub_57BEF6；本地未開中繼，伺服器須向雙方補 S→C 125）
- **RTTI 類別歸屬**：`CUDPPeerMan`
- **人工審計線路版面（TW，`0x57BEF6`）**：
  ```text
  u8 peerSlot
  u32 elapsedMs
  u8 udpMode
  ```
  - 備註：HIWORD==1 (state 3 exceeded 1000*udpMode ms without UDP traffic): client did NOT run sub_5ECBF0 locally; server must enable BOTH directions via S2C 125 (deduped).
- **變體 1** ：`u8`(?) → `u32`(?) → `u8`(?)
  - 呼叫者：`void __thiscall CUDPPeerMan::sub_57BEF6@0x57BEF6`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### C→S 148 (`0x94`)

- **協定／名稱**：`TCP` · **Game_SyncErrorReport**（Mode 2，共 1 個發送點）
- **說明**：對局狀態校驗失敗/不同步回報（sub_4EAB99：u8 slot(255=-1 自己), u32 uid(j[141+slot] 或自己 UID), u8 code；例如 S→C 138 kind>10 報 code=1、S→C 140 sub_4E7716 失敗報 code=2；與 S→C 148 擊殺面板完全不同）
- **人工審計線路版面（TW，`0x4EAB99`）**：
  ```text
  u8 slot (255=-1 self)
  u32 uid (self uid if slot==255 else j[141+slot])
  u8 code
  ```
  - 備註：Desync/validation report from RX handlers (e.g. S2C 138 kind>10 -> code=1; S2C 140 sub_4E7716 fail -> code=2). NOT mirrored by S2C 148.
- **變體 1** ：`u8`(arg1) → `u32`(ret(sub_5D92A8)) → `u8`(arg2)
  - 呼叫者：`void __stdcall sub_4EAB99@0x4EAB99`

#### C→S 149 (`0x95`)

- **協定／名稱**：`TCP` · **Game_UdpFallbackNotify**（Mode 2，共 1 個發送點）
- **說明**：UDP 打洞逾時回退通知 HIWORD==0（u8 peerSlot，sub_57BEF6；客戶端已本地呼叫 sub_5ECBF0(peerSlot) 開啟向該 peer 的 8B 前綴 UDP 中繼，伺服器僅需對 peerSlot 補 S→C 125(senderSlot)）
- **RTTI 類別歸屬**：`CUDPPeerMan`
- **人工審計線路版面（TW，`0x57BEF6`）**：
  ```text
  u8 peerSlot
  ```
  - 備註：HIWORD==0 (punch state 2 timeout >6s): client ALREADY ran sub_5ECBF0(peerSlot) locally (sender->peer active); server only sends S2C 125(senderSlot) to peerSlot to complete peer->sender.
- **變體 1** ：`u8`(?)
  - 呼叫者：`void __thiscall CUDPPeerMan::sub_57BEF6@0x57BEF6`

#### C→S 150 (`0x96`)

- **協定／名稱**：`TCP` · **Room_GameStartAck**（Mode 2，共 1 個發送點）
- **說明**：準備室開局確認（空負載，CPrepareStage::sub_4D2D9E → sub_4D18B3）
- **RTTI 類別歸屬**：`CPrepareStageGuild`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CPrepareStageGuild::void sub_4D18B3@0x4D18B3`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### C→S 153 (`0x99`)

- **協定／名稱**：`TCP` · **Game_RoundSettleReport**（Mode 2，共 1 個發送點）
- **說明**：回合結算回報（sub_50E705：取地圖 owner → sub_4E1292 找第一個 uid!=0 的玩家 → u8(this+45900) + u8 + u8 sub_44525F(+20)）
- **RTTI 類別歸屬**：`CStageClearComponent`
- **變體 1** ：`u8`(?) → `u8`(?) → `u8`(ret(sub_44525F))
  - 呼叫者：`CStageClearComponent::void __stdcall sub_50E705@0x50E705`

#### C→S 261 (`0x105`)

- **協定／名稱**：`TCP` · **TCP_C2S_261**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CLobbyStage`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`int __thiscall CLobbyStage::sub_4C99DC@0x4C99DC`
- **系統字串線索**：`CannotConnectToShopServer`（目前無法進入購物商場）

#### C→S 269 (`0x10D`)

- **協定／名稱**：`TCP` · **TCP_C2S_269**（Mode 2，共 3 個發送點）
- **RTTI 類別歸屬**：`CShopStageNew`
- **變體 1** ：`u8`(**1**)
  - 呼叫者：`int __thiscall CShopStageNew::sub_536555@0x536555`
- **變體 2** ：`u8`(?)
  - 呼叫者：`CShopStageNew::void __thiscall sub_53885C@0x53885C`
- **變體 3** ：`u8`(**0**)
  - 呼叫者：`int sub_589DB9@0x589DB9`
- **系統字串線索**：`UMCannotConnectToUserMarket`（暫時無法使用拍賣中心.
詳細內容請參考官網的公告）

#### C→S 270 (`0x10E`)

- **協定／名稱**：`TCP` · **TCP_C2S_270**（Mode 2，共 2 個發送點）
- **變體 1** ：`u32`(ret(sub_43827E)) → `u32`(carg5)
  - 呼叫者：`int __thiscall sub_58EAEF@0x58EAEF`

#### C→S 271 (`0x10F`)

- **協定／名稱**：`TCP` · **TCP_C2S_271**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CInventoryWndStrategyMyInfo`
- **變體 1** ：`u32`(ret(sub_57D9C6)) → `u32`(local)
  - 呼叫者：`CInventoryWndStrategyMyInfo::void __thiscall sub_58013E@0x58013E`

#### C→S 273 (`0x111`)

- **協定／名稱**：`TCP` · **TCP_C2S_273**（Mode 2，共 7 個發送點）
- **RTTI 類別歸屬**：`CGlobalButtonDlg`, `CMyPageDialog`, `CShopStageNew`
- **變體 1** ：`u8`(**0**) → `u8`(?) → `u16`(**0**) → **⟳ 迴圈開始** → **⟳ 迴圈開始** → ↳ `u8`(ret(sub_44525F)) → ↳ `u32`(ret(sub_43827E)) → **⟲ 迴圈結束** → **⟲ 迴圈結束** → **⟳ 迴圈開始** → ↳ `u8`(ret(sub_44525F)) → ↳ `u32`(ret(sub_43827E)) → **⟲ 迴圈結束** → `at_u16`(local, &local)
  - 呼叫者：`CShopStageNew::void __fastcall sub_53614A@0x53614A`, `CShopStageNew::void __fastcall sub_536271@0x536271`, `CGlobalButtonDlg::void __thiscall sub_468FCA@0x468FCA`
- **變體 2** ：`u8`(**4**) → `u8`(?) → `u16`(**0**) → **⟳ 迴圈開始** → **⟳ 迴圈開始** → ↳ `u8`(ret(sub_44525F)) → ↳ `u32`(ret(sub_43827E)) → **⟲ 迴圈結束** → **⟲ 迴圈結束** → **⟳ 迴圈開始** → ↳ `u8`(ret(sub_44525F)) → ↳ `u32`(ret(sub_43827E)) → **⟲ 迴圈結束** → `at_u16`(local, &local) → `u8`(?) → `u8`(**0**)
  - 呼叫者：`void __thiscall CMyPageDialog::sub_54467A@0x54467A`
- **變體 3** ：`u8`(?) → `u8`(?) → `u16`(**0**) → **⟳ 迴圈開始** → **⟳ 迴圈開始** → ↳ `u8`(ret(sub_44525F)) → ↳ `u32`(ret(sub_43827E)) → **⟲ 迴圈結束** → **⟲ 迴圈結束** → **⟳ 迴圈開始** → ↳ `u8`(ret(sub_44525F)) → ↳ `u32`(ret(sub_43827E)) → **⟲ 迴圈結束** → `at_u16`(local, &local) → `u8`(?) → `u8`(?)
  - 呼叫者：`void __thiscall CShopStageNew::sub_5363A0@0x5363A0`
- **變體 4** ：`u8`(**2**) → `u8`(?) → `u16`(**0**) → **⟳ 迴圈開始** → **⟳ 迴圈開始** → ↳ `u8`(ret(sub_44525F)) → ↳ `u32`(ret(sub_43827E)) → **⟲ 迴圈結束** → **⟲ 迴圈結束** → **⟳ 迴圈開始** → ↳ `u8`(ret(sub_44525F)) → ↳ `u32`(ret(sub_43827E)) → **⟲ 迴圈結束** → `at_u16`(local, &local)
  - 呼叫者：`void __thiscall CShopStageNew::sub_53C550@0x53C550`
- **系統字串線索**：`UMSuccessRegisterItemToMarket`（[%s] 道具成功登錄.）

#### C→S 274 (`0x112`)

- **協定／名稱**：`TCP` · **TCP_C2S_274**（Mode 2，共 12 個發送點）
- **RTTI 類別歸屬**：`CEmotionWnd::CEmotionPopupDlg`, `CShopStageNew`, `CStage`
- **變體 1** ：**⟳ 迴圈開始** → ↳ `u8`(arg1) → ↳ `u8`(?) → ↳ `u32`(**0**) → ↳ `str` → **⟲ 迴圈結束**
  - 呼叫者：`CShopStageNew::void __thiscall sub_594F84@0x594F84`
- **變體 2** ：**⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(**1**) → ↳ `u32`(**0**) → ↳ `str` → **⟲ 迴圈結束**
  - 呼叫者：`void __thiscall CShopStageNew::sub_53C550@0x53C550`
- **變體 3** ：`u8`(arg1) → `u8`(**7**) → `u32`(**0**) → `str`
  - 呼叫者：`void __thiscall sub_5BA899@0x5BA899`
- **變體 4** ：**⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(**0**) → ↳ `u32`(**0**) → ↳ `str` → **⟲ 迴圈結束**
  - 呼叫者：`void __thiscall CShopStageNew::sub_53C550@0x53C550`
- **變體 5** ：**⟳ 迴圈開始** → ↳ `u8`(?) → ↳ `u8`(**2**) → ↳ `u32`(**0**) → ↳ `str` → **⟲ 迴圈結束**
  - 呼叫者：`void __thiscall CShopStageNew::sub_53C550@0x53C550`
- **變體 6** ：`u8`(?) → `u8`(?) → `u32`(?) → `str`
  - 呼叫者：`CEmotionWnd::CEmotionPopupDlg::void __thiscall sub_541682@0x541682`
- **變體 7** ：`u8`(?) → `u8`(**7**) → `u32`(?) → `str`
  - 呼叫者：`void __thiscall sub_5BA899@0x5BA899`
- **變體 8** ：`u8`(arg1) → `u8`(**7**) → `u32`(?) → `str`
  - 呼叫者：`CStage::void __thiscall sub_5BBB54@0x5BBB54`
- **系統字串線索**：`UMSuccessStopSelling`（[%s] 的拍賣已終止.
[%s] 可以到我的資）

#### C→S 275 (`0x113`)

- **協定／名稱**：`TCP` · **TCP_C2S_275**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CShopTextDlg`
- **變體 1** ：`u8`([*u32(dword_929A74)+7000])
  - 呼叫者：`void __thiscall CShopTextDlg::sub_48ED44@0x48ED44`
- **系統字串線索**：`UMItemNotFound`（無此商品）

#### C→S 276 (`0x114`)

- **協定／名稱**：`TCP` · **Sync_RequestFxstock**（Mode 2，共 1 個發送點）
- **說明**：S→C 16 中 fxstock.ini 版本不符或缺檔時請求下發（空負載，sub_594353 → S→C 193）
- **RTTI 類別歸屬**：`CLobbyStageGuild`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CLobbyStageGuild::void __thiscall sub_594353@0x594353`
- **系統字串線索**：`UMSuccessChageLucci`（領取LUCCI成功）

#### C→S 277 (`0x115`)

- **協定／名稱**：`TCP` · **Shop_LeaveRequest**（Mode 2，共 1 個發送點）
- **說明**：離開商店（sub_589D78，空負載直接送出；呼叫端 sub_52B00A：sub_5CDBD9(65) 為假即送，否則僅在 sub_5D9366 取得空字串時送）
- **RTTI 類別歸屬**：`CShopStageNew`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CShopStageNew::int sub_589D78@0x589D78`
- **系統字串線索**：`UMSuccessBuyItem`（已購買[%s] 道具.）

#### C→S 278 (`0x116`)

- **協定／名稱**：`TCP` · **Sync_RequestStringtable**（Mode 2，共 1 個發送點）
- **說明**：S→C 16 中 stringtable.ini 版本不符或缺檔時請求下發（空負載，sub_59449A → S→C 200）
- **RTTI 類別歸屬**：`CStage`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CStage::void __thiscall sub_59449A@0x59449A`
- **系統字串線索**：`UMItemExpired1`（%s 拍賣中的
%s 道具的
期限已滿.）；`UMItemExpired2`（%s 拍賣中的道具
%d 個期限已滿.）

#### C→S 279 (`0x117`)

- **協定／名稱**：`TCP` · **TCP_C2S_279**（Mode 2，共 2 個發送點）
- **變體 1** ：`u32`(ret(sub_43827E)) → `str` → `str` → `str` → `u8`(?)
  - 呼叫者：`void __thiscall sub_52C5A2@0x52C5A2`
- **變體 2** ：`u32`(?) → `str` → `str` → `str` → `u8`(?)
  - 呼叫者：`int __thiscall sub_58EBFE@0x58EBFE`
- **系統字串線索**：`UMItemSold1`（%s 已登錄在拍賣中心
%s 道具已售出.
+%）

#### C→S 280 (`0x118`)

- **協定／名稱**：`TCP` · **TCP_C2S_280**（Mode 2，共 2 個發送點）
- **RTTI 類別歸屬**：`CShopCouponDlg`
- **變體 1** ：`str` → `str`
  - 呼叫者：`CShopCouponDlg::void __thiscall sub_492CD9@0x492CD9`, `CShopCouponDlg::void __thiscall sub_492E5C@0x492E5C`

#### C→S 281 (`0x119`)

- **協定／名稱**：`TCP` · **Sync_RequestPackagemap**（Mode 2，共 1 個發送點）
- **說明**：S→C 16 中 packagemap.ini 版本不符或缺檔時請求下發（空負載，sub_5943FB → S→C 210）
- **RTTI 類別歸屬**：`CStage`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CStage::void __thiscall sub_5943FB@0x5943FB`

#### C→S 282 (`0x11A`)

- **協定／名稱**：`TCP` · **TCP_C2S_282**（Mode 2，共 1 個發送點）
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`void sub_4DD5D3@0x4DD5D3`

#### C→S 283 (`0x11B`)

- **協定／名稱**：`TCP` · **Shop_SellItem**（Mode 2，共 1 個發送點）
- **說明**：商店賣出道具（sub_58BFE0：SureToSellThis 確認框 → u32 charId(char+8) + u32 itemIdx；先驗 sellPrice/2 + fee <= 上限，超過則 CantSellOverLucci 而不送包）
- **RTTI 類別歸屬**：`CInventoryWndStrategyMyInfo`
- **變體 1** ：`u32`(ret(sub_43827E)) → `u32`(arg2)
  - 呼叫者：`CInventoryWndStrategyMyInfo::void __stdcall sub_58BFE0@0x58BFE0`

#### C→S 284 (`0x11C`)

- **協定／名稱**：`TCP` · **TCP_C2S_284**（Mode 2，共 3 個發送點）
- **RTTI 類別歸屬**：`CMyPageDialogBase`
- **變體 1** ：`u8`(local) → `str` → `str`
  - 呼叫者：`CMyPageDialogBase::int __fastcall sub_4BCB70@0x4BCB70`

#### C→S 285 (`0x11D`)

- **協定／名稱**：`TCP` · **TCP_C2S_285**（Mode 2，共 2 個發送點）
- **RTTI 類別歸屬**：`CExchangeCouponDlg`, `CShopStageNew`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CShopStageNew::void __thiscall sub_536DB3@0x536DB3`, `CExchangeCouponDlg::void __thiscall sub_5B76C2@0x5B76C2`

#### C→S 286 (`0x11E`)

- **協定／名稱**：`TCP` · **TCP_C2S_286**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CMyCouponListDlg`
- **變體 1** ：`u32`(local)
  - 呼叫者：`CMyCouponListDlg::void __stdcall sub_5B621F@0x5B621F`

#### C→S 288 (`0x120`)

- **協定／名稱**：`TCP` · **TCP_C2S_288**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CShopStageNew`
- **變體 1** ：`u32`([this_arg+112664]) → `u32`(?) → **⟳ 迴圈開始** → ↳ `u32`(ret(sub_43827E)) → ↳ `u32`(ret(sub_43827E)) → ↳ `u32`(ret(sub_43827E)) → **⟲ 迴圈結束**
  - 呼叫者：`CShopStageNew::void __thiscall sub_53809C@0x53809C`

#### C→S 289 (`0x121`)

- **協定／名稱**：`TCP` · **TCP_C2S_289**（Mode 2，共 1 個發送點）
- **變體 1** ：`str`
  - 呼叫者：`void __thiscall sub_549904@0x549904`

#### C→S 290 (`0x122`)

- **協定／名稱**：`TCP` · **TCP_C2S_290**（Mode 2，共 1 個發送點）
- **變體 1** ：`str`
  - 呼叫者：`void __thiscall sub_53DEEA@0x53DEEA`

#### C→S 292 (`0x124`)

- **協定／名稱**：`TCP` · **TCP_C2S_292**（Mode 2，共 2 個發送點）
- **變體 1** ：`u8`(?) → `str`
  - 呼叫者：`int __thiscall sub_5495CD@0x5495CD`

#### C→S 293 (`0x125`)

- **協定／名稱**：`TCP` · **TCP_C2S_293**（Mode 2，共 1 個發送點）
- **變體 1** ：`str`
  - 呼叫者：`void __thiscall sub_53DEEA@0x53DEEA`

#### C→S 294 (`0x126`)

- **協定／名稱**：`TCP` · **TCP_C2S_294**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CLobbyStage`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CLobbyStage::void sub_4C135B@0x4C135B`

#### C→S 295 (`0x127`)

- **協定／名稱**：`TCP` · **TCP_C2S_295**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CShopStageNew`
- **變體 1** ：`u8`([this_arg+112664])
  - 呼叫者：`CShopStageNew::void __thiscall sub_5365B3@0x5365B3`

#### C→S 296 (`0x128`)

- **協定／名稱**：`TCP` · **Lobby_InitPull296**（Mode 2，共 1 個發送點）
- **說明**：大廳進入時的無負載初始化拉取（CLobbyStage::sub_4A49D8）。CSendPacket(296) 後直接 sub_57B757，中間無任何 writer，故負載為空；不期待 S→C 回應，伺服器僅記錄。
- **RTTI 類別歸屬**：`CLobbyStage`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CLobbyStage::void sub_4A49D8@0x4A49D8`

#### C→S 297 (`0x129`)

- **協定／名稱**：`TCP` · **Sms_SendRequest**（Mode 2，共 1 個發送點）
- **說明**：CSmsDlg 訊息送出請求（sub_4810F3：通過對象、空訊息、長度與禁詞檢查後，CSendPacket 建立 opcode 297，三次 sub_6956C0 寫入 str，再由 sub_57B757 送出；失敗分支顯示 DonotHaveMsg、MsgLengthTooLong、CannotSendMsgMySelf 或 CurseWarnMsg，不送該封包；訊息長度比較為 0xC8 bytes）。【已修正】舊稱「密語失敗提示」並掛在 S→C，無法由此發送路徑支持；實際為 C→S 請求。
- **RTTI 類別歸屬**：`CSmsDlg`
- **變體 1** ：`str` → `str` → `str`
  - 呼叫者：`CSmsDlg::void __thiscall sub_4810F3@0x4810F3`

#### C→S 298 (`0x12A`)

- **協定／名稱**：`TCP` · **TCP_C2S_298**（Mode 2，共 5 個發送點）
- **RTTI 類別歸屬**：`CNMClientDlg`, `CSmsDlg`
- **變體 1** ：**⟳ 迴圈開始** → ↳ `str` → ↳ `u8`(**1**) → **⟲ 迴圈結束**
  - 呼叫者：`CNMClientDlg::void sub_5E415C@0x5E415C`
- **變體 2** ：`str` → `u8`(**0**)
  - 呼叫者：`CSmsDlg::void __thiscall sub_47F58F@0x47F58F`
- **變體 3** ：`str` → `u8`(**1**)
  - 呼叫者：`CNMClientDlg::void sub_5E415C@0x5E415C`

#### C→S 299 (`0x12B`)

- **協定／名稱**：`TCP` · **TCP_C2S_299**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CSmsDlg`
- **變體 1** ：`str` → `u32`(?)
  - 呼叫者：`CSmsDlg::void __thiscall sub_47FDCB@0x47FDCB`

#### C→S 300 (`0x12C`)

- **協定／名稱**：`TCP` · **TCP_C2S_300**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CSmsDlg`
- **變體 1** ：`str`
  - 呼叫者：`CSmsDlg::void __thiscall sub_47F5F7@0x47F5F7`

#### C→S 301 (`0x12D`)

- **協定／名稱**：`TCP` · **Lobby_ChannelInfoPull**（Mode 2，共 1 個發送點）
- **說明**：大廳頻道資訊拉取（CLobbyStage::sub_4C99DC，位於 sub_5CDBF2(1) 功能閘門之後）。同樣是 CSendPacket(301) 後直接 sub_57B757，負載為空；後續由客戶端本地的 LoadingChannelInfo 流程接手，伺服器僅記錄。
- **RTTI 類別歸屬**：`CLobbyStage`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`int __thiscall CLobbyStage::sub_4C99DC@0x4C99DC`

#### C→S 302 (`0x12E`)

- **協定／名稱**：`TCP` · **TCP_C2S_302**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CChatStage`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`void __thiscall CStage::sub_4BC236@0x4BC236`

#### C→S 303 (`0x12F`)

- **協定／名稱**：`TCP` · **Room_EventTooltipAction**（Mode 2，共 7 個發送點）
- **說明**：活動提示框動作（CStage::sub_4BB107：u8 n + n×u8；字串 GlobalUI/Glob_EventToolTip / BuyItem / BuyItemPeriodChanger）
- **RTTI 類別歸屬**：`CMyPageDialog`, `CShopStageNew`, `CStage`
- **變體 1** ：**⟳ 迴圈開始** → ↳ `u8`(?) → **⟲ 迴圈結束**
  - 呼叫者：`int __thiscall CStage::sub_4BB107@0x4BB107`
- **變體 2** ：（空負載，僅 opcode）
  - 呼叫者：`CShopStageNew::void __thiscall sub_5382EA@0x5382EA`
- **變體 3** ：`u8`(?)
  - 呼叫者：`CMyPageDialog::void __thiscall sub_55195E@0x55195E`

#### C→S 304 (`0x130`)

- **協定／名稱**：`TCP` · **TCP_C2S_304**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CCoupleProposeDlg`
- **變體 1** ：`u8`(arg1) → `str` → `str`
  - 呼叫者：`CCoupleProposeDlg::void __thiscall sub_5BA82D@0x5BA82D`

#### C→S 305 (`0x131`)

- **協定／名稱**：`TCP` · **TCP_C2S_305**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CStage`
- **變體 1** ：`u8`(?) → `u8`(arg2)
  - 呼叫者：`CStage::void __thiscall sub_5B9FD6@0x5B9FD6`

#### C→S 306 (`0x132`)

- **協定／名稱**：`TCP` · **TCP_C2S_306**（Mode 2，共 1 個發送點）
- **變體 1** ：`u8`(arg1)
  - 呼叫者：`void __thiscall sub_5BA899@0x5BA899`

#### C→S 307 (`0x133`)

- **協定／名稱**：`TCP` · **Gachapon_DrawRequest**（Mode 2，共 1 個發送點）
- **說明**：轉蛋機抽獎請求（CGachaponDlg::sub_5C3330：u32；字串 GachaponCouponNotFound / ItemBagLimitOver）
- **RTTI 類別歸屬**：`CGachaponDlg`
- **變體 1** ：`u32`(ret(sub_43827E))
  - 呼叫者：`void __thiscall CGachaponDlg::sub_5C3330@0x5C3330`

#### C→S 308 (`0x134`)

- **協定／名稱**：`TCP` · **TCP_C2S_308**（Mode 2，共 2 個發送點）
- **RTTI 類別歸屬**：`CBasketDlg`, `CGachaponDlg`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CBasketDlg::void __thiscall sub_5BF559@0x5BF559`, `void __thiscall CGachaponDlg::sub_5C2A43@0x5C2A43`

#### C→S 310 (`0x136`)

- **協定／名稱**：`TCP` · **TCP_C2S_310**（Mode 2，共 3 個發送點）
- **變體 1** ：**⟳ 迴圈開始** → ↳ `u8`(local) → **⟲ 迴圈結束**
  - 呼叫者：`int __thiscall sub_58EBFE@0x58EBFE`

#### C→S 311 (`0x137`)

- **協定／名稱**：`TCP` · **TCP_C2S_311**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CLobbyStage`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CLobbyStage::int __thiscall sub_4A4A0F@0x4A4A0F`

#### C→S 312 (`0x138`)

- **協定／名稱**：`TCP` · **Basket_OpenLottery**（Mode 2，共 1 個發送點）
- **說明**：抽獎籃開獎（sub_5C1CBD：u8 + u32×4；字串 BasketDlgBreakingEgg / BasketDlgBagIsFull / BasketDlgNoHaveHammer / BasketDlgNoHaveBasket）
- **RTTI 類別歸屬**：`CBasketDlg`
- **變體 1** ：`u8`(?) → `u32`([ret(sub_5BF2CB)+8]) → `u32`([ret(sub_5BF2CB)+4]) → `u32`([ret(sub_5BF2CB)]) → `u32`(?)
  - 呼叫者：`CBasketDlg::void __thiscall sub_5C1CBD@0x5C1CBD`

#### C→S 313 (`0x139`)

- **協定／名稱**：`TCP` · **TCP_C2S_313**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CBasketDlg`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`void __thiscall CBasketDlg::sub_5C0C05@0x5C0C05`

#### C→S 314 (`0x13A`)

- **協定／名稱**：`TCP` · **TCP_C2S_314**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CBasketDlg`
- **變體 1** ：`u8`(?)
  - 呼叫者：`void __thiscall CBasketDlg::sub_5C0C05@0x5C0C05`

#### C→S 315 (`0x13B`)

- **協定／名稱**：`TCP` · **Basket_CloseRequest**（Mode 2，共 1 個發送點）
- **說明**：抽獎籃關閉請求（sub_5BF4F8：u32 + u8(this+172)）
- **RTTI 類別歸屬**：`CBasketDlg`
- **變體 1** ：`u32`([ret(sub_5BF2CB)]) → `u8`([this_arg+172])
  - 呼叫者：`CBasketDlg::void __thiscall sub_5BF4F8@0x5BF4F8`

#### C→S 316 (`0x13C`)

- **協定／名稱**：`TCP` · **TCP_C2S_316**（Mode 2，共 1 個發送點）
- **變體 1** ：`u8`(?)
  - 呼叫者：`int __thiscall sub_529AFB@0x529AFB`

#### C→S 317 (`0x13D`)

- **協定／名稱**：`TCP` · **TCP_C2S_317**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CMyPageDialogBase`
- **變體 1** ：`u8`(arg1)
  - 呼叫者：`CMyPageDialogBase::void __stdcall sub_529A40@0x529A40`

#### C→S 318 (`0x13E`)

- **協定／名稱**：`TCP` · **TCP_C2S_318**（Mode 2，共 3 個發送點）
- **RTTI 類別歸屬**：`CChattingStage`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CChattingStage::int __thiscall sub_529D8E@0x529D8E`

#### C→S 320 (`0x140`)

- **協定／名稱**：`TCP` · **Challenge265_Reply**（Mode 2，共 1 個發送點）
- **說明**：回覆 S→C 265（u32, str, u32，sub_4BB408）
- **RTTI 類別歸屬**：`CStage`
- **變體 1** ：`u32`(?) → `str` → `u32`(?)
  - 呼叫者：`CStage::void __stdcall sub_4BB408@0x4BB408`

#### C→S 321 (`0x141`)

- **協定／名稱**：`TCP` · **TCP_C2S_321**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CUserMarketStage`
- **變體 1** ：`u8`(ret(sub_5D949D)) → `u8`(?)
  - 呼叫者：`void __thiscall CUserMarketStage::sub_5723F6@0x5723F6`

#### C→S 322 (`0x142`)

- **協定／名稱**：`TCP` · **Chat_BuddyNameSearch**（Mode 2，共 1 個發送點）
- **說明**：好友名稱搜尋（CChatStage::sub_4B0A63：兩個 str；字串 NoSearchResult / DbErrOrNotExistId）
- **RTTI 類別歸屬**：`CChatStage`
- **變體 1** ：`str` → `str`
  - 呼叫者：`void __thiscall CChatStage::sub_4B0A63@0x4B0A63`

#### C→S 323 (`0x143`)

- **協定／名稱**：`TCP` · **TCP_C2S_323**（Mode 2，共 1 個發送點）
- **變體 1** ：`u8`(?) → `u8`([*u32(dword_929C70)+8])
  - 呼叫者：`int __stdcall sub_4BAC7B@0x4BAC7B`

#### C→S 324 (`0x144`)

- **協定／名稱**：`TCP` · **TCP_C2S_324**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CUserMarketStage`
- **變體 1** ：`u8`(?)
  - 呼叫者：`int __thiscall CUserMarketStage::sub_5722B3@0x5722B3`

#### C→S 325 (`0x145`)

- **協定／名稱**：`TCP` · **TCP_C2S_325**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CUserMarketStage`
- **變體 1** ：`u8`(**3**) → `u8`(?) → `u16`(?) → `u8`(?)
  - 呼叫者：`CUserMarketStage::void __thiscall sub_570B4D@0x570B4D`

#### C→S 326 (`0x146`)

- **協定／名稱**：`TCP` · **UserMarket_UseTicket**（Mode 2，共 1 個發送點）
- **說明**：拍賣中心使用交易券（sub_5753E3：u32 charId + u32；字串 UMConfirmUseMarketTicket / UserMarketTicket / GoToShopToBuy）
- **RTTI 類別歸屬**：`CRegisterItemDlg`
- **變體 1** ：`u32`(ret(sub_43827E)) → `u32`(?)
  - 呼叫者：`CRegisterItemDlg::void __thiscall sub_5753E3@0x5753E3`

#### C→S 327 (`0x147`)

- **協定／名稱**：`TCP` · **UserMarket_StopSelling**（Mode 2，共 1 個發送點）
- **說明**：拍賣中心下架（sub_56EE29：UMConfirmStopSelling 確認後送 u32）
- **RTTI 類別歸屬**：`CUserMarketStage`
- **變體 1** ：`u32`(local)
  - 呼叫者：`CUserMarketStage::void __thiscall sub_56EE29@0x56EE29`

#### C→S 328 (`0x148`)

- **協定／名稱**：`TCP` · **TCP_C2S_328**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CUserMarketStage`
- **變體 1** ：`str` → `u16`(?) → `u8`(?)
  - 呼叫者：`CUserMarketStage::void __thiscall sub_56EF5B@0x56EF5B`

#### C→S 329 (`0x149`)

- **協定／名稱**：`TCP` · **UserMarket_ExchangeLucci**（Mode 2，共 1 個發送點）
- **說明**：拍賣中心兌換 Lucci 遊戲幣（u8 type, u32 amount；CUserMarketStage::sub_573F64 彈出 CChangeLucciDlg 後 atol 送出）
- **RTTI 類別歸屬**：`CUserMarketStage`
- **變體 1** ：`u8`(?) → `u32`(?)
  - 呼叫者：`CUserMarketStage::void __thiscall sub_573F64@0x573F64`

#### C→S 330 (`0x14A`)

- **協定／名稱**：`TCP` · **UserMarket_BuyItem**（Mode 2，共 1 個發送點）
- **說明**：拍賣中心購買（sub_577C7E：u32；失敗字串 UMErrNotEnoughLucci）
- **RTTI 類別歸屬**：`CUserMarketBuyDlg`
- **變體 1** ：`u32`(?)
  - 呼叫者：`CUserMarketBuyDlg::int __thiscall sub_577C7E@0x577C7E`

#### C→S 332 (`0x14C`)

- **協定／名稱**：`TCP` · **TCP_C2S_332**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CStage`
- **變體 1** ：`u32`(ret(sub_4B8B1B))
  - 呼叫者：`CStage::void sub_4B8F3F@0x4B8F3F`

#### C→S 333 (`0x14D`)

- **協定／名稱**：`TCP` · **Challenge284_Reply**（Mode 2，共 1 個發送點）
- **說明**：回覆 S→C 284（u32，sub_4BAE58）
- **RTTI 類別歸屬**：`CStage`
- **變體 1** ：`u32`(ret(sub_4A237F))
  - 呼叫者：`CStage::void __stdcall sub_4BAE58@0x4BAE58`

#### C→S 337 (`0x151`)

- **協定／名稱**：`TCP` · **TCP_C2S_337**（Mode 2，共 6 個發送點）
- **RTTI 類別歸屬**：`CChatStage`, `CShopStageNew`, `CUserRestrictDlg`
- **變體 1** ：`str` → `str`
  - 呼叫者：`CShopStageNew::void __thiscall sub_53809C@0x53809C`, `CUserRestrictDlg::void __thiscall sub_476AD6@0x476AD6`, `void __thiscall CChatStage::sub_4AEE8E@0x4AEE8E`

#### C→S 338 (`0x152`)

- **協定／名稱**：`TCP` · **TCP_C2S_338**（Mode 2，共 1 個發送點）
- **RTTI 類別歸屬**：`CStage`
- **變體 1** ：（空負載，僅 opcode）
  - 呼叫者：`CStage::void __stdcall sub_4B94A6@0x4B94A6`

### 8.3 動態 Opcode 發送點（`op` 於執行期決定）

| 函式位址 | 函式簽名 | opcode 運算式 | 寫入數 | 已發送 |
|---|---|---|---:|---|
| `0x45bfd7` | `_DWORD *__thiscall CScriptObject::possible_ctor_or_dtor_0(_DWORD *this) _DWORD *__thiscall CScriptOb` | `None` | 0 | False |
| `0x4af840` | `void __thiscall CChatStage::sub_4AF840(int *this, int *a2) void __thiscall CChatStage::sub_4AF840(in` | `None` | 0 | False |
| `0x4e9554` | `void __thiscall sub_4E9554(void *this, unsigned int n0xB) void __thiscall sub_4E9554(void *this, uns` | `None` | 0 | False |
| `0x517ec7` | `_BYTE **__thiscall sub_517EC7(_BYTE **this) _BYTE **__thiscall sub_517EC7(_BYTE **this)` | `None` | 0 | False |
| `0x57b5f4` | `_DWORD *__thiscall CSendPacket::possible_ctor_or_dtor_1(_DWORD *this, int n33, unsigned int n4) _DWO` | `arg1` | 0 | False |
| `0x58eaef` | `int __thiscall sub_58EAEF(int *this, void *n0x10000000, _DWORD *a3, int n0x10000000a, int a5) int __` | `None` | 0 | False |

---

## 9. S→C（伺服器 → 客戶端）完整封包目錄

> `stages` 欄位列出在自身的 `OnPacket` switch 中**直接處理**該 opcode 的 Stage（未列出者代表走父類別 fallback 至 `CStage` 或不被當前 Stage 處理）。
> `Dlg:XXXX` 代表由 `CStage::LABEL_14` 全域對話框分派器處理；`TemplatePacket` 代表由 `CPacketCreatorImpl` 模板工廠反序列化。

### 9.1 S→C 總覽表

| Op (Dec) | Hex | 名稱 / 說明 | 處理 Stage / 對話框 | 主要欄位（最完整變體摘要） |
|---:|---:|---|---|---|
| 0 | `0x00` | [TCP] Stage_Virt180_Or_UDP0：基底槽 +180 / UDP 遊戲同步 0【低信度】此為「虛擬槽」條目：op 0 在 S→C 主要由 UDP 遊戲同步使用，TCP 側是否真有 5 欄位負載未經證實；原 entry 0x69E5F0 經查為 std::map 查找（紅黑樹遍歷），非封包處理函式，已移除。 | C | `u16` → `u16` → `u32` → `str` → `u8` |
| 1 | `0x01` | [TCP] Sync_multisvr：Stage B 資源同步：multisvr 伺服器群組清單（u8 hasUpdate + SmartStream，sub_5D7E8E） | C | `u8 hasUpdate`, `if hasUpdate!=0: smartstream(multisvr.ssd inner payload)` |
| 2 | `0x02` | [TCP] Sync_csysstr：Stage B 資源同步：csysstr 系統字串表（u8 hasUpdate + SmartStream，sub_5D00B9）/ UDP 登入同步 | C | `u8 hasUpdate`, `if hasUpdate!=0: smartstream(csysstr.ssd inner payload)` |
| 3 | `0x03` | [UDP] GameUdp_MoveStateEx3：CGameStage UDP 3（總長 26B）：u8 srcCheck, raw[4] packedState, raw[16] extra(v3+48), u8 f64, u8 f68, u8 seq → sub_448D9A | CGame | `u8 srcCheck`, `raw[4] packedState LE`, `raw[16] extra` |
| 4 | `0x04` | [TCP] Login_Result：登入結果（sub_566E08：0=成功+帳號槽資料+台版 Feat(9) 尾段, 1=帳密錯誤, 2=重複登入, 3=未知失敗, 4=鎖定；成功迴圈內 v18=UID（sub_5D92B6，C→S 6 回傳）、v23≠0（sub_5D9300，任一為 0 會清空登入態）、v24=暱稱） | CLogin | `u8 code`, `if code==0: u16 loginKeyOrVer, u8 acctCount (== C2S 31 count)`, `acctCount * {u32 v12… |
| 5 | `0x05` | [TCP] Login_CheckIdResult：註冊檢查帳號可用性（0=可用, 1=已存在, 2=檢查中錯誤） | CLogin | `u8` |
| 6 | `0x06` | [TCP] Login_RegisterIdResult：註冊帳號結果（0=成功, 1=已存在, 2=註冊失敗） | CLogin | `u8` `if Region(2)=F` |
| 7 | `0x07` | [TCP] Server_RedirectResult：導向結果（CSelectServerStage::sub_56C0C8 / CLobbyStage::sub_4C55BA）：u8 code（0=ErrCannotConnect, 2=PremiumRecommend, 4=ErrVersionMisMatch, 5=ErrServerNotActive, 11=ErrCheckingServer，其餘=成功）；成功續讀 u8 world, u32 ch, u32 ipLE(inet_aton 原始位元組), u16 port | CChatting, CCredit, CExchange, CLobby, CSelectServer, CSession | `u8 code`, `if code not in {0,2,4,5,11}: u8 world, u32 channel, u32 ipLE(inet_aton), u16 port` |
| 9 | `0x09` | [TCP] Channel_PingChallenge：頻道/大廳挑戰心跳（u32 val，CStage::sub_4B8D42 → sub_5D06FA 回 C→S 8） | C | `u32 challenge` |
| 10 | `0x0A` | [TCP] Channel_ListPush：主動下發頻道清單（CStage::sub_5D42CF：u8 hasUpdate；為 1 續讀 smartstream(channel2_%03d%s.ssd)，為 0 讀本地快取；隨後 sub_5D82C4） | C | `u8 hasUpdate`, `if hasUpdate==1: smartstream(channel2 LE payload)` |
| 11 | `0x0B` | [TCP] Login_WorldServerList：世界/伺服器群組清單 | CLogin, C | `str` → `u16` → `u16` → `u16` → `u8` `if Feat(17)=T` → `str` `if Feat(17)=T && not(f#5(u8)!=1)` →… |
| 12 | `0x0C` | [TCP] Channel_StatusList：頻道模式/狀態陣列（CStage::sub_5D4139 / CSelectServerStage::sub_56AB92 → sub_5D4025：u16 count 須等於頻道數，count × u16 BE 取低 8 位元存入混淆欄位 +0xC014，由 sub_59DBD9 讀出。非「0=開放」！填 0 會使 sub_59DC29() 為假、破壞 8 人準備室 UI 並跳過 S→C 113 槽位迴圈。43..71=標準 8 人頻道(sub_59DC29，一般可進填 43)；44..70=房間詳細資訊只讀 3 槽(sub_59DC63)；50..65=需檢查段位限制(sub_56A20C → sub_56ADD6)；60/66/76=LB_Img 3；78=LB_Img 2；77、108、128 為特殊模式；CLoginStage 覆寫為註冊/提示） | CLogin, CSelectServer, C | `u16 count (== channelCount)`, `count * u16 mode (BE, low byte stored: 43 = normal 8-slot open)` |
| 13 | `0x0D` | [TCP] Lobby_StageSwitch11：CStage::sub_4BDBF5 op 13 → vtbl+192：CSelectServerStage::sub_56A9DA 在 *(this+5163)==2 時呼叫 CStage::sub_4B96B1（台版 Feat(22)=T 讀 u8 tabFlags → sub_5A5A92(j, v) → 切換 stage=11 CLobbyStage）；v=0 會清空 j[2009..2011] | C | `u8 tabFlags (TW Feat(22)=T)` |
| 14 | `0x0E` | [TCP] Stage_Virt200：Stage 虛擬槽 +200 | C | （空負載，僅 u16 opcode） |
| 15 | `0x0F` | [TCP] Stage_Common_15：通用狀態封包 15 | CLobby, CSelectServer, C | （空負載，僅 u16 opcode） |
| 16 | `0x10` | [TCP] Lobby_EnterInfo：頻道驗證(C→S 6)後大廳資訊（CStage::sub_4BB82A；只填資料並設 j[1998]=14 大廳策略，【不切 Stage】！須接 S→C 13 才切 stage 11）：u8 w1, u8 w2, u32 a, u32 b, u32 fxstockVer, u32 stringtableVer, u32 packagemapVer, str channelName, [Feat(23)=F 台版無], u32 slotCount(≤12) × {u8 pageSlot(0..11), u32 uid, str nick}（sub_5935DC：固定 12×28B 陣列，28*pageSlot 無邊界檢查，超過 12 筆或 pageSlot≥12 會越界寫入；僅列同 (world, channel) 在線名單） | CGame, C | `u8 w1`, `u8 w2`, `u32 a` |
| 17 | `0x11` | [TCP] Stage_Enter16：切換至 stage 16（無負載）。【已修正】原引用 sub_4B96E5 有誤：該函式本體僅一行 return sub_5AAA5C(dword_929D6C, 16)，是呼叫端的 stage 切換動作，並非封包處理函式；真正的 S→C 17 接收點尚未定位。 | C | （空負載，僅 u16 opcode） |
| 18 | `0x12` | [TCP] TCP_S2C_18 | C | `u32` → `u32` |
| 19 | `0x13` | [TCP] Stage_Virt220：Stage 虛擬槽 +220 | C | （空負載，僅 u16 opcode） |
| 20 | `0x14` | [TCP] Ranking_TopN：Top-10 排行榜（sub_4B9D2B：u8 n × {u32 score, u16 id}；僅 i<10 寫入 sub_49F113；隨 stage 10 C→S 40 以真實 profile EXP 排序下發；注意與 C→S 20 密語不同） | C | `u8 n (<=10 stored)`, `n * {u32 score, u16 uidOrRank}` |
| 21 | `0x15` | [TCP] Chat_Broadcast：聊天/系統廣播（sub_4B070C：str from；若 from 以 "//" 開頭再讀 str msg；u8 colorFlag≠0 為金黃公告） | CChat, CExchange, CGame, CSession, C | `str lineOrPrefix`, `if lineOrPrefix startswith "//" and remaining>0: str message`, `u8 goldColor… |
| 22 | `0x16` | [TCP] Stage_Virt212：Stage 虛擬槽 +212 | CChat, CGame, C | `u16` → `u16` → `u32` |
| 23 | `0x17` | [TCP] TCP_S2C_23 | CChat, CGame | `u16` → `u16` → `u32` |
| 24 | `0x18` | [TCP] Chat_WhisperNotify：密語通知/不在同頻道（u8 code, str nick，sub_4AE106；NotInSameChannel） | CChat | `u8 code`, `if code==0: str nick (NotInSameChannel)` |
| 25 | `0x19` | [TCP] Room_InviteNotify：房間邀請/邀請房已解散通知（ReceiveInvite / RoomDestroyed / ReceiveInviteExchange） | CChat, CLobby | `u16` → `u32` → `str` → `u8` → `str` → `u8` |
| 26 | `0x1A` | [TCP] TCP_S2C_26 | CChat | `str` → `u8` |
| 27 | `0x1B` | [TCP] Event_Notice：活動公告（u8, str，sub_4AC9BE；eventGoldFlag / eventCoupon） | CChat | `u8` → `str` |
| 28 | `0x1C` | [TCP] TCP_S2C_28 | CChat | `str` |
| 29 | `0x1D` | [TCP] TCP_S2C_29 | CLobby | `str` → `str` → `u16` → `u16` |
| 31 | `0x1F` | [TCP] TCP_S2C_31 | CChat | `u16` → `str` |
| 32 | `0x20` | [TCP] Stage_Virt224：Stage 虛擬槽 +224 | CLobby, C | `u8` → `u16` → `u8` → `str` |
| 33 | `0x21` | [TCP] Stage_Virt216：Stage 虛擬槽 +216 | C | `u32` → `u16` → `u32` → `raw` |
| 34 | `0x22` | [TCP] Quest_Dialog_34：任務/訊息對話框廣播（sub_46C2AD） | CExchange, Dlg:46C2AD | `u8` |
| 48 | `0x30` | [TCP] ShopServer_Redirect：商店伺服器導向（CStage::sub_4B9CED → sub_529E8D：u8 ok；若 ok 續讀 u8, u32, u32 ipLE, u16 port，失敗彈 CannotConnectToShopServer；非房間清單） | CChatting, CLobby, CPrepare, CSession | `u8 ok`, `if ok==1: u8 f, u32 arg, u32 ipLE(inet_aton), u16 port` |
| 49 | `0x31` | [TCP] TCP_S2C_49 | CChat | `str` |
| 50 | `0x32` | [TCP] Lobby_MapUnlockList：大廳地圖/模式解鎖清單（CStage::sub_4A27CB：讀至封包結束，每筆 u32 id + 15×u8，對應 C→S 40 清空後重建） | C | `until EOF: {u32 mapId, u8 flags[15]}` |
| 52 | `0x34` | [TCP] SelectServer_Ping：選伺服器 Ping 回覆（u32） | CSelectServer | `u32` → `u32` |
| 53 | `0x35` | [TCP] Sync_filterstr：Stage B 資源同步：filterstr 禁語過濾表（u8 hasUpdate + SmartStream，sub_5C8BE3） | C | `u8 hasUpdate`, `if hasUpdate!=0: smartstream(filterstr.ssd inner payload)` |
| 55 | `0x37` | [TCP] TCP_S2C_55_NoPayload：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送 | C | （空負載，僅 u16 opcode） |
| 57 | `0x39` | [TCP] TCP_S2C_57 | CChat | `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `… |
| 58 | `0x3A` | [TCP] TCP_S2C_58 | CChat | `u32` → `u32` → `str` → `str` |
| 59 | `0x3B` | [TCP] Login_Extra_59：登入階段額外資訊（u8, str） | CLogin | `u8` → `str` |
| 60 | `0x3C` | [TCP] Login_Extra_60：登入階段額外資訊（u32, str） | CLogin, C | `u32` → `u32` → `str` |
| 61 | `0x3D` | [TCP] Login_Extra_61：登入階段通知（無負載） | CLogin | （空負載，僅 u16 opcode） |
| 63 | `0x3F` | [TCP] TCP_S2C_63 | C | `u16` → `u32` → `u8` → `str` → `u32` → `u32` → `u32` → `str` → `u16` → `u8` |
| 64 | `0x40` | [TCP] TCP_S2C_64_NoPayload：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送 | C | （空負載，僅 u16 opcode） |
| 65 | `0x41` | [TCP] TCP_S2C_65 | C | `u32` → `str` → `u16` |
| 66 | `0x42` | [TCP] TCP_S2C_66 | C | `u16` → `u8` → `str` → `u8` → `u8` |
| 67 | `0x43` | [TCP] TCP_S2C_67_NoPayload：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送 | CLobby | （空負載，僅 u16 opcode） |
| 69 | `0x45` | [TCP] TCP_S2C_69 | C | `u16` → `u8` → `str` → `u8` |
| 70 | `0x46` | [TCP] PUserInfoResult：玩家個人資訊查詢結果（CPacket 模板，~130 欄位） | TemplatePacket | `u32` `his0x24` → `u32` `his0x1c` → `u8` `his0x20` → `str` `his0x44` → `u8` `his0x8c` → `str` `hi… |
| 71 | `0x47` | [TCP] User_WhereIsResult：玩家位置查詢結果（sub_4ACB63：u8 found；若 found!=0 續讀 str nick, u8 state, u32, str, i16 where, str）。【已修正】state 實際為 switch(v5) 的 case 1 / 10 / 11，非先前記載的 1..6：case 1 → "LoggedToLoginServer2"；case 11 → "LoggedToBnBShopServer2"；case 10 且 where==-1 → "UsingChannelWaitRoom"（在頻道等待室大廳）；case 10 且 where==-2 → "UsingGameNow"。where（i16，sub_697510）為 -1 表等待室大廳，其他值配合 state 10 表房間號。 | CChat | `u8 found`, `if found!=0: str nick, u8 state{1,10,11}, u32 f, str s1, i16 where, str s2` |
| 72 | `0x48` | [TCP] TCP_S2C_72_NoPayload：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送 | CChat | （空負載，僅 u16 opcode） |
| 73 | `0x49` | [TCP] TCP_S2C_73_NoPayload：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送 | CChat | （空負載，僅 u16 opcode） |
| 75 | `0x4B` | [TCP] Channel_HashRequest：要求客戶端回報本地 channel2 版本（CStage::sub_4B94A6：sub_5D9F0B 讀取玩家/會話資訊後自動送 C→S 9(u32 localHash)） | C | `u32` → `u32` → `str` |
| 76 | `0x4C` | [TCP] Channel_ListReply：C→S 9 的回應（CStage::sub_4B945F：u32 hashEcho 必須等於 sub_5D3C81() 收包當下值（+48140 僅在 sub_5D3BFC 重算，S→C 10 寫檔不改它，故應原樣 echo C→S 9 的值），相符才呼叫 sub_5D42CF 讀 u8 hasUpdate [+ smartstream] 並 sub_5D82C4） | C | `u32 hashEcho (== client local channel2 Adler32 at RX time)`, `if match: u8 hasUpdate, [if hasUpd… |
| 77 | `0x4D` | [TCP] TCP_S2C_77 | CChat, C | `u8` → `str` |
| 78 | `0x4E` | [TCP] Lobby_UserList：頻道在線玩家名單（sub_5935DC：u32 count(≤12) × {u8 pageSlot(0..11), u32 uid, str nick}；回應 C→S 80 自 startUserIdx 起最多 12 人及 C→S 78 離房回大廳；與 S→C 16 尾段共用格式；固定 12×28B 陣列，count>12 或 pageSlot≥12 會越界寫入；僅同 (world, channel)） | C | `u32 count (<=12)`, `count * {u8 pageSlot (0..11), u32 uid, str nick}` |
| 79 | `0x4F` | [TCP] Room_CreateResult：建立房間結果（CLobbyStage::sub_4C3F09：u8 code；0=成功→CNormalLobbyStrategy::sub_4CCE53 讀 u16 roomNo（非 chief_slot！索引 180B 房間表）, u32 roomId, u8 mode, u8 f2002, u8 f2014 並切 stage=12；93+102+104 須延後至下一批發送；1..8 錯誤無額外負載：SameRoomExist/NoEmptySlot/CantCreateRoom/NoAuthority/InvalidGradeCreate/InvalidLucciCreate/DontHaveTMItemCreate） | CLobby | `u8 code`, `if code==0: u16 roomNo (180B room-table index, NOT chief slot), u32 roomId, u8 mode, … |
| 80 | `0x50` | [TCP] Room_JoinResult：加入房間結果（CLobbyStage::sub_4C77C2：u8 code；0=成功→切 stage=12，無額外負載，93+102+104 須延後至下一批；1=WrongPassword, 2=CantJoinRoom(已滿/已開局/跨頻道房間或頻道額滿), 其他=InvalidGrade / InvalidLucci 等；op67 快速進房失敗亦回 S→C 80，不可誤用 roomId 回退匹配同房號的他頻道房間） | CLobby | `u8 code (0 = enter stage 12; 1 = WrongPassword; 2 = CantJoinRoom [full/started/cross-channel or … |
| 81 | `0x51` | [TCP] Room_EnterCheckResult：進房裝備/等級檢查結果（u8 code；0 成功切 stage=12；DontHaveTMItemJoin / InvalidGachapon / InvalidLucci / InvalidGrade）。【RE】handler 為 sub_4C4635，開頭即 `sub_6974B0(*(a2+116))` 讀單一 u8 錯誤碼（sub_6974B0 為 u8 讀取器，回傳 char），非 0 時依碼帶出對應 CSystemString。錯誤碼名稱序列 InvalidGrade/InvalidLucci/InvalidGachapon/DontHaveTMItemJoin 已於 CA.exe 二進位中以連續字串表形式確認。模擬器目前不送出此封包（無 TM 道具/轉蛋等前置條件）。 | CLobby | `u8` |
| 82 | `0x52` | [TCP] Lobby_RoomUpsert：大廳房間目錄新增/完整更新（CLobbyStage::sub_4C1E57 → sub_4C1B1B：u16 roomNo, u32 roomId, str title, u8 hasPassword, u8 f20, u8 started, u16 mapId, u8 mode, u8 f2002, u8 curPlayers, u32 mapGroup, u8 fTail；僅 stage 11 處理，stage 10 會丟棄！C→S 64 分頁每頁 50 房 [start, start+50)，僅同 (world, channel)） | CLobby | `u16 roomNo`, `u32 roomId`, `str title` |
| 83 | `0x53` | [TCP] Room_DetailInfoResult：房間詳細資訊彈窗（CLobbyStage::sub_4C3DEB → CNormalLobbyStrategy::sub_4CD139：u8 ok，0=NotValidRoomInfo；1 → N×{u8 present [+ u8 slot, str nick, u16, u8, u8]} + u32，其中 N = sub_59DC63() ? 3 : 8，即頻道模式 44..70 為 3 槽，其餘（如 43/71）為 8 槽） | CLobby | `u8 ok`, `if ok==1: N * {u8 present, [if present!=0: u8 slot, str nick, u16 level, u8 team, u8 ch… |
| 84 | `0x54` | [TCP] TCP_S2C_84 | CLobby | `u16` → `u32` → `str` → `u8` → `u8` → `u8` → `u8` → `u8` |
| 85 | `0x55` | [TCP] Lobby_RoomMaskedUpdate：大廳房間遮罩更新（CLobbyStage::sub_4C3ED0 → sub_4C32E4：u16 roomNo, u32 roomId, u8 mask；嚴格依 01(started:u8)→02(mapId:u16,mapGroup:u32)→04(mode:u8)→08(f2002:u8)→20(hasPwd:u8)→10(title:str)→40(f39:u8)→80(title:str,hasPwd:u8,curPlayers:u8,zero:u8) 順序讀取） | CLobby | `u16 roomNo`, `u32 roomId`, `u8 mask` |
| 86 | `0x56` | [TCP] Lobby_RoomRemove：大廳房間移除（sub_4C2722 → sub_4C20E9：u16 roomNo, u32 roomId；roomId 相符才清空目錄 inUse 旗標；注意與 C→S 86 準備室按鈕不同） | CLobby | `u16 roomNo`, `u32 roomId` |
| 87 | `0x57` | [TCP] TCP_S2C_87 | CLobby, CPrepareGuild | `u32` → `u32` → `u32` → `u32` |
| 88 | `0x58` | [TCP] Room_SetTeamColorResult：準備室換隊/服裝色的結果（sub_4C4B28，CLobbyStage；C→S 88 的回應）：u8 code，0=無事，1=成功，2/3/4/6/7 為失敗原因（對應字串 NoEmptySlot / DontHaveTMItemCreate / CantCreateRoom 等，走 sub_5CFDA3 彈窗）。整支沒有第二次 reader，故負載恰為 1 byte。 | CLobby | `u8 code` |
| 89 | `0x59` | [TCP] TCP_S2C_89 | C | `u8` → `u32` |
| 93 | `0x5D` | [TCP] Room_InfoChanged：準備室房名/密碼/模式變更（CPrepareStage::sub_4DA6E0 → sub_4D6BC2：str title, str pwd, u8 mode, u8 f2002；RoomInfoChanged） | CPrepare | `str title`, `str password`, `u8 mode` |
| 99 | `0x63` | [TCP] TCP_S2C_99 | CShopNew, C, CUserMarket | `u16` |
| 102 | `0x66` | [TCP] Session_SlotFullState：槽位成員完整狀態（CSlotStage::sub_4B89E4 = CSetPlayerOnPreparePacket；CChatStage 覆寫為好友名單 Buddy_List；CLobbyStage 覆寫 vtbl+328） | CChatting, CExchange, CSession | `u8 slot`, `u32 uid`, `u8 f16` |
| 103 | `0x67` | [TCP] Session_MemberDelta：成員進出/更新（CPrepareStage::sub_4D4154 ← CSessionStage::sub_4B789B 讀 i8 slot(<0 離開), u32 uid, u8 banFlag，再讀 u16, u8 slot\|0x80；CChatStage 覆寫為好友狀態更新 Buddy_Update） | CChatting, CExchange, CSession, CShopNew | `i8 slot (<0 = leave)`, `u32 uid`, `u8 banFlag` |
| 104 | `0x68` | [TCP] Room_MemberFlags：準備室槽位旗標（CPrepareStage::sub_4D9D08：i8 slot, raw[3] bitfield(ready/team/char/color), u8 chief） | CChatting, CExchange, CGame, CPrepare, CPreparePractice | `i8 slot`, `raw[3] slotBits`, `u8 chief` |
| 105 | `0x69` | [TCP] Room_TeamColorResult：回覆 C→S 88（CPrepareStage::sub_4D4434：u8 (slot<<4)\|color, u8 chief, u8 (slot2<<4)\|color2，高 4 位元 15=無第二槽） | CChatting, CExchange, CPrepare, CPreparePractice | `u8 (slot<<4)\|color`, `u8 chief`, `u8 (slot2<<4)\|color2 (hi=15 none)` |
| 106 | `0x6A` | [TCP] Room_SlotCharResult：回覆 C→S 89（CPrepareStage::sub_4D35DA：u8 slot, u8 charOrTeam, u8 extra） | CChatting, CExchange, CPrepare, CPreparePractice | `u8 slot`, `u8 charId (resolved valid row 0..10)`, `u8 extra (0)` |
| 107 | `0x6B` | [TCP] Room_ReadyResult：回覆 C→S 90（CPrepareStage::sub_4D2888：u8 (slot<<4)\|ready，清除等待態 2） | CChatting, CPrepare, CPreparePractice | `u8 (slot<<4)\|ready` |
| 108 | `0x6C` | [TCP] TCP_S2C_108 | CChatting, CPrepare, CPreparePractice | `u8` → `u16` |
| 109 | `0x6D` | [TCP] Room_MapInfo：準備室目前地圖/地圖群組（CPrepareStage::sub_4D27E4：u16 mapId, u32 mapGroup；更新 j+96 / i_4 並依等待態恢復房長按鈕） | CChatting, CPrepare | `u16 mapId`, `u32 mapGroup` |
| 110 | `0x6E` | [TCP] Room_BanVotePrompt：彈出強制退場投票（u32, str，sub_4D54B1；BanAgree） | CChatting, CPrepare | `u32` → `str` |
| 111 | `0x6F` | [TCP] Room_BanVoteResult：強制退場投票結果（u8 code，sub_4DCA51；SendBanMsg / ProcessBanMsg / BanUser / CannotBan / BanReflect） | CChatting, CPrepare | `u8` |
| 112 | `0x70` | [TCP] Room_GameStartFail：開局請求(C→S 93；非房長按開始亦回 code=2)結果（CPrepareStage::sub_4D9F26：若等待態==3 先清為 0；u8 code：0=通過並保持按鈕停用；失敗→sub_4D47D5 彈出對應原因並重新啟用按鈕：1=CantDecideMap(無有效地圖), 2=AllMustReady(非房長或有人未 Ready), 3=SmallPlayerNo(人數不足), 4=SmallMapPlayer(地圖人數上限不足), 5=SmallTeamNo(全員同隊/單隊), 6=TeamDoesntMatch(隊伍分配不符地圖隊數), 7=PremiumOnly；地圖 header raw[2]==1 為 FFA，effective_team(slot)=slot，隊制圖則取隊色 &0x1F） | CPrepare | `u8 code (0=accept/disable start btn; fail -> dialog sub_4D47D5: 1=CantDecideMap, 2=AllMustReady … |
| 113 | `0x71` | [TCP] Game_LoadMap：準備室→遊戲載入地圖（CPrepareStage::sub_4D9F8A：若 sub_59DC29()（頻道模式 43..71）先讀 8 槽 {u8 empty；!=0 僅 raw[3]；==0 讀 u32 uid + CUser(sub_4A42E8) + raw[3] + u8 + [Feat15: str,u32] + CSlotAccessoryPacket}；接著讀 u32 itemSeed(j[1746]，CItemBoxOwner LCG 種子 sub_58605B/585B7F 預分配破箱道具), u16 mapId, str mapName（須為 sub_4E7DCE(dword_96EB1C, mapId) 前綴：Fx.idx 中 Map/ 條目去掉 "Map/"，如 mapId=298 → "Village00"，否則彈 InvalidMapReturnToLobby 回 stage 11）, u32 mapGroup(sub_4DD5CF()==1 → j[2040]), u8 f2002(::j[2002] 房間模式旗標，來自建房 op75，==14 才允許 act=15 復活幣；非 .i16 w[2]), u8 f2041, u8 n, n×{u8 slot, u8 spawnIdx(f561=sub_4D1F8F→sub_4F5263 索引 map+128+8*spawnIdx 出生點，4 出生點圖槽位 4..7 必須 slot%nspawn < nspawn), u8 charId(f489=sub_4D1F55，索引 BomberAttr 408*charId), u8 team(f525=sub_4D1F72→CGOBomber+92，決定 sub_4F3D22 同隊救人 vs 敵隊戳破), u8 discarded, u32 val(>=0 才對玩家呼叫 sub_4A43EF)}；隨後檢查 sub_4D2A35(k)=1 對 k=0..7 全成立（佔用槽 charId!=-1、空槽 charId==-1），再讀 u8 hasEsfn [+ smartstream(esfn.ssd → sub_5CA65A)]，成功切 stage 13 CGameStage） | CPrepare | `if sub_59DC29() [channelMode 43..71]: 8 * {u8 empty; if empty!=0: raw[3] slotBits; else: u32 uid… |
| 114 | `0x72` | [TCP] Room_NoticeString：準備室提示字串（sub_4D56AA：str，超過 22 bytes 截斷至 21，寫入 j+99） | CChatting, CExchange, CPrepare | `str notice (truncated to 21 bytes if >22)` |
| 115 | `0x73` | [TCP] Room_SlotExtraState：準備室槽位額外狀態（sub_4D2190：u8 slot, u8, u8, u8, u16, u8） | CChatting, CExchange, CGame, CPrepare | `u8 slot`, `u8 f1`, `u8 f2` |
| 116 | `0x74` | [TCP] Room_ChiefAbuseWarning：濫用房主權限警告（u8, u16；BanChiefWarning / BanChiefOddSlotWarning / BanChiefNoPlay） | CChatting, CExchange, CPrepare, CShopNew | `u8` |
| 117 | `0x75` | [TCP] Room_KickNoChief：無房主導致離開房間（無負載；兩個 stage 各有自己的 handler，兩者都不讀任何封包欄位，都只用 sub_5CFDA3 彈出字串 BanCauseNoChief）：CChattingStage 的 n117==117 → sub_4B3B1F，CPrepareStage 的 sub_4DCF07 在 n124==117 時呼叫 sub_4D620D（call 位址 0x4DD034）。 | CChatting, CPrepare | （空負載，僅 u16 opcode） |
| 118 | `0x76` | [TCP] Ladder_MatchWait：天梯配對等待（無負載）。【已修正】原以 sub_4D62E7 作為 handler 不正確：該函式不讀取任何封包欄位（無 sub_6974B0/697510/697580/698270），而是收到後執行的本地 UI 反應——設定狀態 *(this+1988)=7 並顯示畫面字串 "LadderWait"。字串本身佐證了語意，但真正的 S→C 118 接收點尚未定位。 | CPrepare | （空負載，僅 u16 opcode） |
| 119 | `0x77` | [TCP] Ladder_MatchCancel：天梯配對取消（無負載）。【已修正】原以 sub_4D639F 作為 handler 不正確：該函式不讀取任何封包欄位（無 sub_6974B0/697510/697580/698270），而是收到後執行的本地 UI 反應——設定狀態 *(this+1988)=7 並顯示畫面字串 "LadderCancel"。字串本身佐證了語意，但真正的 S→C 119 接收點尚未定位。 | CPrepare | （空負載，僅 u16 opcode） |
| 120 | `0x78` | [TCP] Event_BonusRates：活動倍率通知（u8，sub_4AA868；eventExpUp / eventNiceLucciUp / ImperialLoseBonus / ImperialUpgradeRoom） | CChat | `u8` |
| 121 | `0x79` | [TCP] TCP_S2C_121 | CChatting | `u8` → `u16` → `u32` → `u32` → `u32` |
| 122 | `0x7A` | [TCP] TCP_S2C_122 | C | `u8` → `u32` → `str` |
| 123 | `0x7B` | [TCP] TCP_S2C_123 | C | `u8` → `u8` → `u8` |
| 124 | `0x7C` | [TCP] Room_StartCheckFail：開局檢查失敗（u8 code，sub_4D645F；InvalidTMItem / InvalidGachapon / InvalidLucci / InvalidGrade） | CPrepare | `u8` |
| 125 | `0x7D` | [TCP] Game_EnableRelayToPeer：開啟對指定槽位的伺服器 UDP 中繼（僅 CGameStage::sub_4F672F case 125：u8 peerSlot → sub_5ECBF0(time, peerSlot)；relayIp!=0 時設 CUDPPeer+76=1，之後 sub_5EC374 改送 [u32BE myUid][u32BE peerUid][raw inner] 至中繼端點） | CGame | `u8 peerSlot` |
| 126 | `0x7E` | [TCP] TCP_S2C_126 | CExchange | `u8` |
| 127 | `0x7F` | [TCP] TCP_S2C_127 | CExchange | `u8` |
| 128 | `0x80` | [TCP] TCP_S2C_128 | CExchange | `u8` → `u32` → `u8` → `u32` `if not(f#3(u8)>?)` → `raw` `if not(f#3(u8)>?)` |
| 129 | `0x81` | [TCP] TCP_S2C_129 | CExchange | `u8` → `u8` → `u8` `if not(f#1(u8)<=0)` → `u16` `if not(f#1(u8)<=0)` → `u8` `if not(f#1(u8)<=0)` … |
| 130 | `0x82` | [TCP] TCP_S2C_130 | CExchange | `u8` |
| 133 | `0x85` | [TCP] TCP_S2C_133 | CSession | `u8` → `u8` |
| 134 | `0x86` | [TCP] TCP_S2C_134 | CSession | `u8` |
| 135 | `0x87` | [TCP] Game_RoundStart：回合開始與 UDP 中繼/Peer 表（CGameStage::sub_4F2065：u32 clockSeed(CGameClock+20 @ map+209188，非掉寶種子), u32 localSlot, u32 timer1Sec, u32 timer2Sec, u32 f16188, u8 flag, u32 relayIpLE(經 htonl 後為 in_addr，同 S→C 7 位元組序), u16 relayPort, u8 udpMode, 固定 10×{u8 present [+ 3×{u32 ipNet(直接傳 sub_693B50，不再 htonl，即網路位元組序 u32), u16 port}]}；生成 CGOStartGlyph START 動畫、重設 UDP 序號表為 255） | CGame | `u32 clockSeed (CGameClock+20 @ map+209188; NOT the drop seed)`, `u32 localSlot`, `u32 timer1Sec … |
| 136 | `0x88` | [TCP] Game_PlayerLoadDone：標記槽位完成載入（sub_4EA206：u8 slot → this[16024+slot]=1） | CGame | `u8 slot` |
| 137 | `0x89` | [TCP] Game_BombBatchUpdate：水球批次引爆/屬性更新（sub_4EC8CB：u8 n, n×{u16 bombKey(sub_4E0EC2 比對 bomb+112), u8 kind, [if kind==0: u32 val]}；kind==1 立即引爆 sub_442387(bomb,-1)，kind==0 走 sub_4E6AB4 破磚/連鎖） | CGame | `u8 count`, `count * {u16 bombKey, u8 kind, [if kind==0: u32 val]}` |
| 138 | `0x8A` | [TCP] Game_BombPlaceAck：權威水球放置/綁定回應（sub_4EC331：u8 kind(0..7=玩家槽位,8=CBombOwner,9=NotBomber,>10 回報 C→S 148 code=1), u32 bombId, u32 t0, u32 t1(vtbl+64 目前為 no-op), u8 row(≤12), u8 col(≤14), u8 bombType, u8 flags(low4=power,b7,b6=使用Bomb/Bomb貼圖,b5=後接3×u8), [if b5: u8 row2,u8 col2,u8 moveVal], u16 bombKey(v13[1]), u16 extra10(v13[10]), u8 sub(v13[11]), [if sub==1\|2: u8 subVal] → 22B + 3B(b5) + 1B(sub)；自己收到 isLocal==0 時把預測水球綁上 bombKey） | CGame | `u8 kind (0..7=player slot, 8=CBombOwner, 9=NotBomber; >10 -> C2S 148 code=1)`, `u32 bombId (v13[… |
| 139 | `0x8B` | [TCP] Game_BombKickThrow：踢球/丟球權威同步（sub_4EC6AE：u8 slot\|(act<<4), u16 bombKey, u8 row, u8 col → 5B；act 0..3 為踢球方向 sub_4425CF 並播放踢球動作，act>=4 為丟球/拳套 sub_442542(...,act-4)） | CGame | `u8 slotAct (low4=kicker slot, hi4=act: 0..3 kick dir sub_4425CF, >=4 throw/punch sub_442542(act-… |
| 140 | `0x8C` | [TCP] Game_PushGroundObjectAck：推地面物件權威移動（sub_4EC806：6×u8 → sub_4E7716 移動地面物件並清理舊格點；必須含發送者，因 C→S 110 發送端未本地執行；失敗回報 C→S 148(slot, code=2)） | CGame | `u8 objKey`, `u8 fromRow`, `u8 fromCol` |
| 141 | `0x8D` | [TCP] Game_ItemPickedUp：道具拾取權威確認（回應 C→S 111，對全員廣播；sub_4ECAAA → sub_5879E3 / sub_587F30 / sub_587178：u8 slot, u8 instId(poolIdx), u8 typeId(ItemAttr 244B 索引)；當 f1==0 且 CItemAttr f2(類別)∈{97 Treasure,99 Lucci} 時 sub_5879E3 再讀 2B (multiplier, pcroomFlag)（一般 Lucci 必須補 (1,0)，補 (0,0) 會使 sub_447E6C 金額乘 0！f2=98 Alphabet 不讀尾 2B）；長度不符回報 desync code=3；拾取者清除 111 佇列並套用能力，其他端移除同 instId 地面 CGOItem 並鏡像該玩家數值） | CGame | `u8 slot`, `u8 instId (poolIdx 0..249)`, `u8 typeId (CItemAttr index, stride 244B)` |
| 142 | `0x8E` | [TCP] Game_TileBreak：破壞指定格點方塊（sub_4EB01C：u8 slot, u8 row, u8 col → 3B；清除 map+76676+4*(row+15*col) 方塊，為空回報 desync code=4；普通爆炸破磚由客戶端本地確定性模擬） | CGame | `u8 slot`, `u8 row`, `u8 col` |
| 143 | `0x8F` | [TCP] TCP_S2C_143 | CGame | `u16` → `u16` → `u32` |
| 144 | `0x90` | [TCP] Game_PlayerActionBroadcast：對局角色動作廣播（sub_4F267E：u8 slot\|act<<4, u16 px, u16 py + act 分支。act=1/2/6/7/8/10/11/13 無尾段（act=1 sub_44AF53 不讀 reader；act=8 SetPos+vft+156/176、act=10 sub_448372 護盾展開、act=11 sub_4483E9 護盾擋下消耗、act=13 vft+204(v,0) 脫困皆 0B 尾段）；act=9 讀 3×u8 [b0,b1,b2] → SetPos + sub_4470E1(v, b2>>4, b2&0xF, b0, b1)；act=0 讀 3B；act=3 讀 u8 flag → vftable+204(p,flag)=sub_44A18B 脫困存活（flag!=0 給 33 tick 無敵）；act=4 讀 [killerSlot, u8 n, n×{u8 row,u8 col,u8 instId}]：記 killer 擊殺 sub_4F18E1(killer,5)、對每筆呼叫 sub_4E2234 從死者位置噴出地面道具、播音效 28、sub_4EB218 通知元件（仍須再接 S→C 158 才會設死亡旗標）；act=12 全員讀 u8 targetSlot → 對【target】呼叫 vtbl+204(target,1) 並在 sender 上生成 CGOCoupleNiddleEffect，僅 slot 本人(sub_446195) 再讀 u32 msgId；act=15 全員播 CGORescueCoinEffect 讀 0B，僅本人再讀 u8 hasVal [+u32 msgId if hasVal!=0]） | CGame | `u8 slotAct (low4=slot, hi4=act)`, `u16 px`, `u16 py` |
| 145 | `0x91` | [TCP] Game_DartSpawn：飛鏢生成/狀態（sub_4EA9CC：u8 flag；flag==1 為 1B 控制(如開局前 reset)；flag==0 後接 u16 x,u16 y,u8 a,u16 b 共 8B 建立 CGODart，對應 C→S 120，排除發送者） | CGame | `u8 flag`, `if flag==0: u16 x, u16 y, u8 dirOrVal, u16 dist` |
| 146 | `0x92` | [TCP] Game_MapObjectState：對局地圖物件狀態（sub_4EEB75：u8 slot\|flags(b6,b7), u8 row, u8 col → sub_45E46C） | CGame | `u8 slotFlags (low4=slot, b6, b7)`, `u8 tileX`, `u8 tileY` |
| 147 | `0x93` | [TCP] TCP_S2C_147 | CGame | `u16` → `u16` → `u32` |
| 148 | `0x94` | [TCP] Game_KillResultPanel：對局擊殺/結算資訊面板（CGameStage vtbl+344 = sub_4F2F8B；欄位已逐項核實，見 verified_layout。絕非 C→S 148 的鏡像） | CGame | `u8 a (read first, unused for dispatch)`, `u8 b (read second, unused for dispatch)`, `u8 panelKind` |
| 149 | `0x95` | [TCP] Game_ComponentDispatch：對局元件事件轉發（sub_4EB0BB：u16 componentId，比對元件 vtbl+104，命中則將剩餘 reader 交給元件 vtbl+100 解析，長度依元件而異） | CGame | `u16 componentId`, `remaining bytes: component-specific (vtbl+100)` |
| 150 | `0x96` | [TCP] TCP_S2C_150 | CGame | `u16` → `u16` → `u32` |
| 151 | `0x97` | [TCP] Game_ItemBatchDrop：道具批次掉落表（sub_4F24A6：u16 a, u16 b, u8 groups；每組 u8 cellCnt, u16 attrKey；若 cellCnt>0 每格 {u8 instId, u8 col, u8 row}（col 在前！）） | CGame | `u16 a`, `u16 b`, `u8 groups` |
| 152 | `0x98` | [TCP] TCP_S2C_152 | CGame | `u16` → `u16` → `u32` |
| 153 | `0x99` | [TCP] Game_RoundSettle：回合結算並回準備室（CGameStage::sub_4F2D1A：u8 resultKind(==3 切 stage 19 結算畫面；!=3 直接切 stage 12), u8 f93, 最多 3×{u8 empty [if empty!=0: raw[3] slotBits]}；不可與切 stage 12 後的準備室同步同批；下一批須完整重建 8 槽：93 → 102(全部佔用槽) → 104(全部佔用槽) → 103(全部空槽) → 104(房長) → 109(map,group)；並於回合結算更新 profile（勝 wins+1/exp+100/lucci+50*max(1,mult)/grade=max(grade,1+exp//1000)，敗 losses+1/exp+20）且下一局重抽 itemSeed） | CGame | `u8 resultKind (3 -> stage 19 result screen; else -> stage 12)`, `u8 f93`, `up to 3 * {u8 empty, … |
| 154 | `0x9A` | [TCP] Game_DrillBoxAck：鑽地機破箱權威回應（CGameStage::sub_4F672F case 154 → sub_4ECD11：u8 row, u8 col, u8 (slot<<4)\|dir → 3B；回應 C→S 123 sub_44B65D 並對【全員含發送者】廣播：sub_4462EB 檢查格點→FixedBox vtbl+84≥1 播 sub_45DA62 殘血/破箱動畫並由 itemSeed 本地生寶、MovableBox 重錨 (40*col,40*row+39)+sub_45DB25、對 player(slot) 播 vtbl+88(dir+35) 鑽地動畫；CGameStage 無 S→C 123 handler，切勿回 123；亦不再發 142/151/181） | CGame | `u8 row`, `u8 col`, `u8 slotDir (hi4=slot, low4=dir 0..3)` |
| 155 | `0x9B` | [TCP] TCP_S2C_155 | CGame | `u16` → `u16` → `u32` |
| 156 | `0x9C` | [TCP] Game_GhostSlotSync：對局幽靈池槽位建立/同步（舊誤名 Game_TeamFlagSync；sub_4ECDDB：u8 ghostSlot(0..7), i8 slotFlags(low4=ownerSlot, bit7=1 表示需生成)，bit7=1 時再讀 u8 row, u8 col（row 在前！px=40*col, py=40*row+39）→ 2B/4B；寫 this+64232+12*ownerSlot=ghostSlot，bit7=1 時呼叫 sub_456811 載入 "Game/Ghost" 於 this_6[16095]+8+2500*ghostSlot，否則僅更新 +104=ownerSlot 與 +92=v12） | CGame | `u8 ghostSlot (0..7)`, `i8 slotFlags (low4=ownerSlot, bit7=1 -> spawn)`, `if slotFlags < 0 (bit7=… |
| 157 | `0x9D` | [TCP] Game_GhostSlotEnd：對局幽靈槽消散/玩家離局（舊誤名 Game_PlayerDisconnect；sub_4ECEF0：u8 ghostSlot → 取 this_6[16095]+8+2500*ghostSlot，若 active(+8)!=0：vtbl+88(ghost, 17) 設消散動畫、播音效事件 35；若 !sub_4567CE(ghost)（非無主本地幽靈）則依 ghost+104(ownerSlot) 清 UDP peer 映射 this+3*ownerSlot+16058=-1；伺服器於對局中玩家離房/斷線時對其 slot 下發） | CGame | `u8 ghostSlot (0..7)` |
| 158 | `0x9E` | [TCP] Game_PlayerDeath：角色真正死亡/變幽靈（CGameStage::sub_4F13F5 → sub_4E0C44 → CGOBomber::sub_44A253：u8 slot；全程式唯一將 player+50416 設為 1 死亡旗標之路徑！設 anim 43、計算幽靈復活需求 sub_5857C6/(rand()%2+2)、sub_444A39(p,1) 停用碰撞，並在生存模式 dword_929D68!=0 時觸發 RebirthToGhost UI 事件；一般戳破水球流程為先收 S→C 144 act=4 噴裝/記擊殺，再收 158 真正死亡） | CGame | `u8 slot` |
| 164 | `0xA4` | [TCP] TCP_S2C_164 | CGame | `u8` → `u8` → `u8` |
| 165 | `0xA5` | [TCP] Game_PlayerWarp：對局角色座標強制同步（sub_4EAC12：u8 slot, u16 x, u16 y → 5B） | CGame, CPrepare | `u8 slot`, `u16 x`, `u16 y` |
| 166 | `0xA6` | [TCP] Game_SubRoundTransition：小回合結算/獎勵/模式切換（sub_4F59E4：u8 mode, u32 stateSeed(寫入 this+64032)；mode==0 無尾段；mode==1 加 u16 id + raw[8] 並回 C→S 129(u8=1)；mode 2..5 加 u16 id + u8 subMode(sub_4F574C 內讀) 並回 C→S 130(u8=1)） | CGame | `u8 mode`, `u32 stateSeed (-> this+64032)`, `if mode==1: u16 id, raw[8] scores (-> C2S 129 u8=1)` |
| 167 | `0xA7` | [TCP] Game_BonusSlots：對局獎勵槽位通知（sub_4EE4DF：u32 val, u8 n, n×u8 slots） | CGame | `u32 val`, `u8 count`, `count * u8 slot` |
| 168 | `0xA8` | [TCP] TCP_S2C_168 | CGame | `u32` → `u32` → `u32` |
| 169 | `0xA9` | [TCP] TCP_S2C_169 | CGame | `u8` → `u32` → `u8` → `u8` `if not(f#3(u8)==0) && not(f#3(u8)>0xF) && not(f#3(u8)<=0)` → `u8` `if… |
| 170 | `0xAA` | [TCP] Game_ObjectSpawn12：生成地面物件實例（sub_4EAA9C：u8 typeId, u8 instId, u32 a, u32 b, u8 x, u8 y → 12B） | CGame | `u8 typeId`, `u8 instId`, `u32 a` |
| 171 | `0xAB` | [TCP] Game_ComponentState6：對局元件 6 位元組狀態（sub_4EC561：6×u8） | CGame | `u8 v1`, `u8 n0xF9`, `u8 n0xC_1` |
| 172 | `0xAC` | [TCP] TCP_S2C_172 | CGame | `u16` → `u16` → `u32` |
| 173 | `0xAD` | [TCP] Game_DropTable：對局道具掉落機率表（sub_4EE764：u32 a, u32 b, u8 dropRate, u8 n, n×{u8 typeId, u8 weightCnt} → 100 格掉落池 sub_4EB37A / sub_585FF0） | CGame | `u32 a`, `u32 b`, `u8 dropRate` |
| 174 | `0xAE` | [TCP] Game_TimerOrCounter16：對局 16 位元計時/計數（sub_4EA592：u16 val → 2B） | CGame | `u16 val` |
| 180 | `0xB4` | [TCP] Game_ItemSpawnAtCell：指定格點生成道具（sub_4EAC86 → sub_4E2338：u8 instId(poolIdx), u8 typeId, u8 row, u8 col → 4B；row 在 col 前） | CGame | `u8 instId (poolIdx)`, `u8 typeId`, `u8 row` |
| 181 | `0xB5` | [TCP] Game_CarriedItemScatterSpawn：持有道具噴出落地（C→S 142 的廣播回應，非拾取！sub_4EEC85 → sub_4E2234：u8 slot, u8 instId(poolIdx 0..249), u8 row(≤12), u8 col(≤14) → 4B；sub_58575B 將池項目設 active=1, owner=0x80000000，sub_458500 從 player(slot) 目前像素位置拋向 (40*col, 40*row+39)，typeId 由池內 +8 查得 sub_585731；不可對普通破箱掉落發送，破箱掉落已由 itemSeed 在本地 sub_458500 生成） | CGame | `u8 slot`, `u8 instId (poolIdx 0..249)`, `u8 row (<=12)` |
| 182 | `0xB6` | [TCP] Game_LoadReadyReq：遊戲載入/開局確認請求（空負載，CGameStage::sub_4F672F → 客戶端回 C→S 145 u8=1；僅 stage 13 CGameStage 處理，不可與 S→C 113 同 TCP 讀取批次發送，須等 C→S 14 或短延遲後單獨發送） | CGame | （空負載，僅 u16 opcode） |
| 183 | `0xB7` | [TCP] PTimebombServer：時間炸彈活動（S→C 模板封包：u32 type, [u32 val]） | CGame, TemplatePacket | `u16` → `u16` → `u32` |
| 184 | `0xB8` | [TCP] TCP_S2C_184 | CChatting, CGame, CPrepare | `u8` |
| 185 | `0xB9` | [TCP] Stage_Virt296：Stage 虛擬槽 +296 | CChatting, C | `u16` → `u8` |
| 186 | `0xBA` | [TCP] TCP_S2C_186 | C | `u32` → `u32` |
| 187 | `0xBB` | [TCP] TCP_S2C_187 | CSession, C | `u8` |
| 188 | `0xBC` | [TCP] TCP_S2C_188 | C | `u8` → `u32` → `u32` → `u8` → `u32` → `str` → `raw[8]` → `u32` |
| 189 | `0xBD` | [TCP] Sync_fxdynimginfo：Stage B 資源同步：fxdynimginfo.ssd 動態圖片資源（u8 hasUpdate；TW 無此檔故為 0） | C | `u8` → `smartstream` |
| 190 | `0xBE` | [TCP] Game_BadNetworkDialog：對局網路異常提示並離開（CGameStage::sub_4F054D：無負載，彈 BadNetwork → sub_4EAFC2） | CGame | （空負載，僅 u16 opcode） |
| 191 | `0xBF` | [TCP] AntiHack_Kick：外掛偵測斷線通知（u8 slot，大廳 sub_4AD3CA / 對局 sub_4F0621 皆讀單一 u8 slot 查 j[153+slot] 玩家名，記錄 BannedByHack2 / BannedByHack 並彈窗回大廳） | CChat, CGame | `u8 slot` |
| 193 | `0xC1` | [TCP] Sync_Fxstock：下發 fxstock.ini 商城道具表（CStage::sub_4B95B0 → sub_593FF6：直接為 smartstream，無 hasUpdate byte；內層 u16 count × ShopItem，0=空表） | C | `smartstream(fxstock.ini LE payload) — NO hasUpdate byte` |
| 194 | `0xC2` | [TCP] TCP_S2C_194 | C | `u8` → `u32` → `u32` → `u8` → `u32` → `str` → `raw[8]` |
| 195 | `0xC3` | [TCP] TCP_S2C_195_NoPayload：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送 | C | （空負載，僅 u16 opcode） |
| 196 | `0xC4` | [TCP] TCP_S2C_196 | C | `u8` → `u32` `if not(f#1(u8)<=0)` → `str` `if not(f#1(u8)<=0)` |
| 197 | `0xC5` | [TCP] TCP_S2C_197 | C | `u16` → `u32` → `u8` → `str` → `u32` → `u32` → `u32` → `str` → `u16` → `u8` |
| 198 | `0xC6` | [TCP] Couple_Shop_198：情侶/商城對話框廣播 | CShopNew, Dlg:549E03 | `u32` → `u16` → `u8` `if not(f#2(u16)!=0xF8)` → `u32` `if not(f#2(u16)!=0xF8)` → `u32` `if not(f#… |
| 199 | `0xC7` | [TCP] TCP_S2C_199 | CShopNew, Dlg:549E03, Dlg:5C279C | `u16` → `u8` |
| 200 | `0xC8` | [TCP] Sync_Stringtable：下發 stringtable.ini 道具說明表（CStage::sub_4B95F7 → sub_594136：直接為 smartstream，無 hasUpdate byte；內層 u16 n × {u32 id, str text}；CShopStageNew 另有不同 op 200） | CShopNew, C, Dlg:549E03 | `smartstream(stringtable.ini LE payload) — NO hasUpdate byte` |
| 201 | `0xC9` | [TCP] TCP_S2C_201 | CShopNew, Dlg:549E03 | `u8` → `u32` → `u32` |
| 202 | `0xCA` | [TCP] TCP_S2C_202 | Dlg:549E03 | `u8` |
| 203 | `0xCB` | [TCP] TCP_S2C_203 | C | `u8` → `u8` `if not(f#1(u8)<=0)` → `u8` `if not(f#1(u8)<=0)` → `u32` `if not(f#1(u8)<=0)` → `u32`… |
| 204 | `0xCC` | [TCP] TCP_S2C_204 | CShopNew, C | `u8` → `u32` `if Region(8)=T` → `raw[8]` `if Region(8)=T` → `u32` `if Region(8)=T` → `u32` `if Re… |
| 205 | `0xCD` | [TCP] TCP_S2C_205 | C | `smartstream` |
| 206 | `0xCE` | [TCP] TCP_S2C_206 | C | `smartstream` |
| 207 | `0xCF` | [TCP] TCP_S2C_207 | C | `u8` → `u32` → `u8` → `u16` → `u32` → `u8` → `u8` |
| 210 | `0xD2` | [TCP] Sync_Packagemap：下發 packagemap.ini 地圖套裝表（CStage::sub_4B966A → sub_59426D：直接為 smartstream，無 hasUpdate byte；內層 u16 n × 4×u32） | C | `smartstream(packagemap.ini LE payload) — NO hasUpdate byte` |
| 211 | `0xD3` | [TCP] TCP_S2C_211 | C | `u32` → `u8` → `u32` `if not(f#2(u8)>var(frame-20))` → `raw` `if not(f#2(u8)>var(frame-20))` |
| 212 | `0xD4` | [TCP] TCP_S2C_212 | C, Dlg:549E03 | `u8` |
| 213 | `0xD5` | [TCP] Stage_Virt240：Stage 虛擬槽 +240【已修正】原 entry 0x69FEE0 實為 CDialogWnd::possible_ctor_or_dtor（UI 建構子），非封包 handler；改為欄位位址 0x4BC34D 所屬的 CStage::sub_4BC337。 | C | `u8` → `u8` → `str` `if f#1(u8)!=0` |
| 214 | `0xD6` | [TCP] TCP_S2C_214 | CShopNew | `u32` → `u32` → `u32` |
| 215 | `0xD7` | [TCP] TCP_S2C_215 | CShopNew | `u32` |
| 220 | `0xDC` | [TCP] GuildBasket_220：公會/彩蛋籃對話框廣播（sub_5447F0） | Dlg:5447F0 | `u8` → `u8` → `u16` |
| 224 | `0xE0` | [TCP] TCP_S2C_224 | C, Dlg:549E03 | `u8` → `u32` → `u32` → `u32` → `str` → `u32` `if Feat(23)=F` |
| 226 | `0xE2` | [TCP] TCP_S2C_226 | CChat | `u8` → `str` → `u32` |
| 227 | `0xE3` | [TCP] TCP_S2C_227 | CChat | `u8` |
| 228 | `0xE4` | [TCP] TCP_S2C_228 | CChat | `u8` → `str` |
| 229 | `0xE5` | [TCP] TCP_S2C_229 | CChat | `u8` → `str` |
| 230 | `0xE6` | [TCP] TCP_S2C_230 | CChat | `u8` → `str` |
| 231 | `0xE7` | [TCP] Room_PasswordChangeResult：房間密碼變更結果（u8 code，sub_4D3FD6；PwdChangedSuccess / PwdChangeFailed） | CPrepare | `u8` |
| 232 | `0xE8` | [TCP] Stage_Virt248：Stage 虛擬槽 +248 | C | `u32` → `u32` |
| 233 | `0xE9` | [TCP] TCP_S2C_233 | CChat | `str` → `u8` → `u8` |
| 234 | `0xEA` | [TCP] TCP_S2C_234 | CChat | `str` → `u32` |
| 235 | `0xEB` | [TCP] TCP_S2C_235 | C | `u32` → `u32` |
| 236 | `0xEC` | [TCP] TCP_S2C_236_NoPayload：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送 | C | （空負載，僅 u16 opcode） |
| 237 | `0xED` | [TCP] TCP_S2C_237 | C | `u16` → `u16` → `u16` → `u16` → `u16` |
| 238 | `0xEE` | [TCP] TCP_S2C_238 | CShopNew | `str` → `u32` → `raw[8]` → `u8` |
| 239 | `0xEF` | [TCP] TCP_S2C_239_NoPayload：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送 | CLobby | （空負載，僅 u16 opcode） |
| 240 | `0xF0` | [TCP] TCP_S2C_240 | CLobby, C | `u8` → `str` → `u8` → `u8` |
| 241 | `0xF1` | [TCP] TCP_S2C_241 | CLobby | `str` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` |
| 242 | `0xF2` | [TCP] TCP_S2C_242 | Dlg:484668 | `u8` |
| 243 | `0xF3` | [TCP] TCP_S2C_243 | Dlg:484668 | `u8` |
| 244 | `0xF4` | [TCP] TCP_S2C_244 | Dlg:484668 | `u8` |
| 245 | `0xF5` | [TCP] TCP_S2C_245 | Dlg:484668 | `u8` |
| 246 | `0xF6` | [TCP] MyPage_246：個人資訊窗廣播（sub_5E369D） | Dlg:5E3AC9 | `u8` |
| 248 | `0xF8` | [TCP] TCP_S2C_248 | C | `u8` → `u32` → `u32` `if not(f#1(u8)>=?)` → `raw` `if not(f#1(u8)>=?)` |
| 249 | `0xF9` | [TCP] TCP_S2C_249 | CChat, C | `str` → `u32` → `u32` |
| 250 | `0xFA` | [TCP] TCP_S2C_250 | C | `u8` → `u8` → `u8` → `str` `if not(f#3(u8)>=1)` |
| 251 | `0xFB` | [TCP] TCP_S2C_251 | C | `u8` → `str` → `str` → `u8` |
| 252 | `0xFC` | [TCP] TCP_S2C_252 | C | `u8` → `u8` → `str` → `str` → `u8` `if not(f#2(u8)!=0xC)` |
| 253 | `0xFD` | [TCP] TCP_S2C_253 | C | `u8` → `u8` → `str` |
| 254 | `0xFE` | [TCP] TCP_S2C_254 | C | `u8` |
| 255 | `0xFF` | [TCP] TCP_S2C_255 | CShopNew, C | `u8` |
| 256 | `0x100` | [TCP] TCP_S2C_256 | C | `u8` → `u32` → `u8` |
| 257 | `0x101` | [TCP] UserMarket_Dialog_257：拍賣中心對話框廣播 | Dlg:5C279C | `u8` |
| 258 | `0x102` | [TCP] TCP_S2C_258 | Dlg:5C279C | `u32` |
| 259 | `0x103` | [TCP] TCP_S2C_259 | Dlg:5C279C | `u32` → `u32` → `u32` |
| 260 | `0x104` | [TCP] Stage_Virt300：Stage 虛擬槽 +300（u8） | C | `u8` |
| 261 | `0x105` | [TCP] TCP_S2C_261_NoPayload：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送 | CChatting, CLobby, CPrepare, CUserMarket | （空負載，僅 u16 opcode） |
| 262 | `0x106` | [TCP] TCP_S2C_262 | CLobby, Dlg:549E03 | `u32` → `u8` → `u32` → `str` → `u16` → `u8` `if not(f#11(u16)!=0xF8)` → `u32` `if not(f#11(u16)!=… |
| 263 | `0x107` | [TCP] TCP_S2C_263 | CLobby | `u8` → `u32` |
| 264 | `0x108` | [TCP] TCP_S2C_264 | CChat | `u8` → `u8` → `str` → `u8` |
| 265 | `0x109` | [TCP] Challenge_265：伺服器挑戰（u32, str, u32 → 客戶端自動回 C→S 320） | C | `u32` → `str` → `u32` |
| 267 | `0x10B` | [TCP] TCP_S2C_267 | CChat | `u8` |
| 268 | `0x10C` | [TCP] Packet_268_CountedU32Triples：可變長度清單：u8 count，接著 count 個 {u32 a, u32 b, u32 c}。【已修正】原僅標註 sub_4B9E20，實測該函式以 sub_6974B0 讀 u8 count，再迴圈呼叫 sub_5832DB；後者以 sub_697580 讀 u32 定項數，每項再讀 3 個 u32（共 12 位元組），逐項餵給 sub_582E93。故此封包並非無負載。 | C | `u8 count`, `count x {u32 a, u32 b, u32 c}` |
| 269 | `0x10D` | [TCP] TCP_S2C_269 | C | `u8` |
| 270 | `0x10E` | [TCP] TCP_S2C_270 | CUserMarket | `u32` |
| 271 | `0x10F` | [TCP] TCP_S2C_271 | CUserMarket | `u32` |
| 272 | `0x110` | [TCP] TCP_S2C_272 | CUserMarket | `u16` → `u32` → `u32` → `str` → `u32` → `u16` |
| 273 | `0x111` | [TCP] TCP_S2C_273 | CUserMarket | `u16` → `u32` |
| 274 | `0x112` | [TCP] TCP_S2C_274 | CUserMarket | `u16` → `u32` |
| 275 | `0x113` | [TCP] TCP_S2C_275 | CUserMarket | `u16` |
| 276 | `0x114` | [TCP] TCP_S2C_276 | CUserMarket | `u16` → `u32` → `u32` |
| 277 | `0x115` | [TCP] TCP_S2C_277 | CUserMarket | `u16` → `u32` → `u32` → `raw[8]` |
| 278 | `0x116` | [TCP] UserMarket_ItemExpiredNotice：拍賣物品到期通知（CLobbyStage::sub_4C5863：str accountOrNick, u32, u32…；UMItemExpired1 / UMItemExpired2；CShopStageNew/CUserMarketStage::sub_539A17；注意 stringtable 下發是 S→C 200，非 278） | CLobby, CShopNew, CUserMarket | `str` → `u32` → `u32` |
| 279 | `0x117` | [TCP] TCP_S2C_279 | CLobby, CShopNew, CUserMarket | `str` → `u32` → `u32` → `u32` |
| 280 | `0x118` | [TCP] TCP_S2C_280 | CUserMarket | `u32` → `u32` |
| 281 | `0x119` | [TCP] Empty_Notify_281：空通知（無負載）。【已修正】原引用的 sub_4B8F3F 實為 C→S 332 的發送端：CSendPacket::possible_ctor_or_dtor_3(v1, 332) 建構 opcode 332，負載由 sub_4B8B1B 決定（依 sub_5CDBD9(flag) 回傳 163/1/36/22/13/4/0 之一）。該函式不是 S→C 281 的接收點，原歸屬有誤。 | C | （空負載，僅 u16 opcode） |
| 282 | `0x11A` | [TCP] TCP_S2C_282 | C | `u16` → `u32` |
| 283 | `0x11B` | [TCP] TCP_S2C_283 | C | `u16` → `u32` → `u32` |
| 284 | `0x11C` | [TCP] Challenge_284：伺服器挑戰（無負載 → 客戶端自動回 C→S 333） | C | （空負載，僅 u16 opcode） |
| 286 | `0x11E` | [TCP] TCP_S2C_286_NoPayload：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送 | CChat | （空負載，僅 u16 opcode） |
| 287 | `0x11F` | [TCP] TCP_S2C_287_NoPayload：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送 | CChat | （空負載，僅 u16 opcode） |
| 288 | `0x120` | [TCP] TCP_S2C_288_NoPayload：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送 | CChat | （空負載，僅 u16 opcode） |
| 289 | `0x121` | [TCP] Region32_Only_289：僅 Feat(32) 啟用（TW 關閉） | C | （空負載，僅 u16 opcode） |

### 9.2 S→C 逐封包欄位明細

#### S→C 0 (`0x00`)

- **協定／名稱**：`TCP` · **Stage_Virt180_Or_UDP0**
- **說明**：基底槽 +180 / UDP 遊戲同步 0【低信度】此為「虛擬槽」條目：op 0 在 S→C 主要由 UDP 遊戲同步使用，TCP 側是否真有 5 欄位負載未經證實；原 entry 0x69E5F0 經查為 std::map 查找（紅黑樹遍歷），非封包處理函式，已移除。
- **直接處理 Stage**：`CStage`
- **變體 1**（5 個讀取點；來源：C）：
  `u16` → `u16` → `u32` → `str` → `u8`
- **協定／名稱**：`UDP` · **GameUdp_MoveState0**
- **說明**：CGameStage UDP 0（sub_4ECF93，總長 8B 含 u16 op）：u8 srcCheck(localSlot^peerByte(slot)), raw[4] packedState(LE u32: slot|x<<4|y<<14|act<<24), u8 seq → sub_448A7C/sub_4449A5；CLoginStage 無此 op
- **直接處理 Stage**：`CGameStage`
- **人工審計線路版面（TW，`0x4ECF93`）**：
  ```text
  u8 srcCheck
  raw[4] packedState LE
  u8 seq
  ```
  - 備註：total inner UDP len incl op = 8; anti-replay drop if seq<=last && last-seq<10
- **變體 1**（0 個讀取點；來源：CGame）：
  （空負載，僅 u16 opcode）

#### S→C 1 (`0x01`)

- **協定／名稱**：`UDP` · **GameUdp_ActionSync1**
- **說明**：CGameStage UDP 1（總長 13B）：u8 srcSlot(==sender localSlot), u8 slot, u8 peerByte(slot), u8 act, u16 x, u16 y, u8 f28, u8 f32, u8 f36
- **直接處理 Stage**：`CGameStage`
- **人工審計線路版面（TW，`0x4ECF93`）**：
  ```text
  u8 srcSlot (==sender localSlot)
  u8 slot
  u8 peerByte(slot)
  u8 act
  u16 x
  u16 y
  u8 f28
  u8 f32
  u8 f36
  ```
  - 備註：total len = 13
- **變體 1**（0 個讀取點；來源：CGame）：
  （空負載，僅 u16 opcode）
- **協定／名稱**：`TCP` · **Sync_multisvr**
- **說明**：Stage B 資源同步：multisvr 伺服器群組清單（u8 hasUpdate + SmartStream，sub_5D7E8E）
- **直接處理 Stage**：`CStage`
- **人工審計線路版面（TW，`0x5D7E8E`）**：
  ```text
  u8 hasUpdate
  if hasUpdate!=0: smartstream(multisvr.ssd inner payload)
  ```
  - 備註：multisvr 伺服器群組清單。sub_5D7E8E：同樣 u8 hasUpdate + smartstream，並以 sub_6989C0 落檔 multisvr.ssd / multisvrn.ssd。
- **變體 1**（2 個讀取點；來源：C）：
  `u8` → `smartstream`

#### S→C 2 (`0x02`)

- **協定／名稱**：`UDP` · **GameUdp_TileSync2**
- **說明**：CGameStage UDP 2（總長 9B）：u8 srcSlot, u8 slotNibble, u8 attr, u16 x, u16 y → sub_457A5B；注意 CLoginStage UDP 2（sub_565CC6）為登入階段 UDP 檢查
- **直接處理 Stage**：`CGameStage`, `CLoginStage`
- **人工審計線路版面（TW，`0x4ECF93`）**：
  ```text
  u8 srcSlot (==sender localSlot)
  u8 slotNibble
  u8 attr
  u16 x
  u16 y
  ```
  - 備註：total len = 9; CGameStage only (CLoginStage UDP 2 is unrelated)
- **變體 1**（0 個讀取點；來源：CGame, CLogin）：
  （空負載，僅 u16 opcode）
- **協定／名稱**：`TCP` · **Sync_csysstr**
- **說明**：Stage B 資源同步：csysstr 系統字串表（u8 hasUpdate + SmartStream，sub_5D00B9）/ UDP 登入同步
- **直接處理 Stage**：`CStage`
- **人工審計線路版面（TW，`0x5D00B9`）**：
  ```text
  u8 hasUpdate
  if hasUpdate!=0: smartstream(csysstr.ssd inner payload)
  ```
  - 備註：csysstr 系統字串表。sub_5D00B9：sub_6974B0 讀 u8 hasUpdate，非 0 時 sub_697660 讀 smartstream。
- **變體 1**（2 個讀取點；來源：C）：
  `u8` → `smartstream`

#### S→C 3 (`0x03`)

- **協定／名稱**：`UDP` · **GameUdp_MoveStateEx3**
- **說明**：CGameStage UDP 3（總長 26B）：u8 srcCheck, raw[4] packedState, raw[16] extra(v3+48), u8 f64, u8 f68, u8 seq → sub_448D9A
- **直接處理 Stage**：`CGameStage`
- **人工審計線路版面（TW，`0x4ECF93`）**：
  ```text
  u8 srcCheck
  raw[4] packedState LE
  raw[16] extra
  u8 f64
  u8 f68
  u8 seq
  ```
  - 備註：total len = 26
- **變體 1**（0 個讀取點；來源：CGame）：
  （空負載，僅 u16 opcode）

#### S→C 4 (`0x04`)

- **協定／名稱**：`TCP` · **Login_Result**
- **說明**：登入結果（sub_566E08：0=成功+帳號槽資料+台版 Feat(9) 尾段, 1=帳密錯誤, 2=重複登入, 3=未知失敗, 4=鎖定；成功迴圈內 v18=UID（sub_5D92B6，C→S 6 回傳）、v23≠0（sub_5D9300，任一為 0 會清空登入態）、v24=暱稱）
- **直接處理 Stage**：`CLoginStage`
- **處理函式所屬類別**：`CGameStage`, `CLoginStage`
- **人工審計線路版面（TW，`0x566E08`）**：
  ```text
  u8 code
  if code==0: u16 loginKeyOrVer, u8 acctCount (== C2S 31 count)
  acctCount * {u32 v12, u32 ipLE(v14), u32 port(v16), u32 uid_v18, str accountId(v19), u8 v21, u32 v23 (!=0), str nick(v24), u32 v26, u8 v28, u16 v30, u8 v31, u8 v33, u8 v35, u32 v37, u16 v39}
  u8 g72, u8 g73, u8 g89, u8 g368, u16 g512, u8 g668
  Feat(9)=T (TW): u32 n, n * {u32 id, u16 group, u8 f13, str name, u8 f15}
  ```
  - 備註：v18 is the real UID (sub_5D92B6 -> C2S 6 / MTUDP sender_uid); v23 must be non-zero for every account or sub_5D941A clears the login state.
- **變體 1**（3 個讀取點；來源：CLogin）：
  `u8` → `u8` → `u8` `if not(f#2(u8)<=0)`
- **協定／名稱**：`UDP` · **GameUdp_MsgCache4**
- **說明**：CGameStage UDP 4（sub_57A288 → CGameMsgCache / sub_579EA0）：u8 senderSlot(==localSlot), u16 objId + vtbl+132 虛擬編解碼
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`, `CLoginStage`
- **人工審計線路版面（TW，`0x57A288/0x579EA0`）**：
  ```text
  u8 senderSlot (==localSlot)
  u16 objId
  vtbl+132 virtual payload
  ```
- **變體 1**（3 個讀取點；來源：CGame_UDP）：
  `u16` → `u8` `if not(f#1(u16)!=4)` → `u16` `if not(f#1(u16)!=4) && not(f#2(u8)!=[*u32(dword_929A7C)+64032])`
- **系統字串線索**：`ErrLoginConnectionForbiddenUntil`（這個帳號目前是鎖定狀態，%d月%d號後將會解除鎖定）；`ErrLoginConnectionForbidden`（此帳號無法連線）；`ErrLoginUnknown`（登入失敗）；`ErrLoginAlready`（帳號已在使用中，要中斷連線嗎？）；`ReqDisconn`（提出終止連線的要求，15秒後重新連線。）

#### S→C 5 (`0x05`)

- **協定／名稱**：`TCP` · **Login_CheckIdResult**
- **說明**：註冊檢查帳號可用性（0=可用, 1=已存在, 2=檢查中錯誤）
- **直接處理 Stage**：`CLoginStage`
- **處理函式所屬類別**：`CChatStage`, `CLoginStage`
- **變體 1**（1 個讀取點；來源：CLogin）：
  `u8`
- **協定／名稱**：`UDP` · **UDP_S2C_5**
- **說明**：UDP 下行（stage=CChatStage）
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`, `CLoginStage`
- **變體 1**（0 個讀取點；來源：CChat）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`ErrInCheckingId`（帳號確認中發生錯誤）；`ErrAlreadyId`（已有此帳號）；`ErrIdOk`（可以使用的帳號）

#### S→C 6 (`0x06`)

- **協定／名稱**：`TCP` · **Login_RegisterIdResult**
- **說明**：註冊帳號結果（0=成功, 1=已存在, 2=註冊失敗）
- **直接處理 Stage**：`CLoginStage`
- **處理函式所屬類別**：`CLoginStage`
- **變體 1**（1 個讀取點；來源：CLogin）：
  `u8` `if Region(2)=F`
- **系統字串線索**：`ErrInRegisteringId`（申請帳號時發生錯誤）；`ErrAlreadyId`（已有此帳號）

#### S→C 7 (`0x07`)

- **協定／名稱**：`TCP` · **Server_RedirectResult**
- **說明**：導向結果（CSelectServerStage::sub_56C0C8 / CLobbyStage::sub_4C55BA）：u8 code（0=ErrCannotConnect, 2=PremiumRecommend, 4=ErrVersionMisMatch, 5=ErrServerNotActive, 11=ErrCheckingServer，其餘=成功）；成功續讀 u8 world, u32 ch, u32 ipLE(inet_aton 原始位元組), u16 port
- **直接處理 Stage**：`CChattingStage`, `CCreditStage`, `CExchangeStage`, `CLobbyStage`, `CSelectServerStage`, `CSessionStage`
- **處理函式所屬類別**：`CChatStage`, `CChattingStage`, `CCreditStage`, `CLobbyStageGuild`, `CSelectServerStage`
- **人工審計線路版面（TW，`0x56C0C8`）**：
  ```text
  u8 code
  if code not in {0,2,4,5,11}: u8 world, u32 channel, u32 ipLE(inet_aton), u16 port
  ```
- **變體 1**（1 個讀取點；來源：CSession, CLobby, CChatting, CExchange, CSlot）：
  `u8`
- **系統字串線索**：`ServerDisconneted`（與伺服器的連線中斷）；`CantConnectChannel`（無法連線至選擇的頻道）；`ConnFailedOnWait`（暫時性的無法連到伺服器.）；`errError`（發生錯誤）；`ConnFailedOnInit`（初始化途中與伺服器連線失敗.）

#### S→C 9 (`0x09`)

- **協定／名稱**：`TCP` · **Channel_PingChallenge**
- **說明**：頻道/大廳挑戰心跳（u32 val，CStage::sub_4B8D42 → sub_5D06FA 回 C→S 8）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **人工審計線路版面（TW，`0x4B8D42`）**：
  ```text
  u32 challenge
  ```
  - 備註：u32 read by sub_697580 inside sub_4B8D42, which calls sub_5D06FA to send the C->S 8 response (u8 hasBlob, u32 len, raw[len]); see §139.123.
- **變體 1**（1 個讀取點；來源：C）：
  `u32`

#### S→C 10 (`0x0A`)

- **協定／名稱**：`TCP` · **Channel_ListPush**
- **說明**：主動下發頻道清單（CStage::sub_5D42CF：u8 hasUpdate；為 1 續讀 smartstream(channel2_%03d%s.ssd)，為 0 讀本地快取；隨後 sub_5D82C4）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **人工審計線路版面（TW，`0x5D42CF/0x5D3E91`）**：
  ```text
  u8 hasUpdate
  if hasUpdate==1: smartstream(channel2 LE payload)
  ```
- **變體 1**（1 個讀取點；來源：C）：
  `u8`

#### S→C 11 (`0x0B`)

- **協定／名稱**：`TCP` · **Login_WorldServerList**
- **說明**：世界/伺服器群組清單
- **直接處理 Stage**：`CLoginStage`, `CStage`
- **處理函式所屬類別**：`CLoginStage`, `CStage`
- **變體 1**（11 個讀取點；來源：CLogin）：
  `str` → `u16` → `u16` → `u16` → `u8` `if Feat(17)=T` → `str` `if Feat(17)=T && not(f#5(u8)!=1)` → `str` `if Feat(17)=T && not(f#5(u8)!=1)` → `u16` `if Feat(17)=T && not(f#5(u8)!=1)` → `u8` `if Feat(17)=T && not(f#5(u8)!=1)` → `u8` `if Feat(17)=T && not(f#5(u8)!=1)` → `str` `if Feat(17)=T && not(f#5(u8)!=1)`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 12 (`0x0C`)

- **協定／名稱**：`TCP` · **Channel_StatusList**
- **說明**：頻道模式/狀態陣列（CStage::sub_5D4139 / CSelectServerStage::sub_56AB92 → sub_5D4025：u16 count 須等於頻道數，count × u16 BE 取低 8 位元存入混淆欄位 +0xC014，由 sub_59DBD9 讀出。非「0=開放」！填 0 會使 sub_59DC29() 為假、破壞 8 人準備室 UI 並跳過 S→C 113 槽位迴圈。43..71=標準 8 人頻道(sub_59DC29，一般可進填 43)；44..70=房間詳細資訊只讀 3 槽(sub_59DC63)；50..65=需檢查段位限制(sub_56A20C → sub_56ADD6)；60/66/76=LB_Img 3；78=LB_Img 2；77、108、128 為特殊模式；CLoginStage 覆寫為註冊/提示）
- **直接處理 Stage**：`CLoginStage`, `CSelectServerStage`, `CStage`
- **處理函式所屬類別**：`CLoginStage`, `CSelectServerStage`, `CStage`
- **人工審計線路版面（TW，`0x5D4139/0x56AB92`）**：
  ```text
  u16 count (== channelCount)
  count * u16 mode (BE, low byte stored: 43 = normal 8-slot open)
  ```
  - 備註：NOT 0=open! Low byte feeds sub_59DBD9(); 43..71 enables sub_59DC29() (8-slot prepare UI + S2C 113 slot loop).
- **變體 1**（2 個讀取點；來源：C, CLogin）：
  `u16` → `u16` `if not(f#1(u16)!=?)`
- **變體 2**（2 個讀取點；來源：CSelectServer）：
  `u16` → `u16`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 13 (`0x0D`)

- **協定／名稱**：`TCP` · **Lobby_StageSwitch11**
- **說明**：CStage::sub_4BDBF5 op 13 → vtbl+192：CSelectServerStage::sub_56A9DA 在 *(this+5163)==2 時呼叫 CStage::sub_4B96B1（台版 Feat(22)=T 讀 u8 tabFlags → sub_5A5A92(j, v) → 切換 stage=11 CLobbyStage）；v=0 會清空 j[2009..2011]
- **直接處理 Stage**：`CStage`
- **人工審計線路版面（TW，`0x4B96B1/0x56A9DA`）**：
  ```text
  u8 tabFlags (TW Feat(22)=T)
  ```
  - 備註：vtbl+192 override in CSelectServerStage (sub_56A9DA) runs when *(this+5163)==2: reads u8 (TW), calls sub_5A5A92(j, v) [v=0 zeroes j[2009..2011]], then sub_5AAA5C(mgr, 11). Send AFTER S2C 16; S2C 16 alone does NOT switch stage.
- **變體 1**（1 個讀取點；來源：C）：
  `u8`

#### S→C 14 (`0x0E`)

- **協定／名稱**：`TCP` · **Stage_Virt200**
- **說明**：Stage 虛擬槽 +200
- **直接處理 Stage**：`CStage`
- **變體 1**（0 個讀取點；來源：C）：
  （空負載，僅 u16 opcode）

#### S→C 15 (`0x0F`)

- **協定／名稱**：`TCP` · **Stage_Common_15**
- **說明**：通用狀態封包 15
- **直接處理 Stage**：`CLobbyStage`, `CSelectServerStage`, `CStage`
- **處理函式所屬類別**：`CLobbyStageGuild`, `CSelectServerStage`, `CStage`
- **變體 1**（0 個讀取點；來源：CLobby, CSelectServer, C）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 16 (`0x10`)

- **協定／名稱**：`TCP` · **Lobby_EnterInfo**
- **說明**：頻道驗證(C→S 6)後大廳資訊（CStage::sub_4BB82A；只填資料並設 j[1998]=14 大廳策略，【不切 Stage】！須接 S→C 13 才切 stage 11）：u8 w1, u8 w2, u32 a, u32 b, u32 fxstockVer, u32 stringtableVer, u32 packagemapVer, str channelName, [Feat(23)=F 台版無], u32 slotCount(≤12) × {u8 pageSlot(0..11), u32 uid, str nick}（sub_5935DC：固定 12×28B 陣列，28*pageSlot 無邊界檢查，超過 12 筆或 pageSlot≥12 會越界寫入；僅列同 (world, channel) 在線名單）
- **直接處理 Stage**：`CGameStage`, `CStage`
- **處理函式所屬類別**：`CStage`
- **人工審計線路版面（TW，`0x4BB82A`）**：
  ```text
  u8 w1
  u8 w2
  u32 a
  u32 b
  u32 fxstockVer
  u32 stringtableVer
  u32 packagemapVer
  str channelName
  u32 slotCount (<=12)
  slotCount * {u8 pageSlot (0..11), u32 uid, str nick} (sub_5935DC)
  ```
  - 備註：TW Feat(23)=F: no 0x5B988A block. Sets lobby strategy j[1998]=14 (NOT stage 14 — CLobbyStage is stage 11, CShopStageNew is 14). Must be followed by S2C 13(u8) to enter stage 11 CLobbyStage. sub_5935DC allocates a FIXED 12x28B vector (sub_59331B(v2,12,...)) and writes 28*pageSlot with NO bounds check: count<=12 and pageSlot in 0..11 are memory-safety requirements; list same-(world,channel) occupants only.
- **變體 1**（7 個讀取點；來源：C）：
  `u8` → `u8` → `u32` → `u32` → `u32` → `u32` → `u32`

#### S→C 17 (`0x11`)

- **協定／名稱**：`TCP` · **Stage_Enter16**
- **說明**：切換至 stage 16（無負載）。【已修正】原引用 sub_4B96E5 有誤：該函式本體僅一行 return sub_5AAA5C(dword_929D6C, 16)，是呼叫端的 stage 切換動作，並非封包處理函式；真正的 S→C 17 接收點尚未定位。
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（0 個讀取點；來源：C）：
  （空負載，僅 u16 opcode）

#### S→C 18 (`0x12`)

- **協定／名稱**：`TCP` · **TCP_S2C_18**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（2 個讀取點；來源：C）：
  `u32` → `u32`

#### S→C 19 (`0x13`)

- **協定／名稱**：`TCP` · **Stage_Virt220**
- **說明**：Stage 虛擬槽 +220
- **直接處理 Stage**：`CStage`
- **變體 1**（0 個讀取點；來源：C）：
  （空負載，僅 u16 opcode）

#### S→C 20 (`0x14`)

- **協定／名稱**：`TCP` · **Ranking_TopN**
- **說明**：Top-10 排行榜（sub_4B9D2B：u8 n × {u32 score, u16 id}；僅 i<10 寫入 sub_49F113；隨 stage 10 C→S 40 以真實 profile EXP 排序下發；注意與 C→S 20 密語不同）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **人工審計線路版面（TW，`0x4B9D2B`）**：
  ```text
  u8 n (<=10 stored)
  n * {u32 score, u16 uidOrRank}
  ```
  - 備註：sub_4B9D2B loops i<n reading {u32,u16} but only stores i<10 via sub_49F113. Sent on stage-10 C2S 40 from real profiles sorted by (-exp, uid)[:10].
- **變體 1**（3 個讀取點；來源：C）：
  `u8` → `u32` → `u16`

#### S→C 21 (`0x15`)

- **協定／名稱**：`TCP` · **Chat_Broadcast**
- **說明**：聊天/系統廣播（sub_4B070C：str from；若 from 以 "//" 開頭再讀 str msg；u8 colorFlag≠0 為金黃公告）
- **直接處理 Stage**：`CChatStage`, `CExchangeStage`, `CGameStage`, `CSessionStage`, `CStage`
- **處理函式所屬類別**：`CChatStage`, `CGameStage`, `CStage`
- **人工審計線路版面（TW，`0x4B070C`）**：
  ```text
  str lineOrPrefix
  if lineOrPrefix startswith "//" and remaining>0: str message
  u8 goldColorFlag
  ```
  - 備註：Normal chat packs "nick : message" into the single first str.
- **變體 1**（2 個讀取點；來源：CGame）：
  `str` → `u8`
- **變體 2**（1 個讀取點；來源：CChat）：
  `str`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 22 (`0x16`)

- **協定／名稱**：`TCP` · **Stage_Virt212**
- **說明**：Stage 虛擬槽 +212
- **直接處理 Stage**：`CChatStage`, `CGameStage`, `CStage`
- **處理函式所屬類別**：`CGameStage`, `CSessionStage`
- **變體 1**（3 個讀取點；來源：CGame）：
  `u16` → `u16` → `u32`
- **變體 2**（2 個讀取點；來源：C, CChat）：
  `u8` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 23 (`0x17`)

- **協定／名稱**：`TCP` · **TCP_S2C_23**
- **直接處理 Stage**：`CChatStage`, `CGameStage`
- **處理函式所屬類別**：`CChatStage`, `CGameStage`
- **變體 1**（3 個讀取點；來源：CGame）：
  `u16` → `u16` → `u32`
- **變體 2**（1 個讀取點；來源：CChat）：
  `str`

#### S→C 24 (`0x18`)

- **協定／名稱**：`TCP` · **Chat_WhisperNotify**
- **說明**：密語通知/不在同頻道（u8 code, str nick，sub_4AE106；NotInSameChannel）
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **人工審計線路版面（TW，`0x4AE106`）**：
  ```text
  u8 code
  if code==0: str nick (NotInSameChannel)
  ```
- **變體 1**（2 個讀取點；來源：CChat）：
  `u8` → `str`
- **系統字串線索**：`NotInSameChannel`（ %s玩家所連線頻道不同，無法傳送密語

）

#### S→C 25 (`0x19`)

- **協定／名稱**：`TCP` · **Room_InviteNotify**
- **說明**：房間邀請/邀請房已解散通知（ReceiveInvite / RoomDestroyed / ReceiveInviteExchange）
- **直接處理 Stage**：`CChatStage`, `CLobbyStage`
- **處理函式所屬類別**：`CChatStage`, `CLobbyStageGuild`
- **變體 1**（6 個讀取點；來源：CLobby）：
  `u16` → `u32` → `str` → `u8` → `str` → `u8`
- **系統字串線索**：`ReceiveInvite`（ %s玩家邀請您到(%s)房間一起遊戲，您同意嗎？）；`RoomDestroyed`（房間已消失）；`ReceiveInviteExchange`（ %s??? ????? ???????. ??? ????）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 26 (`0x1A`)

- **協定／名稱**：`TCP` · **TCP_S2C_26**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（2 個讀取點；來源：CChat）：
  `str` → `u8`

#### S→C 27 (`0x1B`)

- **協定／名稱**：`TCP` · **Event_Notice**
- **說明**：活動公告（u8, str，sub_4AC9BE；eventGoldFlag / eventCoupon）
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（2 個讀取點；來源：CChat）：
  `u8` → `str`
- **系統字串線索**：`eventGoldFlag`（恭喜%s獲得了黃金旗幟，詳細活動說明可以到官網查詢。）；`eventCoupon`（）

#### S→C 28 (`0x1C`)

- **協定／名稱**：`TCP` · **TCP_S2C_28**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（1 個讀取點；來源：CChat）：
  `str`

#### S→C 29 (`0x1D`)

- **協定／名稱**：`TCP` · **TCP_S2C_29**
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CLobbyStageGuild`
- **變體 1**（4 個讀取點；來源：CLobby）：
  `str` → `str` → `u16` → `u16`

#### S→C 31 (`0x1F`)

- **協定／名稱**：`TCP` · **TCP_S2C_31**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（2 個讀取點；來源：CChat）：
  `u16` → `str`

#### S→C 32 (`0x20`)

- **協定／名稱**：`TCP` · **Stage_Virt224**
- **說明**：Stage 虛擬槽 +224
- **直接處理 Stage**：`CLobbyStage`, `CStage`
- **變體 1**（4 個讀取點；來源：CLobby）：
  `u8` → `u16` → `u8` → `str`
- **變體 2**（2 個讀取點；來源：C）：
  `u8` → `str`

#### S→C 33 (`0x21`)

- **協定／名稱**：`TCP` · **Stage_Virt216**
- **說明**：Stage 虛擬槽 +216
- **直接處理 Stage**：`CStage`
- **變體 1**（4 個讀取點；來源：C）：
  `u32` → `u16` → `u32` → `raw`

#### S→C 34 (`0x22`)

- **協定／名稱**：`TCP` · **Quest_Dialog_34**
- **說明**：任務/訊息對話框廣播（sub_46C2AD）
- **直接處理 Stage**：`CExchangeStage`
- **處理函式所屬類別**：`CExchangeStage`
- **變體 1**（1 個讀取點；來源：CExchange, Dlg:46C2AD）：
  `u8`
- **系統字串線索**：`NCFailed`（發生錯誤）；`NCStolenSSN`（）；`NCBlockByParentAuthen`（這是沒有父母許可的角色名稱。
請先經過父母的同意。）；`NCBlockByWarning`（這個角色名稱曾被警告，
必須等到警告解除後才能使用。）；`NCBlackByFail`（很抱歉！
因為已經使用了三次的錯誤帳號密碼登入，
為了保護您）

#### S→C 48 (`0x30`)

- **協定／名稱**：`TCP` · **ShopServer_Redirect**
- **說明**：商店伺服器導向（CStage::sub_4B9CED → sub_529E8D：u8 ok；若 ok 續讀 u8, u32, u32 ipLE, u16 port，失敗彈 CannotConnectToShopServer；非房間清單）
- **直接處理 Stage**：`CChattingStage`, `CLobbyStage`, `CPrepareStage`, `CSessionStage`
- **處理函式所屬類別**：`CChatStage`
- **人工審計線路版面（TW，`0x529E8D`）**：
  ```text
  u8 ok
  if ok==1: u8 f, u32 arg, u32 ipLE(inet_aton), u16 port
  ```
- **變體 1**（1 個讀取點；來源：CShop）：
  `u8`
- **變體 2**（5 個讀取點；來源：CShop）：
  `u8` → `u8` → `u32` → `u32` → `u16`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 49 (`0x31`)

- **協定／名稱**：`TCP` · **TCP_S2C_49**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（1 個讀取點；來源：CChat）：
  `str`

#### S→C 50 (`0x32`)

- **協定／名稱**：`TCP` · **Lobby_MapUnlockList**
- **說明**：大廳地圖/模式解鎖清單（CStage::sub_4A27CB：讀至封包結束，每筆 u32 id + 15×u8，對應 C→S 40 清空後重建）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **人工審計線路版面（TW，`0x4A27CB`）**：
  ```text
  until EOF: {u32 mapId, u8 flags[15]}
  ```
- **變體 1**（2 個讀取點；來源：C）：
  `u32` → `u8`

#### S→C 52 (`0x34`)

- **協定／名稱**：`TCP` · **SelectServer_Ping**
- **說明**：選伺服器 Ping 回覆（u32）
- **直接處理 Stage**：`CSelectServerStage`
- **變體 1**（2 個讀取點；來源：CSelectServer）：
  `u32` → `u32`

#### S→C 53 (`0x35`)

- **協定／名稱**：`TCP` · **Sync_filterstr**
- **說明**：Stage B 資源同步：filterstr 禁語過濾表（u8 hasUpdate + SmartStream，sub_5C8BE3）
- **直接處理 Stage**：`CStage`
- **人工審計線路版面（TW，`0x5C8BE3`）**：
  ```text
  u8 hasUpdate
  if hasUpdate!=0: smartstream(filterstr.ssd inner payload)
  ```
  - 備註：filterstr 禁語過濾表。sub_5C8BE3：u8 hasUpdate + smartstream，交 sub_5C89D7 解析。
- **變體 1**（2 個讀取點；來源：C）：
  `u8` → `smartstream`

#### S→C 55 (`0x37`)

- **協定／名稱**：`TCP` · **TCP_S2C_55_NoPayload**
- **說明**：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送
- **直接處理 Stage**：`CStage`
- **變體 1**（0 個讀取點；來源：C）：
  （空負載，僅 u16 opcode）

#### S→C 57 (`0x39`)

- **協定／名稱**：`TCP` · **TCP_S2C_57**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（14 個讀取點；來源：CChat）：
  `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32`

#### S→C 58 (`0x3A`)

- **協定／名稱**：`TCP` · **TCP_S2C_58**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（4 個讀取點；來源：CChat）：
  `u32` → `u32` → `str` → `str`

#### S→C 59 (`0x3B`)

- **協定／名稱**：`TCP` · **Login_Extra_59**
- **說明**：登入階段額外資訊（u8, str）
- **直接處理 Stage**：`CLoginStage`
- **處理函式所屬類別**：`CLoginStage`
- **變體 1**（2 個讀取點；來源：CLogin）：
  `u8` → `str`

#### S→C 60 (`0x3C`)

- **協定／名稱**：`TCP` · **Login_Extra_60**
- **說明**：登入階段額外資訊（u32, str）
- **直接處理 Stage**：`CLoginStage`, `CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（3 個讀取點；來源：C, CLogin）：
  `u32` → `u32` → `str`

#### S→C 61 (`0x3D`)

- **協定／名稱**：`TCP` · **Login_Extra_61**
- **說明**：登入階段通知（無負載）
- **直接處理 Stage**：`CLoginStage`
- **處理函式所屬類別**：`CLoginStage`
- **變體 1**（0 個讀取點；來源：CLogin）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`NCFailed`（發生錯誤）；`NCPWNotMatch`（密碼錯誤）；`NCNotExistUser`（不存在的帳號）；`ShowPasswd`（）

#### S→C 63 (`0x3F`)

- **協定／名稱**：`TCP` · **TCP_S2C_63**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（10 個讀取點；來源：C）：
  `u16` → `u32` → `u8` → `str` → `u32` → `u32` → `u32` → `str` → `u16` → `u8`

#### S→C 64 (`0x40`)

- **協定／名稱**：`TCP` · **TCP_S2C_64_NoPayload**
- **說明**：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（0 個讀取點；來源：C）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 65 (`0x41`)

- **協定／名稱**：`TCP` · **TCP_S2C_65**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（3 個讀取點；來源：C）：
  `u32` → `str` → `u16`

#### S→C 66 (`0x42`)

- **協定／名稱**：`TCP` · **TCP_S2C_66**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（5 個讀取點；來源：C）：
  `u16` → `u8` → `str` → `u8` → `u8`

#### S→C 67 (`0x43`)

- **協定／名稱**：`TCP` · **TCP_S2C_67_NoPayload**
- **說明**：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CChatStage`, `CLobbyStageGuild`
- **變體 1**（0 個讀取點；來源：CLobby）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 69 (`0x45`)

- **協定／名稱**：`TCP` · **TCP_S2C_69**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（4 個讀取點；來源：C）：
  `u16` → `u8` → `str` → `u8`

#### S→C 70 (`0x46`)

- **協定／名稱**：`TCP` · **PUserInfoResult**
- **說明**：玩家個人資訊查詢結果（CPacket 模板，~130 欄位）
- **變體 1**（52 個讀取點；來源：TemplatePacket）：

  | # | 型別 | 目的結構體成員 | PC | 條件 |
  |---:|---|---|---|---|
  | 1 | `u32` | `this+0x24` | `0x4368CC` | `—` |
  | 2 | `u32` | `this+0x1c` | `0x4368E2` | `—` |
  | 3 | `u8` | `this+0x20` | `0x4368F5` | `—` |
  | 4 | `str` | `this+0x44` | `0x436900` | `—` |
  | 5 | `u8` | `this+0x8c` | `0x43690F` | `—` |
  | 6 | `str` | `this+0x1ac` | `0x43691D` | `—` |
  | 7 | `str` | `this+0x194` | `0x43692B` | `—` |
  | 8 | `u8` | `this+0x190` | `0x43693A` | `—` |
  | 9 | `u32` | `this+0x90` | `0x436962` | `Region(4)=F` |
  | 10 | `u32` | `this+0x94` | `0x436971` | `Region(4)=F` |
  | 11 | `u32` | `this+0x98` | `0x436980` | `Region(4)=F` |
  | 12 | `u32` | `this+0xa4` | `0x43698F` | `Region(4)=F` |
  | 13 | `u32` | `this+0xa8` | `0x43699E` | `Region(4)=F` |
  | 14 | `u8` | `this+0x155` | `0x4369AD` | `Region(4)=F` |
  | 15 | `u32` | `this+0x158` | `0x4369BC` | `Region(4)=F` |
  | 16 | `str` | `this+0x15c` | `0x4369CA` | `Region(4)=F` |
  | 17 | `u16` | `this+0x174` | `0x4369DA` | `Region(4)=F` |
  | 18 | `str` | `this+0x178` | `0x4369E8` | `Region(4)=F` |
  | 19 | `u32` | `this+0xb4` | `0x4369F7` | `Region(4)=F` |
  | 20 | `u8` | `this+0xb8` | `0x436A06` | `Region(4)=F` |
  | 21 | `u32` | `this+0xbc` | `0x436A15` | `Region(4)=F` |
  | 22 | `u32` | `this+0xc0` | `0x436A24` | `Region(4)=F` |
  | 23 | `u32` | `this+0xc4` | `0x436A33` | `Region(4)=F` |
  | 24 | `u32` | `this+0xc8` | `0x436A42` | `Region(4)=F` |
  | 25 | `u32` | `this+0xcc` | `0x436A51` | `Region(4)=F` |
  | 26 | `u32` | `this+0xd0` | `0x436A60` | `Region(4)=F` |
  | 27 | `u32` | `this+0xd4` | `0x436A6F` | `Region(4)=F` |
  | 28 | `u32` | `this+0x10c` | `0x436A8F` | `Region(4)=F && Feat(9)=T` |
  | 29 | `u8` | `?` | `0x436AA0` | `Region(4)=F && Feat(9)=T` |
  | 30 | `u32` | `this+0x10c` | `0x436AA9` | `Region(4)=F && Feat(9)=T` |
  | 31 | `u32` | `?` | `0x436A8F` | `Region(4)=F && Feat(9)=T` |
  | 33 | `u32` | `?` | `0x436AA9` | `Region(4)=F && Feat(9)=T` |
  | 37 | `u32` | `this+0x9c` | `0x436AC3` | `Region(4)=F && Feat(9)=T` |
  | 38 | `u32` | `this+0xa0` | `0x436AD2` | `Region(4)=F && Feat(9)=T` |
  | 39 | `str` | `this+0x1c4` | `0x436AE0` | `Region(4)=F && Feat(9)=T` |
  | 40 | `u16` | `this+0x1dc` | `0x436AF0` | `Region(4)=F && Feat(9)=T` |
  | 41 | `str` | `this+0x2c` | `0x436AFB` | `Region(4)=F && Feat(9)=T` |
  | 42 | `str` | `this+0x5c` | `0x436B06` | `Region(4)=F && Feat(9)=T` |
  | 43 | `str` | `this+0x74` | `0x436B11` | `Region(4)=F && Feat(9)=T` |
  | 44 | `u32` | `this+0xac` | `0x436B20` | `Region(4)=F && Feat(9)=T` |
  | 86 | `u32` | `this+0xb0` | `0x436B2F` | `Region(4)=F && Feat(9)=T` |
  | 87 | `u32` | `this+0x14c` | `0x436B3E` | `Region(4)=F && Feat(9)=T` |
  | 88 | `u32` | `this+0x150` | `0x436B4D` | `Region(4)=F && Feat(9)=T` |
  | 89 | `u8` | `this+0x154` | `0x436B5C` | `Region(4)=F && Feat(9)=T` |
  | 90 | `u32` | `this+0x1e0` | `0x436B6B` | `Region(4)=F && Feat(9)=T` |
  | 91 | `u32` | `this+0x28` | `0x436BB8` | `Region(4)=F && Feat(9)=T` |
  | 92 | `u32` | `this+0x1f4` | `0x436BC7` | `Region(4)=F && Feat(9)=T` |
  | 93 | `u8` | `this+0x1f8` | `0x436BD6` | `Region(4)=F && Feat(9)=T` |
  | 94 | `str` | `this+0x1fc` | `0x436BE4` | `Region(4)=F && Feat(9)=T` |
  | 95 | `u32` | `this+0x214` | `0x436BF3` | `Region(4)=F && Feat(9)=T` |
  | 96 | `str` | `this+0x218` | `0x436C01` | `Region(4)=F && Feat(9)=T` |
  | 97 | `str` | `this+0x230` | `0x436C0F` | `Region(4)=F && Feat(9)=T` |


#### S→C 71 (`0x47`)

- **協定／名稱**：`TCP` · **User_WhereIsResult**
- **說明**：玩家位置查詢結果（sub_4ACB63：u8 found；若 found!=0 續讀 str nick, u8 state, u32, str, i16 where, str）。【已修正】state 實際為 switch(v5) 的 case 1 / 10 / 11，非先前記載的 1..6：case 1 → "LoggedToLoginServer2"；case 11 → "LoggedToBnBShopServer2"；case 10 且 where==-1 → "UsingChannelWaitRoom"（在頻道等待室大廳）；case 10 且 where==-2 → "UsingGameNow"。where（i16，sub_697510）為 -1 表等待室大廳，其他值配合 state 10 表房間號。
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **人工審計線路版面（TW，`0x4ACB63`）**：
  ```text
  u8 found
  if found!=0: str nick, u8 state{1,10,11}, u32 f, str s1, i16 where, str s2
  ```
- **變體 1**（1 個讀取點；來源：CChat）：
  `u8`
- **系統字串線索**：`LoggedToLoginServer2`（）；`LoggedToBnBShopServer2`（）；`UsingChannelWaitRoom`（目前位於頻道等待室）；`UsingGameNow`（%s玩家與[%s]連線中

）；`Exchange`（??）

#### S→C 72 (`0x48`)

- **協定／名稱**：`TCP` · **TCP_S2C_72_NoPayload**
- **說明**：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送
- **直接處理 Stage**：`CChatStage`
- **變體 1**（0 個讀取點；來源：CChat）：
  （空負載，僅 u16 opcode）

#### S→C 73 (`0x49`)

- **協定／名稱**：`TCP` · **TCP_S2C_73_NoPayload**
- **說明**：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送
- **直接處理 Stage**：`CChatStage`
- **變體 1**（0 個讀取點；來源：CChat）：
  （空負載，僅 u16 opcode）

#### S→C 75 (`0x4B`)

- **協定／名稱**：`TCP` · **Channel_HashRequest**
- **說明**：要求客戶端回報本地 channel2 版本（CStage::sub_4B94A6：sub_5D9F0B 讀取玩家/會話資訊後自動送 C→S 9(u32 localHash)）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（3 個讀取點；來源：C）：
  `u32` → `u32` → `str`

#### S→C 76 (`0x4C`)

- **協定／名稱**：`TCP` · **Channel_ListReply**
- **說明**：C→S 9 的回應（CStage::sub_4B945F：u32 hashEcho 必須等於 sub_5D3C81() 收包當下值（+48140 僅在 sub_5D3BFC 重算，S→C 10 寫檔不改它，故應原樣 echo C→S 9 的值），相符才呼叫 sub_5D42CF 讀 u8 hasUpdate [+ smartstream] 並 sub_5D82C4）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **人工審計線路版面（TW，`0x4B945F`）**：
  ```text
  u32 hashEcho (== client local channel2 Adler32 at RX time)
  if match: u8 hasUpdate, [if hasUpdate==1: smartstream(channel2 LE payload)]
  ```
- **變體 1**（2 個讀取點；來源：C）：
  `u32` → `u8` `if not(f#1(u32)!=?)`

#### S→C 77 (`0x4D`)

- **協定／名稱**：`TCP` · **TCP_S2C_77**
- **直接處理 Stage**：`CChatStage`, `CStage`
- **處理函式所屬類別**：`CChatStage`, `CStage`
- **變體 1**（2 個讀取點；來源：CChat）：
  `u8` → `str`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 78 (`0x4E`)

- **協定／名稱**：`TCP` · **Lobby_UserList**
- **說明**：頻道在線玩家名單（sub_5935DC：u32 count(≤12) × {u8 pageSlot(0..11), u32 uid, str nick}；回應 C→S 80 自 startUserIdx 起最多 12 人及 C→S 78 離房回大廳；與 S→C 16 尾段共用格式；固定 12×28B 陣列，count>12 或 pageSlot≥12 會越界寫入；僅同 (world, channel)）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **人工審計線路版面（TW，`0x5935DC`）**：
  ```text
  u32 count (<=12)
  count * {u8 pageSlot (0..11), u32 uid, str nick}
  ```
  - 備註：Channel user list page (reply to C2S 80 / C2S 78); identical to the tail of S2C 16. Fixed 12x28B vector with unchecked 28*pageSlot write: never exceed 12 entries or pageSlot 0..11. Same (world, channel) only.
- **變體 1**（4 個讀取點；來源：C）：
  `u32` → `u8` → `u32` → `str`

#### S→C 79 (`0x4F`)

- **協定／名稱**：`TCP` · **Room_CreateResult**
- **說明**：建立房間結果（CLobbyStage::sub_4C3F09：u8 code；0=成功→CNormalLobbyStrategy::sub_4CCE53 讀 u16 roomNo（非 chief_slot！索引 180B 房間表）, u32 roomId, u8 mode, u8 f2002, u8 f2014 並切 stage=12；93+102+104 須延後至下一批發送；1..8 錯誤無額外負載：SameRoomExist/NoEmptySlot/CantCreateRoom/NoAuthority/InvalidGradeCreate/InvalidLucciCreate/DontHaveTMItemCreate）
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CChatStage`, `CLobbyStageGuild`
- **人工審計線路版面（TW，`0x4C3F09/0x4CCE53`）**：
  ```text
  u8 code
  if code==0: u16 roomNo (180B room-table index, NOT chief slot), u32 roomId, u8 mode, u8 f2002, u8 f2014
  ```
  - 備註：Switches client to stage 12 (CPrepareStage); 93+102+104 MUST be sent in a later TCP batch.
- **變體 1**（1 個讀取點；來源：CLobby）：
  `u8`
- **系統字串線索**：`SameRoomExist`（已存在的房間名稱，請使用其他名稱）；`NoEmptySlot`（房間不足，無法建立遊戲房間，請稍後再試）；`CantCreateRoom`（無法建立房間，請稍後再試）；`NoAuthority`（沒有開設房間的權限）；`InvalidGradeCreate`（因您身上的LUCCI不足 因此無法開啟房間參加遊戲）

#### S→C 80 (`0x50`)

- **協定／名稱**：`TCP` · **Room_JoinResult**
- **說明**：加入房間結果（CLobbyStage::sub_4C77C2：u8 code；0=成功→切 stage=12，無額外負載，93+102+104 須延後至下一批；1=WrongPassword, 2=CantJoinRoom(已滿/已開局/跨頻道房間或頻道額滿), 其他=InvalidGrade / InvalidLucci 等；op67 快速進房失敗亦回 S→C 80，不可誤用 roomId 回退匹配同房號的他頻道房間）
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CChatStage`, `CLobbyStageGuild`
- **人工審計線路版面（TW，`0x4C77C2`）**：
  ```text
  u8 code (0 = enter stage 12; 1 = WrongPassword; 2 = CantJoinRoom [full/started/cross-channel or channel full])
  ```
  - 備註：Used by C2S 76 and C2S 67 quick-join failures too. Explicit roomId from another channel MUST fail with code=2 (never fall back to same room_no in local channel). On 0, existing room members need immediate 102/104(+85 mask 0x80); new member needs 93+102+104 deferred to next batch.
- **變體 1**（1 個讀取點；來源：CLobby）：
  `u8`
- **系統字串線索**：`WrongPassword`（密碼錯誤，

無法進入房間）；`CantJoinRoom`（無法進入房間）；`InvalidGrade`（因您身上的LUCCI不足 因此無法開啟房間參加遊戲）；`InvalidLucci`（）；`InvalidGachapon`（）

#### S→C 81 (`0x51`)

- **協定／名稱**：`TCP` · **Room_EnterCheckResult**
- **說明**：進房裝備/等級檢查結果（u8 code；0 成功切 stage=12；DontHaveTMItemJoin / InvalidGachapon / InvalidLucci / InvalidGrade）。【RE】handler 為 sub_4C4635，開頭即 `sub_6974B0(*(a2+116))` 讀單一 u8 錯誤碼（sub_6974B0 為 u8 讀取器，回傳 char），非 0 時依碼帶出對應 CSystemString。錯誤碼名稱序列 InvalidGrade/InvalidLucci/InvalidGachapon/DontHaveTMItemJoin 已於 CA.exe 二進位中以連續字串表形式確認。模擬器目前不送出此封包（無 TM 道具/轉蛋等前置條件）。
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CChatStage`, `CLobbyStageGuild`
- **變體 1**（1 個讀取點；來源：CLobby）：
  `u8`
- **系統字串線索**：`DontHaveTMItemJoin`（因為您身上沒有「指定道具」因此無法加入房間進行遊戲。）；`InvalidGachapon`（）；`InvalidLucci`（）；`InvalidGrade`（因您身上的LUCCI不足 因此無法開啟房間參加遊戲）；`CantFindEmptyRoom`（沒有空房間，請稍後再試）

#### S→C 82 (`0x52`)

- **協定／名稱**：`TCP` · **Lobby_RoomUpsert**
- **說明**：大廳房間目錄新增/完整更新（CLobbyStage::sub_4C1E57 → sub_4C1B1B：u16 roomNo, u32 roomId, str title, u8 hasPassword, u8 f20, u8 started, u16 mapId, u8 mode, u8 f2002, u8 curPlayers, u32 mapGroup, u8 fTail；僅 stage 11 處理，stage 10 會丟棄！C→S 64 分頁每頁 50 房 [start, start+50)，僅同 (world, channel)）
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CChatStage`
- **人工審計線路版面（TW，`0x4C1E57/0x4C1B1B`）**：
  ```text
  u16 roomNo
  u32 roomId
  str title
  u8 hasPassword
  u8 f20
  u8 started
  u16 mapId
  u8 mode
  u8 f2002
  u8 curPlayers
  u32 mapGroup
  u8 fTail
  ```
  - 備註：CLobbyStage (stage 11) room directory upsert; dropped if received in stage 10.
- **變體 1**（11 個讀取點；來源：CLobby）：
  `u16` → `u32` → `str` → `u8` → `u8` → `u8` → `u16` → `u8` → `u8` → `u8` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 83 (`0x53`)

- **協定／名稱**：`TCP` · **Room_DetailInfoResult**
- **說明**：房間詳細資訊彈窗（CLobbyStage::sub_4C3DEB → CNormalLobbyStrategy::sub_4CD139：u8 ok，0=NotValidRoomInfo；1 → N×{u8 present [+ u8 slot, str nick, u16, u8, u8]} + u32，其中 N = sub_59DC63() ? 3 : 8，即頻道模式 44..70 為 3 槽，其餘（如 43/71）為 8 槽）
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CChatStage`, `CLobbyStageGuild`
- **人工審計線路版面（TW，`0x4C3DEB/0x4CD139`）**：
  ```text
  u8 ok
  if ok==1: N * {u8 present, [if present!=0: u8 slot, str nick, u16 level, u8 team, u8 char]}, u32 roomInfo  (N = 3 if channelMode in 44..70 else 8)
  ```
- **變體 1**（1 個讀取點；來源：CLobby）：
  `u8`
- **系統字串線索**：`NotValidRoomInfo`（無效的房間，無法確認房間資料）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### S→C 84 (`0x54`)

- **協定／名稱**：`TCP` · **TCP_S2C_84**
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（8 個讀取點；來源：CLobby）：
  `u16` → `u32` → `str` → `u8` → `u8` → `u8` → `u8` → `u8`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 85 (`0x55`)

- **協定／名稱**：`TCP` · **Lobby_RoomMaskedUpdate**
- **說明**：大廳房間遮罩更新（CLobbyStage::sub_4C3ED0 → sub_4C32E4：u16 roomNo, u32 roomId, u8 mask；嚴格依 01(started:u8)→02(mapId:u16,mapGroup:u32)→04(mode:u8)→08(f2002:u8)→20(hasPwd:u8)→10(title:str)→40(f39:u8)→80(title:str,hasPwd:u8,curPlayers:u8,zero:u8) 順序讀取）
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CChatStage`
- **人工審計線路版面（TW，`0x4C3ED0/0x4C32E4`）**：
  ```text
  u16 roomNo
  u32 roomId
  u8 mask
  if mask&0x01: u8 started
  if mask&0x02: u16 mapId, u32 mapGroup
  if mask&0x04: u8 mode
  if mask&0x08: u8 f2002
  if mask&0x20: u8 hasPassword
  if mask&0x10: str title
  if mask&0x40: u8 f39
  if mask&0x80: str title, u8 hasPassword, u8 curPlayers, u8 zero
  ```
  - 備註：Wire order is FIXED as 01, 02, 04, 08, 20, 10, 40, 80 (note 0x20 BEFORE 0x10!).
- **變體 1**（2 個讀取點；來源：CLobby）：
  `u16` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 86 (`0x56`)

- **協定／名稱**：`TCP` · **Lobby_RoomRemove**
- **說明**：大廳房間移除（sub_4C2722 → sub_4C20E9：u16 roomNo, u32 roomId；roomId 相符才清空目錄 inUse 旗標；注意與 C→S 86 準備室按鈕不同）
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CChatStage`, `CLobbyStageGuild`
- **人工審計線路版面（TW，`0x4C2722/0x4C20E9`）**：
  ```text
  u16 roomNo
  u32 roomId
  ```
- **變體 1**（2 個讀取點；來源：CLobby）：
  `u16` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 87 (`0x57`)

- **協定／名稱**：`TCP` · **TCP_S2C_87**
- **直接處理 Stage**：`CLobbyStage`, `CPrepareStageGuild`
- **處理函式所屬類別**：`CChatStage`, `CPrepareStageGuild`
- **變體 1**（4 個讀取點；來源：CPrepareGuild）：
  `u32` → `u32` → `u32` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 88 (`0x58`)

- **協定／名稱**：`TCP` · **Room_SetTeamColorResult**
- **說明**：準備室換隊/服裝色的結果（sub_4C4B28，CLobbyStage；C→S 88 的回應）：u8 code，0=無事，1=成功，2/3/4/6/7 為失敗原因（對應字串 NoEmptySlot / DontHaveTMItemCreate / CantCreateRoom 等，走 sub_5CFDA3 彈窗）。整支沒有第二次 reader，故負載恰為 1 byte。
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CChatStage`, `CLobbyStageGuild`
- **人工審計線路版面（TW，`0x4C4B28`）**：
  ```text
  u8 code
  ```
  - 備註：CLobbyStage::sub_4C4B28 只呼叫一次 sub_6974B0，其後全為 code 分支。
- **變體 1**（1 個讀取點；來源：CLobby）：
  `u8`
- **系統字串線索**：`DontHaveTMItemCreate`（因為您身上沒有「指定道具」因此無法進行遊戲。）；`CantCreateRoom`（無法建立房間，請稍後再試）；`NoEmptySlot`（房間不足，無法建立遊戲房間，請稍後再試）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 89 (`0x59`)

- **協定／名稱**：`TCP` · **TCP_S2C_89**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（2 個讀取點；來源：C）：
  `u8` → `u32`

#### S→C 93 (`0x5D`)

- **協定／名稱**：`TCP` · **Room_InfoChanged**
- **說明**：準備室房名/密碼/模式變更（CPrepareStage::sub_4DA6E0 → sub_4D6BC2：str title, str pwd, u8 mode, u8 f2002；RoomInfoChanged）
- **直接處理 Stage**：`CPrepareStage`
- **處理函式所屬類別**：`CPrepareStage`, `CSessionStage`
- **人工審計線路版面（TW，`0x4D6BC2`）**：
  ```text
  str title
  str password
  u8 mode
  u8 f2002
  ```
- **變體 1**（2 個讀取點；來源：CPrepare）：
  `str` → `str`
- **系統字串線索**：`RoomInfoChanged`（已更改遊戲房間設定）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 99 (`0x63`)

- **協定／名稱**：`TCP` · **TCP_S2C_99**
- **直接處理 Stage**：`CShopStageNew`, `CStage`, `CUserMarketStage`
- **處理函式所屬類別**：`CShopStageNew`, `CStage`, `CUserMarketStage`
- **變體 1**（1 個讀取點；來源：C, CShopNew, CUserMarket）：
  `u16`

#### S→C 102 (`0x66`)

- **協定／名稱**：`TCP` · **Session_SlotFullState**
- **說明**：槽位成員完整狀態（CSlotStage::sub_4B89E4 = CSetPlayerOnPreparePacket；CChatStage 覆寫為好友名單 Buddy_List；CLobbyStage 覆寫 vtbl+328）
- **直接處理 Stage**：`CChattingStage`, `CExchangeStage`, `CSessionStage`
- **處理函式所屬類別**：`CChatStage`
- **人工審計線路版面（TW，`0x4376E4/0x437337/0x437484/0x4A42E8`）**：
  ```text
  u8 slot
  u32 uid
  u8 f16
  u8 f20
  u8 f36
  u8 fUnused
  if f16!=0: u8 f32
  raw[3] slotBits
  CUser(sub_4A42E8): str nick, u8 grade, u8 f48, u32 f60, u16 f84, u32 f96, u32 f120, u32 f108, u32 f72, u8 f144, u16, u16 f192, u16 f204, u16 f216
  u32 f43F7
  u8 f40
  Feat(15)=T (TW): str guildOrBuddy, u32 f252
  CSlotAccessoryPacket: u8 n1, [if n1>0: u8, n1*{u8,u16}], u8 n2, [if n2>0: u8, n2*{u32,u32,u32}], u8, u8, u8, u32, u8 n3, [if n3>0: n3*{u32,u32,u32}]
  ```
- **變體 1**（31 個讀取點；來源：CChatting, CExchange, CSlot）：
  `u8` → `u32` → `u8` → `u8` → `u8` → `u8` → `u8` `if not(f#3(u8)==0)` → `raw[3]` `if not(f#3(u8)==0)` → `str` `if not(f#3(u8)==0)` → `u8` `if not(f#3(u8)==0)` → `u8` `if not(f#3(u8)==0)` → `u32` `if not(f#3(u8)==0)` → `u16` `if not(f#3(u8)==0)` → `u32` `if not(f#3(u8)==0)` → `u32` `if not(f#3(u8)==0)` → `u32` `if not(f#3(u8)==0)` → `u32` `if not(f#3(u8)==0)` → `u8` `if not(f#3(u8)==0)` → `u16` `if not(f#3(u8)==0)` → `u16` `if not(f#3(u8)==0)` → `u16` `if not(f#3(u8)==0)` → `u16` `if not(f#3(u8)==0)` → `u32` `if not(f#3(u8)==0)` → `u8` `if not(f#3(u8)==0)` → `str` `if not(f#3(u8)==0) && Feat(15)=T` → `u32` `if not(f#3(u8)==0) && Feat(15)=T` → `u8` → `u8` → `u8` `if not(f#40(u8)<=0)` → `u16` `if not(f#40(u8)<=0)` → `u8` `if not(f#40(u8)<=0)`
- **變體 2**（14 個讀取點；來源：CSession）：
  `u8` → `u32` → `u8` → `u8` → `u8` → `u8` → `u8` `if not(f#3(u8)==0)` → `raw[3]` `if not(f#3(u8)==0)` → `u32` `if not(f#3(u8)==0)` → `u8` `if not(f#3(u8)==0)` → `str` `if not(f#3(u8)==0) && Feat(15)=T` → `u32` `if not(f#3(u8)==0) && Feat(15)=T` → `str` `if not(f#3(u8)==0)` → `u8` `if not(f#3(u8)==0)`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 103 (`0x67`)

- **協定／名稱**：`TCP` · **Session_MemberDelta**
- **說明**：成員進出/更新（CPrepareStage::sub_4D4154 ← CSessionStage::sub_4B789B 讀 i8 slot(<0 離開), u32 uid, u8 banFlag，再讀 u16, u8 slot|0x80；CChatStage 覆寫為好友狀態更新 Buddy_Update）
- **直接處理 Stage**：`CChattingStage`, `CExchangeStage`, `CSessionStage`, `CShopStageNew`
- **處理函式所屬類別**：`CChatStage`, `CShopStageNew`
- **人工審計線路版面（TW，`0x4D4154/0x4B789B`）**：
  ```text
  i8 slot (<0 = leave)
  u32 uid
  u8 banFlag
  u16 f
  u8 slotFlags (bit7 set)
  ```
- **變體 1**（3 個讀取點；來源：CSession, CSlot）：
  `u8` → `u32` → `u8`
- **變體 2**（2 個讀取點；來源：CShopNew）：
  `u8` → `u32`
- **變體 3**（5 個讀取點；來源：CPrepare）：
  `u8` → `u32` → `u8` → `u16` → `u8`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 104 (`0x68`)

- **協定／名稱**：`TCP` · **Room_MemberFlags**
- **說明**：準備室槽位旗標（CPrepareStage::sub_4D9D08：i8 slot, raw[3] bitfield(ready/team/char/color), u8 chief）
- **直接處理 Stage**：`CChattingStage`, `CExchangeStage`, `CGameStage`, `CPrepareStage`, `CPrepareStagePractice`
- **處理函式所屬類別**：`CChatStage`, `CGameStage`, `CSessionStage`
- **人工審計線路版面（TW，`0x4D9D08`）**：
  ```text
  i8 slot
  raw[3] slotBits
  u8 chief
  ```
- **變體 1**（3 個讀取點；來源：CPrepare）：
  `u8` → `raw[3]` → `u8`
- **變體 2**（2 個讀取點；來源：CChatting, CExchange, CGame）：
  `u8` → `raw[3]`
- **變體 3**（2 個讀取點；來源：CPreparePractice）：
  `u8` → `raw[3]` `if not(f#1(u8)>=[stage_this+7928])`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 105 (`0x69`)

- **協定／名稱**：`TCP` · **Room_TeamColorResult**
- **說明**：回覆 C→S 88（CPrepareStage::sub_4D4434：u8 (slot<<4)|color, u8 chief, u8 (slot2<<4)|color2，高 4 位元 15=無第二槽）
- **直接處理 Stage**：`CChattingStage`, `CExchangeStage`, `CPrepareStage`, `CPrepareStagePractice`
- **處理函式所屬類別**：`CChatStage`, `CChattingStage`, `CExchangeStage`, `CPrepareStage`, `CSessionStage`
- **人工審計線路版面（TW，`0x4D4434`）**：
  ```text
  u8 (slot<<4)|color
  u8 chief
  u8 (slot2<<4)|color2 (hi=15 none)
  ```
- **變體 1**（3 個讀取點；來源：CPrepare, CPreparePractice）：
  `u8` → `u8` → `u8`
- **變體 2**（1 個讀取點；來源：CChatting, CExchange）：
  `u8`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 106 (`0x6A`)

- **協定／名稱**：`TCP` · **Room_SlotCharResult**
- **說明**：回覆 C→S 89（CPrepareStage::sub_4D35DA：u8 slot, u8 charOrTeam, u8 extra）
- **直接處理 Stage**：`CChattingStage`, `CExchangeStage`, `CPrepareStage`, `CPrepareStagePractice`
- **處理函式所屬類別**：`CChatStage`, `CSessionStage`
- **人工審計線路版面（TW，`0x4D35DA`）**：
  ```text
  u8 slot
  u8 charId (resolved valid row 0..10)
  u8 extra (0)
  ```
- **變體 1**（3 個讀取點；來源：CPrepare, CPreparePractice）：
  `u8` → `u8` → `u8`
- **變體 2**（2 個讀取點；來源：CChatting, CExchange）：
  `u8` → `u8`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 107 (`0x6B`)

- **協定／名稱**：`TCP` · **Room_ReadyResult**
- **說明**：回覆 C→S 90（CPrepareStage::sub_4D2888：u8 (slot<<4)|ready，清除等待態 2）
- **直接處理 Stage**：`CChattingStage`, `CPrepareStage`, `CPrepareStagePractice`
- **處理函式所屬類別**：`CChatStage`, `CChattingStage`, `CSessionStage`
- **人工審計線路版面（TW，`0x4D2888`）**：
  ```text
  u8 (slot<<4)|ready
  ```
- **變體 1**（2 個讀取點；來源：CPreparePractice）：
  `u8` → `u16`
- **變體 2**（1 個讀取點；來源：CChatting, CPrepare）：
  `u8`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 108 (`0x6C`)

- **協定／名稱**：`TCP` · **TCP_S2C_108**
- **直接處理 Stage**：`CChattingStage`, `CPrepareStage`, `CPrepareStagePractice`
- **處理函式所屬類別**：`CChatStage`, `CPrepareStagePractice`, `CSessionStage`
- **變體 1**（2 個讀取點；來源：CPreparePractice）：
  `u8` → `u16`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 109 (`0x6D`)

- **協定／名稱**：`TCP` · **Room_MapInfo**
- **說明**：準備室目前地圖/地圖群組（CPrepareStage::sub_4D27E4：u16 mapId, u32 mapGroup；更新 j+96 / i_4 並依等待態恢復房長按鈕）
- **直接處理 Stage**：`CChattingStage`, `CPrepareStage`
- **處理函式所屬類別**：`CChatStage`, `CChattingStage`, `CPrepareStage`, `CSessionStage`
- **人工審計線路版面（TW，`0x4D27E4`）**：
  ```text
  u16 mapId
  u32 mapGroup
  ```
- **變體 1**（2 個讀取點；來源：CChatting, CPrepare）：
  `u16` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 110 (`0x6E`)

- **協定／名稱**：`TCP` · **Room_BanVotePrompt**
- **說明**：彈出強制退場投票（u32, str，sub_4D54B1；BanAgree）
- **直接處理 Stage**：`CChattingStage`, `CPrepareStage`
- **處理函式所屬類別**：`CChatStage`, `CChattingStage`, `CPrepareStage`, `CSessionStage`
- **變體 1**（2 個讀取點；來源：CChatting, CPrepare）：
  `u32` → `str`
- **系統字串線索**：`BanAgree`（室長建議強制踢出 %s玩家，您同意嗎？）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### S→C 111 (`0x6F`)

- **協定／名稱**：`TCP` · **Room_BanVoteResult**
- **說明**：強制退場投票結果（u8 code，sub_4DCA51；SendBanMsg / ProcessBanMsg / BanUser / CannotBan / BanReflect）
- **直接處理 Stage**：`CChattingStage`, `CPrepareStage`
- **處理函式所屬類別**：`CChatStage`, `CChattingStage`, `CPrepareStage`, `CSessionStage`
- **變體 1**（1 個讀取點；來源：CChatting, CPrepare）：
  `u8`
- **系統字串線索**：`SendBanMsg`（已寄送強制踢出的申請訊息給予其他玩家，

請等待表決結果
）；`ProcessBanMsg`（正在處理其他強制踢出的要求，請稍候到投票結束

）；`BanUser`（因過半數同意，所以強制踢出 %s玩家

）；`CannotBan`（同意人數未過半，不強制踢出%s玩家

）；`BanReflect`（依照反制踢除卷反制驅逐功能，踢出%s玩家

）

#### S→C 112 (`0x70`)

- **協定／名稱**：`TCP` · **Room_GameStartFail**
- **說明**：開局請求(C→S 93；非房長按開始亦回 code=2)結果（CPrepareStage::sub_4D9F26：若等待態==3 先清為 0；u8 code：0=通過並保持按鈕停用；失敗→sub_4D47D5 彈出對應原因並重新啟用按鈕：1=CantDecideMap(無有效地圖), 2=AllMustReady(非房長或有人未 Ready), 3=SmallPlayerNo(人數不足), 4=SmallMapPlayer(地圖人數上限不足), 5=SmallTeamNo(全員同隊/單隊), 6=TeamDoesntMatch(隊伍分配不符地圖隊數), 7=PremiumOnly；地圖 header raw[2]==1 為 FFA，effective_team(slot)=slot，隊制圖則取隊色 &0x1F）
- **直接處理 Stage**：`CPrepareStage`
- **處理函式所屬類別**：`CPrepareStage`, `CSessionStage`
- **人工審計線路版面（TW，`0x4D9F26`）**：
  ```text
  u8 code (0=accept/disable start btn; fail -> dialog sub_4D47D5: 1=CantDecideMap, 2=AllMustReady [also non-chief], 3=SmallPlayerNo, 4=SmallMapPlayer, 5=SmallTeamNo [single team], 6=TeamDoesntMatch, 7=PremiumOnly)
  ```
  - 備註：Team checks use effective_team(slot): FFA maps (.i16 header raw[2]==1) treat each slot as its own team; team maps use member team/color. Non-chief C2S 93 replies code=2.
- **變體 1**（1 個讀取點；來源：CPrepare）：
  `u8`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 113 (`0x71`)

- **協定／名稱**：`TCP` · **Game_LoadMap**
- **說明**：準備室→遊戲載入地圖（CPrepareStage::sub_4D9F8A：若 sub_59DC29()（頻道模式 43..71）先讀 8 槽 {u8 empty；!=0 僅 raw[3]；==0 讀 u32 uid + CUser(sub_4A42E8) + raw[3] + u8 + [Feat15: str,u32] + CSlotAccessoryPacket}；接著讀 u32 itemSeed(j[1746]，CItemBoxOwner LCG 種子 sub_58605B/585B7F 預分配破箱道具), u16 mapId, str mapName（須為 sub_4E7DCE(dword_96EB1C, mapId) 前綴：Fx.idx 中 Map/ 條目去掉 "Map/"，如 mapId=298 → "Village00"，否則彈 InvalidMapReturnToLobby 回 stage 11）, u32 mapGroup(sub_4DD5CF()==1 → j[2040]), u8 f2002(::j[2002] 房間模式旗標，來自建房 op75，==14 才允許 act=15 復活幣；非 .i16 w[2]), u8 f2041, u8 n, n×{u8 slot, u8 spawnIdx(f561=sub_4D1F8F→sub_4F5263 索引 map+128+8*spawnIdx 出生點，4 出生點圖槽位 4..7 必須 slot%nspawn < nspawn), u8 charId(f489=sub_4D1F55，索引 BomberAttr 408*charId), u8 team(f525=sub_4D1F72→CGOBomber+92，決定 sub_4F3D22 同隊救人 vs 敵隊戳破), u8 discarded, u32 val(>=0 才對玩家呼叫 sub_4A43EF)}；隨後檢查 sub_4D2A35(k)=1 對 k=0..7 全成立（佔用槽 charId!=-1、空槽 charId==-1），再讀 u8 hasEsfn [+ smartstream(esfn.ssd → sub_5CA65A)]，成功切 stage 13 CGameStage）
- **直接處理 Stage**：`CPrepareStage`
- **處理函式所屬類別**：`CPrepareStage`, `CSessionStage`
- **人工審計線路版面（TW，`0x4D9F8A`）**：
  ```text
  if sub_59DC29() [channelMode 43..71]: 8 * {u8 empty; if empty!=0: raw[3] slotBits; else: u32 uid, CUser(sub_4A42E8: str nick,u8,u8,u32,u16,u32,u32,u32,u32,u8,u16,u16,u16,u16), raw[3] slotBits, u8 f40, [Feat15=T: str,u32], CSlotAccessoryPacket(0x437484)}
  u32 itemSeed (j[1746]; CItemBoxOwner LCG seed for deterministic pre-assigned box drops)
  u16 mapId
  str mapName (prefix of Fx.idx Map/<name> without "Map/", e.g. mapId=298 -> "Village00")
  u32 mapGroup (sub_4DD5CF()==1 -> j[2040])
  u8 f2002
  u8 f2041
  u8 spawnCount
  spawnCount * {u8 slot, u8 spawnIdx (f561 -> map+128+8*spawnIdx, MUST be < nspawn), u8 charId (f489, !=-1 iff occupied; BomberAttr row 0..10), u8 team (f525 -> CGOBomber+92), u8 discarded, u32 val (use -1 on empty slots to skip sub_4A43EF)}
  [gate: sub_4D2A35(k)==1 for all k=0..7]
  u8 hasEsfn
  if hasEsfn!=0: smartstream(esfn.ssd)
  ```
  - 備註：Prepare(stage 12) -> Game(stage 13) map load. Empty all-accessory CSlotAccessoryPacket = 7 zero bytes. Send spawnCount=8: occupied -> (slot, slot % nspawn, member.char_id, member.team, 0, 0); empty -> (slot, 0xFF, 0xFF, 0xFF, 0, 0xFFFFFFFF). Maps like Village00 have nspawn=4 for 8 slots: spawnIdx MUST be slot % nspawn (<4) or sub_4F5263 reads map+128+8*idx OOB; charId indexes dword_929A78+408*charId; team sets CGOBomber+92 used by sub_4F3D22 teammate-rescue vs enemy-pop. f2002 -> ::j[2002] (==14 enables C2S 113 act=15 RescueCoin). itemSeed seeds MSVC LCG ((214013*s+2531011)>>16)&0x7FFF: server builds 32,768-entry 0xFF type table from Attr/ItemAttr weights + .i16 overrides (poolCount<125) and row-major pre-assigns (instId,typeId) to boxes/spots (server/bnb_sim.py).
- **變體 1**（3 個讀取點；來源：CPrepare）：
  `u32` → `u16` → `str`
- **系統字串線索**：`InvalidMapReturnToLobby`（不正確的地圖。回到等候室。）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 114 (`0x72`)

- **協定／名稱**：`TCP` · **Room_NoticeString**
- **說明**：準備室提示字串（sub_4D56AA：str，超過 22 bytes 截斷至 21，寫入 j+99）
- **直接處理 Stage**：`CChattingStage`, `CExchangeStage`, `CPrepareStage`
- **處理函式所屬類別**：`CChatStage`, `CChattingStage`, `CExchangeStage`, `CPrepareStage`, `CSessionStage`
- **人工審計線路版面（TW，`0x4D56AA`）**：
  ```text
  str notice (truncated to 21 bytes if >22)
  ```
- **變體 1**（1 個讀取點；來源：CChatting, CPrepare, CExchange）：
  `str`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 115 (`0x73`)

- **協定／名稱**：`TCP` · **Room_SlotExtraState**
- **說明**：準備室槽位額外狀態（sub_4D2190：u8 slot, u8, u8, u8, u16, u8）
- **直接處理 Stage**：`CChattingStage`, `CExchangeStage`, `CGameStage`, `CPrepareStage`
- **處理函式所屬類別**：`CChatStage`, `CChattingStage`, `CExchangeStage`, `CGameStage`, `CPrepareStage`, `CSessionStage`
- **人工審計線路版面（TW，`0x4D2190`）**：
  ```text
  u8 slot
  u8 f1
  u8 f2
  u8 f3
  u16 f4
  u8 f5
  ```
- **變體 1**（9 個讀取點；來源：CGame）：
  `u8` → `u8` → `u8` → `u8` → `u16` → `u8` `if not(f#1(u8)>u7)` → `u16` → `u16` → `u32`
- **變體 2**（6 個讀取點；來源：CPrepare）：
  `u8` → `u8` → `u8` → `u8` → `u16` → `u8`
- **變體 3**（5 個讀取點；來源：CChatting, CExchange）：
  `u8` → `u8` → `u8` → `u8` → `u16`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 116 (`0x74`)

- **協定／名稱**：`TCP` · **Room_ChiefAbuseWarning**
- **說明**：濫用房主權限警告（u8, u16；BanChiefWarning / BanChiefOddSlotWarning / BanChiefNoPlay）
- **直接處理 Stage**：`CChattingStage`, `CExchangeStage`, `CPrepareStage`, `CShopStageNew`
- **處理函式所屬類別**：`CChatStage`, `CChattingStage`, `CExchangeStage`, `CPrepareStage`, `CSessionStage`, `CShopStageNew`
- **變體 1**（1 個讀取點；來源：CChatting, CPrepare, CShopNew, CExchange）：
  `u8`
- **系統字串線索**：`BanChiefWarning`（室長長時間沒有開始遊戲，會在%d秒後自動退出房間。）；`BanChiefOddSlotWarning`（如果室長沒有開啟雙數的遊戲人數，在%d秒後會自動退出遊戲。）；`BanChiefNoPlay`（長時間沒有參與遊戲，將會自動退出此房間，請到其它房間開始遊戲）；`BanChiefOddSlot`（因房間內長時間遊戲人數為單數，將會自動退出此房間，請到其它房）；`BanChiefNotStart`（長時間沒有開始遊戲，將會自動退出此房間，請到其它房間開始遊戲）

#### S→C 117 (`0x75`)

- **協定／名稱**：`TCP` · **Room_KickNoChief**
- **說明**：無房主導致離開房間（無負載；兩個 stage 各有自己的 handler，兩者都不讀任何封包欄位，都只用 sub_5CFDA3 彈出字串 BanCauseNoChief）：CChattingStage 的 n117==117 → sub_4B3B1F，CPrepareStage 的 sub_4DCF07 在 n124==117 時呼叫 sub_4D620D（call 位址 0x4DD034）。
- **直接處理 Stage**：`CChattingStage`, `CPrepareStage`
- **處理函式所屬類別**：`CChatStage`, `CChattingStage`, `CPrepareStage`, `CSessionStage`
- **人工審計線路版面（TW，`0x4B3B1F/0x4D620D`）**：
  ```text
  (empty payload)
  ```
  - 備註：兩個 stage 各有自己的 handler：CChattingStage 的 n117==117 → sub_4B3B1F；CPrepareStage 的 sub_4DCF07 在 n124==117 時呼叫 sub_4D620D（call 位址 0x4DD034）。兩者都不讀任何封包欄位，都只用 sub_5CFDA3 彈出字串 BanCauseNoChief。
- **變體 1**（0 個讀取點；來源：CChatting, CPrepare）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`BanCauseNoChief`（擁有房間卡的房主退出了）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### S→C 118 (`0x76`)

- **協定／名稱**：`TCP` · **Ladder_MatchWait**
- **說明**：天梯配對等待（無負載）。【已修正】原以 sub_4D62E7 作為 handler 不正確：該函式不讀取任何封包欄位（無 sub_6974B0/697510/697580/698270），而是收到後執行的本地 UI 反應——設定狀態 *(this+1988)=7 並顯示畫面字串 "LadderWait"。字串本身佐證了語意，但真正的 S→C 118 接收點尚未定位。
- **直接處理 Stage**：`CPrepareStage`
- **處理函式所屬類別**：`CPrepareStage`, `CSessionStage`
- **變體 1**（0 個讀取點；來源：CPrepare）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`LadderWait`（正在搜尋對手中）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 119 (`0x77`)

- **協定／名稱**：`TCP` · **Ladder_MatchCancel**
- **說明**：天梯配對取消（無負載）。【已修正】原以 sub_4D639F 作為 handler 不正確：該函式不讀取任何封包欄位（無 sub_6974B0/697510/697580/698270），而是收到後執行的本地 UI 反應——設定狀態 *(this+1988)=7 並顯示畫面字串 "LadderCancel"。字串本身佐證了語意，但真正的 S→C 119 接收點尚未定位。
- **直接處理 Stage**：`CPrepareStage`
- **處理函式所屬類別**：`CPrepareStage`, `CSessionStage`
- **變體 1**（0 個讀取點；來源：CPrepare）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`LadderCancel`（沒有找到適合的對手）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 120 (`0x78`)

- **協定／名稱**：`TCP` · **Event_BonusRates**
- **說明**：活動倍率通知（u8，sub_4AA868；eventExpUp / eventNiceLucciUp / ImperialLoseBonus / ImperialUpgradeRoom）
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（1 個讀取點；來源：CChat）：
  `u8`
- **系統字串線索**：`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）；`eventNiceLucciUp`（因打敗了使用購物商場道具的玩家，所以贈送Lucci%d。）；`eventNiceExpUp`（因打敗了使用購物商場道具的玩家，所以贈送%d經驗值。）；`eventNiceWinUp`（因打敗了使用購物商場道具的玩家，所以獲勝時會在戰績中慶祝二連）；`ImperialLoseBonus`（%s多多加油唷! 會送給你%dLUCCI當作戰敗慰勞金
）

#### S→C 121 (`0x79`)

- **協定／名稱**：`TCP` · **TCP_S2C_121**
- **直接處理 Stage**：`CChattingStage`
- **處理函式所屬類別**：`CChatStage`, `CChattingStage`
- **變體 1**（5 個讀取點；來源：CChatting）：
  `u8` → `u16` → `u32` → `u32` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 122 (`0x7A`)

- **協定／名稱**：`TCP` · **TCP_S2C_122**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（3 個讀取點；來源：C）：
  `u8` → `u32` → `str`

#### S→C 123 (`0x7B`)

- **協定／名稱**：`TCP` · **TCP_S2C_123**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（3 個讀取點；來源：C）：
  `u8` → `u8` → `u8`

#### S→C 124 (`0x7C`)

- **協定／名稱**：`TCP` · **Room_StartCheckFail**
- **說明**：開局檢查失敗（u8 code，sub_4D645F；InvalidTMItem / InvalidGachapon / InvalidLucci / InvalidGrade）
- **直接處理 Stage**：`CPrepareStage`
- **處理函式所屬類別**：`CPrepareStage`, `CSessionStage`
- **變體 1**（1 個讀取點；來源：CPrepare）：
  `u8`
- **系統字串線索**：`InvalidTMItem`（因您沒有比賽用道具，所以無法加入房間！）；`InvalidGachapon`（）；`InvalidLucci`（）；`InvalidGrade`（因您身上的LUCCI不足 因此無法開啟房間參加遊戲）；`NoSearchResult`（查詢結果不存在）

#### S→C 125 (`0x7D`)

- **協定／名稱**：`TCP` · **Game_EnableRelayToPeer**
- **說明**：開啟對指定槽位的伺服器 UDP 中繼（僅 CGameStage::sub_4F672F case 125：u8 peerSlot → sub_5ECBF0(time, peerSlot)；relayIp!=0 時設 CUDPPeer+76=1，之後 sub_5EC374 改送 [u32BE myUid][u32BE peerUid][raw inner] 至中繼端點）
- **直接處理 Stage**：`CGameStage`
- **人工審計線路版面（TW，`0x4F672F:125/0x5ECBF0`）**：
  ```text
  u8 peerSlot
  ```
  - 備註：CGameStage ONLY (dropped in stages 10/11/12). Calls sub_5ECBF0(time, peerSlot): if relayIp!=0, sets CUDPPeer+76=1 so sub_5EC374 sends [u32BE myUid][u32BE peerUid][raw inner] to (relayIp, relayPort).
- **變體 1**（1 個讀取點；來源：CGame）：
  `u8`

#### S→C 126 (`0x7E`)

- **協定／名稱**：`TCP` · **TCP_S2C_126**
- **直接處理 Stage**：`CExchangeStage`
- **處理函式所屬類別**：`CExchangeStage`, `CSessionStage`
- **變體 1**（1 個讀取點；來源：CExchange）：
  `u8`
- **系統字串線索**：`SelectItemToExchange`（ ???? ??? ???? ????? ??? ?? ??）；`ExchangeStageTip2`（）；`ExchangeStageTip3`（）；`ExchangeStageTip4`（）；`ExchangeStageTip5`（）

#### S→C 127 (`0x7F`)

- **協定／名稱**：`TCP` · **TCP_S2C_127**
- **直接處理 Stage**：`CExchangeStage`
- **處理函式所屬類別**：`CExchangeStage`, `CSessionStage`
- **變體 1**（1 個讀取點；來源：CExchange）：
  `u8`
- **系統字串線索**：`ExUnlocked`（ %s??? ???? ?????.

）；`ExUnlockPlzInvite`（ ???? ??? ???????. ??? ???? ??）；`ExUnlockWait`（ ???? ??? ???????. ???? ???? ?）；`ExConfirm`（%s玩家確認了要交換的道具）；`ExWaitToConfirm`（ ???? ??? ???? ??? ??? ???????）

#### S→C 128 (`0x80`)

- **協定／名稱**：`TCP` · **TCP_S2C_128**
- **直接處理 Stage**：`CExchangeStage`
- **處理函式所屬類別**：`CExchangeStage`, `CSessionStage`
- **變體 1**（5 個讀取點；來源：CExchange）：
  `u8` → `u32` → `u8` → `u32` `if not(f#3(u8)>?)` → `raw` `if not(f#3(u8)>?)`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 129 (`0x81`)

- **協定／名稱**：`TCP` · **TCP_S2C_129**
- **直接處理 Stage**：`CExchangeStage`
- **處理函式所屬類別**：`CExchangeStage`, `CSessionStage`
- **變體 1**（9 個讀取點；來源：CExchange）：
  `u8` → `u8` → `u8` `if not(f#1(u8)<=0)` → `u16` `if not(f#1(u8)<=0)` → `u8` `if not(f#1(u8)<=0)` → `u8` `if not(f#1(u8)<=0)` → `u32` `if not(f#1(u8)<=0) && not(f#9(u8)<=0)` → `u32` `if not(f#1(u8)<=0) && not(f#9(u8)<=0)` → `u32` `if not(f#1(u8)<=0) && not(f#9(u8)<=0)`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 130 (`0x82`)

- **協定／名稱**：`TCP` · **TCP_S2C_130**
- **直接處理 Stage**：`CExchangeStage`
- **處理函式所屬類別**：`CExchangeStage`
- **變體 1**（1 個讀取點；來源：CExchange）：
  `u8`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）

#### S→C 133 (`0x85`)

- **協定／名稱**：`TCP` · **TCP_S2C_133**
- **直接處理 Stage**：`CSessionStage`
- **處理函式所屬類別**：`CSessionStage`
- **變體 1**（2 個讀取點；來源：CSession, CSlot）：
  `u8` → `u8`

#### S→C 134 (`0x86`)

- **協定／名稱**：`TCP` · **TCP_S2C_134**
- **直接處理 Stage**：`CSessionStage`
- **變體 1**（1 個讀取點；來源：CSession, CSlot）：
  `u8`

#### S→C 135 (`0x87`)

- **協定／名稱**：`TCP` · **Game_RoundStart**
- **說明**：回合開始與 UDP 中繼/Peer 表（CGameStage::sub_4F2065：u32 clockSeed(CGameClock+20 @ map+209188，非掉寶種子), u32 localSlot, u32 timer1Sec, u32 timer2Sec, u32 f16188, u8 flag, u32 relayIpLE(經 htonl 後為 in_addr，同 S→C 7 位元組序), u16 relayPort, u8 udpMode, 固定 10×{u8 present [+ 3×{u32 ipNet(直接傳 sub_693B50，不再 htonl，即網路位元組序 u32), u16 port}]}；生成 CGOStartGlyph START 動畫、重設 UDP 序號表為 255）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4F2065`）**：
  ```text
  u32 clockSeed (CGameClock+20 @ map+209188; NOT the drop seed)
  u32 localSlot
  u32 timer1Sec (*1000)
  u32 timer2Sec (*1000)
  u32 f16188
  u8 flag (!=0 -> 30 ticks)
  u32 relayIpLE (htonl before sub_693B50, same byte order as S2C 7)
  u16 relayPort
  u8 udpMode
  10 * {u8 present, [if present!=0: 3 * {u32 ipNet (network-order u32, NO htonl), u16 port}]}
  ```
  - 備註：Spawns CGOStartGlyph, sets localSlot (this+64032), resets per-slot UDP seq to 255. Include server ip:udpPort in candidate addrs so sub_5EC595 accepts relayed datagrams. arg0 clockSeed initializes CGameClock (map+209188+20), independent of itemSeed in S2C 113.
- **變體 1**（6 個讀取點；來源：CGame）：
  `u32` → `u32` → `u32` → `u32` → `u32` → `u8`

#### S→C 136 (`0x88`)

- **協定／名稱**：`TCP` · **Game_PlayerLoadDone**
- **說明**：標記槽位完成載入（sub_4EA206：u8 slot → this[16024+slot]=1）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EA206`）**：
  ```text
  u8 slot
  ```
- **變體 1**（1 個讀取點；來源：CGame）：
  `u8`

#### S→C 137 (`0x89`)

- **協定／名稱**：`TCP` · **Game_BombBatchUpdate**
- **說明**：水球批次引爆/屬性更新（sub_4EC8CB：u8 n, n×{u16 bombKey(sub_4E0EC2 比對 bomb+112), u8 kind, [if kind==0: u32 val]}；kind==1 立即引爆 sub_442387(bomb,-1)，kind==0 走 sub_4E6AB4 破磚/連鎖）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EC8CB`）**：
  ```text
  u8 count
  count * {u16 bombKey, u8 kind, [if kind==0: u32 val]}
  ```
  - 備註：sub_4E0EC2 looks up bomb+112 == bombKey across all 10 owners x 114 slots. kind==1 detonates immediately (sub_442387(bomb,-1)); kind==0 runs sub_4E6AB4(map,bomb,val). Client sub_4E6AB4 expands ALL chained bombs against ONE blocker snapshot (visited=1 flame chains bombs & burns items, visited=2 stops ray on wall/box), breaks boxes after the wave (sub_5868BD) and locally spawns their pre-assigned drops: do NOT also send 142/151/181 for normal blast box-breaks. Batch up to 255 entries per S2C 137.
- **變體 1**（4 個讀取點；來源：CGame）：
  `u8` → `u16` → `u8` → `u32`

#### S→C 138 (`0x8A`)

- **協定／名稱**：`TCP` · **Game_BombPlaceAck**
- **說明**：權威水球放置/綁定回應（sub_4EC331：u8 kind(0..7=玩家槽位,8=CBombOwner,9=NotBomber,>10 回報 C→S 148 code=1), u32 bombId, u32 t0, u32 t1(vtbl+64 目前為 no-op), u8 row(≤12), u8 col(≤14), u8 bombType, u8 flags(low4=power,b7,b6=使用Bomb/Bomb貼圖,b5=後接3×u8), [if b5: u8 row2,u8 col2,u8 moveVal], u16 bombKey(v13[1]), u16 extra10(v13[10]), u8 sub(v13[11]), [if sub==1|2: u8 subVal] → 22B + 3B(b5) + 1B(sub)；自己收到 isLocal==0 時把預測水球綁上 bombKey）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EC331`）**：
  ```text
  u8 kind (0..7=player slot, 8=CBombOwner, 9=NotBomber; >10 -> C2S 148 code=1)
  u32 bombId (v13[0])
  u32 t0
  u32 t1 (vtbl+64 no-op)
  u8 row (v13[2], <=12)
  u8 col (v13[3], <=14)
  u8 bombType (v13[7])
  u8 flags (low4=power v13[4], b7=v13[5], b6=v13[6] Bomb/Bomb sprite, b5=kick/throw)
  if flags&0x20: u8 row2, u8 col2, u8 moveVal
  u16 bombKey (v13[1], -1 in local prediction until assigned)
  u16 extra10 (v13[10] initial anim)
  u8 sub (v13[11])
  if sub==1: u8 subVal1 (v13[12])
  if sub==2: u8 subVal2 (v13[13])
  ```
  - 備註：Base 22B + 3B if flags&0x20 + 1B if sub in {1,2}. Places bomb at pixel (x=40*col, y=40*row+39). For sender (isLocal==0) binds predicted bombId to bombKey.
- **變體 1**（15 個讀取點；來源：CGame）：
  `u8` → `u32` → `u32` → `u32` → `u8` → `u8` → `u8` → `u8` → `u8` → `u8` → `u8` → `u16` → `u16` → `u8` → `u8`

#### S→C 139 (`0x8B`)

- **協定／名稱**：`TCP` · **Game_BombKickThrow**
- **說明**：踢球/丟球權威同步（sub_4EC6AE：u8 slot|(act<<4), u16 bombKey, u8 row, u8 col → 5B；act 0..3 為踢球方向 sub_4425CF 並播放踢球動作，act>=4 為丟球/拳套 sub_442542(...,act-4)）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EC6AE`）**：
  ```text
  u8 slotAct (low4=kicker slot, hi4=act: 0..3 kick dir sub_4425CF, >=4 throw/punch sub_442542(act-4))
  u16 bombKey
  u8 row (kick START cell)
  u8 col (kick START cell)
  ```
  - 備註：dir 0=Left,1=Up,2=Right,3=Down (sub_4425CF); act>=4 is punch/throw with dir=act-4. row/col is the kick START (contact) cell: sub_4425CF(bomb,row,col,dir) re-anchors the bomb there and slides it frame-by-frame (sub_4428F7) until blocked. Server also predicts the rest cell internally (solid cells & other live bombs block) for blast arbitration. Broadcast to ALL members including sender.
- **變體 1**（4 個讀取點；來源：CGame）：
  `u8` → `u16` → `u8` → `u8`

#### S→C 140 (`0x8C`)

- **協定／名稱**：`TCP` · **Game_PushGroundObjectAck**
- **說明**：推地面物件權威移動（sub_4EC806：6×u8 → sub_4E7716 移動地面物件並清理舊格點；必須含發送者，因 C→S 110 發送端未本地執行；失敗回報 C→S 148(slot, code=2)）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EC806/0x4E7716`）**：
  ```text
  u8 objKey
  u8 fromRow
  u8 fromCol
  u8 toRow
  u8 toCol
  u8 slot
  ```
  - 備註：6B mirror of C2S 110 -> sub_4E7716 moves ground object (must include sender); returns 0 -> client sends C2S 148(slot, code=2).
- **變體 1**（6 個讀取點；來源：CGame）：
  `u8` → `u8` → `u8` → `u8` → `u8` → `u8`

#### S→C 141 (`0x8D`)

- **協定／名稱**：`TCP` · **Game_ItemPickedUp**
- **說明**：道具拾取權威確認（回應 C→S 111，對全員廣播；sub_4ECAAA → sub_5879E3 / sub_587F30 / sub_587178：u8 slot, u8 instId(poolIdx), u8 typeId(ItemAttr 244B 索引)；當 f1==0 且 CItemAttr f2(類別)∈{97 Treasure,99 Lucci} 時 sub_5879E3 再讀 2B (multiplier, pcroomFlag)（一般 Lucci 必須補 (1,0)，補 (0,0) 會使 sub_447E6C 金額乘 0！f2=98 Alphabet 不讀尾 2B）；長度不符回報 desync code=3；拾取者清除 111 佇列並套用能力，其他端移除同 instId 地面 CGOItem 並鏡像該玩家數值）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4ECAAA/0x5879E3/0x587F30`）**：
  ```text
  u8 slot
  u8 instId (poolIdx 0..249)
  u8 typeId (CItemAttr index, stride 244B)
  if CItemAttr.fields[1]==0 and fields[2] in {97 Treasure, 99 Lucci}: u8 multiplier (1=normal), u8 pcroomFlag (0=normal) (mismatch -> C2S 148 code=3)
  ```
  - 備註：Authoritative pickup grant for C2S 111, broadcast to ALL. Picker clears its sub_4E91BC retry queue and runs sub_587F30 -> sub_587178 (all 4 effects f3..f6 for cat=1; active replace if f1>0; ride autofill by name1 via sub_4490D0). For Lucci (f2=99) / Treasure (f2=97), sub_5879E3 reads (multiplier, pcroomFlag) and passes them to sub_447E6C: sending (0,0) multiplies the Lucci award by ZERO — normal rooms MUST send (1,0). f2=98 (Alphabet) reads NO extra bytes. Peers remove CGOItem(instId) and mirror player(slot) stats.
- **變體 1**（3 個讀取點；來源：CGame）：
  `u8` → `u8` → `u8`

#### S→C 142 (`0x8E`)

- **協定／名稱**：`TCP` · **Game_TileBreak**
- **說明**：破壞指定格點方塊（sub_4EB01C：u8 slot, u8 row, u8 col → 3B；清除 map+76676+4*(row+15*col) 方塊，為空回報 desync code=4；普通爆炸破磚由客戶端本地確定性模擬）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EB01C`）**：
  ```text
  u8 slot
  u8 row
  u8 col
  ```
  - 備註：3B break tile at map+76676+4*(row+15*col); null tile -> sub_4EAB99(slot,4) desync. Reserved for non-blast forced breaks (e.g. boss/skill): normal blast already breaks boxes locally inside sub_4E6AB4/sub_5868BD, so echoing 142 for a blast-broken box triggers desync code=4.
- **變體 1**（3 個讀取點；來源：CGame）：
  `u8` → `u8` → `u8`

#### S→C 143 (`0x8F`)

- **協定／名稱**：`TCP` · **TCP_S2C_143**
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`, `CSessionStage`
- **變體 1**（3 個讀取點；來源：CGame）：
  `u16` → `u16` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 144 (`0x90`)

- **協定／名稱**：`TCP` · **Game_PlayerActionBroadcast**
- **說明**：對局角色動作廣播（sub_4F267E：u8 slot|act<<4, u16 px, u16 py + act 分支。act=1/2/6/7/8/10/11/13 無尾段（act=1 sub_44AF53 不讀 reader；act=8 SetPos+vft+156/176、act=10 sub_448372 護盾展開、act=11 sub_4483E9 護盾擋下消耗、act=13 vft+204(v,0) 脫困皆 0B 尾段）；act=9 讀 3×u8 [b0,b1,b2] → SetPos + sub_4470E1(v, b2>>4, b2&0xF, b0, b1)；act=0 讀 3B；act=3 讀 u8 flag → vftable+204(p,flag)=sub_44A18B 脫困存活（flag!=0 給 33 tick 無敵）；act=4 讀 [killerSlot, u8 n, n×{u8 row,u8 col,u8 instId}]：記 killer 擊殺 sub_4F18E1(killer,5)、對每筆呼叫 sub_4E2234 從死者位置噴出地面道具、播音效 28、sub_4EB218 通知元件（仍須再接 S→C 158 才會設死亡旗標）；act=12 全員讀 u8 targetSlot → 對【target】呼叫 vtbl+204(target,1) 並在 sender 上生成 CGOCoupleNiddleEffect，僅 slot 本人(sub_446195) 再讀 u32 msgId；act=15 全員播 CGORescueCoinEffect 讀 0B，僅本人再讀 u8 hasVal [+u32 msgId if hasVal!=0]）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4F267E`）**：
  ```text
  u8 slotAct (low4=slot, hi4=act)
  u16 px
  u16 py
  if act==0: u8 b, u8 a, u8 flag
  if act==1: (NO tail! sub_44AF53 arg2 is EDI old-state, NOT reader)
  if act==2: (NO tail: SetPos + vftable+200 = sub_44DA8F enter bubble)
  if act==3: u8 flag (SetPos + vftable+204 = sub_44A18B escape ALIVE; flag!=0 -> 33-tick invuln +46164)
  if act==4: u8 killerSlot, u8 count, count * {u8 row, u8 col, u8 instId(poolIdx)}
  if act==5: u8 count, count * {u8 slot, u16 x, u16 y}
  if act==9: u8 b0, u8 b1, u8 b2 (SetPos + sub_4470E1(v5, b2>>4, b2&0xF, b0, b1); 8B total)
  if act==12: u8 targetSlot [+ u32 msgId ONLY on sender client (sub_446195 -> LABEL_59, NO hasVal byte!)]
  if act==14: u8 sndId (sound sndId+133), u8 flag (escape bubble)
  if act==15: 0B on peers (CGORescueCoinEffect + sound 141); ONLY on sender: u8 hasVal [+ u32 msgId if hasVal!=0]
  if act in {6,7,8,10,11,13}: (no tail; act=8 SetPos+vft+156/176; act=10 sub_448372 shield ON; act=11 sub_4483E9 shield hit/consume; act=13 = vftable+204(v5,0) escape without SetPos)
  ```
  - 備註：Server re-pack of C2S 113 (plus server-initiated act=4 from --bubble-timeout). act=1/2/13/14 go to OTHERS (sender already acted locally; act=1/2 strip 8B C2S tail); act=3 drops rescuerSlot (2B -> 1B) to OTHERS; act=12 goes to ALL (incl. target so target runs vtbl+204(target,1)) with u32 msgId ONLY on sender; act=15 goes to ALL (peers 5B base -> CGORescueCoinEffect + sound 141; sender additionally u8 v9 [+u32 msgId if v9>0]). act=4 MUST go to ALL (even with count=0) followed by S2C 158: credits killer via sub_4F18E1(killer,5), spawns scattered items via sub_4E2234, plays sound 28 and notifies components. act=0 strips optional trailing u32 msgId.
- **變體 1**（3 個讀取點；來源：CGame）：
  `u8` → `u16` → `u16`

#### S→C 145 (`0x91`)

- **協定／名稱**：`TCP` · **Game_DartSpawn**
- **說明**：飛鏢生成/狀態（sub_4EA9CC：u8 flag；flag==1 為 1B 控制(如開局前 reset)；flag==0 後接 u16 x,u16 y,u8 a,u16 b 共 8B 建立 CGODart，對應 C→S 120，排除發送者）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EA9CC`）**：
  ```text
  u8 flag
  if flag==0: u16 x, u16 y, u8 dirOrVal, u16 dist
  ```
  - 備註：1B if flag!=0 (e.g. pre-start reset flag=1); 9B total if flag==0 (spawns CGODart). Mirror C2S 120 to OTHER members only.
- **變體 1**（5 個讀取點；來源：CGame）：
  `u8` → `u16` → `u16` → `u8` → `u16`

#### S→C 146 (`0x92`)

- **協定／名稱**：`TCP` · **Game_MapObjectState**
- **說明**：對局地圖物件狀態（sub_4EEB75：u8 slot|flags(b6,b7), u8 row, u8 col → sub_45E46C）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EEB75`）**：
  ```text
  u8 slotFlags (low4=slot, b6, b7)
  u8 tileX
  u8 tileY
  ```
- **變體 1**（3 個讀取點；來源：CGame）：
  `u8` → `u8` → `u8`

#### S→C 147 (`0x93`)

- **協定／名稱**：`TCP` · **TCP_S2C_147**
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`, `CSessionStage`
- **變體 1**（3 個讀取點；來源：CGame）：
  `u16` → `u16` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 148 (`0x94`)

- **協定／名稱**：`TCP` · **Game_KillResultPanel**
- **說明**：對局擊殺/結算資訊面板（CGameStage vtbl+344 = sub_4F2F8B；欄位已逐項核實，見 verified_layout。絕非 C→S 148 的鏡像）
- **直接處理 Stage**：`CGameStage`
- **人工審計線路版面（TW，`0x4F2F8B`）**：
  ```text
  u8 a (read first, unused for dispatch)
  u8 b (read second, unused for dispatch)
  u8 panelKind
  if panelKind == 1: u8 slot, u8 ignored   (CGOGameResultGuildSurvival path, j[2002]==10)
  loop (12 slots, j=612/4 iterations):
    u8 entryKind
    if entryKind == 2: u8 x3, u16 (solo/ALT path)
    else: u32 a, u8 b, u8 c, u8 d, u8 e, u32 f, u8 g, u32 h, u32 i, u16 j2, u8 k
          [, u8 extra if sub_5CEA88(9) != 0]
    then per-entry tail: u16, u16, u32
  ```
  - 備註：CGameStage vtbl+344. Three leading u8 before any branch; panelKind selects the guild-survival (1) or standard scoreboard layout. The 12-entry loop is sub_6974B0(entryKind) with two distinct bodies -- entryKind==2 is the short three-u8 + u16 form. Reconstructed by reading the reader calls in order; no field here is inferred from a name.
- **變體 1**（7 個讀取點；來源：CGame）：
  `u8` → `u8` → `u8` → `u8` `if not(f#3(u8)!=1)` → `u8` `if not(f#3(u8)!=1)` → `u8` `if not(f#3(u8)!=1)` → `u8`

#### S→C 149 (`0x95`)

- **協定／名稱**：`TCP` · **Game_ComponentDispatch**
- **說明**：對局元件事件轉發（sub_4EB0BB：u16 componentId，比對元件 vtbl+104，命中則將剩餘 reader 交給元件 vtbl+100 解析，長度依元件而異）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EB0BB`）**：
  ```text
  u16 componentId
  remaining bytes: component-specific (vtbl+100)
  ```
- **變體 1**（1 個讀取點；來源：CGame）：
  `u16`

#### S→C 150 (`0x96`)

- **協定／名稱**：`TCP` · **TCP_S2C_150**
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`, `CSessionStage`
- **變體 1**（3 個讀取點；來源：CGame）：
  `u16` → `u16` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 151 (`0x97`)

- **協定／名稱**：`TCP` · **Game_ItemBatchDrop**
- **說明**：道具批次掉落表（sub_4F24A6：u16 a, u16 b, u8 groups；每組 u8 cellCnt, u16 attrKey；若 cellCnt>0 每格 {u8 instId, u8 col, u8 row}（col 在前！））
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4F24A6`）**：
  ```text
  u16 a
  u16 b
  u8 groups
  groups * {u8 cellCnt, u16 attrKey, [if cellCnt>0: cellCnt * {u8 instId, u8 col, u8 row}]}
  ```
  - 備註：Batch item drop; NOTE per-cell order is instId, col, row (col BEFORE row). Aborts the whole packet if target cell already has an item. Do NOT send for normal box-break drops (pre-assigned via itemSeed and spawned locally by sub_458500 on break).
- **變體 1**（8 個讀取點；來源：CGame）：
  `u16` → `u16` → `u8` → `u8` → `u16` → `u8` `if not(f#7(u16)==?) && not(f#6(u8)<=0)` → `u8` `if not(f#7(u16)==?) && not(f#6(u8)<=0)` → `u8` `if not(f#7(u16)==?) && not(f#6(u8)<=0)`

#### S→C 152 (`0x98`)

- **協定／名稱**：`TCP` · **TCP_S2C_152**
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`, `CSessionStage`
- **變體 1**（3 個讀取點；來源：CGame）：
  `u16` → `u16` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 153 (`0x99`)

- **協定／名稱**：`TCP` · **Game_RoundSettle**
- **說明**：回合結算並回準備室（CGameStage::sub_4F2D1A：u8 resultKind(==3 切 stage 19 結算畫面；!=3 直接切 stage 12), u8 f93, 最多 3×{u8 empty [if empty!=0: raw[3] slotBits]}；不可與切 stage 12 後的準備室同步同批；下一批須完整重建 8 槽：93 → 102(全部佔用槽) → 104(全部佔用槽) → 103(全部空槽) → 104(房長) → 109(map,group)；並於回合結算更新 profile（勝 wins+1/exp+100/lucci+50*max(1,mult)/grade=max(grade,1+exp//1000)，敗 losses+1/exp+20）且下一局重抽 itemSeed）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4F2D1A`）**：
  ```text
  u8 resultKind (3 -> stage 19 result screen; else -> stage 12)
  u8 f93
  up to 3 * {u8 empty, [if empty!=0: raw[3] slotBits]}
  ```
  - 備註：Defer prepare rebuild (and lobby 85) until after the client processes 153 and returns to stage 12. Rebuild ALL 8 slots on the next batch: 93 -> 102(all occupied) -> 104(all occupied) -> 103(all empty slots) -> 104(chief) -> 109(map,group). Update profiles on settlement: winner wins+1, exp+100, lucci+50*max(1,mult), grade=max(grade,1+exp//1000); non-winner losses+1, exp+20; fresh itemSeed next round.
- **變體 1**（2 個讀取點；來源：CGame）：
  `u8` → `u8`

#### S→C 154 (`0x9A`)

- **協定／名稱**：`TCP` · **Game_DrillBoxAck**
- **說明**：鑽地機破箱權威回應（CGameStage::sub_4F672F case 154 → sub_4ECD11：u8 row, u8 col, u8 (slot<<4)|dir → 3B；回應 C→S 123 sub_44B65D 並對【全員含發送者】廣播：sub_4462EB 檢查格點→FixedBox vtbl+84≥1 播 sub_45DA62 殘血/破箱動畫並由 itemSeed 本地生寶、MovableBox 重錨 (40*col,40*row+39)+sub_45DB25、對 player(slot) 播 vtbl+88(dir+35) 鑽地動畫；CGameStage 無 S→C 123 handler，切勿回 123；亦不再發 142/151/181）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4F672F:154/0x4ECD11`）**：
  ```text
  u8 row
  u8 col
  u8 slotDir (hi4=slot, low4=dir 0..3)
  ```
  - 備註：Authoritative Drill reply to C2S 123 (sub_44B65D), broadcast to ALL including sender. sub_4ECD11: sub_4462EB(map,row,col) gate -> FixedBox sub_446258 with vtbl+84>=1 runs sub_45DA62 (damage anim 14 / break + itemSeed drop locally); MovableBox sub_4E3C56 re-anchors to (40*col, 40*row+39) + sub_45DB25; player(slot)=sub_4E0949(ctx,hi4) plays vtbl+88(dir+35). CGameStage has NO S2C 123 case: replying 123 is silently dropped. Do NOT send 142/151/181 for the broken box drop.
- **變體 1**（3 個讀取點；來源：CGame）：
  `u8` → `u8` → `u8`

#### S→C 155 (`0x9B`)

- **協定／名稱**：`TCP` · **TCP_S2C_155**
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`, `CSessionStage`
- **變體 1**（3 個讀取點；來源：CGame）：
  `u16` → `u16` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 156 (`0x9C`)

- **協定／名稱**：`TCP` · **Game_GhostSlotSync**
- **說明**：對局幽靈池槽位建立/同步（舊誤名 Game_TeamFlagSync；sub_4ECDDB：u8 ghostSlot(0..7), i8 slotFlags(low4=ownerSlot, bit7=1 表示需生成)，bit7=1 時再讀 u8 row, u8 col（row 在前！px=40*col, py=40*row+39）→ 2B/4B；寫 this+64232+12*ownerSlot=ghostSlot，bit7=1 時呼叫 sub_456811 載入 "Game/Ghost" 於 this_6[16095]+8+2500*ghostSlot，否則僅更新 +104=ownerSlot 與 +92=v12）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4ECDDB`）**：
  ```text
  u8 ghostSlot (0..7)
  i8 slotFlags (low4=ownerSlot, bit7=1 -> spawn)
  if slotFlags < 0 (bit7=1): u8 row, u8 col (ROW FIRST: px=40*col, py=40*row+39)
  ```
  - 備註：2B (bit7=0: update ghost+104=ownerSlot & ghost+92=uidByte only) or 4B (bit7=1: sub_456811 spawns "Game/Ghost" at this_6[16095]+8+2500*ghostSlot). Also records this+64232+12*ownerSlot = ghostSlot.
- **變體 1**（2 個讀取點；來源：CGame）：
  `u8` → `u8`

#### S→C 157 (`0x9D`)

- **協定／名稱**：`TCP` · **Game_GhostSlotEnd**
- **說明**：對局幽靈槽消散/玩家離局（舊誤名 Game_PlayerDisconnect；sub_4ECEF0：u8 ghostSlot → 取 this_6[16095]+8+2500*ghostSlot，若 active(+8)!=0：vtbl+88(ghost, 17) 設消散動畫、播音效事件 35；若 !sub_4567CE(ghost)（非無主本地幽靈）則依 ghost+104(ownerSlot) 清 UDP peer 映射 this+3*ownerSlot+16058=-1；伺服器於對局中玩家離房/斷線時對其 slot 下發）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4ECEF0`）**：
  ```text
  u8 ghostSlot (0..7)
  ```
  - 備註：Ends ghost[ghostSlot] (this_6[16095]+8+2500*ghostSlot): if active(+8)!=0 -> vtbl+88(ghost, 17) fade-out anim + sfx 35; if !sub_4567CE(ghost) clears UDP peer map this+3*ghost[26](ownerSlot)+16058 = -1. Server sends on mid-game player leave/disconnect.
- **變體 1**（1 個讀取點；來源：CGame）：
  `u8`

#### S→C 158 (`0x9E`)

- **協定／名稱**：`TCP` · **Game_PlayerDeath**
- **說明**：角色真正死亡/變幽靈（CGameStage::sub_4F13F5 → sub_4E0C44 → CGOBomber::sub_44A253：u8 slot；全程式唯一將 player+50416 設為 1 死亡旗標之路徑！設 anim 43、計算幽靈復活需求 sub_5857C6/(rand()%2+2)、sub_444A39(p,1) 停用碰撞，並在生存模式 dword_929D68!=0 時觸發 RebirthToGhost UI 事件；一般戳破水球流程為先收 S→C 144 act=4 噴裝/記擊殺，再收 158 真正死亡）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4F13F5/0x4E0C44/0x44A253`）**：
  ```text
  u8 slot
  ```
  - 備註：REAL DEATH: sub_44A253 is the ONLY function in CA.exe that sets player+50416 (this+12604)=1! Sets anim 43, computes ghost-revive item quota sub_5857C6/(rand()%2+2), detaches mount (sub_447651), deactivates collider sub_444A39(p,1); fires RebirthToGhost UI message when survival component dword_929D68!=0. Send AFTER S2C 144 act=4 on every bubble pop death.
- **變體 1**（1 個讀取點；來源：CGame）：
  `u8`
- **系統字串線索**：`RebirthToGhost`（%s變身成了一隻可愛的小鬼
）

#### S→C 164 (`0xA4`)

- **協定／名稱**：`TCP` · **TCP_S2C_164**
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **變體 1**（3 個讀取點；來源：CGame）：
  `u8` → `u8` → `u8`

#### S→C 165 (`0xA5`)

- **協定／名稱**：`TCP` · **Game_PlayerWarp**
- **說明**：對局角色座標強制同步（sub_4EAC12：u8 slot, u16 x, u16 y → 5B）
- **直接處理 Stage**：`CGameStage`, `CPrepareStage`
- **處理函式所屬類別**：`CGameStage`, `CPrepareStage`, `CSessionStage`
- **人工審計線路版面（TW，`0x4EAC12`）**：
  ```text
  u8 slot
  u16 x
  u16 y
  ```
- **變體 1**（3 個讀取點；來源：CPrepare, CGame）：
  `u8` → `u16` → `u16`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 166 (`0xA6`)

- **協定／名稱**：`TCP` · **Game_SubRoundTransition**
- **說明**：小回合結算/獎勵/模式切換（sub_4F59E4：u8 mode, u32 stateSeed(寫入 this+64032)；mode==0 無尾段；mode==1 加 u16 id + raw[8] 並回 C→S 129(u8=1)；mode 2..5 加 u16 id + u8 subMode(sub_4F574C 內讀) 並回 C→S 130(u8=1)）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4F59E4/0x4F574C`）**：
  ```text
  u8 mode
  u32 stateSeed (-> this+64032)
  if mode==1: u16 id, raw[8] scores (-> C2S 129 u8=1)
  if mode in 2..5: u16 id, u8 subMode (read inside sub_4F574C -> C2S 130 u8=1)
  ```
  - 備註：mode==0: 5B total (sub_4F439E, no ack).
- **變體 1**（2 個讀取點；來源：CGame）：
  `u8` → `u32`
- **變體 2**（4 個讀取點；來源：CGame）：
  `u8` → `u32` → `u16` → `raw`
- **變體 3**（4 個讀取點；來源：CGame）：
  `u8` → `u32` → `u16` → `u8`

#### S→C 167 (`0xA7`)

- **協定／名稱**：`TCP` · **Game_BonusSlots**
- **說明**：對局獎勵槽位通知（sub_4EE4DF：u32 val, u8 n, n×u8 slots）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EE4DF`）**：
  ```text
  u32 val
  u8 count
  count * u8 slot
  ```
- **變體 1**（1 個讀取點；來源：CGame）：
  `u32`

#### S→C 168 (`0xA8`)

- **協定／名稱**：`TCP` · **TCP_S2C_168**
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **變體 1**（3 個讀取點；來源：CGame）：
  `u32` → `u32` → `u32`

#### S→C 169 (`0xA9`)

- **協定／名稱**：`TCP` · **TCP_S2C_169**
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **變體 1**（7 個讀取點；來源：CGame）：
  `u8` → `u32` → `u8` → `u8` `if not(f#3(u8)==0) && not(f#3(u8)>0xF) && not(f#3(u8)<=0)` → `u8` `if not(f#3(u8)==0) && not(f#3(u8)>0xF) && not(f#3(u8)<=0)` → `u8` `if not(f#3(u8)==0) && not(f#3(u8)>0xF) && not(f#3(u8)<=0)` → `u8` `if not(f#3(u8)==0) && not(f#3(u8)>0xF) && not(f#3(u8)<=0)`

#### S→C 170 (`0xAA`)

- **協定／名稱**：`TCP` · **Game_ObjectSpawn12**
- **說明**：生成地面物件實例（sub_4EAA9C：u8 typeId, u8 instId, u32 a, u32 b, u8 x, u8 y → 12B）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EAA9C`）**：
  ```text
  u8 typeId
  u8 instId
  u32 a
  u32 b
  u8 x
  u8 y
  ```
- **變體 1**（6 個讀取點；來源：CGame）：
  `u8` → `u8` → `u32` → `u32` → `u8` → `u8`

#### S→C 171 (`0xAB`)

- **協定／名稱**：`TCP` · **Game_ComponentState6**
- **說明**：對局元件 6 位元組狀態（sub_4EC561：6×u8）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EC561`）**：
  ```text
  u8 v1
  u8 n0xF9
  u8 n0xC_1
  u8 n0xE_2
  u8 n0xC
  u8 n0xE_1
  ```
- **變體 1**（6 個讀取點；來源：CGame）：
  `u8` → `u8` → `u8` → `u8` → `u8` → `u8`

#### S→C 172 (`0xAC`)

- **協定／名稱**：`TCP` · **TCP_S2C_172**
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`, `CSessionStage`
- **變體 1**（3 個讀取點；來源：CGame）：
  `u16` → `u16` → `u32`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 173 (`0xAD`)

- **協定／名稱**：`TCP` · **Game_DropTable**
- **說明**：對局道具掉落機率表（sub_4EE764：u32 a, u32 b, u8 dropRate, u8 n, n×{u8 typeId, u8 weightCnt} → 100 格掉落池 sub_4EB37A / sub_585FF0）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EE764/0x4EB37A`）**：
  ```text
  u32 a
  u32 b
  u8 dropRate
  u8 count
  count * {u8 typeId, u8 weightCnt}
  ```
  - 備註：Fills 100-entry drop table rolled by sub_585FF0.
- **變體 1**（6 個讀取點；來源：CGame）：
  `u32` → `u32` → `u8` → `u8` → `u8` → `u8`

#### S→C 174 (`0xAE`)

- **協定／名稱**：`TCP` · **Game_TimerOrCounter16**
- **說明**：對局 16 位元計時/計數（sub_4EA592：u16 val → 2B）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EA592`）**：
  ```text
  u16 val
  ```
- **變體 1**（1 個讀取點；來源：CGame）：
  `u16`

#### S→C 180 (`0xB4`)

- **協定／名稱**：`TCP` · **Game_ItemSpawnAtCell**
- **說明**：指定格點生成道具（sub_4EAC86 → sub_4E2338：u8 instId(poolIdx), u8 typeId, u8 row, u8 col → 4B；row 在 col 前）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EAC86/0x4E2338`）**：
  ```text
  u8 instId (poolIdx)
  u8 typeId
  u8 row
  u8 col
  ```
  - 備註：4B direct item spawn at cell (row BEFORE col); sub_585715 binds typeId, sub_5856C8 sets (row,col), sub_458500 spawns CGOItem.
- **變體 1**（4 個讀取點；來源：CGame）：
  `u8` → `u8` → `u8` → `u8`

#### S→C 181 (`0xB5`)

- **協定／名稱**：`TCP` · **Game_CarriedItemScatterSpawn**
- **說明**：持有道具噴出落地（C→S 142 的廣播回應，非拾取！sub_4EEC85 → sub_4E2234：u8 slot, u8 instId(poolIdx 0..249), u8 row(≤12), u8 col(≤14) → 4B；sub_58575B 將池項目設 active=1, owner=0x80000000，sub_458500 從 player(slot) 目前像素位置拋向 (40*col, 40*row+39)，typeId 由池內 +8 查得 sub_585731；不可對普通破箱掉落發送，破箱掉落已由 itemSeed 在本地 sub_458500 生成）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4EEC85/0x4E2234`）**：
  ```text
  u8 slot
  u8 instId (poolIdx 0..249)
  u8 row (<=12)
  u8 col (<=14)
  ```
  - 備註：4B carried-item scatter spawn (broadcast of C2S 142, NOT pickup!). Validates row<=12 && col<=14, empty walkable cell; sub_58575B marks pool active=1/owner=0x80000000, sub_5856C8 sets cell, sub_585731 reads typeId from pool+8, sub_458500 throws item from player(slot) pos to (40*col, 40*row+39), sound 55 on local slot. Never send for normal blast box-breaks.
- **變體 1**（4 個讀取點；來源：CGame）：
  `u8` → `u8` → `u8` → `u8`

#### S→C 182 (`0xB6`)

- **協定／名稱**：`TCP` · **Game_LoadReadyReq**
- **說明**：遊戲載入/開局確認請求（空負載，CGameStage::sub_4F672F → 客戶端回 C→S 145 u8=1；僅 stage 13 CGameStage 處理，不可與 S→C 113 同 TCP 讀取批次發送，須等 C→S 14 或短延遲後單獨發送）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4F672F`）**：
  ```text
  (empty payload)
  ```
  - 備註：Empty payload; client switches to stage 13 (CGameStage), loads map, then auto-replies C2S 145(u8=1).
- **變體 1**（0 個讀取點；來源：CGame）：
  （空負載，僅 u16 opcode）

#### S→C 183 (`0xB7`)

- **協定／名稱**：`TCP` · **PTimebombServer**
- **說明**：時間炸彈活動（S→C 模板封包：u32 type, [u32 val]）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`, `CSessionStage`
- **變體 1**（3 個讀取點；來源：CGame）：
  `u16` → `u16` → `u32`
- **變體 2**（2 個讀取點；來源：TemplatePacket）：
  `u32` `his0x1c` → `u32` `his0x20`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 184 (`0xB8`)

- **協定／名稱**：`TCP` · **TCP_S2C_184**
- **直接處理 Stage**：`CChattingStage`, `CGameStage`, `CPrepareStage`
- **處理函式所屬類別**：`CChattingStage`, `CGameStage`, `CPrepareStage`
- **變體 1**（1 個讀取點；來源：CChatting, CPrepare, CGame）：
  `u8`

#### S→C 185 (`0xB9`)

- **協定／名稱**：`TCP` · **Stage_Virt296**
- **說明**：Stage 虛擬槽 +296
- **直接處理 Stage**：`CChattingStage`, `CStage`
- **變體 1**（2 個讀取點；來源：C, CChatting）：
  `u16` → `u8`

#### S→C 186 (`0xBA`)

- **協定／名稱**：`TCP` · **TCP_S2C_186**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（2 個讀取點；來源：C）：
  `u32` → `u32`

#### S→C 187 (`0xBB`)

- **協定／名稱**：`TCP` · **TCP_S2C_187**
- **直接處理 Stage**：`CSessionStage`, `CStage`
- **處理函式所屬類別**：`CSessionStage`, `CStage`
- **變體 1**（1 個讀取點；來源：CSession, CSlot）：
  `u8`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 188 (`0xBC`)

- **協定／名稱**：`TCP` · **TCP_S2C_188**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（8 個讀取點；來源：C）：
  `u8` → `u32` → `u32` → `u8` → `u32` → `str` → `raw[8]` → `u32`

#### S→C 189 (`0xBD`)

- **協定／名稱**：`TCP` · **Sync_fxdynimginfo**
- **說明**：Stage B 資源同步：fxdynimginfo.ssd 動態圖片資源（u8 hasUpdate；TW 無此檔故為 0）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（2 個讀取點；來源：C）：
  `u8` → `smartstream`

#### S→C 190 (`0xBE`)

- **協定／名稱**：`TCP` · **Game_BadNetworkDialog**
- **說明**：對局網路異常提示並離開（CGameStage::sub_4F054D：無負載，彈 BadNetwork → sub_4EAFC2）
- **直接處理 Stage**：`CGameStage`
- **處理函式所屬類別**：`CGameStage`
- **人工審計線路版面（TW，`0x4F054D`）**：
  ```text
  (empty payload)
  ```
- **變體 1**（0 個讀取點；來源：CGame）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`BadNetwork`（因網路不穩定，所以與遊戲連線中斷）

#### S→C 191 (`0xBF`)

- **協定／名稱**：`TCP` · **AntiHack_Kick**
- **說明**：外掛偵測斷線通知（u8 slot，大廳 sub_4AD3CA / 對局 sub_4F0621 皆讀單一 u8 slot 查 j[153+slot] 玩家名，記錄 BannedByHack2 / BannedByHack 並彈窗回大廳）
- **直接處理 Stage**：`CChatStage`, `CGameStage`
- **處理函式所屬類別**：`CChatStage`, `CGameStage`
- **人工審計線路版面（TW，`0x4F0621/0x4AD3CA`）**：
  ```text
  u8 slot
  ```
  - 備註：Reads u8 slot -> nick j[153+slot], logs BannedByHack2/BannedByHack and returns to lobby (sub_4EAFC2).
- **變體 1**（1 個讀取點；來源：CChat, CGame）：
  `u8`
- **系統字串線索**：`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）

#### S→C 193 (`0xC1`)

- **協定／名稱**：`TCP` · **Sync_Fxstock**
- **說明**：下發 fxstock.ini 商城道具表（CStage::sub_4B95B0 → sub_593FF6：直接為 smartstream，無 hasUpdate byte；內層 u16 count × ShopItem，0=空表）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **人工審計線路版面（TW，`0x4B95B0`）**：
  ```text
  smartstream(fxstock.ini LE payload) — NO hasUpdate byte
  ```
- **變體 1**（1 個讀取點；來源：C）：
  `smartstream`

#### S→C 194 (`0xC2`)

- **協定／名稱**：`TCP` · **TCP_S2C_194**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（7 個讀取點；來源：C）：
  `u8` → `u32` → `u32` → `u8` → `u32` → `str` → `raw[8]`

#### S→C 195 (`0xC3`)

- **協定／名稱**：`TCP` · **TCP_S2C_195_NoPayload**
- **說明**：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（0 個讀取點；來源：C）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 196 (`0xC4`)

- **協定／名稱**：`TCP` · **TCP_S2C_196**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（3 個讀取點；來源：C）：
  `u8` → `u32` `if not(f#1(u8)<=0)` → `str` `if not(f#1(u8)<=0)`

#### S→C 197 (`0xC5`)

- **協定／名稱**：`TCP` · **TCP_S2C_197**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（10 個讀取點；來源：C）：
  `u16` → `u32` → `u8` → `str` → `u32` → `u32` → `u32` → `str` → `u16` → `u8`

#### S→C 198 (`0xC6`)

- **協定／名稱**：`TCP` · **Couple_Shop_198**
- **說明**：情侶/商城對話框廣播
- **直接處理 Stage**：`CShopStageNew`
- **處理函式所屬類別**：`CShopStageNew`
- **變體 1**（6 個讀取點；來源：Dlg:549E03）：
  `u32` → `u16` → `u8` `if not(f#2(u16)!=0xF8)` → `u32` `if not(f#2(u16)!=0xF8)` → `u32` `if not(f#2(u16)!=0xF8)` → `raw` `if not(f#2(u16)!=0xF8)`
- **變體 2**（2 個讀取點；來源：CShopNew）：
  `u32` → `u8` `if Region(4)=F`

#### S→C 199 (`0xC7`)

- **協定／名稱**：`TCP` · **TCP_S2C_199**
- **直接處理 Stage**：`CShopStageNew`
- **變體 1**（2 個讀取點；來源：Dlg:549E03, Dlg:5C279C）：
  `u16` → `u8`

#### S→C 200 (`0xC8`)

- **協定／名稱**：`TCP` · **Sync_Stringtable**
- **說明**：下發 stringtable.ini 道具說明表（CStage::sub_4B95F7 → sub_594136：直接為 smartstream，無 hasUpdate byte；內層 u16 n × {u32 id, str text}；CShopStageNew 另有不同 op 200）
- **直接處理 Stage**：`CShopStageNew`, `CStage`
- **處理函式所屬類別**：`CStage`
- **人工審計線路版面（TW，`0x4B95F7`）**：
  ```text
  smartstream(stringtable.ini LE payload) — NO hasUpdate byte
  ```
- **變體 1**（5 個讀取點；來源：Dlg:549E03）：
  `u16` → `u8` `if not(f#1(u16)!=0xF8)` → `u32` `if not(f#1(u16)!=0xF8)` → `u32` `if not(f#1(u16)!=0xF8)` → `raw` `if not(f#1(u16)!=0xF8)`
- **變體 2**（1 個讀取點；來源：C, CShopNew）：
  `smartstream`

#### S→C 201 (`0xC9`)

- **協定／名稱**：`TCP` · **TCP_S2C_201**
- **直接處理 Stage**：`CShopStageNew`
- **變體 1**（3 個讀取點；來源：CShopNew, Dlg:549E03）：
  `u8` → `u32` → `u32`

#### S→C 202 (`0xCA`)

- **協定／名稱**：`TCP` · **TCP_S2C_202**
- **變體 1**（1 個讀取點；來源：Dlg:549E03）：
  `u8`

#### S→C 203 (`0xCB`)

- **協定／名稱**：`TCP` · **TCP_S2C_203**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（9 個讀取點；來源：C）：
  `u8` → `u8` `if not(f#1(u8)<=0)` → `u8` `if not(f#1(u8)<=0)` → `u32` `if not(f#1(u8)<=0)` → `u32` `if not(f#1(u8)<=0)` → `u8` `if not(f#1(u8)<=0)` → `u16` `if not(f#1(u8)<=0)` → `str` `if not(f#1(u8)<=0)` → `str` `if not(f#1(u8)<=0)`
- **系統字串線索**：`PresentLucci`（%s玩家贈送給%s玩家%dLucci）；`EventLucci`（%s玩家獲得活動商品%dLucci）；`ReceiveLucci`（%s玩家獲得%dLucci）；`PresentExp`（%s玩家贈送給%s玩家%d點經驗值）；`EventExp`（%s玩家獲得活動商品%d點經驗值）

#### S→C 204 (`0xCC`)

- **協定／名稱**：`TCP` · **TCP_S2C_204**
- **直接處理 Stage**：`CShopStageNew`, `CStage`
- **處理函式所屬類別**：`CShopStageNew`, `CStage`
- **變體 1**（7 個讀取點；來源：CShopNew）：
  `u8` → `u32` `if Region(8)=T` → `raw[8]` `if Region(8)=T` → `u32` `if Region(8)=T` → `u32` `if Region(8)=T` → `u32` `if Region(8)=T` → `u32` `if Region(8)=T`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 205 (`0xCD`)

- **協定／名稱**：`TCP` · **TCP_S2C_205**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（1 個讀取點；來源：C）：
  `smartstream`

#### S→C 206 (`0xCE`)

- **協定／名稱**：`TCP` · **TCP_S2C_206**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（1 個讀取點；來源：C）：
  `smartstream`

#### S→C 207 (`0xCF`)

- **協定／名稱**：`TCP` · **TCP_S2C_207**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（7 個讀取點；來源：C）：
  `u8` → `u32` → `u8` → `u16` → `u32` → `u8` → `u8`

#### S→C 210 (`0xD2`)

- **協定／名稱**：`TCP` · **Sync_Packagemap**
- **說明**：下發 packagemap.ini 地圖套裝表（CStage::sub_4B966A → sub_59426D：直接為 smartstream，無 hasUpdate byte；內層 u16 n × 4×u32）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **人工審計線路版面（TW，`0x4B966A`）**：
  ```text
  smartstream(packagemap.ini LE payload) — NO hasUpdate byte
  ```
- **變體 1**（1 個讀取點；來源：C）：
  `smartstream`

#### S→C 211 (`0xD3`)

- **協定／名稱**：`TCP` · **TCP_S2C_211**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（4 個讀取點；來源：C）：
  `u32` → `u8` → `u32` `if not(f#2(u8)>var(frame-20))` → `raw` `if not(f#2(u8)>var(frame-20))`

#### S→C 212 (`0xD4`)

- **協定／名稱**：`TCP` · **TCP_S2C_212**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（1 個讀取點；來源：Dlg:549E03）：
  `u8`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 213 (`0xD5`)

- **協定／名稱**：`TCP` · **Stage_Virt240**
- **說明**：Stage 虛擬槽 +240【已修正】原 entry 0x69FEE0 實為 CDialogWnd::possible_ctor_or_dtor（UI 建構子），非封包 handler；改為欄位位址 0x4BC34D 所屬的 CStage::sub_4BC337。
- **直接處理 Stage**：`CStage`
- **變體 1**（3 個讀取點；來源：C）：
  `u8` → `u8` → `str` `if f#1(u8)!=0`

#### S→C 214 (`0xD6`)

- **協定／名稱**：`TCP` · **TCP_S2C_214**
- **直接處理 Stage**：`CShopStageNew`
- **處理函式所屬類別**：`CShopStageNew`
- **變體 1**（3 個讀取點；來源：CShopNew）：
  `u32` → `u32` → `u32`
- **系統字串線索**：`QMarkSysMsgGetLucci`（）；`QMarkSysMsgResIdentifyQMarkError`（）

#### S→C 215 (`0xD7`)

- **協定／名稱**：`TCP` · **TCP_S2C_215**
- **直接處理 Stage**：`CShopStageNew`
- **處理函式所屬類別**：`CShopStageNew`
- **變體 1**（1 個讀取點；來源：CShopNew）：
  `u32`

#### S→C 220 (`0xDC`)

- **協定／名稱**：`TCP` · **GuildBasket_220**
- **說明**：公會/彩蛋籃對話框廣播（sub_5447F0）
- **變體 1**（3 個讀取點；來源：Dlg:5447F0）：
  `u8` → `u8` → `u16`

#### S→C 224 (`0xE0`)

- **協定／名稱**：`TCP` · **TCP_S2C_224**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（6 個讀取點；來源：Dlg:549E03）：
  `u8` → `u32` → `u32` → `u32` → `str` → `u32` `if Feat(23)=F`

#### S→C 226 (`0xE2`)

- **協定／名稱**：`TCP` · **TCP_S2C_226**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（3 個讀取點；來源：CChat）：
  `u8` → `str` → `u32`

#### S→C 227 (`0xE3`)

- **協定／名稱**：`TCP` · **TCP_S2C_227**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（1 個讀取點；來源：CChat）：
  `u8`
- **系統字串線索**：`CantChangeZzangId`（???? ???? ?? ??? ??? ??? ? ???）

#### S→C 228 (`0xE4`)

- **協定／名稱**：`TCP` · **TCP_S2C_228**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（2 個讀取點；來源：CChat）：
  `u8` → `str`
- **系統字串線索**：`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`PmChangedOngameNet`（%s?? ??? ?????? ???????.

）

#### S→C 229 (`0xE5`)

- **協定／名稱**：`TCP` · **TCP_S2C_229**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（2 個讀取點；來源：CChat）：
  `u8` → `str`
- **系統字串線索**：`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`PmChangedNormalFromZzang`（%s?? ??? ??? ??? ???????.

）

#### S→C 230 (`0xE6`)

- **協定／名稱**：`TCP` · **TCP_S2C_230**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（2 個讀取點；來源：CChat）：
  `u8` → `str`
- **系統字串線索**：`NotHaveMark`（）；`PmChangedNormal`（）

#### S→C 231 (`0xE7`)

- **協定／名稱**：`TCP` · **Room_PasswordChangeResult**
- **說明**：房間密碼變更結果（u8 code，sub_4D3FD6；PwdChangedSuccess / PwdChangeFailed）
- **直接處理 Stage**：`CPrepareStage`
- **處理函式所屬類別**：`CPrepareStage`, `CSessionStage`
- **變體 1**（1 個讀取點；來源：CPrepare）：
  `u8`
- **系統字串線索**：`PwdChangedSuccess`（已變更密碼）；`PwdChangeFailed`（變更密碼失敗）；`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）

#### S→C 232 (`0xE8`)

- **協定／名稱**：`TCP` · **Stage_Virt248**
- **說明**：Stage 虛擬槽 +248
- **直接處理 Stage**：`CStage`
- **變體 1**（2 個讀取點；來源：C）：
  `u32` → `u32`

#### S→C 233 (`0xE9`)

- **協定／名稱**：`TCP` · **TCP_S2C_233**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（3 個讀取點；來源：CChat）：
  `str` → `u8` → `u8`
- **系統字串線索**：`SchoolZzangNonexistentId`（%s, ?? ??????.
）；`SchoolZzangAlreadyHas`（%s, %s?(?) ?? ???? ????.
）；`SchoolZzangDoesntHave`（%s, %s?(?) ?? ???? ????.
）；`SchoolZzangGiveSuccess`（%s, %s?(?) ???????.
）；`SchoolZzangTakeSuccess`（%s, %s?(?) ???????.
）

#### S→C 234 (`0xEA`)

- **協定／名稱**：`TCP` · **TCP_S2C_234**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（2 個讀取點；來源：CChat）：
  `str` → `u32`

#### S→C 235 (`0xEB`)

- **協定／名稱**：`TCP` · **TCP_S2C_235**
- **直接處理 Stage**：`CStage`
- **變體 1**（2 個讀取點；來源：C）：
  `u32` → `u32`

#### S→C 236 (`0xEC`)

- **協定／名稱**：`TCP` · **TCP_S2C_236_NoPayload**
- **說明**：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（0 個讀取點；來源：C）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 237 (`0xED`)

- **協定／名稱**：`TCP` · **TCP_S2C_237**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（5 個讀取點；來源：C）：
  `u16` → `u16` → `u16` → `u16` → `u16`

#### S→C 238 (`0xEE`)

- **協定／名稱**：`TCP` · **TCP_S2C_238**
- **直接處理 Stage**：`CShopStageNew`
- **處理函式所屬類別**：`CShopStageNew`
- **變體 1**（4 個讀取點；來源：CShopNew）：
  `str` → `u32` → `raw[8]` → `u8`

#### S→C 239 (`0xEF`)

- **協定／名稱**：`TCP` · **TCP_S2C_239_NoPayload**
- **說明**：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CChatStage`, `CLobbyStageGuild`
- **變體 1**（0 個讀取點；來源：CLobby）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 240 (`0xF0`)

- **協定／名稱**：`TCP` · **TCP_S2C_240**
- **直接處理 Stage**：`CLobbyStage`, `CStage`
- **處理函式所屬類別**：`CChatStage`, `CStage`
- **變體 1**（4 個讀取點；來源：C）：
  `u8` → `str` → `u8` → `u8`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 241 (`0xF1`)

- **協定／名稱**：`TCP` · **TCP_S2C_241**
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CLobbyStageGuild`
- **變體 1**（8 個讀取點；來源：CLobby）：
  `str` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32` → `u32`
- **系統字串線索**：`GradeNotice_InformGradeDown`（%d??? ???????.

）；`GradeNotice_InformGradeUp`（恭喜您!已升段到%d!!

）；`GradeNotice_InformLadderRank`（段位順序 : %d名 (沒有變動)



）；`GradeNotice_InformLadderRank_Down`（段位順序 : %d名 (下滑%d位)



）；`GradeNotice_InformLadderRank_Up`（段位順序 : %d名 (上升%d名)



）

#### S→C 242 (`0xF2`)

- **協定／名稱**：`TCP` · **TCP_S2C_242**
- **變體 1**（1 個讀取點；來源：Dlg:484668）：
  `u8`

#### S→C 243 (`0xF3`)

- **協定／名稱**：`TCP` · **TCP_S2C_243**
- **變體 1**（1 個讀取點；來源：Dlg:484668）：
  `u8`

#### S→C 244 (`0xF4`)

- **協定／名稱**：`TCP` · **TCP_S2C_244**
- **變體 1**（1 個讀取點；來源：Dlg:484668）：
  `u8`

#### S→C 245 (`0xF5`)

- **協定／名稱**：`TCP` · **TCP_S2C_245**
- **變體 1**（1 個讀取點；來源：Dlg:484668）：
  `u8`

#### S→C 246 (`0xF6`)

- **協定／名稱**：`TCP` · **MyPage_246**
- **說明**：個人資訊窗廣播（sub_5E369D）
- **變體 1**（1 個讀取點；來源：Dlg:5E3AC9）：
  `u8`

#### S→C 248 (`0xF8`)

- **協定／名稱**：`TCP` · **TCP_S2C_248**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（4 個讀取點；來源：C）：
  `u8` → `u32` → `u32` `if not(f#1(u8)>=?)` → `raw` `if not(f#1(u8)>=?)`

#### S→C 249 (`0xF9`)

- **協定／名稱**：`TCP` · **TCP_S2C_249**
- **直接處理 Stage**：`CChatStage`, `CStage`
- **處理函式所屬類別**：`CChatStage`, `CStage`
- **變體 1**（3 個讀取點；來源：CChat）：
  `str` → `u32` → `u32`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 250 (`0xFA`)

- **協定／名稱**：`TCP` · **TCP_S2C_250**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（4 個讀取點；來源：C）：
  `u8` → `u8` → `u8` → `str` `if not(f#3(u8)>=1)`
- **系統字串線索**：`LeaveCouple2`（%s的要求與 %s分手了.）

#### S→C 251 (`0xFB`)

- **協定／名稱**：`TCP` · **TCP_S2C_251**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（4 個讀取點；來源：C）：
  `u8` → `str` → `str` → `u8`

#### S→C 252 (`0xFC`)

- **協定／名稱**：`TCP` · **TCP_S2C_252**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（5 個讀取點；來源：C）：
  `u8` → `u8` → `str` → `str` → `u8` `if not(f#2(u8)!=0xC)`

#### S→C 253 (`0xFD`)

- **協定／名稱**：`TCP` · **TCP_S2C_253**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（3 個讀取點；來源：C）：
  `u8` → `u8` → `str`

#### S→C 254 (`0xFE`)

- **協定／名稱**：`TCP` · **TCP_S2C_254**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（1 個讀取點；來源：C）：
  `u8`
- **系統字串線索**：`LeaveCouple2`（%s的要求與 %s分手了.）

#### S→C 255 (`0xFF`)

- **協定／名稱**：`TCP` · **TCP_S2C_255**
- **直接處理 Stage**：`CShopStageNew`, `CStage`
- **處理函式所屬類別**：`CShopStageNew`, `CStage`
- **變體 1**（1 個讀取點；來源：CShopNew）：
  `u8`
- **系統字串線索**：`SSNMismatched`（身份證號碼不符合。）；`NexonPassMismatched`（NEXON 暱稱 密碼錯誤）；`ErrorWhileDeletingItems`（刪除道具時發生錯誤）；`ResellItemClose`（目前無法使用販賣功能。）；`ResellItemFail`（販賣時出現錯誤。）

#### S→C 256 (`0x100`)

- **協定／名稱**：`TCP` · **TCP_S2C_256**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（3 個讀取點；來源：C）：
  `u8` → `u32` → `u8`

#### S→C 257 (`0x101`)

- **協定／名稱**：`TCP` · **UserMarket_Dialog_257**
- **說明**：拍賣中心對話框廣播
- **變體 1**（1 個讀取點；來源：Dlg:5C279C）：
  `u8`

#### S→C 258 (`0x102`)

- **協定／名稱**：`TCP` · **TCP_S2C_258**
- **變體 1**（1 個讀取點；來源：Dlg:5C279C）：
  `u32`

#### S→C 259 (`0x103`)

- **協定／名稱**：`TCP` · **TCP_S2C_259**
- **變體 1**（3 個讀取點；來源：Dlg:5C279C）：
  `u32` → `u32` → `u32`

#### S→C 260 (`0x104`)

- **協定／名稱**：`TCP` · **Stage_Virt300**
- **說明**：Stage 虛擬槽 +300（u8）
- **直接處理 Stage**：`CStage`
- **變體 1**（1 個讀取點；來源：C）：
  `u8`

#### S→C 261 (`0x105`)

- **協定／名稱**：`TCP` · **TCP_S2C_261_NoPayload**
- **說明**：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送
- **直接處理 Stage**：`CChattingStage`, `CLobbyStage`, `CPrepareStage`, `CUserMarketStage`
- **處理函式所屬類別**：`CChattingStage`, `CLobbyStageGuild`, `CPrepareStage`, `CUserMarketStage`
- **變體 1**（0 個讀取點；來源：CChatting, CLobby, CPrepare, CUserMarket）：
  （空負載，僅 u16 opcode）
- **系統字串線索**：`CannotConnectToShopServer`（目前無法進入購物商場）

#### S→C 262 (`0x106`)

- **協定／名稱**：`TCP` · **TCP_S2C_262**
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（9 個讀取點；來源：Dlg:549E03）：
  `u32` → `u8` → `u32` → `str` → `u16` → `u8` `if not(f#11(u16)!=0xF8)` → `u32` `if not(f#11(u16)!=0xF8)` → `u32` `if not(f#11(u16)!=0xF8)` → `raw` `if not(f#11(u16)!=0xF8)`
- **系統字串線索**：`NoSearchResult`（查詢結果不存在）；`DbErrOrNotExistId`（%s是不存在的玩家或者db發生錯誤.）；`BannedByHack2`（[%s] 玩家無法再繼續進行遊戲）；`BannedByHack`（與其他應用程式發生衝突，無法繼續進行遊戲）；`eventExpUp`（經驗值獎勵活動時間，您將額外獲得 %d% %經驗值。詳細活動）

#### S→C 263 (`0x107`)

- **協定／名稱**：`TCP` · **TCP_S2C_263**
- **直接處理 Stage**：`CLobbyStage`
- **處理函式所屬類別**：`CLobbyStageGuild`
- **變體 1**（2 個讀取點；來源：CLobby）：
  `u8` → `u32`

#### S→C 264 (`0x108`)

- **協定／名稱**：`TCP` · **TCP_S2C_264**
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（4 個讀取點；來源：CChat）：
  `u8` → `u8` → `str` → `u8`

#### S→C 265 (`0x109`)

- **協定／名稱**：`TCP` · **Challenge_265**
- **說明**：伺服器挑戰（u32, str, u32 → 客戶端自動回 C→S 320）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（3 個讀取點；來源：C）：
  `u32` → `str` → `u32`

#### S→C 267 (`0x10B`)

- **協定／名稱**：`TCP` · **TCP_S2C_267**
- **直接處理 Stage**：`CChatStage`
- **變體 1**（1 個讀取點；來源：CChat）：
  `u8`

#### S→C 268 (`0x10C`)

- **協定／名稱**：`TCP` · **Packet_268_CountedU32Triples**
- **說明**：可變長度清單：u8 count，接著 count 個 {u32 a, u32 b, u32 c}。【已修正】原僅標註 sub_4B9E20，實測該函式以 sub_6974B0 讀 u8 count，再迴圈呼叫 sub_5832DB；後者以 sub_697580 讀 u32 定項數，每項再讀 3 個 u32（共 12 位元組），逐項餵給 sub_582E93。故此封包並非無負載。
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **人工審計線路版面（TW，`0x4B9E20`）**：
  ```text
  u8 count
  count x {u32 a, u32 b, u32 c}
  ```
  - 備註：sub_4B9E20 reads u8 count (sub_6974B0), then loops count times through sub_5832DB, which reads three u32s (sub_697580) and appends them.
- **變體 1**（2 個讀取點；來源：C）：
  `u8` → `u32*3`

#### S→C 269 (`0x10D`)

- **協定／名稱**：`TCP` · **TCP_S2C_269**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（1 個讀取點；來源：C）：
  `u8`
- **系統字串線索**：`UMCannotConnectToUserMarket`（暫時無法使用拍賣中心.
詳細內容請參考官網的公告.
造成不便）

#### S→C 270 (`0x10E`)

- **協定／名稱**：`TCP` · **TCP_S2C_270**
- **直接處理 Stage**：`CUserMarketStage`
- **處理函式所屬類別**：`CUserMarketStage`
- **變體 1**（1 個讀取點；來源：CUserMarket）：
  `u32`

#### S→C 271 (`0x10F`)

- **協定／名稱**：`TCP` · **TCP_S2C_271**
- **直接處理 Stage**：`CUserMarketStage`
- **處理函式所屬類別**：`CUserMarketStage`
- **變體 1**（1 個讀取點；來源：CUserMarket）：
  `u32`

#### S→C 272 (`0x110`)

- **協定／名稱**：`TCP` · **TCP_S2C_272**
- **直接處理 Stage**：`CUserMarketStage`
- **處理函式所屬類別**：`CUserMarketStage`
- **變體 1**（6 個讀取點；來源：CUserMarket）：
  `u16` → `u32` → `u32` → `str` → `u32` → `u16`

#### S→C 273 (`0x111`)

- **協定／名稱**：`TCP` · **TCP_S2C_273**
- **直接處理 Stage**：`CUserMarketStage`
- **處理函式所屬類別**：`CUserMarketStage`
- **變體 1**（2 個讀取點；來源：CUserMarket）：
  `u16` → `u32`
- **系統字串線索**：`UMSuccessRegisterItemToMarket`（[%s] 道具成功登錄.）

#### S→C 274 (`0x112`)

- **協定／名稱**：`TCP` · **TCP_S2C_274**
- **直接處理 Stage**：`CUserMarketStage`
- **處理函式所屬類別**：`CUserMarketStage`
- **變體 1**（2 個讀取點；來源：CUserMarket）：
  `u16` → `u32`
- **系統字串線索**：`UMSuccessStopSelling`（[%s] 的拍賣已終止.
[%s] 可以到我的資訊頁面確認.）

#### S→C 275 (`0x113`)

- **協定／名稱**：`TCP` · **TCP_S2C_275**
- **直接處理 Stage**：`CUserMarketStage`
- **處理函式所屬類別**：`CUserMarketStage`
- **變體 1**（1 個讀取點；來源：CUserMarket）：
  `u16`
- **系統字串線索**：`UMItemNotFound`（無此商品）

#### S→C 276 (`0x114`)

- **協定／名稱**：`TCP` · **TCP_S2C_276**
- **直接處理 Stage**：`CUserMarketStage`
- **處理函式所屬類別**：`CUserMarketStage`
- **變體 1**（3 個讀取點；來源：CUserMarket）：
  `u16` → `u32` → `u32`
- **系統字串線索**：`UMSuccessChageLucci`（領取LUCCI成功）

#### S→C 277 (`0x115`)

- **協定／名稱**：`TCP` · **TCP_S2C_277**
- **直接處理 Stage**：`CUserMarketStage`
- **處理函式所屬類別**：`CUserMarketStage`
- **變體 1**（4 個讀取點；來源：CUserMarket）：
  `u16` → `u32` → `u32` → `raw[8]`
- **系統字串線索**：`UMSuccessBuyItem`（已購買[%s] 道具.）

#### S→C 278 (`0x116`)

- **協定／名稱**：`TCP` · **UserMarket_ItemExpiredNotice**
- **說明**：拍賣物品到期通知（CLobbyStage::sub_4C5863：str accountOrNick, u32, u32…；UMItemExpired1 / UMItemExpired2；CShopStageNew/CUserMarketStage::sub_539A17；注意 stringtable 下發是 S→C 200，非 278）
- **直接處理 Stage**：`CLobbyStage`, `CShopStageNew`, `CUserMarketStage`
- **處理函式所屬類別**：`CLobbyStageGuild`
- **變體 1**（3 個讀取點；來源：CShopNew, CUserMarket）：
  `str` → `u32` → `u32`
- **變體 2**（2 個讀取點；來源：CLobby）：
  `str` → `u32`
- **系統字串線索**：`UMItemExpired1`（%s 拍賣中的
%s 道具的
期限已滿.）；`UMItemExpired2`（%s 拍賣中的道具
%d 個期限已滿.）

#### S→C 279 (`0x117`)

- **協定／名稱**：`TCP` · **TCP_S2C_279**
- **直接處理 Stage**：`CLobbyStage`, `CShopStageNew`, `CUserMarketStage`
- **處理函式所屬類別**：`CLobbyStageGuild`
- **變體 1**（4 個讀取點；來源：CShopNew, CUserMarket）：
  `str` → `u32` → `u32` → `u32`
- **變體 2**（2 個讀取點；來源：CLobby）：
  `str` → `u32`
- **系統字串線索**：`UMItemSold1`（%s 已登錄在拍賣中心
%s 道具已售出.
+%d LUCC）

#### S→C 280 (`0x118`)

- **協定／名稱**：`TCP` · **TCP_S2C_280**
- **直接處理 Stage**：`CUserMarketStage`
- **處理函式所屬類別**：`CUserMarketStage`
- **變體 1**（2 個讀取點；來源：CUserMarket）：
  `u32` → `u32`

#### S→C 281 (`0x119`)

- **協定／名稱**：`TCP` · **Empty_Notify_281**
- **說明**：空通知（無負載）。【已修正】原引用的 sub_4B8F3F 實為 C→S 332 的發送端：CSendPacket::possible_ctor_or_dtor_3(v1, 332) 建構 opcode 332，負載由 sub_4B8B1B 決定（依 sub_5CDBD9(flag) 回傳 163/1/36/22/13/4/0 之一）。該函式不是 S→C 281 的接收點，原歸屬有誤。
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（0 個讀取點；來源：C）：
  （空負載，僅 u16 opcode）

#### S→C 282 (`0x11A`)

- **協定／名稱**：`TCP` · **TCP_S2C_282**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（2 個讀取點；來源：C）：
  `u16` → `u32`

#### S→C 283 (`0x11B`)

- **協定／名稱**：`TCP` · **TCP_S2C_283**
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（3 個讀取點；來源：C）：
  `u16` → `u32` → `u32`

#### S→C 284 (`0x11C`)

- **協定／名稱**：`TCP` · **Challenge_284**
- **說明**：伺服器挑戰（無負載 → 客戶端自動回 C→S 333）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（0 個讀取點；來源：C）：
  （空負載，僅 u16 opcode）

#### S→C 286 (`0x11E`)

- **協定／名稱**：`TCP` · **TCP_S2C_286_NoPayload**
- **說明**：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（0 個讀取點；來源：CChat）：
  （空負載，僅 u16 opcode）

#### S→C 287 (`0x11F`)

- **協定／名稱**：`TCP` · **TCP_S2C_287_NoPayload**
- **說明**：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CDenyWhisperListDlg`
- **變體 1**（0 個讀取點；來源：CChat）：
  （空負載，僅 u16 opcode）

#### S→C 288 (`0x120`)

- **協定／名稱**：`TCP` · **TCP_S2C_288_NoPayload**
- **說明**：僅讀取 u16 opcode，無額外負載或僅觸發 UI/轉送
- **直接處理 Stage**：`CChatStage`
- **處理函式所屬類別**：`CChatStage`
- **變體 1**（0 個讀取點；來源：CChat）：
  （空負載，僅 u16 opcode）

#### S→C 289 (`0x121`)

- **協定／名稱**：`TCP` · **Region32_Only_289**
- **說明**：僅 Feat(32) 啟用（TW 關閉）
- **直接處理 Stage**：`CStage`
- **處理函式所屬類別**：`CStage`
- **變體 1**（0 個讀取點；來源：C）：
  （空負載，僅 u16 opcode）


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
  opcodes.json        # 299 個有效 opcode 的雙向變體、verified_layout、RTTI 類別歸屬與 csysstr 線索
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
  │  ├─ ver_csysstr: u32 = '0xE734D04F'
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
| S→C Stage / Dialog / Template 條目 | **344**（含各 Stage 重複 fallback 視角） | 合併後涵蓋 **233 個 S→C opcode**；6 個對話框轉發器精確覆蓋 **19 個 op** |
| 有效 opcode 總數（0..338 稀疏） | **299** | C→S 181 / S→C 233；雙向皆用 **115** 個、僅 C→S **66** 個、僅 S→C **118** 個（C→S 111/112 全走 `sub_57B69C` 重用封包，由人工 capstone 審計補入） |
| 直接呼叫反查圖（`callers_map.json`） | **15,498** callees / **70,810** edges | 對全 `.text` 掃描 `call rel32` 建立 |
| C→S 具明確 RTTI 類別歸屬之 TCP opcode | **132**（共 180 個 TCP C→S 變體） | vftable 直接歸屬 + 2 層無歧義反向 BFS 傳播，多類別衝突者不傳播（**須有 `callers_map.json`**；缺失時 `consolidate.py` 會容錯降級為僅直接歸屬，重建管線請依序執行勿平行 OOM） |
| 人工考證語意命名 | **C→S 80 項 / S→C 119 項** | 涵蓋握手、登入、頻道清單、導向重連（16+13）、資源同步、聊天、喇叭、大廳房間目錄（64/80→82/78、85、86）、CCreateDlg 建房（75）與密碼進房（76）／快速進房（67）、準備室、投票踢人、開局載圖與 112 錯誤碼、回合開始、中繼協商（149/147→125）、對局權威鏡像與物件事件（C→S 107–113/120/**123→S→C 154 Drill**/134/138 ↔ S→C 137–142/144/145/151/**154 `Game_DrillBoxAck`**/156/165/167/170/173/174/180/181）、對局控制/不同步回報（**125** 箱子診斷／126/129–131/136–143/148）、回合結算（153）與 8 槽重建、離房（78/103/157） |
| 人工審計線路版面（`verified_layout`） | **TCP C→S 44 個 / TCP S→C 74 個 / UDP 雙向 10 項** | 補齊 `vtbl+NNN` 虛擬分派（如 S→C 13 `vtbl+192`、82 `vtbl+340`、85 `vtbl+348`）、間接 writer（如 C→S 93 `sub_4DF2EC`）、`sub_57B69C` 對局事件佇列、C→S 123／S→C 154 Drill、S→C 16/78 固定 12×28B 分頁、S→C 141 Lucci `(mult,pcroom)`，以及以 capstone 還原 Hex-Rays 省略之 struct 陣列寫入（S→C 138 `v13[0..13]`）與 `CPacket` 模板讀取器使 CFG 追蹤不可見的台版精確欄位 |

### 12.2 需要注意的語意陷阱

1. **Opcode 不是全域單向命名空間**：同一個數字（例如 `7`、`12`、`21`、`22`、`48`、`99`、`102..117`、`146`、`199`、`261`、`278`）在不同方向與不同 Stage 代表完全不同的結構。**必須以 `(方向, 傳輸層 TCP/UDP, 當前 Stage, opcode)` 四元組分派**。
2. **迴圈展開與互斥分支**：符號執行器對迴圈回邊設有上限（1 次），因此在第 8、9 章中：
   - C→S 以 `loop_begin … loop_end` 明確標出迴圈寫入段（如 op 31、op 75）。
   - S→C 若同一欄位 PC 被多個分支重複走訪會去重；帶有 `f#N` 條件的欄位表示「僅當前面第 N 個讀取欄位滿足條件時才存在」。
3. **`at_*`（vft `+64..+92`）與 `w_*`（vft `+32..+60`）**：`w_*` 是順序追加（內部以目前游標 `pkt+24` 呼叫 `at_*(pos, …)` 再推進游標）。若追蹤結果出現 `at_*`，表示該處直接指定寫入偏移，需以 `args` 第一個參數（游標位置）為準。
4. **動態 opcode（`op=?`）**：`c2s_extractor2.py` 加入 `State.esp_args`（獨立追蹤 `[esp+disp]` outgoing args，並在 `add esp, N` 正向下移）後，TCP 動態 opcode 已**全部歸零**（補回 TCP op 3/4 註冊流程與 op 329 拍賣兌換 Lucci）；以目前管線（Capstone 5.x）重建後 **`dynamic_c2s = 0`**（284 funcs / 401 packets），UDP 0..4 雙向另由 `UDP_VERIFIED_LAYOUTS`（含 `sub_4E9554` / `sub_4ECF93` 10 項）給出逐位元組定義。若要補考證其餘僅符號追蹤的商城／公會／拍賣封包業務語意，可用 x64dbg / Frida hook `0x57B628`、`0x57B757`、`0x5AA68F` 錄製真實 `(opcode, mode, body)`，並直接以 `server/bnb_inspect.py` 解析。
5. **少量未命名欄位語意**：第 8、9 章中名稱為 `TCP_C2S_<N>` / `TCP_S2C_<N>` 者，其**欄位型別、順序與台版分支條件皆已從機器碼精確提取**，僅業務命名尚未逐一人工考據；可搭配每筆列出的 `呼叫者位址 / 類別` 與 `csysstr 線索` 在 `CA.exe.c` 中對照（函式位址即為 `//----- (00XXXXXX) -----` 標頭）。
