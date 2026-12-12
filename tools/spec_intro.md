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
