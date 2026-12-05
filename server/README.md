# 台灣爆爆王 BnB Taiwan v22 伺服器模擬器 (`CA.exe` `CNation=8`)

基於對台灣版 `CA.exe` (Protocol v22, `CNation=8`) 逆向工程與客戶端封包檔 (`Fx.idx/.idd`, `CharTE.idx/.idd`, `EmoTE.idx/.idd`, `*.ssd`) 實作的實驗性伺服器模擬器；協定、相容性和安全性仍有未完成項目。採用 **TypeScript 7 + Bun 1.4.5 + SQLite (`bun:sqlite` WAL)** 架構。

> **安全警告：僅供隔離環境使用。** HTTP GM 控制台及管理 API 預設停用；若以 `BNB_ADMIN_PORT` 啟用，會監聽 `BNB_BIND_HOST`（預設 `0.0.0.0`），沒有身分驗證並允許跨來源存取。任何能連線的人都能使用管理功能。請勿直接暴露於公網；部署前須加上存取控制、TLS 與網路隔離。
> 預設相容模式的頻道交接 C→S 6 在 token 驗證失敗時仍可能允許已有帳號進入，啟用自動註冊時也可能自動建帳；不要將這些路徑當作安全身分驗證。
> 在預設相容模式中，已檢視客戶端 `0x005D893D` 分別從 S→C 4 的 UID 位置與後續 session-key 位置取值；Server 現以完整格式中的 nickname、UID 和第二個 u32 作選頻提示，2P 必須兩筆一致才選取該頻道。**這不是驗證登入**：比對失敗仍可能進入預設頻道，短格式僅在符合已觀察的結構、所有帳號的舊式 token 提示都對應不同帳號且目標一致時採用提示；所檢視客戶端短格式該 u32 來自 UID 欄，未證實是 token。模擬器及部分 E2E 使用此欄位次序，其餘舊測試仍使用舊模擬形狀，未證明真實客戶端相容。
> token 現使用密碼學隨機數產生非零 32 位值，精確比對拒絕零；選頻只更新由該登入連線核發的記錄，不再悄悄替換已傳出的 key。**預設相容模式仍不是安全認證**：C→S 6 未強制比對，token 不到期不消耗且無速率限制。選頻提示不匹配時仍可能進入預設頻道；短格式與被截斷的完整格式可能無法區分，兩者都不能作認證依據；記錄不屬於選頻連線時仍回成功但不更新目標，頻道重入尚未修復。
> 預設相容模式的 C→S 6 會在自動建帳前檢查每個經 1–2 限制後處理的帳號是否有非空字串及至少一個 u32。初次交接的帳號查詢及自動建帳以同一資料庫交易處理；任一帳號無法載入、仍在停權或 UID 重複時拒絕入場並回滾該次新建帳號及新手道具。這不驗證身分，封包格式仍有歧義，且交易不涵蓋之後的大廳通知／網路操作。C→S 6 重入也會檢查停權，但其他路徑和已在線連線的停權執行尚未全面驗證。
> 預設相容模式的 C→S 6 同連線重入目前只接受頻道連線處於選頻階段、沒有房間且所有原帳號仍由該連線索引，並要求帳號數量及順序不變；不符時忽略封包。這只維護局部狀態，首次交接仍未認證。啟用 `BNB_STRICT_PE_CRC` 時，已檢查到的錯誤 PE 欄位現在會在自動建帳之前拒絕，但短格式沒有這些欄位仍可通過，且其他格式及副作用尚未完整驗證；此設定不是安全防線。
> **實驗性 C→S 6 嚴格模式**：設定 `BNB_STRICT_CHANNEL_HANDOFF=true`（預設 `false`）後，初次交接只接受頻道連線上精確的 `0x005D893D` 完整格式，要求 1P／2P 的 nickname、UID、key、帳號順序及目標一致且屬於同一筆 S→C 4 核發批次；帳號必須存在且未停權。key 在核發後 120 秒到期，成功時整批一次性消耗，失敗不部分消耗，也不從交接自動建帳。這會拒絕短格式、忽略同連線重入；成功後即使大廳送包失敗也不回復 key，需重新登入。真實客戶端相容性未驗證。
> 交接被要求斷線時，伺服器會停止派送同一 TCP 資料區塊中後續已解碼封包；這修正了拒絕後仍處理管線封包的問題，不代表其他封包已完成安全審核。
> 商城 C→S 38 現在 fail-closed：封包內字串與 u32（已檢視為 S→C 4 存於位置 95 的公開 UID，不是秘密）一律不作身分證據，連線若無已附加帳號就直接忽略，不再依 nickname／loginId 附加帳號。此前任何 TCP 角色（登入閘道、頻道、獨立商城埠）都能只憑名稱附加任意既有帳號並操作其資產，繞過 C→S 6 與實驗性嚴格交接。商城入場現在只接受同一連線已由 C→S 6 附加的帳號（遊戲內 C→S 316/318 直通隧道）；獨立 `:3850` 商城埠沒有可驗證的交接流程，直連入場因此停用，待客戶端確有回傳秘密 token 的證據才可能恢復。商城／自由市場的階段生命週期封包（`C→S 269/316/317/319/321/324/325/328`）同樣要求已附加帳號，未附加帳號的連線既不能開啟隧道，也不能偽造 Shop／UserMarket 階段；該 handler 其餘會變更資產的封包原本就有 `primaryAccount` 守衛。無帳號連線的大廳／房間進入鏈也已閘門：`C→S 78/77/76`（回大廳、快速加入、指定房間）連同 `enterChannelLobby`／`joinRoomAndNotify`／`performQuickJoin` 三個中央檢查點、`C→S 261`（啟用＋Shop stage＋隧道）、`C→S 273`（裝備同步的 stage 切換）、`game-handler` 未列 opcode 的 default（只有實際佔位房間者才進入 Game stage），以及唯讀 `C→S 67/69/74/80` 與檢舉 `C→S 105`（匿名 uid 不再為 0）；`tests/cross-role-auth-observations.test.ts` 以未綁定 socket 實測這些封包後 stage 仍為 Login、`channelId`/`roomNo` 保持 0、隧道關閉且無對應回應。見 `tests/shop-handoff-security.test.ts`。
> C→S 2/11/33 現在只在登入角色連線處理，頻道與獨立商城連線一律忽略。客戶端證據：三者的建包與觸發都在登入階段（`CLoginStageChina`、登入對話框、Beanfun 啟動流程），2/11 帶有 `facade+20 == -1` login 路由守衛（`0x005D828F(1, -1, ...)` 結構上解析為 -1，頻道路由為表索引），33 在 `CEKeyClientHandler`（`0x00561394`）於登入階段分派時建構。此前密碼正確者可在頻道連線上以 C→S 2 整批換綁帳號、重設選頻階段並覆寫 `sessionsByUid`。C→S 31 **刻意不加**角色閘門：建包器有相同 login 路由守衛，但反編譯中找不到 `sub_5D8494` 的任何呼叫點，而既有 E2E 將其建模為大廳 2P 追加，真實發送情境未定；它仍受密碼與停權檢查、且只能追加至 2 帳。C→S 6 的初次交接現在也只在**頻道連線且階段為登入**時處理（重入分支另有原本的閘門）；四個發送點——`0x004C55BA` 內聯建包、`sub_5D893D` 經 `0x0056C0C8`、`sub_5D8A3F` 經 `0x004B3BF9`/`0x004B7B3E`（`sub_5D8879` 無文字呼叫點）——全都先關閉舊 socket（`sub_5AA9A8`/`sub_5D8157`）、以頻道表重設路由（`sub_5D828F`）、重連成功（`sub_5AC031` → `sub_5D847C` → `sub_5D82E1`）後才在非空 socket 檢查下建包，真實客戶端不會在登入或商城連線上發送 6。四者在自動註冊開啟時都可建帳。同一 UID 的重複綁定現在由**較新的認證連線接管**（其他存活連線被斷開，全部綁定點 C→S 2/11/31/33 與嚴格／相容 C→S 6 皆經 `bindAccountSession`），同連線重複登入釋放不再持有的索引，並同時移除該 UID 的 UDP 端點（`peersByUid`＋`uidByAddrKey`——後者是 relay 帧寄件者認證的來源，否則換綁後舊位址仍能冒充該 uid），保留規則與 `removeSession` 一致（其他存活連線仍持有該 UID 則不移除）；`removeSession` 的條件式刪除保證被踢連線的清理不會解除新擁有者的綁定。`C→S 31` 追加 2P 帳號時跳過已附加的 uid（同封包重複憑證與跨封包重送都不再產生重複 uid，避免同一玩家佔兩個房間座位）；接管語意（較新認證連線斷開舊連線）由 `tests/cross-role-auth-observations.test.ts`（C→S 31）與 `tests/strict-channel-handoff.test.ts`（嚴格 C→S 6）直接覆蓋。
> 嚴格模式**只限制 C→S 6，不是伺服器安全模式**：其他登入／商城／遊戲及 UDP 路徑仍有已知漏洞；32 位 key 無速率限制、傳輸亦未提供 TLS。不可因此對不可信網路開放。
> C→S 36 原可未登入更新任意帳號密碼；Server 現在一律拒絕該分支，密碼變更功能暫時不可用，客戶端語意仍待確認。
> 帳號密碼目前使用固定字串加 SHA-256，沒有逐帳號隨機 salt 或抗暴力破解的密碼雜湊；請勿使用真實或重複使用的密碼。
> C→S 104 的房間管理命令原先缺少 GM 權限檢查，現一律停用，合法的該路徑管理功能也不可用；其他 GM 命令及 HTTP 管理 API 並未因此獲得授權保護。
> C→S 337 舊處分分支錯把預設為 1 的 VIP 標記當 GM 權限；現一律忽略 337（包括原本已忽略的商城稽核），合法處分功能也不可用。多個會直接發放資產、操作對局或全服廣播的測試聊天指令已停用；其他指令及封包仍未完成安全審核，不可供不可信玩家使用。
> C→S 114 少於 6 bytes 的負載不再觸發結算；其餘解析仍與已檢視客戶端不一致，也尚未確認階段、模式及權限檢查。C→S 153 現在忽略不足 3 bytes 的負載，但完整負載仍可在未充分驗證權限或對局狀態時觸發結算；請勿讓不可信客戶端連線。
> C→S 115/116 的簡化傷害分支現在要求席位屬於發送 session 且存在於對局，但仍可使用自己的席位偽造命中，客戶端欄位語意及相容性也未驗證。C→S 117 在 Game 階段暫時忽略，避免把腳本事件當傷害；真正的對戰腳本事件尚未實作，可能影響功能。

> UDP 中繼接受自報 UID，亦會用位址／slot 推測身分；單播目標未驗證房間歸屬。CRC 與 endpoint 索引清理均不是認證，請勿對不可信網路開放。

### UDP framing 現況

- 已檢視 `CA.exe.c` `0x00693100` 對 `[length, ...inner]` 算 CRC；`0x00693D00` 驗完整 frame CRC 為 0，支援同 datagram 多 frame。Server 接受此校驗與舊版 `CRC(inner)`，但目前只解析單一 frame。op 2 的範例為 `[03,00,02,b3]`（客戶端規則）與 `[03,00,02,0e]`（舊格式）；op 5 為 `[03,00,05,a6]` 與 `[03,00,05,1b]`。
- `encodeMtUdpFrame` 預設舊格式，傳 `"client"` 選客戶端規則；內層限 254 bytes。回顯兩種格式僅經模擬測試，不證明登入或天梯實機相容。
- `BNB_UDP_DATAGRAM_MODE=compat`（預設）保留分流優先序：完整 MTUDP frame → 8-byte 舊 relay header 加完整 frame → 舊 raw bind／relay。格式可能重疊：例如長度 6、首 byte 為 5 的毀損 frame，可被當成未驗 CRC 的 raw relay 並重新綁定自報 UID；舊 header 校驗失敗也可能落入 raw bind。**compat 下 CRC 失敗不保證整個 datagram 被丟棄**。
- 設 `BNB_UDP_DATAGRAM_MODE=frame-only` 可讓兩個 UDP 埠只按單一完整 frame 處理，不嘗試舊 header 或 raw 分支；這會停用依賴那些分支的舊模擬功能，實際客戶端影響未驗證。兩種 CRC 仍都接受，某些舊格式資料也可能碰巧是合法 frame，會按 frame 處理；多 frame datagram 仍不支援。此選項只限制分流、**不是身分驗證或安全模式**：位址／slot 推測等問題仍存在。見 `tests/udp-dispatch.test.ts`。
- `0x005EC374` 已檢視分支的 8 bytes 位於 MTUDP 內層；Server 的舊路由卻置於 frame 前，欄位意義、完整呼叫路徑和修法待查。相同地址多 UID 時反向索引採最後登記者，登記者移走不會回復先前 UID；不代表可靠身分綁定。

## Opcode 命名索引

- [逐項目錄](OPCODE_CATALOG.md)：區分 C→S、S→C、P2P UDP 與伺服器 UDP 探測；記錄候選名稱、來源、已知分歧與部分已整理的子 opcode；未列出不表示不存在。
- 機器可讀：`src/protocol/opcode-catalog.json`，或 `GET /api/protocol/catalog`。資料是索引，不是相容性保證。
- 修改規格表、處理器或索引命名後，執行 `python3 tools/generate-opcode-catalog.py`；用 `--check` 確認索引是否需要重建。
- 程式介面：`src/protocol/catalog.ts` 提供 `getCatalogOpcode(namespace, opcode)`、`getCatalogSubcommands(direction, opcode)`、`matchCatalogSubcommands(direction, opcode, selectorId, value)`；先依階段與欄位明確選擇 JSON 中的 `selectorId`，再傳入已解讀的值。`eq`／`gte` 可返回多筆，空結果代表沒有已整理的匹配，不代表子碼不存在；不會自動解讀封包，也不代表已驗證相容性。C→S 119 寬度仍是推定，S→C 149 只描述部分兔子及闖關物件路徑，183 的 u32LE 只依據伺服器 builder。唯讀目錄在執行期亦凍結，索引不得作權限判斷。
- 同一 opcode 可有多個 selector 上下文：例如 S→C 107 練習準備傳入 `practice-slot-low-nibble` 與 `tag & 0x0f`，一般準備／聊天傳入 `normal-chat-slot-low-bit` 與 `tag & 1`；不可把整個 byte 當 selector 值，也不能只靠數值推定階段。
- S→C 149 的 `game-component-type-u16` 是外層元件識別；`rabbit-script-subop` 與 `stage-clear-object-state-byte-peek` 是不同物件路徑中的欄位。查詢命中不證明物件存在或會採用該解析器，不能只用數字 4 推定後續布局。
- HTTP 查詢：`GET /api/protocol/lookup?namespace=C2S&opcode=100`，namespace 為 `C2S`、`S2C`、`UDP_P2P` 或 `UDP_SERVER_PROBE`，opcode 為十進位；回傳條目及該方向已整理的子碼。未知值 404、參數不合法 400；原 `/api/protocol/catalog` 不變。管理 API 無認證，**請勿為查詢功能暴露於公網**。

## 服務通訊埠與架構

| 服務元件 | 預設埠號 | 通訊協定 | 說明 |
| :--- | :--- | :--- | :--- |
| **Login / Gateway Server** | `0.0.0.0:3838` | TCP (`Degree 0 -> 2/3`) | `0x5D86DD` 首包握手 (`min=22, cur=22`)、`C->S 0/282` `.ssd` 同步、`C->S 2/11/31/33` 帳密/註冊與 Beanfun OTP 登入、自動創帳、`C->S 9/10` 頻道清單與分流導向 (`S->C 7`) |
| **Gateway MTUDP** | `0.0.0.0:3839` | UDP (`MTUDPBase`) | 單一 frame 的 op 2/5 探測原樣回顯（實際登入效果未驗證） |
| **Channel / Game Server** | `0.0.0.0:3840` | TCP (`Degree 0 -> 2/3`) | `C->S 6` 進頻道交接（尚未安全驗證）、5 秒防外掛心跳 (`C->S 14 -> S->C 18`)、大廳 (`Stage 11`, 含 `C->S 68 -> S->C 70` 個人檔案與 `C->S 80 -> S->C 85` 房間預覽)、備戰室 (`Stage 12`)、20Hz 權威水球對戰與合作怪物模式 (`Stage 13`, 十字水柱射線、軟磚掉落、死亡噴裝 `C->S 132`、撿錢袋 `C->S 133 -> S->C 165`、怪物波次過關 `S->C 160/161/266`、`S->C 148` 結算)、台版內嵌商城隧道 (`C->S 316/317/318` <-> `S->C 263`)、自由市場、公會、情侶戒指、每日任務 (`C->S 312/313`)、好友與信箱 |
| **Channel MTUDP Relay** | `0.0.0.0:3841` | UDP (`MTUDPBase` + `CUDPPeerManBase`) | op 2/5 回顯、舊格式 8-byte UID 中繼路由與推測的移動同步；客戶端中繼相容性待驗證 |
| **Shop / Guild Server** | `0.0.0.0:3850` | TCP (`Degree 0 -> 2/3`) | `0x5AC7A4` 獨立商城與公會副連線支援 |
| **即時監控與 GM 控制台** | 預設停用；明確設定埠後監聽 `BNB_BIND_HOST` | HTTP | 繁體中文即時監控面板、即時二進位封包監控串流、雙人對戰模擬器 (`POST /api/simulate-match`)、全服公告 (`POST /api/broadcast`)、點數與道具發放 (`POST /api/grant`)、`multisvr.ssd` 線上產生器 (`GET /api/multisvr.ssd`) |

### 程式結構與驗證

- `src/net/udp-framing.ts`：MTUDP 單一 frame 編解碼與舊格式分流；`src/net/udp-server.ts`：UDP 收發、endpoint 與中繼。
- `src/server.ts`：資源初始化、TCP／UDP／HTTP 監聽器及生命週期。
- `src/admin/`：HTTP 管理入口、全域／房間操作與協定查詢；`RoomControlBody` 只是靜態型別，未完整驗證 HTTP 輸入。仍未認證且使用寬鬆 CORS，拆分程式碼不構成安全防護。
- `src/handlers/`：依序處理 C→S 封包；多用途 opcode 的分派順序不可任意調換。
- `src/models/`、`src/db/`、`src/crypto/`、`src/assets/`：狀態、儲存、封包格式與客戶端資產。
- `src/net/frame-constants.ts` 集中模擬器所用的初始序號、步長及加密度；這些是目前協定實作的值，不是可任意改動的部署設定。
- Degree 0/1/2 幀的 16 位長度無法容納超過 65535 bytes 的負載，編碼時會拒絕而非截斷；Degree 3 的既有解碼上限只描述此 Server 的實作。選定 key 0／非零序號的 Degree 0 解碼依 `CA.exe.c` `0x006963B0` 交換 opcode 兩個位元組；其他金鑰模式仍待核對。
- `readSmartStreamContainer` 會拒絕不完整的長度與資料，避免依偽造長度做補零配置；`PacketReader.readRaw` 仍保留舊有不足時補零語意，呼叫者必須先驗證長度。模擬客戶端拒絕將未知欄位結構的 Degree 0 writer 轉成 C→S Degree 2。
- 測試需要工作區既有的 `CA.exe.c`、遊戲資產及 `.ssd`／`.ini` 檔；`multisvr.ssd` 測試使用記憶體中的自製資料，不讀寫本機生成檔。測試通過不代表所有協定路徑已驗證。

## 遊戲內聊天室指令

下列測試指令因缺少可信的管理權限而停用：`/notice`、`/lucci`、`/cash`、`/item`、`/win`、`/megaphone`、`/loud`、`/map`、`/heal`、`/bonus`、`/returnstage`、`/nextstage`、`/addbot`、`/guildwar`、`/superroom`、`/airplane`、`/ghost`、`/rgbnotice`、`/zzang`、`/clusterdrop`、`/timersync`、`/floorrle`、`/jackpot`。`/ladder` 與 `/laddercancel` 僅在目前連線佔有房主席位時執行，但交接認證仍有漏洞。其他僅向自己傳送模擬封包等指令仍存在，尚未全面審核；停用上述指令不代表遊戲或其他廣播路徑安全。

## 快速啟動指令

```bash
cd server
npm ci

# 型別、目錄一致性及自動化測試
npm run check

# 如需實際客戶端連線，另行產生本地 multisvr.ssd（非官方原檔）。
# 注意：此指令會覆寫指定路徑，請先確認檔案不存在或已備份。
npm run gen-ssd -- 127.0.0.1 3838 ../multisvr.ssd

# 啟動伺服器
npm start
```

## 環境變數設定

- `BNB_PUBLIC_IP`：對客戶端宣告之伺服器 IPv4（預設 `127.0.0.1`；區域網路或公網架設時請設為主機 IP，並搭配 `npm run gen-ssd -- <IP> 3838 ../multisvr.ssd`）
- `BNB_GATEWAY_PORT`：登入 TCP 埠（預設 `3838`）
- `BNB_CHANNEL_PORT`：頻道 TCP 埠（預設 `3840`）
- `BNB_GUILD_PORT`：商城/公會 TCP 埠（預設 `3850`）
- `BNB_ADMIN_PORT`：網頁監控與 GM 控制台 HTTP 埠（預設 `-1`，停用；例如設 `8080` 才啟用，仍無認證）
- `BNB_BIND_HOST`：所有 TCP／UDP／HTTP 監聽位址（預設 `0.0.0.0`）；若不需區網存取可設 `127.0.0.1`。
- `BNB_GATEWAY_UDP_PORT`、`BNB_CHANNEL_UDP_PORT`：獨立指定 UDP 埠；未指定時分別為 TCP 埠加 1。TCP 埠 0 時預設 UDP 埠也為 0。
- `BNB_UDP_DATAGRAM_MODE`：`compat`（預設）或 `frame-only`，同時套用 Login／Channel UDP；格式選擇及限制見上方 UDP framing 現況。無效值啟動失敗。
- `BNB_CLIENT_ROOT_DIR`、`BNB_SQLITE_PATH`：客戶端資產目錄與資料庫路徑；SQLite 可設 `:memory:`。
- `BNB_AUTO_REGISTER`、`BNB_STRICT_PE_CRC`：接受 `true`／`false` 或 `1`／`0`，預設分別為 `true`、`false`。 前者控制登入／交接中呼叫自動建帳的分支，不禁止獨立的註冊功能，也不驗證 Beanfun token 或修復 C→S 6 交接漏洞。
- `BNB_STRICT_CHANNEL_HANDOFF`：`true`／`false` 或 `1`／`0`，預設 `false`；僅對 C→S 6 啟用上述實驗性完整格式與一次性批次檢查。
- 監聽埠 `0` 讓系統分配可用埠；`BNB_ADMIN_PORT=-1` 停用 HTTP（預設）。IPv4、埠號及布林值會在啟動時驗證；無效值不再靜默轉換。
- SSD 工具依序採用命令列參數、舊工具相容變數 `BNB_LOGIN_TCP_PORT`、`BNB_GATEWAY_PORT`、預設值；IP 採參數、`BNB_PUBLIC_IP`、預設值。`BNB_MULTISVR_OUTPUT_PATH` 可指定輸出，第三個位置參數優先；輸出會覆寫既有檔案。控制台留空時使用目前設定的公開 IP 與實際綁定的登入埠。

程式建立設定時，明確傳入的 `ServerConfig` 覆寫值優先於環境變數。這些設定不會修復上述認證、管理介面與封包安全問題；`frame-only` 只關閉特定 UDP 格式分支。

## 伺服器生命週期

- 每個 `BnbTwV22Server` 實例只能 `start()` 一次；停止、取消或啟動失敗後，若需重新啟動請建立新實例。重複呼叫 `stop()` 安全。
- 啟動任何監聽服務失敗時會回收已開啟的監聽器、計時器及資料庫，並傳回原始錯誤。啟動尚未完成時呼叫 `stop()` 會取消啟動；呼叫者仍應等待 `start()` 的 Promise 並處理取消錯誤。
- 關機會在關閉資料庫前清理連線和房間，但不因伺服器關機觸發進行中對局的勝負結算；未完成對局不會因關機而產生結果。一般玩家斷線仍維持原本的結算檢查。
- 若個別清理步驟出錯，仍會嘗試關閉其他資源，`stop()` 最後以 `AggregateError` 回報。
