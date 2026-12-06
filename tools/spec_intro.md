# 爆爆王（BnB / Crazy Arcade）台版 22 通訊協定逆向工程規格書

> **分析標的**：`CA.exe`（5,591,040 bytes，PE ImageBase `0x400000`）與 Hex-Rays 反編譯檔 `CA.exe.c`（commit `7ce85f0`）
> **版本地區**：台灣（`extracted/Fx/XML/init.txt`：`<nation name="taiwan"/>`，`couple=1`，`quest=1`；Region ID = **8**，字碼頁 **CP950 / Big5**）
> **涵蓋範圍**：TCP 四種封包模式（Mode 0/1/2/3）、Connect/Normal 雙標頭、Check-Byte 與 `keyA` 同步狀態機、滾動 XOR 加密、CRC-32 / CRC-8 / Adler-32、`COSmartStream`（zlib）、`ssi1` 資源容器、MTUDP 封框與 P2P 前綴、兩階段握手、登入／分流／頻道轉移，以及 **297 個有效 opcode**（C→S 177 個、S→C 229 個、雙向共用 109 個）的逐欄位追蹤結果。
> **配套交付物**：
> - `protocol/opcodes.json`：機器可讀的完整雙向 opcode 定義（含發送點、呼叫者簽名、Stage 覆蓋範圍、欄位型別與條件）
> - `protocol/csysstr.json`：由 `csysstr.ssd` 解出的 **5,335 條**繁中系統字串對照表
> - `server/bnb_codec.py`：零第三方依賴的完整 Python 編解碼器
> - `server/test_bnb_codec.py`：15 項單元測試（含真實 `.ssd`/`.ini` 解密對拍、golden bytes、雙向多封包狀態機、UDP 封框）
> - `server/emu_server.py`：可啟動的 `asyncio` 參考伺服器骨架（含 `--self-test` 端到端握手與登入對拍）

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

### 1.2 連線拓撲 [已驗證 + 推定]

```
[NewPatcher / 網頁登入取得 GI= Token]
        │
        ▼ TCP 連線（Login Server）
┌─────────────────┐   Stage A (S→C Connect 封包: newKeyA)
│  CLoginStage    │ ◄──────────────────────────────────────
│  (0x569420)     │   Stage B: C→S 0 (4×u32 版本) → S→C 189,2,1,53
└─────────────────┘   C→S 31 (帳號清單) / C→S 11 (GI Token 驗證)
        │             S→C 4 (code=0 + 帳號/頻道資訊 + 台版 Feat(9) 尾段) → C→S 9
        ▼
┌─────────────────┐   C→S 7/5 選擇頻道 → S→C 7 (u8 world, u32 ch, u32 ip, u16 port)
│ CSelectServer   │   收到 S→C 7 成功後：sub_5AA9A8 斷開目前 socket → sub_5D828F 設定目標
│  (0x56D2FB)     │   → sub_5AC031 連線至遊戲頻道 (IP, Port)
└─────────────────┘
        │
        ▼ TCP 連線（Game / Channel Server，UDP 對應 Port = TCP Port + 1）
┌─────────────────┐   C→S 6 (多帳號 + SessionKey1/2 轉移驗證)
│ CSessionStage   │ ──► CLobbyStage ──► CPrepareStage(一般/公會/練習)
│  (0x4B7DF2)     │ ──► CGameStage (135..191 遊戲內封包 + UDP 0..4)
│  CChatStage     │ ──► CShopStageNew / CExchangeStage / CUserMarketStage
└─────────────────┘   全程背景心跳：C→S 14 (u32 timeGetTime, u32 counter)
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
- 當收到長度超過 `recvMax`（`0x1FFFE`）或 check byte 不符時，`CClientSocket::sub_578A59/578A8C` 會以錯誤碼 `3, 5, 6, 7` 觸發 `sub_699A70/699A90` 重新計算狀態。Stage A（`sub_5D86DD`）與 Stage B（`sub_5D00B9` 後）會呼叫 `setKeyA(newKeyA)`。

### 2.3 Normal 封包（`CSendPacket`，2-byte Big-Endian opcode）

| Offset | Mode 0（純 BE） | Mode 1（XOR + CRC32） | Mode 2（XOR + CRC8，**遊戲預設**） | Mode 3（純欄位 + 滾動 XOR + CRC8） |
|---:|---|---|---|---|
| `0` | `chk` (1B) | `chk` (1B) | `chk` (1B) | `chk` (1B) |
| `1` | `gap` (1B，保留/未用) | `gap` (1B) | `gap` (1B) | `gap` (1B) |
| `2..` | `BE16(bodyLen)` @2 | `BE16(bodyLen ^ 0xA569)` @2 | `BE16(bodyLen ^ 0xA569)` @2 | `BE32(bodyLen ^ 0x96CA5395)` @2 |
| Body 起點 | `@4` | `@4` | `@4` | `@6` |
| Body 內容 | 明文（`ctr!=0` 時 opcode 經置換表） | `RollingXorEnc(body, ctr)` | `RollingXorEnc(body, ctr)` | `RollingXorEnc(body, ctr)` |
| Trailer | 無 | **`BE32(crc32_bnb(ctr, body))`**（**純 BE32，不 XOR**，`sub_669030`） | `u8 crc8_bnb(ctr & 0xFF, body)` | `u8 crc8_bnb(ctr & 0xFF, body)` |
| 總長度 `N` | `4 + bodyLen` | `8 + bodyLen` | `5 + bodyLen` | `7 + bodyLen` |
| 最小合法長度 | `6`（含 2B op） | `10` | `7` | `9` |

> **重要勘誤提醒**：Mode 1 尾端 CRC-32 由 `sub_669030` 寫入，是**純 Big-Endian u32**（不要套用 `^0x96CA5395`）；Mode 3 雖然基本型別（u8/u16/u32）與 raw block **不做純量 XOR**（同 Mode 0），但 **Body 仍做滾動 XOR、長度欄仍 XOR `0x96CA5395`、尾端仍有 CRC-8**。

### 2.4 Connect 封包（`CSendPacketConnect`，1-byte opcode，無 gap byte）

用於連線初始階段（如 Stage A S→C、C→S op 2 等 `CSendPacketBase` 早期變體）：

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
        s = (s - 0x63C72463) & 0xFFFFFFFF       ; 1674226915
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
| **BnB CRC-32** | `sub_668E80` | `0x04C11DB7`（MSB-first，同 CRC-32/MPEG-2 表） | `seed = ctr`（完整 32-bit） | 無反射、無最終 XOR | **解密前（即明文）Body**（含 opcode） | Mode 1 尾端 **純 BE32** |
| **BnB CRC-8** | `sub_668F90` | `0x07`（MSB-first，`crc = tbl[crc ^ b]`） | `seed & 0xFF`（TCP 為 `ctr & 0xFF`；UDP 為 `0`） | 無反射、無最終 XOR | TCP：明文 Body；UDP：`len` byte + payload | Mode 2/3 尾端 1B；UDP 尾端 1B |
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

解壓後的 `COSmartStream` 負載使用 **`CISmartStream` Little-Endian 原語**（`sub_6995F0` = LE u16；`sub_6997B0` = `u32 LE len` + bytes，含結尾 `NUL`）：
- **`csysstr.ssd`**：`u16 LE count`（**5335**），接著重複 `count` 次 `{ u32 LE keyLen; key[keyLen]; u32 LE valLen; val[valLen] }`。`CStringMan::sub_5CFE6C` 讀入後經 `sub_6682F0` 正規化鍵名（原始鍵首字元常帶分類前綴如 `?`、`2`、`!`）。已完整匯出至 `protocol/csysstr.json`。
- **`stringtable.ini`**：道具說明文字表（解壓後 9,801 bytes；若本地版本不符，客戶端發送 **C→S 278** 空封包向伺服器索取新版）。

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

### 5.3 CUDPPeerMan 前綴與內層遊戲封包

進入 `CUDPPeerManBase`（`0x5EC943` 接收、`0x5ECA87` 廣播、`0x5ECB1E` 單播）的 payload 帶有 **2-byte 前綴**：

```text
[type: u8] [slot: u8 (0..12)] [內層資料...]
```

| `type` | 用途 |
|---:|---|
| `0` | NAT 穿透 / Peer 註冊 |
| `1` | **遊戲封包**：剝除前 2 bytes 後交給 `sub_5AA5BF` → Stage `vft+232` |
| `4` | Peer 斷線通知 |

內層遊戲封包為 **Normal Mode 0（純 Big-Endian、無外層 TCP 標頭、無滾動 XOR、無純量 XOR）**：`BE16(opcode)` 後直接接 plain BE 欄位。

### 5.4 UDP Opcode 欄位（`[已驗證]` C→S writer 追蹤）

| Op | 方向 | 發送／處理函式 | 欄位（Mode 0 plain BE，不含 u16 opcode） |
|---:|---|---|---|
| 0 | C→S | `sub_4E9554` | `u8`, `raw[4]`, `[loop: u8 *u8(byte_96EDC4)]`（輸入按鍵／佇列狀態） |
| 1 | C→S | `sub_4E9554` | `u8 localSlot([g_Game+64032])`, `u8`, `u8`, `u8`, `u16`, `u16`, `u8`, `u8`, `u8`（角色移動／方向／座標同步） |
| 2 | C→S | `sub_4E8FDD` | `u8 localSlot`, `u8`, `u8`, `u16`, `u16`（放水球／座標動作） |
| 3 | C→S | `sub_4E9554` | `u8`, `raw[4]`, `raw[16]`, `u8`, `u8`, `u8` |
| 4 | C→S | `sub_57928D`, `sub_579AA2` | `u8 localSlot`, `u16`（計時／同步值） |
| 0..3 | S→C | `CGameStage::sub_4ECF93 → sub_57A288 / sub_579EA0` | 依 `slot != localSlot` 更新其他玩家位置／狀態；基底含 `u8 slot` 與後續同步欄位 |
| 4 | S→C | `CGameStage::sub_4ECF93` | `u8 slot`, `u16 value` |
| 2 | S→C | `CLoginStage::sub_565CC6` | 登入階段 UDP 測試回覆 |
| 5 | S→C | `CStage::sub_4B9743` | 通用 UDP 控制 |

---

## 6. 握手、登入與分流逐封包詳解 [已驗證]

### 6.1 Stage A：伺服器問候（S→C Connect，`sub_5D86DD`）

客戶端以 Connect reader（`0x6977E0/697840/6978B0`）依序讀取：

| # | 型別 | 名稱 | 條件 / 說明 |
|---:|---|---|---|
| 1 | `u8` | `status` | 後續分支依據 |
| 2 | `i16` | `a3` | |
| 3 | `i16` | `a4` | 若為 `-1` 或 `-2` 則中止連線 |
| 4 | `u32` | `newKeyA` | 用於更新 socket `keyA`（低 8 bit 參與 Check Byte） |
| 5 | `str` | `msg` | 系統訊息／公告 |
| 6 | `u8` | `extFlag` | 僅 `status == 1` 且地區開關成立時讀取 |
| 7 | `str` | `extStr` | 同上 |
| 8 | `u32` | `extVal` | 同上 |

完成後呼叫 `setHeaderType(3)` 與 `setKeyA(newKeyA)`。

### 6.2 Stage B：版本交換與資源同步

1. **C→S op 0**（`sub_5A1E40`，Normal Mode 2）：固定寫入 **4 × `u32`**（台版跳過第 5 個 u32）：
   - `[*g_DynamicImgContext + 8]`
   - `[*g_StringMan + 88]`
   - `[*g_MultiServer + 108]`
   - `ret(sub_5C8224)`（客戶端版本／組建值）
2. **S→C op 189**：`fxdynimginfo.ssd`（`smartstream` 負載）。
3. **S→C op 2**（`sub_5D00B9`）：完成後再次 `setHeaderType(3)`。
4. **S→C op 1**（`sub_5D7E8E`）、**S→C op 53**（`sub_5C8BE3`）。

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
    u32 sessionKey1                     ; sub_5D92B6（後續 C→S 6 使用）
    str accountId                       ; sub_5D92DB
    u8  f21                             ; sub_5D93E6
    u32 sessionKey2                     ; sub_5D9300（若為 0 會清除 v60 旗標）
    str nickOrToken                     ; sub_5D9332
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
    u32 serverIp                         ; 直接傳入 sub_5D828F（網路位元組序 dword）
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
- **`sub_5D893D(conn, sessionKey1, sessionKey2)`（選服分流後使用）**：
  ```text
  u8 accountCount
  repeat accountCount: { str accountId; u32 key1; u32 key2 }
  u8 localFlag                          ; *(conn + 8)，送出後清零
  u32 sessionKey1                       ; 來自登入階段保存值 (dword_92AAEC + 888)
  u32 sessionKey2                       ; (dword_92AAEC + 892)
  ```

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

---
