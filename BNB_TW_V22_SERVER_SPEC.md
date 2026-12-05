# 台灣版《爆爆王 Crazy Arcade BnB》v22 伺服器完整逆向工程與技術規格書

> **目標執行環境**：TypeScript `7.1` + Bun `1.4.5` (`Bun.listen` / `Bun.udpSocket` / `bun:sqlite` / `node:zlib`) + SQLite (WAL 模式)<br>
> **逆向基準檔案**：台灣版正式客戶端 `CA.exe`（PE32, `ImageBase = 0x00400000`, 檔案大小 `5,591,040` bytes）、Hex-Rays 反編譯原始碼 `CA.exe.c`（`668,313` 行, `CP950` 編碼）、靜態封裝檔 `Fx.idd/.idx`、`CharTE.idd/.idx`、`EmoTE.idd/.idx`、快取檔 `*.ssd` 與設定表 `stringtable.ini` / `*.i16`。<br>
> **規格範圍**：涵蓋 PE 防作弊、串流密碼、TCP 多通道、MTUDP、資源檔解包與 TypeScript + Bun + SQLite 伺服器。協定清單登錄 178 組 C->S、9 組相容輔助、242 組 S->C 及 5 組 MTUDP opcode；清單數量不等於所有處理器、封包結構或客戶端相容性均已驗證。

---

## 目錄 (Table of Contents)

1. [第一章：客戶端執行檔元資料、區域權限與防作弊機制](#第一章客戶端執行檔元資料區域權限與防作弊機制)
2. [第二章：密碼學、校驗碼、對稱串流加密與資料序列化規範](#第二章密碼學校驗碼對稱串流加密與資料序列化規範)
3. [第三章：TCP 多通道、商城隧道與 MTUDP/P2P 傳輸層協定](#第三章tcp-多通道商城隧道與-mtudpp2p-傳輸層協定)
4. [第四章：連線生命週期與全階段狀態機流程](#第四章連線生命週期與全階段狀態機流程)
5. [第五章：客戶端封包分發架構、19 組 `CStage` VTable 與 16 組共用複合結構](#第五章客戶端封包分發架構19-組-cstage-vtable-與共用複合結構)
6. [第六章：完整 C->S 客戶端封包目錄（184 項索引與複雜封包全展開）](#第六章完整-c-s-客戶端封包目錄184-項)
7. [第七章：完整 S->C 伺服器封包目錄（242 項索引與複雜封包全展開）](#第七章完整-s-c-伺服器封包目錄242-項)
8. [第八章：客戶端靜態資源與快取二進位格式完整規範（`.idd/.idx`、`.i16`、地圖、`*.ssd`）](#第八章客戶端靜態資源與快取二進位格式完整規範iddidxi16地圖ssd)
9. [第九章：TypeScript 7.1 + Bun 1.4.5 + SQLite 伺服器架構設計與核心參考實作](#第九章typescript-71--bun-145--sqlite-伺服器架構設計與核心參考實作)

---

## 第一章：客戶端執行檔元資料、區域權限與防作弊機制

### 1.1 PE 執行檔與台灣版全域常數

| 屬性項目 | 逆向數值 / 常數 | 客戶端對應位址 (`CA.exe`) | 說明 |
| :--- | :--- | :--- | :--- |
| **ImageBase** | `0x00400000` | DOS/NT Header (`e_lfanew = 0x138`) | 32-bit x86 Windows GUI 執行檔 |
| **協定主版本 (`cur_ver`)** | `22` (`0x0016`) | `0x5D86DD` (`CReceivedPacketConnect`) | 首包握手 `cur_version` 若不等於 `22` 將觸發強制更新 (`NewPatcher.exe`) |
| **國家/區域代碼 (`CNation`)** | `8` (`0x00000008`) | `dword_974D78` (`sub_5CDBD9` / `sub_5CDBF2`) | 位元遮罩：`sub_5CDBD9(8) == true`；`sub_5CDBD9(4)` 與 `sub_5CDBD9(68)` 均為 `false` |
| **文字字元編碼** | `Big5 / CP950` | 全域 MBCS (`_mbsncpy`, CodePage `950`) | 所有封包內 `str` / `key_str` 與 `.i16` 字串均使用繁體中文 `CP950` 位元組序列 |
| **登錄檔根路徑** | `RankOptionFx` / `NMOption` | `CConfig` (`0x5A36C0`) | 注意工作目錄下的 `CATW.ini`（320 bytes）在 `CA.exe` 中**完全無任何引用**，僅供舊版啟動器讀取 |

### 1.2 台灣版區域權限位元表 (`CPermissionMan` @ `0x5CEA88`)

客戶端在啟動時會依 `CNation == 8` 初始化 `CPermissionMan`，多數封包欄位分支與 UI 功能皆透過 `sub_5CEA88(perm_id) != 0` 決定是否讀取額外位元組：

* **台灣版啟用 (`1`) 之權限 ID 集合**：
  `{ 0, 1, 2, 7, 9, 10, 11, 14, 15, 16, 17, 19, 20, 21, 22, 24, 29, 30, 31, 33, 34, 35 }`
* **伺服器實作關鍵分支影響**：
  1. **`perm(16) == 1`（遊戲內商城隧道模式）**：台灣版預設**透過主遊戲 TCP 連線封裝商城封包**（使用 `C->S 316` 開啟隧道、`C->S 318` 轉發商城封包、`S->C 0` 隧道握手、`S->C 263` 接收商城回應、`C->S 317` 關閉隧道），而非另開獨立商城 Socket（除非伺服器未啟用隧道並引導走 `0x403`）。
  2. **`perm(28) == 0`（`UserItem` 結構欄位）**：`sub_597611` 反序列化玩家背包道具時，**不會**讀取尾端第 10 個 `u8` 欄位（若誤寫入 1 byte 會導致後續陣列全部錯位！）。
  3. **`perm(32) == 0`（天梯 UDP 限制鎖）**：`CCheckLadderRestrict` 在 `perm(32) != 0` 時會透過 Server UDP 發送 `op = 5` 解鎖天梯按鈕；伺服器仍應同時實作 UDP `op = 2` 與 `op = 5` 原樣回顯以確保 100% 相容。

### 1.3 PE 區段完整性雜湊與防作弊心跳 (`C->S 6`, `C->S 14`, `S->C 18`)

以下為既有規格對 PE 雜湊及常數的推定，尚未完成各呼叫路徑與實機驗證。已檢視的 `C->S 6` 發送函式使用呼叫參數、`C->S 14` 使用全域狀態值，不能僅據發送函式認定這些欄位固定為下表常數：

| 雜湊項目 | 計算函式 VA | 台灣版 v22 精確常數值 | 傳輸封包與欄位位置 |
| :--- | :--- | :--- | :--- |
| **`.text` 磁碟區段雜湊** | `0x005CFD3A` | **`0x573479B4`** (`1463056820`) | `C->S 6` 欄位 + `C->S 14` 第 2 個 `u32` |
| **`.text + .rdata + .data` 合併雜湊** | `0x005CFCB5` | **`0x84D8653C`** (`2228774204`) | `C->S 6` (`0x5D893D`) 核心執行檔雜湊 |
| **PE Header 標頭雜湊** | `0x005CF937` | **`0x3A05FCB7`** (`973470903`) | 本地防竄改輔助校驗 |
| **RAM `.text` 記憶體映射雜湊** | `0x005CFAE0` | **`0x1F00D138`** (`520147256`) | 記憶體斷點 / Inline Hook 偵測 |

* **5 秒週期心跳閉環**：
  * `0x005AA9CC` 發送 **`C->S 14`**：`[u32 timeGetTime(), u32 全域狀態值]`；單憑此函式無法確定第二欄固定為下列常數或發送週期。
  * 現有伺服器在啟用 strictPeCrc 時可檢查第二欄是否等於 `0x573479B4`，並回應 **`S->C 18`**：`[u32 echo_tick_ms, u32 server_val]`（客戶端於 `CStage::sub_4BDBF5` 內計算雙向延遲並重置斷線計時器）。

### 1.4 動態 Shellcode 虛擬檢查引擎 (`this_4` @ `0x005F288C`)

`CA.exe` 在 `sub_5A36C0` 初始化大小為 `0x570` bytes 的全域單例 `this_4`（含可執行緩衝區 `dword_9B96A0[100]`），支援三組由伺服器驅動的遠端記憶體掃描封包：

1. **`S->C 282` (`0x004BAD83`)**：`[u16 word_count, u32 dwords[word_count], u32 xor_key]` —— 下發動態 x86 指令碼至客戶端緩衝區。
2. **`S->C 283` (`0x004BDA18`)**：`[u16 count, (u32 offset, u32 expected_val)[count], u32 key]` —— 對 `.text` 區段切分為 `115` 個 `0x8036` bytes 區塊進行指定位移校驗。
3. **`S->C 284` (`0x004BAE58`) -> `C->S 333`**：無內載（僅 Opcode `284`），觸發客戶端呼叫 `sub_5F2818(this_4)` 讀取 `*(this_4 + 12)` 計算結果並立即回傳 **`C->S 333` `[u32 result_key]`**。
4. **自製伺服器策略**：正常遊戲流程**無須下發 `S->C 282..284`**，客戶端完全不會阻塞任何遊戲階段；若未來欲啟用防外掛抽查，可定時下發唯讀 `.text` 區段讀取指令碼並驗證 `C->S 333` 回傳值。

---

> **C→S 36 限制**：舊 Server 曾在未登入、未驗證舊密碼時更新指定帳號密碼；現已一律拒絕該分支，暫不提供密碼變更，並非已完成客戶端協定。Server 仍有其他認證／權限漏洞，不得開放給不可信客戶端。

## 第二章：密碼學、校驗碼、對稱串流加密與資料序列化規範

### 2.1 三種校驗碼演算法 (`CCRC32`、`CCRC8`、`Adler-32`)

#### (1) `CCRC32` (`0x00668E80`) —— MSB-First 標準多項式 `0x04C11DB7`（無位元反轉、無初值/終值取反！）
> **極重要陷阱提示**：`CA.exe` 的 `CCRC32` **不是** IEEE 802.3 / `zlib.crc32`（非反射 `0xEDB88320`、初值非 `0xFFFFFFFF`）！它是標準 MPEG-2 風格 MSB-first 查表，但初值 `crc = 0x00000000`，結束亦不取反：
* 多項式：`0x04C11DB7`
* 查表法：`table[i]` 由 `c = (i << 24) >>> 0` 經 8 次 `(c & 0x80000000) ? ((c << 1) ^ 0x04C11DB7) : (c << 1)` 產生。
* 迭代公式：`crc = (((crc << 8) >>> 0) ^ CRC32_TABLE[((crc >>> 24) ^ byte) & 0xFF]) >>> 0`。
* 用途：Degree `1` TCP 封包尾端 4-byte 校驗、`CISmartStream` / `*.ssd` 串流完整性校驗、`.idd` 資源檔解密驗證。

#### (2) `CCRC8` (`0x00668F90`) —— MSB-First 多項式 `0x07`，初值 `0x00`
* 多項式：`0x07` (`x^8 + x^2 + x + 1`)
* 迭代公式：初值 `crc = 0x00`，對每個位元組 `crc = CRC8_TABLE[(crc ^ byte) & 0xFF]`（其中 `CRC8_TABLE[i]` 為 `i` 左移 8 次對 `0x80` 判斷異或 `0x07`）。
* 用途：**Degree `2`（C->S 常規封包）與 Degree `3`（S->C 常規封包）TCP 尾端 1-byte 校驗**，以及 **所有 `MTUDPBase` UDP 封包尾端最後 1 byte 校驗**。

#### (3) `ssi1` / `SmartStream` Adler-32 (`0x00658610`)
* 對應 `zlib` 之 `adler32(0, buf, len)`，注意呼叫端第一個參數傳入 `0`，故**初值為 `s1 = 0, s2 = 0`**（而非 RFC 1950 預設的 `s1 = 1`！`MOD_ADLER = 65521`）。
* 用途：
  1. 本地 `stringtable.ini` 與所有 `*.ssd` 磁碟快取檔外層標頭：`"ssi1"` (`4B`) + `u32 LE adler32Zero(payload)` (`4B`)；
  2. `CISmartStream` 內部快取版本雜湊 `sub_6984B0` (`adler32Zero(container.subarray(5))`)，用於 `C->S 0` 比對（例如原版 `csysstr.ssd` 為 `0xE734D04F`、`filterstr.ssd` 為 `0x000E496D`、`esfn.ssd` 為 `0x491E0722`）。

---

### 2.2 封包對稱串流加密演算法 (`0x00695B00` Encrypt / `0x00695BA0` Decrypt)

此演算法同時用於：
1. **TCP 封包內載加密**（Degree `1..3`，金鑰參數傳入當前連線的 `seq` 序列號）；
2. **`key_str` 敏感字串加密**（`0x00697CC0` / `0x00697EF0`，金鑰參數傳入固定常數，如帳號/Token `0x11223344`、密碼 `0x44332211`、附屬欄位 `0xAABBCCDD`）。

設明文為 `P`（長度 `L` bytes），密文為 `C`（長度 `L` bytes），`N = Math.floor(L / 4)` 為完整 32-bit **Little-Endian** 雙字組數，`R = L % 4` 為尾端剩餘位元組數（`0..3`）：

1. **初始金鑰推導**：
   $$k_0 = (	ext{seq} \oplus 	ext{0x53351D9C}) \ggg 0$$
2. **第 `0` 組 32-bit LE Word**（若 $N \ge 1$）：
   $$C[0] = (P[0] \oplus k_0) \ggg 0$$
3. **第 `i` 組 32-bit LE Word**（對於 $1 \le i < N$，注意鏈結的是**上一個明文 Word $P[i-1]$**！）：
   $$k_i = (k_{i-1} - 	ext{0x63CA7E83}) \ggg 0$$
   $$C[i] = (k_i \oplus P[i] \oplus P[i-1]) \ggg 0$$
   *對應解密公式*：
   $$P[0] = (C[0] \oplus k_0) \ggg 0, \qquad P[i] = (C[i] \oplus k_i \oplus P[i-1]) \ggg 0$$
4. **尾端剩餘位元組處理**（若 $R > 0$，對 $j = 0 \dots R-1$）：
   * 遮罩來源雙字組 $M = (N > 0) \ ? \ P[N - 1] \ : \ k_0$（注意：無論加密或解密，當 $N > 0$ 時皆使用**最後一個已還原的明文雙字組 $P[N - 1]$**！當 $L < 4$ 即 $N = 0$ 時則使用 $k_0$）：
   $$c_{4N + j} = p_{4N + j} \oplus ((M \ggg (8 	imes j)) \ \& \ 	ext{0xFF})$$

---

### 2.3 封包資料基元序列化 (`CSendPacket` / `CReceivedPacket`)

每個封包實例內部維護 `security_degree`（`0`、`1`、`2` 或 `3`）。**Degree `0`** 為純大端序（無額外欄位 XOR）；**Degree `1..3`** 在寫入封包緩衝區時（尚未進行整包串流加密前），每個基本型別皆會先轉為 **Big-Endian** 並套用固定 XOR 遮罩：

| 型別代號 | 寫入函式 (`CSendPacket`) | 讀取函式 (`CReceivedPacket`) | 位元組數 | Degree `0` 線路格式 | Degree `1..3` 線路格式（加密前緩衝區） |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`u8`** | `sub_695630` | `sub_6974B0` (`0x6693B0`) | `1` | `[v]` | `[v ^ 0x5A]` |
| **`u16`** | `sub_695650` | `sub_697510` (`0x6693C0`) | `2` | `BE16(v)` | `BE16(v ^ 0xA569)` |
| **`u32`** | `sub_695670` | `sub_697580` (`0x6693E0`) | `4` | `BE32(v)` | `BE32((v ^ 0x96CA5395) >>> 0)` |
| **`u64`** | `sub_695690` | `sub_697600` (`0x669410`) | `8` | `BE32(hi) \|\| BE32(lo)` | **`BE32(hi) \|\| BE32((lo ^ 0x71B18589) >>> 0)`**（高 32 位元不 XOR！） |
| **`raw(K)`** | `sub_6956B0` (`0x6692F0`) | `sub_697640` (`0x669490`) | `K` | 原樣 `K` bytes | 依序以 `4B` (`LE32 -> BE32(v ^ 0x96CA5395)`)、`2B` (`LE16 -> BE16(v ^ 0xA569)`)、`1B` (`v ^ 0x5A`) 切塊編碼！ |
| **`str`** | `sub_6956D0` / `sub_697EE0` | `sub_698270` / `sub_698290` (`0x697D90`) | `2 + N` | `u16(N)` + 原樣 `N` bytes (`CP950`) | **`u16(N)` (`BE16(N ^ 0xA569)`) + `raw(N)` (`0x669490` 切塊 XOR 後之 `N` bytes)**！ |
| **`key_str`** | `sub_6956E0` / `sub_697F20` (`0x697CC0`) | `sub_6982D0` (`0x697EF0`) | `2 + N` | `u16(N)` + `StreamEncrypt(bytes, key)` | **`u16(N)` (`BE16(N ^ 0xA569)`) + `StreamEncrypt(bytes, key)`**（本體不再套用 `raw` XOR！） |
| **`SmartStream`** | `sub_6965E0` | `sub_697660` | `4 + M` | `u32(M)` + `M` bytes 容器 | `u32(M)` (`BE32(M ^ 0x96CA5395)`) + `raw(M)` 編碼後之容器位元組 |

> **關鍵實作細節（經 `0x00697D90` 與 `0x00697EF0` 反編譯雙重確認）**：
> 1. **封包開頭的 `u16 opcode`** 永遠在握手完成後之所有常規 TCP 封包（`CSendPacket` `0x0057B65B` / `CSendPacketBase` `0x00695CF0`）與 UDP 對戰封包（`CSendPacketUDP` `0x0057B6FA`）中以該封包當下的 `Degree` 透過 `u16` 規則讀寫（Degree `0` 為 `BE16(op)`；Degree `1..3` 在明文緩衝區內為 `BE16(op ^ 0xA569)`）。唯獨連線首包 `CSendPacketConnect` (`0x006968C0`) 無 `u16 opcode`（首字節為 `u8 err_code`）。
> 2. **一般字串 `str` 與原始位元組 `raw(K)` 在 Degree `1..3` 下的非對稱編解碼鐵律（`sub_6692F0` vs `sub_669490` 並非自身反函式！）**：
>    * **寫入編碼 (`sub_6692F0`)**：每 4 bytes `[b0, b1, b2, b3]` 寫出為 **`[b3 ^ 0x96, b2 ^ 0xCA, b1 ^ 0x53, b0 ^ 0x95]`**；餘 2 bytes `[b0, b1]` 寫出為 **`[b1 ^ 0xA5, b0 ^ 0x69]`**；餘 1 byte 寫出為 `b0 ^ 0x5A`。
>    * **讀取解碼 (`sub_669490`)**：每 4 bytes `[c0, c1, c2, c3]` 必須還原為 **`[c3 ^ 0x95, c2 ^ 0x53, c1 ^ 0xCA, c0 ^ 0x96]`**；餘 2 bytes `[c0, c1]` 必須還原為 **`[c1 ^ 0x69, c0 ^ 0xA5]`**；餘 1 byte 還原為 `c0 ^ 0x5A`。（切勿將 `sub_6692F0` 重複呼叫兩次作為解碼，否則會因位元組反轉後遮罩不同而產生 `0x03` / `0xCC` 差值！）
> 3. **極重要端序區別（`CPacket` 大端序 vs `CISmartStream` 小端序）**：`CPacket`（網路封包本體）為 **Big-Endian**（字串前綴 `u16 BE len`）；而 **`CISmartStream` / `COSmartStream` 解壓縮後的內部資料流則 100% 為原生 x86 Little-Endian**（字串前綴為 **`u32 LE len`** + 無混淆之 `CP950` bytes，見 `0x006997B0`）！

### 2.4 `CISmartStream` / `COSmartStream` 壓縮容器格式 (`0x006985C0` / `0x006991E0`)

用於網路封包傳輸（`sub_6965E0` / `sub_697660`）及本地儲存 `.ssd` 快取（注意：寫入磁碟 `.ssd` 時，`sub_6989C0` 會在下列容器外層再包上 8 bytes `"ssi1" + u32 LE adler32Zero(container)`；網路封包內傳輸時則**不含** `"ssi1"` 前綴，直接以封包 `u32_deg(container.byteLength)` + `raw(container)` 傳輸 `0x18` 開頭之容器）：

```text
+--------+-------------------+--------------+-----------------------------------------------+
| Offset | 型別與端序         | 欄位名稱      | 說明                                           |
+--------+-------------------+--------------+-----------------------------------------------+
| 0x00   | u8                | magic        | 固定為 0x18 (24)                               |
| 0x01   | u32 LE            | inner_len    | 後續位元組總長 (= container.byteLength - 5)    |
| 0x05   | u8                | comp_mode    | 0x00 = 未壓縮 Raw；0x01 = Zlib (level 9) 壓縮  |
| 0x06   | (依 comp_mode)    | payload      | 若 comp_mode == 0: 直接為未壓縮資料 bytes       |
|        |                   |              |   (此時 inner_len = raw.byteLength + 1)        |
|        |                   |              | 若 comp_mode == 1: [u32 LE uncompressed_len]   |
|        |                   |              |   + zlib.deflateSync(raw, { level: 9 })        |
|        |                   |              |   (此時 inner_len = zlibBytes.byteLength + 5)  |
+--------+-------------------+--------------+-----------------------------------------------+
```
* **快取雜湊計算 (`sub_6984C0` / `sub_6984B0`)**：客戶端於 `C->S 0` 上報的快取雜湊值為 `adler32Zero(container.subarray(5))`（涵蓋 `comp_mode` 與後續 `inner_len - 1` bytes，注意**不等於**外層 `.ssd` 檔頭涵蓋整份 `container` 之 `ssi1` Adler-32）。
* **內部串流讀寫基元（解壓縮後的緩衝區固定為 x86 `Little-Endian` 無 XOR，`0x006995D0`..`0x006997B0`）**：
  * `sub_6995D0` / `sub_698BB0` = `u8` (`1 byte`)
  * `sub_6995F0` / `sub_698C00` = **`u16 LE`**（直接以 `sub_699140(this, &val, 2u)` 讀入 x86 記憶體）
  * `sub_699610` / `sub_698C50` = **`u32 LE`**（直接以 `sub_699140(this, &val, 4u)` 讀入 x86 記憶體；注意對 IPv4 `in_addr` 而言，其記憶體 4 bytes 即 `[a, b, c, d]`）
  * `sub_6997B0` (`[CISmartStream::DecodeStr]`) = **`u32 LE byte_len` + `byte_len` bytes 原始無混淆 `CP950` 字串**（與 `CPacket` 的 `u16 BE` 長度前綴完全不同，已由實機 `csysstr.ssd`、`filterstr.ssd`、`esfn.ssd` 100% 驗證！）

---

## 第三章：TCP 多通道、商城隧道與 MTUDP/P2P 傳輸層協定

### 3.1 `CPacketSocket` TCP 封包框架與序列號狀態機 (`0x00695E20`..`0x00699F40`)

#### (1) `CClientSocket` 初始常數與獨立雙向序列號狀態機 (`0x005789C0` / `0x005D82E1`)
當客戶端建立新 TCP 連線時，`CClientSocket` 建構子立即呼叫 `sub_699A30` 與 `sub_699A50` 設定下列固定參數：
* **標頭魔術常數**：`magic_s2c = 102` (`0x66`)、`magic_c2s = 192` (`0xC0`)、`magic_common = 231` (`0xE7`)。
* **雙向獨立序列號**：
  * `rx_seq = 40` (`0x28`), `rx_step = 3`（客戶端每收完一包 S->C，包含首包握手，`rx_seq = (rx_seq + 3) >>> 0`，即依序為 **`40 -> 43 -> 46 -> 49 -> 52 ...`**！）
  * `tx_seq = 40` (`0x28`), `tx_step = 3`（客戶端每送出一包 C->S，`tx_seq = (tx_seq + 3) >>> 0`，即第一包 `C->S 0` 使用 **`40`**，第二包使用 **`43`**，依此類推！）
* **極重要逆向勘誤（`vtable+32` vs `vtable+40`）**：
  主連線首包 `0x005D86DD` 中讀取的 `u32 v6` 傳入的是 `CPacketSocket` `vtable[+32]` (`0x00699A10`: `*(this + 9) = v6; *(this + 30) = 1;`)，即設定 **`sbox_idx` (`0..15`)**，**並不會重設 `rx_seq` 與 `tx_seq`**！雙向序列號自連線建立起永遠從 `40` 開始每次遞增 `+ 3`！

#### (2) 封包首字節 `b0` 標頭演算法 (`0x00699AB0` CheckHeader / `0x00699B20` WriteHeader)
設伺服器選定的 S-Box 索引為 `sbox_idx`（建議固定填 `0`，範圍 `0..15`）：
* **伺服器 -> 客戶端 (S->C) 首字節 `b0`**（首包 `seq = 40` 與後續所有常規封包皆適用）：
  $$	ext{b0}_{	ext{S}	o	ext{C}} = ig((	ext{sbox\_idx} + 	ext{0xE7}) \ \& \ 	ext{0xFF}ig) \oplus ig((	ext{0x66} + 	ext{seq}_{	ext{S}	o	ext{C}}) \ \& \ 	ext{0xFF}ig)$$
  *範例*：當 `sbox_idx = 0` 且首包 `seq = 40` 時，`b0 = 0xE7 ^ ((0x66 + 40) & 0xFF) = 0xE7 ^ 0x8E = 0x69`；客戶端於首包透過 `sub_699AB0` 自動反推 `sbox_idx = 0`。
* **客戶端 -> 伺服器 (C->S) 首字節 `b0`**：
  $$	ext{b0}_{	ext{C}	o	ext{S}} = ig((	ext{sbox\_idx} + 	ext{0xE7}) \ \& \ 	ext{0xFF}ig) \oplus ig((	ext{0xC0} + 	ext{seq}_{	ext{C}	o	ext{S}}) \ \& \ 	ext{0xFF}ig)$$
  *範例*：當 `sbox_idx = 0` 且首包 `C->S 0` (`seq = 40`) 時，`b0 = 0xE7 ^ ((0xC0 + 40) & 0xFF) = 0xE7 ^ 0xE8 = 0x0F`。

#### (3) 首包握手特例框架 (`CSendPacketConnect` `0x006969F0` / `CReceivedPacketConnect` `0x00696F60`)
新 TCP 連線建立後，伺服器主動發送的**第 1 個封包**（此時 `seq = 40`, `Degree = 0`）使用 **3-Byte 標頭**（無 `u16 opcode`、無尾端 CRC）：
```text
+---------------+-----------------------+---------------------------------------------+
| Byte 0        | Bytes 1 .. 2          | Bytes 3 .. 3 + L - 1                        |
+---------------+-----------------------+---------------------------------------------+
| u8 b0 (0x69)  | u16 BE payload_len(L) | plain_body (首字節經 SBOX_ENC[sbox_idx] 置換)|
+---------------+-----------------------+---------------------------------------------+
```
> **首字節 S-Box 置換細節 (`0x00696F60`)**：因 `seq = 40 != 0`，客戶端接收首包時會執行 `body[0] = byte_924D10[256 * sbox_idx + body[0]]`；當 `sbox_idx = 0` 且 `err_code = 0` 時，`byte_923D10[0] == 0x00` 且 `byte_924D10[0] == 0x00`（不動點！），因此選用 `sbox_idx = 0` 時 `err_code = 0` 在線路上即為 `0x00`！

四種通道的首包 `plain_body` 欄位定義：
1. **主連線首包 (`0x005D86DD`, `WM_USER+0 = 0x400`)**：
   * `u8 err_code = 0`、`i16 BE min_ver = 22`、`i16 BE cur_ver = 22`、`u32 BE sbox_idx = 0`、`str notice = ""`、`u8 has_ext = 1` -> `[u8 ext_flag = 0, str cache_url = "", u32 BE img_seed = 0, u8 patcher_flag = 0]`（台灣版 `perm(5) == 0`，不讀額外 `u16`）。
   * 客戶端解析完成後立即呼叫 `SetSecurityDegree(3)`（使後續所有接收之 S->C 常規封包固定採用 **Degree `3`** 解包）並設定 `sbox_idx = 0`，同時 `rx_seq` 遞增為 `43`！
2. **公會獨立 TCP 首包 (`0x005AC731`, `WM_USER+1 = 0x401`)**：`[u16 BE 0, u16 BE 22, u16 BE 22, u32 BE sbox_idx, str notice]`。
3. **商城獨立 TCP 首包 (`0x005AC7A4`, `WM_USER+3 = 0x403`)**：`[u8 0, u16 BE 22, u16 BE 22, u32 BE sbox_idx, str notice]`。
4. **遊戲內商城隧道握手 (`0x0052A23C`, 主 TCP 常規 Degree 3 `S->C 0`)**：客戶端送出 `C->S 316` 後，伺服器於主連線上回傳常規 `S->C 0`：`[u16 op=0, u16 22, u16 22, u32 sbox_idx=0, str "", u8 magic=11]`（尾端 `u8` 必須等於 `11`）。

#### (4) 常規 TCP 封包精確位元組框架 (`0x00695E20` Send / `0x006963B0` & `0x006965C0` Recv)

在首包握手完成後：
* **所有客戶端 -> 伺服器 (`C->S`) 封包**皆由 `CSendPacket` / `CSendPacketBase` 以 **`Degree = 2`** 建構（見 `0x0057B628` `2u`）！
* **所有伺服器 -> 客戶端 (`S->C`) 封包**皆由客戶端 `CClientSocket` 以 **`Degree = 3`** 接收（見 `0x005D86DD` `SetSecurityDegree(3)`）！

設未加密封包緩衝區為 `Plain`（長度為 $L$ bytes，前 2 bytes 為已套用對應 Degree XOR 之 `BE16(opcode ^ 0xA569)`），當前方向序列號為 `seq`：

| Degree | 方向與總框架長度 | 標頭區 (`a2 + 0 ..`) | 加密負載區 (`StreamEncrypt(Plain, seq)`) | 尾端校驗區（注意：`CCRC32`/`CCRC8` 初值傳入 **`seq`**！） |
| :---: | :--- | :--- | :--- | :--- |
| **`0`** | 明文 (`L + 4` bytes) | `[b0, 0x00, BE16(L)]` (4B) | `a2 + 4` 起共 `L` bytes 明文 | 無 (`0` bytes) |
| **`1`** | 強校驗 (`L + 8` bytes) | `[b0, 0x00, BE16(L ^ 0xA569)]` (4B) | `a2 + 4` 起共 `L` bytes 密文 | **`4 bytes`**：`BE32(ccrc32(Plain, seq))` |
| **`2`** | **C->S 標準 (`L + 5` bytes)** | **`[b0_c2s, 0x00, BE16(L ^ 0xA569)]`** (4B) | `a2 + 4` 起共 `L` bytes 密文 | **`1 byte`**：`ccrc8(Plain, seq & 0xFF)` |
| **`3`** | **S->C 標準 (`L + 7` bytes)** | **`[b0_s2c, 0x00, BE32((L ^ 0x96CA5395) >>> 0)]`** (6B) | `a2 + 6` 起共 `L` bytes 密文 | **`1 byte`**：`ccrc8(Plain, seq & 0xFF)` |

> **兩個決定成敗的底層鐵律（直接出自 `0x00695E20` 與 `0x006963B0` 機器碼）**：
> 1. **Degree `3` 的長度欄位是 `4 bytes` (`BE32(L ^ 0x96CA5395)`)，而 Degree `2` 是 `2 bytes` (`BE16(L ^ 0xA569)`)**！這是為了讓伺服器能透過 `S->C` 下發超過 64 KB 的 `CISmartStream` 快取資源包。
> 2. **TCP 封包尾端的 `ccrc32` / `ccrc8` 計算時，第一個參數 `init` 傳入的是當前封包的 `seq`（對 `ccrc8` 為 `seq & 0xFF`）**，而非 `0`！（相對地，`CISmartStream` 與 `MTUDPBase` 呼叫時 `init` 則固定傳入 `0`）。

---

### 3.2 `MTUDPBase` UDP 傳輸層與 P2P / Server Relay 協定

客戶端同時維護兩個 UDP 子系統，底層皆封裝於 **`MTUDPBase` (`0x00693100` 發送 / `0x00693D00` 接收)**：

#### (1) `MTUDPBase` 外層實體資料報格式（已檢視的客戶端路徑）

`CA.exe.c` 的 `0x00693100` 先寫長度 byte、複製內層 N bytes，對 `[len, ...inner]` 計算 `CCRC8(init=0)` 並追加 CRC；N 最大為 254，`len = N + 1`。`0x00693D00` 對每個完整 frame（含 CRC）驗算為 0，並可逐個處理同一 datagram 的多個 frame。這是所檢視實作的結果，不保證所有發送路徑相同。

```text
[u8 len = N + 1, inner[N], u8 crc = CCRC8([len, ...inner], 0)]
```

Server 另外接受舊版 Server 使用的 `CCRC8(inner, 0)`，以免破壞既有模擬器；這不是已證實的客戶端格式。Server 一次只解析單一完整 frame，不支援 datagram 內多 frame；測試 CRC 不代表身分驗證。`encodeMtUdpFrame` 預設保留舊格式，明確傳 `"client"` 才使用上方客戶端校驗；超過 254 bytes 會拒絕。

**Server 分流限制**：預設 `compat` 先嘗試完整 MTUDP frame，再嘗試 8-byte 舊 relay header 加完整 frame，最後嘗試舊 raw bind／raw relay。這些格式可重疊；例如首 byte 為 5、共 6 bytes 的毀損 frame 可被當作 raw relay，舊 header 校驗失敗亦可能落入 raw bind。CRC 驗證失敗不代表整個 datagram 必然被丟棄；raw 路徑不驗 CRC 或 UID。

設 `BNB_UDP_DATAGRAM_MODE=frame-only` 時，Login／Channel UDP 均只以單一完整 frame 解析，不執行舊 header 或 raw fallback；可能破壞依賴這些格式的功能。兩種 CRC 仍接受，資料碰巧同時符合 frame 與舊格式時仍按 frame 處理；多 frame 不支援。這不是認證：位址／slot 推測等問題未修復，實際客戶端影響亦未知。詳見 `server/tests/udp-dispatch.test.ts`。

#### (2) Server UDP 探測（獨立於 P2P opcode）

Server 對 inner `[0x00, 0x02]` 和 `[0x00, 0x05]` 的合法單一 frame 原樣回顯。以檢視過的客戶端 CRC 規則計算，兩個範例分別為 `[03, 00, 02, b3]`、`[03, 00, 05, a6]`；舊 Server 格式則為 `[03, 00, 02, 0e]`、`[03, 00, 05, 1b]`。`0x0055F708` 建立 op 5 並呼叫 `0x00693100`；op 2 的完整路徑與實際登入、天梯效果仍須封包／實機驗證，不能由回顯測試證明。

#### (3) 對戰 P2P / 伺服器 UDP Relay 通道 (`CUDPPeerManBase` `Time_1`, `WM_USER+6 = 0x406`)
對戰房間內最多 8 名玩家（`slot = 0..7`），支援直接 P2P 或經由伺服器 UDP Relay 中繼：
* **8-byte Relay 資料差異**：`0x005EC374` 所檢視分支將兩個 `u32 BE` 欄位放在傳給 `0x00693100` 的資料前，故位於 MTUDP 內層；其欄位語意待確認。現有 Server 另支援 `[u32 BE srcUid, u32 BE dstUid] + MTUDP frame` 的舊格式，不能宣稱與該客戶端分支相容。
* **`CUDPPeerManBase` 內層 `inner` 格式 (`0x005EC943` / `0x005ECA87`)**：
  * `[0x00, 0x00, u8 sender_slot, ...]`：P2P 打洞 Ping 請求（對方回 `[0x00, 0x01, u8 my_slot, ...]` Pong）。
  * `[0x04, ...]`：Peer 連線保活控制。
  * **`[0x01, u8 sender_slot, Degree0_GamePacket...]`**：對戰即時同步封包，轉交 `CGameStage::OnUDPPacket` (`0x004ECF93`) 處理以下 5 組 UDP Opcodes：

| UDP Opcode (`u16 BE`) | 處理函式 / 發送處 | 完整內載結構（Degree 0 大端序，緊接於 `u16 BE op` 之後） | 頻率與用途 |
| :---: | :--- | :--- | :--- |
| **`0`** (`0x0000`) | `0x4ECF93` / `0x4E9554` | `[u8 slot, u8 dir_state, u16 px, u16 py]`（總計含 op 共 `8` bytes） | 高頻移動座標同步 |
| **`1`** (`0x0001`) | `0x4ECF93` / `0x4E9554` | `[u8 slot, u8 state, u8 dir, u8 anim, u16 px, u16 py, u8 speed, u16 tick, u8 extra]`（共 `13` bytes） | 完整角色狀態+座標同步 |
| **`2`** (`0x0002`) | `0x4ECF93` | `[u8 slot, u16 tick, u16 x, u16 y]`（共 `9` bytes） | 動作事件插值校正 |
| **`3`** (`0x0003`) | `0x4ECF93` / `0x4E9554` | `26` bytes 完整物理與水泡計時同步幀 | 關鍵狀態強制對齊 |
| **`4`** (`0x0004`) | `0x57A288` | 自訂擴充同步資料 | 特殊模式輔助同步 |

* **NAT 穿透失敗自動回退機制 (`0x0057BEF6`)**：若客戶端對某 `slot` 的 P2P Ping 逾時，會透過主 TCP 發送 **`C->S 147` `[u8 target_slot, u32 rtt_ms, u8 fail_flag]`** 與 **`C->S 149` `[u8 target_slot]`**，請求伺服器下發中繼憑證 (`S->C 175..177` `CNetSyncMan`) 改走伺服器 UDP Relay 或 TCP 轉發。

---

## 第四章：連線生命週期與全階段狀態機流程

### 4.1 啟動、快取同步與雙模式登入完整序列圖

```text
[客戶端 CA.exe]                                              [BnB TW v22 伺服器 (Bun)]
      |                                                                 |
      |--- 1. TCP 連線建立 (Main Port, e.g. 8484; 初始 rx_seq=40, tx_seq=40) ->|
      |<-- 2. 首包握手 (3B Header [0x69, BE16(L)] + [u8 0, 22, 22, sbox=0..]) -|
      |    (客戶端設 Degree=3, sbox_idx=0；S->C seq 變為 43，C->S seq 仍為 40)  |
      |                                                                 |
      |--- 3. C->S 0 [u32 img_crc, u32 sys_crc, u32 msvr_crc, u32 flt]->| (sub_5A1E40 同步阻塞等待!)
      |<-- 4a. S->C 189 [u8 0] (或 [u8 1, SmartStream(fxdynimginfo)]) --|
      |<-- 4b. S->C 2   [u8 0] (或 [u8 1, SmartStream(csysstr.ssd)])  --|
      |<-- 4c. S->C 1   [u8 1, SmartStream(multisvr.ssd 世界閘道表)]  --|
      |<-- 4d. S->C 53  [u8 0] (或 [u8 1, SmartStream(filterstr.ssd)])--|
      |                                                                 |
      |--- 5. UDP 探測 (tcp_port+1): [0x03, 0x00, 0x02, 0x0E] --------->|
      |<-- 6. UDP 回顯 (tcp_port+1): [0x03, 0x00, 0x02, 0x0E] ----------|
      |                                                                 |
      |=== [分支 A：傳統登入 CLoginStageNew] ===========================|
      |--- 7A. C->S 6  (客戶端版本 22 + PE Hash 0x84D8653C/0x573479B4)->|
      |<-- 8A. S->C 7  [u8 0] (版本校驗通過) ---------------------------|
      |--- 9A. C->S 33 (帳密登入: key_str(ID, 0x11223344),              |
      |                 key_str(PW, 0x44332211), MAC/HDD 資訊) -------->|
      |<-- 10A. S->C 4 [u8 0 (成功), CUser 完整個人資料, Token...] -----|
      |                                                                 |
      |=== [分支 B：Beanfun / Web Token 啟動器登入 CWebLoginProc] ======|
      |--- 7B. C->S 9  [u32 web_session_id] + C->S 10 ----------------->|
      |<-- 8B. S->C 10 (頻道清單 channel2_??.ssd) + S->C 12 (各頻人數) -|
      |<-- 9B. S->C 11 / S->C 63 / S->C 4 (下發頻道切換憑證與角色資料) -|
      |                                                                 |
      |=== [進入伺服器/頻道選單 CSelectServerStage -> 大廳 CLobbyStage] |
      |--- 11. C->S 10 (請求頻道清單) --------------------------------->|
      |<-- 12. S->C 10 [u8 1, SmartStream(channel2)] + S->C 12 [人數] --|
      |--- 13. C->S 12 [u8 world, u32 ip, u32 port, u8 ch_idx] -------->| (若跨服則斷線重連頻道服 C->S 5)
      |<-- 14. S->C 66 / S->C 69 (進入 CLobbyStage，下發房間與玩家列表)-|
```

### 4.2 房間準備 (`CPrepareStageNew`) 與對戰結算 (`CGameStage`) 狀態機

1. **大廳操作 (`CLobbyStage`, Router `0x004C86A2`)**：
   * 建房：`C->S 75`（一般對戰）或 `C->S 79`（合作打怪/劇本） -> 伺服器建立 Room 實例並回傳 `S->C 71`（進房成功，切換至 `CPrepareStageNew`）+ `S->C 73`（房內 8 席玩家 `CSetPlayerPacket` 完整快照）。
   * 進房：`C->S 76` -> 成功回 `S->C 71` + 對房內既有成員廣播 `S->C 74`（新成員加入）；失敗回 `S->C 72`（密碼錯誤/人數已滿/遊戲中）。
2. **準備室同步 (`CPrepareStageNew`, Routers `0x004DCF07` -> `0x004CFA4F`)**：
   * 選角/換隊：`C->S 84` / `C->S 89` -> 廣播 `S->C 111` / `S->C 115`。
   * 換地圖：`C->S 87 [u16 map_id]` -> 廣播 `S->C 116`。
   * 關閉格子/踢人：`C->S 86` / `C->S 91` -> 廣播 `S->C 114` / `S->C 75`。
   * 準備 (`Ready`)：`C->S 88 [u8 ready]` -> 廣播 `S->C 117`。
   * **房主開局 (`Start`)**：房主送出 `C->S 94` -> 伺服器驗證全員已準備且隊伍平衡，產生隨機亂數種子 `random_seed`、掉落物表與出生點，廣播 **`S->C 113`**（切換客戶端進入 `CGameStage`）！
3. **對戰載入與進行 (`CGameStage`, Router `0x004F672F` + 模式元件 Routers)**：
   * 目前伺服器將不足 9 bytes 的 `C->S 108` 視為載入就緒，向該連線發送 `S->C 135` 並廣播 `S->C 136`；未在此路徑等待全員。`C->S 107` 在目前 handler 為放置水球，原載入順序說法尚無依據。
   * **水球放置與連鎖引爆**：
     * 目前伺服器以 `C->S 107` 處理放置水球並廣播 `S->C 138`；`C->S 109` 處理水球狀態／位置，尾端 u16 的客戶端意義仍待確認，詳見索引。
     * 伺服器有計時與連鎖引爆路徑；原先將 `C->S 113/131` 和 `S->C 139/156/158` 直接對應爆炸的說法未經充分核實，不應作為封包規格。
   * **受困、救援與死亡**：
     * 玩家觸碰水柱送出 `C->S 118`（狀態：受困水泡 `Trapped`）-> 廣播 **`S->C 140`** / **`S->C 141`**。
     * 同隊觸碰水泡送出 `C->S 118`（狀態：救援 `Saved`）-> 廣播 **`S->C 142`**；敵隊觸碰或水泡逾時破裂送出 `C->S 118`（狀態：`Die`）-> 廣播 **`S->C 141`**。
   * **勝負判定與結算 (`CStageClear`)**：
     * 當僅剩單一隊伍存活、怪物全滅或時間歸零（`C->S 120` 平手），伺服器計算經驗值 (`EXP`)、金幣 (`Lucci`) 與段位積分，廣播結算資料以及 **`S->C 160` / `S->C 161`**（`S->C 150` 在已檢視闖關元件為同步請求，非結算明細），更新 SQLite 角色戰績後，於玩家送出 `C->S 150` 時帶回 `CPrepareStageNew`！

---

## 第五章：客戶端封包分發架構、19 組 `CStage` VTable 與共用複合結構

### 5.1 `CMainWnd::OnPacket` (`0x005AF822`) 三層分發管線

每當主 TCP 連線完成解密並組裝出 `CReceivedPacket` 時，`CMainWnd` 依下列嚴格優先序分發（先重置讀取游標 `pkt[7] = 0`，預讀 `u16 opcode`，再重置 `pkt[7] = 0` 交由目標處理器自行讀取首欄 `u16 opcode`）：

1. **第一層：全域動態回呼表 `dword_975868[opcode]`**（由 `0x005AF34A` 註冊之跨階段全域監聽器）。
2. **第二層：封包工廠 `CPacketCreatorImpl` (`dword_92E710`)**：
   * `S->C 70` (`0x0046`) -> 建立 `PUserInfoResult` (`0x004BA068`) 解析玩家詳細個人檔案彈窗。
   * `S->C 183` (`0x00B7`) -> 建立 `PTimebombServer` (`0x00509986`) 處理定時炸彈模式權威同步。
3. **第三層：當前活動舞台虛擬函式 `(*(CMainWnd + 43))->vtable[+184](stage, &pkt)`** (`CStage::OnPacket`)：
   * 若子類別未攔截某 Opcode，必定逐層向上委派至基底類別 `CStage::sub_4BDBF5`（處理全階段共通封包如 `S->C 18` 心跳、`S->C 21` 全頻廣播、`S->C 70`、`S->C 194..289` 背包/好友/情侶/公會/防作弊等）。

### 5.2 全部 19 組 `CStage` 衍生類別虛擬函式表 (`VTable`) 對照

| Stage 類別名稱 (RTTI) | 主 VTable VA | `+180` (`OnTunnel`) | `+184` (`OnPacket` 主路由) | `+188` (`OnLucci`) | `+232` (`OnUDPPacket`) | 舞台職責說明 |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`CStage`** (抽象基底) | `0x007B27AC` | `0x52A23C` | `0x004BDBF5` | `0x4B9449` | `0x4B9743` | 全階段共通封包與商城隧道握手 |
| **`CChatStage`** | `0x007B20B4` | `0x52A23C` | `0x004B0A63` | `0x4B9449` | `0x4B9743` | 休閒聊天室基礎舞台 |
| **`CChattingStage`** | `0x007B245C` | `0x52A23C` | `0x004B6418` | `0x4B9449` | `0x4B9743` | 進階互動聊天室舞台 |
| **`CSessionStage`** | `0x007B2604` | `0x52A23C` | `0x004B7DF2` | `0x4B9449` | `0x4B9743` | 房間制會話基底類別 |
| **`CLobbyStage`** | `0x007B322C` | `0x52A23C` | `0x004C86A2` | `0x4B9449` | `0x4B9743` | 頻道遊戲大廳（房間列表/聊天） |
| **`CPrepareStage`** | `0x007B374C` | `0x52A23C` | `0x004CFA4F` | `0x4B9449` | `0x4B9743` | 舊版開局準備室基底 |
| **`CPrepareStageOld`** | `0x007B38EC` | `0x52A23C` | `0x004D0793` | `0x4B9449` | `0x4B9743` | 傳統準備室相容層 |
| **`CPrepareStageNew`** | `0x007B404C` | `0x52A23C` | `0x004DCF07` | `0x4B9449` | `0x4B9743` | **v22 正式對戰準備室** |
| **`CGameStage`** | `0x007B566C` | `0x52A23C` | `0x004F672F` | `0x4F0265` | `0x4ECF93` | **核心對戰舞台（含 P2P UDP `0..4`）** |
| **`CShopStage`** | `0x007B8CF4` | `0x52A23C` | `0x0052B9A8` | `0x4B9449` | `0x4B9743` | 商城舞台基底 |
| **`CShopStageNew`** | `0x007B9B14` | `0x52A23C` | `0x0053C550` | `0x4B9449` | `0x4B9743` | **v22 正式購物商城舞台** |
| **`CRoomStage`** | `0x007BA4DC` | `0x52A23C` | `0x0054AB08` | `0x4B9449` | `0x4B9743` | 個人小屋 (`MyRoom`) 展示舞台 |
| **`CRankingStage`** | `0x007BB114` | `0x52A23C` | `0x005523D1` | `0x4B9449` | `0x4B9743` | 排行榜檢視舞台 |
| **`CReplayStage`** | `0x007BB664` | `0x52A23C` | `0x005572CC` | `0x4B9449` | `0x4B9743` | 錄影重播 (`Replay`) 舞台 |
| **`CExchangeStage`** | `0x007BBBC4` | `0x52A23C` | `0x0055C714` | `0x4B9449` | `0x4B9743` | 玩家面對面道具交換舞台 |
| **`CLoginStage`** | `0x007BC4B4` | `0x52A23C` | `0x005654E8` | `0x4B9449` | `0x561E3C` | 傳統登入舞台基底（含 UDP `op=2`） |
| **`CLoginStageNew`** | `0x007BC814` | `0x52A23C` | `0x00569420` | `0x4B9449` | `0x565CC6` | **v22 正式帳號登入舞台** |
| **`CSelectServerStage`** | `0x007BCE14` | `0x52A23C` | `0x0056D2FB` | `0x4B9449` | `0x4B9743` | **世界與頻道選擇舞台** |
| **`CUserMarketStage`** | `0x007BEF34` | `0x52A23C` | `0x00574380` | `0x4B9449` | `0x4B9743` | **自由市場拍賣舞台** |

### 5.3 核心共用複合序列化結構定義（16 組完整逐欄位規格）

客戶端於多個 `S->C` / `C->S` 封包中共用下列 16 組 C++ 複合序列化結構（除標註為 `CISmartStream` 小端序者外，其餘皆依所屬 `CPacket` 之 `Degree` 讀寫，即 C->S `Degree 2`、S->C `Degree 3` 大端序 XOR 規則）：

#### 1. `UserItem` —— 玩家背包持有道具項目 (`0x00597611`)
被 `S->C 194`（登入/進入頻道完整背包同步）、`S->C 196`（道具新增/變更）、`S->C 201`（購買入庫）等封包呼叫：
```text
[
  u32 item_uid,             // 資料庫唯一實例流水號 (user_items.id)
  u8  slot_type,            // 部位/背包分類 (對應 MPCharSlot 0..9 或功能消耗品分類)
  str item_code,            // 道具代碼字串 (如 "A02_10_0001" 或功能代碼)
  u32 attr_a,               // 附加屬性 A / 購買旗標
  u32 expire_unix_or_sec,   // 到期時間戳或剩餘秒數 (永久為 0xFFFFFFFF 或特定旗標)
  u32 attr_b,               // 附加屬性 B / 贈送者 UID
  str memo_or_sender,       // 禮物留言或贈禮者暱稱 (自購為 "")
  u16 remain_count,         // 剩餘可用次數 / 堆疊數量
  u8  equipped_flag         // 0 = 未裝備, 1 = 已裝備於當前造型/道具欄
]
```
> **台灣版必讀分支 (`0x00597611`)**：反編譯碼尾端雖有 `if (sub_5CEA88(28)) read_u8()`，但台灣版 `perm(28) == 0`，因此**嚴格固定為上述 9 個欄位，絕不可多寫第 10 個 `u8`**！

#### 2. `AvatarStorageItem` —— 造型保管箱 / 禮物盒項目 (`0x00594ECF`)
被 `S->C 200` (`0x004B96AC` -> `0x00595462`) 讀取：
```text
[
  u32 storage_uid,          // 禮物盒/保管箱項目流水號
  u8  gift_or_type,         // 項目類型 (禮物 / 暫存道具 / 系統獎勵)
  u32 item_id,              // 商城/道具數值 ID
  str sender_and_msg,       // 寄件人或附註訊息
  raw(8) recv_time_f64,     // 8-byte IEEE-754 double / DATE 時間戳 (sub_6975E0 讀 hi/lo)
  u32 duration_or_cnt,      // 期限或數量參數
  u8  status_flag           // 領取狀態旗標
]
```

#### 3. `CUser` (`0x004A42E8`) / `UserSimpleInfo` (`0x004A4FBD`) —— 玩家核心名片結構
大廳玩家清單 (`S->C 80/81`)、房間席位 (`S->C 113`, `S->C 120` 內嵌之 `CSetPlayerPacket`) 及情侶/社群查詢 (`S->C 240`) 皆使用此 **14 欄位**標準結構：
```text
[
  str user_id,              // 玩家角色名稱 (CP950, 最長 14 bytes)
  u8  sex,                  // 性別 (0 = 男, 1 = 女 / 依角色設定)
  u8  vip_or_auth,          // VIP / GM / 網咖特權旗標 (一般玩家填 0)
  u32 exp,                  // 累積經驗值
  u16 grade,                // 獎牌/階級圖示編號 (如銅牌..飛龍獎牌)
  u32 guild_id,             // 所屬公會 ID (無公會填 0)
  u32 guild_mark,           // 公會徽章編碼 (無公會填 0)
  u32 ext_field_92,         // 社群/聲望擴充數值 (預設填 0)
  u32 lucci,                // 持有 Lucci 金幣餘額
  u8  special_icon,         // 名字前方特殊小圖示編號 (無填 0)
  u16 win_count,            // 勝場數
  u16 draw_count,           // 和局數
  u16 lose_count,           // 敗場數
  u16 ladder_point          // 天梯積分 (Ladder Point, 預設 1000)
]
```

#### 4. `PUserInfoResult` —— 玩家詳細個人資訊彈窗結構 (`0x004368BF`, 用於 `S->C 70`)
當客戶端發送 `C->S 66` (`[str target_id, u8 mode, (u8 sub)]`) 點擊查看玩家詳細檔案時，伺服器以 `S->C 70` 回傳此複合結構：
```text
u8  query_mode              // 0 = 完整個人檔案, 1 = 位置/狀態摘要, 2 = 擴充戰績頁
str user_id                 // 目標玩家名稱
[分支 A: 若 query_mode == 0 (完整檔案)]:
  u8  found_flag            // 0 = 查無此人(結束)；非 0 = 繼續讀取下列欄位：
  u8  sex, u8 vip_flag, u32 exp, u16 grade,
  str guild_name, u32 guild_mark, u8 guild_pos,
  u32 win, u32 draw, u32 lose, u32 disconnect_cnt,
  u64 lucci_64,             // 注意此處為 8-byte u64 ([BE32(hi), BE32(lo ^ 0x71B18589)])
  u16 ladder_pt, u16 ladder_rank_pct, u32 charm_or_pop,
  str self_intro,           // 個人簽名檔
  <CSlotAccessoryPacket>,   // 紙娃娃外觀與特效完整結構 (見結構 #6)
  // 台灣版 perm(9)==1, perm(11)==1, perm(17)==1 啟用之尾端擴充：
  u8  has_couple,           // 若非 0: [str partner_id, u16 ring_item_id, u32 couple_days, str couple_memo]
  u8  myroom_bg_id,         // 個人小屋背景編號
  u16 title_id, str custom_title
[分支 B: 若 query_mode == 1]:
  u8  online_state, u16 channel_id, u16 room_no, str status_msg
```

#### 5. `CSetPlayerPacket` —— 房間/對戰單一席位玩家描述 (`0x00437337`)
用於 `S->C 120`（新玩家進房）與對戰角色同步：
```text
[
  u8  slot_idx,             // 房間席位索引 (0..7)
  u32 account_uid,          // 玩家帳號唯一 UID
  u8  has_sub_2p,           // 是否掛載單機 2P 副角色 (0 = 單人, 1 = 含單機 2P)
  u8  team_color,           // 隊伍顏色 (0 = 無/個人賽, 1 = 紅隊, 2 = 藍隊, ...)
  u8  bomber_id,            // 選用角色編號 (0..9 對應 C00..C09, 10 = 隨機 C10)
  u8  pad_flag,             // 保留/AI 旗標 (一般填 0)
  (若 has_sub_2p != 0 則多讀 1 byte: u8 sub_bomber_id),
  raw(3) slot_flags_rgb,    // 3 bytes 原始席位狀態/染色遮罩 (預設 [0, 0, 0])
  <CUser>,                  // 完整 14 欄 CUser 結構 (見結構 #3)
  u32 state_mask,           // 玩家房間特權遮罩 (房主位元、網咖加成位元等)
  u8  ready_state,          // 0 = 未準備, 1 = 已準備 (Ready), 2 = 商城/背包瀏覽中
  str user_title,           // 自訂稱號文字 (無則 "")
  u32 title_item_id         // 稱號背景卡道具 ID (無則 0)
]
```

#### 6. `CSlotAccessoryPacket` —— 席位紙娃娃圖層、特效與寵物結構 (`0x00437484`)
緊接於 `S->C 113`（各非空席位）、`S->C 120`、`S->C 127`（房內換裝即時廣播）與 `PUserInfoResult` 中：
```text
[
  u8 deco_count,            // 穿戴之紙娃娃裝飾圖層數 (0..12)
  (若 deco_count > 0):
    u8 base_deco_flag,      // 預設填 0 或 1
    deco_count × [u8 part_slot, u16 deco_item_id],
  u8 effect_count,          // 帳號/水球/背景特效數
  (若 effect_count > 0):
    u8 effect_mode,
    effect_count × [u32 item_id, u32 param_a, u32 param_b],
  u8 pet_type,              // 攜帶寵物類型 (無填 0)
  u8 pet_level,             // 寵物等級 (無填 0)
  u8 pet_state,             // 寵物狀態 (無填 0)
  u32 transform_item_id,    // 變身/特殊套裝 ID (無填 0)
  u8 ext_slot_count,        // 擴充功能槽數量
  (若 ext_slot_count > 0):
    ext_slot_count × [u32 item_id, u32 remain_cnt, u32 expire_flag]
]
```
> **最簡空裝備表示法**（無穿戴任何商城道具時共 **7 bytes**）：`[0x00, 0x00, 0x00, 0x00, 0x00, 0x00000000(u32), 0x00]`（即 `u8(0), u8(0), u8(0), u8(0), u8(0), u32(0), u8(0)` 共 9 bytes）。

#### 7. `CSetPlayerOnPreparePacket` —— 備戰室新進玩家完整包 (`0x004376BE`, 用於 `S->C 120`)
```text
[
  <CSetPlayerPacket>,       // 見結構 #5
  <CSlotAccessoryPacket>,   // 見結構 #6
  u8 has_couple_ring,       // 台灣版情侶戒指特效旗標 (0 = 無, 非 0 = 讀取情侶資訊)
  (若 has_couple_ring != 0):
    [str partner_id, u16 ring_item_id, u32 couple_days]
]
```

#### 8. `PTimebombClient` (`0x004378F1`) & `PTimebombServer` (`0x00437955`) —— 定時炸彈模式同步結構
* `PTimebombClient` (C->S)：`[u8 slot_idx, u16 px, u16 py, u8 remain_tick, u8 dir]`
* `PTimebombServer` (S->C, 如 `S->C 170`)：`[u8 holder_slot, u8 prev_slot, u16 px, u16 py, u32 explode_ms, u8 state_flag]`

#### 9. `RoomListEntry` —— 大廳房間卡片結構 (`0x004C1B1B` 基底 + `0x004BF37C` `CLobbyStageNew` 擴充)
用於 `S->C 60`（大廳房間分頁清單）與 `S->C 61` / `S->C 67`（單一房間新增/狀態更新）：
```text
[
  u16 room_no,              // 房號 (1..999；由外層迴圈先行讀取後傳入)
  // --- CLobbyStage::sub_4C1B1B 基底 11 欄 ---
  u32 room_uid,             // 房間唯一識別碼
  str room_title,           // 房名 (CP950)
  u8  cur_players,          // 目前人數 (1..8)
  u8  max_players,          // 人數上限 (1..8)
  u8  room_state,           // 0 = 等待中 (Waiting), 1 = 遊戲進行中 (Playing)
  u16 map_id,               // 地圖編號 (0 = 隨機地圖)
  u8  game_mode,            // 模式編號 (0=一般/組隊, 1=復活, 2=寶藏Bula, 3=怪物合作, 4=野戰Camp, ...)
  u8  is_private,           // 0 = 公開房, 1 = 密碼房 (鎖頭圖示)
  u8  sub_option,           // 房間附屬規則旗標
  u32 level_limit_mask,     // 頻道/等級限制位元遮罩
  u8  allow_observer,       // 觀戰/亂入許可旗標
  // --- CLobbyStageNew::sub_4BF37C 新版大廳額外必讀 9 個 u32 (共 36 bytes) ---
  u32 host_vip_or_flag,     // 房主特權框樣式 (0 = 一般)
  u32 slot_preview[8]       // 8 個席位之角色縮圖預覽碼 (空位填 0xFFFFFFFF 或 0)
]
```

#### 10. `ShopItem` (`0x00588ED2` / `0x005891E4`) & `PackageMapEntry` (`0x005886A9`) —— 商城目錄結構
* **`PackageMapEntry` (`0x005886A9`, 用於 `S->C 197`)**：固定 16 bytes `[u32 package_id, u32 child_item_id, u32 period_days_or_cnt, u32 bonus_flag]`。
* **`ShopItem` (`0x005891E4` 讀取封包 / `0x00588ED2` 讀取 `CISmartStream`)**：
  ```text
  [
    u32 shop_item_id,       // 商城商品編號
    str item_code,          // 對應客戶端資源代碼 (如 "A02_10_0001")
    str display_name,       // 商品顯示名稱 (CP950)
    u8  category_tab,       // 商城分頁類別
    u8  sub_type,           // 子分類 / 穿戴槽位
    u8  sell_flags,         // HOT / NEW / SALE / VIP 標籤位元遮罩
    u8  pay_currency,       // 0 = 樂豆點 (Cash), 1 = Lucci 金幣, 2 = 雙幣支援
    u32 price_tier[3],      // 三段期間售價 (例如 7天 / 30天 / 永久 或 數量價)
    u16 period_tier[3],     // 三段對應天數或次數 (如 7, 30, 9999)
    u32 bonus_lucci,        // 購買附贈 Lucci 金幣數
    u16 min_level_req,      // 最低購買等級限制
    str description         // 商品說明文字
  ]
  ```

#### 11. `CStockInfo` (`0x005C7E4E`) & `StockCatalog` (`0x0055D805`) —— 限量/特賣庫存結構
被 `S->C 220` (`0x004B9633` -> `sub_55D805`) 呼叫：
```text
[
  u32 catalog_version,      // 庫存表版本號 / 刷新時間戳
  u8  entry_count,          // 項目數 (必須 <= 客戶端預配置上限)
  entry_count × [
    u32 item_id,            // 商品 ID
    raw(16) end_systemtime  // Win32 SYSTEMTIME 結構 (8 × u16 LE: Year, Month, DayOfWeek, Day, Hour, Min, Sec, Ms)
  ]
]
```

#### 12. `ShopBuyResult` (`0x0058EBFE`) —— 商城購買/贈禮結果多分支結構（用於 `S->C 201`, `S->C 238`）
```text
[
  u8 result_code,           // 0 = 購買成功, 2 = 贈禮成功, 22 = 兌換成功；其餘為錯誤碼
  (依 result_code 條件讀取額外欄位):
    - case 0, 2, 22:        (無錯誤參數，直接進入尾端 8 bytes)
    - case 1, 5, 11, 23:    [u32 err_param] (點數不足差額 / 冷卻秒數)
    - case 3, 4:            若為贈禮/更名卡類別: [u32 err_code, str target_id, str reason, (台灣版 extra str)]
    - case 6:               [u32 a, u32 b]
    - case 7, 8, 12..16:    [u32 a, u32 b]
    - 其他 (!= 19):          [u32 err_detail]
  raw(8) remain_cash_balance // 交易後剩餘點數/Lucci 8-byte 結構
]
```

#### 13. `RankRecord` (`0x005C649C`) —— 排行榜固定 28-Byte 紀錄（用於 `S->C 248`）
`[u32 record_count, raw(28)[record_count]]`（每筆 28 bytes 含名次、玩家名稱、勝率/積分與升降名次差）。

#### 14. 訊息列表項目（`0x00484465`，`S->C 243` 訊息對話框路徑）
子碼 15 後為 `u8 count`；每項依序 `u32, str, str, u16, u16, u16, u16, u8`。四個 u16 用於格式化月日時間。伺服器公會名冊分支填入等級及勝負數，與此接收用途不同；不能僅依此判定為公會結構。

#### 15. `multisvr.ssd`、`channel2_??.ssd` 與 `fxdynimginfo.ssd`（`CISmartStream` **小端序**內部結構）
> **提醒**：下列 3 組結構位於 `CISmartStream` 解壓縮緩衝區內，所有整數與字串長度皆為 **`Little-Endian`**（`str_le = [u32 LE len, CP950 bytes]`）！
* **`multisvr.ssd` (`S->C 1` `0x005D782C`)**：
  `[u8 world_cnt, world_cnt × [str_le world_name, str_le world_desc, u32 LE world_flags], u16 LE gw_cnt, gw_cnt × [u32 ipv4_in_addr, u16 LE tcp_port, u8 world_idx], u8 default_world_idx]`。
* **`channel2_??.ssd` (`S->C 10` `0x005D3D3F`)**：
  `[u16 LE ch_cnt, ch_cnt × [str_le ch_name(<=32B), u16 LE max_users, u8 min_lv, u8 max_lv, u16 LE ch_port_or_id, u8 ch_type, u8 mode_flag, u8 ip_last_a, u8 ip_last_b, u16 LE flag_a, u16 LE flag_b]]`。
* **`fxdynimginfo.ssd` (`S->C 189` `0x0049DF97`)**：
  `[u16 LE entry_cnt, entry_cnt × [u8 category(0..7), str_le path_or_url, u8 flag]]`。

#### 16. `fxdynmapinfo.ssd` (`S->C 205` `0x004DFE20`) —— 動態活動地圖清單（`CISmartStream` 小端序）
`[u16 LE map_cnt, map_cnt × [u32 LE map_id, u8 mode, str_le file_key, str_le display_name, u8 max_players, u8 difficulty, str_le desc_a, str_le desc_b, ...]]`。

---

## 第六章：客戶端封包舊索引（含 TCP／UDP 混列）

> 另見 [逐項 opcode 命名與來源索引](server/OPCODE_CATALOG.md)：保留本表與伺服器處理器的差異，區分 TCP 與 UDP，並提供可重建的 JSON 索引。本表可能混入 UDP 項目或含過時描述，請勿視為全部已驗證。

### 6.1 `C->S` 客戶端封包快速索引表（舊版，含 UDP）

> **欄位標記說明**：資料源自先前 `CA.exe.c` 呼叫點索引，包含尚未重新確認或 TCP／UDP 混列的項目。常規 TCP 封包開頭為 `u16 opcode`，表中欄位不含此欄；`SEND_SHOP`、`SEND_GUILD` 表示不同傳輸路徑。分支及相互矛盾處請以 [opcode 索引](server/OPCODE_CATALOG.md) 的直接抽查與來源為準。

| C->S Opcode | 客戶端發送函式 VA 與寫入欄位序列（不含首欄 `u16 opcode`） | 封包業務語義說明 |
| :--- | :--- | :--- |
| `0` (`0x0000`) | `0x005A1E40:[u32 × 4, if sub_5CDBF2(4): u32]` | 主連線快取同步；第 5 個欄位為條件式，詳見來源索引。 |
| `1` (`0x0001`) | `0x004E9554:[u8 u8 u8 u8 u16 u16 u8 u8]` | UDP P2P 遊戲移動與狀態封包 (`0x4E9554`) |
| `2` (`0x0002`) | `0x005D8BD8:[u8 cnt, cnt × (key_str(id) key_str(pw) [str otp u8 flag] 或 u32 len raw(len)), raw(16), u32]` | 主登入 / 同機多帳號認證；方括號為條件分支，不等於所有版本皆會發送。 |
| `3` (`0x0003`) | `0x00496AA6:[str u8] \| 0x00498367:[str]` | 帳號 ID／對話框查詢；不同呼叫點欄位不同。 |
| `4` (`0x0004`) | `0x00496D15:[u8, 分支式 str/u8] \| 0x004985CD:[str str str str str u8]` | 新帳號／使用者對話框提交；不得假設所有分支的固定欄位完全相同。 |
| `5` (`0x0005`) | `0x0056AF39:[u8 u32 (if sub_5CEA88(6): u16)]` | 伺服器／頻道切換請求；伺服器目前按不同格式處理。 |
| `6` (`0x0006`) | `0x005D8879:[u8 cnt, cnt×[str u32]] \| 0x005D893D:[u8 cnt, cnt×[str u32 u32], u8, u32 a2, u32 a3] \| 0x005D8A3F:[u8 cnt, cnt×[str u32], u8] \| 0x004C55BA:[u8, cnt×[str u32]]` | 進入閘道／頻道帳號交接；4 個呼叫點與 3 種形狀詳見 6.2。 |
| `7` (`0x0007`) | `0x005A885A:[str] \| 0x005D090B:[str]` | 客戶端當機文字資訊通報：分別讀取 `CA_Crash_info.nfo` 與 `Crash_CA.dmp.log`。 |
| `8` (`0x0008`) | `0x005D06FA:[u8 u32 raw(N)] \| 0x005D137C:[u8 u32]` | 客戶端當機檔案通報：標誌 1 附分塊長度與內容；標誌 0 附 u32。 |
| `9` (`0x0009`) | `0x004B94A6:[u32] \| 0x00566E08:[u32] \| 0x005B21B5:[u32]` | Web 登入 / 伺服器選單查詢請求 (`[u32 client_ver_or_flag]`) |
| `10` (`0x000A`) | `0x00563721:[str] \| 0x00567400:[] \| 0x005B2878:[str]` | 請求世界/頻道清單 (`multisvr` / `channel2`，可帶世界名 `str`) |
| `11` (`0x000B`) | `0x005D85A0:[key_str(0x11223344) key_str(0xAABBCCDD) raw(16) u32]` | 台灣樂豆 Beanfun Web `GI=` Token 登入請求（詳見 6.2） |
| `12` (`0x000C`) | `0x004C667A:[u8 status, if status=1: str str str str str u32 u32]` | 客戶端系統資訊收集結果；失敗時僅狀態 byte。 |
| `13` (`0x000D`) | `0x004BF661:[] \| 0x004C1944:[]` | 離開頻道大廳返回伺服器/頻道選單 |
| `14` (`0x000E`) | `0x005AA9CC:[u32 u32]` | 心跳與狀態回報：第二欄在發送函式中讀自全域狀態，固定值及週期須依呼叫上下文確認。 |
| `16` (`0x0010`) | `0x004A3E36:[str] \| 0x004AD598:[str]` | 查詢好友 / 社群成員狀態 (`[str target_id]`) |
| `20` (`0x0014`) | `0x004AD598:[str target, str text]` | 聊天上下文之對象與訊息提交；目標／文字語意依上下文推定。 |
| `21` (`0x0015`) | `0x004B4F83:[u16 u32 str u8] \| 0x004DB16C:[u16 u32 str] \| 0x0055AAF0:[u16 u32 str u8] \| 0x005E9F86:[u16 u32 str]` | 聊天訊息發送（大廳 / 備戰室 / 交易室 / 對戰中，詳見 6.2） |
| `22` (`0x0016`) | `0x0044E8A1..0x004F18E1:[u8 slot, str emo_code]` | 角色表情符號 (`Emotion`) 觸發廣播（共 7 處呼叫點） |
| `27` (`0x001B`) | `0x0059A700:[u32 u16]` | 動態公會圖示資料請求；ID／版本語意依呼叫上下文推定。 |
| `28` (`0x001C`) | `0x0059B5A2:[u32 u16]` | 動態圖示版本分支回報；具體協定用途待驗證。 |
| `29` (`0x001D`) | `0x0046BABD:[str str]` | NexonClub 對話框提交；第二字串可依條件以 MD5 處理。 |
| `31` (`0x001F`) | `0x005D8494:[u8 cnt, cnt×[key_str(0x11223344) key_str(0x44332211)]]` | 多帳號 (`1P/2P`) 追加憑證驗證請求 (`0x5D8494`) |
| `32` (`0x0020`) | `0x0055FB0B:[u8 cnt, cnt × [str u8 u32]]` | `CEKeyDlg` 動態密碼挑戰回覆；伺服器目前按身分預檢解析。 |
| `33` (`0x0021`) | `0x00561394:[u8 cnt, u8 random, cnt × [key_str(id) key_str(pw) str otp u8 flag]]` | `CEKeyDlg` 動態密碼登入提交；伺服器目前未消耗每組後段欄位。 |
| `34` (`0x0022`) | `0x0049A5CA:[u8 str] \| 0x0049A7F4:[u8 str]` | 使用者對話框 ID／PT ID 檢查（兩個 UI 分支；具體欄位語意待確認）。 |
| `35` (`0x0023`) | `0x0049AB07:[str str str str str u8 str str]` | 新使用者／PT 對話框提交；各字串語意待確認。 |
| `36` (`0x0024`) | `0x0049B6E4:[str str u8]` | 新使用者／PT 對話框字串提交；用途待確認。 |
| `37` (`0x0025`) | `0x00529AFB:[u8(11) u32(0)]` | 舊版商城開啟請求（當隧道旗標未啟用時之回退封包） |
| `38` (`0x0026`) | `0x00529D8E:[u8 mode, u8 cnt, cnt×[str id, u32 key], u8 flag, u32 ver SEND_SHOP]` | 商城隧道登入憑證握手順序包（緊隨 `S->C 0` 後發送，詳見 6.2） |
| `40` (`0x0028`) | `0x004A29A1:[u8(0)]` | 權限管理器初始化請求。 |
| `44` (`0x002C`) | `0x00551AE2:[u8 u32 u32]` | 任務視窗選擇／操作；各欄位業務意義仍待核對。 |
| `46` (`0x002E`) | `0x00495C32:[str str str]` | 找回密碼對話框提交；第二字串可依條件以 MD5 處理。 |
| `64` (`0x0040`) | `0x004A48F2:[u16]` | 查詢指定頻道詳細資訊 |
| `65` (`0x0041`) | `0x005495CD:[u8 str str u8 str u8 str u16 str u8]` | 個人小屋 (`MyRoom`) 裝潢與個人檔案儲存 (`0x5495CD`) |
| `66` (`0x0042`) | `0x00465373:[str u8] \| 0x004BABA0:[str u8] \| 0x004BC193:[str u8 u8]` | 查詢玩家詳細個人檔案（觸發伺服器回傳 `S->C 70` `PUserInfoResult`） |
| `67` (`0x0043`) | `0x004C266D:[u16 u32] \| 0x004C50C4:[u16 u32]` | 大廳分頁請求 / 房間區段捲動 (`[u16 page_idx, u32 filter_mask]`) |
| `68` (`0x0044`) | `0x004AEB10:[str] \| 0x0053DEEA:[str] \| 0x0053DF86:[str] \| 0x0054ABB7:[str]` | 進入/重整指定玩家之個人小屋與背包資料 |
| `69` (`0x0045`) | `0x004A0321:[u32]` | 點擊玩家 UID 查詢簡要狀態 (`[u32 uid]`) |
| `70` (`0x0046`) | `0x004ABBDE:[u8 str] \| 0x004AF840:[u8 str]` | 密語 (`/w`) 或尋找玩家位置 (`[u8 cmd_type, str target_id]`) |
| `71` (`0x0047`) | `0x004A63C9:[u8]` | 大廳模式篩選分頁切換 |
| `72` (`0x0048`) | `0x004A3E36:[u8 u8 str]` | 好友名單新增 / 刪除 / 封鎖 (`[u8 op, u8 group, str friend_id]`) |
| `73` (`0x0049`) | `0x004BABFF:[u8 cnt, cnt×u8] \| 0x0054728B:[u8 cnt, cnt×u8]` | 角色穿戴部位批次變更 |
| `74` (`0x004A`) | `0x005ED25A:[u8 u8]` | P2P / NAT 連線輔助狀態回報 |
| `75` (`0x004B`) | `0x004CAC9F / 0x004CB60D / 0x004CC28E / 0x004CD379` | 建立遊戲房間（含房名 `str`、密碼 `str`、席位陣列，4 種變體詳見 6.2） |
| `76` (`0x004C`) | `0x004C4D93:[u16 rno, u32 ruid, u8 has_pw, (str pw), u8 cnt, cnt×u8] \| 0x004C7D37:[u16 u32 u8 u8 cnt, cnt×u8]` | 加入指定房間（含密碼房與單機雙人席位請求，詳見 6.2） |
| `77` (`0x004D`) | `0x004C83BA:[u8 u8 cnt, cnt×u8]` | 觀戰進房 / 隊伍批次進房請求 |
| `78` (`0x004E`) | `0x005AA580:[]` | 快速配對 (`Quick Join`) 請求 |
| `79` (`0x004F`) | `0x004C070B:[str title_or_pw, u8 mode, u8 cnt, cnt×u8, u8 opt, u32 map_mask]` | 條件篩選進房 / 建立特殊配對房（詳見 6.2） |
| `80` (`0x0050`) | `0x004A496F:[u16]` | 懸停/點擊房號查詢房間內成員預覽 (`[u16 room_no]` -> `S->C 65`) |
| `81` (`0x0051`) | `0x004CCCE2:[u8 cnt, cnt×u8, u32 target_or_flag]` | 大廳批次邀請 / 快速組隊請求（詳見 6.2） |
| `82` (`0x0052`) | `0x00536E2E:[u16 u32] \| 0x0057271B:[u16 u32]` | 商城 / 自由市場物品詳情查詢 |
| `83` (`0x0053`) | `0x004B94A6:[]` | 離開當前階段返回上一層 (`LeaveStage`) |
| `84` (`0x0054`) | `0x004D688D:[str title, str pw, u8 max_p, u8 opt] \| 0x004D696C:[str title, str pw]` | 備戰室房主修改房名與房間密碼 |
| `86` (`0x0056`) | `0x004B2350:[u8] \| 0x004D5B2F:[u8 u32]` | 備戰室開關席位格子（開放/封閉）或強制踢出玩家 |
| `87` (`0x0057`) | `0x004B247D:[u16] \| 0x004D1E59:[u16 u32]` | 備戰室房主更換地圖 (`[u16 map_id, (u32 sub_mode)]`) |
| `88` (`0x0058`) | `0x004B8475:[u8] \| 0x004D2A67:[u8]` | 備戰室更換角色編號（`0..9` 對應 `C00..C09`，`10` 為隨機 `C10`） |
| `89` (`0x0059`) | `0x004B8065:[u8 u8] \| 0x004D0813:[u8 u8] \| 0x004D2AFD:[u8 u8]` | 備戰室更換隊伍顏色 (`[u8 local_idx, u8 team_color]`) |
| `90` (`0x005A`) | `0x004B84FF:[u8] \| 0x004D2BB8:[u8]` | 備戰室切換準備狀態 (`Ready` / `Cancel Ready`) |
| `91` (`0x005B`) | `0x004B4A3E:[u32 u8] \| 0x004DAE65:[u32 u8]` | 備戰室轉移房主 / 邀請回覆 |
| `92` (`0x005C`) | `0x004B3310:[u32 u8] \| 0x004D54B1:[u32 u8]` | 備戰室橫幅 / 任務難度設定 |
| `93` (`0x005D`) | `0x004D5DB1:[u32]` | 備戰室指定特殊規則旗標 |
| `94` (`0x005E`) | `0x004B4F83:[str ...] \| 0x004DB16C:[str] \| 0x0055AAF0:[str]` | 房間內指令 / 房主開始遊戲或隊伍訊息 |
| `95` (`0x005F`) | `0x004B1A3A..0x00557C57:[u8 u8 u8 u16]` | 備戰室/對戰快捷巨集動作或音效廣播 |
| `96` (`0x0060`) | `0x004D0627:[u8 u8]` | 備戰室 AI 陪練 / 障礙物配置變更 |
| `97` (`0x0061`) | `0x004AD598:[str ...]` | 公會/好友批次名單同步 |
| `98` (`0x0062`) | `0x004B8E1D:[u8]` | 觀戰席切換請求 |
| `99` (`0x0063`) | `0x004B24F6:[u8 slot, u16 cnt, cnt×[u32 u32 u32]]` | 備戰室穿戴特效/功能道具組同步（詳見 6.2） |
| `100` (`0x0064`) | `0x00558142:[u8 action, if action=3: 報價資料]` | 交易舞台動作；客戶端可送 5，伺服器尚未專門處理。 |
| `101` (`0x0065`) | `0x0055B5B0:[str]` | 交換階段對話或取消交易原因 |
| `103` (`0x0067`) | `0x0054467A:[u8 u8]` | 個人小屋拜訪權限切換 |
| `104` (`0x0068`) | `0x004BE3C5:[u16 u32 u8]` | 舊規格稱進房邀請回覆；舊 Server 房間管理分支未驗證權限，現一律停用，客戶端語意待核實 |
| `105` (`0x0069`) | `0x00476AD6:[str target_id, u16 reason_code, u8 flag, str evidence]` | 系統檢舉不當言行封包 (`0x476AD6`) |
| `106` (`0x006A`) | `0x0049DC34:[]` | 動態圖示快取 (`fxdynimginfo`) 重新請求 |
| `107` (`0x006B`) | `0x004E8AEF:[u8 slot, u32 uid, u8 x, u8 y, u8 pwr, u8 flg, (flg&0x20: u8 u8 u8 u16)]` | **放置水球 (`PlaceBomb`, `0x4E8AEF`)**（詳見 6.2） |
| `108` (`0x006C`) | `0x004E8DC1` 透過虛擬方法寫 tag 與 6 個欄位；欄位寬度依現有寫入器推定 | 水球移動快取路徑；伺服器另將不足 9 bytes 視為載入就緒，該客戶端函式並非空負載 |
| `109` (`0x006D`) | 已檢視 `0x00443339`、`0x004EE238` 等：`[u16, u8, u8, u16]` | 水球位置／狀態回報；末欄見 0、300 和運算值，具體語意待確認；伺服器以零／非零分支，非相容性證明 |
| `110` (`0x006E`) | `0x004E8D41:[]` | 離開對戰返回備戰室請求 |
| `111` (`0x006F`) | `0x004E8BEA:[]` | 對戰開始計時器同步確認 (`GameStartAck`) |
| `112` (`0x0070`) | `0x004E8C5B:[]` | 對戰每秒幀同步心跳 |
| `113` (`0x0071`) | `0x00449AAA..0x0051D02B:[u8 (sub_op<<4)\|slot, u16 px, u16 py, ...]` | **對戰核心玩家動作多工封包（子動作碼和方向性差異詳見來源索引；不可假定與 `S->C 144` 鏡像對稱）** |
| `114` (`0x0072`) | `0x0050EA21:[u16, u16, u16 cnt, cnt×[u8, u8]]` | 已檢視闖關元件回報；欄位語意待核對。Server 按 u32×2 讀每筆，與客戶端不同；短負載不再觸發結算 |
| `115` (`0x0073`) | `0x005193BA / 0x0051C412:[u16, u16]` | NPC 物件事件；欄位語意待確認，Server 簡化為傷害 |
| `116` (`0x0074`) | `0x00518C4F:[u8, u16]` | NPC 物件事件；欄位語意待確認，Server 簡化為傷害 |
| `117` (`0x0075`) | 選定客戶端物件路徑 `[u16, u16 event, 分支負載]`；見子碼目錄 | 地圖／腳本物件事件；Server 在 Game 暫不處理，非 Game 另作巨集 |
| `118` (`0x0076`) | `0x004EA34D..0x004EA4E1:[u8 slot, u8 killer_or_savior, u8 x, u8 y, u8 state, ...]` | 玩家受困水泡 (`Trapped`) / 窒息死亡 (`Die`) / 隊友救援 (`Save`) 上報 |
| `119` (`0x0077`) | `0x00522107..0x005223AF:[]` | 劇本模式 (`Scenario`) 關卡觸發器完成 |
| `120` (`0x0078`) | `0x004E8CCC:[]` | 平手 (`Draw`) / 時間歸零同步請求 |
| `121` (`0x0079`) | `0x0044B89A:[u8 slot, u8 item_type, u8 dir]` | 使用快捷欄消耗道具（針、盾牌、雷達、飛鏢等） |
| `122` (`0x007A`) | `0x0044E413:[u8 slot, str item_or_code]` | 觸發特殊道具字串事件 (`0x44E413`) |
| `123` (`0x007B`) | `0x0044B65D:[u8 slot, u8 ship_type, u8 reason]` | 搭乘坐騎 / 受擊脫離坐騎（貓頭鷹、烏龜、飛碟、坦克等） |
| `125` (`0x007D`) | `0x004EE3C0:[u8 slot, u8 src_x, u8 src_y, u8 dst_idx]` | 傳送門 / 水管移動或彈簧跳躍事件 |
| `126` (`0x007E`) | `0x004F3D22:[u8 slot]` | 復活模式 (`ReBirth`) 重生請求 |
| `127` (`0x007F`) | `0x004EA2F2:[u8 flag]` | 結束單人練習關卡 |
| `128` (`0x0080`) | `0x0044F803:[u8 slot, u8 x, u8 y] \| 0x0044FED9:[u8 slot, u8 x, u8 y]` | 推動可移動方塊 (`MovableBox`) |
| `129` (`0x0081`) | `0x004F588D:[u8 slot]` | 寶藏/搶包模式 (`CBulaComponent`) 拾取寶物 |
| `130` (`0x0082`) | `0x004F574C:[u8 slot]` | 寶藏/搶包模式交付得分 |
| `131` (`0x0083`) | `0x004F1525 / 0x004F17A1:[u8 cnt, cnt×[u8 x, u8 y, u8 drop_item_idx]]` | 水柱炸毀軟磚與生成掉落物清單上報（詳見 6.2） |
| `132` (`0x0084`) | `0x004F165D:[u8 type, u16 px, u16 py, u8 flg, u16 cnt, cnt×[u8 x, u8 y]]` | 場內批次拋出道具（玩家死亡爆裝 / 寶箱噴發，詳見 6.2） |
| `133` (`0x0085`) | `0x0050CC40:[u8 slot, u32 total_lucci, u32 cnt, cnt×[u8 x, u8 y]]` | 場內金幣 (`Lucci`) 拾取結算上報 (`0x50CC40`) |
| `134` (`0x0086`) | `0x004E8E54:[]` | 觀戰者結算同步確認 |
| `135` (`0x0087`) | `0x004EA8FA:[u32 u32 u32 u32 u32]` | 對戰防作弊記憶體能力值摘要上報 (`0x4EA8FA`) |
| `136` (`0x0088`) | `0x00578D03:[u16 seq, raw(20) hash_or_state]` | 抓兔子 / 特殊模式 20-byte 狀態雜湊上報 (`0x578D03`) |
| `137` (`0x0089`) | `0x00579EE3:[u16 event_id, u32 score]` | 特殊模式分數/獎勵事件 |
| `138` (`0x008A`) | `0x004E9C99:[u8 mode, u8 cnt, cnt×[u8 x, u8 y]]` | 批次地圖方塊狀態同步 |
| `139` (`0x008B`) | `0x004FAF56:[u8 wave, u8 st, u8 a, u8 cnt1, cnt1×u8, u8 cnt2, cnt2×[u8 u8 u8]]` | 怪物模式關卡波次完整狀態同步 (`0x4FAF56`) |
| `140` (`0x008C`) | `0x004FB764:[u8 box_idx]` | 怪物掉落寶箱開啟請求 |
| `141` (`0x008D`) | `0x0058585E:[u8 u8 u8]` | 角色特殊動作同步 |
| `142` (`0x008E`) | `0x004E8A8A:[]` | 請求強制全場狀態重同步 |
| `143` (`0x008F`) | `0x00587967:[str pet_cmd, u8 slot, u8 arg]` | 寵物 (`Pet`) 技能觸發上報 (`0x587967`) |
| `144` (`0x0090`) | `0x00506A9B:[u8 slot] \| 0x0050E5BE:[u8 slot]` | 生存模式 (`CSurvivalComponent`) / 闖關模式 (`CStageClearComponent`) 立即重生請求 (`"SomeoneResurecction"` -> 回應 `S->C 156 + 157 + 159`) |
| `145` (`0x0091`) | `0x004EA141:[u8]` | 生存模式縮圈/淘汰確認 |
| `146` (`0x0092`) | `0x0050977F..0x0050BBF1:[u8 sub_op(1..6), ...]` | 定時炸彈模式 (`CTimebombComponent`) 6 種控制子封包（詳見 6.2） |
| `147` (`0x0093`) | `0x0057BEF6:[u8 slot, u32 rtt_ms, u8 state]` | UDP P2P 連線逾時 / RTT 診斷回報 (`CUDPPeerMan`) |
| `148` (`0x0094`) | `0x004EAB99:[u8 u32 u8]` | 遊戲內中繼狀態更新 |
| `149` (`0x0095`) | `0x0057BEF6:[u8 peer_slot]` | 請求伺服器切換為 UDP Relay 中繼模式 |
| `150` (`0x0096`) | `0x004D18B3:[]` | 結算畫面結束返回備戰室確認 (`ReturnToRoom`) |
| `153` (`0x0099`) | `0x0050E705:[u8 slot, u8 flag_a, u8 flag_b]` | 回應 `S->C 266` 之隊伍過關/復活狀態回報 (`0x50E705`) |
| `261` (`0x0105`) | `0x004C99DC:[]` | 客戶端熱鍵與偏好設定同步請求 |
| `269` (`0x010D`) | `0x00536555 / 0x0053885C / 0x00589DB9:[u8 flag SEND_SHOP]` | 進入商城查詢樂豆點數 (Cash) 與保管箱 (`SEND_SHOP`) |
| `270` (`0x010E`) | `0x0058EAEF:[u32 shop_item_id, u32 tier_idx SEND_SHOP]` | **商城單一商品購買請求 (`CShopStageNew` -> 回應 `S->C 199 [u8(0), raw(8) VariantTime]` `0x0058EBFE`)** |
| `271` (`0x010F`) | `0x0058013E:[u32 item_uid, u32 slot_idx SEND_SHOP]` | **背包持有道具刪除請求 (`"SureToDelete"` -> 回應 `S->C 202 [u8(2), u32 deleted_uid, u32(0)]` `0x00547038`)** |
| `273` (`0x0111`) | `0x00468FCA..0x0054467A:[u8 u8 (u8 u8)]` | 商城試穿 / 預覽與離開商城 (`sub_op = 1` -> `S->C 13`) |
| `274` (`0x0112`) | `0x00541682 / 0x00594F84:[u8 lp, u8 slot, u32 item_uid, str code]` | 商城/個人小屋單一紙娃娃欄位穿脫 (`-> S->C 78 + 196`) |
| `275` (`0x0113`) | `0x0048ED44:[u8 lp, u8 cnt, cnt×[u32 item_uid, str custom_text]]` | **對話框氣泡道具自訂文字刻印 (`CShopTextDlg` -> 寫入 `UserItem.memo` `+108`)** |
| `276` (`0x0114`) | `0x00594353:[SEND_SHOP]` | 查詢商城購物車 (`SEND_SHOP`) |
| `277` (`0x0115`) | `0x00589D78:[SEND_SHOP]` | 查詢商城持有道具欄 (`SEND_SHOP`) |
| `278` (`0x0116`) | `0x0059449A:[SEND_SHOP]` | 查詢商城收禮紀錄 (`SEND_SHOP`) |
| `279` (`0x0117`) | `0x0052C5A2 / 0x0058EAEF:[u32 shop_id, str target, str msg SEND_SHOP]` | **商城贈送禮物結帳 -> 回應 `S->C 238 [str target, u32 shop_id, raw(8) nowVT, u8(0\|23), raw(8) expVT]` (`0x00537B1C`)** |
| `280` (`0x0118`) | `0x00492CD9:[str code, str extra SEND_SHOP]` | **商城優惠序號兌換 (`"UseItemCoupon"` -> 回應 `S->C 204` `0x0053A6F1`；嚴禁回傳開啟網頁之 `S->C 201`)** |
| `281` (`0x0119`) | `0x005943FB:[SEND_SHOP]` | 離開商城通知 (`SEND_SHOP`) |
| `282` (`0x011A`) | `0x004DD5D3:[]` | 請求更新動態地圖清單 (`fxdynmapinfo.ssd` -> 回應 `S->C 205`) |
| `283` (`0x011B`) | `0x0058BFE0:[u32 item_uid, u32 lp SEND_SHOP]` | **背包道具 50% Lucci 折價回收 (`"SureToSellThis"` -> 回應 `S->C 212 [u8(0), str name, u32 uid, u32(0), u32 refund]` `0x00546D3F`)** |
| `284` (`0x011C`) | `0x004BCB70:[u8 mode, str arg_a, str arg_b]` | `CNexonClubDlg` 俱樂部綁定 / 變更請求 (`0x4BCB70`) |
| `285` (`0x011D`) | `0x00536DB3:[SEND_SHOP] \| 0x005B76C2:[SEND_SHOP]` | 商城 VIP / 套餐清單查詢 (`SEND_SHOP`) |
| `286` (`0x011E`) | `0x005B621F:[u32 item_uid SEND_SHOP]` | 優惠券欄位 / 禮盒開啟請求 (`CCouponSlotWnd` `0x005B621F`) |
| `288` (`0x0120`) | `0x0053809C:[u32 lp, u32 cnt, cnt×[u32 id, u32 tier, u32 cur_flag] SEND_SHOP]` | 商城購物車多筆批次結帳（隨後伴隨 `C->S 337 ["/sc", "UpdateFxItem"]` 稽核通知） |
| `289` (`0x0121`) | `0x00549904:[str nick_or_meg]` | `CMyPageDialogBase` 開啟個人頁面查詢 (`-> S->C 224 + 248`) 或全服大聲公廣播 (`-> S->C 77`) |
| `290` (`0x0122`) | `0x0053DEEA:[str target_nick]` | 個人資訊視窗 (`CUserInfoDlg`) 查詢目標 3D 紙娃娃與勝敗場次 -> 回應 `S->C 221` (`0x0053E0E5`) |
| `292` (`0x0124`) | `0x005495CD:[u8 lp, str bio_text]` | `CMyPageDialog` 儲存玩家自訂自我介紹文字（持久化於 `accounts.bio_text`，連動 `C->S 293 -> S->C 222`） |
| `293` (`0x0125`) | `0x0053DEEA:[str target_nick]` | 個人資訊視窗 (`CUserInfoDlg`) 查詢目標自介 / 公會與情侶簽名 -> 回應 `S->C 222` (`0x0053EC90`) |
| `294` (`0x0126`) | `0x004C135B:[]` | 大廳頻道公告重新查詢 |
| `295` (`0x0127`) | `0x005365B3:[u8 tab SEND_SHOP]` | 商城推薦商品分頁請求 (`SEND_SHOP`) |
| `296` (`0x0128`) | `0x004A49D8:[]` | 查詢離線訊息 / 郵件匣 |
| `297` (`0x0129`) | `0x004810F3:[str str str]` | 訊息對話框文字提交；伺服器另以相同欄位分流建立公會。 |
| `298` (`0x012A`) | `0x0047F58F:[str member_id, u8 op] \| 0x005E415C:[str id, u8 op]` | 訊息／通知路徑請求；所檢視呼叫點分別附 u8 0 或 1。 |
| `299` (`0x012B`) | `0x0047FDCB:[str, u32]` | 訊息列表選取項目操作；伺服器另有公會加入分支。 |
| `300` (`0x012C`) | `0x0047F5F7:[str]` | 訊息對話框批次操作；伺服器另有空負載退出公會分支。 |
| `301` (`0x012D`) | `0x004C99DC:[]` | 大廳條件式空通知；具體用途待確認。 |
| `302` (`0x012E`) | `0x004BC236:[]` | 情侶系統狀態查詢 |
| `303` (`0x012F`) | `0x004BB107:[u8] \| 0x005382EA:[SEND_SHOP] \| 0x0055195E:[u8]` | 商城活動簽到 / 頁面請求 |
| `304` (`0x0130`) | `0x005BA82D:[u8 op, str target_id, str msg]` | 情侶戒指求婚 / 紀念日留言操作 (`0x5BA82D`) |
| `305` (`0x0131`) | `0x005B9FD6:[u8 accept_flag, u8 ring_type]` | 情侶求婚申請回覆（接受 / 拒絕） |
| `306` (`0x0132`) | `0x005BA899:[u8 reason]` | 解除情侶關係請求 |
| `307` (`0x0133`) | `0x005C3330:[u32 ticket_uid SEND_SHOP]` | **幸運抽獎卡翻牌 (`"RollingGachaponCard%d"` -> 回應 `S->C 255` `0x0053BBD8` `SmartStream` 單筆獎品 + 4 組卡池展示)** |
| `308` (`0x0134`) | `0x005BF559:[SEND_SHOP] \| 0x005C2A43:[SEND_SHOP]` | 關閉幸運抽獎卡 / 樂爆轉蛋視窗通知 (`SEND_SHOP`) |
| `309` (`0x0135`) | `0x0058B871:[str pass, u32 shop_item_id, u32 tier_idx SEND_SHOP]` | **商城組合包 / 時效道具續期購買 (`-> S->C 199 [u8(0), raw(8) VariantTime]`)** |
| `310` (`0x0136`) | `0x0058EBFE:[u8]` | 商城禮物盒清理通知 |
| `311` (`0x0137`) | `0x004A4A0F:[]` | 開啟任務日誌 `"OnShowQuest"` -> 回應 `S->C 248` (`0x00551D3C`, `28B QuestRecord[]` 依 `questId` 遞減排序) |
| `312` (`0x0138`) | `0x005C1CBD:[u8 lp, u32 ticket_shop_id, u32 basket_id SEND_SHOP]` | 樂爆轉蛋機 (`CGachaponDlg` / `"BasketDlgDefault00"`) 投券抽獎 -> 回應 `S->C 257` (`SmartStream` 單筆 `ShopItem`) |
| `313` (`0x0139`) | `0x005C0C05:[SEND_SHOP]` | 樂爆轉蛋機 (`CGachaponDlg`) 查詢卡池清單 -> 回應 `S->C 258` |
| `314` (`0x013A`) | `0x005C0C05:[u8 lp SEND_SHOP]` | 樂爆轉蛋機 (`CGachaponDlg`) 查詢首頁預覽大獎 -> 回應 `S->C 259` |
| `315` (`0x013B`) | `0x005BF4F8:[u32 basket_id, u8 lp SEND_SHOP]` | 樂爆轉蛋機 (`CGachaponDlg`) 切換指定卡池預覽獎項 -> 回應 `S->C 259` |
| `316` (`0x013C`) | `0x00529AFB:[u8 entry_stage_id]` | 開啟遊戲內商城隧道請求（台灣版 `perm(16)==1`，觸發伺服器回傳 `S->C 0`） |
| `317` (`0x013D`) | `0x00529A40:[u8 close_reason]` | 關閉遊戲內商城隧道通知 (`0x529A40`) |
| `318` (`0x013E`) | `0x005AA68F:[u32 inner_len, raw(inner_len)]` | 商城隧道封包外層容器（承載所有 `SEND_SHOP` 封包，詳見 6.2） |
| `320` (`0x0140`) | `0x004BB408:[u32 item_uid, str code, u32 price]` | 自由市場快速上架 / 憑證提交 (`0x4BB408` -> 回應 `S->C 273`) |
| `321` (`0x0141`) | `0x005723F6:[u8 tab, u8 market_channel]` | 進入自由市場 (`CUserMarketStage` `0x00574380`) -> 回應 `S->C 270 + 271 + 272` |
| `322` (`0x0142`) | `0x004B0A63:[]` | 查詢自由市場離線售出結算摘要 -> 回應 `S->C 282` (`0x004BAD83`) |
| `323` (`0x0143`) | `0x004BAC7B:[u8 action_idx, u8 sub_state]` | 查詢自由市場未領取銷售收益明細 -> 回應 `S->C 282` (`0x004BAD83`) |
| `324` (`0x0144`) | `0x005722B3:[u8 market_mode]` | 進入/離開自由市場狀態同步 (`0x5722B3`) |
| `325` (`0x0145`) | `0x00570B4D:[u8 cat, u8 sub_cat, u16 page, u8 sort]` | 自由市場分類瀏覽翻頁請求 (`0x570B4D` -> 回應 `S->C 272`) |
| `326` (`0x0146`) | `0x005753E3:[u32 item_uid, u32 sell_price]` | 自由市場登錄販售商品 (`CRegisterItemDlg` -> 回應 `S->C 273 [u16 err, u32 item_uid]`) |
| `327` (`0x0147`) | `0x0056EE29:[u32 listing_uid]` | 自由市場取消上架 / 取回商品 (`0x56EE29` -> 回應 `S->C 274 + 277 + 280`) |
| `328` (`0x0148`) | `0x0056EF5B:[str keyword, u16 page, u8 search_mode]` | 自由市場關鍵字/賣家搜尋商品 (`0x56EF5B` -> 回應 `S->C 275`) |
| `329` (`0x0149`) | `0x00573F64:[u8 lp, u32 req_lucci]` | 自由市場領取已售出 Lucci 款項 (`CChangeLucciDlg` -> 回應 `S->C 276 [u16 err, u32 new_lucci, u32 remain]`) |
| `330` (`0x014A`) | `0x00577C7E:[u32 listing_uid]` | 自由市場一口價購買商品 (`0x577C7E` -> 買家 `S->C 277 + 280`、賣家 `S->C 279 + 271`) |
| `332` (`0x014C`) | `0x004B8F3F:[u32 check_val]` | 全域狀態校驗回應 (`0x4B8F3F`) |
| `333` (`0x014D`) | `0x004BAE58:[u32 vm_ret]` | 動態 Shellcode 虛擬機執行結果上報（回應 `S->C 284`） |
| `337` (`0x0151`) | `0x00476AD6:[str target, u8 days, u8 perm, str reason]` | GM 處分視窗提交；Server 現一律忽略 337，包含商城稽核形式，合法處分暫停 |
| `338` (`0x0152`) | `0x004B94A6:[]` | 離開階段附加通知（僅 `perm(32)!=0` 時發送；台灣版 `perm(32)==0` 不觸發） |
| `n0x10000000` (動態參數) | `0x004AF840:[u8 str]` | 共用發包輔助函式 (`CGameSendPacket` 建構子封裝) |
| `n47` (動態參數) | `0x00493A3F:[]` | 共用發包輔助函式 (`CGameSendPacket` 無參封包封裝) |
| `n9` (動態參數) | `0x00563721:[u32]` | 共用發包輔助函式 (`CGameSendPacket` 單 `u32` 封包封裝) |

---

### 6.2 複雜 `C->S` 封包（`LOOP` / 子動作碼 / 多發送簽章 / `316..338`）100% 逐欄位展開

#### (1) 登入認證、PE 完整性校驗與安全卡系列 (`C->S 2, 6, 11, 31, 32, 33`)

* **`C->S 2` —— 傳統帳號密碼登入（支援單機 1P / 2P 雙帳號，`0x005D8BD8`）**：
  ```text
  u8  account_count                           // 1 = 單人登入, 2 = 單機 1P+2P 雙帳號同登
  account_count × [
    key_str(0x11223344) login_id,             // 帳號字串 (以 seed=0x11223344 對稱串流加密)
    key_str(0x44332211) password              // 密碼字串 (以 seed=0x44332211 對稱串流加密)
  ]
  // 每組憑證後還有條件式 OTP/旗標，或 u32 長度與原始資料；詳見 OPCODE_CATALOG.md 的抽查
  raw(16) local_mac_or_hwid                   // 16 bytes 網卡/硬體識別雜湊摘要
  u32 client_exe_crc_or_ver                   // 客戶端執行檔校驗常數
  ```
* **`C->S 11` —— 台灣樂豆 Beanfun Web `GI=` Token 登入 (`0x005D85A0`)**：
  ```text
  key_str(0x11223344) service_account_id      // 樂豆遊戲帳號 (seed = 0x11223344)
  key_str(0xAABBCCDD) web_otp_token           // 命令列啟動參數傳入之一次性 Token (seed = 0xAABBCCDD)
  raw(16) local_mac_or_hwid                   // 16 bytes 機器指紋
  u32 login_mode_flag                         // 啟動旗標
  ```
* **`C->S 6` —— 跨閘道/進入頻道憑證交握與 PE 區段完整性驗證（4 處不同發送點）**：
  已列出 4 個呼叫點、3 種形狀；不能單憑剩餘長度保證所有輸入均能精確識別。`0x5D893D` 的最後兩個 u32 是函式參數，其用途與值必須追蹤呼叫者。預設相容模式的 token 驗證失敗不會阻止帳號進入；token 已改用密碼學隨機數生成非零 32 位值，比對函式拒絕零，相容模式不消耗、不驗期限，兩種模式皆未限制嘗試次數。選頻時不再替換已送出的 key，只在所有記錄屬於該登入連線時更新目標；其他情況仍回成功但不更新。`C->S 6` 的完整格式現以 nickname、UID 和 key 作選頻提示，但比對失敗仍可能進入預設頻道；頻道連線重入亦未解。這些均不能作為安全認證，詳見 `server/tests/channel-handoff-observations.test.ts`：
  預設相容模式現在會在自動建帳前檢查每個經 1–2 限制後處理的帳號的非空字串及至少一個 u32，缺少欄位的初次交接會斷線。初次交接帳號的載入與自動建帳在同一資料庫交易中處理：若有帳號無法載入、處於停權或 UID 重複，就拒絕入場並回滾此次新建的帳號與新手道具；同連線重入也檢查停權。這不驗證身分，交易也不涵蓋後續大廳／網路操作；其他路徑及已在線連線的停權執行未全面驗證，格式歧義仍在。
  預設相容模式同連線 C→S 6 重入只在頻道連線選頻階段、無房間且原帳號索引仍指向該連線時處理；必須保留帳號數量與順序，否則忽略。此限制不驗證首次交接，選頻回成功但記錄未更新的問題仍在。可讀取到 PE 欄位時，strict CRC 檢查已移至自動建帳前；短格式缺少 PE 欄位仍可通過，即使啟用 strict，亦不可用作驗證或安全防線。
  實驗性 `BNB_STRICT_CHANNEL_HANDOFF=true`（預設 `false`）只接受頻道連線初次交接的精確完整格式：逐項比對 nickname、UID、非零 key、未停權帳號，要求所有帳號數量、順序、目標及 S→C 4 核發批次一致，從核發時間起 120 秒內有效。全數通過才整批消耗，失敗不部分消耗、不自動建帳；消耗後即使後續送包失敗也不回復，需重新登入。短格式會被拒絕，同連線重入不支援。實機相容性尚未驗證。此選項只檢查 C→S 6，不處理其他不安全的入口、無速率限制的 32 位 key 或未加密傳輸，不能作為公開部署的安全保證。要求斷線後不再派送同一 TCP 資料區塊中後續已解碼封包；詳見 `server/tests/strict-channel-handoff.test.ts`。
  `0x00566E08` 把 S→C 4 的第四個 u32 存入 `5D92B6`（位置 95），在後續字串及 u8 後讀取另一個 u32 存入 `5D9300`（位置 97）；`0x005D893D` 分別透過 `5D92A8`、`5D92F2` 取出並寫為 C→S 6 第一／第二 u32。Server 的 S→C 4 分別寫入 UID／session key；預設相容模式完整格式的交接現比對 nickname、第一個 u32 UID 和第二個 u32 key 以決定選頻提示，兩人時要求相同目標，但不會以此拒絕未授權交接。短格式的舊式 token 提示僅在符合已觀察結構、所有帳號對應不同 UID 且目標一致時採用，避免 login ID 與 nickname 碰撞時採用其他帳號的目標；所檢視客戶端短格式的 u32 同樣取自 `5D92A8`（UID 欄），未證實是 token。短格式與被截斷的完整格式可能無法區分，提示失敗不阻止入場。這是所檢視路徑的對照，不代表所有客戶端連線皆已驗證。

  1. **切換至頻道伺服器附帶 PE 防作弊雜湊 (`0x005D893D`)**：
     `[u8 cnt, cnt × [str nickname, u32 uid, u32 session_key], u8 sub_mode, u32 a2, u32 a3]`
  2. **閘道重新導向基礎憑證 (`0x005D8879` / `0x004C55BA`)**：
     `[u8 cnt, cnt × [str user_id, u32 session_token]]`
  3. **附帶分流旗標之閘道憑證 (`0x005D8A3F`)**：
     `[u8 cnt, cnt × [str user_id, u32 session_token], u8 redirect_reason]`
* **`C->S 31` (`0x005D8494`)**：房間/大廳內動態追加 2P 副帳號登入：`[u8 cnt, cnt × [key_str(0x11223344) id, key_str(0x44332211) pw]]`。
* **`C->S 32` (`0x0055FB0B`) & `C->S 33` (`0x00561394`)**：當伺服器下發 `S->C 31 / 32` 要求 PlaySafe 晶片卡 / OTP 動態密碼驗證時，`CEKeyDlg` 彈窗送回之驗證碼封包（若自架伺服器不下發 `S->C 31/32` 而是於認證成功後直接回 `S->C 4`，客戶端不會觸發此兩包）。

#### (2) 聊天與建房/進房系列 (`C->S 21, 75, 76, 79, 81, 99`)

* **`C->S 21` —— 聊天訊息 (`0x4B4F83` / `0x4DB16C` / `0x55AAF0` / `0x5E9F86`)**：
  * 備戰室 (`0x4DB16C`) / 對戰中 (`0x5E9F86`)：`[u16 bubble_or_color, u32 text_attr, str chat_msg]`
  * 大廳/聊天室 (`0x4B4F83`) / 交易室 (`0x55AAF0`)：`[u16 bubble_or_color, u32 text_attr, str chat_msg, u8 target_scope]`（`target_scope`: 全頻 / 隊伍頻）
* **`C->S 75` —— 建立對戰房間（4 組 UI 對話框發送簽章）**：
  * **`CLobbyStageNew` 標準建房對話框 (`0x004CC28E` / `0x004CD379`)**：
    ```text
    str room_title                            // 房間名稱 (CP950)
    str room_password                         // 房間密碼 (公開房為空字串 "")
    u8  game_mode                             // 遊戲模式 (0=一般/組隊, 1=復活, 2=寶藏, 3=怪物, 4=野戰...)
    u8  slot_count                            // 固定為 8 (或當前模式席位上限)
    slot_count × [u8 slot_open_state]         // 每格初始狀態 (0=開放, 12=封閉席位)
    u8  sub_rule_flag                         // 附加規則編號 (預設 0 或 14)
    u32 map_or_option_id                      // 初始指定地圖或模式參數 (預設 0)
    ```
  * **快速建房 (`0x004CB60D`)**：同上，但省略倒數第二欄 `u8 sub_rule_flag`，直接接 `u32 map_or_option_id`。
  * **舊版 `CLobbyStage` 建房 (`0x004CAC9F`)**：首欄先帶 `u8 is_private`：若 `is_private != 0` 為 `[u8 is_private, str title, str pw, u8 cnt, cnt×u8, u8 mode]`；若 `is_private == 0` 為 `[u8 0, str title, u8 cnt, cnt×u8]`。
  * *伺服器相容解析技巧*：檢查首個 `u16` 是否為合理房名字串長度（或判斷玩家所處大廳為新版 `CLobbyStageNew` 即固定走 `[str title, str pw, u8 mode, u8 cnt, cnt×u8, u8 sub, u32 opt]`）。
* **`C->S 76` —— 加入指定房號 (`0x004C4D93` / `0x004C7D37`)**：
  ```text
  u16 room_no                                 // 目標房號
  u32 room_uid                                // 目標房間 UID
  u8  has_password                            // 0 = 無密碼, 1 = 附帶密碼字串
  (若 has_password != 0): str password        // 僅 0x4C4D93 密碼進房路徑寫入此字串
  u8  local_player_cnt                        // 本機進房人數 (1 = 單人, 2 = 1P+2P)
  local_player_cnt × [u8 bomber_preference]   // 各本機玩家偏好角色編號
  ```
* **`C->S 79` —— 篩選/條件快速進房 (`0x004C070B`)**：
  `[str filter_str, u8 mode, u8 cnt, cnt × u8 slot_prefs, u8 option, u32 map_group_mask]`。
* **`C->S 81` (`0x004CCCE2`)**：`[u8 cnt, cnt × u8, u32 flag]`。
* **`C->S 99` (`0x004B24F6`)**：`[u8 local_slot, u16 item_cnt, item_cnt × [u32 item_uid, u32 item_id, u32 slot_flag]]`。

#### (3) 對戰核心封包：`C->S 107` 放水球與 **`C->S 113` 全部 16 組玩家子動作碼**

* **`C->S 107` —— 放置水球 (`PlaceBomb`, `0x004E8AEF`)**：
  ```text
  u8  slot_idx                                // 放置者席位 (0..7)
  u32 player_uid                              // 玩家 UID 驗證
  u8  tile_x                                  // 格子 X 座標 (0..14)
  u8  tile_y                                  // 格子 Y 座標 (0..12)
  u8  fire_power                              // 水柱威力格數 (1..10，伺服器須比對 BomberAttr 上限!)
  u8  bomb_flags                              // 水球屬性旗標 (一般為 0；bit 5 (0x20) 代表特殊定時/遙控水球)
  (若 (bomb_flags & 0x20) != 0):
    [u8 ext_a, u8 ext_b, u8 ext_c, u16 custom_fuse_ms]
  ```

* **`C->S 113` —— 對戰核心玩家動作多工封包（與 `S->C 144` 有共用子碼，但不可假設負載完全對稱）**：
  所有 `C->S 113` 封包的前 5 bytes 固定為：
  ```text
  u8  tag_byte = (sub_op << 4) | (slot_idx & 0x0F)   // 高 4 bits = 子動作碼 (0x0..0xF)，低 4 bits = 席位 (0..7)
  u16 pixel_x                                        // 觸發瞬間角色像素 X (0..599, 每格 40px)
  u16 pixel_y                                        // 觸發瞬間角色像素 Y (0..519, 每格 40px)
  ```
  以下是舊版工作推定，尚未完整逐分支驗證，且與伺服器及客戶端接收程式有衝突（例如 `0x5` 和 `0xF`）；不可作為固定 wire 結構。已檢視的分支與來源見 `server/OPCODE_CATALOG.md` 的子 opcode 索引：

  | `sub_op` (`tag >> 4`) | 發送函式 VA | 後續專屬欄位序列 | 觸發條件與對戰語義（伺服器校驗後以 `S->C 144` 同 `sub_op` 廣播全房） |
  | :---: | :--- | :--- | :--- |
  | **`0x0`** (`0`) | `0x44E498`, `0x508BE0`, `0x51D02B` | `u8 killer_slot, u8 cause, u8 drop_cnt, (drop_cnt > 0 ? u32 drop_seed : 無)` | **角色陣亡 (`PlayerDie`)**：水泡時間到自然破裂或遭敵方撞破死亡 |
  | **`0x1`** (`1`) | `0x4EDB76` | `u32 attacker_mask, u32 trap_duration_ms` | **受困水泡狀態更新 (`TrappedUpdate`)**：水泡中移動或時間修正 |
  | **`0x2`** (`2`) | `0x4EDB76`, `0x4F3D22` | `u32 bomb_owner_slot, u32 trap_duration_ms` | **角色被水柱擊中包進水泡 (`PlayerTrapped`)** |
  | **`0x3`** (`3`) | `0x4F3D22` | `u8 rescuer_slot, u8 rescue_type(0)` | **隊友碰觸救援脫困 (`PlayerSaved`)** |
  | **`0x4`** (`4`) | `0x4F3D22` | `u8 killer_slot` | **敵方碰觸水泡擊殺 (`BubblePoppedKill`)** |
  | **`0x7`** (`7`) | `0x449DEF` | *(無額外欄位，總長 5 bytes)* | **使用針 (`Needle`) 自救刺破水泡 (`SelfSaveNeedle`)** |
  | **`0x9`** (`9`) | `0x44B432` | `u8 tile_x, u8 tile_y, u8 throw_dist` | **手套投擲 / 拳擊水球 (`ThrowOrPunchBomb`)** |
  | **`0xB`** (`11`) | `0x4EDB76`, `0x4EDF1F` | *(無額外欄位，總長 5 bytes)* | **盾牌 (`Shield`) 抵擋水柱無敵觸發** |
  | **`0xC`** (`12`) | `0x44E8A1` | `u8 target_slot, u32 param` | **情侶/隊友特殊救援或狀態轉移**（若有語音另送 `C->S 22`） |
  | **`0xD`** (`13`) | `0x4EE839`, `0x4F3C7B` | `u8 tile_x, u8 tile_y` | **踩中場內陷阱 / 香蕉皮 / 膠水 (`StepTrap`)** |
  | **`0xE`** (`14`) | `0x449AAA` | `u8 dir_or_state, u8 flag(固定 1)` | **脫離特殊硬直 / 暈眩恢復 (`RecoverState`)** |
  | **`0xF`** (`15`) | `0x44EB32` | `u8 killer, u8 cause, u8 cnt, (cnt>0: u32 seed, (has_emo ? [u8 slot, str emo] : [u8 0xFF]))` | **特殊模式附帶遺言表情之陣亡事件 (`SpecialModeDie`)** |

#### (4) 對戰物理操作、地圖掉落、關卡結算與定時炸彈模式 (`C->S 114, 118, 121..123, 131..141, 146`)

* **`C->S 118` (`0x004EA340`..`0x004EA4E1`) —— `CGameStage` 水球子動作集 (`sub_op = 1..4`)**：
  * `sub_op == 1` (`0x4EA340` 一般放水球)：`[u8 slot_idx, u8(1), u8 row_y, u8 col_x, u8 power, u8 bomb_flags]` -> 伺服器廣播 `S->C 138`。
  * `sub_op == 2 / 4` (`0x4EA457` / `0x4EA3CD` 水球／地圖事件（分別為 2 / 4；具體語意待核對）)：`[u8 slot_idx, u8(2|4), u8 dst_x, u8 dst_y, u8 bomb_id]` -> 伺服器廣播 `S->C 139 [u8 ((action<<4)|slot_idx), u16 bomb_uid, u8 dst_x, u8 dst_y]` (`0x004EC6AE`)。
  * `sub_op == 3` (`0x4EA4E1` 定時/特殊引信水球)：`[u8 slot_idx, u8(3), u8 (power|0x20), u8 ext_a, u8 ext_b, u8 ext_c, u16 fuse_ms, u8 row_y, u8 col_x]` -> 伺服器廣播 `S->C 138`。
* **`C->S 121` (`0x0044B9A0`) —— 推動可移動方塊 (`BoxGray` 等 `TileInfo` `type==2 && pushFlag!=0`)**：
  `[u8 ((flag ? 0x40 : 0) | (dir & 0x03)), u8 src_row_y, u8 src_col_x]` -> 伺服器驗證目標格為 `0xFFFFFFFF` 空地後更新 `blockGrid`，並廣播 **`S->C 140` (`0x004EC806` -> `sub_4E7716`)：`[u8 slot_idx, u8 src_row_y, u8 src_col_x, u8 dst_row_y, u8 dst_col_x, u8 flag]`**（註：`S->C 140` 專屬於推箱位移，絕非地面道具生成！）。
* **`C->S 122` (`0x0044E430`) —— 對戰內表情氣泡**：`[u8 slot_idx, str emo_code]` -> 廣播 **`S->C 122` (`0x004BB3AE`)：`[u8 slot_idx, u32 uid, str emo_code]`**（大廳 `C->S 22` 同樣須廣播 `S->C 122`；注意 `S->C 22` `0x004BB98F` 為天梯頻道斷線警告 `"AlertLosingChannelConnection_Ladder"`！）。
* **`C->S 123` (`0x0044B730`) —— 踢水球滑行**：`[u8 row_y, u8 col_x, u8 ((slot_idx << 4) | (dir & 0x0F))]` -> 伺服器計算直線滑行終點並廣播 `S->C 139`。
* **`C->S 131` (`0x004F1525` / `0x004F17A1`)**：水柱消除可破壞方塊同步回報：`[u8 count, count × [u8 spawned_item_type, u8 col_x, u8 row_y]]`（客戶端已透過共用 `rngSeed` 本地決定性生成軟磚掉落物，伺服器僅清除 `blockGrid[row_y * width + col_x] = 0xFFFFFFFF` 並登記可拾取道具）。
* **`C->S 132` (`0x004F165D`)**：角色陣亡噴出已拾取道具：`[u8 item_cnt, u16 px, u16 py, u8 dead_slot_idx, u16 seed, item_cnt × [u8 dst_row_y, u8 dst_col_x]]` -> 伺服器針對每顆散落道具廣播 **`S->C 171` (`0x004EC561`)：`[u8 dead_slot_idx, u8 item_type_id, u8 src_row_y, u8 src_col_x, u8 dst_row_y, u8 dst_col_x]`**。
* **`C->S 141` (`0x00585895`) —— 拾取地面道具**：`[u8 slot_idx, u8 cell_idx(row_y * width + col_x), u8 item_type_id]` -> 伺服器套用角色能力上限（`BomberAttr`）並廣播 **`S->C 141` (`0x004ECAAA`)：`[u8 slot_idx, u8 cell_idx, u8 item_type_id]`**。
* **`C->S 114` (`0x0050EA21`)**：已檢視闖關元件在 150 分支且地圖物件上下文成立時回報 `[u16, u16, u16 count, count × [u8, u8]]`；欄位業務語意待確認。Server 卻把每筆讀成 `[u32, u32]`，可能忽略資料或將多筆拼成一筆；短於 6 bytes 的負載現在忽略、不再觸發結算；其餘分支的階段、模式、權限及相容性仍待審核。另 C→S 153 現在忽略不足 3 bytes 的負載，但完整負載仍可在未充分驗證權限或對局狀態時觸發結算。
* **`C->S 146` (`CTimebombComponent` 定時炸彈模式 6 種 `sub_op`)**：
  * `sub_op == 1` (`0x50BBF1`)：`[u8(1)]`（剩餘 > 20 秒同步提示）
  * `sub_op == 2` (`0x50BA30`)：`[u8(2)]`（剩餘 > 3 秒急促倒數提示）
  * `sub_op == 3` (`0x50977F`)：`[u8(3), u8 target_slot]`（碰撞傳遞定時炸彈予其他玩家）
  * `sub_op == 4` (`0x50AA67` / `0x50B7D0`)：`[u8(4)]`（定時炸彈持有者引爆結算請求）
  * `sub_op == 5` (`0x50B6D7`)：`[u8(5), u32 *(this + 5)]`；伺服器視為新持有者席位，舊版規格稱剩餘毫秒，語意仍待確認。
  * `sub_op == 6` (`0x509822`)：`[u8(6), str event_tag]`（定時炸彈特效事件字串）

#### (5) 商城隧道、公會批次編輯與自由市場拍賣系列 (`C->S 38, 275, 288, 316..338`)

* **台灣版遊戲內商城隧道完整封裝流程 (`C->S 316 -> S->C 0 -> C->S 318[C->S 38, 269..315] -> C->S 317`)**：
  1. 玩家點擊商城按鈕：客戶端確認 `perm(16) == 1` 後，於主 TCP 送出 **`C->S 316`** `[u8 current_stage_id]`。
  2. 伺服器於主 TCP 回傳常規 Degree 3 **`S->C 0`**：`[u16 22, u16 22, u32 0, str "", u8 11]`（尾端 `11` 為魔術確認碼）。
  3. 客戶端建立虛擬 Shop Session（內部獨立維護一套 Shop `CSendPacket` 編碼器），每當發送標註為 `SEND_SHOP` 的封包（首包必為 **`C->S 38`** `[u8 mode, u8 acct_cnt, acct_cnt × [str user_id, u32 uid_hint], u8 stage_id, u32 client_crc]`；已檢視唯一建包點 `sub_529D8E` 的每帳號 u32 來自玩家表位置 95，即 S→C 4 寫入的公開 UID，**不是** session key——舊稱 `session_token` 為誤植），`sub_5AA68F` 將該內層封包序列化後包入主連線 **`C->S 318`**：
     ```text
     u16 opcode = 318
     u32 inner_shop_packet_byte_len
     raw(inner_shop_packet_byte_len)             // 內層完整 Shop 封包位元組
     ```
     相對地，伺服器回傳任何商城封包（如 `S->C 194, 200, 201, 238, 255`）時，亦包入主連線 **`S->C 263` (`0x0107`)**：`[u32 inner_len, raw(inner_len)]`！
  5. **伺服器入場限制（fail-closed）**：`C->S 38` 的字串與 u32 一律不作身分證據。任何 TCP 角色（登入閘道、頻道、獨立商城埠）送來的 `C->S 38` 都只在該連線已有 `C->S 6` 附加的帳號時才入場；無帳號時直接忽略，不再依 nickname／loginId 附加任意帳號。此前的名稱附加可繞過 C→S 6 與 `BNB_STRICT_CHANNEL_HANDOFF` 取得任意帳號資產。獨立 `:3850` 商城埠沒有可驗證的交接流程，因此無法入場（直連入場停用）；遊戲內 C→S 316/318 直通隧道為唯一支援路徑。見 `server/tests/shop-handoff-security.test.ts`。
  4. 玩家離開商城時送出 **`C->S 317`** `[u8 reason]` 關閉隧道。
* **`C->S 275` (`0x0048ED44`)**：`[u8 perm_cnt, perm_cnt × u8 grade_perm_mask, u8 title_cnt, title_cnt × [u32 grade_idx, str grade_name]]`。
* **`C->S 288` (`0x0053809C`, `SEND_SHOP`)**：商城購物車多筆結帳 `[u32 pay_currency_mode, u32 item_cnt, item_cnt × [u32 shop_item_id, u32 price_tier_idx, u32 quantity]]`（送出後緊接著於主連線送出 `C->S 337` `[str, str]` 記錄交易稽核）。
* **`C->S 321..330`（`CUserMarketStage` 自由市場拍賣系統全系列）**：
  * `C->S 321` (`0x5723F6`)：查詢市場分頁 `[u8 category_tab, u8 sub_tab]` -> 回應 `S->C 272 / 277`
  * `C->S 324` (`0x5722B3`)：切換市場視圖模式 `[u8 mode]`
  * `C->S 325` (`0x570B4D`)：我的上架/競標分頁查詢 `[u8 filter_a, u8 filter_b, u16 page_no, u8 tab]` -> 回應 `S->C 278`
  * `C->S 326` (`0x5753E3`)：購買自由市場商品 `[u32 listing_uid, u32 expected_lucci_or_cash]` -> 回應 `S->C 279`
  * `C->S 327` (`0x56EE29`)：下架自身商品 `[u32 listing_uid]` -> 回應 `S->C 280`
  * `C->S 328` (`0x56EF5B`)：搜尋關鍵字 `[str item_keyword, u16 page_no, u8 sort_order]` -> 回應 `S->C 277`
  * `C->S 329` (`0x573F64`)：上架背包道具定價 `[u8 tab, u32 sell_price]`（配合前置選擇之 `item_uid`） -> 回應 `S->C 275`
  * `C->S 330` (`0x577C7E`)：領取售出款項 `[u32 trade_uid]` -> 回應 `S->C 282`

---

## 第七章：完整 S->C 伺服器封包目錄（242 項）

### 7.1 全部 242 項 `S->C` 伺服器封包快速索引總表

> **欄位標記說明**：本表整理先前的客戶端接收路由與欄位分析，可能存在遺漏或與程式清單不一致；不能僅憑此表認定協定相容性。欄位不含首欄 `u16 opcode`，各來源分歧見 [opcode 索引](server/OPCODE_CATALOG.md)。

| S->C Opcode | 負責路由之 Stage / 子系統元件 | 處理函式 VA 與遞迴讀取欄位序列（不含首欄 `u16 opcode`） |
| :--- | :--- | :--- |
| `0` (`0x0000`) | `ShopTunnel(vt+180), CStage:VSLOT+180(0x4B9CE2)` | `0x52A23C:[u16 u16 u32 str u8(==11)] \| 0x4B9CE2:[sub_52A23C[u16 u16 u32 str u8]]` |
| `1` (`0x0001`) | `SyncInit(0x5A1E40)` | `0x5D7E8E:[u8 SmartStream u8 SmartStream u8 SmartStream]` |
| `2` (`0x0002`) | `SyncInit(0x5A1E40)` | `0x5D00B9:[u8 SmartStream]` |
| `4` (`0x0004`) | `CLoginStageChina:0x563721 ; CLoginStage:0x567400 ; CWebLoginProc:0x5B2878` | `0x563721:[u8 u8 u8 LOOP{ u8 u16 u16 LOOP{ u8 u8 u8 u16 str u8 u32 u32 str str str u8 u32 str u32 u8 ...] \| 0x567400:[u8 u8 u8 LOOP{ u8 u16 u16 u8 u8 sub_566E08[u16 u8 LOOP{ u32 u32 u32 u32 str u8 u32 str u32 u8 u16 u8 u8 u8 u32 u16 u8 u8 u8 u8 u16 u8 u8]] \| 0x5B2878:[u8 LOOP{ u8 u8 sub_5B21B5[u16 u8 LOOP{ u32 u32 u32 u32 str u8 u32 str u32 u8 u16 u8 u8 u8 u32 u16 u8 u8 u8 u8 u16 u8 u8]]` |
| `5` (`0x0005`) | `CLoginStageChina:0x5628E2 ; CLoginStage:0x566975` | `0x5628E2:[u8 u8] \| 0x566975:[u8 u8]` |
| `6` (`0x0006`) | `CLoginStageChina:0x562B2C ; CLoginStage:0x5690F0` | `0x562B2C:[u8] \| 0x5690F0:[sub_566BF2[u8] u8]` |
| `7` (`0x0007`) | `CChattingStage:0x4B3BF9 ; CSessionStage:0x4B7B3E ; CLobbyStage:0x4C55BA ; CExchangeStage:0x4B7B3E ; CSelectServerStage:0x56C0C8` | `0x4B3BF9:[u8 u8 u32 u32 u16] \| 0x4B7B3E:[u8 u8 u32 u32 u16] \| 0x4C55BA:[u8 u8 u32 u32 u16 LOOP{] \| 0x4B7B3E:[u8 u8 u32 u32 u16] \| 0x56C0C8:[u8 SWITCH{ u8 u32 u32 u16]` |
| `9` (`0x0009`) | `CStage:0x4B8D42` | `0x4B8D42:[u32]` |
| `10` (`0x000A`) | `CStage:0x5D42CF ; CWebLoginProc:0x5D42CF` | `0x5D42CF:[sub_5D3E91[u8 SmartStream] LOOP{] \| 0x5D42CF:[sub_5D3E91[u8 SmartStream] LOOP{]` |
| `11` (`0x000B`) | `CLoginStageChina:0x56442A ; CLoginStage:0x567B0F ; CWebLoginProc:0x5B2978` | `0x56442A:[str u16 u16 u16 u8 str str u16 u16 LOOP{ u8 u8 str u16] \| 0x567B0F:[str u16 u16 u16 u8 str str u16 u16 LOOP{ u8 u8 str u16] \| 0x5B2978:[str u16 u16 u16 u8 str str u16 u16 LOOP{ u8 u8 str u16]` |
| `12` (`0x000C`) | `CStage:0x5D4139 ; CLoginStageChina:0x5623C3 ; CLoginStage:0x565E9A ; CSelectServerStage:0x56AB92 ; CWebLoginProc:0x5B2576` | `0x5D4139:[u16 u16 LOOP{] \| 0x5623C3:[u16 u16 LOOP{] \| 0x565E9A:[u16 u16 LOOP{] \| 0x56AB92:[u16 LOOP{ u16] \| 0x5B2576:[u16 u16 LOOP{]` |
| `13` (`0x000D`) | `CStage:VSLOT+192(0x4B96B1)` | `0x4B96B1:[u8]` |
| `14` (`0x000E`) | `CStage:VSLOT+200()` | `` |
| `15` (`0x000F`) | `CLobbyStage:0x4C5DE7 ; CSelectServerStage:0x56C786` | `0x4C5DE7:[] \| 0x56C786:[]` |
| `16` (`0x0010`) | `CStage:0x4BB82A` | `0x4BB82A:[u8 u8 u32 u32 u32 u32 u32 str u8 sub_5B988A[SmartStream] sub_5935DC[u32 LOOP{ u8 u32 str]]` |
| `17` (`0x0011`) | `CStage:0x4B96E5` | `0x4B96E5:[]` |
| `18` (`0x0012`) | `CStage:INLINE@0x4BDBF5` | `0x4BDBF5:[u32 client_time_ms u32 server_time_ms]` (回應 5 秒心跳 `C->S 14`) |
| `19` (`0x0013`) | `CStage:VSLOT+220(0x4BA3BA)` | `0x4BA3BA:[sub_5ED779[u8 LOOP{ u16 u8 u32 u8 u8 u32 u32 u8 u32 u8 u16 u8 u8 str u8 u8]]` |
| `20` (`0x0014`) | `CStage:0x4B9D2B` | `0x4B9D2B:[u8 LOOP{ u32 u16]` |
| `21` (`0x0015`) | `CChatStage:0x4B070C ; CSessionStage:0x4B719E ; CGameStage:0x4F4D49 ; CExchangeStage:0x4B719E` | `0x4B070C:[str str u8 LOOP{ LOOP{] \| 0x4B719E:[] \| 0x4F4D49:[str u8 LOOP{] \| 0x4B719E:[]` |
| `22` (`0x0016`) | `CStage:VSLOT+212(0x4BB98F)` | `0x4BB98F:[u8 u32 str]` |
| `23` (`0x0017`) | `CChatStage:0x4A8727 ; CGameStage:0x4F4F4B` | `0x4A8727:[str LOOP{] \| 0x4F4F4B:[str LOOP{]` |
| `24` (`0x0018`) | `CChatStage:0x4AE106` | `0x4AE106:[u8 str]` |
| `25` (`0x0019`) | `CLobbyStage:0x4C7D37` | `0x4C7D37:[u16 u32 str u8 str u8 LOOP{]` |
| `26` (`0x001A`) | `CChatStage:0x4AC937` | `0x4AC937:[str u8]` |
| `27` (`0x001B`) | `CChatStage:0x4AC9BE` | `0x4AC9BE:[u8 str]` |
| `28` (`0x001C`) | `CChatStage:0x4AA81D` | `0x4AA81D:[str]` |
| `29` (`0x001D`) | `CLobbyStage:0x4C5EB3` | `0x4C5EB3:[str str u16 LOOP{ u16]` |
| `31` (`0x001F`) | `CChatStage:0x4AE20E` | `0x4AE20E:[u16 LOOP{ str]` |
| `32` (`0x0020`) | `CStage:VSLOT+224(0x4BBAE1) ; CLobbyStage:VSLOT+224(0x4C5CD4)` | `0x4BBAE1:[u8 str] \| 0x4C5CD4:[u8 u16 sub_4BBAE1[u8 str]]` |
| `33` (`0x0021`) | `CStage:VSLOT+216(0x4B8D5F)` | `0x4B8D5F:[u32 u16 u32 raw(Size)]` |
| `34` (`0x0022`) | `CExchangeStage:0x55B6DB ; CGlobalSub_46C2AD:0x46BBB1` | `0x55B6DB:[u8] \| 0x46BBB1:[SWITCH{ u8]` |
| `40` (`0x0028`) | `CLoginStageChina:0x5643A0` | `0x5643A0:[SmartStream]` |
| `41` (`0x0029`) | `CLoginSub_5616A5:0x55FB0B` | `0x55FB0B:[u8 u8 u32 LOOP{ LOOP{]` |
| `42` (`0x002A`) | `CLoginSub_5616A5:0x561394` | `0x561394:[u8 u16 u8 LOOP{ LOOP{ LOOP{]` |
| `43` (`0x002B`) | `CLoginSub_5616A5:0x561689` | `0x561689:[u8]` |
| `44` (`0x002C`) | `CLoginStageChina:0x562D42` | `0x562D42:[u8 u8]` |
| `45` (`0x002D`) | `CLoginStageChina:0x562F8E` | `0x562F8E:[u8]` |
| `46` (`0x002E`) | `CLoginStageChina:0x563359` | `0x563359:[u8 str str str]` |
| `48` (`0x0030`) | `CChattingStage:VSLOT+228(0x4B1331) ; CSessionStage:VSLOT+228(0x4B71A3) ; CLobbyStage:VSLOT+228(0x4C1314) ; CPrepareStage:VSLOT+228(0x4D1878)` | `0x4B1331:[] \| 0x4B71A3:[] \| 0x4C1314:[] \| 0x4D1878:[]` |
| `49` (`0x0031`) | `CChatStage:0x4ABB7B` | `0x4ABB7B:[str]` |
| `50` (`0x0032`) | `CStage:0x4A27CB` | `0x4A27CB:[u32 LOOP{ u8 LOOP{]` |
| `52` (`0x0034`) | `CSelectServerStage:0x4B9D05` | `0x4B9D05:[u32 u32]` |
| `53` (`0x0035`) | `SyncInit(0x5A1E40)` | `0x5C8BE3:[u8 SmartStream]` |
| `57` (`0x0039`) | `CChatStage:0x4A9D9E` | `0x4A9D9E:[u32 u32 u32 u32 u32 u32 u32 u32 u32 u32 u32 u32 u32 u32]` |
| `58` (`0x003A`) | `CChatStage:0x4A8537` | `0x4A8537:[u32 u32 str str]` |
| `59` (`0x003B`) | `CLoginStage:0x565F02` | `0x565F02:[u8 str]` |
| `60` (`0x003C`) | `CStage:0x5D9F0B` | `0x5D9F0B:[sub_5C578E[u32 LOOP{ u32 str]]` |
| `61` (`0x003D`) | `CLoginStage:0x567CCD` | `0x567CCD:[u8 str str]` |
| `62` (`0x003E`) | `CLoginSub_4944F3:0x494079` | `0x494079:[u8]` |
| `63` (`0x003F`) | `CStage:0x4B9654 ; CWebLoginProc:0x598BEC` | `0x4B9654:[sub_598BEC[u16 LOOP{ UserItem]] \| 0x598BEC:[u16 LOOP{ UserItem]` |
| `65` (`0x0041`) | `CStage:0x4B976C` | `0x4B976C:[]` |
| `66` (`0x0042`) | `CStage:0x4A51B5` | `0x4A51B5:[u16 u8 LOOP{ sub_4A4FBD[str u8 u8 u32 u16 u32 u32 u32 u32 u8 u16 u16 u16 u16] LOOP{]` |
| `67` (`0x0043`) | `CLobbyStage:0x4C192A` | `0x4C192A:[]` |
| `69` (`0x0045`) | `CStage:0x4A5114` | `0x4A5114:[u16 u8 LOOP{ sub_4A4FBD[str u8 u8 u32 u16 u32 u32 u32 u32 u8 u16 u16 u16 u16] LOOP{]` |
| `70` (`0x0046`) | `CPacketFactory_92E710:PUserInfoResult` | `0x4BA068:[]` |
| `71` (`0x0047`) | `CChatStage:0x4ACB63 ; CShopSub_54055D:0x5403BB ; CShopSub_54D634:0x54D47F` | `0x4ACB63:[u8 str u8 u32 str u16 str SWITCH{] \| 0x5403BB:[u8 str u8 u32 str u16 str] \| 0x54D47F:[u8 str u8 u32 str u16 str]` |
| `73` (`0x0049`) | `CChatStage:VSLOT+320(0x4AF840)` | `0x4AF840:[u8 SWITCH{ str u8 str str u16 u32 str str str str]` |
| `75` (`0x004B`) | `CStage:0x4B94A6` | `0x4B94A6:[]` |
| `76` (`0x004C`) | `CStage:0x4B945F` | `0x4B945F:[u32]` |
| `77` (`0x004D`) | `CChatStage:0x4A9245` | `0x4A9245:[u8 str LOOP{ LOOP{ LOOP{]` |
| `78` (`0x004E`) | `CStage:0x4B990D` | `0x4B990D:[sub_5935DC[u32 LOOP{ u8 u32 str]]` |
| `79` (`0x004F`) | `CLobbyStage:0x4C3F09` | `0x4C3F09:[SWITCH{ u8]` |
| `80` (`0x0050`) | `CLobbyStage:0x4C77C2` | `0x4C77C2:[u8 SWITCH{ sub_4C455D[u16 u8]]` |
| `81` (`0x0051`) | `CLobbyStage:0x4C4635` | `0x4C4635:[u8 u16 u32 u8]` |
| `82` (`0x0052`) | `CLobbyStage:VSLOT+340(0x4BF7E1,0x4C1E57)` | `0x4BF7E1:[u16 sub_4C1B1B[u32 str u8 u8 u8 u16 u8 u8 u8 u32 u8] sub_4BF37C[u32 LOOP{ u32 LOOP{ u32]] \| 0x4C1E57:[u16 sub_4C1B1B[u32 str u8 u8 u8 u16 u8 u8 u8 u32 u8]]` |
| `83` (`0x0053`) | `CLobbyStage:0x4C3DEB` | `0x4C3DEB:[u8]` |
| `84` (`0x0054`) | `CLobbyStage:VSLOT+344(0x4BF831,0x4C1E90)` | `0x4BF831:[u16 sub_4C1C0A[u32 str u8 u8 u8 u8 u8 u32 u8]] \| 0x4C1E90:[u16 sub_4C1C0A[u32 str u8 u8 u8 u8 u8 u32 u8]]` |
| `85` (`0x0055`) | `CLobbyStage:VSLOT+348(0x4BF881,0x4C3ED0)` | `0x4BF881:[u16 sub_4C32E4[u32 u8 u8 u16 u32 u8 u8 u8 str u8 str u8 u8 u8]] \| 0x4C3ED0:[u16 sub_4C32E4[u32 u8 u8 u16 u32 u8 u8 u8 str u8 str u8 u8 u8]]` |
| `86` (`0x0056`) | `CLobbyStage:0x4C2722` | `0x4C2722:[u16 sub_4C20E9[u32]]` |
| `87` (`0x0057`) | `CPrepareStageGuild:0x4CF9D8` | `0x4CF9D8:[u32 u32 u32 u32 LOOP{]` |
| `88` (`0x0058`) | `CLobbyStage:0x4C4B28` | `0x4C4B28:[u8]` |
| `89` (`0x0059`) | `CStage:0x4B992F` | `0x4B992F:[u8 u32]` |
| `93` (`0x005D`) | `CPrepareStage:0x4DA6E0` | `0x4DA6E0:[sub_4D6A35[str str] sub_4D6BC2[str str u8 u8]]` |
| `99` (`0x0063`) | `CStage:0x4B9D81 ; CShopStageNew:0x536E2E ; CUserMarketStage:0x57271B` | `0x4B9D81:[u16] \| 0x536E2E:[u16] \| 0x57271B:[u16]` |
| `102` (`0x0066`) | `CChattingStage:VSLOT+328(0x4B89E4) ; CSessionStage:VSLOT+328(0x4B71EE,0x4B89E4) ; CExchangeStage:VSLOT+328(0x4B89E4)` | `0x4B89E4:[] \| 0x4B71EE:[] \| 0x4B89E4:[] \| 0x4B89E4:[]` |
| `103` (`0x0067`) | `CChattingStage:VSLOT+336(0x4B2CD1) ; CSessionStage:VSLOT+336(0x4B789B) ; CShopStageNew:0x53660B ; CExchangeStage:VSLOT+336(0x55948F)` | `0x4B2CD1:[u8 u32 u8] \| 0x4B789B:[u8 u32 u8] \| 0x53660B:[u8 u32 LOOP{] \| 0x55948F:[u8 u32 u8]` |
| `104` (`0x0068`) | `CChattingStage:VSLOT+352(0x4B45B9) ; CPrepareStagePractice:VSLOT+352(0x4D0980) ; CPrepareStage:VSLOT+352(0x4D9D08) ; CGameStage:0x4EAA5E ; CExchangeStage:VSLOT+352(0x5587CA)` | `0x4B45B9:[u8 raw(3u)] \| 0x4D0980:[u8 raw(3u) u8 u16] \| 0x4D9D08:[u8 raw(3u) u8] \| 0x4EAA5E:[u8 raw(3u)] \| 0x5587CA:[u8 raw(3u)]` |
| `105` (`0x0069`) | `CChattingStage:0x4B2138 ; CPrepareStage:0x4D4434 ; CExchangeStage:0x4B858E` | `0x4B2138:[u8] \| 0x4D4434:[u8 u8 u8] \| 0x4B858E:[u8]` |
| `106` (`0x006A`) | `CChattingStage:VSLOT+340(0x4B21E6) ; CPrepareStagePractice:VSLOT+340(0x4D089D) ; CPrepareStage:VSLOT+340(0x4D35DA) ; CExchangeStage:VSLOT+340(0x557D5E)` | `0x4B21E6:[u8 u8] \| 0x4D089D:[u8 u8 u8 LOOP{] \| 0x4D35DA:[u8 u8 u8 LOOP{] \| 0x557D5E:[u8 u8 LOOP{]` |
| `107` (`0x006B`) | `CChattingStage:0x4B22AE ; CPrepareStagePractice:VSLOT+356(0x4D0B76) ; CPrepareStage:VSLOT+356(0x4D2888)` | 聊天／一般準備讀 `u8`；練習準備讀 `u8`，低半位等於 0 時再讀 `u16`。Server 的 C→S 90 單 byte 輸出若到練習接收路徑可能不足，待驗證可達性。 |
| `108` (`0x006C`) | `CPrepareStagePractice:0x4D05C1` | `0x4D05C1:[u8 u16]` |
| `109` (`0x006D`) | `CChattingStage:0x4B20F6 ; CPrepareStage:0x4D27E4` | `0x4B20F6:[u16] \| 0x4D27E4:[u16 u32]` |
| `110` (`0x006E`) | `CChattingStage:0x4B3310 ; CPrepareStage:0x4D54B1` | `0x4B3310:[u32 str] \| 0x4D54B1:[u32 str]` |
| `111` (`0x006F`) | `CChattingStage:0x4B5F62 ; CPrepareStage:0x4DCA51` | `0x4B5F62:[u8 str str str LOOP{] \| 0x4DCA51:[u8 str str str LOOP{]` |
| `112` (`0x0070`) | `CPrepareStage:0x4D9F26` | `0x4D9F26:[u8]` |
| `113` (`0x0071`) | `CPrepareStage:0x4D9F8A` | `0x4D9F8A:[LOOP{ u8 raw(3u) u32 sub_4A42E8[str u8 u8 u32 u16 u32 u32 u32 u32 u8 u16 u16 u16 u16] raw(3u) u8 str u32 LOOP{ u32 u16 str u32 u32 u8 u8 u8 LOOP{ u8 u8 u8 u8 u8 ...]` |
| `114` (`0x0072`) | `CChattingStage:0x4B3509 ; CPrepareStage:0x4D56AA ; CExchangeStage:0x559947` | `0x4B3509:[str] \| 0x4D56AA:[str] \| 0x559947:[str]` |
| `115` (`0x0073`) | `CChattingStage:0x4B17D9 ; CPrepareStage:0x4D2190 ; CGameStage:0x4EA184 ; CExchangeStage:0x557A68` | `0x4B17D9:[u8 u8 u8 u8 u16] \| 0x4D2190:[u8 u8 u8 u8 u16 u8] \| 0x4EA184:[u8 u8 u8 u8 u16 u8] \| 0x557A68:[u8 u8 u8 u8 u16]` |
| `116` (`0x0074`) | `CChattingStage:0x4B359C ; CPrepareStage:0x4D573D ; CShopStageNew:0x538951 ; CExchangeStage:0x5599DA` | `0x4B359C:[u8 u16 u16] \| 0x4D573D:[u8 u16 u16] \| 0x538951:[u8] \| 0x5599DA:[u8 u16 u16]` |
| `117` (`0x0075`) | `CChattingStage:0x4B3B1F ; CPrepareStage:0x4D620D` | `0x4B3B1F:[] \| 0x4D620D:[]` |
| `118` (`0x0076`) | `CPrepareStage:0x4D62E7` | `0x4D62E7:[]` |
| `119` (`0x0077`) | `CPrepareStage:0x4D639F` | `0x4D639F:[]` |
| `120` (`0x0078`) | `CChatStage:0x4AA868` | `0x4AA868:[SWITCH{ u8 str u16 u16 u8 u16 u16 u8 u16 u8 u16 u8 str u16 u16]` |
| `121` (`0x0079`) | `CChattingStage:0x4B4780` | `0x4B4780:[u8 sub_4B4722[u16 LOOP{ u32 u32 u32] SWITCH{ SWITCH{ LOOP{]` |
| `122` (`0x007A`) | `CStage:0x4BB3AE` | `0x4BB3AE:[u8 u32 str]` |
| `123` (`0x007B`) | `CStage:0x4B956B` | `0x4B956B:[u8 u8 u8 LOOP{]` |
| `124` (`0x007C`) | `CPrepareStage:0x4D645F` | `0x4D645F:[u8]` |
| `125` (`0x007D`) | `CGameStage:INLINE@0x4F672F` | `` |
| `126` (`0x007E`) | `CExchangeStage:0x55C14B` | `0x55C14B:[u8 sub_559DCC[u8 SWITCH{ str str str str str sub_55D805[u32 u8 LOOP{] LOOP{ str u32 u32]]` |
| `127` (`0x007F`) | `CExchangeStage:0x559DCC` | `0x559DCC:[u8 SWITCH{ str str str str str sub_55D805[u32 u8 LOOP{] LOOP{ str u32 u32]` |
| `128` (`0x0080`) | `CExchangeStage:0x5578FF` | `0x5578FF:[u8 sub_55D805[u32 u8 LOOP{]]` |
| `129` (`0x0081`) | `CExchangeStage:0x55AA90` | `0x55AA90:[LOOP{]` |
| `130` (`0x0082`) | `CExchangeStage:0x55B611` | `0x55B611:[u8]` |
| `133` (`0x0085`) | `CSessionStage:0x4B722D` | `0x4B722D:[LOOP{ u8 u8]` |
| `134` (`0x0086`) | `CSessionStage:INLINE@0x4B7DF2` | `` |
| `135` (`0x0087`) | `CGameStage:0x4F2065` | `0x4F2065:[u32 u32 u32 u32 u32 u8 LOOP{ LOOP{ LOOP{ LOOP{ LOOP{ u32 u16 u8 LOOP{ u8 u32 u16 LOOP{ LOOP{]` |
| `136` (`0x0088`) | `CGameStage:0x4EA206` | `0x4EA206:[u8]` |
| `137` (`0x0089`) | `CGameStage:0x4EC8CB` | `[u8 count, count × (u16 id, u8 status, 若 status=0 再讀 u32)]`；1 不讀 u32，其他值未見 0/1 專屬處理 |
| `138` (`0x008A`) | `CGameStage:0x4EC331` | `0x4EC331:[u8 u32 u32 u32 u8 u8 u8 u8 u8 u8 u8 u16 u16 u8 u8 u8]` |
| `139` (`0x008B`) | `CGameStage:0x4EC6AE` | `0x4EC6AE:[u8 u16 u8 u8]` |
| `140` (`0x008C`) | `CGameStage` | `0x4EC806:[u8 u8 u8 u8 u8 u8]` |
| `141` (`0x008D`) | `CGameStage` | `0x4ECAAA:[u8 u8 u8]` |
| `142` (`0x008E`) | `CGameStage` | `0x4EB01C:[u8 u8 u8]` |
| `144` (`0x0090`) | `CPracticeComponent:0x506182, CGameStage` | `0x506182:[u8 u16 u16 u8 u8 LOOP{ u8 u8 u8] \| 0x4F267E:[u8 u16 u16 SWITCH{ u8 u8 u8 u8 LOOP{ u8 u8 LOOP{ u8 u8 u8 u8 LOOP{ u8 u16 u16 u8 u8 u8 u8 ...]` |
| `145` (`0x0091`) | `CGameStage` | `0x4EA9CC:[u8 u16 u16 u8 u16]` |
| `146` (`0x0092`) | `CPracticeComponent:0x505E8C, CGameStage` | `0x505E8C:[u8 u8 u8] \| 0x4EEB75:[u8 u8 u8 LOOP{]` |
| `148` (`0x0094`) | `CGameStage:VSLOT+344` | `0x4F2F8B:[u8 u8 u8 LOOP{ LOOP{ u8 u8 u8 u8 u8 u8 u16 u32 u8 u8 u8 u8 u32 u8 u32 u16 u16 u16 u8 ...]` |
| `149` (`0x0095`) | `CGameStage` | `0x4EB0BB` 讀 u16 元件 ID，對匹配元件呼叫虛擬解析；type 4 與 14 後續欄位不同，且依物件而變。 |
| `150` (`0x0096`) | `CStageClearComponent:0x50F105 -> 0x50EA21` | 所檢視闖關分派收到 150 時呼叫 0x50EA21；後者不讀額外請求欄位，條件成立時回 C→S 114。 |
| `151` (`0x0097`) | `CGameStage` | `0x4F24A6:[u16 u16 u8 u8 u16 LOOP{ LOOP{ u8 u8 u8 LOOP{]` |
| `152` (`0x0098`) | `CSurvivalComponent:0x507072` | `0x507072:[u8 u8 u8 u8 u8]` |
| `153` (`0x0099`) | `CGameStage:0x4F2D1A` | `0x4F2D1A:[u8 u8 LOOP{ LOOP{ LOOP{ u8 raw(3u) u32 sub_4A42E8[str u8 u8 u32 u16 u32 u32 u32 u32 u8 u16 u16 u16 u16] raw(3u) u8 str u32 LOOP{]` |
| `154` (`0x009A`) | `CGameStage` | `0x4ECD11:[u8 u8 u8]` |
| `155` (`0x009B`) | `CRabbitCatchComponent:INLINE@0x523C6A` | `` |
| `156` (`0x009C`) | `CGameStage` | `0x4ECDDB:[u8 u8 LOOP{ u8 u8]` |
| `157` (`0x009D`) | `CGameStage` | `0x4ECEF0:[u8]` |
| `158` (`0x009E`) | `CGameStage` | `0x4F13F5:[u8 LOOP{]` |
| `159` (`0x009F`) | `CSurvivalComponent:0x50676D` | `0x50676D:[u8 u8 u32]` |
| `160` (`0x00A0`) | `CStageClearComponent:0x50EFA6` | `0x50EFA6:[u8 u8 u32]` |
| `161` (`0x00A1`) | `CStageClearComponent:0x50EDF7` | `0x50EDF7:[u8 u8 u16 u16 u32]` |
| `164` (`0x00A4`) | `CGameStage` | `0x4EE5E6:[u8 u8 u8 LOOP{ LOOP{]` |
| `165` (`0x00A5`) | `CPrepareStage:0x4D2C53, CGameStage` | `0x4D2C53:[u8 u16 u16 LOOP{] \| 0x4EAC12:[u8 u16 u16]` |
| `166` (`0x00A6`) | `CGameStage` | `0x4F59E4:[u8 u32 u16 LOOP{ u8 u16 LOOP{ sub_4F574C[u8]]` |
| `167` (`0x00A7`) | `CGameStage` | `0x4EE4DF:[u32 LOOP{ u8 u8 LOOP{]` |
| `168` (`0x00A8`) | `CGameStage` | `0x4F4461:[u32 u32 u32 LOOP{ LOOP{ u8 LOOP{]` |
| `169` (`0x00A9`) | `CGameStage` | `0x4F65C3:[u8 u32 u8 u8 u8 u8 u8 LOOP{ LOOP{]` |
| `170` (`0x00AA`) | `CGameStage` | `0x4EAA9C:[u8 u8 u32 u32 u8 u8]` |
| `171` (`0x00AB`) | `CPracticeComponent:0x5060C4, CGameStage` | `0x5060C4:[u8 u8 u8 u8 u8 u8] \| 0x4EC561:[u8 u8 u8 u8 u8 u8]` |
| `173` (`0x00AD`) | `CGameStage` | `0x4EE764:[u32 u32 u8 u8 LOOP{ u8 u8 LOOP{]` |
| `174` (`0x00AE`) | `CGameStage` | `0x4EA592:[u16]` |
| `175` (`0x00AF`) | `CNetSyncMan:INLINE@0x57B430` | `` |
| `176` (`0x00B0`) | `CNetSyncMan:INLINE@0x57B430` | `` |
| `177` (`0x00B1`) | `CNetSyncMan:INLINE@0x57B430` | `` |
| `178` (`0x00B2`) | `CBulaComponent:0x4F88AD` | `0x4F88AD:[u8 LOOP{ u8 u8 u8]` |
| `179` (`0x00B3`) | `CBulaComponent:0x4F93D6` | `0x4F93D6:[u8 u8 LOOP{ u8 u8 u8 u8 LOOP{ u8 u8 u8 u8]` |
| `180` (`0x00B4`) | `CGameStage` | `0x4EAC86:[u8 u8 u8 u8]` |
| `181` (`0x00B5`) | `CPracticeComponent:0x50602D, CGameStage` | `0x50602D:[u8 u8 u8 u8] \| 0x4EEC85:[u8 u8 u8 u8 LOOP{]` |
| `182` (`0x00B6`) | `CGameStage` | `0x4EA141:[]` |
| `183` (`0x00B7`) | `CPacketFactory_92E710:PTimebombServer` | `0x509986:[]` |
| `184` (`0x00B8`) | `CChattingStage:0x4B2BF3 ; CPrepareStage:0x4D6E1B, CGameStage` | `0x4B2BF3:[u8] \| 0x4D6E1B:[u8] \| 0x4F1D1B:[u8]` |
| `185` (`0x00B9`) | `CStage:VSLOT+296(0x4BC508) ; CChattingStage:VSLOT+296(0x4B4041)` | `0x4BC508:[u16 u8] \| 0x4B4041:[u16 u8]` |
| `186` (`0x00BA`) | `CStage:0x4B93FD` | `0x4B93FD:[u32 u32]` |
| `187` (`0x00BB`) | `CSessionStage:0x4B72A9` | `0x4B72A9:[u8]` |
| `188` (`0x00BC`) | `CStage:0x4B9DAB` | `0x4B9DAB:[sub_5953FE[u8 LOOP{ u32 LOOP{ sub_594ECF[u32 u8 u32 str raw(8u) u32 u8]]]` |
| `189` (`0x00BD`) | `SyncInit(0x5A1E40), CStage:0x49E093` | `0x49E093:[u8 SmartStream] \| 0x49E093:[u8 SmartStream]` |
| `190` (`0x00BE`) | `CGameStage` | `0x4F054D:[]` |
| `191` (`0x00BF`) | `CChatStage:0x4AD3CA, CGameStage` | `0x4AD3CA:[u8] \| 0x4F0621:[u8]` |
| `193` (`0x00C1`) | `CStage:0x4B95B0` | `0x4B95B0:[SmartStream]` |
| `194` (`0x00C2`) | `CStage` | `0x4B963E:[sub_595272[u8 LOOP{ u32 sub_594ECF[u32 u8 u32 str raw(8u) u32 u8] LOOP{ LOOP{ LOOP{ LOOP{]]` |
| `196` (`0x00C4`) | `CStage` | `0x4B9649:[sub_597040[u8 LOOP{ LOOP{ LOOP{ LOOP{ u32 str]]` |
| `197` (`0x00C5`) | `CStage` | `0x4B9654:[sub_598BEC[u16 LOOP{ UserItem]]` |
| `198` (`0x00C6`) | `CShopStageNew:0x53885C ; CMyRoom_549E03:0x546BE3` | `0x53885C:[u32 u8 str u8] \| 0x546BE3:[u32 u8 str]` |
| `199` (`0x00C7`) | `CShopStageNew:0x5382EA ; CMyRoom_549E03:0x5493D8 ; CQuestSub_5C279C:0x5BEE4D` | `0x5382EA:[u8 u16 sub_58EBFE[u8 SWITCH{ u32 u32 str str str SWITCH{ u32 u32 SWITCH{ u32 raw(8u) LOOP{] LOOP{] \| 0x5493D8:[u16 sub_58EBFE[u8 SWITCH{ u32 u32 str str str SWITCH{ u32 u32 SWITCH{ u32 raw(8u) LOOP{] u16 u8] \| 0x5BEE4D:[u16 sub_58EBFE[u8 SWITCH{ u32 u32 str str str SWITCH{ u32 u32 SWITCH{ u32 raw(8u) LOOP{]]` |
| `200` (`0x00C8`) | `CStage` | `0x4B95F7:[SmartStream]` |
| `201` (`0x00C9`) | `CShopStageNew:0x58C8EA ; CMyRoom_549E03:0x58C8EA` | `0x58C8EA:[u8 u32 u32] \| 0x58C8EA:[u8 u32 u32]` |
| `202` (`0x00CA`) | `CMyRoom_549E03:0x547038` | `0x547038:[u8 SWITCH{ u32 u32]` |
| `203` (`0x00CB`) | `CStage` | `0x4B965F:[sub_5954D2[u8 LOOP{ u8 LOOP{ u8 u32 u32 u8 u16 str str SWITCH{ LOOP{]]` |
| `204` (`0x00CC`) | `CShopStageNew:0x53A6F1` | `0x53A6F1:[u8 u32 raw(8u) LOOP{ u32 u32 u32 u32 SWITCH{ u16 sub_538B12[SWITCH{ u16]]` |
| `205` (`0x00CD`) | `CStage` | `0x4E0131:[SmartStream]` |
| `206` (`0x00CE`) | `CStage` | `0x5180A6:[SmartStream LOOP{]` |
| `207` (`0x00CF`) | `CStage` | `0x4BCABF:[u8 u32 u8 u16 u32 u8 u8 LOOP{]` |
| `210` (`0x00D2`) | `CStage` | `0x4B966A:[SmartStream]` |
| `211` (`0x00D3`) | `CStage` | `0x4B987B:[sub_55D805[u32 u8 LOOP{] sub_55D805[u32 u8 LOOP{]]` |
| `212` (`0x00D4`) | `CMyRoom_549E03:0x546D3F` | `0x546D3F:[u8 SWITCH{ str u32 u32 u32]` |
| `213` (`0x00D5`) | `CStage:VSLOT+240` | `0x4BC337:[u8 u8 str] \| 0x536555:[sub_4BC337[u8 u8 str]]` |
| `214` (`0x00D6`) | `CShopStageNew:0x5396F0` | `0x5396F0:[u32 u32 u32 u32 u32 u32]` |
| `215` (`0x00D7`) | `CShopStageNew` | `INLINE@0x53C550:[u32]` |
| `220` (`0x00DC`) | `CShopSub_5447F0:0x544049` | `0x544049:[sub_49D0A6[sub_49BE1B[u8 LOOP{ u8 u16] u16 u8 u16 LOOP{ u32 u16 LOOP{ u32]]` |
| `221` (`0x00DD`) | `CShopSub_54055D:0x53E0E5` | `0x53E0E5:[sub_49D0A6[sub_49BE1B[u8 LOOP{ u8 u16] u16 u8 u16 LOOP{ u32 u16 LOOP{ u32] u32 u32]` |
| `222` (`0x00DE`) | `CShopSub_54055D:0x53EC90` | `0x53EC90:[str]` |
| `224` (`0x00E0`) | `CMyRoom_549E03:0x5493B7, CStage` | `0x5493B7:[u8 sub_546C6B[u32 u32 u32 str u8 sub_5B988A[SmartStream] sub_5935DC[u32 LOOP{ u8 u32 str]]] \| 0x4B9918:[]` |
| `226` (`0x00E2`) | `CChatStage:0x4A83B3` | `0x4A83B3:[u8 str u32]` |
| `227` (`0x00E3`) | `CChatStage:0x4A7C9F` | `0x4A7C9F:[u8]` |
| `228` (`0x00E4`) | `CChatStage:0x4A7DA0` | `0x4A7DA0:[u8 str]` |
| `229` (`0x00E5`) | `CChatStage:0x4A7F72` | `0x4A7F72:[u8 str]` |
| `230` (`0x00E6`) | `CChatStage:0x4A8144` | `0x4A8144:[u8 str]` |
| `231` (`0x00E7`) | `CPrepareStage:0x4D3FD6` | `0x4D3FD6:[u8]` |
| `232` (`0x00E8`) | `CStage:VSLOT+248` | `0x4B9423:[u32 u32]` |
| `233` (`0x00E9`) | `CChatStage:0x4A8CBB` | `0x4A8CBB:[str u8 u8]` |
| `234` (`0x00EA`) | `CChatStage:0x4A84B5` | `0x4A84B5:[str u32 LOOP{]` |
| `235` (`0x00EB`) | `CStage` | `0x4B9D05:[u32 u32]` |
| `237` (`0x00ED`) | `CStage` | `0x4BA3ED:[u16 LOOP{ u16 u16 u16 u16]` |
| `238` (`0x00EE`) | `CShopStageNew:0x537B1C` | `0x537B1C:[str u32 raw(8u) sub_58EBFE[u8 SWITCH{ u32 u32 str str str SWITCH{ u32 u32 SWITCH{ u32 raw(8u) LOOP{]]` |
| `239` (`0x00EF`) | `CLobbyStage:0x4C12AD` | `0x4C12AD:[]` |
| `240` (`0x00F0`) | `CStage` | `0x4A522B:[u8 LOOP{ sub_4A4FBD[str u8 u8 u32 u16 u32 u32 u32 u32 u8 u16 u16 u16 u16] LOOP{]` |
| `241` (`0x00F1`) | `CLobbyStage:0x4C5FB4` | `0x4C5FB4:[str u32 u32 u32 u32 u32 u32 u32]` |
| `242` (`0x00F2`) | `訊息對話框 0x484668:0x4838E8` | `0x4838E8:[u8]` |
| `243` (`0x00F3`) | `訊息對話框 0x484668:0x484465` | `0x484465:[u8 u8 LOOP{ u32 str str u16 u16 u16 u16 u8]` |
| `244` (`0x00F4`) | `訊息對話框 0x484668:0x47F653` | `0x47F653:[u8]` |
| `245` (`0x00F5`) | `訊息對話框 0x484668:0x47F66A` | `0x47F66A:[u8]` |
| `246` (`0x00F6`) | `CNMSub_5E3AC9:0x5E369D` | `0x5E369D:[u8]` |
| `248` (`0x00F8`) | `CRankSub_552332:INLINE@0x552332, CStage` | ` \| 0x4B9DB6:[u8 u32 sub_5C649C[u32 LOOP{ raw(0x1Cu)]]` |
| `249` (`0x00F9`) | `CChatStage:0x4A743C` | `0x4A743C:[str u32 u32]` |
| `250` (`0x00FA`) | `CStage` | `0x5BBF91:[u8 u8 u8 str u16 str LOOP{]` |
| `251` (`0x00FB`) | `CStage` | `0x5BAA90:[u8 str str u8]` |
| `252` (`0x00FC`) | `CStage` | `0x5BBD3E:[u8 u8 str str u8]` |
| `253` (`0x00FD`) | `CStage` | `0x5BBAA7:[u8 u8 str]` |
| `254` (`0x00FE`) | `CStage` | `0x5BC155:[u8]` |
| `255` (`0x00FF`) | `CShopStageNew:0x53BBD8` | `0x53BBD8:[u8 u32 str SmartStream LOOP{ u32 u32]` |
| `256` (`0x0100`) | `CStage` | `0x4B96F3:[sub_4A527F[u8 sub_4A4FBD[str u8 u8 u32 u16 u32 u32 u32 u32 u8 u16 u16 u16 u16] u32 u8 LOOP{] LOOP{]` |
| `257` (`0x0101`) | `CQuestSub_5C279C:0x5C23DB` | `0x5C23DB:[u8 u32 str SmartStream u32 LOOP{ u32 u32]` |
| `258` (`0x0102`) | `CQuestSub_5C279C:0x5C261E` | `0x5C261E:[u32 LOOP{ u32 u32 u32 str]` |
| `259` (`0x0103`) | `CQuestSub_5C279C:0x5C0289` | `0x5C0289:[u32 u32 u32 LOOP{]` |
| `260` (`0x0104`) | `CStage:VSLOT+300(u8)` | `0x4B8763:[] \| 0x4D2D9E:[] \| 0x537ADC:[] \| 0x5722B3:[]` |
| `261` (`0x0105`) | `CChattingStage:0x4B9E08 ; CLobbyStage:0x4C133B ; CPrepareStage:0x4D18EA ; CUserMarketStage:0x57224C` | `0x4B9E08:[sub_52A129[u8]] \| 0x4C133B:[] \| 0x4D18EA:[] \| 0x57224C:[]` |
| `262` (`0x0106`) | `CMyRoom_549E03:0x54466F` | `0x54466F:[sub_5935DC[u32 LOOP{ u8 u32 str]]` |
| `263` (`0x0107`) | `CLobbyStage:INLINE@0x4C86A2` | `` |
| `264` (`0x0108`) | `CChatStage:INLINE@0x4B0A63` | `` |
| `265` (`0x0109`) | `CStage` | `0x4BB408:[u32 str u32]` |
| `266` (`0x010A`) | `CStageClearComponent:0x50E705` | `0x50E705:[LOOP{]` |
| `267` (`0x010B`) | `CChatStage:INLINE@0x4B0A63` | `` |
| `268` (`0x010C`) | `CStage` | `0x4B9E20:[u8 LOOP{ sub_5832DB[u32 u32 u32 u32 LOOP{]]` |
| `269` (`0x010D`) | `CStage` | `0x4BC642:[u8]` |
| `270` (`0x010E`) | `CUserMarketStage:0x5725C0` | `0x5725C0:[u32]` |
| `271` (`0x010F`) | `CUserMarketStage:0x5725A4` | `0x5725A4:[u32]` |
| `272` (`0x0110`) | `CUserMarketStage:0x57226C` | `0x57226C:[sub_570D2A[u16 LOOP{ u32 u32 str u32 u16]]` |
| `273` (`0x0111`) | `CUserMarketStage:0x5734F0` | `0x5734F0:[u16 u32]` |
| `274` (`0x0112`) | `CUserMarketStage:0x5736F5` | `0x5736F5:[u16 u32]` |
| `275` (`0x0113`) | `CUserMarketStage:0x57175A` | `0x57175A:[sub_570E5B[u16 LOOP{ u32 u32 str u32 u16]]` |
| `276` (`0x0114`) | `CUserMarketStage:0x57388F` | `0x57388F:[u16 u32 u32]` |
| `277` (`0x0115`) | `CUserMarketStage:0x573991` | `0x573991:[u16 u32 u32 raw(8u)]` |
| `278` (`0x0116`) | `CLobbyStage:0x4C5863 ; CShopStageNew:0x539A17 ; CUserMarketStage:0x539A17` | `0x4C5863:[str u32 LOOP{ u32] \| 0x539A17:[str u32 LOOP{ u32] \| 0x539A17:[str u32 LOOP{ u32]` |
| `279` (`0x0117`) | `CLobbyStage:0x4C5AF3 ; CShopStageNew:0x539C8B ; CUserMarketStage:0x539C8B` | `0x4C5AF3:[str u32 LOOP{ u32 u32] \| 0x539C8B:[str u32 LOOP{ u32 u32] \| 0x539C8B:[str u32 LOOP{ u32 u32]` |
| `280` (`0x0118`) | `CUserMarketStage:0x572277` | `0x572277:[u32 LOOP{ u32]` |
| `281` (`0x0119`) | `CStage` | `0x4B8F3F:[]` |
| `282` (`0x011A`) | `CStage` | `0x4BAD83:[u16 LOOP{ u32 u32]` |
| `283` (`0x011B`) | `CStage` | `0x4BDA18:[u16 LOOP{ u32 LOOP{ u32 u32 LOOP{]` |
| `284` (`0x011C`) | `CStage` | `0x4BAE58:[]` |
| `286` (`0x011E`) | `CChatStage:0x5D9F21` | `0x5D9F21:[]` |
| `288` (`0x0120`) | `CChatStage:0x4A6D37` | `0x4A6D37:[]` |
| `289` (`0x0121`) | `CStage` | `INLINE@0x4BDBF5:[u8]` |

---

### 7.2 複雜 `S->C` 封包（`LOOP` / `SWITCH` / 多分支）六大子系統 100% 逐欄位展開

#### (1) 登入認證、快取下發與跨服跳轉系列 (`S->C 0, 1, 2, 4, 7, 10, 11, 12, 16, 19, 20, 53, 189, 205`)

* **`S->C 189, 2, 1, 53` —— 主連線建立後四大 `.ssd` 快取回應（對應 `C->S 0` 的 4 個 `u32` Adler-32）**：
  * **`S->C 189` (`fxdynimginfo.ssd`)、`S->C 2` (`csysstr.ssd`)、`S->C 53` (`filterstr.ssd`)**：
    `[u8 need_update]`：若 `need_update == 0` 則僅 1 byte（客戶端直接載入本地 `.ssd`）；若 `need_update != 0` 則接 `SmartStream`（即 `u32 container_len + raw(container)`）。
  * **`S->C 1` (`multisvr.ssd`, `0x005D7E8E`)**：台灣版 (`CNation = 8`) 因 `sub_5CDBD9(68) == 0`（僅中國/越南啟用額外 2 段），只讀取 **1 個 `u8`**：`[u8 upd_multisvr, (upd_multisvr != 0 ? SmartStream(multisvr) : 無)]`！
* **`S->C 205` (`fxdynmapinfo.ssd`, `0x004E0131`)**：回應 `C->S 282`，注意此包**沒有前導 `u8`**，直接讀取 `[SmartStream(fxdynmapinfo)]`！
* **`S->C 4` —— 登入認證結果與玩家帳號完整快照 (`0x00567400` + `0x00566E08` + `0x005D9F00`)**：
  ```text
  u8  result_code                             // 0 = 認證成功！非 0 = 錯誤碼 (1=密碼錯誤, 2=查無帳號, 3=已在線, 4=封鎖, ...)
  (若 result_code == 0，進入 sub_566E08):
    u16 auth_mask                             // 必須 != 0！(若為 0 會報 "ForbiddenAuthen"，填 1)
    u8  player_count                          // 必須等於客戶端本機登入人數 (1 = 1P, 2 = 1P+2P)
    player_count × [
      u32 stat_win, u32 stat_draw, u32 stat_lose,
      u32 user_uid,                           // 角色唯一 UID
      str user_id,                            // 角色暱稱 (CP950)
      u8  sex,                                // 0 = 男, 1 = 女
      u32 session_key,                        // 必須 != 0！跨服 C->S 6 驗證金鑰 (v76[5*slot+11])
      str guild_or_real_name,                 // 公會名稱或帳號備註字串
      u32 exp,                                // 經驗值
      u8  level_or_pos,                       // 等級/職位旗標
      u16 grade,                              // 牌位階級
      u8  vip_flag, u8 badge_flag, u8 default_bomber,
      u32 lucci,                              // 樂奇幣餘額
      u16 ladder_point                        // 天梯積分
    ]
    u8  world_flag, u8 opt_a, u8 opt_b, u8 opt_c, u16 server_ver_ext, u8 tutor_flag
    // perm(9) == 1 (台灣版啟用 sub_5D9F00 -> sub_5CC5C1):
    u32 notice_or_item_cnt                    // 無額外項目時填 0 (u32) -> 立即觸發客戶端自動發送 C->S 9!
  ```
* **`S->C 7` —— 指示客戶端切換 TCP 伺服器（Login -> ChannelServer 或跨頻道跳轉，`0x0056C0C8` / `0x004C55BA`）**：
  ```text
  u8  redirect_status                         // 注意：1 = 允許跳轉！(0 = 報錯 "ErrCannotConnect")
  (若 redirect_status == 1):
    u8  world_id                              // 大區索引 (例如 0)
    u32 channel_index                         // 目標頻道索引
    u32 ipv4_hostlong_be                      // 注意：客戶端呼叫 htonl(hostlong)！故 127.0.0.1 寫入 0x7F000001
    u16 target_tcp_port                       // 目標頻道 TCP 連接埠 (!= 0) -> 客戶端重連後免 C->S 0 直發 C->S 6!
  ```
* **`S->C 10` (`0x005D42CF` -> `0x005D3E91`)**：下發 `channel2` 頻道設定表 `[u8 has_stream(1), SmartStream(channel2)]`（內層 LE：`u16 cnt, cnt × [str(<=32B), u16 ch_id, u8, u8 cat, u16 max_users, u8 min_lv, u8 max_lv, u8, u8, u16, u16]`）。
* **`S->C 12` (`0x005D4139`)**：即時更新頻道人數條 `[u16 ch_cnt, ch_cnt × [u16 current_users]]`。
* **`S->C 16` (`0x004BB82A` + `0x005935DC`)**：進入頻道初始化大禮包 `[u8 slot_idx, u8 ok_flag(0), u32 a, u32 b, u32 lucci, u32 cash, u32 bonus_pt, str welcome_msg, u32 eq_cnt, eq_cnt × [u8 eq_slot(<12), u32 item_uid, str item_code]]`（隨後發送 `S->C 13 [u8(0)]` 正式切換至 `Stage 11: CLobbyStage`！）。
* **`S->C 19` (`0x004BA3BA` -> `sub_5ED779`)**：NAT / P2P Peer 端點清單下發：
  `[u8 peer_cnt, peer_cnt × [u16 seq, u8 slot, u32 uid, u8 flag_a, u8 flag_b, u32 pub_ip, u32 priv_ip, u8 nat_type, u32 token, u8 st, u16 pub_port, u8 p2p_ver, u8 relay_idx, str user_id, u8 team, u8 ready]]`。

#### (2) 頻道大廳、房間列表與社群聊天系列 (`S->C 21, 58, 60, 61, 65, 67, 70, 80, 81, 82`)

* **`S->C 21` —— 聊天訊息廣播 (`0x004B070C` 大廳 / `0x004F4D49` 對戰)**：
  * 大廳/備戰室 (`0x4B070C`)：`[str sender_id, str message, u8 style_type, u8 ext_cnt_a, ..., u8 ext_cnt_b, ...]`（一般訊息 `style_type = 0, ext_cnt_a = 0, ext_cnt_b = 0`）。
  * 對戰中 (`0x4F4D49`)：`[str sender_id, u8 slot_and_scope, str message]`。
* **`S->C 58` —— 進入頻道大廳成功初始化包 (`CLobbyStageNew` `0x004BFD88`)**：
  `[u16 channel_id, str channel_name, u8 lobby_mode, u32 server_unix_time, u8 notice_cnt, notice_cnt × [str notice_line]]`。
* **`S->C 60` —— 大廳房間分頁完整清單 (`0x004BF7DF`)**：
  ```text
  u16 page_index                              // 當前分頁索引
  u16 total_room_count                        // 頻道總房間數
  u16 entry_count                             // 本封包含有之房間卡片數
  entry_count × [
    <RoomListEntry>                           // 完整結構見 5.3 節結構 #9 (含 CLobbyStageNew 尾端 9×u32!)
  ]
  ```
* **`S->C 61` / `S->C 67`**：單一房間新增或狀態變更，結構為 `1 × <RoomListEntry>`（`S->C 62` `[u16 room_no]` 則為移除已解散房間）。
* **`S->C 65` (`0x004C1DD7`)**：回應 `C->S 80` 房間懸停預覽：`[u16 room_no, u8 member_cnt, member_cnt × [str user_id, u16 grade, u8 bomber_id, u8 team]]`。
* **`S->C 70` (`0x004368BF`)**：回應 `C->S 66` 玩家個人檔案彈窗，完整結構見 **5.3 節結構 #4 (`PUserInfoResult`)**。
* **`S->C 80` (`0x004A6E40`) & `S->C 81` (`0x004A6FD2`)**：大廳右側等待區玩家清單：
  * `S->C 80`（批次清單）：`[u16 count, count × <CUser>]`（14 欄 `CUser` 見 5.3 節結構 #3）
  * `S->C 81`（單一玩家進入大廳）：`<CUser>`
  * `S->C 82`（單一玩家離開大廳）：`[str user_id]`

#### (3) 備戰室 (`CPrepareStage`) 核心封包 (`S->C 113, 120, 121, 125, 127, 133`)

* **`S->C 113` —— 進入備戰室完整房間快照 (`0x004DAA91`)**：
  當玩家建房 (`C->S 75`) 或進房 (`C->S 76`) 成功時，伺服器下發 `S->C 113` 觸發客戶端切換至 `CPrepareStage`：
  ```text
  u16 room_no                                 // 房號
  u32 room_uid                                // 房間唯一識別碼
  str room_title                              // 房名
  str room_password                           // 密碼 (非房主可下發遮罩或實密碼供顯示)
  u8  game_mode                               // 遊戲模式
  u16 map_id                                  // 當前選定地圖編號 (0 = Random)
  u8  max_players                             // 開放席位數
  u8  host_slot_idx                           // 房主席位索引 (0..7)
  u8  room_sub_rule                           // 子規則旗標
  u32 room_option_mask                        // 房間選項位元遮罩
  u8  slot_open_states[8]                     // 8 個格子的開關狀態 (0=開放空位, 1=有人, 12=封閉叉叉)
  u8  player_count                            // 目前房內總人數 (1..8)
  player_count × [
    <CSetPlayerOnPreparePacket>               // 完整席位玩家 + 紙娃娃裝飾 + 情侶戒指 (見 5.3 節結構 #7)
  ]
  str room_banner_or_mission                  // 房間任務/橫幅描述 (預設 "")
  ```
* **`S->C 120` (`0x004D8CA5`)**：新玩家加入備戰室廣播，內容即單筆 `<CSetPlayerOnPreparePacket>`。
* **`S->C 121` (`0x004D8E12`)**：玩家離開備戰室廣播 `[u8 left_slot_idx, u8 new_host_slot_idx, u8 leave_reason]`。
* **`S->C 125` (`0x004D7020`)**：房內席位狀態批次更新（更換角色 `C->S 88`、換隊 `C->S 89`、Ready `C->S 90` 後廣播）：
  `[u8 changed_cnt, changed_cnt × [u8 slot_idx, u8 team_color, u8 bomber_id, u8 ready_state, u32 state_mask]]`。
* **`S->C 127` (`0x004D9280`)**：房內玩家在商城/背包換裝後即時更新紙娃娃：`[u8 slot_idx, <CSlotAccessoryPacket>]`。
* **`S->C 133` (`0x004DA5B0`)**：房主按下 Start 後**進入對戰舞台轉換封包 (`StartGameTransition`)**：
  ```text
  u32 random_seed                             // 全場共用確定性亂數種子 (箱子/隨機角色/特效同步)
  u16 actual_map_id                           // 若原本選 0 (隨機)，此處必須填入伺服器抽出的真實地圖編號 (如 1..319)!
  u8  game_mode                               // 對戰模式確認
  u8  sub_mode_param                          // 模式參數
  u8  active_slot_cnt                         // 參戰席位數
  active_slot_cnt × [
    u8 slot_idx,
    u8 resolved_bomber_id,                    // 若玩家選隨機 (10)，此處填入伺服器抽出的真實角色 0..9!
    u8 spawn_point_idx,                       // 對應 Map/*.i16 之出生點索引 (0..7)
    u8 team_color
  ]
  u8  relay_or_udp_mode                       // 0 = 優先 P2P 直連 + 逾時自動 Relay, 1 = 強制全走伺服器 UDP Relay
  u32 udp_relay_ip                            // 伺服器 MTUDP 中繼 IP
  u16 udp_relay_port                          // 伺服器 MTUDP 中繼 Port
  ```

#### (4) 對戰舞台 (`CGameStage`) 同步、掉落物與過關結算系列 (`S->C 113, 135, 138, 140, 141, 144, 148, 150, 160, 161, 266`)

* **`S->C 113` (`0x004D9F8A`)**：房主發送 `C->S 86` 開戰後，伺服器廣播完整 8 席對戰快照 + `CSlotAccessoryPacket` + 地圖與亂數種子並切換至 `Stage 13: CGameStage`。
* **`S->C 135` (`0x004F2065`)**：目前伺服器收到短於 9 bytes 的 `C->S 108` 時發給該 session，並未於此路徑等待全員；原客戶端發送條件待核對。現有 builder 欄位：
  `[u32 seed, u32 match_id, u32 dur_sec, u32 sudden_death_sec, u32(0), u8(0), u32 relay_ip_be, u16 relay_udp_port, u8(0), 10×u8(0)]`。
* **`S->C 138` (`0x004EC331`)**：放置水球廣播（回應 `C->S 107`）：
  `[u8 slot_idx, u32 bomb_uid, u32 owner_uid, u32 tick_ms, u8 tile_x, u8 tile_y, u8 power, u8 flags, (flags & 0x20 ? [u8, u8, u8] : 無), u16 fuse_ms, u16 sub_type, u8 mode_ext(0)]`。
* **`S->C 140` (`0x004EC806`) & `S->C 141` (`0x004ECAAA`)**：
  * `S->C 140`（軟磚消除與場內道具掉落）：`[u8 drop_uid, u8 tile_x, u8 tile_y, u8 item_type_id, u8 anim_flag, u8 extra]`。
  * `S->C 141`（拾取場內道具）：`[u8 slot_idx, u8 drop_uid, u8 item_type_id]`。
* **`S->C 144` (`0x004F267E`)**：**對戰核心玩家動作廣播（部分 `sub_op` 與 6.2 節 `C->S 113` 相關，負載並非已證明鏡像）**：
  `[u8 (sub_op << 4) | (slot_idx & 0x0F), u16 pixel_x, u16 pixel_y, <依 sub_op 對應欄位>]`。
* **`S->C 148` —— 對戰結束全場 8 席勝負、經驗值與 Lucci 結算面板 (`0x004F2F8B`)**：
  ```text
  u8  outcome, u8 win_team_or_slot, u8 bonus_flag, u8(0), u8(0)
  8 × [                                       // 固定迭代 8 個席位 (slot 0..7):
    u8  active_flag,                          // 0 = 該席位無人 (後續欄位不寫); 1 = 該席位參與結算:
    (若 active_flag != 0):
      u8 personal_result, u8 kills, u8 saves, u8 bonus_mask, u8 grade_up_flag,
      u16 gained_lucci, u32 gained_exp, u8(0), u8(0), u8(0), u8(0),
      u32 new_total_exp, u8 new_level, u32 new_total_lucci,
      u16 wins, u16 draws, u16 losses, u8 vip_bonus_flag
  ]
  ```
* **`CStageClearComponent` 合作/怪物模式過關附加封包 (`0x0050EFA6` / `0x0050EDF7` / `0x0050E705`)**：
  * `S->C 150`：伺服器送空負載；已檢視闖關元件收到後條件性發送 `C->S 114` 物件清單，欄位業務語意未完全確認。
  * `S->C 160`：`[u8 stage_no, u8 clear_rank, u32 bonus_score]`（單小關過關橫幅）
  * `S->C 161`：`[u8 slot_idx, u8 reward_type, u16 item_a, u16 item_b, u32 exp_or_lucci]`（過關翻牌/寶箱獎勵）
  * `S->C 266`：`[u8(0)]`（過關狀態確認）

#### (5) 商城 (`CShopStageNew`)、`.ini` 三大快取、背包、紙娃娃裝備與樂豆點數系列 (`S->C 16, 17, 193, 194, 196, 197, 199, 200, 201, 203, 210, 224, 232, 235, 238, 263`)

* **台灣版主連線直通商城機制 (`0x004C86A2` + `0x00529AFB` + `0x00529D8E` + `0x005AA68F` 實機反編譯定案)**：
  1. **`S->C 263` (`0x004C86A2`, `CLobbyStage` 專用)**：**並非外層封包隧道容器**！其真實結構為 **`[u8 direct_shop_flag(1), u32 fxstock_hash]`**，用於設定 `*(dword_929D6C + 228) = 1`，使客戶端點擊商城時走主連線多工流程（送出 `C->S 316 [u8 stage]` -> 伺服器回 `S->C 0 [..., u8(11)]` -> 客戶端直接於主連線上送出 `C->S 38` 與空通知包 `C->S 318`）；若旗標為 `0`，客戶端則送出 `C->S 37 [u8(11), u32(0)]` 並由 `S->C 36` (`0x00529E8D`: `[u8(1), u8(0), u32(0), u32 ip_be, u16 shop_port]`) 導向獨立商城埠 `3850`。所有商城 `S->C` 封包皆以頂層常規封包直接發送！Server 現仍回應 `C->S 37` 的端點查詢，但獨立商城埠上的 `C->S 38` 因無可驗證交接一律 fail-closed（見上一節第 5 點），不影響旗標 `1` 的遊戲內直通流程。
  2. **`S->C 17` (`0x004B96E5`) & `S->C 224` (`0x005493B7 -> sub_546C6B`)**：回應 `C->S 38` 商城登入，`S->C 17` (`[]`) 切換至 `Stage 16: CShopStageNew`；`S->C 224` 下發 **`[u8(1), u32 fxstock_hash, u32 stringtable_hash, u32 packagemap_hash, str notice, u32 eq_cnt, eq_cnt × [u8 slot, u32 uid, str code]]`**（與頻道入場 `S->C 16` `0x004BB82A` 之三大 `.ini` 雜湊欄位完全一致！）。
* **三大商城 `.ini` `SmartStream` 快取封包**：
  * **`S->C 193` (`0x004B95B0 -> 0x00593FF6 -> sub_588ED2`, 回應 `C->S 276`)**：下發 `fxstock.ini` 商品目錄 `SmartStream`：`[u16_LE cnt, cnt × 21 欄 Little-Endian ShopItem]`（含 `shopItemId`, `category`, `str_LE itemCode`, `u16×2`, `assetCodeId`, `count`, `str_LE displayName`, `priceCash`, `priceLucci`, `durationDays`, `minLv`, `u16×3`, `stock`, `badge`, `tab`, `strTableId`, `sortOrder`, `flags=1`）。
  * **`S->C 200` (`0x004B95F7 -> 0x00594136`, 回應 `C->S 278`)**：下發官方 `stringtable.ini` `SmartStream`（工作區原檔 `c2sHash = 0x6683B836`，內含 `u16_LE cnt = 114` 筆 `[u32_LE id, str_LE text]` 繁中分類與介面字串）。
  * **`S->C 210` (`0x004B966A -> 0x0059426D -> sub_5886A9`, 回應 `C->S 281`)**：下發 `packagemap.ini` 套裝映射表 `SmartStream`：`[u16_LE cnt, cnt × [u32_LE pkg_id, u32_LE sub_id, u32_LE days, u32_LE count]]`。
* **商城個人資產、裝備、購買與送禮封包**：
  * **`S->C 194` (`0x004B963E -> sub_595272 -> sub_594ECF`)**：商城保管箱清單 `[u8 p_cnt, p_cnt × [u32 item_cnt, item_cnt × [u32 item_uid, u8 cat, u32 shop_id, str code, raw(8) f64_LE VariantTime, u32 count, u8 attr]]]`。
  * **`S->C 196` (`0x004B9649 -> sub_597040`, 回應 `C->S 38` / `C->S 274`)**：商城紙娃娃 8 槽位穿戴表 `[u8 p_cnt, p_cnt × 8 × [u32 item_uid, str item_code]]`。
  * **`S->C 197` (`0x004B9654 -> sub_598BEC`)**：主背包完整同步 `[u16 cnt, cnt × <UserItem>]`（與 `S->C 63` 共用解析器）。
  * **`S->C 199` (`0x005382EA` 游標回捲後呼叫 `sub_58EBFE`, 回應 `C->S 271` 購買)**：成功為 **`[u8(0), raw(8) f64_LE VariantTime]`**（共 9 bytes）；失敗為 **`[u8(1)]`**。
  * **`S->C 201` (`0x0058C8EA`, 回應 `C->S 280` 序號兌換)**：`[u8 result(0=成功), u32 reward_type, u32 amount]`。
  * **`S->C 203` (`0x004B965F -> sub_5954D2`)**：未領禮物盒清單 `[u8 p_cnt, p_cnt × [u8 gift_cnt, ...]]`。
  * **`S->C 232` (`0x004B9423`) & `S->C 235` (`0x004B9D05`)**：更新樂豆點數 (`[u32 lp(0..1), u32 cash]`) 與紅利里程 (`[u32 lp(0..1), u32 bonus_pt]`)（注意首個 `u32` 為本機 `0/1` 玩家索引 `<= 1`！）。
  * **`S->C 238` (`0x00537B1C -> sub_58EBFE`, 回應 `C->S 279` 送禮)**：成功為 **`[u8(0), str target_nick, u32 shop_item_id, u8(0), raw(8) f64_LE VariantTime]`**。

#### (6) 情侶、公會、排行榜、自由市場與動態防作弊 (`S->C 240, 243, 248, 272..284`)

* **`S->C 240` (`0x004A522B`)**：已檢視路徑讀取 `u8 count`，每項由 `sub_4A4FBD` 解析名片；伺服器按好友名片產生。不可依舊版文字假設情侶封包。
* **`S->C 243` (`0x00484668 -> 0x00484465`)**：已檢視訊息對話框子碼 15 讀 `u8 count` 與訊息清單（見 5.3 節結構 #14）。伺服器也以相同子碼產生公會名冊，是否有其他客戶端分派路徑尚未確認。
* **`S->C 248` (`0x005C649C`)**：排行榜查詢回應 `<RankRecord>`（`[u32 cnt, raw(28)[cnt]]`）。
* **`S->C 272..282`（`CUserMarketStage` 自由市場拍賣回應系列）**：
  * `S->C 272 / 277`：市場拍賣品分頁清單 `[u16 total_pages, u16 cur_page, u16 cnt, cnt × [u32 listing_uid, str item_code, str seller_id, u32 price, u16 qty, u32 remain_sec]]`
  * `S->C 275`：上架結果 `[u8 result_code, u32 listing_uid, u32 remain_lucci]`
  * `S->C 279`：購買結果 `[str item_code, u32 cnt, cnt × [u32 listing_uid, u32 paid_price]]`
  * `S->C 280`：下架結果 `[u32 cnt, cnt × [u32 listing_uid]]`
  * `S->C 282`：販售款項結算領取結果 `[u16 cnt, cnt × [u32 settle_uid, u32 gained_amount]]`
* **`S->C 284` (`0x004BAE58`)**：動態防作弊挑戰（伺服器日常**不需下發**；若下發則客戶端執行後回傳 `C->S 333` `[u32 result]`）。

---

## 第八章：客戶端靜態資源與快取二進位格式完整規範（`.idd/.idx`、`.i16`、地圖、`*.ssd`）

伺服器在啟動時可直接透過本章完整逆向之二進位規格載入工作目錄內的 `Fx.idx`/`Fx.idd`、`CharTE.idx`/`CharTE.idd` 與 `*.ssd`，無須手動轉檔即可獲得 **100% 官方原版數值**（11 位台灣版角色三圍、12 種坐騎與 131 項場內道具表、全部 319 張地圖磚塊/出生點/掉落上限、過濾詞庫與系統字串）。

### 8.1 `Pack ver 1.5` (`.idx` / `.idd`) 封裝與多項式解密演算法 (`0x00673110` / `0x006731A0`)

> **重要實測提醒**：工作區若直接按偏移切出 `.idd` 原始切片而未執行 `sub_6731A0` 解密，僅 `MaskId == 0` 之未加密圖檔可讀；所有數值與地圖設定檔（如 `BomberAttr.i16`、`ItemAttr.i16`、`Map/*.i16`）皆帶有非零 `MaskId`，**必須執行下列 `sub_6731A0` 多項式 XOR 解密並通過 `CCRC32` 校驗後才可解析**！

#### 1. 台灣版三大封裝檔金鑰 (`seed`) 與檔案統計
| 封裝檔案組 | `.idx` 解密 `seed` | 內部版本 (`ver`) | 子檔案總數 | 核心伺服器所需資源 |
| :--- | :---: | :---: | :---: | :--- |
| **`Fx.idx` / `Fx.idd`** | **`0x719CAB30`** | `15` (`v1.5`) | `3,948` | `Attr/BomberAttr.i16`, `Attr/ItemAttr.i16`, `Attr/MapGroup.i16`, `Map/*.i16` (319 張), `TileInfo/TileInfoList.i16`, `ClientData/ClientString.i16` |
| **`CharTE.idx` / `CharTE.idd`** | **`0x05B201FC`** | `15` (`v1.5`) | `3,046` | 角色與紙娃娃商城裝飾圖層 (`A01..A12` 等代碼存在性校驗) |
| **`EmoTE.idx` / `EmoTE.idd`** | **`0x05B201FC`** | `15` (`v1.5`) | `3,005` | 角色表情動畫資源 (`C->S 22` 表情代碼合法性校驗) |

#### 2. `.idx` 索引檔 32-bit 鏈式 XOR 解密 (`0x00673110`) 與目錄結構
將整份 `.idx` 視為 Little-Endian `uint32` 陣列 `s[0 .. N-1]`（長度必為 4 的倍數），解密出明文陣列 `d[0 .. N-1]`：
```text
d[0] = (seed ^ s[0]) >>> 0
d[i] = (d[i - 1] ^ s[i]) >>> 0      (for i = 1 .. N - 1)
```
解密後之 `.idx` 明文二進位佈局（全部為 **Little-Endian**）：
```text
+---------------+--------------------------------------------------------------------------+
| 型別           | 欄位說明                                                                  |
+---------------+--------------------------------------------------------------------------+
| u32 LE        | reserved_zero (固定為 0)                                                  |
| u32 LE        | pack_version  (固定為 15，代表 Pack v1.5)                                  |
| u32 LE        | file_count    (子檔案總數，如 Fx.idx = 3948)                              |
| file_count × [| --- 重複 file_count 筆目錄項目 ---                                         |
|   u32 LE      |   path_len    (相對路徑位元組長度)                                         |
|   u8[path_len]|   rel_path    (CP950 相對路徑，如 "Map\\forest_01.i16" 或 "Attr\\ItemAttr.i16") |
|   u32 LE      |   idd_offset  (位於對應 .idd 檔案中之起始位元組偏移)                       |
|   u32 LE      |   byte_size   (子檔案位元組長度；讀取時向上對齊至 4 的倍數進行 word 解密)   |
|   u32 LE      |   mask_id     (0 = 未加密明文；非 0 = 須以 sub_6731A0 多項式解密!)          |
|   u32 LE      |   crc32       (以 CCRC32(init = mask_id, data = plain[0..byte_size]) 驗證)|
| ]             |                                                                          |
+---------------+--------------------------------------------------------------------------+
```

#### 3. `.idd` 子檔案四次多項式鏈式解密演算法 (`0x006731A0`)
當目錄項目之 `mask_id != 0` 時，從 `.idd` 的 `idd_offset` 讀取 `aligned_size = (byte_size + 3) & ~3` 位元組為 `uint32 LE` 陣列 `s[0 .. M-1]`，依下列公式解密為 `d[0 .. M-1]` 後截取前 `byte_size` bytes：
```text
d[0] = (mask_id ^ s[0] ^ 0x9C6C95CE) >>> 0
對每個 word 索引 i = 1 .. M - 1 (全部在 uint32 模 2^32 無號整數下溢位運算):
  poly(i) = (imul(imul(i, i), imul(i + 966, i + 2020))) >>> 0
  d[i]    = (d[i - 1] ^ s[i] ^ poly(i) ^ 0x9C6C95CE) >>> 0
```
* **完整性驗證**：計算 `ccrc32(plainBytes, mask_id) === entry.crc32`（實測 `Fx.idd` 全部檔案 100% 吻合！）。

---

### 8.2 `Attr/BomberAttr.i16` —— 台灣版 v22 全部 11 位角色能力值精確規格 (`0x00468740`)

解密 `Fx.idd -> Attr\BomberAttr.i16` 後（全檔 Little-Endian）：
* 開頭：`u32 LE char_count = 11`
* 重複 `11` 筆角色紀錄：
  `[u32 LE name_len, CP950 name[name_len], i32 special_type, i32 bmb_min, i32 bmb_max, i32 pwr_min, i32 pwr_max, i32 spd_min, i32 spd_max, i32 u7, i32 u8, i32 u9]`。

由實機 `Fx.idd` 提取驗證之台灣版全部 **11 位角色 (`0..10`)** 官方數值總表（伺服器防外掛必驗上限）：

| 角色 ID (`bomber_id`) | 內部代號 / 台灣官方名稱 | `special_type` | 水球數 (`bmb`: 初始..最大) | 水柱威力 (`pwr`: 初始..最大) | 移動速度 (`spd`: 初始..最大) | 備註 |
| :---: | :--- | :---: | :---: | :---: | :---: | :--- |
| **`0`** | `C00` **睏寶** (`Dao` 對應槽位 0) | `0` (一般) | **`1 .. 10`** | **`1 .. 7`** | **`5 .. 7`** | 均衡水球王 |
| **`1`** | `C01` **藍寶** (`Bazzi` 對應槽位 1) | `0` (一般) | **`1 .. 6`** | **`1 .. 7`** | **`5 .. 9`** | 高速敏捷型 |
| **`2`** | `C02` **痞子妹** (`Dizni`) | `0` (一般) | **`2 .. 7`** | **`1 .. 9`** | **`4 .. 8`** | 高威力控制型 |
| **`3`** | `C03` **工頭** (`Mos`) | `0` (一般) | **`1 .. 8`** | **`1 .. 5`** | **`5 .. 8`** | 穩健型 |
| **`4`** | `C04` **栗子** (`Marid`) | `0` (一般) | **`2 .. 9`** | **`1 .. 6`** | **`4 .. 8`** | 起手雙水球 |
| **`5`** | `C05` **小蜜桃** (`Ethi`) | `0` (一般) | **`1 .. 10`** | **`1 .. 8`** | **`4 .. 8`** | 雙高成長型 |
| **`6`** | `C06` **ㄚ肥** (`Kephi`) | `0` (一般) | **`1 .. 6`** | **`1 .. 7`** | **`5 .. 9`** | 起手 5 速極限 9 速 |
| **`7`** | `C07` **囡囡** (`Uni`) | `0` (一般) | **`1 .. 9`** | **`2 .. 8`** | **`4 .. 8`** | 起手 2 格水柱 |
| **`8`** | `C08` **超級藍寶** (`SuperBazzi`) | `1` (隱藏/變身) | **`3 .. 9`** | **`3 .. 7`** | **`6 .. 9`** | 需權限/變身卡或隨機抽中 |
| **`9`** | `C09` **優雅小蜜桃** (`LuxuryMarid/Ethi`) | `1` (隱藏/變身) | **`3 .. 9`** | **`3 .. 8`** | **`5 .. 9`** | 需權限/變身卡或隨機抽中 |
| **`10`** | `C10` **隨機角色** (`Random`) | `2` (隨機池) | `2 .. 9` | `1 .. 7` | `5 .. 9` | 開局 `S->C 133` 由伺服器解析為 `0..9`（小機率出 `8/9` 隱藏角！） |

---

### 8.3 `Attr/ItemAttr.i16` —— 12 種坐騎與 131 項場內道具二進位規格 (`0x00468910`)

> **注意**：`CA.exe` 載入 `ItemAttr.i16` 後在 RAM 中會將字串以 `^ 0xA5` 混淆存放防止記憶體掃描，但 **`.idd` 解密後磁碟明文內字串並無 `0xA5` XOR**，可直接以 `CP950` 讀取！

```text
1. 檔頭 (12 bytes):
   i32 LE base_speed_unit = 60, i32 LE reserved = 0, u32 LE mount_count = 12
2. 12 筆坐騎屬性表 (mount_count = 12，含貓頭鷹 Owl、烏龜 Slow/Fast Turtle、飛碟 UFO、章魚、坦克、海盜船等):
   mount_count × [
     u32 LE mount_id,
     u32 LE name_len, CP950 mount_name[name_len],
     i32 LE stats[8]          // 含乘騎固定移速、額外生命抵擋次數、跨牆/飛行旗標、水球冷卻修正等
   ]
3. 131 筆場內拾取/主動消耗道具表:
   u32 LE item_count = 131
   item_count × [
     u32 LE spr_len,  CP950 sprite_path[spr_len],
     u32 LE name_len, CP950 display_name[name_len],
     i32 LE params[8]         // [0]=掉落權重, [1]=使用次數, [2]=主分類, [3]=子效果碼,
                              // [4]=持續毫秒, [5]=參數A, [6]=參數B, [7]=是否拾取即生效(1=被動加能力, 0=進快捷欄)
   ]
```

---

### 8.4 `Attr/MapGroup.i16` 與全部 319 張 `Map/*.i16` 地圖檔案 100% 零誤差格式規範

#### 1. `Attr/MapGroup.i16`（地圖群組隨機池）
* 結構：`[u32 LE group_cnt, group_cnt × [u32 LE key_len, CP950 group_key[key_len], u32 LE map_cnt, map_cnt × [u32 LE str_len, CP950 map_name[str_len]]]]`。
* **必讀原版拼字特例**：練習模式群組鍵名在官方檔案中拼寫為 **`"PraticeMapGroup"`**（少一個 `c`，內含 45 張地圖），另有 `"LadderMapGroup"`（6 張天梯圖）與 `"ReBirthMapGroup"`（2 張復活圖）。

#### 2. `Map/*.i16` —— 全部 **319 / 319 張地圖** 100% 完整解析規格 (`0x004DF120`)
`Fx.idd` 內含 319 張 `Map/*.i16`，每張地圖先檢查首 byte 校驗碼，再依版本號解析至檔尾（經腳本對全部 319 張地圖實測驗證，**剩餘未讀位元組皆為 `0 bytes`**）：

```text
+---------------------------------------------------------------------------------------------------+
| 0. 單字節校驗頭 (1 byte):                                                                          |
|    u8 crc8_low = ccrc32(raw_body, 0) & 0xFF   // 注意：並非 CCRC8，而是 CCRC32(init=0) 的最低位元組!|
+---------------------------------------------------------------------------------------------------+
| 1. 版本與網格尺寸標頭 (位於 raw_body 起點):                                                         |
|    先預讀 i32 LE first_word:                                                                       |
|    - 若 first_word >= 1000 (新版格式, 如 1001..1006):                                              |
|        i32 version = first_word, i32 max_players, i32 mode_mask, i32 width (常為 15), i32 height (常為 13) |
|    - 若 first_word < 1000 (早期格式):                                                              |
|        version = 0, i32 width = first_word, i32 height (預設 max_players = 8)                      |
|    i32 header_reserved[14]                    // 固定 14 個 i32 (56 bytes，含背景主題、音樂與限制參數)|
+---------------------------------------------------------------------------------------------------+
| 2. 隊伍/個人出生點列表 (Spawn Points):                                                             |
|    u32 team_group_cnt                                                                             |
|    team_group_cnt × [ u32 spawn_cnt, spawn_cnt × [i32 tile_x, i32 tile_y] ]                       |
+---------------------------------------------------------------------------------------------------+
| 3. 圖塊調色盤參照表 (Tile Palette):                                                                |
|    u32 pal_cnt, pal_cnt × [ u32 str_len, CP950 tile_key[str_len], u32 sub_tile_idx ]              |
+---------------------------------------------------------------------------------------------------+
| 4. 地圖雙層格子矩陣 (Grid Cells，共 width × height 格，預設 15 × 13 = 195 格):                      |
|    (width * height) × [                                                                           |
|      u32 floor_pal_idx,                       // 底層地表圖塊索引 (對應 TileInfoList 移動阻擋/滑冰屬性)|
|      u32 block_pal_idx                        // 上層物件/軟硬磚索引 (0xFFFFFFFF 或特定值代表空地；  |
|                                               //   對應可炸毀軟磚、不可炸硬牆、推箱、草叢躲藏格!)     |
|    ]                                                                                              |
+---------------------------------------------------------------------------------------------------+
| 5. 道具掉落池權重覆寫表 (Drop Weight Overrides):                                                   |
|    u32 override_cnt, override_cnt × [ u32 item_type_id, i32 custom_weight ]                       |
+---------------------------------------------------------------------------------------------------+
| 6. 全場各道具最大同時生成數量表 (Max Drop Caps —— 伺服器 S->C 148 生道具核心依據!):                  |
|    u32 cap_cnt, cap_cnt × [ u32 item_type_id, i32 max_spawn_count ]                               |
+---------------------------------------------------------------------------------------------------+
| 7. 固定座標必掉道具表 (Fixed Tile Drops):                                                          |
|    u32 fixed_cnt, fixed_cnt × [ i32 tile_x, i32 tile_y, u32 item_type_id ]                        |
+---------------------------------------------------------------------------------------------------+
| 8. 動態機關/傳送帶路徑 (Moving Patterns):                                                          |
|    u32 pat_cnt, pat_cnt × [ u32 pt_cnt, pt_cnt × [i32 x, i32 y], i32 speed, i32 pat_type ]        |
+---------------------------------------------------------------------------------------------------+
| 9. 合作/劇本模式怪物波次出生表 (Monster Spawns, version >= 1002 時存在):                            |
|    u32 mon_cnt, mon_cnt × [ u32 npc_code_len, CP950 npc_code, i32 x, i32 y, i32 wave, i32 extra ] |
+---------------------------------------------------------------------------------------------------+
| 10. 內嵌關卡腳本 XML (version >= 1004 且剩餘位元組 >= 4 時存在):                                    |
|    u32 xml_len, CP950 scenario_xml[xml_len]                                                       |
+---------------------------------------------------------------------------------------------------+
```

---

### 8.5 `TileInfoList.i16`、`ClientString.i16` 與角色圖檔 `.i16` 結構摘要

1. **`TileInfo/TileInfoList.i16`**：記錄每種地表與磚塊的物理碰撞遮罩（`walkable` 可通行、`destructible` 水柱可炸毀並阻擋穿透、`pushable` 可推動、`bush` 隱身草叢、`conveyor` 輸送帶方向），伺服器據此驗證水柱十字擴散範圍與 `C->S 131` 軟磚消除合法性。
2. **`ClientData/ClientString.i16`**：`[u32 LE count, count × [u32 LE id, u32 LE str_len, CP950 text[str_len]]]`。
3. **精靈圖檔 `Sprite/*.i16`（如 `CharTE` / `EmoTE` 內 `MaskId == 0` 之圖檔）**：標頭 `u32 LE ver = 4`，接影格數量與 RLE 565/4444 高彩像素塊（僅客戶端渲染使用，伺服器只需讀取 `.idx` 目錄路徑表即可驗證商城道具代碼是否存在）。

---

### 8.6 七大 `.ssd` 客戶端快取檔案與雜湊常數總覽

所有本地 `.ssd` 檔案磁碟外層皆為 **`"ssi1"` (4B) + `u32 LE adler32Zero(smartStreamContainer)` (4B) + `SmartStreamContainer (0x18...)`**。客戶端於 `C->S 0` 上報給伺服器的雜湊值則為 `sub_6984B0` = **`adler32Zero(smartStreamContainer.subarray(5))`**（注意：內部資料流皆為 **Little-Endian**，詳見 2.4 節與 5.3 節結構 #15、#16）：

| 檔案名稱 | 工作區實測 `C->S 0` / 商城雜湊 (`sub_6984B0`) | 負責更新之 S->C 封包 | 內部結構與伺服器快取策略 |
| :--- | :---: | :---: | :--- |
| **`fxdynimginfo.ssd`** | *(動態)* | `S->C 189` (`0x5A1E40` #1) | 5.3 節結構 #15；比對 `C->S 0` 第 1 個 `u32`，吻合即回 `[u8(0)]` |
| **`csysstr.ssd`** | **`0xE734D04F`** | `S->C 2` (`0x5A1E40` #2) | `[u16 LE cnt=5335, cnt × [str_le key, str_le text]]`（解壓 226,599B）；比對 `0xE734D04F` 吻合即回 `[u8(0)]` |
| **`multisvr.ssd`** | *(動態覆寫)* | `S->C 1` (`0x5A1E40` #3) | 5.3 節結構 #15；台灣版 `CNation=8` 僅讀單一 `u8`：不同步回 `[u8(0)]`，覆寫則回 **`[u8(1), SmartStream]`**！ |
| **`filterstr.ssd`** | **`0x000E496D`** | `S->C 53` (`0x5A1E40` #4) | 解壓 410B 不雅詞庫快取；比對 `0x000E496D` 吻合即回 `[u8(0)]` |
| **`channel2_??.ssd`** | *(依世界索引)* | `S->C 10` (`0x5D42CF`) | 5.3 節結構 #15；定義新手/自由/至尊/天梯頻道名稱、等級限制與人數上限 |
| **`fxdynmapinfo.ssd`** | *(動態)* | `S->C 205` (`0x4E0131`) | 5.3 節結構 #16；回應 `C->S 282` 時下發（無前導 `u8`，直接接 `SmartStream`） |
| **`esfn.ssd`** | **`0x491E0722`** | `0x5CA65A` | `[u8 cnt=1, str_le "Basket00", ...]`（39 bytes 未壓縮 `comp_mode=0x00` 活動檔快取） |
| **`stringtable.ini`** | **`0x6683B836`** | `S->C 200` (`0x4B95F7`) | `[u16 LE cnt=114, cnt × [u32 LE id, str_le text]]`（回應商城 `C->S 278` 下發） |
| **`fxstock.ini` / `packagemap.ini`** | *(依 SQLite 商品表動態生成)* | `S->C 193` / `S->C 210` | 回應商城 `C->S 276` / `C->S 281`，雜湊同步於 `S->C 16`、`S->C 224` 與 `S->C 263` |

---

## 第九章：TypeScript 7.1 + Bun 1.4.5 + SQLite 伺服器架構設計與核心參考實作

### 9.1 推薦專案目錄架構

利用 **Bun 1.4.5** 原生高效能 `Bun.listen`（零拷貝 TCP Socket）、`Bun.udpSocket`（單執行緒百萬級 PPS UDP 收發）、內建 `bun:sqlite`（同步零延遲預編譯查詢）與 TypeScript `7.1` 嚴格型別系統，單一處理序即可同時承載 Login、Channel、GameRoom、Shop Tunnel、Guild 與 UDP Relay：

```text
bnb-tw22-server/
├── package.json
├── tsconfig.json
├── data/
│   ├── bnb_tw22.sqlite          # SQLite 資料庫檔案 (WAL 模式)
│   ├── ssd_cache/               # 預載官方 csysstr.ssd, filterstr.ssd, esfn.ssd
│   └── attrs/                   # 解析後之 BomberAttr, ItemAttr, MapGroup JSON/Binary
└── src/
    ├── index.ts                 # 啟動入口：掛載 Main TCP + Guild TCP + UDP Echo/Relay
    ├── config.ts                # 伺服器 IP、Port、版本 22、PE Hash 常數設定
    ├── db/
    │   ├── schema.sql           # SQLite 完整資料表 DDL
    │   └── database.ts          # bun:sqlite 連線池與 Prepared Statements
    ├── crypto/
    │   ├── crc.ts               # CCRC32 (0x04C11DB7) 與 CCRC8 (0x07) 查表實作
    │   ├── cipher.ts            # StreamEncrypt / StreamDecrypt (0x695B00 / 0x695BA0)
    │   ├── packet-io.ts         # PacketReader / PacketWriter (Degree 0..3, CP950, key_str)
    │   └── smart-stream.ts      # CISmartStream / COSmartStream (0x18 + CCRC32 + node:zlib)
    ├── net/
    │   ├── tcp-session.ts       # CPacketSocket 狀態機 (首包 0x69 + Degree 2/3 + seq += 3)
    │   ├── shop-tunnel.ts       # 商城隧道 (C->S 316..318 <-> S->C 0 / S->C 263) 虛擬會話
    │   ├── udp-framing.ts       # MTUDP 單一 frame 與舊格式分流
    │   └── udp-server.ts        # 探測回顯、endpoint 與實驗性 relay
    ├── game/
    │   ├── world-manager.ts     # 世界/頻道狀態與 S->C 1 (multisvr) / S->C 10 (channel2)
    │   ├── lobby.ts             # CLobbyStage 大廳廣播、密語、房間列表分頁
    │   ├── room.ts              # CPrepareStageNew 8 席位狀態機與開局同步
    │   └── match-instance.ts    # CGameStage 對戰計時器、水球十字判定、掉落物與結算
    └── handlers/
        ├── init-sync.ts         # C->S 0, 6, 14, 333 處理器
        ├── auth.ts              # C->S 33 (帳密登入) & C->S 9 (Web Token 登入)
        ├── lobby-room.ts        # C->S 66..104 處理器
        ├── battle.ts            # C->S 107..153 處理器
        └── shop-market.ts       # C->S 269..315 (Shop) & C->S 321..330 (UserMarket)
```

---

### 9.2 SQLite 完整資料庫 Schema (`bun:sqlite`, WAL 模式)

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

-- 1. 帳號與認證表
CREATE TABLE IF NOT EXISTS accounts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash   TEXT NOT NULL,               -- Argon2id (Bun.password.hash)
    second_pin_hash TEXT,                        -- 二級安全鎖 (C->S 320 / S->C 265)
    web_token       TEXT UNIQUE,                 -- Beanfun / Web 啟動器一次性 Token
    cash_balance    INTEGER NOT NULL DEFAULT 0,  -- 樂豆點數 (Shop Cash)
    lucci_balance   INTEGER NOT NULL DEFAULT 10000, -- 遊戲金幣 (Lucci, 上限檢查)
    is_banned       INTEGER NOT NULL DEFAULT 0,
    last_ip         TEXT,
    created_at      INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at      INTEGER NOT NULL DEFAULT (unixepoch())
);

-- 2. 角色戰績與個人檔案表
CREATE TABLE IF NOT EXISTS characters (
    account_id      INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    nickname        TEXT NOT NULL UNIQUE,
    gender          INTEGER NOT NULL DEFAULT 0,  -- 0: 男, 1: 女
    selected_bomber INTEGER NOT NULL DEFAULT 0,  -- 0..10 對應 BomberAttr.i16 11 角色 (隨機為特殊值)
    level           INTEGER NOT NULL DEFAULT 1,
    exp             INTEGER NOT NULL DEFAULT 0,
    wins            INTEGER NOT NULL DEFAULT 0,
    losses          INTEGER NOT NULL DEFAULT 0,
    draws           INTEGER NOT NULL DEFAULT 0,
    ladder_point    INTEGER NOT NULL DEFAULT 1000,
    ladder_grade    INTEGER NOT NULL DEFAULT 0,
    guild_id        INTEGER REFERENCES guilds(id) ON DELETE SET NULL,
    guild_grade     INTEGER NOT NULL DEFAULT 0,
    couple_partner  INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
    couple_ring_id  INTEGER NOT NULL DEFAULT 0,
    myroom_theme_id INTEGER NOT NULL DEFAULT 0,
    macro_json      TEXT NOT NULL DEFAULT '[]'   -- 儲存 C->S 261 快捷對話與熱鍵設定
);

-- 3. 玩家持有道具與裝備欄位表 (對應 UserItem 0x597611 & CSlotAccessory)
CREATE TABLE IF NOT EXISTS inventory_items (
    item_uid        INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id      INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    item_id         INTEGER NOT NULL,            -- 對應 ItemAttr.i16 道具編號
    slot_type       INTEGER NOT NULL DEFAULT 0,  -- 帽子/表情/衣服/水球/背景/旗幟/消耗品
    is_equipped     INTEGER NOT NULL DEFAULT 0,  -- 0: 未裝備, 1: 裝備中
    remain_count    INTEGER NOT NULL DEFAULT 1,  -- 次數型消耗品剩餘數量
    expire_at       INTEGER NOT NULL DEFAULT 0,  -- 0 = 永久；>0 = Unix 到期秒數
    sender_name     TEXT NOT NULL DEFAULT '',
    memo            TEXT NOT NULL DEFAULT '',
    obtained_at     INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_inv_account ON inventory_items(account_id, is_equipped);

-- 4. 好友與黑名單表
CREATE TABLE IF NOT EXISTS relationships (
    account_id      INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    target_id       INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    rel_type        INTEGER NOT NULL DEFAULT 1,  -- 1: 好友, 2: 黑名單
    created_at      INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (account_id, target_id)
);

-- 5. 公會表與公會成員紀錄
CREATE TABLE IF NOT EXISTS guilds (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL UNIQUE,
    mark_data       BLOB,                        -- 公會徽章位元組
    notice          TEXT NOT NULL DEFAULT '',
    master_id       INTEGER NOT NULL REFERENCES accounts(id),
    points          INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL DEFAULT (unixepoch())
);

-- 6. 自由市場拍賣掛單表 (CUserMarketStage C->S 321..330)
CREATE TABLE IF NOT EXISTS market_listings (
    listing_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    seller_id       INTEGER NOT NULL REFERENCES accounts(id),
    item_uid        INTEGER NOT NULL UNIQUE REFERENCES inventory_items(item_uid),
    item_id         INTEGER NOT NULL,
    price_lucci     INTEGER NOT NULL,
    price_cash      INTEGER NOT NULL DEFAULT 0,
    status          INTEGER NOT NULL DEFAULT 0,  -- 0: 上架中, 1: 已售出待領款, 2: 已結清/下架
    created_at      INTEGER NOT NULL DEFAULT (unixepoch())
);

-- 7. 任務進度表 (CQuest C->S 307..315)
CREATE TABLE IF NOT EXISTS quest_progress (
    account_id      INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    quest_id        INTEGER NOT NULL,
    state           INTEGER NOT NULL DEFAULT 1,  -- 1: 進行中, 2: 已完成已領獎
    progress_a      INTEGER NOT NULL DEFAULT 0,
    progress_b      INTEGER NOT NULL DEFAULT 0,
    updated_at      INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (account_id, quest_id)
);
```

---

### 9.3 核心密碼學與封包序列化參考實作 (`TypeScript 7.1 + Bun 1.4.5`)

#### (1) `src/crypto/crc.ts` —— `CCRC32` (`0x04C11DB7`) 與 `CCRC8` (`0x07`)

```typescript
// 對應 CA.exe 0x00668E80 (CCRC32) 與 0x00668F90 (CCRC8)
const CRC32_TABLE = new Uint32Array(256);
const CRC8_TABLE = new Uint8Array(256);

(() => {
  for (let i = 0; i < 256; i++) {
    let c32 = (i << 24) >>> 0;
    for (let b = 0; b < 8; b++) {
      c32 = (c32 & 0x80000000) !== 0 ? (((c32 << 1) ^ 0x04c11db7) >>> 0) : ((c32 << 1) >>> 0);
    }
    CRC32_TABLE[i] = c32;

    let c8 = i & 0xff;
    for (let b = 0; b < 8; b++) {
      c8 = (c8 & 0x80) !== 0 ? (((c8 << 1) ^ 0x07) & 0xff) : ((c8 << 1) & 0xff);
    }
    CRC8_TABLE[i] = c8;
  }
})();

export function ccrc32(data: Uint8Array, init = 0): number {
  let crc = init >>> 0;
  for (let i = 0; i < data.length; i++) {
    crc = (((crc << 8) >>> 0) ^ CRC32_TABLE[((crc >>> 24) ^ data[i]!) & 0xff]!) >>> 0;
  }
  return crc >>> 0;
}

export function ccrc8(data: Uint8Array, init = 0): number {
  let crc = init & 0xff;
  for (let i = 0; i < data.length; i++) {
    crc = CRC8_TABLE[(crc ^ data[i]!) & 0xff]!;
  }
  return crc;
}
```

#### (2) `src/crypto/cipher.ts` —— 對稱串流加密 / 解密 (`0x00695B00` / `0x00695BA0`)

```typescript
// 對應 CA.exe 0x00695B00 (Encrypt) 與 0x00695BA0 (Decrypt)
export function streamEncrypt(plain: Uint8Array, seq: number): Uint8Array {
  const len = plain.byteLength;
  const out = new Uint8Array(len);
  if (len === 0) return out;

  const pView = new DataView(plain.buffer, plain.byteOffset, len);
  const cView = new DataView(out.buffer, out.byteOffset, len);
  const nWords = len >>> 2;
  const rem = len & 3;

  let k = (seq ^ 0x53351d9c) >>> 0;
  let prevPlainWord = 0;

  if (nWords > 0) {
    const p0 = pView.getUint32(0, true);
    cView.setUint32(0, (p0 ^ k) >>> 0, true);
    prevPlainWord = p0;

    for (let i = 1; i < nWords; i++) {
      k = (k - 0x63ca7e83) >>> 0;
      const pi = pView.getUint32(i * 4, true);
      const ci = (k ^ pi ^ prevPlainWord) >>> 0;
      cView.setUint32(i * 4, ci, true);
      prevPlainWord = pi;
    }
  }

  if (rem > 0) {
    const maskWord = nWords > 0 ? prevPlainWord : k;
    const base = nWords * 4;
    for (let j = 0; j < rem; j++) {
      out[base + j] = plain[base + j]! ^ ((maskWord >>> (8 * j)) & 0xff);
    }
  }
  return out;
}

export function streamDecrypt(cipher: Uint8Array, seq: number): Uint8Array {
  const len = cipher.byteLength;
  const out = new Uint8Array(len);
  if (len === 0) return out;

  const cView = new DataView(cipher.buffer, cipher.byteOffset, len);
  const pView = new DataView(out.buffer, out.byteOffset, len);
  const nWords = len >>> 2;
  const rem = len & 3;

  let k = (seq ^ 0x53351d9c) >>> 0;
  let prevPlainWord = 0;

  if (nWords > 0) {
    const c0 = cView.getUint32(0, true);
    const p0 = (c0 ^ k) >>> 0;
    pView.setUint32(0, p0, true);
    prevPlainWord = p0;

    for (let i = 1; i < nWords; i++) {
      k = (k - 0x63caace3) >>> 0; // 1674226915
      const ci = cView.getUint32(i * 4, true);
      const pi = (ci ^ k ^ prevPlainWord) >>> 0;
      pView.setUint32(i * 4, pi, true);
      prevPlainWord = pi;
    }
  }

  if (rem > 0) {
    const maskWord = nWords > 0 ? prevPlainWord : k;
    const base = nWords * 4;
    for (let j = 0; j < rem; j++) {
      out[base + j] = cipher[base + j]! ^ ((maskWord >>> (8 * j)) & 0xff);
    }
  }
  return out;
}
```

#### (3) `src/crypto/packet-io.ts` —— `PacketReader` / `PacketWriter` 與 `SmartStream`

```typescript
import { deflateSync, inflateSync } from "node:zlib";
import { ccrc32 } from "./crc";
import { streamDecrypt, streamEncrypt } from "./cipher";

export type SecurityDegree = 0 | 1 | 2 | 3;

const big5Decoder = new TextDecoder("big5");

// sub_6692F0 (encodeRawXor) / sub_669490 (decodeRawXor)
export function encodeRawXor(src: Uint8Array): Uint8Array {
  const dst = new Uint8Array(src.length);
  const sView = new DataView(src.buffer, src.byteOffset, src.byteLength);
  const dView = new DataView(dst.buffer, dst.byteOffset, dst.byteLength);
  let off = 0;
  let rem = src.length;
  while (rem > 0) {
    if (rem >= 4) {
      const v = sView.getUint32(off, true);
      dView.setUint32(off, (v ^ 0x96ca5395) >>> 0, false); // LE read -> BE XOR write
      off += 4;
      rem -= 4;
    } else if (rem >= 2) {
      const v = sView.getUint16(off, true);
      dView.setUint16(off, (v ^ 0xa569) & 0xffff, false);
      off += 2;
      rem -= 2;
    } else {
      dst[off] = src[off]! ^ 0x5a;
      off += 1;
      rem -= 1;
    }
  }
  return dst;
}

export function decodeRawXor(src: Uint8Array): Uint8Array {
  const dst = new Uint8Array(src.length);
  const sView = new DataView(src.buffer, src.byteOffset, src.byteLength);
  const dView = new DataView(dst.buffer, dst.byteOffset, dst.byteLength);
  let off = 0;
  let rem = src.length;
  while (rem > 0) {
    if (rem >= 4) {
      const v = (sView.getUint32(off, false) ^ 0x96ca5395) >>> 0;
      dView.setUint32(off, v, true); // BE XOR read -> LE store
      off += 4;
      rem -= 4;
    } else if (rem >= 2) {
      const v = (sView.getUint16(off, false) ^ 0xa569) & 0xffff;
      dView.setUint16(off, v, true);
      off += 2;
      rem -= 2;
    } else {
      dst[off] = src[off]! ^ 0x5a;
      off += 1;
      rem -= 1;
    }
  }
  return dst;
}

export class PacketReader {
  private view: DataView;
  public offset = 0;

  constructor(
    public readonly buf: Uint8Array,
    public readonly degree: SecurityDegree = 2,
  ) {
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  private get isXor(): boolean {
    return this.degree >= 1 && this.degree <= 3;
  }

  readU8(): number {
    const v = this.buf[this.offset++]!;
    return this.isXor ? (v ^ 0x5a) & 0xff : v;
  }

  readU16(): number {
    const v = this.view.getUint16(this.offset, false);
    this.offset += 2;
    return this.isXor ? (v ^ 0xa569) & 0xffff : v;
  }

  readU32(): number {
    const v = this.view.getUint32(this.offset, false);
    this.offset += 4;
    return this.isXor ? (v ^ 0x96ca5395) >>> 0 : v;
  }

  readU64(): bigint {
    const hi = BigInt(this.view.getUint32(this.offset, false));
    const loRaw = this.view.getUint32(this.offset + 4, false);
    this.offset += 8;
    const lo = BigInt(this.isXor ? (loRaw ^ 0x71b18589) >>> 0 : loRaw);
    return (hi << 32n) | lo;
  }

  readRaw(len: number): Uint8Array {
    const slice = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return this.isXor ? decodeRawXor(slice) : slice.slice();
  }

  readBytesStr(): Uint8Array {
    const len = this.readU16();
    return this.readRaw(len);
  }

  readStr(): string {
    return big5Decoder.decode(this.readBytesStr());
  }

  readKeyStr(key: number): string {
    const len = this.readU16();
    const enc = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    const dec = streamDecrypt(enc, key);
    return big5Decoder.decode(dec);
  }
}

export class PacketWriter {
  private chunks: Uint8Array[] = [];

  constructor(
    public readonly degree: SecurityDegree = 3,
    opcode?: number,
  ) {
    if (opcode !== undefined) {
      this.writeU16(opcode);
    }
  }

  private get isXor(): boolean {
    return this.degree >= 1 && this.degree <= 3;
  }

  writeU8(v: number): this {
    const b = new Uint8Array([this.isXor ? (v ^ 0x5a) & 0xff : v & 0xff]);
    this.chunks.push(b);
    return this;
  }

  writeU16(v: number): this {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, this.isXor ? (v ^ 0xa569) & 0xffff : v & 0xffff, false);
    this.chunks.push(b);
    return this;
  }

  writeU32(v: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, this.isXor ? ((v ^ 0x96ca5395) >>> 0) : (v >>> 0), false);
    this.chunks.push(b);
    return this;
  }

  writeU64(v: bigint): this {
    const b = new Uint8Array(8);
    const dv = new DataView(b.buffer);
    const hi = Number((v >> 32n) & 0xffffffffn);
    const lo = Number(v & 0xffffffffn);
    dv.setUint32(0, hi >>> 0, false);
    dv.setUint32(4, this.isXor ? ((lo ^ 0x71b18589) >>> 0) : (lo >>> 0), false);
    this.chunks.push(b);
    return this;
  }

  writeRaw(bytes: Uint8Array): this {
    this.chunks.push(this.isXor ? encodeRawXor(bytes) : bytes.slice());
    return this;
  }

  // 注意：正式環境可搭配 iconv-lite 將 UTF-8 轉為 CP950 bytes 後傳入
  writeStrBytes(cp950Bytes: Uint8Array): this {
    this.writeU16(cp950Bytes.length);
    return this.writeRaw(cp950Bytes);
  }

  writeKeyStrBytes(cp950Bytes: Uint8Array, key: number): this {
    this.writeU16(cp950Bytes.length);
    this.chunks.push(streamEncrypt(cp950Bytes, key));
    return this;
  }

  // 對應 CA.exe sub_6985C0 / sub_6991E0: [0x18, u32 LE inner_len, comp_mode, ...]
  writeSmartStream(rawStreamPayload: Uint8Array, compress = true): this {
    let container: Uint8Array;
    if (compress && rawStreamPayload.byteLength > 0) {
      const z = deflateSync(rawStreamPayload, { level: 9 });
      if (z.byteLength + 4 < rawStreamPayload.byteLength) {
        container = new Uint8Array(10 + z.byteLength);
        const dv = new DataView(container.buffer);
        container[0] = 0x18;
        dv.setUint32(1, z.byteLength + 5, true); // inner_len = zlib.len + 5
        container[5] = 0x01;
        dv.setUint32(6, rawStreamPayload.byteLength, true);
        container.set(z, 10);
        this.writeU32(container.byteLength);
        return this.writeRaw(container);
      }
    }
    container = new Uint8Array(6 + rawStreamPayload.byteLength);
    const dv = new DataView(container.buffer);
    container[0] = 0x18;
    dv.setUint32(1, rawStreamPayload.byteLength + 1, true); // inner_len = raw.len + 1
    container[5] = 0x00;
    container.set(rawStreamPayload, 6);
    this.writeU32(container.byteLength);
    return this.writeRaw(container);
  }

  toBytes(): Uint8Array {
    const total = this.chunks.reduce((acc, c) => acc + c.byteLength, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of this.chunks) {
      out.set(c, off);
      off += c.byteLength;
    }
    return out;
  }
}
```

#### (4) `src/net/udp-server.ts` —— UDP 伺服器

請以實際原始碼和測試為準：單一 frame 支援上述兩種 CRC、探測原樣回顯，並保留舊 relay／raw fallback。自報 UID、位址加 slot 推測與單播目的地均未充分認證或驗證房間歸屬；切勿對不可信網路開放。索引清理不構成安全修復。

#### (5) `src/net/tcp-session.ts` & `init-sync.ts` —— 完整 `CPacketSocket` 雙向封裝與握手實作

```typescript
import { ccrc8 } from "../crypto/crc";
import { streamDecrypt, streamEncrypt } from "../crypto/cipher";
import { PacketReader, PacketWriter } from "../crypto/packet-io";

export class BnbTcpSession {
  public rxSeq = 40; // C->S 起始序列號 (每次 +3)
  public txSeq = 40; // S->C 起始序列號 (每次 +3)
  public readonly sboxIdx = 0; // 選用 sbox_idx = 0 (SBOX_ENC[0][0] === 0)
  private rxBuf = new Uint8Array(0);

  // 計算 S->C 標頭首字節 (0x699AB0)
  private makeS2CHeaderB0(seq: number): number {
    return (((this.sboxIdx + 0xe7) & 0xff) ^ ((0x66 + seq) & 0xff)) & 0xff;
  }

  // 驗證 C->S 標頭首字節 (0x699B20)
  private makeC2SHeaderB0(seq: number): number {
    return (((this.sboxIdx + 0xe7) & 0xff) ^ ((0xc0 + seq) & 0xff)) & 0xff;
  }

  // 1. 建構連線後第 1 個 S->C 握手封包 (0x6969F0 CSendPacketConnect + 0x5D86DD, Degree 0, 3B Header)
  public buildMainConnectFrame(imgSeed = 0): Uint8Array {
    const w = new PacketWriter(0); // Degree 0，無 u16 opcode
    w.writeU8(0);                  // err_code = 0 (SBOX_ENC[0][0] === 0x00)
    w.writeU16(22);                // min_ver = 22
    w.writeU16(22);                // cur_ver = 22
    w.writeU32(this.sboxIdx);      // 傳入 vt[+32] (0x699A10) 設定 sbox_idx = 0
    w.writeStrBytes(new Uint8Array(0)); // notice = ""
    w.writeU8(1);                  // has_ext = 1
    w.writeU8(0);                  // ext_flag = 0
    w.writeStrBytes(new Uint8Array(0)); // cache_url = ""
    w.writeU32(imgSeed);           // dword_92AAF8[2]
    w.writeU8(0);                  // patcher_flag = 0

    const body = w.toBytes();
    const frame = new Uint8Array(3 + body.byteLength);
    frame[0] = this.makeS2CHeaderB0(this.txSeq); // seq=40 -> 0x69
    new DataView(frame.buffer).setUint16(1, body.byteLength, false);
    frame.set(body, 3);

    this.txSeq = (this.txSeq + 3) >>> 0; // 發送完首包後 txSeq 變為 43！
    return frame;
  }

  // 2. 封裝常規 S->C 封包 (Degree 3: [b0, 0x00, BE32(L ^ 0x96CA5395), cipher, ccrc8(plain, seq&0xFF)])
  public encodeS2CPacket(plainDegree3: Uint8Array): Uint8Array {
    const seq = this.txSeq;
    const len = plainDegree3.byteLength;
    const frame = new Uint8Array(len + 7);
    const dv = new DataView(frame.buffer);

    frame[0] = this.makeS2CHeaderB0(seq);
    frame[1] = 0x00;
    dv.setUint32(2, (len ^ 0x96ca5395) >>> 0, false);

    const cipher = streamEncrypt(plainDegree3, seq);
    frame.set(cipher, 6);
    frame[6 + len] = ccrc8(plainDegree3, seq & 0xff); // 注意初值為 seq & 0xFF！

    this.txSeq = (seq + 3) >>> 0;
    return frame;
  }

  // 3. 接收並拆解常規 C->S TCP 串流 (Degree 2: [b0, 0x00, BE16(L ^ 0xA569), cipher, ccrc8(plain, seq&0xFF)])
  public feedData(chunk: Uint8Array): PacketReader[] {
    const merged = new Uint8Array(this.rxBuf.byteLength + chunk.byteLength);
    merged.set(this.rxBuf, 0);
    merged.set(chunk, this.rxBuf.byteLength);
    this.rxBuf = merged;

    const packets: PacketReader[] = [];
    while (this.rxBuf.byteLength >= 5) {
      const seq = this.rxSeq;
      const expectedB0 = this.makeC2SHeaderB0(seq);
      if (this.rxBuf[0] !== expectedB0) {
        throw new Error(`Invalid C->S header b0: got 0x${this.rxBuf[0]!.toString(16)}, expected 0x${expectedB0.toString(16)}`);
      }

      const dv = new DataView(this.rxBuf.buffer, this.rxBuf.byteOffset, this.rxBuf.byteLength);
      const bodyLen = (dv.getUint16(2, false) ^ 0xa569) & 0xffff;
      const frameLen = bodyLen + 5; // Degree 2 總長度 = bodyLen + 5
      if (this.rxBuf.byteLength < frameLen) break; // 等待後續 TCP 分段

      const cipher = this.rxBuf.subarray(4, 4 + bodyLen);
      const wireCrc = this.rxBuf[4 + bodyLen]!;
      const plain = streamDecrypt(cipher, seq);
      const calcCrc = ccrc8(plain, seq & 0xff);
      if (calcCrc !== wireCrc) {
        throw new Error(`C->S CRC8 mismatch at seq=${seq}`);
      }

      this.rxSeq = (seq + 3) >>> 0;
      this.rxBuf = this.rxBuf.slice(frameLen);
      packets.push(new PacketReader(plain, 2));
    }
    return packets;
  }
}

// 4. COSmartStream 小端序寫入器 (0x00698BB0..0x006997B0: u8, u16 LE, u32 LE, str=[u32 LE len + CP950])
export class SmartStreamWriter {
  private chunks: Uint8Array[] = [];

  writeU8(v: number): this {
    this.chunks.push(new Uint8Array([v & 0xff]));
    return this;
  }

  writeU16LE(v: number): this {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, v & 0xffff, true);
    this.chunks.push(b);
    return this;
  }

  writeU32LE(v: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v >>> 0, true);
    this.chunks.push(b);
    return this;
  }

  writeStrLE(cp950Bytes: Uint8Array): this {
    this.writeU32LE(cp950Bytes.byteLength);
    this.chunks.push(cp950Bytes.slice());
    return this;
  }

  toBytes(): Uint8Array {
    const total = this.chunks.reduce((acc, c) => acc + c.byteLength, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of this.chunks) {
      out.set(c, off);
      off += c.byteLength;
    }
    return out;
  }
}

// 5. 構建 multisvr.ssd (S->C 1, 0x005D782C) 內層小端序串流並回應 sub_5A1E40 (C->S 0 -> S->C 189, 2, 1, 53)
export function buildMultiSvrRawStream(serverIp: string, tcpPort: number): Uint8Array {
  const ip = serverIp.split(".").map((x) => Number(x) & 0xff);
  // in_addr 記憶體佈局 [ip[0], ip[1], ip[2], ip[3]] 以 u32 LE 寫入
  const ipInAddrLE = ((ip[3]! << 24) | (ip[2]! << 16) | (ip[1]! << 8) | ip[0]!) >>> 0;

  const s = new SmartStreamWriter(); // 注意：CISmartStream 內部必須使用 Little-Endian！
  s.writeU8(1); // world_count = 1
  s.writeStrLE(new TextEncoder().encode("HappyWorld"));
  s.writeStrLE(new TextEncoder().encode("TW v22 Server"));
  s.writeU32LE(0); // world_flags = 0
  s.writeU16LE(1); // gateway_count = 1
  s.writeU32LE(ipInAddrLE);
  s.writeU16LE(tcpPort);
  s.writeU8(0); // world_idx = 0
  s.writeU8(0); // default_world_idx = 0
  return s.toBytes();
}

export function handleSyncInitC2S0(
  session: BnbTcpSession,
  req: PacketReader,
  serverIp: string,
  tcpPort: number,
): Uint8Array[] {
  const _opcode = req.readU16(); // 0
  const _imgCrc = req.readU32();
  const _sysStrCrc = req.readU32(); // 官方 csysstr.ssd = 0xE734D04F
  const _multiSvrCrc = req.readU32();
  const _filterCrc = req.readU32(); // 官方 filterstr.ssd = 0x000E496D

  const p189 = session.encodeS2CPacket(new PacketWriter(3, 189).writeU8(0).toBytes());
  const p2   = session.encodeS2CPacket(new PacketWriter(3, 2).writeU8(0).toBytes());
  // S->C 1 (0x5D7E8E) 依次讀取 3 組條件串流：[u8(1), SmartStream(multisvr), u8(0), u8(0)]
  const p1   = session.encodeS2CPacket(
    new PacketWriter(3, 1)
      .writeU8(1)
      .writeSmartStream(buildMultiSvrRawStream(serverIp, tcpPort), true)
      .writeU8(0)
      .writeU8(0)
      .toBytes(),
  );
  const p53  = session.encodeS2CPacket(new PacketWriter(3, 53).writeU8(0).toBytes());
  return [p189, p2, p1, p53];
}
```

#### (6) `src/assets/pack-loader.ts` —— `Pack ver 1.5` (`Fx.idx` / `Fx.idd`) 多項式解密載入器

```typescript
import { ccrc32 } from "../crypto/crc";

export interface PackEntry {
  path: string;
  offset: number;
  size: number;
  maskId: number;
  crc32: number;
}

export const PACK_SEED_FX = 0x719cab30;
export const PACK_SEED_CHAR_EMO = 0x05b201fc;

const big5 = new TextDecoder("big5");

// 對應 CA.exe 0x00673110 (.idx 鏈式 XOR 解密與目錄解析)
export function parsePackIdx(idxBytes: Uint8Array, seed: number): Map<string, PackEntry> {
  const nWords = idxBytes.byteLength >>> 2;
  const plain = new Uint8Array(nWords * 4);
  const sView = new DataView(idxBytes.buffer, idxBytes.byteOffset, nWords * 4);
  const dView = new DataView(plain.buffer);

  let prev = 0;
  for (let i = 0; i < nWords; i++) {
    const s = sView.getUint32(i * 4, true);
    const d = i === 0 ? ((seed ^ s) >>> 0) : ((prev ^ s) >>> 0);
    dView.setUint32(i * 4, d, true);
    prev = d;
  }

  let off = 0;
  const _zero = dView.getUint32(off, true); off += 4;
  const ver = dView.getUint32(off, true); off += 4;
  if (ver !== 15) throw new Error(`Unsupported Pack version: ${ver}`);
  const count = dView.getUint32(off, true); off += 4;

  const entries = new Map<string, PackEntry>();
  for (let i = 0; i < count; i++) {
    const pathLen = dView.getUint32(off, true); off += 4;
    const relPath = big5.decode(plain.subarray(off, off + pathLen)).replaceAll("\\", "/");
    off += pathLen;
    const iddOffset = dView.getUint32(off, true); off += 4;
    const size = dView.getUint32(off, true); off += 4;
    const maskId = dView.getUint32(off, true); off += 4;
    const crc = dView.getUint32(off, true); off += 4;
    entries.set(relPath, { path: relPath, offset: iddOffset, size, maskId, crc32: crc });
  }
  return entries;
}

// 對應 CA.exe 0x006731A0 (.idd 四次多項式鏈式 XOR 解密與 CCRC32 驗證)
export function extractPackFile(iddBytes: Uint8Array, entry: PackEntry): Uint8Array {
  if (entry.maskId === 0) {
    return iddBytes.subarray(entry.offset, entry.offset + entry.size);
  }
  const alignedSize = (entry.size + 3) & ~3;
  const nWords = alignedSize >>> 2;
  const outBuf = new Uint8Array(alignedSize);
  const sView = new DataView(iddBytes.buffer, iddBytes.byteOffset + entry.offset, alignedSize);
  const dView = new DataView(outBuf.buffer);

  let prev = (entry.maskId ^ sView.getUint32(0, true) ^ 0x9c6c95ce) >>> 0;
  dView.setUint32(0, prev, true);

  for (let i = 1; i < nWords; i++) {
    const i2 = Math.imul(i, i);
    const tail = Math.imul((i + 966) | 0, (i + 2020) | 0);
    const poly = Math.imul(i2, tail) >>> 0;
    prev = (prev ^ sView.getUint32(i * 4, true) ^ poly ^ 0x9c6c95ce) >>> 0;
    dView.setUint32(i * 4, prev, true);
  }

  const plain = outBuf.subarray(0, entry.size);
  const calc = ccrc32(plain, entry.maskId);
  if (calc !== entry.crc32) {
    throw new Error(`Pack CRC32 mismatch on ${entry.path}: got 0x${calc.toString(16)}, expected 0x${entry.crc32.toString(16)}`);
  }
  return plain;
}
```

---

### 9.4 開發與測試檢核清單 (Implementation Verification Checklist)

1. **`CPacketSocket` 封包框架對拍驗證**：確認新連線初始化 `rxSeq = 40`、`txSeq = 40`，主連線送出 `buildMainConnectFrame()` 後 `txSeq` 推進為 `43`（`rxSeq` 仍為 `40` 等待 `C->S 0`），且常規封包嚴格遵循 C->S `Degree 2`（2-byte 長度 + `u16 BE opcode` + `ccrc8(plain, seq & 0xFF)`）與 S->C `Degree 3`（4-byte 長度 + `u16 BE opcode` + `ccrc8(plain, seq & 0xFF)`），每包雙向獨立執行 `seq = (seq + 3) >>> 0`。
2. **嚴格區分 `CPacket` 大端序與 `CISmartStream` 小端序**：確認一般封包欄位使用 `PacketWriter`（大端序 + XOR、`u16 BE` 字串長度前綴），而所有 `SmartStream` 內部負載（如 `multisvr.ssd`、`channel2_??.ssd`、`fxdynimginfo.ssd`、`fxdynmapinfo.ssd`）皆使用 `SmartStreamWriter`（**Little-Endian 無混淆、`u32 LE` 字串長度前綴**），且 `S->C 1` 尾端補齊兩個 `u8(0)`！
3. **`sub_5A1E40` 同步四連包順序不可顛倒**：收到 `C->S 0` 後，**必須嚴格依序送出 `S->C 189` -> `S->C 2` -> `S->C 1` -> `S->C 53`**（客戶端以阻塞式 `sub_5D80FF` 逐包比對 Opcode，任一順序錯誤或超過 `10,000 ms` 將直接斷線）。
4. **UDP 埠與探測**：Login／Channel UDP 預設為對應 TCP 埠加 1（可獨立設定）；Server 回顯 op 2/5 單一 frame。客戶端路徑與舊 Server CRC 範例及限制見 §3.2，實際解鎖效果尚未驗證。
5. **台灣版 `perm(28) == 0`、`perm(16) == 1` 與資源表校驗**：
   * 序列化 `UserItem` (`0x597611`) 時嚴格固定寫入 9 個欄位（不可多寫第 10 個 `u8`）；
   * 支援 `C->S 316` -> `S->C 0` (`magic = 11`) -> `C->S 38` + `C->S 318` / `S->C 263` -> `C->S 317` 遊戲內商城直連閉環；
   * 啟動時透過 `parsePackIdx` + `extractPackFile` 載入 `Fx.idd` 內 `BomberAttr.i16`（11 角色）、`ItemAttr.i16`（12 坐騎 + 131 道具）、`TileInfo/TileInfoList`（899 筆 XML 地磚碰撞定義：`0=空地/地板`、`1=不可破壞硬牆`、`2=可破壞軟磚/可推箱`、`3=可穿越草叢`；空地格值為 `0xFFFFFFFF`）與全部 319 張 `Map/*.i16`（含 `fixedDrops`、`patrolPaths` 與 15 張 PvE 地圖之 `monsterSpawns`）。
6. **大廳/聊天/房間/社交與市場關鍵二進位對齊 (`Wave 3 CA.exe.c Audit`)**：
   * **聊天 `S->C 21` (`0x004B070C` & `0x004F45E8`)**：大廳/備戰室與對戰內皆嚴格解析**單一合併字串** `str "${senderNickname} : ${message}"`（以 `" : "` 切分說話者以繪製頭頂對話框）+ `u8 styleOrScope`（`0`=一般白字對話+頭頂氣泡、`1`=金黃色系統公告 `RGB(255,216,0)`）。
   * **大廳房間槽位索引 `dispIdx` (`0x004C1AC6`)**：`S->C 80` (`sub_4C455D`)、`S->C 81` (`0x004C4635`, 首 byte `0`=成功)、`S->C 82`、`S->C 85`、`S->C 86` 統一使用 0-based `dispIdx = roomNo - 1`，且建房/進房前必先確保客戶端已收到該 `dispIdx` 之 `S->C 82` 房間卡。
   * **情侶 / 任務 / 自由市場**：`S->C 250` (`0x005BBF91`) 無伴侶時僅送 `[u8(0)]`、有伴侶時送 `[u8(1), u8(1), u8 ringType(1..6), str partner, u16 days, str msg]`；`S->C 252` (`0x005BBD3E`) 結為情侶狀態碼固定為 `12`；`S->C 259` (`0x005C0289`) 格式為 `[u32 cnt, cnt × [u32 rewardId, u32 amount]]`；`S->C 272 / 275` (`0x00570D2A` / `0x00570E5B`) 第 2 個 `u32` 必須為存在於 `fxstock.ini` 之 `shopItemId`（通過 `sub_597E6F` 檢查）。
7. **5 秒防作弊心跳**：背景處理 `C->S 14`（檢核第二個 `u32 == 0x573479B4`）並回傳 `S->C 18`，確保長時間掛網於大廳或房間不會被客戶端判定逾時。
8. **備戰室 `CPrepareStage` UI 鎖定解鎖、密語、找人、好友名單、信箱與怪物討伐賞金對齊 (`Wave 4 CA.exe.c Audit`)**：
   * **`CPrepareStage` 進房完整結構 `S->C 102` (`CSlotStage::sub_4B89E4` -> `0x004376E4`)**：`CSetPlayerPacket` 尾端**必須緊接串寫 `CSlotAccessoryPacket` (`0x00437484`)**（空裝時亦須補齊 9 bytes 零值尾端，否則客戶端解析 `a2 + 44` 時發生讀取溢位）。
   * **`CPrepareStage` 狀態鎖定 `*(this + 1988)` 精確解鎖配對**：
     - 房名更新為 **`S->C 114 [str title]` (`0x004D56AA`)**（切勿誤送 `S->C 110` `0x004D54B1`，該包為 `"BanAgree"` 投票踢人視窗）；密碼變更 `C->S 97` 回傳 **`S->C 231 [u8(1)]` (`0x004D3FD6` `"PwdChangedSuccess"`)**。
     - 隊伍顏色切換 `C->S 88` 必回 **`S->C 105 [u8 ((slotIdx << 4) | (team & 0x0F)), u8 ready, u8(0xF0)]` (`0x004D4434`)**（高位 nibble 為 `slotIdx`、第 3 byte 填 `0xF0` 表示無交換對象並解鎖狀態 `6`；若填 `0x00` 會覆蓋 0 號位準備狀態）。
     - 準備切換 `C->S 90` 必回 **`S->C 107 [u8 ((slotIdx << 4) | ready)]` (`0x004D2888`)** 以解鎖非房主端 `*(this + 1988) == 2`（僅送 `S->C 104` 只解鎖狀態 `4`）。
     - 房間內穿戴紙娃娃 `C->S 99` **嚴禁回傳 `S->C 99 [u16(11)]`**（`0x004B9D81` 會強制將客戶端踢回 Stage 11 大廳！該封包僅用於踢人 `C->S 86/91` 後將被踢者導回大廳），應回傳 `S->C 78` 並廣播 **`S->C 121 [u8 slotIdx, u16 cnt, cnt × [u32 slotCat, u32 itemUid, u32 shopItemId]]` (`0x004B4780`)**（第 3 個 `u32` 必為有效 `fxstock.ini` `shopItemId`）。
     - 單人練習 AI 機器人設定 `C->S 95` 對應 **`S->C 115 [u8 slot, u8 enabled, u8 team, u8 bomberId, u16 aiCode, u8(1)]` (`0x004D2190`)**；個人房間預設角色 `C->S 103` 回傳 **`S->C 198 [u32 bomberId, u8(0)]` (`0x00546BE3`)**。
   * **密語 (`C->S 20`)、找人 (`C->S 16 -> S->C 71`)、好友 (`C->S 72/66 -> S->C 66`)、信箱 (`C->S 297..300 -> S->C 242..246`) 與怪物賞金 (`S->C 120`)**：
     - 密語 `C->S 20 [str target, str msg]`：對象在線送 **`S->C 23 [str "${sender} : ${msg}"]` (`0x004A8727`)**，離線回 **`S->C 24 [u8(0), str target]` (`0x004AE106`)**。
     - 查詢玩家位置 `C->S 16` 回 **`S->C 71` (`0x004ACB63`)**（切勿誤送 `S->C 73` `"AskExYesOrNo"` 交易邀請）。
     - 傳訊信箱 `C->S 297` 寄信回 `S->C 242 [u8(10)]` 並向收件者推播 `S->C 246 [u8(1)]` (`"NM/Dlg_NM-ListBt_MailNew"`)、`C->S 298` 收件匣回 `S->C 243` (`sub_op = 15`)、`C->S 299/300` 刪信回 `S->C 244/245`。
     - PvE 擊殺怪物/首領時發放 Lucci 並廣播 **`S->C 120 [u8(8), u16 bonusLucci, u8 killerSlot, str monsterName]` (`0x004AA868` `"BossKillLucciBonus"`)**。
9. **1對1 玩家交易室 `CExchangeStage` (`0x0055C714`) 與對戰內 `CGameStage` 進階道具/模式機制 (`Wave 5 CA.exe.c Audit`)**：
   * **大廳交易邀請與進入 `CExchangeStage` (`C->S 70` `0x004ABBDE` ⇄ `S->C 73` `0x004AF840`)**：
     - 發起邀請 `C->S 70 [u8(0), str targetNick]`：目標不在線回 `S->C 73 [u8(5), str targetNick]` (`"AskExNoUser"`)、忙碌中回 `[u8(8), str]` (`"AskExBusy"`)、雙人分割畫面回 `[u8(9), str]` (`"AskEx2PUser"`)；目標可用則向目標送出 **`S->C 73 [u8(0), str requesterNick, u8(0)]` (`"AskExYesOrNo"`)**。
     - 拒絕邀請 `C->S 70 [u8(2), str requesterNick]`：向發起者回傳 `S->C 73 [u8(2), str responderNick]` (`"AskExAnswerNo"`)。
     - 同意邀請 `C->S 70 [u8(1), str requesterNick]`：向發起者回 `[u8(1), str]` (`"AskExAnswerYes"`)，建立專屬雙人交換室（不廣播大廳 `S->C 82` 對戰房卡），並向雙方送出 **`S->C 73 [u8(3), u16 roomNo, u32 roomUid]`**（驅動客戶端切換至 `CExchangeStage`）、雙槽位 `S->C 102` 與 `S->C 127 [u8(12)]` (`"ExJoined"`)。
   * **`CExchangeStage` 密碼解鎖、上架報價與原子交換 (`C->S 101 / 100 / 106` ⇄ `S->C 130 / 128 / 126 / 127`)**：
     - 交易密碼解鎖 `C->S 101 [str pw]` -> 回傳 **`S->C 130 [u8(1)]` (`0x0055B611`)** 並廣播 `S->C 127 [u8(1), str nick]` (`"ExUnlocked"`)。
     - 擺放報價 `C->S 100 [u8(3), u32 lucci, u8 cnt(<=6), cnt × CStockInfo(20B)]` (`0x0055CF70`)：檢核餘額（超額回 `S->C 127 [u8(17)]` `"ExIllegalLucci"`）與道具所有權後，廣播 **`S->C 128 [u8 slotIdx, u32 lucci, u8 cnt, cnt × [u32 id, raw(16) sysTime]]` (`0x005578FF` + `0x0055D805`)** 與 **`S->C 126 [u8 slotIdx, u8(4), str nick]` (`"ExConfirm"`)**。
     - 伺服器將 `C->S 100 [u8(2)]` 作為交易確認（客戶端交易對話框亦可發送子碼 5，伺服器未專門處理）：首方按下回 `S->C 127 [u8(9)]` (`"ExWaitExchange"`) 並通知對方 `[u8(8), str nick]` (`"ExExchangePressed"`)；雙方皆確認後以 **SQLite Transaction** 原子轉移 `user_items.owner_uid`（同步卸除裝備槽 `equipped_slot = 0`）、扣除 **5% Lucci 交易稅** 並寫入 `trade_logs`，向雙方回傳 **`S->C 127 [u8(14), str partnerNick, u32 netLucci, u32 taxLucci]` (`0x00559DCC` `"ExLucciTax"`)**；客戶端會以第一金額減第二金額作顯示，而伺服器第一金額已扣稅，顯示可能重複扣稅 與最新 `S->C 16` + `S->C 197`；離開交換室 `C->S 106 / 83` 通知對向 `[u8(11)]` (`"ExLeaved"`) 並送 `S->C 99 [u16(11)]` 返回大廳。
   * **`CGameStage` (`0x004F672F`) 對戰內進階機制對齊**：
     - **對戰表情氣泡 (`C->S 122 -> S->C 122`)**：對戰中按表情鍵送出 `C->S 122 [u8 slotIdx, str emoCode]`，廣播 `S->C 122 [u8 slotIdx, u32 uid, str emoCode]` (`0x004BB3AE`)。
     - **飛鏢遠程刺破水球 (`CGODart` `C->S 124 / 113[5] -> S->C 145`)**：廣播 **`S->C 145 [u8(0), u16 px, u16 py, u8 dir(0..3), u16 slotIdx]` (`0x004EA9CC`)** 並沿 `dir` 射線偵測首顆水球立即觸發權威十字連鎖引爆。
     - **坐騎拾取與替身擋水泡 (`S->C 142` `0x004EB01C`)**：拾取貓頭鷹/烏龜/飛碟 (`itemTypeId = 6..8`) 或 `C->S 128` 同步騎乘狀態並廣播 `S->C 142 [u8 slotIdx, u8 colX, u8 rowY]`；騎乘狀態遭水柱命中時優先犧牲坐騎（發送 `S->C 142` 解除坐騎且玩家免於受困水泡）。
     - **復活戰 (`gameMode = 1`) 與驟死落磚 (`S->C 154`)**：復活戰陣亡排程自動重生或由 `C->S 125 [u8 colX, u8 rowY, u8 spawnIdx, u8 slotIdx]` 觸發廣播 **`S->C 156` (`0x004ECDDB`) + `S->C 157 [u8 slotIdx]` (`0x004ECEF0`)**；進入 `suddenDeathSec` 後沿外圍螺旋落磚並廣播 **`S->C 154 [u8 colX, u8 rowY, u8(0x11)]` (`0x004ECD11`)**。
     - **Server PvE 傷害解讀與 `CNetSyncMan` 22B `C->S 136` 防誤判**：`C->S 115`／`116` 的已檢視呼叫點分別寫 `[u16,u16]`／`[u8,u16]`，業務語意待確認。`117` 的已檢視對戰腳本路徑以第二個 u16 表示事件，Server 在 Game 階段暫不處理，避免錯誤扣血；真正腳本事件功能尚未實作。而長度 22 bytes 之 `C->S 136 [u16, raw(20)]` (`0x00578D66`) 為網路同步遙測封包，必須過濾以免誤扣怪物血量。
10. **自由市場 `CUserMarketStage` (`0x00574380`)、個人資訊 `CUserInfoDlg` (`0x0053DEEA`)、任務日誌 `S->C 248` (`0x00551D3C`)、樂爆轉蛋機 `CGachaponDlg` (`0x005C279C`)、民主投票踢人 (`0x004DCA51`) 與全服大聲公 (`S->C 77`) 二進位完全對齊 (`Wave 6 CA.exe.c Audit`)**：
   * **自由市場 `CUserMarketStage` 完整生命週期 (`C->S 320..330, 82` ⇄ `S->C 270..282`)**：
     - **進入市場 (`C->S 321`)**：依序回傳 **`S->C 270 [u32 availSlots]`** (`0x0056FA9A` 剩餘可上架格數，預設上限 10 格)、**`S->C 271 [u32 unsettledLucci]`** (`0x00573FF8` 待領取售出收益) 與 **`S->C 272`** 首頁商品列。
     - **商品列與搜尋結果結構 (`S->C 272` `0x00570D2A` & `S->C 275` `0x00570E5B`)**：`[u16 cnt, cnt × [u32 listingUid, u32 shopItemId, str sellerNick, u32 price, u16 remainHours]]`（第 3 欄位為 `str sellerNick`，第 5 欄位為 `u16` 剩餘時數/數量，不可誤寫 8-byte `f64`；`S->C 275` 若 `cnt == 0` 則顯示 `"UMItemNotFound"`）。
     - **上架登錄 (`CRegisterItemDlg` `C->S 326 [u32 itemUid, u32 sellPrice]` `0x005753E3` / `C->S 320`)**：自賣家背包託管道具並回傳 **`S->C 273 [u16 errCode, u32 itemUid]` (`0x0057566D`)**（`0`=`"UMSuccessRegisterItemToMarket"`、`10`=`"UMExceedLimitRegisterItem"`）與更新後 `S->C 270`。
     - **取消下架 (`C->S 327 [u32 listingUid]` `0x0056EE29`)**：歸還賣家背包道具，回傳 **`S->C 274 [u16(0), u32 listingUid]` (`0x00570FB8` `"UMSuccessStopSelling"`)**、`S->C 277` 與全場下架廣播 **`S->C 280 [u32 cnt, cnt × u32 listingUid]` (`0x0056FCBA`)**。
     - **一口價購買 (`C->S 330 [u32 listingUid]` `0x00577C7E`)**：扣除買家 Lucci 並授予道具，向買家回傳 **`S->C 277 [u16(0), u32 shopItemId, u32 newLucci, raw(8) expireVariantTime]` (`0x0057750A`)**；賣家端扣除 **5% 市場手續費** 後記入待領收益 (`settled = 0`)，若賣家在線即時推播 **`S->C 279 [str sellerNick, u32 cnt, cnt × [u32 shopItemId, u32 netLucci]]` (`0x004AD6BC` `"UMItemSold1"`)** 與更新後 `S->C 271`。
     - **待領收益摘要 (`C->S 322 / 323 -> S->C 282` `0x004BAD83`) 與領取收益 (`CChangeLucciDlg` `C->S 329 [u8 lp, u32 reqLucci]` `0x00573F64 -> S->C 276`)**：`S->C 282` 結構為 `[u16 cnt, cnt × u32 shopItemId, u32 totalNetLucci]`；`C->S 329` 結算入帳後回傳 **`S->C 276 [u16(0), u32 newUserLucci, u32 remainProceeds]` (`0x0057407F` `"UMSuccessChageLucci"`)**。
   * **個人資訊卡三封包聯動 (`CUserInfoDlg` `0x0053DEEA` + `0x0054055D`)**：開啟玩家資料視窗時客戶端同時發送 `C->S 68 + 290 + 293`：
     - `C->S 68 -> S->C 70`：基礎等級/階級/Lucci/公會摘要；
     - **`C->S 290 [str nick] -> S->C 221` (`0x0053E0E5`)**：3D 角色預覽 (`CGOAvatar`) 與戰績：`[u8 propCnt, propCnt × [u8 idx, u16 val], u16 level, u8 hasCouple, u16 equipCnt, equipCnt × u32 shopItemId, u16 extraCnt, extraCnt × u32 id, u32 wins, u32 lossesAndDraws]`；
     - **`C->S 293 [str nick] -> S->C 222` (`0x0053EC90`)**：`[str bioText]`（顯示公會職稱、情侶伴侶與天梯積分自介）。
   * **任務日誌 `"OnShowQuest"` (`C->S 311 -> S->C 248` `0x00551D3C` + `sub_5503B8`)**：`S->C 248` 並非排行榜，其真實結構為 `[u8 localPlayerIdx, u32 activeQuestId, u32 count, count × raw(28) QuestRecord]`（每筆 `28 bytes` Little-Endian：`[u32 questId, u32 progress, u32 target, u32 rewardLucci, u32 rewardExp, u32 claimed, u32 serialNo]`，且必須依 `offset 0` 之 `questId` **遞減排序** 以符合 `sub_5C58AA` 渲染順序）。
   * **樂爆轉蛋機 `CGachaponDlg` / `"BasketDlgDefault00"` (`0x005C279C`, `esfn.ssd` `"Basket00"`)**：
     - 查詢轉蛋池 `C->S 313 [] -> S->C 258 [u32 cnt, cnt × [u32 basketId, u32 ticketShopId, u32 val, str desc]]` (`0x005BFEF4`)；
     - 查詢獎品預覽 `C->S 314 [u8 lp]` / `C->S 315 [u32 basketId, u8 lp] -> S->C 259 [u32 cnt, cnt × [u32 shopItemId, u32 qty]]` (`0x005C0289`)；
     - 投券抽獎 `C->S 312 [u8 lp, u32 ticketShopId, u32 basketId] -> S->C 257` (`0x005C1FAF`)：`[u8(1), u32 ticketShopId, str msg, SmartStream(單筆 21 欄位 LE ShopItem `sub_588ED2`), u32(bonusCnt + 1), bonusCnt × [u32 shopItemId, u32 qty]]`，並同步寫入 SQLite `user_items` 背包。
   * **備戰室民主投票踢人 (`CPrepareStage` `C->S 91 / 92` ⇄ `S->C 110 / 111`)、旁觀者模式 (`C->S 98`)、全服大聲公 (`C->S 289 -> S->C 77`) 與 GM 處分 (`C->S 337`)**：
     - 3 人以上房間發起投票 `C->S 91 [u32 targetUid, u8 slot]` -> 發起者回 `S->C 111 [u8(0)]` (`"SendBanMsg"`)、其餘房員收 **`S->C 110 [u32 targetUid, str targetNick]` (`0x004D54B1` `"BanAgree"`)** -> 房員投票 `C->S 92 [u32 targetUid, u8 agree]` -> 全員贊成則廣播 **`S->C 111 [u8(2), str targetNick]` (`"BanUser"`)** + `S->C 103` 並將被踢者以 `S->C 99 [u16(11)]` 送回大廳，任一反對則廣播 `S->C 111 [u8(3), str targetNick]` (`"CannotBan"`)。
     - 旁觀切換 `C->S 98 [u8 obsFlag]` 將槽位標記為觀戰隊伍 (`team = 8`)，開局 `startRoomMatch` 時不生成水球實體但全程接收對戰封包。
     - 大聲公 `C->S 289 [str msg]` 與 `POST /api/megaphone` 廣播全服跑馬燈 **`S->C 77 [u8 megType, str "${sender} : ${msg}"]` (`0x004A9245`)**；舊 Server 以預設為 1 的 VIP 欄位授權 `C->S 337` 處分，現一律忽略 337，合法處分暫停。
11. **新版商城 `CShopStageNew` (`0x0053C550`)、個人小屋 `CMyPageDialog` (`0x00549E03`)、優惠序號 `UseItemCoupon` (`S->C 204`)、幸運抽獎卡 (`S->C 255`) 與對戰模式組件 `CSurvivalComponent` (`152/159`) / `CRabbitCatchComponent` (`155`) 二進位對齊 (`Wave 7 CA.exe.c Audit`)**：
   * **`CShopStageNew` 單品購買 (`C->S 270`)、續期 (`C->S 309`)、刪除 (`C->S 271`)、50% 折價回收 (`C->S 283`) 與對話框氣泡刻印 (`C->S 275`)**：
     - 單品購買由 **`C->S 270 [u32 shopItemId, u32 tierIdx]` (`0x0058EAEF`)** 發送、時效續期由 **`C->S 309 [str pass, u32 shopItemId, u32 tierIdx]` (`0x0058B871`)** 發送，成功皆回傳 **`S->C 199 [u8(0), raw(8) expireVariantTime]` (`0x0058EBFE`)**。
     - 刪除背包道具 `"SureToDelete"` 由 **`C->S 271 [u32 itemUid, u32 slotIdx]` (`0x0058013E`)** 發送，伺服器刪除 `user_items` 後必回 **`S->C 202 [u8(2), u32 deletedUid, u32(0)]` (`0x00547038`)**（狀態碼 `2` 代表刪除成功）。
     - 50% Lucci 折價回收 `"SureToSellThis"` 由 **`C->S 283 [u32 itemUid, u32 lp]` (`0x0058BFE0`)** 發送，刪除道具並退還原價 50% Lucci 後回傳 **`S->C 212 [u8(0), str itemName, u32 deletedUid, u32(0), u32 refundLucci]` (`0x00546D3F`)**。
     - 對話氣泡道具自訂文字刻印由 **`C->S 275 [u8 lp, u8 cnt, cnt × [u32 itemUid, str customText]]` (`0x0048ED44` `CShopTextDlg`)** 發送，寫入 SQLite `user_items.memo`（對應客戶端 `UserItem + 108` 字串欄位）。
   * **優惠序號兌換 `"UseItemCoupon"` (`C->S 280 -> S->C 204` `0x0053A6F1`) 與嚴禁誤送 `S->C 201` (`0x0058C8EA`)**：
     - 經反編譯確認：`S->C 201` (`0x0058C8EA`) 會最小化遊戲視窗並呼叫 `ShellExecuteA("open", ...)` 開啟外部儲值網頁！真實優惠序號回應封包為 **`S->C 204` (`0x0053A6F1` `"UseItemCoupon"`)**：
       - 兌換成功：`[u8(1), u32 entryCnt, raw(8) serverNowVariantTime, entryCnt × [u32 shopItemId, u32 qty, u32 validDays, u32 extra]]`，同步以 SQLite `coupons` + `coupon_redemptions` 原子紀錄單帳號限領一次、發放道具與 Lucci（並提供 GM 後台 `GET/POST /api/coupons` 即時建碼 API）；
       - 無效或重複兌換：`[u8(0), u32(0), raw(8) serverNowVariantTime]`。
   * **商城送禮回應 `S->C 238` (`0x00537B1C` -> `0x0058EBFE`)、購物車結帳 (`C->S 288` + `C->S 337 ["/sc", "UpdateFxItem"]`)、幸運抽獎卡 (`C->S 307 -> S->C 255`) 與自由市場按鈕切換 (`C->S 319 -> S->C 269`)**：
     - `S->C 238` 首欄位直接為 `str targetNameOrMsg`（**無前置 `u8`**），完整結構為 `[str targetName, u32 shopItemId, raw(8) serverNowVariantTime, u8 resultCode(0=成功, 23=查無玩家, 1=失敗), (若 0: raw(8) expireVariantTime)]`。
     - `CShopStageNew` 購物車結帳 (`0x0053809C`) 送出 `C->S 288 [u32 lp, u32 cnt, cnt × [u32 shopId, u32 tier, u32 payCurrencyFlag]]` 後緊接著送出 `C->S 337 [str "/sc", str "UpdateFxItem"]`，Server 現一律忽略 `337`，該稽核原本也未作持久化處理；商城結帳本身仍由 288 處理。
     - 幸運抽獎卡翻牌 `C->S 307 [u32 ticketUid]` (`0x005C3330` `"RollingGachaponCard%d"`) 回傳 **`S->C 255 [u8(1), u32 ticketUid, str msg, SmartStream(單筆 ShopItem), 4 × [u32 shopItemId, u32 qty]]` (`0x0053BBD8`)**；點擊大廳 `BtUserMarket` (`ID=30`) 送出 `C->S 319` 回傳 **`S->C 269 [u8(1)]` (`0x004BC642`)** 觸發 `sub_5AAA5C(..., 20)` 進入自由市場 Stage。
   * **個人小屋 `CMyPageDialog` (`0x00549E03`) 與對戰模式專屬組件 (`CSurvivalComponent` `0x00507451`、`CRabbitCatchComponent` `0x00523C6A`、`CGOTileStaticLucci` `0x0050CC40`)**：
     - 開啟個人小屋 `C->S 289 [str targetNick]` (`0x00549904`) 推播 `S->C 224` + `S->C 248`；修改自介 `C->S 65 [str bio]` / `C->S 292 [u8 lp, str bio]` (`0x005495CD`) 寫入 `accounts.bio_text` 並於 `C->S 293 -> S->C 222` 呈現。
     - 生存復活戰 (`gameMode = 1`, `CSurvivalComponent`)：擊殺時廣播 **`S->C 152 [u8 victimSlot, u8 killerSlot, u8 victimDeaths, u8 killerKills, u8 killerStreak]` (`0x00507072`，驅動頭頂擊殺數字特效)** 與 **`S->C 159 [u8 victimSlot, u8 remainLives, u32 respawnDelayMs]` (`0x0050676D`)**，並支援 `C->S 144 [u8 slotIdx]` (`0x00506A9B`) 立即復活。
     - 抓兔/皇冠爭奪戰 (`gameMode = 2`, `CRabbitCatchComponent`)：開局於地圖中央生成皇冠、拾取/受困搶奪與每秒計分皆廣播 **`S->C 155 [u16 carrierSlot(0..7|0xFFFF), u16 dropPxY, u16 dropPxX, u16 scoreTeamIdx, u16 teamScore]` (`0x00523C6A` `"Mp3/Rabbit_HurryUp"`)**，累積滿 100 分權威結算 `S->C 148`；拾取地圖金幣 `C->S 133` 同步推播 `S->C 165` 與問號金幣通知 **`S->C 214 [u32(2), u32 gainedLucci, u32(0)]` (`0x005396F0`)**。
12. **隊長擒王 `CCaptainComponent` (`0x004FDCF0` + `S->C 148` `0x004FE874`)、定時炸彈輪盤 `CTimebombComponent` (`0x00509CA8` + LE `S->C 183` `0x004379BA`)、領地佔領 `CBulaComponent` (`0x004F9765` `S->C 178/179`)、12人聊天咖啡廳 `CChattingStage` (`Stage 17` `0x004B6418`)、房間詳情彈窗 `CRoomDetailInfoDialog` (`S->C 83` `0x004C3DEB`)、公會備戰徽章 `CPrepareStageGuild` (`S->C 87` `0x004CF9D8`) 與商城/防外掛安全閘門 (`261/301, 281->332, 284->333, 182->145, 184`) 二進位完全對齊 (`Wave 8 CA.exe.c Audit`)**：
   * **`CA.exe` `sub_4F8260` (`0x004F8260`) 正統對戰模式分派表對齊**：
     - 完整相容客戶端正統模式編號與既有測試編號：`0`=一般/團體對戰、`4 / 2`=抓兔皇冠戰 (`CRabbitCatchComponent`)、`2 (subRule=2 | bula*)`=領地佔領戰 (`CBulaComponent`)、`10 / 1`=生存復活戰 (`CSurvivalComponent`)、**`12`=隊長擒王戰 (`CCaptainComponent`)**、**`13`=定時炸彈輪盤傳遞戰 (`CTimebombComponent`)**、`14 / 3`=合作闖關怪物戰 (`CStageClearComponent`)、`15`=單人練習場。
   * **隊長擒王模式 `CCaptainComponent` (`gameMode = 12`, `0x004FDCF0`) 與 `CGOGameResultCaptain` (`S->C 148` `0x004FE874`)**：
     - **備戰室自動選任隊長 (`sub_4B7272` `0x004B7272`)**：各隊伍最早佔據之玩家槽位自動標記 `isCaptain = 1`（個人戰 `team = 0` 則每位參戰者皆為隊長）；進房 `S->C 102` (`0x00437337` `*(this+36)` & `*(this+40)`)、開關槽/準備 `S->C 104` (`0x004D9D08` 第 5 byte) 與換隊 `S->C 105` (`0x004D4434`：`[(slot<<4)|team, u8 isCap, (otherSlot<<4)|otherCap]`，無變動填 `0xF0`) 全程同步隊長旗標。
     - **擒賊先擒王即時結算與 `S->C 148` 專屬尾端**：對戰中只要敵隊所有隊長陣亡（即便敵隊一般隊員仍存活），`checkMatchCompletion` 立即觸發勝利結算！且於 **`S->C 148` (`sub_4F2F8B` `L234558 -> 0x004FE874`)** 中，**僅針對有人佔用之 `n2_3 == 1` 槽位**（空槽 `n2_3 == 0` 僅寫單一 `u8(0)`，嚴禁附加尾端！）於 `u32 totalLucci` 後緊接寫入 **`[u8 isCaptain, u32 bonusMarker]`**（勝利方隊長填 `1`，其餘填 `0xFFFFFFFF`）。
   * **定時炸彈輪盤傳遞模式 `CTimebombComponent` (`gameMode = 13`, `0x00509CA8`) 與 `PTimebombServer` (`S->C 183` `0x004379BA`) 端序陷阱修正**：
     - **`S->C 183` 採用 4-byte Little-Endian `u32LE` (`sub_697640` 原生記憶體讀取)**，與 `C->S 146` 之 `u8` 子指令完全不同：
       - `subOp == 1` (`CTimebombState::sub_50BE5B` 啟動輪盤抽籤)：`[u32LE(1)]`；
       - `subOp == 2` (`CTimebombDetermining::sub_50BAB2` 輪盤停於首位持彈者)：`[u32LE(2), u32LE(holderSlot)]`；
       - `subOp == 3` (`CTimebombDetermined::sub_50B8CD` 碰撞傳遞炸彈)：`[u32LE(3), u32LE(newHolderSlot)]`（由客戶端碰撞 `C->S 146 [u8(5), u32BE newHolderSlot]` `0x0050B796` 觸發，含 150ms 防彈跳冷卻）；
       - 引信倒數歸零（20Hz 計時器或 `C->S 146 [u8(4)]`）權威引爆當前持彈者（廣播 `S->C 144` 死亡封包），若場上仍餘 2 隊以上則自動啟動下一輪 `S->C 183 [u32LE(1)]` 輪盤，否則立即結算 `S->C 148`！
   * **領地佔領模式 `CBulaComponent` (`0x004F9765` -> `S->C 178 / 179`)**：
     - 開局隨 `S->C 113` 推播 **`S->C 178 [u8 cnt, cnt × [u8 colX, u8 rowY, u8 slotIdx]]` (`sub_4F934D`)** 初始化各玩家出生格領地；水球十字水柱引爆或 `C->S 139` 佔領新格時即時廣播 **`S->C 179 [u8 slotIdx, u8 cnt, cnt × [u8 colX, u8 rowY], u8 ptsPerTile(10), u8 bonusDropCnt(0)]` (`sub_4F93D6`)**。
   * **12 人聊天咖啡廳 `CChattingStage` (`Stage 17` `0x004B6418`) 與 `CExchangeLobbyStrategy` (`category = 128`) 完整支援**：
     - 經直接比對 `CA.exe` `.rdata` 虛擬函式表 (`0x003B4388` vs `0x003B44CC`) 確認：
       - 一般頻道建房回應 `S->C 79` (`CNormalLobbyStrategy::sub_4CCE53` `0x004CCE53`) 完整結構為 `[u8(0), u16 dispIdx, u32 roomUid, u8 hasPw, u8 gameMode, u8 assignedSlot(0)]`；
       - 咖啡廳頻道 (`category == 128`) 建房請求 `C->S 75` (`0x004CAC9F`) 結構為 `[u8 hasPw, str title, (str pw), u8 localCnt, localCnt × u8 bomber, (u8 themeId)]`，建房成功 `S->C 79` (`CExchangeLobbyStrategy::sub_4CABE3` `0x004CABE3`) 必回 **`[u8(0), u8(1=Stage17), u16 dispIdx, u32 roomUid]`**，進房 `S->C 80` (`0x004CAAEC`) 第 2 byte 非零即自動切換至 `Stage 17: CChattingStage`（12 座位咖啡廳）！
     - **咖啡廳專屬封包差異**：切換佈景 `C->S 87 [u16 themeId]` 廣播 **嚴格 2-byte `S->C 109 [u16 themeId]` (`0x004B20F6`)**（不含 `CPrepareStage` 的 `u32 subOpt`）；座位走動與姿勢 `C->S 95 [u8 slot, u8 seatX, u8 seatY, u16 poseId]` 廣播 **嚴格 6-byte `S->C 115 [u8 slot, u8 seatX, u8(1), u8 seatY, u16 poseId]` (`0x004B17D9`)**；店長離房時向全廳賓客廣播 **`S->C 117 []` (`0x004B609B` `"ChatRoomMasterExit"`)** 並優雅關閉包廂。
   * **大廳房間詳情預覽 `CRoomDetailInfoDialog` (`C->S 67 [u16 dispIdx, u32 roomUid] -> S->C 83` `0x004C3DEB`) 與公會備戰徽章 `CPrepareStageGuild` (`S->C 87` `0x004CF9D8`)**：
     - 當 `roomUid > 0` 時回傳 **`S->C 83`**（查無房間回 `[u8(0)]` `"NotValidRoomInfo"` 解鎖大廳按鈕；有效房間回 `[u8(1), N × (u8(0) | [u8(1), u8 bomberId, str nick, u16 lv, u8 sex, u8 team]), u32 mapId]`，一般房 `N=8`、咖啡廳 `N=12`）。
     - 備戰室含公會成員時推播 **`S->C 87 [u32 cnt, cnt × [u32 slotIdx, u32 guildRank, u32 guildBadge]]` (`0x004CF9D8`，全欄位皆為 4-byte `sub_697580` `u32`！)**。
   * **大廳商城入口閘門 (`C->S 261 -> S->C 261 [u8(1)]` `0x0052A129` + `C->S 301 []`)、GM 房控與防外掛安全探測 (`POST /api/room-control`)**：
     - 點擊大廳 `LB_Bt_Shop` 送出 `C->S 261` 時回傳 **`S->C 261 [u8(1)]`** 放行進入 `CShopStageNew`（若未處理或回 `0` 將彈出 `"CannotConnectToShopServer"`！），關閉商城 `C->S 301 []` 重置隧道狀態。
      - GM 控制台新增 `POST /api/room-control`，支援對指定房間廣播 **`S->C 184 [u8 code]`** (`"AdminControlRoom%d"`)、對戰心跳 **`S->C 182 [] -> C->S 145 [u8(1)]` (`0x004EA141`)** 與全服防外掛區域/記憶體探測 **`S->C 281 [] -> C->S 332 [u32BE(4)]` (`0x004B8F3F`)** + **`S->C 284 [u32 nonce] -> C->S 333 [u32 hash]` (`0x004BAE58`)**。
13. **全客戶端 166 個 C->S Opcode 100.0% 明確覆蓋、1P+2P 單機雙人同螢幕 (`C->S 2/6/31`)、獎勵關卡與連續闖關切換 (`S->C 166` ⇄ `C->S 129/130`)、全 9 組 `CGOGameResult*` PE `.rdata` Vtable `+164` 結算與 AI 電腦人 (`n2_3 = 2`)、刺蝟模式 (`gameMode = 11` `CHedgehogComponent`)、情侶戒指與伴侶資訊卡 (`302..306` ⇄ `250..256`)、台版任務日誌 (`C->S 303 -> S->C 248`) 及階級晉升公告 (`C->S 294 -> S->C 241`) 二進位完全對齊 (`Wave 9 CA.exe.c & PE .rdata Audit`)**：
   * **`CA.exe` 全 166 個真實 C->S Opcode 100.0% 明確路由覆蓋 (`unhandledOpcodes === []`)**：
     - 針對 `CA.exe.c` 所有 `COutPacket` 建構呼叫點逐一交叉比對，補齊最後全部遺漏 C->S 封包：
       - 對戰內封包：**`C->S 111 []`** (`0x004EBAA0` `CGameStage` 載入握手)、**`C->S 112`** (地圖物件同步)、**`C->S 129 [u8(1)]`** (`0x004F5E57` 獎勵關卡結束確認)、**`C->S 130 [u8(1)]`** (`0x004F5EFF` 連續闖關換關確認)、**`C->S 135 [5 × u32]`** (`0x004EA8FA` 20B P2P 遙測)、**`C->S 143 [str petCmd, u8 slot, u8 arg]`** (`0x00587967` 寵物主動技能/破泡救援 -> `S->C 144` sub-op `0x7`)、**`C->S 148 [u8 slotOrNeg1, u32 uid, u8 sub]`** (`0x004EAB99` 結算確認)；
       - 大廳/商城/社群封包：**`C->S 31 [u8 lp(1), keyStr id, keyStr pw]`** (`0x005D8494` 大廳動態加入 2P 副帳 -> `S->C 16` `lp=1`)、**`C->S 284 [] -> S->C 243`** (`0x005CE8CC` `CNexonClubDlg` 公會名冊)、**`C->S 294 [] -> S->C 241`** (`0x004BC2DF` 大廳階級/天梯晉升彈窗查詢)、**`C->S 303 [u8 lp] -> S->C 248`** (`0x005509BE` 台版原生任務日誌查詢，同時支援 `C->S 318` 商城隧道包裝！)、**`C->S 308 []`** (`0x005BFDB5` 關閉轉蛋視窗)、**`C->S 310 [u8 lp]`** (`0x004BD615` `"GiveDelivered"` 禮物送達確認)、**`C->S 315 [u32 basketId, u8 lp] -> S->C 259`** (`0x005BFCE0` 指定轉蛋池預覽)、**`C->S 338 []`** (`0x0058C59B` `CShopStageNew` Cash 餘額重整)。
   * **`sub_4F8260` (`0x004F8260`) 完整對戰模式表補齊**：
     - 完整對齊 `CA.exe` 全部原生模式分支：`0`=一般/團體戰、`1`=`CKartComponent` (`0x005016B5` 跑跑卡丁車聯動競速；`subRule !== 1` 時向下相容測試復活戰)、`2`=`CBulaComponent` (`0x004F9765`)、`3`=`CEvent2004Component` (`0x004FE9BA` 節慶禮物活動；`subRule !== 3` 時相容合作模式)、`4`=`CRabbitCatchComponent` (`S->C 155`)、`10`=`CSurvivalComponent` (`S->C 152/159`)、**`11`=`CHedgehogComponent` (`0x004FFB32` + `CGOHedgehog` `0x005005D5` 刺蝟變身模式：任何隊伍玩家觸碰受困水泡皆可直接刺破擊殺！)**、`12`=`CCaptainComponent` (`0x004FDCF0`)、`13`=`CTimebombComponent` (`0x00509CA8`)、`14`=`CStageClearComponent` (`S->C 160/161/266`)、`15`=`CPracticeComponent`。
   * **獎勵關卡 `CBonusComponent` (`0x004F842F`) 與多關卡連續闖關切換 (`S->C 166` `sub_4F59E4` `0x004F59E4` ⇄ `C->S 129 / 130`)**：
     - 經反編譯 `sub_4F59E4`、`CGOBonusGlyph` (`0x004F588D`) 與 `CGOStageChangeGlyph` (`0x004F574C`) 確認三種嚴格二進位格式：
       - **Mode `1` (進入獎勵金幣關 `CGOBonusGlyph`)**：`S->C 166 [u8(1), u32 rngSeed, u16 bonusMapId, 8 × u8 activeSlotFlags]`，並灑出滿地金幣袋 (`S->C 170`)；獎勵時間結束或收到房主 **`C->S 129 [u8(1)]`** 時切回主關卡；
       - **Mode `0` (自獎勵關卡返回主關卡)**：`S->C 166 [u8(0), u32 rngSeed]`；
       - **Mode `2..5` (合作闖關清怪推進下一關 `CGOStageChangeGlyph`)**：當 `stageNo < maxStages` 且清光場上怪物時不提前結算 `S->C 148`，而是發送 **`S->C 166 [u8(2), u32 nextSeed, u16 nextMapId, u8 nextStageNo]`**，待客戶端回傳 **`C->S 130 [u8(1)]`** 後生成下一關 Boss 與怪物群！
   * **全 9 組 `CGOGameResult*` PE `.rdata` Vtable (`+164`) 結算位元組對齊、公會戰積分與 AI 電腦人 (`n2_3 == 2`)**：
     - 直接解析 `CA.exe` PE `.rdata` 全部 9 組 `CGOGameResult*` 虛擬函式表位移 `+164` (`v5 == 1` 單槽讀取虛擬函式)：
       - 一般人類佔用槽 (`n2_3 == 1`) 固定基底為 **33 bytes**（含 `u32 uid` 至 `u32 totalLucci`，台版 `perm(9)==1` 多 1 個 `u8`）；
       - **`gameMode == 10` (`CSurvivalComponent`)**：無論一般戰 (`CGOGameResultSurvival` `0x005088C4`) 或公會戰 (`CGOGameResultGuildSurvival` `0x00507DE4`)，每個 `n2_3 == 1` 人類槽位尾端皆附加 **2 bytes `[u8 survivalRank(1..8), u8 comboCount]`**！
       - **`gameMode == 12` (`CCaptainComponent`)**：僅於非公會戰 (`isGuildWarResult == 0`, `CGOGameResultCaptain` `0x004FE874`) 附加 **5 bytes `[u8 isCaptain, u32 bonusOrNeg1]`**；若為正式公會戰 (`isGuildWarResult == 1`) 則實體化 `CGOGameResultGuild` (`0x00455E65`，vtable `+164 = 0x0045DF42` 基底函式，**附加 0 bytes**！）。
       - **AI 電腦對手槽 (`n2_3 == 2`, `"AIName"`, `0x004F2F8B` `L234469..234492`)**：嚴格寫入 **`[u8(2), u8 resultCode, u8 kills, u8 saves, u16 bonus]`**（`n2_3` 後固定 **5 bytes**，且絕對不呼叫 vtable `+164` 附加尾端！），並支援 20Hz AI 尋路放泡與房主 `C->S 86` 踢除 AI。
       - **正式公會戰自動判定 (`detectRoomGuildWar`)**：當紅藍兩隊各自全員屬於同一公會且兩隊公會不同（或 GM 開啟強制公會戰）時，`S->C 148` 第 3 byte 設為 `1`，勝方公會自動於 SQLite 累加 `+30` 公會戰積分。
   * **情侶戒指求婚/接受/拒絕/分手 (`CCoupleManager` `C->S 302..306` ⇄ `S->C 250..256`) 與伴侶資訊卡 (`sub_4A4FBD` `0x004B96F3`)**：
     - 修正 **`C->S 305` (`0x005B9FF0`)** 真實 2-byte 結構 `[u8 localPlayerIdx, u8 accept(0|1)]`：拒絕時向求婚者回傳 **`S->C 253 [u8(0), u8(3), str responderNick]`**；接受時寫入雙向 `couple_partner_uid`、向雙方推播 **`S->C 252 [u8(0), u8(12), str nameA, str nameB, u8 ringType]` (`0x005BBCC1`)** + `S->C 250` + **`S->C 256` 伴侶資訊卡**（每名本機玩家：單身寫 `u8(0)`；有伴侶寫 `[u8(1), str nick, u8 sex, u8 lv, u32 exp, u16 grade, u32 wins, u32 draws, u32 losses, u32 lucci, u8 vip, u16 ladderPt, 3 × u16(0), u32 ringType, u8 partnerOnline]`）。
     - 分手 `C->S 306 [u8 lp]` 向發起者回 `S->C 254 [u8 lp]`，並向在線前伴侶即時推播 **`S->C 253 [u8(0), u8(2), str initiatorNick]` (`"LeaveCouple"`, `0x005BC062`)** 與更新後 `S->C 256`。
   * **單機雙人同螢幕 1P+2P Split-Screen (`C->S 2` `acctCnt=2` -> `S->C 4` -> `C->S 6` `0x005D893D` -> `C->S 75/76`) 與階級晉升公告 (`C->S 294 -> S->C 241` `0x004C5FB4`)**：
     - 完整支援單一 TCP 連線雙帳號登入 (`C->S 2` `count=2`)、雙憑證進頻道 (`C->S 6` 迴圈解析全部 `i < cnt` 並為 `lp = 0, 1` 各發送 `S->C 16` + `S->C 197`)，以及 `createRoom` / `joinRoom` 自動為本機 1P 與 2P 分配雙房間槽位 (`localPlayerIdx = 0, 1`)！
     - 對戰結算產生階級/天梯變動時記錄 `pendingGradeNotice`，玩家返回大廳送出 `C->S 294 []` 時回傳 **`S->C 241 [str title, u32 newGrade, u32 prevGrade, u32 totalExp, i32 gradeDelta, u32 ladderPt, i32 ladderDelta, u32 bonusLucci]` (`0x004C5FB4`)**。
14. **公會戰專屬大廳 `CLobbyStageGuild` (`category == 77` PE `.rdata` Vtable `+340/+344/+348`)、`ObjectTable/ObjectTable` (`1,187` 筆物件對照表) 與 `CKartComponent` (`CGOTileLap` 四檢查點圈數競速)、節慶活動 `CEvent2004Component` (`sub_5CA65A` + `S->C 131`)、`CGameStage` `S->C 144` 全 16 子指令 (`0x0..0xF`)、地雷/空投/幽靈/關卡同步/踢除 (`146/150->114/158/169/180/181/190/191`) 及全彩公告/市場逾期回收 (`226/234/249/267/278/288`) 二進位完全對齊 (`Wave 10 CA.exe.c & PE .rdata Audit` — 16/16 E2E Suites, 918 Assertions)**：
   * **公會戰專屬大廳 `CLobbyStageGuild` (`0x007B3438`, `channel.category == 77`)**：
     - 直接解析 `CA.exe` PE `.rdata` 虛擬表 `0x007B3438` 位移 `+340 / +344 / +348`（全指向 `sub_4BF37C` `0x004BF37C`）與 `sub_4C12AD` (`0x004C12AD`) 確認：
       - 進入 `category == 77` 公會戰頻道大廳時必須主動推播 **`S->C 239 []`**，使 `sub_4C09BF` 解鎖公會戰建房視窗 `CCreateGuildSessionDialog`；
       - 公會戰專用建房請求 **`C->S 79 [str title, u8 is4v4, u8 localCnt, localCnt × u8 bomberId, u8 gameMode, u32 mapId]` (`0x004C070B`)**：無公會者回傳 **`S->C 88 [u8(8)]` (`0x004C08AA` `"NoClubCannotJoinClubRoom"`)**；有公會者建立公會戰房間並回傳 `S->C 79` + 房間初始狀態 + `S->C 87` 公會徽章表；
       - 在 `category == 77` 頻道內，所有 **`S->C 82` / `S->C 84` / `S->C 85`** 房間卡封包尾端**必須串寫 `sub_4BF37C` 公會名冊尾端** `[u32 guildCnt, guildCnt × [u32 memberCnt, memberCnt × u32 guildMark]]`（全欄位皆為 4-byte `u32`！）。
   * **`Fx.idd` `ObjectTable/ObjectTable` (`dword_929BF4`, `sub_460111` / `0x004E5845`, `1,187` 筆) 與跑跑卡丁車聯動競速 `CKartComponent` (`0x007B6604`, `CGOTileLap` `0x0045E649`)**：
     - 逆向 `0x004E5845` 證實 `.map` 內 `floorGrid` / `blockGrid` 數值為 **`ObjectTable/ObjectTable` (`1,187` 筆 `[strLE objectName, u32LE dataOffset]`) 之 0-based 索引**（例如官方 `Kart02..Kart17` 地圖地板格 `883 = Tile12_Ground/LapTile01_Vert`、`884 = LapTile02_Horz`、`886 = LapTile03_Horz`、`888 = LapTile04_Horz`），再由 `CMapObjToTileInfo` (`0x005C7AC3`) 以名稱對照 `TileInfoList`。
     - `startRoomMatch` 自動擷取全部 9 張官方 `Kart02..Kart17` 賽道之 `LapTile01..04` 四段檢查點，並於 TCP (`C->S 110`) 與 MTUDP (`0x005016B5`) 即時追蹤玩家依序通過 `CP1 -> CP2 -> CP3 -> CP4` 完成指定圈數 (`targetLaps`) 後自動觸發 `S->C 148` 終點結算，同時支援 `Item/Kart` 賽車騎乘與 `Item/Nitro` (`N2O`) 氮氣加速。
   * **節慶禮物活動 `CEvent2004Component` (`0x007B608C`) 與 `S->C 113` 活動尾端 `CEventManager::sub_5CA65A` (`0x005CA65A`)**：
     - 開局 `S->C 113` 尾端支援 `sub_5CA65A` 動態活動清單（無活動寫 `u8(0)`；有活動寫 `[u8(1), u8 cnt, cnt × [u8(1), u32 eventId, str eventCode]]`）；
     - 拾取活動禮物箱觸發 **`S->C 131 [str winnerNick]` (`0x004FF169`)** 全場得獎橫幅；結算時 `CGOGameResultEvent2004` (`0x007B61D4`, `+164 = 0x00455957`) 嚴格寫入 **0 extra bytes**。
   * **`CGameStage` `C->S 113` ⇄ `S->C 144` (`0x004F267E`) 全 16 子指令與進階戰場互動封包**：
     - **`0x3` 護盾開啟 `[u8 guardFlag]`** 與 **`0xD` 護盾抵擋爆炸後自動消散 `[]`**（20Hz 十字水柱雷射判定於命中開啟護盾玩家時吸收單次水柱傷害並廣播 `0xD`！）；
     - **`0x8` 標準針刺破泡 `[]`**、**`0xC` 情侶戒指針刺救援 `[u8 (0xC0|saviorSlot), u16 partnerPx, u16 partnerPy, u8 partnerSlot, u32 itemUid]` (`0x0044E8A1`)**、**`0xE` 角色專屬特殊針 `[u8 sfxIdx, u8(1)]` (`0x00449AAA`)**；
     - **`0xF` 救命幣原地復活解泡 `CGORescueCoinEffect` (`0x0044EB32` -> `case 0xFu`)**：解析 `C->S 113` 並廣播 **`S->C 144 [u8 (0xF0|slot), u16 px, u16 py, u8 consumeCoin(0|1), (if 1: u32 itemUid)]`** 立即解除受困狀態並於 `consumeCoin == 1` 時扣除背包道具；
     - **`0x9` 彈簧跳躍 `[u8 dstRowY, u8 dstColX, u8 ((dist<<4)|dir)]` (`0x0044B432`)**、**`0xA / 0xB` 惡魔詛咒/藥水解咒 `[]`**、**`0x4` 陣亡裝備噴飛散落 (`0x004ECDC3`)**；
     - **障礙地雷與觸發**：`C->S 121` 空地佈雷 `(b0 & 0xC0) != 0` -> **`S->C 146 [u8 flags, u8 rowY, u8 colX]` (`0x004EEB75` `CGOObstacleTrap`)**；`C->S 118` `subOp=4` 踩雷 -> **`S->C 180 [u8 slotIdx, u8 rowY, u8 colX]` (`0x004EC7F1`)**、`subOp=2` / 怪物掉寶 -> **`S->C 181 [u8 slotIdx, u8 itemType, u8 rowY, u8 colX]` (`0x004ECC9B`)**；
     - **幽靈復活、飛機空投、關卡同步與踢除**：陣亡轉幽靈 **`S->C 158 [u8 slotIdx]` (`"RebirthToGhost"`)**、飛機空投補給 **`S->C 169 [u8 planeIdx, u32 tickMs, u8 cnt, cnt × [u8 colX, u8 rowY, u8 sub, u8 itemType]]` (`0x004ED3B6` `"Game/AirPlane1"`)**、關卡物件同步探測 **`S->C 150 [] -> C->S 114 [u16 p1, u16 p2, u16 cnt, cnt × [u8, u8]]` (`0x0050EA21` 已檢視客戶端路徑；Server 每筆按兩個 u32 解析，格式不符)**，以及網路異常/外掛踢除 **`S->C 190 []` (`"BadNetwork"`) / `S->C 191 [u8 slotIdx]` (`"BannedByHack2"`)**。
   * **全彩 RGB 系統公告、榮譽勳章、ID 前綴搜尋、無限期道具切換與自由市場逾期回收 (`CChatStage` / `CLobbyStage`)**：
     - 支援全彩 RGB 橫幅 **`S->C 249 [str msg, u32 fgRgb, u32 bgRgb]` (`0x004AE30E`)**、榮譽勳章授予 **`S->C 226 [u8 popup, str nick, u32 mark]` (`0x004AFB07`)** 與房間即時更新 **`S->C 234 [str nick, u32 mark]` (`0x004B8DD6`)**、玩家 ID 前綴搜尋視窗 **`S->C 267` (`0x004B0848` `CGameIdListDlg`)**、無限期屬性切換提示 **`S->C 288 []` (`0x004AE6CD` `"ToggleItemUnlimited"`)**，以及登入大廳與 GM 一鍵回收逾期自由市場拍賣品並歸還背包 **`S->C 278 [str sellerNick, u32 cnt, cnt × u32 shopItemId]` (`0x004C5863` `"UMItemExpired1"`)**。
15. **全系統深度三方交叉盤點缺口清零 (`Wave 11 CA.exe.c × Fx.idd × Server Cross-Audit` — 17/17 E2E Suites, 35,511 Assertions, `166/166` C->S + `169` S->C Opcodes)**：
   * **全 `319` 張官方 `.map` `ObjectTable -> TileInfoList` 100% 碰撞重映射與 `fixedDrops` 道具別名解析 (`AssetManager`)**：
     - 修正 `parseMapFile()` 中 `blockGrid` 直接作為 `tileInfos` 索引造成的碰撞類型偏移：將全部 `319` 張 `.map` 共 **`31,748 / 31,748` (`100%`)** 非空格障礙物經 `ObjectTable/ObjectTable` (`1,187` 筆) 對照至 `TileInfoList` (`899` 筆)，確保房屋/樹木 (`House*` / `Tree*`) 精確判定為 `hard` 不可炸穿硬牆、木箱 (`Box*`) 判定為 `soft` 軟磚！
     - 建立 `ItemAttr.i16` 別名解析器 `resolveFieldItemIndex()`，將地圖預設掉落物 `Item/Kart -> Item/ItemKart (#55)`、`Item/Nitro -> Nitro (#127)`、`Item/Shoe -> ItemKick (#6)`、`Item/Skate -> ItemRoller (#2)`、`Item/Fluid -> ItemPower (#1)`、`Item/UltraBomb -> ItemPowerMax (#4)`、`Item/RedDevil -> ItemDevil (#3)` 及 `Treasure*` 寶箱 **100% 精準對映（零誤降級）**！
   * **房間離開 (`C->S 78 []` `0x005AA580`)、快速加入 (`C->S 77` `0x004C417D`)、賽後返回房間 (`S->C 153` `0x004F2D1A`) 與商場/自由市場直返原房 (`C->S 82` `0x00536E2E` / `0x0057271B`)**：
     - 修正真機離開房間/交誼廳/交易室之核心封包 **`C->S 78 []`**（當 `roomNo > 0` 或非大廳 Stage 時執行 `removePlayerFromRoom` + `enterChannelLobby`，在大廳 `roomNo == 0` 時維持快速加入相容），並將真實快速加入請求綁定至 **`C->S 77 [u8 localCnt, localCnt × u8 bomber, u8 modeFilter]`**（若最後空房為交誼廳，自動回傳 8-byte Café 版 `S->C 79`）；
     - 實作賽後自 `Stage 15: CGameStage` 切回 `Stage 12: CPrepareStage` 之關鍵轉場封包 **`S->C 153 [u8 modeType, u8 gameMode, (if cat==77: 3 × [u8(1), 3B slotState])]` (`0x004F2D1A`)**，於客戶端確認結算榜單 (`C->S 148` / `C->S 150`) 或結算後 `4.5s` 自動推播，消除結算後卡在戰場畫面的死鎖；
     - 實作自商場/自由市場按下返回原房間 **`C->S 82 [u16 dispIdx, u32 roomUid]`**，自動關閉商城隧道、還原 `StageId.Prepare / Chatting` 並重發完整房間狀態 (`S->C 109 / 114 / 102 / 106`)。
   * **卡丁車圈數名次 HUD (`S->C 164` `0x004EE5E6`) 與終點結算 (`C->S 127` `0x004EA2F2`)、塗地模式完整三封包 (`C->S 138/139/140`) 及機關引爆 (`C->S 109 -> S->C 137`)**：
     - 區分卡丁車模式下的 **`C->S 127 [u8 slotIdx]`（衝過終點線觸發 `S->C 148` 結算，絕不誤踢回大廳！）** 與 **`C->S 128 [u8 slotIdx, u8 completedLaps, u8 nextCp]` -> 廣播 17-byte `S->C 164 [u8(1), 8 × [u8 rank, u8 completedLaps]]`**（自動喚起客戶端最後一圈 `"MP3/Kartfast"` 加速音樂與 `CGOHurryUpGlyph` 提示！）；
     - 補齊 `CBulaComponent` **`C->S 138 -> S->C 178` 塗色軌跡同步**、**`C->S 139 -> S->C 179` 圈地獎勵掉落同步** 與 **`C->S 140` 全滿結算**，以及 `CGOBomb` **`C->S 109 -> S->C 137` (`0x004EC8CB`)** 機關引爆同步與 Sudden Death 縮圈硬牆 `HardWall = 3`。
   * **全 Stage UI 狀態鎖解鎖、返回選頻 (`C->S 13 -> S->C 75`, `C->S 9 -> S->C 76`)、檢舉紀錄持久化 (`C->S 105`)、雙連線商城同步與 NAT 純 `MTUDPBase` 自動綁定**：
     - 解鎖 `CStage` 雙分頁鎖（**`C->S 64 -> S->C 69`** 解鎖 `+1016`、**`C->S 80 -> S->C 66`** 解鎖 `+2030`）、公會快取查詢（**`C->S 69 [u32 guildId] -> S->C 65`** `0x0049F066`）、找人等待窗鎖（**`C->S 68 -> S->C 70 + S->C 71`** 解鎖 `+1558` `"WaitPlease"`）、預設角色儲存（**`C->S 73`**）與天梯查詢（**`C->S 74 -> S->C 89`** `0x004B992F`）；
     - 解鎖 `CPrepareStage` 房名/模式變更（**`C->S 84 -> S->C 93`** `0x004D6BC2`）、讓分變更鎖（**`C->S 96 -> S->C 108 [u8, u16]`** 解鎖 `+1988 == 8`）、開戰地圖解析與失敗解鎖（**`C->S 93 [i32 resolvedMapId, ...]`** + 失敗回 **`S->C 112`** 解鎖 `+1988 == 3`），並支援檢舉視窗 **`C->S 105`** 寫入 SQLite `player_reports` 表；
     - 補齊返回頻道選擇畫面 **`C->S 13 [] -> S->C 75 [u32(0)]` (`0x004B94A6`)** 與 **`C->S 9 [u32 skey] -> S->C 76 [u32 skey, u8(1), SmartStream(channel2)]` (`0x004B945F`)**、獨立 `:3850` 商城連線鏡像同步 `:3840` 主連線背包/紙娃娃 (`S->C 16/17/78/197`)、無限復活讀秒斷線清理 (`rt.respawnAtMs = 0`)，以及對稱型 NAT 純 `MTUDPBase` (`0x01`) 封包自動對映 `uid` 轉發。
16. **未實作 S->C 封包深度二進位盤點與真機對話框/練習場/交誼廳/GM管控全面補齊 (`Wave 12 Deep Binary Audit & S->C Gameplay Implementation` — 18/18 E2E Suites, 35,608 Assertions, `166/166` C->S + `187` S->C Opcodes)**：
   * **`S->C 78` (`0x004B990D`) / `S->C 262` (`0x0054466F`) 共用解析器 `sub_5935DC` 位元組錯位修正與 `C->S 273` (`sub_5816F4` `0x005816F4`) 增量換裝批次落庫**：
     - 反編譯 `sub_5935DC` 證實 **`S->C 78` 與 `S->C 262` 第一欄位直接讀取 `u32 equippedCount`** `[u32 count, count × [u8 zeroBasedSlot(0..11), u32 itemUid, str itemCode]]`（修正舊版 `case 99` 多寫前導 `u8 localSlot` 導致 `CStage` 紙娃娃槽位解析錯位之重大真機 Bug！）；
     - 完整實作商場/更衣室核心批次換裝封包 **`C->S 273` (`sub_5816F4`)** `[u8 subOp(0=購物籃/轉蛋, 1=離開商場, 2=套用換裝, 4=關閉更衣室), u8 lp, u16 dirtyCnt, dirtyCnt × [u8 equipSlot1Based(0=卸下, 1..12=槽位), u32 itemUid], (opt 2B)]`：透過 SQLite 交易 `applyDirtyEquipBatch()` 增量更新異動槽位（完整保留未異動之已穿戴裝備！），推播 `S->C 78 + 262 + 196` 與房間內 `S->C 121`；且當玩家自房間內開啟商場離開 (`subOp == 1 && session.roomNo > 0`) 時嚴格保留 `session.roomNo` 不誤踢回大廳！
   * **真機個人檔案 `CMyPageDialog` (`C->S 65` `0x00547FE0` 十欄位結構)、雙擊查詢玩家 (`C->S 66 -> S->C 70` `0x004BABA0`) 與本機雙人 `2P [1,1]` 選角修正**：
     - 修正 `C->S 65` 真機 `CMyPageDialog::sub_547FE0` 實際傳送之 **10 欄位結構** `[u8 lpIdx, str realName, str birth, u8 showFlag, str school, u8 sex, str region, u16(0), str bio, u8 openFlag]`（同時無縫向下相容單字串 `[str bio]`）；
     - 修正大廳/好友名單/即時通雙擊玩家暱稱送出之 **`C->S 66 [str targetNick, u8 mode]` (`0x004BABA0`)**：當目標暱稱存在時立即回傳 **`S->C 70` (`buildUserInfoResultPacketS2C70` `0x004A3F8E`)** 開啟個人資訊卡，同時維持群組分頁 `S->C 66` 回應；
     - 修正 `C->S 89` 與 `C->S 103` 於讀取 `b0` 前先判定 `hadTwoBytes = r.remaining >= 2`，消除本機 2P (`localIdx = 1`) 選擇藍寶 (`bomberId = 1`) 送出 `[1, 1]` 時誤判為 1P (`Slot 0`) 之邊界錯誤。
   * **單人練習場 `CPrepareStagePractice` (`Stage 19`, `0x004D05C1 / 0x004D0980 / 0x004D0B76`) AI 電腦對手開關與 `1..31` 級讓分調整**：
     - 完整對齊 `CPrepareStagePractice` 三組專屬槽位封包：點擊非房主槽位 (`C->S 86 [u8 slotIdx]`) 開啟練習 AI 電腦人時廣播 **`S->C 107 [u8((slotIdx<<4)|0), u16 handicap(1..31)]` (`0x004D0B76`)** + **`S->C 104 [u8 slotIdx, 3B slotState, u8(1), u16 handicap]` (`0x004D0980`)**（自動啟用客戶端 `+`/`-` 等級按鈕並建立真實 AI 對手供開戰對打！）；關閉槽位時回傳 1-byte `S->C 107 [u8((slotIdx<<4)|1)]`；點擊 `+`/`-` (`C->S 96 [u8 slotIdx, u8 isPlus]`) 時於 `1..31` 範圍加減等級並回傳 **`S->C 108 [u8 slotIdx, u16 handicap]` (`0x004D05C1`)** 解鎖 `+1988 == 8`。
   * **12 人交誼廳咖啡館大廳房卡 (`S->C 84` `0x004C1C0A`) 與 4-Byte 座位同步 (`S->C 104` `0x004B2BF3` + `S->C 107` `0x004B22AE`)**：
     - `writeRoomListEntryPacket()` 於 `room.isChatRoom === true` 時自動推播交誼廳專屬 **`S->C 84` (`sub_4C1C0A`)** `[u16 dispIdx, u32 roomUid, str title, u8 cur, u8 max(12), u8 sceneId, u8 state, u8 hasPw, u32 flags, u8 subRule]`；房間內座位開關精確推播 `S->C 107` (1B 解鎖 `+1983 == 2`) 與 **4-byte `S->C 104 [u8 seatIdx, 3B slotState]`**（不寫第 5 byte，避免串流溢位）。
   * **GM 房間管控視窗 `CAdminControlRoom` (`C->S 104` `0x004BE3C5`)、天梯配對等待 (`S->C 118 / 119`)、自由市場轉場 (`C->S 323 -> S->C 269`)、家族改名 (`C->C 322 -> S->C 213`) 與戰場/系統 18 組新 S->C 封包**：
     - 舊 Server 將 **`C->S 104 [u16 dispIdx, u32 roomUid, u8 cmd]`** 視作房間管理，0 關房、1 重設房名密碼、2 發警告，但未驗證 GM 權限；現在一律不處理，合法的該路徑管理功能也暫停。客戶端語意與其他 GM 路徑仍待確認；
     - 補齊頻道登入初始化三封包：**`S->C 207` (`0x004BCABF` 頻道與 `CHighLevelMacroDetector` 防巨集組態)**、**`S->C 237` (`0x004BA3ED` 商城旗標表 `j+2015`)** 與 **`S->C 206` (`0x005180A6` `CQuestManager` 壓縮 SmartStream 動態任務表)**；
     - 補齊大廳與社群封包：**`S->C 29` (`0x004C5EB3` `CEventNoticeDlg` 活動公告獎勵彈窗)**、**`S->C 118 / 119` (`"LadderWait" / "LadderCancel"`)**、**`S->C 124` (`"InvalidTMItem"` 裝備限制)**、**`S->C 185` (`0x004BC508` `"UserRestrict%d"` 懲處禁言通知)**、**`C->S 323 -> S->C 269 [u8(1)] + S->C 282` (`CLobbyStage::sub_4C7B10` 進入自由市場 `Stage 20`)** 與 **`C->S 322 [str nick, str club] -> S->C 213` (`0x004BC337` `"NXClubHasChanged"`)**；
     - 補齊對戰內封包：**`C->S 108 -> S->C 136 [u8 slotIdx]` (`0x004EA206` 載入完畢廣播)**、獎勵關卡 **`S->C 167` (`0x004EE4DF` `"Mp3/Bonus"` + `CGOBonusGlyph`)**、連續闖關換關 **`S->C 168` (`0x004F4461` `CGOStageChangeGlyph` + `"Item/Shield"`)**、叢集噴寶 **`S->C 151` (`0x004F24A6`)**、地板 RLE 同步 **`S->C 173` (`0x004EE764`)**、計時器同步 **`S->C 174` (`0x004EA592`)**，以及 3-byte **`C->S 153 [u8 slot, u8 stages, u8 grade]` (`0x0050E735` `CStageClearComponent`)** 可觸發結算；短於 3 bytes 不處理，但完整封包的權限及對局狀態仍未充分驗證。
17. **全數活躍 S->C 封包清零盤點、商場返回備戰室 UI 解鎖與雙房自動天梯配對引擎 (`Wave 13 Complete CA.exe.c S->C Audit & 2-Room Automatic Ladder Matchmaking` — 19/19 E2E Suites, 35,694 Assertions, `166/166` C->S + `220` S->C Opcodes)**：
   * **備戰室開啟商場/更衣室狀態鎖 `*(this + 1988) == 9` 完整解鎖 (`S->C 48` `0x004D1878` + `S->C 260` `0x004D2D9E`) 與大廳忙碌解鎖 (`S->C 67` `0x004C192A`)**：
     - 反編譯 `CA.exe.c` (`0x004D6080` / `0x004D614D` -> `sub_4BAACB` `C->S 316`) 揭露真機關鍵互動：玩家於備戰室 (`Stage 12`) 內開啟商場或更衣室時，客戶端會將 `*(this + 1988) = 9` 並鎖定所有房間按鈕；當玩家關閉商場 (`C->S 273 subOp=1`) 或關閉更衣室 (`subOp=4`) 且 `mainSess.roomNo > 0` 時，伺服器自動推播 **`S->C 48 []` (`0x004D1878`)** 將 `*(this + 1988)` 歸零解鎖 UI，並推播 **`S->C 260 [u8 lpIdx]` (`0x004D2D9E`)** 即時刷新角色預設藍寶/囡囡外觀與觸發 `C->S 150` 狀態同步；若於大廳 (`roomNo == 0`) 離開商場則推播 **`S->C 67 []` (`0x004C192A`)** 清除 `*(dword_929D6C + 128) = 0`。
   * **雙房即時自動天梯配對引擎 (`WorldState.enqueueLadderRoom`：`S->C 118 -> Merge + S->C 119 + S->C 133 + Auto S->C 113`) 與天梯斷線懲罰警告 (`S->C 22` `0x004BB98F`)**：
     - 升級天梯系統為真實雙房自動配對佇列：甲方房主連線進入 `/ladder`（或 GM `ladder_queue`）時推播 `S->C 118` (`"LadderWait"`) 進入等候佇列；當同頻道乙方房間亦進入天梯佇列且總人數 `<= 8` 時，伺服器自動推播 `S->C 119` 解除等待窗、將甲乙雙方編入紅隊 (`Team 1`) 與藍隊 (`Team 2`)、回收乙方舊房卡 (`S->C 86`)、同步全房 `S->C 102 + S->C 133`，並**自動啟動對戰 (`S->C 113`)**！若天梯對戰中途斷線則廣播 **`S->C 22 [u8(1), u32 penaltyPts]` (`"AlertLosingChannelConnection_Ladder"`)**。
   * **全服樂爆轉蛋大獎廣播 (`S->C 58` `0x004A8537` `"GachaponItemPrize%d"`)、個人主頁 73×155 即時紙娃娃 (`S->C 220` `0x00544049`) 與 1v1 交換室雙向紙娃娃同步 (`S->C 129` `0x0055AA90` + `S->C 34` `0x0055B6DB`)**：
     - 玩家於 `CGachaponDlg` (`C->S 312`) 抽中轉蛋/魔幻籃大獎時，除回傳 `S->C 257` 外並向全服線上玩家廣播 **`S->C 58 [u32 gachaShopId, u32 prizeShopItemId, str winnerNick, str prizeDesc]`**；
     - 開啟 `CUserPageDialog` (`C->S 289 [str targetNick]`) 時同步推播 **`S->C 220` (`sub_49D0A6`)** 點亮 `*(this + 15984) = 1` 繪製 73×155 即時紙娃娃預覽；
     - 進入 `Stage 18: CExchangeStage` 1v1 交換室、交易中換裝或完成交易時推播 **`S->C 129 [2 × CSlotAccessoryPacket]`** 即時更新買賣雙方紙娃娃，失敗或異常時推播 **`S->C 34 [u8(7)]` (`"NCFailed"`)**。
   * **頻道登入五大快取同步 (`S->C 20 / 188 / 211 / 240 / 268`)、房間隊長/戰績同步 (`S->C 133 / 187`)、本機角色全欄位同步 (`S->C 19 / 123 / 186`) 與動態 VM 回顯探測 (`S->C 265 -> C->S 320`, `S->C 283`, `S->C 289`)**：
     - 頻道登入自動推播前十公會會徽快取 **`S->C 20` (`0x004B9D2B`)**、摯友榮譽卡 **`S->C 240` (`0x004A522B` `sub_4A4FBD`)**、`CPet` 寵物清單 **`S->C 268` (`0x004B9E20` `sub_5832DB`)**、雙限量商品庫存表 **`S->C 211` (`0x004B987B` `2 × sub_55D805`)** 與禮品保管箱 **`S->C 188` (`0x004B9DAB` `sub_5953FE`)**；
     - 備戰室與開戰自動同步 8 槽戰績 **`S->C 133` (`16B`)** 與隊長模式徽章 **`S->C 187 [u8 captainSlot]`**；公會頻道無公會建房推播 **`S->C 15 []` (`"GuildUserOnly"`)**；
     - 補齊聊天室與排程/榮譽通知 **`S->C 26, 27 ("eventGoldFlag"), 28, 33, 49, 57 (14×i32 伺服器排程表), 227, 228, 229, 230, 233`**，以及動態記憶體虛擬機探測 **`S->C 265 [u32, str, u32] -> 客戶端自動回顯 C->S 320` (`0x004BB408`)**、**`S->C 283` (`0x004BDA18` `this_4`)** 與 **`S->C 289` (`0x004BDBF5`)**（共 **220 組** S->C 封包通過 E2E 驗證）。
18. **`CUserItemMan` 全商品圖層註冊、註冊/找密/權限同步、任務領獎、問號禮券輪盤與戰場腳本/靈魂同步 (`Wave 14 Complete CA.exe.c S->C Audit & CUserItemMan Sprite Registry` — 20/20 E2E Suites, 35,807 Assertions, `166/166` C->S + `234` S->C Opcodes)**：
   * **`CUserItemMan` (`dword_929C70` `0x00598BEC` / `0x00597611` / `0x005971F6`) 全商城目錄圖層註冊 (`S->C 63`) 與 12 大全分類商品擴充**：
     - 反編譯 `CShopStageNew` (`sub_5890CC` -> `sub_597E6F(dword_929C70, shopItemId)`) 證實：未擁有之商城商品預覽縮圖與試穿紙娃娃，必須透過 **`S->C 63`** 預先將 `assetCodeId = shopItemId` 註冊至全域 `CUserItemMan` (`dword_929C70`)；伺服器新增 `buildCatalogAndInventoryUserItemManPacketS2C63()` 於頻道進入時一併注入全目錄商品與玩家已擁有道具（同時保持 **`S->C 197`** 僅傳送玩家實際擁有之背包道具，避免汙染背包清單！），並擴充 `seedShopCatalog()` 至 **12 項全分類商品 (`1001..1012`)**（涵蓋時裝、表情 `cat=3`、熊貓寵物 `cat=11`、星夜背景 `cat=6`、大聲公 `cat=20` `"Item/ItemSpeaker"`、超級室長券 `cat=9` 與光環 `cat=16`）。
   * **登入註冊對話框 (`CNewUserDlg` / `CFindPasswdDlg`)、伺服器公告 (`S->C 11` TW `perm(17)==1`)、選服紅利 (`S->C 52`) 與權限管理表 (`S->C 50` `CPermissionMan`)**：
     - 將原本 `auth-handler.ts` 內之 no-op 登入輔助封包全面升級為真實 SQLite 邏輯：**`C->S 3 [str id] -> S->C 5 [u8 status]` (`0x00566975` 帳號重複檢查)**、**`C->S 32 -> S->C 62 [u8 status]` (`0x00494079` 身分證預檢)**、**`C->S 4 -> S->C 6 [u8 status]` (`0x005690F0` 註冊新帳號寫入 SQLite 並開啟 `CNewUserSuccessDlg`)**、**`C->S 29 / 46 -> S->C 61` (`0x00567CCD` 台灣 `perm(13)==0` `"ShowPasswd"` `[u8(0), str loginId, str hint]` / `"NCNotExistUser"`)**、**`C->S 34 / 35 -> S->C 59` 為舊版帳號狀態查詢；`C->S 36` 的舊密碼更新已停用並回傳失敗（安全保守處理，非相容性證明）**；
     - 實作台灣 `CNation == 8` (`perm(17) == 1`) 專屬之 **`C->S 5 -> S->C 11` (`0x00567B0F` 含 `u8 perm17Mode = 0` 之擴充伺服器公告表)**、**`C->S 27 [u8 regionCode]`**、**`C->S 40 [u8(0)] -> S->C 50` (`0x004A27CB` `19B` `CPermissionMan` 權限群組同步)**，以及選服階段 **`S->C 52 [u32 lpIdx, u32 bonusPt]` (`0x004B9D05`)**。
   * **任務領獎 (`C->S 44 -> S->C 186 + S->C 248`)、問號禮券輪盤金幣袋 (`C->S 285 -> S->C 214`)、寵物刪除同步 (`S->C 215`) 與大廳紅利氣條/橫幅 (`S->C 264 / 286`)**：
     - 實作 `CQuestDlg` **`C->S 44 [u8 lp, u32 questId, u32 slot]` (`0x0055297E`)**：呼叫 `db.claimQuestReward()` 發放任務 Lucci 與 EXP 獎勵，並同步推播 **`S->C 186`** 與 **`S->C 248` (`28B` 任務紀錄表)**；
     - 實作 `CExchangeCouponDlg` `"Shop/S_BtStart"` **`C->S 285 []` (`0x005B76C2` / `0x00536DF0`)**：隨機發放 `100 / 200 / 500` Lucci 金幣袋並回傳 **`S->C 214 [u32(2), u32 coinAmount, u32 newLucci]` (`0x005396F0` / `0x005B7A7B`)** 與 **`S->C 264`**；
     - 當 `C->S 283` 回收/刪除寵物道具 (`category == 11`) 時額外推播 **`S->C 215 [u32 petItemUid]` (`0x0053C550 -> sub_58225F`)** 清除 `CShopStageNew` (`this + 69948`) 之 `12B` `CPet` 快取；頻道進入與 GM 面板支援推播 **`S->C 264` (`0x004B0FA0` 紅利氣條與提示)** 及 **`S->C 286 []` (`0x004B0EE0` `0B` 頻道歡迎橫幅刷新)**。
   * **戰場存活心跳 (`S->C 125` `0x005ECBF0`)、`CComponent` 動態腳本事件路由 (`S->C 149` `0x004EB0BB`) 與 `CNetSyncMan` 陣亡靈魂物件生成 (`S->C 175` `0x0057B430`)**：
     - `C->S 111 / 112` 對戰就緒心跳同步廣播 **`S->C 125 [u8 slotIdx(0..11)]` (`0x005ECBF0`)** 更新各槽位存活時間戳；
     - Server 於抓兔狀態變更送 `S->C 149 [u16(4), u16 slot, u16(4)]`，於 `C->S 114` 送 `[u16(14), u8 idx, u8 state]`。type 4 物件若使用所檢視兔子解析器，其狀態 4 還讀取 `u16×2, u32`；上述短封包是否抵達該物件尚未驗證。type 14 先呼叫物件解析器，之後窺讀保存偏移，不能斷言僅憑兩欄就完整相容。
     - 實作 `CNetSyncMan::sub_57B430` **25-byte `S->C 175 [u16 objId, u8 ownerSlot, u16 classTypeId(1=CGOInnerSoul), raw(20)]`**：於一般對戰玩家陣亡 (`subOp == 0x0`)、幽靈重生 (`S->C 158`) 及 GM `spawn_sync_obj` 時自動生成同步靈魂物件（至此累計實作達 **`234` 組 `S->C` 封包 + `166/166` 全數 `C->S` 封包**，僅排除中國專屬 `40..46` 與阻斷式瀏覽器/彈窗 `201/287`！）。
19. **`CGameMsgCache` 全 8 組戰場重傳快取封包真機對齊、`CGORabbit` 抓兔 NPC (`C->S 119 -> S->C 149 + 155`)、超級房皇冠標章 (`S->C 134` `0x004B7DF2`) 與 `MTUDP` `udpOp = 0..4` 全覆蓋 (`Wave 15 Complete CA.exe.c CGameMsgCache & CGORabbit Audit` — 21/21 E2E Suites, 35,911 Assertions, `169` C->S + `235` S->C Opcodes)**：
   * **`CSessionStage::sub_4B7DF2` (`0x004B7DF2`) 超級房皇冠標章 **`S->C 134 [u8 superRoomFlag]`** 完整實作**：
     - 完整反編譯 `CSessionStage::sub_4B7DF2` 發現隱藏於基礎類別之 **`S->C 134`**：讀取 `1` byte `superRoomFlag` 寫入 `j[2014]`，直接控制 `CPrepareStage` 超級房皇冠標章 (`this + 8814`)！伺服器於進房 (`sendFullRoomStateToJoiner`)、房主離房轉移 (`removeSessionFromRoom` 自動依新房主是否持有 `superroom` 通行證或 `vipFlag >= 2` 重算)及 GM `POST /api/gm/super-room` 即時推播 `S->C 134`；`/superroom` 指令已停用。
   * **`CGameMsgCache` (`0x004E8A8A..0x004E9399`) 全 8 組戰場快取重傳封包與 `S->C` 清除確認 (`sub_4E92BB` / `sub_4E9326`) 100% 二進位對齊**：
     - **`C->S 108` (`sub_4E8DC1` `0x004E8DC1` <- `sub_4EE238`, `9B`)**：當戰場傳入 `9`-byte `[u8 (((dir+4)<<4)|slot), u16 bombUid, u8 srcX, u8 srcY, u8 dstX, u8 dstY, u16 distMs]` 時，精確執行鞋子踢水泡位移並廣播 **`S->C 139`** (`0x004EC6AE` `n3 > 3 -> sub_442542`)，同時把不足 9B 的負載（包含 2–8B）按載入就緒處理，送 `S->C 135 + 136`；此為伺服器行為，客戶端短負載來源及完整相容性未證實；
     - **`C->S 110` (`sub_4E8D41` `0x004E8D41` <- `sub_4EE0B1`, `6B`)**：修正重大真機陷阱！真機推動可推箱超過 5 幀時會由 `CGameMsgCache` 發送 `6`-byte `C->S 110 [u8 blockSubType, u8 srcRowY, u8 srcColX, u8 dstRowY, u8 dstColX, u8 slotIdx]`——現已改為更新 `match.blockGrid` 並廣播 **`S->C 140`** (`0x004EC806` `6B`)，徹底杜絕真機推箱誤觸 `0`-byte 提前退房邏輯！
     - **`C->S 111` (`sub_4E8BEA` `0x004E8BEA`, `3B`) ⇄ `S->C 141` (`sub_4ECAAA` `0x004ECAAA`)**：真機撿取戰場道具發送 `3`-byte `[u8 slotIdx, u8 dropUid, u8 itemTypeId]`，伺服器套用完整能力值/坐騎/護盾/空投並回廣播 **`S->C 141`** 觸發客戶端 `sub_4E92BB` 清除 `CGameMsgCache + 12058` 重傳佇列（並向下相容 `0B` 心跳 -> `S->C 125`）；
     - **`C->S 112` (`sub_4E8C5B` `0x004E8C5B`, `3B`) ⇄ `S->C 142` (`sub_4EB01C` `0x004EB01C`)**：真機踩踏地面座標陷阱/物件發送 `3`-byte `[u8 slotIdx, u8 rowY, u8 colX]`，伺服器清除陷阱並回廣播 **`S->C 142`** 觸發客戶端 `sub_4E9326` 清除 `CGameMsgCache + 12378` 重傳佇列；
     - **`C->S 120` (`sub_4E8CCC` `0x004E8CCC`, `8B`) ⇄ `S->C 145` (`sub_4EA9CC` `0x004EA9CC` `CGODart`)**：真機投擲飛鏢發送 `8`-byte `[u8(0), u16 px, u16 py, u8 dir, u16 slotIdx]`，廣播 `S->C 145` 並即時射線刺破水泡引爆（向下相容 `0..1B` 時間到平手結算）；
     - **`C->S 134` (`sub_4E8E54` `0x004E8E54` <- `sub_4EDA3C` `0x004EDA3C`, `8B`) ⇄ `S->C 171` (`sub_4EC561` `0x004EC561`, `6B`)**：新增明確處理坐騎/手套越障拋投道具封包 `[u8 ((dir<<4)|slot), u8 itemTypeId, u8 srcRowY, u8 srcColX, u8 dstRowY, u8 dstColX, u16 bounceSteps]`，同步落地道具並廣播 `6`-byte `S->C 171`；
     - **`C->S 142` (`sub_4E8A8A` `0x004E8A8A` <- `sub_4ED954` & `CGOHedgehog::sub_500BC9`, `4B`) ⇄ `S->C 181` (`sub_4EEC85` `0x004EEC85`, `4B`)**：新增明確處理坐騎受擊脫落／刺蝟解除變身彈出坐騎道具 `[u8 slotIdx, u8 mountItemTypeId, u8 dstRowY, u8 dstColX]`，清除坐騎/刺蝟狀態並廣播 `4`-byte `S->C 181`。
   * **`CGORabbit` 抓兔模式跳躍兔子 NPC (`C->S 119` `0x00522107..0x005223AF` `subOp = 0..4` ⇄ `S->C 149` `CGORabbit::sub_522E6C` `0x00522E6C` + `S->C 155`)**：
     - 完整反編譯 `CGORabbit` 與 `CRabbitCatchComponent::sub_523BE5` (`vftable[25] +100`)，新增 **`C->S 119`** 全 5 組 `u16` 子指令路由：`subOp = 3` (跳躍軌跡 `0..2` -> `S->C 149 [4, objId, 1, x, y, pat]`)、`subOp = 1` (落地待機 -> `subOp = 2`)、`subOp = 4` (受驚逃跑 -> `subOp = 3`)、`subOp = 0` (成功捕獲兔子 -> `S->C 149 [4, objId, 4, x, y, u32 catcher]` 觸發 `CMapScriptRabbitCatch` 並同步累加 **`S->C 155`** 抓兔計分板！)、`subOp = 2` (移除同步物件 -> `subOp = 7`)。
   * **`MTUDP` `CGameStage::sub_4ECF93` (`0x004ECF93`) 全 5 組 `udpOp = 0..4` 支援與商場/個人頁細節補強 (`C->S 277/292/295/317`)**：
     - `MtUdpRelayServer` 完整支援 `udpOp = 2` (`0x004E8FDD` `11B` 狀態座標同步)、`udpOp = 3` (`0x004E9554` `28B` 20Hz Little-Endian 位元壓縮座標 `v28` + `16B` 路徑歷史) 及 `udpOp = 4` (`0x0057928D -> 0x00579EA0` `27B` `CSyncGameObject` P2P 物件狀態中繼)；同時補強 `C->S 292 -> S->C 222` 自我介紹即時回顯與 `C->S 317` 關閉商場時自動發送 `S->C 48` (備戰室) / `S->C 67` (大廳) UI 解鎖（至此累計實作達 **`235` 組 `S->C` 封包 + `169` 組明確 `C->S` 封包**！）。

20. **`CA.exe` 協定清單與 Wave 16 接線**：C->S 及 S->C opcode 清單、公會徽章通道、`C->S 113 subOp 0x3/0x6` 修補、GM 指令與 `/api/protocol` 協定總覽。清單計數不是完整相容性證明：
   * **新增 `server/src/protocol/opcodes.ts` 自我文件化強型別協定註冊表**：精確枚舉 `CA.exe` 之 **`178`** 組 `C->S` opcode（含 `C->S 47` `0x00493A3F` `CCheckSSNDlg` `[str realName, str serialNo]`）、**`242`** 組 `S->C` opcode（`46` 個 Dispatcher + `12` 個 `CComponent` vtable）、**`5`** 組 `MTUDP` `udpOp = 0..4`（`CGameStage::sub_4ECF93` / `CNetSyncMan::sub_57A288`）及 `getProtocolCoverageSummary()` 舊版清單計數（其中 `closurePercent == 100` 為固定值，並非測試結果）；另收錄 `9` 組伺服器相容輔助 `C->S` opcode（`1, 2, 11, 15, 18, 31, 124, 255, 319`），兩份清單合計 **`187`** 筆。
   * **Wave 16 新增的 `S->C` 建構器**：`S->C 14 / 55` (`CStage::sub_4BDBF5` `0B` no-op ACK)、`S->C 40` (`0x005643A0` zlib `CISmartStream` 維護公告)、`S->C 41` (`0x0055FB0B` `CEKeyDlg` OTP 挑戰 `[u8 cnt, cnt×{u8 mode, u32 seed}]`)、`S->C 42` (`0x00561394` OTP 驗證結果 `[u8 cnt, u16 code(0|1024|1025), if 1024|1025: cnt×u8 needOtp]`)、`S->C 43` (`0x00561689` `[u8 errCode]`)、`S->C 44` (`0x00562D42` `[u8 status]`)、`S->C 45` (`0x00562F8E` `[u8 status]`)、`S->C 46` (`0x00563359` `[u8 status, if 3: str×3]`)、`S->C 201` (`0x0058C8EA` 帳單瀏覽器 `[str url]`)、`S->C 287` (`0x004B0A63` `CNexonClubDlg` `[u8 mode]`，僅 opt-in，絕不主動發送)。
   * **公會徽章 `CDataI16Dyn` 動態貼圖通道 (`C->S 27` / `C->S 28` -> `S->C 33`)**：新增 `buildGuildEmblemI16DynPayload()` 精確產生 **`560B`** 未壓縮 `CDataI16Dyn::sub_59A5AD` 貼圖流（`[u32LE frameCount(1), u32LE reserved(0), u32LE width(16), u32LE height(16), 28B LE rect(0,0,16,16,0,0,0), u32LE pixelByteLen(512), 512B LE RGB565]`）與 `buildGuildEmblemDynI16PacketS2C33(guildId, markVer, payload)`；`auth-handler.ts` `C->S 27` 依 `r.remaining >= 6` 分流 `6B [u32 guildId, u16 markVer] -> S->C 33` 並保留 `1B [u8 regionCode]` 舊路徑；`room-handler.ts` `C->S 28` 於 `itemUid` 非玩家持有道具且 `getGuildById(itemUid)` 存在時改走 `S->C 33` 公會徽章（否則維持原背包裝備邏輯）。
   * **`C->S 47` (`CCheckSSNDlg`) -> `S->C 62`**：新增 `case 47:` 讀取 `[str realName, str serialNo]` 並依 `serialNo == "invalid"` 回傳 `S->C 62 [u8 status]`（與既有 `C->S 32 -> S->C 62` 並存，二者皆為身分證預檢結果）。
   * **`C->S 113` 突變子指令補齊 (`game-handler.ts`)**：修補 `subOp = 0x6`（`CGameStage::sub_4EDF1F` `0x004EDF1F` -> `S->C 144` `case 6u` -> `sub_44D9BC` 強制泡泡爆破 / 突死淘汰），讀取 `[u8(0x60|slot), u16 px, u16 py]`（無額外負載），設 `rt.alive = rt.trapped = false` 並呼叫 `world.checkMatchCompletion()`；同時修正 `subOp = 0x3` 讀取（支援 `1B` 舊式 `shieldFlag` 與 `2B [u8 rescuerOr255, u8 shieldFlag]` 雙形，但 `S->C 144` `case 3u` 始終僅回顯 `1B shieldFlag`）。
   * **模擬斜線指令**：`/zzang` 因可未經授權向房間廣播，現已停用；`/pm <目標>` 仍僅向發送者回傳帶指定文字的 `S->C 228`，並非推送給指定目標。
   * **GM 控制台 `/api/protocol` 協定總覽端點 + 清單卡片**：回傳協定清單及舊版計數；`coverageVerification: "catalog-only"` 標記計數並非實際覆蓋率驗證，控制台亦顯示此限制。
   * 測試涵蓋部分處理器及封包流程；仍需使用有效負載、不同狀態及實際客戶端驗證，不能由清單數量推論完整相容性。`/api/status` 的 `unhandledOpcodes` 與 `packetDispatchErrors` 分別統計未匹配與拋出例外的分派。

21. **封包路由診斷與 PvE 傷害防呆**：`PacketRouter` 分別統計未匹配 opcode 與處理器例外；Server 的 `C->S 115/116` 簡化傷害解讀要求對戰階段、完整欄位、存在且存活的目標，及屬於發送 session 且存在於 match 的精確席位；仍可憑自己的席位偽造命中，也不能證明真實客戶端相容。`117` 在 Game 階段暫時忽略、不再將腳本事件當傷害，但真正事件功能尚未實作。

> **部署警告**：HTTP GM 控制台與管理 API 預設停用；明確設定 `BNB_ADMIN_PORT` 後才啟用，並綁定 `BNB_BIND_HOST`（預設所有網路介面），沒有身分驗證，且允許跨來源存取。任何能連線的人都可能使用管理功能；僅可在可信任的隔離環境使用，切勿直接暴露到公網。要公開部署須先加上存取控制、TLS 與網路隔離。

> **聊天／處分安全狀態**：C→S 337 原以預設為 1 的 VIP 欄位判斷 GM，現全數忽略。數項直接發放資產、操作對局或全服廣播的測試聊天指令亦停用（完整清單見 README）；`/ladder` 與 `/laddercancel` 現只接受房主連線。其他指令及封包尚未全面審核，交接認證也仍有漏洞，不能對不可信玩家開放。

> **商城入場安全狀態**：`C->S 38` 原可在任何 TCP 角色上只憑封包內 nickname／loginId 附加任意既有帳號（附帶 u32 未驗證），等同繞過 C→S 6 與實驗性嚴格交接直接操作他人資產；現一律 fail-closed，僅接受同一連線已由 C→S 6 附加的帳號，字串與 u32（已檢視為公開 UID）不作身分證據。獨立 `:3850` 商城埠因此無法完成入場，直連商城相容性暫時停用；遊戲內 C→S 316/318 直通隧道不受影響。商城／自由市場階段生命週期封包（`C→S 269/316/317/319/321/324/325/328`）現在也要求已附加帳號，未附加帳號的連線不能開啟隧道或偽造 Shop／UserMarket 階段（影響找人顯示與回房路由）；`shop-social-handler` 其餘會變更資產的封包均已要求 `primaryAccount`，唯讀大廳封包（`C->S 67/69/74/80`）與檢舉 `C->S 105` 也已要求已附加帳號（後者匿名 uid 不再為 0），其餘 session-local 封包仍刻意不加閘。無帳號連線的大廳／房間進入鏈已全面閘門：`C->S 78/77/76`（回大廳、快速加入、指定房間）經 `enterChannelLobby`／`joinRoomAndNotify`／`performQuickJoin` 三個中央檢查點，`C->S 261`（啟用＋Shop stage＋隧道）、`C->S 273`（裝備同步 stage 切換）與 `game-handler` 未列 opcode 的 default（只有實際佔位房間者才進入 Game stage）皆要求已附加帳號，由 `tests/cross-role-auth-observations.test.ts` 的未綁定實測覆蓋。UDP 路徑仍未完成安全審核，`C→S 31` 的角色限制見下方跨角色登入狀態。

> **跨角色登入狀態**：`C→S 2/11/33` 現在只在登入角色連線處理，頻道與商城連線忽略。客戶端證據：2/11 由登入程式碼觸發（`CLoginStageChina` 區域、`sub_5645E8`/`sub_568075` 登入對話框、Beanfun 啟動流程），建包器帶 `facade+20 == -1` login 路由守衛——`sub_5D828F(1, -1, ...)` 經 `sub_5D409A` 結構上解析為 -1，而頻道連線在 `sub_4C55BA` 以 `(type, id)` 設路由後為表索引；33 在 `CEKeyClientHandler`（`0x00561394`）由 `CLoginStageChina` 分派 eKey 挑戰時建構。此前密碼正確者可在頻道連線以 `C→S 2` 整批換綁帳號、重設選頻階段並覆寫 `sessionsByUid`（含已在线帳號索引）。`C→S 31` **刻意未加**角色閘門：建包器 `0x005D8494` 有相同守衛，但反編譯無任何呼叫點，既有 E2E 又將其建模為大廳 2P 追加，真實發送情境未定；它仍需正確密碼、拒絕停權帳號且只能追加至 2 帳。`C→S 6` 的初次交接現在也只在**頻道連線且階段為登入**時處理；四個發送點——`0x004C55BA` 內聯建包、`sub_5D893D` 經 `0x0056C0C8`、`sub_5D8A3F` 經 `0x004B3BF9`/`0x004B7B3E`（`sub_5D8879` 無文字呼叫點）——全都先關閉舊 socket（`sub_5AA9A8`/`sub_5D8157`）、以頻道表重設路由（`sub_5D828F` → `sub_5D409A` 查 `dword_92E6EC`）、重連成功（`sub_5AC031` → `sub_5D847C` → `sub_5D82E1`）後才在非空 socket 檢查下建包，真實客戶端不會在登入或商城連線上發送初次交接。四者在自動註冊開啟時皆可建帳。同一 UID 的重複綁定現在由**較新的認證連線接管**：其他存活連線持有索引時該連線被斷開（`bindAccountSession`，涵蓋 C→S 2/11/31/33 與嚴格／相容 C→S 6 的全部綁定點），同連線重複登入則釋放不再持有的 UID 索引（`rebindAccountSessions`），避免 `removeSession` 不再走訪的永久髒索引，並同步移除該 UID 的 UDP 端點（`peersByUid`＋`uidByAddrKey`；後者是 relay 帧寄件者認證來源，否則換綁後舊位址仍能冒充該 uid），多連線共持規則與 `removeSession` 相同（仍存活的連線持有該 UID 則保留）；`removeSession` 的條件式刪除保證被踢連線的清理不會解除新擁有者的綁定，頻繁的 FIN／交接競速兩個處理順序都安全。`C→S 31` 追加 2P 帳號時跳過已附加的 uid（同封包重複憑證與跨封包重送皆不產生重複 uid，避免同一 uid 佔兩個房間座位）；接管語意（較新認證連線斷開舊連線）由 `server/tests/cross-role-auth-observations.test.ts`（C→S 31）與 `server/tests/strict-channel-handoff.test.ts`（嚴格 C→S 6）直接覆蓋。
