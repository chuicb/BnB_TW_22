# Wire Layer 逆向工程完整記錄

本文件記錄 `CA.exe` 封包線路層（frame / cipher / primitive / raw block / smartstream）
的**每一項結論與其 RE 出處**，並標明驗證方式。目標是讓任何人只讀這份文件就能重寫一個
bit-exact 的編解碼器，不需要再打開 dump。

所有位址均為 `CA.exe` 的靜態虛擬位址，對應 `CA.exe.c` 的 `//----- (00XXXXXX)` 註解。

---

## 0. 驗證方法

三種獨立來源互相核對，任何一項不一致都視為未結案：

| 來源 | 位置 | 角色 |
|---|---|---|
| **A. 反編譯** | `CA.exe.c` | 最終事實來源（instruction-level） |
| **B. Python oracle** | `server/bnb_codec.py` | 可執行的參考實作 |
| **C. TypeScript 重寫** | `ts/src/wire/*.ts` | 本專案交付物 |

B 與 C 的對齊不是靠人眼，而是靠 **263 個由 B 產生的測試向量**：

```bash
python3 tools/gen_oracle_vectors.py   # 由 Python 產生 ts/test/oracle-vectors.json
cd ts && bun test                     # TS 逐位元組比對（510 個斷言）
```

> **為什麼不能只靠往返測試**：若編碼與解碼共用同一個錯誤常數，往返必然自洽而全綠。
> 本專案历史上正是因此讓一個 mode 3 的規格錯誤存活了很久（見 §5）。只有
> 「Python 產生的固定向量 → TS 比對」能抓到這類錯誤。

---

## 1. 四個常數（逐值核對）

| 常數 | 值 | 寫入（XOR 版） | 讀取（XOR 版） |
|---|---|---|---|
| `XOR_U8` | `0x5A` | `sub_669220` | `sub_6693B0` |
| `XOR_U16` | `0xA569` | `sub_669230` | `sub_6693C0` |
| `XOR_U32` | `0x96CA5395` | `sub_669250` | `sub_6693E0` |
| `XOR_U64` | `0x71B18589` | `sub_669280` | `sub_669410` |

**四個常數彼此獨立，不是嵌套關係**：

- `XOR_U16 & 0xFF == 0x69`，與 `XOR_U8 == 0x5A` 無關。
- `XOR_U32 & 0xFFFF == 0x5395`，與 `XOR_U16` 無關。

`XOR_U64` 的行為與其他三者不同：**只有高 32 位被 XOR，低 32 位原樣通過**
（`sub_669410` 的運算式對 `a1[4..7]` 做 `^0x71B18589`，前四 byte 直接搬）。

---

## 2. 純量 XOR 的適用範圍 — 本文件最重要的一節

### 2.1 規則

CA.exe 每一個型別寫入器／讀取器都執行**同一個三分支**：

```c
v6 = *(this + 7);                  // mode
if (v6 != 0) {
    if ((unsigned)(v6 - 1) <= 2)   // mode 1, 2, 3
        <XOR 版>;
    else
        <純版>;
} else                             // mode 0
    <純版>;
```

**結論：mode 1、2、3 一律做純量 XOR；只有 mode 0 是純的。**

### 2.2 逐型別對照表

| 型別 | 寫入器 | 讀取器 |
|---|---|---|
| u8 | `sub_695FE0` | `sub_6974B0` |
| u16 | `sub_696070` | `sub_6966B0` |
| u32 | `sub_696100` | `sub_6966F0` |
| u64 | `sub_696190` | `sub_6967D0` |
| raw block | `sub_696210` → `sub_6692F0` | `sub_696770` → `sub_669490` |
| connect opcode (u8) | `sub_6969C0` / `sub_6969F0` | `sub_6963B0` |

### 2.3 三個獨立佐證

**佐證一 — 讀取端**（`sub_6966B0`，u16 讀取器）：

```c
v3 = *(this + 8);
v4 = (_BYTE *)(a2 + *(this + 3));
if ( v3 != 0 && (unsigned int)(v3 - 1) <= 2 )
    return sub_6693C0(v4);      // XOR 0xA569
else
    return sub_669120(v4);      // 純 BE
```

**佐證二 — 框架層**（`sub_695E20`）：`case 2` 用 `sub_669230`（`^0xA569`）寫 u16 長度，
`case 3` 用 `sub_669250`（`^0x96CA5395`）寫 u32 長度，而兩者對 body 用的是**同一個**
`sub_695B00` 滾動密碼。若 mode 3 的欄位真的不做純量 XOR，同一條讀取路徑就會與 mode 2
產生不相容的 body。

**佐證三 — 封包讀取器**（`sub_6963B0`，整包解析）：mode 0 用 `sub_669120`（純），
mode 1/2/3 全部走 `sub_6693B0`（XOR）。

### 2.4 這一節過去錯在哪裡

舊版規格書同時寫了兩句互相矛盾的話：

- 「Opcode 也先做純量 XOR」（正確）
- 「Mode 3 基本型別與 raw block **不做純量 XOR**（同 Mode 0）」（錯誤）

錯誤的推論鏈是：「mode 3 的長度欄 XOR 了 `0x96CA5395`，所以欄位不 XOR」。
實際上**長度欄的 XOR 與欄位的 XOR 是兩件獨立的事**，兩者剛好都遵循 §2.1 的規則，
但在 mode 1/2 看起來像巧合，於是被誤讀成「只有長度 XOR」。

---

## 3. 框架格式

### 3.1 版面

```
normal : [chk u8][gap u8][len][body ...][trailer]
connect: [chk u8]      [len][body ...][trailer]
```

### 3.2 四種 mode 的參數

| mode | 長度欄位置 | 長度欄寬度 | body 起點 | 長度編碼 | trailer | 總長度 |
|---|---:|---:|---:|---|---|---:|
| 0 | 2 | 2 | 4 | 純 BE16 | 無 | `4 + n` |
| 1 | 2 | 2 | 4 | `^0xA569` | 純 BE32 CRC-32 | `8 + n` |
| 2 | 2 | 2 | 4 | `^0xA569` | u8 CRC-8 | `5 + n` |
| 3 | 2 | **4** | **6** | **`^0x96CA5395`** | u8 CRC-8 | `7 + n` |

connect 通道的長度欄位置左移 1 byte（`1`），body 起點同步左移（`3` / `5`），長度值為
`total - 3`（mode 0/1/2）或 `total - 6`（mode 3）。

### 3.3 mode 3 的長度欄 RE 出處

```c
case 3u:
  sub_669250((_BYTE *)(a2 + 2), a3 - 7);   // ^0x96CA5395, body 起點 a2+6
  v15 = (int *)(a2 + 6);
```

對照 `case 2u`：

```c
case 2u:
  sub_669230((_BYTE *)(a2 + 2), a3 - 5);   // ^0xA569, body 起點 a2+4
```

### 3.4 各 mode 的用途

| mode | 用途 | 依據 |
|---|---|---|
| 0 | 連線建立階段（Stage A） | 客戶端初始 RX mode 為 0 |
| 1 | 未觀測到實際使用 | — |
| 2 | **C→S 遊戲階段預設** | `CSendPacket` 建構子預設 mode 2 |
| 3 | **S→C 遊戲階段預設** | `sub_6999F0(conn, 3)` 於 Stage A 後設定 |

RX 模式由 `CPacketSocket::sub_6999F0` 設定（`if (n4 < 4) *(this + 8) = n4;`），
有五處呼叫點傳入 `3`（`vft+28(conn, 3)`），分別在 Stage A 完成後與 S→C op 2 處理內。

### 3.5 check byte

```
keyA 未知：        k0 & 0xFF
伺服器 → 客戶端：  (keyA + k2) ^ (k0 + ctrR)
客戶端 → 伺服器：  (keyA + k2) ^ (k1 + ctrS)
```

`k0 = 0x66`、`k1 = 0xC0`、`k2 = 0xE7`，`ctrR = ctrS = 40`，`stepR = stepS = 3`。

### 3.6 滾動密碼（`sub_695B00` / `sub_695BA0`）

```
seed0 = ctr ^ 0x53351D9C
每 4 bytes：s = s * 1674226915 (0x63CAACE3) mod 2^32
            word ^= s
尾端不足 4 bytes：與最後一個 s 的低位 bytes 做 XOR
```

---

## 4. raw block 的 4/2/1 分塊

`sub_6692F0`（寫）與 `sub_669490`（讀）都**不是逐 byte 複製**，而是依剩餘長度分塊：

| 剩餘長度 | 使用的函式 | 常數 |
|---:|---|---|
| `>= 4` | `sub_669250` / `sub_6693E0` | `XOR_U32` |
| `>= 2` | `sub_669230` / `sub_6693C0` | `XOR_U16` |
| `== 1` | `sub_669220` / `sub_6693B0` | `XOR_U8` |

**因此 3 bytes 的內容會編成「一個 u16 + 一個 u8」。**

這在實務上造成過一個真實 bug：S→C op 154（鑽地機破箱回音）曾用 `raw()` 寫
`[row, col, slot|dir]` 三個 byte，結果前兩個 byte 被併成一個 `^0xA569` 的 u16；
而客戶端的 `sub_4ECD11` 用**三次 `sub_6974B0`**（各自 `^0x5A`）讀取，
拿到的會是 `0xF9 / 0x31` 而不是 `2 / 6`。修正為三個獨立 `.u8()` 後才正確。

> **判準**：判斷一個欄位該用 `raw()` 還是逐 `u8()`，看客戶端處理該 opcode 的函式。
> 連續呼叫 `sub_6974B0` → 逐 u8；呼叫 `sub_696770` → raw block。

---

## 5. 長度前綴字串

`sub_6690D0`（寫）／`sub_6691E0`（讀）：

```
[BE16 or BE16^0xA569  字串長度][字串 bytes（以 raw block 方式編碼）]
```

- 長度是**位元組數**，不是字元數。
- 文字編碼為 **CP950 (Big5)**。
- `ts/src/wire/cp950-table.ts` 由 `tools/gen_cp950.py` 從 Python 的 cp950 codec 產生
  13752 對，雙向共用同一張表。

另有 `encstring`（`sub_6956E0`）：長度欄相同，但字串本體用**滾動密碼**而非 raw block。

---

## 6. COSmartStream

`sub_6985C0`（編）／`sub_6984C0`（解）：

```
內層: [0x18][u32 LE bodyLen][body]
  body = [flag 0][payload]                          未壓縮
  body = [flag 1][u32 LE rawLen][zlib stream]       壓縮
外層: mode 0 → 直接接內層
      mode 1/2/3 → [u32 ^ XOR_U32 == len(inner)][inner]
```

壓縮與否的判準是 `len(comp) + 4 < n`，即壓縮後至少省 5 bytes 才壓。

> **實作陷阱（已修正）**：Bun 的 `deflateSync` 輸出的是 **raw deflate**，不含 zlib
> 標頭與 Adler-32。而 `zlib.compress(level=9)`（以及 `sub_6985C0`）輸出的是完整
> zlib stream（`0x78 0xDA` 開頭、4-byte Adler-32 結尾）。TS 端必須自行加／去這層包裝，
> 否則位元組不同。

---

## 7. CRC 與 Adler-32

| 項目 | 多項式 / 參數 | 函式 |
|---|---|---|
| CRC-32 | `0x04C11DB7`，非反射，init = counter，**無最終 XOR** | `sub_668E80` |
| CRC-8 | `0x07` | `sub_668F90` |
| Adler-32 | seed 由呼叫端提供（ssi1 用 0） | `sub_658610` |

**Adler-32 的 seed 語意**（容易寫錯，已用 CPython 實測確認）：

```
adler32(b"",   seed) == seed            // 空輸入原樣返回
adler32(data,  seed) 起始 a = seed & 0xFFFF，b = seed >>> 16
```

> 注意 `adler32(b"")` 在 Python 預設 seed 下是 **1**，但 `adler32(b"", 0)` 是 **0**。

---

## 8. opcode 替換表（Header Converter）

`sub_69A0E0` / `sub_69A100` 查表 `byte_923D10` / `byte_924D10`：

```c
char __cdecl sub_69A0E0(int a1, int a2) { return byte_923D10[256 * a1 + a2]; }
```

- 表大小 **256 × 256 = 65536 bytes**。
- 索引為 `keyA * 256 + opcode_byte`。
- **只在 `a4 != 0` 時使用**（`sub_695E20` mode 0 的 opcode 替換、`sub_6963B0` mode 0 的
  反替換），即連線初期，**與 mode 3 無關**。

---

## 9. 已解決的疑慮

| # | 疑慮 | 結論 |
|---|---|---|
| 1 | mode 3 的欄位是否做純量 XOR？ | **是**。見 §2。舊文件錯誤已更正。 |
| 2 | mode 3 的長度欄是否 XOR？ | **是**，`^0x96CA5395`（`sub_669250`）。 |
| 3 | `raw()` 是否等同逐 byte 複製？ | **否**，4/2/1 分塊。見 §4。 |
| 4 | opcode 是否有純量 XOR？ | **是**（mode 1/2/3）。 |
| 5 | `byte_923D10` 是否與 mode 3 有關？ | **否**，只在 `a4 != 0`（連線期）使用。 |

## 10. 尚未完全確認

| # | 項目 | 狀態 |
|---|---|---|
| 1 | mode 1 是否真的在正式流程中使用 | 未觀測到；推測僅為保留模式 |
| 2 | `byte_923D10` / `byte_924D10` 的完整表格內容 | 未從 dump 抽出（只確認大小與索引方式） |
| 3 | connect 通道 mode 3 的實際使用 | 參考實作支援，但實機流程未見 |

以上三項均已明確標記為「未確認」，不影響現有實作的正確性。
