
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

### 10.3 好友名單：S→C op 102 / 103 [符號追蹤 + 已驗證開關]

- **op 102**（`CSessionStage` → `vtbl+328`）：`u8`、`u32`，之後依狀態旗標（`u8`）分兩種記錄格式讀取 `{ raw[3], u32, u8, [Feat(15)=T: str, u32] }`；台版 `Feat(15)=True`，每筆好友含額外字串（暱稱／備註）與 `u32`（伺服器／頻道狀態）。
- **op 103**（`vtbl+336`）：`u8`, `u32`（單筆狀態更新／離線通知）。

### 10.4 資源表同步：C→S 278 ↔ S→C 278 / 189 [已驗證]

- 本地快取（`CLocalCache`）比對 `fxstock.ini`、`stringtable.ini`、`packagemap.ini` 版本不符時，`sub_59449A` 發送 **C→S 278（空負載）**。
- 伺服器端對應下發使用 `COSmartStream` 承載與本地 `ssi1` 內層相同的資料流（例如 `sub_594136` 讀取 `stringtable`：`u16 count`，每筆 `u32 id`（`sub_699610`）+ `LE-u32-len str`（`sub_6997B0`））。
- **編碼差異提醒**：網路封包本體是 **Big-Endian + Mode 純量 XOR**；但 **`COSmartStream` 解壓後的內容（`CISmartStream`）是 Little-Endian 且不做純量 XOR**（`sub_6995F0` LE u16、`sub_699610` LE u32、`sub_6997B0` LE u32 長度字串）。實作資源下發時切勿混用兩種位元組序。

---

## 11. 參考實作使用指南與驗證結果

### 11.1 目錄結構

```text
protocol/
  opcodes.json        # 297 個有效 opcode 的雙向變體、欄位、條件、呼叫者與 csysstr 線索
  csysstr.json        # 5,335 條繁中系統字串（由 csysstr.ssd 解出）
server/
  bnb_codec.py        # 完整線路編解碼器（純 Python 標準庫）
  test_bnb_codec.py   # 15 項單元測試
  emu_server.py       # asyncio 參考伺服器骨架（握手 + 登入 + 分流 + 心跳）
tools/
  render_spec.py      # 由 opcodes.json 重新產生本文件第 8、9 章完整表格
  spec_intro.md       # 本文件第 1～7 章源稿
  spec_outro.md       # 本文件第 10～12 章源稿
docs/
  BnB_TW_22_協定規格書.md
```

### 11.2 執行測試

```bash
# 1. 單元測試（不需安裝任何套件）
python3 server/test_bnb_codec.py

# 2. 參考伺服器端到端自我對拍（本機 127.0.0.1:18510 短暫啟動後自動關閉）
python3 server/emu_server.py --self-test

# 3. 啟動參考登入伺服器（預設 0.0.0.0:8510）
python3 server/emu_server.py --host 0.0.0.0 --port 8510

# 4. 修改分析資料後重新渲染規格書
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

### 11.4 與真實客戶端對接前的檢查清單

1. **GameGuard / NMCO（nProtect）**：`GameGuard.des`、`nmco3.dll`、`NMCOSrv.exe`、`NDA.dll`、`NPA.dll`、`DWK.dll` 會監控客戶端行程與記憶體；純協定模擬器與客戶端對接時，若官方伺服器會下發反外掛挑戰或客戶端偵測到異常伺服器憑證／DNS，需另行處理（本規格書不包含繞過防作弊之內容）。
2. **`CATW.ini`（320 bytes）**：內容為高熵加密二進位（非 `ssi1` 格式），且 `CA.exe` 的 `.rdata` 中沒有 `"CATW.ini"` 字串常數（僅有 `stringtable.ini / fxstock.ini / packagemap.ini / multisvr.ini / channel01.ini / channel02.ini`）；該檔案極可能由 `Patcher.exe` / `NewPatcher.exe` / `WFC.exe` 或外層啟動器讀寫。實測連線 IP/Port 請以 DNS／Hosts 指向你的模擬登入伺服器。
3. **網頁登入 `GI=` Token**：台版透過官網啟動帶入參數；若直接執行 `CA.exe`，需確認命令列參數解析（`sub_5D85A0` 中的 `GI=` 字串來源）或以測試用 token 餵給模擬伺服器。
4. **Stage B 版本檢查**：C→S op 0 的 4 個 `u32` 必須與伺服器回覆的資源版本一致，否則客戶端會自動發送 C→S 278 要求更新資源表，或在 S→C op 7 收到 code `4`（`ErrVersionMisMatch`）時中止。

---

## 12. 已知限制、動態 Opcode 與後續建議

### 12.1 自動追蹤覆蓋率

| 項目 | 數量 | 說明 |
|---|---:|---|
| C→S 發送點實例 | **392** | 掃描 `.text` 所有 `CSendPacket` ctor / reset 呼叫點 |
| C→S 成功追蹤至發送（或有效寫入） | **371 / 392**（排除 7 個 `sub_57B5F4..57B72D` reset 本體後為 **96.4%**） | 其餘主要為間接 vtable 或跨深度 >2 的動態包裝 |
| S→C Stage / Dialog / Template 條目 | **344**（含各 Stage 重複 fallback 視角） | 合併後涵蓋 **229 個 S→C opcode** |
| 有效 opcode 總數（0..338 稀疏） | **297** | 雙向皆用 109 個、僅 C→S 68 個、僅 S→C 120 個 |

### 12.2 需要注意的語意陷阱

1. **Opcode 不是全域單向命名空間**：同一個數字（例如 `7`、`12`、`21`、`22`、`48`、`99`、`102..117`、`146`、`199`、`261`、`278`）在不同方向與不同 Stage 代表完全不同的結構。**必須以 `(方向, 傳輸層 TCP/UDP, 當前 Stage, opcode)` 四元組分派**。
2. **迴圈展開與互斥分支**：符號執行器對迴圈回邊設有上限（1 次），因此在第 8、9 章中：
   - C→S 以 `loop_begin … loop_end` 明確標出迴圈寫入段（如 op 31、op 75）。
   - S→C 若同一欄位 PC 被多個分支重複走訪會去重；帶有 `f#N` 條件的欄位表示「僅當前面第 N 個讀取欄位滿足條件時才存在」。
3. **`at_*`（vft `+64..+92`）與 `w_*`（vft `+32..+60`）**：`w_*` 是順序追加（內部以目前游標 `pkt+24` 呼叫 `at_*(pos, …)` 再推進游標）。若追蹤結果出現 `at_*`，表示該處直接指定寫入偏移，需以 `args` 第一個參數（游標位置）為準。
4. **動態 opcode（`op=?`）**：共 16 個 TCP 動態發送點與 1 個 UDP 動態發送點（opcode 來自參數或查表，例如表情／道具快捷列批次封裝），完整清單列於 `protocol/opcodes.json` 的 `dynamic_c2s` 陣列。建議後續以動態插樁（x64dbg / Frida hook `0x57B628`、`0x57B757`、`0x5AA68F`）錄製真實 `(opcode, mode, body)` 補齊名稱。
5. **少量未命名欄位語意**：第 8、9 章中名稱為 `TCP_C2S_<N>` / `TCP_S2C_<N>` 者，其**欄位型別、順序與台版分支條件皆已從機器碼精確提取**，僅業務命名尚未逐一人工考據；可搭配每筆列出的 `呼叫者位址 / 類別` 與 `csysstr 線索` 在 `CA.exe.c` 中對照（函式位址即為 `//----- (00XXXXXX) -----` 標頭）。
