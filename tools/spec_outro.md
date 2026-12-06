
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

### 10.5 聊天、喇叭、房間與開局核心封包配對 [已驗證]

以下配對均直接核對 `CChatStage` / `CLobbyStage` / `CChattingStage` / `CPrepareStage` / `CGameStage` 的發送端與接收端反編譯碼（**注意 C→S 與 S→C 同號 opcode 語意完全不同**）：

| 功能 | C→S（客戶端發送，Normal Mode 2） | S→C（伺服器下發，Normal Mode 3） |
|---|---|---|
| **公開聊天 / 一般喇叭** | **16**：`str msg`（先經 `sub_5C8E49` filterstr 過濾；`sub_4AD598` 防洗頻：連續 ≥4 次警告 `DontAbuse`，≥6 次鎖 30 秒 `CantChat30Sec`） | **21**：`str from`；若 `from` 以 `"//"` 開頭再讀 `str msg`；`u8 colorFlag`（`sub_4B070C`，`colorFlag != 0` 用 `RGB(255,216,0)` 金黃色） |
| **彩色喇叭（喇叭道具類型 15）** | **72**：`u8 kind(1..5)`, `u8 15`, `str msg`（`sub_4A3E36`；檢查道具庫存，不足彈 `CNoSpeakerDlg`） | 同走 **21** 聊天廣播 |
| **密語（Whisper）** | **20**：`str targetNick`, `str msg`（`sub_4AD598`，本地回顯 `sender -> target : msg`） | **24**：`u8 code`, `str nick`（`sub_4AE106`；`NotInSameChannel`） |
| **查詢玩家位置** | **71**：`u8`（`sub_4A63C9`） | **71**：`u8 state`（`sub_4ACB63`：`LoggedToLoginServer2` / `LoggedToBnBShopServer2` / `UsingChannelWaitRoom` / `UsingGameNow` / `Exchange` / `Practice`） |
| **邀請入房** | **21**：`u16 roomNo`, `u32 roomId`, `str targetNick`, `[u8 1]`（`CChattingStage::sub_4B4F83` / `CPrepareStage::sub_4DB16C`；`CantInviteSelf` / `RoomLeaderOnly`） | **25**：房間邀請／房已解散通知（`ReceiveInvite` / `RoomDestroyed` / `ReceiveInviteExchange`） |
| **加入 / 快速進房** | **76**：`u16 roomNo`, `u32 roomId`, `[u8]`（`sub_4C4D93`）；**67**：`u16 roomNo`, `u32 roomId`（`CLobbyStage::sub_4C50C4` 斜線指令） | **80**：`u8 code`（`WrongPassword` / `CantJoinRoom` / `InvalidGrade` / `InvalidLucci`）；**81**：`u8 code`（裝備檢查 `DontHaveTMItemJoin` 等） |
| **建立房間 / 改房名** | **81**：`u8 玩家數` + 每玩家資料（`CNormalLobbyStrategy::sub_4CCCE2`）；**94**：`str title`（`InvalidRoomName`） | **79**：`u8 code`（`SameRoomExist` / `NoEmptySlot` / `CantCreateRoom`）；**93**：`str`, `str`（`RoomInfoChanged`） |
| **投票踢人（強制退場）** | **91**：`u32 targetUid`, `u8 reason`（`sub_4B4A3E` / `sub_4DAE65`）；**92**：`u32 targetUid`, `u8 agree`（`sub_4B3310`） | **110**：`u32`, `str`（彈出投票窗 `sub_4D54B1`）；**111**：`u8 code`（`BanUser` / `CannotBan` / `BanReflect`） |
| **準備室開局與遊戲載入** | **150**：空負載（房長開局／確認，`CPrepareStage::sub_4D2D9E` → `sub_4D18B3`）；**145**：`u8(1)`（回應 S→C 182） | **113**：空（`InvalidMapReturnToLobby`）；**124**：`u8 code`（`InvalidTMItem` / `InvalidGrade`）；**182**：空（要求載入確認，`CGameStage::sub_4F672F`） |
| **天梯配對 / 外掛斷線** | — | **118**：空（`LadderWait`）；**119**：空（`LadderCancel`）；**191**：`u8 code`（`BannedByHack` / `BannedByHack2`） |

> **聊天斜線指令分派**：以 `/` 開頭的輸入先交給各 Stage 的 `vft+280`（`CChatStage::sub_4AEE8E` → `CChattingStage::sub_4B4F83` / `CLobbyStage::sub_4C50C4` / `CPrepareStage::sub_4DB16C`）。基底 `CChatStage` 指令（`/ignore`、`/autoready`、`/help` 等）多為純本地操作不發封包；房間相關指令（邀請、踢人、改房名、快速進房）才會觸發上表 C→S 封包。

---

## 11. 參考實作使用指南與驗證結果

### 11.1 目錄結構

```text
protocol/
  opcodes.json        # 297 個有效 opcode 的雙向變體、欄位、條件、RTTI 類別歸屬與 csysstr 線索
  csysstr.json        # 5,335 條繁中系統字串（由 csysstr.ssd 解出）
  stringtable.json    # 114 筆道具/資源字串（由 stringtable.ini 解出）
  filterstr.json      # 30 筆禁語過濾規則（由 filterstr.ssd 解出）
server/
  bnb_codec.py        # 完整線路編解碼器（純 Python 標準庫）
  bnb_resources.py    # CISmartStream LE 資源讀寫器與 Stage B 下發封包產生器
  emu_server.py       # asyncio 參考伺服器骨架（握手 + 資源同步 + 登入 + 分流 + 心跳）
  bnb_inspect.py      # 封包檢視器（hex / log / pcap / pcapng、TCP 重組、自動模式、重同步）
  test_bnb_codec.py   # 16 項線路/密碼學單元測試（含獨立手算 golden frames）
  test_bnb_resources.py # 5 項資源容器單元測試
  test_bnb_inspect.py # 5 項檢視器端到端測試（分片、亂序重傳、中途重同步、截斷診斷）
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
# 1. 全部單元測試（僅需 Python 3 標準庫）
python3 server/test_bnb_codec.py       # 16/16 OK
python3 server/test_bnb_resources.py   # 5/5 OK
python3 server/test_bnb_inspect.py     # 5/5 OK (~0.3s)

# 2. 參考伺服器端到端自我對拍（綁定 ephemeral port 0，跑完自動關閉）
python3 server/emu_server.py --self-test

# 3. 啟動參考登入伺服器（預設 0.0.0.0:8510；--login-ip 指定 S->C 7 / multisvr 回報的對外 IP）
python3 server/emu_server.py --host 0.0.0.0 --port 8510 --login-ip 127.0.0.1

# 4. 重新渲染規格書
python3 tools/render_spec.py

# 5. 重新執行逆向管線（需 python3 -m venv .venv && pip install capstone pefile）
BNB_RE_CACHE=/path/to/cache python tools/re/parse_vftables.py
BNB_RE_CACHE=/path/to/cache python tools/re/build_callers_map.py
BNB_RE_CACHE=/path/to/cache python tools/re/c2s_extractor2.py
BNB_RE_CACHE=/path/to/cache python tools/re/s2c_extractor.py
BNB_RE_CACHE=/path/to/cache python tools/re/consolidate.py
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

> **內建精確解碼器（`[verified]`）**：Stage A（S→C Connect 0）、C→S 0、S→C 189/2/1/53（自動解開 SmartStream 並統計 `csysstr`/`multisvr`/`filterstr` 筆數）、C→S 31 / 11（自動還原 `encstr`）、C→S 14、S→C 4（含 `Feat(9)` 尾段）。其餘 opcode 使用 `opcodes.json` 符號追蹤變體進行條件分支探索（未知條件自動比較 take/skip 兩分支，取消耗長度最合理者）。

### 11.5 與真實客戶端對接前的檢查清單

1. **GameGuard / NMCO（nProtect）**：`GameGuard.des`、`nmco3.dll`、`NMCOSrv.exe`、`NDA.dll`、`NPA.dll`、`DWK.dll` 會監控客戶端行程與記憶體；純協定模擬器與客戶端對接時，若官方伺服器會下發反外掛挑戰或客戶端偵測到異常伺服器憑證／DNS，需另行處理（本規格書不包含繞過防作弊之內容）。
2. **`CATW.ini`（320 bytes）**：內容為高熵二進位（非 `ssi1`）。對 `CA.exe`、`Patcher.exe`、`NewPatcher.exe`、`WFC.exe` 掃描皆**無 `"CATW.ini"` 字串引用**；`CA.exe` 中位於 `0x7C3600` 的 `"CATW"` 是傳給 nProtect GameMon 的識別字串，與該檔無關。實測連線 IP/Port 請以 DNS／Hosts 指向模擬登入伺服器，並確認 `emu_server.py --login-ip` 與 `multisvr` 內的 IP 為客戶端可路由位址。
3. **網頁登入 `GI=` Token**：台版透過官網啟動帶入參數；若直接執行 `CA.exe`，需確認命令列參數解析（`sub_5D85A0` 中的 `GI=` 字串來源）或以測試用 token 餵給模擬伺服器。
4. **TX/RX 模式與 Stage B 順序**：
   - Stage A 必須用 **Connect Mode 0** 且**結尾一定要附 `u8 extFlag`（通常 `0`）**。
   - Stage B 必須依序發送 **189 → 2 → 1 → 53**，全部使用 **Normal Mode 3**；每包為 `u8 hasUpdate`（若 `hasUpdate=0` 表示本地版本已吻合，不帶 SmartStream）。若伺服器資源版本與客戶端相同則送 `0` 即可大幅加速進入登入。
   - 進入遊戲階段後，客戶端發送（C→S）固定為 **Normal Mode 2**，接收（S→C）固定為 **Normal Mode 3**。

---

## 12. 已知限制、動態 Opcode 與後續建議

### 12.1 自動追蹤覆蓋率

| 項目 | 數量 | 說明 |
|---|---:|---|
| C→S 發送點實例 | **392** | 掃描 `.text` 所有 `CSendPacket` ctor / reset 呼叫點 |
| C→S 成功追蹤至發送（或有效寫入） | **371 / 392**（排除 7 個 `sub_57B5F4..57B72D` reset 本體後為 **96.4%**） | 其餘主要為間接 vtable 或跨深度 >2 的動態包裝 |
| S→C Stage / Dialog / Template 條目 | **344**（含各 Stage 重複 fallback 視角） | 合併後涵蓋 **229 個 S→C opcode** |
| 有效 opcode 總數（0..338 稀疏） | **297** | 雙向皆用 109 個、僅 C→S 68 個、僅 S→C 120 個 |
| 直接呼叫反查圖（`callers_map.json`） | **15,498** callees / **70,810** edges | 對全 `.text` 掃描 `call rel32` 建立 |
| C→S 變體具單一明確 RTTI 類別歸屬 | **143 / 278**（2 層反向 BFS 傳播，多類別衝突者不傳播） | 例如 `CShopStageNew`、`CChatStage`、`CGOBomber`、`CMapAction*` |
| 人工考證語意命名 | **C→S 40 個 / S→C 63 個** | 涵蓋握手、登入、分流、聊天、喇叭、房間、投票踢人、開局、遊戲同步 |

### 12.2 需要注意的語意陷阱

1. **Opcode 不是全域單向命名空間**：同一個數字（例如 `7`、`12`、`21`、`22`、`48`、`99`、`102..117`、`146`、`199`、`261`、`278`）在不同方向與不同 Stage 代表完全不同的結構。**必須以 `(方向, 傳輸層 TCP/UDP, 當前 Stage, opcode)` 四元組分派**。
2. **迴圈展開與互斥分支**：符號執行器對迴圈回邊設有上限（1 次），因此在第 8、9 章中：
   - C→S 以 `loop_begin … loop_end` 明確標出迴圈寫入段（如 op 31、op 75）。
   - S→C 若同一欄位 PC 被多個分支重複走訪會去重；帶有 `f#N` 條件的欄位表示「僅當前面第 N 個讀取欄位滿足條件時才存在」。
3. **`at_*`（vft `+64..+92`）與 `w_*`（vft `+32..+60`）**：`w_*` 是順序追加（內部以目前游標 `pkt+24` 呼叫 `at_*(pos, …)` 再推進游標）。若追蹤結果出現 `at_*`，表示該處直接指定寫入偏移，需以 `args` 第一個參數（游標位置）為準。
4. **動態 opcode（`op=?`）**：共 16 個 TCP 動態發送點與 1 個 UDP 動態發送點（opcode 來自參數或查表，例如表情／道具快捷列批次封裝），完整清單列於 `protocol/opcodes.json` 的 `dynamic_c2s` 陣列。建議後續以動態插樁（x64dbg / Frida hook `0x57B628`、`0x57B757`、`0x5AA68F`）錄製真實 `(opcode, mode, body)`，並直接以 `server/bnb_inspect.py` 解析補齊名稱。
5. **少量未命名欄位語意**：第 8、9 章中名稱為 `TCP_C2S_<N>` / `TCP_S2C_<N>` 者，其**欄位型別、順序與台版分支條件皆已從機器碼精確提取**，僅業務命名尚未逐一人工考據；可搭配每筆列出的 `呼叫者位址 / 類別` 與 `csysstr 線索` 在 `CA.exe.c` 中對照（函式位址即為 `//----- (00XXXXXX) -----` 標頭）。
