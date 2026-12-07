# 逆向工程自動化提取工具（`tools/re/`）

本目錄保存用來從 `CA.exe`（PE）與 `CA.exe.c`（Hex-Rays 9.4 反編譯）自動產生 `protocol/opcodes.json` 的分析腳本。

## 依賴環境

```bash
python3 -m venv /tmp/bnb_venv
/tmp/bnb_venv/bin/pip install capstone pefile
```

（系統 Python 為 PEP-668 managed，請在 venv 內安裝；`server/` 下的編解碼器與測試**不需要**任何第三方套件。）

## 各腳本職責

| 檔案 | 功能 |
|---|---|
| `core.py` | PE section 載入（VA↔raw offset）、從 `CA.exe.c` 索引 26,978 個函式位址與簽名（lazy 載入避免 OOM）、全域命名表、Capstone 反組譯輔助 |
| `msvc_demangle.py` | MSVC 裝飾名稱（`??_7CStage@@6B@` 等） demangle |
| `parse_vftables.py` | 從 `.rdata` RTTI Complete Object Locator 解析 1,099 個 C++ vftable → `vftables.json` |
| `build_callers_map.py` | 掃描全 `.text` 的 `call rel32` 建立直接呼叫反查圖（15,498 callees / 70,810 edges）→ `callers_map.json`；供 `consolidate.py` 進行 2 層無歧義 RTTI 類別歸屬傳播 |
| `switch_resolver.py` | 符號化比較樹 + 兩層（byte 稀疏表 + dword 跳表）switch 解析 → `stage_dispatch.json`；對話框轉發器僅採計 `hi == lo` 精確葉節點（避免 default 葉節點展開成 65,536 個假 op）→ `dialog_dispatch.json`（6 視窗 / 19 ops） |
| `send_scanner.py` | 建立 `CSendPacket` ctor/reset/writer/sender 表並掃描 `.text` 呼叫點 → `send_sites.json` |
| `c2s_extractor2.py` | C→S ctor 錨定 + 深度 2 跨函式內聯符號執行（支援 EBP/FPO/SEH prolog、vtable 槽位 `+24..+100`、`State.esp_args` 獨立追蹤 `[esp+disp]` outgoing args 與 cdecl `add esp,N` 下移、`push imm; pop reg`、`WRITER_ARITY` 截斷內聯 prolog 保存暫存器、迴圈回邊上限、台版地區/功能開關剪枝） → `c2s_packets.json`（284 funcs / 401 packets，`dynamic_c2s`=0） |
| `s2c_extractor.py` | S→C 從各 Stage case 入口精確追蹤 `CReceivedPacket` reader（含 `0x697360..0x698350` 全系列與模板 `sub_43672B/436747`），支援父類別 fallback、Stage vtable override 解析；每處理完一個 Stage/Dialog 即增量寫出 → `s2c_packets.json` |
| `consolidate.py` | 合併雙向結果、去除互斥分支重複、推斷模板結構體欄位寬度、附加呼叫者簽名、`csysstr` 線索與 `NAMES` / `VERIFIED_LAYOUTS` 人工審計台版版面（含握手登入、頻道分頁 12×28B 名單／50 房目錄、準備室與開局 112 錯誤碼、107–113/120/123→154 Drill/125/126/142、S→C 141 Lucci `(mult,pcroom)=(1,0)`、153 後 8 槽完整重建等） → `protocol/opcodes.json`（298 active ops；命名 C→S 80 / S→C 119；`verified_layout` TCP C→S 43 / TCP S→C 67 / UDP 10） |

## 重新執行流程

中間產物預設讀寫於 `<repo>/.re_cache/`（已加入 `.gitignore`；可用環境變數 `BNB_RE_CACHE` 覆寫）：

```bash
/tmp/bnb_venv/bin/python tools/re/parse_vftables.py
/tmp/bnb_venv/bin/python tools/re/build_callers_map.py
/tmp/bnb_venv/bin/python tools/re/switch_resolver.py
/tmp/bnb_venv/bin/python tools/re/send_scanner.py
/tmp/bnb_venv/bin/python tools/re/c2s_extractor2.py
/tmp/bnb_venv/bin/python tools/re/s2c_extractor.py
/tmp/bnb_venv/bin/python tools/re/consolidate.py
python3 tools/render_spec.py
```

> **注意**：各腳本啟動時都會索引 `CA.exe.c`（約 18 MB）並初始化 Capstone，記憶體受限環境請**依序執行**，勿以 `& … wait` 平行跑多支；尤其 `build_callers_map.py` 若被 OOM killer 終止，平行子 shell 的 `wait` 可能仍回 0。`consolidate.py` 對缺少 `callers_map.json` 採容錯（僅保留 vftable 直接歸屬、漏掉 2 層 RTTI 傳播），執行前請確認 `$BNB_RE_CACHE/callers_map.json` 存在（應為 15,498 callees / 70,810 edges；含傳播後 TCP C→S 具 `owner_classes` 為 **132 / 180**）。
