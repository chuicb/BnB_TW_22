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
| `switch_resolver.py` | 符號化比較樹 + 兩層（byte 稀疏表 + dword 跳表）switch 解析 → `stage_dispatch.json`；支援 `matched0=True` 解析 `if/else if` 型對話框分派器 |
| `send_scanner.py` | 建立 `CSendPacket` ctor/reset/writer/sender 表並掃描 `.text` 呼叫點 → `send_sites.json` |
| `c2s_extractor2.py` | C→S ctor 錨定 + 深度 2 跨函式內聯符號執行（支援 EBP/FPO/SEH prolog、vtable 槽位 `+24..+100`、迴圈回邊上限、台版地區/功能開關剪枝） → `c2s_packets.json` |
| `s2c_extractor.py` | S→C 從各 Stage case 入口精確追蹤 `CReceivedPacket` reader（含 `0x697360..0x698350` 全系列與模板 `sub_43672B/436747`），支援父類別 fallback、Stage vtable override 解析 → `s2c_packets.json` |
| `consolidate.py` | 合併雙向結果、去除互斥分支重複、推斷模板結構體欄位寬度、附加呼叫者簽名與 `csysstr` 線索 → `protocol/opcodes.json` |

## 重新執行流程

中間產物預設讀寫於 `<repo>/.re_cache/`（已加入 `.gitignore`；可用環境變數 `BNB_RE_CACHE` 覆寫）：

```bash
/tmp/bnb_venv/bin/python tools/re/parse_vftables.py
/tmp/bnb_venv/bin/python tools/re/switch_resolver.py
/tmp/bnb_venv/bin/python tools/re/send_scanner.py
/tmp/bnb_venv/bin/python tools/re/c2s_extractor2.py
/tmp/bnb_venv/bin/python tools/re/s2c_extractor.py
/tmp/bnb_venv/bin/python tools/re/consolidate.py
python3 tools/render_spec.py
```
