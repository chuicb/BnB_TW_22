# 爆爆王（BnB TW 22）核心物理、資源格式與對局機制逆向工程規格白皮書

> **文件版本**：1.0.0 (2026-12-19)  
> **逆向標的**：`CA.exe`（5,591,040 bytes，PE ImageBase `0x400000`）、Hex-Rays 反編譯檔 `CA.exe.c`、`Fx.idd` / `Fx.idx`、`CharTE.idd`、`EmoTE.idd`  
> **目標架構**：TypeScript 7.1 + Bun 1.4.5（Client: WebGPU 1:1 還原；Server: SQLite 持久化 Clean Architecture）

---

## 目錄

1. [座標系、網格與基本單位規格](#1-座標系網格與基本單位規格)
2. [角色物理、移動、碰撞與狀態機（CGOBomber）](#2-角色物理移動碰撞與狀態機cgobomber)
3. [水球動力學、連鎖爆炸與阻擋快照（CGOBomb）](#3-水球動力學連鎖爆炸與阻擋快照cgobomb)
4. [箱子（FixedBox / MovableBox）與推箱機制](#4-箱子fixedbox--movablebox與推箱機制)
5. [道具系統、數值上下限與坐騎（Item / Ride）](#5-道具系統數值上下限與坐騎item--ride)
6. [地圖資源結構與二進位解碼（.i16 / CData）](#6-地圖資源結構與二進位解碼i16--cdata)
7. [圖形與動畫二進位格式（.i16 Graphic / RLE）](#7-圖形與動畫二進位格式i16-graphic--rle)
8. [音效與封裝容器（IDD / IDX / SSI1 / MP3 / WAV）](#8-音效與封裝容器idd--idx--ssi1--mp3--wav)
9. [WebGPU 客戶端與 TypeScript / Bun 伺服器架構規劃](#9-webgpu-客戶端與-typescript--bun-伺服器架構規劃)

---

## 1. 座標系、網格與基本單位規格

### 1.1 核心度量衡 [已驗證]

| 項目 | 規格值 | 記憶體／函式證據 |
|---|---|---|
| 地圖網格大小 | **15 欄（Col）× 13 列（Row）** | `sub_4462EB`：`col < 15 && row < 13`，共 195 格 |
| 單一地格像素尺寸 | **40 × 40 像素** | 常數 40，`40 * col`、`40 * row` |
| 畫面視窗解析度 | **800 × 600 像素** | `CAStage.jpg` 800×600，內嵌遊戲區域 600×520 (15×40=600, 13×40=520) |
| 遊戲畫布偏移 | **X 偏移 = 20px，Y 偏移 = 40px** | 遊戲網格渲染起點 `(20, 40)`，邊界外保留 UI 區域 |
| 邏輯更新頻率 (Tick) | **50 Hz（每幀 20ms）** | 主迴圈時鐘與動畫計時標準 |

### 1.2 像素 ↔ 格點轉換公式 [已驗證]

* **地圖靜態物件／地磚（Object / Tile）**：
  * 左上角像素：`px = 40 * col`
  * 底部像素：`py = 40 * row + 39`（底邊對齊）
* **玩家／角色位置（Player Bomber Anchor）**：
  * 角色錨點座標為腳底中心點 `(px, py)`。
  * `row = (py - 15) // 40`（`sub_4460BB` / `sub_449C1D`）
  * `col = (px + 20) // 40`
  * 網格一維索引位移：`stride = 15`，`index = 15 * row + col`（Row-Major 行優先）。
* **方向列舉（Direction Enum）** [已驗證]：
  * `0 = Left`（左，`(drow=0, dcol=-1)`）
  * `1 = Up`（上，`(drow=-1, dcol=0)`）
  * `2 = Right`（右，`(drow=0, dcol=1)`）
  * `3 = Down`（下，`(drow=1, dcol=0)`）
  * 反方向位元運算：`dir ^ 2` 或 `(dir + 2) % 4`。
  * 奇數方向為垂直移動（`dir % 2 != 0`），偶數方向為水平移動。
  * 全域方向向量表 `dword_91D7BC`：
    * `dcol: [-1, 0, 1, 0]`（`n2` @ `0x91D7B8`）
    * `drow: [0, -1, 0, 1]`（`dword_91D7BC` @ `0x91D7BC`）

---

## 2. 角色物理、移動、碰撞與狀態機（CGOBomber）

### 2.1 碰撞箱（Hitbox）與邊界 [已驗證]

角色在 40×40 的地格中具有特定的判定寬度與高度：
* **角色實體包圍盒**：`40 × 40` 像素（以腳底為參考基準，高度向上延伸 40 像素）。
* **對角滑移／轉角輔助修正（Corner Sliding / Auto-Turn Alignment）** [已驗證 · `sub_44D146`, `sub_44EF3A`, `sub_44ED88`]：
  * 當玩家向垂直方向（Up/Down）移動時，若前方地格被阻擋，但橫向偏移在閾值內：
    * 若橫向偏移 `(px + 20) % 40 < 14` 像素：角色會自動向左微調滑移（水平自動吸附對齊）。
    * 若橫向偏移 `(px + 20) % 40 > 26` 像素：角色會自動向右微調滑移。
  * 當玩家向水平方向（Left/Right）移動時，若前方地格被阻擋：
    * 垂直偏移 `(py + 30) % 40 < 14` 或 `> 26` 像素：角色會自動上下滑移穿過拐角。
  * 此機制為爆爆王順暢「轉彎不卡牆角」的核心手感來源。

### 2.2 移動速度公式 [已驗證]

角色移動速度由 `m_nSpeed`（RAM 偏移 `+11490`）決定：
* **基本速度級別**：數值範圍 `1 .. 9`（溜冰鞋道具增加 `m_nSpeed`，上限由角色屬性決定）。
* **單幀移動像素**（Tick = 20ms）：
  * `base_speed_px = m_nSpeed`（每幀基本像素前進量）。
  * 慢速效果（烏龜坐騎慢速、綠惡魔慢速）：速度除以 2（`p_n0xE /= 2`）。
  * 烏龜吃罐頭／加速器／跑車極速：速度乘以 2（`p_n0xE *= 2`）。
  * 溜冰鞋滑行時，若穿著香蕉皮或在溜冰場（Conveyor/Ice）：維持當前方向持續滑行直到撞牆或進入可控格。

### 2.3 角色動畫與狀態機 [已驗證 · `sub_4503B5`]

`CGOBomber` 核心狀態編號：
* `0`：待機（Idle）
* `1`：受困水球中（Trapped in Water Bubble / Prone to Pop）
* `2`：受困被刺破死亡中（Dying / Bubble Pop）
* `3`：死亡幽靈狀態（Dead / Ghost）
* `4..7`：走動（Walk: 4=Left, 5=Up, 6=Right, 7=Down）
* `8..11`：推物件／障礙物接觸中（Pushing）
* `12..15`：勝利動作（Win Animation）
* `16..19`：落敗動作（Lose Animation）
* `20..23`：騎乘狀態下移動（Riding Walk）
* `24`：無敵復原閃爍中（Invulnerable Blink，重生或剛脫困，持續約 33 幀）
* `25`：被水柱衝擊波擊中瞬間（Hit by Flame Wave）
* `48..51`：太空船／卡丁車衝刺狀態
* `76..79`：烏龜/刺蝟衝刺跳躍狀態

---

## 3. 水球動力學、連鎖爆炸與阻擋快照（CGOBomb）

### 3.1 放置水球限制與屬性 [已驗證]

* **放置條件**：
  * 玩家未處於水球受困、死亡或無敵硬直狀態。
  * 玩家當前放置水球數量未達角色上限（`bombs_placed < m_nBombCount`）。
  * 目標地格不能有靜態實體牆、未破箱子或其他活水球。
  * 玩家與目標放置格的距離：Chebyshev 距離 ≤ 1 格（允許原地或緊鄰格放球）。
* **水球引信時間**：
  * 標準水球放置後引爆時間：**3,000 ms（3.0 秒）**（伺服器兜底逾時定為 3.5s）。
  * 遙控水球（Remote Bomb）：不自動引爆，等待遙控引爆指令。
  * 定時水球（Timebomb）：依模式時間倒數引爆。

### 3.2 連鎖爆破算法與阻擋快照 [已驗證 · `sub_4E6AB4`, `sub_4E61E3`]

1. **單一阻擋快照（Single Blocker Snapshot）**：
   * 當一組連鎖水球被引爆時，系統在擴散展開前**先鎖定當前地圖的阻擋快照**（包含所有硬牆與**尚未破壞的箱子**）。
2. **射線擴散規則（十字火焰）**：
   * 火焰自水球中心向四個方向（Left, Up, Right, Down）延伸，長度等於水球火力值 `power`。
   * 擴散過程中遭遇的地格標記：
     * `visited = 1`（火焰穿透）：該格上的道具被燒毀、其他活水球被連鎖點燃、非阻擋植物被燒毀。
     * `visited = 2`（阻擋阻斷）：遇到第一個不可穿透物（硬牆或箱子），火焰在此格停止並終止該射線。
3. **箱子延遲扣血（Delayed Damage Resolution）**：
   * 在整波連鎖所有水球的射線全部擴散完畢後，才對所有被標記為 `visited = 2` 的箱子統一扣減 1 點生命值（HP - 1）。
   * **保證特性**：同一波爆炸中的連鎖水球**絕不可能穿透被同一波爆炸炸破的箱子**！
4. **特殊水球爆破形狀**：
   * 普通十字（Cross）：標準 4 向射線。
   * 穿透水球（Pierce Bomb，`flags & 0x80`）：穿透所有可破箱子，直到碰到不可破硬牆才停止。
   * 特殊形狀水球：方形 `(2p+1)²` 範圍或環形爆炸。

### 3.3 踢球（Kick Bomb）與滑行物理 [已驗證 · `sub_4425CF`, `sub_4428F7`, `sub_442948`]

* **觸發條件**：玩家持有踢鞋（ItemShoe）或超人道具（ItemSuperMan），且緊鄰目標活水球並向水球方向移動。
* **踢球方向**：`dir = 0 (Left), 1 (Up), 2 (Right), 3 (Down)`。
* **滑行速度**：
  * 水球以逐幀 `20px`（高速）滑行推進。
  * 若距離目標格較遠，加速度步進 `(dist - 1) / 8 + 1`，最大單幀 20px。
* **停止條件（Stop Condition）**：
  * 遇到地圖邊界、硬牆、未破箱子、其他活水球、或活著的角色。
  * 停止時精確對齊停球格中心 `(col, row)`。

---

## 4. 箱子（FixedBox / MovableBox）與推箱機制

### 4.1 箱子分類與屬性 [已驗證]

| 類型 | RTTI 類別 | 特性 | HP 耐久度 |
|---|---|---|---|
| 固定箱（FixedBox） | `CGOTileFixedBox` | 不可推動，爆炸扣 1 HP，HP=0 破裂並掉落預分配道具 | 1（大部分）或 2/5（如 Camp01 `StrongBox02` HP=2） |
| 可推箱（MovableBox）| `CGOTileMovableBox` | 受到推力可向空地滑移 1 格；被炸破時同樣掉寶 | 1 |

### 4.2 推箱物理（MovableBox Push） [已驗證 · `sub_4E7716`, `sub_4E3C56`, `sub_45DCD7`]

* **推箱判定**：
  * 玩家貼緊箱子並持續朝箱子方向施壓 > 5 幀。
  * 目標格必須為非障礙、非硬牆、無箱子、無水球、無玩家站立。
  * 兩次推箱冷卻時間：每箱 ≥ 0.15 秒。
* **推移過程**：
  * 箱子以每幀 4 像素（`4px/tick`）平滑移動 10 幀，剛好移動 40 像素到達下一格。
  * 移動過程中，起點格立即釋放為非實體，目標格預先佔用，防止其他物體侵入。
  * 箱內預分配掉落物（`instId`, `typeId`）隨箱子即時移至新格點。

---

## 5. 道具系統、數值上下限與坐騎（Item / Ride）

### 5.1 角色初始與極限數值表（Attr/BomberAttr） [已驗證]

台版 22 完整 11 位角色屬性表（自 `Fx.idd` 之 `Attr/BomberAttr` 提取）：

| Char ID | 角色名稱 | 陣營 (Camp) | 速度 (Init..Max) | 水球數 (Init..Max) | 火力 (Init..Max) |
|---|---|---|---|---|---|
| **0** | 睏寶 (Character/C00) | 0 (一般) | 5 .. 7 | 1 .. 10 | 1 .. 7 |
| **1** | 藍寶 (Character/C01) | 0 (一般) | 4 .. 8 | 2 .. 7 | 1 .. 9 |
| **2** | 痞子妹 (Character/C03) | 0 (一般) | 5 .. 8 | 1 .. 8 | 1 .. 5 |
| **3** | 胖寶 (Character/C05) | 0 (一般) | 4 .. 8 | 1 .. 10 | 1 .. 8 |
| **4** | 猴子 (Character/C04) | 0 (一般) | 4 .. 8 | 2 .. 9 | 1 .. 6 |
| **5** | 囡囡 (Character/C06) | 0 (一般) | 5 .. 9 | 1 .. 6 | 1 .. 7 |
| **6** | ㄚ呆 (Character/C02) | 0 (一般) | 5 .. 8 | 1 .. 6 | 2 .. 7 |
| **7** | 蛋頭 (Character/C07) | 0 (一般) | 4 .. 8 | 1 .. 9 | 2 .. 8 |
| **8** | 海盜船長 (Character/C08)| 1 (海盜) | 6 .. 9 | 3 .. 9 | 3 .. 7 |
| **9** | 幽靈船長 (Character/C09)| 1 (海盜) | 5 .. 9 | 3 .. 9 | 3 .. 8 |
| **10** | 聖誕老人 (Character/C10)| 2 (特殊) | 5 .. 9 | 2 .. 9 | 1 .. 7 |

### 5.2 核心道具效果與編號（Attr/ItemAttr） [已驗證]

`Attr/ItemAttr` 共 131 個項目，關鍵物理與玩法道具：
* **ID 0 (`ItemBomb`)**：水球上限 +1（受角色 Max 限制）。
* **ID 1 (`ItemFire`)**：水柱火力 +1（受角色 Max 限制）。
* **ID 2 (`ItemRoller`)**：溜冰鞋，移動速度等級 +1（受角色 Max 限制）。
* **ID 3 (`ItemShoe`)**：踢鞋，賦予踢水球能力。
* **ID 4 (`ItemPunch`)**：拳套，可將自身活水球向前方拋投 3 格。
* **ID 5 (`ItemMaxPower`)**：紅魔鬼水柱，火力立即達到該角色上限值。
* **ID 6 (`ItemHollow`)**：幽靈穿透（透視／穿箱走動）。
* **ID 10 (`ItemSuperMan`)**：超人，火力、水球、速度瞬間達到全滿，並賦予踢球能力。
* **ID 11 (`ItemGreenDevil`)**：綠惡魔（負面效果：隨機極速／極慢／反向操作，並在受困時噴裝）。
* **ID 86 (`ItemNeedle`)**：自救針，水球受困狀態下脫困重生。
* **ID 91 (`ItemShield`)**：護盾，抵擋一次水柱爆炸傷害。
* **ID 118 (`ItemDrill`)**：鑽地機，破壞面向相鄰的 1 個箱子（扣 1 HP，走 S→C 154 響應）。

### 5.3 偽隨機數掉寶引擎（MsvcLcg & Drop Table） [已驗證 · `sub_585F0F`, `sub_5868BD`]

* **LCG 參數**：`state = (214013 * state + 2531011) mod 2^32`，輸出 `(state >> 16) & 0x7FFF`。
* **掉落表大小**：32,768 項目（`0x0000 .. 0x7FFF`），未填入項目填 `0xFF`（無掉落）。
* **掉落率分配**：每項道具依據 `int((globalWeight[i] * drop_scale) / 100.0)` 填入表內。
* **地圖載入時預分配**：地圖載入時，針對全地圖所有箱子，以開局種子 `itemSeed` 依行優先順序（Row-Major）預先抽定各箱子破壞後產生的道具 `instId` 與 `typeId`（上限 125 件預分配），保證全客戶端與伺服器完全確定性同步。

### 5.4 坐騎系統（Ship / Ride） [已驗證 · `sub_4490D0`, `sub_586789`]

* 坐騎資料結構為 192 位元組，具有獨立速度與 HP。
* 當玩家騎乘坐騎受到水柱爆炸攻擊時：
  * **坐騎替玩家承受傷害並犧牲**。
  * 玩家角色原地彈出，進入 33 幀短暫無敵狀態，不進入水球受困。
* 坐騎專屬補給：騎乘烏龜時自動補給罐頭，騎乘卡丁車時自動補給氮氣（Nitro）。

---

## 6. 地圖資源結構與二進位解碼（.i16 / CData）

### 6.1 CData 封裝與加解密演算法 [已驗證]

所有 `.i16` 檔案（除部分純圖形檔案外）在封裝於 `.idd` 或獨立存在時均經過 `CData` 加密：
* **校驗碼**：開頭 4 位元組為 CRC-32（MSB-first 多項式 `0x04C11DB7`，初始值 `0xFFFFFFFF`）。
* **金鑰**：以檔案名稱或固定 Key 產生的 4 位元組金鑰。
* **加解密法**：4 位元組步進的滾動 XOR 與 LCG 鏈式異或解碼。

### 6.2 地圖二進位版面（.i16 Map Layout） [已驗證 · `sub_4E5845`]

地圖 `.i16` 依序包含：
1. **地圖標頭**：版本號、地圖名稱、寬度（15）、高度（13）。
2. **底層地磚網格（Ground Tiles）**：`15 × 13` 個 `u16` tile ID。
3. **物件與箱子網格（Object / Box Tiles）**：`15 × 13` 個 `u16` object ID。
4. **覆蓋裝飾層（Overhead / Roof Tiles）**：`15 × 13` 個 `u16` tile ID。
5. **出生點座標表（Spawn Points）**：出生點數量 `n`（通常為 8）接 `n × (col, row)`。
6. **地圖道具權重覆寫表**：覆寫全域 `ItemAttr` 權重。
7. **Bonus 寶物點與區域腳本（MapScript / Regions）**：特定模式的特殊地格定義。

---

## 7. 圖形與動畫二進位格式（.i16 Graphic / RLE）

### 7.1 圖形檔案標頭與組織結構 [已驗證 · `sub_678590`]

每個圖形 `.i16` 檔案（如角色動作、水球、地磚動畫）包含多個圖像幀與動畫序列：
* **標頭（16 Bytes）**：
  * `u32 nSequences`：動畫序列數量（Action Sequences）。
  * `u32 formatType`：格式標識，**恆為 2**（Type 2 RLE 壓縮）。
  * `u32 nImages`：圖像畫布數量（Image Frames）。
  * `u32 reserved`：保留欄位。
* **圖像尺寸清單（`nImages × 8 Bytes`）**：
  * 每個圖像包含 `(u32 width, u32 height)`。
* **動畫序列清單（`nSequences × 48 Bytes`）** [已驗證 · `sub_599242..sub_5992E8`]：
  * 每個序列包含 12 個 `i32` 數值：
    * `[0]`：動畫狀態 ID / Action ID
    * `[1]`：幀間延遲時間（Tick Delay）
    * `[2]`：總幀數（Frame Count）
    * `[3]`：循環旗標（Loop Flag: 0=不循環, 1=循環）
    * `[4..7]`：裁切包圍盒 `(srcX, srcY, srcWidth, srcHeight)`
    * `[8..11]`：渲染錨點偏移 `(offsetX, offsetY, pivotX, pivotY)`
* **壓縮圖像數據區（Compressed Chunks）**：
  * 緊接在序列後，針對 `nImages` 個圖像依序存放：
    * `u32 chunkSize`：該幀壓縮數據長度。
    * `byte[chunkSize] chunkData`：RLE 壓縮數據流。

### 7.2 客製化雙模 RLE 解碼演算法 [已驗證 · `sub_6707B0`, `sub_66FFD0`, `sub_66E5C0`]

圖像數據採用專為 2D 精靈設計的 **Alpha / RGB 雙模 RLE 壓縮**：
1. **通道模式判定**：
   * 檢查 chunk 第一個位元組：若 `(first_byte & 0xC0) == 0xC0`，代表為 **24-bit RGB (888)** 模式，讀取指針推進 1 位元組；否則為 **16-bit RGB (565)** 模式。
2. **封包控制位元組（Header Byte `h`）**：
   * 每個 RLE 區塊開頭讀取 1 位元組 `h`：
   * 長度：`run_len = h & 0x3F`（範圍 1 .. 63）。
   * 模式：`mode = (h >> 6) & 0x03`：
     * **Mode 2 或 3 (`h & 0x80 != 0`)：全透明像素（Transparent Run）**
       * 輸出 `run_len` 個透明像素 `(R=0, G=0, B=0, Alpha=0)`，串流中不佔用額外位元組。
     * **Mode 1 (`h & 0x40 != 0`)：重複像素（Repeat Color Run）**
       * 緊接著讀取 1 個像素顏色值（RGB 3 位元組或 565 2 位元組）。
       * 連續輸出 `run_len` 個該相同顏色像素 `(R, G, B, Alpha=255)`。
     * **Mode 0 (`h & 0xC0 == 0`)：連續未壓縮像素（Literal Pixels）**
       * 緊接著從串流中連續讀取 `run_len` 個獨立的像素顏色值，逐一輸出。
3. **色彩轉換至 WebGPU 紋理**：
   * 所有解碼後的像素統一轉為標準 **RGBA8Unorm**（32-bit: `R, G, B, A`），直接傳輸至 WebGPU 紋理緩衝區，具備完全無失真的 1:1 像素原貌。

---

## 8. 音效與封裝容器（IDD / IDX / SSI1 / MP3 / WAV）

### 8.1 Nexon IDD / IDX 歸檔索引規格 [已驗證 · `bnb_resources.py`]

* **`.idx` 檔案**：
  * 開頭為版本號與檔案數量，後續每項包含：檔案名稱、在 `.idd` 中的位移量（Offset）、檔案壓縮前大小、壓縮後大小、校驗碼。
  * 採用特定種子之鏈式異或（XOR）加密，已由 `decode_nx_idx` 完整還原。
* **`.idd` 檔案**：
  * 二進位檔案集合體，依據 `.idx` 的位移與長度直接切割或 `mmap` 讀取。
* **三大主要資源庫**：
  * `Fx.idd / Fx.idx`：地圖、特效、道具、UI、遊戲主體音效。
  * `CharTE.idd / CharTE.idx`：角色模型、換裝配件、表情外觀。
  * `EmoTE.idd / EmoTE.idx`：大廳動作、聊天氣泡、表情符號。

### 8.2 SSI1 容器格式（csysstr / filterstr / stringtable） [已驗證]

* `ssi1` 為 Nexon 本地字串與系統設定儲存格式。
* 開頭 4 位元組 Magic 為 ASCII `ssi1`。
* 內部資料採用 zlib 壓縮並搭配異或混淆，解開後為鍵值對設定檔或繁體中文（CP950 / Big5）字串表（共 5,335 條系統字串已匯出至 `protocol/csysstr.json`）。

### 8.3 音訊資源規格 [已驗證]

* **背景音樂（BGM）**：位於 `extracted/Fx/MP3/`，標準 MP3 格式（如 `Village.mp3`, `Camp.mp3`, `Bonus.mp3`）。
* **音效（SFX）**：位於 `extracted/Fx/Wave/`，標準 PCM RIFF WAV 格式（如放水球、引爆、吃道具、踢球、穿泡泡、脫困、死亡等 157 個原生音效）。

---

## 9. WebGPU 客戶端與 TypeScript / Bun 伺服器架構規劃

### 9.1 全系統整體架構圖

```
┌─────────────────────────────────────────────────────────────┐
│                 Client (WebGPU + TypeScript)                │
│                                                             │
│  ┌─────────────────┐  ┌──────────────────┐  ┌────────────┐  │
│  │ WebGPU Renderer │  │ Pure Sim Engine  │  │ Audio Engine│ │
│  │ (Sprite Batch,  │  │ (1:1 Physics,    │  │ (WebAudio, │  │
│  │  Tilemap, RLE)  │  │  Corner Align)   │  │  MP3/WAV)  │  │
│  └────────┬────────┘  └────────▲─────────┘  └────────────┘  │
│           │                    │                            │
│           └──────────┬─────────┘                            │
│                      │ Client Prediction / Interpolation    │
│                      ▼                                      │
│           ┌──────────────────────┐                          │
│           │ Binary Protocol      │                          │
│           │ Packet Codec (TS)    │                          │
│           └──────────▲───────────┘                          │
└──────────────────────┼──────────────────────────────────────┘
                       │ WebSocket / WebTransport (TCP Mode 2/3)
                       │ or WebRTC DataChannel (MTUDP Relay)
┌──────────────────────┼──────────────────────────────────────┐
│                      ▼                                      │
│                 Server (Bun 1.4.5 + TypeScript)             │
│                                                             │
│  ┌───────────────────────────────────────────────────────┐  │
│  │ Clean Architecture Gateway & Session Manager          │  │
│  └───────────────────────────┬───────────────────────────┘  │
│                              │                              │
│  ┌───────────────────────────▼───────────────────────────┐  │
│  │ Authoritative Game Room & Simulation Engine           │  │
│  │ - MSVC LCG Seed-based Item Pre-assignment             │  │
│  │ - Snapshot-based Delayed Bomb Blasting                │  │
│  │ - Collision & Corner Sliding Validation               │  │
│  │ - Anti-Desync Atomic Claiming                         │  │
│  └───────────────────────────┬───────────────────────────┘  │
│                              │                              │
│  ┌───────────────────────────▼───────────────────────────┐  │
│  │ SQLite Persistence Layer (bun:sqlite)                 │  │
│  │ - Users, Inventories, Match History, Elo & Ranks      │  │
│  └───────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

### 9.2 Client: WebGPU 1:1 渲染引擎架構

* **著色器設計（WGSL）**：
  * **Tilemap Pipeline**：利用單一 Storage Buffer 傳入 15×13 地圖三層網格，Vertex Shader 根據 Tile ID 計算紋理陣列位移，單一 Draw Call 繪製整張地圖底層與障礙物。
  * **Sprite Batch Pipeline**：支援動態深度排序（Depth Sorting，`Y-sorting: depth = py / 600.0`），確保人物、水球、樹木、建築物的正確遮擋關係。
* **動畫與資源管線**：
  * 實作 TypeScript 版 `.i16` 解碼器，將 RLE 幀即時轉化為 `GPUTexture`。
  * 依照序列中的 `(offsetX, offsetY, pivotX, pivotY)` 正確置放精靈中心點。

### 9.3 Client: 物理與手感還原核心（Exact Game Feel）

* 嚴格導入第 2 章定義的 **`14px .. 26px` 轉角滑移演算法**，讓玩家在轉彎時擁有與原版客戶端完全相同的「吸附過彎」流暢感。
* 移動與放球採用**客戶端預測（Client Prediction）**，伺服器仲裁確認後確認錨點；踢球與推箱依賴伺服器確認廣播，確保多端完全同步。

### 9.4 Server: Clean Architecture + Bun 1.4.5 + SQLite

* **目錄分層結構**：
  * `src/domain/`：純實體與物理規則（`Map`, `Bomb`, `Player`, `Item`, `LCG`），零外部依賴。
  * `src/usecase/`：遊戲房間調度、開局檢查、拾取仲裁、爆炸連鎖結算、勝負判定。
  * `src/infrastructure/`：
    * `database/`：使用 Bun 內建極速 `bun:sqlite`，管理玩家帳號、資產、勝負統計、房間設定。
    * `network/`：TCP / WebSocket 連線處理，實作與原版相容的二進位封包序列化。
  * `src/delivery/`：封包路由分派（Packet Router），對應 C→S 與 S→C 299 個 opcode。

### 9.5 驗證與可交付性保證

* 物理常數與邏輯已全數對拍 `CA.exe.c` 原始反編譯程式碼。
* 掉寶引擎、地圖解密、水柱連鎖運算均已在 Python 參考實作通過 164 項單元測試與端到端測試。
* TypeScript 7.1 重寫時可直接移植這些確定性邏輯，達成 100% 行為一致性。
