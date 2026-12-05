export function renderDashboardHtml(): string {
  return `<!DOCTYPE html>
<html lang="zh-Hant-TW">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>台灣爆爆王 BnB TW v22 伺服器控制台</title>
  <style>
    :root {
      --bg: #0b1220;
      --panel: #131e33;
      --panel-alt: #182642;
      --border: #263a63;
      --accent: #38bdf8;
      --accent-strong: #0284c7;
      --ok: #22c55e;
      --warn: #f59e0b;
      --text: #f1f5f9;
      --muted: #94a3b8;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Noto Sans TC", "Microsoft JhengHei", sans-serif;
      background: radial-gradient(circle at top right, #172b4d 0%, var(--bg) 55%);
      color: var(--text);
      min-height: 100vh;
    }
    header {
      padding: 20px 28px;
      border-bottom: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      background: rgba(15, 23, 42, 0.85);
      backdrop-filter: blur(8px);
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .badge-ok {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      background: rgba(34, 197, 94, 0.16);
      color: #4ade80;
      border: 1px solid rgba(34, 197, 94, 0.35);
    }
    .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--ok); }
    h1 { margin: 0; font-size: 20px; letter-spacing: 0.3px; }
    .subtitle { font-size: 12px; color: var(--muted); margin-top: 2px; }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    button, .btn {
      background: linear-gradient(180deg, var(--accent), var(--accent-strong));
      color: #fff;
      border: none;
      border-radius: 8px;
      padding: 8px 14px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
      transition: opacity 0.15s;
    }
    button:hover, .btn:hover { opacity: 0.9; }
    button.secondary {
      background: var(--panel-alt);
      border: 1px solid var(--border);
      color: var(--text);
    }
    main { max-width: 1320px; margin: 0 auto; padding: 24px 28px 48px; }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 14px;
      margin-bottom: 22px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
    }
    .kpi-label { font-size: 12px; color: var(--muted); }
    .kpi-value { font-size: 26px; font-weight: 700; margin-top: 6px; color: var(--accent); }
    .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
    .grid-2 {
      display: grid;
      grid-template-columns: 1.15fr 0.85fr;
      gap: 18px;
      margin-bottom: 18px;
    }
    @media (max-width: 960px) { .grid-2 { grid-template-columns: 1fr; } }
    h2 { margin: 0 0 12px; font-size: 15px; color: #e2e8f0; display: flex; justify-content: space-between; align-items: center; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid rgba(38, 58, 99, 0.55); }
    th { color: var(--muted); font-weight: 600; font-size: 12px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    .tag {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 11px;
      background: rgba(56, 189, 248, 0.14);
      color: var(--accent);
      border: 1px solid rgba(56, 189, 248, 0.3);
    }
    .tag-c2s { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border-color: rgba(245, 158, 11, 0.35); }
    .tag-s2c { background: rgba(34, 197, 94, 0.15); color: #4ade80; border-color: rgba(34, 197, 94, 0.35); }
    .ssd-form { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; align-items: center; }
    input {
      background: #0b1324;
      border: 1px solid var(--border);
      color: var(--text);
      padding: 7px 10px;
      border-radius: 7px;
      font-size: 13px;
    }
    .pkt-box { max-height: 250px; overflow-y: auto; }
    #toast, #gmToast {
      margin-top: 8px;
      font-size: 12px;
      color: #4ade80;
      min-height: 18px;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <div>
        <h1>台灣爆爆王 BnB TW v22 伺服器即時監控與 GM 控制台</h1>
        <div class="subtitle">CA.exe CNation=8 · Protocol v22 · MTUDPBase + Degree 2/3 · TypeScript 7 + Bun + SQLite</div>
      </div>
      <span class="badge-ok"><span class="dot"></span><span id="statusText">運作中</span></span>
    </div>
    <div class="actions">
      <button id="simBtn" type="button">執行雙人連線對戰模擬 (TCP E2E)</button>
      <button id="refreshBtn" class="secondary" type="button">立即重新整理</button>
    </div>
  </header>

  <main>
    <div class="kpi-grid">
      <div class="card">
        <div class="kpi-label">服務通訊埠 (TCP / MTUDP)</div>
        <div class="kpi-value mono" id="kpiPorts">載入中</div>
        <div class="kpi-sub" id="kpiUdp">MTUDP: 載入中</div>
      </div>
      <div class="card">
        <div class="kpi-label">線上連線 / 註冊總帳號</div>
        <div class="kpi-value" id="kpiOnline">0</div>
        <div class="kpi-sub" id="kpiPackets">累計封包: 0</div>
      </div>
      <div class="card">
        <div class="kpi-label">開啟房間 / 進行中對戰</div>
        <div class="kpi-value" id="kpiRooms">0 / 0</div>
        <div class="kpi-sub" id="kpiChannels">開放頻道數: 4</div>
      </div>
      <div class="card">
        <div class="kpi-label">已載入客戶端資產 (Fx / CharTE)</div>
        <div class="kpi-value" id="kpiMaps">319 張地圖</div>
        <div class="kpi-sub" id="kpiAssets">角色 11 · 坐騎 12 · 道具 131</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h2><span>頻道與活動房間狀態</span><span class="tag" id="uptimeTag">Uptime: 0s</span></h2>
        <table>
          <thead>
            <tr><th>頻道 / 房號</th><th>房名</th><th>地圖</th><th>人數</th><th>狀態</th></tr>
          </thead>
          <tbody id="roomsBody">
            <tr><td colspan="5" style="color:var(--muted)">目前尚無活動房間，可點擊右上角執行雙人對戰模擬或使用 CA.exe 登入。</td></tr>
          </tbody>
        </table>
      </div>

      <div class="card">
        <h2><span>客戶端 multisvr.ssd 產生器與 GM 工具</span><span class="tag">SmartStream + GM</span></h2>
        <div style="font-size:12px;color:var(--muted);line-height:1.45">
          1. 產生符合 <span class="mono">CA.exe (0x52A6F7)</span> 規格之 <span class="mono">multisvr.ssd</span>：
        </div>
        <div class="ssd-form">
          <input id="ssdIp" placeholder="預設為設定的 IPv4" style="width:132px" />
          <input id="ssdPort" placeholder="預設埠" style="width:76px" />
          <a id="ssdDownload" class="btn" href="/api/multisvr.ssd">下載 multisvr.ssd</a>
        </div>
        <div id="toast"></div>

        <div style="margin-top:10px;padding-top:10px;border-top:1px solid var(--border);font-size:12px;color:var(--muted)">
          2. 全服即時公告 (<span class="mono">S-&gt;C 32</span>)、大聲公跑馬燈 (<span class="mono">S-&gt;C 77</span>) 與獎勵發放：
        </div>
        <div class="ssd-form">
          <input id="bcMsg" placeholder="輸入全服公告或大聲公內容..." style="flex:1;min-width:160px" />
          <button id="bcBtn" class="secondary" type="button">系統公告 (32)</button>
          <button id="megBtn" class="secondary" type="button">大聲公 (77)</button>
          <button id="rgbBtn" class="secondary" type="button">彩色公告 (249)</button>
          <button id="eventPopupBtn" class="secondary" type="button">活動彈窗 (29)</button>
        </div>
        <div class="ssd-form">
          <input id="grantNick" placeholder="玩家暱稱" style="width:110px" />
          <input id="grantLucci" value="10000" placeholder="Lucci" style="width:82px" />
          <input id="grantCash" value="500" placeholder="樂豆點" style="width:76px" />
          <input id="grantItem" placeholder="道具代碼(選填)" style="width:105px" />
          <button id="grantBtn" class="secondary" type="button">發放獎勵</button>
        </div>
        <div id="gmToast"></div>

        <div style="margin-top:10px;padding-top:10px;border-top:1px solid var(--border);font-size:12px;color:var(--muted)">
          3. 房間管控 (<span class="mono">S-&gt;C 184 / 182 / 169 / 158 / 150</span>) 與市場/防外掛探測 (<span class="mono">S-&gt;C 278 / 281 / 284</span>)：
        </div>
        <div class="ssd-form">
          <input id="rcChannel" value="1" placeholder="頻道ID" style="width:66px" />
          <input id="rcRoomNo" value="1" placeholder="房號" style="width:66px" />
          <input id="rcCode" value="1" placeholder="代碼(1..5)" style="width:82px" />
          <button id="rcWarnBtn" class="secondary" type="button">房控訊息 (184)</button>
          <button id="rcPingBtn" class="secondary" type="button">對戰心跳 (182)</button>
          <button id="rcBonusBtn" class="secondary" type="button">獎勵關 (166/167)</button>
          <button id="rcNextStageBtn" class="secondary" type="button">下一關 (166/168)</button>
          <button id="rcAirplaneBtn" class="secondary" type="button">空投補給 (169)</button>
          <button id="rcClusterBtn" class="secondary" type="button">叢集噴寶 (151)</button>
          <button id="rcTimerSyncBtn" class="secondary" type="button">計時器同步 (174)</button>
          <button id="rcAfkWarnBtn" class="secondary" type="button">房主掛機警告 (116)</button>
          <button id="rcGhostBtn" class="secondary" type="button">幽靈模式 (158)</button>
          <button id="rcStageSyncBtn" class="secondary" type="button">關卡同步 (150)</button>
          <button id="rcBotBtn" class="secondary" type="button">+AI電腦</button>
          <button id="rcGuildWarBtn" class="secondary" type="button">公會戰切換</button>
          <button id="rcLadderBtn" class="secondary" type="button">天梯自動配對 (118)</button>
          <button id="rcUnlockUiBtn" class="secondary" type="button">解鎖備戰UI (48/260)</button>
          <button id="rcJackpotBtn" class="secondary" type="button">轉蛋大獎廣播 (58)</button>
          <button id="rcSchedBtn" class="secondary" type="button">排程時間表 (57)</button>
          <button id="rcGaugeBtn" class="secondary" type="button">紅利氣條 (264)</button>
          <button id="rcGreetBtn" class="secondary" type="button">歡迎橫幅 (286)</button>
          <button id="rcPermBtn" class="secondary" type="button">權限同步 (50)</button>
          <button id="rcScriptBtn" class="secondary" type="button">關卡腳本 (149)</button>
          <button id="rcSoulBtn" class="secondary" type="button">靈魂生成 (175)</button>
          <button id="rcExpireMarketBtn" class="secondary" type="button">逾期市場回收 (278)</button>
          <button id="rcSecBtn" class="secondary" type="button">安全探測 (281/284)</button>
        </div>
        <div id="rcToast" style="font-size:12px;color:#93c5fd;margin-top:4px"></div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h2><span>通訊協定清單 (CA.exe 逆向清單)</span><span class="tag" id="protoTag">清單統計</span></h2>
        <div id="protoBody" style="font-size:12px;line-height:1.6;color:var(--muted)">
          <div class="kpi-grid" style="grid-template-columns:repeat(3,1fr);margin-bottom:8px">
            <div class="card"><div class="kpi-label">C-&gt;S (客戶端)</div><div class="kpi-value mono" id="protoC2s">0 / 0</div></div>
            <div class="card"><div class="kpi-label">S-&gt;C (伺服器)</div><div class="kpi-value mono" id="protoS2c">0 / 0</div></div>
            <div class="card"><div class="kpi-label">MTUDP</div><div class="kpi-value mono" id="protoUdp">0 / 0</div></div>
          </div>
          <div id="protoDetail">讀取協定清單中…</div>
        </div>
      </div>
      <div class="card">
        <h2><span>協定清單 / 關鍵 Opcode (來源 CA.exe.c)</span></h2>
        <div id="protoHighlights" style="font-size:11px;line-height:1.5;color:var(--muted);max-height:240px;overflow:auto">讀取中…</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h2><span>近期對戰結算紀錄 (SQLite match_history)</span></h2>
        <table>
          <thead>
            <tr><th>場次</th><th>地圖</th><th>模式</th><th>勝利方</th><th>片長</th><th>時間</th></tr>
          </thead>
          <tbody id="historyBody">
            <tr><td colspan="6" style="color:var(--muted)">尚無對戰紀錄</td></tr>
          </tbody>
        </table>
      </div>

      <div class="card">
        <h2><span>天梯排行榜 (S-&gt;C 248)</span></h2>
        <table>
          <thead>
            <tr><th>名次</th><th>玩家暱稱</th><th>等級</th><th>天梯分</th><th>勝 / 敗</th><th>Lucci</th></tr>
          </thead>
          <tbody id="rankBody">
            <tr><td colspan="6" style="color:var(--muted)">尚無玩家資料</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2><span>1對1 玩家道具與 Lucci 交換稽核紀錄 (CExchangeStage · SQLite trade_logs)</span><span class="tag mono">S-&gt;C 73 / 127 / 128</span></h2>
      <table>
        <thead>
          <tr><th>單號</th><th>甲方玩家</th><th>乙方玩家</th><th>Lucci 互轉</th><th>5% 交易稅</th><th>道具數</th><th>時間</th></tr>
        </thead>
        <tbody id="tradesBody">
          <tr><td colspan="7" style="color:var(--muted)">尚無玩家交換紀錄</td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2><span>自由市場掛單與銷售結算紀錄 (CUserMarketStage · SQLite market_listings)</span><span class="tag mono">S-&gt;C 270..282</span></h2>
      <table>
        <thead>
          <tr><th>掛單序號</th><th>賣家暱稱</th><th>道具代碼</th><th>數量</th><th>售價 (Lucci)</th><th>狀態</th><th>領取狀態</th></tr>
        </thead>
        <tbody id="marketBody">
          <tr><td colspan="7" style="color:var(--muted)">尚無自由市場掛單紀錄</td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2><span>商城優惠序號管理與兌換狀態 (UseItemCoupon · SQLite coupons)</span><span class="tag mono" id="couponStatsTag">S-&gt;C 204</span></h2>
      <div class="ssd-form" style="margin-bottom:10px">
        <input id="cpCode" placeholder="序號代碼 (例: SUMMER2027)" style="width:165px" />
        <input id="cpShopId" value="1003" placeholder="商品ID" style="width:76px" />
        <input id="cpQty" value="1" placeholder="數量" style="width:62px" />
        <input id="cpLucci" value="12000" placeholder="贈送 Lucci" style="width:94px" />
        <input id="cpDays" value="30" placeholder="效期天數" style="width:76px" />
        <input id="cpMax" value="200" placeholder="上限次數" style="width:76px" />
        <input id="cpMemo" placeholder="備註說明..." style="flex:1;min-width:120px" />
        <button id="cpBtn" class="secondary" type="button">新增 / 更新序號</button>
      </div>
      <div id="cpToast" style="font-size:12px;color:#86efac;margin-bottom:8px"></div>
      <table>
        <thead>
          <tr><th>優惠序號</th><th>贈送商品 ID</th><th>數量</th><th>贈送 Lucci</th><th>效期天數</th><th>已兌換 / 上限</th><th>說明</th></tr>
        </thead>
        <tbody id="couponsBody">
          <tr><td colspan="7" style="color:var(--muted)">載入優惠序號中...</td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2><span>即時二進位封包監控串流 (Degree 2 C-&gt;S / Degree 3 S-&gt;C)</span><span class="tag mono">0x6692F0 / 0x669490</span></h2>
      <div class="pkt-box">
        <table>
          <thead>
            <tr><th>時間</th><th>方向</th><th>Socket 角色</th><th>Session</th><th>玩家暱稱</th><th>Opcode</th><th>長度</th></tr>
          </thead>
          <tbody id="pktBody">
            <tr><td colspan="7" style="color:var(--muted)">等待封包流入...</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </main>

  <script>
    const ssdIp = document.getElementById("ssdIp");
    const ssdPort = document.getElementById("ssdPort");
    const ssdDownload = document.getElementById("ssdDownload");
    const toast = document.getElementById("toast");
    const gmToast = document.getElementById("gmToast");

    function esc(s) {
      return String(s ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    }

    function updateDownloadHref() {
      const params = new URLSearchParams();
      if (ssdIp.value.trim()) params.set("ip", ssdIp.value.trim());
      if (ssdPort.value.trim()) params.set("port", ssdPort.value.trim());
      const query = params.toString();
      ssdDownload.href = "/api/multisvr.ssd" + (query ? "?" + query : "");
    }
    ssdIp.addEventListener("input", updateDownloadHref);
    ssdPort.addEventListener("input", updateDownloadHref);

    async function loadStatus() {
      try {
        const res = await fetch("/api/status");
        const data = await res.json();
        // Protocol coverage card (fetched from /api/protocol)
        try {
          const pres = await fetch("/api/protocol");
          const pdata = await pres.json();
          if (pdata.ok) {
            const c = pdata.coverage;
            document.getElementById("protoTag").textContent = "清單統計（非覆蓋率驗證）";
            document.getElementById("protoC2s").textContent =
              c.c2sClientTotal + " (+ " + c.c2sServerCompatExtras + " 相容)";
            document.getElementById("protoS2c").textContent = c.s2cClientTotal;
            document.getElementById("protoUdp").textContent = c.mtUdpTotal;
            document.getElementById("protoDetail").textContent =
              "以上為登錄的 opcode 數量，並非處理器、建構器或實際客戶端相容性的完整驗證。";
            document.getElementById("protoHighlights").innerHTML = (pdata.c2s.keyHighlights || [])
              .map(h => "<div><span class='mono'>C->S " + h.opcode + "</span> " + esc(h.name) +
                " <span style='color:var(--muted)'>(" + esc(h.clientVa) + ")</span> — " + esc(h.schema) + "</div>")
              .join("");
          }
        } catch (_) { /* ignore protocol fetch errors */ }
        ssdIp.placeholder = data.publicIp;
        ssdPort.placeholder = String(data.ports.loginTcp);
        document.getElementById("kpiPorts").textContent =
          data.ports.loginTcp + " / " + data.ports.channelTcp + " / " + data.ports.shopTcp;
        document.getElementById("kpiUdp").textContent =
          "MTUDP: " + data.ports.loginUdp + " / " + data.ports.channelUdp + " (已轉發 " + data.udpRelayed + " 封包)";
        const totalAccts = data.dbStats ? data.dbStats.totalAccounts : 0;
        document.getElementById("kpiOnline").textContent = data.onlineSessions + " / " + totalAccts;
        document.getElementById("kpiPackets").textContent = "累計處理封包: " + data.totalPacketsHandled;
        document.getElementById("kpiRooms").textContent = data.activeRooms.length + " / " + data.activeMatches;
        document.getElementById("kpiChannels").textContent =
          "頻道數: " + data.channels.length + " (" + data.channels.map(c => c.channelName + ":" + c.population).join(" · ") + ")";
        document.getElementById("kpiMaps").textContent = data.assets.maps + " 張地圖";
        document.getElementById("kpiAssets").textContent =
          "角色 " + data.assets.bombers + " · 坐騎 " + data.assets.mounts + " · 道具 " + data.assets.fieldItems + " · 商城 " + data.assets.shopItems;
        document.getElementById("uptimeTag").textContent = "Uptime: " + Math.floor(data.uptimeSec) + "s";

        const rb = document.getElementById("roomsBody");
        if (data.activeRooms.length === 0) {
          rb.innerHTML = '<tr><td colspan="5" style="color:var(--muted)">目前無開啟中房間（可點擊右上角執行雙人連線對戰模擬）</td></tr>';
        } else {
          rb.innerHTML = data.activeRooms.map(r =>
            "<tr><td class='mono'>CH" + r.channelId + " #" + r.roomNo + "</td><td>" +
            esc(r.title) + "</td><td class='mono'>" + esc(r.mapFileName) + " (#" + r.mapId + ")</td><td>" +
            r.players + " / " + r.maxPlayers + (r.isChatRoom ? " (12座)" : "") + (r.aiBots ? " · AI×" + r.aiBots : "") + "</td><td><span class='tag'>" +
            (r.isChatRoom
              ? "12人聊天咖啡廳"
              : r.isExchange
                ? "1對1交換室"
                : r.inGame
                  ? "對戰中 S" + (r.stageNo || 1) + (r.inBonusStage ? "·獎勵關" : "") + (r.ghostMode ? "·幽靈" : "") + (r.airplaneDrops ? "·空投×" + r.airplaneDrops : "") + (r.traps ? "·陷阱×" + r.traps : "") + (r.timebombHolderSlot >= 0 ? " · 炸彈S" + r.timebombHolderSlot : "")
                  : "備戰室" + (r.isGuildWar ? " · 公會戰" : "") + (r.ghostMode ? " · 幽靈" : "") + (r.captains && r.captains.length ? " · 隊長S" + r.captains.join(",") : "")) +
            "</span></td></tr>"
          ).join("");
        }

        const hb = document.getElementById("historyBody");
        if (data.recentMatches.length === 0) {
          hb.innerHTML = '<tr><td colspan="6" style="color:var(--muted)">尚無對戰紀錄</td></tr>';
        } else {
          const modeLabel = (gm) =>
            gm === 15 ? "練習" :
            gm === 14 || gm === 3 ? "合作怪物" :
            gm === 13 ? "定時炸彈" :
            gm === 12 ? "隊長擒王" :
            gm === 11 ? "刺蝟變身" :
            gm === 10 || gm === 1 ? "復活/卡丁" :
            gm === 4 ? "抓兔皇冠" :
            gm === 2 ? "領地/抓兔" : "一般對戰";
          hb.innerHTML = data.recentMatches.map(m =>
            "<tr><td class='mono'>#" + m.matchId + "</td><td class='mono'>" + esc(m.mapName) +
            "</td><td>" + modeLabel(m.gameMode) + "</td><td>" +
            (m.winnerTeam === 0 ? "平手" : "隊伍 " + m.winnerTeam) + "</td><td>" +
            m.durationSec + "s</td><td class='mono'>" + new Date(m.playedAt * 1000).toLocaleTimeString() + "</td></tr>"
          ).join("");
        }

        const tb = document.getElementById("tradesBody");
        if (!data.recentTrades || data.recentTrades.length === 0) {
          tb.innerHTML = '<tr><td colspan="7" style="color:var(--muted)">尚無玩家交換紀錄</td></tr>';
        } else {
          tb.innerHTML = data.recentTrades.map(t =>
            "<tr><td class='mono'>#" + t.tradeId + "</td><td>" + esc(t.traderANick) +
            "</td><td>" + esc(t.traderBNick) + "</td><td class='mono'>" +
            t.lucciFromA + " ⇄ " + t.lucciFromB + "</td><td class='mono'>" + t.taxLucci +
            "</td><td>" + t.itemsFromACount + " ⇄ " + t.itemsFromBCount +
            "</td><td class='mono'>" + new Date(t.createdUnix * 1000).toLocaleTimeString() + "</td></tr>"
          ).join("");
        }

        const mb = document.getElementById("marketBody");
        if (!data.marketListings || data.marketListings.length === 0) {
          mb.innerHTML = '<tr><td colspan="7" style="color:var(--muted)">尚無自由市場掛單紀錄</td></tr>';
        } else {
          mb.innerHTML = data.marketListings.map(m =>
            "<tr><td class='mono'>#" + m.listingUid + "</td><td>" + esc(m.sellerName) +
            "</td><td class='mono'>" + esc(m.itemCode) + "</td><td>" + m.count +
            "</td><td class='mono'>" + m.priceLucci + "</td><td><span class='tag'>" +
            (m.sold ? "已售出" : "販售中") + "</span></td><td>" +
            (m.sold ? (m.settled ? "已領取" : "待領取 (95%)") : "-") + "</td></tr>"
          ).join("");
        }

        if (data.couponStats) {
          document.getElementById("couponStatsTag").textContent =
            "S->C 204 · 序號 " + data.couponStats.totalCoupons + " 組 / 已兌換 " + data.couponStats.totalRedemptions + " 次";
        }
        const cpb = document.getElementById("couponsBody");
        if (!data.coupons || data.coupons.length === 0) {
          cpb.innerHTML = '<tr><td colspan="7" style="color:var(--muted)">尚無優惠序號</td></tr>';
        } else {
          cpb.innerHTML = data.coupons.map(c =>
            "<tr><td class='mono' style='font-weight:700;color:#93c5fd'>" + esc(c.code) +
            "</td><td class='mono'>#" + c.rewardShopItemId + "</td><td>" + c.rewardQty +
            "</td><td class='mono'>+" + c.rewardLucci + "</td><td>" +
            (c.validDays > 0 ? c.validDays + " 天" : "永久") + "</td><td class='mono'>" +
            c.usedCount + " / " + c.maxUses + "</td><td>" + esc(c.memo) + "</td></tr>"
          ).join("");
        }

        const rkb = document.getElementById("rankBody");
        if (data.leaderboard.length === 0) {
          rkb.innerHTML = '<tr><td colspan="6" style="color:var(--muted)">尚無玩家資料</td></tr>';
        } else {
          rkb.innerHTML = data.leaderboard.map((u, idx) =>
            "<tr><td class='mono'>#" + (idx + 1) + "</td><td>" + esc(u.nickname) +
            "</td><td>Lv." + u.level + "</td><td class='mono'>" + u.ladderPoint +
            "</td><td>" + u.wins + "勝 / " + u.losses + "敗</td><td class='mono'>" + u.lucci + "</td></tr>"
          ).join("");
        }

        const pb = document.getElementById("pktBody");
        if (!data.recentPackets || data.recentPackets.length === 0) {
          pb.innerHTML = '<tr><td colspan="7" style="color:var(--muted)">尚無封包紀錄</td></tr>';
        } else {
          pb.innerHTML = data.recentPackets.map(p =>
            "<tr><td class='mono'>" + new Date(p.ts).toLocaleTimeString() + "</td><td><span class='tag " +
            (p.dir === "C->S" ? "tag-c2s" : "tag-s2c") + "'>" + esc(p.dir) + "</span></td><td class='mono'>" +
            esc(p.role) + "</td><td class='mono'>#" + p.sessionId + "</td><td>" + esc(p.user) +
            "</td><td class='mono'>Op " + p.opcode + " (0x" + p.opcode.toString(16).toUpperCase() +
            ")</td><td class='mono'>" + p.len + " B</td></tr>"
          ).join("");
        }
      } catch (e) {
        document.getElementById("statusText").textContent = "重新連線中";
      }
    }

    document.getElementById("refreshBtn").addEventListener("click", loadStatus);
    document.getElementById("simBtn").addEventListener("click", async () => {
      const btn = document.getElementById("simBtn");
      btn.disabled = true;
      toast.textContent = "正在啟動 2 位模擬玩家進行完整 TCP 登入 -> 建房 -> 水球對戰 -> 結算...";
      try {
        const res = await fetch("/api/simulate-match", { method: "POST" });
        const out = await res.json();
        toast.textContent = out.ok
          ? "模擬對戰完成！勝方: " + out.summary + " (耗時 " + out.elapsedMs + " ms)"
          : "模擬失敗: " + out.error;
        await loadStatus();
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById("bcBtn").addEventListener("click", async () => {
      const msg = document.getElementById("bcMsg").value.trim();
      const res = await fetch("/api/broadcast", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: msg }),
      });
      const out = await res.json();
      gmToast.textContent = out.ok
        ? "已向 " + out.delivered + " 位線上連線發送 S->C 32 全服公告！"
        : "發送失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("megBtn").addEventListener("click", async () => {
      const msg = document.getElementById("bcMsg").value.trim();
      const res = await fetch("/api/megaphone", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sender: "GM大聲公", message: msg, megType: 0 }),
      });
      const out = await res.json();
      gmToast.textContent = out.ok
        ? "已向 " + out.delivered + " 位線上連線發送 S->C 77 全服大聲公跑馬燈！"
        : "發送失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("grantBtn").addEventListener("click", async () => {
      const nickname = document.getElementById("grantNick").value.trim();
      const lucci = Number(document.getElementById("grantLucci").value || 0);
      const cash = Number(document.getElementById("grantCash").value || 0);
      const itemCode = document.getElementById("grantItem").value.trim();
      const res = await fetch("/api/grant", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ nickname, lucci, cash, itemCode, count: 1 }),
      });
      const out = await res.json();
      gmToast.textContent = out.ok
        ? "發放成功！" + out.account.nickname + " 最新餘額: Lucci=" + out.account.lucci + ", Cash=" + out.account.cash
        : "發放失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("cpBtn").addEventListener("click", async () => {
      const code = document.getElementById("cpCode").value.trim();
      const rewardShopItemId = Number(document.getElementById("cpShopId").value || 1003);
      const rewardQty = Number(document.getElementById("cpQty").value || 1);
      const rewardLucci = Number(document.getElementById("cpLucci").value || 0);
      const validDays = Number(document.getElementById("cpDays").value || 0);
      const maxUses = Number(document.getElementById("cpMax").value || 100);
      const memo = document.getElementById("cpMemo").value.trim() || "GM 建立專屬優惠序號";
      const res = await fetch("/api/coupons", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code, rewardShopItemId, rewardQty, rewardLucci, validDays, maxUses, memo }),
      });
      const out = await res.json();
      document.getElementById("cpToast").textContent = out.ok
        ? "已儲存優惠序號【" + out.coupon.code + "】(商品 #" + out.coupon.rewardShopItemId + " + " + out.coupon.rewardLucci + " Lucci)！"
        : "建立失敗: " + out.error;
      await loadStatus();
    });

    const rcToast = document.getElementById("rcToast");
    document.getElementById("rcWarnBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const code = Number(document.getElementById("rcCode").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "admin_room_msg", channelId, roomNo, code }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "已向 CH" + channelId + " #" + roomNo + " 發送 S->C 184 (AdminControlRoom" + code + ")！"
        : "發送失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcPingBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "game_ping", channelId, roomNo }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "已向 CH" + channelId + " #" + roomNo + " 廣播 S->C 182 對戰心跳探測！"
        : "發送失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcSecBtn").addEventListener("click", async () => {
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "security_probe" }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "已對 " + out.probedSessions + " 位連線玩家發送 S->C 281 / 284 區域與安全探測！"
        : "發送失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcBonusBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "bonus_stage", channelId, roomNo }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "已向 CH" + channelId + " #" + roomNo + " 發送 S->C 166 (Mode 1 獎勵金幣關卡 CGOBonusGlyph)！"
        : "觸發失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcNextStageBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "next_stage", channelId, roomNo }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "已推進 CH" + channelId + " #" + roomNo + " 至第 " + out.stageNo + " 關 (S->C 166 CGOStageChangeGlyph)！"
        : "推進失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcBotBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "add_bot", channelId, roomNo }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "已新增 AI 電腦對手【" + out.botNick + "】至槽位 #" + (out.slotIdx + 1) + "！"
        : "新增失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcGuildWarBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "toggle_guild_war", channelId, roomNo }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "CH" + channelId + " #" + roomNo + " 公會戰結算模式 (CGOGameResultGuild): " + (out.isGuildWar ? "開啟" : "關閉")
        : "切換失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rgbBtn").addEventListener("click", async () => {
      const msg = document.getElementById("bcMsg").value.trim() || "歡迎來到台灣爆爆王彩色公告 (S->C 249)！";
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "rgb_notice", message: msg, fgRgb: 0x00ffff00, bgRgb: 0x00102040 }),
      });
      const out = await res.json();
      gmToast.textContent = out.ok
        ? "已向 " + out.delivered + " 位線上連線發送 S->C 249 彩色全服公告！"
        : "發送失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcAirplaneBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "airplane_drop", channelId, roomNo, count: 4 }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? (out.droppedCount !== undefined
            ? "CH" + channelId + " #" + roomNo + " 已觸發飛機空投補給 (S->C 169)，共投下 " + out.droppedCount + " 個道具！"
            : "CH" + channelId + " #" + roomNo + " 定時飛機空投事件: " + (out.airplaneEvent ? "開啟" : "關閉"))
        : "空投失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcGhostBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "toggle_ghost", channelId, roomNo }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "CH" + channelId + " #" + roomNo + " 幽靈變身模式 (S->C 158 CGOGhost): " + (out.ghostMode ? "開啟" : "關閉")
        : "切換失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcStageSyncBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "stage_sync_probe", channelId, roomNo }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "CH" + channelId + " #" + roomNo + " 已發送 S->C 150 關卡物件狀態探測！"
        : "探測失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcExpireMarketBtn").addEventListener("click", async () => {
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "expire_market" }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "已回收 " + out.expiredCount + " 件逾期自由市場上架商品並推播 S->C 278 通知！"
        : "回收失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("eventPopupBtn").addEventListener("click", async () => {
      const msg = document.getElementById("bcMsg").value.trim() || "歡迎參與台灣爆爆王 v22 伺服器活動！";
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "event_popup", title: "爆爆王活動公告", message: msg }),
      });
      const out = await res.json();
      gmToast.textContent = out.ok
        ? "已向 " + out.delivered + " 位線上玩家推播 S->C 29 活動公告彈窗！"
        : "發送失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcClusterBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "cluster_drop", channelId, roomNo, count: 4 }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "CH" + channelId + " #" + roomNo + " 已觸發 S->C 151 叢集噴寶 (" + out.droppedCount + " 個道具)！"
        : "噴寶失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcTimerSyncBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "timer_sync", channelId, roomNo }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "CH" + channelId + " #" + roomNo + " 已同步對戰計時器 (S->C 174)！"
        : "同步失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcAfkWarnBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "afk_warn", channelId, roomNo, seconds: 10 }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "CH" + channelId + " #" + roomNo + " 已發送 S->C 116 房主掛機倒數警告！"
        : "警告失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcLadderBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "ladder_queue", channelId, roomNo }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? (out.paired
            ? "天梯配對成功！已自動合併至 #" + out.roomNo + " 並開戰！"
            : "CH" + channelId + " #" + roomNo + " 已加入天梯配對佇列 (S->C 118)！")
        : "配對失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcUnlockUiBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "unlock_room_ui", channelId, roomNo }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "CH" + channelId + " #" + roomNo + " 已發送 S->C 48 + S->C 260 解鎖備戰室 UI！"
        : "解鎖失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcJackpotBtn").addEventListener("click", async () => {
      const nick = document.getElementById("grantNick").value || "爆爆王幸運星";
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "gacha_jackpot", nickname: nick }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "已向全服 " + out.delivered + " 位玩家廣播 S->C 58 樂爆轉蛋大獎 (" + out.winner + ")！"
        : "廣播失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcSchedBtn").addEventListener("click", async () => {
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "server_schedule" }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "已向線上 " + out.delivered + " 位玩家發送 S->C 57 伺服器排程時間表！"
        : "發送失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcGaugeBtn").addEventListener("click", async () => {
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "bonus_gauge", gauge: 88 }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "已向大廳/備戰室 " + out.delivered + " 位玩家發送 S->C 264 紅利氣條 (" + out.gauge + "%)！"
        : "發送失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcGreetBtn").addEventListener("click", async () => {
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "channel_greeting" }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "已向大廳/備戰室 " + out.delivered + " 位玩家發送 S->C 286 頻道歡迎橫幅刷新！"
        : "發送失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcPermBtn").addEventListener("click", async () => {
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "permission_sync", permGroupId: 1 }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "已向 " + out.delivered + " 個客戶端發送 S->C 50 (CPermissionMan 19B) 權限表同步！"
        : "發送失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcScriptBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "component_script", channelId, roomNo, componentTypeId: 14, stateCode: 4 }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "CH" + channelId + " #" + roomNo + " 已廣播 S->C 149 (CComponent Script type=" + out.componentTypeId + ")！"
        : "觸發失敗: " + out.error;
      await loadStatus();
    });

    document.getElementById("rcSoulBtn").addEventListener("click", async () => {
      const channelId = Number(document.getElementById("rcChannel").value || 1);
      const roomNo = Number(document.getElementById("rcRoomNo").value || 1);
      const res = await fetch("/api/room-control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "spawn_sync_obj", channelId, roomNo, slotIdx: 0, classTypeId: 1 }),
      });
      const out = await res.json();
      rcToast.textContent = out.ok
        ? "CH" + channelId + " #" + roomNo + " 已廣播 S->C 175 (CGOInnerSoul 25B) 靈魂物件！"
        : "觸發失敗: " + out.error;
      await loadStatus();
    });

    loadStatus();
    setInterval(loadStatus, 2500);
  </script>
</body>
</html>`;
}
