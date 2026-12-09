// PQ-ZK Pro Exchange Terminal — Real-Time Candlesticks (TradingView Lightweight Charts),
// Binance Vision WebSocket + /api/market, DexScreener Token Scanner, Orderbook, & fUSDC Spot Trading.

const EX_STATE = {
  symbol: 'BTCUSDT',
  interval: '1m',
  mode: 'price', // 'price' | 'mcap'
  showIndicators: true,
  side: 'buy',
  markets: [],
  currentMeta: null,
  candles: [],
  ws: null,
  chart: null,
  candleSeries: null,
  volSeries: null,
  ema9Series: null,
  ema21Series: null,
  pollTimer: null,
  countdownTimer: null,
  initialized: false
};

function fmtUsd(n, compact = false) {
  const v = Number(n || 0);
  if (!Number.isFinite(v)) return '$0.00';
  if (compact) {
    if (v >= 1e12) return '$' + (v / 1e12).toFixed(2) + 'T';
    if (v >= 1e9) return '$' + (v / 1e9).toFixed(2) + 'B';
    if (v >= 1e6) return '$' + (v / 1e6).toFixed(2) + 'M';
    if (v >= 1e3) return '$' + (v / 1e3).toFixed(1) + 'K';
  }
  if (v >= 1000) return '$' + v.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  if (v >= 1) return '$' + v.toFixed(2);
  if (v >= 0.01) return '$' + v.toFixed(4);
  return '$' + v.toFixed(6);
}

function fmtPriceRaw(v) {
  v = Number(v || 0);
  if (v >= 1000) return v.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  if (v >= 1) return v.toFixed(3);
  if (v >= 0.01) return v.toFixed(4);
  return v.toFixed(6);
}

function calcEMA(candles, period, mult = 1) {
  const out = [];
  if (!candles.length) return out;
  const k = 2 / (period + 1);
  let ema = candles[0].close * mult;
  for (let i = 0; i < candles.length; i++) {
    const val = candles[i].close * mult;
    ema = i === 0 ? val : val * k + ema * (1 - k);
    if (i >= period - 1) out.push({ time: candles[i].time, value: ema });
  }
  return out;
}

function getIntervalSeconds(intv) {
  const map = { '1m': 60, '5m': 300, '15m': 900, '1h': 3600, '4h': 14400, '1d': 86400 };
  return map[intv] || 60;
}

function ensureChartCreated() {
  const container = document.getElementById('ex-chart-canvas');
  if (!container || EX_STATE.chart || !window.LightweightCharts) return;

  const chart = LightweightCharts.createChart(container, {
    width: container.clientWidth || 840,
    height: 410,
    layout: {
      background: { type: 'solid', color: '#070a0f' },
      textColor: '#8b9db5',
      fontFamily: "'JetBrains Mono', monospace",
      fontSize: 11
    },
    grid: {
      vertLines: { color: 'rgba(255, 255, 255, 0.04)' },
      horzLines: { color: 'rgba(255, 255, 255, 0.04)' }
    },
    crosshair: {
      mode: LightweightCharts.CrosshairMode.Normal,
      vertLine: { color: 'rgba(0, 212, 255, 0.4)', style: 2, labelBackgroundColor: '#162032' },
      horzLine: { color: 'rgba(0, 212, 255, 0.4)', style: 2, labelBackgroundColor: '#162032' }
    },
    rightPriceScale: {
      borderColor: 'rgba(255, 255, 255, 0.08)',
      scaleMargins: { top: 0.08, bottom: 0.22 }
    },
    timeScale: {
      borderColor: 'rgba(255, 255, 255, 0.08)',
      timeVisible: true,
      secondsVisible: false
    }
  });

  const candleSeries = chart.addCandlestickSeries({
    upColor: '#14F195',
    downColor: '#F43F5E',
    borderUpColor: '#14F195',
    borderDownColor: '#F43F5E',
    wickUpColor: '#14F195',
    wickDownColor: '#F43F5E'
  });

  const volSeries = chart.addHistogramSeries({
    priceFormat: { type: 'volume' },
    priceScaleId: ''
  });
  volSeries.priceScale().applyOptions({
    scaleMargins: { top: 0.80, bottom: 0 }
  });

  const ema9Series = chart.addLineSeries({
    color: '#00D4FF',
    lineWidth: 1.5,
    priceLineVisible: false,
    lastValueVisible: false
  });
  const ema21Series = chart.addLineSeries({
    color: '#A78BFA',
    lineWidth: 1.5,
    priceLineVisible: false,
    lastValueVisible: false
  });

  chart.subscribeCrosshairMove(param => {
    if (!param || !param.time) return;
    const d = param.seriesData.get(candleSeries);
    const v = param.seriesData.get(volSeries);
    if (d) updateOhlcLegend(d, v?.value || 0);
  });

  const ro = new ResizeObserver(() => {
    if (container.clientWidth > 100) {
      chart.applyOptions({ width: container.clientWidth });
    }
  });
  ro.observe(container);

  EX_STATE.chart = chart;
  EX_STATE.candleSeries = candleSeries;
  EX_STATE.volSeries = volSeries;
  EX_STATE.ema9Series = ema9Series;
  EX_STATE.ema21Series = ema21Series;
}

function updateOhlcLegend(c, vol) {
  const el = document.getElementById('ex-ohlc-legend');
  if (!el || !c) return;
  const isMcap = EX_STATE.mode === 'mcap';
  const fmt = val => (isMcap ? fmtUsd(val, true) : fmtUsd(val));
  const pct = c.open ? (((c.close - c.open) / c.open) * 100).toFixed(2) : '0.00';
  const cls = c.close >= c.open ? 'up' : 'dn';
  const sym = EX_STATE.currentMeta?.symbol || 'BTC';
  el.innerHTML =
    `<span style="color:var(--text);font-weight:600;">$${sym}</span> ` +
    `<span style="color:var(--dim);">${EX_STATE.interval}</span> ` +
    `O <b class="${cls}">${fmt(c.open)}</b> ` +
    `H <b class="${cls}">${fmt(c.high)}</b> ` +
    `L <b class="${cls}">${fmt(c.low)}</b> ` +
    `C <b class="${cls}">${fmt(c.close)}</b> ` +
    `<b class="${cls}">(${Number(pct) >= 0 ? '+' : ''}${pct}%)</b> ` +
    `<span style="color:var(--muted);">Vol ${fmtUsd(vol, true)}</span>`;
}

function renderChartSeries() {
  ensureChartCreated();
  if (!EX_STATE.candleSeries || !EX_STATE.candles.length) return;

  const mult = EX_STATE.mode === 'mcap' && EX_STATE.currentMeta?.supply ? EX_STATE.currentMeta.supply : 1;
  const scaled = EX_STATE.candles.map(c => ({
    time: c.time,
    open: c.open * mult,
    high: c.high * mult,
    low: c.low * mult,
    close: c.close * mult
  }));
  const vols = EX_STATE.candles.map(c => ({
    time: c.time,
    value: c.volume,
    color: c.close >= c.open ? 'rgba(20, 241, 149, 0.28)' : 'rgba(244, 63, 94, 0.28)'
  }));

  EX_STATE.candleSeries.applyOptions({
    priceFormat:
      EX_STATE.mode === 'mcap'
        ? { type: 'custom', formatter: v => fmtUsd(v, true) }
        : { type: 'price', precision: EX_STATE.currentMeta?.price < 1 ? 5 : 2, minMove: EX_STATE.currentMeta?.price < 1 ? 0.00001 : 0.01 }
  });

  EX_STATE.candleSeries.setData(scaled);
  EX_STATE.volSeries.setData(vols);

  if (EX_STATE.showIndicators) {
    EX_STATE.ema9Series.setData(calcEMA(EX_STATE.candles, 9, mult));
    EX_STATE.ema21Series.setData(calcEMA(EX_STATE.candles, 21, mult));
  } else {
    EX_STATE.ema9Series.setData([]);
    EX_STATE.ema21Series.setData([]);
  }

  const last = scaled[scaled.length - 1];
  const lastVol = vols[vols.length - 1]?.value || 0;
  updateOhlcLegend(last, lastVol);
  EX_STATE.chart.timeScale().fitContent();
}

function renderExchangeHeader() {
  const m = EX_STATE.currentMeta;
  if (!m) return;
  const watched = Array.isArray(MEM.watchlist) && MEM.watchlist.includes(m.pair);
  const up = m.changePct >= 0;

  document.getElementById('ex-tok-badge').textContent = m.symbol.slice(0, 4);
  document.getElementById('ex-tok-name').textContent = m.name;
  document.getElementById('ex-tok-sym').textContent = '$' + m.symbol;
  document.getElementById('ex-tok-exchange').textContent = m.exchange || 'Binance Vision';
  document.getElementById('ex-tok-cat').textContent = m.category || 'Spot';
  document.getElementById('ex-tok-contract').textContent =
    m.contract && m.contract.length > 14 ? m.contract.slice(0, 6) + '…' + m.contract.slice(-5) : m.contract || m.pair;
  const expLink = document.getElementById('ex-tok-explorer');
  if (expLink) expLink.href = m.explorer || 'https://solscan.io';

  const watchBtn = document.getElementById('ex-watch-btn');
  if (watchBtn) {
    watchBtn.textContent = watched ? '★ Watching' : '☆ Watch';
    watchBtn.classList.toggle('active', watched);
  }

  document.getElementById('ex-stat-mcap').textContent = fmtUsd(m.marketCap, true);
  const chgEl = document.getElementById('ex-stat-chg');
  chgEl.textContent = `${up ? '+' : ''}${m.changePct.toFixed(2)}%`;
  chgEl.className = 'ex-chg ' + (up ? 'up' : 'dn');

  document.getElementById('ex-stat-price').textContent = fmtUsd(m.price);
  document.getElementById('ex-stat-vol').textContent = fmtUsd(m.quoteVolume, true);

  // Sync Trade box labels
  document.getElementById('ex-trade-sym-lbl').textContent = m.symbol;
  document.getElementById('ex-trade-price-lbl').textContent = fmtUsd(m.price);
  updateTradeEstimate();
}

function renderMarketStrip() {
  const strip = document.getElementById('ex-market-strip');
  if (!strip || !EX_STATE.markets.length) return;
  strip.innerHTML = EX_STATE.markets
    .map(m => {
      const active = m.pair === EX_STATE.symbol;
      const up = m.changePct >= 0;
      return `<button class="ex-mkt-chip ${active ? 'active' : ''}" onclick="selectExchangeMarket('${m.pair}')">
        <span class="s">${m.symbol}</span>
        <span class="p">${fmtUsd(m.price)}</span>
        <span class="c ${up ? 'up' : 'dn'}">${up ? '+' : ''}${m.changePct.toFixed(1)}%</span>
      </button>`;
    })
    .join('');

  // Also update live ticker strip in Left Rail if present
  const rail = document.getElementById('rail-live-markets');
  if (rail) {
    rail.innerHTML = EX_STATE.markets
      .slice(0, 4)
      .map(m => {
        const up = m.changePct >= 0;
        return `<div class="asset-row" onclick="navigate('exchange');selectExchangeMarket('${m.pair}')">
          <div class="asset-left">
            <div class="asset-ico ${up ? 'ico-mint' : 'ico-violet'}">${m.symbol.slice(0, 3)}</div>
            <div>
              <div class="asset-name">${m.symbol}/USDT</div>
              <div class="asset-sub">${m.category}</div>
            </div>
          </div>
          <div class="asset-right">
            <div class="asset-val">${fmtUsd(m.price)}</div>
            <div class="asset-delta" style="color:${up ? 'var(--mint)' : '#fda4af'}">${up ? '+' : ''}${m.changePct.toFixed(2)}%</div>
          </div>
        </div>`;
      })
      .join('');
  }
}

function renderOrderbookAndTrades(ob, trades) {
  const asksEl = document.getElementById('ex-ob-asks');
  const bidsEl = document.getElementById('ex-ob-bids');
  const midEl = document.getElementById('ex-ob-mid');
  if (ob && asksEl && bidsEl) {
    const maxAsk = Math.max(...ob.asks.map(a => a.qty), 0.0001);
    const maxBid = Math.max(...ob.bids.map(b => b.qty), 0.0001);
    asksEl.innerHTML = ob.asks
      .slice(0, 7)
      .reverse()
      .map(a => {
        const w = Math.min(100, Math.round((a.qty / maxAsk) * 100));
        return `<div class="ob-row ask"><div class="ob-bg" style="width:${w}%"></div><span>${fmtPriceRaw(a.price)}</span><span>${a.qty.toFixed(4)}</span></div>`;
      })
      .join('');
    bidsEl.innerHTML = ob.bids
      .slice(0, 7)
      .map(b => {
        const w = Math.min(100, Math.round((b.qty / maxBid) * 100));
        return `<div class="ob-row bid"><div class="ob-bg" style="width:${w}%"></div><span>${fmtPriceRaw(b.price)}</span><span>${b.qty.toFixed(4)}</span></div>`;
      })
      .join('');
    if (midEl && EX_STATE.currentMeta) {
      midEl.textContent = fmtUsd(EX_STATE.currentMeta.price);
    }
  }

  const trEl = document.getElementById('ex-recent-trades');
  if (trEl && Array.isArray(trades)) {
    trEl.innerHTML = trades
      .slice(0, 10)
      .map(t => {
        const ts = new Date(t.time).toLocaleTimeString([], { hour12: false });
        return `<div class="tr-row">
          <span class="${t.isSell ? 'dn' : 'up'}">${fmtPriceRaw(t.price)}</span>
          <span>${t.qty.toFixed(4)}</span>
          <span style="color:var(--dim)">${ts}</span>
        </div>`;
      })
      .join('');
  }
}

function startLiveWebSocket(symbol, interval) {
  if (EX_STATE.ws) {
    try { EX_STATE.ws.close(); } catch {}
    EX_STATE.ws = null;
  }
  const stream = `${symbol.toLowerCase()}@kline_${interval}`;
  try {
    const ws = new WebSocket(`wss://data-stream.binance.vision/ws/${stream}`);
    EX_STATE.ws = ws;
    const badge = document.getElementById('ex-ws-status');
    ws.onopen = () => {
      if (badge) badge.textContent = '● LIVE STREAM';
    };
    ws.onmessage = ev => {
      try {
        const msg = JSON.parse(ev.data);
        const k = msg.k;
        if (!k || !EX_STATE.candleSeries) return;
        const bar = {
          time: Math.floor(k.t / 1000),
          open: Number(k.o),
          high: Number(k.h),
          low: Number(k.l),
          close: Number(k.c),
          volume: Number(k.q)
        };
        const last = EX_STATE.candles[EX_STATE.candles.length - 1];
        if (last && last.time === bar.time) EX_STATE.candles[EX_STATE.candles.length - 1] = bar;
        else EX_STATE.candles.push(bar);

        const mult = EX_STATE.mode === 'mcap' && EX_STATE.currentMeta?.supply ? EX_STATE.currentMeta.supply : 1;
        EX_STATE.candleSeries.update({
          time: bar.time,
          open: bar.open * mult,
          high: bar.high * mult,
          low: bar.low * mult,
          close: bar.close * mult
        });
        EX_STATE.volSeries.update({
          time: bar.time,
          value: bar.volume,
          color: bar.close >= bar.open ? 'rgba(20, 241, 149, 0.28)' : 'rgba(244, 63, 94, 0.28)'
        });

        if (EX_STATE.currentMeta) {
          EX_STATE.currentMeta.price = bar.close;
          if (EX_STATE.currentMeta.supply) EX_STATE.currentMeta.marketCap = bar.close * EX_STATE.currentMeta.supply;
          document.getElementById('ex-stat-price').textContent = fmtUsd(bar.close);
          document.getElementById('ex-stat-mcap').textContent = fmtUsd(EX_STATE.currentMeta.marketCap, true);
          document.getElementById('ex-trade-price-lbl').textContent = fmtUsd(bar.close);
          const midEl = document.getElementById('ex-ob-mid');
          if (midEl) midEl.textContent = fmtUsd(bar.close);
          updateOhlcLegend(
            { open: bar.open * mult, high: bar.high * mult, low: bar.low * mult, close: bar.close * mult },
            bar.volume
          );
          updateTradeEstimate();
          renderPositionsTable();
        }
      } catch {}
    };
    ws.onerror = () => {
      if (badge) badge.textContent = '● REST SYNC';
    };
  } catch {}
}

function startCountdownTimer() {
  if (EX_STATE.countdownTimer) clearInterval(EX_STATE.countdownTimer);
  EX_STATE.countdownTimer = setInterval(() => {
    const el = document.getElementById('ex-candle-countdown');
    if (!el) return;
    const sec = getIntervalSeconds(EX_STATE.interval);
    const now = Math.floor(Date.now() / 1000);
    const rem = sec - (now % sec);
    const m = String(Math.floor(rem / 60)).padStart(2, '0');
    const s = String(rem % 60).padStart(2, '0');
    el.textContent = rem >= 3600 ? `${Math.floor(rem / 3600)}h ${m}m` : `${m}:${s}`;
  }, 1000);
}

async function fetchAllTickers() {
  try {
    const r = await fetch('/api/market?action=tickers');
    const j = await r.json();
    if (j.ok && Array.isArray(j.markets)) {
      EX_STATE.markets = j.markets;
      renderMarketStrip();
      renderPositionsTable();
    }
  } catch {}
}

async function loadSelectedMarket(symbol = EX_STATE.symbol, interval = EX_STATE.interval) {
  EX_STATE.symbol = symbol;
  EX_STATE.interval = interval;

  document.querySelectorAll('.ex-tf-btn').forEach(b => b.classList.toggle('active', b.dataset.tf === interval));
  renderMarketStrip();

  try {
    const r = await fetch(`/api/market?action=klines&symbol=${encodeURIComponent(symbol)}&interval=${encodeURIComponent(interval)}&limit=180`);
    const j = await r.json();
    if (!j.ok) throw new Error(j.error || 'Failed to load market');

    EX_STATE.currentMeta = j.meta;
    EX_STATE.candles = j.candles;
    renderExchangeHeader();
    renderChartSeries();
    renderOrderbookAndTrades(j.orderbook, j.trades);
    renderPositionsTable();
    startLiveWebSocket(symbol, interval);
    startCountdownTimer();
  } catch (e) {
    toast(false, `Market feed error: ${e.message}`);
  }
}

function selectExchangeMarket(pair) {
  loadSelectedMarket(pair, EX_STATE.interval);
}

function setExchangeTimeframe(tf) {
  loadSelectedMarket(EX_STATE.symbol, tf);
}

function setExchangeMode(mode) {
  EX_STATE.mode = mode;
  document.getElementById('ex-mode-price')?.classList.toggle('active', mode === 'price');
  document.getElementById('ex-mode-mcap')?.classList.toggle('active', mode === 'mcap');
  renderChartSeries();
}

function toggleExchangeIndicators() {
  EX_STATE.showIndicators = !EX_STATE.showIndicators;
  const btn = document.getElementById('ex-ind-btn');
  if (btn) btn.classList.toggle('active', EX_STATE.showIndicators);
  renderChartSeries();
}

function toggleWatchCurrent() {
  if (!EX_STATE.currentMeta) return;
  if (!Array.isArray(MEM.watchlist)) MEM.watchlist = [];
  const p = EX_STATE.currentMeta.pair;
  if (MEM.watchlist.includes(p)) {
    MEM.watchlist = MEM.watchlist.filter(x => x !== p);
    toast(true, `Removed ${EX_STATE.currentMeta.symbol} from Watchlist`);
  } else {
    MEM.watchlist.push(p);
    toast(true, `Added ${EX_STATE.currentMeta.symbol} to Watchlist (Saved to Memory)`);
  }
  saveMemory();
  renderExchangeHeader();
}

function copyCurrentContract(btnEl) {
  const c = EX_STATE.currentMeta?.contract || EX_STATE.symbol;
  copyText(c, btnEl, c.slice(0, 6) + '…' + c.slice(-5));
}

// =========================================================================
// DEXSCREENER LIVE TOKEN SCANNER (SEARCH ANY SOLANA / BASE / ETH DEX TOKEN)
// =========================================================================
async function searchDexTokens() {
  const input = document.getElementById('ex-dex-search');
  const out = document.getElementById('ex-dex-results');
  if (!input || !out) return;
  const q = input.value.trim() || 'cbBTC';
  out.classList.remove('hidden');
  out.innerHTML = `<div style="padding:10px;font-family:var(--mono);font-size:11.5px;color:var(--muted);">Scanning DexScreener live pools for "${q}"…</div>`;
  try {
    const r = await fetch(`/api/market?action=dex_search&q=${encodeURIComponent(q)}`);
    const j = await r.json();
    if (!j.ok || !j.pairs?.length) {
      out.innerHTML = `<div style="padding:10px;font-family:var(--mono);font-size:11.5px;color:var(--muted);">No liquid DEX pools found for "${q}".</div>`;
      return;
    }
    out.innerHTML = j.pairs
      .slice(0, 6)
      .map(p => {
        const up = p.change24h >= 0;
        return `<div class="dex-res-row">
          <div>
            <div style="font-weight:600;font-size:12.5px;">${p.name} <span style="color:var(--muted);font-family:var(--mono);">$${p.symbol}</span> <span class="wallet-tag">${p.dexId.toUpperCase()} · ${p.chainId}</span></div>
            <div style="font-family:var(--mono);font-size:10.5px;color:var(--dim);margin-top:2px;">
              MCap ${fmtUsd(p.marketCap, true)} · Liq ${fmtUsd(p.liquidity, true)} · 24h Vol ${fmtUsd(p.volume24h, true)}
            </div>
          </div>
          <div style="display:flex;align-items:center;gap:10px;">
            <div style="text-align:right;font-family:var(--mono);">
              <div style="font-size:12.5px;font-weight:600;">${fmtUsd(p.price)}</div>
              <div class="${up ? 'up' : 'dn'}" style="font-size:10.5px;">${up ? '+' : ''}${p.change24h.toFixed(2)}%</div>
            </div>
            <a class="btn-subtle" style="padding:5px 9px;font-size:11px;text-decoration:none;" href="${p.url}" target="_blank">Pool ↗</a>
          </div>
        </div>`;
      })
      .join('');
  } catch (e) {
    out.innerHTML = `<div style="padding:10px;color:#fda4af;font-size:12px;">DexScreener error: ${e.message}</div>`;
  }
}

// =========================================================================
// WORKING SPOT BUY / SELL ENGINE (USES PERSISTENT fUSDC BALANCE + LIVE PNL)
// =========================================================================
function getFusdcNum() {
  const n = Number(MEM.fusdcBalance ?? 1000);
  return Number.isFinite(n) ? n : 1000;
}

function setTradeSide(side) {
  EX_STATE.side = side;
  document.getElementById('ex-side-buy')?.classList.toggle('active', side === 'buy');
  document.getElementById('ex-side-sell')?.classList.toggle('active', side === 'sell');
  const btn = document.getElementById('ex-exec-trade-btn');
  if (btn) {
    btn.className = side === 'buy' ? 'btn-mint' : 'btn-danger';
    btn.style.width = '100%';
    btn.style.padding = '11px';
    btn.textContent = side === 'buy' ? `Buy ${EX_STATE.currentMeta?.symbol || 'BTC'} (Market)` : `Sell ${EX_STATE.currentMeta?.symbol || 'BTC'} (Market)`;
  }
  updateTradeEstimate();
}

function setTradePct(pct) {
  const input = document.getElementById('ex-trade-usd');
  if (!input) return;
  if (EX_STATE.side === 'buy') {
    input.value = (getFusdcNum() * pct).toFixed(2);
  } else {
    const pos = (MEM.positions || {})[EX_STATE.symbol];
    const price = EX_STATE.currentMeta?.price || 0;
    const val = pos ? pos.qty * price : 0;
    input.value = (val * pct).toFixed(2);
  }
  updateTradeEstimate();
}

function updateTradeEstimate() {
  const usd = Number(document.getElementById('ex-trade-usd')?.value || 0);
  const price = EX_STATE.currentMeta?.price || 0;
  const qty = price > 0 && usd > 0 ? usd / price : 0;
  const estEl = document.getElementById('ex-trade-est');
  if (estEl) estEl.textContent = `${qty.toFixed(6)} ${EX_STATE.currentMeta?.symbol || 'BTC'}`;
  const balEl = document.getElementById('ex-trade-fusdc-bal');
  if (balEl) balEl.textContent = `${getFusdcNum().toFixed(2)} fUSDC`;
}

function executeSpotTrade() {
  const m = EX_STATE.currentMeta;
  if (!m || !m.price) return toast(false, 'Wait for live market price to load.');
  const usd = Number(document.getElementById('ex-trade-usd')?.value || 0);
  if (!Number.isFinite(usd) || usd <= 0) return toast(false, 'Enter a valid USD amount.');

  if (!MEM.positions) MEM.positions = {};
  const bal = getFusdcNum();
  const qty = usd / m.price;

  if (EX_STATE.side === 'buy') {
    if (usd > bal + 0.001) return toast(false, `Insufficient fUSDC (${bal.toFixed(2)} available). Use +1,000 fUSDC Faucet!`);
    const nextBal = Math.max(0, bal - usd);
    MEM.fusdcBalance = nextBal.toFixed(2);
    const prev = MEM.positions[m.pair] || { pair: m.pair, symbol: m.symbol, qty: 0, avgEntry: m.price };
    const totalCost = prev.qty * prev.avgEntry + usd;
    const totalQty = prev.qty + qty;
    MEM.positions[m.pair] = { pair: m.pair, symbol: m.symbol, qty: totalQty, avgEntry: totalCost / totalQty };

    recordMemoryEvent(
      'tx',
      `[EXCHANGE] Bought ${qty.toFixed(5)} ${m.symbol}`,
      `Market Buy @ ${fmtUsd(m.price)} · Spent $${usd.toFixed(2)} fUSDC · Remaining: ${MEM.fusdcBalance} fUSDC`
    );
    toast(true, `Bought ${qty.toFixed(5)} ${m.symbol} @ ${fmtUsd(m.price)}`);
  } else {
    const prev = MEM.positions[m.pair];
    if (!prev || prev.qty <= 0) return toast(false, `No open ${m.symbol} position to sell.`);
    const sellQty = Math.min(prev.qty, qty);
    const proceeds = sellQty * m.price;
    const pnl = (m.price - prev.avgEntry) * sellQty;
    MEM.fusdcBalance = (bal + proceeds).toFixed(2);
    prev.qty -= sellQty;
    if (prev.qty < 1e-8) delete MEM.positions[m.pair];

    recordMemoryEvent(
      'tx',
      `[EXCHANGE] Sold ${sellQty.toFixed(5)} ${m.symbol}`,
      `Market Sell @ ${fmtUsd(m.price)} · Received $${proceeds.toFixed(2)} fUSDC · Realized PnL: ${pnl >= 0 ? '+' : ''}$${pnl.toFixed(2)}`
    );
    toast(true, `Sold ${sellQty.toFixed(5)} ${m.symbol} · PnL: ${pnl >= 0 ? '+' : ''}$${pnl.toFixed(2)}`);
  }

  const vaultFusdc = document.getElementById('vault-fusdc-val');
  if (vaultFusdc) vaultFusdc.textContent = `${MEM.fusdcBalance} fUSDC`;
  saveMemory();
  updateTradeEstimate();
  renderPositionsTable();
}

function renderPositionsTable() {
  const el = document.getElementById('ex-positions-list');
  if (!el) return;
  const entries = Object.values(MEM.positions || {}).filter(p => p.qty > 1e-8);
  if (!entries.length) {
    el.innerHTML = `<div style="padding:14px;text-align:center;font-family:var(--mono);font-size:11.5px;color:var(--muted);">No open spot positions yet. Buy any live asset with your fUSDC balance above.</div>`;
    return;
  }
  el.innerHTML = entries
    .map(p => {
      const liveMkt = EX_STATE.markets.find(x => x.pair === p.pair);
      const curPrice =
        EX_STATE.currentMeta?.pair === p.pair ? EX_STATE.currentMeta.price : liveMkt?.price || p.avgEntry;
      const val = p.qty * curPrice;
      const pnl = (curPrice - p.avgEntry) * p.qty;
      const pnlPct = p.avgEntry ? ((curPrice - p.avgEntry) / p.avgEntry) * 100 : 0;
      const up = pnl >= 0;
      return `<div class="pos-row" onclick="selectExchangeMarket('${p.pair}')">
        <div>
          <div style="font-weight:600;font-size:12.5px;">${p.symbol}/USDT</div>
          <div style="font-family:var(--mono);font-size:10.5px;color:var(--dim);">${p.qty.toFixed(5)} ${p.symbol} · Avg ${fmtUsd(p.avgEntry)}</div>
        </div>
        <div style="text-align:right;font-family:var(--mono);">
          <div style="font-size:12.5px;font-weight:600;">${fmtUsd(val)}</div>
          <div class="${up ? 'up' : 'dn'}" style="font-size:10.5px;">${up ? '+' : ''}$${pnl.toFixed(2)} (${up ? '+' : ''}${pnlPct.toFixed(2)}%)</div>
        </div>
      </div>`;
    })
    .join('');
}

async function initExchangeTerminal() {
  if (!EX_STATE.initialized) {
    EX_STATE.initialized = true;
    await fetchAllTickers();
    await loadSelectedMarket(EX_STATE.symbol, EX_STATE.interval);
    setTradeSide('buy');
    EX_STATE.pollTimer = setInterval(() => {
      fetchAllTickers();
      if (activePage === 'exchange') {
        // Refresh orderbook + recent trades silently every 6s
        fetch(`/api/market?action=klines&symbol=${EX_STATE.symbol}&interval=${EX_STATE.interval}&limit=40`)
          .then(r => r.json())
          .then(j => {
            if (j.ok) renderOrderbookAndTrades(j.orderbook, j.trades);
          })
          .catch(() => {});
      }
    }, 6000);
  } else {
    setTimeout(() => {
      if (EX_STATE.chart) {
        const c = document.getElementById('ex-chart-canvas');
        if (c && c.clientWidth > 100) EX_STATE.chart.applyOptions({ width: c.clientWidth });
        EX_STATE.chart.timeScale().fitContent();
      }
      updateTradeEstimate();
      renderPositionsTable();
    }, 60);
  }
}

// Preload live Left Rail prices on initial site load
setTimeout(() => fetchAllTickers(), 800);
