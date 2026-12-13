// Lightweight Live DEX Terminal — Official DexScreener Chart Embed + DexScreener Public API + Official Jupiter Swap Terminal

const DEX_PRESETS = [
  { id: 'cbbtc_sol', label: 'cbBTC / SOL',   chain: 'solana',   pair: 'CeaZcxBNLpJWtxzt58qQmfMBtJY8pQLvursXTJYGQpbN', mint: 'cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij', badge: 'ORCA · SOL' },
  { id: 'sol_usdc',  label: 'SOL / USDC',    chain: 'solana',   pair: 'Czfq3xZZDmsdGdUyrNLtRhGc47cXcZtLG4crryfu44zE', mint: 'So11111111111111111111111111111111111111112', badge: 'ORCA · SOL' },
  { id: 'base_btc',  label: 'cbBTC / WETH',  chain: 'base',     pair: '0x7AeA2E8A3843516afa07293a10Ac8E49906dabD1', mint: 'cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij', badge: 'UNI · BASE' },
  { id: 'arb_btc',   label: 'WBTC / WETH',   chain: 'arbitrum', pair: '0x2f5e87C9312fa29aed5c179E456625D79015299c', mint: 'So11111111111111111111111111111111111111112', badge: 'UNI · ARB' },
  { id: 'pol_usdt',  label: 'POL / USDT',    chain: 'polygon',  pair: '0x9B08288C3Be4F62bbf8d1C20Ac9C5e6f9467d8B7', mint: 'So11111111111111111111111111111111111111112', badge: 'UNI · POL' }
];

let activeDexPreset = DEX_PRESETS[0];
let jupiterInitialized = false;

function fmtDexUsd(n, compact = false) {
  const v = Number(n || 0);
  if (!Number.isFinite(v)) return '$0.00';
  if (compact) {
    if (v >= 1e9) return '$' + (v / 1e9).toFixed(2) + 'B';
    if (v >= 1e6) return '$' + (v / 1e6).toFixed(2) + 'M';
    if (v >= 1e3) return '$' + (v / 1e3).toFixed(1) + 'K';
  }
  if (v >= 1000) return '$' + v.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  if (v >= 1) return '$' + v.toFixed(2);
  if (v >= 0.01) return '$' + v.toFixed(4);
  return '$' + v.toFixed(6);
}

function loadDexChart(chain, pair, label = '') {
  const iframe = document.getElementById('dex-chart-iframe');
  if (!iframe) return;
  const url = `https://dexscreener.com/${encodeURIComponent(chain)}/${encodeURIComponent(pair)}?embed=1&loadChartSettings=0&trades=0&tabs=0&info=0&chartLeftToolbar=1&chartTheme=dark&theme=dark&chartStyle=1&chartType=usd&interval=5`;
  if (iframe.src !== url) iframe.src = url;

  const link = document.getElementById('dex-open-external');
  if (link) link.href = `https://dexscreener.com/${encodeURIComponent(chain)}/${encodeURIComponent(pair)}`;

  const lbl = document.getElementById('dex-active-pair-lbl');
  if (lbl) lbl.textContent = label || `${chain.toUpperCase()} · ${pair.slice(0, 6)}…${pair.slice(-4)}`;
}

function selectDexPreset(id) {
  const p = DEX_PRESETS.find(x => x.id === id) || DEX_PRESETS[0];
  activeDexPreset = p;
  document.querySelectorAll('#dex-preset-bar .ex-mkt-chip').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.preset === p.id);
  });
  loadDexChart(p.chain, p.pair, `${p.label} (${p.badge})`);
}

function initJupiterTerminal() {
  if (jupiterInitialized) return;
  const target = document.getElementById('jupiter-terminal-box');
  if (!target) return;

  const mount = () => {
    if (!window.Jupiter || jupiterInitialized) return;
    try {
      jupiterInitialized = true;
      window.Jupiter.init({
        displayMode: 'integrated',
        integratedTargetId: 'jupiter-terminal-box',
        endpoint: 'https://api.mainnet-beta.solana.com',
        formProps: {
          initialInputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', // Solana USDC
          initialOutputMint: 'cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij', // cbBTC
          initialAmount: '100000000'
        },
        containerStyles: {
          maxHeight: '540px',
          borderRadius: '14px'
        }
      });
    } catch {}
  };

  if (window.Jupiter) {
    mount();
  } else {
    const s = document.createElement('script');
    s.src = 'https://terminal.jup.ag/main-v3.js';
    s.async = true;
    s.onload = () => setTimeout(mount, 150);
    document.head.appendChild(s);
  }
}

async function searchDexPools() {
  const input = document.getElementById('dex-search-input');
  const out = document.getElementById('dex-search-results');
  if (!input || !out) return;
  const q = input.value.trim() || 'cbBTC';
  out.classList.remove('hidden');
  out.innerHTML = `<div style="padding:10px;font-family:var(--mono);font-size:11.5px;color:var(--muted);">Searching DexScreener API for "${q}"…</div>`;
  try {
    const r = await fetch(`https://api.dexscreener.com/latest/dex/search?q=${encodeURIComponent(q)}`);
    const j = await r.json();
    const pairs = (j.pairs || []).filter(p => p.priceUsd && Number(p.liquidity?.usd || 0) > 1000).slice(0, 6);
    if (!pairs.length) {
      out.innerHTML = `<div style="padding:10px;font-family:var(--mono);font-size:11.5px;color:var(--muted);">No liquid DEX pools found for "${q}".</div>`;
      return;
    }
    out.innerHTML = pairs
      .map(p => {
        const up = Number(p.priceChange?.h24 || 0) >= 0;
        const sym = `${p.baseToken?.symbol || 'TOK'}/${p.quoteToken?.symbol || 'USD'}`;
        return `<div class="dex-res-row" onclick="loadDexChart('${p.chainId}','${p.pairAddress}','${sym} (${p.dexId.toUpperCase()})')">
          <div>
            <div style="font-weight:600;font-size:12.5px;">${p.baseToken?.name || sym} <span style="color:var(--muted);font-family:var(--mono);">$${p.baseToken?.symbol || ''}</span> <span class="wallet-tag">${p.dexId.toUpperCase()} · ${p.chainId}</span></div>
            <div style="font-family:var(--mono);font-size:10.5px;color:var(--dim);margin-top:2px;">
              MCap ${fmtDexUsd(p.marketCap || p.fdv, true)} · Liq ${fmtDexUsd(p.liquidity?.usd, true)} · 24h Vol ${fmtDexUsd(p.volume?.h24, true)}
            </div>
          </div>
          <div style="text-align:right;font-family:var(--mono);">
            <div style="font-size:12.5px;font-weight:600;">${fmtDexUsd(p.priceUsd)}</div>
            <div class="${up ? 'up' : 'dn'}" style="font-size:10.5px;">${up ? '+' : ''}${Number(p.priceChange?.h24 || 0).toFixed(2)}%</div>
          </div>
        </div>`;
      })
      .join('');
  } catch (e) {
    out.innerHTML = `<div style="padding:10px;color:#fda4af;font-size:12px;">DexScreener API error: ${e.message}</div>`;
  }
}

async function refreshLeftRailDexPrices() {
  const rail = document.getElementById('rail-live-markets');
  if (!rail) return;
  try {
    const [solRes, baseRes] = await Promise.all([
      fetch('https://api.dexscreener.com/latest/dex/pairs/solana/CeaZcxBNLpJWtxzt58qQmfMBtJY8pQLvursXTJYGQpbN,Czfq3xZZDmsdGdUyrNLtRhGc47cXcZtLG4crryfu44zE').then(r => r.json()),
      fetch('https://api.dexscreener.com/latest/dex/pairs/base/0x7AeA2E8A3843516afa07293a10Ac8E49906dabD1').then(r => r.json())
    ]);
    const list = [...(solRes.pairs || []), ...(baseRes.pairs || [])].slice(0, 3);
    if (!list.length) return;
    rail.innerHTML = list
      .map(p => {
        const chg = Number(p.priceChange?.h24 || 0);
        const up = chg >= 0;
        const sym = p.baseToken?.symbol || 'TOK';
        return `<div class="asset-row" onclick="navigate('dex');loadDexChart('${p.chainId}','${p.pairAddress}','${sym}/${p.quoteToken?.symbol} (${p.dexId.toUpperCase()})')">
          <div class="asset-left">
            <div class="asset-ico ${up ? 'ico-mint' : 'ico-violet'}">${sym.slice(0, 3)}</div>
            <div>
              <div class="asset-name">${sym}/${p.quoteToken?.symbol}</div>
              <div class="asset-sub">${p.dexId} · ${p.chainId}</div>
            </div>
          </div>
          <div class="asset-right">
            <div class="asset-val">${fmtDexUsd(p.priceUsd)}</div>
            <div class="asset-delta" style="color:${up ? 'var(--mint)' : '#fda4af'}">${up ? '+' : ''}${chg.toFixed(2)}%</div>
          </div>
        </div>`;
      })
      .join('');
  } catch {}
}

function initDexPage() {
  const bar = document.getElementById('dex-preset-bar');
  if (bar && !bar.children.length) {
    bar.innerHTML = DEX_PRESETS.map(
      p => `<button class="ex-mkt-chip ${p.id === activeDexPreset.id ? 'active' : ''}" data-preset="${p.id}" onclick="selectDexPreset('${p.id}')">
        <span class="s">${p.label}</span>
        <span class="p">${p.badge}</span>
      </button>`
    ).join('');
  }
  loadDexChart(activeDexPreset.chain, activeDexPreset.pair, `${activeDexPreset.label} (${activeDexPreset.badge})`);
  initJupiterTerminal();
}

setTimeout(() => refreshLeftRailDexPrices(), 600);
