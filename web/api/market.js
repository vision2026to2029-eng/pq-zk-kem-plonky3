// Vercel Serverless Live Market & DEX Data Proxy API (Zero API Key Required)
// Sources: Binance Public Vision API (data-api.binance.vision) + DexScreener Public API
// Endpoint: https://luineagent.com/api/market

const BINANCE_BASE = 'https://data-api.binance.vision/api/v3';
const DEXSCREENER_BASE = 'https://api.dexscreener.com/latest/dex';

const MARKET_META = {
  BTCUSDT:  { name: 'Bitcoin / cbBTC', symbol: 'BTC',  supply: 19850000,   category: 'Layer 1', exchange: 'Binance · Orca', contract: 'cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij', explorer: 'https://solscan.io/token/cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij' },
  ETHUSDT:  { name: 'Ethereum',        symbol: 'ETH',  supply: 120600000,  category: 'Layer 1', exchange: 'Binance · Uniswap', contract: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2', explorer: 'https://etherscan.io/token/0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2' },
  SOLUSDT:  { name: 'Solana',          symbol: 'SOL',  supply: 515000000,  category: 'Layer 1', exchange: 'Binance · Raydium', contract: 'So11111111111111111111111111111111111111112', explorer: 'https://solscan.io/token/So11111111111111111111111111111111111111112' },
  BNBUSDT:  { name: 'BNB Chain',       symbol: 'BNB',  supply: 142000000,  category: 'Layer 1', exchange: 'Binance · PancakeSwap', contract: '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c', explorer: 'https://bscscan.com/token/0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c' },
  XRPUSDT:  { name: 'XRP Ledger',      symbol: 'XRP',  supply: 58000000000, category: 'Payments', exchange: 'Binance Spot', contract: 'rXRP...Ledger', explorer: 'https://xrpscan.com' },
  AVAXUSDT: { name: 'Avalanche',       symbol: 'AVAX', supply: 414000000,  category: 'Layer 1', exchange: 'Binance · TraderJoe', contract: '0xB31f66AA3C1e785363F0875A1B74E27b85FD66c7', explorer: 'https://snowtrace.io' },
  LINKUSDT: { name: 'Chainlink',       symbol: 'LINK', supply: 638000000,  category: 'Oracle',  exchange: 'Binance · Uniswap', contract: '0x514910771AF9Ca656af840dff83E8264EcF986CA', explorer: 'https://etherscan.io/token/0x514910771AF9Ca656af840dff83E8264EcF986CA' },
  DOGEUSDT: { name: 'Dogecoin',        symbol: 'DOGE', supply: 148000000000, category: 'Meme',   exchange: 'Binance Spot', contract: 'doge...mainnet', explorer: 'https://dogechain.info' },
  SUIUSDT:  { name: 'Sui Network',     symbol: 'SUI',  supply: 3170000000, category: 'Layer 1', exchange: 'Binance · Cetus', contract: '0x2::sui::SUI', explorer: 'https://suiscan.xyz' },
  PAXGUSDT: { name: 'PAX Gold (1 oz)', symbol: 'PAXG', supply: 265000,     category: 'RWA Gold', exchange: 'Binance · Uniswap', contract: '0x45804880De22913dAFE09f4980848ECE6EcbAf78', explorer: 'https://etherscan.io/token/0x45804880De22913dAFE09f4980848ECE6EcbAf78' }
};

const VALID_INTERVALS = new Set(['1m', '5m', '15m', '1h', '4h', '1d']);

async function fetchJson(url) {
  const r = await fetch(url, { headers: { Accept: 'application/json' } });
  if (!r.ok) throw new Error(`Upstream HTTP ${r.status}`);
  return await r.json();
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Cache-Control', 's-maxage=3, stale-while-revalidate=6');

  if (req.method === 'OPTIONS') return res.status(200).end();

  const url = new URL(req.url, 'https://luineagent.com');
  const action = url.searchParams.get('action') || 'tickers';

  try {
    // 1. All 10 live markets overview (Crypto + RWA Gold)
    if (action === 'tickers') {
      const symbols = Object.keys(MARKET_META);
      const param = encodeURIComponent(JSON.stringify(symbols));
      const rows = await fetchJson(`${BINANCE_BASE}/ticker/24hr?symbols=${param}`);
      const markets = rows.map(row => {
        const meta = MARKET_META[row.symbol] || { name: row.symbol, symbol: row.symbol.replace('USDT', ''), supply: 0, category: 'Spot' };
        const price = Number(row.lastPrice);
        return {
          pair: row.symbol,
          symbol: meta.symbol,
          name: meta.name,
          category: meta.category,
          exchange: meta.exchange,
          contract: meta.contract,
          explorer: meta.explorer,
          price,
          changePct: Number(row.priceChangePercent),
          high24h: Number(row.highPrice),
          low24h: Number(row.lowPrice),
          quoteVolume: Number(row.quoteVolume),
          marketCap: meta.supply ? price * meta.supply : Number(row.quoteVolume) * 10
        };
      });
      return res.status(200).json({ ok: true, source: 'binance-vision', ts: Date.now(), markets });
    }

    // 2. Full OHLCV Klines + Orderbook + Recent Trades for selected pair
    if (action === 'klines') {
      const rawSym = (url.searchParams.get('symbol') || 'BTCUSDT').toUpperCase().replace(/[^A-Z0-9]/g, '');
      const symbol = MARKET_META[rawSym] ? rawSym : 'BTCUSDT';
      const rawInt = url.searchParams.get('interval') || '1m';
      const interval = VALID_INTERVALS.has(rawInt) ? rawInt : '1m';
      const limit = Math.min(300, Math.max(30, Number(url.searchParams.get('limit') || 180)));

      const [klines, ticker, depth, trades] = await Promise.all([
        fetchJson(`${BINANCE_BASE}/klines?symbol=${symbol}&interval=${interval}&limit=${limit}`),
        fetchJson(`${BINANCE_BASE}/ticker/24hr?symbol=${symbol}`),
        fetchJson(`${BINANCE_BASE}/depth?symbol=${symbol}&limit=12`),
        fetchJson(`${BINANCE_BASE}/trades?symbol=${symbol}&limit=16`)
      ]);

      const meta = MARKET_META[symbol];
      const lastPrice = Number(ticker.lastPrice);
      const candles = klines.map(k => ({
        time: Math.floor(Number(k[0]) / 1000),
        open: Number(k[1]),
        high: Number(k[2]),
        low: Number(k[3]),
        close: Number(k[4]),
        volume: Number(k[7]) // quote USDT volume
      }));

      return res.status(200).json({
        ok: true,
        symbol,
        interval,
        meta: {
          ...meta,
          pair: symbol,
          price: lastPrice,
          changePct: Number(ticker.priceChangePercent),
          high24h: Number(ticker.highPrice),
          low24h: Number(ticker.lowPrice),
          quoteVolume: Number(ticker.quoteVolume),
          marketCap: meta.supply * lastPrice
        },
        candles,
        orderbook: {
          bids: depth.bids.slice(0, 10).map(([p, q]) => ({ price: Number(p), qty: Number(q) })),
          asks: depth.asks.slice(0, 10).map(([p, q]) => ({ price: Number(p), qty: Number(q) }))
        },
        trades: trades.slice(-14).reverse().map(t => ({
          id: t.id,
          price: Number(t.price),
          qty: Number(t.qty),
          quoteQty: Number(t.quoteQty),
          isSell: !!t.isBuyerMaker,
          time: t.time
        }))
      });
    }

    // 3. Live DexScreener Search (Any Solana / Base / Ethereum DEX Token like cbBTC, PEPE, WIF, JUP)
    if (action === 'dex_search') {
      const q = (url.searchParams.get('q') || 'cbBTC').trim().slice(0, 64);
      const data = await fetchJson(`${DEXSCREENER_BASE}/search?q=${encodeURIComponent(q)}`);
      const pairs = (data.pairs || [])
        .filter(p => p.priceUsd && Number(p.liquidity?.usd || 0) > 1000)
        .slice(0, 10)
        .map(p => ({
          chainId: p.chainId,
          dexId: p.dexId,
          pairAddress: p.pairAddress,
          url: p.url,
          symbol: p.baseToken?.symbol || 'TOKEN',
          name: p.baseToken?.name || 'DEX Token',
          address: p.baseToken?.address || '',
          price: Number(p.priceUsd || 0),
          change24h: Number(p.priceChange?.h24 || 0),
          change1h: Number(p.priceChange?.h1 || 0),
          change5m: Number(p.priceChange?.m5 || 0),
          marketCap: Number(p.marketCap || p.fdv || 0),
          liquidity: Number(p.liquidity?.usd || 0),
          volume24h: Number(p.volume?.h24 || 0),
          txns24h: (p.txns?.h24?.buys || 0) + (p.txns?.h24?.sells || 0),
          pairCreatedAt: p.pairCreatedAt || null
        }));
      return res.status(200).json({ ok: true, source: 'dexscreener', query: q, pairs });
    }

    return res.status(400).json({ ok: false, error: 'Unknown market action' });
  } catch (err) {
    return res.status(502).json({ ok: false, error: `Market API error: ${err.message}` });
  }
};
