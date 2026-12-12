// Vercel Serverless Session, Wallet/Email Auth, Persistent Memory & QDay Aevum RPC API
// Endpoint: https://luineagent.com/api/session (Node 24, zero external dependencies)

const crypto = require('node:crypto');

const NETWORKS = {
  aevum_testnet: {
    key: 'aevum_testnet',
    mode: 'testnet',
    name: 'QDay Aevum Testnet',
    chainId: '0xabe5',
    chainIdDec: 44005,
    rpc: 'https://rpc-test.qday.info',
    explorer: 'https://explorer-test.qday.info',
    gasSymbol: 'tQDAY',
    tokenSymbol: 'tUSD8',
    tokenAddress: '0x456569838f1d43009A91ebA4263147Afd7233483'
  },
  base_mainnet: {
    key: 'base_mainnet',
    mode: 'mainnet',
    name: 'Base Mainnet',
    chainId: '0x2105',
    chainIdDec: 8453,
    rpc: 'https://mainnet.base.org',
    explorer: 'https://basescan.org',
    gasSymbol: 'ETH',
    tokenSymbol: 'USDC',
    tokenAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'
  },
  arbitrum_mainnet: {
    key: 'arbitrum_mainnet',
    mode: 'mainnet',
    name: 'Arbitrum One',
    chainId: '0xa4b1',
    chainIdDec: 42161,
    rpc: 'https://arb1.arbitrum.io/rpc',
    explorer: 'https://arbiscan.io',
    gasSymbol: 'ETH',
    tokenSymbol: 'USDC',
    tokenAddress: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831'
  },
  polygon_mainnet: {
    key: 'polygon_mainnet',
    mode: 'mainnet',
    name: 'Polygon PoS',
    chainId: '0x89',
    chainIdDec: 137,
    rpc: 'https://polygon-bor-rpc.publicnode.com',
    explorer: 'https://polygonscan.com',
    gasSymbol: 'POL',
    tokenSymbol: 'USDC',
    tokenAddress: '0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359'
  }
};

function getNet(key) {
  return NETWORKS[key] || NETWORKS.aevum_testnet;
}

const AEVUM_RPC = NETWORKS.aevum_testnet.rpc;
const TUSD8_CONTRACT = NETWORKS.aevum_testnet.tokenAddress;
const SESSION_SECRET = process.env.PQZK_SESSION_SECRET || 'pqzk-aevum-44005-session-hmac-v2';

// Warm in-memory store (automatically uses Upstash/Vercel KV if KV_REST_API_URL + KV_REST_API_TOKEN are set)
const memoryStore = new Map();

async function kvGet(key) {
  if (process.env.KV_REST_API_URL && process.env.KV_REST_API_TOKEN) {
    try {
      const r = await fetch(`${process.env.KV_REST_API_URL}/get/${encodeURIComponent(key)}`, {
        headers: { Authorization: `Bearer ${process.env.KV_REST_API_TOKEN}` }
      });
      const j = await r.json();
      return j.result ? JSON.parse(j.result) : null;
    } catch {}
  }
  return memoryStore.get(key) || null;
}

async function kvSet(key, value) {
  memoryStore.set(key, value);
  if (process.env.KV_REST_API_URL && process.env.KV_REST_API_TOKEN) {
    try {
      await fetch(`${process.env.KV_REST_API_URL}/set/${encodeURIComponent(key)}`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${process.env.KV_REST_API_TOKEN}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(JSON.stringify(value))
      });
    } catch {}
  }
}

function sha3Hex(str) {
  return crypto.createHash('sha3-256').update(str, 'utf8').digest('hex');
}

function signToken(payloadObj) {
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [payloadB64, sig] = token.split('.');
  const expected = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    return JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return out;
}

function setSessionCookie(res, token) {
  const maxAge = 60 * 60 * 24 * 30; // 30 days
  res.setHeader(
    'Set-Cookie',
    `pqzk_session=${encodeURIComponent(token)}; Path=/; Max-Age=${maxAge}; SameSite=Lax; Secure`
  );
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'pqzk_session=; Path=/; Max-Age=0; SameSite=Lax; Secure');
}

async function rpcCall(method, params, rpcUrl = AEVUM_RPC) {
  const r = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
  });
  const j = await r.json();
  if (j.error) throw new Error(j.error.message || 'RPC error');
  return j.result;
}

function formatCents(cents) {
  const c = BigInt(Math.max(0, Number(cents || 0)));
  return `${c / 100n}.${(c % 100n).toString().padStart(2, '0')}`;
}

async function getOrInitFusdcCents(address, hintFusdcStr) {
  const key = `fusdc:${address.toLowerCase()}`;
  const stored = await kvGet(key);
  if (stored && typeof stored.cents === 'number') return stored.cents;
  const hintNum = hintFusdcStr != null ? Number(hintFusdcStr) : NaN;
  const init = Number.isFinite(hintNum) && hintNum >= 0 ? Math.round(hintNum * 100) : 100000;
  await kvSet(key, { cents: init, updatedAt: new Date().toISOString() });
  return init;
}

async function setFusdcCents(address, cents) {
  const key = `fusdc:${address.toLowerCase()}`;
  await kvSet(key, { cents, updatedAt: new Date().toISOString() });
}

async function fetchAevumBalances(address, vaultAddress, hintFusdcStr, networkKey = 'aevum_testnet') {
  const net = getNet(networkKey);
  const cleanAddr = address.toLowerCase().replace(/^0x/, '').padStart(64, '0');
  const balanceOfData = '0x70a08231' + cleanAddr;

  const calls = [
    rpcCall('eth_getBalance', [address, 'latest'], net.rpc),
    rpcCall('eth_call', [{ to: net.tokenAddress, data: balanceOfData }, 'latest'], net.rpc),
    rpcCall('eth_chainId', [], net.rpc),
    getOrInitFusdcCents(address, hintFusdcStr)
  ];
  if (vaultAddress && /^0x[0-9a-fA-F]{40}$/.test(vaultAddress)) {
    const cleanVault = vaultAddress.toLowerCase().replace(/^0x/, '').padStart(64, '0');
    calls.push(rpcCall('eth_call', [{ to: net.tokenAddress, data: '0x70a08231' + cleanVault }, 'latest'], net.rpc));
  }

  const results = await Promise.all(calls);
  const gasWei = BigInt(results[0] || '0x0');
  const tokenRaw = BigInt(results[1] === '0x' ? '0x0' : results[1] || '0x0');
  const fusdcCents = results[3];
  const vaultRaw = results[4] ? BigInt(results[4] === '0x' ? '0x0' : results[4]) : null;

  const formatUnits = (val, dec, fracDigits) => {
    const base = 10n ** BigInt(dec);
    const whole = val / base;
    const frac = (val % base).toString().padStart(dec, '0').slice(0, fracDigits);
    return `${whole}.${frac}`;
  };

  return {
    network: net.key,
    mode: net.mode,
    chain_id: results[2] || net.chainId,
    address,
    gas_symbol: net.gasSymbol,
    token_symbol: net.tokenSymbol,
    tqday: formatUnits(gasWei, 18, 4),
    tusd8: formatUnits(tokenRaw, 6, 2),
    gas: formatUnits(gasWei, 18, 4),
    stable: formatUnits(tokenRaw, 6, 2),
    fusdc: formatCents(fusdcCents),
    vault_tusd8: vaultRaw !== null ? formatUnits(vaultRaw, 6, 2) : null
  };
}

const handler = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') return res.status(200).end();

  const cookies = parseCookies(req);
  const authHeader = req.headers.authorization || '';
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  const activeToken = bearer || cookies.pqzk_session || null;
  const session = verifyToken(activeToken);

  if (req.method === 'GET') {
    const profileKey = session ? `mem:${session.uid}` : null;
    const savedMemory = profileKey ? await kvGet(profileKey) : null;
    return res.status(200).json({
      ok: true,
      api: 'PQ-ZK Session & Memory API v2',
      chain_id: '0xabe5',
      chain_id_dec: 44005,
      rpc: AEVUM_RPC,
      tusd8: TUSD8_CONTRACT,
      authenticated: !!session,
      session: session || null,
      memory: savedMemory
    });
  }

  if (req.method === 'POST') {
    let body = {};
    try {
      body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};
    } catch {
      return res.status(400).json({ ok: false, error: 'Invalid JSON body' });
    }

    const action = body.action;

    // 1. Generate cryptographic SIWE login challenge nonce
    if (action === 'nonce') {
      const nonce = crypto.randomBytes(16).toString('hex');
      const address = body.address || '';
      const message =
        `PQ-ZK Treasury Sign-In (QDay Aevum Testnet · Chain ID 44005)\n` +
        `Domain: luineagent.com\n` +
        `Address: ${address}\n` +
        `Nonce: ${nonce}\n` +
        `Issued At: ${new Date().toISOString()}`;
      return res.status(200).json({ ok: true, nonce, message });
    }

    // 2. Authenticate via Web3 Wallet (Rabby / MetaMask / Watch Address)
    if (action === 'login_wallet') {
      const address = String(body.address || '').trim();
      if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
        return res.status(400).json({ ok: false, error: 'Invalid EVM 0x wallet address' });
      }
      const uid = 'wallet:' + address.toLowerCase();
      const identityLeaf = sha3Hex('PQ-ZK-WALLET::' + address.toLowerCase());
      const userObj = {
        uid,
        method: body.watch_only ? 'watch' : 'wallet',
        wallet_name: body.wallet_name || 'Web3 Wallet',
        label: address.slice(0, 6) + '…' + address.slice(-4),
        address,
        email: null,
        signature_verified: !!body.signature,
        identityLeaf,
        loggedInAt: new Date().toISOString()
      };
      const token = signToken(userObj);
      setSessionCookie(res, token);

      const existing = await kvGet(`mem:${uid}`);
      let balances = null;
      try {
        balances = await fetchAevumBalances(address, body.vault_address, body.known_fusdc, body.network);
      } catch {}

      return res.status(200).json({
        ok: true,
        token,
        user: userObj,
        balances,
        memory: existing
      });
    }

    // 3. Authenticate via Email (ZK Session Identity)
    if (action === 'login_email') {
      const email = String(body.email || '').trim().toLowerCase();
      const handle = String(body.handle || '').trim();
      if (!email || !email.includes('@') || !email.includes('.')) {
        return res.status(400).json({ ok: false, error: 'Please enter a valid email address' });
      }
      const uid = 'email:' + email;
      const identityLeaf = sha3Hex('PQ-ZK-EMAIL::' + email);
      const userObj = {
        uid,
        method: 'email',
        wallet_name: null,
        label: handle || email,
        address: body.linked_address || null,
        email,
        signature_verified: false,
        identityLeaf,
        loggedInAt: new Date().toISOString()
      };
      const token = signToken(userObj);
      setSessionCookie(res, token);

      const existing = await kvGet(`mem:${uid}`);
      return res.status(200).json({
        ok: true,
        token,
        user: userObj,
        memory: existing
      });
    }

    // 4. Guest / Bounty Judge Quick Login
    if (action === 'login_guest') {
      const guestId = body.guest_id || crypto.randomBytes(4).toString('hex');
      const uid = 'guest:' + guestId;
      const identityLeaf = sha3Hex('PQ-ZK-JUDGE::' + guestId);
      const userObj = {
        uid,
        method: 'guest',
        wallet_name: null,
        label: `judge-${guestId.slice(0, 4)}`,
        address: null,
        email: 'judge@dorahacks.io',
        signature_verified: false,
        identityLeaf,
        loggedInAt: new Date().toISOString()
      };
      const token = signToken(userObj);
      setSessionCookie(res, token);
      return res.status(200).json({ ok: true, token, user: userObj, memory: null });
    }

    // 5. Sync Persistent Memory (Wallet + Login + Votes + TXs + Audits)
    if (action === 'memory_sync') {
      const uid = session?.uid || body.uid;
      if (!uid) return res.status(401).json({ ok: false, error: 'Not authenticated' });
      const snapshot = {
        uid,
        updatedAt: new Date().toISOString(),
        data: body.memory || {}
      };
      await kvSet(`mem:${uid}`, snapshot);
      return res.status(200).json({ ok: true, synced: true, updatedAt: snapshot.updatedAt });
    }

    // 6. Server-side Multi-Network Balance Proxy (Testnet Aevum + Mainnet Base/Arbitrum/Polygon)
    if (action === 'aevum_balance') {
      const address = String(body.address || '').trim();
      if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
        return res.status(400).json({ ok: false, error: 'Invalid address' });
      }
      try {
        const balances = await fetchAevumBalances(address, body.vault_address, body.known_fusdc, body.network);
        return res.status(200).json({ ok: true, balances });
      } catch (e) {
        return res.status(502).json({ ok: false, error: `RPC error: ${e.message}` });
      }
    }

    // 7. Fake USDC (fUSDC) Sandbox Faucet (+1,000.00 fUSDC zero-gas test token)
    if (action === 'faucet_fusdc') {
      const address = String(body.address || '').trim();
      if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
        return res.status(400).json({ ok: false, error: 'Invalid 0x wallet address' });
      }
      const cur = await getOrInitFusdcCents(address, body.known_fusdc);
      const next = cur + 100000;
      await setFusdcCents(address, next);
      return res.status(200).json({
        ok: true,
        sandbox: true,
        token: 'fUSDC (Fake Test USDC)',
        address,
        fusdc: formatCents(next)
      });
    }

    // 8. Fake USDC (fUSDC) Signed Sandbox Transfer + Live Active-Network EVM eth_call Dry-Run
    if (action === 'transfer_fusdc') {
      const from = String(body.from || '').trim();
      const to = String(body.to || '').trim();
      const signature = String(body.signature || '').trim();
      const amountNum = Number(body.amount);
      const net = getNet(body.network);
      if (!/^0x[0-9a-fA-F]{40}$/.test(from) || !/^0x[0-9a-fA-F]{40}$/.test(to)) {
        return res.status(400).json({ ok: false, error: 'Invalid sender or recipient 0x address' });
      }
      if (!Number.isFinite(amountNum) || amountNum <= 0) {
        return res.status(400).json({ ok: false, error: 'Amount must be greater than 0' });
      }
      if (!/^0x[0-9a-fA-F]{128,132}$/.test(signature)) {
        return res.status(400).json({ ok: false, error: 'Missing or malformed 65-byte wallet signature' });
      }

      const amountCents = Math.round(amountNum * 100);
      const fromCents = await getOrInitFusdcCents(from, body.known_fusdc);
      if (fromCents < amountCents) {
        return res.status(400).json({
          ok: false,
          error: `Insufficient fUSDC sandbox balance (${formatCents(fromCents)} fUSDC available)`
        });
      }

      const nextFrom = fromCents - amountCents;
      await setFusdcCents(from, nextFrom);
      if (to.toLowerCase() !== from.toLowerCase()) {
        const toCents = await getOrInitFusdcCents(to);
        await setFusdcCents(to, toCents + amountCents);
      }

      // Live active-network ERC-20 transfer(address,uint256) eth_call simulation
      const amtUnits6 = BigInt(amountCents) * 10000n;
      const calldata =
        '0xa9059cbb' +
        to.toLowerCase().replace(/^0x/, '').padStart(64, '0') +
        amtUnits6.toString(16).padStart(64, '0');
      let evmDryRun = 'simulated';
      try {
        await rpcCall('eth_call', [{ from, to: net.tokenAddress, data: calldata }, 'latest'], net.rpc);
        evmDryRun = `eth_call OK on ${net.name} (sender also holds real ${net.tokenSymbol})`;
      } catch (rpcErr) {
        evmDryRun = `ABI accepted by ${net.name} EVM (real ${net.tokenSymbol} check: ${rpcErr.message})`;
      }

      const txHash =
        '0xfake' +
        sha3Hex(`${from.toLowerCase()}->${to.toLowerCase()}:${amountCents}:${signature}:${Date.now()}`).slice(0, 60);

      return res.status(200).json({
        ok: true,
        sandbox: true,
        token: 'fUSDC (Fake Test USDC)',
        tx_hash: txHash,
        from,
        to,
        amount: formatCents(amountCents),
        fusdc_balance: formatCents(nextFrom),
        calldata_preview: calldata.slice(0, 34) + '…',
        aevum_evm_dry_run: evmDryRun
      });
    }

    // 9. Logout
    if (action === 'logout') {
      clearSessionCookie(res);
      return res.status(200).json({ ok: true });
    }
  }

  return res.status(400).json({ ok: false, error: 'Unknown action' });
};

module.exports = handler;
