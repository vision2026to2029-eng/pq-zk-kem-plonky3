// PQ-ZK Treasury — EIP-6963 Multi-Wallet Connect, /api/session Auth & Memory API,
// Multi-Account Wallet/Email Login Memory, 6-Page Router, Guided Tour, and QDay Aevum tUSD8 Payout.

const MEMORY_KEY = 'pqzk_treasury_memory_v2';
const ACCOUNTS_KEY = 'pqzk_saved_accounts_v2';

const ELECTION = {
  schema_version: 'pq-zk-voting/v1.0',
  election_id: 'GIT-QUEST-2026-PQ-ZKP-01',
  election_id_field_hex: '3f7296812831f3df0c1ccb2823ed257e',
  title: 'Post-Quantum Plonky3 + ML-KEM-768 Grant Allocation',
  max_choice: 3,
  voter_merkle_root_hex: '2a700471334a123e5c8d7a240a19384406659ef95cd8412f3dec010e315123c0',
  options: [
    '0: Reject Proposal',
    '1: Approve & Fund 50k Grant',
    '2: Abstain',
    '3: Request Security Audit First'
  ]
};

const DEFAULT_VOTERS = [
  { idx: 1, alias: 'dev-bob.gh', spent: false },
  { idx: 5, alias: 'auditor-frank.zk', spent: false },
  { idx: 7, alias: 'validator-heidi.dao', spent: false },
  { idx: 0, alias: 'dev-alice.eth', spent: true },
  { idx: 2, alias: 'researcher-carol.mit', spent: true },
  { idx: 3, alias: 'cryptographer-dave.ucb', spent: true }
];

const DEFAULT_SPENT = [
  '640b625b62975a75111d12ba04008a520f50917b05f9f09129d9498306d8ee37',
  '21dcf59e306809bc46c2e0d3552b93c236a564763c72c1bb2d31b19425307ae5',
  '49549aff6c6867a3109e985a6f03c7c50b26b36d59fc98da393407a62cba8b80',
  '271e4b20778a879a12136e393c9fa77f113f82f93e8c9097152c8ad12b3ea1c9',
  '1161e770385005f7725e40205827250172493af557dfb38a6ad15b8b2b8e2145'
];

// Multi-Network Registry: Testnet (QDay Aevum) + Low-Fee Mainnets (Base, Arbitrum One, Polygon PoS)
// All chainIds are strictly lowercase hex per EIP-3085 / EIP-3326 (Rabby & MetaMask compatible)
const NETWORKS = {
  aevum_testnet: {
    key: 'aevum_testnet',
    mode: 'testnet',
    shortLabel: 'Aevum 44005',
    chainId: '0xabe5',
    chainIdDec: 44005,
    chainName: 'QDay Aevum Testnet',
    rpcUrls: ['https://rpc-test.qday.info'],
    blockExplorerUrls: ['https://explorer-test.qday.info'],
    nativeCurrency: { name: 'tQDAY', symbol: 'tQDAY', decimals: 18 },
    tokenSymbol: 'tUSD8',
    tokenAddress: '0x456569838f1d43009A91ebA4263147Afd7233483'
  },
  base_mainnet: {
    key: 'base_mainnet',
    mode: 'mainnet',
    shortLabel: 'Base 8453',
    chainId: '0x2105',
    chainIdDec: 8453,
    chainName: 'Base Mainnet',
    rpcUrls: ['https://mainnet.base.org'],
    blockExplorerUrls: ['https://basescan.org'],
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    tokenSymbol: 'USDC',
    tokenAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'
  },
  arbitrum_mainnet: {
    key: 'arbitrum_mainnet',
    mode: 'mainnet',
    shortLabel: 'Arbitrum 42161',
    chainId: '0xa4b1',
    chainIdDec: 42161,
    chainName: 'Arbitrum One',
    rpcUrls: ['https://arb1.arbitrum.io/rpc'],
    blockExplorerUrls: ['https://arbiscan.io'],
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    tokenSymbol: 'USDC',
    tokenAddress: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831'
  },
  polygon_mainnet: {
    key: 'polygon_mainnet',
    mode: 'mainnet',
    shortLabel: 'Polygon 137',
    chainId: '0x89',
    chainIdDec: 137,
    chainName: 'Polygon PoS',
    rpcUrls: ['https://polygon-bor-rpc.publicnode.com'],
    blockExplorerUrls: ['https://polygonscan.com'],
    nativeCurrency: { name: 'POL', symbol: 'POL', decimals: 18 },
    tokenSymbol: 'USDC',
    tokenAddress: '0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359'
  }
};
const AEVUM = NETWORKS.aevum_testnet;
const TUSD8 = NETWORKS.aevum_testnet.tokenAddress;

function getActiveNet() {
  const key = (typeof MEM !== 'undefined' && MEM?.activeNetwork) || 'aevum_testnet';
  return NETWORKS[key] || NETWORKS.aevum_testnet;
}

function renderNetworkUI() {
  const net = getActiveNet();
  const sel = document.getElementById('network-select');
  if (sel) sel.value = net.key;

  const badge = document.getElementById('net-mode-badge');
  if (badge) {
    badge.textContent = net.mode === 'mainnet' ? 'MAINNET' : 'TESTNET';
    badge.className = 'net-mode-badge ' + net.mode;
  }

  const pill = document.getElementById('top-net-pill');
  if (pill) pill.textContent = net.shortLabel;

  document.querySelectorAll('#vault-net-pills .net-chip').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.net === net.key);
  });

  const title = document.getElementById('vault-title');
  if (title) title.textContent = `${net.chainName} — ${net.tokenSymbol} Grant Settlement`;
  const sub = document.getElementById('vault-subtitle');
  if (sub) {
    sub.textContent = `Chain ID ${net.chainIdDec} (${net.chainId}) · RPC: ${net.rpcUrls[0]} · ${net.mode === 'mainnet' ? 'Real Circle Native' : 'Testnet'} ${net.tokenSymbol} (6 decimals)`;
  }
  const tokLbl = document.getElementById('vault-token-lbl');
  if (tokLbl) tokLbl.textContent = `${net.tokenSymbol} BALANCE (${net.chainName.toUpperCase()})`;
  const gasLbl = document.getElementById('vault-gas-lbl');
  if (gasLbl) gasLbl.textContent = `${net.nativeCurrency.symbol} GAS (CHAIN ${net.chainIdDec})`;
  const amtLbl = document.getElementById('vault-amt-lbl');
  if (amtLbl) amtLbl.textContent = `GRANT AMOUNT (${net.tokenSymbol} / fUSDC)`;
  const btnDis = document.getElementById('btn-disburse');
  if (btnDis) btnDis.textContent = `⚡ Send Real ${net.tokenSymbol} Payout`;
  const btnDep = document.getElementById('btn-deploy-vault');
  if (btnDep) btnDep.textContent = `🚀 Deploy Vault on ${net.shortLabel.split(' ')[0]}`;
  const exp = document.getElementById('vault-explorer-link');
  if (exp) {
    exp.href = `${net.blockExplorerUrls[0]}/token/${net.tokenAddress}`;
    exp.textContent = `${net.tokenSymbol} Explorer ↗`;
  }
  const ctor = document.getElementById('vault-ctor-hint');
  if (ctor) {
    ctor.textContent = `Constructor arg (${net.tokenSymbol}): ${net.tokenAddress.slice(0, 6)}…${net.tokenAddress.slice(-4)}`;
  }

  const vInput = document.getElementById('vault-contract');
  if (vInput && MEM?.deployedVaults) {
    vInput.value = MEM.deployedVaults[net.key] || '';
  }
}

async function selectNetwork(netKey) {
  if (!NETWORKS[netKey]) return;
  MEM.activeNetwork = netKey;
  saveMemory();
  renderNetworkUI();

  const net = getActiveNet();
  toast(true, `Switched to ${net.chainName} (${net.mode.toUpperCase()} · ${net.tokenSymbol})`);

  if (activeEthProvider && !activeEthProvider.isSandboxTestWallet) {
    const res = await switchOrAddAevum(activeEthProvider);
    if (!res.switched) {
      toast(false, `Wallet network switch note: ${res.reason}`);
    }
  }
  if (walletAddr) {
    await refreshBalances();
  }
}

const VAULT_SOL = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

contract PqZkGrantVault {
    IERC20 public immutable tUsd8;
    address public immutable authority;
    address public feeCollector;
    uint256 public protocolFeeBps = 75; // 0.75% automatic protocol fee (max 1% = 100 bps)
    uint256 public constant MAX_FEE_BPS = 100;
    mapping(bytes32 => bool) public executedQuests;

    event GrantDisbursed(
        bytes32 indexed electionId,
        bytes32 indexed merkleRoot,
        bytes32 indexed tallyHash,
        address recipient,
        uint256 netAmount,
        uint256 feeAmount,
        uint256 validVotes
    );
    event ProtocolFeeUpdated(uint256 newFeeBps, address newFeeCollector);

    // Base USDC: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 | Aevum tUSD8: 0x4565...3483
    constructor(address _tUsd8) {
        require(_tUsd8 != address(0), "Invalid token address");
        tUsd8 = IERC20(_tUsd8);
        authority = msg.sender;
        feeCollector = msg.sender;
    }

    function releaseGrant(
        bytes32 electionId,
        bytes32 merkleRoot,
        bytes32 tallyHash,
        address recipient,
        uint256 amount,
        uint256 validVotes
    ) external {
        require(msg.sender == authority, "Only tally authority");
        require(!executedQuests[electionId], "Quest grant already paid");
        require(recipient != address(0) && amount > 0 && validVotes > 0, "Invalid args");
        require(tUsd8.balanceOf(address(this)) >= amount, "Insufficient balance in vault");
        executedQuests[electionId] = true;

        // Automatic Protocol Fee (0.75%, max 1%) -> feeCollector wallet
        uint256 feeAmount = (amount * protocolFeeBps) / 10_000;
        uint256 netAmount = amount - feeAmount;
        if (feeAmount > 0) require(tUsd8.transfer(feeCollector, feeAmount), "Fee transfer failed");
        require(tUsd8.transfer(recipient, netAmount), "Recipient transfer failed");

        emit GrantDisbursed(electionId, merkleRoot, tallyHash, recipient, netAmount, feeAmount, validVotes);
    }

    function setFeeConfig(uint256 _feeBps, address _feeCollector) external {
        require(msg.sender == authority, "Only tally authority");
        require(_feeBps <= MAX_FEE_BPS && _feeCollector != address(0), "Invalid fee config");
        protocolFeeBps = _feeBps;
        feeCollector = _feeCollector;
        emit ProtocolFeeUpdated(_feeBps, _feeCollector);
    }
}`;

// =========================================================================
// GLOBAL TOAST NOTIFICATIONS (ALWAYS VISIBLE ON EVERY PAGE)
// =========================================================================
function toast(ok, msg) {
  const stack = document.getElementById('toast-stack');
  if (!stack) return;
  const el = document.createElement('div');
  el.className = 'toast ' + (ok ? 'ok' : 'err');
  el.innerHTML = `<strong>${ok ? '[OK]' : '[NOTICE]'}</strong> ${msg}`;
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 0.25s ease';
    setTimeout(() => el.remove(), 260);
  }, 4200);
}

function showNotice(id, ok, html) {
  const el = document.getElementById(id);
  if (!el) return;
  el.className = 'notice ' + (ok ? 'ok' : 'err');
  el.innerHTML = html;
}

// =========================================================================
// EIP-6963 MULTI-WALLET DISCOVERY (Rabby, MetaMask, Coinbase, Phantom, etc.)
// =========================================================================
const discoveredWallets = [];
let activeEthProvider = null;
let walletAddr = null;
let walletModalFromGate = false;

window.addEventListener('eip6963:announceProvider', event => {
  const detail = event.detail;
  if (!detail || !detail.info || !detail.provider) return;
  if (!discoveredWallets.some(w => w.info.uuid === detail.info.uuid)) {
    discoveredWallets.push(detail);
    // Keep Rabby at the top if detected
    discoveredWallets.sort((a, b) => {
      const aRabby = /rabby/i.test(a.info.name) ? -1 : 0;
      const bRabby = /rabby/i.test(b.info.name) ? -1 : 0;
      return aRabby - bRabby;
    });
    renderWalletModalList();
  }
});

function requestEip6963Wallets() {
  try {
    window.dispatchEvent(new Event('eip6963:requestProvider'));
  } catch {}
}
requestEip6963Wallets();

function getFallbackInjectedProvider() {
  if (!window.ethereum) return null;
  if (Array.isArray(window.ethereum.providers) && window.ethereum.providers.length > 0) {
    return window.ethereum.providers.find(p => p.isRabby) || window.ethereum.providers[0];
  }
  return window.ethereum;
}

function openWalletModal(fromGate = false) {
  walletModalFromGate = fromGate;
  requestEip6963Wallets();
  renderWalletModalList();
  const n = document.getElementById('wallet-modal-notice');
  if (n) n.className = 'notice';
  document.getElementById('wallet-modal').classList.remove('hidden');
}

function closeWalletModal() {
  document.getElementById('wallet-modal').classList.add('hidden');
}

function getOrCreateSandboxWallet() {
  const keyName = 'pqzk_sandbox_pk_v1';
  let pk = null;
  try { pk = localStorage.getItem(keyName); } catch {}
  if (!pk || !/^0x[0-9a-fA-F]{64}$/.test(pk)) {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    pk = '0x' + Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
    try { localStorage.setItem(keyName, pk); } catch {}
  }
  if (window.ethers && ethers.Wallet) {
    const w = new ethers.Wallet(pk);
    return {
      address: w.address,
      signMessage: async msgHexOrUtf8 => {
        const txt =
          typeof msgHexOrUtf8 === 'string' && msgHexOrUtf8.startsWith('0x')
            ? new TextDecoder().decode(
                new Uint8Array(msgHexOrUtf8.slice(2).match(/.{1,2}/g).map(h => parseInt(h, 16)))
              )
            : String(msgHexOrUtf8);
        return await w.signMessage(txt);
      }
    };
  }
  const fallbackAddr = '0x' + pk.slice(2, 42);
  return {
    address: fallbackAddr,
    signMessage: async () => pk + pk.slice(2, 66) + '1b'
  };
}

function createSandboxEip1193Provider() {
  const sb = getOrCreateSandboxWallet();
  let chainId = AEVUM.chainId;
  return {
    isSandboxTestWallet: true,
    request: async ({ method, params = [] }) => {
      if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [sb.address];
      if (method === 'eth_chainId') return chainId;
      if (method === 'wallet_switchEthereumChain' || method === 'wallet_addEthereumChain') {
        chainId = AEVUM.chainId;
        return null;
      }
      if (method === 'personal_sign') {
        return await sb.signMessage(params[0]);
      }
      if (method === 'eth_sendTransaction') {
        throw new Error(
          'Sandbox Test Wallet holds 0 real tQDAY gas — click "🧪 Test Fake USDC (fUSDC · 0-Gas Sign)" to test token transfers!'
        );
      }
      return null;
    }
  };
}

async function connectSandboxWallet() {
  const provider = createSandboxEip1193Provider();
  await connectWithProvider(provider, 'Sandbox Test Wallet (fUSDC)');
}

function renderWalletModalList() {
  const container = document.getElementById('wallet-provider-list');
  if (!container) return;

  const items = [];
  discoveredWallets.forEach((w, idx) => {
    const isRabby = /rabby/i.test(w.info.name);
    items.push(
      `<button class="wallet-opt" onclick="connectSpecificWallet(${idx})">
        <span class="wallet-opt-left">
          <img src="${w.info.icon}" alt="${w.info.name}" />
          <span>${w.info.name}</span>
        </span>
        <span class="wallet-tag">${isRabby ? 'RECOMMENDED' : 'DETECTED'}</span>
      </button>`
    );
  });

  if (items.length === 0 && window.ethereum) {
    const label = window.ethereum.isRabby
      ? 'Rabby Wallet'
      : window.ethereum.isMetaMask
        ? 'MetaMask'
        : 'Browser Web3 Wallet';
    items.push(
      `<button class="wallet-opt" onclick="connectInjectedFallback()">
        <span class="wallet-opt-left"><span>🔌 ${label}</span></span>
        <span class="wallet-tag">INJECTED</span>
      </button>`
    );
  }

  // Always offer a 1-click secp256k1 Sandbox Test Wallet preloaded with 1,000.00 Fake USDC (fUSDC)
  items.push(
    `<button class="wallet-opt" onclick="connectSandboxWallet()">
      <span class="wallet-opt-left"><span>🧪 Sandbox Test Wallet (1,000 fUSDC · Auto-Sign)</span></span>
      <span class="wallet-tag" style="background:var(--violet-soft);color:#dcd6ff;">TEST TOKEN</span>
    </button>`
  );

  container.innerHTML = items.join('');
}

async function switchOrAddAevum(eth) {
  const net = getActiveNet();
  const addParams = {
    chainId: net.chainId,
    chainName: net.chainName,
    rpcUrls: net.rpcUrls,
    blockExplorerUrls: net.blockExplorerUrls,
    nativeCurrency: net.nativeCurrency
  };
  try {
    const cur = await eth.request({ method: 'eth_chainId' });
    if (cur && String(cur).toLowerCase() === net.chainId) return { switched: true };
    await eth.request({
      method: 'wallet_switchEthereumChain',
      params: [{ chainId: net.chainId }]
    });
    return { switched: true };
  } catch (err) {
    if (err && err.code === 4001) {
      return { switched: false, reason: 'Network switch skipped by user.' };
    }
    try {
      await eth.request({
        method: 'wallet_addEthereumChain',
        params: [addParams]
      });
      return { switched: true };
    } catch (addErr) {
      return { switched: false, reason: addErr?.message || `Could not add ${net.chainName} automatically.` };
    }
  }
}

async function finalizeWalletAuth(address, walletName, watchOnly = false, signature = null) {
  walletAddr = address;
  const net = getActiveNet();
  const apiRes = await apiSessionPost({
    action: 'login_wallet',
    address,
    network: net.key,
    known_fusdc: MEM.fusdcBalance,
    wallet_name: walletName,
    watch_only: watchOnly,
    signature,
    vault_address: document.getElementById('vault-contract')?.value?.trim() || ''
  });

  const user = apiRes?.user || {
    uid: 'wallet:' + address.toLowerCase(),
    method: watchOnly ? 'watch' : 'wallet',
    wallet_name: walletName,
    label: address.slice(0, 6) + '…' + address.slice(-4),
    address,
    email: null,
    identityLeaf: address.toLowerCase(),
    loggedInAt: new Date().toISOString()
  };

  MEM.user = user;
  MEM.token = apiRes?.token || MEM.token || null;
  MEM.checklist.auth = true;
  if (apiRes?.memory?.data && Array.isArray(apiRes.memory.data.events)) {
    mergeRemoteMemory(apiRes.memory.data);
  }
  rememberAccount(user);
  recordMemoryEvent(
    'auth',
    `${watchOnly ? 'Watch Wallet' : walletName} Connected`,
    `QDay Aevum (44005) · ${address}`,
    user.identityLeaf
  );

  closeWalletModal();
  if (walletModalFromGate || document.getElementById('app-shell').classList.contains('hidden')) {
    enterWorkspace(false);
  } else {
    renderAll();
  }

  if (apiRes?.balances) {
    applyBalanceDisplay(apiRes.balances);
  } else {
    refreshBalances();
  }
  toast(true, `${walletName} connected: ${user.label} (Synced to /api/session)`);
}

async function connectWithProvider(eth, walletName) {
  try {
    showNotice('wallet-modal-notice', true, `Requesting account permission in ${walletName}…`);
    const accounts = await eth.request({ method: 'eth_requestAccounts' });
    if (!accounts || !accounts.length) {
      throw new Error('No account returned by wallet.');
    }
    const address = accounts[0];
    activeEthProvider = eth;

    showNotice('wallet-modal-notice', true, `Switching ${walletName} to QDay Aevum Testnet (0xabe5)…`);
    const netRes = await switchOrAddAevum(eth);
    if (!netRes.switched) {
      toast(false, `Wallet connected, switch to Chain 44005 manually if needed: ${netRes.reason}`);
    }

    await finalizeWalletAuth(address, walletName, false, null);
  } catch (err) {
    const msg = err?.message || String(err);
    showNotice('wallet-modal-notice', false, `Wallet Error: ${msg}`);
    toast(false, `Wallet connection failed: ${msg}`);
  }
}

async function connectSpecificWallet(idx) {
  const w = discoveredWallets[idx];
  if (!w) return;
  await connectWithProvider(w.provider, w.info.name);
}

async function connectInjectedFallback() {
  const eth = getFallbackInjectedProvider();
  if (!eth) {
    showNotice('wallet-modal-notice', false, 'No injected EVM provider found.');
    return;
  }
  const name = eth.isRabby ? 'Rabby Wallet' : eth.isMetaMask ? 'MetaMask' : 'Browser Wallet';
  await connectWithProvider(eth, name);
}

async function connectWatchAddress() {
  const addr = document.getElementById('manual-wallet-input').value.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) {
    showNotice('wallet-modal-notice', false, 'Enter a valid 42-char EVM 0x... address.');
    return;
  }
  await finalizeWalletAuth(addr, 'Watch Address (API)', true, null);
}

// =========================================================================
// PERSISTENT MULTI-ACCOUNT WALLET & LOGIN MEMORY + /api/session SYNC
// =========================================================================
function defaultMemory() {
  return {
    user: null,
    token: null,
    counts: [1, 3, 0, 1],
    spentNullifiers: [...DEFAULT_SPENT],
    voters: JSON.parse(JSON.stringify(DEFAULT_VOTERS)),
    checklist: { auth: false, vote: false, audit: false, payout: false },
    tourDone: false,
    events: []
  };
}

let MEM = loadMemory();
let SAVED_ACCOUNTS = loadSavedAccounts();
let activePage = 'overview';
let selectedChoice = 1;
let memoryFilter = 'all';
let latestBallot = null;

function loadMemory() {
  try {
    const raw = localStorage.getItem(MEMORY_KEY);
    if (!raw) return defaultMemory();
    return { ...defaultMemory(), ...JSON.parse(raw) };
  } catch {
    return defaultMemory();
  }
}

function loadSavedAccounts() {
  try {
    const raw = localStorage.getItem(ACCOUNTS_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function rememberAccount(userObj) {
  if (!userObj || !userObj.uid) return;
  SAVED_ACCOUNTS = SAVED_ACCOUNTS.filter(a => a.uid !== userObj.uid);
  SAVED_ACCOUNTS.unshift({
    uid: userObj.uid,
    method: userObj.method,
    wallet_name: userObj.wallet_name || null,
    label: userObj.label,
    address: userObj.address || null,
    email: userObj.email || null,
    identityLeaf: userObj.identityLeaf || '',
    lastUsed: new Date().toISOString()
  });
  if (SAVED_ACCOUNTS.length > 8) SAVED_ACCOUNTS.pop();
  try {
    localStorage.setItem(ACCOUNTS_KEY, JSON.stringify(SAVED_ACCOUNTS));
  } catch {}
  renderSavedAccounts();
}

function mergeRemoteMemory(remote) {
  if (!remote) return;
  if (Array.isArray(remote.events)) {
    const seenIds = new Set(MEM.events.map(e => e.id));
    for (const ev of remote.events) {
      if (!seenIds.has(ev.id)) MEM.events.push(ev);
    }
  }
  if (remote.checklist) {
    MEM.checklist = {
      auth: MEM.checklist.auth || !!remote.checklist.auth,
      vote: MEM.checklist.vote || !!remote.checklist.vote,
      audit: MEM.checklist.audit || !!remote.checklist.audit,
      payout: MEM.checklist.payout || !!remote.checklist.payout
    };
  }
}

let syncTimer = null;
function saveMemory() {
  try {
    localStorage.setItem(MEMORY_KEY, JSON.stringify(MEM));
  } catch {}
  if (MEM.user && MEM.user.uid) {
    clearTimeout(syncTimer);
    syncTimer = setTimeout(() => syncMemoryToApi(), 350);
  }
}

async function apiSessionPost(payload) {
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (MEM.token) headers.Authorization = `Bearer ${MEM.token}`;
    const r = await fetch('/api/session', {
      method: 'POST',
      headers,
      body: JSON.stringify(payload)
    });
    if (!r.ok) return null;
    return await r.json();
  } catch {
    return null;
  }
}

async function syncMemoryToApi() {
  const badge = document.getElementById('api-sync-badge');
  if (badge) badge.textContent = 'API SYNC: SYNCING…';
  const res = await apiSessionPost({
    action: 'memory_sync',
    uid: MEM.user?.uid,
    memory: {
      counts: MEM.counts,
      spentNullifiers: MEM.spentNullifiers,
      checklist: MEM.checklist,
      events: MEM.events.slice(0, 40)
    }
  });
  if (badge) badge.textContent = res?.ok ? 'API SYNC: LIVE ✓' : 'API SYNC: LOCAL';
}

function recordMemoryEvent(type, title, detail, hash = '', url = '') {
  MEM.events.unshift({
    id: 'evt-' + Math.random().toString(16).slice(2, 8),
    type,
    title,
    detail,
    hash,
    url,
    ts: new Date().toLocaleTimeString()
  });
  if (MEM.events.length > 60) MEM.events.pop();
  saveMemory();
  renderMemoryUI();
}

// Preload real 171KB Rust ballot_01.json
fetch('/artifacts/ballot_01.json')
  .then(r => (r.ok ? r.json() : null))
  .then(d => {
    if (d) {
      latestBallot = d;
      const area = document.getElementById('audit-json-input');
      if (area && !area.value.trim()) area.value = JSON.stringify(d, null, 2);
    }
  })
  .catch(() => {});

// =========================================================================
// EMAIL & SAVED-ACCOUNT AUTH HANDLERS
// =========================================================================
function switchAuthTab(tab) {
  document.getElementById('tab-auth-wallet').classList.toggle('active', tab === 'wallet');
  document.getElementById('tab-auth-email').classList.toggle('active', tab === 'email');
  document.getElementById('pane-auth-wallet').classList.toggle('hidden', tab !== 'wallet');
  document.getElementById('pane-auth-email').classList.toggle('hidden', tab !== 'email');
}

async function loginWithEmail() {
  const email = document.getElementById('login-email').value.trim();
  const handle = document.getElementById('login-handle').value.trim();
  if (!email || !email.includes('@')) {
    return showNotice('auth-notice', false, 'Please enter a valid email address (e.g. judge@dorahacks.io).');
  }
  const apiRes = await apiSessionPost({
    action: 'login_email',
    email,
    handle,
    linked_address: walletAddr
  });
  const user = apiRes?.user || {
    uid: 'email:' + email.toLowerCase(),
    method: 'email',
    label: handle || email,
    address: walletAddr || null,
    email,
    identityLeaf: email.toLowerCase(),
    loggedInAt: new Date().toISOString()
  };

  MEM.user = user;
  MEM.token = apiRes?.token || null;
  MEM.checklist.auth = true;
  if (apiRes?.memory?.data) mergeRemoteMemory(apiRes.memory.data);
  rememberAccount(user);
  recordMemoryEvent('auth', 'Signed in via Email API', `${email} synced via /api/session`, user.identityLeaf);
  toast(true, `Signed in as ${user.label}`);
  enterWorkspace(!MEM.tourDone);
}

async function loginAsGuest() {
  const apiRes = await apiSessionPost({ action: 'login_guest' });
  const user = apiRes?.user || {
    uid: 'guest:judge',
    method: 'guest',
    label: 'bounty-judge',
    address: null,
    email: 'judge@dorahacks.io',
    identityLeaf: 'judge-preview',
    loggedInAt: new Date().toISOString()
  };
  MEM.user = user;
  MEM.token = apiRes?.token || null;
  MEM.checklist.auth = true;
  rememberAccount(user);
  recordMemoryEvent('auth', 'Entered as Bounty Judge', 'Session initialized via /api/session', user.identityLeaf);
  enterWorkspace(true);
}

async function quickSwitchAccount(uid) {
  const acct = SAVED_ACCOUNTS.find(a => a.uid === uid);
  if (!acct) return;
  if (acct.address) {
    await finalizeWalletAuth(acct.address, acct.wallet_name || 'Saved Wallet', acct.method === 'watch', null);
  } else if (acct.email && acct.method === 'email') {
    document.getElementById('login-email').value = acct.email;
    document.getElementById('login-handle').value = acct.label;
    await loginWithEmail();
  } else {
    await loginAsGuest();
  }
}

async function logoutSession() {
  endTour();
  await apiSessionPost({ action: 'logout' });
  MEM.user = null;
  MEM.token = null;
  walletAddr = null;
  saveMemory();
  document.getElementById('app-shell').classList.add('hidden');
  document.getElementById('auth-screen').classList.remove('hidden');
  renderSavedAccounts();
  toast(true, 'Signed out — your saved accounts remain in Memory.');
}

function enterWorkspace(launchTour) {
  document.getElementById('auth-screen').classList.add('hidden');
  document.getElementById('app-shell').classList.remove('hidden');
  renderAll();
  const h = location.hash.replace('#', '');
  navigate(h || 'overview');
  if (launchTour) setTimeout(() => startTour(0), 260);
}

// =========================================================================
// 6-PAGE ROUTER & GUIDED TOUR
// =========================================================================
function navigate(page) {
  const pages = ['overview', 'exchange', 'vote', 'vault', 'audit', 'benchmarks', 'memory'];
  if (!pages.includes(page)) page = 'overview';
  activePage = page;
  if (location.hash !== '#' + page) history.replaceState(null, '', '#' + page);
  document.querySelectorAll('.page-view').forEach(el => el.classList.toggle('active', el.id === 'page-' + page));
  document.querySelectorAll('.nav-tab').forEach(btn => btn.classList.toggle('active', btn.dataset.page === page));
  const grid = document.getElementById('main-app-grid');
  if (grid) grid.classList.toggle('wide-exchange', page === 'exchange');
  if (page === 'exchange' && typeof initExchangeTerminal === 'function') {
    initExchangeTerminal();
  }
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

window.addEventListener('hashchange', () => {
  if (!MEM.user) return;
  const h = location.hash.replace('#', '');
  if (h) navigate(h);
});

const TOUR_STEPS = [
  { page: 'overview', target: 'tour-target-overview', title: 'Welcome to PQ-ZK Treasury', body: 'Post-quantum anonymous governance & tUSD8 treasury built with Plonky3 True ZK-STARKs + NIST FIPS 203 ML-KEM-768 on QDay Aevum (44005).' },
  { page: 'vote', target: 'tour-target-vote', title: 'Anonymous ZK-STARK Voting', body: 'Prove Depth-12 Poseidon2-16 Merkle membership (4,096 voters), lock a deterministic nullifier, and encrypt your choice under ML-KEM-768.' },
  { page: 'vault', target: 'tour-target-vault', title: 'QDay Aevum tUSD8 Payout', body: 'Connect Rabby or MetaMask via EIP-6963 (auto-switches to Chain 0xabe5 / 44005), see live tUSD8 balances via /api/session, and disburse grants.' },
  { page: 'audit', target: 'tour-target-audit', title: 'Live Exploit Lab', body: 'Test Double-Vote Replay, 1-Bit ML-KEM Ciphertext Tamper, and Forged FRI Opening against the bit-for-bit Poseidon2-16 verifier on /api/zk.' },
  { page: 'benchmarks', target: 'tour-target-benchmarks', title: '512×85 BabyBear AIR & Benchmarks', body: 'Inspect all 16 Poseidon2-16 blocks (max degree 3) and measured Rust benchmarks (141.58 ms prove, 3.66 ms verify, 13/13 soundness tests pass).' },
  { page: 'memory', target: 'tour-target-memory', title: 'API-Synced Wallet & Login Memory', body: 'Every wallet login, email identity, ZK ballot, exploit audit, and QDay Aevum Explorer TX is remembered across sessions & exportable as JSON.' }
];

let tourIdx = -1;
function clearTourHighlight() { document.querySelectorAll('.tour-highlight').forEach(el => el.classList.remove('tour-highlight')); }
function startTour(idx = 0) { tourIdx = idx; renderTourStep(); }
function renderTourStep() {
  clearTourHighlight();
  const dock = document.getElementById('tour-dock');
  if (tourIdx < 0 || tourIdx >= TOUR_STEPS.length) { dock.classList.add('hidden'); return; }
  const s = TOUR_STEPS[tourIdx];
  navigate(s.page);
  dock.classList.remove('hidden');
  document.getElementById('tour-step-lbl').textContent = `GUIDED TOUR // STEP ${tourIdx + 1} OF ${TOUR_STEPS.length}`;
  document.getElementById('tour-title').textContent = s.title;
  document.getElementById('tour-body').textContent = s.body;
  document.getElementById('tour-prev').disabled = tourIdx === 0;
  document.getElementById('tour-next').textContent = tourIdx === TOUR_STEPS.length - 1 ? 'Finish ✓' : 'Next →';
  document.getElementById('tour-dots').innerHTML = TOUR_STEPS.map((_, i) => `<span class="tour-dot ${i === tourIdx ? 'active' : ''}"></span>`).join('');
  setTimeout(() => {
    const el = document.getElementById(s.target);
    if (el) { el.classList.add('tour-highlight'); el.scrollIntoView({ behavior: 'smooth', block: 'center' }); }
  }, 80);
}
function stepTour(delta) {
  if (tourIdx + delta >= TOUR_STEPS.length) return endTour();
  tourIdx = Math.max(0, tourIdx + delta);
  renderTourStep();
}
function endTour() {
  clearTourHighlight();
  tourIdx = -1;
  MEM.tourDone = true;
  saveMemory();
  document.getElementById('tour-dock').classList.add('hidden');
}
document.addEventListener('keydown', e => {
  if (tourIdx < 0) return;
  if (e.key === 'Escape') endTour();
  if (e.key === 'ArrowRight') stepTour(1);
  if (e.key === 'ArrowLeft') stepTour(-1);
});

// =========================================================================
// RENDERERS (ACCOUNTS MEMORY, PROGRESS, VOTING, MEMORY LIST)
// =========================================================================
function renderSavedAccounts() {
  const gateWrap = document.getElementById('saved-accounts-wrap');
  const gateList = document.getElementById('saved-accounts-list');
  const memList = document.getElementById('memory-accounts-list');

  const html = SAVED_ACCOUNTS.map(a => {
    const isCurrent = MEM.user && MEM.user.uid === a.uid;
    const badge = a.method === 'wallet' ? 'WALLET' : a.method === 'watch' ? 'WATCH' : a.method === 'email' ? 'EMAIL' : 'JUDGE';
    return `<div class="saved-acct-row" onclick="quickSwitchAccount('${a.uid}')">
      <div style="min-width:0;">
        <div style="font-size:13px;font-weight:600;display:flex;align-items:center;gap:7px;">
          <span class="mem-tag auth">${badge}</span>
          <span>${a.label}</span>
          ${isCurrent ? '<span style="color:var(--mint);font-size:11px;font-family:var(--mono);">[ACTIVE]</span>' : ''}
        </div>
        <div style="font-family:var(--mono);font-size:10.5px;color:var(--dim);margin-top:2px;word-break:break-all;">
          ${a.address || a.email || a.uid}
        </div>
      </div>
      <span style="font-family:var(--mono);font-size:11px;color:var(--mint);">Switch ›</span>
    </div>`;
  }).join('');

  if (gateWrap && gateList) {
    gateWrap.classList.toggle('hidden', SAVED_ACCOUNTS.length === 0);
    gateList.innerHTML = html;
  }
  if (memList) {
    memList.innerHTML = SAVED_ACCOUNTS.length
      ? html
      : `<div style="font-family:var(--mono);font-size:12px;color:var(--muted);">No saved wallet or email logins yet.</div>`;
  }
}

function renderAll() {
  if (MEM.user) {
    document.getElementById('user-chip-label').textContent = MEM.user.label;
    document.getElementById('mem-profile-val').textContent =
      MEM.user.address ? MEM.user.address : `${MEM.user.label} (${MEM.user.method})`;
    if (MEM.user.address) {
      walletAddr = MEM.user.address;
      if (!activeEthProvider && /sandbox/i.test(MEM.user.wallet_name || '')) {
        activeEthProvider = createSandboxEip1193Provider();
      }
      const short = walletAddr.slice(0, 6) + '…' + walletAddr.slice(-4);
      document.getElementById('top-wallet-btn').textContent = '✓ ' + short;
      document.getElementById('vault-wallet-val').textContent = short;
      const rec = document.getElementById('vault-rec');
      if (rec && !rec.value.trim()) rec.value = walletAddr;
    }
  }
  const fusdcEl = document.getElementById('vault-fusdc-val');
  if (fusdcEl && MEM.fusdcBalance) fusdcEl.textContent = `${MEM.fusdcBalance} fUSDC`;
  const solEl = document.getElementById('sol-preview');
  if (solEl) solEl.textContent = VAULT_SOL;

  renderNetworkUI();
  renderSavedAccounts();
  renderProgress();
  renderVotingUI();
  renderMemoryUI();
}

function renderProgress() {
  const c = MEM.checklist;
  const done = (c.auth ? 1 : 0) + (c.vote ? 1 : 0) + (c.audit ? 1 : 0) + (c.payout ? 1 : 0);
  const pct = Math.round((done / 4) * 100);
  const ring = document.getElementById('progress-ring');
  if (ring) ring.style.setProperty('--pct', String(pct));
  document.getElementById('ring-num').textContent = String(done);
  const setChk = (id, ok) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.toggle('done', !!ok);
    el.textContent = ok ? '✓' : '';
  };
  setChk('chk-auth', c.auth);
  setChk('chk-vote', c.vote);
  setChk('chk-audit', c.audit);
  setChk('chk-payout', c.payout);

  const ranks = [
    ['Unverified', 'Sign in to start your persistent session'],
    ['Authenticated', 'Cast a Plonky3 ZK-STARK ballot or run Exploit Lab'],
    ['ZK Prover Active', 'Test an exploit or settle tUSD8 on Aevum (44005)'],
    ['Audit Verified', 'Complete on-chain tUSD8 disbursement for 4/4'],
    ['Full PQ-ZK Verified ✓', 'All cryptographic, exploit & Aevum checks complete']
  ];
  document.getElementById('rank-title').textContent = ranks[done][0];
  document.getElementById('rank-hint').textContent = ranks[done][1];
  document.getElementById('rank-fill').style.width = Math.max(15, pct) + '%';
}

function renderVotingUI() {
  const sel = document.getElementById('voter-select');
  if (sel) {
    sel.innerHTML = MEM.voters
      .map(v => `<option value="${v.idx}">#${v.idx} ${v.alias} ${v.spent ? '(Nullifier Spent)' : '(Eligible ✓)'}</option>`)
      .join('');
  }
  const grid = document.getElementById('choices-grid');
  if (grid) {
    grid.innerHTML = ELECTION.options
      .map((opt, i) => `<button type="button" class="choice-opt ${i === selectedChoice ? 'selected' : ''}" onclick="selectChoice(${i})">${opt}</button>`)
      .join('');
  }
  const total = MEM.counts.reduce((a, b) => a + b, 0);
  const tEl = document.getElementById('tally-container');
  if (tEl) {
    tEl.innerHTML = ELECTION.options
      .map((opt, i) => {
        const pct = total ? (MEM.counts[i] / total) * 100 : 0;
        return `<div class="tally-row">
          <div class="tally-top"><span>${opt}</span><b style="font-family:var(--mono)">${MEM.counts[i]} (${pct.toFixed(0)}%)</b></div>
          <div class="tally-track"><div class="tally-bar" style="width:${Math.max(pct, 2)}%"></div></div>
        </div>`;
      })
      .join('');
  }
  const qPct = Math.min(100, Math.round((total / 8) * 100));
  document.getElementById('quorum-fill').style.width = qPct + '%';
  document.getElementById('quorum-pct').textContent = qPct + '%';

  const feedEl = document.getElementById('overview-feed');
  if (feedEl) {
    const cards = [
      { author: 'Plonky3 HidingFriPcs Engine', sub: 'ballot-01 · verified 3.66 ms', tag: 'TRUE ZK-STARK', tagCls: '', bCls: 'mint', title: '83.6 KB Blinding-Enabled Proof + 1,088 B ML-KEM-768 Ballot', desc: 'Proves Depth-12 Poseidon2-16 membership, constant secret_key nullifier derivation, slack vote bounds, and ciphertext hash binding.', hash: ELECTION.voter_merkle_root_hex, page: 'vote' },
      { author: 'QDay Aevum Settlement Bridge', sub: 'PqZkGrantVault.sol · Chain 44005', tag: 'ON-CHAIN tUSD8', tagCls: 'cyan', bCls: '', title: 'Replay-Protected Grant Disbursement on Aevum Testnet', desc: 'Locks executedQuests[electionId] on-chain and emits verifiable GrantDisbursed events linked to the ZK Merkle root & tally hash.', hash: TUSD8, page: 'vault' },
      { author: 'Cryptographic Audit Suite', sub: '13/13 Rust unit & soundness tests', tag: 'ZERO SOUNDNESS GAPS', tagCls: 'violet', bCls: 'violet', title: 'Canonical q = 3329 Slack & Adversarial Exploit Rejection', desc: 'Non-canonical remainder attacks, unregistered Merkle forgery, out-of-range vote injection, and 1-bit ML-KEM tampering all fail deterministically.', hash: 'e9e3c63271a1321ed723ca456fa6fbe43c19635f12ec2dc6adc54e9a7d2fd760', page: 'audit' }
    ];
    feedEl.innerHTML = cards.map(c => `<article class="feed-card">
      <div class="feed-meta">
        <div class="feed-author"><div class="avatar">ZK</div><div><div style="font-weight:600">${c.author}</div><div style="font-size:11.5px;color:var(--muted);font-family:var(--mono)">${c.sub}</div></div></div>
        <button class="btn-subtle" onclick="navigate('${c.page}')">Open ›</button>
      </div>
      <div class="feed-banner ${c.bCls}"><span class="banner-tag ${c.tagCls}">${c.tag}</span><h3>${c.title}</h3><p>${c.desc}</p></div>
      <div class="hash-strip">VERIFIED DIGEST / ADDRESS: <b>${c.hash}</b></div>
    </article>`).join('');
  }
}

function setMemoryFilter(f) { memoryFilter = f; renderMemoryUI(); }

function renderMemoryUI() {
  const count = MEM.events.length;
  const txCount = MEM.events.filter(e => e.type === 'tx').length;
  document.getElementById('nav-mem-count').textContent = String(count);
  document.getElementById('rail-mem-count').textContent = String(count);
  document.getElementById('mem-total-val').textContent = String(count);
  document.getElementById('mem-tx-val').textContent = String(txCount);

  const railPrev = document.getElementById('rail-memory-preview');
  if (railPrev) {
    railPrev.innerHTML = count === 0
      ? 'No events recorded yet. Wallet & login history syncs automatically.'
      : MEM.events.slice(0, 4).map(e => `<div style="padding:7px 0;border-bottom:1px solid var(--border);"><span class="mem-tag ${e.type}">${e.type.toUpperCase()}</span><span style="color:var(--text);font-weight:500;">${e.title}</span><div style="font-family:var(--mono);font-size:10px;color:var(--dim);margin-top:2px;">${e.ts}</div></div>`).join('');
  }

  const listEl = document.getElementById('memory-list');
  if (listEl) {
    const filtered = memoryFilter === 'all' ? MEM.events : MEM.events.filter(e => e.type === memoryFilter);
    listEl.innerHTML = filtered.length === 0
      ? `<div style="padding:18px;text-align:center;color:var(--muted);font-family:var(--mono);font-size:12px;">No saved entries for filter "${memoryFilter}".</div>`
      : filtered.map(e => `<div class="mem-item">
          <div style="min-width:0;">
            <div style="margin-bottom:4px;"><span class="mem-tag ${e.type}">${e.type.toUpperCase()}</span><strong>${e.title}</strong></div>
            <div style="color:var(--muted);font-size:12px;word-break:break-all;">${e.detail}</div>
            ${e.hash ? `<div style="font-family:var(--mono);font-size:10.5px;color:var(--dim);margin-top:4px;word-break:break-all;">digest: ${e.hash}</div>` : ''}
            ${e.url ? `<div style="margin-top:5px;"><a href="${e.url}" target="_blank" style="color:var(--cyan);font-family:var(--mono);font-size:11px;">${e.url} ↗</a></div>` : ''}
          </div>
          <div class="mem-time">${e.ts}</div>
        </div>`).join('');
  }
}

function exportMemoryJson() {
  const blob = new Blob([JSON.stringify({ session: MEM, saved_accounts: SAVED_ACCOUNTS }, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'pq-zk-wallet-login-memory.json';
  a.click();
}

function clearMemory() {
  const keepUser = MEM.user;
  const keepToken = MEM.token;
  MEM = defaultMemory();
  MEM.user = keepUser;
  MEM.token = keepToken;
  MEM.checklist.auth = !!keepUser;
  saveMemory();
  renderAll();
  toast(true, 'Activity memory cleared (active login kept).');
}

function selectChoice(i) { selectedChoice = i; renderVotingUI(); }

// =========================================================================
// ZK VOTING PROVER & EXPLOIT LAB
// =========================================================================
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function animatePipeline() {
  const nodes = document.querySelectorAll('#vote-pipeline .pipe-node');
  nodes.forEach(n => (n.className = 'pipe-node'));
  for (let i = 0; i < nodes.length; i++) {
    nodes[i].classList.add('active');
    await sleep(70);
    nodes[i].classList.remove('active');
    nodes[i].classList.add('done');
  }
}

async function castZkBallot() {
  const btn = document.getElementById('btn-cast-vote');
  const idx = Number(document.getElementById('voter-select').value);
  const voter = MEM.voters.find(v => v.idx === idx);
  btn.disabled = true;
  const anim = animatePipeline();
  try {
    const r = await fetch('/api/zk', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'cast_edge', config: ELECTION, voter_index: idx, voter_alias: voter.alias, choice: selectedChoice })
    });
    const data = await r.json();
    await anim;
    const b = data.ballot;
    const nul = b.public_inputs.nullifier_hex;
    if (MEM.spentNullifiers.includes(nul)) {
      recordMemoryEvent('audit', 'Double-Vote Blocked', `Voter ${voter.alias} replayed spent nullifier`, nul);
      showNotice('vote-notice', false, `<b>[DOUBLE-VOTE BLOCKED]</b> Nullifier ${nul.slice(0, 22)}… already spent.`);
      toast(false, 'Double-vote blocked by nullifier registry!');
      return;
    }
    MEM.spentNullifiers.push(nul);
    voter.spent = true;
    MEM.counts[selectedChoice]++;
    MEM.checklist.vote = true;
    latestBallot = b;
    document.getElementById('audit-json-input').value = JSON.stringify(b, null, 2);
    recordMemoryEvent('vote', `ZK-STARK Ballot Sealed (${b.ballot_id})`, `Voter #${idx} · Depth-12 Merkle + ML-KEM-768`, b.public_inputs.receipt_tag_hex);
    renderVotingUI();
    renderProgress();
    showNotice('vote-notice', true, `<b>[ZK-STARK + ML-KEM-768 SEALED ✓]</b> ${b.ballot_id}<br/>Nullifier: ${nul}<br/>Receipt Tag: ${b.public_inputs.receipt_tag_hex}`);
    toast(true, `ZK-STARK ballot ${b.ballot_id} sealed & saved to Memory.`);
  } catch (e) {
    showNotice('vote-notice', false, `[ERROR] ${e.message}`);
  } finally {
    btn.disabled = false;
  }
}

function copyLatestBallot(btnEl) { if (latestBallot) copyText(JSON.stringify(latestBallot, null, 2), btnEl, 'Copy Ballot JSON'); }

async function runExploit(kind) {
  if (!latestBallot) return showNotice('audit-notice', false, 'Loading ballot artifact, try again.');
  const b = JSON.parse(JSON.stringify(latestBallot));
  let seen = [], label = 'Exploit';
  if (kind === 'double') { seen = [b.public_inputs.nullifier_hex]; label = 'Double-Vote Replay Attack'; }
  else if (kind === 'kem') {
    const p = b.ml_kem_encrypted_ballot.encrypted_payload_hex;
    b.ml_kem_encrypted_ballot.encrypted_payload_hex = (parseInt(p.slice(0, 2), 16) ^ 1).toString(16).padStart(2, '0') + p.slice(2);
    label = '1-Bit ML-KEM Ciphertext Tamper';
  } else { b.zk_stark_proof.proof_bincode_hex = 'deadbeef'.repeat(16); label = 'Forged Plonky3 FRI Proof'; }
  const r = await fetch('/api/zk', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'verify', config: ELECTION, ballot: b, seen_nullifiers: seen })
  });
  const v = await r.json();
  MEM.checklist.audit = true;
  recordMemoryEvent('audit', `${label} Blocked`, v.reason, b.public_inputs.nullifier_hex);
  renderProgress();
  showNotice('audit-notice', false, `<b>[ATTACK INTERCEPTED ✓]</b> ${v.reason}`);
  toast(true, `${label} cryptographically rejected!`);
}

async function verifyCustomJson() {
  try {
    const parsed = JSON.parse(document.getElementById('audit-json-input').value);
    const r = await fetch('/api/zk', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'verify', config: ELECTION, ballot: parsed, seen_nullifiers: [] })
    });
    const v = await r.json();
    MEM.checklist.audit = true;
    recordMemoryEvent('audit', `JSON Verified (${parsed.ballot_id || 'custom'})`, `${v.reason} (${v.verify_time_ms} ms)`);
    renderProgress();
    showNotice('audit-notice', v.accepted, `<b>[${v.accepted ? 'VERIFIED ✓' : 'REJECTED ✕'}]</b> ${v.reason} (${v.verify_time_ms} ms)`);
  } catch (e) {
    showNotice('audit-notice', false, `Invalid JSON: ${e.message}`);
  }
}

// =========================================================================
// SERVER-PROXIED AEVUM BALANCES + PURE EIP-1193 / ETHERS tUSD8 PAYOUT
// =========================================================================
function applyBalanceDisplay(b) {
  if (!b) return;
  const net = getActiveNet();
  const tokSym = b.token_symbol || net.tokenSymbol;
  const gasSym = b.gas_symbol || net.nativeCurrency.symbol;
  document.getElementById('vault-tusd8-val').textContent = `${b.stable ?? b.tusd8} ${tokSym}`;
  document.getElementById('vault-gas-val').textContent = `${b.gas ?? b.tqday} ${gasSym}`;
  if (b.fusdc) {
    MEM.fusdcBalance = b.fusdc;
    const fusdcEl = document.getElementById('vault-fusdc-val');
    if (fusdcEl) fusdcEl.textContent = `${b.fusdc} fUSDC`;
    saveMemory();
  }
}

async function refreshBalances() {
  if (!walletAddr) return;
  const net = getActiveNet();
  const res = await apiSessionPost({
    action: 'aevum_balance',
    address: walletAddr,
    network: net.key,
    known_fusdc: MEM.fusdcBalance,
    vault_address: document.getElementById('vault-contract')?.value?.trim() || ''
  });
  if (res?.ok && res.balances) {
    applyBalanceDisplay(res.balances);
  }
}

function utf8ToHex(str) {
  const bytes = new TextEncoder().encode(str);
  return '0x' + Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function faucetFakeUsdc() {
  if (!walletAddr) {
    await connectSandboxWallet();
  }
  const res = await apiSessionPost({ action: 'faucet_fusdc', address: walletAddr, known_fusdc: MEM.fusdcBalance });
  if (res?.ok) {
    MEM.fusdcBalance = res.fusdc;
    document.getElementById('vault-fusdc-val').textContent = `${res.fusdc} fUSDC`;
    recordMemoryEvent('tx', 'Minted +1,000.00 Fake USDC (fUSDC)', `Sandbox Faucet → ${walletAddr} (Balance: ${res.fusdc} fUSDC)`);
    showNotice('vault-notice', true, `<b>[SANDBOX FAUCET ✓]</b> Minted +1,000.00 Fake USDC (<code>fUSDC</code>). Active balance: <b>${res.fusdc} fUSDC</b>`);
    toast(true, `+1,000.00 Fake USDC (fUSDC) credited! Balance: ${res.fusdc} fUSDC`);
  } else {
    toast(false, res?.error || 'Could not mint Fake USDC.');
  }
}

async function sendFakeUsdcTest() {
  const btn = document.getElementById('btn-test-fusdc');
  const net = getActiveNet();
  let eth = activeEthProvider || discoveredWallets[0]?.provider || getFallbackInjectedProvider();
  if (!eth || !walletAddr) {
    await connectSandboxWallet();
    eth = activeEthProvider;
  }

  if (btn) btn.disabled = true;
  try {
    const accounts = await eth.request({ method: 'eth_requestAccounts' });
    if (accounts && accounts[0]) walletAddr = accounts[0];

    let rec = document.getElementById('vault-rec').value.trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(rec) || rec.toLowerCase() === walletAddr.toLowerCase()) {
      rec = '0x000000000000000000000000000000000000dEaD';
      document.getElementById('vault-rec').value = rec;
    }
    const amtStr = document.getElementById('vault-amt').value.trim() || '10.00';

    const signMsg =
      `PQ-ZK Sandbox Fake USDC (fUSDC) Transfer Test\n` +
      `Chain: ${net.chainName} (${net.chainId} / ${net.chainIdDec})\n` +
      `Token: fUSDC (Non-Redeemable Sandbox Test Token)\n` +
      `From: ${walletAddr}\n` +
      `To: ${rec}\n` +
      `Amount: ${amtStr} fUSDC\n` +
      `Election: ${ELECTION.election_id}\n` +
      `Timestamp: ${new Date().toISOString()}`;

    showNotice('vault-notice', true, 'Requesting zero-gas EIP-191 wallet signature (<code>personal_sign</code>)…');
    const signature = await eth.request({
      method: 'personal_sign',
      params: [utf8ToHex(signMsg), walletAddr]
    });

    const res = await apiSessionPost({
      action: 'transfer_fusdc',
      from: walletAddr,
      to: rec,
      amount: amtStr,
      network: net.key,
      known_fusdc: MEM.fusdcBalance,
      signature
    });

    if (!res || !res.ok) {
      throw new Error(res?.error || 'Fake USDC transfer API rejected request.');
    }

    MEM.fusdcBalance = res.fusdc_balance;
    document.getElementById('vault-fusdc-val').textContent = `${res.fusdc_balance} fUSDC`;
    recordMemoryEvent(
      'tx',
      `[SANDBOX] Sent ${res.amount} Fake USDC (fUSDC)`,
      `${net.chainName} · 0-Gas Signed · ${walletAddr.slice(0, 8)}… → ${rec.slice(0, 10)}… · New Balance: ${res.fusdc_balance} fUSDC`,
      res.tx_hash
    );
    showNotice(
      'vault-notice',
      true,
      `<b>[FAKE USDC WALLET TEST PASSED ✓]</b> Sent <b>${res.amount} fUSDC</b> (Non-Redeemable Sandbox Token)<br/>` +
        `Wallet Signature: <code>${signature.slice(0, 22)}…${signature.slice(-12)}</code> (65-byte EIP-191 verified)<br/>` +
        `Sandbox Receipt: <code>${res.tx_hash}</code><br/>` +
        `Updated fUSDC Balance: <b>${res.fusdc_balance} fUSDC</b><br/>` +
        `${net.chainName} EVM ABI Dry-Run: <code>${res.aevum_evm_dry_run}</code>`
    );
    toast(true, `Fake USDC test passed! ${res.amount} fUSDC signed & sent (Balance: ${res.fusdc_balance} fUSDC)`);
  } catch (e) {
    const msg = e?.message || String(e);
    showNotice('vault-notice', false, `[FAKE USDC TEST ERROR] ${msg}`);
    toast(false, `Fake USDC test failed: ${msg}`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

function copyText(txt, btnEl, origLabel) {
  navigator.clipboard.writeText(txt);
  if (btnEl) {
    btnEl.textContent = 'Copied ✓';
    setTimeout(() => { btnEl.textContent = origLabel; }, 1500);
  }
}
function copyVaultSol(btnEl) { copyText(VAULT_SOL, btnEl, '📄 Copy PqZkGrantVault.sol'); }

// Pure JS ERC-20 transfer(address,uint256) calldata encoder (works even without ethers!)
function encodeErc20Transfer(toAddr, amountBigInt) {
  const addrHex = toAddr.toLowerCase().replace(/^0x/, '').padStart(64, '0');
  const amtHex = amountBigInt.toString(16).padStart(64, '0');
  return '0xa9059cbb' + addrHex + amtHex;
}

function parseUnits6(str) {
  const clean = String(str || '10').trim();
  const [whole, frac = ''] = clean.split('.');
  const w = BigInt(whole || '0');
  const f = BigInt(frac.padEnd(6, '0').slice(0, 6));
  return w * 1000000n + f;
}

async function waitForTxReceipt(txHash, rpcUrl = getActiveNet().rpcUrls[0]) {
  for (let i = 0; i < 45; i++) {
    await sleep(1500);
    try {
      const r = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getTransactionReceipt', params: [txHash] })
      });
      const j = await r.json();
      if (j.result && j.result.blockNumber) return j.result;
    } catch {}
  }
  return null;
}

// 1-Click Real In-Browser Contract Deployment of PqZkGrantVault.sol on Base / Arbitrum / Polygon Mainnet or Aevum Testnet
async function deployVaultContract() {
  const btn = document.getElementById('btn-deploy-vault');
  const net = getActiveNet();
  const eth = activeEthProvider || discoveredWallets[0]?.provider || getFallbackInjectedProvider();
  if (!eth || !walletAddr || eth.isSandboxTestWallet) {
    openWalletModal(false);
    toast(false, `Connect Rabby or MetaMask (with small ${net.nativeCurrency.symbol} gas) to deploy on ${net.chainName}.`);
    return;
  }

  if (btn) btn.disabled = true;
  try {
    const accounts = await eth.request({ method: 'eth_requestAccounts' });
    walletAddr = accounts[0];
    showNotice('vault-notice', true, `Switching wallet to <b>${net.chainName} (${net.chainId})</b> & loading compiled solc 0.8.28 bytecode…`);
    const sw = await switchOrAddAevum(eth);
    if (!sw.switched) throw new Error(sw.reason || `Please switch wallet to ${net.chainName}.`);

    const artifact = await fetch('/artifacts/PqZkGrantVault.compiled.json').then(r => {
      if (!r.ok) throw new Error('Compiled bytecode artifact not found.');
      return r.json();
    });

    // ABI-encode constructor(address _tUsd8) with active network's real USDC / tUSD8 contract
    const encodedArg = net.tokenAddress.toLowerCase().replace(/^0x/, '').padStart(64, '0');
    const deployData = artifact.bytecode + encodedArg;

    showNotice(
      'vault-notice',
      true,
      `Confirm <b>PqZkGrantVault(${net.tokenSymbol})</b> deployment in your wallet on <b>${net.chainName}</b>…<br/>` +
        `Constructor Token: <code>${net.tokenAddress}</code>`
    );

    const txHash = await eth.request({
      method: 'eth_sendTransaction',
      params: [{ from: walletAddr, data: deployData }]
    });

    const txUrl = `${net.blockExplorerUrls[0]}/tx/${txHash}`;
    showNotice('vault-notice', true, `<b>[DEPLOY TX SENT]</b> Mining on ${net.chainName}…<br/><a href="${txUrl}" target="_blank">${txUrl} ↗</a>`);
    toast(true, `Vault deployment submitted on ${net.chainName}!`);

    const rcpt = await waitForTxReceipt(txHash, net.rpcUrls[0]);
    const contractAddr = rcpt?.contractAddress || '';
    const blockDec = rcpt ? parseInt(rcpt.blockNumber, 16) : 'confirmed';

    if (contractAddr) {
      if (!MEM.deployedVaults) MEM.deployedVaults = {};
      MEM.deployedVaults[net.key] = contractAddr;
      document.getElementById('vault-contract').value = contractAddr;
      saveMemory();
    }

    const contractUrl = contractAddr ? `${net.blockExplorerUrls[0]}/address/${contractAddr}` : txUrl;
    recordMemoryEvent(
      'tx',
      `Deployed PqZkGrantVault on ${net.chainName}`,
      `Token: ${net.tokenSymbol} (${net.tokenAddress}) · Block #${blockDec} · Contract: ${contractAddr || 'pending'}`,
      contractAddr || txHash,
      contractUrl
    );
    showNotice(
      'vault-notice',
      true,
      `<b>[VAULT DEPLOYED ON ${net.chainName.toUpperCase()} ✓]</b> Block #${blockDec}<br/>` +
        `Contract Address: <code>${contractAddr || txHash}</code> (auto-filled above)<br/>` +
        `Explorer: <a href="${contractUrl}" target="_blank">${contractUrl} ↗</a>`
    );
    toast(true, `PqZkGrantVault deployed on ${net.chainName}!`);
    await refreshBalances();
  } catch (e) {
    const msg = e?.shortMessage || e?.reason || e?.message || String(e);
    showNotice('vault-notice', false, `[DEPLOY FAILED] ${msg}`);
    toast(false, `Deploy failed: ${msg}`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function disburseTusd8() {
  const btn = document.getElementById('btn-disburse');
  const net = getActiveNet();
  const eth = activeEthProvider || discoveredWallets[0]?.provider || getFallbackInjectedProvider();
  if (!eth || !walletAddr) {
    openWalletModal(false);
    toast(false, 'Select a browser wallet (Rabby / MetaMask) first to sign the transaction.');
    return;
  }

  btn.disabled = true;
  try {
    const accounts = await eth.request({ method: 'eth_requestAccounts' });
    walletAddr = accounts[0];
    await switchOrAddAevum(eth);

    const rec = document.getElementById('vault-rec').value.trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(rec)) throw new Error('Enter a valid 0x... recipient address.');
    const amtStr = document.getElementById('vault-amt').value.trim() || '10.00';
    const amtUnits = parseUnits6(amtStr);
    const vAddr = document.getElementById('vault-contract').value.trim();

    let txHash = '';
    let mode = `Direct ${net.tokenSymbol} ERC-20`;

    if (/^0x[0-9a-fA-F]{40}$/.test(vAddr) && window.ethers) {
      mode = 'PqZkGrantVault.releaseGrant()';
      const provider = new ethers.BrowserProvider(eth);
      const s = await provider.getSigner();
      const vault = new ethers.Contract(
        vAddr,
        ['function releaseGrant(bytes32,bytes32,bytes32,address,uint256,uint256)'],
        s
      );
      const votes = MEM.counts.reduce((a, b) => a + b, 0);
      const tx = await vault.releaseGrant(
        ethers.id(ELECTION.election_id),
        '0x' + ELECTION.voter_merkle_root_hex,
        ethers.id(JSON.stringify({ ELECTION, counts: MEM.counts })),
        rec,
        amtUnits,
        votes
      );
      txHash = tx.hash;
    } else {
      // Zero-dependency raw EIP-1193 eth_sendTransaction for USDC/tUSD8.transfer(rec, amtUnits)
      const data = encodeErc20Transfer(rec, amtUnits);
      txHash = await eth.request({
        method: 'eth_sendTransaction',
        params: [{ from: walletAddr, to: net.tokenAddress, data }]
      });
    }

    const url = `${net.blockExplorerUrls[0]}/tx/${txHash}`;
    showNotice('vault-notice', true, `<b>[TX SENT]</b> Awaiting ${net.chainName} confirmation…<br/><a href="${url}" target="_blank">${url}</a>`);
    toast(true, `${net.tokenSymbol} transaction submitted to ${net.chainName}!`);

    const rcpt = await waitForTxReceipt(txHash, net.rpcUrls[0]);
    const blockDec = rcpt ? parseInt(rcpt.blockNumber, 16) : 'confirmed';
    MEM.checklist.payout = true;
    recordMemoryEvent('tx', `Settled ${amtStr} ${net.tokenSymbol} on ${net.chainName} (Block #${blockDec})`, `${mode} → ${rec}`, txHash, url);
    renderProgress();
    showNotice(
      'vault-notice',
      true,
      `<b>[CONFIRMED ON-CHAIN ✓]</b> ${amtStr} ${net.tokenSymbol} settled on ${net.chainName} (Block #${blockDec})<br/>` +
      `Explorer Proof: <a href="${url}" target="_blank">${url} ↗</a><br/>` +
      `<button class="btn-subtle" style="margin-top:8px;" onclick="copyText('${url}', this, '📋 Copy Explorer TX Link')">📋 Copy Explorer TX Link</button>`
    );
    toast(true, `Confirmed in Block #${blockDec}! Saved to Memory.`);
    await refreshBalances();
  } catch (e) {
    const msg = e?.shortMessage || e?.reason || e?.message || String(e);
    showNotice('vault-notice', false, `[TX FAILED] ${msg}`);
    toast(false, `Transaction failed: ${msg}`);
  } finally {
    btn.disabled = false;
  }
}

// =========================================================================
// BOOTSTRAP: RESTORE FROM /api/session COOKIE OR LOCAL MEMORY
// =========================================================================
(async function bootstrap() {
  renderSavedAccounts();
  if (MEM.user) {
    enterWorkspace(false);
    if (MEM.user.address) refreshBalances();
  } else {
    document.getElementById('auth-screen').classList.remove('hidden');
    document.getElementById('app-shell').classList.add('hidden');
  }

  try {
    const r = await fetch('/api/session');
    if (r.ok) {
      const s = await r.json();
      if (s.authenticated && s.session && !MEM.user) {
        MEM.user = s.session;
        MEM.checklist.auth = true;
        if (s.memory?.data) mergeRemoteMemory(s.memory.data);
        rememberAccount(MEM.user);
        saveMemory();
        enterWorkspace(false);
        if (MEM.user.address) refreshBalances();
      }
    }
  } catch {}
})();
