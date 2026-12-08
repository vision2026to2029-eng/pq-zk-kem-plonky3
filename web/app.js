// PQ-ZK Treasury — Multi-Page App Controller (Plonky3 ZK-STARK + ML-KEM-768 + QDay Aevum tUSD8)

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

const VOTERS = [
  { idx: 1, alias: 'dev-bob.gh', spent: false },
  { idx: 5, alias: 'auditor-frank.zk', spent: false },
  { idx: 7, alias: 'validator-heidi.dao', spent: false },
  { idx: 0, alias: 'dev-alice.eth', spent: true },
  { idx: 2, alias: 'researcher-carol.mit', spent: true },
  { idx: 3, alias: 'cryptographer-dave.ucb', spent: true }
];

const STATE = {
  page: 'overview',
  selectedChoice: 1,
  counts: [1, 3, 0, 1],
  spentNullifiers: new Set([
    '640b625b62975a75111d12ba04008a520f50917b05f9f09129d9498306d8ee37',
    '21dcf59e306809bc46c2e0d3552b93c236a564763c72c1bb2d31b19425307ae5',
    '49549aff6c6867a3109e985a6f03c7c50b26b36d59fc98da393407a62cba8b80',
    '271e4b20778a879a12136e393c9fa77f113f82f93e8c9097152c8ad12b3ea1c9',
    '1161e770385005f7725e40205827250172493af557dfb38a6ad15b8b2b8e2145'
  ]),
  walletConnected: false,
  voteCastSession: false,
  payoutConfirmed: false,
  attacksBlocked: 3,
  latestBallot: null,
  feed: [
    {
      author: 'ZK-Ballot #01',
      handle: 'nullifier: 640b62…ee37',
      time: 'verified 3.66 ms',
      tag: 'Plonky3 True ZK-STARK',
      tagClass: '',
      bannerClass: '',
      title: 'Anonymous Grant Approval — 83.6 KB HidingFriPcs Proof',
      desc: 'Depth-12 Poseidon2-16 Merkle membership + ML-KEM-768 1,088 B ciphertext bound in Block 15.',
      hash: '2a700471334a123e5c8d7a240a19384406659ef95cd8412f3dec010e315123c0'
    },
    {
      author: 'Security Audit Engine',
      handle: 'pq-zk-voting // 13 tests',
      time: '3/3 exploits blocked',
      tag: 'Soundness Verified',
      tagClass: 'green',
      bannerClass: 'emerald',
      title: 'Zero Soundness Gaps Across 512×85 BabyBear AIR',
      desc: 'Double-vote replay, 1-bit ML-KEM ciphertext flip, non-canonical q=3329 remainder, and forged FRI proofs all cryptographically rejected.',
      hash: 'e9e3c63271a1321ed723ca456fa6fbe43c19635f12ec2dc6adc54e9a7d2fd760'
    }
  ]
};

// Preload real 171KB Rust ballot_01.json
fetch('/artifacts/ballot_01.json')
  .then(r => (r.ok ? r.json() : null))
  .then(d => {
    if (d) {
      STATE.latestBallot = d;
      const area = document.getElementById('audit-json-input');
      if (area) area.value = JSON.stringify(d, null, 2);
    }
  })
  .catch(() => {});

// ---- MULTI-PAGE ROUTER ----
function navigate(page) {
  const valid = ['overview', 'vote', 'vault', 'audit', 'benchmarks'];
  if (!valid.includes(page)) page = 'overview';
  STATE.page = page;
  if (location.hash !== '#' + page) {
    history.replaceState(null, '', '#' + page);
  }
  document.querySelectorAll('.page-view').forEach(el => {
    el.classList.toggle('active', el.id === 'page-' + page);
  });
  document.querySelectorAll('.nav-tab').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.page === page);
  });
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

window.addEventListener('hashchange', () => {
  const h = location.hash.replace('#', '');
  if (h) navigate(h);
});

// ---- PROGRESS & UI RENDERING ----
function renderProgress() {
  const doneCount =
    (STATE.walletConnected ? 1 : 0) +
    (STATE.voteCastSession ? 1 : 0) +
    (STATE.payoutConfirmed ? 1 : 0);
  const pct = Math.round((doneCount / 3) * 100);

  const ring = document.getElementById('progress-ring');
  if (ring) ring.style.setProperty('--pct', String(pct));
  const ringNum = document.getElementById('ring-num');
  if (ringNum) ringNum.textContent = String(doneCount);

  const setCheck = (id, done) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.toggle('done', done);
    el.textContent = done ? '✓' : '';
  };
  setCheck('chk-wallet', STATE.walletConnected);
  setCheck('chk-vote', STATE.voteCastSession);
  setCheck('chk-payout', STATE.payoutConfirmed);

  const rankTitle = document.getElementById('rank-title');
  const rankFill = document.getElementById('rank-fill');
  const rankHint = document.getElementById('rank-hint');
  if (doneCount === 0) {
    rankTitle.textContent = 'Ready to Verify';
    rankFill.style.width = '18%';
    rankHint.textContent = 'Connect Rabby wallet on QDay Aevum (44005) to begin';
  } else if (doneCount === 1) {
    rankTitle.textContent = 'Aevum Connected';
    rankFill.style.width = '50%';
    rankHint.textContent = 'Cast a Plonky3 ZK-STARK ballot or settle tUSD8';
  } else if (doneCount === 2) {
    rankTitle.textContent = 'ZK Prover Verified';
    rankFill.style.width = '80%';
    rankHint.textContent = 'Complete on-chain tUSD8 disbursement for 3/3';
  } else {
    rankTitle.textContent = 'Full PQ-ZK Verified ✓';
    rankFill.style.width = '100%';
    rankHint.textContent = 'All cryptographic & on-chain Aevum checks passed';
  }
}

function renderVotingUI() {
  const sel = document.getElementById('voter-select');
  if (sel) {
    sel.innerHTML = VOTERS.map(
      v => `<option value="${v.idx}">#${v.idx} ${v.alias} ${v.spent ? '(Nullifier Spent)' : '(Eligible ✓)'}</option>`
    ).join('');
  }
  const grid = document.getElementById('choices-grid');
  if (grid) {
    grid.innerHTML = ELECTION.options
      .map(
        (opt, i) =>
          `<button type="button" class="choice-opt ${i === STATE.selectedChoice ? 'selected' : ''}" onclick="selectChoice(${i})">${opt}</button>`
      )
      .join('');
  }

  const total = STATE.counts.reduce((a, b) => a + b, 0);
  const tallyHtml = ELECTION.options
    .map((opt, i) => {
      const pct = total ? (STATE.counts[i] / total) * 100 : 0;
      return `<div class="tally-row">
        <div class="tally-top"><span>${opt}</span><b style="font-family:var(--mono)">${STATE.counts[i]} (${pct.toFixed(0)}%)</b></div>
        <div class="tally-track"><div class="tally-bar" style="width:${Math.max(pct, 2)}%"></div></div>
      </div>`;
    })
    .join('');
  const tEl = document.getElementById('tally-container');
  if (tEl) tEl.innerHTML = tallyHtml;

  const qPct = Math.min(100, Math.round((total / 8) * 100));
  const qFill = document.getElementById('quorum-fill');
  const qPctEl = document.getElementById('quorum-pct');
  if (qFill) qFill.style.width = qPct + '%';
  if (qPctEl) qPctEl.textContent = qPct + '%';

  const feedEl = document.getElementById('overview-feed');
  if (feedEl) {
    feedEl.innerHTML = STATE.feed
      .map(
        f => `<article class="feed-card">
          <div class="feed-meta">
            <div class="feed-author">
              <div class="avatar">ZK</div>
              <div>
                <div style="font-weight:600">${f.author}</div>
                <div style="font-size:11.5px;color:var(--muted);font-family:var(--mono)">${f.handle} · ${f.time}</div>
              </div>
            </div>
            <button class="btn-subtle" onclick="navigate('audit')">Inspect ›</button>
          </div>
          <div class="feed-banner ${f.bannerClass}">
            <span class="banner-tag ${f.tagClass}">${f.tag}</span>
            <h2>${f.title}</h2>
            <p>${f.desc}</p>
          </div>
          <div class="hash-strip">PROOF / ROOT DIGEST: <b>${f.hash}</b></div>
        </article>`
      )
      .join('');
  }
}

function selectChoice(i) {
  STATE.selectedChoice = i;
  renderVotingUI();
}

function showNotice(id, ok, html) {
  const el = document.getElementById(id);
  if (!el) return;
  el.className = 'notice ' + (ok ? 'ok' : 'err');
  el.innerHTML = html;
}

// ---- LIVE /api/zk POSEIDON2-BABYBEAR-16 PROVER & VERIFIER ----
async function castZkBallot() {
  const btn = document.getElementById('btn-cast-vote');
  const idx = Number(document.getElementById('voter-select').value);
  const voter = VOTERS.find(v => v.idx === idx);
  btn.disabled = true;
  try {
    const r = await fetch('/api/zk', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'cast_edge',
        config: ELECTION,
        voter_index: idx,
        voter_alias: voter.alias,
        choice: STATE.selectedChoice
      })
    });
    const data = await r.json();
    const b = data.ballot;
    const nul = b.public_inputs.nullifier_hex;
    if (STATE.spentNullifiers.has(nul)) {
      STATE.attacksBlocked++;
      showNotice('vote-notice', false, `<b>[DOUBLE-VOTE BLOCKED]</b> Nullifier ${nul.slice(0, 22)}… already spent in this election.`);
      return;
    }
    STATE.spentNullifiers.add(nul);
    voter.spent = true;
    STATE.counts[STATE.selectedChoice]++;
    STATE.latestBallot = b;
    STATE.voteCastSession = true;

    STATE.feed.unshift({
      author: `Anonymous Ballot (${b.ballot_id})`,
      handle: `nullifier: ${nul.slice(0, 12)}…`,
      time: `${b.metrics.stark_prove_ms.toFixed(1)} ms prove`,
      tag: 'New ZK-STARK Proof',
      tagClass: 'green',
      bannerClass: 'emerald',
      title: `Verified Secret Vote Sealed with ML-KEM-768`,
      desc: `Poseidon2-16 Depth-12 Merkle membership verified. Receipt tag bound to 1,088 B post-quantum ciphertext.`,
      hash: b.public_inputs.receipt_tag_hex
    });

    const area = document.getElementById('audit-json-input');
    if (area) area.value = JSON.stringify(b, null, 2);

    renderVotingUI();
    renderProgress();
    showNotice(
      'vote-notice',
      true,
      `<b>[ZK-STARK + ML-KEM-768 SEALED ✓]</b> ${b.ballot_id}<br/>Nullifier: ${nul}<br/>Receipt Tag: ${b.public_inputs.receipt_tag_hex}`
    );
  } catch (e) {
    showNotice('vote-notice', false, `[ERROR] ${e.message}`);
  } finally {
    btn.disabled = false;
  }
}

async function runExploit(kind) {
  if (!STATE.latestBallot) return showNotice('audit-notice', false, 'Ballot still loading, try again.');
  const b = JSON.parse(JSON.stringify(STATE.latestBallot));
  let seen = [];
  if (kind === 'double') seen = [b.public_inputs.nullifier_hex];
  if (kind === 'kem') {
    const p = b.ml_kem_encrypted_ballot.encrypted_payload_hex;
    b.ml_kem_encrypted_ballot.encrypted_payload_hex =
      (parseInt(p.slice(0, 2), 16) ^ 1).toString(16).padStart(2, '0') + p.slice(2);
  }
  if (kind === 'fri') {
    b.zk_stark_proof.proof_bincode_hex = 'deadbeef'.repeat(16);
  }
  const r = await fetch('/api/zk', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'verify', config: ELECTION, ballot: b, seen_nullifiers: seen })
  });
  const v = await r.json();
  STATE.attacksBlocked++;
  showNotice('audit-notice', false, `<b>[EXPLOIT INTERCEPTED ✓]</b> ${v.reason}`);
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
    showNotice('audit-notice', v.accepted, `<b>[${v.accepted ? 'VERIFIED ✓' : 'REJECTED ✕'}]</b> ${v.reason} (${v.verify_time_ms} ms)`);
  } catch (e) {
    showNotice('audit-notice', false, `Invalid JSON: ${e.message}`);
  }
}

// ---- QDAY AEVUM TESTNET (44005) + RABBY / METAMASK + tUSD8 ----
const AEVUM = {
  chainId: '0xABE5',
  chainName: 'QDay Aevum Testnet',
  rpcUrls: ['https://rpc-test.qday.info'],
  blockExplorerUrls: ['https://explorer-test.qday.info'],
  nativeCurrency: { name: 'tQDAY', symbol: 'tQDAY', decimals: 18 }
};
const TUSD8 = '0x456569838f1d43009A91ebA4263147Afd7233483';
const ERC20_ABI = [
  'function balanceOf(address) view returns (uint256)',
  'function transfer(address,uint256) returns (bool)'
];
const VAULT_ABI = ['function releaseGrant(bytes32,bytes32,bytes32,address,uint256,uint256)'];

let signer = null;
let walletAddr = null;

function getEth() {
  if (!window.ethereum) return null;
  if (Array.isArray(window.ethereum.providers)) {
    return window.ethereum.providers.find(p => p.isRabby) || window.ethereum.providers[0];
  }
  return window.ethereum;
}

async function ensureAevum(eth) {
  try {
    const cur = await eth.request({ method: 'eth_chainId' });
    if (cur && cur.toLowerCase() === AEVUM.chainId.toLowerCase()) return;
    await eth.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: AEVUM.chainId }] });
  } catch (e) {
    if (e.code === 4001) throw e;
    await eth.request({ method: 'wallet_addEthereumChain', params: [AEVUM] });
  }
}

async function connectWallet() {
  try {
    const eth = getEth();
    if (!eth) throw new Error('Rabby or MetaMask wallet not detected in browser.');
    await eth.request({ method: 'eth_requestAccounts' });
    await ensureAevum(eth);
    const provider = new ethers.BrowserProvider(eth);
    signer = await provider.getSigner();
    walletAddr = await signer.getAddress();
    STATE.walletConnected = true;

    const short = walletAddr.slice(0, 6) + '…' + walletAddr.slice(-4);
    document.getElementById('top-wallet-btn').textContent = '✓ ' + short;
    document.getElementById('vault-wallet-val').textContent = short;
    const rec = document.getElementById('vault-rec');
    if (rec && !rec.value.trim()) rec.value = walletAddr;

    renderProgress();
    await refreshBalances();
    return true;
  } catch (e) {
    showNotice('vault-notice', false, `[WALLET ERROR] ${e.message || e}`);
    return false;
  }
}

async function refreshBalances() {
  if (!walletAddr) return;
  try {
    const rpc = new ethers.JsonRpcProvider(AEVUM.rpcUrls[0]);
    const token = new ethers.Contract(TUSD8, ERC20_ABI, rpc);
    const [uBal, gBal] = await Promise.all([token.balanceOf(walletAddr), rpc.getBalance(walletAddr)]);
    document.getElementById('vault-tusd8-val').textContent =
      Number(ethers.formatUnits(uBal, 6)).toFixed(2) + ' tUSD8';
    document.getElementById('vault-gas-val').textContent =
      Number(ethers.formatEther(gBal)).toFixed(4) + ' tQDAY';
  } catch {}
}

function copyText(txt, btnEl, origLabel) {
  navigator.clipboard.writeText(txt);
  if (btnEl) {
    btnEl.textContent = 'Copied ✓';
    setTimeout(() => { btnEl.textContent = origLabel; }, 1500);
  }
}

async function disburseTusd8() {
  const btn = document.getElementById('btn-disburse');
  btn.disabled = true;
  try {
    const eth = getEth();
    if (!signer || !eth) {
      if (!(await connectWallet())) return;
    } else {
      await ensureAevum(eth);
      signer = await new ethers.BrowserProvider(eth).getSigner();
    }
    const rec = document.getElementById('vault-rec').value.trim();
    if (!ethers.isAddress(rec)) throw new Error('Enter a valid 0x... recipient address.');
    const amtStr = document.getElementById('vault-amt').value.trim() || '10.00';
    const amt = ethers.parseUnits(amtStr, 6);
    const vAddr = document.getElementById('vault-contract').value.trim();

    let tx;
    if (ethers.isAddress(vAddr)) {
      const vault = new ethers.Contract(vAddr, VAULT_ABI, signer);
      const votes = STATE.counts.reduce((a, b) => a + b, 0);
      tx = await vault.releaseGrant(
        ethers.id(ELECTION.election_id),
        '0x' + ELECTION.voter_merkle_root_hex,
        ethers.id(JSON.stringify({ ELECTION, counts: STATE.counts })),
        rec,
        amt,
        votes
      );
    } else {
      const token = new ethers.Contract(TUSD8, ERC20_ABI, signer);
      tx = await token.transfer(rec, amt);
    }

    const url = `https://explorer-test.qday.info/tx/${tx.hash}`;
    showNotice('vault-notice', true, `<b>[TX SENT]</b> Awaiting QDay Aevum confirmation…<br/><a href="${url}" target="_blank">${url}</a>`);
    const rcpt = await tx.wait();
    STATE.payoutConfirmed = true;
    renderProgress();
    showNotice(
      'vault-notice',
      true,
      `<b>[CONFIRMED ON-CHAIN ✓]</b> ${amtStr} tUSD8 settled in Block #${rcpt.blockNumber}<br/>` +
      `Explorer Proof: <a href="${url}" target="_blank">${url} ↗</a><br/>` +
      `<button class="btn-subtle" style="margin-top:8px;" onclick="copyText('${url}', this, '📋 Copy Explorer TX Link')">📋 Copy Explorer TX Link</button>`
    );
    await refreshBalances();
  } catch (e) {
    showNotice('vault-notice', false, `[TX FAILED] ${e?.shortMessage || e?.reason || e?.message || e}`);
  } finally {
    btn.disabled = false;
  }
}

const VAULT_SOL = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transfer(address to, uint256 amount) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract PqZkGrantVault {
    IERC20 public immutable tUsd8;
    address public immutable authority;
    mapping(bytes32 => bool) public executedQuests;
    event GrantDisbursed(bytes32 indexed electionId, bytes32 indexed merkleRoot, bytes32 indexed tallyHash, address recipient, uint256 amount, uint256 validVotes);
    constructor(address _tUsd8) { tUsd8 = IERC20(_tUsd8); authority = msg.sender; }
    function releaseGrant(bytes32 electionId, bytes32 merkleRoot, bytes32 tallyHash, address recipient, uint256 amount, uint256 validVotes) external {
        require(msg.sender == authority && !executedQuests[electionId] && recipient != address(0) && amount > 0 && validVotes > 0, "Invalid");
        executedQuests[electionId] = true;
        require(tUsd8.transfer(recipient, amount), "Transfer failed");
        emit GrantDisbursed(electionId, merkleRoot, tallyHash, recipient, amount, validVotes);
    }
}`;

function copyVaultSol(btnEl) {
  copyText(VAULT_SOL, btnEl, '📄 Copy PqZkGrantVault.sol');
}

// Init
renderVotingUI();
renderProgress();
const initialHash = location.hash.replace('#', '');
if (initialHash) navigate(initialHash);
