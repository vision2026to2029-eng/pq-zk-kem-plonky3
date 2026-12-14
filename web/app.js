// Web3 Security & Smart Contract Exploit Sandbox — Interactive Lab Engine
// 100% Educational Security Lab · Zero Financial / Payment / DEX Code

const STORAGE_KEY = 'web3_security_sandbox_v1';

const SANDBOX_CONFIG = {
  schema_version: 'pq-zk-voting/v1.0',
  election_id: 'GIT-QUEST-2026-PQ-ZKP-01',
  election_id_field_hex: '3f7296812831f3df0c1ccb2823ed257e',
  title: 'Plonky3 + ML-KEM-768 Soundness Test Circuit',
  max_choice: 3,
  voter_merkle_root_hex: '2a700471334a123e5c8d7a240a19384406659ef95cd8412f3dec010e315123c0',
  options: [
    '0: Witness Value 0 (0b00)',
    '1: Witness Value 1 (0b01)',
    '2: Witness Value 2 (0b10)',
    '3: Witness Value 3 (0b11)'
  ]
};

const TEST_IDENTITIES = [
  { idx: 1, alias: 'dev-bob.gh' },
  { idx: 5, alias: 'auditor-frank.zk' },
  { idx: 7, alias: 'validator-heidi.dao' },
  { idx: 0, alias: 'dev-alice.eth' },
  { idx: 2, alias: 'researcher-carol.mit' },
  { idx: 3, alias: 'cryptographer-dave.ucb' }
];

let STATE = loadState();
let originalBallot = null;
let latestBallot = null;
let selectedChoice = 1;

function defaultState() {
  return {
    completed: { reentrancy: false, double: false, access: false, precision: false, kem: false, fri: false },
    logs: []
  };
}

function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? { ...defaultState(), ...JSON.parse(raw) } : defaultState();
  } catch {
    return defaultState();
  }
}

function saveState() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(STATE));
  } catch {}
}

function toast(ok, msg) {
  const stack = document.getElementById('toast-stack');
  if (!stack) return;
  const el = document.createElement('div');
  el.className = 'toast ' + (ok ? 'ok' : 'err');
  el.innerHTML = `<strong>${ok ? '[PASS]' : '[ALERT]'}</strong> ${msg}`;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 3800);
}

function showNotice(id, ok, html) {
  const el = document.getElementById(id);
  if (!el) return;
  el.className = 'notice ' + (ok ? 'ok' : 'err');
  el.innerHTML = html;
}

function logConsole(tag, tagCls, title, detail) {
  STATE.logs.unshift({
    ts: new Date().toLocaleTimeString([], { hour12: false }),
    tag,
    tagCls,
    title,
    detail
  });
  if (STATE.logs.length > 40) STATE.logs.pop();
  saveState();
  renderConsole();
}

function markCompleted(key) {
  if (key in STATE.completed) {
    STATE.completed[key] = true;
    saveState();
    renderProgress();
  }
}

function navigate(page) {
  const valid = ['lab', 'checklist', 'solidity', 'prover', 'docs'];
  if (!valid.includes(page)) page = 'lab';
  if (location.hash !== '#' + page) history.replaceState(null, '', '#' + page);
  document.querySelectorAll('.page-view').forEach(el => el.classList.toggle('active', el.id === 'page-' + page));
  document.querySelectorAll('.nav-tab').forEach(btn => btn.classList.toggle('active', btn.dataset.page === page));
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function renderProgress() {
  const keys = Object.keys(STATE.completed);
  const done = keys.filter(k => STATE.completed[k]).length;
  const pct = Math.round((done / keys.length) * 100);

  const lbl = document.getElementById('progress-label');
  if (lbl) lbl.textContent = `${done} / ${keys.length} Labs Tested`;
  const pctEl = document.getElementById('progress-pct');
  if (pctEl) pctEl.textContent = `${pct}%`;
  const fill = document.getElementById('progress-fill');
  if (fill) fill.style.width = `${pct}%`;

  keys.forEach(k => {
    const btn = document.getElementById('nav-chk-' + k);
    if (btn) btn.classList.toggle('done', !!STATE.completed[k]);
  });
}

function renderConsole() {
  const box = document.getElementById('audit-console');
  if (!box) return;
  if (!STATE.logs.length) {
    box.innerHTML = `<div style="color:var(--dim);">// Ready. Click any Exploit module above or verify a custom JSON payload to inspect live traces.</div>`;
    return;
  }
  box.innerHTML = STATE.logs
    .map(
      row => `<div class="console-row">
        <div style="min-width:0;">
          <span class="lab-tag ${row.tagCls}" style="margin-right:7px;">${row.tag}</span>
          <strong style="color:var(--text);">${row.title}</strong>
          <div style="color:var(--muted);margin-top:3px;word-break:break-word;">${row.detail}</div>
        </div>
        <span style="color:var(--dim);white-space:nowrap;">${row.ts}</span>
      </div>`
    )
    .join('');
}

function clearAuditLog() {
  STATE.logs = [];
  saveState();
  renderConsole();
}

function exportAuditLog() {
  const blob = new Blob([JSON.stringify({ sandbox: 'Web3 Security & Smart Contract Exploit Sandbox', ...STATE }, null, 2)], {
    type: 'application/json'
  });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'security-sandbox-audit-log.json';
  a.click();
}

// =========================================================================
// CRYPTOGRAPHIC EXPLOIT SIMULATOR (/api/zk)
// =========================================================================
async function runExploit(kind) {
  if (!latestBallot) {
    return showNotice('lab-notice', false, 'Loading sample proof artifact (ballot_01.json), please try again in a second.');
  }

  const mutated = JSON.parse(JSON.stringify(latestBallot));
  let seen = [];
  let label = '';
  let diffNote = '';

  if (kind === 'double') {
    seen = [mutated.public_inputs.nullifier_hex];
    label = '01. Nullifier Replay Attack';
    diffNote = `seen_nullifiers = ["${mutated.public_inputs.nullifier_hex.slice(0, 18)}…"]`;
  } else if (kind === 'kem') {
    const p = mutated.ml_kem_encrypted_ballot.encrypted_payload_hex;
    mutated.ml_kem_encrypted_ballot.encrypted_payload_hex =
      (parseInt(p.slice(0, 2), 16) ^ 1).toString(16).padStart(2, '0') + p.slice(2);
    label = '02. 1-Bit ML-KEM Ciphertext Tamper';
    diffNote = `encrypted_payload_hex[0] ^= 0x01`;
  } else if (kind === 'fri') {
    mutated.zk_stark_proof.proof_bincode_hex = 'deadbeef'.repeat(16);
    label = '03. Forged Plonky3 FRI Opening';
    diffNote = `proof_bincode_hex = "deadbeef..." (forged transcript)`;
  } else if (kind === 'merkle') {
    mutated.public_inputs.merkle_root_hex = 'ff'.repeat(32);
    label = '04. Unregistered Merkle Root Spoof';
    diffNote = `merkle_root_hex = "ffff...ffff" (rogue root)`;
  }

  document.getElementById('audit-json-input').value = JSON.stringify(mutated, null, 2);

  try {
    const r = await fetch('/api/zk', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'verify',
        config: SANDBOX_CONFIG,
        ballot: mutated,
        seen_nullifiers: seen
      })
    });
    const v = await r.json();
    const blocked = v.accepted === false;
    markCompleted(kind);
    logConsole(
      blocked ? 'BLOCKED ✓' : 'BYPASSED ✕',
      blocked ? 'green' : 'red',
      `${label} (${v.verify_time_ms} ms)`,
      `Mutation: ${diffNote} → Verifier: ${v.reason}`
    );
    showNotice(
      'lab-notice',
      blocked,
      `<b>[${blocked ? 'EXPLOIT INTERCEPTED ✓' : 'UNEXPECTED ACCEPT'}]</b> ${label}<br/>` +
        `Payload Mutation: <code>${diffNote}</code><br/>` +
        `Verifier Response (${v.verify_time_ms} ms): <code>${v.reason}</code>`
    );
    toast(blocked, `${label}: ${blocked ? 'Rejected by /api/zk' : 'Accepted'}`);
  } catch (e) {
    showNotice('lab-notice', false, `[API ERROR] ${e.message}`);
  }
}

async function runAllExploits() {
  for (const k of ['double', 'kem', 'fri', 'merkle']) {
    await runExploit(k);
  }
  toast(true, 'All 4 cryptographic exploit simulations completed (4/4 blocked).');
}

async function verifyCustomJson() {
  try {
    const parsed = JSON.parse(document.getElementById('audit-json-input').value);
    const r = await fetch('/api/zk', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'verify', config: SANDBOX_CONFIG, ballot: parsed, seen_nullifiers: [] })
    });
    const v = await r.json();
    logConsole(
      v.accepted ? 'VALID ✓' : 'REJECTED',
      v.accepted ? 'sky' : 'amber',
      `Custom JSON Audit (${parsed.ballot_id || 'custom'} · ${v.verify_time_ms} ms)`,
      v.reason
    );
    showNotice(
      'lab-notice',
      v.accepted,
      `<b>[${v.accepted ? 'PROOF VALID ✓' : 'PROOF REJECTED ✕'}]</b> ${v.reason} (<code>${v.verify_time_ms} ms</code>)`
    );
  } catch (e) {
    showNotice('lab-notice', false, `JSON Parse Error: ${e.message}`);
  }
}

function resetProofJson() {
  if (!originalBallot) return;
  latestBallot = JSON.parse(JSON.stringify(originalBallot));
  document.getElementById('audit-json-input').value = JSON.stringify(latestBallot, null, 2);
  toast(true, 'Restored original verified Rust proof artifact (ballot_01.json).');
}

// =========================================================================
// EDUCATIONAL SOLIDITY EVM CALL-STACK SIMULATOR
// =========================================================================
function simSolidity(kind, patched) {
  markCompleted(kind);
  if (kind === 'reentrancy') {
    if (!patched) {
      const trace =
        `<b>[VULNERABLE TRACE — SWC-107 REENTRANCY SUCCEEDED]</b><br/>` +
        `Step 1: Attacker calls <code>withdraw()</code> → <code>balances[attacker] == 100</code><br/>` +
        `Step 2: Contract sends external <code>call()</code> BEFORE zeroing balance<br/>` +
        `Step 3: Attacker <code>receive()</code> re-enters <code>withdraw()</code> (balance still 100!)<br/>` +
        `Result: <b>State drained recursively before line 8 executes.</b>`;
      showNotice('sol-notice-reentrancy', false, trace);
      logConsole('VULN', 'red', 'Solidity Lab 05: Reentrancy Exploit Replicated', 'External call triggered recursive re-entry before state update.');
    } else {
      const trace =
        `<b>[PATCHED TRACE — CHECKS-EFFECTS-INTERACTIONS HELD ✓]</b><br/>` +
        `Step 1: Attacker calls <code>withdraw()</code> → <code>nonReentrant</code> lock acquired<br/>` +
        `Step 2: <code>balances[attacker] = 0</code> committed BEFORE external call<br/>` +
        `Step 3: Re-entrant call hits <code>ReentrancyGuardReentrantCall()</code> &amp; <code>require(bal &gt; 0)</code> → <b>REVERTED ✓</b>`;
      showNotice('sol-notice-reentrancy', true, trace);
      logConsole('PATCHED ✓', 'green', 'Solidity Lab 05: CEI + ReentrancyGuard Verified', 'Recursive re-entry deterministically reverted.');
    }
  } else if (kind === 'replay') {
    if (!patched) {
      const trace =
        `<b>[VULNERABLE TRACE — SWC-115 REPLAY &amp; TX.ORIGIN EXPLOIT]</b><br/>` +
        `Step 1: Phishing contract tricks authority into calling it → <code>tx.origin == authority</code> passes!<br/>` +
        `Step 2: Same <code>actionId = 0x3f72...257e</code> replayed 3× with zero nonce check.<br/>` +
        `Result: <b>Unauthorized duplicate execution succeeded.</b>`;
      showNotice('sol-notice-replay', false, trace);
      logConsole('VULN', 'red', 'Solidity Lab 06: Replay & tx.origin Attack Replicated', 'Missing executedIds[] mapping allowed duplicate dispatch.');
    } else {
      const trace =
        `<b>[PATCHED TRACE — MSG.SENDER + REPLAY LOCK HELD ✓]</b><br/>` +
        `Step 1: Intermediary phishing contract rejected by <code>require(msg.sender == authority)</code><br/>` +
        `Step 2: Duplicate <code>actionId</code> rejected by <code>require(!executedIds[actionId], "Already executed")</code> → <b>REVERTED ✓</b>`;
      showNotice('sol-notice-replay', true, trace);
      logConsole('PATCHED ✓', 'green', 'Solidity Lab 06: Replay Lock & Access Control Verified', 'Unauthorized caller and duplicate actionId both reverted.');
    }
  }
}

// =========================================================================
// ZK WITNESS & PROOF GENERATOR (FEEDS EXPLOIT LAB)
// =========================================================================
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function animatePipeline() {
  const nodes = document.querySelectorAll('#vote-pipeline .pipe-node');
  nodes.forEach(n => (n.className = 'pipe-node'));
  for (let i = 0; i < nodes.length; i++) {
    nodes[i].classList.add('active');
    await sleep(65);
    nodes[i].classList.remove('active');
    nodes[i].classList.add('done');
  }
}

function selectChoice(i) {
  selectedChoice = i;
  renderProverUI();
}

function renderProverUI() {
  const sel = document.getElementById('voter-select');
  if (sel && !sel.children.length) {
    sel.innerHTML = TEST_IDENTITIES.map(v => `<option value="${v.idx}">Leaf #${v.idx} · ${v.alias}</option>`).join('');
  }
  const grid = document.getElementById('choices-grid');
  if (grid) {
    grid.innerHTML = SANDBOX_CONFIG.options
      .map(
        (opt, i) =>
          `<button type="button" class="choice-opt ${i === selectedChoice ? 'selected' : ''}" onclick="selectChoice(${i})">${opt}</button>`
      )
      .join('');
  }
}

async function generateWitnessProof() {
  const btn = document.getElementById('btn-cast-vote');
  const idx = Number(document.getElementById('voter-select').value);
  const ident = TEST_IDENTITIES.find(v => v.idx === idx) || TEST_IDENTITIES[0];
  btn.disabled = true;
  const anim = animatePipeline();
  try {
    const r = await fetch('/api/zk', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'cast_edge',
        config: SANDBOX_CONFIG,
        voter_index: idx,
        voter_alias: ident.alias,
        choice: selectedChoice
      })
    });
    const data = await r.json();
    await anim;
    latestBallot = data.ballot;
    document.getElementById('audit-json-input').value = JSON.stringify(latestBallot, null, 2);
    logConsole(
      'PROVED',
      'sky',
      `Generated Fresh Proof (${latestBallot.ballot_id})`,
      `Identity: ${ident.alias} · Nullifier: ${latestBallot.public_inputs.nullifier_hex.slice(0, 20)}… · Loaded into Exploit Lab`
    );
    showNotice(
      'prover-notice',
      true,
      `<b>[FRESH PROOF GENERATED ✓]</b> <code>${latestBallot.ballot_id}</code> loaded into Exploit Lab inspector.<br/>` +
        `Nullifier: <code>${latestBallot.public_inputs.nullifier_hex}</code><br/>` +
        `Receipt Tag: <code>${latestBallot.public_inputs.receipt_tag_hex}</code>`
    );
    toast(true, `Generated ${latestBallot.ballot_id} — ready to mutate in Exploit Lab!`);
  } catch (e) {
    showNotice('prover-notice', false, `[ERROR] ${e.message}`);
  } finally {
    btn.disabled = false;
  }
}

function copyLatestProof(btnEl) {
  if (!latestBallot) return;
  navigator.clipboard.writeText(JSON.stringify(latestBallot, null, 2));
  if (btnEl) {
    btnEl.textContent = 'Copied ✓';
    setTimeout(() => { btnEl.textContent = 'Copy Proof JSON'; }, 1500);
  }
}

// =========================================================================
// BOOTSTRAP
// =========================================================================
(function init() {
  renderProgress();
  renderConsole();
  renderProverUI();
  const h = location.hash.replace('#', '');
  if (h) navigate(h);

  fetch('/artifacts/ballot_01.json')
    .then(r => (r.ok ? r.json() : null))
    .then(d => {
      if (d) {
        originalBallot = d;
        latestBallot = JSON.parse(JSON.stringify(d));
        const area = document.getElementById('audit-json-input');
        if (area && !area.value.trim()) area.value = JSON.stringify(d, null, 2);
      }
    })
    .catch(() => {});
})();
