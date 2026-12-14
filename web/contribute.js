// Modular Scenario Registry Loader + Auditor Security Checklist + Contribute New Scenario Builder

const CUSTOM_SCENARIOS_KEY = 'web3_custom_scenarios_v1';
const CHECKLIST_KEY = 'web3_auditor_checklist_v1';

const AUDITOR_CHECKLIST = [
  { id: 'c1', cat: 'Reentrancy & External Calls', sev: 'CRITICAL', title: 'Checks-Effects-Interactions (CEI) enforced before every external call / transfer' },
  { id: 'c2', cat: 'Reentrancy & External Calls', sev: 'CRITICAL', title: 'ReentrancyGuard (nonReentrant) applied on all state-mutating external functions' },
  { id: 'c3', cat: 'Reentrancy & External Calls', sev: 'HIGH', title: 'Read-only reentrancy checked on view functions used by external protocols / oracles' },
  { id: 'c4', cat: 'Access Control & Proxies', sev: 'CRITICAL', title: 'All initialize() functions protected with initializer / _disableInitializers()' },
  { id: 'c5', cat: 'Access Control & Proxies', sev: 'CRITICAL', title: 'msg.sender used strictly instead of tx.origin for authorization checks' },
  { id: 'c6', cat: 'Access Control & Proxies', sev: 'HIGH', title: 'Admin/privileged roles enforce zero-address checks and 2-step ownership transfer' },
  { id: 'c7', cat: 'Replay, Signatures & ZK Circuits', sev: 'CRITICAL', title: 'Every off-chain signature / ZK proof consumes a unique nonce or deterministic nullifier' },
  { id: 'c8', cat: 'Replay, Signatures & ZK Circuits', sev: 'CRITICAL', title: 'Domain separator includes chainId + verifyingContract (EIP-712 / election_id)' },
  { id: 'c9', cat: 'Replay, Signatures & ZK Circuits', sev: 'HIGH', title: 'ZK public inputs bind ciphertext hash, Merkle root, and range-checked witness bounds' },
  { id: 'c10', cat: 'Arithmetic & DeFi Precision', sev: 'HIGH', title: 'Multiplication always performed before division with WAD (1e18) scaling' },
  { id: 'c11', cat: 'Arithmetic & DeFi Precision', sev: 'HIGH', title: 'ERC-4626 / vault share math protected against first-depositor inflation attacks' },
  { id: 'c12', cat: 'Arithmetic & DeFi Precision', sev: 'MEDIUM', title: 'Unchecked arithmetic blocks audited for overflow/underflow edge cases' }
];

function parseSolidityHighlightLines(codeStr, mode) {
  return String(codeStr || '')
    .split(/\r?\n/)
    .map(line => {
      const hasRed = /\/\/\s*!|ZAFİYET|BUG/i.test(line);
      const hasGreen = /\/\/\s*\+|GÜVENLİ|FIX/i.test(line);
      const hl = mode === 'vuln' ? (hasRed ? 'red' : '') : (hasGreen ? 'green' : '');
      return { t: line, hl };
    });
}

function registerModularScenario(raw) {
  if (!raw || !raw.id || !raw.title) return null;
  const id = String(raw.id).toLowerCase().replace(/[^a-z0-9_-]/g, '-');
  const vulnLines = Array.isArray(raw.vulnLines) ? raw.vulnLines : parseSolidityHighlightLines(raw.vulnSolidity, 'vuln');
  const safeLines = Array.isArray(raw.safeLines) ? raw.safeLines : parseSolidityHighlightLines(raw.safeSolidity, 'safe');

  SCENARIOS[id] = {
    id,
    num: raw.num || 'CUSTOM · COMMUNITY',
    shortName: raw.shortName || raw.title.slice(0, 22),
    title: raw.title,
    subtitle: raw.subtitle || 'Community-contributed Web3 vulnerability scenario.',
    simulatorType: raw.simulatorType || 'custom',
    revertReason: raw.revertReason || 'Revert: Security check failed',
    vulnLines,
    safeLines,
    params: Array.isArray(raw.params) && raw.params.length
      ? raw.params
      : [
          { id: 'p-custom-caller', label: 'ÇAĞIRAN ADRES (msg.sender)', type: 'select', options: ['0xAttacker_dEaD...bEeF', '0xTrustedUser_0001'] },
          { id: 'p-custom-val', label: 'TEST GİRDİ DEĞERİ', type: 'number', value: '100' }
        ]
  };

  ROOT_CAUSE[id] = {
    vuln: raw.rootCauseVuln || 'Zafiyetli kontrat güvenlik doğrulamasını atladığı için saldırı başarıyla gerçekleşti.',
    fix: raw.rootCauseFix || `Güvenli yama işlemi <code>REVERT("${SCENARIOS[id].revertReason}")</code> ile engelledi.`
  };
  SCENARIO_PROGRESS_KEY[id] = raw.progressKey || id;
  if (!(id in patchedState)) patchedState[id] = false;
  if (typeof STATE !== 'undefined' && STATE.completed && !(SCENARIO_PROGRESS_KEY[id] in STATE.completed)) {
    STATE.completed[SCENARIO_PROGRESS_KEY[id]] = false;
  }
  return SCENARIOS[id];
}

function renderDynamicScenarioTabs() {
  const tabsEl = document.getElementById('scenario-tabs');
  if (!tabsEl) return;
  const all = Object.values(SCENARIOS);
  tabsEl.innerHTML = all
    .map(
      sc => `<button class="scenario-tab ${sc.id === activeScenarioId ? 'active' : ''}" data-sc="${sc.id}" onclick="selectScenario('${sc.id}')">
        <span class="st-num" data-base="${escHtml(sc.num)}">${escHtml(sc.num)}</span>
        <span class="st-name">${escHtml(sc.shortName || sc.title)}</span>
      </button>`
    )
    .join('');
  renderScenarioTabBadges();
}

// Wrap original runActiveScenarioExploit to support modular custom JSON/Solidity scenarios seamlessly
const _origRunScenario = runActiveScenarioExploit;
runActiveScenarioExploit = async function () {
  const sc = SCENARIOS[activeScenarioId];
  if (sc && sc.simulatorType === 'custom') {
    const runId = ++activeRunId;
    const isPatched = patchedState[activeScenarioId];
    const term = document.getElementById('sim-terminal');
    if (!term) return;
    showRootCauseBox(null);
    const txHash = fakeTxHash();
    const txEl = document.getElementById('sim-tx-hash');
    if (txEl) txEl.textContent = `tx: ${txHash}`;

    const caller = document.getElementById('p-custom-caller')?.value || '0xAttacker_dEaD...bEeF';
    const val = document.getElementById('p-custom-val')?.value || '100';
    const frames = [
      { cls: 't-sky', txt: `[TX ${txHash}] Traces for CustomScenario::test_${sc.id}(val=${val})` },
      { cls: 't-dim', txt: `├─ [21400] ${caller} → TargetContract::execute(${val})` }
    ];

    if (!isPatched) {
      frames.push({ cls: 't-err', txt: `│  ├─ [WARN] Güvenlik kontrolü eksik — zafiyetli kod yolu çalıştırıldı!` });
      frames.push({ cls: 't-err', txt: `└─ ← [Return] EXPLOIT SUCCEEDED (Custom Scenario "${sc.shortName}")` });
      if (!(await streamTraceLines(term, frames, runId))) return;
      setStateTiles('EXPLOITED ✕', '#fb7185', `val=${val}`, '#fb7185', 'Compromised', '#fb7185');
      showRootCauseBox('vuln', `🔍 Kök Neden Analizi (${sc.num})`, 'EXPLOIT BAŞARILI', ROOT_CAUSE[sc.id].vuln);
      logConsole('EXPLOIT', 'red', `Custom Lab: ${sc.shortName}`, `Exploit succeeded on vulnerable contract.`);
    } else {
      frames.push({ cls: 't-ok', txt: `│  ├─ [CHECK] Patched güvenlik kuralı tetiklendi` });
      frames.push({ cls: 't-ok', txt: `│  └─ ← [Revert] ${sc.revertReason}` });
      frames.push({ cls: 't-ok', txt: `└─ ← [Stop] İşlem güvenli şekilde reddedildi ✓` });
      if (!(await streamTraceLines(term, frames, runId))) return;
      setStateTiles('REVERTED ✓', 'var(--green)', 'Korundu', 'var(--green)', '0 Kayıp', 'var(--green)');
      markCompleted(SCENARIO_PROGRESS_KEY[sc.id]);
      renderScenarioTabBadges();
      showRootCauseBox('done', '🏆 Senaryo Tamamlandı — Yama Doğrulandı', '✓ ROZET KAZANILDI', ROOT_CAUSE[sc.id].fix);
      logConsole('PATCHED ✓', 'green', `Custom Lab Patched: ${sc.shortName}`, `Reverted with: ${sc.revertReason}`);
    }
    return;
  }
  return _origRunScenario();
};

// =========================================================================
// AUDITOR SECURITY CHECKLIST (DENETÇİ KONTROL LİSTESİ)
// =========================================================================
let CHECKLIST_STATE = {};
try {
  CHECKLIST_STATE = JSON.parse(localStorage.getItem(CHECKLIST_KEY) || '{}');
} catch {}

function toggleChecklistItem(id) {
  CHECKLIST_STATE[id] = !CHECKLIST_STATE[id];
  try { localStorage.setItem(CHECKLIST_KEY, JSON.stringify(CHECKLIST_STATE)); } catch {}
  renderSecurityChecklist();
}

function resetSecurityChecklist() {
  CHECKLIST_STATE = {};
  try { localStorage.removeItem(CHECKLIST_KEY); } catch {}
  renderSecurityChecklist();
  toast(true, 'Security Checklist sıfırlandı.');
}

function exportChecklistReport() {
  const done = AUDITOR_CHECKLIST.filter(i => CHECKLIST_STATE[i.id]).length;
  const payload = {
    report: 'Web3 Security & Smart Contract Auditor Checklist',
    generatedAt: new Date().toISOString(),
    score: `${done}/${AUDITOR_CHECKLIST.length} (${Math.round((done / AUDITOR_CHECKLIST.length) * 100)}%)`,
    items: AUDITOR_CHECKLIST.map(i => ({ ...i, verified: !!CHECKLIST_STATE[i.id] }))
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'smart-contract-security-checklist.json';
  a.click();
}

function renderSecurityChecklist() {
  const wrap = document.getElementById('checklist-container');
  if (!wrap) return;
  const done = AUDITOR_CHECKLIST.filter(i => CHECKLIST_STATE[i.id]).length;
  const pct = Math.round((done / AUDITOR_CHECKLIST.length) * 100);
  const scoreEl = document.getElementById('checklist-score');
  if (scoreEl) scoreEl.textContent = `${done} / ${AUDITOR_CHECKLIST.length} Verified (${pct}%)`;
  const barEl = document.getElementById('checklist-bar');
  if (barEl) barEl.style.width = `${pct}%`;

  const cats = [...new Set(AUDITOR_CHECKLIST.map(i => i.cat))];
  wrap.innerHTML = cats
    .map(cat => {
      const rows = AUDITOR_CHECKLIST.filter(i => i.cat === cat)
        .map(item => {
          const chk = !!CHECKLIST_STATE[item.id];
          const tagCls = item.sev === 'CRITICAL' ? 'red' : item.sev === 'HIGH' ? 'amber' : 'sky';
          return `<label class="chk-row ${chk ? 'checked' : ''}">
            <input type="checkbox" ${chk ? 'checked' : ''} onchange="toggleChecklistItem('${item.id}')" />
            <span class="lab-tag ${tagCls}">${item.sev}</span>
            <span style="flex:1;">${item.title}</span>
          </label>`;
        })
        .join('');
      return `<div class="card" style="margin-bottom:12px;">
        <div class="side-heading" style="margin-bottom:10px;color:var(--sky);">${cat}</div>
        ${rows}
      </div>`;
    })
    .join('');
}

// =========================================================================
// CONTRIBUTE MODAL (ADD NEW SCENARIO VIA SOLIDITY FORM OR JSON)
// =========================================================================
function openContributeModal() {
  document.getElementById('contribute-modal')?.classList.remove('hidden');
  const n = document.getElementById('contrib-notice');
  if (n) n.className = 'notice';
}

function closeContributeModal() {
  document.getElementById('contribute-modal')?.classList.add('hidden');
}

function switchContribTab(tab) {
  document.getElementById('ctab-form')?.classList.toggle('active', tab === 'form');
  document.getElementById('ctab-json')?.classList.toggle('active', tab === 'json');
  document.getElementById('cpane-form')?.classList.toggle('hidden', tab !== 'form');
  document.getElementById('cpane-json')?.classList.toggle('hidden', tab !== 'json');
}

function buildScenarioObjectFromForm() {
  const title = document.getElementById('c-title').value.trim();
  const num = document.getElementById('c-num').value.trim() || '05 · SWC-115';
  const revertReason = document.getElementById('c-revert').value.trim() || 'AuthError: msg.sender != owner';
  const vulnSolidity = document.getElementById('c-vuln-code').value;
  const safeSolidity = document.getElementById('c-safe-code').value;
  const rootCauseVuln = document.getElementById('c-root-vuln').value.trim();
  const rootCauseFix = document.getElementById('c-root-fix').value.trim();
  const id = title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 28) || 'custom-exploit';

  return {
    id,
    num,
    shortName: title.split('(')[0].trim().slice(0, 22),
    title,
    subtitle: 'Community-contributed modular Web3 vulnerability scenario.',
    simulatorType: 'custom',
    revertReason,
    rootCauseVuln,
    rootCauseFix,
    vulnSolidity,
    safeSolidity
  };
}

function previewContributedScenario(fromJsonTab = false) {
  try {
    const obj = fromJsonTab
      ? JSON.parse(document.getElementById('c-raw-json').value)
      : buildScenarioObjectFromForm();
    if (!obj.title) throw new Error('Senaryo başlığı gerekli.');

    const saved = JSON.parse(localStorage.getItem(CUSTOM_SCENARIOS_KEY) || '[]').filter(x => x.id !== obj.id);
    saved.push(obj);
    localStorage.setItem(CUSTOM_SCENARIOS_KEY, JSON.stringify(saved));

    const sc = registerModularScenario(obj);
    renderDynamicScenarioTabs();
    closeContributeModal();
    navigate('lab');
    selectScenario(sc.id);
    toast(true, `Yeni senaryo "${sc.shortName}" canlı simülatöre eklendi!`);
  } catch (e) {
    showNotice('contrib-notice', false, `Hata: ${e.message}`);
  }
}

function downloadContributedJson() {
  const obj = buildScenarioObjectFromForm();
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `${obj.id}.scenario.json`;
  a.click();
  toast(true, `${obj.id}.scenario.json indirildi — web/scenarios/registry.json dosyasına ekleyip PR açabilirsin!`);
}

// Load modular JSON registry + locally contributed custom scenarios on startup
(async function loadModularRegistry() {
  try {
    const r = await fetch('/scenarios/registry.json');
    if (r.ok) {
      const reg = await r.json();
      if (Array.isArray(reg.scenarios)) {
        reg.scenarios.forEach(registerModularScenario);
      }
    }
  } catch {}
  try {
    const custom = JSON.parse(localStorage.getItem(CUSTOM_SCENARIOS_KEY) || '[]');
    if (Array.isArray(custom)) custom.forEach(registerModularScenario);
  } catch {}

  renderDynamicScenarioTabs();
  renderSecurityChecklist();
  renderProgress();
})();
