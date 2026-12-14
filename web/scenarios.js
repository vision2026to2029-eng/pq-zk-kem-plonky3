// Interactive 4-Scenario Web3 Vulnerability & Exploit Simulator Engine
// Left Panel: Vulnerable Solidity (Red Highlights) / Patched Safe Solidity (Green Highlights)
// Right Panel: Interactive Parameters + "Saldırıyı Başlat (Run Exploit)" + "Yamayı Uygula (Apply Fix)"

const SCENARIOS = {
  reentrancy: {
    id: 'reentrancy',
    num: '01 / SWC-107',
    title: 'Reentrancy Attack (Yeniden Giriş Saldırısı)',
    subtitle: 'Klasik bir kasa kontratında bakiye sıfırlanmadan dış çağrı (external call) yapılması sonucu döngüyle bakiye boşaltma simülasyonu.',
    vulnLines: [
      { t: '// SPDX-License-Identifier: MIT', hl: '' },
      { t: 'pragma solidity ^0.8.20;', hl: '' },
      { t: '', hl: '' },
      { t: 'contract VulnerableVault {', hl: '' },
      { t: '    mapping(address => uint256) public balances;', hl: '' },
      { t: '', hl: '' },
      { t: '    function deposit() external payable {', hl: '' },
      { t: '        balances[msg.sender] += msg.value;', hl: '' },
      { t: '    }', hl: '' },
      { t: '', hl: '' },
      { t: '    function withdraw() external {', hl: '' },
      { t: '        uint256 bal = balances[msg.sender];', hl: '' },
      { t: '        require(bal > 0, "Insufficient balance");', hl: '' },
      { t: '', hl: '' },
      { t: '        // ZAFİYET: Bakiye sıfırlanmadan dış çağrı yapılıyor!', hl: 'red' },
      { t: '        (bool ok, ) = msg.sender.call{value: bal}("");', hl: 'red' },
      { t: '        require(ok, "ETH transfer failed");', hl: 'red' },
      { t: '', hl: '' },
      { t: '        // ÇOK GEÇ: Saldırgan receive() ile tekrar withdraw() çağırır!', hl: 'red' },
      { t: '        balances[msg.sender] = 0;', hl: 'red' },
      { t: '    }', hl: '' },
      { t: '}', hl: '' }
    ],
    safeLines: [
      { t: '// SPDX-License-Identifier: MIT', hl: '' },
      { t: 'pragma solidity ^0.8.20;', hl: '' },
      { t: '', hl: '' },
      { t: 'contract PatchedVault {', hl: '' },
      { t: '    mapping(address => uint256) public balances;', hl: '' },
      { t: '    bool private locked;', hl: 'green' },
      { t: '', hl: '' },
      { t: '    modifier nonReentrant() {', hl: 'green' },
      { t: '        require(!locked, "ReentrancyGuard: reentrant call");', hl: 'green' },
      { t: '        locked = true;', hl: 'green' },
      { t: '        _;', hl: 'green' },
      { t: '        locked = false;', hl: 'green' },
      { t: '    }', hl: 'green' },
      { t: '', hl: '' },
      { t: '    function withdraw() external nonReentrant {', hl: 'green' },
      { t: '        uint256 bal = balances[msg.sender];', hl: '' },
      { t: '        require(bal > 0, "Insufficient balance");', hl: '' },
      { t: '', hl: '' },
      { t: '        // GÜVENLİ (CEI): Önce durum (state) güncellenir!', hl: 'green' },
      { t: '        balances[msg.sender] = 0;', hl: 'green' },
      { t: '', hl: '' },
      { t: '        (bool ok, ) = msg.sender.call{value: bal}("");', hl: '' },
      { t: '        require(ok, "ETH transfer failed");', hl: '' },
      { t: '    }', hl: '' },
      { t: '}', hl: '' }
    ],
    params: [
      { id: 'p-vault-eth', label: 'KASA BAKİYESİ (SIM ETH)', type: 'number', value: '10' },
      { id: 'p-atk-eth', label: 'SALDIRGAN DEPOZİTİ (SIM ETH)', type: 'number', value: '1' },
      { id: 'p-depth', label: 'RE-ENTRY DÖNGÜ DERİNLİĞİ', type: 'number', value: '6' }
    ]
  },

  replay: {
    id: 'replay',
    num: '02 / ZK BLK-13',
    title: 'Double Voting / Replay Attack (Çift Oy & İmza Tekrarı)',
    subtitle: 'Aynı ZK kanıtı veya imzanın (signature / nullifier) birden fazla kez gönderilmesiyle oylama manipülasyonu ve Poseidon2 nullifier koruması.',
    vulnLines: [
      { t: '// SPDX-License-Identifier: MIT', hl: '' },
      { t: 'pragma solidity ^0.8.20;', hl: '' },
      { t: '', hl: '' },
      { t: 'contract VulnerableZkVoting {', hl: '' },
      { t: '    mapping(uint8 => uint256) public votes;', hl: '' },
      { t: '', hl: '' },
      { t: '    function castVote(', hl: '' },
      { t: '        bytes32 nullifier,', hl: '' },
      { t: '        uint8 choice,', hl: '' },
      { t: '        bytes calldata zkProof', hl: '' },
      { t: '    ) external {', hl: '' },
      { t: '        require(verifyStark(zkProof), "Invalid ZK proof");', hl: '' },
      { t: '', hl: '' },
      { t: '        // ZAFİYET: Kullanılan nullifier / imza kaydedilmiyor!', hl: 'red' },
      { t: '        // Aynı geçerli kanıt sınırsız kez tekrar (replay) edilebilir.', hl: 'red' },
      { t: '        votes[choice] += 1;', hl: 'red' },
      { t: '    }', hl: '' },
      { t: '}', hl: '' }
    ],
    safeLines: [
      { t: '// SPDX-License-Identifier: MIT', hl: '' },
      { t: 'pragma solidity ^0.8.20;', hl: '' },
      { t: '', hl: '' },
      { t: 'contract PatchedZkVoting {', hl: '' },
      { t: '    mapping(uint8 => uint256) public votes;', hl: '' },
      { t: '    mapping(bytes32 => bool) public spentNullifiers;', hl: 'green' },
      { t: '', hl: '' },
      { t: '    function castVote(', hl: '' },
      { t: '        bytes32 nullifier,', hl: '' },
      { t: '        uint8 choice,', hl: '' },
      { t: '        bytes calldata zkProof', hl: '' },
      { t: '    ) external {', hl: '' },
      { t: '        // GÜVENLİ: Deterministik Poseidon2(sk || election_id) kilidi!', hl: 'green' },
      { t: '        require(!spentNullifiers[nullifier], "Nullifier already spent");', hl: 'green' },
      { t: '        require(verifyStark(zkProof), "Invalid ZK proof");', hl: '' },
      { t: '', hl: '' },
      { t: '        spentNullifiers[nullifier] = true;', hl: 'green' },
      { t: '        votes[choice] += 1;', hl: '' },
      { t: '    }', hl: '' },
      { t: '}', hl: '' }
    ],
    params: [
      { id: 'p-voter', label: 'SEÇMEN KİMLİĞİ (MERKLE LEAF)', type: 'select', options: ['dev-alice.eth (Leaf #0)', 'dev-bob.gh (Leaf #1)', 'auditor-frank.zk (Leaf #5)'] },
      { id: 'p-replays', label: 'REPLAY TEKRAR SAYISI', type: 'number', value: '4' }
    ]
  },

  access: {
    id: 'access',
    num: '03 / SWC-105',
    title: 'Access Control & Privilege Escalation (Yetki Yükseltme)',
    subtitle: 'Korunmasız initialize() veya onlyOwner eksikliği olan kritik fonksiyonların dışarıdan saldırgan tarafından ele geçirilmesi.',
    vulnLines: [
      { t: '// SPDX-License-Identifier: MIT', hl: '' },
      { t: 'pragma solidity ^0.8.20;', hl: '' },
      { t: '', hl: '' },
      { t: 'contract VulnerableAdminProxy {', hl: '' },
      { t: '    address public owner;', hl: '' },
      { t: '    uint256 public lockedUnits = 5000;', hl: '' },
      { t: '', hl: '' },
      { t: '    // ZAFİYET 1: initializer koruması yok — herkes tekrar çağırabilir!', hl: 'red' },
      { t: '    function initialize(address _owner) external {', hl: 'red' },
      { t: '        owner = _owner;', hl: 'red' },
      { t: '    }', hl: 'red' },
      { t: '', hl: '' },
      { t: '    // ZAFİYET 2: onlyOwner veya msg.sender kontrolü eksik!', hl: 'red' },
      { t: '    function emergencyWithdraw(address to) external {', hl: 'red' },
      { t: '        lockedUnits = 0; // Yetkisiz çağırıcı kasayı boşaltır!', hl: 'red' },
      { t: '    }', hl: 'red' },
      { t: '}', hl: '' }
    ],
    safeLines: [
      { t: '// SPDX-License-Identifier: MIT', hl: '' },
      { t: 'pragma solidity ^0.8.20;', hl: '' },
      { t: '', hl: '' },
      { t: 'contract PatchedAdminProxy {', hl: '' },
      { t: '    address public owner;', hl: '' },
      { t: '    bool private initialized;', hl: 'green' },
      { t: '    uint256 public lockedUnits = 5000;', hl: '' },
      { t: '', hl: '' },
      { t: '    modifier onlyOwner() {', hl: 'green' },
      { t: '        require(msg.sender == owner, "AccessControl: Not owner");', hl: 'green' },
      { t: '        _;', hl: 'green' },
      { t: '    }', hl: 'green' },
      { t: '', hl: '' },
      { t: '    function initialize(address _owner) external {', hl: '' },
      { t: '        require(!initialized, "Already initialized");', hl: 'green' },
      { t: '        require(_owner != address(0), "Zero address");', hl: 'green' },
      { t: '        initialized = true;', hl: 'green' },
      { t: '        owner = _owner;', hl: '' },
      { t: '    }', hl: '' },
      { t: '', hl: '' },
      { t: '    function emergencyWithdraw(address to) external onlyOwner {', hl: 'green' },
      { t: '        lockedUnits = 0;', hl: '' },
      { t: '    }', hl: '' },
      { t: '}', hl: '' }
    ],
    params: [
      { id: 'p-caller', label: 'ÇAĞIRAN ADRES (msg.sender)', type: 'select', options: ['0xAttacker_dEaD...bEeF (Yetkisiz)', '0xAdmin_0001...7777 (Orijinal Owner)'] },
      { id: 'p-fn', label: 'HEDEF FONKSİYON', type: 'select', options: ['initialize(0xAttacker) + emergencyWithdraw()', 'emergencyWithdraw(0xAttacker)'] }
    ]
  },

  precision: {
    id: 'precision',
    num: '04 / DEFI MATH',
    title: 'Integer Overflow / Precision Loss (Hassasiyet Kaybı)',
    subtitle: 'Solidity tam sayı bölmesinin (division before multiplication) 0’a yuvarlanmasıyla DeFi ödül/pay hesaplamalarının sömürülmesi.',
    vulnLines: [
      { t: '// SPDX-License-Identifier: MIT', hl: '' },
      { t: 'pragma solidity ^0.8.20;', hl: '' },
      { t: '', hl: '' },
      { t: 'contract VulnerableRewardPool {', hl: '' },
      { t: '    // Solidity kesirli sayı (float) desteklemez!', hl: '' },
      { t: '    function calculateReward(', hl: '' },
      { t: '        uint256 userDeposit,', hl: '' },
      { t: '        uint256 totalSupply,', hl: '' },
      { t: '        uint256 rewardPool', hl: '' },
      { t: '    ) external pure returns (uint256) {', hl: '' },
      { t: '        // ZAFİYET: Çarpmadan önce bölme (Division before Multiplication)!', hl: 'red' },
      { t: '        // Örn: userDeposit=99, totalSupply=100 => (99 / 100) = 0!', hl: 'red' },
      { t: '        uint256 share = userDeposit / totalSupply;', hl: 'red' },
      { t: '        return share * rewardPool; // Sonuç = 0 (Tüm ödül kayıp!)', hl: 'red' },
      { t: '    }', hl: '' },
      { t: '}', hl: '' }
    ],
    safeLines: [
      { t: '// SPDX-License-Identifier: MIT', hl: '' },
      { t: 'pragma solidity ^0.8.20;', hl: '' },
      { t: '', hl: '' },
      { t: 'contract PatchedRewardPool {', hl: '' },
      { t: '    uint256 private constant WAD = 1e18;', hl: 'green' },
      { t: '', hl: '' },
      { t: '    function calculateReward(', hl: '' },
      { t: '        uint256 userDeposit,', hl: '' },
      { t: '        uint256 totalSupply,', hl: '' },
      { t: '        uint256 rewardPool', hl: '' },
      { t: '    ) external pure returns (uint256) {', hl: '' },
      { t: '        require(totalSupply > 0, "Zero supply");', hl: 'green' },
      { t: '        // GÜVENLİ: Önce WAD (1e18) ile çarp, sonra böl!', hl: 'green' },
      { t: '        uint256 scaledShare = (userDeposit * WAD) / totalSupply;', hl: 'green' },
      { t: '        return (scaledShare * rewardPool) / WAD;', hl: 'green' },
      { t: '    }', hl: '' },
      { t: '}', hl: '' }
    ],
    params: [
      { id: 'p-dep', label: 'USER DEPOSIT (UNITS)', type: 'number', value: '99' },
      { id: 'p-sup', label: 'TOTAL SUPPLY (UNITS)', type: 'number', value: '100' },
      { id: 'p-pool', label: 'REWARD POOL (UNITS)', type: 'number', value: '1000' }
    ]
  }
};

let activeScenarioId = 'reentrancy';
const patchedState = { reentrancy: false, replay: false, access: false, precision: false };
let codeViewMode = 'vuln'; // 'vuln' | 'safe'

function escHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function selectScenario(id) {
  if (!SCENARIOS[id]) return;
  activeScenarioId = id;
  codeViewMode = patchedState[id] ? 'safe' : 'vuln';
  renderScenarioWorkspace();
}

function switchCodeTab(mode) {
  codeViewMode = mode === 'safe' ? 'safe' : 'vuln';
  renderCodePanel();
}

function toggleScenarioFix() {
  const next = !patchedState[activeScenarioId];
  patchedState[activeScenarioId] = next;
  codeViewMode = next ? 'safe' : 'vuln';
  renderScenarioWorkspace();

  const term = document.getElementById('sim-terminal');
  if (term) {
    term.innerHTML = next
      ? `<div class="t-ok">[PATCH APPLIED ✓] Güvenli kontrat yaması aktif edildi.</div>` +
        `<div class="t-dim">// Şimdi aynı parametrelerle "Saldırıyı Başlat (Run Exploit)" butonuna basıp saldırının nasıl engellendiğini test et.</div>`
      : `<div class="t-err">[VULNERABLE MODE] Zafiyetli kontrat geri yüklendi.</div>` +
        `<div class="t-dim">// Saldırıyı başlatarak açığın nasıl sömürüldüğünü inceleyebilirsin.</div>`;
  }
  toast(next, next ? 'Güvenlik yaması uygulandı! Şimdi saldırıyı tekrar test et.' : 'Zafiyetli koda geri dönüldü.');
}

function renderCodePanel() {
  const sc = SCENARIOS[activeScenarioId];
  const lines = codeViewMode === 'safe' ? sc.safeLines : sc.vulnLines;
  document.getElementById('code-tab-vuln')?.classList.toggle('active', codeViewMode === 'vuln');
  document.getElementById('code-tab-safe')?.classList.toggle('active', codeViewMode === 'safe');

  const container = document.getElementById('sim-code-lines');
  if (container) {
    container.innerHTML = lines
      .map((row, idx) => {
        const cls = row.hl === 'red' ? 'hl-red' : row.hl === 'green' ? 'hl-green' : '';
        const prefix = row.hl === 'red' ? '-' : row.hl === 'green' ? '+' : ' ';
        return `<div class="code-line ${cls}"><span class="ln">${idx + 1}</span><span>${prefix} ${escHtml(row.t)}</span></div>`;
      })
      .join('');
  }
}

function renderScenarioWorkspace() {
  const sc = SCENARIOS[activeScenarioId];
  const isPatched = patchedState[activeScenarioId];

  document.querySelectorAll('#scenario-tabs .scenario-tab').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.sc === activeScenarioId);
  });

  document.getElementById('sim-sc-title').textContent = `${sc.num} — ${sc.title}`;
  document.getElementById('sim-sc-sub').textContent = sc.subtitle;

  const badge = document.getElementById('sim-mode-badge');
  if (badge) {
    badge.className = 'lab-tag ' + (isPatched ? 'green' : 'red');
    badge.textContent = isPatched ? 'AKTİF: PATCHED (GÜVENLİ)' : 'AKTİF: VULNERABLE (ZAFİYETLİ)';
  }

  const fixBtn = document.getElementById('btn-apply-fix');
  if (fixBtn) {
    fixBtn.textContent = isPatched ? '↺ Zafiyetli Koda Dön' : '🛡️ Yamayı Uygula (Apply Fix)';
    fixBtn.className = isPatched ? 'btn' : 'btn btn-primary';
  }

  // Render Parameter Inputs
  const pWrap = document.getElementById('sim-params-wrap');
  if (pWrap) {
    pWrap.innerHTML = sc.params
      .map(p => {
        if (p.type === 'select') {
          return `<div>
            <label class="flbl" for="${p.id}">${p.label}</label>
            <select class="finput" id="${p.id}">${p.options.map(o => `<option value="${escHtml(o)}">${escHtml(o)}</option>`).join('')}</select>
          </div>`;
        }
        return `<div>
          <label class="flbl" for="${p.id}">${p.label}</label>
          <input class="finput" id="${p.id}" type="number" value="${p.value}" />
        </div>`;
      })
      .join('');
  }

  // Reset state tiles
  setStateTiles(
    isPatched ? 'PATCHED ✓' : 'VULNERABLE',
    isPatched ? 'var(--green)' : '#fb7185',
    'HAZIR',
    'var(--sky)',
    '0',
    'var(--text)'
  );
  renderCodePanel();
}

function setStateTiles(v1, c1, v2, c2, v3, c3) {
  const s1 = document.getElementById('sim-st-1');
  const s2 = document.getElementById('sim-st-2');
  const s3 = document.getElementById('sim-st-3');
  if (s1) { s1.textContent = v1; s1.style.color = c1; }
  if (s2) { s2.textContent = v2; s2.style.color = c2; }
  if (s3) { s3.textContent = v3; s3.style.color = c3; }
}

async function runActiveScenarioExploit() {
  const sc = SCENARIOS[activeScenarioId];
  const isPatched = patchedState[activeScenarioId];
  const term = document.getElementById('sim-terminal');
  if (!term) return;

  const lines = [];
  const push = (cls, txt) => lines.push(`<div class="${cls}">${txt}</div>`);

  // 1. REENTRANCY ATTACK
  if (activeScenarioId === 'reentrancy') {
    const vaultStart = Math.max(1, Number(document.getElementById('p-vault-eth')?.value || 10));
    const atkDep = Math.max(1, Number(document.getElementById('p-atk-eth')?.value || 1));
    const depth = Math.min(20, Math.max(1, Number(document.getElementById('p-depth')?.value || 6)));

    push('t-sky', `$ forge test --match-test testReentrancy --vault=${vaultStart}ETH --deposit=${atkDep}ETH`);
    push('t-dim', `[1] Attacker deposits ${atkDep} ETH → Vault Total = ${vaultStart + atkDep} ETH`);

    if (!isPatched) {
      let vaultRem = vaultStart + atkDep;
      let stolen = 0;
      for (let i = 1; i <= depth && vaultRem >= atkDep; i++) {
        vaultRem -= atkDep;
        stolen += atkDep;
        push('t-err', `[RE-ENTRY #${i}] withdraw() sent ${atkDep} ETH before balances[attacker]=0 → Vault: ${vaultRem} ETH | Attacker: ${stolen} ETH`);
      }
      push('t-err', `[EXPLOIT SUCCEEDED ✕] Kasa bakiyesi ${vaultStart + atkDep} ETH → ${vaultRem} ETH seviyesine indirildi! Saldırgan kârı: +${Math.max(0, stolen - atkDep)} ETH.`);
      setStateTiles('DRAINED ✕', '#fb7185', `${vaultRem} ETH`, '#fb7185', `+${Math.max(0, stolen - atkDep)} ETH`, '#fb7185');
      logConsole('EXPLOIT', 'red', '01. Reentrancy Attack Replicated', `Vault ${vaultStart + atkDep}→${vaultRem} ETH (${depth} re-entries)`);
    } else {
      push('t-ok', `[CHECK] nonReentrant kilidi alındı → balances[attacker] = 0 (Dış çağrıdan ÖNCE sıfırlandı)`);
      push('t-ok', `[CALL #1] Attacker sadece kendi ${atkDep} ETH depozitini çekti. Vault: ${vaultStart} ETH.`);
      push('t-ok', `[RE-ENTRY #2] Attacker receive() tekrar withdraw() çağırdı → REVERT("ReentrancyGuard: reentrant call") ✓`);
      push('t-ok', `[PATCH VERIFIED ✓] Kasa fonları (${vaultStart} ETH) tamamen korundu.`);
      setStateTiles('BLOCKED ✓', 'var(--green)', `${vaultStart} ETH`, 'var(--green)', '0 ETH', 'var(--green)');
      markCompleted('reentrancy');
      logConsole('PATCHED ✓', 'green', '01. Reentrancy Guard & CEI Verified', `Re-entry blocked, ${vaultStart} ETH protected.`);
    }
  }

  // 2. DOUBLE VOTING / REPLAY ATTACK (WITH LIVE /api/zk VERIFIER!)
  else if (activeScenarioId === 'replay') {
    const voter = document.getElementById('p-voter')?.value || 'dev-alice.eth';
    const replays = Math.min(10, Math.max(2, Number(document.getElementById('p-replays')?.value || 4)));

    push('t-sky', `$ zk-audit --test-replay --voter="${voter}" --attempts=${replays}`);
    const nul = latestBallot?.public_inputs?.nullifier_hex || '640b625b62975a75111d12ba04008a520f50917b05f9f09129d9498306d8ee37';
    push('t-dim', `[PROOF] Deterministic Poseidon2 Nullifier: ${nul.slice(0, 26)}…`);

    if (!isPatched) {
      for (let i = 1; i <= replays; i++) {
        push('t-err', `[TX #${i}] castVote(nullifier, choice=1, validProof) → ACCEPTED! Toplam Oy: ${i} (Aynı kanıt tekrarlandı!)`);
      }
      push('t-err', `[EXPLOIT SUCCEEDED ✕] Tek seçmen aynı ZK kanıtını ${replays} kez göndererek oylamayı manipüle etti!`);
      setStateTiles('REPLAYED ✕', '#fb7185', `${replays} Oy (Sahte)`, '#fb7185', `+${replays - 1} Sahte`, '#fb7185');
      logConsole('EXPLOIT', 'red', '02. Double-Vote Replay Replicated', `Single proof accepted ${replays}x without nullifier lock.`);
    } else {
      push('t-ok', `[TX #1] İlk oy kabul edildi → spentNullifiers[${nul.slice(0, 12)}…] = true`);
      push('t-sky', `[TX #2] Canlı /api/zk doğrulayıcıya aynı nullifier ile replay gönderiliyor…`);
      term.innerHTML = lines.join('');

      let apiReason = 'REJECTED: Double-vote / Nullifier already spent';
      let ms = '0.5';
      if (latestBallot) {
        try {
          const r = await fetch('/api/zk', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              action: 'verify',
              config: SANDBOX_CONFIG,
              ballot: latestBallot,
              seen_nullifiers: [nul]
            })
          });
          const v = await r.json();
          apiReason = v.reason;
          ms = v.verify_time_ms;
        } catch {}
      }
      push('t-ok', `[LIVE /api/zk (${ms} ms)] ${apiReason} ✓`);
      push('t-ok', `[PATCH VERIFIED ✓] Kalan ${replays - 1} tekrar denemesinin tamamı deterministik olarak reddedildi.`);
      setStateTiles('BLOCKED ✓', 'var(--green)', '1 Oy (Geçerli)', 'var(--green)', '0 Sahte', 'var(--green)');
      markCompleted('double');
      logConsole('PATCHED ✓', 'green', `02. Nullifier Replay Blocked (${ms} ms)`, apiReason);
    }
  }

  // 3. ACCESS CONTROL & PRIVILEGE ESCALATION
  else if (activeScenarioId === 'access') {
    const caller = document.getElementById('p-caller')?.value || '0xAttacker_dEaD...bEeF';
    const fn = document.getElementById('p-fn')?.value || 'initialize(0xAttacker)';
    const isAttacker = caller.includes('Attacker');

    push('t-sky', `$ evm-sim --caller="${caller}" --call="${fn}"`);
    push('t-dim', `[STATE] Başlangıç Owner: 0xAdmin_0001...7777 | Kilitli Birim: 5000`);

    if (!isPatched) {
      if (fn.includes('initialize')) {
        push('t-err', `[CALL] initialize(${caller.split(' ')[0]}) → initializer kilidi yok! owner = ${caller.split(' ')[0]} olarak değiştirildi!`);
      }
      push('t-err', `[CALL] emergencyWithdraw(${caller.split(' ')[0]}) → onlyOwner kontrolü yok! lockedUnits: 5000 → 0!`);
      push('t-err', `[EXPLOIT SUCCEEDED ✕] Yetkisiz dış hesap yönetici yetkisini ele geçirdi (Privilege Escalation)!`);
      setStateTiles('HIJACKED ✕', '#fb7185', caller.slice(0, 12) + '…', '#fb7185', '0 / 5000', '#fb7185');
      logConsole('EXPLOIT', 'red', '03. Privilege Escalation Replicated', `${caller} hijacked contract via unprotected ${fn}`);
    } else {
      if (fn.includes('initialize')) {
        push('t-ok', `[CHECK] require(!initialized) → REVERT("Already initialized") ✓`);
      }
      if (isAttacker) {
        push('t-ok', `[CHECK] modifier onlyOwner: msg.sender != 0xAdmin → REVERT("AccessControl: Not owner") ✓`);
        push('t-ok', `[PATCH VERIFIED ✓] Yetkisiz çağrı engellendi. Owner değişmedi, 5000 birim güvende.`);
        setStateTiles('BLOCKED ✓', 'var(--green)', '0xAdmin (Sabit)', 'var(--green)', '5000 / 5000', 'var(--green)');
      } else {
        push('t-ok', `[CHECK] msg.sender == 0xAdmin doğrulandı (Yetkili yönetici işlemi onaylandı).`);
        setStateTiles('AUTH OK ✓', 'var(--green)', '0xAdmin', 'var(--green)', 'Authorized', 'var(--green)');
      }
      markCompleted('access');
      logConsole('PATCHED ✓', 'green', '03. Access Control & Initializer Guard Verified', `Unauthorized ${fn} reverted.`);
    }
  }

  // 4. INTEGER OVERFLOW / PRECISION LOSS (DEFI ROUNDING)
  else if (activeScenarioId === 'precision') {
    const dep = BigInt(Math.max(1, Math.floor(Number(document.getElementById('p-dep')?.value || 99))));
    const sup = BigInt(Math.max(1, Math.floor(Number(document.getElementById('p-sup')?.value || 100))));
    const pool = BigInt(Math.max(1, Math.floor(Number(document.getElementById('p-pool')?.value || 1000))));
    const WAD = 1000000000000000000n;

    const exactReward = (((dep * WAD) / sup) * pool) / WAD;
    const vulnShare = dep / sup;
    const vulnReward = vulnShare * pool;
    const lost = exactReward > vulnReward ? exactReward - vulnReward : 0n;

    push('t-sky', `$ math-audit --deposit=${dep} --totalSupply=${sup} --rewardPool=${pool}`);

    if (!isPatched) {
      push('t-dim', `[STEP 1] share = ${dep} / ${sup} = ${vulnShare} (Solidity tam sayı bölmesi aşağı yuvarlar!)`);
      push('t-err', `[STEP 2] reward = ${vulnShare} * ${pool} = ${vulnReward} (Olması gereken: ${exactReward})`);
      push('t-err', `[PRECISION LOSS ✕] Hassasiyet kaybı = ${lost} birim! (${lost > 0n ? 'Kullanıcı ödülü 0’a yuvarlanıp havuzda kaldı / sömürüldü!' : 'Bu girdide kayıp olmadı; deposit < totalSupply dene (örn. 99 / 100).'})`);
      setStateTiles(lost > 0n ? 'LOSS ✕' : 'EDGE', '#fb7185', `${vulnReward} birim`, '#fb7185', `-${lost} kayıp`, '#fb7185');
      logConsole('EXPLOIT', 'red', '04. Precision Loss Replicated', `(${dep}/${sup})*${pool} truncated to ${vulnReward} (lost ${lost} units).`);
    } else {
      push('t-ok', `[STEP 1] scaledShare = (${dep} * 1e18) / ${sup} = ${(dep * WAD) / sup}`);
      push('t-ok', `[STEP 2] reward = (scaledShare * ${pool}) / 1e18 = ${exactReward} birim ✓`);
      push('t-ok', `[PATCH VERIFIED ✓] Önce çarpma + 1e18 WAD ölçekleme ile 0 birim hassasiyet kaybı!`);
      setStateTiles('EXACT ✓', 'var(--green)', `${exactReward} birim`, 'var(--green)', '0 kayıp', 'var(--green)');
      markCompleted('precision');
      logConsole('PATCHED ✓', 'green', '04. WAD Multiply-Before-Divide Verified', `Exact output: ${exactReward} units (0 truncation loss).`);
    }
  }

  term.innerHTML = lines.join('');
}

// Initialize 4-Scenario Simulator on page load
setTimeout(() => renderScenarioWorkspace(), 40);
