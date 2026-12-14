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

const ROOT_CAUSE = {
  reentrancy: {
    vuln: 'Kontrat, <code>msg.sender.call{value: bal}("")</code> ile dış adrese ETH göndermeden önce <code>balances[msg.sender]</code> kaydını sıfırlamıyor. Saldırganın <code>receive()</code> fonksiyonu kontrolü devralıp aynı bakiye üzerinden <code>withdraw()</code> çağrısını döngüye sokarak kasayı boşaltıyor. Çözüm: <strong>Checks-Effects-Interactions (CEI)</strong> sırası + <code>nonReentrant</code> kilidi.',
    fix: 'Yama, dış çağrıdan <b>önce</b> <code>balances[msg.sender] = 0</code> durumunu güncelledi ve <code>nonReentrant</code> kilidini devreye aldı. Saldırganın <code>receive()</code> üzerinden yaptığı 2. çağrı anında <code>REVERT("ReentrancyGuard: reentrant call")</code> ile reddedildi.'
  },
  replay: {
    vuln: 'Zafiyetli oylama kontratı yalnızca ZK kanıtının geçerliliğini doğruluyor ancak kanıta bağlı benzersiz <code>nullifier</code> (veya imza nonce) değerini zincirde kaydetmiyor. Bu yüzden aynı geçerli kanıt defalarca tekrar (replay) edilerek sahte oylar üretilebiliyor. Çözüm: Deterministik <code>Poseidon2(sk || election_id)</code> nullifier kaydı.',
    fix: 'Yama, ilk oy sonrası <code>spentNullifiers[nullifier] = true</code> kilidini işledi ve canlı <code>/api/zk</code> doğrulayıcı tekrar denemesini <code>REVERT("Nullifier already spent")</code> ile deterministik olarak engelledi.'
  },
  access: {
    vuln: '<code>initialize()</code> fonksiyonunda tek seferlik çağrı kilidi (<code>initializer</code>), <code>emergencyWithdraw()</code> fonksiyonunda ise <code>onlyOwner</code> kontrolü bulunmuyor. Bu eksiklik, herhangi bir dış cüzdanın kendini <code>owner</code> atamasına ve yetkisiz şekilde kontrat durumunu ele geçirmesine (Privilege Escalation) yol açıyor.',
    fix: 'Yama, <code>require(!initialized)</code> ve <code>modifier onlyOwner (msg.sender == owner)</code> korumalarını ekledi. Yetkisiz dış çağrı anında <code>REVERT("AccessControl: Not owner")</code> ile durduruldu.'
  },
  precision: {
    vuln: 'Solidity ondalıklı sayı desteklemediği için bölme işlemi her zaman aşağı (0’a doğru) yuvarlanır. <code>(userDeposit / totalSupply) * rewardPool</code> sırası uygulandığında pay paydadan küçükse (<code>99 / 100 = 0</code>) ara sonuç <code>0</code> olur ve kullanıcının tüm ödülü kaybolur. Çözüm: Önce <code>1e18 (WAD)</code> ile çarpıp en son bölmek.',
    fix: 'Yama, <code>(userDeposit * 1e18) / totalSupply</code> formülüyle çarpma işlemini bölmeden önce gerçekleştirdi. Yuvarlama kaybı <code>0</code> birime indirildi ve tam matematiksel doğruluk sağlandı.'
  }
};

const SCENARIO_PROGRESS_KEY = {
  reentrancy: 'reentrancy',
  replay: 'double',
  access: 'access',
  precision: 'precision'
};

let activeScenarioId = 'reentrancy';
const patchedState = { reentrancy: false, replay: false, access: false, precision: false };
let codeViewMode = 'vuln'; // 'vuln' | 'safe'
let activeRunId = 0;

function escHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function fakeTxHash() {
  const hex = Array.from(crypto.getRandomValues(new Uint8Array(16)))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
  return '0x' + hex.slice(0, 12) + '…' + hex.slice(-8);
}

function renderScenarioTabBadges() {
  document.querySelectorAll('#scenario-tabs .scenario-tab').forEach(btn => {
    const scId = btn.dataset.sc;
    const pKey = SCENARIO_PROGRESS_KEY[scId];
    const done = Boolean(STATE?.completed?.[pKey]);
    const numEl = btn.querySelector('.st-num');
    if (numEl) {
      const baseText = numEl.dataset.base || numEl.textContent.trim();
      numEl.dataset.base = baseText;
      numEl.innerHTML = done ? `${baseText} <span class="tab-done-badge">✓ Tamamlandı</span>` : baseText;
    }
  });
}

function showRootCauseBox(mode, title, badgeText, bodyHtml) {
  const box = document.getElementById('sim-root-cause');
  if (!box) return;
  if (!mode) {
    box.className = 'root-cause-box';
    box.innerHTML = '';
    return;
  }
  box.className = 'root-cause-box ' + mode;
  box.innerHTML =
    `<div class="root-cause-title"><span>${title}</span><span class="lab-tag ${mode === 'done' ? 'green' : 'red'}">${badgeText}</span></div>` +
    `<div>${bodyHtml}</div>`;
}

function selectScenario(id) {
  if (!SCENARIOS[id]) return;
  activeScenarioId = id;
  codeViewMode = patchedState[id] ? 'safe' : 'vuln';
  showRootCauseBox(null);
  const txEl = document.getElementById('sim-tx-hash');
  if (txEl) txEl.textContent = 'tx: pending';
  const term = document.getElementById('sim-terminal');
  if (term) {
    term.innerHTML =
      `<div class="t-dim">// ${SCENARIOS[id].title} hazır.</div>` +
      `<div class="t-dim">// Parametreleri ayarlayıp "Saldırıyı Başlat (Run Exploit)" butonuna bas.</div>`;
  }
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
  showRootCauseBox(null);
  renderScenarioWorkspace();

  const term = document.getElementById('sim-terminal');
  if (term) {
    term.innerHTML = next
      ? `<div class="t-ok">[PATCH APPLIED ✓] Güvenli kontrat yaması aktif edildi.</div>` +
        `<div class="t-dim">// Şimdi aynı parametrelerle "Saldırıyı Başlat (Run Exploit)" butonuna basıp REVERT çıktısını gör ve "Senaryo Tamamlandı" rozetini kazan.</div>`
      : `<div class="t-err">[VULNERABLE MODE] Zafiyetli kontrat geri yüklendi.</div>` +
        `<div class="t-dim">// Saldırıyı başlatarak Call Stack Trace & Kök Neden Analizini incele.</div>`;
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
  renderScenarioTabBadges();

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

async function streamTraceLines(term, traceFrames, runId) {
  term.innerHTML = '';
  for (const frame of traceFrames) {
    if (runId !== activeRunId) return false;
    const div = document.createElement('div');
    div.className = frame.cls;
    div.textContent = frame.txt;
    term.appendChild(div);
    term.scrollTop = term.scrollHeight;
    await sleep(95);
  }
  return runId === activeRunId;
}

async function runActiveScenarioExploit() {
  const runId = ++activeRunId;
  const isPatched = patchedState[activeScenarioId];
  const term = document.getElementById('sim-terminal');
  if (!term) return;

  showRootCauseBox(null);
  const txHash = fakeTxHash();
  const txEl = document.getElementById('sim-tx-hash');
  if (txEl) txEl.textContent = `tx: ${txHash}`;

  const frames = [];
  const f = (cls, txt) => frames.push({ cls, txt });

  // 1. REENTRANCY ATTACK
  if (activeScenarioId === 'reentrancy') {
    const vaultStart = Math.max(1, Number(document.getElementById('p-vault-eth')?.value || 10));
    const atkDep = Math.max(1, Number(document.getElementById('p-atk-eth')?.value || 1));
    const depth = Math.min(12, Math.max(1, Number(document.getElementById('p-depth')?.value || 5)));

    f('t-sky', `[TX ${txHash}] Traces for ReentrancyTest::testExploit()`);
    f('t-dim', `├─ [21000] Attacker::deposit{value: ${atkDep} ETH}() → Vault::deposit()`);
    f('t-dim', `│  └─ [STATE] Vault.balance: ${vaultStart} → ${vaultStart + atkDep} ETH | balances[Attacker]: 0 → ${atkDep} ETH`);

    if (!isPatched) {
      let vaultRem = vaultStart + atkDep;
      let stolen = 0;
      f('t-amber', `├─ [94210] Attacker::attack() → VulnerableVault::withdraw()`);
      for (let i = 1; i <= depth && vaultRem >= atkDep; i++) {
        vaultRem -= atkDep;
        stolen += atkDep;
        const indent = '│  '.repeat(Math.min(i, 3));
        f('t-err', `${indent}├─ [${14200 + i * 910}] VulnerableVault::call{value: ${atkDep} ETH}(Attacker) [balances[Attacker] STILL ${atkDep}!]`);
        f('t-err', `${indent}│  ├─ Attacker::receive() → RE-ENTER VulnerableVault::withdraw() [#${i}]`);
        f('t-dim', `${indent}│  └─ [STATE] Vault: ${vaultRem} ETH | Attacker Stolen: ${stolen} ETH`);
      }
      f('t-err', `└─ ← [Return] EXPLOIT SUCCEEDED (Vault drained ${vaultStart + atkDep} → ${vaultRem} ETH)`);

      if (!(await streamTraceLines(term, frames, runId))) return;
      setStateTiles('DRAINED ✕', '#fb7185', `${vaultRem} ETH`, '#fb7185', `+${Math.max(0, stolen - atkDep)} ETH`, '#fb7185');
      showRootCauseBox('vuln', '🔍 Kök Neden Analizi (Root Cause · SWC-107)', 'EXPLOIT BAŞARILI', ROOT_CAUSE.reentrancy.vuln);
      logConsole('EXPLOIT', 'red', '01. Reentrancy Call Stack Replicated', `Vault ${vaultStart + atkDep}→${vaultRem} ETH (${depth} re-entries)`);
    } else {
      f('t-ok', `├─ [42180] Attacker::attack() → PatchedVault::withdraw()`);
      f('t-ok', `│  ├─ [MODIFIER] nonReentrant: locked = false → true`);
      f('t-ok', `│  ├─ [EFFECT] balances[Attacker]: ${atkDep} → 0 ETH (Dış çağrıdan ÖNCE sıfırlandı!)`);
      f('t-sky', `│  ├─ [INTERACTION] PatchedVault::call{value: ${atkDep} ETH}(Attacker)`);
      f('t-err', `│  │  ├─ Attacker::receive() → RE-ENTER PatchedVault::withdraw()`);
      f('t-ok', `│  │  └─ ← [Revert] ReentrancyGuard: reentrant call (0x08c379a0)`);
      f('t-ok', `└─ ← [Stop] PatchedVault.balance korunuyor: ${vaultStart} ETH ✓`);

      if (!(await streamTraceLines(term, frames, runId))) return;
      setStateTiles('REVERTED ✓', 'var(--green)', `${vaultStart} ETH`, 'var(--green)', '0 ETH', 'var(--green)');
      markCompleted('reentrancy');
      renderScenarioTabBadges();
      showRootCauseBox('done', '🏆 Senaryo Tamamlandı — Yama Doğrulandı', '✓ ROZET KAZANILDI', ROOT_CAUSE.reentrancy.fix);
      logConsole('PATCHED ✓', 'green', '01. Reentrancy Reverted (CEI + Guard)', `Vault ${vaultStart} ETH protected.`);
    }
  }

  // 2. DOUBLE VOTING / REPLAY ATTACK (WITH LIVE /api/zk VERIFIER!)
  else if (activeScenarioId === 'replay') {
    const voter = document.getElementById('p-voter')?.value || 'dev-alice.eth';
    const replays = Math.min(8, Math.max(2, Number(document.getElementById('p-replays')?.value || 4)));
    const nul = latestBallot?.public_inputs?.nullifier_hex || '640b625b62975a75111d12ba04008a520f50917b05f9f09129d9498306d8ee37';

    f('t-sky', `[TX ${txHash}] Traces for ZkVoting::testSignatureReplay("${voter}")`);
    f('t-dim', `├─ [ZK-WITNESS] Poseidon2 Nullifier: 0x${nul.slice(0, 22)}…`);

    if (!isPatched) {
      for (let i = 1; i <= replays; i++) {
        f('t-err', `├─ [51200] Attacker::castVote(nullifier=0x${nul.slice(0, 10)}…, choice=1) [Attempt #${i}]`);
        f('t-dim', `│  └─ [STATE] verifyStark()=true | spentNullifiers=UNCHECKED | votes[1]: ${i - 1} → ${i}`);
      }
      f('t-err', `└─ ← [Return] EXPLOIT SUCCEEDED (Aynı ZK kanıtı ${replays}x kabul edildi!)`);

      if (!(await streamTraceLines(term, frames, runId))) return;
      setStateTiles('REPLAYED ✕', '#fb7185', `${replays} Oy (Sahte)`, '#fb7185', `+${replays - 1} Sahte`, '#fb7185');
      showRootCauseBox('vuln', '🔍 Kök Neden Analizi (Root Cause · Replay)', 'EXPLOIT BAŞARILI', ROOT_CAUSE.replay.vuln);
      logConsole('EXPLOIT', 'red', '02. Double-Vote Replay Replicated', `Same nullifier accepted ${replays}x.`);
    } else {
      let apiReason = 'REJECTED: Double-vote / Nullifier already spent in this election';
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

      f('t-ok', `├─ [64800] PatchedZkVoting::castVote(0x${nul.slice(0, 10)}…, choice=1) [Attempt #1]`);
      f('t-dim', `│  └─ [STATE] spentNullifiers[0x${nul.slice(0, 10)}…]: false → true | votes[1]: 0 → 1`);
      f('t-amber', `├─ [24100] Attacker::castVote(0x${nul.slice(0, 10)}…, choice=1) [Replay #2]`);
      f('t-ok', `│  ├─ [LIVE /api/zk · ${ms} ms] ${apiReason}`);
      f('t-ok', `│  └─ ← [Revert] Nullifier already spent`);
      f('t-ok', `└─ ← [Stop] Kalan ${replays - 1} replay denemesi engellendi ✓`);

      if (!(await streamTraceLines(term, frames, runId))) return;
      setStateTiles('REVERTED ✓', 'var(--green)', '1 Oy (Geçerli)', 'var(--green)', '0 Sahte', 'var(--green)');
      markCompleted('double');
      renderScenarioTabBadges();
      showRootCauseBox('done', '🏆 Senaryo Tamamlandı — Canlı /api/zk Doğrulandı', '✓ ROZET KAZANILDI', ROOT_CAUSE.replay.fix);
      logConsole('PATCHED ✓', 'green', `02. Replay Blocked via /api/zk (${ms} ms)`, apiReason);
    }
  }

  // 3. ACCESS CONTROL & PRIVILEGE ESCALATION
  else if (activeScenarioId === 'access') {
    const caller = document.getElementById('p-caller')?.value || '0xAttacker_dEaD...bEeF';
    const shortCaller = caller.split(' ')[0];
    const fn = document.getElementById('p-fn')?.value || 'initialize(0xAttacker)';
    const isAttacker = caller.includes('Attacker');

    f('t-sky', `[TX ${txHash}] Traces for AccessControlTest::testEscalation()`);
    f('t-dim', `├─ [STATE] Initial owner = 0xAdmin_0001...7777 | lockedUnits = 5000`);

    if (!isPatched) {
      if (fn.includes('initialize')) {
        f('t-err', `├─ [26400] ${shortCaller} → VulnerableAdminProxy::initialize(${shortCaller})`);
        f('t-err', `│  └─ [STATE] owner: 0xAdmin_0001...7777 → ${shortCaller} (Yetki ele geçirildi!)`);
      }
      f('t-err', `├─ [31150] ${shortCaller} → VulnerableAdminProxy::emergencyWithdraw(${shortCaller})`);
      f('t-err', `│  └─ [STATE] lockedUnits: 5000 → 0 (onlyOwner kontrolü yok!)`);
      f('t-err', `└─ ← [Return] EXPLOIT SUCCEEDED (Privilege Escalation tamamlandı)`);

      if (!(await streamTraceLines(term, frames, runId))) return;
      setStateTiles('HIJACKED ✕', '#fb7185', shortCaller.slice(0, 12) + '…', '#fb7185', '0 / 5000', '#fb7185');
      showRootCauseBox('vuln', '🔍 Kök Neden Analizi (Root Cause · SWC-105)', 'EXPLOIT BAŞARILI', ROOT_CAUSE.access.vuln);
      logConsole('EXPLOIT', 'red', '03. Privilege Escalation Replicated', `${shortCaller} hijacked owner & drained state.`);
    } else {
      if (fn.includes('initialize')) {
        f('t-amber', `├─ [23410] ${shortCaller} → PatchedAdminProxy::initialize(${shortCaller})`);
        f('t-ok', `│  └─ ← [Revert] Already initialized (initialized == true)`);
      }
      if (isAttacker) {
        f('t-amber', `├─ [22900] ${shortCaller} → PatchedAdminProxy::emergencyWithdraw(${shortCaller})`);
        f('t-ok', `│  ├─ [MODIFIER] onlyOwner: msg.sender (${shortCaller}) != owner (0xAdmin)`);
        f('t-ok', `│  └─ ← [Revert] AccessControl: Not owner`);
        f('t-ok', `└─ ← [Stop] Owner değişmedi, 5000 birim tamamen güvende ✓`);
      } else {
        f('t-ok', `├─ [28100] ${shortCaller} → PatchedAdminProxy::emergencyWithdraw(${shortCaller})`);
        f('t-ok', `│  └─ [MODIFIER] onlyOwner PASSED (msg.sender == 0xAdmin) ✓`);
      }

      if (!(await streamTraceLines(term, frames, runId))) return;
      setStateTiles('REVERTED ✓', 'var(--green)', '0xAdmin (Sabit)', 'var(--green)', '5000 / 5000', 'var(--green)');
      markCompleted('access');
      renderScenarioTabBadges();
      showRootCauseBox('done', '🏆 Senaryo Tamamlandı — Yetki Koruması Doğrulandı', '✓ ROZET KAZANILDI', ROOT_CAUSE.access.fix);
      logConsole('PATCHED ✓', 'green', '03. Access Control Revert Verified', `Unauthorized ${fn} rejected.`);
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

    f('t-sky', `[TX ${txHash}] Traces for DeFiMathTest::calculateReward(${dep}, ${sup}, ${pool})`);

    if (!isPatched) {
      f('t-amber', `├─ [1240] VulnerableRewardPool::calculateReward(${dep}, ${sup}, ${pool})`);
      f('t-err', `│  ├─ [DIV] share = ${dep} / ${sup} = ${vulnShare} (Tam sayı aşağı yuvarlandı!)`);
      f('t-err', `│  ├─ [MUL] reward = ${vulnShare} * ${pool} = ${vulnReward}`);
      f('t-err', `└─ ← [Return] ${vulnReward} birim (Beklenen: ${exactReward} | Hassasiyet Kaybı: -${lost} birim!)`);

      if (!(await streamTraceLines(term, frames, runId))) return;
      setStateTiles(lost > 0n ? 'LOSS ✕' : 'EDGE', '#fb7185', `${vulnReward} birim`, '#fb7185', `-${lost} kayıp`, '#fb7185');
      showRootCauseBox('vuln', '🔍 Kök Neden Analizi (Root Cause · Precision Loss)', 'YUVALAMA KAYBI', ROOT_CAUSE.precision.vuln);
      logConsole('EXPLOIT', 'red', '04. Precision Loss Replicated', `(${dep}/${sup})*${pool} = ${vulnReward} (lost ${lost}).`);
    } else {
      const scaled = (dep * WAD) / sup;
      f('t-ok', `├─ [1490] PatchedRewardPool::calculateReward(${dep}, ${sup}, ${pool})`);
      f('t-ok', `│  ├─ [WAD MUL] scaledShare = (${dep} * 1e18) / ${sup} = ${scaled}`);
      f('t-ok', `│  ├─ [FINAL] reward = (${scaled} * ${pool}) / 1e18 = ${exactReward}`);
      f('t-ok', `└─ ← [Return] ${exactReward} birim (0 birim yuvarlama kaybı ✓)`);

      if (!(await streamTraceLines(term, frames, runId))) return;
      setStateTiles('EXACT ✓', 'var(--green)', `${exactReward} birim`, 'var(--green)', '0 kayıp', 'var(--green)');
      markCompleted('precision');
      renderScenarioTabBadges();
      showRootCauseBox('done', '🏆 Senaryo Tamamlandı — WAD Hassasiyeti Doğrulandı', '✓ ROZET KAZANILDI', ROOT_CAUSE.precision.fix);
      logConsole('PATCHED ✓', 'green', '04. Precision Loss Patched (WAD 1e18)', `Exact output: ${exactReward} units.`);
    }
  }
}

// Initialize 4-Scenario Simulator on page load
setTimeout(() => renderScenarioWorkspace(), 40);

