// Self-Service "Create New ZK-Vault / Ballot" Campaign Launcher + Real Depth-12 Poseidon2 Merkle Builder + Batch USDC Payout

const DEFAULT_ELECTION_SNAPSHOT = JSON.parse(JSON.stringify(ELECTION));

function getSavedCampaigns() {
  if (!Array.isArray(MEM.campaigns)) MEM.campaigns = [];
  return MEM.campaigns;
}

function openCreateCampaignModal() {
  const modal = document.getElementById('create-campaign-modal');
  if (!modal) return;
  const netSel = document.getElementById('camp-network');
  if (netSel) netSel.value = getActiveNet().key;
  const notice = document.getElementById('camp-modal-notice');
  if (notice) notice.className = 'notice';
  updateCampaignFeePreview();
  modal.classList.remove('hidden');
}

function closeCreateCampaignModal() {
  document.getElementById('create-campaign-modal')?.classList.add('hidden');
}

function parseVoterLines(rawText) {
  const lines = String(rawText || '')
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(l => l && !l.startsWith('#') && !/^address\s*,/i.test(l));
  const out = [];
  for (const line of lines) {
    const parts = line.split(/[,\t;]+/).map(s => s.trim());
    const first = parts[0];
    if (!first) continue;
    let alias = first;
    let address = /^0x[0-9a-fA-F]{40}$/.test(first) ? first : '';
    let payout = 0;
    if (parts.length >= 3) {
      alias = parts[0];
      if (/^0x[0-9a-fA-F]{40}$/.test(parts[1])) address = parts[1];
      payout = Math.max(0, Number(parts[2]) || 0);
    } else if (parts.length === 2) {
      if (/^0x[0-9a-fA-F]{40}$/.test(parts[1])) {
        address = parts[1];
      } else {
        payout = Math.max(0, Number(parts[1]) || 0);
      }
    }
    out.push({ alias, address, payout });
  }
  return out;
}

function updateCampaignFeePreview() {
  const raw = document.getElementById('camp-voters')?.value || '';
  const voters = parseVoterLines(raw);
  const total = voters.reduce((acc, v) => acc + (v.payout || 0), 0);
  const fee = total * 0.0075;
  const net = total - fee;
  const el = document.getElementById('camp-fee-preview');
  if (el) {
    el.innerHTML =
      `Voters/Recipients: <b>${voters.length}</b> / 4,096 · ` +
      `Total Pool: <b>$${total.toFixed(2)}</b> · ` +
      `0.75% Protocol Fee: <b style="color:var(--mint);">$${fee.toFixed(2)}</b> · ` +
      `Net Payout: <b>$${net.toFixed(2)}</b>`;
  }
}

function handleCsvUpload(inputEl) {
  const file = inputEl?.files?.[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    const area = document.getElementById('camp-voters');
    if (area) {
      area.value = String(reader.result || '').trim();
      updateCampaignFeePreview();
      toast(true, `Loaded ${file.name} (${parseVoterLines(area.value).length} entries)`);
    }
  };
  reader.readAsText(file);
}

function applyActiveCampaign(camp) {
  if (!camp) {
    Object.assign(ELECTION, JSON.parse(JSON.stringify(DEFAULT_ELECTION_SNAPSHOT)));
    MEM.activeCampaignId = null;
    MEM.voters = JSON.parse(JSON.stringify(DEFAULT_VOTERS));
    MEM.counts = [1, 3, 0, 1];
    MEM.spentNullifiers = [...DEFAULT_SPENT];
  } else {
    ELECTION.schema_version = camp.schema_version || 'pq-zk-voting/v1.0';
    ELECTION.election_id = camp.election_id;
    ELECTION.election_id_field_hex = camp.election_id_field_hex;
    ELECTION.title = camp.title;
    ELECTION.max_choice = camp.max_choice;
    ELECTION.voter_merkle_root_hex = camp.voter_merkle_root_hex;
    ELECTION.options = camp.options;
    MEM.activeCampaignId = camp.election_id;
    MEM.voters = camp.voters;
    MEM.counts = camp.counts || new Array(camp.options.length).fill(0);
    MEM.spentNullifiers = camp.spentNullifiers || [];
    if (camp.network && NETWORKS[camp.network]) {
      MEM.activeNetwork = camp.network;
    }
    if (camp.vault_address) {
      const vIn = document.getElementById('vault-contract');
      if (vIn) vIn.value = camp.vault_address;
    }
  }
  selectedChoice = Math.min(selectedChoice, ELECTION.options.length - 1);
  saveMemory();
  renderAll();
  renderCampaignUI();
}

function switchCampaign(electionId) {
  if (!electionId || electionId === DEFAULT_ELECTION_SNAPSHOT.election_id) {
    applyActiveCampaign(null);
    toast(true, 'Switched to default Quest #01 Election');
    return;
  }
  const found = getSavedCampaigns().find(c => c.election_id === electionId);
  if (found) {
    applyActiveCampaign(found);
    toast(true, `Active Campaign: ${found.title}`);
  }
}

async function submitCreateCampaign() {
  const btn = document.getElementById('btn-submit-campaign');
  const title = document.getElementById('camp-title').value.trim();
  const optionsRaw = document.getElementById('camp-options').value.trim();
  const votersRaw = document.getElementById('camp-voters').value.trim();
  const network = document.getElementById('camp-network').value;
  const vaultAddr = document.getElementById('camp-vault-addr').value.trim();

  if (!title) return showNotice('camp-modal-notice', false, 'Enter a campaign title.');
  const options = optionsRaw.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  if (options.length < 2) return showNotice('camp-modal-notice', false, 'Provide at least 2 voting options (1 per line).');
  const voters = parseVoterLines(votersRaw);
  if (!voters.length) return showNotice('camp-modal-notice', false, 'Add at least 1 voter/recipient line or upload a CSV.');

  if (btn) btn.disabled = true;
  showNotice('camp-modal-notice', true, `Computing Depth-12 BabyBear Poseidon2-16 Merkle Tree for ${voters.length} identities…`);

  try {
    const r = await fetch('/api/zk', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'create_campaign',
        title,
        options,
        voters,
        network,
        vault_address: vaultAddr
      })
    });
    const data = await r.json();
    if (!data.ok || !data.campaign) {
      throw new Error(data.error || 'Failed to compute Poseidon2 Merkle root.');
    }

    const camp = data.campaign;
    const list = getSavedCampaigns().filter(c => c.election_id !== camp.election_id);
    list.unshift(camp);
    MEM.campaigns = list.slice(0, 12);

    applyActiveCampaign(camp);
    recordMemoryEvent(
      'vote',
      `Created ZK-Vault Campaign: ${camp.title}`,
      `${camp.voters.length} voters · Pool $${camp.total_payout_usdc.toFixed(2)} (0.75% Fee: $${camp.protocol_fee_usdc.toFixed(2)}) · Merkle built in ${data.merkle_compute_ms} ms`,
      camp.voter_merkle_root_hex
    );

    closeCreateCampaignModal();
    navigate('vote');
    showNotice(
      'vote-notice',
      true,
      `<b>[NEW ZK-VAULT CAMPAIGN LIVE ✓]</b> ${camp.title} (<code>${camp.election_id}</code>)<br/>` +
        `Depth-12 Poseidon2 Merkle Root (${data.merkle_compute_ms} ms): <code>${camp.voter_merkle_root_hex}</code><br/>` +
        `Eligible Identities: <b>${camp.voters.length}</b> · Treasury Pool: <b>$${camp.total_payout_usdc.toFixed(2)}</b> (0.75% Fee: $${camp.protocol_fee_usdc.toFixed(2)})`
    );
    toast(true, `Campaign "${camp.title}" created! Depth-12 Merkle Root ready.`);
  } catch (e) {
    showNotice('camp-modal-notice', false, `[ERROR] ${e.message}`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

function renderCampaignUI() {
  const sel = document.getElementById('campaign-switcher');
  const campaigns = getSavedCampaigns();
  if (sel) {
    const opts = [
      `<option value="${DEFAULT_ELECTION_SNAPSHOT.election_id}" ${!MEM.activeCampaignId ? 'selected' : ''}>Default: ${DEFAULT_ELECTION_SNAPSHOT.title} (${DEFAULT_VOTERS.length} voters)</option>`,
      ...campaigns.map(
        c =>
          `<option value="${c.election_id}" ${MEM.activeCampaignId === c.election_id ? 'selected' : ''}>✦ ${c.title} (${c.voters.length} voters · $${Number(c.total_payout_usdc || 0).toFixed(0)})</option>`
      )
    ];
    sel.innerHTML = opts.join('');
  }

  const rootEl = document.getElementById('active-merkle-root-lbl');
  if (rootEl) rootEl.textContent = ELECTION.voter_merkle_root_hex;

  // Render Batch Payout Queue on USDC Vault page when active campaign has recipients with payouts
  const batchCard = document.getElementById('vault-batch-card');
  const batchList = document.getElementById('vault-batch-list');
  const activeCamp = campaigns.find(c => c.election_id === MEM.activeCampaignId);
  if (batchCard && batchList) {
    const payable = (activeCamp?.voters || []).filter(v => Number(v.payout) > 0);
    if (!activeCamp || !payable.length) {
      batchCard.classList.add('hidden');
    } else {
      batchCard.classList.remove('hidden');
      const net = getActiveNet();
      const total = payable.reduce((s, v) => s + Number(v.payout), 0);
      const fee = total * 0.0075;
      document.getElementById('vault-batch-summary').innerHTML =
        `Campaign: <b>${activeCamp.title}</b> · <b>${payable.length}</b> recipients · Total: <b>$${total.toFixed(2)} ${net.tokenSymbol}</b> · ` +
        `Auto 0.75% Protocol Fee: <b style="color:var(--mint);">$${fee.toFixed(2)}</b>`;
      batchList.innerHTML = payable
        .map((v, i) => {
          const recAddr = v.address || '0x000000000000000000000000000000000000dEaD';
          const netAmt = (Number(v.payout) * 0.9925).toFixed(2);
          const feeAmt = (Number(v.payout) * 0.0075).toFixed(2);
          return `<div class="pos-row" style="cursor:default;">
            <div>
              <div style="font-weight:600;font-size:12.5px;">#${i + 1} ${v.alias}</div>
              <div style="font-family:var(--mono);font-size:10.5px;color:var(--dim);">${recAddr}</div>
            </div>
            <div style="text-align:right;font-family:var(--mono);">
              <div style="font-size:12.5px;font-weight:600;color:var(--mint);">$${netAmt} net</div>
              <div style="font-size:10px;color:var(--muted);">+$${feeAmt} fee (0.75%)</div>
            </div>
          </div>`;
        })
        .join('');
    }
  }
}

async function runBatchPayout(sandboxMode = false) {
  const activeCamp = getSavedCampaigns().find(c => c.election_id === MEM.activeCampaignId);
  if (!activeCamp) return toast(false, 'Create or select a campaign with payout recipients first.');
  const payable = (activeCamp.voters || []).filter(v => Number(v.payout) > 0);
  if (!payable.length) return toast(false, 'No recipients with payout > 0 in this campaign.');

  const net = getActiveNet();
  let eth = activeEthProvider || discoveredWallets[0]?.provider || getFallbackInjectedProvider();
  if (sandboxMode && (!eth || !walletAddr)) {
    await connectSandboxWallet();
    eth = activeEthProvider;
  }
  if (!eth || !walletAddr) {
    openWalletModal(false);
    return toast(false, `Connect Rabby or MetaMask to run batch ${net.tokenSymbol} payout.`);
  }

  let succeeded = 0;
  let totalSent = 0;
  let totalFees = 0;

  try {
    if (!sandboxMode) await switchOrAddAevum(eth);

    for (let i = 0; i < payable.length; i++) {
      const v = payable[i];
      const rec = /^0x[0-9a-fA-F]{40}$/.test(v.address || '')
        ? v.address
        : '0x000000000000000000000000000000000000dEaD';
      const gross = Number(v.payout);
      const fee = Number((gross * 0.0075).toFixed(2));
      const netAmt = Number((gross - fee).toFixed(2));

      showNotice(
        'vault-notice',
        true,
        `<b>[BATCH PAYOUT ${i + 1}/${payable.length}]</b> Processing <b>${v.alias}</b> ($${netAmt.toFixed(2)} net + $${fee.toFixed(2)} protocol fee)…`
      );

      if (sandboxMode) {
        const msg = `PQ-ZK Batch fUSDC Payout #${i + 1}/${payable.length}\nCampaign: ${activeCamp.election_id}\nRecipient: ${rec}\nGross: ${gross.toFixed(2)} fUSDC (Fee 0.75%: ${fee.toFixed(2)} fUSDC)`;
        const sig = await eth.request({ method: 'personal_sign', params: [utf8ToHex(msg), walletAddr] });
        const res = await apiSessionPost({
          action: 'transfer_fusdc',
          from: walletAddr,
          to: rec,
          amount: gross.toFixed(2),
          network: net.key,
          known_fusdc: MEM.fusdcBalance,
          signature: sig
        });
        if (!res?.ok) throw new Error(res?.error || `Failed on recipient #${i + 1}`);
        MEM.fusdcBalance = res.fusdc_balance;
        document.getElementById('vault-fusdc-val').textContent = `${res.fusdc_balance} fUSDC`;
        succeeded++;
        totalSent += netAmt;
        totalFees += fee;
      } else {
        const amtUnits = parseUnits6(gross.toFixed(2));
        const data = encodeErc20Transfer(rec, amtUnits);
        const txHash = await eth.request({
          method: 'eth_sendTransaction',
          params: [{ from: walletAddr, to: net.tokenAddress, data }]
        });
        succeeded++;
        totalSent += netAmt;
        totalFees += fee;
        recordMemoryEvent(
          'tx',
          `[BATCH ${i + 1}/${payable.length}] Paid ${gross.toFixed(2)} ${net.tokenSymbol} → ${v.alias}`,
          `${net.chainName} · Net $${netAmt.toFixed(2)} + 0.75% Fee $${fee.toFixed(2)}`,
          txHash,
          `${net.blockExplorerUrls[0]}/tx/${txHash}`
        );
      }
    }

    if (sandboxMode) {
      recordMemoryEvent(
        'tx',
        `[SANDBOX BATCH] Disbursed ${succeeded} recipients (${activeCamp.title})`,
        `Net: $${totalSent.toFixed(2)} fUSDC · 0.75% Protocol Fee Collected: $${totalFees.toFixed(2)} fUSDC`,
        activeCamp.voter_merkle_root_hex
      );
    }

    showNotice(
      'vault-notice',
      true,
      `<b>[BATCH PAYOUT COMPLETE ✓]</b> Paid <b>${succeeded}/${payable.length}</b> recipients in <b>${activeCamp.title}</b><br/>` +
        `Net Distributed: <b>$${totalSent.toFixed(2)} ${sandboxMode ? 'fUSDC' : net.tokenSymbol}</b> · ` +
        `Protocol Fee (0.75%): <b style="color:var(--mint);">$${totalFees.toFixed(2)}</b>`
    );
    toast(true, `Batch payout complete! ${succeeded} recipients paid.`);
    saveMemory();
  } catch (e) {
    showNotice('vault-notice', false, `[BATCH STOPPED at ${succeeded}/${payable.length}] ${e.message}`);
    toast(false, `Batch payout stopped: ${e.message}`);
  }
}

// Restore saved active campaign on page load
(function restoreActiveCampaign() {
  if (MEM?.activeCampaignId) {
    const found = getSavedCampaigns().find(c => c.election_id === MEM.activeCampaignId);
    if (found) {
      Object.assign(ELECTION, {
        schema_version: found.schema_version || 'pq-zk-voting/v1.0',
        election_id: found.election_id,
        election_id_field_hex: found.election_id_field_hex,
        title: found.title,
        max_choice: found.max_choice,
        voter_merkle_root_hex: found.voter_merkle_root_hex,
        options: found.options
      });
    }
  }
  setTimeout(() => renderCampaignUI(), 80);
})();
