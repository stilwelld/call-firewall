/**
 * PiCallFirewall - Interactive Client Logic & Real-time SSE Manager
 */

document.addEventListener('DOMContentLoaded', () => {
  // State
  let currentTab = 'tab-logs';
  let logFilter = 'ALL';
  let ruleFilter = 'ALL';
  let eventSource = null;
  let audioContext = null;
  let liveBannerTimeout = null;

  // DOM Elements
  const modemStatusCard = document.getElementById('modem-status-card');
  const modemStatusText = document.getElementById('modem-status-text');
  const modemPortLabel = document.getElementById('modem-port-label');

  const statTotalCalls = document.getElementById('stat-total-calls');
  const statBlockedCalls = document.getElementById('stat-blocked-calls');
  const statBlockRate = document.getElementById('stat-block-rate');
  const statAllowedCalls = document.getElementById('stat-allowed-calls');
  const statTodayCalls = document.getElementById('stat-today-calls');
  const statTodayBlocked = document.getElementById('stat-today-blocked');

  const liveCallAlert = document.getElementById('live-call-alert');
  const liveRingCounter = document.getElementById('live-ring-counter');
  const liveCallerName = document.getElementById('live-caller-name');
  const liveCallerNumber = document.getElementById('live-caller-number');
  const liveDispositionBadge = document.getElementById('live-disposition-badge');
  const liveDispositionReason = document.getElementById('live-disposition-reason');

  const alertBlockBtn = document.getElementById('alert-block-btn');
  const alertWhitelistBtn = document.getElementById('alert-whitelist-btn');
  const alertDismissBtn = document.getElementById('alert-dismiss-btn');

  const logsTableBody = document.getElementById('logs-table-body');
  const rulesTableBody = document.getElementById('rules-table-body');
  const contactsTableBody = document.getElementById('contacts-table-body');
  const logSearchInput = document.getElementById('log-search-input');

  const terminalScreen = document.getElementById('terminal-screen');
  const atCommandForm = document.getElementById('at-command-form');
  const atInput = document.getElementById('at-input');
  const autoscrollChk = document.getElementById('autoscroll-chk');

  // Modals
  const ruleModal = document.getElementById('rule-modal');
  const addRuleForm = document.getElementById('add-rule-form');
  const contactModal = document.getElementById('contact-modal');
  const addContactForm = document.getElementById('add-contact-form');

  // --- Web Audio Synthesizer (No external audio files needed) ---
  function getAudioContext() {
    if (!audioContext) {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (AudioCtx) audioContext = new AudioCtx();
    }
    if (audioContext && audioContext.state === 'suspended') {
      audioContext.resume();
    }
    return audioContext;
  }

  function playTone(freq, type, duration, delay = 0) {
    try {
      const ctx = getAudioContext();
      if (!ctx) return;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = type;
      osc.frequency.setValueAtTime(freq, ctx.currentTime + delay);
      gain.gain.setValueAtTime(0.12, ctx.currentTime + delay);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + delay + duration);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(ctx.currentTime + delay);
      osc.stop(ctx.currentTime + delay + duration);
    } catch (e) {
      // Audio autoplay policy might restrict until user interaction
    }
  }

  function playRingSound() {
    // Dual-tone US telephone ring simulation (440Hz + 480Hz)
    playTone(440, 'sine', 0.6, 0);
    playTone(480, 'sine', 0.6, 0);
  }

  function playBlockedSound() {
    // Low double buzz indicating call blocked
    playTone(180, 'sawtooth', 0.25, 0);
    playTone(140, 'sawtooth', 0.35, 0.28);
  }

  function playAllowedSound() {
    // Pleasant ascending chime
    playTone(523.25, 'triangle', 0.15, 0);
    playTone(659.25, 'triangle', 0.25, 0.15);
  }

  // --- Tab Navigation ---
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.tab;
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(target).classList.add('active');
      currentTab = target;

      if (target === 'tab-logs') loadLogs();
      else if (target === 'tab-rules') loadRules();
      else if (target === 'tab-contacts') loadContacts();
      else if (target === 'tab-settings') loadSettings();
      else if (target === 'tab-terminal') loadRawLogs();
    });
  });

  // --- Real-Time Server-Sent Events (SSE) Stream ---
  function connectSSE() {
    if (eventSource) {
      eventSource.close();
    }

    eventSource = new EventSource('/api/stream');

    eventSource.addEventListener('init', (e) => {
      const data = JSON.parse(e.data);
      updateModemBadge(data.status, data.port, data.is_mock);
      updateStats(data.stats);
    });

    eventSource.addEventListener('modem_status', (e) => {
      const data = JSON.parse(e.data);
      updateModemBadge(data.status, data.port, data.is_mock);
    });

    eventSource.addEventListener('ring', (e) => {
      const data = JSON.parse(e.data);
      showLiveRing(data.ring_count);
    });

    eventSource.addEventListener('call_decision', (e) => {
      const data = JSON.parse(e.data);
      showLiveDecision(data);
      loadLogs();
    });

    eventSource.addEventListener('call_ended', () => {
      hideLiveCallBanner();
    });

    eventSource.addEventListener('stats_update', (e) => {
      updateStats(JSON.parse(e.data));
    });

    eventSource.addEventListener('raw_log', (e) => {
      const data = JSON.parse(e.data);
      appendTerminal(data.entry);
    });

    eventSource.onerror = () => {
      updateModemBadge('DISCONNECTED', 'Reconnecting...', false);
      setTimeout(connectSSE, 4000);
    };
  }

  // --- Modem Status Badge Helper ---
  function updateModemBadge(status, port, isMock) {
    modemStatusCard.className = 'status-badge';
    if (status === 'CONNECTED') {
      modemStatusCard.classList.add('status-connected');
      modemStatusText.textContent = 'ONLINE & DEFENDING';
    } else if (status === 'SIMULATED' || isMock) {
      modemStatusCard.classList.add('status-simulated');
      modemStatusText.textContent = 'SIMULATOR ACTIVE';
    } else if (status === 'CONNECTING') {
      modemStatusCard.classList.add('status-ringing');
      modemStatusText.textContent = 'CONNECTING...';
    } else {
      modemStatusCard.classList.add('status-disconnected');
      modemStatusText.textContent = 'OFFLINE / SEARCHING';
    }
    modemPortLabel.textContent = `PORT: ${port || 'AUTO'}`;
  }

  // --- Live Call Alert Management ---
  function showLiveRing(ringCount) {
    playRingSound();
    liveCallAlert.className = 'live-call-banner';
    liveRingCounter.textContent = `RING ${ringCount}`;
    liveCallerName.textContent = 'INCOMING RING...';
    liveCallerNumber.textContent = 'Decoding Bellcore Caller ID...';
    liveDispositionBadge.className = 'badge-evaluating';
    liveDispositionBadge.textContent = 'EVALUATING';
    liveDispositionReason.textContent = 'Reading FSK signal from line...';
    liveCallAlert.classList.remove('hidden');

    if (liveBannerTimeout) clearTimeout(liveBannerTimeout);
  }

  function showLiveDecision(data) {
    liveRingCounter.textContent = `RING ${data.rings || 1}`;
    liveCallerName.textContent = data.caller_name || 'UNKNOWN';
    liveCallerNumber.textContent = data.caller_number || 'UNKNOWN';
    
    let reasonText = data.reason;
    if (data.spam_score !== null && data.spam_score !== undefined) {
      reasonText += ` (Online Spam Score: ${data.spam_score}/10)`;
    }
    liveDispositionReason.textContent = reasonText;

    if (data.disposition === 'BLOCKED') {
      liveCallAlert.className = 'live-call-banner blocked';
      liveDispositionBadge.className = 'badge-blocked';
      liveDispositionBadge.textContent = '🛑 BLOCKED & DROPPED';
      playBlockedSound();
    } else {
      liveCallAlert.className = 'live-call-banner allowed';
      liveDispositionBadge.className = 'badge-allowed';
      liveDispositionBadge.textContent = '📞 ALLOWED';
      playAllowedSound();
    }

    // Bind alert action buttons
    alertBlockBtn.onclick = () => {
      addQuickRule('BLACKLIST', 'EXACT', data.caller_number, `Blocked from live alert: ${data.caller_name}`);
    };
    alertWhitelistBtn.onclick = () => {
      addQuickRule('WHITELIST', 'EXACT', data.caller_number, `Allowed from live alert: ${data.caller_name}`);
    };

    // Auto dismiss after 10 seconds
    if (liveBannerTimeout) clearTimeout(liveBannerTimeout);
    liveBannerTimeout = setTimeout(() => {
      hideLiveCallBanner();
    }, 10000);
  }

  function hideLiveCallBanner() {
    liveCallAlert.classList.add('hidden');
  }

  alertDismissBtn.addEventListener('click', hideLiveCallBanner);

  // --- Statistics Management ---
  function updateStats(stats) {
    if (!stats) return;
    statTotalCalls.textContent = stats.total_calls ?? 0;
    statBlockedCalls.textContent = stats.blocked_calls ?? 0;
    statBlockRate.textContent = `${stats.block_rate ?? 0}%`;
    statAllowedCalls.textContent = stats.allowed_calls ?? 0;
    statTodayCalls.textContent = stats.today_calls ?? 0;
    statTodayBlocked.textContent = stats.today_blocked ?? 0;
  }

  async function loadStats() {
    try {
      const res = await fetch('/api/stats');
      const stats = await res.json();
      updateStats(stats);
    } catch (e) {
      console.error('Failed to load stats', e);
    }
  }

  // --- Call Logs ---
  async function loadLogs() {
    try {
      const search = logSearchInput.value.trim();
      const params = new URLSearchParams({
        limit: '100',
        disposition: logFilter,
        search: search
      });
      const res = await fetch(`/api/logs?${params}`);
      const data = await res.json();

      if (!data.logs || data.logs.length === 0) {
        logsTableBody.innerHTML = `<tr><td colspan="8" class="empty-state">No call logs found matching criteria.</td></tr>`;
        return;
      }

      logsTableBody.innerHTML = data.logs.map(log => {
        let pillClass = 'pill-allowed';
        let statusText = 'ALLOWED';
        if (log.disposition === 'BLOCKED') {
          pillClass = 'pill-blocked';
          statusText = '🛑 BLOCKED';
        } else if (log.disposition === 'WHITELISTED') {
          pillClass = 'pill-whitelisted';
          statusText = '⭐ VIP ALLOWED';
        }

        // Spam reputation verification badge
        let spamBadge = '';
        if (log.spam_score !== null && log.spam_score !== undefined && log.spam_risk !== 'UNKNOWN') {
          if (log.spam_score >= 7 || log.spam_risk === 'HIGH_RISK') {
            spamBadge = `<span class="badge-pill score-pill-danger" onclick="window.openLookupModal('${escapeHtml(log.caller_number)}')" style="cursor:pointer;" title="Click for community comments & reports">Score: ${log.spam_score}/10 🛑</span>`;
          } else if (log.spam_score >= 4 || log.spam_risk === 'NEUTRAL' || log.spam_risk === 'SUSPICIOUS') {
            spamBadge = `<span class="badge-pill score-pill-warn" onclick="window.openLookupModal('${escapeHtml(log.caller_number)}')" style="cursor:pointer;" title="Click for reports">Score: ${log.spam_score}/10 ⚠️</span>`;
          } else {
            spamBadge = `<span class="badge-pill score-pill-clean" onclick="window.openLookupModal('${escapeHtml(log.caller_number)}')" style="cursor:pointer;" title="Click for reports">Score: ${log.spam_score}/10 ✅</span>`;
          }
        } else {
          spamBadge = `<button class="btn btn-ghost btn-sm" onclick="window.openLookupModal('${escapeHtml(log.caller_number)}')">🔍 Check</button>`;
        }

        return `
          <tr>
            <td><span class="badge-pill ${pillClass}">${statusText}</span></td>
            <td><strong>${escapeHtml(log.caller_name || 'UNKNOWN')}</strong></td>
            <td><span class="phone-mono">${escapeHtml(log.caller_number || 'UNKNOWN')}</span></td>
            <td>${spamBadge}</td>
            <td><span class="text-muted">${escapeHtml(log.reason || '')}</span></td>
            <td><span class="badge-pill">${log.ring_count || 1} rings</span></td>
            <td><span class="time-stamp">${log.timestamp}</span></td>
            <td>
              <div class="pane-actions">
                <button class="btn btn-secondary btn-sm" onclick="window.openLookupModal('${escapeHtml(log.caller_number)}')" title="Lookup on 800notes, ShouldIAnswer, Tellows">🔍 Verify</button>
                <button class="btn btn-danger btn-sm" onclick="window.addQuickRule('BLACKLIST', 'EXACT', '${escapeHtml(log.caller_number)}', 'Blocked from log: ${escapeHtml(log.caller_name)}')">+ Block</button>
                <button class="btn btn-success btn-sm" onclick="window.addQuickRule('WHITELIST', 'EXACT', '${escapeHtml(log.caller_number)}', 'Allowed from log: ${escapeHtml(log.caller_name)}')">+ VIP</button>
              </div>
            </td>
          </tr>
        `;
      }).join('');
    } catch (e) {
      console.error('Failed to load logs', e);
    }
  }

  // Filter Buttons
  document.querySelectorAll('.filter-btn[data-filter]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.filter-btn[data-filter]').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      logFilter = btn.dataset.filter;
      loadLogs();
    });
  });

  logSearchInput.addEventListener('input', debounce(loadLogs, 300));
  document.getElementById('refresh-logs-btn').addEventListener('click', loadLogs);
  document.getElementById('clear-logs-btn').addEventListener('click', async () => {
    if (confirm('Are you sure you want to clear all call history?')) {
      await fetch('/api/logs', { method: 'DELETE' });
      loadLogs();
      loadStats();
    }
  });

  // --- Rules Management ---
  async function loadRules() {
    try {
      const typeParam = ruleFilter === 'ALL' ? '' : `?type=${ruleFilter}`;
      const res = await fetch(`/api/rules${typeParam}`);
      const data = await res.json();

      if (!data.rules || data.rules.length === 0) {
        rulesTableBody.innerHTML = `<tr><td colspan="7" class="empty-state">No rules defined. Click "Add Rule" to create one.</td></tr>`;
        return;
      }

      rulesTableBody.innerHTML = data.rules.map(r => {
        const isBlacklist = r.rule_type === 'BLACKLIST';
        const typeBadge = isBlacklist ? 'pill-blocked' : 'pill-whitelisted';
        const typeLabel = isBlacklist ? '🛑 BLACKLIST' : '✅ WHITELIST';

        return `
          <tr>
            <td><span class="badge-pill ${typeBadge}">${typeLabel}</span></td>
            <td><code>${r.pattern_type}</code></td>
            <td><span class="phone-mono font-bold">${escapeHtml(r.pattern)}</span></td>
            <td><span class="text-muted">${escapeHtml(r.notes || '')}</span></td>
            <td><span class="badge-pill">${r.hit_count} hits</span></td>
            <td>
              <label class="switch">
                <input type="checkbox" ${r.enabled ? 'checked' : ''} onchange="window.toggleRule(${r.id})">
                <span class="slider"></span>
              </label>
            </td>
            <td>
              <button class="btn btn-ghost btn-sm text-red" onclick="window.deleteRule(${r.id})">Delete</button>
            </td>
          </tr>
        `;
      }).join('');
    } catch (e) {
      console.error('Failed to load rules', e);
    }
  }

  // Filter Rules
  document.querySelectorAll('.filter-btn[data-rule-type]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.filter-btn[data-rule-type]').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      ruleFilter = btn.dataset.ruleType;
      loadRules();
    });
  });

  // Add Rule Modal
  document.getElementById('open-add-rule-btn').addEventListener('click', () => {
    ruleModal.classList.remove('hidden');
  });
  document.getElementById('modal-close-btn').addEventListener('click', () => ruleModal.classList.add('hidden'));
  document.getElementById('modal-cancel-btn').addEventListener('click', () => ruleModal.classList.add('hidden'));

  addRuleForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const ruleType = addRuleForm.querySelector('input[name="rule_type"]:checked').value;
    const patternType = document.getElementById('rule-pattern-type').value;
    const pattern = document.getElementById('rule-pattern').value.trim();
    const notes = document.getElementById('rule-notes').value.trim();

    if (!pattern) return;

    await fetch('/api/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        rule_type: ruleType,
        pattern_type: patternType,
        pattern: pattern,
        notes: notes
      })
    });

    addRuleForm.reset();
    ruleModal.classList.add('hidden');
    loadRules();
  });

  window.toggleRule = async (ruleId) => {
    await fetch(`/api/rules/${ruleId}/toggle`, { method: 'POST' });
    loadRules();
  };

  window.deleteRule = async (ruleId) => {
    if (confirm('Delete this rule?')) {
      await fetch(`/api/rules/${ruleId}`, { method: 'DELETE' });
      loadRules();
    }
  };

  window.addQuickRule = async (ruleType, patternType, pattern, notes) => {
    if (!pattern || pattern === 'UNKNOWN') {
      alert('Cannot create rule without a valid phone number');
      return;
    }
    await fetch('/api/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        rule_type: ruleType,
        pattern_type: patternType,
        pattern: pattern,
        notes: notes
      })
    });
    alert(`Rule added: ${ruleType} for ${pattern}`);
    loadRules();
    loadLogs();
  };

  // --- VIP Contacts ---
  async function loadContacts() {
    try {
      const res = await fetch('/api/contacts');
      const data = await res.json();

      if (!data.contacts || data.contacts.length === 0) {
        contactsTableBody.innerHTML = `<tr><td colspan="5" class="empty-state">No contacts in phonebook yet. Add family & friends.</td></tr>`;
        return;
      }

      contactsTableBody.innerHTML = data.contacts.map(c => `
        <tr>
          <td><strong>${escapeHtml(c.name)}</strong></td>
          <td><span class="phone-mono">${escapeHtml(c.phone_number)}</span></td>
          <td><span class="text-muted">${escapeHtml(c.notes || '')}</span></td>
          <td><span class="time-stamp">${c.created_at || ''}</span></td>
          <td>
            <button class="btn btn-ghost btn-sm text-red" onclick="window.deleteContact(${c.id})">Delete</button>
          </td>
        </tr>
      `).join('');
    } catch (e) {
      console.error('Failed to load contacts', e);
    }
  }

  document.getElementById('open-add-contact-btn').addEventListener('click', () => {
    contactModal.classList.remove('hidden');
  });
  document.getElementById('contact-modal-close-btn').addEventListener('click', () => contactModal.classList.add('hidden'));
  document.getElementById('contact-modal-cancel-btn').addEventListener('click', () => contactModal.classList.add('hidden'));

  addContactForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = document.getElementById('contact-name').value.trim();
    const phone = document.getElementById('contact-phone').value.trim();
    const notes = document.getElementById('contact-notes').value.trim();

    if (!name || !phone) return;

    await fetch('/api/contacts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, phone_number: phone, notes })
    });

    addContactForm.reset();
    contactModal.classList.add('hidden');
    loadContacts();
  });

  window.deleteContact = async (contactId) => {
    if (confirm('Delete this contact?')) {
      await fetch(`/api/contacts/${contactId}`, { method: 'DELETE' });
      loadContacts();
    }
  };

  // --- Simulator Actions ---
  document.getElementById('sim-custom-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const num = document.getElementById('sim-num').value.trim();
    const name = document.getElementById('sim-name').value.trim();
    await triggerSimulation(num, name);
  });

  document.querySelectorAll('.preset-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const num = btn.dataset.num;
      const name = btn.dataset.name;
      await triggerSimulation(num, name);
    });
  });

  document.getElementById('quick-sim-btn').addEventListener('click', async () => {
    await triggerSimulation('8005550199', 'SPAM TELEMARKETER');
  });

  async function triggerSimulation(number, name) {
    try {
      getAudioContext(); // Activate audio on click
      const res = await fetch('/api/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ number, name })
      });
      const data = await res.json();
      appendTerminal(`[SIMULATE] Triggered call test: ${number} (${name})`);
    } catch (e) {
      alert(`Simulation failed: ${e}`);
    }
  }

  // --- Drop Line / Manual Hangup ---
  document.getElementById('manual-hangup-btn').addEventListener('click', async () => {
    try {
      await fetch('/api/modem/hangup', { method: 'POST' });
      appendTerminal('[COMMAND] Forced phone line hangup (ATH1 -> ATH0)');
    } catch (e) {
      alert('Hangup failed: ' + e);
    }
  });

  // --- Terminal Console & AT Commands ---
  async function loadRawLogs() {
    try {
      const res = await fetch('/api/raw_logs');
      const data = await res.json();
      if (data.logs) {
        terminalScreen.textContent = data.logs.join('\n') + '\n';
        scrollTerminal();
      }
    } catch (e) {
      console.error(e);
    }
  }

  function appendTerminal(line) {
    terminalScreen.textContent += line + '\n';
    if (autoscrollChk.checked) {
      scrollTerminal();
    }
  }

  function scrollTerminal() {
    terminalScreen.scrollTop = terminalScreen.scrollHeight;
  }

  document.getElementById('clear-term-btn').addEventListener('click', () => {
    terminalScreen.textContent = '';
  });

  atCommandForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const cmd = atInput.value.trim();
    if (!cmd) return;
    atInput.value = '';
    await sendATCommand(cmd);
  });

  document.querySelectorAll('.tag-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      await sendATCommand(btn.dataset.cmd);
    });
  });

  async function sendATCommand(command) {
    appendTerminal(`>>> ${command}`);
    try {
      const res = await fetch('/api/modem/command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command })
      });
      const data = await res.json();
      if (data.response) {
        appendTerminal(`<<< ${data.response}`);
      }
    } catch (e) {
      appendTerminal(`<<< ERROR: ${e}`);
    }
    scrollTerminal();
  }

  // --- Settings Tab ---
  async function loadSettings() {
    try {
      const res = await fetch('/api/settings');
      const s = await res.json();

      // Hardware
      document.getElementById('set-modem-port').value = s.modem_port || 'AUTO';
      document.getElementById('set-baudrate').value = s.modem_baudrate || '115200';
      document.getElementById('set-cid-cmd').value = s.cid_command || 'AT+VCID=1';
      document.getElementById('set-hangup-delay').value = s.hangup_delay_sec || '0.8';

      // Protection
      document.getElementById('set-block-anonymous').checked = s.block_anonymous === 'true';
      document.getElementById('set-block-spoofed').checked = s.block_spoofed_nanp === 'true';
      document.getElementById('set-block-short').checked = s.block_short_numbers === 'true';
      document.getElementById('set-strict-mode').checked = s.strict_whitelist_only === 'true';
      document.getElementById('set-neighbor-prefix').value = s.home_exchange_prefix || '';
      document.getElementById('set-block-neighbor').checked = s.block_neighbor_spoof === 'true';

      // Online Reputation
      if (document.getElementById('set-enable-online-lookup')) {
        document.getElementById('set-enable-online-lookup').checked = s.enable_online_spam_lookup === 'true';
      }
      if (document.getElementById('set-spam-threshold')) {
        document.getElementById('set-spam-threshold').value = s.spam_score_threshold || '7';
      }
      if (document.getElementById('set-lookup-provider')) {
        document.getElementById('set-lookup-provider').value = s.lookup_provider || 'default';
      }
      if (document.getElementById('set-lookup-api-key')) {
        document.getElementById('set-lookup-api-key').value = s.lookup_api_key || '';
      }
      if (document.getElementById('set-lookup-custom-url')) {
        document.getElementById('set-lookup-custom-url').value = s.lookup_custom_url || '';
      }

      // Notifications
      document.getElementById('set-webhook-url').value = s.webhook_url || '';
      document.getElementById('set-telegram-token').value = s.telegram_token || '';
      document.getElementById('set-telegram-chat').value = s.telegram_chat_id || '';
    } catch (e) {
      console.error('Failed to load settings', e);
    }
  }

  document.getElementById('settings-hardware-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
      modem_port: document.getElementById('set-modem-port').value.trim(),
      modem_baudrate: document.getElementById('set-baudrate').value,
      cid_command: document.getElementById('set-cid-cmd').value.trim(),
      hangup_delay_sec: document.getElementById('set-hangup-delay').value
    };
    await saveSettings(payload);

    // If mock mode toggle
    const isMock = document.getElementById('set-mock-mode').checked;
    await fetch('/api/modem/mode', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mock: isMock })
    });

    alert('Hardware settings saved & modem re-initialized.');
  });

  document.getElementById('settings-firewall-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
      block_anonymous: document.getElementById('set-block-anonymous').checked,
      block_spoofed_nanp: document.getElementById('set-block-spoofed').checked,
      block_short_numbers: document.getElementById('set-block-short').checked,
      strict_whitelist_only: document.getElementById('set-strict-mode').checked,
      home_exchange_prefix: document.getElementById('set-neighbor-prefix').value.trim(),
      block_neighbor_spoof: document.getElementById('set-block-neighbor').checked
    };
    await saveSettings(payload);
    alert('Protection rules saved successfully.');
  });

  const repForm = document.getElementById('settings-reputation-form');
  if (repForm) {
    repForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const payload = {
        enable_online_spam_lookup: document.getElementById('set-enable-online-lookup').checked,
        spam_score_threshold: document.getElementById('set-spam-threshold').value,
        lookup_provider: document.getElementById('set-lookup-provider').value,
        lookup_api_key: document.getElementById('set-lookup-api-key').value.trim(),
        lookup_custom_url: document.getElementById('set-lookup-custom-url').value.trim()
      };
      await saveSettings(payload);
      alert('Online spam verification settings saved.');
    });
  }

  document.getElementById('settings-notifications-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
      webhook_url: document.getElementById('set-webhook-url').value.trim(),
      telegram_token: document.getElementById('set-telegram-token').value.trim(),
      telegram_chat_id: document.getElementById('set-telegram-chat').value.trim()
    };
    await saveSettings(payload);
    alert('Notification settings saved.');
  });

  // --- Spam Verification Modal Management ---
  const lookupModal = document.getElementById('lookup-modal');
  const lookupInputNum = document.getElementById('lookup-input-num');
  const lookupSubmitBtn = document.getElementById('lookup-submit-btn');
  const lookupResultContainer = document.getElementById('lookup-result-container');
  const lookupModalCloseBtn = document.getElementById('lookup-modal-close-btn');
  const headerLookupBtn = document.getElementById('header-lookup-btn');

  if (headerLookupBtn) {
    headerLookupBtn.addEventListener('click', () => {
      window.openLookupModal('');
    });
  }

  if (lookupModalCloseBtn) {
    lookupModalCloseBtn.addEventListener('click', () => {
      lookupModal.classList.add('hidden');
    });
  }

  if (lookupSubmitBtn) {
    lookupSubmitBtn.addEventListener('click', (e) => {
      e.preventDefault();
      const num = lookupInputNum.value.trim();
      if (num) window.openLookupModal(num, true);
    });
  }

  if (lookupInputNum) {
    lookupInputNum.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        const num = lookupInputNum.value.trim();
        if (num) window.openLookupModal(num, true);
      }
    });
  }

  window.openLookupModal = async function(number, forceRefresh = false) {
    if (!lookupModal) return;
    lookupModal.classList.remove('hidden');
    lookupInputNum.value = number || '';

    if (!number) {
      lookupResultContainer.innerHTML = `
        <div style="text-align:center; padding:35px 20px; color:var(--text-muted);">
          <div style="font-size:2rem; margin-bottom:10px;">🔍</div>
          <div>Enter a phone number above and click <strong>Check Now</strong> to scan online spam verification websites (800notes, ShouldIAnswer, Tellows, etc.).</div>
        </div>
      `;
      lookupInputNum.focus();
      return;
    }

    lookupResultContainer.innerHTML = `
      <div class="lookup-loading">
        <div class="lookup-spinner"></div>
        <div>Scanning online spam verification databases for <strong>${escapeHtml(number)}</strong>...</div>
      </div>
    `;

    try {
      const res = await fetch(`/api/lookup?number=${encodeURIComponent(number)}&refresh=${forceRefresh}`);
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }

      let circleClass = 'score-unknown';
      let tagClass = 'unknown';
      let riskLabel = data.risk_level || 'UNKNOWN';

      if (data.risk_level === 'UNKNOWN') {
        circleClass = 'score-unknown';
        tagClass = 'unknown';
        riskLabel = 'UNKNOWN';
      } else if (data.score >= 7 || data.risk_level === 'HIGH_RISK') {
        circleClass = 'score-danger';
        tagClass = 'danger';
        riskLabel = 'HIGH RISK SPAM';
      } else if (data.score >= 4 || data.risk_level === 'SUSPICIOUS' || data.risk_level === 'NEUTRAL') {
        circleClass = 'score-suspicious';
        tagClass = 'suspicious';
        riskLabel = data.risk_level === 'NEUTRAL' ? 'NEUTRAL / MIXED' : 'SUSPICIOUS';
      } else if (data.score > 0 || data.risk_level === 'CLEAN') {
        circleClass = 'score-clean';
        tagClass = 'clean';
        riskLabel = 'CLEAN / SAFE';
      }

      // Generate portals grid
      let portalsHtml = '';
      if (data.web_links && Object.keys(data.web_links).length > 0) {
        portalsHtml = `
          <div class="web-portals-section">
            <h4>Check Public Verification Websites:</h4>
            <div class="portals-grid">
              ${Object.entries(data.web_links).map(([name, url]) => `
                <a href="${url}" target="_blank" rel="noopener noreferrer" class="portal-link-btn" title="Open ${name} in new tab">
                  <span>${name}</span>
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>
                </a>
              `).join('')}
            </div>
          </div>
        `;
      }

      lookupResultContainer.innerHTML = `
        <div class="score-card">
          <div class="score-circle ${circleClass}">
            <span class="score-number">${data.score}</span>
            <span class="score-scale">/10 SCORE</span>
          </div>
          <div class="score-meta">
            <div class="score-title">
              <span class="risk-tag ${tagClass}">${riskLabel}</span>
              <span class="text-dim" style="font-size:0.75rem;">Source: ${data.cached ? 'Local Cache (Instant)' : data.provider}</span>
            </div>
            <div class="score-category">${escapeHtml(data.caller_type || 'Unclassified')}</div>
            <div class="score-desc">${escapeHtml(data.details || 'No additional community comments reported.')}</div>
          </div>
        </div>

        ${portalsHtml}

        <div class="lookup-actions">
          <button class="btn btn-danger btn-sm" onclick="window.addQuickRule('BLACKLIST', 'EXACT', '${escapeHtml(data.clean_number || number)}', 'Blocked from spam verification: ${escapeHtml(data.caller_type)}'); document.getElementById('lookup-modal').classList.add('hidden');">+ Block Number</button>
          <button class="btn btn-success btn-sm" onclick="window.addQuickRule('WHITELIST', 'EXACT', '${escapeHtml(data.clean_number || number)}', 'Trusted caller'); document.getElementById('lookup-modal').classList.add('hidden');">+ Allow VIP</button>
          <button class="btn btn-secondary btn-sm" onclick="window.openLookupModal('${escapeHtml(number)}', true)" title="Bypass cache and query live">🔄 Re-check Online</button>
        </div>
      `;

    } catch (e) {
      lookupResultContainer.innerHTML = `
        <div style="color:#F87171; text-align:center; padding:20px;">
          Failed to verify number: ${escapeHtml(e.toString())}
        </div>
      `;
    }
  };

  async function saveSettings(payload) {
    await fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
  }

  // --- Utility Functions ---
  function escapeHtml(str) {
    if (!str) return '';
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function debounce(fn, ms) {
    let timer;
    return (...args) => {
      clearTimeout(timer);
      timer = setTimeout(() => fn.apply(this, args), ms);
    };
  }

  // Start initialization
  loadStats();
  loadLogs();
  connectSSE();
});
