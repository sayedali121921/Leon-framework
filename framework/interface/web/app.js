const $ = (id) => document.getElementById(id);
const state = {
  base: location.origin,
  token: '',
  safe: true,
  selectedTask: null,
  pendingApprovalTask: null,
  degraded: false,
  ws: null,
  statusRefreshInFlight: false,
  backendUnavailableReported: false,
};
const terminal = new Set(['completed', 'error', 'rejected', 'timed_out']);

window.setupProgress = (message) => {
  if ($('setup-progress')) $('setup-progress').textContent = message;
};

function renderCheck(check) {
  const list = $('check-list');
  list.querySelectorAll('p').forEach((item) => item.remove());
  let row = Array.from(list.children).find((item) => item.dataset.checkKey === check.key);
  if (!row) {
    row = document.createElement('div');
    row.dataset.checkKey = check.key;
    const icon = document.createElement('b');
    icon.className = 'check-icon';
    const label = document.createElement('span');
    label.className = 'check-label';
    const message = document.createElement('span');
    message.className = 'check-message';
    row.append(icon, label, message);
    list.append(row);
  }
  row.className = `check ${check.status}`;
  row.querySelector('.check-icon').textContent = check.status === 'pass'
    ? '✓' : check.status === 'warning' ? '!' : check.status === 'checking' ? '…' : '×';
  row.querySelector('.check-label').textContent = check.label;
  row.querySelector('.check-message').textContent = check.message;
  const oldButton = row.querySelector('button');
  if (oldButton) oldButton.remove();
  if (check.fix_available) {
    const fix = document.createElement('button');
    fix.className = 'button button-secondary button-small';
    fix.textContent = 'Fix this';
    fix.type = 'button';
    fix.onclick = () => fixCheck(check.key);
    row.append(fix);
  }
}

window.setupCheckUpdate = (check) => {
  $('setup').classList.remove('hidden');
  $('app').classList.add('hidden');
  renderCheck(check);
};

function api(path, options = {}) {
  return fetch(state.base + path, {
    ...options,
    headers: { 'Content-Type': 'application/json', 'X-Token': state.token, ...(options.headers || {}) },
  }).then(async (response) => {
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || `Backend returned ${response.status}.`);
    return data;
  }).catch((error) => {
    if (error instanceof TypeError) {
      throw new Error(`Cannot reach the local agent backend at ${state.base}. Check the connection and try again.`);
    }
    throw error;
  });
}

function friendly(error) {
  return error?.message || 'The request failed. Open Technical details for more information.';
}

function timeLabel(value) {
  try { return new Date(value).toLocaleTimeString(); } catch { return ''; }
}

function addLog(event) {
  if (event.task_id && event.task_id === state.selectedTask && event.message) {
    $('current-activity').textContent = event.message;
  }
  const row = document.createElement('article');
  row.className = 'log-row';
  const time = document.createElement('time');
  time.textContent = timeLabel(event.timestamp);
  const message = document.createElement('span');
  message.textContent = event.message || 'Task activity recorded.';
  const details = document.createElement('details');
  const summary = document.createElement('summary');
  summary.textContent = 'Technical details';
  const raw = document.createElement('pre');
  raw.textContent = JSON.stringify(event.raw ?? event, null, 2);
  details.append(summary, raw);
  row.append(time, message, details);
  $('logs').prepend(row);
  while ($('logs').children.length > 500) $('logs').lastElementChild.remove();
}

async function connectStream() {
  if (state.ws) state.ws.close();
  $('stream-state').textContent = 'Connecting…';
  try {
    const { ticket } = await api('/stream-ticket', { method: 'POST' });
    if (!ticket) throw new Error('The backend did not issue a WebSocket access ticket.');
    const scheme = state.base.startsWith('https:') ? 'wss:' : 'ws:';
    const url = new URL('/stream', state.base);
    url.protocol = scheme;
    url.searchParams.set('ticket', ticket);
    const socket = new WebSocket(url);
    state.ws = socket;
    socket.onopen = () => {
      $('stream-state').textContent = 'Live updates on';
      $('stream-state').classList.add('live');
    };
    socket.onmessage = (message) => {
      try {
        const event = JSON.parse(message.data);
        if (event.task_id && event.task_id === state.selectedTask) addLog(event);
        if (event.type === 'approval_required') refreshStatus();
      } catch {
        addLog({ message: 'A live update could not be displayed.', raw: message.data });
      }
    };
    socket.onclose = () => {
      if ($('app').classList.contains('hidden')) return;
      $('stream-state').textContent = 'Reconnecting…';
      $('stream-state').classList.remove('live');
      setTimeout(connectStream, 1200);
    };
    socket.onerror = () => {
      $('stream-state').textContent = 'Reconnecting…';
      $('stream-state').classList.remove('live');
    };
  } catch {
    $('stream-state').textContent = 'Reconnecting…';
    $('stream-state').classList.remove('live');
    setTimeout(connectStream, 1200);
  }
}

function setMeter(id, used, total) {
  const text = used != null && total != null
    ? `${Number(used).toFixed(1)} / ${Number(total).toFixed(1)} GB`
    : 'Unavailable';
  $(id).textContent = text;
  const percent = used != null && total ? Math.min(100, Math.max(0, used / total * 100)) : 0;
  $(`${id}-meter`).style.width = `${percent}%`;
}

function setGpu(name, used, total, source) {
  $('gpu').textContent = name || 'Unavailable';
  const hasUsage = used != null;
  const windowsAggregate = source === 'windows_pdh';
  $('gpu-memory').textContent = hasUsage && total != null
    ? `${windowsAggregate ? 'Dedicated graphics memory' : 'Graphics memory'}: ${Number(used).toFixed(1)} / ${Number(total).toFixed(1)} GB`
    : hasUsage ? `${Number(used).toFixed(1)} GB in use; total unavailable` : 'Usage unavailable';
  const percent = hasUsage && total ? Math.min(100, Math.max(0, used / total * 100)) : 0;
  $('gpu-meter').style.width = `${percent}%`;
}

function updateSafetyMode() {
  $('safe-pill').textContent = state.safe ? 'Safe Mode on' : 'Safe Mode off';
  $('safe-pill').classList.toggle('unsafe', !state.safe);
  $('safe-toggle').textContent = state.safe ? 'Turn Safe Mode off' : 'Turn Safe Mode on';
  $('safe-toggle').setAttribute('aria-pressed', String(state.safe));
  $('safety-help').textContent = state.safe
    ? 'Safe Mode is on. Leon can analyze supplied evidence, but it won’t run live tools.'
    : 'Safe Mode is off. Live tools still require local API enablement and an in-scope target.';
}

function applyTheme(theme) {
  const dark = theme === 'dark';
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  const button = $('theme-toggle');
  if (button) {
    button.textContent = dark ? 'Light theme' : 'Dark theme';
    button.setAttribute('aria-pressed', String(dark));
    button.title = dark ? 'Switch to light theme' : 'Switch to dark theme';
  }
}

function initializeTheme() {
  let saved = null;
  try { saved = localStorage.getItem('leon-theme'); } catch { /* Storage may be disabled. */ }
  applyTheme(saved === 'light' || saved === 'dark'
    ? saved
    : (window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));
}

function updateActivityVisual(runningTasks, activeAgent) {
  const visual = $('activity-visual');
  const active = Array.isArray(runningTasks) ? runningTasks : [];
  const approval = active.some((task) => task.status === 'pending_approval');
  const working = active.some((task) => ['queued', 'running'].includes(task.status));
  visual.dataset.state = approval ? 'approval' : working ? 'working' : 'idle';
  $('activity-stage').textContent = approval
    ? 'Your approval is needed'
    : working ? `Working${activeAgent ? ` · ${activeAgent.replaceAll('_', ' ')}` : ''}`
      : 'Ready when you are';
}

async function refreshStatus() {
  if (state.statusRefreshInFlight) return;
  state.statusRefreshInFlight = true;
  try {
    const status = await api('/status');
    $('connection').textContent = 'Backend connected';
    $('connection').classList.add('connected');
    $('connection').classList.remove('disconnected');
    state.backendUnavailableReported = false;
    const toolState = state.safe
      ? (status.live_tools_enabled ? 'Live tools are available when Safe Mode is off.' : 'Live tools are disabled in the local API settings.')
      : (status.live_tools_enabled ? 'Live tools are enabled for targets inside the configured scope.' : 'Safe Mode is off, but live tools are disabled in the local API settings.');
    const unavailable = Object.entries(status.live_tool_unavailable || {}).map(([name, reason]) => `${name}: ${reason}`);
    $('tool-capability').textContent = unavailable.length ? `${toolState} Some tools are unavailable.` : toolState;
    $('tool-capability').title = unavailable.join(' | ');
    $('safety-help').textContent = state.safe
      ? 'Safe Mode is on. Leon can analyze supplied evidence, but it won’t run live tools.'
      : status.live_tools_enabled
        ? 'Safe Mode is off. Live tools can run only against targets inside the configured scope; higher-risk actions still require approval.'
        : 'Safe Mode is off, but live tools are disabled in the local API settings. Tasks will not run live tools.';
    if (status.degraded_embeddings) {
      state.degraded = true;
      $('degraded-banner').classList.remove('hidden');
    }
    $('active-agent').textContent = status.active_agent || 'Ready';
    const resources = status.resources || {};
    setMeter('ram', resources.ram_used_gb, resources.ram_total_gb);
    setGpu(resources.gpu_name, resources.vram_used_gb, resources.vram_total_gb, resources.vram_source);
    const running = status.running_tasks || [];
    $('elapsed').textContent = String(running.length);
    updateActivityVisual(running, status.active_agent);
    const pending = running.find((task) => task.status === 'pending_approval' && task.approval);
    if (pending) showApproval(pending);
  } catch (error) {
    $('connection').textContent = 'Backend unavailable';
    $('connection').classList.remove('connected');
    $('connection').classList.add('disconnected');
    if (!state.backendUnavailableReported) {
      addLog({ message: friendly(error), raw: error.message });
      state.backendUnavailableReported = true;
    }
  } finally {
    state.statusRefreshInFlight = false;
  }
}

async function loadHistory() {
  try {
    const items = await api('/history?last=60');
    $('history').replaceChildren();
    if (!items.length) {
      const empty = document.createElement('p');
      empty.className = 'empty-state';
      empty.textContent = 'No tasks yet. Start an analysis and it will appear here.';
      $('history').append(empty);
      return;
    }
    const outcomeLabels = {
      completed: 'Completed', partial: 'Partial results', preview_only: 'Not run (Safe Mode)',
      blocked: 'Blocked', incomplete: 'Needs more evidence', failed: 'Failed',
    };
    for (const item of items) {
      const button = document.createElement('button');
      button.className = 'history-item';
      button.type = 'button';
      button.setAttribute('aria-pressed', String(item.task_id === state.selectedTask));
      if (item.task_id === state.selectedTask) button.classList.add('selected');
      const description = document.createElement('span');
      description.textContent = item.description || 'Untitled task';
      const extra = document.createElement('small');
      const duration = Number(item.time_taken_seconds);
      extra.textContent = `${outcomeLabels[item.outcome] || item.status || 'Status unavailable'}${Number.isFinite(duration) ? ` · ${duration.toFixed(1)} sec` : ''}`;
      extra.title = item.outcome_message || '';
      button.append(description, extra);
      button.onclick = async () => {
        state.selectedTask = item.task_id;
        await loadHistory();
        $('logs').replaceChildren();
        $('current-activity').textContent = 'Loading task activity…';
        try {
          const logs = await api(`/history/${encodeURIComponent(item.task_id)}/logs`);
          for (const event of logs.events || []) addLog(event);
          $('logs').scrollTop = $('logs').scrollHeight;
        } catch (error) {
          addLog({ message: friendly(error), raw: error.message });
        }
      };
      $('history').append(button);
    }
  } catch (error) {
    addLog({ message: friendly(error), raw: error.message });
  }
}

async function submitTask() {
  const target = $('target').value.trim();
  const task = $('task').value.trim();
  $('form-error').textContent = '';
  $('target').removeAttribute('aria-invalid');
  $('task').removeAttribute('aria-invalid');
  if (!target || target.length > 2048 || target === '*' || ['all', 'any', 'anywhere', '0.0.0.0', '0.0.0.0/0', '::', '::/0'].includes(target.toLowerCase())) {
    $('target').setAttribute('aria-invalid', 'true');
    $('form-error').textContent = 'Enter a specific host or network allowed by your operator scope.';
    $('target').focus();
    return;
  }
  if (!task) {
    $('task').setAttribute('aria-invalid', 'true');
    $('form-error').textContent = 'Add a short description of what you want Leon to examine.';
    $('task').focus();
    return;
  }
  $('submit').disabled = true;
  $('submit').textContent = 'Starting analysis…';
  try {
    const result = await api('/task', {
      method: 'POST',
      body: JSON.stringify({ task, target, preset: $('preset').value || null, safe_mode: state.safe }),
    });
    state.selectedTask = result.task_id;
    $('logs').replaceChildren();
    $('current-activity').textContent = 'Task queued. Leon will show each step here.';
    addLog({ task_id: result.task_id, message: 'Task queued. Waiting for the first update.' });
    await loadHistory();
    await refreshStatus();
  } catch (error) {
    $('form-error').textContent = friendly(error);
  } finally {
    $('submit').disabled = false;
    $('submit').innerHTML = 'Start analysis <span aria-hidden="true">→</span>';
  }
}

function showApproval(task) {
  const approval = task.approval;
  if (!approval) return;
  state.pendingApprovalTask = task.task_id;
  $('approval-title').textContent = 'Approve this action?';
  $('approval-text').textContent = approval.description || 'A task step needs your review before it can continue.';
  $('approval-risk').textContent = `Risk: ${approval.risk || 'unknown'} · Can repeat safely: ${approval.idempotent === true ? 'yes' : 'no'}`;
  $('approval').classList.remove('hidden');
  $('reject').focus();
}

async function resolveApproval(approve) {
  const id = state.pendingApprovalTask;
  if (!id) return;
  try {
    await api(`/${approve ? 'approve' : 'reject'}/${encodeURIComponent(id)}`, { method: 'POST' });
    if (state.pendingApprovalTask === id) {
      state.pendingApprovalTask = null;
      $('approval').classList.add('hidden');
      addLog({ task_id: id, message: approve ? 'Approval sent. The task will continue.' : 'Task rejected. It stopped at this checkpoint.' });
    }
    await refreshStatus();
    await loadHistory();
  } catch (error) {
    $('approval-text').textContent = friendly(error);
  }
}

function renderReport(result) {
  const report = result.report;
  const list = $('check-list');
  list.replaceChildren();
  for (const check of report.checks) {
    const row = document.createElement('div');
    row.className = `check ${check.status}`;
    const icon = document.createElement('b');
    icon.className = 'check-icon';
    icon.textContent = check.status === 'pass' ? '✓' : check.status === 'warning' ? '!' : check.status === 'checking' ? '…' : '×';
    const label = document.createElement('span');
    label.className = 'check-label';
    label.textContent = check.label;
    const message = document.createElement('span');
    message.className = 'check-message';
    message.textContent = check.message;
    row.append(icon, label, message);
    if (check.fix_available) {
      const fix = document.createElement('button');
      fix.className = 'button button-secondary button-small';
      fix.textContent = 'Fix this';
      fix.type = 'button';
      fix.onclick = () => fixCheck(check.key);
      row.append(fix);
    }
    list.append(row);
  }
  $('setup-details').textContent = JSON.stringify(report, null, 2);
  const binding = report.checks.find((check) => check.key === 'embedding_binding');
  const bindingReady = binding?.status === 'pass' || result.embedding_skipped;
  const allGreen = report.checks.every((check) => check.status === 'pass');
  $('continue').disabled = !(report.continue_enabled && bindingReady && allGreen);
  $('reduced').classList.toggle('hidden', !(report.continue_enabled && !allGreen));
  $('degraded-banner').classList.toggle('hidden', !result.degraded_embeddings);
  $('setup-progress').textContent = result.degraded_embeddings
    ? 'Full text search is unavailable. You can continue with clearly labeled reduced-quality search.'
    : '';
}

async function runCheck() {
  $('setup').classList.remove('hidden');
  $('app').classList.add('hidden');
  $('setup-progress').textContent = 'Checking this computer…';
  try {
    const result = await window.pywebview.api.run_check();
    renderReport(result);
  } catch (error) {
    $('setup-progress').textContent = `System checks could not run: ${friendly(error)}`;
    $('setup-details').textContent = error.stack || error.message;
  }
}

async function fixCheck(key) {
  $('setup-progress').textContent = 'Working… this may take a few minutes. Keep this window open.';
  try {
    const result = await window.pywebview.api.fix_check(key);
    renderReport(result);
  } catch (error) {
    $('setup-progress').textContent = friendly(error);
    $('setup-details').textContent = error.stack || error.message;
  }
}

async function startMain(degraded = false) {
  try {
    const stateResult = await window.pywebview.api.finish_setup(degraded);
    state.degraded = stateResult.degraded_embeddings;
    $('setup').classList.add('hidden');
    $('app').classList.remove('hidden');
    $('degraded-banner').classList.toggle('hidden', !state.degraded);
    refreshStatus();
    loadHistory();
    connectStream();
    setInterval(refreshStatus, 2500);
  } catch (error) {
    $('setup-progress').textContent = friendly(error);
  }
}

function bind() {
  initializeTheme();
  $('theme-toggle').onclick = () => {
    const theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    applyTheme(theme);
    try { localStorage.setItem('leon-theme', theme); } catch { /* Theme remains active for this page. */ }
  };
  $('submit').onclick = submitTask;
  $('approve').onclick = () => resolveApproval(true);
  $('reject').onclick = () => resolveApproval(false);
  $('refresh-history').onclick = loadHistory;
  $('settings-recheck').onclick = runCheck;
  $('recheck').onclick = runCheck;
  $('continue').onclick = () => startMain(false);
  $('reduced').onclick = async () => {
    if (confirm('Continue with reduced-quality search? Leon will label this limitation in the workspace.')) startMain(true);
  };
  $('safe-toggle').onclick = () => {
    if (state.safe && !confirm('Turn Safe Mode off for future tasks? Live tools still require local API enablement and an in-scope target.')) return;
    state.safe = !state.safe;
    updateSafetyMode();
    refreshStatus();
  };
  $('preset').onchange = () => {
    const prompts = {
      web: 'Review the in-scope web application for security issues.',
      crypto: 'Analyze the supplied cryptography challenge and identify a safe solution path.',
      pwn: 'Analyze the in-scope binary challenge and explain the likely vulnerability.',
      forensics: 'Analyze the supplied forensic evidence and summarize relevant findings.',
    };
    if ($('preset').value && !$('task').value.trim()) $('task').value = prompts[$('preset').value] || '';
  };
}

window.addEventListener('pywebviewready', async () => {
  bind();
  try {
    const config = await window.pywebview.api.get_client_config();
    state.base = config.base_url;
    state.token = config.token || '';
    state.safe = true;
    state.degraded = config.degraded_embeddings;
    updateSafetyMode();
    if (config.show_setup) {
      $('setup').classList.remove('hidden');
      renderReport(config);
    } else {
      $('app').classList.remove('hidden');
      $('degraded-banner').classList.toggle('hidden', !state.degraded);
      refreshStatus();
      loadHistory();
      connectStream();
      setInterval(refreshStatus, 2500);
    }
  } catch (error) {
    $('setup').classList.remove('hidden');
    $('setup-progress').textContent = friendly(error);
    $('setup-details').textContent = error.stack || error.message;
  }
});
