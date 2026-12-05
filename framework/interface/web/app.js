const $ = (id) => document.getElementById(id);
const state = {base: location.origin, token: '', safe: true, selectedTask: null, degraded: false, ws: null};
const terminal = new Set(['completed','error','rejected','timed_out']);
window.setupProgress = (message) => { if ($('setup-progress')) $('setup-progress').textContent = message; };
function renderCheck(check) {
  const list = $('check-list');
  list.querySelectorAll('p').forEach(item => item.remove());
  let row = Array.from(list.children).find(item => item.dataset.checkKey === check.key);
  if (!row) {
    row = document.createElement('div');
    row.dataset.checkKey = check.key;
    const icon = document.createElement('b'); icon.className = 'check-icon';
    const label = document.createElement('span'); label.className = 'check-label';
    const message = document.createElement('span'); message.className = 'check-message';
    row.append(icon, label, message);
    list.append(row);
  }
  row.className = `check ${check.status}`;
  row.querySelector('.check-icon').textContent = check.status === 'pass' ? '✓' : check.status === 'warning' ? '!' : check.status === 'checking' ? '…' : '×';
  row.querySelector('.check-label').textContent = check.label;
  row.querySelector('.check-message').textContent = check.message;
  const oldButton = row.querySelector('button');
  if (oldButton) oldButton.remove();
  if (check.fix_available) {
    const fix = document.createElement('button'); fix.className = 'quiet'; fix.textContent = 'Fix this';
    fix.onclick = () => fixCheck(check.key); row.append(fix);
  }
}
window.setupCheckUpdate = (check) => {
  $('setup').classList.remove('hidden'); $('app').classList.add('hidden');
  renderCheck(check);
};

function api(path, options={}) {
  return fetch(state.base + path, {...options, headers:{'Content-Type':'application/json','X-Token':state.token,...(options.headers||{})}}).then(async response => {
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || `Backend returned ${response.status}.`);
    return data;
  }).catch(error => { if (error instanceof TypeError) throw new Error(`Cannot reach the agent backend at ${state.base}. Start it or check the backend settings.`); throw error; });
}
function friendly(error) { return error?.message || 'The request failed. Open Advanced details for more information.'; }
function timeLabel(value) { try { return new Date(value).toLocaleTimeString(); } catch { return ''; } }
function addLog(event) {
  if (event.task_id && event.task_id === state.selectedTask && event.message) $('current-activity').textContent=event.message;
  const row=document.createElement('article'); row.className='log-row';
  const time=document.createElement('time'); time.textContent=timeLabel(event.timestamp);
  const message=document.createElement('span'); message.textContent=event.message || 'Task activity recorded.';
  const details=document.createElement('details'); const summary=document.createElement('summary'); summary.textContent='Advanced details';
  const raw=document.createElement('pre'); raw.textContent=JSON.stringify(event.raw ?? event,null,2); details.append(summary,raw); row.append(time,message,details); $('logs').prepend(row);
  while ($('logs').children.length>500) $('logs').lastElementChild.remove();
}
async function connectStream() {
  if (state.ws) state.ws.close();
  $('stream-state').textContent='Connecting…';
  try {
    const {ticket}=await api('/stream-ticket',{method:'POST'});
    if(!ticket) throw new Error('The backend did not issue a WebSocket access ticket.');
    const scheme=state.base.startsWith('https:')?'wss:':'ws:';
    const url=new URL('/stream',state.base); url.protocol=scheme; url.searchParams.set('ticket',ticket);
    const socket=new WebSocket(url); state.ws=socket;
    socket.onopen=()=>{$('stream-state').textContent='Live';};
    socket.onmessage=message=>{try{const event=JSON.parse(message.data);if(event.task_id&&event.task_id===state.selectedTask)addLog(event);if(event.type==='approval_required') refreshStatus();}catch{addLog({message:'A live event could not be displayed.',raw:message.data});}};
    socket.onclose=()=>{if ($('app').classList.contains('hidden')) return; $('stream-state').textContent='Reconnecting…';setTimeout(connectStream,1200);};
    socket.onerror=()=>{$('stream-state').textContent='Reconnecting…';};
  } catch(error) {
    $('stream-state').textContent='Reconnecting…';
    setTimeout(connectStream,1200);
  }
}
function setMeter(prefix, used, total) {
  const text=used!=null&&total!=null?`${Number(used).toFixed(1)} / ${Number(total).toFixed(1)} GB`:'Unavailable';
  $(prefix).textContent=text; const percent=used!=null&&total?Math.min(100,Math.max(0,used/total*100)):0; $(`${prefix}-meter`).style.width=`${percent}%`;
}
function setGpu(name, used, total, source) {
  $('gpu').textContent=name||'GPU identity unavailable';
  const hasUsage=used!=null;
  const windowsAggregate=source==='windows_pdh';
  $('gpu-memory').textContent=hasUsage&&total!=null?(windowsAggregate?`Dedicated GPU memory across adapters: ${Number(used).toFixed(1)} / ${Number(total).toFixed(1)} GB`:`VRAM: ${Number(used).toFixed(1)} / ${Number(total).toFixed(1)} GB`):hasUsage?`Dedicated GPU memory in use: ${Number(used).toFixed(1)} GB across adapters · total unavailable`:'VRAM usage unavailable';
  const percent=hasUsage&&total?Math.min(100,Math.max(0,used/total*100)):0;
  $('gpu-meter').style.width=`${percent}%`;
}
async function refreshStatus() {
  try {
    const status=await api('/status'); $('connection').textContent='Connected';
    const toolState=state.safe?'Safe Mode is on: tasks will not run live tools.':status.live_tools_enabled?'Live tools enabled for allowlisted targets.':'Live tools disabled in server settings.';
    const unavailable=Object.entries(status.live_tool_unavailable||{}).map(([name,reason])=>name+': '+reason);
    $('tool-capability').textContent=unavailable.length?toolState+' Unavailable: '+unavailable.join('; '):toolState;
    $('tool-capability').title=unavailable.join(' | ');
    if(status.degraded_embeddings){state.degraded=true;$('degraded-banner').classList.remove('hidden');}
    $('active-agent').textContent=status.active_agent||'Idle';
    const resources=status.resources||{};setMeter('ram',resources.ram_used_gb,resources.ram_total_gb);setGpu(resources.gpu_name,resources.vram_used_gb,resources.vram_total_gb,resources.vram_source);
    const running=status.running_tasks||[];$('elapsed').textContent=String(running.length);
    const pending=running.find(task=>task.status==='pending_approval'&&task.approval);
    if(pending) showApproval(pending);
  } catch(error) {$('connection').textContent='Backend unavailable';addLog({message:friendly(error),raw:error.message});}
}
async function loadHistory() {
  try {
    const items=await api('/history?last=60');$('history').replaceChildren();
    for(const item of items){const button=document.createElement('button');button.className='history-item';button.type='button';
      button.textContent=item.description||'Untitled task';const extra=document.createElement('small');
      const outcomeLabels={completed:'Completed',partial:'Partial results',preview_only:'Not run (Safe Mode)',blocked:'Blocked',incomplete:'Needs more evidence',failed:'Failed'};
      extra.textContent=item.target+' · '+(outcomeLabels[item.outcome]||item.status)+' · '+item.time_taken_seconds.toFixed(1)+'s';
      extra.title=item.outcome_message||'';button.append(extra);
      button.onclick=async()=>{state.selectedTask=item.task_id;$('logs').replaceChildren();$('current-activity').textContent='Loading task activity…';try{const logs=await api(`/history/${encodeURIComponent(item.task_id)}/logs`);for(const event of logs.events||[])addLog(event);$('logs').scrollTop=$('logs').scrollHeight;}catch(error){addLog({message:friendly(error),raw:error.message});}};$('history').append(button);
    }
  } catch(error){addLog({message:friendly(error),raw:error.message});}
}
async function submitTask() {
  const target=$('target').value.trim(), task=$('task').value.trim();$('form-error').textContent='';
  if(!target||target.length>2048||target==='*'||['all','any','anywhere','0.0.0.0','0.0.0.0/0','::','::/0'].includes(target.toLowerCase())){$('form-error').textContent='Enter a specific target or scope. Wildcards are not allowed.';return;}
  if(!task){$('form-error').textContent='Enter a task description.';return;}
  $('submit').disabled=true;
  try {const result=await api('/task',{method:'POST',body:JSON.stringify({task,target,preset:$('preset').value||null,safe_mode:state.safe})});state.selectedTask=result.task_id;$('logs').replaceChildren();$('current-activity').textContent='Task queued; waiting for agent progress.';addLog({task_id:result.task_id,message:`Task queued: ${result.task_id}`,raw:result});await loadHistory();await refreshStatus();}
  catch(error){$('form-error').textContent=friendly(error);}
  finally{$('submit').disabled=false;}
}
function showApproval(task) {
  const approval=task.approval; if(!approval)return;state.selectedTask=task.task_id;
  $('approval-title').textContent=`Approval required · ${task.task_id}`;$('approval-text').textContent=approval.description||'A task step needs your review before it can continue.';
  $('approval-risk').textContent=`Risk: ${approval.risk||'unknown'} · Idempotent: ${approval.idempotent===true?'yes':'no'}`;$('approval').classList.remove('hidden');
}
async function resolveApproval(approve) {
  const id=state.selectedTask;if(!id)return;
  try{await api(`/${approve?'approve':'reject'}/${encodeURIComponent(id)}`,{method:'POST'});$('approval').classList.add('hidden');addLog({message:approve?'Approval sent. The task will continue.':'Task rejected. It will stop at this checkpoint.',raw:{task_id:id,decision:approve?'approve':'reject'}});await refreshStatus();await loadHistory();}
  catch(error){$('approval-text').textContent=friendly(error);}
}
function renderReport(result) {
  const report=result.report;const list=$('check-list');list.replaceChildren();
  for(const check of report.checks){const row=document.createElement('div');row.className=`check ${check.status}`;
    const icon=document.createElement('b');icon.className='check-icon';icon.textContent=check.status==='pass'?'✓':check.status==='warning'?'!':'×';
    const label=document.createElement('span');label.className='check-label';label.textContent=check.label;
    const message=document.createElement('span');message.className='check-message';message.textContent=check.message;
    row.append(icon,label,message);
    if(check.fix_available){const fix=document.createElement('button');fix.className='quiet';fix.textContent='Fix this';fix.onclick=()=>fixCheck(check.key);row.append(fix);}
    list.append(row);
  }
  $('setup-details').textContent=JSON.stringify(report,null,2);
  const binding=report.checks.find(c=>c.key==='embedding_binding');const bindingReady=binding?.status==='pass'||result.embedding_skipped;
  const allGreen=report.checks.every(c=>c.status==='pass');
  $('continue').disabled=!(report.continue_enabled&&bindingReady&&allGreen);
  $('reduced').classList.toggle('hidden',!(report.continue_enabled&&!allGreen));
  $('degraded-banner').classList.toggle('hidden',!result.degraded_embeddings);
  $('setup-progress').textContent=result.degraded_embeddings?'Nomic search is unavailable. You can continue with explicitly reduced hash retrieval.':'';
}
async function runCheck() {
  $('setup').classList.remove('hidden');$('app').classList.add('hidden');$('setup-progress').textContent='Checking system…';
  try{const result=await window.pywebview.api.run_check();renderReport(result);}
  catch(error){$('setup-progress').textContent=`System checks could not run: ${friendly(error)}`;$('setup-details').textContent=error.stack||error.message;}
}
async function fixCheck(key) {
  $('setup-progress').textContent='Working… this may take a few minutes. Please keep this window open.';
  try{const result=await window.pywebview.api.fix_check(key);renderReport(result);}
  catch(error){$('setup-progress').textContent=friendly(error);$('setup-details').textContent=error.stack||error.message;}
}
async function startMain(degraded=false) {
  try{const stateResult=await window.pywebview.api.finish_setup(degraded);state.degraded=stateResult.degraded_embeddings;$('setup').classList.add('hidden');$('app').classList.remove('hidden');$('degraded-banner').classList.toggle('hidden',!state.degraded);refreshStatus();loadHistory();connectStream();setInterval(refreshStatus,2500);}
  catch(error){$('setup-progress').textContent=friendly(error);}
}
function bind() {
  $('submit').onclick=submitTask;$('approve').onclick=()=>resolveApproval(true);$('reject').onclick=()=>resolveApproval(false);
  $('refresh-history').onclick=loadHistory;$('settings-recheck').onclick=runCheck;$('recheck').onclick=runCheck;
  $('continue').onclick=()=>startMain(false);$('reduced').onclick=async()=>{if(confirm('Continue with the listed system limitations? Any unavailable Nomic embedding runtime will use clearly labeled reduced hash retrieval.'))startMain(true);};
  $('safe-toggle').onclick=()=>{if(state.safe){if(!confirm('Turn Safe Mode off? This changes the safety setting for future tasks.'))return;state.safe=false;}else state.safe=true;$('safe-pill').textContent=state.safe?'Safe Mode on':'Safe Mode off';$('safe-pill').style.background=state.safe?'#133323':'#482b22';};
  $('preset').onchange=()=>{const prompts={web:'Review the in-scope web application for security issues.',crypto:'Analyze the supplied cryptography challenge and identify a safe solution path.',pwn:'Analyze the in-scope binary challenge and explain the likely vulnerability.',forensics:'Analyze the supplied forensic evidence and summarize relevant findings.'};if($('preset').value&&!$('task').value.trim())$('task').value=prompts[$('preset').value]||'';};
}
window.addEventListener('pywebviewready',async()=>{
  bind();
  try{const config=await window.pywebview.api.get_client_config();state.base=config.base_url;state.token=config.token||'';state.safe=true;state.degraded=config.degraded_embeddings;
    $('safe-pill').textContent='Safe Mode on';
    if(config.show_setup){$('setup').classList.remove('hidden');renderReport(config);}
    else{$('app').classList.remove('hidden');$('degraded-banner').classList.toggle('hidden',!state.degraded);refreshStatus();loadHistory();connectStream();setInterval(refreshStatus,2500);}
  }catch(error){$('setup').classList.remove('hidden');$('setup-progress').textContent=friendly(error);$('setup-details').textContent=error.stack||error.message;}
});
