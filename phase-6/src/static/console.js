// Console shell: navigation, themes, dialogs, plain-language labels, and the screens added to dashboard.js.
// It only reads the same data as dashboard.js; every change still goes through the token-protected API calls there.
const $ = id => document.getElementById(id);
const CALM = () => matchMedia('(prefers-reduced-motion: reduce)').matches;
const VIEWS = ['home', 'alerts', 'cases', 'network', 'industrial', 'dbdemo', 'endpoints', 'users', 'compliance', 'reports', 'verification', 'settings'];
let SNAP = {}, ROWS = [], SELECTED = null;

// ---------------------------------------------------------------- words
const THREATS = {portscan: 'Port scan', bot: 'Infected device contacting its controller', ddos: 'Flood attack from many sources', 'dos hulk': 'Web server flood', 'dos goldeneye': 'Web server flood',
  'dos slowloris': 'Slow web attack that ties up a server', 'dos slowhttptest': 'Slow web attack that ties up a server', 'ftp-patator': 'Password guessing on file transfer (FTP)',
  'ssh-patator': 'Password guessing on remote login (SSH)', heartbleed: 'Heartbleed attack on encryption', infiltration: 'Break-in from inside the network', unclassified_attack: 'Unusual connection',
  'dos ping flood': 'Ping flood', 'dos syn flood': 'Connection flood', 'ping sweep': 'Search for devices (ping sweep)', 'lateral movement': 'One computer reaching for others', 'brute force login': 'Repeated login attempts', benign: 'Normal'};
const threatName = t => THREATS[String(t || '').toLowerCase()] || String(t || 'Unknown').replace(/_/g, ' ');
const REASONS = [[/^isolation_forest_anomaly.*?([\d.]+)\/100.*/i, (m, a) => `Behaviour differs from normal (${a} of 100)`],
  [/^unusual_login_hour_vs_user_baseline \(([\d.]+) vs ([\d.]+)\)/i, (m, a, b) => `Unusual login time (${clock(a)}, normally about ${clock(b)})`],
  [/^unusual_login_hour.*/i, () => 'Unusual login time']];
const clock = h => { const x = Math.round(Number(h) * 60); return `${String(Math.floor(x / 60) % 24).padStart(2, '0')}:${String(x % 60).padStart(2, '0')}`; };
function plainReason(r) {
  for (const [re, fn] of REASONS) if (re.test(r)) return String(r).replace(re, fn);
  const t = String(r).replace(/_/g, ' ').replace(/ vs user baseline/g, ' compared with normal');
  return t.charAt(0).toUpperCase() + t.slice(1);
}
const isTest = a => a.provenance === 'REPLAY_TEST' || a.provenance === 'UEBA_BATCH';
const dataChip = t => t ? '<span class="chip test">Test run</span>' : '<span class="chip live">Live</span>';
const SRC = {'NETWORK AI': 'Network', 'INSIDER UEBA': 'Users', COMPLIANCE: 'Compliance', 'CNI HOST': 'Computers'};
const STATUS = {open: 'Open', investigating: 'Investigating', resolved: 'Resolved', false_positive: 'False positive', containment_approved: 'Containment approved', closed: 'Closed'};
function describe(a) {
  const s = String(a.summary || ''); let m;
  if (a.source === 'NETWORK AI' && (m = s.match(/— (.+?) \(risk/))) return threatName(m[1]);
  if (a.source === 'INSIDER UEBA' && (m = s.match(/— (.+)$/))) return plainReason(m[1]);
  if (a.source === 'COMPLIANCE' && (m = s.match(/^(.+?): (.+?) — /))) return `${m[2]}: ${m[1].toLowerCase()}`;
  if (a.source === 'CNI HOST') return s.replace(/^\[.+?\] Event \d+ — /, '');
  return s;
}
const where = a => a.source === 'NETWORK AI' && /^p3-e2e/.test(a.entity) ? 'Test traffic' : a.entity;
function when(ts) {
  const d = new Date(ts); if (!ts || isNaN(d)) return 'Unknown';
  const s = (Date.now() - d) / 1000;
  if (s >= 0 && s < 60) return 'Just now';
  if (s >= 0 && s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s >= 0 && s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return d.toLocaleString([], {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit'});
}
const plural = (n, one, many) => `${fmt(n)} ${n === 1 ? one : many || one + 's'}`;
const table = (head, rows, empty) => `<thead><tr>${head.map(h => `<th scope="col">${h}</th>`).join('')}</tr></thead><tbody>${rows.length ? rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('') : `<tr><td colspan="${head.length}" class="empty">${empty}</td></tr>`}</tbody>`;
const state = (kind, text) => `<span class="st ${kind}"><span class="dot ${kind === 'ok' ? 'ok' : 'off'}" ${kind === 'na' || kind === 'warn' ? 'style="background:currentColor"' : ''}></span>${esc(text)}</span>`;

// ---------------------------------------------------------------- dialogs and messages
function notify(text, bad) {
  const d = document.createElement('div'); d.className = 'toast' + (bad ? ' err' : ''); d.textContent = text; d.onclick = () => d.remove();
  $('toastWrap').prepend(d); setTimeout(() => d.remove(), bad ? 9000 : 4500);
}
function askForm({title, text, ok, fields = []}) {
  return new Promise(done => {
    const dlg = $('dlg'), form = $('dlgForm');
    form.innerHTML = `<h2 id="dlgT">${esc(title)}</h2>${text ? `<p class="sub">${esc(text)}</p>` : ''}` + fields.map(f => `<label>${esc(f.label)}${
      f.options ? `<select name="${f.name}">${f.options.map(o => `<option value="${esc(o[0])}">${esc(o[1])}</option>`).join('')}</select>`
      : f.type === 'textarea' ? `<textarea name="${f.name}" ${f.required ? 'required' : ''} ${f.min ? `minlength="${f.min}"` : ''}></textarea>`
      : `<input name="${f.name}" type="${f.type || 'text'}" ${f.required ? 'required' : ''} autocomplete="off" />`}</label>`).join('') +
      `<div class="row-actions"><button class="btn" type="button" id="dlgNo">Cancel</button><button class="btn btn-primary" value="ok">${esc(ok || 'OK')}</button></div>`;
    dlg.setAttribute('aria-labelledby', 'dlgT');
    let out = null;
    form.onsubmit = e => {
      const v = Object.fromEntries(new FormData(form)), short = fields.find(f => f.min && v[f.name].trim().length < f.min);
      if (short) { e.preventDefault(); const el = form.elements[short.name]; el.setCustomValidity(`Write at least ${short.min} characters.`); el.reportValidity(); el.oninput = () => el.setCustomValidity(''); return; }
      out = v;
    };
    $('dlgNo').onclick = () => dlg.close();
    dlg.onclose = () => done(out);
    dlg.showModal();
  });
}

// ---------------------------------------------------------------- navigation and theme
function go(name) { if (location.hash !== '#' + name) location.hash = name; else route(); }
function route(first) {
  const name = VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : 'home';
  VIEWS.forEach(v => $('view-' + v).classList.toggle('hidden', v !== name));
  document.querySelectorAll('.side a[data-view]').forEach(a => a.dataset.view === name ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
  document.body.classList.remove('nav-open');
  ({settings: loadSettings, reports: loadReports, compliance: loadEvidence}[name] || (() => {}))();
  document.title = (document.querySelector(`.side a[data-view="${name}"] span`).textContent) + ' · Sentinel-AI';
  if (first !== true) { scrollTo(0, 0); $('main').focus({preventScroll: true}); }
  ({compliance: loadPolicy, industrial: loadCni, dbdemo: loadDbDemo, cases: () => loadCases()}[name] || (() => {}))();
}
function setTheme(t) { document.documentElement.dataset.theme = t; $('themeBtn').textContent = t === 'dark' ? 'Light theme' : 'Dark theme'; try { localStorage.setItem('sentinelTheme', t); } catch (e) {} }
function segment(attr, map) {
  document.querySelectorAll(`[data-${attr}]`).forEach(b => b.onclick = () => {
    document.querySelectorAll(`[data-${attr}]`).forEach(x => x.setAttribute('aria-pressed', x === b));
    Object.entries(map).forEach(([k, id]) => $(id).classList.toggle('hidden', b.dataset[attr] !== k));
  });
}
// ---------------------------------------------------------------- Home
function renderHome(d) {
  const ph = d.platform_health || {}, up = (d.executive_summary || {}).unified_posture || {}, cp = d.compliance_posture || {}, hosts = ph.monitored_cni_hosts || [];
  const high = ROWS.filter(a => ['high', 'critical'].includes(a.severity) && a.source !== 'COMPLIANCE'), active = high.filter(a => ['open', 'investigating'].includes(a.triage_status || 'open'));
  const live = active.filter(a => !isTest(a)), test = active.length - live.length, off = hosts.filter(h => !isOnline(h)), gaps = cp.gaps_count ?? (cp.prioritized_gaps || []).length;
  let h, sub, act = ['#alerts', 'Review alerts'];
  if (!ph.es_reachable) { h = 'The database is not reachable'; sub = 'Numbers on this page may be old. Check that Docker and Elasticsearch are running.'; act = ['#home', 'Check sources']; }
  else if (live.length) { h = `${plural(live.length, 'high alert needs', 'high alerts need')} a review`; sub = test ? `Another ${test} came from test runs.` : ''; }
  else if (off.length) { h = `No high alerts. ${plural(off.length, 'computer sends', 'computers send')} no logs`; sub = 'Without logs, problems on that computer cannot be seen.'; act = ['#endpoints', 'See computers']; }
  else { h = 'Nothing needs attention right now'; sub = test ? `${plural(test, 'high alert')} came from test runs.` : 'No open high alerts, and every computer is sending logs.'; }
  $('h-home').textContent = h; $('homeSub').textContent = sub; $('homeAction').href = act[0]; $('homeAction').textContent = act[1];
  $('cntHigh').textContent = live.length; $('cntHighM').textContent = test ? `plus ${test} from test runs` : 'live data';
  $('cntOff').textContent = off.length; $('cntOffM').textContent = `of ${hosts.length} monitored`;
  $('cntGap').textContent = gaps; $('cntGapM').textContent = `score ${(cp.overall || {}).assessed_compliance_pct ?? '–'}%`;
  $('navAlerts').textContent = live.length; $('navAlerts').classList.toggle('hidden', !live.length);
  const names = ['Platform', 'Network', 'Users', 'Compliance'], p = up.pillar_scores || [];
  $('homeScore').innerHTML = `<div><h2>Security score</h2><div class="big">${esc(up.overall_score ?? '–')} <small>of 100</small></div><div class="m">Grade ${esc(up.grade || '–')}. Threat level ${esc(String(up.active_threat_risk_level || 'unknown').toLowerCase())}.</div></div>
    <dl>${p.map((x, i) => `<div><dt>${names[i] || esc(x.name)}</dt><dd class="bar-dd"><span class="bar-track"><span class="bar-fill" style="display:block;width:${Math.max(0, Math.min(100, Number(x.score) || 0))}%"></span></span></dd><dd>${esc(x.score ?? 'n/a')}</dd></div>`).join('')}</dl>`;
  const top = [...active].sort((a, b) => isTest(a) - isTest(b) || new Date(b.timestamp) - new Date(a.timestamp)).slice(0, 5);
  $('homeAlerts').innerHTML = table(['Severity', 'What happened', 'Where', 'When'], top.map(a => [sevBadge(a.severity), `<button class="rowbtn" data-open="${esc(a.alert_id)}">${esc(describe(a))}</button> ${isTest(a) ? dataChip(true) : ''}`, esc(where(a)), when(a.timestamp)]), 'No open high alerts.');
  $('homeHosts').innerHTML = hosts.map(x => `<li><div><strong>${esc(x.host)}</strong><div class="m">${x.is_local_node ? 'This PC' : 'Earlier node'}, ${fmt(x.events)} events</div></div><div style="text-align:right">${state(isOnline(x) ? 'ok' : 'bad', isOnline(x) ? 'Sending logs' : 'No recent logs')}<div class="m">${when(x.latest_timestamp)}</div></div></li>`).join('') || '<li class="m">No computer has sent logs yet.</li>';
}

// ---------------------------------------------------------------- Alerts: table and details
function renderAlertsStream() {
  ROWS = _ALERT_FEED || [];
  for (const a of ROWS) {  // an insider alert keeps its id when it is re-scored: drop AI texts about the older evidence
    const ev = JSON.stringify([a.summary, a.evidence || null]);
    if (a.alert_id in _EVID && _EVID[a.alert_id] !== ev) { delete _INV[a.alert_id]; delete _AIEXP[a.alert_id]; }
    _EVID[a.alert_id] = ev;
  }
  const q = $('fq').value.trim().toLowerCase(), sev = $('fSev').value, src = $('fSrc').value, st = $('fSt').value, data = $('fData').value;
  const rows = ROWS.filter(a => { const s = a.triage_status || 'open';
    return (!sev || (sev === 'hc' ? ['high', 'critical'].includes(a.severity) : a.severity === sev)) && (!src || a.source === src) && (!st || (st === 'active' ? ['open', 'investigating'].includes(s) : s === st)) &&
      (!data || (data === 'test') === isTest(a)) && (!q || [a.entity, a.summary, describe(a), SRC[a.source], (a.mitre || []).join(' ')].join(' ').toLowerCase().includes(q)); });
  $('feedBadge').textContent = `${rows.length} of ${ROWS.length} shown`;
  $('alertsSub').textContent = ROWS.length ? `The ${ROWS.length} most important current alerts. Choose one to see why it was raised and what to do.` : 'No alerts have been loaded. If this looks wrong, check the status line at the top.';
  $('alertTable').className = 'pick ' + $('fDen').value;
  const keep = document.activeElement?.dataset?.open && document.activeElement.closest('#alertTable') ? document.activeElement.dataset.open : null;
  $('alertTable').innerHTML = table(['Severity', 'What happened', 'Where', 'When', 'Status', 'Source', 'Data'], rows.map(a => [sevBadge(a.severity), `<button class="rowbtn" data-open="${esc(a.alert_id)}">${esc(describe(a))}</button>`, esc(where(a)),
    `<span title="${esc(new Date(a.timestamp).toLocaleString())}">${when(a.timestamp)}</span>`, `<span class="tr-badge tr-${esc(a.triage_status || 'open')}">${esc(STATUS[a.triage_status || 'open'] || a.triage_status)}</span>`, esc(SRC[a.source] || a.source), dataChip(isTest(a))]), ROWS.length ? 'No alerts match these filters.' : 'No alerts to show.');
  markSelected('alertTable', SELECTED);
  if (keep) document.querySelector(`#alertTable [data-open="${CSS.escape(keep)}"]`)?.focus({preventScroll: true});
  if (SELECTED && !ROWS.some(a => a.alert_id === SELECTED)) closeAlert();
  else if (SELECTED && !$('drawer').querySelector('details[open], .ai-exp[data-done="0"][style*="block"]')) drawAlert(false);
}
function markSelected(tid, id) { document.querySelectorAll(`#${tid} tbody tr`).forEach(tr => { const b = tr.querySelector('[data-open]'); if (b) tr.setAttribute('aria-selected', b.dataset.open === id); }); }
function openAlert(id) {
  if (!ROWS.some(a => a.alert_id === id)) { notify('This alert is no longer in the current list.', true); return; }
  if (!$('alertTable').querySelector(`[data-open="${CSS.escape(id)}"]`)) clearFilters();
  SELECTED = id; go('alerts'); drawAlert(true); markSelected('alertTable', id);
}
function closeAlert() { const id = SELECTED; SELECTED = null; $('drawer').classList.add('hidden'); $('alertSplit').classList.remove('open'); markSelected('alertTable', null); document.querySelector(`#alertTable [data-open="${CSS.escape(id || '')}"]`)?.focus(); }
function drawAlert(focus) {
  const a = ROWS.find(x => x.alert_id === SELECTED); if (!a) return;
  const id = idArg(a.alert_id), st = a.triage_status || 'open', top = $('drawer').scrollTop, closed = st === 'resolved' || st === 'false_positive';
  const act = (s, t, main) => `<button class="btn ${main ? 'btn-primary' : ''}" onclick="triageAlert('${id}','${s}')">${t}</button>`;
  const why = (a.why || []).length ? `<p>The network AI scored this connection as an attack. Strongest signals (SHAP, + pushes towards attack):</p><p class="m" title="Contribution to the attack score compared with a normal reference (${esc(a.why_method || '')}). It explains the model, not the truth.">${a.why.map(w => `<code>${esc(w.feature)}</code> ${Number(w.contribution) >= 0 ? '+' : ''}${Number(w.contribution).toFixed(3)}`).join(' · ')}</p>`
    : a.source === 'COMPLIANCE' ? `<p>${esc((a.summary.split(' — ')[1] || a.summary))}</p>` : a.source === 'CNI HOST' ? '<p>A normal record from this computer, shown for information.</p>' : `<p>${esc(describe(a))}.</p>`;
  $('drawer').innerHTML = `<div class="dh"><div>${sevBadge(a.severity)} ${dataChip(isTest(a))}</div><button class="icon-btn" id="drawerX" aria-label="Close details"><svg class="ic"><use href="#i-close"/></svg></button></div>
    <h2>${esc(describe(a))}</h2>
    <div class="tr-actions">${st === 'open' ? act('investigating', 'Start investigating', true) : ''}${closed ? act('open', 'Reopen', true) : act('resolved', 'Resolve') + act('false_positive', 'False positive')}
      <button class="btn" onclick="explainAlert('${id}')" onmouseenter="warmAI()">Explain</button><button class="btn" onclick="investigateAlert('${id}')">Run checks</button></div>
    <div id="aiexp-${id}" class="ai-exp" data-done="${_AIEXP[a.alert_id] ? 1 : 0}" style="display:${_AIEXP[a.alert_id] ? 'block' : 'none'}">${_AIEXP[a.alert_id] || ''}</div>
    <div id="inv-${id}" class="ai-exp" style="display:${_INV[a.alert_id] ? 'block' : 'none'}">${_INV[a.alert_id] || ''}</div>
    <h3>Why this was raised</h3>${why}${isTest(a) ? '<p class="m">This is test data, not a real attack.</p>' : ''}
    <h3>Key facts</h3><dl class="facts"><dt>Where</dt><dd>${esc(where(a))}</dd><dt>When</dt><dd>${esc(new Date(a.timestamp).toLocaleString())}</dd><dt>Status</dt><dd>${esc(STATUS[st] || st)}</dd><dt>Source</dt><dd>${esc(SRC[a.source] || a.source)}</dd><dt>Record</dt><dd><code>${esc(a.entity)}</code> <span class="m">${esc(a.provenance)}</span></dd>
      ${a.source === 'NETWORK AI' ? `<dt>Decided by</dt><dd>${deciderBadge(a)}${a.v11 && a.decided_by !== 'v11j' ? ' ' + v11Badge(a.v11) : ''}</dd>` : ''}
      ${a.triage_reopened ? `<dt>Reopened</dt><dd>${esc(a.triage_reopened)}. Earlier closed by ${esc(a.triage_analyst)}: ${esc(a.triage_note)}</dd>` : ''}
      ${closed ? `<dt>Closed by</dt><dd>${a.triage_justified ? `${esc(a.triage_analyst)}: ${esc(a.triage_note)}` : 'No reason recorded, so it still counts as open in the score'}</dd>` : ''}</dl>
    ${(a.mitre || []).length ? `<h3>Attack technique</h3><p>${[...new Set(a.mitre)].map(t => { const x = ((SNAP.attack_coverage || {}).techniques || []).find(y => y.id === t); return `<a href="https://attack.mitre.org/techniques/${esc(t).replace('.', '/')}/" target="_blank" rel="noopener">${esc(t)}</a> ${x ? esc(x.name) : ''}`; }).join('<br>')}</p>` : ''}
    <details><summary>Technical record</summary><pre>${esc(JSON.stringify(a, null, 2))}</pre></details>`;
  $('drawer').classList.remove('hidden'); $('alertSplit').classList.add('open'); $('drawerX').onclick = closeAlert;
  if (focus) { $('drawer').scrollTop = 0; $('drawer').focus({preventScroll: true}); } else $('drawer').scrollTop = top;
}
function clearFilters() { ['fq', 'fSev', 'fSrc', 'fSt', 'fData'].forEach(i => $(i).value = ''); renderAlertsStream(); }

// ---------------------------------------------------------------- Network, endpoints, users, compliance
function renderAreas(d) {
  const nd = d.network_detection || {}, ph = d.platform_health || {}, iu = d.insider_ueba || {}, cp = d.compliance_posture || {}, hosts = ph.monitored_cni_hosts || [], ov = cp.overall || {};
  $('netSub').textContent = `${fmt(nd.live_flow_count)} live connections checked, ${fmt(nd.live_attack_count)} marked for a look. Last one ${when(nd.latest_live_flow_utc)}.`;
  const bad = nd.threat_type_counts || {}, named = {}; Object.entries(bad).forEach(([k, v]) => { if (k.toLowerCase() !== 'benign') named[threatName(k)] = (named[threatName(k)] || 0) + v; });
  $('p3Threats').innerHTML = barRows(Object.fromEntries(Object.entries(named).sort((a, b) => b[1] - a[1])));
  const off = hosts.filter(h => !isOnline(h)).length;
  $('epSub').textContent = `${plural(hosts.length, 'computer')} monitored, ${off ? off + ' without recent logs' : 'all sending logs'}.`;
  const risky = (iu.top_risky_users || []).filter(u => u.alerts > 0).length;
  $('usrSub').textContent = `${plural(risky, 'user')} with unusual behaviour, from ${fmt(iu.live_sessions_count)} live and ${fmt((iu.total_docs || 0) - (iu.live_sessions_count || 0))} test sessions.`;
  $('cmpSub').textContent = `${ov.assessed_compliance_pct ?? '–'}% on the ${ov.total_controls ?? '–'} controls this project checks. ${plural(cp.gaps_count ?? 0, 'gap')} to close. This is an academic prototype, not a certification.`;
}
// ---------------------------------------------------------------- Reports
let REP = null;
async function createReport() {
  if (REP) return;
  const ai = $('rbAi').checked, key = 'sentinelReportSeconds' + (ai ? 'Ai' : ''), stopped = {by: false};
  let usual = ai ? 80 : 10; try { usual = Number(localStorage.getItem(key)) || usual; } catch (e) {}
  const t0 = Date.now(), ctl = new AbortController(); REP = ctl;
  const tick = setInterval(() => { const s = (Date.now() - t0) / 1000, pct = Math.round(Math.min(95, 100 * (1 - Math.exp(-2.2 * s / usual))));
    $('rbFill').style.width = pct + '%'; $('rbBar').setAttribute('aria-valuenow', pct); $('rbProgT').textContent = `Creating the report: ${Math.floor(s)} s so far, usually about ${Math.round(usual)} s`; }, 250);
  $('rbProg').classList.remove('hidden'); $('rbFill').style.width = '0';
  $('rbCancel').onclick = () => { stopped.by = true; ctl.abort(); };
  try {
    await downloadAssessment(ctl.signal);
    if (!stopped.by && $('rbStatus').textContent.startsWith('Downloaded')) try { localStorage.setItem(key, (Date.now() - t0) / 1000); } catch (e) {}
  } finally {
    clearInterval(tick); REP = null; $('rbProg').classList.add('hidden');
    if (stopped.by) $('rbStatus').textContent = 'Cancelled. The server may still finish it; if so, it appears in the history below.';
    loadReports();
  }
}

// ---------------------------------------------------------------- settings, activity log, report history, evidence per computer (read-only)
async function getJson(url) {
  const r = await fetch(url, {cache: 'no-store', credentials: 'same-origin'}); let d = {};
  try { d = await r.json(); } catch (e) {}
  if (!r.ok) throw new Error(d.error || `The server answered with an error (${r.status}).`);
  return d;
}
async function loadReports() {
  try { const d = await getJson('/api/assessment-reports'); $('repTable').innerHTML = table(['Report', 'Range', 'Created', 'Size', ''], d.reports.map(r => [`<code>${esc(r.id)}</code>`, esc(r.range), esc(new Date(r.created_utc).toLocaleString()), `${Math.round(r.bytes / 1024)} KB`, `<a class="btn" href="/api/assessment-reports/${encodeURIComponent(r.id)}" download="${esc(r.id)}.pdf">Download</a>`]), 'No reports yet. Create the first one above.'); }
  catch (e) { $('repTable').innerHTML = table(['Reports'], [], esc(e.message)); }
}
async function loadEvidence() {
  try {
    const d = await getJson('/api/endpoint-evidence'), K = {met: 'ok', partial: 'warn', not_assessed: 'na', gap: 'bad'}, L = {met: 'Met', partial: 'Partly met', not_assessed: 'Not assessed', gap: 'Gap'};
    $('epEvNote').textContent = d.note;
    $('cmpCoverage').innerHTML = table(['Standard', 'Controls in full', 'Checked here', 'Not assessed', 'Why not'], d.coverage.map(c => [`<strong>${esc(c.name)}</strong>`, fmt(c.size), fmt(c.checked), fmt(c.not_assessed), esc(c.reason)]), 'No assessment yet.');
    $('epEvidence').innerHTML = table(['Control', ...d.hosts.map(esc)], d.controls.map(c => [`<strong>${esc(c.name)}</strong><div class="m">${esc(c.refs)}</div>`, ...c.results.map(r => `${state(K[r.status], L[r.status])}<div class="m">${esc(r.reason)}</div>`)]), 'No computers to assess yet.');
  } catch (e) { $('epEvidence').innerHTML = table(['Evidence'], [], esc(e.message)); }
}
let AUDIT = [];
async function loadSettings() {
  try {
    const d = await getJson('/api/settings');
    $('setSources').innerHTML = table(['Source', 'Status', 'Records', 'Last record'], d.sources.map(s => [esc(s.name), state(s.state, s.status), s.count == null ? '–' : fmt(s.count), s.last_utc ? when(s.last_utc) : '–']), 'No sources.');
    $('setRules').innerHTML = table(['Rule', 'Raises an alert at', 'Status'], d.rules.map(r => [esc(r.name), esc(r.limit), state(r.on ? 'ok' : 'na', r.on ? 'On' : 'Off')]), 'The rule file is not available.');
    $('setMisc').innerHTML = table(['Setting', 'Now', 'How to change it'], d.misc.map(r => [esc(r.name), esc(r.value), `<code>${esc(r.how)}</code>`]), '–');
  } catch (e) { $('setSources').innerHTML = table(['Settings'], [], esc(e.message)); }
  try { AUDIT = (await getJson('/api/activity-log')).entries; drawAudit(); } catch (e) { $('audTable').innerHTML = table(['Activity'], [], esc(e.message)); }
}
function drawAudit() {
  const f = $('audFilter').value, show = a => f === 'people' ? !a.auto : f === 'refused' ? !a.ok : !f || a.kind === f;
  $('audTable').innerHTML = table(['When', 'Who', 'What', 'About', 'Result', 'Reason'], AUDIT.filter(show).map(a => [`<span title="${esc(a.ts)}">${when(a.ts)}</span>`, esc(a.who || 'Unknown'), esc(a.what), `<code>${esc(a.about)}</code>`, state(a.ok ? 'ok' : 'bad', a.ok ? 'Done' : 'Refused'), esc(a.note)]), 'Nothing recorded yet.');
}

// ---------------------------------------------------------------- start
const _baseRender = render;
render = d => { SNAP = d; ROWS = (d.executive_summary || {}).unified_threat_feed || []; if (!d.metadata) { $('h-home').textContent = 'Collecting the first results…'; return; } _baseRender(d); renderHome(d); renderAreas(d); };
document.addEventListener('click', e => {
  const tr = e.target.closest('.pick tbody tr'), b = e.target.closest('[data-open]') || (tr && !e.target.closest('a,button') && tr.querySelector('[data-open]'));
  if (b) openAlert(b.dataset.open);
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && !$('dlg').open) { if ($('chatPanel').style.display === 'flex') toggleChat(); else if (SELECTED && !$('view-alerts').classList.contains('hidden')) closeAlert(); }
  const b = document.activeElement; // up and down move between rows
  if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && b?.dataset?.open && b.closest('.pick')) { const all = [...b.closest('table').querySelectorAll('[data-open]')], n = all[all.indexOf(b) + (e.key === 'ArrowDown' ? 1 : -1)]; if (n) { e.preventDefault(); n.focus(); } }
});
['fq', 'fSev', 'fSrc', 'fSt', 'fData', 'fDen'].forEach(i => $(i).addEventListener('input', renderAlertsStream));
$('fClear').onclick = () => { clearFilters(); $('fSt').value = 'active'; renderAlertsStream(); };
$('globalSearch').onsubmit = e => { e.preventDefault(); clearFilters(); $('fq').value = $('gq').value; renderAlertsStream(); go('alerts'); };
$('caseFilter').onchange = () => loadCases();
$('audFilter').onchange = drawAudit;
$('themeBtn').onclick = () => setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
$('navToggle').onclick = () => { const small = innerWidth <= 760, on = document.body.classList.toggle(small ? 'nav-open' : 'nav-min'); $('navToggle').setAttribute('aria-expanded', small ? on : !on); };
segment('asub', {list: 'alertsList', attack: 'alertsAttack'}); segment('csub', {std: 'cmpStd', org: 'cmpOrg'});
setTheme(document.documentElement.dataset.theme || 'dark');
addEventListener('hashchange', route); route(true);
loadSnapshot(false).catch(e => { $('h-home').textContent = 'The dashboard server did not answer'; $('homeSub').textContent = e.message; });
loadCases(); setInterval(() => loadCases(true), 15000); setInterval(autoRefresh, 15000);
setInterval(() => { if (!$('view-industrial').classList.contains('hidden')) loadCni(); }, 5000);
connectStream();

document.querySelectorAll('.tw').forEach(t => { t.tabIndex = 0; t.setAttribute('role', 'region'); t.setAttribute('aria-label', ((t.closest('.card') || t).querySelector('h2,h3') || t.closest('.view').querySelector('h1,h2')).textContent + ' table'); });
