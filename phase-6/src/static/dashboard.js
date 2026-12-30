// ---------------- Expired MFA login: behind https://soc.sentinel.lab the proxy answers API calls with a redirect to the
// login page once the Authelia session ends. fetch() cannot follow that cross-origin redirect and reports only
// "Failed to fetch", so it is detected here and shown as a clear "log in again" message.
const LOGIN_EXPIRED = 'Your login has expired. Click "Log in again" at the top of the page, then retry.';
function showLoginExpired(on) {
  let b = document.getElementById('loginExpired');
  if (!on) { if (b) b.remove(); return; }
  if (b) return;
  b = document.createElement('div');
  b.id = 'loginExpired'; b.setAttribute('role', 'alert');
  b.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:9999;background:#b45309;color:#fff;padding:10px;text-align:center;font-weight:600;';
  b.append('Login expired: live data is paused and AI Explain will not work. ');
  const btn = document.createElement('button');
  btn.textContent = 'Log in again'; btn.style.cssText = 'margin-left:8px;padding:4px 12px;cursor:pointer;';
  btn.onclick = () => location.reload();
  b.append(btn); document.body.append(b);
}
const _rawFetch = window.fetch.bind(window);
window.fetch = async (url, opts) => {
  const r = await _rawFetch(url, Object.assign({}, opts, {redirect: 'manual'}));  // no dashboard API redirects by itself
  const expired = r.type === 'opaqueredirect';
  showLoginExpired(expired);
  if (expired) throw new Error(LOGIN_EXPIRED);
  return r;
};
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const idArg = s => String(s ?? '').replace(/[^\w.:-]/g, '');  // for ids inside onclick="f('id')"
const isOnline = h => Date.now() - new Date(h.latest_timestamp) < 15 * 60000;  // sent a log in the last 15 minutes
const fmt = n => (n === null || n === undefined) ? 'N/A' : Number(n).toLocaleString();

let _ALERT_FEED = [];
// Per-analyst token: asked once per browser tab, kept in sessionStorage only (never localStorage/cookies).
// The analyst name recorded for a change comes from the token on the server, not from this page.
async function getAnalystToken(forcePrompt) {
  let t = forcePrompt ? '' : (sessionStorage.getItem('sentinelAnalystToken') || '');
  if (!t) {
    const f = await askForm({title: forcePrompt ? 'That token was not accepted' : 'Enter your analyst token', text: 'Your name is recorded with every change. The token is kept for this browser tab only.',
      ok: 'Continue', fields: [{name: 't', label: 'Analyst token', type: 'password', required: true}]});
    t = ((f || {}).t || '').trim();
    if (t) sessionStorage.setItem('sentinelAnalystToken', t); else sessionStorage.removeItem('sentinelAnalystToken');
  }
  return t;
}

let _TRIAGE_BUSY = false;
async function triageAlert(alertId, newStatus) {
  if (_TRIAGE_BUSY) return;  // one change at a time: the page needs a few seconds to refresh after a click
  _TRIAGE_BUSY = true;
  document.body.style.cursor = 'progress';
  try { await saveTriage(alertId, newStatus); } finally { _TRIAGE_BUSY = false; document.body.style.cursor = ''; }
}

async function saveTriage(alertId, newStatus) {
  const payload = {alert_id: alertId, status: newStatus};
  if (newStatus === 'resolved' || newStatus === 'false_positive') {
    const f = await askForm({title: newStatus === 'resolved' ? 'Resolve this alert' : 'Mark as false positive', ok: 'Save',
      fields: [{name: 'note', label: 'Reason (at least 10 characters, kept in the activity log)', type: 'textarea', required: true, min: 10}]});
    if (!f) return;
    payload.note = f.note.trim();
  }
  let tok = await getAnalystToken(false);
  if (!tok) return;
  const send = t => fetch('/api/alerts/triage', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Sentinel-Token': t}, body: JSON.stringify(payload)});
  let res = await send(tok);
  if (res.status === 401) {
    tok = await getAnalystToken(true);
    if (!tok) return;
    res = await send(tok);
    if (res.status === 401) sessionStorage.removeItem('sentinelAnalystToken');
  }
  if (!res.ok) {
    let msg = 'Triage update rejected.';
    try { msg = (await res.json()).error || msg; } catch (e) {}
    notify(msg, true);
    return;
  }
  if (res.ok) {
    notify('Alert updated.');
    await loadSnapshot(false);
    if (SELECTED) drawAlert(false);  // show the new status even while a detail section is open
    document.getElementById('chartImg').src = '/report/chart.png?t=' + Date.now();
  }
}

function makeSvgDonut(title, entries) {
  const total = entries.reduce((acc, e) => acc + (Number(e.value) || 0), 0);
  const r = 34, cx = 46, cy = 46, circ = 2 * Math.PI * r;
  let offset = 0;
  const arcs = total > 0 ? entries.filter(e => e.value > 0).map(e => {
    const frac = e.value / total;
    const len = frac * circ;
    const seg = `<circle r="${r}" cx="${cx}" cy="${cy}" fill="transparent" stroke="${e.color}" stroke-width="12" stroke-dasharray="${len.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 ${cx} ${cy})" />`;
    offset += len;
    return seg;
  }).join('') : `<circle r="${r}" cx="${cx}" cy="${cy}" fill="transparent" stroke="var(--line)" stroke-width="12" />`;

  const legend = entries.map(e => `<div><span class="legend-dot" style="background:${e.color};"></span>${esc(e.label)}: <strong>${fmt(e.value)}</strong></div>`).join('');
  return `<div class="donut-card">
    <div class="donut-title">${esc(title)}</div>
    <svg width="92" height="92" viewBox="0 0 92 92">
      <circle r="${r}" cx="${cx}" cy="${cy}" fill="transparent" stroke="var(--line)" stroke-width="12" />
      ${arcs}
      <text x="${cx}" y="${cy + 4}" text-anchor="middle" fill="var(--text)" font-size="13" font-weight="700">${fmt(total)}</text>
    </svg>
    <div class="donut-legend">${legend}</div>
  </div>`;
}

function v11Badge(v) {  // v11j score of the flow (decided 2026-12-23 to 2026-12-26; second opinion since the v11m combo)
  if (!v) return '-';
  return `<span class="prov-tag" title="v11j java5 (second opinion since 2026-12-26; decided 2026-12-23 to 2026-12-26)">v11j: ${v.alert ? 'alert' : 'no alert'} (${Number(v.score || 0).toFixed(3)})</span>`;
}

function deciderBadge(a) {  // who made the alert decision for this flow, and the other model's view
  if (!a || !a.decided_by) return '';
  const d = a.decided_by;
  const v4 = a && a.v4 ? ` · v4 second opinion: ${a.v4.alert ? 'alert' : 'no alert'} (${Number(a.v4.score || 0).toFixed(3)})` : '';
  const label = d === 'v11m_combo' ? ('Decision: v11m combo (v11j, v4 = second opinion)' + (a.escalated ? ' · escalated host' : ''))
    : (d === 'v11j' ? 'decided by v11j' : (d === 'v11j_fallback' ? 'decided by v11j (fallback: no combo score)'
    : (d === 'v4_fallback' ? 'decided by v4 (fallback: no v11 score)'
    : (d === 'v4_replay' ? 'decided by v4 (replay/test row)' : 'decided by v4'))));
  return `<span class="prov-tag" title="SENTINEL_NETWORK_DECIDER; rollback = v11j or v4">${label}${v4}</span>`;
}

function sevBadge(sev) {
  const s = String(sev || 'none').toLowerCase();
  return `<span class="sev sev-${esc(s)}">${esc(s.charAt(0).toUpperCase() + s.slice(1))}</span>`;
}

function barRows(obj, maxVal, colorFn) {
  const entries = Object.entries(obj || {});
  if (!entries.length) return '<div style="color:var(--muted);">No records yet.</div>';
  const mx = maxVal || Math.max(...entries.map(e => Number(e[1]) || 0), 1);
  return entries.map(([k, v]) => {
    const pct = Math.min(100, Math.round((Number(v) / mx) * 100));
    const col = colorFn ? colorFn(k) : 'var(--accent)';
    return `<div class="bar-row"><div class="bar-head"><span>${esc(k)}</span><strong>${fmt(v)}</strong></div><div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${col};"></div></div></div>`;
  }).join('');
}

function render(data) {
  const ph = data.platform_health || {};
  const nd = data.network_detection || {};
  const iu = data.insider_ueba || {};
  const cp = data.compliance_posture || {};
  const ex = data.executive_summary || {};
  const ov = cp.overall || {};
  const probes = ph.service_probes || {};

  // Status strip
  const pill = (label, ok, sub) => `<span class="pill"><span class="dot ${ok ? 'ok' : 'off'}"></span>${esc(label)}: ${esc(sub)}</span>`;
  const cniHosts = ph.monitored_cni_hosts || [];
  const localNode = cniHosts.find(h => h.is_local_node);
  document.getElementById('statusStrip').innerHTML = [
    pill('Database', ph.es_reachable, ph.es_reachable ? 'connected (TLS checked)' : 'not reachable'),
    pill('Kibana', ph.kibana_reachable, ph.kibana_reachable ? 'connected' : 'not reachable'),
    pill('Log feed', Boolean(localNode && isOnline(localNode)), localNode && isOnline(localNode) ? 'receiving' : 'no recent logs'),
    pill('Network AI', probes.phase3_inference_api?.reachable, probes.phase3_inference_api?.reachable ? 'running' : 'stopped'),
    pill('Audit service', probes.phase5_compliance_api?.reachable, probes.phase5_compliance_api?.reachable ? 'running' : 'stopped'),
  ].join('');

  // As-a-Whole Hero Posture Panel
  const up = ex.unified_posture || {};
  const riskLvl = String(up.active_threat_risk_level || 'MODERATE').toUpperCase();
  const riskClass = riskLvl === 'HIGH' ? 'sev-high' : (riskLvl === 'MODERATE' ? 'sev-medium' : 'sev-none');
  const tc = up.triage_counts || {};
  const penaltiesHtml = (up.penalties && up.penalties.length)
    ? `<div style="font-size:12px;color:var(--crit);margin-top:6px;">Points taken off (-${esc(up.total_penalty_points)}): ${up.penalties.map(pn => `${esc(pn.reason)} (-${esc(pn.points)})`).join(' | ')}</div>`
    : `<div style="font-size:12px;color:var(--ok);margin-top:6px;">No points taken off.</div>`;
  const pillarsHtml = (up.pillar_scores || []).map(p => {
    const pct = Math.min(100, Math.round(Number(p.score) || 0));
    const col = pct >= 85 ? 'var(--ok)' : (pct >= 70 ? 'var(--accent)' : 'var(--med)');
    return `<div class="pillar-card">
      <div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:4px;"><strong>${esc(p.name)}</strong><span>${esc(p.score)}/100 <span style="color:var(--muted);">(${Math.round((p.weight||0)*100)}%)</span></span></div>
      <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${col};"></div></div>
      <div style="font-size:12px;color:var(--muted);margin-top:4px;">${esc(p.detail)}</div>
    </div>`;
  }).join('');
  document.getElementById('heroWhole').innerHTML = `
    <div class="hero-score-box">
      <div style="font-size:12px;text-transform:uppercase;letter-spacing:0.8px;color:var(--accent);">Security score</div>
      <div class="hero-num">${esc(up.overall_score ?? 'N/A')}</div>
      <div class="hero-grade">Grade ${esc(up.grade || '?')} · ${esc(up.status_label || '')}</div>
      <div style="margin-top:7px;display:flex;justify-content:center;gap:6px;flex-wrap:wrap;">
        <span class="sev ${riskClass}">Risk: ${esc(riskLvl)}</span>
        <span class="pill" style="font-size:10.5px;padding:2px 8px;">Ops Health: <strong>${esc(up.operational_health_score ?? 'N/A')}/100</strong></span>
      </div>
      <div style="font-size:12px;color:var(--muted);margin-top:6px;">Triage: Open ${fmt(tc.open||0)} · Ack ${fmt(tc.investigating||0)} · Resolved ${fmt((tc.resolved||0)+(tc.false_positive||0))}</div>
    </div>
    <div>
      <div class="pillars-grid">${pillarsHtml}</div>
      ${penaltiesHtml}
      <div style="font-size:12px;color:var(--muted);margin-top:4px;">How it is calculated: <code>${esc(up.formula)}</code></div>
      ${(up.pillars_excluded_unknown && up.pillars_excluded_unknown.length) ? `<div style="font-size:12px;color:var(--med);margin-top:4px;">Partial score (${esc(up.score_completeness_pct)}% of weight available): ${esc(up.pillars_excluded_unknown.join(', '))} unknown.</div>` : ''}
      ${up.sensitivity ? `<div style="font-size:12px;color:var(--muted);margin-top:4px;">Sensitivity (each constant ±${esc(up.sensitivity.delta_pct)}%): score ${esc(up.sensitivity.min_score)}–${esc(up.sensitivity.max_score)}, grades ${esc((up.sensitivity.grades_observed||[]).join('/'))}${up.sensitivity.grade_stable ? ' (stable)' : ''}. Most influential: ${esc((up.sensitivity.most_influential||[]).slice(0,3).map(r => r.parameter).join(', '))}.</div>` : ''}
      ${up.triage_integrity ? `<div style="font-size:12px;color:var(--muted);margin-top:4px;">Triage integrity: ${esc(up.triage_integrity.closures_counted)} justified closure(s) counted, ${esc(up.triage_integrity.closures_ignored_unjustified)} unjustified ignored.</div>` : ''}
    </div>`;

  // MITRE ATT&CK coverage tab
  const ac = data.attack_coverage || {};
  document.getElementById('attackSummary').innerHTML = `${esc(ac.note || '')}<br>Techniques observed: <strong>${fmt(ac.techniques_observed || 0)}</strong> · Tactics: ${esc((ac.tactics_observed || []).join(', ') || 'none')} · Network alert docs tagged: ${fmt(ac.network_alert_docs_tagged || 0)} (includes replay tests) · Insider alerts tagged: ${fmt(ac.insider_alerts_tagged || 0)}/${fmt(ac.insider_alerts_total || 0)}`;
  document.getElementById('attackTable').innerHTML = '<tr><th>Technique</th><th>Name</th><th>Tactic</th><th>Network alerts</th><th>Insider alerts</th><th>Confidence</th><th>ICS analogue (CNI context)</th></tr>' +
    ((ac.techniques || []).map(t => `<tr><td><a href="https://attack.mitre.org/techniques/${esc(t.id).replace('.', '/')}/" target="_blank" rel="noopener"><code>${esc(t.id)}</code></a></td><td>${esc(t.name)}</td><td>${esc(t.tactic)}</td><td>${fmt(t.network_alerts)}</td><td>${fmt(t.insider_alerts)}</td><td>${esc(t.confidence)}</td><td>${esc(t.ics_analogue || '')}</td></tr>`).join('') || '<tr><td colspan="7" style="color:var(--muted);">No tagged alerts yet.</td></tr>');

  // KPI cards
  const atk = nd.prediction_counts?.ATTACK || 0;
  const rpl = nd.test_run_counts?.true || 0;
  document.getElementById('kpiGrid').innerHTML = `
    <div class="kpi"><div class="label">Records collected</div><div class="val">${fmt(ph.total_telemetry_events)}</div><div class="meta">Logs, logins and alerts</div></div>
    <div class="kpi"><div class="label">Connections marked as attacks</div><div class="val" style="color:var(--crit);">${fmt(atk)}</div><div class="meta">Of ${fmt(nd.total_docs)} checked (${fmt(rpl)} were test runs)</div></div>
    <div class="kpi"><div class="label">User behaviour alerts</div><div class="val" style="color:var(--med);">${fmt(iu.active_alerts_count)}</div><div class="meta">Of ${fmt(iu.total_docs)} sessions checked</div></div>
    <div class="kpi"><div class="label">Compliance score</div><div class="val" style="color:var(--ok);">${esc(ov.assessed_compliance_pct)}%</div><div class="meta">Strict score ${esc(ov.conservative_readiness_pct)}%, evidence for ${esc(ov.evidence_coverage_pct)}%</div></div>
  `;

  document.getElementById('provenanceNotice').innerHTML = `<strong>About this data:</strong> ${esc(cp.disclaimer)} <br/><span style="color:var(--med);">Replay flows (<code>test_run=true</code>), synthetic UEBA batches, and <code>Insufficient evidence</code> manual controls are separated from live telemetry.</span>`;

  // Live SVG Donut Graphs + Filterable Alerts Stream (Above the Fold)
  const pred = nd.prediction_counts || {};
  const inSev = iu.severity_counts || {};
  const compSt = cp.status_counts || {};
  document.getElementById('svgDonuts').innerHTML = [
    makeSvgDonut('Network connections', [
      { label: 'Attack', value: pred.ATTACK || 0, color: 'var(--crit)' },
      { label: 'Normal', value: pred.BENIGN || 0, color: 'var(--ok)' },
    ]),
    makeSvgDonut('User sessions by risk', [
      { label: 'High', value: inSev.high || 0, color: 'var(--crit)' },
      { label: 'Medium', value: inSev.medium || 0, color: 'var(--med)' },
      { label: 'Low', value: inSev.low || 0, color: 'var(--accent)' },
      { label: 'None', value: inSev.none || 0, color: 'var(--ok)' },
    ]),
    makeSvgDonut('Compliance controls', [
      { label: 'Compliant', value: compSt['Compliant'] || 0, color: 'var(--ok)' },
      { label: 'Partial', value: compSt['Partially compliant'] || 0, color: 'var(--med)' },
      { label: 'Not met', value: compSt['Non-compliant'] || 0, color: 'var(--crit)' },
      { label: 'Not applicable', value: compSt['Not applicable'] || 0, color: 'var(--muted)' },
    ]),
  ].join('');

  _ALERT_FEED = ex.unified_threat_feed || [];
  renderAlertsStream();

  document.getElementById('moduleTable').innerHTML =
    '<thead><tr><th>Module</th><th>Status</th><th>Measured</th><th>Where the data comes from</th></tr></thead><tbody>' +
    (ex.module_statuses || []).map(m => `<tr><td><strong>${esc(m.phase)}</strong></td><td><span class="prov-tag">${esc(m.status)}</span></td><td>${esc(m.metric)}</td><td><code>${esc(m.provenance)}</code></td></tr>`).join('') +
    '</tbody>';

  const cniTableHtml =
    '<thead><tr><th>Computer</th><th>Status</th><th>Events</th><th>Logs collected</th><th>Last event</th></tr></thead><tbody>' +
    (cniHosts.length ? cniHosts.map(h => `<tr><td><strong><code>${esc(h.host)}</code></strong>${h.is_local_node ? ' (this PC)' : ' (earlier node)'}</td><td><span class="sev ${isOnline(h) ? 'sev-none' : 'sev-medium'}">${isOnline(h) ? 'Sending logs' : 'No recent logs'}</span></td><td><strong>${fmt(h.events)}</strong></td><td>${esc((h.channels||[]).join(', '))}</td><td><span title="${esc(h.latest_timestamp)}">${when(h.latest_timestamp)}</span></td></tr>`).join('') : '<tr><td colspan="5">No computer has sent logs yet.</td></tr>') +
    '</tbody>';
  document.getElementById('cniNodesTable').innerHTML = cniTableHtml;

  document.getElementById('recList').innerHTML = (ex.recommendations || []).map(r => `
    <div style="border-left:3px solid ${r.priority==='HIGH'?'var(--crit)':'var(--med)'};padding:8px 12px;margin-bottom:10px;background:var(--raise);border-radius:0 6px 6px 0;">
      <div style="font-size:12px;font-weight:700;color:${r.priority==='HIGH'?'var(--crit)':'var(--med)'};">${esc(r.area)}</div>
      <div style="font-size:13px;margin-top:3px;">${esc(r.action)}</div>
    </div>`).join('');

  // Phase 3
  document.getElementById('p3Bars').innerHTML =
    '<div style="margin-bottom:12px;font-size:12px;color:var(--muted);">Result of the AI check</div>' +
    barRows(nd.prediction_counts, nd.total_docs, k => k === 'ATTACK' ? 'var(--crit)' : 'var(--ok)') +
    '<div style="margin:14px 0 8px;font-size:12px;color:var(--muted);">Test runs (true) and real traffic (false)</div>' +
    barRows(nd.test_run_counts, nd.total_docs, k => k === 'true' ? 'var(--accent)' : 'var(--muted)');

  const v11 = nd.v11_shadow_24h;
  const dec = nd.decided_by_24h || {};
  document.getElementById('p3V11').innerHTML = (!v11 ? '' :
    '<strong>Decision: v11m combo (v11j, v4 = second opinion)</strong> - v11m flow model OR beacon v2 OR host escalation, since 2026-12-26 (owner decision); v11j decided 2026-12-23 to 2026-12-26. ' +
    `Last 24 h decisions: v11m combo ${fmt(dec.v11m_combo || 0)} · v11j ${fmt(dec.v11j || 0)} · v11j fallback (no combo score) ${fmt(dec.v11j_fallback || 0)} · v4 fallback (no v11 score) ${fmt(dec.v4_fallback || 0)} · v4 replay/test rows ${fmt(dec.v4_replay || 0)} · v4 (older docs) ${fmt(dec.v4 || 0)}. ` +
    (v11.scored ?
      `${fmt(v11.v11_alerts)} of ${fmt(v11.scored)} v11j-scored flows flagged by v11j (${fmt(v11.scored_live)} live, ${fmt(v11.scored - v11.scored_live)} replay/test). ` +
      `Both alert: ${fmt(v11.both_alert)} · only v4: ${fmt(v11.only_v4)} · only v11j: ${fmt(v11.only_v11)}` : 'no flows scored by v11j yet'));

  document.getElementById('p3Threats').innerHTML = barRows(nd.threat_type_counts, null, k => k.toUpperCase() === 'BENIGN' ? 'var(--ok)' : 'var(--high)');

  document.getElementById('p3AlertsTable').innerHTML =
    '<thead><tr><th>When</th><th>Type</th><th>Severity</th><th>Risk (0-100)</th><th>Who decided</th><th>Data</th><th>Record</th></tr></thead><tbody>' +
    (nd.recent_attacks || []).map(a => `<tr><td><span title="${esc(a.timestamp)}">${when(a.timestamp)}</span></td><td>${esc(threatName(a.threat_type))}<div class="m">${esc(a.threat_type)}</div></td><td>${sevBadge(a.severity)}</td><td>${esc(a.risk_score)}</td><td>${deciderBadge(a)}</td><td>${dataChip(a.test_run)}</td><td><code>${esc(a.flow_id)}</code></td></tr>`).join('') +
    '</tbody>';

  // Phase 4
  document.getElementById('p4UsersTable').innerHTML =
    '<thead><tr><th>User</th><th>Sessions</th><th>Alerts</th><th>Highest risk</th><th>Average risk</th></tr></thead><tbody>' +
    (iu.top_risky_users || []).map(u => `<tr><td><code>${esc(u.user)}</code></td><td>${fmt(u.sessions)}</td><td><strong>${fmt(u.alerts)}</strong></td><td>${esc(u.max_risk)}</td><td>${esc(u.avg_risk)}</td></tr>`).join('') +
    '</tbody>';

  const sp = iu.benchmarks?.track_a_spedia_real || {};
  const v3 = iu.benchmarks?.track_b_sentinel_v3_synthetic || {};
  document.getElementById('p4Benchmarks').innerHTML = `
    <div style="margin-bottom:12px;"><strong>Track A — Real Public SPEDIA 2025 (Zenodo 15495572)</strong><br/>
      Acc: <code>${((sp.accuracy||0)*100).toFixed(2)}%</code> | Prec: <code>${((sp.precision||0)*100).toFixed(2)}%</code> | Rec: <code>${((sp.recall||0)*100).toFixed(2)}%</code> | F1: <code>${sp.f1 ?? 'N/A'}</code> | FPR: <code>${((sp.fpr||0)*100).toFixed(2)}%</code> | ROC-AUC: <code>${sp.roc_auc ?? 'N/A'}</code>
    </div>
    <div style="margin-bottom:12px;"><strong>Track B — Sentinel-AI V3 (10-Feature Dual Baselines)</strong><br/>
      Acc: <code>${((v3.accuracy||0)*100).toFixed(2)}%</code> | Prec: <code>${((v3.precision||0)*100).toFixed(2)}%</code> | Rec: <code>${((v3.recall||0)*100).toFixed(2)}%</code> | F1: <code>${v3.f1 ?? 'N/A'}</code> | FPR: <code>${((v3.fpr||0)*100).toFixed(2)}%</code> | ROC-AUC: <code>${v3.roc_auc ?? 'N/A'}</code>
    </div>
    <ul style="margin:6px 0 0 18px;font-size:12px;color:var(--text-2);">${(iu.limitations||[]).map(l=>`<li>${esc(l)}</li>`).join('')}</ul>`;

  document.getElementById('p4AlertsTable').innerHTML =
    '<thead><tr><th>User</th><th>Role</th><th>Risk Score</th><th>Severity</th><th>Why</th><th>Data</th></tr></thead><tbody>' +
    (iu.recent_alerts || []).map(a => `<tr><td><code>${esc(a.user)}</code></td><td>${esc(a.role)}</td><td><strong>${esc(a.risk_score)}</strong></td><td>${sevBadge(a.severity)}</td><td>${(a.reasons||[]).map(r => esc(plainReason(r))).join('<br>')}</td><td>${dataChip(a.synthetic)}<div class="m">${esc(a.dataset)}</div></td></tr>`).join('') +
    '</tbody>';

  // Phase 5
  const fwHtml = Object.entries(cp.framework_scores || {}).map(([fw, s]) => `
    <div style="margin-bottom:14px;">
      <div style="font-weight:700;margin-bottom:4px;">${esc(fw)} <span style="color:var(--muted);font-weight:400;">(${s.assessed_controls}/${s.applicable_controls} assessed)</span></div>
      ${barRows({'Score %': s.assessed_compliance_pct || 0, 'Strict score %': s.conservative_readiness_pct || 0}, 100, k => k.startsWith('Score') ? 'var(--accent)' : 'var(--accent-2)')}
    </div>`).join('');
  document.getElementById('p5Frameworks').innerHTML = fwHtml;

  const stColors = {'Compliant':'var(--ok)','Partially compliant':'var(--med)','Non-compliant':'var(--crit)','Insufficient evidence':'var(--muted)','Not applicable':'var(--muted)'};
  document.getElementById('p5Statuses').innerHTML = barRows(cp.status_counts, 30, k => stColors[k] || 'var(--accent)');

  document.getElementById('p5GapsTable').innerHTML =
    '<thead><tr><th>ID</th><th>Framework</th><th>Control</th><th>Status</th><th>Severity</th><th>What to do</th></tr></thead><tbody>' +
    (cp.prioritized_gaps || []).map(g => `<tr><td><code>${esc(g.control_id)}</code></td><td>${esc(g.framework)}</td><td>${esc(g.control)}</td><td>${esc(g.status)}</td><td>${sevBadge(g.severity)}</td><td>${esc(g.remediation)}</td></tr>`).join('') +
    '</tbody>';

  // Phase 1 & 2
  document.getElementById('p1IndicesTable').innerHTML =
    '<thead><tr><th>Type of record</th><th>Stored</th></tr></thead><tbody>' +
    Object.entries(ph.index_counts || {}).map(([k, v]) => `<tr><td><code>${esc(k)}</code></td><td><strong>${fmt(v)}</strong></td></tr>`).join('') +
    '</tbody>';

  const gov = data.ml_governance || {};
  const dm = gov.dev_test_metrics || {};
  document.getElementById('p2Gov').innerHTML = `
    <div style="font-size:13px;margin-bottom:8px;"><strong>${esc(gov.model_family)}</strong></div>
    <div style="font-size:12px;color:var(--text-2);margin-bottom:10px;">Features: <code>${esc(gov.feature_count)}</code> | Weights: <code>${esc(JSON.stringify(gov.weights))}</code> | Threshold: <code>${esc(Number(gov.threshold||0).toFixed(6))}</code></div>
    <div style="font-size:12px;margin-bottom:10px;">Dev Test (${fmt(dm.rows)} rows): Accuracy <code>${((dm.accuracy||0)*100).toFixed(2)}%</code> | Macro-F1 <code>${Number(dm.macro_f1||0).toFixed(4)}</code> | FPR <code>${((dm.false_positive_rate||0)*100).toFixed(2)}%</code></div>
    <ul style="margin:6px 0 0 18px;font-size:12px;color:var(--crit);">${(gov.known_limitations||[]).map(l=>`<li>${esc(l)}</li>`).join('')}</ul>`;

  // Phase 7 Verification Scorecard
  const v7 = data.verification_scorecard || {};
  const v7c = v7.check_counts || {};
  document.getElementById('p7VerdictBadge').textContent = v7.verdict || 'UNAVAILABLE';
  document.getElementById('p7Summary').innerHTML = v7.available
    ? `Last Run UTC: <code>${esc(v7.generated_utc)}</code> | Runtime: <code>${esc(v7.total_eval_seconds)}s</code> | <strong>PASS=${fmt(v7c.PASS)}</strong> · <strong>WARN=${fmt(v7c.WARN)}</strong> · <strong>FAIL=${fmt(v7c.FAIL)}</strong>`
    : 'Run <code>verify_all_phases.ps1</code> to populate Phase 7 live verification results.';
  document.getElementById('p7ChecksTable').innerHTML =
    '<thead><tr><th>Area</th><th>Check</th><th>Result</th><th>Time taken</th><th>Evidence</th></tr></thead><tbody>' +
    (v7.checks || []).map(c => `<tr><td><strong>${esc(c.phase)}</strong></td><td>${esc(c.check)}</td><td><span class="sev sev-${esc(String(c.status||'').toLowerCase())}">${esc(c.status)}</span></td><td>${c.latency_ms == null ? '—' : esc(c.latency_ms) + ' ms'}</td><td>${esc(c.detail)}</td></tr>`).join('') +
    '</tbody>';
}

async function loadSnapshot(refresh = false) {
  const res = await fetch(refresh ? '/api/snapshot?refresh=1' : '/api/snapshot');
  const data = await res.json();
  render(data);
  if (refresh) {
    document.getElementById('chartImg').src = '/report/chart.png?t=' + Date.now();
  }
}


// ---------------------------------------------------------------- B1 auto-refresh (never blocks the page)
let lastGenerated = null;
async function autoRefresh() {
  try {
    const res = await fetch('/api/snapshot?refresh=async', {cache: 'no-store'});
    const data = await res.json();
    const gen = (data.metadata || {}).generated_utc;
    if (gen && gen !== lastGenerated) {
      lastGenerated = gen;
      render(data);
      document.getElementById('chartImg').src = '/report/chart.png?t=' + Date.now();
    }
    const rs = data.refresh_status || {};
    document.getElementById('lastAuto').textContent = 'Updated ' + (gen ? new Date(gen).toLocaleTimeString() : '?') +
      (rs.refreshing ? ', refreshing' : '');
  } catch (e) { /* next tick retries */ }
}

// ---------------------------------------------------------------- B2 real-time push (SSE)
let audioCtx = null;
function beep() {
  try {
    audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
    const o = audioCtx.createOscillator(), g = audioCtx.createGain();
    o.type = 'square'; o.frequency.value = 880; g.gain.value = 0.06;
    o.connect(g); g.connect(audioCtx.destination); o.start();
    o.frequency.setValueAtTime(660, audioCtx.currentTime + 0.15);
    o.stop(audioCtx.currentTime + 0.32);
  } catch (e) {}
}
function rbRangeChanged() {
  const custom = document.getElementById('rbRange').value === 'custom';
  document.getElementById('rbCustom').style.display = custom ? 'inline-flex' : 'none';
  if (custom && !document.getElementById('rbStart').value) {
    const pad = (d) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
    const now = new Date();
    document.getElementById('rbEnd').value = pad(now);
    document.getElementById('rbStart').value = pad(new Date(now.getTime() - 24 * 3600 * 1000));
  }
}
async function downloadAssessment(signal) {
  const btn = document.getElementById('rbBtn'), st = document.getElementById('rbStatus');
  const range = document.getElementById('rbRange').value;
  let qs = 'range=' + encodeURIComponent(range);
  if (range === 'custom') {
    const s = document.getElementById('rbStart').value, e = document.getElementById('rbEnd').value;
    if (!s || !e) { st.textContent = 'Pick a start and end time.'; return; }
    const sd = new Date(s), ed = new Date(e);
    if (!(ed > sd)) { st.textContent = 'End must be after start.'; return; }
    qs += '&start=' + encodeURIComponent(sd.toISOString()) + '&end=' + encodeURIComponent(ed.toISOString());
  }
  const ai = document.getElementById('rbAi').checked;
  qs += '&ai=' + (ai ? '1' : '0');
  btn.disabled = true; st.textContent = ai ? 'Generating report with AI… (about 1-2 min)' : 'Generating report… (about 15 s)';
  try {
    const r = await fetch('/api/assessment-report?' + qs, { credentials: 'same-origin', signal });
    if (!r.ok) {
      let msg = 'HTTP ' + r.status;
      try { msg = (await r.json()).error || msg; } catch (_) {}
      st.textContent = 'Failed: ' + msg; return;
    }
    const blob = await r.blob();
    const cd = r.headers.get('Content-Disposition') || '';
    const m = cd.match(/filename="([^"]+)"/);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = m ? m[1] : 'sentinel_ai_assessment_report.pdf';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
    st.textContent = 'Downloaded ' + (m ? m[1] : 'report') + ' (' + (r.headers.get('X-Report-Seconds') || '?') + ' s)';
  } catch (err) {
    st.textContent = 'Failed: ' + err;
  } finally { btn.disabled = false; }
}
function enableAlerts() {
  try { audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)(); audioCtx.resume(); } catch (e) {}
  beep();
  if ('Notification' in window) {
    Notification.requestPermission().then(p => {
      document.getElementById('btnAlerts').textContent = p === 'granted' ? 'Pop-ups on' : 'Pop-ups blocked';
    });
  }
}
const liveItems = {};
function whyText(why) {
  return (why && why.length) ? 'Why (SHAP): ' + why.map(w => `${esc(w.feature)} ${(Number(w.contribution) >= 0 ? '+' : '')}${Number(w.contribution).toFixed(3)}`).join(' · ') : '';
}
function whyBlock(ev) {
  if (ev.why && ev.why.length) return whyText(ev.why) + '<br><span style="color:var(--muted);">These flow features made the model think this traffic is an attack (bigger + number = stronger push).</span>';
  if (ev.source === 'NETWORK AI') return 'Why (SHAP): computing… (appears in a few seconds)';
  return (ev.reasons || []).length ? 'Why: ' + ev.reasons.map(esc).join(' · ') : '';
}
const unseen = new Set();
function updateNewCount() {
  const b = document.getElementById('newCount');
  b.textContent = unseen.size + (unseen.size === 1 ? ' new alert' : ' new alerts');
  b.classList.toggle('hidden', unseen.size === 0);
}
function focusAlert(id) {
  window.focus(); go('home');
  const li = liveItems[id] || document.querySelector('#liveList li');
  if (!li) return;
  li.scrollIntoView({behavior: CALM() ? 'auto' : 'smooth', block: 'center'});
  document.querySelectorAll('#liveList li.focus').forEach(x => x.classList.remove('focus'));
  li.classList.add('focus', 'is-new');
  setTimeout(() => li.classList.remove('is-new'), 10000);
  unseen.delete(id); updateNewCount();
}
function seenAll() {
  go('home');
  const first = document.querySelector('#liveList li');
  unseen.clear(); updateNewCount();
  if (first) first.scrollIntoView({behavior: CALM() ? 'auto' : 'smooth', block: 'center'});
}
function addLive(ev, isNew) {
  const list = document.getElementById('liveList');
  if (list.dataset.empty !== '0') { list.innerHTML = ''; list.dataset.empty = '0'; }
  const li = document.createElement('li');
  li.className = 'alert-card';
  const t = ev.timestamp ? new Date(ev.timestamp).toLocaleString() : '';
  const head = ev.headline || `${String(ev.severity || '').toUpperCase()} - ${ev.title}`;
  li.innerHTML = `<div class="headline">${sevBadge(ev.severity)} <span>${esc(head.replace(/^\w+ - /, ''))}</span>${ev.test_run ? ' ' + dataChip(true) : ''}</div>` +
    `<div class="meta"><time title="${esc(t)}">${when(ev.timestamp)}</time> · risk ${esc(ev.risk_score)} of 100${ev.attack ? ' · ' + esc(ev.attack) : ''}</div>` +
    `<details class="why-d"><summary>Why</summary><div class="why" id="why-${esc(ev.id)}">${whyBlock(ev)}</div></details>`;
  list.prepend(li);
  while (list.children.length > 30) list.removeChild(list.lastChild);
  liveItems[ev.id] = li;
  if (isNew) {
    li.classList.add('is-new');
    setTimeout(() => li.classList.remove('is-new'), 10000);
    unseen.add(ev.id); updateNewCount();
  }
}
function toast(ev) {
  const wrap = document.getElementById('toastWrap');
  const d = document.createElement('div');
  d.className = 'toast' + (ev.source === 'INSIDER UEBA' ? ' insider' : '');
  d.innerHTML = `<strong>${esc(ev.headline || ev.title)}</strong> (risk ${esc(ev.risk_score)})` +
    `${ev.test_run ? ' [TEST DATA]' : ''}<div class="t-why" id="twhy-${esc(ev.id)}">${whyText(ev.why)}</div>` +
    `<div style="font-size:12px;opacity:.8;margin-top:3px;">Click to show this alert on the dashboard</div>`;
  d.setAttribute('role', 'button'); d.tabIndex = 0;
  d.onclick = () => { d.remove(); focusAlert(ev.id); };
  d.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); d.click(); } };
  wrap.prepend(d);
  while (wrap.children.length > 4) wrap.removeChild(wrap.lastChild);
  setTimeout(() => d.remove(), 12000);
}
function desktopPopup(ev) {
  if (!('Notification' in window) || Notification.permission !== 'granted') return;
  try {
    const n = new Notification(`Sentinel-AI ${String(ev.severity || '').toUpperCase()}${ev.test_run ? ' [TEST DATA]' : ''}`,
      {body: (ev.headline || ev.title) + (ev.risk_score != null ? ` (risk ${ev.risk_score})` : '') + '\nClick to open it on the dashboard.', tag: ev.id});
    n.onclick = () => { window.focus(); focusAlert(ev.id); n.close(); };
  } catch (e) {}
}
let autoRefreshSoon = null;
function onAlert(ev, replay) {
  addLive(ev, !replay);
  if (replay) return;
  toast(ev); beep(); desktopPopup(ev);
  clearTimeout(autoRefreshSoon);
  autoRefreshSoon = setTimeout(autoRefresh, 3000);  // pull the new alert into the main panels too
}
function connectStream() {
  const pill = document.getElementById('livePill');
  const es = new EventSource('/api/stream');
  es.addEventListener('hello', e => {
    pill.textContent = '● Live'; pill.className = 'live-pill on';
    try { (JSON.parse(e.data).recent || []).forEach(ev => onAlert(ev, true)); } catch (x) {}
  });
  es.addEventListener('alert', e => { try { onAlert(JSON.parse(e.data), false); } catch (x) {} });
  es.addEventListener('why', e => {
    try {
      const ev = JSON.parse(e.data);
      const txt = ev.why && ev.why.length ? whyText(ev.why) : 'Why (SHAP): unavailable';
      const a = document.getElementById('why-' + ev.id);
      if (a) a.innerHTML = ev.why && ev.why.length ? whyBlock(ev) : txt;
      const b = document.getElementById('twhy-' + ev.id); if (b) b.innerHTML = txt;
    } catch (x) {}
  });
  es.onerror = () => { pill.textContent = '● reconnecting…'; pill.className = 'live-pill off'; };
}

// ---------------- Per-alert AI explainer (local Ollama; read-only, explains only)
var _EVID = {};  // alert_id -> evidence the cached AI texts are about
var _INV = {};  // alert_id -> rendered investigation, kept across dashboard auto-refreshes
const postJson = (url, body) => fetch(url, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
let _warmAt = 0;
function warmAI() {  // load the local model before it is needed; at most once in 10 minutes
  if (Date.now() - _warmAt < 600000) return;
  _warmAt = Date.now(); postJson('/api/ai/warm', {}).catch(() => {});
}
const VERDICT = {likely_real: ['Likely real', 'var(--crit)'], needs_review: ['Needs analyst review', 'var(--med)'], likely_benign: ['Likely harmless', 'var(--ok)'],
                 test_data: ['Test / research data, not a real incident', 'var(--muted)'], not_enough_data: ['Not enough data', 'var(--muted)']};
const stepText = s => esc(s.tool.replace(/_/g, ' ')) + (Object.values(s.args || {}).some(v => typeof v === 'string') ? ': <code>' + esc(Object.values(s.args).filter(v => typeof v === 'string').join(', ')) + '</code>' : '');
function setInv(aid, html) {
  if (html) _INV[aid] = html; else delete _INV[aid];
  const b = document.getElementById('inv-' + aid);
  if (b) { b.innerHTML = html || ''; b.style.display = html ? 'block' : 'none'; }
}
function renderInv(r) {
  const p = r.report || {}, v = VERDICT[r.verdict] || VERDICT.needs_review;
  const list = (t, xs) => xs && xs.length ? `<div><b>${t}</b><ul>${xs.map(x => '<li>' + esc(x) + '</li>').join('')}</ul></div>` : '';
  let h = `<div style="color:${v[1]};font-weight:600;">${esc(v[0])}${r.report && r.verdict !== 'test_data' ? ` <span class="ai-note">(confidence: ${esc(p.confidence)})</span>` : ''}</div>`;
  if (r.note) h += `<div class="ai-note">${esc(r.note)}</div>`;
  if (r.report) {
    h += `<div>${esc(p.summary)}</div>` + list('Supports a real incident', p.supports) + list('Speaks against it', p.against);
    if (p.timeline && p.timeline.length) h += `<div><b>Timeline (UTC)</b><ul>${p.timeline.map(t => `<li><code>${esc(t.time)}</code> ${esc(t.event)}</li>`).join('')}</ul></div>`;
    h += list('Suggested next steps', p.next_steps) + list('Could not be checked', p.missing);
    if (p.unsupported_details && p.unsupported_details.length) h += `<div class="ai-flag">Check: ${esc(p.unsupported_details.join(', '))} is in the report but in no tool result.</div>`;
  } else h += list('Next steps (fixed rules)', r.fixed_next_steps);
  h += `<details ${r.report ? '' : 'open'}><summary>Checks done (${r.steps.length})</summary><ul>${r.steps.map(s => `<li>${stepText(s)}<div class="ai-note" style="white-space:pre-wrap;">${esc(s.result)}</div></li>`).join('')}</ul></details>`;
  return h + `<div class="ai-note">${r.planner !== 'rules' ? `${esc(r.model)}, ${esc(r.seconds)} s, names and addresses were masked before sending. ` : `Local fixed checks, ${esc(r.seconds)} s. `}Read-only: it changed no alert, case or score.</div>`;
}
async function investigateAlert(aid) {
  if (_INV[aid]) { setInv(aid, ''); return; }
  setInv(aid, '<span class="ai-note">Starting the investigation…</span>');
  try {
    let r = await postJson('/api/alerts/investigate', {id: aid}), d = await r.json();
    while (r.ok && d.state === 'running') {
      if (!_INV[aid]) return;  // closed by the analyst; the result stays on the server
      setInv(aid, `<div class="ai-note">Investigating… ${d.steps.length} checks done</div><ul>${d.steps.map(s => '<li>' + stepText(s) + '</li>').join('')}</ul>`);
      await new Promise(ok => setTimeout(ok, 1200));
      r = await fetch('/api/alerts/investigate?id=' + encodeURIComponent(aid), {credentials: 'same-origin'}); d = await r.json();
    }
    setInv(aid, r.ok && d.state === 'done' ? renderInv(d.result) : `<span class="ai-flag">${esc(d.error || 'HTTP ' + r.status)}</span>`);
  } catch (e) { setInv(aid, `<span class="ai-flag">${esc(e.message || String(e))}</span>`); }
}
var _AIEXP = {};  // alert_id -> rendered explanation, kept across dashboard auto-refreshes
async function explainAlert(aid) {
  const box = document.getElementById('aiexp-' + aid);
  if (!box) return;
  if (box.style.display === 'block' && box.dataset.done === '1') { box.style.display = 'none'; delete _AIEXP[aid]; return; }
  box.style.display = 'block'; box.dataset.done = '0';
  box.innerHTML = '<span class="ai-note">Asking the local AI… (first time can take 1-2 minutes on this CPU; cached after that)</span>';
  const draft = setInterval(async () => {  // show the text while the model is still writing it
    try {
      const p = await (await fetch('/api/alerts/explain/partial?id=' + encodeURIComponent(aid), {credentials: 'same-origin'})).json();
      const b = document.getElementById('aiexp-' + aid);
      if (b && b.dataset.done === '0' && p.explanation) b.innerHTML = '<div class="ai-note">Writing… (draft, not checked yet)</div>' +
        [['What it means (AI)', p.explanation], ['Possible impact (AI)', p.impact], ['Suggested fix (AI)', p.fix]].filter(x => x[1]).map(x => `<div><b>${x[0]}:</b> ${esc(x[1])}</div>`).join('');
    } catch (e) {}
  }, 1000);
  try {
    const r = await fetch('/api/alerts/explain?id=' + encodeURIComponent(aid), {credentials: 'same-origin'});
    const d = await r.json();
    if (!r.ok) { box.innerHTML = '<span class="ai-flag">' + esc(d.error || ('HTTP ' + r.status)) + '</span>'; return; }
    const f = d.facts || {}, ai = d.ai || {};
    let h = d.caveat ? `<div class="ai-flag" style="font-weight:600;margin-bottom:3px;">${esc(d.caveat)}</div>` : '';
    if (ai.status === 'ok') {
      h += `<div><b>What it means (AI):</b> ${esc(ai.explanation)}</div>`;
      h += `<div><b>Possible impact (AI):</b> ${esc(ai.impact)}</div>`;
      h += `<div><b>Suggested fix (AI):</b> ${esc(ai.fix)}</div>`;
      if (ai.unsupported_details && ai.unsupported_details.length)
        h += `<div class="ai-flag">Check: the AI mentioned ${esc(ai.unsupported_details.join(', '))}, which is not in the alert facts.</div>`;
    } else {
      h += `<div class="ai-note">AI text not available: ${esc(ai.message || ai.status || 'disabled')}. Facts and fixed-rule steps below.</div>`;
    }
    h += `<div style="margin-top:4px;"><b>Data origin:</b> ${esc(f.origin || '')}${f.is_test_data ? ' <span class="ai-flag">(test/research data)</span>' : ''}</div>`;
    if (f.mitre && f.mitre.length) h += `<div><b>ATT&amp;CK:</b> ${f.mitre.map(esc).join('; ')}</div>`;
    if (f.next_steps && f.next_steps.length) h += `<div><b>Next steps (fixed rules, no AI):</b><ul>${f.next_steps.map(s => '<li>' + esc(s) + '</li>').join('')}</ul></div>`;
    h += `<div class="ai-note">${ai.status === 'ok' ? `Local model ${esc(ai.model || '')}${ai.cached ? ' (cached)' : ` · ${esc(ai.seconds)} s`}. ` : ''}The AI only explains; it does not change severity, triage or compliance. Treat it as a draft for the analyst.</div>`;
    _AIEXP[aid] = h;
    const now = document.getElementById('aiexp-' + aid);  // the panel may have been redrawn while the AI was writing
    if (now) { now.innerHTML = h; now.dataset.done = '1'; now.style.display = 'block'; }
  } catch (e) { box.innerHTML = '<span class="ai-flag">Request failed: ' + esc(e.message || String(e)) + '</span>'; }
  finally { clearInterval(draft); }
}

// ---------------- Read-only AI security chatbot
function toggleChat() {
  const p = document.getElementById('chatPanel');
  p.style.display = p.style.display === 'flex' ? 'none' : 'flex';
  document.getElementById('chatFab').setAttribute('aria-expanded', p.style.display === 'flex');
  if (p.style.display !== 'flex') return;
  document.getElementById('chatQ').focus();
  fetch('/api/ai/status', {credentials: 'same-origin'}).then(r => r.json()).then(s => {
    document.getElementById('chatMode').textContent = s.cloud
      ? `${s.cloud_label} (${s.cloud_model}) looks up the data itself, read-only. The question and the results go to ${s.company} with account names, host names and IP addresses masked.`
      : 'No Gemini API key is set: fixed read-only queries answer; the local AI is used only for compliance texts. Nothing leaves this PC.';
    if (!s.cloud) warmAI();
  }).catch(() => {});
}
var _CHAT = [];  // last turns, so follow-up questions work
async function sendChat(ev) {
  ev.preventDefault();
  const qi = document.getElementById('chatQ'), log = document.getElementById('chatLog'), btn = document.getElementById('chatSend');
  const q = qi.value.trim(); if (q.length < 3) return;
  const ai = document.getElementById('chatAi').checked;
  log.insertAdjacentHTML('beforeend', `<div class="ch-q">${esc(q)}</div>`);
  const pend = document.createElement('div'); pend.className = 'ch-a';
  pend.innerHTML = `<span class="ch-meta">${ai ? 'Looking up the data…' : 'Querying data…'}</span>`;
  log.appendChild(pend); log.scrollTop = log.scrollHeight; qi.value = ''; btn.disabled = true;
  try {
    const r = await fetch('/api/chat', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({question: q, ai, history: _CHAT.slice(-4)})});
    const d = await r.json();
    if (!r.ok) { pend.innerHTML = `<span class="ch-flag">${esc(d.error || ('HTTP ' + r.status))}</span>`; return; }
    const a = d.ai || {};
    let h = '';
    if (a.status === 'ok') {
      h += `<div style="white-space:pre-wrap;">${esc(a.answer)}</div>`;
      _CHAT.push({q, a: a.answer});
      if (a.unsupported_details && a.unsupported_details.length) h += `<div class="ch-flag">Check: the AI wrote ${esc(a.unsupported_details.join(', '))}, which is not in the facts below.</div>`;
      if (a.source_support && Object.keys(a.source_support).length) h += `<div class="ch-meta">Word overlap with sources: ${Object.entries(a.source_support).map(([k, v]) => esc(k) + ' ' + Math.round(v * 100) + '%').join(' · ')}</div>`;
    }
    if (a.status === 'plain') { h += `<div>${esc(a.answer)}</div>`; _CHAT.push({q, a: a.answer}); }
    if (d.note) h = `<div class="ch-flag">${esc(d.note)}</div>` + h;
    if (a.provider) h += `<details style="margin-top:4px;"><summary>Data it used (${(d.steps || []).length} lookups)</summary><ul>${(d.facts || []).map(f => '<li>' + esc(f) + '</li>').join('')}</ul></details>`;
    else h += `<div style="margin-top:4px;"><b>Facts</b>${d.source ? ' <span class="ch-meta">(' + esc(d.source) + ', ' + esc(d.window.label) + ')</span>' : ''}:<ul>${(d.facts || []).map(f => '<li>' + esc(f) + '</li>').join('')}</ul></div>`;
    h += `<div class="ch-meta">${a.status === 'ok' ? 'AI: ' + esc(a.model || '') + (a.cached ? ' (cached)' : ' · ' + esc(a.seconds) + ' s') + ' · ' : (a.message ? esc(a.message) + ' · ' : '')}${d.routed_by ? 'routed by ' + esc(d.routed_by) : ''}</div>`;
    pend.innerHTML = h;
  } catch (e) { pend.innerHTML = '<span class="ch-flag">Request failed: ' + esc(String(e)) + '</span>'; }
  finally { btn.disabled = false; log.scrollTop = log.scrollHeight; }
}

// ---------------- Organisation Policy Compliance (separate from Phase 5)
async function policyFetch(url, opts) {
  let tok = await getAnalystToken(false);
  if (!tok) return null;
  const go = t => fetch(url, Object.assign({}, opts, {headers: Object.assign({}, opts.headers || {}, {'X-Sentinel-Token': t})}));
  let res = await go(tok);
  if (res.status === 401) {
    tok = await getAnalystToken(true); if (!tok) return null;
    res = await go(tok);
    if (res.status === 401) sessionStorage.removeItem('sentinelAnalystToken');
  }
  let body = {};
  try { body = await res.json(); } catch (e) {}
  if (!res.ok) { notify(body.error || ('Request failed: HTTP ' + res.status), true); return null; }
  return body;
}
const polBadge = s => {
  const c = {Pass: 'var(--ok)', Fail: 'var(--crit)', 'Not evidenced': 'var(--med)', Manual: 'var(--muted)', proposed: 'var(--med)',
             confirmed: 'var(--ok)', edited: 'var(--accent)', rejected: 'var(--muted)'}[s] || 'var(--muted)';
  return `<span style="background:var(--raise);color:${c};border:1px solid ${c};border-radius:4px;padding:1px 6px;font-size:12px;white-space:nowrap;">${esc(s)}</span>`;
};
const polReq = r => r.parameter === 'manual' ? '<i>manual review</i>' :
  esc(`${r.operator} ${r.value === true ? 'required' : r.value}${r.unit && r.value !== true ? ' ' + r.unit : ''}${r.scope ? ' (' + r.scope + ')' : ''}`);
const POL_SAMPLE_TAG = '<span style="background:var(--raise);color:var(--accent-2);border:1px solid var(--accent-2);border-radius:4px;padding:1px 6px;font-size:12px;font-weight:600;white-space:nowrap;">SAMPLE / DEMO — not your organisation\'s policy</span>';
const POL_SAMPLE_CELL = '<span style="background:var(--raise);color:var(--accent-2);border:1px solid var(--accent-2);border-radius:4px;padding:0 4px;font-size:12px;font-weight:600;">SAMPLE</span>';
async function loadPolicy() {
  try {
    const d = await (await fetch('/api/policy/rules')).json();
    const doc = d.document;
    const smp = !!(doc && doc.sample);
    document.getElementById('policyDoc').innerHTML = doc
      ? (smp ? POL_SAMPLE_TAG + '<br>' : '') +
        `Active policy: <b>${esc(doc.filename)}</b> · ${esc(doc.kind)} · sha256 ${esc(doc.sha256.slice(0, 12))}… · uploaded ${esc(doc.uploaded_utc.slice(0, 19))}Z by ${esc(doc.uploaded_by)} · ` +
        `${doc.measurable_rules} measurable + ${doc.manual_rules} manual · review: ${Object.entries(d.counts || {}).map(([k, v]) => esc(k + ' ' + v)).join(', ')}`
      : (d.error ? esc(d.error) : 'No policy uploaded yet. Upload yours above, or load the sample to see how it works.');
    const rows = (d.rules || []).map(r => `<tr>
      <td style="white-space:nowrap;">${esc(r.id.split('-').pop())}${smp ? '<br>' + POL_SAMPLE_CELL : ''}</td><td>${esc(r.category)}</td>
      <td><code>${esc(r.parameter)}</code><br>${polReq(r)}</td>
      <td style="font-size:12px;color:var(--text-2);">“${esc(r.source_text)}”<br><span style="color:var(--muted);">${esc(r.location)} · conf ${r.confidence} · ${esc((r.mapping.nist_csf || []).concat(r.mapping.iso27001 || []).join(', '))}</span></td>
      <td>${polBadge(r.status)}</td>
      <td style="white-space:nowrap;">
        <button class="btn" style="padding:2px 6px;" onclick="reviewRule('${idArg(r.id)}','confirm')">✓</button>
        <button class="btn" style="padding:2px 6px;" onclick="editRule('${idArg(r.id)}')">✎</button>
        <button class="btn" style="padding:2px 6px;" onclick="reviewRule('${idArg(r.id)}','reject')">✗</button></td></tr>`).join('');
    document.getElementById('policyRules').innerHTML = rows
      ? '<tr><th>#</th><th>Category</th><th>Rule</th><th>Source sentence</th><th>Status</th><th>Review</th></tr>' + rows : '';
    renderPolicyResults(await (await fetch('/api/policy/results')).json());
  } catch (e) { document.getElementById('policyDoc').textContent = 'Policy module unavailable.'; }
}
function renderPolicyResults(r) {
  const c = r.counts || {};
  const smp = !!r.sample;
  document.getElementById('policyCounts').textContent = r.evaluated_utc
    ? `${smp ? 'SAMPLE / DEMO · ' : ''}Pass ${c.Pass || 0} · Fail ${c.Fail || 0} · Not evidenced ${c['Not evidenced'] || 0} · Manual ${c.Manual || 0}` : 'Not checked yet';
  document.getElementById('policySummary').innerHTML = r.evaluated_utc
    ? (smp ? POL_SAMPLE_TAG + ' These results check THIS host against an invented organisation\'s demo policy.<br>' : '') +
      `Evaluated ${esc(r.evaluated_utc.slice(0, 19))}Z by ${esc(r.evaluated_by || '')} · ${r.rules_evaluated} confirmed rules · pass rate of evidenced rules ${r.pass_rate_of_evidenced ?? '—'}% · ` +
      `not evaluated: ${esc(JSON.stringify(r.rules_not_evaluated || {}))}. ${esc(r.method || '')}` : 'No evaluation yet: upload a policy, confirm its rules, then choose Check confirmed rules.';
  const rows = (r.results || []).map(x => `<tr><td>${esc(x.rule_id.split('-').pop())}${smp ? '<br>' + POL_SAMPLE_CELL : ''}</td><td>${esc(x.category)}<br><code style="font-size:12px;">${esc(x.requirement)}</code></td>
    <td>${polBadge(x.status)}</td><td style="font-size:12px;">${esc(x.evidence)}${(x.notes || []).map(n => '<br><span style="color:var(--med);">note: ' + esc(n) + '</span>').join('')}
    <br><span style="color:var(--muted);">${esc((x.evidence_refs || []).join(' · '))}</span></td></tr>`).join('');
  document.getElementById('policyResults').innerHTML = rows ? '<tr><th>#</th><th>Rule</th><th>Result</th><th>Evidence</th></tr>' + rows : '';
}
async function uploadPolicy() {
  const f = document.getElementById('policyFile').files[0];
  if (!f) { notify('Choose a PDF or DOCX file first.', true); return; }
  if (f.size > 10 * 1024 * 1024) { notify('The file is larger than 10 MB.', true); return; }
  document.getElementById('policyMsg').textContent = 'Uploading…';
  const out = await policyFetch('/api/policy/upload', {method: 'POST', headers: {'Content-Type': 'application/octet-stream', 'X-Filename': f.name}, body: f});
  document.getElementById('policyMsg').textContent = out ? `${out.rules_proposed} rules proposed${out.duplicate ? ' (same file as before)' : ''}. Review them below.` : '';
  loadPolicy();
}
async function loadSamplePolicy() {
  if (!await askForm({title: 'Load the sample policy?', text: 'It belongs to an invented organisation, is labelled as a demo, and stays active until you upload your own.', ok: 'Load sample'})) return;
  document.getElementById('policyMsg').textContent = 'Loading sample…';
  const out = await policyFetch('/api/policy/load-sample', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
  document.getElementById('policyMsg').textContent = out ? `SAMPLE / DEMO policy loaded: ${out.rules_proposed} rules proposed.` : '';
  loadPolicy();
}
async function reviewRule(id, action, changes) {
  const out = await policyFetch('/api/policy/rules/' + encodeURIComponent(id), {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(Object.assign({action: action}, changes || {}))});
  if (out) loadPolicy();
}
async function editRule(id) {
  const f = await askForm({title: 'Edit this rule', ok: 'Save', fields: [
    {name: 'op', label: 'Comparison', options: [['>=', 'at least'], ['<=', 'at most'], ['==', 'exactly']]},
    {name: 'val', label: 'Value (a number, true or false)', required: true},
    {name: 'note', label: 'Reason (kept in the activity log)', type: 'textarea'}]});
  if (f) reviewRule(id, 'edit', {operator: f.op, value: f.val.trim(), note: f.note});
}
async function evaluatePolicy() {
  document.getElementById('policyMsg').textContent = 'Evaluating against live evidence…';
  const out = await policyFetch('/api/policy/evaluate', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
  document.getElementById('policyMsg').textContent = out ? 'Evaluation done.' : '';
  if (out) renderPolicyResults(out);
}

// ---------------- SOAR-lite cases (dry-run only)
const caseColor = {open: 'var(--crit)', investigating: 'var(--med)', containment_approved: 'var(--accent)', closed: 'var(--muted)'};
function caseBadge(s) { const c = caseColor[s] || 'var(--muted)'; return `<span style="background:var(--raise);color:${c};border:1px solid ${c};border-radius:4px;padding:1px 6px;font-size:12px;">${esc(s.replace('_', ' '))}</span>`; }
async function loadCases(fromTimer) {
  try {
    const d = await (await fetch('/api/cases', {cache: 'no-store'})).json();
    const tab = document.getElementById('caseCountTab');
    tab.textContent = d.open_count || 0; tab.classList.toggle('hidden', !(d.open_count > 0));
    if (!document.getElementById('caseList')) return;
    if (fromTimer && document.querySelector('#caseList details[open]')) return;  // don't collapse what the analyst is reading
    document.getElementById('caseCounts').textContent = `${d.counts.open} open, ${d.counts.investigating} investigating, ${d.counts.containment_approved} containment approved, ${d.counts.closed} closed`;
    const flt = document.getElementById('caseFilter').value;
    const html = (d.cases || []).filter(c => !flt || (flt === 'active' ? c.status !== 'closed' : c.status === flt)).map(c => {
      const en = c.enrichment || {};
      const why = (en.shap_top || []).map(w => `${esc(w.feature)} ${(Number(w.contribution) >= 0 ? '+' : '')}${Number(w.contribution).toFixed(3)}`).join(' · ');
      const acts = (c.recommended_actions || []).map(a => `<div style="margin:6px 0;padding:6px;border:1px dashed var(--line);border-radius:6px;">
          <b>${esc(a.title)}</b> <span class="badge-test">DRY-RUN · not executed</span> ${a.status === 'approved_dry_run' ? '<span class="badge-attack">approved by ' + esc(a.approved_by) + '</span>' : ''}
          <br><code style="display:block;white-space:pre-wrap;margin-top:4px;">${esc(a.command_text)}</code>
          ${a.rollback_text ? '<span style="font-size:12px;color:var(--muted);">rollback: <code>' + esc(a.rollback_text) + '</code></span>' : ''}
          ${['open', 'investigating'].includes(c.status) ? `<br><button class="btn" style="padding:2px 8px;margin-top:4px;" onclick="caseAction('${idArg(c.id)}','approve_containment','${idArg(a.id)}')">Approve (dry-run)</button>` : ''}</div>`).join('');
      const tl = (c.timeline || []).map(t => `<li>${esc((t.ts_utc || '').slice(0, 19))}Z · <b>${esc(t.event)}</b> · ${esc(t.by)}${t.note ? ' — ' + esc(t.note) : ''}</li>`).join('');
      return `<div class="card case">
        <div class="headline">${caseBadge(c.status)} <code>${esc(c.id)}</code> ${esc(c.title || '')} ${c.test_run ? '<span class="badge-test">Test run</span>' : ''}</div>
        <div style="font-size:12px;color:var(--muted);margin-top:3px;">playbook <b>${esc(c.playbook.name)}</b> · ${c.alert_count} alert(s) · severity ${esc(c.severity)} · max risk ${esc(c.max_risk)} · ${esc(en.attack_technique || '')} ${en.mitre_tactic ? '(' + esc(en.mitre_tactic) + ')' : ''}
          · related alerts (same entity, ${esc(en.related_window_minutes || 60)} min): ${esc(en.related_alerts_same_entity ?? en.status)}</div>
        ${why ? '<div style="font-size:12px;color:var(--text-2);">Why (SHAP): ' + why + '</div>' : ''}
        <details style="margin-top:6px;"><summary style="cursor:pointer;color:var(--accent);">Recommended response, timeline and actions</summary>
          ${acts}<ul style="font-size:12px;color:var(--text-2);">${tl}</ul>
          ${c.resolution ? '<div style="font-size:12px;">Resolution: <b>' + esc(c.resolution.code) + '</b> — ' + esc(c.resolution.note) + '</div>' : ''}
          ${c.status === 'open' ? `<button class="btn" onclick="caseAction('${idArg(c.id)}','investigate')">Start investigating</button>` : ''}
          ${c.status !== 'closed' ? `<button class="btn" onclick="caseAction('${idArg(c.id)}','close')">Close case</button>` : ''}
        </details></div>`;
    }).join('');
    document.getElementById('caseList').innerHTML = html || '<span style="color:var(--muted);">No cases match. High and critical alerts open one automatically.</span>';
  } catch (e) { const el = document.getElementById('caseList'); if (el) el.textContent = 'Case manager unavailable.'; }
}
async function caseAction(id, action, actionId) {
  const body = {action: action};
  const reason = {name: 'note', label: 'Reason (at least 10 characters, kept in the activity log)', type: 'textarea', required: true, min: 10};
  let f;
  if (action === 'approve_containment') {
    body.action_id = actionId;
    f = await askForm({title: 'Approve this response?', text: 'This records your decision. Nothing is executed.', ok: 'Approve', fields: [reason]});
  } else if (action === 'close') {
    f = await askForm({title: 'Close this case', ok: 'Close case', fields: [{name: 'res', label: 'Outcome', options: [
      ['true_positive_contained', 'Real, contained'], ['true_positive_no_action', 'Real, no action needed'], ['false_positive', 'False positive'],
      ['benign_test', 'Test activity'], ['duplicate', 'Duplicate']]}, reason]});
    if (f) body.resolution = f.res;
  } else {
    f = await askForm({title: 'Start investigating', ok: 'Start', fields: [{name: 'note', label: 'Note (optional)', type: 'textarea'}]});
  }
  if (!f) return;
  body.note = (f.note || '').trim();
  const out = await policyFetch('/api/cases/' + encodeURIComponent(id), {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  if (out) loadCases();
}
// ---------------- Industrial (CNI) and citizen database demo: read-only, not scored
async function loadCni() {
  const state = document.getElementById('cniState'), table = document.getElementById('cniAlerts');
  let d;
  try { d = await (await fetch('/api/cni')).json(); } catch (e) { d = {state: 'offline'}; }
  const when = t => t ? new Date(t * 1000).toLocaleString() : '-';
  const line = {
    watching: 'Watching live. Judged up to ' + when(d.judged_until) + '.',
    learning: 'Learning the normal traffic: ' + Math.round((d.learn_progress || 0) * 100) + '%. No alerts until this ends.',
    stale: 'NOT WATCHING: the detector has stopped answering with new results.',
    offline: 'OFFLINE: the plant container is not running (docker compose project sentinel-cni-lab).',
    invalid: 'NOT WATCHING: unexpected answer from the detector.'}[d.state] || 'Unknown state.';
  const good = d.state === 'watching';
  state.innerHTML = `<b style="color:${good ? 'var(--ok)' : 'var(--med)'};">${esc(line)}</b>` + (d.urgent === undefined ? '' :
    ` ${esc(d.urgent)} urgent, ${esc(d.review)} to check, ${esc(d.packets_last_hour)} packets in memory.`);
  const rows = (d.alerts || []).map(a => `<tr><td>${esc(when(a.first))}</td><td><span class="sev sev-${a.level === 'urgent' ? 'high' : 'low'}">${a.level === 'urgent' ? 'URGENT' : 'CHECK'}</span></td>
    <td>${esc(a.meaning)}</td><td>${esc(a.address)}${a.device ? ' (' + esc(a.device) + ')' : ''}</td></tr>`).join('');
  table.innerHTML = '<tr><th>Time</th><th>Level</th><th>What the detector saw</th><th>Device (simulated)</th></tr>' +
    (rows || '<tr><td colspan="4" style="color:var(--muted);">No alerts.</td></tr>');
}
async function loadDbDemo() {
  const state = document.getElementById('dbDemoState'), table = document.getElementById('dbDemoAlerts');
  let d;
  try { d = await (await fetch('/api/db-demo')).json(); } catch (e) { d = {available: false}; }
  const when = t => t ? new Date(t).toLocaleString() : '-';
  state.innerHTML = d.available
    ? `<b>${esc(d.events)}</b> database events recorded, newest ${esc(when(d.last_event))}. <b>${esc(d.alert_count)}</b> demo alerts, ${esc((d.rules_fired || []).length)} of ${esc(d.rules_total)} rules have fired.`
    : '<b style="color:var(--med);">The demo records cannot be read right now.</b>';
  const rows = (d.alerts || []).map(a => `<tr><td>${esc(when(a.time))}</td><td><span class="sev sev-${['critical', 'high', 'medium', 'low'].includes(a.severity) ? a.severity : 'low'}">${esc(a.severity)}</span></td>
    <td>${esc(a.title)}</td><td><code>${esc(a.user)}</code></td><td>${esc(a.reason)}<div style="font-size:12px;color:var(--muted);">${esc(a.statement)}</div></td><td>${esc(a.advice)}</td></tr>`).join('');
  table.innerHTML = '<tr><th>Time</th><th>Level</th><th>What happened</th><th>Demo account</th><th>Details</th><th>Advice</th></tr>' +
    (rows || '<tr><td colspan="6" style="color:var(--muted);">No alerts.</td></tr>');
}
// Start-up (first load, timers for cases, live stream) is at the end of console.js, which needs the functions above.
