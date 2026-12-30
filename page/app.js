// app.js — the page. The kernels above it are this build's gated code, inlined byte for byte; the house kit draws.
// Every number it writes is worked out here from data/run.json by src/claims.mjs. With no run, it says "sealing now".
// Nothing a visitor pastes is ever sent anywhere: the only requests this page makes are for its own data files.
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const getJSON = async (p) => { try { const r = await fetch(p); return r.ok ? await r.json() : null; } catch { return null; } };
const SEALING = '<span class="tag gd">sealing now</span>';
const S = { run: null, gates: null, verdicts: [], crystal: null, honest: new Map() };
const LAYERS = { chain: 'The chain and the signatures catch these on their own', format: 'The format rules catch these', truth: 'Only re-running catches these', erasure: 'A forged deletion: the draft lets a record be replaced by a tombstone, so the forgery has to be told from the real thing', number: 'A number outside the draft\'s profile gets no verdict', limit: 'The honest limit: only an anchor or a pin catches these' };
const NAMES = Object.fromEntries(SCENARIO.TAMPERS.map((t) => [t.id, t.name]));
const COLOURS = { TRUE: 'ok', 'NOT-TRUE': 'no', TAMPERED: 'no', NONCONFORMANT: 'no', INDETERMINATE: 'mid', UNPROVEN: 'mid' };
const SAYS = {
  TRUE: 'conformant, and every decision ran again to the result in the log',
  'NOT-TRUE': 'a decision, a payment or an evidence trail does not re-run to what the log says',
  TAMPERED: 'a hash, a signature, a batch or the anchored head does not match: the log was changed',
  NONCONFORMANT: 'the log breaks a rule of the draft',
  INDETERMINATE: 'a number outside the draft\'s numeric profile means the hash cannot be called verified',
  UNPROVEN: 'nothing was shown false, but not every decision could be re-run',
};

function render() {
  S.verdicts = CLAIMS.verdicts(S.run);
  const rc = CLAIMS.receipts(S.run);
  $('receipts').innerHTML = rc.length ? rc.map((r) => `<div class="stat reveal"><div class="n"><span class="was">${esc(r.was)}</span><span class="arrow">→</span><span class="now">${esc(r.now)}</span></div><div class="lab">${esc(r.label)}</div><a class="src" href="data/run.json">receipt: the recorded run ↗</a></div>`).join('') : `<div class="stat reveal"><div class="n"><span class="wait">—</span></div><div class="lab">The first sealed run. ${SEALING}</div></div>`;
  $('claimStack').innerHTML = S.verdicts.map((v) => `<div class="srow ${v.pass === false ? 'red' : v.pass === null ? 'gold' : ''}"><div class="d">${v.id}</div><div class="nm"><b>${esc(v.name)}</b>${v.pass === true ? '<span class="tag cy">pass</span>' : v.pass === false ? '<span class="tag rd">fail · kept</span>' : SEALING}<details class="bar"><summary>the result, and the bar fixed before the run</summary><span>${esc(v.result)}</span><span>The bar: ${esc(CLAIMS.CLAIMS.find((c) => c.id === v.id).bar)}</span></details></div></div>`).join('');
  const n = (p) => S.verdicts.filter((v) => v.pass === p).length;
  $('facet').innerHTML = S.run ? 'Each lit face is a tested claim · point at one' : 'Sealing now · the gold faces are its claims';
  if (S.crystal) S.crystal.setFaces(Array.from({ length: 32 }, (_, i) => (S.verdicts[i] ? (S.verdicts[i].pass === true ? 1 : S.verdicts[i].pass === false ? 3 : 2) : 0)));
  $('matrix').innerHTML = S.run ? matrix(S.run.summary) : SEALING;
  $('gates').innerHTML = gates(S.gates);
}
function matrix(s) {
  const by = (l) => Object.entries(s.tamper).filter(([, t]) => t.layer === l);
  const rows = (l) => by(l).map(([id, t]) => l === 'limit'
    ? `<tr><td>${esc(NAMES[id] ?? id)}</td><td>${t.applied}</td><td>${t.passedUnanchored}</td><td>${t.withAnchorCaught}</td><td>${id === 'policy-swap' ? t.withPinCaught : 'n/a'}</td></tr>`
    : `<tr><td>${esc(NAMES[id] ?? id)}</td><td>${t.applied}</td><td>${t.caught}</td><td>${t.named}</td>${l === 'truth' ? `<td>${t.chainOnlyAccepted}</td>` : ''}</tr>`).join('');
  const head = (l) => (l === 'limit' ? '<tr><th>Falsification</th><th>Tried</th><th>Passed as TRUE, nothing anchored</th><th>Caught, head anchored</th><th>Caught, policy pinned</th></tr>'
    : `<tr><th>Falsification</th><th>Tried</th><th>Caught</th><th>By the finding named in advance</th>${l === 'truth' ? '<th>Accepted by the conformance check alone</th>' : ''}</tr>`);
  return ['chain', 'format', 'truth', 'erasure', 'number', 'limit'].map((l) => `<h4 style="margin:22px 0 4px;color:var(--ink)">${esc(LAYERS[l])}</h4><table class="mtab">${head(l)}${rows(l)}</table>`).join('')
    + `<p class="muted">${s.runs} made-up runs, every falsification applied to every run it fits. The record of every case is in <a href="data/run.json">data/run.json</a>.</p>`;
}
function gates(g) {
  if (!g || !g.files) return SEALING;
  return `<div class="win reveal"><div class="n">${g.killed} / ${g.total}</div><div class="lab">planted bugs caught across ${Object.keys(g.files).length} gated files, none excused</div><a class="src" href="data/gates.json">receipt: the gate record ↗</a></div>`;
}
function rejudge() {
  const again = CLAIMS.verdicts(S.run);
  $('rejudgeOut').innerHTML = S.run ? `<span class="pass">Judged again here.</span> ${again.map((v) => `${v.id} ${v.pass === true ? 'pass' : v.pass === false ? 'FAIL' : 'pending'}`).join(', ')}` : 'There is no recorded run yet: every claim is pending.';
}

// ── signatures, checked with the browser's own cryptography ─────────────────────────────────────────────────────────
async function verifyJobs(jobs) {
  const out = [];
  for (const j of jobs) {
    if (!j.jwk || !j.kidOk || !j.signature || !j.digest) continue;           // not checked here: the kernel says so
    try {
      if (j.alg === 'Ed25519') { const k = await crypto.subtle.importKey('jwk', j.jwk, { name: 'Ed25519' }, false, ['verify']); out.push({ at: j.at, ok: await crypto.subtle.verify('Ed25519', k, j.signature, j.digest) }); }
      else if (j.alg === 'ES256') { const k = await crypto.subtle.importKey('jwk', j.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']); const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, j.signature, j.canonical); out.push(ok ? { at: j.at, ok } : { at: j.at, ok, alt: await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, j.signature, j.digest) }); }
    } catch { /* this browser cannot check that algorithm: it stays "not checked", never "pass" */ }
  }
  return out;
}
async function proveAll({ records, tape, keys, head, tools, pins, lexical, lexicalChecked }) {
  const sigResults = await verifyJobs(AAT.signatureJobs(records, keys));
  const opts = { keys, sigResults, ...(lexical ? { lexical, lexicalChecked } : {}), ...(head ? { anchor: { head } } : {}), ...(tools.length ? { highRisk: true, stateChanging: tools, consequential: tools, gatedTools: tools } : {}), ...(pins ? { pinnedPolicies: pins } : {}) };
  return { result: AAT.prove(records, tape, opts), sigResults };
}
const GLYPH = { fail: '<span class="cross">✕</span>', warn: '<span class="warnc">!</span>', info: '<span class="muted">·</span>', indeterminate: '<span class="warnc">?</span>' };
function findings(list, max = 14) {
  if (list.length === 0) return '<p class="muted">Nothing to report.</p>';
  const rank = { fail: 0, indeterminate: 1, warn: 2, info: 3 }, sorted = [...list].sort((a, b) => rank[a.sev] - rank[b.sev]);
  return `<table class="mtab"><tr><th></th><th>Finding</th><th>Record</th><th>Draft</th><th>What</th></tr>${sorted.slice(0, max).map((f) => `<tr><td>${GLYPH[f.sev]}</td><td><code>${esc(f.id)}</code></td><td>${f.at === null ? '—' : f.at}</td><td>${esc(f.rule)}</td><td>${esc(f.msg)}</td></tr>`).join('')}</table>${sorted.length > max ? `<p class="muted">and ${sorted.length - max} more</p>` : ''}`;
}
function badge(v) { return `<span class="verdict ${COLOURS[v] ?? 'mid'}">${esc(v)}</span> <span class="muted">${esc(SAYS[v] ?? '')}</span>`; }
function decisionsTable(re) {
  if (re.decisions.length === 0) return '<p class="muted">No decision records to re-run.</p>';
  return `<table class="mtab"><tr><th>Record</th><th>Log says</th><th>Re-run says</th><th>Result</th></tr>${re.decisions.map((d) => `<tr><td>${d.at}</td><td>${esc(d.claimed)}</td><td>${esc(d.derived ?? '—')}${d.rule ? ` <span class="muted">(${esc(d.rule)})</span>` : ''}</td><td>${d.status === 'rederived' ? '<span class="tick">re-derived</span>' : `<span class="${d.status === 'unverifiable' ? 'warnc' : 'cross'}">${esc(d.status)}</span>`}</td></tr>`).join('')}</table>`;
}
function mappingTable(recs, check) {
  const m = AAT.mapping(recs, check), word = { evidenced: '<span class="tick">evidenced</span>', partial: '<span class="warnc">partial</span>', 'not-evidenced': '<span class="cross">not evidenced</span>', 'not-assessable': '<span class="muted">not assessable from a log</span>' };
  return `<table class="mtab"><tr><th>Framework</th><th>Clause</th><th>This log</th><th>Why</th></tr>${m.map((x) => `<tr><td>${esc(x.framework)}</td><td>${esc(x.clause)}</td><td>${word[x.status]}</td><td>${esc(x.note)}</td></tr>`).join('')}</table><p class="muted">Informative. Not a compliance assessment. SOC 2 and ISO/IEC 42001 references are as the draft gives them, not checked against the standards.</p>`;
}
function report(records, p, sigResults) {
  const c = p.check, re = p.reprove, sigs = A_count(c, 'G:unchecked'), checked = sigResults.filter((r) => r.ok === true).length;
  return `${badge(p.verdict)}<br>${records.length} records · conformance: ${c.verdict} · re-run: ${re.verdict} · ${checked} signature${checked === 1 ? '' : 's'} checked${sigs ? `, ${sigs} not checked` : ''} · tail: ${esc(c.completeness.tail ?? 'unknown')}${c.completeness.closeProtected ? ', close signed or anchored' : ''}`
    + `<h4 style="margin:16px 0 4px;color:var(--ink)">Decisions, re-run</h4>${decisionsTable(re)}<h4 style="margin:16px 0 4px;color:var(--ink)">Findings</h4>${findings([...c.findings, ...re.findings])}`
    + `<details class="honest"><summary>Mapped to Article 12, SOC 2 and ISO/IEC 42001</summary><div class="in">${mappingTable(records, c)}</div></details>`;
}
const A_count = (c, id) => c.findings.filter((f) => f.id === id).length;

// ── the three glasses ───────────────────────────────────────────────────────────────────────────────────────────────
async function loadSample() { if (!S.sample) S.sample = await getJSON('data/sample.json'); return S.sample; }
async function verifySample() {
  $('sampleOut').innerHTML = 'Checking…';
  const s = await loadSample();
  if (!s) { $('sampleOut').innerHTML = 'The sample could not be read.'; return; }
  const { result, sigResults } = await proveAll({ records: s.records, tape: s.tape, keys: s.keys, head: s.head, tools: s.tools, pins: s.pins });
  $('sampleOut').innerHTML = report(s.records, result, sigResults);
}
async function loadOwn() {
  const s = await loadSample();
  if (!s) { $('ownOut').innerHTML = 'The sample could not be read.'; return; }
  $('ownLog').value = AAT.toJsonl(s.records); $('ownTape').value = JSON.stringify(s.tape); $('ownKeys').value = JSON.stringify(s.keys); $('ownHead').value = s.head; $('ownTools').value = s.tools.join(', ');
  $('ownOut').innerHTML = 'The sample is in the boxes. Change something, or press "Check and re-run".';
}
async function checkOwn() {
  const parse = (id, what) => { const t = String($(id).value ?? '').trim(); if (!t) return { ok: true, value: null }; try { return { ok: true, value: JSON.parse(t) }; } catch { return { ok: false, why: `${what} is not valid JSON` }; } };
  const log = AAT.parseJsonl($('ownLog').value);
  if (log.records.length === 0) { $('ownOut').innerHTML = log.errors.length ? `The log has lines that are not JSON (line ${log.errors[0].line}).` : 'Paste a log first, one JSON record per line.'; return; }
  const tape = parse('ownTape', 'The tape'), keys = parse('ownKeys', 'The keys');
  if (!tape.ok || !keys.ok) { $('ownOut').innerHTML = esc(tape.why ?? keys.why); return; }
  const head = String($('ownHead').value ?? '').trim().toLowerCase(), tools = String($('ownTools').value ?? '').split(',').map((x) => x.trim()).filter(Boolean);
  if (head && !/^[0-9a-f]{64}$/.test(head)) { $('ownOut').innerHTML = 'The anchored head must be 64 lowercase hex characters.'; return; }
  const { result, sigResults } = await proveAll({ records: log.records, tape: tape.value ?? AAT.newTape(), keys: keys.value ?? {}, head, tools, pins: null, lexical: log.lexical, lexicalChecked: log.lexicalChecked });
  $('ownOut').innerHTML = (log.errors.length ? `<p class="warnc">${log.errors.length} line${log.errors.length === 1 ? '' : 's'} could not be read and ${log.errors.length === 1 ? 'was' : 'were'} left out.</p>` : '') + report(log.records, result, sigResults);
}

// the break-it glass: an unsigned, self-recorded log, so that an "insider" has no key to hold, only a chain to rebuild
function honestLogs() {
  if (S.honest.size) return S.honest;
  const want = { approve: (r) => r.decision === 'approve', reject: (r) => r.rule === 'R1-sanctions' && r.request.currency !== 'USD', escalate: (r) => r.decision === 'escalate' };
  for (const [k, f] of Object.entries(want)) for (let i = 0; i < 400; i++) { const r = SCENARIO.buildRun(`page-${i}`, null, 'L1'); if (f(r)) { S.honest.set(k, r); break; } }
  return S.honest;
}
const KINDS = { approve: 'A payment approved and made', reject: 'A payment refused: a sanctions hit', escalate: 'A payment sent to a human: over the limit' };
function fillForgeries() {
  const run = honestLogs().get($('forgeSeed').value), cur = $('forgery').value;
  const list = SCENARIO.TAMPERS.filter((t) => t.applies(run));
  $('forgery').innerHTML = list.map((t) => `<option value="${t.id}">${esc(t.name)} [${t.layer}]</option>`).join('');
  if (list.some((t) => t.id === cur)) $('forgery').value = cur;
}
async function breakIt() {
  const run = honestLogs().get($('forgeSeed').value), t = SCENARIO.TAMPERS.find((x) => x.id === $('forgery').value);
  if (!run || !t) { $('breakOut').innerHTML = 'Pick a log and a falsification.'; return; }
  const head = AAT.recordHash(run.records.at(-1)), pin = `sha256:${AAT.digestOf(SCENARIO.POLICY)}`, tools = ['payment_transfer'];
  const x = t.apply(run, null), anchored = $('anchorOn').checked === true, pinned = $('pinOn').checked === true;
  const honest = AAT.prove(run.records, run.tape, { gatedTools: tools, ...(pinned ? { pinnedPolicies: [pin] } : {}) });
  const chainOnly = AAT.checkLog(x.records, {});
  const p = AAT.prove(x.records, x.tape, { gatedTools: tools, ...(anchored ? { anchor: { head } } : {}), ...(pinned ? { pinnedPolicies: [pin] } : {}) });
  const why = { chain: 'The hash chain caught this on its own: it is an edit made without the means to rebuild the chain.',
    format: 'The insider rebuilt the chain, so the hashes held, but the log now breaks a rule of the draft.',
    truth: 'The insider rebuilt the chain and kept every rule. The conformance check alone accepted it. Re-running the decision caught it.',
    erasure: 'A tombstone is allowed, and the chain goes on through it, but only a signed one in a signed chain, carrying the hash of what it replaced. This one is unsigned in a signed chain, or carries some other hash, and is caught as tampering.',
    number: 'The insider rebuilt the chain and the signatures, but the draft says a number it cannot serialise the same way everywhere must not be silently coerced. The check gives no verdict.',
    limit: p.verdict === 'TRUE' ? 'This got through. The evidence, the decision and the chain were all rewritten to agree, and nothing inside the log can tell. Tick "anchored" or "pinned" and press again.' : 'Something outside the log held a copy: the anchored head, or the pinned list of policies. That is what caught it.' }[t.layer];
  $('breakOut').innerHTML = `<p><b>Honest log:</b> ${badge(honest.verdict)}</p><p><b>Falsification:</b> ${esc(t.name)}</p><p><b>Conformance check alone:</b> ${chainOnly.verdict === 'pass' ? '<span class="verdict mid">ACCEPTED</span> every hash, rule and field holds' : `<span class="verdict ${chainOnly.verdict === 'indeterminate' ? 'mid' : 'no'}">${chainOnly.verdict === 'indeterminate' ? 'NO VERDICT' : 'REFUSED'}</span> ${esc((chainOnly.findings.find((f) => f.sev === 'fail') ?? chainOnly.findings.find((f) => f.sev === 'indeterminate'))?.msg ?? '')}`}</p><p><b>With the re-run:</b> ${badge(p.verdict)}</p><p>${esc(why)}</p>${findings([...p.check.findings, ...p.reprove.findings].filter((f) => f.sev === 'fail'), 5)}`;
}
function calc() {
  const v = (id) => $(id).value;
  const r = COST.workOut({ requests: v('cRequests'), hoursNow: v('cHoursNow'), hoursWith: v('cHoursWith'), rate: v('cRate'), annual: v('cAnnual') });
  $('cOut').innerHTML = esc(r.ok ? r.says : r.why);
}
const ready = (async () => {
  const published = await getJSON('data/published.json');
  S.run = published && published.run ? await getJSON('data/run.json') : null;   // asked for only when it is on file
  S.gates = await getJSON('data/gates.json');
  render();
  $('forgeSeed').innerHTML = Object.entries(KINDS).map(([k, label]) => `<option value="${k}">${esc(label)}</option>`).join('');
  $('saveResult').addEventListener('click', saveResult);
  $('verifySample').addEventListener('click', verifySample);
  $('loadSample').addEventListener('click', loadOwn);
  $('checkOwn').addEventListener('click', checkOwn);
  $('breakIt').addEventListener('click', breakIt);
  $('forgeSeed').addEventListener('change', fillForgeries);
  $('cCalc').addEventListener('click', calc);
  $('rejudge').addEventListener('click', rejudge);
  try { honestLogs(); fillForgeries(); } catch { /* the page still reads without the playground */ }
  S.crystal = CRYSTAL.mount($('crystal'), { energy: 0.9 });
  if (S.crystal) { render(); S.crystal.onHover((i) => { const v = S.verdicts[i]; if (v) $('facet').innerHTML = `<b>${v.id} ${esc(v.name)}</b> · ${v.pass === true ? 'pass' : v.pass === false ? 'FAIL, kept' : 'sealing now'} · ${esc(v.result)}`; }); HOUSE.bindScroll(S.crystal, 0.9); }
  HOUSE.reveal(document); HOUSE.light(document);
})();
window.__build = { ready, S, render, rejudge };

// save what is on the glass, as it stands: every answer, and what the visitor typed
function saveResult() {
  const lines = [document.title, location.href.split('#')[0], new Date().toISOString(), ''];
  for (const g of document.querySelectorAll('.glass')) {
    lines.push(g.innerText.trim());
    for (const el of g.querySelectorAll('input:not([type=checkbox]):not([type=radio]):not([type=file]):not([type=password]),select,textarea')) if (el.value) lines.push((el.getAttribute('aria-label') || (el.labels && el.labels[0] && el.labels[0].innerText.split('\n')[0].trim()) || el.id) + ': ' + el.value);
    lines.push('', '---', '');
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/plain' }));
  a.download = 'agent-audit-conformance-result.txt'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
