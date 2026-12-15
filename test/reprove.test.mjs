// reprove and prove: the part a hash chain cannot do. Every test here edits the log the way an insider with the recorder's key would (so the chain and every
// signature still hold) and asks whether re-running the recorded decision notices.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as A from '../src/aat.mjs';
import { buildRun, copyRun, reseal, POLICY, LAX_POLICY } from '../src/scenario.mjs';
import { demoSigner, runJobs } from '../lib/node-crypto.mjs';

const signer = demoSigner('reprove'), keys = { [signer.kid]: signer.jwk };
const find = (pred) => { for (let i = 0; i < 600; i++) { const r = buildRun(`p${i}`, signer); if (pred(r)) return r; } throw new Error('no seed'); };
const approve = find((r) => r.decision === 'approve'), reject = find((r) => r.rule === 'R1-sanctions'), escalate = find((r) => r.decision === 'escalate'), usd = find((r) => r.rule === 'R2-currency');
const sig = (recs) => runJobs(A.signatureJobs(recs, keys));
const GATED = ['payment_transfer'];
const re = (run, extra = {}) => A.reprove(run.records, run.tape, { gatedTools: GATED, ...extra });
const pr = (run, extra = {}) => A.prove(run.records, run.tape, { keys, sigResults: sig(run.records), gatedTools: GATED, ...extra });
const ids = (res) => res.findings.map((f) => f.id);
const edit = (run, fn, from = 0) => { const c = copyRun(run); fn(c); reseal(c.records, from, signer); return c; };
const di = (run) => run.records.findIndex((r) => r.action_type === 'decision');
const pi = (run) => run.records.findIndex((r) => r.action_type === 'tool_call' && r.action_detail.tool_name === 'payment_transfer');

test('honest runs re-derive: approve, reject, escalate, each under the rule that gave it', () => {
  for (const [run, want, rule] of [[approve, 'approve', 'default'], [reject, 'reject', 'R1-sanctions'], [escalate, 'escalate', 'R3-limit'], [usd, 'reject', 'R2-currency']]) {
    const r = re(run);
    assert.equal(r.verdict, 'TRUE'); assert.deepEqual(r.findings, []); assert.equal(r.v, 'aat-reprove/1');
    assert.deepEqual(r.summary, { decisions: 1, rederived: 1, mismatch: 0, ungrounded: 0, unverifiable: 0, erased: 0 });
    const d = r.decisions[0]; assert.deepEqual([d.status, d.derived, d.rule, d.claimed, d.at, d.record_id], ['rederived', want, rule, want, 3, run.records[3].record_id]);
    assert.equal(d.why, `re-run under rule ${rule}: ${want}`);
    assert.equal(pr(run).verdict, 'TRUE');
  }
});

test('nothing to re-run is UNPROVEN, never TRUE; nothing readable never throws', () => {
  const none = A.reprove([], A.newTape()); assert.equal(none.verdict, 'UNPROVEN'); assert.equal(none.summary.decisions, 0);
  for (const [a, b] of [[null, null], [undefined, 5], ['x', []], [{}, {}], [[null, 5, 'x'], null], [[{ action_type: 'decision' }], { items: 5 }], [[{ action_type: 'decision', action_detail: 'x' }], {}], [approve.records, null]]) assert.doesNotThrow(() => A.reprove(a, b));
  assert.equal(A.reprove(approve.records, null).verdict, 'UNPROVEN');
  assert.equal(A.reprove(approve.records, { items: null }).verdict, 'UNPROVEN');
  const noDecisions = copyRun(reject); noDecisions.records = noDecisions.records.filter((r) => r.action_type !== 'decision'); assert.equal(A.reprove(noDecisions.records, noDecisions.tape).verdict, 'UNPROVEN');
  for (const odd of [null, 7, 'x']) assert.equal(A.reprove(approve.records, approve.tape, odd).verdict, 'TRUE');
  const getter = [{ get action_type() { throw new Error('x'); } }]; const g = A.reprove(getter, {}); assert.deepEqual(ids(g), ['R9']); assert.equal(g.verdict, 'NOT-TRUE');
});

test('a decision that does not say it can be re-run is recorded, not re-derivable: UNPROVEN, and the warning says so', () => {
  const c = edit(approve, ({ records }) => { delete records[di(approve)].action_detail.rederive; }, 3), r = re(c);
  assert.equal(r.verdict, 'UNPROVEN'); assert.deepEqual(ids(r).filter((x) => x === 'R:undeclared'), ['R:undeclared']); assert.equal(r.decisions[0].status, 'unverifiable'); assert.match(r.decisions[0].why, /no action_detail\.rederive/);
  assert.equal(r.findings.find((f) => f.id === 'R:undeclared').sev, 'warn');
  assert.deepEqual(r.decisions[0], { at: 3, record_id: c.records[3].record_id, claimed: approve.decision, status: 'unverifiable', derived: null, rule: null, why: r.decisions[0].why });
});

test('the rule results: what is mismatched, one field at a time', () => {
  const flip = (fn) => re(edit(approve, ({ records }) => fn(records[di(approve)]), 3));
  const a = flip((d) => { d.action_detail.decision_type = 'reject'; }); assert.equal(a.verdict, 'NOT-TRUE'); assert.deepEqual(ids(a), ['R:mismatch']); assert.match(a.findings[0].msg, /decision_type says reject, the policy gives approve/);
  const b = flip((d) => { d.outcome = 'denied'; d.record_phase = 'pre_execution'; }); assert.match(b.findings[0].msg, /outcome says denied, the policy gives success/);
  const c = flip((d) => { d.action_detail.output_digest = 'f'.repeat(64); }); assert.match(c.findings[0].msg, /output_digest is not the digest/);
  const d = flip((x) => { x.action_detail.decision_type = 'reject'; x.outcome = 'denied'; x.action_detail.output_digest = 'f'.repeat(64); x.record_phase = 'pre_execution'; }); assert.equal(d.findings[0].msg.split(';').length, 3);
  assert.equal(a.decisions[0].status, 'mismatch'); assert.equal(a.decisions[0].derived, 'approve'); assert.equal(a.decisions[0].rule, 'default');
  assert.equal(a.summary.mismatch, 1); assert.equal(a.summary.rederived, 0);
  assert.equal(flip((x) => { x.action_detail.output_digest = A.digestOf({ decision: 'approve', rule: 'other' }); }).verdict, 'NOT-TRUE', 'the rule that fired is part of the output');
  assert.equal(flip((x) => { x.action_detail.output_digest = A.digestOf({ rule: 'default', decision: 'approve' }); }).verdict, 'TRUE', 'key order is not');
});

test('the log may only rest on evidence the log holds', () => {
  const untape = (run, h) => { const c = copyRun(run); delete c.tape.items[h]; return c; };
  const input = (run) => run.records[di(run)].input_hash, itm = (run) => run.tape.items[input(run)].evidence_refs[0];
  const miss = re(untape(approve, itm(approve))); assert.equal(miss.verdict, 'NOT-TRUE'); assert.deepEqual(ids(miss), ['R:ungrounded', 'K:unproven'].slice(0, 1)); assert.equal(miss.decisions[0].status, 'ungrounded'); assert.match(miss.decisions[0].why, /not on the tape/);
  const corrupt = copyRun(approve); corrupt.tape.items[itm(approve)] = { ...corrupt.tape.items[itm(approve)], result: 'clear-ish' }; assert.equal(re(corrupt).decisions[0].status, 'ungrounded');
  const notResponse = edit(approve, (c) => { const f = A.tapePut(c.tape, { kind: 'sanctions', result: 'clear', subject: 's' }); c.records[3].input_hash = A.tapePut(c.tape, { request: approve.request, evidence_refs: [f] }); }, 3);
  const nr = re(notResponse); assert.deepEqual(ids(nr).includes('R:ungrounded'), true); assert.match(nr.decisions[0].why, /not the response_hash of a tool_response earlier in the log/);
  const later = edit(approve, (c) => { const rs = c.records, i = rs.findIndex((r) => r.action_type === 'tool_response'), [resp] = rs.splice(i, 1); rs.splice(4, 0, resp); }, 1); assert.equal(re(later).decisions[0].status, 'ungrounded', 'a response that comes after the decision cannot have informed it');
  const notHex = edit(approve, (c) => { c.tape.items.zz = {}; c.records[3].input_hash = A.tapePut(c.tape, { request: approve.request, evidence_refs: ['zz'] }); }, 3); assert.equal(re(notHex).decisions[0].status, 'ungrounded');
  const noRefs = edit(approve, (c) => { c.records[3].input_hash = A.tapePut(c.tape, { request: approve.request }); }, 3); const nrr = re(noRefs); assert.equal(nrr.decisions[0].status, 'mismatch', 'with no evidence the sanctions rule refuses, and the log says approve');
  const noKind = edit(approve, (c) => { const ref = A.tapePut(c.tape, { result: 'clear' }); const i = c.records.findIndex((r) => r.action_type === 'tool_response'); c.records[i].action_detail.response_hash = ref; c.records[3].input_hash = A.tapePut(c.tape, { request: approve.request, evidence_refs: [ref] }); }, 2);
  assert.equal(re(noKind).decisions[0].status, 'mismatch', 'evidence with no kind is no evidence');
  const nonList = edit(approve, (c) => { c.records[3].input_hash = A.tapePut(c.tape, { request: approve.request, evidence_refs: 'x' }); }, 3); assert.equal(re(nonList).decisions[0].status, 'mismatch');
});

test('the policy and the input must be on the tape and must be what their digests say', () => {
  const dec = (run) => run.records[di(run)];
  const cut = (fn) => { const c = copyRun(approve); fn(c); return re(c); };
  const lost = cut((c) => { delete c.tape.items[dec(c).action_detail.policy_ref.slice(7)]; }); assert.equal(lost.verdict, 'UNPROVEN'); assert.deepEqual(ids(lost).slice(0, 1), ['R:policy']); assert.equal(lost.findings[0].sev, 'warn');
  const forged = cut((c) => { c.tape.items[dec(c).action_detail.policy_ref.slice(7)] = LAX_POLICY; }); assert.deepEqual(ids(forged).slice(0, 1), ['R:policy']);
  const noInput = cut((c) => { delete c.tape.items[dec(c).input_hash]; }); assert.deepEqual(ids(noInput).slice(0, 1), ['R:input']); assert.equal(noInput.decisions[0].status, 'unverifiable');
  const badInput = cut((c) => { c.tape.items[dec(c).input_hash] = { request: { amount_minor: 1 }, evidence_refs: [] }; }); assert.deepEqual(ids(badInput).slice(0, 1), ['R:input']);
  const noReq = edit(approve, (c) => { c.records[3].input_hash = A.tapePut(c.tape, { evidence_refs: [] }); }, 3); assert.deepEqual(ids(re(noReq)).slice(0, 1), ['R:request']);
  const strReq = edit(approve, (c) => { c.records[3].input_hash = A.tapePut(c.tape, 'x'); }, 3); assert.deepEqual(ids(re(strReq)).slice(0, 1), ['R:request']);
  const badPol = edit(approve, (c) => { const p = A.tapePut(c.tape, { v: 'aat-policy/9' }); c.records[3].action_detail.policy_ref = `sha256:${p}`; }, 3); assert.deepEqual(ids(re(badPol)).slice(0, 1), ['R:badpolicy']);
  for (const ref of ['abc', 'sha256:xyz', `SHA256:${'a'.repeat(64)}`, 7, undefined]) { const c = edit(approve, (x) => { if (ref === undefined) delete x.records[3].action_detail.policy_ref; else x.records[3].action_detail.policy_ref = ref; }, 3); assert.deepEqual(ids(re(c)).slice(0, 1), ['R:policy'], String(ref)); }
  for (const h of ['zz', undefined, 5]) { const c = edit(approve, (x) => { if (h === undefined) delete x.records[3].input_hash; else x.records[3].input_hash = h; }, 3); assert.deepEqual(ids(re(c)).slice(0, 1), ['R:input'], String(h)); }
});

test('a pinned policy: a decision under any other policy is refused, however consistent it is', () => {
  const pin = `sha256:${A.digestOf(POLICY)}`;
  assert.equal(re(approve, { pinnedPolicies: [pin] }).verdict, 'TRUE');
  assert.equal(re(approve, { pinnedPolicies: [pin, 'sha256:other'] }).verdict, 'TRUE');
  const swapped = edit(reject, (c) => { const p = A.tapePut(c.tape, LAX_POLICY), got = A.decide(LAX_POLICY, { request: reject.request, evidence: { sanctions: c.tape.items[c.tape.items[c.records[3].input_hash].evidence_refs[0]] } }), d = c.records[3].action_detail; d.policy_ref = `sha256:${p}`; d.decision_type = got.decision; d.output_digest = A.digestOf({ decision: got.decision, rule: got.rule }); c.records[3].outcome = A.DECISIONS[got.decision]; }, 3);
  assert.equal(re(swapped).verdict, 'TRUE', 'without a pin a consistent swap is invisible: said plainly');
  const p = re(swapped, { pinnedPolicies: [pin] }); assert.equal(p.verdict, 'NOT-TRUE'); assert.deepEqual(ids(p).slice(0, 1), ['R:unpinned']); assert.equal(p.decisions[0].status, 'mismatch');
  assert.equal(re(approve, { pinnedPolicies: [] }).verdict, 'NOT-TRUE', 'an empty list pins nothing in');
  assert.equal(re(approve, { pinnedPolicies: 'x' }).verdict, 'TRUE', 'only a list is a pin');
});

test('consequences: what ran must rest on a decision that re-derives to approve, and be what was approved', () => {
  const ok = re(approve); assert.equal(ok.verdict, 'TRUE');
  const forged = edit(reject, (c) => { const rs = c.records, dec = rs[3]; const pay = { ...JSON.parse(JSON.stringify(rs[1])), record_id: A.idStream('pay')(), action_detail: { tool_name: 'payment_transfer', parameters_hash: A.tapePut(c.tape, reject.request), authorization_record_id: dec.record_id }, record_phase: 'post_execution' }; rs.splice(4, 0, pay); }, 4);
  const f = re(forged); assert.equal(f.verdict, 'NOT-TRUE'); assert.deepEqual(ids(f), ['K:forged']); assert.match(f.findings[0].msg, /re-runs to reject under rule R1-sanctions/);
  assert.equal(f.decisions[0].status, 'rederived');
  const swapped = edit(approve, (c) => { c.records[pi(approve)].action_detail.parameters_hash = A.tapePut(c.tape, { ...approve.request, amount_minor: approve.request.amount_minor * 10 }); }, pi(approve)); assert.deepEqual(ids(re(swapped)), ['K:swap']);
  const none = edit(approve, (c) => { delete c.records[pi(approve)].action_detail.authorization_record_id; }, pi(approve)); assert.deepEqual(ids(re(none)), ['K:none']); assert.deepEqual(ids(re(none, { gatedTools: [] })), []); assert.deepEqual(ids(A.reprove(none.records, none.tape)), []);
  assert.deepEqual(ids(re(none, { gatedTools: 'payment_transfer' })), [], 'only a list of tools is a list');
  const ghost = edit(approve, (c) => { c.records[pi(approve)].action_detail.authorization_record_id = A.idStream('ghost')(); }, pi(approve)); assert.deepEqual(ids(re(ghost)), ['K:ref']);
  const self = edit(approve, (c) => { const r = c.records[pi(approve)]; r.action_detail.authorization_record_id = r.record_id; }, pi(approve)); assert.deepEqual(ids(re(self)), ['K:ref']);
  const notDecision = edit(approve, (c) => { c.records[pi(approve)].action_detail.authorization_record_id = c.records[1].record_id; }, pi(approve)); assert.deepEqual(ids(re(notDecision)), ['K:ref']);
  const later = edit(approve, (c) => { c.records[2].action_detail = { ...c.records[2].action_detail }; c.records[1].action_detail.authorization_record_id = c.records[3].record_id; }, 1); assert.deepEqual(ids(re(later)).filter((x) => x === 'K:ref'), ['K:ref'], 'an authorisation cannot come after the thing it authorises');
  const unproven = edit(approve, (c) => { delete c.records[3].action_detail.rederive; }, 3); const up = re(unproven); assert.deepEqual(ids(up), ['R:undeclared', 'K:unproven']); assert.equal(up.verdict, 'UNPROVEN');
  const mism = edit(approve, (c) => { c.records[3].action_detail.decision_type = 'reject'; }, 3); assert.deepEqual(ids(re(mism)), ['R:mismatch'], 'a mismatch is reported once, not again as unproven');
  const noSealed = edit(approve, (c) => { delete c.tape.items[c.records[3].input_hash]; }, 3); assert.deepEqual(ids(re(noSealed)), ['R:input', 'K:unproven']);
  const nonObjCall = [...approve.records.slice(0, 5), { action_type: 'tool_call', action_detail: 'x' }, null]; assert.doesNotThrow(() => A.reprove(nonObjCall, approve.tape, { gatedTools: GATED }));
});

test('§13 model decisions: reproducible needs a closed closure; a closed one is run again and its digest compared', () => {
  const closure = { model_weights_digest: `sha256:${'a'.repeat(64)}`, tokenizer_digest: `sha256:${'b'.repeat(64)}`, chat_template_digest: `sha256:${'c'.repeat(64)}`, engine_build_digest: `sha256:${'d'.repeat(64)}`,
    inference_config: { temperature: 0, top_k: 1, top_p: 1, seed: null, max_tokens: 64 }, environment: { engine: 'e', engine_version: '1', hardware: 'h', batch_size: 1, num_threads: 1 } };
  const run = (extra, runners) => {
    const base = buildRun('model', signer), c = copyRun(base), tape = c.tape, input = { prompt: 'p' }, out = { answer: 'yes' };
    const dec = c.records[3]; dec.input_hash = A.tapePut(tape, input); dec.model_id = 'local-model';
    dec.action_detail = { decision_type: 'approve', rederive: 'model', output_digest: A.digestOf(out), reproducibility_class: 'reproducible', ...closure, ...extra };
    dec.outcome = 'success'; reseal(c.records, 3, signer);
    return A.reprove(c.records, tape, { runners });
  };
  const same = { 'local-model': () => ({ answer: 'yes' }) };
  const good = run({}, same); assert.equal(good.decisions[0].status, 'rederived'); assert.match(good.decisions[0].why, /run again on the sealed input/);
  const diff = run({}, { 'local-model': () => ({ answer: 'no' }) }); assert.equal(diff.decisions[0].status, 'mismatch'); assert.deepEqual(ids(diff).slice(0, 1), ['R:mismatch']);
  const boom = run({}, { 'local-model': () => { throw new Error('gpu fell over'); } }); assert.equal(boom.decisions[0].status, 'mismatch'); assert.match(boom.decisions[0].why, /different output digest/);
  const seen = []; run({}, { 'local-model': (i, cfg) => { seen.push([i, cfg]); return { answer: 'yes' }; } }); assert.deepEqual(seen[0], [{ prompt: 'p' }, { inference_config: closure.inference_config, environment: closure.environment }]);
  const norun = run({}, {}); assert.equal(norun.decisions[0].status, 'unverifiable'); assert.deepEqual(ids(norun).slice(0, 1), ['R:norunner']);
  assert.equal(run({}, { 'other': () => ({}) }).decisions[0].status, 'unverifiable'); assert.equal(run({}, { 'local-model': 'x' }).decisions[0].status, 'unverifiable');
  for (const gap of ['model_weights_digest', 'tokenizer_digest', 'chat_template_digest', 'engine_build_digest', 'inference_config', 'environment']) {
    const c2 = (() => { const base = buildRun('model', signer), c = copyRun(base); c.records[3].action_detail = { decision_type: 'approve', rederive: 'model', reproducibility_class: 'reproducible', ...closure }; delete c.records[3].action_detail[gap]; reseal(c.records, 3, signer); return A.reprove(c.records, c.tape, { runners: same }); })();
    assert.equal(c2.decisions[0].status, 'mismatch', gap); assert.deepEqual(ids(c2).slice(0, 1), ['R:closure'], gap); assert.match(c2.decisions[0].why, new RegExp(`missing ${gap}`)); assert.equal(c2.verdict, 'NOT-TRUE');
  }
  const reconstructable = (() => { const c = copyRun(buildRun('model', signer)); c.records[3].action_detail = { decision_type: 'approve', rederive: 'model', reproducibility_class: 'reconstructable' }; reseal(c.records, 3, signer); return A.reprove(c.records, c.tape); })();
  assert.equal(reconstructable.decisions[0].status, 'unverifiable'); assert.deepEqual(ids(reconstructable).slice(0, 1), ['R:open']); assert.equal(reconstructable.verdict, 'UNPROVEN'); assert.match(reconstructable.decisions[0].why, /reconstructable, not reproducible/);
  const claimsOnly = (() => { const c = copyRun(buildRun('model', signer)); c.records[3].action_detail = { decision_type: 'approve', reproducibility_class: 'reproducible', policy_ref: 'x' }; reseal(c.records, 3, signer); return A.reprove(c.records, c.tape); })();
  assert.deepEqual(ids(claimsOnly).slice(0, 1), ['R:closure'], 'a record that says reproducible and nothing else is caught');
  const noInput = (() => { const c = copyRun(buildRun('model', signer)); c.records[3].action_detail = { decision_type: 'approve', rederive: 'model', ...closure }; c.records[3].model_id = 'local-model'; delete c.records[3].input_hash; reseal(c.records, 3, signer); return A.reprove(c.records, c.tape, { runners: same }); })();
  assert.deepEqual(ids(noInput).slice(0, 1), ['R:input']);
});

test('prove: one verdict, and the order in which things outrank each other', () => {
  const v = (run, extra) => pr(run, extra).verdict;
  assert.equal(v(approve), 'TRUE');
  const edited = copyRun(approve); edited.records[1].action_detail.tool_name = 'balance_query'; assert.equal(A.prove(edited.records, edited.tape, { keys, sigResults: sig(edited.records) }).verdict, 'TAMPERED');
  const badSig = copyRun(approve); badSig.records[2].signature = (badSig.records[2].signature[0] === 'A' ? 'B' : 'A') + badSig.records[2].signature.slice(1); assert.equal(A.prove(badSig.records, badSig.tape, { keys, sigResults: sig(badSig.records) }).verdict, 'TAMPERED');
  const head = A.recordHash(approve.records.at(-1)); assert.equal(v(approve, { anchor: { head: 'f'.repeat(64) } }), 'TAMPERED');
  assert.equal(pr(approve, { anchor: { head } }).verdict, 'TRUE');
  const badBatch = A.attachBatch(approve.records, '11111111-1111-4111-8111-111111111111'); badBatch[2].batch.merkle_root = 'f'.repeat(64);
  assert.equal(A.prove(badBatch, approve.tape, { keys, sigResults: sig(badBatch) }).verdict, 'TAMPERED');
  const badSession = copyRun(approve); badSession.records.at(-1).action_detail.session_hash = 'f'.repeat(64); assert.equal(A.prove(badSession.records, badSession.tape, { keys, sigResults: sig(badSession.records) }).verdict, 'TAMPERED');
  const wrongFormat = edit(approve, (c) => { delete c.records[2].principal; }, 2); assert.equal(v(wrongFormat), 'NONCONFORMANT');
  const lie = edit(approve, (c) => { const d = c.records[3]; d.action_detail.decision_type = 'reject'; d.action_detail.output_digest = A.digestOf({ decision: 'reject', rule: 'x' }); d.outcome = 'denied'; }, 3); assert.equal(v(lie), 'NOT-TRUE');
  const lieAndFormat = edit(lie, (c) => { delete c.records[2].principal; }, 2); assert.equal(v(lieAndFormat), 'NONCONFORMANT', 'a log that is not the format is not ruled on its truth');
  const indeterminate = edit(approve, (c) => { c.records[1].action_detail.big = 9007199254740993; }, 1); assert.equal(v(indeterminate), 'INDETERMINATE');
  const unproven = edit(approve, (c) => { delete c.records[3].action_detail.rederive; }, 3); assert.equal(v(unproven), 'UNPROVEN');
  const lieAndNum = edit(lie, (c) => { c.records[1].action_detail.big = 9007199254740993; }, 1); assert.equal(v(lieAndNum), 'NOT-TRUE', 'a decision that does not re-run outranks a number out of profile');
  assert.equal(v(approve, { pinnedPolicies: ['sha256:nope'] }), 'NOT-TRUE');
  const r = pr(approve); assert.equal(r.v, 'aat-prove/1'); assert.equal(r.draft, A.DRAFT); assert.equal(r.check.verdict, 'pass'); assert.equal(r.reprove.verdict, 'TRUE');
  assert.equal(A.prove(null, null).verdict, 'NONCONFORMANT'); assert.doesNotThrow(() => A.prove(undefined, undefined, 5));
  const noClose = approve.records.slice(0, -1); assert.equal(A.prove(noClose, approve.tape, { keys, sigResults: sig(noClose) }).verdict, 'TRUE', 'an open tail is reported as inconclusive completeness, not as a false log');
  assert.equal(A.prove(noClose, approve.tape, { keys, sigResults: sig(noClose) }).check.completeness.tail, 'inconclusive');
});

test('only a tool_response in the log counts as evidence: the same hash carried by another kind of record is not', () => {
  const c = edit(approve, ({ records }) => { records[2].action_type = 'tool_call'; }, 2), r = re(c);
  assert.equal(r.decisions[0].status, 'ungrounded'); assert.match(r.decisions[0].why, /not the response_hash of a tool_response earlier in the log/);
});
