// checkLog: one test per rule of the draft it enforces. Each takes an honest signed run, breaks exactly one thing, re-seals what an insider with the key
// would re-seal, and asks that the named finding (and the verdict) come back.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as A from '../src/aat.mjs';
import { buildRun, copyRun, reseal } from '../src/scenario.mjs';
import { demoSigner, runJobs } from '../lib/node-crypto.mjs';

const signer = demoSigner('check'), keys = { [signer.kid]: signer.jwk };
const sig = (recs) => runJobs(A.signatureJobs(recs, keys));
const O = (recs, extra = {}) => ({ keys, sigResults: sig(recs), ...extra });
const chk = (recs, extra) => A.checkLog(recs, O(recs, extra));
const ids = (res, sev) => res.findings.filter((f) => !sev || f.sev === sev).map((f) => f.id);
const seeds = (want) => { for (let i = 0; i < 400; i++) { const r = buildRun(`c${i}`, signer); if (r.decision === want) return r; } throw new Error('no seed'); };
const approve = seeds('approve'), reject = seeds('reject');
const edit = (run, fn, from = 0, sign = signer) => { const c = copyRun(run); fn(c.records, c); reseal(c.records, from, sign); return c.records; };
const withF = (run, i, f, v, from = i) => edit(run, (rs) => { if (v === undefined) delete rs[i][f]; else rs[i][f] = v; }, from);
// raw: the value is put in and nothing is made good again, so a field can be deleted or made unserialisable
const raw = (run, i, f, v) => { const c = copyRun(run).records; if (v === undefined) delete c[i][f]; else c[i][f] = v; return c; };
const only = (res, id) => res.findings.filter((f) => f.id === id);

// a small unsigned log at any trust level, for the rules that are about levels and about shapes
const mini = (trust = 'L1', extra = {}, more = (r) => r) => {
  const r = A.recorder({ agent_id: 'urn:agent:m', agent_version: '1.0.0', principal: { principal_type: 'service', principal_id: 'urn:svc:m', authority_ref: null }, session_id: A.idStream('ms')(),
    trust_level: trust, now: A.clock(Date.UTC(2026, 0, 1), 1000), id: A.idStream('mi'), ...extra });
  r.start(); more(r); r.close(); return r.records;
};
const hash = 'a'.repeat(64);

test('an honest signed run is conformant, closed and protected, with nothing to say', () => {
  const res = chk(approve.records);
  assert.deepEqual(res.findings, []);
  assert.equal(res.verdict, 'pass'); assert.equal(res.v, 'aat-check/1'); assert.equal(res.draft, 'draft-sharif-agent-audit-trail-12');
  assert.equal(res.records, approve.records.length); assert.deepEqual(res.completeness, { tail: 'closed', closeProtected: true });
  assert.equal(res.head, A.recordHash(approve.records.at(-1)));
});

test('what cannot be read is a finding, never a throw', () => {
  for (const bad of [null, undefined, 5, 'x', {}, []]) { const r = A.checkLog(bad); assert.equal(r.verdict, 'fail'); assert.deepEqual(ids(r), ['L0']); assert.equal(r.records, 0); assert.equal(r.head, null); assert.deepEqual(r.completeness, { tail: null, closeProtected: null }); }
  const one = A.checkLog([5]); assert.deepEqual(ids(one, 'fail').slice(0, 1), ['S1']); assert.equal(one.head, null);
  for (const odd of [null, 7, 'x', [], undefined]) assert.equal(A.checkLog(approve.records, odd).verdict, A.checkLog(approve.records, {}).verdict);
  const hostile = [[null, null], [{}, []], [[1, 2], 'x'], [{ record_id: 1n }], [{ a: () => 1 }], [Object.create(null)], [{ toJSON() { throw new Error('x'); } }]];
  for (const h of hostile) assert.doesNotThrow(() => A.checkLog(h));
  const circ = { action_detail: {} }; circ.action_detail.me = circ; assert.doesNotThrow(() => A.checkLog([circ, circ]));
  assert.equal(A.checkLog([approve.records[0], null]).verdict, 'fail');
  const sneaky = { ...approve.records[0], action_detail: new Proxy({}, { get() { throw new Error('boom'); }, ownKeys() { throw new Error('boom'); } }) };
  const r = A.checkLog([sneaky, approve.records[1]]); assert.equal(r.verdict, 'fail');
  const trapped = { get record_id() { throw new Error('getter'); } };
  const g = A.checkLog([trapped]); assert.equal(g.verdict, 'fail'); assert.ok(ids(g).includes('L9'));
  assert.equal(g.completeness.tail, 'inconclusive'); assert.equal(g.completeness.closeProtected, false); assert.equal(g.records, 1);
});

test('§3.1 every mandatory field is required and typed', () => {
  const m = ['record_id', 'timestamp', 'agent_id', 'principal', 'agent_version', 'session_id', 'action_type', 'action_detail', 'outcome', 'trust_level', 'parent_record_id', 'prev_hash', 'record_phase'];
  for (const k of m) { const res = chk(raw(approve, 2, k, undefined)); assert.ok(ids(res, 'fail').includes(`M:${k}`), k); assert.equal(res.verdict, 'fail'); }
  const bad = { record_id: 'nope', timestamp: '2026-12-01', agent_id: 'no uri', principal: [], agent_version: '1.0', session_id: 'not-a-uuid', action_type: 'tool_called', action_detail: [],
    outcome: 'ok', trust_level: 'L5', parent_record_id: 7, prev_hash: 'a'.repeat(63), record_phase: 'during' };
  for (const [k, v] of Object.entries(bad)) assert.ok(ids(chk(raw(approve, 2, k, v)), 'fail').includes(`T:${k}`), k);
  for (const [k, v] of [['record_id', 'A1000000-0000-4000-8000-000000000002'], ['agent_version', '1.0.0-rc.1+build.5'], ['agent_id', 'https://agent.example/a'], ['timestamp', '2026-12-01T09:00:00.5+01:00']]) assert.equal(ids(chk(raw(approve, 2, k, v)), 'fail').includes(`T:${k}`), false, `${k} ${v}`);
  assert.ok(ids(chk(raw(approve, 2, 'prev_hash', 'A'.repeat(64))), 'fail').includes('T:prev_hash'), 'hex is lowercase');
  for (const v of ['a1000000-0000-5000-8000-000000000002', 'a1000000-0000-4000-c000-000000000002']) assert.ok(ids(chk(raw(approve, 2, 'record_id', v)), 'fail').includes('T:record_id'), 'version 4, variant 10xx');
  for (const v of ['01.0.0', '1.0.0-', '1.0.0+', 'v1.0.0', '1.0.0.0']) assert.ok(ids(chk(raw(approve, 2, 'agent_version', v)), 'fail').includes('T:agent_version'), v);
  for (const v of ['mailto', 'x:', ':y', '1a:b', 'a b:c', 'a:b c']) assert.ok(ids(chk(raw(approve, 2, 'agent_id', v)), 'fail').includes('T:agent_id'), v);
});

test('§3.2 optional fields are typed when they are there', () => {
  const badValues = { risk_score: 1.5, input_hash: 'xyz', output_hash: 'A'.repeat(64), latency_ms: -1, content_fingerprint: 'a', cost_estimate: { amount: '5', currency: 'GBP' }, jurisdiction: 'gb', signature: '', sig_alg: 'RS256',
    signer_kid: '', signature_classical: '', signer_kid_classical: '', nonce: 'abc', sequence_number: -1, recording_component: 'not a uri', deny_reasons: [1], trust_assignment: 5, batch: [], platform_attestation: 'x',
    external_timestamp: { tsa_url: 'u' }, prior_generation_tail: [], human_override: 'x', model_id: '', sanctions_check: 'x' };
  for (const [k, v] of Object.entries(badValues)) assert.ok(ids(chk(raw(approve, 2, k, v)), 'fail').includes(`T:${k}`), k);
  const good = { risk_score: 0, input_hash: hash, output_hash: hash, latency_ms: 0, content_fingerprint: hash, cost_estimate: { amount: 5.5, currency: 'GBP' }, jurisdiction: 'GB', nonce: 'a'.repeat(32), sequence_number: 0, deny_reasons: ['A'],
    trust_assignment: {}, external_timestamp: { tsa_url: 'u', token: 't', anchored_at: 'a' }, human_override: {}, model_id: 'm', sanctions_check: {}, platform_attestation: {}, prior_generation_tail: {}, batch: {} };
  for (const [k, v] of Object.entries(good)) assert.equal(ids(chk(withF(approve, 2, k, v)), 'fail').includes(`T:${k}`), false, k);
  assert.ok(ids(chk(withF(approve, 2, 'risk_score', 1.0000001)), 'fail').includes('T:risk_score')); assert.equal(ids(chk(withF(approve, 2, 'risk_score', 1)), 'fail').includes('T:risk_score'), false);
  assert.ok(ids(chk(withF(approve, 2, 'risk_score', -0.1)), 'fail').includes('T:risk_score'));
  assert.ok(ids(chk(withF(approve, 2, 'nonce', 'a'.repeat(31))), 'fail').includes('T:nonce'));
});

test('§3.1 principal: its type, its id, and the authority behind it, which from L2 may not be null', () => {
  const p = approve.records[2].principal;
  const withP = (v) => chk(withF(approve, 2, 'principal', v));
  assert.ok(ids(withP({ ...p, principal_type: 'robot' }), 'fail').includes('P:type'));
  for (const t of ['human', 'organization', 'service', 'agent']) assert.equal(ids(withP({ ...p, principal_type: t }), 'fail').includes('P:type'), false, t);
  assert.ok(ids(withP({ ...p, principal_id: 'nobody' }), 'fail').includes('P:id'));
  const { authority_ref: _ignored, ...noRef } = p;
  assert.ok(ids(withP(noRef), 'fail').includes('P:ref')); assert.ok(ids(withP({ ...p, authority_ref: 5 }), 'fail').includes('P:ref'));
  assert.ok(ids(withP({ ...p, authority_ref: null }), 'fail').includes('P:authority'), 'null authority at L2 is non-conforming');
  assert.ok(ids(withP({ ...p, authority_ref: '' }), 'fail').includes('P:authority'));
  assert.equal(ids(withP(p), 'fail').length, 0);
  const l1 = mini('L1'); assert.deepEqual(ids(A.checkLog(l1), 'fail'), [], 'null authority is fine at L1');
  const l2 = mini('L2'); assert.ok(ids(A.checkLog(l2), 'fail').includes('P:authority'));
  const l0 = mini('L0'); assert.deepEqual(ids(A.checkLog(l0), 'fail'), []);
});

test('§7 each action type needs its own detail', () => {
  const tc = { tool_name: 'x', parameters_hash: hash }, tr = { tool_name: 'x', response_hash: hash, parent_call_id: A.idStream('pc')() };
  const types = { tool_call: tc, tool_response: tr, decision: { decision_type: 'approve' }, delegation: { delegate_agent_id: 'urn:agent:d', delegate_trust_level: 'L1', task_description_hash: hash },
    escalation: { escalation_reason: 'r', escalation_target: 't' }, error: { error_code: 'E', error_message: 'm', error_category: 'external', recoverable: false } };
  for (const [type, d] of Object.entries(types)) {
    const log = (detail) => mini('L1', {}, (r) => r.append(type, detail));
    assert.deepEqual(ids(A.checkLog(log(d)), 'fail'), [], type);
    for (const k of Object.keys(d)) { const { [k]: _gone, ...rest } = d; assert.ok(ids(A.checkLog(log(rest)), 'fail').includes(`D:${k}`), `${type} without ${k}`); }
  }
  const log = (type, detail) => A.checkLog(mini('L1', {}, (r) => r.append(type, detail)));
  assert.ok(ids(log('tool_call', { ...tc, tool_name: '' }), 'fail').includes('DT:tool_name'));
  assert.deepEqual(ids(log('tool_call', { ...tc, parameters_hash: 'xyz' })).filter((i) => i === 'DT:parameters_hash'), ['DT:parameters_hash']);
  assert.equal(log('tool_call', { ...tc, parameters_hash: 'xyz' }).findings.find((f) => f.id === 'DT:parameters_hash').sev, 'warn', 'a hash in an odd form is a warning, the draft being silent on its encoding');
  assert.equal(log('tool_response', { ...tr, parent_call_id: 'x' }).findings.find((f) => f.id === 'DT:parent_call_id').sev, 'fail');
  assert.ok(ids(log('delegation', { ...types.delegation, delegate_trust_level: 'L9' }), 'fail').includes('DT:delegate_trust_level'));
  assert.ok(ids(log('delegation', { ...types.delegation, delegate_agent_id: 'x' }), 'fail').includes('DT:delegate_agent_id'));
  assert.ok(ids(log('error', { ...types.error, error_category: 'weird' }), 'fail').includes('DT:error_category'));
  assert.ok(ids(log('error', { ...types.error, recoverable: 'no' }), 'fail').includes('DT:recoverable'));
  assert.ok(ids(log('error', { ...types.error, error_message: 5 }), 'fail').includes('DT:error_message'));
  assert.ok(ids(log('escalation', { ...types.escalation, urgency: 'asap' }), 'fail').includes('DT:urgency'));
  assert.equal(ids(log('escalation', { ...types.escalation, urgency: 'critical' }), 'fail').includes('DT:urgency'), false);
  assert.ok(ids(log('lifecycle', { event: 'nap' }), 'fail').includes('DT:event'));
  assert.ok(ids(log('lifecycle', {}), 'fail').includes('D:event'));
  assert.deepEqual(ids(log('lifecycle', { event: 'heartbeat' }), 'fail'), []);
  assert.deepEqual(ids(log('decision', { decision_type: 'approve', policy_ref: 'anything', future_field: [1] }), 'fail'), [], 'unknown fields are kept, not refused');
  assert.ok(ids(log('weird', {}), 'fail').includes('T:action_type'));
});

test('§4.2 a refusal or an escalation must be recorded before the action; a late one proves nothing', () => {
  const dec = (outcome, phase) => A.checkLog(mini('L1', {}, (r) => r.append('decision', { decision_type: 'x' }, outcome, phase)));
  for (const outcome of ['denied', 'escalated']) { assert.ok(ids(dec(outcome, 'post_execution'), 'fail').includes('H:phase'), outcome); assert.ok(ids(dec(outcome, 'concurrent'), 'fail').includes('H:phase')); assert.equal(ids(dec(outcome, 'pre_execution'), 'fail').includes('H:phase'), false); }
  for (const outcome of ['success', 'failure', 'timeout']) assert.equal(ids(dec(outcome, 'post_execution'), 'fail').includes('H:phase'), false, outcome);
  const del = (outcome, phase) => A.checkLog(mini('L1', {}, (r) => r.append('delegation', { delegate_agent_id: 'urn:a:b', delegate_trust_level: 'L1', task_description_hash: hash }, outcome, phase)));
  assert.ok(ids(del('denied', 'post_execution'), 'fail').includes('H:phase')); assert.equal(ids(del('denied', 'pre_execution'), 'fail').includes('H:phase'), false);
  assert.equal(ids(del('escalated', 'post_execution'), 'fail').includes('H:phase'), false, 'only a denied delegation is bound');
  assert.equal(ids(A.checkLog(mini('L1', {}, (r) => r.append('tool_call', { tool_name: 'x', parameters_hash: hash }, 'denied', 'post_execution'))), 'fail').includes('H:phase'), false);
  assert.ok(ids(chk(edit(reject, (rs) => { rs[3].record_phase = 'post_execution'; }, 3)), 'fail').includes('H:phase'));
});

test('§5 recording independence: from L2 the recorder is named and signs; a consequential action is not quietly put below L2', () => {
  const l2 = (extra) => A.checkLog(mini('L2', { ...extra }));
  assert.ok(ids(l2({}), 'fail').includes('I:component')); assert.ok(ids(l2({}), 'fail').includes('I:signed'));
  assert.equal(ids(l2({ recording_component: 'urn:gw:x' }), 'fail').includes('I:component'), false);
  assert.ok(ids(l2({}), 'warn').includes('I:nonce')); assert.equal(ids(l2({ nonce: A.idStream('n') }), 'warn').includes('I:nonce'), false);
  assert.equal(ids(A.checkLog(mini('L1')), 'fail').includes('I:component'), false);
  assert.equal(ids(A.checkLog(mini('L1')), 'warn').includes('I:nonce'), false);
  const unsigned = A.checkLog(mini('L1', { recording_component: 'urn:gw:x' })), same = A.checkLog(mini('L1', { recording_component: 'urn:agent:m' }));
  assert.ok(ids(unsigned, 'warn').includes('I:unsigned')); assert.equal(ids(same, 'warn').includes('I:unsigned'), false);
  assert.equal(ids(A.checkLog(mini('L2', { recording_component: 'urn:gw:x' })), 'warn').includes('I:unsigned'), false);
  const pay = (trust, ta) => A.checkLog(mini(trust, {}, (r) => r.append('tool_call', { tool_name: 'payment_transfer', parameters_hash: hash }, 'success', 'post_execution', ta ? { trust_assignment: ta } : {})), { consequential: ['payment_transfer'] });
  assert.ok(ids(pay('L1'), 'fail').includes('I:failsafe')); assert.ok(ids(pay('L0'), 'fail').includes('I:failsafe'));
  assert.equal(ids(pay('L2'), 'fail').includes('I:failsafe'), false);
  const ok = { downgraded: true, classifier_id: 'c', policy_version: '1' };
  assert.equal(ids(pay('L1', ok), 'fail').includes('I:failsafe'), false);
  for (const bad of [{ ...ok, downgraded: false }, { ...ok, downgraded: 'yes' }, { ...ok, classifier_id: '' }, { downgraded: true, classifier_id: 'c' }, 'x']) assert.ok(ids(pay('L1', bad), 'fail').includes('I:failsafe'), JSON.stringify(bad));
  const quiet = A.checkLog(mini('L1', {}, (r) => r.append('tool_call', { tool_name: 'payment_transfer', parameters_hash: hash })));
  assert.equal(ids(quiet, 'fail').includes('I:failsafe'), false, 'no list of consequential tools given, no ruling');
  const other = A.checkLog(mini('L1', {}, (r) => r.append('tool_call', { tool_name: 'balance_query', parameters_hash: hash })), { consequential: ['payment_transfer'] });
  assert.equal(ids(other, 'fail').includes('I:failsafe'), false);
});

test('§3.3 size limits: over 64 KB is a warning, over 256 KB is a refusal, at exactly the limit neither', () => {
  const sized = (target) => {
    const probe = mini('L1', {}, (r) => r.append('decision', { decision_type: 'x', pad: '' }));
    const len = A.jcsBytes(A.detach(probe[1])).length;
    return A.checkLog(mini('L1', {}, (r) => r.append('decision', { decision_type: 'x', pad: 'a'.repeat(target - len) })));
  };
  assert.deepEqual(ids(sized(65536)).filter((i) => i === 'Z:size'), []);
  assert.deepEqual(only(sized(65537), 'Z:size').map((f) => f.sev), ['warn']);
  assert.deepEqual(only(sized(262144), 'Z:size').map((f) => f.sev), ['warn']);
  assert.deepEqual(only(sized(262145), 'Z:size').map((f) => f.sev), ['fail']);
});

test('§6.1 numbers outside the profile: a real number, an unsafe integer or a negative zero each make the verdict indeterminate (§6.1: no silent coercion), an unserialisable value fails', () => {
  const log = (v) => A.checkLog(mini('L1', {}, (r) => r.append('decision', { decision_type: 'x', v })));
  const res = log(0.5); assert.deepEqual(only(res, 'N:non-integer').map((f) => f.sev), ['indeterminate']); assert.equal(res.verdict, 'indeterminate');
  assert.match(only(res, 'N:non-integer')[0].msg, /\$\.action_detail\.v/);
  const big = log(9007199254740993); assert.equal(big.verdict, 'indeterminate'); assert.deepEqual(only(big, 'N:unsafe-integer').map((f) => f.sev), ['indeterminate']);
  assert.equal(log(-0).verdict, 'indeterminate'); assert.equal(log(9007199254740991).verdict, 'pass');
  const withBig = mini('L1', {}, (r) => r.append('decision', { decision_type: 'x', v: 1 })); withBig[1].action_detail.v = 10n;
  const bad = A.checkLog(withBig); assert.equal(bad.verdict, 'fail'); assert.deepEqual(only(bad, 'J:jcs').length, 1);
  assert.equal(only(bad, 'C:chain').length, 0, 'a record that cannot be read does not also raise a chain error for its successor');
  const mixed = A.checkLog(mini('L1', {}, (r) => { r.append('decision', { decision_type: 'x', v: 9007199254740993 }); r.append('decision', { decision_type: 'x', v: 'ok' }); }));
  assert.equal(mixed.verdict, 'indeterminate'); const both = A.checkLog(mini('L1', {}, (r) => { r.append('decision', { decision_type: 'x', v: 9007199254740993 }); r.append('decision', { decision_type: 'x', v: 'ok' }, 'success', 'post_execution', { session_id: 'nope' }); }));
  assert.equal(both.verdict, 'fail', 'a failure outranks an indeterminate');
});

test('§6.3 the chain: an edit, a deletion, an insertion, a reorder, a wrong parent', () => {
  const rs = approve.records, n = rs.length;
  const edited = copyRun(approve).records; edited[2].action_detail.tool_name = 'balance_query';
  const e = chk(edited); assert.equal(e.verdict, 'fail'); assert.deepEqual(only(e, 'C:chain').map((f) => f.at), [3]); assert.match(only(e, 'C:chain')[0].msg, /CRITICAL INTEGRITY ERROR.*record 3/);
  const deleted = copyRun(approve).records; deleted.splice(3, 1);
  assert.deepEqual(only(chk(deleted), 'C:chain').map((f) => f.at), [3]);
  const swapped = copyRun(approve).records; [swapped[2], swapped[3]] = [swapped[3], swapped[2]]; assert.ok(only(chk(swapped), 'C:chain').length >= 1);
  const wrongParent = edit(approve, (r) => { r[3].parent_record_id = r[1].record_id; }, 4);
  assert.deepEqual(only(chk(wrongParent), 'C:parent').map((f) => f.at), [3]);
  assert.equal(only(chk(wrongParent), 'C:chain').length, 0, 'the hash chain itself holds; the parent link does not');
  assert.equal(n > 4, true);
});

test('§8.1 the first record starts the session; a second start inside it is refused; one session id throughout', () => {
  const g = (f, v) => chk(withF(approve, 0, f, v, 0));
  assert.ok(ids(g('prev_hash', hash), 'fail').includes('C:genesis')); assert.ok(ids(g('parent_record_id', approve.records[1].record_id), 'fail').includes('C:genesis'));
  assert.ok(ids(g('action_type', 'decision'), 'fail').includes('C:start'));
  assert.ok(ids(g('record_phase', 'post_execution'), 'fail').includes('C:start'));
  assert.ok(ids(chk(edit(approve, (r) => { r[0].action_detail.event = 'pause'; }, 0)), 'fail').includes('C:start'));
  assert.ok(ids(chk(edit(approve, (r) => { r[3].action_detail = { event: 'session_start' }; r[3].action_type = 'lifecycle'; }, 3)), 'fail').includes('C:start2'));
  assert.ok(ids(chk(withF(approve, 3, 'session_id', A.idStream('other')())), 'fail').includes('C:session'));
  assert.equal(ids(chk(approve.records), 'fail').includes('C:session'), false);
});

test('§3.1 §6.3 repeated record ids and repeated nonces; timestamps may stay level but never go back', () => {
  assert.ok(ids(chk(edit(approve, (r) => { r[3].record_id = r[2].record_id; }, 3)), 'fail').includes('U:id'));
  assert.ok(ids(chk(edit(approve, (r) => { r[3].nonce = r[2].nonce; }, 3)), 'fail').includes('U:nonce'));
  assert.equal(ids(chk(edit(approve, (r) => { r[3].nonce = 'b'.repeat(32); }, 3)), 'fail').includes('U:nonce'), false);
  const level = edit(approve, (r) => { r[3].timestamp = r[2].timestamp; }, 3); assert.equal(ids(chk(level), 'fail').includes('C:time'), false);
  const back = edit(approve, (r) => { r[3].timestamp = '2026-11-01T00:00:00.000Z'; }, 3); assert.deepEqual(only(chk(back), 'C:time').map((f) => f.at), [3]);
  const bad = edit(approve, (r) => { r[3].timestamp = 'garbage'; }, 3); const rb = chk(bad); assert.ok(ids(rb, 'fail').includes('T:timestamp')); assert.equal(only(rb, 'C:time').length, 0);
  const zone = edit(approve, (r) => { r[3].timestamp = '2026-12-01T20:00:00+14:00'; }, 3); assert.ok(only(chk(zone), 'C:time').length >= 1, 'compared as instants, not as text');
});

test('§6.3 step 9 sequence numbers must run 0,1,2 with no gap, on every record or none', () => {
  const seq = (run) => edit(run, (r) => r.forEach((x, i) => { x.sequence_number = i; }), 0);
  const good = seq(approve); assert.equal(ids(chk(good), 'fail').includes('Q:sequence'), false);
  const gap = edit(approve, (r) => r.forEach((x, i) => { x.sequence_number = i < 3 ? i : i + 1; }), 0); const g = only(chk(gap), 'Q:sequence');
  assert.deepEqual(g.map((f) => f.at), [3, 4, 5, 6].filter((i) => i < approve.records.length)); assert.match(g[0].msg, /is 4, expected 3/);
  const some = edit(approve, (r) => { r[0].sequence_number = 0; r[1].sequence_number = 1; }, 0); const s = only(chk(some), 'Q:sequence'); assert.equal(s.length, approve.records.length - 2); assert.match(s[0].msg, /on some records but not this one/);
  assert.equal(only(chk(edit(approve, (r) => r.forEach((x, i) => { x.sequence_number = i + 1; }), 0)), 'Q:sequence').length, approve.records.length, 'it starts at 0');
});

test('§6.3 step 3 signatures: a bad one fails, one nobody checked is said so, a key that is not the named one is refused', () => {
  const rs = approve.records, n = rs.length;
  assert.equal(chk(rs).findings.length, 0);
  const none = A.checkLog(rs, { keys }); assert.deepEqual(ids(none), Array(n).fill('G:unchecked')); assert.ok(none.findings.every((f) => f.sev === 'info')); assert.equal(none.verdict, 'pass');
  const flipped = copyRun(approve).records; flipped[2].signature = (flipped[2].signature[0] === 'A' ? 'B' : 'A') + flipped[2].signature.slice(1);
  const f = A.checkLog(flipped, O(flipped)); assert.deepEqual(only(f, 'G:bad').map((x) => x.at), [2]); assert.equal(f.verdict, 'fail');
  assert.deepEqual(only(A.checkLog(rs, { keys, sigResults: sig(rs).map((r, i) => (i === 1 ? { ...r, ok: 'yes' } : r)) }), 'G:bad').map((x) => x.at), [1], 'only a true result passes');
  assert.deepEqual(only(A.checkLog(rs, { keys, sigResults: [{ at: 0, ok: true }, null, { at: 2, ok: false }] }), 'G:bad').map((x) => x.at), [2]);
  assert.equal(A.checkLog(rs, { keys, sigResults: 'nope' }).findings.filter((x) => x.id === 'G:unchecked').length, n);
  const other = demoSigner('someone else');
  assert.deepEqual(only(A.checkLog(rs, { keys: { [signer.kid]: other.jwk }, sigResults: sig(rs) }), 'G:kid').map((x) => x.at), rs.map((_, i) => i), 'a key that does not hash to the signer_kid');
  assert.ok(ids(chk(raw(approve, 2, 'sig_alg', 'RS256')), 'fail').includes('G:alg'));
  assert.ok(ids(chk(raw(approve, 2, 'signature', '***')), 'fail').includes('G:b64'));
  assert.ok(ids(chk(raw(approve, 2, 'signer_kid', undefined)), 'fail').includes('G:kid'));
  assert.equal(ids(chk(edit(approve, (r) => { delete r[2].signature; }, 3, null)), 'fail').includes('I:signed'), true);
});

test('§6.3 step 9 heartbeat cadence and the §6.4 anchored head', () => {
  const mk = (interval, step) => { const r = A.recorder({ agent_id: 'urn:agent:m', agent_version: '1.0.0', principal: { principal_type: 'service', principal_id: 'urn:svc:m', authority_ref: null }, session_id: A.idStream('hb')(), now: A.clock(Date.UTC(2026, 0, 1), step), id: A.idStream('hbi') }); r.start({ heartbeat_interval_s: interval }); r.append('lifecycle', { event: 'heartbeat' }); r.close(); return r.records; };
  assert.deepEqual(only(A.checkLog(mk(1, 3000)), 'A:heartbeat').map((f) => [f.at, f.sev]), [[1, 'warn'], [2, 'warn']], 'a 3 s gap against a 1 s cadence is evidence, not a breach');
  assert.equal(only(A.checkLog(mk(2, 3000)), 'A:heartbeat').length, 0, 'within twice the cadence');
  assert.equal(only(A.checkLog(mk(1, 2000)), 'A:heartbeat').length, 0, 'exactly twice is not over it');
  assert.equal(only(A.checkLog(mk(1, 2001)), 'A:heartbeat').length, 2, 'a millisecond over is');
  for (const off of [0, -5, 1.5, '1', null]) assert.equal(only(A.checkLog(mk(off, 9000)), 'A:heartbeat').length, 0, `cadence ${off} is not a cadence`);
  const rs = approve.records, head = A.recordHash(rs.at(-1));
  assert.equal(ids(chk(rs, { anchor: { head } }), 'fail').length, 0);
  assert.ok(ids(chk(rs, { anchor: { head: hash } }), 'fail').includes('A:anchor'));
  assert.ok(ids(chk(rs, { anchor: { head, index: 0 } }), 'fail').includes('A:anchor-at')); assert.equal(ids(chk(rs, { anchor: { head, index: rs.length - 1 } }), 'fail').length, 0);
  const mid = A.recordHash(rs[3]); assert.equal(ids(chk(rs, { anchor: { head: mid, index: 3 } }), 'fail').length, 0, 'a log longer than the anchored head is the head, extended');
  const cut = rs.slice(0, -2); assert.ok(ids(A.checkLog(cut, O(cut, { anchor: { head } })), 'fail').includes('A:anchor'), 'a truncated log is not the anchored one');
  for (const bad of [null, 5, { head: 'zz' }, { head: 7 }, {}]) assert.equal(ids(chk(rs, { anchor: bad }), 'fail').length, 0);
  const u = mini('L1', {}, (r) => r.append('lifecycle', { event: 'heartbeat' })); assert.equal(A.checkLog(u).completeness.closeProtected, false); assert.equal(A.checkLog(u, { anchor: { head: A.recordHash(u.at(-1)) } }).completeness.closeProtected, true);
  assert.equal(A.checkLog(u, { anchor: { head: A.recordHash(u[1]) } }).completeness.closeProtected, false);
});

test('§6.4 Merkle batches: shape, proof, root, order', () => {
  const E = '11111111-1111-4111-8111-111111111111', E2 = '22222222-2222-4222-8222-222222222222';
  const sealed = (rs) => A.checkLog(rs, O(rs));
  const rs = A.attachBatch(approve.records, E);
  assert.equal(sealed(rs).verdict, 'pass'); assert.deepEqual(sealed(rs).findings, []);
  assert.equal(A.checkLog(rs, O(rs)).head, A.recordHash(rs.at(-1)));
  const set = (i, fn) => { const c = JSON.parse(JSON.stringify(rs)); fn(c[i].batch); return c; };
  for (const [name, fn] of [['epoch', (b) => { b.epoch_id = 'x'; }], ['root', (b) => { b.merkle_root = 'x'; }], ['leaf', (b) => { b.leaf_index = -1; }], ['leaf type', (b) => { b.leaf_index = 1.5; }], ['proof type', (b) => { b.inclusion_proof = 'x'; }],
    ['proof entry', (b) => { b.inclusion_proof = [{ hash: 'x', side: 'left' }]; }], ['proof side', (b) => { b.inclusion_proof = [{ hash: hash, side: 'up' }]; }], ['proof null', (b) => { b.inclusion_proof = [null]; }]]) assert.ok(ids(sealed(set(2, fn)), 'fail').includes('B:shape'), name);
  assert.ok(ids(sealed(set(2, (b) => { b.inclusion_proof = [{ hash, side: 'left' }]; })), 'fail').includes('B:proof'));
  const noProof = set(2, (b) => { delete b.inclusion_proof; }); assert.equal(sealed(noProof).verdict, 'pass');
  assert.ok(ids(sealed(set(2, (b) => { b.merkle_root = hash; })), 'fail').includes('B:root'), 'records of one epoch must agree');
  const allWrong = rs.map((r) => ({ ...r, batch: { ...r.batch, merkle_root: hash, inclusion_proof: undefined } })).map((r) => { const { inclusion_proof: _p, ...b } = r.batch; return { ...r, batch: b }; });
  assert.deepEqual(only(sealed(allWrong), 'B:unproven').map((f) => f.sev), ['indeterminate'], 'a consistent but wrong root, with no proofs: not shown right, not shown wrong (the epoch may run past this log)');
  const swapped = JSON.parse(JSON.stringify(rs)); [swapped[1].batch.leaf_index, swapped[2].batch.leaf_index] = [2, 1];
  const sw = sealed(swapped); assert.ok(only(sw, 'B:partial').length === 1 && ids(sw, 'fail').length === 0, 'swapped indexes with proofs that still lead to the root: the log cannot tell a swap from an epoch that runs on (marked open on the page)');
  const swNo = JSON.parse(JSON.stringify(swapped)).map((r) => { delete r.batch.inclusion_proof; return r; }); assert.ok(only(sealed(swNo), 'B:unproven').length === 1, 'and with no proofs it is indeterminate');
  const whole = JSON.parse(JSON.stringify(rs)); [whole[1].batch.inclusion_proof, whole[2].batch.inclusion_proof] = [whole[2].batch.inclusion_proof, whole[1].batch.inclusion_proof]; assert.ok(ids(sealed(whole), 'fail').includes('B:proof'), 'a proof that is not this leaf\'s fails');
  const part = JSON.parse(JSON.stringify(rs)); for (let i = 0; i < part.length; i++) if (i !== 1 && i !== 3) delete part[i].batch;
  const pr = sealed(part); assert.deepEqual(only(pr, 'B:partial').map((f) => f.sev), ['info']); assert.equal(pr.verdict, 'pass');
  const two = JSON.parse(JSON.stringify(rs)); for (let i = 0; i < two.length; i++) if (i % 2) { two[i].batch.epoch_id = E2; }
  assert.ok(only(sealed(two), 'B:partial').length >= 1, 'two epochs, each partly present');
  const sub = A.attachBatch(approve.records.slice(0, 3), E), rest = A.attachBatch(approve.records.slice(3), E2), mix = [...sub, ...rest];
  assert.equal(only(sealed(mix), 'B:unproven').length + only(sealed(mix), 'B:path').length + only(sealed(mix), 'B:proof').length, 0, 'two whole epochs, each its own tree');
  assert.equal(only(A.checkLog([...rs.slice(0, 1), { ...rs[1], batch: undefined }]), 'B:shape').length, 0);
  const noBatch = A.checkLog(approve.records, O(approve.records)); assert.equal(only(noBatch, 'B:partial').length, 0);
});

test('§8.3 the close: it must be last, post-execution, carry the session hash and the right count, and say whether it is protected', () => {
  const rs = approve.records, n = rs.length;
  const noClose = rs.slice(0, -1), nc = A.checkLog(noClose, O(noClose));
  assert.equal(nc.verdict, 'pass'); assert.deepEqual(nc.completeness, { tail: 'inconclusive', closeProtected: false }); assert.deepEqual(only(nc, 'E:tail').map((f) => f.sev), ['info']);
  assert.ok(ids(chk(edit(approve, (r) => { r.splice(2, 0, JSON.parse(JSON.stringify(r[n - 1]))); r[2].record_id = A.idStream('dup')(); }, 2)), 'fail').includes('E:inner'));
  const close = (fn) => { const c = copyRun(approve).records; fn(c[n - 1]); return chk(c); };
  assert.ok(ids(close((c) => { c.record_phase = 'pre_execution'; }), 'fail').includes('E:phase'));
  assert.ok(ids(close((c) => { delete c.action_detail.session_hash; }), 'fail').includes('E:hash'));
  const wrong = chk(edit(approve, (r) => { r[n - 1].action_detail.session_hash = hash; }, n - 1, signer)); assert.equal(only(wrong, 'E:session-hash').length, 0, 'reseal fixes the hash; the next line breaks it on purpose');
  const broken = copyRun(approve).records; broken[n - 1].action_detail.session_hash = hash; reseal(broken, n - 1, signer); broken[n - 1].action_detail.session_hash = hash;
  assert.ok(ids(chk(broken), 'fail').includes('E:session-hash'));
  assert.ok(ids(close((c) => { delete c.action_detail.record_count; }), 'warn').includes('E:count'));
  assert.equal(only(close((c) => { c.action_detail.record_count = n; }), 'E:count').length, 0);
  const miscount = copyRun(approve).records; miscount[n - 1].action_detail.record_count = n + 1; reseal(miscount, n - 1, signer); miscount[n - 1].action_detail.record_count = n + 1;
  assert.deepEqual(only(chk(miscount), 'E:count').map((f) => f.sev), ['fail']);
  const unprot = mini('L1'); const u = A.checkLog(unprot); assert.deepEqual(only(u, 'E:unprotected').map((f) => f.sev), ['warn']); assert.equal(u.completeness.closeProtected, false); assert.equal(u.verdict, 'pass');
  assert.equal(A.checkLog(approve.records, O(approve.records)).completeness.closeProtected, true);
  const lone = A.checkLog([approve.records[0]], O([approve.records[0]])); assert.equal(lone.completeness.tail, 'inconclusive');
  const notClose = A.checkLog(mini('L1', {}, (r) => r.append('lifecycle', { event: 'session_end', session_hash: hash }, 'success', 'post_execution')).slice(0, 2)); assert.equal(notClose.completeness.tail, 'closed');
});

test('§4.3 high-risk systems: a state-changing action needs a pre-execution authorisation before it', () => {
  const O2 = { highRisk: true, stateChanging: ['payment_transfer'] };
  assert.deepEqual(ids(chk(approve.records, O2)), []);
  assert.deepEqual(ids(chk(approve.records, { highRisk: false, stateChanging: ['payment_transfer'] })), []);
  assert.deepEqual(ids(chk(approve.records, { stateChanging: ['payment_transfer'] })), []);
  assert.deepEqual(ids(chk(approve.records, { highRisk: true })), []);
  const pay = approve.records.findIndex((r) => r.action_detail.tool_name === 'payment_transfer' && r.action_type === 'tool_call'), dec = approve.records.findIndex((r) => r.action_type === 'decision');
  const bad = (fn) => chk(edit(approve, (r) => fn(r[pay], r), pay), O2);
  assert.ok(ids(bad((r) => { r.action_detail.authorization_record_id = A.idStream('zz')(); }), 'fail').includes('X:auth'));
  assert.ok(ids(bad((r, rs) => { r.action_detail.authorization_record_id = r.record_id; }), 'fail').includes('X:auth'), 'it must be an earlier record');
  assert.ok(ids(chk(edit(approve, (r) => { r[dec].record_phase = 'post_execution'; }, dec), O2), 'fail').includes('X:pre'));
  assert.ok(ids(chk(edit(approve, (r) => { r[dec].outcome = 'failure'; }, dec), O2), 'fail').includes('X:pre'), 'the authorising record must be a grant');
  const none = bad((r) => { delete r.action_detail.authorization_record_id; }); assert.deepEqual(only(none, 'X:unlinked').map((f) => f.sev), ['warn']);
  const alone = chk(edit(approve, (r) => { delete r[pay].action_detail.authorization_record_id; r[dec].record_phase = 'post_execution'; r[1].record_phase = 'post_execution'; }, 1), O2); assert.ok(ids(alone, 'fail').includes('X:none'));
  const other = chk(edit(approve, (r) => { r[pay].action_detail.tool_name = 'balance_query'; delete r[pay].action_detail.authorization_record_id; }, pay), O2); assert.equal(only(other, 'X:none').length, 0);
  assert.deepEqual(ids(chk(approve.records, { highRisk: true, stateChanging: 'payment_transfer' })), []);
});

test('mapping: what the log can and cannot show about Article 12, SOC 2 and ISO 42001, and never more than it shows', () => {
  const m = (recs, res) => Object.fromEntries(A.mapping(recs, res).map((x) => [x.clause.match(/^(Art \S+|\S+)/)[0], x.status]));
  const full = chk(approve.records), mm = m(approve.records, full);
  assert.equal(A.mapping(approve.records, full).length, 12);
  assert.ok(A.mapping(approve.records, full).every((x) => ['EU AI Act', 'SOC 2', 'ISO/IEC 42001'].includes(x.framework) && ['evidenced', 'partial', 'not-evidenced', 'not-assessable'].includes(x.status) && x.note.length > 10));
  assert.equal(mm['Art 12(1)'], 'evidenced'); assert.equal(mm['Art 19(1)'], 'not-assessable'); assert.equal(mm['Art 12(3)(a)'], 'evidenced');
  assert.equal(mm['Art 12(2)(b)'], 'partial'); assert.equal(mm['CC7.2'], 'partial'); assert.equal(mm['CC6.1'], 'partial'); assert.equal(mm['8.4'], 'partial'); assert.equal(mm['9.1'], 'partial');
  assert.equal(mm['Art 12(2)(a)'], 'not-evidenced'); assert.equal(mm['Art 12(2)(c)'], 'not-evidenced'); assert.equal(mm['CC8.1'], 'not-assessable'); assert.equal(mm['6.1.2'], 'not-evidenced');
  const rich = edit(approve, (r) => { r[3].risk_score = 0.1; r[4].action_detail = { ...r[4].action_detail }; r[1].human_override = { operator_id: 'o' }; r[2].action_detail = { ...r[2].action_detail }; }, 1), rr = m(rich, chk(rich));
  assert.equal(rr['Art 12(2)(a)'], 'partial'); assert.equal(rr['Art 12(2)(c)'], 'partial'); assert.equal(rr['6.1.2'], 'partial');
  const cfg = edit(approve, (r) => { r[1].action_detail = { event: 'configuration_change' }; r[1].action_type = 'lifecycle'; }, 1); assert.equal(m(cfg, chk(cfg))['CC8.1'], 'partial'); assert.equal(m(cfg, chk(cfg))['Art 12(2)(a)'], 'partial');
  const esc = edit(approve, (r) => { r[1].action_type = 'escalation'; r[1].action_detail = { escalation_reason: 'r', escalation_target: 't' }; r[1].outcome = 'escalated'; r[1].record_phase = 'pre_execution'; }, 1); assert.equal(m(esc, chk(esc))['Art 12(2)(a)'], 'partial'); assert.equal(m(esc, chk(esc))['Art 12(2)(c)'], 'partial');
  const bad = chk(withF(approve, 2, 'record_phase', 'nope')); const bm = m(approve.records, bad);
  assert.equal(bm['Art 12(2)(b)'], 'not-evidenced'); assert.equal(bm['CC7.2'], 'not-evidenced'); assert.equal(bm['8.4'], 'not-evidenced'); assert.equal(bm['9.1'], 'not-evidenced');
  const open = approve.records.slice(0, -1), om = m(open, A.checkLog(open, O(open))); assert.equal(om['Art 12(3)(a)'], 'not-evidenced'); assert.equal(om['CC7.2'], 'not-evidenced'); assert.equal(om['8.4'], 'partial');
  const empty = m([], undefined); assert.ok(Object.entries(empty).every(([k, v]) => v === 'not-evidenced' || v === 'not-assessable'), JSON.stringify(empty));
  assert.doesNotThrow(() => A.mapping(null, null)); assert.doesNotThrow(() => A.mapping([null, 5, 'x'], {}));
  const noPrincipal = edit(approve, (r) => { delete r[1].principal; }, 1); assert.equal(m(noPrincipal, chk(noPrincipal))['CC6.1'], 'not-evidenced');
  const noTime = copyRun(approve).records; delete noTime[1].timestamp; assert.equal(m(noTime, chk(noTime))['Art 12(1)'], 'not-evidenced');
  const noStart = copyRun(approve).records; noStart[0].action_detail = { event: 'pause' }; assert.equal(m(noStart, chk(noStart))['Art 12(3)(a)'], 'not-evidenced');
  const badLevel = copyRun(approve).records; badLevel[1].trust_level = 'L9'; assert.equal(m(badLevel, chk(badLevel))['CC6.1'], 'not-evidenced');
});

test('the corners: where a finding points, what it says, and what it must not also say', () => {
  const rs = approve.records, n = rs.length;
  // E: findings point at the close record, whatever its position
  const close = (fn) => { const c = copyRun(approve).records; fn(c[n - 1]); return chk(c); };
  const at = (res, id) => only(res, id).map((f) => f.at);
  assert.deepEqual(at(close((c) => { c.record_phase = 'pre_execution'; }), 'E:phase'), [n - 1]);
  assert.deepEqual(at(close((c) => { delete c.action_detail.session_hash; }), 'E:hash'), [n - 1]);
  const wrongHash = copyRun(approve).records; wrongHash[n - 1].action_detail.session_hash = hash; assert.deepEqual(at(chk(wrongHash), 'E:session-hash'), [n - 1]);
  assert.deepEqual(at(close((c) => { delete c.action_detail.record_count; }), 'E:count'), [n - 1]);
  assert.deepEqual(at(close((c) => { c.action_detail.record_count = 99; }), 'E:count'), [n - 1]);
  assert.deepEqual(at(A.checkLog(mini('L1')), 'E:unprotected'), [mini('L1').length - 1]);
  assert.deepEqual(at(A.checkLog(rs.slice(0, -1), O(rs.slice(0, -1))), 'E:tail'), [n - 2]);
  const first = copyRun(approve).records; first[0].action_detail.event = 'session_end'; assert.deepEqual(at(chk(first), 'E:inner'), [0], 'a close in first place is not last');
  // the chain message names the record before
  const edited = copyRun(approve).records; edited[2].action_detail.tool_name = 'balance_query'; assert.match(only(chk(edited), 'C:chain')[0].msg, /record 3: prev_hash is not the hash of record 2$/);
  // an anchor on the very first record is a log that is the anchored head, extended
  assert.equal(ids(chk(rs, { anchor: { head: A.recordHash(rs[0]), index: 0 } }), 'fail').length, 0);
  assert.equal(ids(chk(rs, { anchor: { head: A.recordHash(rs[0]) } }), 'fail').length, 0);
  // a record that is not an object, or that cannot be read, does not make its successor look broken
  const holed = copyRun(approve).records; holed[1] = 5; const h = chk(holed); assert.equal(only(h, 'C:chain').filter((f) => f.at === 2).length, 0); assert.ok(ids(h, 'fail').includes('S1'));
  const big = copyRun(approve).records; big[1].action_detail.v = 10n; const b = A.checkLog(big); assert.equal(only(b, 'C:chain').filter((f) => f.at === 2).length, 0); assert.equal(only(b, 'L9').length, 0, 'and the checker did not trip over it'); assert.ok(ids(b, 'fail').includes('J:jcs'));
  // the numeric words
  const num = (v) => A.checkLog(mini('L1', {}, (r) => r.append('decision', { decision_type: 'x', v })));
  assert.match(only(num(0.5), 'N:non-integer')[0].msg, /outside the numeric profile \(non-integer\): it should be carried as a string, and the hash cannot be called verified$/); assert.match(only(num(9007199254740993), 'N:unsafe-integer')[0].msg, /\(unsafe-integer\): it should be carried as a string, and the hash cannot be called verified$/);
});

test('the guards: a field of the wrong kind is one finding, not a cascade', () => {
  const only1 = (rs, prefix) => A.checkLog(rs).findings.filter((f) => f.id.startsWith(prefix)).map((f) => f.id);
  const m = (fn) => { const r = mini('L1'); fn(r[1]); return r; };
  assert.deepEqual(only1(m((r) => { r.principal = []; }), 'P:'), [], 'a principal that is not an object has no sub-fields to fault');
  assert.deepEqual(only1(m((r) => { r.principal = []; }), 'T:principal'), ['T:principal']);
  assert.deepEqual(only1(m((r) => { r.action_type = 'tool_call'; r.action_detail = []; }), 'D:'), [], 'a detail that is not an object has no fields to miss');
  assert.deepEqual(only1(m((r) => { r.action_type = 'tool_call'; r.action_detail = 'x'; }), 'D'), ['T:action_detail'].filter(() => false));
  const nonce = mini('L1', {}, (r) => { r.append('lifecycle', { event: 'heartbeat' }, 'success', 'post_execution', { nonce: 5 }); r.append('lifecycle', { event: 'heartbeat' }, 'success', 'post_execution', { nonce: 5 }); });
  assert.equal(A.checkLog(nonce).findings.some((f) => f.id === 'U:nonce'), false, 'a nonce that is not text is not compared');
  assert.ok(A.checkLog(nonce).findings.some((f) => f.id === 'T:nonce'));
  const ts = (v) => ids(chk(raw(approve, 2, 'external_timestamp', v)), 'fail').includes('T:external_timestamp');
  assert.equal(ts({ tsa_url: 'u', token: 't', anchored_at: 'a' }), false);
  for (const bad of [{ tsa_url: 'u', token: 't' }, { tsa_url: 'u', anchored_at: 'a' }, { token: 't', anchored_at: 'a' }, { tsa_url: '', token: 't', anchored_at: 'a' }, 'x', null]) assert.equal(ts(bad), true, JSON.stringify(bad));
  const l0 = mini('L0'); assert.equal(Object.fromEntries(A.mapping(l0, A.checkLog(l0)).map((x) => [x.clause.split(' ')[0], x.status]))['CC6.1'], 'partial', 'a log at trust level L0 still names its principal and its level');
});
