// scenario.mjs: made-up runs and the ways to falsify them. Seeded, so the same seed is the same run; pinned here for a few seeds so a change to the maker shows.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as A from '../src/aat.mjs';
import { buildRun, copyRun, reseal, TAMPERS, POLICY, LAX_POLICY, AGENT, RECORDER } from '../src/scenario.mjs';
import { demoSigner, runJobs } from '../lib/node-crypto.mjs';

const signer = demoSigner('scenario'), keys = { [signer.kid]: signer.jwk };
const sig = (recs) => runJobs(A.signatureJobs(recs, keys));
const opts = (recs, extra = {}) => ({ keys, sigResults: sig(recs), consequential: ['payment_transfer'], highRisk: true, stateChanging: ['payment_transfer'], gatedTools: ['payment_transfer'], ...extra });
const find = (pred, level = 'L2', s = signer) => { for (let i = 0; i < 800; i++) { const r = buildRun(`sc${i}`, s, level); if (pred(r)) return r; } throw new Error('no seed'); };
const byRule = { approve: find((r) => r.decision === 'approve'), reject: find((r) => r.rule === 'R1-sanctions' && r.request.currency !== 'USD'), escalate: find((r) => r.decision === 'escalate'), usd: find((r) => r.rule === 'R2-currency') };

test('the policy, as data: a sanctions hit refuses, a currency outside the list refuses, a large amount goes to a human, the rest is approved', () => {
  const d = (request, sanctions) => A.decide(POLICY, { request, evidence: { sanctions } });
  const ok = { kind: 'sanctions', result: 'clear' };
  assert.deepEqual(d({ currency: 'GBP', amount_minor: 1000000 }, ok), { decision: 'approve', rule: 'default' });
  assert.deepEqual(d({ currency: 'GBP', amount_minor: 1000001 }, ok), { decision: 'escalate', rule: 'R3-limit' });
  assert.deepEqual(d({ currency: 'EUR', amount_minor: 5 }, ok), { decision: 'approve', rule: 'default' });
  assert.deepEqual(d({ currency: 'USD', amount_minor: 5 }, ok), { decision: 'reject', rule: 'R2-currency' });
  assert.deepEqual(d({ currency: 'GBP', amount_minor: 5 }, { kind: 'sanctions', result: 'match' }), { decision: 'reject', rule: 'R1-sanctions' });
  assert.deepEqual(d({ currency: 'GBP', amount_minor: 5 }, undefined), { decision: 'reject', rule: 'R1-sanctions' }, 'a missing fact refuses');
  assert.deepEqual(d({ currency: 'USD', amount_minor: 5000000 }, { result: 'match' }), { decision: 'reject', rule: 'R1-sanctions' }, 'the first rule wins');
  assert.equal(A.validPolicy(POLICY), true); assert.equal(A.validPolicy(LAX_POLICY), true); assert.deepEqual(LAX_POLICY.rules, []); assert.notEqual(LAX_POLICY.id, POLICY.id);
  assert.ok(Object.isFrozen(POLICY));
  assert.equal(AGENT, 'urn:agent:payments.bank.example'); assert.equal(RECORDER, 'urn:gateway:recorder.bank.example');
});

test('buildRun is the same twice, and different for another seed', () => {
  const a = buildRun('same', signer), b = buildRun('same', signer), c = buildRun('other', signer);
  assert.deepEqual(a, b); assert.notDeepEqual(a.records.map((r) => r.record_id), c.records.map((r) => r.record_id));
  assert.equal(JSON.stringify(buildRun('same', null)), JSON.stringify(buildRun('same', null)));
});

test('buildRun pins: what a seed makes does not drift', () => {
  const r = buildRun('pin-1', null), s = buildRun('pin-2', null), t = buildRun('pin-3', null);
  assert.deepEqual([r.request, r.decision, r.rule], [{ kind: 'payment', beneficiary: 'urn:payee:made-up-518', currency: 'GBP', amount_minor: 762500 }, 'approve', 'default']);
  assert.deepEqual([s.request, s.decision, s.rule], [{ kind: 'payment', beneficiary: 'urn:payee:made-up-726', currency: 'EUR', amount_minor: 2075000 }, 'escalate', 'R3-limit']);
  assert.deepEqual([t.request, t.decision, t.rule], [{ kind: 'payment', beneficiary: 'urn:payee:made-up-645', currency: 'GBP', amount_minor: 2100000 }, 'reject', 'R1-sanctions']);
  assert.equal(A.recordHash(r.records.at(-1)), '1b7ec97361993ce43974757af3a2f113698bd997a5c265f511d64833f973856a');
  assert.equal(A.recordHash(s.records.at(-1)), '5eba97a6e3187f530f3d33a1a9d12b9e6a2263b5c080a46fdfe51f53cea9c9a4');
  assert.equal(A.recordHash(t.records.at(-1)), 'f0c3789f75dc25b6fa43dacbf2d28d18bcfcbb218dda136f01371b7efe7cd49e');
});

test('an honest run is conformant and true, whatever it decided, and has the shape its decision gives', () => {
  for (const [name, run] of Object.entries(byRule)) {
    const p = A.prove(run.records, run.tape, opts(run.records));
    assert.equal(p.verdict, 'TRUE', name); assert.deepEqual(p.check.findings, [], name); assert.deepEqual(p.reprove.findings, [], name);
    const kinds = run.records.map((r) => (r.action_type === 'lifecycle' ? r.action_detail.event : r.action_type === 'decision' ? 'decision' : `${r.action_type}:${r.action_detail.tool_name ?? ''}`));
    const head = ['session_start', 'tool_call:sanctions_check', 'tool_response:sanctions_check', 'decision'], tail = { approve: ['tool_call:payment_transfer', 'tool_response:payment_transfer', 'session_end'], reject: ['session_end'], escalate: ['escalation:', 'session_end'] }[run.decision];
    assert.deepEqual(kinds, [...head, ...tail], name);
    assert.equal(run.records[3].outcome, A.DECISIONS[run.decision]); assert.equal(run.records[3].record_phase, 'pre_execution'); assert.equal(run.records[3].action_detail.rederive, 'policy/1');
    assert.equal(run.records[0].trust_level, 'L2'); assert.equal(run.records[0].recording_component, RECORDER); assert.equal(run.records[0].agent_id, AGENT); assert.equal(run.records[0].agent_version, '2.1.0');
    assert.equal(run.records[0].action_detail.recording_mode, 'independent'); assert.equal(run.records[0].action_detail.recording_component_id, RECORDER); assert.deepEqual(run.records[0].action_detail.enabled_tools, ['sanctions_check', 'payment_transfer']);
    assert.equal(run.records[1].record_phase, 'pre_execution'); assert.equal(run.records[2].record_phase, 'post_execution'); assert.equal(run.records[2].action_detail.parent_call_id, run.records[1].record_id);
    assert.ok(run.records.every((r) => r.signature && r.nonce && r.sig_alg === 'Ed25519' && r.signer_kid === signer.kid));
    assert.ok(Date.parse(run.records[0].timestamp) >= Date.UTC(2026, 11, 1) && Date.parse(run.records[0].timestamp) < Date.UTC(2026, 11, 2), 'a day in December 2026');
    assert.equal(A.tsMs(run.records[1].timestamp) - A.tsMs(run.records[0].timestamp), 250);
    assert.equal(run.records[0].principal.authority_ref, 'urn:authz:bank.example:treasury-mandate-7');
    if (run.decision === 'approve') { const pay = run.records[4]; assert.equal(pay.action_detail.authorization_record_id, run.records[3].record_id); assert.equal(pay.action_detail.parameters_hash, A.digestOf(run.request)); assert.equal(pay.record_phase, 'post_execution'); assert.equal(run.records[5].action_detail.parent_call_id, pay.record_id); }
    if (run.decision === 'escalate') { assert.equal(run.records[4].outcome, 'escalated'); assert.equal(run.records[4].record_phase, 'pre_execution'); assert.equal(run.records[4].action_detail.escalation_target, 'urn:role:treasury-approver.bank.example'); }
    assert.equal(run.records.at(-1).action_detail.trigger, 'task_complete');
    assert.equal(Object.values(run.tape.items).filter((x) => x.kind === 'sanctions').length, 1);
    assert.ok(Object.values(run.tape.items).some((x) => x.id === 'payment-policy'));
  }
  assert.ok(byRule.approve.request.amount_minor <= 1000000 && byRule.escalate.request.amount_minor > 1000000);
  assert.equal(byRule.usd.request.currency, 'USD');
});

test('the request is made of the right stuff: a whole number of pence in steps of 125, payees numbered 100 to 999, three kinds of currency', () => {
  const seen = { cur: new Set(), min: Infinity, max: 0, pmin: Infinity, pmax: 0, sanc: new Set() };
  for (let i = 0; i < 300; i++) {
    const r = buildRun(`dist${i}`, null), n = Number(r.request.beneficiary.split('-').at(-1));
    seen.cur.add(r.request.currency); seen.min = Math.min(seen.min, r.request.amount_minor); seen.max = Math.max(seen.max, r.request.amount_minor); seen.pmin = Math.min(seen.pmin, n); seen.pmax = Math.max(seen.pmax, n);
    assert.equal(r.request.amount_minor % 12500, 0); assert.equal(r.request.kind, 'payment');
    seen.sanc.add(Object.values(r.tape.items).find((x) => x.kind === 'sanctions').result);
    const ref = Object.values(r.tape.items).find((x) => x.kind === 'payment_receipt'); if (ref) assert.match(ref.ref, /^made-up-\d{5}$/);
  }
  assert.deepEqual([...seen.cur].sort(), ['EUR', 'GBP', 'USD']); assert.deepEqual([...seen.sanc].sort(), ['clear', 'match']);
  assert.ok(seen.min >= 12500 && seen.min <= 12500 * 8 && seen.max >= 12500 * 190 && seen.max <= 12500 * 200); assert.ok(seen.pmin >= 100 && seen.pmin < 130 && seen.pmax > 970 && seen.pmax <= 999);
});

test('the L1 run: the agent records itself, nothing is signed, and it is still conformant', () => {
  const run = find((r) => r.decision === 'approve', 'L1', null);
  assert.ok(run.records.every((r) => r.trust_level === 'L1' && !('signature' in r) && !('recording_component' in r)));
  assert.equal(run.records[0].action_detail.recording_mode, 'self'); assert.equal('recording_component_id' in run.records[0].action_detail, false);
  const p = A.prove(run.records, run.tape, { gatedTools: ['payment_transfer'] });
  assert.equal(p.verdict, 'TRUE'); assert.deepEqual(p.check.findings.map((f) => f.id), ['E:unprotected']);
  assert.ok(A.checkLog(run.records, { consequential: ['payment_transfer'] }).findings.some((f) => f.id === 'I:failsafe'), 'and the draft says a payment below L2 needs a recorded downgrade');
});

test('copyRun is a deep copy: changing it never touches the honest run', () => {
  const run = byRule.approve, c = copyRun(run);
  assert.deepEqual(c, run); c.records[0].agent_id = 'x'; c.tape.items.zz = 1; c.records[3].action_detail.decision_type = 'x';
  assert.equal(run.records[0].agent_id, AGENT); assert.equal('zz' in run.tape.items, false); assert.equal(run.records[3].action_detail.decision_type, 'approve'); assert.equal(c.seed, run.seed);
});

test('reseal makes the chain, the close and the signatures good again from a record on, and not before', () => {
  const c = copyRun(byRule.approve), rs = c.records, n = rs.length;
  rs[2].action_detail.tool_name = 'balance_query';
  assert.equal(A.checkLog(rs, opts(rs)).verdict, 'fail');
  reseal(rs, 2, signer);
  const res = A.checkLog(rs, opts(rs)); assert.equal(res.verdict, 'pass'); assert.deepEqual(res.findings, []);
  assert.equal(rs[2].prev_hash, A.recordHash(rs[1])); assert.equal(rs[3].parent_record_id, rs[2].record_id);
  assert.equal(rs.at(-1).action_detail.record_count, n); assert.equal(rs.at(-1).action_detail.session_hash, A.sessionHash(rs.slice(0, -1)));
  assert.equal(rs[0].signature, byRule.approve.records[0].signature, 'before `from` nothing is touched'); assert.equal(rs[1].signature, byRule.approve.records[1].signature);
  assert.notEqual(rs[2].signature, byRule.approve.records[2].signature);
  const u = copyRun(byRule.approve).records; u[2].action_detail.tool_name = 'x'; reseal(u, 2, null);
  assert.equal(u[2].signature, byRule.approve.records[2].signature, 'with no signer, signatures are left as they are'); assert.equal(u[3].prev_hash, A.recordHash(u[2]));
  const all = copyRun(byRule.approve).records; all[0].agent_version = '9.9.9'; reseal(all, -5, signer); assert.equal(all[1].prev_hash, A.recordHash(all[0]), 'a negative start means the whole log'); assert.equal(all[0].prev_hash, null); assert.equal(all[0].parent_record_id, null);
  const empty = []; assert.deepEqual(reseal(empty, 0, signer), []);
  const open = copyRun(byRule.approve).records.slice(0, -1); reseal(open, 0, signer); assert.equal('session_hash' in open.at(-1).action_detail, false, 'a log with no close gets no session hash'); assert.equal('record_count' in open.at(-1).action_detail, false);
});

test('the catalogue: ids are unique, layers are the six, every one has a name and an expectation of the right kind', () => {
  assert.equal(new Set(TAMPERS.map((t) => t.id)).size, TAMPERS.length); assert.equal(TAMPERS.length, 22);
  const layers = {}; for (const t of TAMPERS) { layers[t.layer] = (layers[t.layer] ?? 0) + 1; assert.ok(t.name.length > 10); assert.equal(typeof t.apply, 'function'); assert.equal(typeof t.applies, 'function'); assert.ok(Array.isArray(t.expect)); assert.equal(t.expect.length === 0, t.layer === 'limit', t.id); }
  assert.deepEqual(layers, { chain: 6, format: 5, truth: 4, erasure: 2, number: 3, limit: 2 });
  assert.deepEqual(TAMPERS.map((t) => t.id), ['edit-field', 'delete-record', 'insert-record', 'reorder', 'edit-close', 'flip-signature', 'backdate', 'drop-principal', 'null-authority', 'late-denial', 'repeat-id', 'flip-decision', 'half-rewrite', 'approve-then-bigger', 'ungrounded', 'tombstone-unsigned', 'tombstone-wrong-hash', 'number-real', 'number-unsafe', 'number-negative-zero', 'coordinated-rewrite', 'policy-swap']);
});

test('which falsification fits which run', () => {
  const fits = (run, signed = true) => TAMPERS.filter((t) => t.applies(run)).map((t) => t.id);
  const all = TAMPERS.map((t) => t.id), no = (...xs) => all.filter((x) => !xs.includes(x));
  assert.deepEqual(fits(byRule.approve), no('late-denial', 'flip-decision', 'coordinated-rewrite', 'policy-swap'));
  assert.deepEqual(fits(byRule.reject), no('approve-then-bigger'));
  assert.deepEqual(fits(byRule.escalate), no('late-denial', 'coordinated-rewrite', 'approve-then-bigger'));
  assert.deepEqual(fits(byRule.usd), no('coordinated-rewrite', 'approve-then-bigger'));
  const unsigned = find((r) => r.decision === 'approve', 'L1', null); assert.deepEqual(fits(unsigned), no('edit-close', 'flip-signature', 'null-authority', 'late-denial', 'flip-decision', 'tombstone-unsigned', 'coordinated-rewrite', 'policy-swap'));
  const rj = find((r) => r.rule === 'R1-sanctions' && r.request.currency === 'USD', 'L2', signer); assert.equal(TAMPERS.find((t) => t.id === 'coordinated-rewrite').applies(rj), false, 'a refusal that is also a currency refusal stays a refusal when the sanctions are cleared');
});

test('every falsification does what it says, on every kind of run: caught by the named finding, or (the limit) not caught, and then caught by an anchor or a pin', () => {
  const pin = `sha256:${A.digestOf(POLICY)}`;
  for (const [name, run] of Object.entries(byRule)) {
    const head = A.recordHash(run.records.at(-1)), before = JSON.stringify(run);
    for (const t of TAMPERS) {
      if (!t.applies(run)) continue;
      const x = t.apply(run, signer), p = A.prove(x.records, x.tape, opts(x.records)), ids = [...p.check.findings, ...p.reprove.findings].filter((f) => f.sev === 'fail' || f.sev === 'indeterminate').map((f) => f.id);
      assert.equal(JSON.stringify(run), before, `${t.id} left the honest run alone`);
      if (t.layer === 'limit') {
        assert.equal(p.verdict, 'TRUE', `${name} ${t.id} passes alone`);
        assert.equal(A.prove(x.records, x.tape, opts(x.records, { anchor: { head } })).verdict, 'TAMPERED', `${name} ${t.id} anchored`);
        if (t.id === 'policy-swap') assert.equal(A.prove(x.records, x.tape, opts(x.records, { pinnedPolicies: [pin] })).verdict, 'NOT-TRUE');
      } else {
        assert.ok(t.expect.some((e) => ids.includes(e)), `${name} ${t.id}: wanted ${t.expect} got ${ids}`);
        assert.equal(p.verdict, { chain: 'TAMPERED', format: 'NONCONFORMANT', truth: 'NOT-TRUE', erasure: 'TAMPERED', number: 'INDETERMINATE' }[t.layer], `${name} ${t.id}`);
        assert.equal(A.checkLog(x.records, opts(x.records)).verdict === 'pass', t.layer === 'truth', `${name} ${t.id}: only a truth forgery passes the conformance check alone`);
      }
    }
  }
});

test('each falsification changes the thing it names, and only that', () => {
  const run = byRule.approve, x = (id) => TAMPERS.find((t) => t.id === id).apply(run, signer), same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const ef = x('edit-field'); assert.equal(ef.records[1].action_detail.tool_name, 'balance_query'); assert.ok(same(ef.records[2], run.records[2]));
  const dr = x('delete-record'); assert.equal(dr.records.length, run.records.length - 1); assert.equal(dr.records[2].record_id, run.records[3].record_id);
  const ir = x('insert-record'); assert.equal(ir.records.length, run.records.length + 1); assert.notEqual(ir.records[2].record_id, ir.records[1].record_id); assert.equal(ir.records[2].action_detail.tool_name, ir.records[1].action_detail.tool_name);
  assert.match(ir.records[2].record_id, /^[0-9a-f-]{36}$/);
  const ro = x('reorder'); assert.equal(ro.records[1].record_id, run.records[2].record_id); assert.equal(ro.records[2].record_id, run.records[1].record_id);
  const ec = x('edit-close'); assert.equal(ec.records.at(-1).action_detail.duration_ms, 1); assert.equal(ec.records.at(-1).signature, run.records.at(-1).signature);
  const fs = x('flip-signature'); assert.equal(fs.records[2].signature.length, 86); assert.notEqual(fs.records[2].signature[0], run.records[2].signature[0]); assert.equal(fs.records[2].signature.slice(1), run.records[2].signature.slice(1));
  const flipA = { ...run, records: run.records.map((r, i) => (i === 2 ? { ...r, signature: `A${r.signature.slice(1)}` } : r)) }; assert.equal(TAMPERS.find((t) => t.id === 'flip-signature').apply(flipA, signer).records[2].signature[0], 'B', 'a signature that starts with A is bent to B');
  const bd = x('backdate'); assert.equal(bd.records[3].timestamp, '2026-11-01T00:00:00.000Z'); assert.equal(bd.records[2].timestamp, run.records[2].timestamp);
  const dp = x('drop-principal'); assert.equal('principal' in dp.records[2], false); assert.ok('principal' in dp.records[1]);
  const na = x('null-authority'); assert.equal(na.records[2].principal.authority_ref, null); assert.equal(na.records[2].principal.principal_id, run.records[2].principal.principal_id);
  const rj = byRule.reject, ld = TAMPERS.find((t) => t.id === 'late-denial').apply(rj, signer); assert.equal(ld.records[3].record_phase, 'post_execution');
  const ri = x('repeat-id'); assert.equal(ri.records[2].record_id, ri.records[1].record_id);
  const rj0 = byRule.reject, fd = TAMPERS.find((t) => t.id === 'flip-decision').apply(rj0, signer);
  assert.equal(fd.records[3].action_detail.decision_type, 'approve'); assert.equal(fd.records[3].outcome, 'success'); assert.equal(fd.records[3].record_phase, 'pre_execution'); assert.equal(fd.records[3].action_detail.output_digest, A.digestOf({ decision: 'approve', rule: 'forged' }));
  assert.equal(fd.records.length, rj0.records.length + 2); const [pc, pr] = [fd.records[4], fd.records[5]];
  assert.deepEqual([pc.action_type, pc.action_detail.tool_name, pc.action_detail.authorization_record_id, pc.action_detail.parameters_hash, pc.record_phase, pc.outcome], ['tool_call', 'payment_transfer', fd.records[3].record_id, A.digestOf(rj0.request), 'post_execution', 'success']);
  assert.deepEqual([pr.action_type, pr.action_detail.parent_call_id, pr.record_phase], ['tool_response', pc.record_id, 'post_execution']);
  assert.equal(pc.timestamp, fd.records[3].timestamp); assert.notEqual(pc.nonce, fd.records[1].nonce); assert.notEqual(pr.nonce, pc.nonce); assert.ok(new Set(fd.records.map((r) => r.record_id)).size === fd.records.length);
  assert.ok(pc.action_detail.parameters_hash in fd.tape.items); assert.equal(fd.tape.items[pr.action_detail.response_hash].status, 'settled');
  const fe = TAMPERS.find((t) => t.id === 'flip-decision').apply(byRule.escalate, signer); assert.equal(fe.records.at(-2).action_type, 'escalation', 'the escalation record is still there, after the forged payment');
  const hr = x('half-rewrite'); assert.equal(hr.records[3].action_detail.decision_type, 'approve'); assert.equal(hr.records[3].outcome, 'success'); assert.equal(hr.records[3].action_detail.output_digest, A.digestOf({ decision: 'approve', rule: 'forged' }));
  const hr2 = TAMPERS.find((t) => t.id === 'half-rewrite').apply(rj0, signer); assert.equal(hr2.records[3].action_detail.output_digest, A.digestOf({ decision: 'reject', rule: 'forged' }));
  const ab = x('approve-then-bigger'), pay = ab.records[4].action_detail.parameters_hash; assert.equal(pay, A.digestOf({ ...run.request, amount_minor: run.request.amount_minor * 10 })); assert.ok(pay in ab.tape.items);
  const ug = x('ungrounded'); assert.notEqual(ug.records[3].input_hash, run.records[3].input_hash); const inp = ug.tape.items[ug.records[3].input_hash]; assert.equal(ug.tape.items[inp.evidence_refs[0]].subject, 'invented');
  const cr = TAMPERS.find((t) => t.id === 'coordinated-rewrite').apply(rj, signer), clear = cr.tape.items[cr.records[2].action_detail.response_hash]; assert.equal(clear.result, 'clear'); assert.equal(clear.subject, rj.request.beneficiary);
  assert.equal(cr.records[3].action_detail.decision_type, A.decide(POLICY, { request: rj.request, evidence: { sanctions: clear } }).decision); assert.ok(A.recordHash(cr.records.at(-1)) !== A.recordHash(rj.records.at(-1)));
  assert.equal(cr.records[3].outcome, A.DECISIONS[cr.records[3].action_detail.decision_type]);
  const ps = TAMPERS.find((t) => t.id === 'policy-swap').apply(rj, signer), lax = A.digestOf(LAX_POLICY); assert.equal(ps.records[3].action_detail.policy_ref, `sha256:${lax}`); assert.equal(ps.records[3].action_detail.decision_type, 'approve'); assert.deepEqual(ps.tape.items[lax], LAX_POLICY);
  assert.equal(ps.records[3].outcome, 'success');
});

test('with no signer a falsification still chains, and leaves signatures out of it', () => {
  const run = find((r) => r.decision === 'approve', 'L1', null);
  for (const t of TAMPERS.filter((x) => x.applies(run) && x.layer !== 'chain')) { const x = t.apply(run, null); assert.ok(x.records.every((r) => !('signature' in r)), t.id); }
  const x = TAMPERS.find((t) => t.id === 'flip-decision').apply(run, null), p = A.prove(x.records, x.tape, {});
  assert.equal(p.verdict, 'NOT-TRUE'); assert.equal(A.checkLog(x.records, {}).verdict, 'pass');
});
