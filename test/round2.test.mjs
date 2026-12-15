// The second round: what the adversarial review of the twelve readings found unsafe, fixed and pinned.
// Each test takes an honest run, does the one thing the draft allows or forbids, and asks for the named finding and the verdict.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign as nodeSign } from 'node:crypto';
import * as A from '../src/aat.mjs';
import { buildRun, copyRun, reseal, erase, TAMPERS } from '../src/scenario.mjs';
import { demoSigner, ecSigner, runJobs } from '../lib/node-crypto.mjs';

const signer = demoSigner('round2'), keys = { [signer.kid]: signer.jwk };
const O = (recs, extra = {}) => ({ keys, sigResults: runJobs(A.signatureJobs(recs, keys)), ...extra });
const chk = (recs, extra) => A.checkLog(recs, O(recs, extra));
const ids = (res, sev) => res.findings.filter((f) => !sev || f.sev === sev).map((f) => f.id);
const seed = (want) => { for (let i = 0; i < 400; i++) { const r = buildRun(`r2-${i}`, signer); if (r.decision === want) return r; } throw new Error('no seed'); };
const approve = seed('approve');
const hash = 'a'.repeat(64);

// a deletion under GDPR Art 17, the way §9.3 describes it: the record's id, time, parent and prev_hash kept, its content gone, its hash carried
const tombstone = (rec, { sign = signer, reason = 'gdpr_art17', hashOf = A.recordHash(rec) } = {}) => {
  const t = { record_id: rec.record_id, timestamp: rec.timestamp, agent_id: rec.agent_id, agent_version: rec.agent_version, principal: rec.principal, session_id: rec.session_id,
    action_type: 'lifecycle', action_detail: { event: 'record_deleted', deletion_reason: reason, deleted_at: '2026-12-01T10:00:00Z', original_action_type: rec.action_type },
    outcome: 'success', trust_level: rec.trust_level, record_phase: rec.record_phase, parent_record_id: rec.parent_record_id, prev_hash: rec.prev_hash, tombstone_hash: hashOf };
  for (const k of ['recording_component', 'nonce', 'sequence_number']) if (k in rec) t[k] = rec[k];
  if (sign) { t.sig_alg = sign.alg; t.signer_kid = sign.kid; t.signature = A.b64uEncode(sign.sign(A.signedMaterial(t))); }
  return t;
};
const withTomb = (run, at, o) => { const c = copyRun(run); c.records[at] = tombstone(c.records[at], o); return c; };
const toolCallAt = approve.records.findIndex((r) => r.action_type === 'tool_call');

test('§9.3 a GDPR deletion verifies: the record is replaced, the chain goes on through tombstone_hash', () => {
  const c = withTomb(approve, toolCallAt), res = chk(c.records);
  assert.equal(res.verdict, 'pass'); assert.deepEqual(ids(res, 'fail'), []);
  assert.deepEqual(res.findings.filter((f) => f.id === 'T:erased').map((f) => [f.sev, f.at]), [['info', toolCallAt]], 'the erasure is reported, not hidden');
  assert.deepEqual(ids(res, 'warn'), [], 'a signed tombstone in a signed chain needs no warning');
  assert.equal(res.completeness.tail, 'closed');
  assert.equal(A.prove(c.records, c.tape, O(c.records, { gatedTools: ['payment_transfer'] })).check.verdict, 'pass');
});
test('§9.3 the chain does not go on through a tombstone_hash that is not the deleted record\'s hash, nor through nothing', () => {
  const c = withTomb(approve, toolCallAt, { hashOf: hash }), res = chk(c.records);
  assert.ok(ids(res, 'fail').includes('C:chain')); assert.equal(res.verdict, 'fail');
  assert.equal(A.prove(c.records, c.tape, O(c.records)).verdict, 'TAMPERED');
  const bare = copyRun(approve); const t = tombstone(bare.records[toolCallAt]); delete t.tombstone_hash; bare.records[toolCallAt] = t;
  const r2 = chk(bare.records); assert.ok(ids(r2, 'fail').includes('T:hash')); assert.ok(ids(r2, 'fail').includes('C:chain'));
  const bad = copyRun(approve), t2 = tombstone(bad.records[toolCallAt]); t2.tombstone_hash = 'zz'; bad.records[toolCallAt] = t2;
  assert.ok(ids(chk(bad.records), 'fail').includes('T:hash'));
});
test('§9.3 a tombstone in a signed chain must carry its own signature, and a copied one does not count', () => {
  const unsigned = withTomb(approve, toolCallAt, { sign: null }), res = chk(unsigned.records);
  assert.ok(ids(res, 'fail').includes('T:unsigned')); assert.equal(A.prove(unsigned.records, unsigned.tape, O(unsigned.records)).verdict, 'TAMPERED', 'the draft: the chain fails verification');
  const copied = copyRun(approve), old = copied.records[toolCallAt], t = tombstone(old, { sign: null }); t.sig_alg = old.sig_alg; t.signer_kid = old.signer_kid; t.signature = old.signature; copied.records[toolCallAt] = t;
  assert.ok(ids(chk(copied.records), 'fail').includes('G:bad'), 'the deleted record\'s signature does not cover the tombstone');
});
test('§9.3 an unsigned tombstone in an unsigned chain is allowed and reported', () => {
  const plain = A.recorder({ agent_id: 'urn:agent:t', agent_version: '1.0.0', principal: { principal_type: 'service', principal_id: 'urn:svc:t', authority_ref: null }, session_id: A.idStream('t')(), now: A.clock(Date.UTC(2026, 0, 1), 1000), id: A.idStream('ti') });
  plain.start(); plain.append('tool_call', { tool_name: 'x', parameters_hash: hash }); plain.append('tool_response', { tool_name: 'x', response_hash: hash, parent_call_id: plain.records[1].record_id }); plain.close();
  const recs = plain.records.map((r) => ({ ...r })); recs[1] = tombstone(recs[1], { sign: null });
  const res = A.checkLog(recs); assert.equal(res.verdict, 'pass'); assert.deepEqual(res.findings.filter((f) => f.id.startsWith('T:')).map((f) => [f.id, f.sev]), [['T:erased', 'info'], ['T:unsigned-chain', 'warn']]);
});
test('§9.3 a tombstone must say what it is: reason, time, original type, outcome success', () => {
  for (const [id, fn] of [['T:reason', (t) => { delete t.action_detail.deletion_reason; }], ['T:when', (t) => { t.action_detail.deleted_at = 'yesterday'; }], ['T:type', (t) => { t.action_detail.original_action_type = 'x'; }], ['T:outcome', (t) => { t.outcome = 'failure'; }]]) {
    const c = copyRun(approve), t = tombstone(c.records[toolCallAt], { sign: null }); fn(t); c.records[toolCallAt] = t; assert.ok(ids(chk(c.records), 'fail').includes(id), id);
  }
});
test('§9.3 session_hash covers the prev_hash values the log carries, so a deletion does not break it', () => {
  const c = withTomb(approve, toolCallAt);
  assert.deepEqual(ids(chk(c.records), 'fail').filter((x) => x === 'E:session-hash'), []);
  assert.equal(A.storedSessionHash(approve.records), approve.records.at(-1).action_detail.session_hash);
  assert.equal(A.storedSessionHash(c.records), approve.records.at(-1).action_detail.session_hash, 'the same stored values');
  const flip = copyRun(approve); flip.records.at(-1).action_detail.session_hash = hash; assert.ok(ids(chk(flip.records), 'fail').includes('E:session-hash'));
  const mid = copyRun(approve); mid.records[2].prev_hash = hash; assert.ok(ids(chk(mid.records), 'fail').includes('E:session-hash'), 'a stored prev_hash that was changed is not the one the close hashed');
});
test('§9.3 the re-prover: a deleted decision or deleted evidence leaves the log UNPROVEN, never TRUE and never NOT-TRUE', () => {
  const di = approve.records.findIndex((r) => r.action_type === 'decision');
  const c = withTomb(approve, di), p = A.prove(c.records, c.tape, O(c.records, { gatedTools: ['payment_transfer'] }));
  assert.equal(p.reprove.verdict, 'UNPROVEN'); assert.equal(p.reprove.summary.erased, 1); assert.equal(p.reprove.decisions[0].status, 'erased');
  assert.equal(p.verdict, 'UNPROVEN'); assert.ok(p.reprove.findings.some((f) => f.id === 'R:erased'));
  const ri = approve.records.findIndex((r) => r.action_type === 'tool_response');
  const e = withTomb(approve, ri), q = A.prove(e.records, e.tape, O(e.records, { gatedTools: ['payment_transfer'] }));
  assert.ok(q.reprove.decisions.every((d) => d.status !== 'ungrounded' && d.status !== 'mismatch'));
  assert.notEqual(q.verdict, 'TRUE'); assert.notEqual(q.verdict, 'NOT-TRUE');
});

test('§6.1 every out-of-profile number is INDETERMINATE: a verifier must not silently coerce it', () => {
  const log = (v) => { const c = copyRun(approve); c.records[1].action_detail.extra = v; reseal(c.records, 1, signer); return A.checkLog(c.records, O(c.records)); };
  for (const [v, kind] of [[0.5, 'non-integer'], [9007199254740993, 'unsafe-integer'], [-0, 'negative-zero']]) { const r = log(v); assert.equal(r.verdict, 'indeterminate', kind); assert.deepEqual(ids(r, 'indeterminate'), [`N:${kind}`]); }
  assert.equal(log(5).verdict, 'pass'); assert.equal(log('0.5').verdict, 'pass', 'carried as a string is in profile');
});
test('§6.1 a number the JSON reader changed (1.0, 1e2) is out of profile too, where the runtime shows how it was written', () => {
  const a = copyRun(approve).records;
  const text = A.toJsonl(a).replace('"parameters_hash"', '"zz":1.0,"parameters_hash"');
  const log = A.parseJsonl(text);
  if (!log.lexicalChecked) return;        // a runtime without JSON source text access says so, and is tested in the next test
  assert.deepEqual(log.lexical.map((l) => [l.key, l.source]), [['zz', '1.0']]);
  const res = A.checkLog(log.records, { lexical: log.lexical, lexicalChecked: log.lexicalChecked });
  assert.deepEqual(res.findings.filter((f) => f.id === 'N:lexical').map((f) => [f.sev, f.at]), [['indeterminate', 1]]);
  for (const [src, canon] of [['1e2', false], ['100', true], ['-0', false], ['0.50', false], ['9007199254740993', false], ['0.5', true]]) {
    const l = A.parseJsonl(`{"n":${src}}`).lexical; assert.equal(l.length === 0, canon, src);
  }
  assert.deepEqual(A.parseJsonl('{"a":1}\n{"a":2e0}\n').lexical.map((l) => l.at), [1], 'the index is the record\'s place among the records read');
});
test('§6.1 without source access the checker says what it did not look for', () => {
  const res = A.checkLog(approve.records, { ...O(approve.records), lexicalChecked: false });
  assert.deepEqual(res.findings.filter((f) => f.id === 'N:lexical-unchecked').map((f) => f.sev), ['info']); assert.equal(res.verdict, 'pass');
  assert.equal(A.checkLog(approve.records, O(approve.records, { lexical: 'nope' })).verdict, 'pass'); assert.equal(A.checkLog(approve.records, O(approve.records, { lexical: [null, { at: 'x' }] })).verdict, 'pass');
});

test('§6.2 ES256: one hash is the reading; a signature that verifies only over the digest (two hashes) is INDETERMINATE, neither good nor bad', () => {
  const ec = ecSigner(), k = { [ec.kid]: ec.jwk };
  const run = (signFn) => { const r = A.recorder({ agent_id: 'urn:agent:e', agent_version: '1.0.0', principal: { principal_type: 'service', principal_id: 'urn:svc:e', authority_ref: null }, session_id: A.idStream('es')(), now: A.clock(Date.UTC(2026, 0, 1), 1000), id: A.idStream('esi'), signer: signFn }); r.start(); r.close(); return r.records; };
  const once = run(ec); assert.deepEqual(runJobs(A.signatureJobs(once, k)).map((x) => x.ok), [true, true]);
  const resOnce = A.checkLog(once, { keys: k, sigResults: runJobs(A.signatureJobs(once, k)) }); assert.equal(resOnce.verdict, 'pass'); assert.deepEqual(ids(resOnce), []);
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const twice = { alg: 'ES256', kid: ec.kid, jwk: ec.jwk, sign: () => { throw new Error('replaced below'); } };
  // sign the digest as the message: a verifier that hashes it again accepts, one that hashes the bytes once does not
  const priv = (() => { const g = generateKeyPairSync('ec', { namedCurve: 'P-256' }); return g; })();
  const jwk2 = priv.publicKey.export({ format: 'jwk' }), kid2 = A.jwkThumbprint(jwk2), k2 = { [kid2]: jwk2 };
  const hashTwice = { alg: 'ES256', kid: kid2, jwk: jwk2, sign: (m) => new Uint8Array(nodeSign('sha256', Buffer.from(m.digest), { key: priv.privateKey, dsaEncoding: 'ieee-p1363' })) };
  const t = run(hashTwice), jobs = runJobs(A.signatureJobs(t, k2));
  assert.deepEqual(jobs.map((x) => [x.ok, x.alt]), [[false, true], [false, true]]);
  const res = A.checkLog(t, { keys: k2, sigResults: jobs });
  assert.deepEqual(ids(res, 'indeterminate'), ['G:hash-form', 'G:hash-form']); assert.deepEqual(ids(res, 'fail'), []); assert.equal(res.verdict, 'indeterminate');
  assert.equal(A.prove(t, A.newTape(), { keys: k2, sigResults: jobs }).verdict, 'INDETERMINATE');
  const garbage = t.map((r) => ({ ...r, signature: A.b64uEncode(new Uint8Array(64).fill(7)) })), g = runJobs(A.signatureJobs(garbage, k2));
  assert.deepEqual(g.map((x) => [x.ok, x.alt]), [[false, false], [false, false]]); assert.ok(ids(A.checkLog(garbage, { keys: k2, sigResults: g }), 'fail').includes('G:bad'));
  assert.ok(ids(A.checkLog(once, { keys: k, sigResults: [{ at: 0, ok: false, alt: true }] }), 'fail').includes('G:bad') === false, 'alt on ES256 only');
  const ed = A.checkLog(approve.records, { ...O(approve.records), sigResults: runJobs(A.signatureJobs(approve.records, keys)).map((x, i) => (i === 1 ? { at: x.at, ok: false, alt: true } : x)) });
  assert.deepEqual(ids(ed, 'fail').filter((x) => x === 'G:bad'), ['G:bad'], 'an Ed25519 signature has no second reading');
  void createHash; void createPublicKey; void twice;
});

// a batch of leaves that is only part of an epoch: the log holds records 0..k-1 of an epoch of more
const E = '11111111-1111-4111-8111-111111111111';
const attached = (recs, n) => A.attachBatch(recs, E).map((r, i) => (i < n ? r : r));
test('§6.4 an epoch can run past one log: a part of it is not tampered, whether or not the proofs are carried', () => {
  const recs = approve.records, full = A.attachBatch(recs, E), epochRoot = full[0].batch.merkle_root;
  // pretend the epoch has more leaves: take the epoch built over the log plus three more, and keep only this log's records
  const extra = [...recs, ...recs.slice(0, 3).map((r, i) => ({ ...r, record_id: A.idStream(`more${i}`)() }))];
  const wide = A.attachBatch(extra, E).slice(0, recs.length);
  const wideRoot = wide[0].batch.merkle_root; assert.notEqual(wideRoot, epochRoot);
  const withProofs = wide, resP = A.checkLog(withProofs.map((r) => ({ ...r })), {});
  assert.deepEqual(ids(resP).filter((x) => x.startsWith('B:')), ['B:partial'], 'proofs lead to the root, which is all this log can show'); assert.deepEqual(ids(resP, 'fail').filter((x) => x.startsWith('B:')), []);
  const noProofs = wide.map((r) => { const { inclusion_proof: _p, ...b } = r.batch; return { ...r, batch: b }; });
  const resN = A.checkLog(noProofs, {}); assert.deepEqual(resN.findings.filter((f) => f.id.startsWith('B:')).map((f) => [f.id, f.sev]), [['B:unproven', 'indeterminate']]);
  assert.equal(resN.verdict, 'indeterminate'); assert.equal(A.prove(noProofs, approve.tape, {}).verdict === 'TAMPERED', false);
  // a proof that does not lead to the root is still a failure
  const bad = wide.map((r) => ({ ...r, batch: { ...r.batch } })); bad[2].batch.inclusion_proof = [{ hash, side: 'left' }]; assert.ok(ids(A.checkLog(bad, {}), 'fail').includes('B:proof'));
  void attached;
});
test('§6.4 a whole epoch is recomputed; a proof is compared as data, not as text; a repeated leaf_index fails', () => {
  const full = A.attachBatch(approve.records, E);
  assert.deepEqual(ids(A.checkLog(full, {})).filter((x) => x.startsWith('B:')), []);
  const reordered = full.map((r) => ({ ...r, batch: { ...r.batch, inclusion_proof: r.batch.inclusion_proof.map((e) => ({ side: e.side, hash: e.hash })) } }));
  assert.deepEqual(ids(A.checkLog(reordered, {})).filter((x) => x.startsWith('B:')), [], 'key order inside a proof entry is not a difference');
  const dup = full.map((r) => ({ ...r, batch: { ...r.batch } })); dup[3].batch.leaf_index = dup[2].batch.leaf_index;
  assert.ok(ids(A.checkLog(dup, {}), 'fail').includes('B:dup'));
  const extraStep = full.map((r) => ({ ...r, batch: { ...r.batch, inclusion_proof: [...r.batch.inclusion_proof].reverse() } }));
  assert.ok(ids(A.checkLog(extraStep, {}), 'fail').some((x) => x === 'B:proof' || x === 'B:path'), 'a proof that is not the audit path of its leaf');
});

test('§8.5 a statement over a scope wider than this log is INDETERMINATE when the log holds fewer, FAIL when it holds more', () => {
  const mk = (scope, fn) => { const r = A.recorder({ agent_id: 'urn:agent:w', agent_version: '1.0.0', principal: { principal_type: 'service', principal_id: 'urn:svc:w', authority_ref: null }, session_id: A.idStream('w')(), now: A.clock(Date.UTC(2026, 0, 1), 1000), id: A.idStream('wi') }); r.start(); r.append('tool_call', { tool_name: 't', parameters_hash: hash }); r.statement(scope); fn?.(r); r.close(); return r; };
  const edit = (scope, f) => { const r = mk(scope); f(r.records[2].action_detail); return A.checkLog(r.records.map((x) => ({ ...x }))); };
  const wide = { agent_ids: ['urn:agent:w'] }, pinned = { session_ids: [mk(wide).records[0].session_id] };
  const w = (res) => res.findings.filter((f) => f.id.startsWith('W:')).map((f) => [f.id, f.sev]);
  assert.deepEqual(w(edit(wide, () => {})), []); assert.deepEqual(w(edit(pinned, () => {})), []);
  assert.deepEqual(w(edit(wide, (d) => { d.record_count = 5; })), [['W:scope-wider', 'indeterminate']], 'five claimed, two held: the other three may be in another session');
  assert.deepEqual(w(edit(pinned, (d) => { d.record_count = 5; })), [['W:count', 'fail']], 'a scope naming this session alone is held whole');
  assert.deepEqual(w(edit(wide, (d) => { d.record_count = 1; })), [['W:count', 'fail']], 'fewer claimed than held is false in any scope');
  assert.deepEqual(w(edit(wide, (d) => { d.set_digest = hash; })), [['W:digest', 'fail']]);
});
test('§8.5 the set digest is accepted ordered by instant or by timestamp text, and says which', () => {
  // two records whose timestamps order differently as text and as instants (an offset), then a statement computed in the text order
  const base = A.recorder({ agent_id: 'urn:agent:o', agent_version: '1.0.0', principal: { principal_type: 'service', principal_id: 'urn:svc:o', authority_ref: null }, session_id: A.idStream('o')(), now: A.clock(Date.UTC(2026, 0, 1), 1000), id: A.idStream('oi') });
  base.start(); base.append('tool_call', { tool_name: 't', parameters_hash: hash }); base.append('tool_call', { tool_name: 'u', parameters_hash: hash });
  const recs = base.records; recs[1].timestamp = '2026-01-01T00:00:02.000+01:00'; recs[2].timestamp = '2026-01-01T00:00:09.000Z';   // by instant 1 is earlier than 0; by text it is later than 2? "…02.000+01:00" < "…09.000Z"
  for (let i = 1; i < recs.length; i++) recs[i].prev_hash = A.recordHash(recs[i - 1]);
  const scope = { agent_ids: ['urn:agent:o'] }, asOf = '2026-12-31T00:00:00Z';
  const a = A.completenessSet(recs, scope, Date.parse(asOf)), b = A.completenessSet(recs, scope, Date.parse(asOf), 'string');
  assert.notEqual(a.set_digest, b.set_digest, 'the orders differ on this set');
  for (const [pick, expect] of [[a, []], [b, [['W:order', 'info']]]]) {
    const log = recs.map((r) => ({ ...r })); const st = { ...log[0], record_id: A.idStream('so')(), timestamp: '2026-01-01T00:00:10.000Z', action_detail: { event: 'completeness_statement', scope, as_of: asOf, ...pick }, parent_record_id: log.at(-1).record_id, prev_hash: A.recordHash(log.at(-1)) };
    const res = A.checkLog([...log, st]); assert.deepEqual(res.findings.filter((f) => f.id.startsWith('W:')).map((f) => [f.id, f.sev]), expect);
  }
});

test('§8.4 a heartbeat gap is evidence of silence, a warning, and does not change the verdict', () => {
  const r = A.recorder({ agent_id: 'urn:agent:h', agent_version: '1.0.0', principal: { principal_type: 'service', principal_id: 'urn:svc:h', authority_ref: null }, session_id: A.idStream('h')(), now: A.clock(Date.UTC(2026, 0, 1), 9000), id: A.idStream('hi') });
  r.start({ heartbeat_interval_s: 1 }); r.append('lifecycle', { event: 'heartbeat' }); r.close();
  const res = A.checkLog(r.records); assert.deepEqual(res.findings.filter((f) => f.id === 'A:heartbeat').map((f) => [f.sev, f.rule, f.at]), [['warn', '§8.4', 1], ['warn', '§8.4', 2]]);
  assert.equal(res.verdict, 'pass'); assert.equal(A.prove(r.records, A.newTape(), {}).verdict === 'NONCONFORMANT', false);
});

test('§7.7 record_deleted is an accepted event, and any other unknown one is still refused', () => {
  assert.ok(A.ENUMS.event.includes('record_deleted'));
  const c = copyRun(approve); c.records[toolCallAt].action_type = 'lifecycle'; c.records[toolCallAt].action_detail = { event: 'made_up' };
  assert.ok(ids(chk(c.records), 'fail').includes('DT:event'));
});

// the survivors of the first gate of round two, each pinned
test('a scope naming no session at all is not a scope this log holds whole', () => {
  const r = A.recorder({ agent_id: 'urn:agent:w', agent_version: '1.0.0', principal: { principal_type: 'service', principal_id: 'urn:svc:w', authority_ref: null }, session_id: A.idStream('w2')(), now: A.clock(Date.UTC(2026, 0, 1), 1000), id: A.idStream('w2i') });
  r.start(); r.append('tool_call', { tool_name: 't', parameters_hash: hash }); r.statement({ session_ids: [] }); r.close();
  const recs = r.records.map((x) => ({ ...x, action_detail: { ...x.action_detail } })); recs[2].action_detail.record_count = 5;
  assert.deepEqual(A.checkLog(recs).findings.filter((f) => f.id.startsWith('W:')).map((f) => [f.id, f.sev]), [['W:scope-wider', 'indeterminate']]);
});
test('a deleted tool_call is not a deleted decision, and does not excuse missing evidence', () => {
  const c = withTomb(approve, toolCallAt), p = A.prove(c.records, c.tape, O(c.records, { gatedTools: ['payment_transfer'] }));
  assert.equal(p.reprove.summary.erased, 0); assert.equal(p.reprove.decisions.length, 1); assert.equal(p.verdict, 'TRUE');
  const forged = buildRun('r2-ung', signer), ung = TAMPERS.find((t) => t.id === 'ungrounded').apply(forged, signer), e = erase(ung, toolCallAt, signer), q = A.prove(e.records, e.tape, O(e.records));
  assert.ok(q.reprove.findings.some((f) => f.id === 'R:ungrounded') && !q.reprove.findings.some((f) => f.id === 'R:erased'), 'only a deleted tool_response excuses missing evidence');
  assert.equal(q.verdict, 'NOT-TRUE');
});
test('a stored prev_hash that is not a hash gives no session hash to compare, and no E:session-hash', () => {
  const c = copyRun(approve); c.records[2].prev_hash = 'zz';
  assert.equal(A.checkLog(c.records, O(c.records)).findings.some((f) => f.id === 'E:session-hash'), false);
  assert.ok(ids(chk(c.records), 'fail').includes('T:prev_hash'));
});
test('the set digest orders by instant by default and by the timestamp text when asked', () => {
  const r = A.recorder({ agent_id: 'urn:agent:o', agent_version: '1.0.0', principal: { principal_type: 'service', principal_id: 'urn:svc:o', authority_ref: null }, session_id: A.idStream('o2')(), now: A.clock(Date.UTC(2026, 0, 1), 1000), id: A.idStream('o2i') });
  r.start(); r.append('tool_call', { tool_name: 't', parameters_hash: hash }); r.append('tool_call', { tool_name: 'u', parameters_hash: hash });
  const recs = r.records; recs[1].timestamp = '2026-01-01T05:00:00.000+09:00'; recs[2].timestamp = '2026-01-01T03:00:00.000Z'; recs[0].timestamp = '2026-01-01T10:00:00.000Z';
  const scope = { agent_ids: ['urn:agent:o'] }, asOf = Date.parse('2026-12-31T00:00:00Z');
  const instant = [recs[1], recs[2], recs[0]], text = [recs[2], recs[1], recs[0]];   // by instant 1 (the evening before in UTC) < 2 < 0; by text 2 < 1 < 0
  assert.equal(A.completenessSet(recs, scope, asOf).set_digest, A.merkleRoot(instant)); assert.equal(A.completenessSet(recs, scope, asOf, 'instant').set_digest, A.merkleRoot(instant));
  assert.equal(A.completenessSet(recs, scope, asOf, 'string').set_digest, A.merkleRoot(text));
});
test('the runtime shows number literals as written, and a literal JSON cannot hold is still flagged', () => {
  assert.equal(A.parseJsonl('{"a":1}').lexicalChecked, true, 'this kernel is run on a runtime with JSON source text access (Node 22 and the browsers the page names)');
  assert.deepEqual(A.parseJsonl('{"n":1e999}').lexical.map((l) => [l.key, l.source]), [['n', '1e999']], 'a number that is not finite is not its own canonical form');
});
