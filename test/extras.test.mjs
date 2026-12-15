// JSONL (§10.1, §10.4), completeness statements (§8.5), and the fields that are carried and not validated.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as A from '../src/aat.mjs';
import { demoSigner, runJobs } from '../lib/node-crypto.mjs';

const hash = 'a'.repeat(64);
const L2 = (sg) => ({ signer: sg, trust_level: 'L2', recording_component: 'urn:gw:x', nonce: ((n) => () => n().replace(/-/g, ''))(A.idStream('n')), principal: { principal_type: 'service', principal_id: 'urn:svc:x', authority_ref: 'urn:authz:x' } });
const mk = (extra = {}, more = () => {}) => {
  const r = A.recorder({ agent_id: 'urn:agent:x', agent_version: '1.0.0', principal: { principal_type: 'service', principal_id: 'urn:svc:x', authority_ref: null }, session_id: A.idStream('s')(),
    now: A.clock(Date.UTC(2026, 0, 1), 1000), id: A.idStream('i'), ...extra });
  r.start(); more(r); return r;
};
const ids = (res, sev) => res.findings.filter((f) => !sev || f.sev === sev).map((f) => f.id);

test('parseJsonl: one record a line, any line ending, a byte-order mark and blank lines tolerated, a bad line named and not fatal', () => {
  const two = A.parseJsonl('{"a":1}\n{"b":2}\n'); assert.deepEqual([two.records, two.errors, two.lexical], [[{ a: 1 }, { b: 2 }], [], []]); assert.equal(typeof two.lexicalChecked, 'boolean');
  assert.deepEqual(A.parseJsonl('{"a":1}\r\n{"b":2}\r\n').records, [{ a: 1 }, { b: 2 }]);
  assert.deepEqual(A.parseJsonl('﻿{"a":1}').records, [{ a: 1 }]);
  assert.deepEqual(A.parseJsonl('{"a":1}\n\n   \n{"b":2}').records, [{ a: 1 }, { b: 2 }]);
  const bad = A.parseJsonl('{"a":1}\n\nnot json\n{"b":2}\n{'); assert.deepEqual(bad.records, [{ a: 1 }, { b: 2 }]); assert.deepEqual(bad.errors, [{ line: 3, msg: 'not valid JSON' }, { line: 5, msg: 'not valid JSON' }]);
  assert.deepEqual([A.parseJsonl('').records, A.parseJsonl('').errors], [[], []]);
  for (const v of [null, undefined, 5, {}, []]) assert.deepEqual(A.parseJsonl(v), { records: [], errors: [{ line: 0, msg: 'not text' }], lexical: [], lexicalChecked: false });
  assert.deepEqual(A.parseJsonl('{"a":1}\r').records, [{ a: 1 }], 'a lone trailing carriage return');
  assert.deepEqual(A.parseJsonl('﻿﻿{"a":1}').errors.length, 1, 'only one mark is a mark');
});

test('toJsonl writes each record in JCS, so reading it back gives the same record hashes', () => {
  const r = mk({}, (x) => { x.append('decision', { decision_type: 'z', b: 1, a: [2, { y: 1, x: 2 }] }); x.close(); });
  const text = A.toJsonl(r.records), lines = text.split('\n');
  assert.equal(lines.length, r.records.length + 1); assert.equal(lines.at(-1), ''); assert.ok(text.endsWith('\n'));
  assert.equal(lines[1], A.jcs(r.records[1]));
  const back = A.parseJsonl(text); assert.deepEqual(back.errors, []);
  assert.deepEqual(back.records.map(A.recordHash), r.records.map(A.recordHash));
  assert.equal(A.checkLog(back.records).verdict, 'pass');
  assert.equal(A.toJsonl([]), '\n');
});

const R = (ts, over = {}) => ({ timestamp: ts, agent_id: 'urn:agent:a', session_id: 's1', prev_hash: null, n: ts, ...over });
test('completenessSet: the in-scope records, counted and rooted, in the order the draft gives', () => {
  const recs = [R('2026-01-01T00:00:03.000Z', { prev_hash: 'bb', k: 'late' }), R('2026-01-01T00:00:01.000Z', { prev_hash: 'aa', k: 'one-a' }), R('2026-01-01T00:00:01.000Z', { prev_hash: null, k: 'one-null' }), R('2026-01-01T00:00:02.000Z', { prev_hash: 'zz', k: 'two' })];
  const sc = { agent_ids: ['urn:agent:a'] }, asOf = A.tsMs('2026-01-01T00:00:10Z'), got = A.completenessSet(recs, sc, asOf);
  const order = ['one-null', 'one-a', 'two', 'late'].map((k) => recs.find((r) => r.k === k));
  assert.deepEqual(got, { record_count: 4, set_digest: A.merkleRoot(order) });
  assert.notEqual(got.set_digest, A.merkleRoot(recs), 'the order is by timestamp and then prev_hash, null first');
  assert.equal(A.completenessSet([...recs].reverse(), sc, asOf).set_digest, got.set_digest, 'whatever order the log held them in');
  const f = (scope, a = asOf) => A.completenessSet(recs, scope, a).record_count;
  assert.equal(f({ agent_ids: ['urn:agent:other'] }), 0); assert.equal(f({ agent_ids: ['urn:agent:a', 'x'] }), 4);
  assert.equal(f({ session_ids: ['s1'] }), 4); assert.equal(f({ session_ids: ['s2'] }), 0);
  assert.equal(f({ from: '2026-01-01T00:00:02Z' }), 2, 'from is inclusive'); assert.equal(f({ from: '2026-01-01T00:00:02.001Z' }), 1);
  assert.equal(f({ to: '2026-01-01T00:00:02Z' }), 3, 'to is inclusive'); assert.equal(f({ to: '2026-01-01T00:00:01.999Z' }), 2);
  assert.equal(f({ agent_ids: ['urn:agent:a'] }, A.tsMs('2026-01-01T00:00:02Z')), 3, 'as_of is inclusive'); assert.equal(f({ agent_ids: ['urn:agent:a'] }, A.tsMs('2026-01-01T00:00:01.999Z')), 2);
  assert.equal(f({ agent_ids: ['urn:agent:a'], from: '2026-01-01T00:00:02Z', to: '2026-01-01T00:00:02Z' }), 1);
  assert.deepEqual(A.completenessSet([], sc, asOf), { record_count: 0, set_digest: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' });
  assert.equal(A.completenessSet([null, 5, 'x', ...recs.slice(0, 1)], sc, asOf).record_count, 1);
  assert.equal(A.completenessSet([R('bad')], sc, asOf).record_count, 0, 'a record with no readable time is in no scope');
});

test('a completeness statement the recorder writes is the one the checker accepts, signed or not', () => {
  const r = mk({}, (x) => { x.append('tool_call', { tool_name: 't', parameters_hash: hash }); x.statement({ session_ids: [x.records[0].session_id] }); x.close(); });
  const s = r.records[2].action_detail;
  assert.deepEqual([s.event, s.record_count, s.scope.session_ids.length, s.as_of], ['completeness_statement', 2, 1, r.records[1].timestamp]);
  assert.equal(s.set_digest, A.merkleRoot(r.records.slice(0, 2).sort((a, b) => 0)));
  assert.deepEqual(ids(A.checkLog(r.records), 'fail'), []);
  const sg = demoSigner('stmt'), keys = { [sg.kid]: sg.jwk };
  const signed = mk(L2(sg), (x) => { x.statement({ agent_ids: ['urn:agent:x'] }); x.close(); });
  const res = A.checkLog(signed.records, { keys, sigResults: runJobs(A.signatureJobs(signed.records, keys)) }); assert.deepEqual(res.findings, []);
  const explicit = mk({}, (x) => x.statement({ agent_ids: ['urn:agent:x'] }, '2026-01-01T00:00:00.000Z')); assert.equal(explicit.records[1].action_detail.record_count, 1);
  assert.equal(explicit.records[1].action_detail.as_of, '2026-01-01T00:00:00.000Z');
});

test('§8.5 a false or malformed completeness statement fails, with the reason', () => {
  const log = (fn) => { const r = mk({}, (x) => { x.append('tool_call', { tool_name: 't', parameters_hash: hash }); x.statement({ agent_ids: ['urn:agent:x'] }); }); fn(r.records[2].action_detail); r.records.slice(3); return A.checkLog(r.records.map((x) => ({ ...x }))); };
  // the edits are made after the chain is built, so the chain itself is broken too; only the statement's own findings are read
  const w = (fn) => log(fn).findings.filter((f) => f.id.startsWith('W:'));
  assert.deepEqual(w(() => {}), []);
  assert.deepEqual(w((d) => { d.record_count = 5; }).map((f) => [f.id, f.sev]), [['W:scope-wider', 'indeterminate']], 'a scope that is not this session alone may reach records held elsewhere');
  assert.match(w((d) => { d.record_count = 5; })[0].msg, /counts 5 records and this log holds 2/);
  assert.deepEqual(w((d) => { d.record_count = 1; }).map((f) => f.id), ['W:count']); assert.match(w((d) => { d.record_count = 1; })[0].msg, /counts 1 records and the log holds 2/);
  assert.deepEqual(w((d) => { d.set_digest = hash; }).map((f) => f.id), ['W:digest']);
  for (const bad of [undefined, null, {}, [], 'x', { agent_ids: 'x' }, { agent_ids: [1] }, { session_ids: {} }, { from: 'no' }, { to: 5 }, { other: 1 }]) assert.deepEqual(w((d) => { if (bad === undefined) delete d.scope; else d.scope = bad; }).map((f) => f.id), ['W:scope'], JSON.stringify(bad));
  for (const [k, v] of [['as_of', 'no'], ['as_of', undefined], ['record_count', -1], ['record_count', 1.5], ['record_count', '2'], ['set_digest', 'xyz'], ['set_digest', undefined], ['set_digest_alg', 'sha-1']]) assert.deepEqual(w((d) => { if (v === undefined) delete d[k]; else d[k] = v; }).map((f) => f.id), ['W:fields'], `${k} ${v}`);
  assert.deepEqual(w((d) => { d.set_digest_alg = 'sha-256-merkle'; }), []);
  const sg = demoSigner('stmt2'), keys = { [sg.kid]: sg.jwk };
  const mixed = mk(L2(sg), (x) => { x.statement({ agent_ids: ['urn:agent:x'] }); });
  const stripped = mixed.records.map((x) => ({ ...x })); delete stripped[1].signature;
  assert.ok(ids(A.checkLog(stripped, { keys }), 'fail').includes('W:unsigned'));
  assert.equal(ids(A.checkLog(mixed.records, { keys }), 'fail').includes('W:unsigned'), false);
  assert.equal(A.checkLog(mk({}, (x) => x.statement({ agent_ids: ['urn:agent:x'] })).records).findings.some((f) => f.id === 'W:unsigned'), false, 'an unsigned log needs no signed statement');
});

test('an attestation or a timestamp token is carried and said to be unchecked, never passed', () => {
  const r = mk({}, (x) => x.append('tool_call', { tool_name: 't', parameters_hash: hash }, 'success', 'post_execution', { platform_attestation: { format: 'ear', result: 'x', bound_value: hash }, external_timestamp: { tsa_url: 'u', token: 't', anchored_at: 'a' } }));
  const res = A.checkLog(r.records), v = res.findings.filter((f) => f.id.startsWith('V:'));
  assert.deepEqual(v.map((f) => [f.id, f.sev, f.at]), [['V:platform_attestation', 'info', 1], ['V:external_timestamp', 'info', 1]]);
  assert.equal(res.verdict, 'pass');
  assert.equal(A.checkLog(mk().records).findings.filter((f) => f.id.startsWith('V:')).length, 0);
});

test('a completeness statement over nothing is a statement of zero, and is accepted', () => {
  const r = mk({}, (x) => { x.append('tool_call', { tool_name: 't', parameters_hash: hash }); x.statement({ session_ids: ['no-such-session'] }); });
  const d = r.records[2].action_detail; assert.deepEqual([d.record_count, d.set_digest], [0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']);
  assert.deepEqual(A.checkLog(r.records).findings.filter((f) => f.id.startsWith('W:')), []);
});
