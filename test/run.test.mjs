// run.mjs: the sealed run as a pure function. A small run is pinned here, so a change to what the run measures shows; the real run (60 runs) is made by scripts/run.mjs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execute, RUN_VERSION } from '../src/run.mjs';
import { TAMPERS } from '../src/scenario.mjs';
import { demoSigner, runJobs } from '../lib/node-crypto.mjs';

const signer = demoSigner('run-test');
const slim = (s) => ({ runs: s.runs, conformant: s.conformant, trueVerdict: s.trueVerdict, deterministic: s.deterministic, closedProtected: s.closedProtected, decisions: s.decisions, truncation: s.truncation, erasure: s.erasure, model: s.model, draftExample: s.draftExample, totals: s.totals,
  tamper: Object.fromEntries(Object.entries(s.tamper).map(([k, t]) => [k, [t.layer, t.applied, t.caught, t.named, t.chainOnlyAccepted, t.withAnchorCaught, t.withPinCaught, t.passedUnanchored]])) });
const small = execute({ signer, runJobs, n: 3 });

test('a run of three, pinned: every count the claims rule on', () => {
  assert.equal(small.v, RUN_VERSION); assert.equal(RUN_VERSION, 'aat-run/1'); assert.equal(small.n, 3);
  assert.deepEqual(slim(small.summary), {
    runs: 3, conformant: 3, trueVerdict: 3, deterministic: 3, closedProtected: 3, decisions: { approve: 2, reject: 1, escalate: 0 },
    truncation: { tried: 6, inconclusive: 6, neverComplete: 6, anchorCaught: 6 }, model: { claims: 18, caught: 18, named: 18, honestRederived: 3, honest: 3, altered: 3, alteredCaught: 3, undeclaredHeld: 3 },
    erasure: { tried: 3, verified: 3, reported: 3, trueAfter: 3, decisionTried: 3, decisionUnproven: 3 },
    draftExample: { checked: 7, verdict: 'fail', sessionIdNotUuid: 7, hashCutShort: 6 }, totals: { forgeriesApplied: 9, cases: 57 },
    tamper: { 'edit-field': ['chain', 3, 3, 3, 0, 0, 0, 0], 'delete-record': ['chain', 3, 3, 3, 0, 0, 0, 0], 'insert-record': ['chain', 3, 3, 3, 0, 0, 0, 0], reorder: ['chain', 3, 3, 3, 0, 0, 0, 0], 'edit-close': ['chain', 3, 3, 3, 0, 0, 0, 0], 'flip-signature': ['chain', 3, 3, 3, 0, 0, 0, 0],
      backdate: ['format', 3, 3, 3, 0, 0, 0, 0], 'drop-principal': ['format', 3, 3, 3, 0, 0, 0, 0], 'null-authority': ['format', 3, 3, 3, 0, 0, 0, 0], 'late-denial': ['format', 1, 1, 1, 0, 0, 0, 0], 'repeat-id': ['format', 3, 3, 3, 0, 0, 0, 0],
      'flip-decision': ['truth', 1, 1, 1, 1, 0, 0, 0], 'half-rewrite': ['truth', 3, 3, 3, 3, 0, 0, 0], 'approve-then-bigger': ['truth', 2, 2, 2, 2, 0, 0, 0], ungrounded: ['truth', 3, 3, 3, 3, 0, 0, 0],
      'tombstone-unsigned': ['erasure', 3, 3, 3, 0, 0, 0, 0], 'tombstone-wrong-hash': ['erasure', 3, 3, 3, 0, 0, 0, 0], 'number-real': ['number', 3, 3, 3, 0, 0, 0, 0], 'number-unsafe': ['number', 3, 3, 3, 0, 0, 0, 0], 'number-negative-zero': ['number', 3, 3, 3, 0, 0, 0, 0],
      'coordinated-rewrite': ['limit', 1, 0, 0, 0, 1, 0, 1], 'policy-swap': ['limit', 1, 0, 0, 0, 1, 1, 1] } });
  assert.deepEqual(Object.keys(small.summary.tamper), TAMPERS.map((t) => t.id));
});

test('the rows: one per falsification applied, in order, with the verdict, the plain check and the findings that failed', () => {
  assert.equal(small.rows.length, 57); assert.equal(small.rows.length, small.summary.totals.cases);
  assert.deepEqual(small.rows.slice(0, 3), [
    { seed: 'aac-0', tamper: 'edit-field', layer: 'chain', verdict: 'TAMPERED', chain: 'fail', ids: ['C:chain', 'G:bad'] },
    { seed: 'aac-0', tamper: 'delete-record', layer: 'chain', verdict: 'TAMPERED', chain: 'fail', ids: ['C:chain', 'C:parent', 'E:session-hash', 'E:count', 'R:ungrounded'] },
    { seed: 'aac-0', tamper: 'insert-record', layer: 'chain', verdict: 'TAMPERED', chain: 'fail', ids: ['U:nonce', 'C:chain', 'C:parent', 'G:bad', 'E:session-hash', 'E:count'] }]);
  for (const r of small.rows) { assert.match(r.seed, /^aac-[0-2]$/); assert.ok(['TAMPERED', 'NONCONFORMANT', 'NOT-TRUE', 'INDETERMINATE', 'TRUE'].includes(r.verdict)); assert.ok(Array.isArray(r.ids)); assert.equal(r.ids.length, new Set(r.ids).size, 'each finding once'); }
  const limit = small.rows.filter((r) => r.layer === 'limit'); assert.ok(limit.length === 2 && limit.every((r) => r.verdict === 'TRUE' && r.chain === 'pass' && r.ids.length === 0));
  const truth = small.rows.filter((r) => r.layer === 'truth'); assert.ok(truth.every((r) => r.chain === 'pass' && r.verdict === 'NOT-TRUE'));
});

test('the run is the same twice, whoever holds the key, and its seeds are aac-0, aac-1, aac-2', () => {
  const again = execute({ signer: demoSigner('another key'), runJobs, n: 3 });
  assert.deepEqual(again.summary, small.summary); assert.deepEqual(again.rows, small.rows);
  assert.deepEqual([...new Set(small.rows.map((r) => r.seed))], ['aac-0', 'aac-1', 'aac-2']);
  assert.equal(execute({ signer, runJobs, n: 0 }).summary.runs, 0);
});

test('a checker that never looks at a signature leaves every log unprotected, a checker that refuses them all breaks every log: and the numbers say so', () => {
  const none = execute({ signer, runJobs: () => [], n: 2 }).summary;
  assert.deepEqual([none.erasure.verified, none.erasure.reported], [2, 2], 'an unchecked signature is only information'); assert.equal(none.erasure.trueAfter, 2);
  assert.equal(none.conformant, 0, 'an unchecked signature is a finding, so the log is not clean'); assert.equal(none.trueVerdict, 2); assert.equal(none.closedProtected, 2);
  assert.deepEqual([none.tamper['flip-signature'].caught, none.tamper['flip-signature'].named, none.tamper['edit-close'].caught, none.tamper['edit-close'].chainOnlyAccepted], [2, 0, 0, 2]);
  const bad = execute({ signer, runJobs: (jobs) => jobs.map((j) => ({ at: j.at, ok: false })), n: 2 }).summary;
  assert.deepEqual([bad.conformant, bad.trueVerdict], [0, 0]); assert.equal(bad.erasure.verified, 0, 'a refused signature is not a verified deletion'); assert.equal(bad.tamper['edit-field'].named, 2);
});

test('a signer that signs differently each time makes runs that are not the same twice, and the count says so', () => {
  let n = 0; const wobble = { ...signer, sign: (m) => { const s = signer.sign(m); s[0] ^= (n++ & 1) ? 1 : 0; return s; } };
  const s = execute({ signer: wobble, runJobs, n: 2 }).summary;
  assert.equal(s.deterministic, 0); assert.equal(s.runs, 2);
});
