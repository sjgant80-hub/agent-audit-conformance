import { test } from 'node:test';
import assert from 'node:assert/strict';
import K from '../src/claims.mjs';

const tamper = (layer, ids, over = {}) => Object.fromEntries(ids.map((id) => [id, { layer, applied: 10, caught: 10, named: 10, chainOnlyAccepted: layer === 'truth' ? 10 : 0, withAnchorCaught: 0, withPinCaught: 0, passedUnanchored: 0, ...over[id] }]));
const good = () => ({ summary: {
  runs: 60, conformant: 60, trueVerdict: 60, deterministic: 60, closedProtected: 60, decisions: { approve: 40, reject: 10, escalate: 10 },
  tamper: { ...tamper('chain', ['edit-field', 'delete-record', 'insert-record', 'reorder', 'edit-close', 'flip-signature']), ...tamper('format', ['backdate', 'drop-principal', 'null-authority', 'late-denial', 'repeat-id']),
    ...tamper('truth', ['flip-decision', 'half-rewrite', 'approve-then-bigger', 'ungrounded']), ...tamper('erasure', ['tombstone-unsigned', 'tombstone-wrong-hash']), ...tamper('number', ['number-real', 'number-unsafe', 'number-negative-zero']),
    ...tamper('limit', ['coordinated-rewrite', 'policy-swap'], { 'coordinated-rewrite': { caught: 0, named: 0, withAnchorCaught: 10, passedUnanchored: 10 }, 'policy-swap': { caught: 0, named: 0, withAnchorCaught: 10, withPinCaught: 10, passedUnanchored: 10 } }) },
  truncation: { tried: 120, inconclusive: 120, neverComplete: 120, anchorCaught: 120 },
  erasure: { tried: 60, verified: 60, reported: 60, trueAfter: 60, decisionTried: 60, decisionUnproven: 60 },
  model: { claims: 360, caught: 360, named: 360, honest: 60, honestRederived: 60, altered: 60, alteredCaught: 60, undeclaredHeld: 60 },
  draftExample: { checked: 7, verdict: 'fail', sessionIdNotUuid: 7, hashCutShort: 6 },
} });
const by = (run) => Object.fromEntries(K.verdicts(run).map((v) => [v.id, v]));
const mut = (fn) => { const r = good(); fn(r.summary); return by(r); };

test('with no run every claim is pending: never passed, never failed, by default', () => {
  for (const bad of [null, undefined, 7, 'x', {}, [], { summary: {} }, { summary: { runs: 0, tamper: {} } }, { summary: { runs: 60 } }, { summary: { runs: 60, tamper: null } }, { summary: { runs: -1, tamper: {} } }, { summary: { runs: 1.5, tamper: {} } }]) {
    assert.deepEqual(K.verdicts(bad).map((v) => v.pass), Array(10).fill(null), JSON.stringify(bad)); assert.deepEqual(K.receipts(bad), []);
    for (const v of K.verdicts(bad)) assert.equal(v.result, 'the run has not been made');
  }
  assert.deepEqual(K.verdicts(null).map((v) => [v.id, v.name, v.bar]), K.CLAIMS.map((c) => [c.id, c.name, c.bar]));
  assert.deepEqual(K.CLAIMS.map((c) => c.id), ['A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7', 'A8', 'A9', 'D1']);
});

test('a whole good run: every claim passes but D1, the draft\'s own example, which fails and is kept', () => {
  const v = by(good());
  for (const id of ['A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7', 'A8', 'A9']) assert.equal(v[id].pass, true, id);
  assert.equal(v.D1.pass, false);
  assert.match(v.A1.result, /60 of 60 runs checked clean, 60 re-ran TRUE, 60 ended in a signed close, 60 came out the same twice; decisions: 40 approve, 10 reject, 10 escalate/);
  assert.match(v.A2.result, /edit-field 10\/10, delete-record 10\/10/);
  assert.match(v.A4.result, /of 40 falsified logs the conformance check alone accepted 40; re-running caught 40, by the named finding 40/);
  assert.match(v.A5.result, /20 coordinated rewrites: 20 passed as TRUE with no anchor \(the limit, measured\); 20 caught with the head anchored; of 10 policy swaps, 10 caught with the policy pinned/);
  assert.match(v.A6.result, /120 cut tails: 120 reported inconclusive, 120 never reported complete, 120 caught/);
  assert.match(v.A7.result, /360 of 360 open closures refused \(360 naming the missing piece\); 60 of 60 whole closures re-run to the recorded digest; 60 of 60 altered outputs refused; 60 of 60 undeclared/);
  assert.match(v.A8.result, /60 of 60 lawful deletions verified clean \(60 reported the erasure, 60 still re-ran TRUE\); 60 of 60 deleted decisions held as unproven; forged: tombstone-unsigned 10\/10, tombstone-wrong-hash 10\/10/);
  assert.match(v.A9.result, /reported indeterminate, by the named check: number-real 10\/10, number-unsafe 10\/10, number-negative-zero 10\/10/);
  assert.match(v.D1.result, /the check says fail for a log of 7 records.*7 records with a session_id that is not a UUID, 6 with a prev_hash/);
  assert.equal(mut((s) => { s.draftExample.verdict = 'pass'; }).D1.pass, true);
  assert.equal(mut((s) => { s.draftExample.checked = 0; s.draftExample.verdict = 'pass'; }).D1.pass, false);
});

test('A1: one run short, one run not true, one not the same twice, one not signed, or too few of a decision, fails', () => {
  for (const k of ['conformant', 'trueVerdict', 'deterministic', 'closedProtected']) assert.equal(mut((s) => { s[k] = 59; }).A1.pass, false, k);
  for (const k of ['approve', 'reject', 'escalate']) { assert.equal(mut((s) => { s.decisions[k] = 4; }).A1.pass, false, `${k} 4`); assert.equal(mut((s) => { s.decisions[k] = 5; }).A1.pass, true, `${k} 5`); }
  assert.equal(mut((s) => { s.runs = 0; }).A1.pass, null);
  assert.equal(mut((s) => { delete s.decisions; }).A1.pass, false);
});

test('A2 and A3: every falsification of the layer, applied, caught, and caught by the named check', () => {
  for (const [id, layerIds] of [['A2', ['edit-field', 'delete-record', 'insert-record', 'reorder', 'edit-close', 'flip-signature']], ['A3', ['backdate', 'drop-principal', 'null-authority', 'late-denial', 'repeat-id']]]) {
    for (const t of layerIds) {
      assert.equal(mut((s) => { s.tamper[t].caught = 9; })[id].pass, false, `${id} ${t} caught`);
      assert.equal(mut((s) => { s.tamper[t].named = 9; })[id].pass, false, `${id} ${t} named`);
      assert.equal(mut((s) => { s.tamper[t].applied = 0; s.tamper[t].caught = 0; s.tamper[t].named = 0; })[id].pass, false, `${id} ${t} never applied`);
      assert.equal(mut((s) => { delete s.tamper[t]; })[id].pass, false, `${id} ${t} missing`);
    }
    assert.equal(mut((s) => { s.tamper.extra = { layer: id === 'A2' ? 'chain' : 'format', applied: 1, caught: 1, named: 1 }; })[id].pass, false, 'a layer with an extra case is not the registered one');
  }
});

test('A4: the conformance check alone must have accepted all of them, and re-running must have caught all of them by name', () => {
  for (const t of ['flip-decision', 'half-rewrite', 'approve-then-bigger', 'ungrounded']) {
    for (const k of ['caught', 'named', 'chainOnlyAccepted']) assert.equal(mut((s) => { s.tamper[t][k] = 9; }).A4.pass, false, `${t} ${k}`);
    assert.equal(mut((s) => { s.tamper[t].applied = 0; s.tamper[t].caught = 0; s.tamper[t].named = 0; s.tamper[t].chainOnlyAccepted = 0; }).A4.pass, false, `${t} none applied`);
  }
  assert.equal(mut((s) => { delete s.tamper.ungrounded; }).A4.pass, false);
});

test('A8: a lawful deletion must verify clean and re-run, a deleted decision must be held, a forged tombstone must be caught by name', () => {
  for (const k of ['verified', 'reported', 'trueAfter', 'decisionUnproven']) assert.equal(mut((s) => { s.erasure[k] = 59; }).A8.pass, false, k);
  for (const k of ['tried', 'decisionTried']) assert.equal(mut((s) => { s.erasure[k] = 59; }).A8.pass, false, k);
  assert.equal(mut((s) => { s.erasure = { tried: 0, verified: 0, reported: 0, trueAfter: 0, decisionTried: 0, decisionUnproven: 0 }; }).A8.pass, false, 'no erasures tried is no pass');
  assert.equal(mut((s) => { delete s.erasure; }).A8.pass, false);
  for (const t of ['tombstone-unsigned', 'tombstone-wrong-hash']) {
    assert.equal(mut((s) => { s.tamper[t].caught = 9; }).A8.pass, false, `${t} caught`); assert.equal(mut((s) => { s.tamper[t].named = 9; }).A8.pass, false, `${t} named`);
    assert.equal(mut((s) => { s.tamper[t].applied = 0; s.tamper[t].caught = 0; s.tamper[t].named = 0; }).A8.pass, false, `${t} never applied`); assert.equal(mut((s) => { delete s.tamper[t]; }).A8.pass, false, `${t} missing`);
  }
  assert.equal(mut((s) => { s.tamper.extra = { layer: 'erasure', applied: 1, caught: 1, named: 1 }; }).A8.pass, false);
});

test('A9: a number outside the profile gets no verdict, every kind, caught by name', () => {
  for (const t of ['number-real', 'number-unsafe', 'number-negative-zero']) {
    assert.equal(mut((s) => { s.tamper[t].caught = 9; }).A9.pass, false, `${t} caught`); assert.equal(mut((s) => { s.tamper[t].named = 9; }).A9.pass, false, `${t} named`);
    assert.equal(mut((s) => { s.tamper[t].applied = 0; s.tamper[t].caught = 0; s.tamper[t].named = 0; }).A9.pass, false, `${t} never applied`); assert.equal(mut((s) => { delete s.tamper[t]; }).A9.pass, false, `${t} missing`);
  }
  assert.equal(mut((s) => { s.tamper.extra = { layer: 'number', applied: 1, caught: 1, named: 1 }; }).A9.pass, false);
});

test('A5: unanchored passes are the measured limit, not a failure; an uncaught anchored rewrite or an unpinned swap is', () => {
  assert.equal(mut((s) => { s.tamper['coordinated-rewrite'].passedUnanchored = 0; }).A5.pass, true, 'if the limit did not show, the claim is still about the anchor');
  for (const t of ['coordinated-rewrite', 'policy-swap']) { assert.equal(mut((s) => { s.tamper[t].withAnchorCaught = 9; }).A5.pass, false, t); assert.equal(mut((s) => { s.tamper[t].applied = 0; s.tamper[t].withAnchorCaught = 0; }).A5.pass, false, `${t} none`); }
  assert.equal(mut((s) => { s.tamper['policy-swap'].withPinCaught = 9; }).A5.pass, false);
  assert.equal(mut((s) => { delete s.tamper['policy-swap']; }).A5.pass, false);
  assert.equal(mut((s) => { delete s.tamper['coordinated-rewrite']; }).A5.pass, false);
  assert.equal(mut((s) => { s.tamper['coordinated-rewrite'].withPinCaught = 0; }).A5.pass, true, 'a pin only matters for the policy swap');
});

test('A6: a cut tail must never be called complete, always inconclusive, always caught with the head anchored', () => {
  for (const k of ['inconclusive', 'neverComplete', 'anchorCaught']) assert.equal(mut((s) => { s.truncation[k] = 119; }).A6.pass, false, k);
  assert.equal(mut((s) => { s.truncation = { tried: 0, inconclusive: 0, neverComplete: 0, anchorCaught: 0 }; }).A6.pass, false);
  assert.equal(mut((s) => { delete s.truncation; }).A6.pass, false);
});

test('A7: every open closure refused and named, the whole one re-run, the altered one refused, the undeclared one held', () => {
  for (const k of ['caught', 'named']) assert.equal(mut((s) => { s.model[k] = 359; }).A7.pass, false, k);
  assert.equal(mut((s) => { s.model.honestRederived = 59; }).A7.pass, false); assert.equal(mut((s) => { s.model.alteredCaught = 59; }).A7.pass, false); assert.equal(mut((s) => { s.model.undeclaredHeld = 59; }).A7.pass, false);
  assert.equal(mut((s) => { s.model.claims = 0; s.model.caught = 0; s.model.named = 0; }).A7.pass, false);
  assert.equal(mut((s) => { s.model.honest = 0; s.model.honestRederived = 0; }).A7.pass, false);
  assert.equal(mut((s) => { s.model.altered = 0; s.model.alteredCaught = 0; }).A7.pass, false);
  assert.equal(mut((s) => { delete s.model; }).A7.pass, false);
});

test('a count that is not a count reads as none, in the words too', () => {
  assert.match(mut((s) => { s.conformant = -1; }).A1.result, /^0 of 60 runs checked clean/);
});

test('receipts: the page\'s numbers are counts of the run', () => {
  assert.deepEqual(K.receipts(good()), [
    { was: '40', now: '40', label: 'of 40 falsified logs whose chain and signatures all held: accepted by the conformance check alone, then caught by re-running' },
    { was: '0', now: '20', label: 'of 20 coordinated rewrites: caught with nothing anchored, then with the head anchored' },
    { was: '0', now: '60', label: 'the draft\'s own example passes the check (0 is no), then of 60 logs the recorder wrote, that check clean' },
  ]);
  const passing = good(); passing.summary.draftExample.verdict = 'pass'; assert.equal(K.receipts(passing)[2].was, '1');
  const none = good(); delete none.summary.draftExample; assert.equal(K.receipts(none)[2].was, '0');
  const empty = good(); empty.summary.draftExample = { checked: 0, verdict: 'pass' }; assert.equal(K.receipts(empty)[2].was, '0', 'a pass over no records is no pass');
  const caught = good(); caught.summary.tamper['coordinated-rewrite'].passedUnanchored = 3; assert.equal(K.receipts(caught)[1].was, '7');
  assert.doesNotThrow(() => K.verdicts({ summary: { runs: 5, tamper: { a: null, b: 5, c: 'x' } } }));
});

test('the claims file writes CLAIMS.md exactly', async () => {
  const { render } = await import('../scripts/claims-md.mjs');
  const md = render(); for (const c of K.CLAIMS) assert.ok(md.includes(c.bar.charAt(0).toUpperCase() + c.bar.slice(1)), c.id);
});
