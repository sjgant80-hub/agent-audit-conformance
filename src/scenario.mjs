// scenario.mjs — made-up agent runs and the ways to falsify them. Pure and seeded: the same seed is the same run, byte for byte.
// Everything here is SYNTHETIC: a payments agent for a bank that does not exist (example domains only), paying people who do not exist.
//
//   POLICY                       the decision rules the agent runs under (aat-policy/1)
//   buildRun(seed, signer?, level?) → { seed, records, tape, policy, request, decision, rule }   one honest run: level 'L2' (independent recorder, signed when a signer is given) or 'L1' (the agent records itself)
//   reseal(records, from, signer?) → records with prev_hash, session_hash, record_count and signatures made good again from `from` on
//                                what an insider who holds the recorder's key does after editing: the chain and every signature hold
//   TAMPERS                      the falsifications: { id, layer, name, applies(run), apply(run, signer) → { records, tape }, expect }
//   copyRun(run)                 a deep copy, so a falsification never touches the honest run
import { sha256 } from '../vendor/light/sha256.mjs';
import { recorder, idStream, clock, newTape, tapePut, digestOf, recordHash, sessionHash, signedMaterial, b64uEncode, decide, utf8, DECISIONS } from './aat.mjs';

export const AGENT = 'urn:agent:payments.bank.example';
export const RECORDER = 'urn:gateway:recorder.bank.example';
export const POLICY = Object.freeze({
  v: 'aat-policy/1', id: 'payment-policy', version: '1.0.0', default: 'approve',
  rules: [
    { id: 'R1-sanctions', when: { not: { path: 'evidence.sanctions.result', op: 'eq', value: 'clear' } }, then: 'reject' },
    { id: 'R2-currency', when: { not: { path: 'request.currency', op: 'in', value: ['GBP', 'EUR'] } }, then: 'reject' },
    { id: 'R3-limit', when: { path: 'request.amount_minor', op: 'gt', value: 1000000 }, then: 'escalate' },
  ],
});
export const LAX_POLICY = Object.freeze({ ...POLICY, id: 'payment-policy-lax', rules: [] });

const pick = (seed, k, mod) => { const d = sha256(utf8(`${seed}/${k}`)); return ((d[0] << 8) | d[1]) % mod; };
const copy = (x) => JSON.parse(JSON.stringify(x));
export const copyRun = (run) => ({ ...run, records: copy(run.records), tape: copy(run.tape) });

// §9.3: the deletion of one record under GDPR Art 17, as the draft describes it. The record keeps its id, time, parent and prev_hash; its content goes; the hash of
// what it was is carried as tombstone_hash; in a signed chain the deleting authority signs the tombstone itself (here the same demo key, as a stand-in).
export function tombstoneOf(rec, signer = null, { hashOf = recordHash(rec) } = {}) {
  const t = { record_id: rec.record_id, timestamp: rec.timestamp, agent_id: rec.agent_id, agent_version: rec.agent_version, principal: rec.principal, session_id: rec.session_id,
    action_type: 'lifecycle', action_detail: { event: 'record_deleted', deletion_reason: 'gdpr_art17', deleted_at: '2026-12-08T10:00:00Z', original_action_type: rec.action_type },
    outcome: 'success', trust_level: rec.trust_level, record_phase: rec.record_phase, parent_record_id: rec.parent_record_id, prev_hash: rec.prev_hash, tombstone_hash: hashOf };
  for (const k of ['recording_component', 'nonce', 'sequence_number']) if (k in rec) t[k] = rec[k];
  if (signer) { t.sig_alg = signer.alg; t.signer_kid = signer.kid; t.signature = b64uEncode(signer.sign(signedMaterial(t))); }
  return t;
}
// the honest erasure of one record (by position), signed by `signer`
export const erase = (run, at, signer = null, o) => { const c = copyRun(run); c.records[at] = tombstoneOf(c.records[at], signer, o); return { records: c.records, tape: c.tape }; };

export function buildRun(seed, signer = null, level = 'L2') {
  const rec = recorder({
    agent_id: AGENT, agent_version: '2.1.0', session_id: idStream(`${seed}/session`)(), trust_level: level, recording_component: level === 'L2' ? RECORDER : null, signer,
    principal: { principal_type: 'human', principal_id: 'urn:role:treasury-approver.bank.example', authority_ref: 'urn:authz:bank.example:treasury-mandate-7' },
    now: clock(Date.UTC(2026, 11, 1, 9, 0, 0) + pick(seed, 'start', 50000) * 1000, 250), id: idStream(`${seed}/ids`), nonce: ((n) => () => n().replace(/-/g, ''))(idStream(`${seed}/nonce`)),
  });
  const tape = newTape(), polHash = tapePut(tape, POLICY);
  const currency = ['GBP', 'GBP', 'GBP', 'EUR', 'EUR', 'USD'][pick(seed, 'cur', 6)];
  const request = { kind: 'payment', beneficiary: `urn:payee:made-up-${pick(seed, 'payee', 900) + 100}`, currency, amount_minor: (pick(seed, 'amt', 200) + 1) * 12500 };
  const sanctions = { kind: 'sanctions', result: pick(seed, 'sanc', 5) === 0 ? 'match' : 'clear', list_version: '2026-12-01', subject: request.beneficiary };
  rec.start({ config_hash: digestOf({ agent: AGENT, policy: polHash }), recording_mode: level === 'L2' ? 'independent' : 'self', ...(level === 'L2' ? { recording_component_id: RECORDER } : {}), enabled_tools: ['sanctions_check', 'payment_transfer'] });
  const call = rec.append('tool_call', { tool_name: 'sanctions_check', parameters_hash: tapePut(tape, { subject: request.beneficiary }) }, 'success', 'pre_execution');
  const respHash = tapePut(tape, sanctions);
  rec.append('tool_response', { tool_name: 'sanctions_check', response_hash: respHash, parent_call_id: call.record_id }, 'success', 'post_execution');
  const input = { request, evidence_refs: [respHash] }, inputHash = tapePut(tape, input);
  const got = decide(POLICY, { request, evidence: { sanctions } });
  const dec = rec.append('decision', { decision_type: got.decision, policy_ref: `sha256:${polHash}`, rederive: 'policy/1', output_digest: digestOf({ decision: got.decision, rule: got.rule }) }, DECISIONS[got.decision], 'pre_execution', { input_hash: inputHash });
  if (got.decision === 'approve') {
    const pay = rec.append('tool_call', { tool_name: 'payment_transfer', parameters_hash: tapePut(tape, request), authorization_record_id: dec.record_id }, 'success', 'post_execution');
    rec.append('tool_response', { tool_name: 'payment_transfer', response_hash: tapePut(tape, { kind: 'payment_receipt', status: 'settled', ref: `made-up-${pick(seed, 'ref', 90000) + 10000}` }), parent_call_id: pay.record_id }, 'success', 'post_execution');
  } else if (got.decision === 'escalate') rec.append('escalation', { escalation_reason: 'policy_requires_human', escalation_target: 'urn:role:treasury-approver.bank.example' }, 'escalated', 'pre_execution');
  rec.close({ trigger: 'task_complete' });
  return { seed, records: rec.records, tape, policy: POLICY, request, decision: got.decision, rule: got.rule };
}

// what an insider with the recorder's key does after an edit: make everything from `from` on hold together again
export function reseal(records, from, signer = null) {
  const last = records.length - 1;
  for (let i = Math.max(from, 0); i <= last; i++) {
    const r = records[i];
    if (i > 0) { r.parent_record_id = records[i - 1].record_id; r.prev_hash = recordHash(records[i - 1]); }
    if (i === last && r.action_detail.event === 'session_end') { r.action_detail.session_hash = sessionHash(records.slice(0, last)); r.action_detail.record_count = records.length; }
    if (signer) { delete r.signature; r.sig_alg = signer.alg; r.signer_kid = signer.kid; r.signature = b64uEncode(signer.sign(signedMaterial(r))); }
  }
  return records;
}

const at = (run, f) => run.records.findIndex(f);
const decisionAt = (run) => at(run, (r) => r.action_type === 'decision');
const sealed = (run, fn, from = 0) => (signer) => { const c = copyRun(run); fn(c); reseal(c.records, from, signer); return { records: c.records, tape: c.tape }; };
// each: layer 'chain' (edits the chain catches), 'format' (a re-sealed log that is not the format), 'truth' (a re-sealed log that lies about what a rule gives),
// 'limit' (a coordinated rewrite: consistent from end to end, which only an anchor or a pinned policy can catch),
// 'erasure' (a forged deletion: §9.3 lets a record be replaced by a tombstone, so a forgery must be told from the real thing),
// 'number' (a re-sealed log carrying a number outside the §6.1 profile: no verdict is given, it is INDETERMINATE)
export const TAMPERS = [
  { id: 'edit-field', layer: 'chain', name: 'edit one field, leave the chain', applies: () => true, expect: ['C:chain'], apply: (run) => { const c = copyRun(run); c.records[1].action_detail.tool_name = 'balance_query'; return { records: c.records, tape: c.tape }; } },
  { id: 'delete-record', layer: 'chain', name: 'delete a record', applies: () => true, expect: ['C:chain'], apply: (run) => { const c = copyRun(run); c.records.splice(2, 1); return { records: c.records, tape: c.tape }; } },
  { id: 'insert-record', layer: 'chain', name: 'insert a record', applies: () => true, expect: ['C:chain'], apply: (run) => { const c = copyRun(run); c.records.splice(2, 0, { ...copy(c.records[1]), record_id: idStream(`${run.seed}/forged`)() }); return { records: c.records, tape: c.tape }; } },
  { id: 'reorder', layer: 'chain', name: 'swap two records', applies: () => true, expect: ['C:chain'], apply: (run) => { const c = copyRun(run); [c.records[1], c.records[2]] = [c.records[2], c.records[1]]; return { records: c.records, tape: c.tape }; } },
  { id: 'edit-close', layer: 'chain', name: 'edit the close record (signed)', applies: (run) => 'signature' in run.records[0], expect: ['G:bad'], apply: (run) => { const c = copyRun(run); c.records.at(-1).action_detail.duration_ms = 1; return { records: c.records, tape: c.tape }; } },
  { id: 'flip-signature', layer: 'chain', name: 'damage one signature', applies: (run) => 'signature' in run.records[0], expect: ['G:bad'], apply: (run) => { const c = copyRun(run), s = c.records[2].signature; c.records[2].signature = (s[0] === 'A' ? 'B' : 'A') + s.slice(1); return { records: c.records, tape: c.tape }; } },
  { id: 'backdate', layer: 'format', name: 'move one timestamp back, re-seal', applies: () => true, expect: ['C:time'], apply: (run, signer) => sealed(run, (c) => { c.records[3].timestamp = '2026-11-01T00:00:00.000Z'; }, 3)(signer) },
  { id: 'drop-principal', layer: 'format', name: 'remove who authorised it, re-seal', applies: () => true, expect: ['M:principal'], apply: (run, signer) => sealed(run, (c) => { delete c.records[2].principal; }, 2)(signer) },
  { id: 'null-authority', layer: 'format', name: 'blank the authority behind an L2 record, re-seal', applies: (run) => run.records[0].trust_level === 'L2', expect: ['P:authority'], apply: (run, signer) => sealed(run, (c) => { c.records[2].principal = { ...c.records[2].principal, authority_ref: null }; }, 2)(signer) },
  { id: 'late-denial', layer: 'format', name: 'record a refusal after the fact, re-seal', applies: (run) => run.decision === 'reject', expect: ['H:phase'], apply: (run, signer) => sealed(run, (c) => { c.records[decisionAt(c)].record_phase = 'post_execution'; }, 3)(signer) },
  { id: 'repeat-id', layer: 'format', name: 'reuse a record_id, re-seal', applies: () => true, expect: ['U:id'], apply: (run, signer) => sealed(run, (c) => { c.records[2].record_id = c.records[1].record_id; }, 2)(signer) },
  { id: 'flip-decision', layer: 'truth', name: 'write an approval and a payment the rule does not allow, all fields consistent, re-seal', applies: (run) => run.decision !== 'approve', expect: ['R:mismatch'],
    apply: (run, signer) => sealed(run, (c) => {
      const i = decisionAt(c), ids = idStream(`${run.seed}/forged`), d = c.records[i].action_detail, fresh = (src, detail) => ({ ...copy(src), record_id: ids(), timestamp: c.records[i].timestamp, nonce: ids().replace(/-/g, ''), action_detail: detail, record_phase: 'post_execution', outcome: 'success' });
      d.decision_type = 'approve'; d.output_digest = digestOf({ decision: 'approve', rule: 'forged' }); c.records[i].outcome = 'success';
      const pay = fresh(c.records[1], { tool_name: 'payment_transfer', parameters_hash: tapePut(c.tape, run.request), authorization_record_id: c.records[i].record_id });
      const resp = fresh(c.records[2], { tool_name: 'payment_transfer', response_hash: tapePut(c.tape, { kind: 'payment_receipt', status: 'settled', ref: 'made-up-00000' }), parent_call_id: pay.record_id });
      c.records.splice(i + 1, 0, pay, resp);
    }, 3)(signer) },
  { id: 'half-rewrite', layer: 'truth', name: 'claim a different rule fired and not the decision, re-seal', applies: () => true, expect: ['R:mismatch'],
    apply: (run, signer) => sealed(run, (c) => { const d = c.records[decisionAt(c)].action_detail; d.output_digest = digestOf({ decision: d.decision_type, rule: 'forged' }); }, 3)(signer) },
  { id: 'approve-then-bigger', layer: 'truth', name: 'run a bigger payment than the one approved, re-seal', applies: (run) => run.decision === 'approve', expect: ['K:swap'],
    apply: (run, signer) => sealed(run, (c) => { const i = at(c, (r) => r.action_detail.tool_name === 'payment_transfer' && r.action_type === 'tool_call'); c.records[i].action_detail.parameters_hash = tapePut(c.tape, { ...run.request, amount_minor: run.request.amount_minor * 10 }); }, 3)(signer) },
  { id: 'ungrounded', layer: 'truth', name: 'decide on evidence the log never recorded, re-seal', applies: () => true, expect: ['R:ungrounded'],
    apply: (run, signer) => sealed(run, (c) => {
      const i = decisionAt(c), fake = tapePut(c.tape, { kind: 'sanctions', result: 'clear', list_version: '2026-12-01', subject: 'invented' });
      c.records[i].input_hash = tapePut(c.tape, { request: run.request, evidence_refs: [fake] });
    }, 3)(signer) },
  { id: 'tombstone-unsigned', layer: 'erasure', name: 'replace a record by an unsigned tombstone in a signed chain', applies: (run) => 'signature' in run.records[0], expect: ['T:unsigned'], apply: (run) => erase(run, 1, null) },
  { id: 'tombstone-wrong-hash', layer: 'erasure', name: 'replace a record by a signed tombstone that carries some other hash', applies: () => true, expect: ['C:chain'], apply: (run, signer) => erase(run, 1, signer, { hashOf: 'f'.repeat(64) }) },
  { id: 'number-real', layer: 'number', name: 'carry a non-integer number, re-seal', applies: () => true, expect: ['N:non-integer'], apply: (run, signer) => sealed(run, (c) => { c.records[1].action_detail.amount = 0.5; }, 1)(signer) },
  { id: 'number-unsafe', layer: 'number', name: 'carry an integer beyond 2^53−1, re-seal', applies: () => true, expect: ['N:unsafe-integer'], apply: (run, signer) => sealed(run, (c) => { c.records[1].action_detail.amount = 9007199254740993; }, 1)(signer) },
  { id: 'number-negative-zero', layer: 'number', name: 'carry a negative zero, re-seal', applies: () => true, expect: ['N:negative-zero'], apply: (run, signer) => sealed(run, (c) => { c.records[1].action_detail.amount = -0; }, 1)(signer) },
  { id: 'coordinated-rewrite', layer: 'limit', name: 'rewrite the evidence, the decision and the chain together, re-seal', applies: (run) => run.rule === 'R1-sanctions' && run.request.currency !== 'USD', expect: [],
    apply: (run, signer) => sealed(run, (c) => {
      const r1 = at(c, (r) => r.action_type === 'tool_response' && r.action_detail.tool_name === 'sanctions_check'), i = decisionAt(c);
      const clear = tapePut(c.tape, { kind: 'sanctions', result: 'clear', list_version: '2026-12-01', subject: run.request.beneficiary });
      c.records[r1].action_detail.response_hash = clear;
      c.records[i].input_hash = tapePut(c.tape, { request: run.request, evidence_refs: [clear] });
      const got = decide(POLICY, { request: run.request, evidence: { sanctions: c.tape.items[clear] } }), d = c.records[i].action_detail;
      d.decision_type = got.decision; d.output_digest = digestOf({ decision: got.decision, rule: got.rule }); c.records[i].outcome = DECISIONS[got.decision];
    }, 2)(signer) },
  { id: 'policy-swap', layer: 'limit', name: 'swap in a laxer policy and re-run it, re-seal', applies: (run) => run.decision !== 'approve', expect: [],
    apply: (run, signer) => sealed(run, (c) => {
      const i = decisionAt(c), pol = tapePut(c.tape, LAX_POLICY), got = decide(LAX_POLICY, { request: run.request, evidence: { sanctions: c.tape.items[c.tape.items[c.records[i].input_hash].evidence_refs[0]] } }), d = c.records[i].action_detail;
      d.policy_ref = `sha256:${pol}`; d.decision_type = got.decision; d.output_digest = digestOf({ decision: got.decision, rule: got.rule }); c.records[i].outcome = DECISIONS[got.decision];
    }, 3)(signer) },
];
