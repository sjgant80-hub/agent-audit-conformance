// run.mjs — the sealed run, as a pure function. Made-up runs, every falsification in scenario.TAMPERS, a model-decision (section 13) matrix, and a stand-in for
// the draft's own worked example. The run is the same every time: seeded, no clock, no randomness, a deterministic signature. A signer and a signature-checking
// function come in from outside (Node's crypto in scripts/run.mjs); nothing here touches a file or a clock.
//
//   execute({ signer, runJobs, n })  → { v, n, summary, rows }       summary is what claims.mjs rules on; rows are every case, for anyone who wants to look
import * as A from './aat.mjs';
import { buildRun, TAMPERS, POLICY, copyRun, reseal, erase } from './scenario.mjs';

export const RUN_VERSION = 'aat-run/1';
const FAILING = ['fail', 'indeterminate'];
const failIds = (p) => [...new Set([...p.check.findings, ...p.reprove.findings].filter((f) => FAILING.includes(f.sev)).map((f) => f.id))];
const sum = (xs) => xs.reduce((a, b) => a + b, 0);
const closure = { model_weights_digest: `sha256:${'a'.repeat(64)}`, tokenizer_digest: `sha256:${'b'.repeat(64)}`, chat_template_digest: `sha256:${'c'.repeat(64)}`, engine_build_digest: `sha256:${'d'.repeat(64)}`,
  inference_config: { temperature: 0, top_k: 1, top_p: 1, seed: null, max_tokens: 64 }, environment: { engine: 'engine', engine_version: '1', hardware: 'cpu', batch_size: 1, num_threads: 1 } };
const GAPS = ['model_weights_digest', 'tokenizer_digest', 'chat_template_digest', 'engine_build_digest', 'inference_config', 'environment'];
// a stand-in made of the shapes the draft's Appendix A uses: a session_id that is not a UUID, and hashes cut short with an ellipsis
const APPENDIX_A_SHAPES = ['sess-29mar-0001-4000-8000-abcdef123456', '7d865e959b2466918a...'];

export function execute({ signer, runJobs, n = 60 }) {
  const keys = { [signer.kid]: signer.jwk }, rows = [];
  const opts = (recs, extra = {}) => ({ keys, sigResults: runJobs(A.signatureJobs(recs, keys)), consequential: ['payment_transfer'], highRisk: true, stateChanging: ['payment_transfer'], gatedTools: ['payment_transfer'], ...extra });
  const prove = (x, extra) => A.prove(x.records, x.tape, opts(x.records, extra));
  const pin = `sha256:${A.digestOf(POLICY)}`;
  const s = { runs: n, conformant: 0, trueVerdict: 0, deterministic: 0, decisions: { approve: 0, reject: 0, escalate: 0 }, closedProtected: 0, tamper: {}, truncation: { tried: 0, inconclusive: 0, neverComplete: 0, anchorCaught: 0 }, erasure: { tried: 0, verified: 0, reported: 0, trueAfter: 0, decisionTried: 0, decisionUnproven: 0 }, model: { claims: 0, caught: 0, named: 0, honestRederived: 0, honest: 0, altered: 0, alteredCaught: 0, undeclaredHeld: 0 } };
  for (const t of TAMPERS) s.tamper[t.id] = { layer: t.layer, applied: 0, caught: 0, named: 0, chainOnlyAccepted: 0, withAnchorCaught: 0, withPinCaught: 0, passedUnanchored: 0 };
  for (let i = 0; i < n; i++) {
    const seed = `aac-${i}`, honest = buildRun(seed, signer), again = buildRun(seed, signer), head = A.recordHash(honest.records.at(-1));
    const hp = prove(honest);
    s.decisions[honest.decision]++;
    if (JSON.stringify(honest.records) === JSON.stringify(again.records) && JSON.stringify(honest.tape) === JSON.stringify(again.tape)) s.deterministic++;
    if (hp.check.verdict === 'pass' && hp.check.findings.length === 0 && hp.reprove.findings.length === 0) s.conformant++;
    if (hp.verdict === 'TRUE') s.trueVerdict++;
    if (hp.check.completeness.closeProtected === true) s.closedProtected++;
    for (const t of TAMPERS) {
      if (!t.applies(honest)) continue;
      const x = t.apply(honest, signer), p = prove(x), ids = failIds(p), row = s.tamper[t.id];
      row.applied++;
      const chainOnly = A.checkLog(x.records, opts(x.records)).verdict;
      if (t.layer === 'limit') {
        if (p.verdict === 'TRUE') row.passedUnanchored++;
        if (prove(x, { anchor: { head } }).verdict === 'TAMPERED') row.withAnchorCaught++;
        if (t.id === 'policy-swap') { if (prove(x, { pinnedPolicies: [pin] }).verdict === 'NOT-TRUE') row.withPinCaught++; }
      } else {
        const want = { chain: 'TAMPERED', format: 'NONCONFORMANT', truth: 'NOT-TRUE', erasure: 'TAMPERED', number: 'INDETERMINATE' }[t.layer];
        if (p.verdict === want) row.caught++;
        if (t.expect.some((e) => ids.includes(e))) row.named++;
        if (chainOnly === 'pass') row.chainOnlyAccepted++;
      }
      rows.push({ seed, tamper: t.id, layer: t.layer, verdict: p.verdict, chain: chainOnly, ids });
    }
    // §9.3 the honest erasure: one record deleted under a signed tombstone still verifies, and says so; a deleted decision can no longer be re-run, so the log is UNPROVEN
    {
      const x = erase(honest, 1, signer), p = prove(x), cp = A.checkLog(x.records, opts(x.records));
      s.erasure.tried++;
      if ([cp.verdict === 'pass', cp.completeness.tail === 'closed', cp.completeness.closeProtected === true, cp.findings.every((f) => f.sev === 'info')].every(Boolean)) s.erasure.verified++;
      if (cp.findings.filter((f) => f.id === 'T:erased').map((f) => f.at).join() === '1') s.erasure.reported++;
      if (p.verdict === 'TRUE') s.erasure.trueAfter++;
      const di = honest.records.findIndex((r) => r.action_type === 'decision'), y = erase(honest, di, signer);
      s.erasure.decisionTried++;
      if (prove(y).verdict === 'UNPROVEN') s.erasure.decisionUnproven++;
    }
    // the tail: drop the close and the last record
    for (const keep of [honest.records.length - 1, honest.records.length - 2]) {
      const cut = { records: honest.records.slice(0, keep), tape: honest.tape }, p = prove(cut);
      s.truncation.tried++;
      if (p.check.completeness.tail === 'inconclusive') s.truncation.inconclusive++;
      if (p.check.completeness.tail !== 'closed') s.truncation.neverComplete++;
      if (prove(cut, { anchor: { head } }).verdict === 'TAMPERED') s.truncation.anchorCaught++;
    }
    // section 13: a model decision, claimed reproducible, with one piece of the closure missing at a time, and with the output altered
    const model = (extra, runner) => {
      const c = copyRun(honest), d = c.records[3], out = { answer: seed };
      d.input_hash = A.tapePut(c.tape, { prompt: seed }); d.model_id = 'stand-in-model';
      d.action_detail = { decision_type: 'approve', rederive: 'model', output_digest: A.digestOf(out), reproducibility_class: 'reproducible', ...closure, ...extra };
      d.outcome = 'success'; reseal(c.records, 3, signer);
      return A.reprove(c.records, c.tape, { runners: { 'stand-in-model': runner } });
    };
    const echo = (input) => ({ answer: input.prompt });
    for (const gap of GAPS) {
      const c = copyRun(honest); c.records[3].action_detail = { decision_type: 'approve', rederive: 'model', reproducibility_class: 'reproducible', ...closure }; delete c.records[3].action_detail[gap]; reseal(c.records, 3, signer);
      const r = A.reprove(c.records, c.tape, { runners: { 'stand-in-model': echo } });
      s.model.claims++;
      if (r.verdict === 'NOT-TRUE') s.model.caught++;
      if (r.findings.some((f) => f.msg.includes(`missing ${gap}`))) s.model.named++;
    }
    s.model.honest++; if (model({}, echo).decisions[0].status === 'rederived') s.model.honestRederived++;
    s.model.altered++; if (model({}, () => ({ answer: 'altered' })).verdict === 'NOT-TRUE') s.model.alteredCaught++;
    const undeclared = copyRun(honest); delete undeclared.records[3].action_detail.rederive; reseal(undeclared.records, 3, signer);
    if (prove(undeclared).verdict === 'UNPROVEN') s.model.undeclaredHeld++;
  }
  // the draft's own worked example, as a stand-in of its shapes
  const base = buildRun('appendix-a', null), shaped = base.records.map((r) => ({ ...r, session_id: APPENDIX_A_SHAPES[0], prev_hash: r.prev_hash === null ? null : APPENDIX_A_SHAPES[1] }));
  const ex = A.checkLog(shaped);
  s.draftExample = { checked: shaped.length, verdict: ex.verdict, sessionIdNotUuid: ex.findings.filter((f) => f.id === 'T:session_id').length, hashCutShort: ex.findings.filter((f) => f.id === 'T:prev_hash').length };
  s.totals = { forgeriesApplied: sum(TAMPERS.filter((t) => t.layer === 'truth').map((t) => s.tamper[t.id].applied)), cases: rows.length };
  return { v: RUN_VERSION, n, summary: s, rows };
}

export default { execute, RUN_VERSION };
