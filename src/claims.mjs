// claims.mjs — this build's claims, each a verdict worked out from the recorded run and nothing else. A claim with no run behind it is PENDING (pass: null):
// never passed, never failed, by default. The bars are written here BEFORE the run, then sealed (node scripts/seal.mjs): the seal freezes this file and CLAIMS.md.
//
//   BARS                  every number a bar uses, in one place
//   CLAIMS                the claims, each with its bar in words and the test that rules on a run
//   verdicts(run)         → [{ id, name, bar, pass, result }]
//   receipts(run)         → the page's receipts: [{ was, now, label }], or [] while nothing is measured
// Pure and total. `run` is data/run.json: { summary, rows, ... } as made by src/run.mjs.
const get = (o, k) => { try { return o == null ? undefined : o[k]; } catch { return undefined; } };
const int = (x) => Number.isInteger(x) && x > -1;
const n = (x) => (int(x) ? x : 0);
const sum = (xs) => xs.reduce((a, b) => a + b, 0);

export const BARS = Object.freeze({
  perDecision: 5,   // each of the three decisions (approve, reject, escalate) must occur at least this many times in the made-up runs, or the run proves nothing about it
});

const S = (run) => get(run, 'summary') ?? {};
// the falsifications of one layer: [{ id, applied, caught, named, … }]
const layer = (run, name) => Object.entries(get(S(run), 'tamper') ?? {}).filter(([, t]) => get(t, 'layer') === name).map(([id, t]) => ({ id, ...t }));
const all = (xs, f) => xs.every((x) => n(x.applied) > 0 && f(x));
const tot = (xs, k) => sum(xs.map((x) => n(x[k])));
const list = (xs) => xs.map((x) => `${x.id} ${n(x.caught)}/${n(x.applied)}`).join(', ');

export const CLAIMS = [
  { id: 'A1', name: 'It emits conformant logs, and re-runs them true',
    bar: 'every one of the made-up agent runs, written by the recorder, checks clean against the draft with nothing to say (no failure and no warning), ends in a close record that is signed, re-runs to TRUE, and written again from the same seed is byte for byte the same; and the runs hold all three decisions (approve, reject, escalate) at least 5 times each, so the run is not one easy case',
    test: (run) => {
      const s = S(run), d = get(s, 'decisions') ?? {}, r = n(get(s, 'runs'));
      return { pass: n(get(s, 'conformant')) === r && n(get(s, 'trueVerdict')) === r && n(get(s, 'closedProtected')) === r && n(get(s, 'deterministic')) === r && ['approve', 'reject', 'escalate'].every((k) => n(d[k]) >= BARS.perDecision),
        result: `${n(get(s, 'conformant'))} of ${r} runs checked clean, ${n(get(s, 'trueVerdict'))} re-ran TRUE, ${n(get(s, 'closedProtected'))} ended in a signed close, ${n(get(s, 'deterministic'))} came out the same twice; decisions: ${n(d.approve)} approve, ${n(d.reject)} reject, ${n(d.escalate)} escalate` };
    } },
  { id: 'A2', name: 'A hash chain and a signature catch edits',
    bar: 'every edit, deletion, insertion, reorder, edit of the close record and damaged signature, made without the recorder\'s key, is caught as TAMPERED, and by the check named for it in advance (the chain check for the first four, the signature check for the last two), every time',
    test: (run) => { const t = layer(run, 'chain'); return { pass: t.length === 6 && all(t, (x) => x.caught === x.applied && x.named === x.applied), result: `caught as tampered, by the named check: ${list(t)}` }; } },
  { id: 'A3', name: 'The format rules catch a log that is not the format',
    bar: 'a log changed by someone who holds the key (so its chain and every signature are good again) and that then breaks a rule of the draft (a timestamp moved back, the principal removed, the authority behind an L2 record blanked, a refusal written after the fact, a record id used twice) is caught as NONCONFORMANT, by the check named for it in advance, every time',
    test: (run) => { const t = layer(run, 'format'); return { pass: t.length === 5 && all(t, (x) => x.caught === x.applied && x.named === x.applied), result: `caught as not the format, by the named check: ${list(t)}` }; } },
  { id: 'A4', name: 'Re-running catches what the chain cannot',
    bar: 'a log changed by someone who holds the key, whose rules all still hold and whose chain and every signature are good (so the conformance check alone accepts it), but which says a decision, a payment or an evidence trail that the recorded policy and the recorded inputs do not give (a different decision written in, a part of it rewritten, a bigger payment than the one approved, a decision on evidence the log never held), is accepted by the conformance check alone every time, and caught by re-running as NOT-TRUE, by the finding named for it in advance, every time',
    test: (run) => { const t = layer(run, 'truth'); return { pass: t.length === 4 && all(t, (x) => x.caught === x.applied && x.named === x.applied && x.chainOnlyAccepted === x.applied), result: `of ${tot(t, 'applied')} falsified logs the conformance check alone accepted ${tot(t, 'chainOnlyAccepted')}; re-running caught ${tot(t, 'caught')}, by the named finding ${tot(t, 'named')} (${list(t)})` }; } },
  { id: 'A5', name: 'The honest limit: a coordinated rewrite is caught only by an anchor or a pin',
    bar: 'a log rewritten end to end by someone who holds the key (the evidence, the decision, the chain, the signatures, all agreeing) is NOT caught by checking and re-running alone, and that is reported as measured; it is caught every time once the chain head was anchored outside the writer\'s reach, and a swap to a laxer policy is caught every time once the policies that may be used are pinned',
    test: (run) => { const t = layer(run, 'limit'), swap = t.find((x) => x.id === 'policy-swap') ?? {}; return { pass: t.length === 2 && all(t, (x) => x.withAnchorCaught === x.applied) && n(swap.withPinCaught) === n(swap.applied), result: `${tot(t, 'applied')} coordinated rewrites: ${tot(t, 'passedUnanchored')} passed as TRUE with no anchor (the limit, measured); ${tot(t, 'withAnchorCaught')} caught with the head anchored; of ${n(swap.applied)} policy swaps, ${n(swap.withPinCaught)} caught with the policy pinned` }; } },
  { id: 'A6', name: 'A cut tail is never called complete',
    bar: 'a log with its close and its last record cut off is never reported as closed or complete (it is reported as inconclusive), every time, and is caught as TAMPERED every time once the chain head was anchored',
    test: (run) => { const t = get(S(run), 'truncation') ?? {}; return { pass: n(t.tried) > 0 && n(t.neverComplete) === n(t.tried) && n(t.inconclusive) === n(t.tried) && n(t.anchorCaught) === n(t.tried), result: `${n(t.tried)} cut tails: ${n(t.inconclusive)} reported inconclusive, ${n(t.neverComplete)} never reported complete, ${n(t.anchorCaught)} caught with the head anchored` }; } },
  { id: 'A7', name: 'A model decision is called reproducible only on a closed closure',
    bar: 'a decision that claims to be reproducible (draft section 13) is refused as NOT-TRUE, naming the missing piece, whichever one of the six pieces of its closure (weights, tokenizer, chat template, engine build, decoding configuration, environment) is missing, every time; with the closure whole and a runner supplied, the decision is re-run and matches every time; with the output altered it is refused every time; a decision that does not say how it can be re-run is held as UNPROVEN every time',
    test: (run) => { const m = get(S(run), 'model') ?? {}, r = n(get(S(run), 'runs')); return { pass: n(m.claims) > 0 && m.caught === m.claims && m.named === m.claims && m.honestRederived === m.honest && m.alteredCaught === m.altered && n(m.honest) > 0 && n(m.altered) > 0 && m.undeclaredHeld === r,
      result: `${n(m.caught)} of ${n(m.claims)} open closures refused (${n(m.named)} naming the missing piece); ${n(m.honestRederived)} of ${n(m.honest)} whole closures re-run to the recorded digest; ${n(m.alteredCaught)} of ${n(m.altered)} altered outputs refused; ${n(m.undeclaredHeld)} of ${r} undeclared decisions held as unproven` }; } },
  { id: 'A8', name: 'A lawful deletion verifies, and a forged one is caught',
    bar: 'a record deleted the way draft section 9.3 describes (replaced by a signed tombstone that carries the hash of what it replaced) leaves the log conformant, closed and protected, with the erasure reported as a finding and nothing else to say, and the decisions still re-run to TRUE, every time; a deleted decision leaves the log UNPROVEN, since it can no longer be re-run, every time; a tombstone left unsigned in a signed chain, or one that carries some other hash, is caught as TAMPERED, by the check named for it in advance, every time',
    test: (run) => { const t = layer(run, 'erasure'), e = get(S(run), 'erasure') ?? {}, r = n(get(S(run), 'runs')); return { pass: t.length === 2 && all(t, (x) => x.caught === x.applied && x.named === x.applied) && n(e.tried) === r && e.verified === r && e.reported === r && e.trueAfter === r && n(e.decisionTried) === r && e.decisionUnproven === r,
      result: `${n(e.verified)} of ${n(e.tried)} lawful deletions verified clean (${n(e.reported)} reported the erasure, ${n(e.trueAfter)} still re-ran TRUE); ${n(e.decisionUnproven)} of ${n(e.decisionTried)} deleted decisions held as unproven; forged: ${list(t)}` }; } },
  { id: 'A9', name: 'A number outside the draft\'s profile gets no verdict',
    bar: 'a log changed by someone who holds the key, and carrying a number outside the numeric profile of draft section 6.1 (a non-integer real, an integer beyond 2^53 minus 1, a negative zero), is given no verdict, INDETERMINATE, by the check named for it in advance, every time: it is neither passed nor called tampered',
    test: (run) => { const t = layer(run, 'number'); return { pass: t.length === 3 && all(t, (x) => x.caught === x.applied && x.named === x.applied), result: `reported indeterminate, by the named check: ${list(t)}` }; } },
  { id: 'D1', name: 'The draft\'s own worked example is a usable test vector',
    bar: 'a log made from the shapes of the worked example in the draft\'s Appendix A (a session_id that is not a UUID, hash values cut short with an ellipsis) passes the conformance check, so that the draft\'s example can serve as a test vector for a verifier',
    test: (run) => { const d = get(S(run), 'draftExample') ?? {}; return { pass: n(d.checked) > 0 && d.verdict === 'pass', result: `the check says ${d.verdict ?? 'nothing'} for a log of ${n(d.checked)} records with those shapes: ${n(d.sessionIdNotUuid)} records with a session_id that is not a UUID, ${n(d.hashCutShort)} with a prev_hash that is not 64 hex characters` }; } },
];

const whole = (run) => int(get(S(run), 'runs')) && n(get(S(run), 'runs')) > 0 && typeof get(S(run), 'tamper') === 'object' && get(S(run), 'tamper') !== null;

export function verdicts(run) {
  return CLAIMS.map((c) => {
    const r = whole(run) ? c.test(run) : { pass: null, result: 'the run has not been made' };
    return { id: c.id, name: c.name, bar: c.bar, pass: r.pass, result: r.result };
  });
}

export function receipts(run) {
  if (!whole(run)) return [];
  const truth = layer(run, 'truth'), limit = layer(run, 'limit'), s = S(run);
  return [
    { was: String(tot(truth, 'chainOnlyAccepted')), now: String(tot(truth, 'caught')), label: `of ${tot(truth, 'applied')} falsified logs whose chain and signatures all held: accepted by the conformance check alone, then caught by re-running` },
    { was: String(tot(limit, 'applied') - tot(limit, 'passedUnanchored')), now: String(tot(limit, 'withAnchorCaught')), label: `of ${tot(limit, 'applied')} coordinated rewrites: caught with nothing anchored, then with the head anchored` },
    { was: String(n(get(get(s, 'draftExample'), 'checked')) > 0 && get(get(s, 'draftExample'), 'verdict') === 'pass' ? 1 : 0), now: String(n(get(s, 'conformant'))), label: `the draft's own example passes the check (0 is no), then of ${n(get(s, 'runs'))} logs the recorder wrote, that check clean` },
  ];
}

export default { CLAIMS, BARS, verdicts, receipts };
