// seed.mjs — write the genome seed's cases. They are a small made-up fixture of the shape of a run (not the sealed run), so the seed exists, and is tested, before any run is made.
//   node scripts/seed.mjs
import { readFileSync, writeFileSync } from 'node:fs';

const tamper = (layer, ids, over = {}) => Object.fromEntries(ids.map((id) => [id, { layer, applied: 10, caught: 10, named: 10, chainOnlyAccepted: layer === 'truth' ? 10 : 0, withAnchorCaught: 0, withPinCaught: 0, passedUnanchored: 0, ...over[id] }]));
const good = { summary: {
  runs: 20, conformant: 20, trueVerdict: 20, deterministic: 20, closedProtected: 20, decisions: { approve: 8, reject: 6, escalate: 6 },
  tamper: { ...tamper('chain', ['edit-field', 'delete-record', 'insert-record', 'reorder', 'edit-close', 'flip-signature']), ...tamper('format', ['backdate', 'drop-principal', 'null-authority', 'late-denial', 'repeat-id']), ...tamper('erasure', ['tombstone-unsigned', 'tombstone-wrong-hash']), ...tamper('number', ['number-real', 'number-unsafe', 'number-negative-zero']), ...tamper('truth', ['flip-decision', 'half-rewrite', 'approve-then-bigger', 'ungrounded']),
    ...tamper('limit', ['coordinated-rewrite', 'policy-swap'], { 'coordinated-rewrite': { caught: 0, named: 0, withAnchorCaught: 10, passedUnanchored: 10 }, 'policy-swap': { caught: 0, named: 0, withAnchorCaught: 10, withPinCaught: 10, passedUnanchored: 10 } }) },
  erasure: { tried: 20, verified: 20, reported: 20, trueAfter: 20, decisionTried: 20, decisionUnproven: 20 },
  truncation: { tried: 40, inconclusive: 40, neverComplete: 40, anchorCaught: 40 },
  model: { claims: 120, caught: 120, named: 120, honest: 20, honestRederived: 20, altered: 20, alteredCaught: 20, undeclaredHeld: 20 },
  draftExample: { checked: 7, verdict: 'fail', sessionIdNotUuid: 7, hashCutShort: 6 },
} };
const bad = JSON.parse(JSON.stringify(good)); bad.summary.tamper['half-rewrite'].caught = 0;
const seed = JSON.parse(readFileSync('seed.json', 'utf8'));
seed.lane = { id: 'agent-audit-conformance-claims', accepts: 'a recorded run: its summary of made-up agent logs, every falsification tried on them, and what caught each', refuses: 'anything that is not a run' };
seed.interface = { in: 'a recorded run: { summary: { runs, conformant, tamper, truncation, model, … } }', out: 'verified when every claim about the tool (A1 to A9) passes on the run; unverified when any fails; refused when what is given is not a run. D1, a finding about the draft\'s own example, is shown on the page and does not enter the ruling' };
seed.judge = { what: 'a run is verified only when every pre-registered claim about the tool passes on it', run: 'node genome/judge.mjs', cases: { good, bad } };
seed.boundary = { run: 'node genome/lane.mjs', inLane: good, outOfLane: { topping: 'cheese' }, escalate: 'kar' };
writeFileSync('seed.json', `${JSON.stringify(seed, null, 2)}\n`);
console.log('seed.json: cases written (a fixture, not the sealed run)');
