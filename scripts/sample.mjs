// sample.mjs — write the sample the page checks: one signed, independently recorded, made-up payment, with its tape, its public key, its anchor and its pinned policy.
//   node scripts/sample.mjs    writes data/sample.json, data/sample.jsonl, data/sample.tape.json, data/sample.keys.json
import { writeFileSync } from 'node:fs';
import { buildRun, POLICY } from '../src/scenario.mjs';
import { recordHash, toJsonl, digestOf } from '../src/aat.mjs';
import { demoSigner } from '../lib/node-crypto.mjs';
import { DEMO_SEED } from './run.mjs';

export function sample() {
  const signer = demoSigner(DEMO_SEED);
  let run = null;
  for (let i = 0; run === null; i++) { const r = buildRun(`sample-${i}`, signer); if (r.decision === 'approve' && r.request.currency === 'GBP') run = r; }
  const keys = { [signer.kid]: signer.jwk };
  return { v: 'agent-audit-conformance-sample/1', synthetic: true, note: 'Made up: a payments agent for a bank that does not exist, paying a payee that does not exist. Signed with a published demo key.',
    records: run.records, tape: run.tape, keys, head: recordHash(run.records.at(-1)), tools: ['payment_transfer'], pins: [`sha256:${digestOf(POLICY)}`] };
}
if (process.argv[1] && process.argv[1].endsWith('sample.mjs')) {
  const s = sample();
  writeFileSync('data/sample.json', `${JSON.stringify(s)}\n`);
  writeFileSync('data/sample.jsonl', toJsonl(s.records));
  writeFileSync('data/sample.tape.json', `${JSON.stringify(s.tape)}\n`);
  writeFileSync('data/sample.keys.json', `${JSON.stringify(s.keys)}\n`);
  console.log(`data/sample.json: ${s.records.length} records, head ${s.head.slice(0, 12)}`);
}
