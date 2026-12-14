// run.mjs — make the sealed run, or check that it can be made again.
//   node scripts/run.mjs           make data/run.json (and data/published.json), recording the seal it was made under
//   node scripts/run.mjs --check   CI: make the run again from nothing and compare it, byte for byte, with the committed one
// The run is seeded and signed with a published DEMO key (made from a text seed), so it comes out the same every time. The key signs made-up data only.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { execute } from '../src/run.mjs';
import { demoSigner, runJobs } from '../lib/node-crypto.mjs';

const sha = (b) => createHash('sha256').update(b).digest('hex');
export const DEMO_SEED = 'agent-audit-conformance demo key, for made-up data only';
export function make() {
  const signer = demoSigner(DEMO_SEED), seal = existsSync('SEAL.json') ? sha(readFileSync('SEAL.json')) : null;
  return { ...execute({ signer, runJobs, n: 60 }), seal, signer: { alg: signer.alg, kid: signer.kid, jwk: signer.jwk, note: 'a published demo key made from a text seed; it signs made-up data only' } };
}
if (process.argv[1] && process.argv[1].endsWith('run.mjs')) {
  const text = `${JSON.stringify(make())}\n`;
  if (process.argv[2] === '--check') {
    if (!existsSync('data/run.json')) { console.log('no run has been made yet: nothing to compare'); process.exit(0); }
    const same = existsSync('data/run.json') && readFileSync('data/run.json', 'utf8') === text;
    console.log(same ? 'the run made again is the committed run, byte for byte' : 'the run made again is NOT the committed run');
    process.exit(same ? 0 : 1);
  }
  writeFileSync('data/run.json', text);
  writeFileSync('data/published.json', `${JSON.stringify({ v: 'agent-audit-conformance-published/1', run: true }, null, 1)}\n`);
  const s = JSON.parse(text).summary;
  console.log(`data/run.json: ${s.runs} runs, ${JSON.parse(text).rows.length} cases · seal ${JSON.parse(text).seal?.slice(0, 12) ?? 'none'}`);
}
