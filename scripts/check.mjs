// check.mjs — check a log against the draft, and re-run its decisions.
//   node scripts/check.mjs <log.jsonl> [--tape tape.json] [--keys keys.json] [--head <64 hex>] [--tools a,b] [--pin sha256:…[,…]] [--json]
// Exit code: 0 TRUE · 1 NOT-TRUE, TAMPERED or NONCONFORMANT · 2 UNPROVEN or INDETERMINATE (nothing shown false) · 3 the input could not be read.
import { readFileSync } from 'node:fs';
import * as A from '../src/aat.mjs';
import { runJobs } from '../lib/node-crypto.mjs';

const args = process.argv.slice(2), opt = (k) => { const i = args.indexOf(k); return i < 0 ? null : args[i + 1]; };
const file = args.find((a, i) => !a.startsWith('--') && !['--tape', '--keys', '--head', '--tools', '--pin'].includes(args[i - 1]));
const die = (m) => { console.error(m); process.exit(3); };
if (!file) die('usage: node scripts/check.mjs <log.jsonl> [--tape tape.json] [--keys keys.json] [--head <hex>] [--tools a,b] [--pin sha256:…] [--json]');
const read = (p, what) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return die(`${what} ${p} could not be read as JSON`); } };
let text; try { text = readFileSync(file, 'utf8'); } catch { die(`${file} could not be read`); }
const log = A.parseJsonl(text);
if (log.records.length === 0) die(`${file} holds no records${log.errors.length ? ` (line ${log.errors[0].line} is not JSON)` : ''}`);
const tape = opt('--tape') ? read(opt('--tape'), 'the tape') : A.newTape(), keys = opt('--keys') ? read(opt('--keys'), 'the keys') : {};
const tools = (opt('--tools') ?? '').split(',').map((x) => x.trim()).filter(Boolean), head = opt('--head');
const sigResults = runJobs(A.signatureJobs(log.records, keys));
const p = A.prove(log.records, tape, { keys, sigResults, lexical: log.lexical, lexicalChecked: log.lexicalChecked, ...(head ? { anchor: { head } } : {}), ...(tools.length ? { highRisk: true, stateChanging: tools, consequential: tools, gatedTools: tools } : {}), ...(opt('--pin') ? { pinnedPolicies: opt('--pin').split(',') } : {}) });
if (args.includes('--json')) console.log(JSON.stringify({ verdict: p.verdict, draft: p.draft, check: p.check, reprove: p.reprove, mapping: A.mapping(log.records, p.check), unreadableLines: log.errors }, null, 1));
else {
  console.log(`${p.verdict} · ${log.records.length} records · conformance ${p.check.verdict} · re-run ${p.reprove.verdict} · tail ${p.check.completeness.tail}${log.errors.length ? ` · ${log.errors.length} unreadable line(s) left out` : ''}`);
  for (const f of [...p.check.findings, ...p.reprove.findings].filter((x) => x.sev !== 'info')) console.log(`  ${f.sev.padEnd(13)} ${f.id.padEnd(14)} record ${String(f.at ?? '-').padEnd(3)} ${f.rule}  ${f.msg}`);
  for (const d of p.reprove.decisions) console.log(`  decision at ${d.at}: log says ${d.claimed}, re-run says ${d.derived ?? '-'} (${d.status})`);
}
process.exit({ TRUE: 0, UNPROVEN: 2, INDETERMINATE: 2 }[p.verdict] ?? 1);
