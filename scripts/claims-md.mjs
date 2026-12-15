// claims-md.mjs — write CLAIMS.md from src/claims.mjs, so the prose and the bars the code rules on can never differ.
//   node scripts/claims-md.mjs            write CLAIMS.md
//   node scripts/claims-md.mjs --check    exit 1 when CLAIMS.md is not what claims.mjs says
import { writeFileSync, readFileSync, existsSync } from 'node:fs';
import { CLAIMS } from '../src/claims.mjs';

export const render = () => `# Agent Audit Trail: conformance and re-prover: the claims, registered before the sealed run

This file is committed, with the seal (\`SEAL.json\`), before the run is made. The verdicts are worked out by \`src/claims.mjs\` from the recorded run,
and the bars in that file are the bars below (this file is written from it by \`scripts/claims-md.mjs\`, and CI checks they match). A claim that fails stays on the
page, failed, in red. No bar is moved after the run.

Everything in the run is made up: a payments agent for a bank that does not exist, paying people who do not exist, under a small policy written for the run.
The run is deterministic (seeded; Ed25519 signatures are deterministic), so anyone can make it again: \`node scripts/run.mjs --check\`.

The draft is draft-sharif-agent-audit-trail-12 (11 December 2026), read at the IETF datatracker. Where the draft leaves a point open, this build picks a reading and
lists it on the page; none of the claims is a claim about what the draft's author meant.

## How the run was developed, said plainly

The run is deterministic and takes seconds, so while the kernel was built it was run in small and trial sizes (3, 12 and 60 runs), to see that it ran and to fix the
made-up scenarios when a falsification did not behave as its name says. The bars below were written before the first of those runs and have not been changed since.
What the seal freezes is the kernel, the scenarios, the run assembler and the bars, before the run that is committed. A reader should weigh it accordingly: the run
shows the kernel does what its tests say on made-up logs, and the tests, the mutation gate and the RFC test vectors are what carry the weight.

## Round two: what this run supersedes, said plainly

The first sealed run (seal \`a2db4238be91\`, committed at \`e7e738d\` and \`b6b1b91\`; 60 made-up logs; mutation gate 568 of 568; A1 to A7 passed, D1 red) is not deleted. It stays in
the git history, and the page says it was superseded. On 14 December 2026 an adversarial review of the twelve readings of the draft found defects in the kernel it had
sealed: a deletion the draft requires (9.3) read as tampering; a number outside the numeric profile (6.1) was a warning, not an indeterminate; an epoch that runs past one
log (6.4) could be called tampered; a heartbeat gap (8.4) was a failure; a completeness statement over a scope wider than the log (8.5) gave a false count failure.
Those were fixed in the kernel, the kernel was sealed again, and this run was made again from the new seal. The bars A1 to A7 and D1 are the same words as in round
one. A8 and A9 are new, written before this run, and ask for the fixed behaviour. A reading that is still open stays marked open on the page.

## The claims

${CLAIMS.map((c) => `**${c.id} · ${c.name}.** ${c.bar.charAt(0).toUpperCase()}${c.bar.slice(1)}.`).join('\n\n')}

## What is not claimed

- That a log which re-runs TRUE is true about the world. Re-running proves the recorded decision follows from the recorded policy and the recorded inputs. It cannot
  show that a tool really returned what the log says it did; for that the tool's own signed reply, or an anchor outside the writer's reach, is needed. A5 measures this limit.
- That a log checked here is "compliant" with the EU AI Act, SOC 2 or ISO/IEC 42001. The mapping on the page says what a log can evidence; it is not a compliance assessment.
- Anything about a real agent, a real bank or a real government body. No real log was used.
- That the draft will not change: it is an individual Internet-Draft, not endorsed by the IETF, and this build follows revision -12.
`;
if (process.argv[1] && process.argv[1].endsWith('claims-md.mjs')) {
  const md = render();
  if (process.argv[2] === '--check') { const same = existsSync('CLAIMS.md') && readFileSync('CLAIMS.md', 'utf8') === md; console.log(same ? 'CLAIMS.md is what src/claims.mjs says' : 'CLAIMS.md differs from src/claims.mjs'); process.exit(same ? 0 : 1); }
  writeFileSync('CLAIMS.md', md); console.log(`CLAIMS.md: ${CLAIMS.length} claims`);
}
