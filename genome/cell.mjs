// cell.mjs — this build's three answers for the estate genome's birth check (seed.json, genome/).
//
// judge  its own claims' ruling on one recorded run { summary }: verified when every claim about the tool (the A claims) passes;
//        unverified when any fails; refused when what is given is not a run. D1 is a finding about the draft's own example, not a claim about
//        this tool, so it is shown on the page, red, and does not enter this ruling.
// lane   in lane when what is given is a run: its summary, with the falsifications it applied.
// health the repository cannot see its page's visitors or callers from inside it, so it says so.
import { verdicts } from '../src/claims.mjs';

const ruled = (input) => verdicts(input).filter((x) => x.id.startsWith('A'));

export async function judge(input) {
  const v = ruled(input);
  if (v.some((x) => x.pass === null)) return 'refused';
  return v.every((x) => x.pass === true) ? 'verified' : 'unverified';
}

export async function inLane(input) {
  return ruled(input).every((x) => x.pass !== null);
}

export async function health() {
  return { used: null, dependedOn: null, lastEarned: null };
}
