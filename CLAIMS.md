# Agent Audit Trail: conformance and re-prover: the claims, registered before the sealed run

This file is committed, with the seal (`SEAL.json`), before the run is made. The verdicts are worked out by `src/claims.mjs` from the recorded run,
and the bars in that file are the bars below (this file is written from it by `scripts/claims-md.mjs`, and CI checks they match). A claim that fails stays on the
page, failed, in red. No bar is moved after the run.

Everything in the run is made up: a payments agent for a bank that does not exist, paying people who do not exist, under a small policy written for the run.
The run is deterministic (seeded; Ed25519 signatures are deterministic), so anyone can make it again: `node scripts/run.mjs --check`.

The draft is draft-sharif-agent-audit-trail-12 (11 December 2026), read at the IETF datatracker. Where the draft leaves a point open, this build picks a reading and
lists it on the page; none of the claims is a claim about what the draft's author meant.

## How the run was developed, said plainly

The run is deterministic and takes seconds, so while the kernel was built it was run in small and trial sizes (3, 12 and 60 runs), to see that it ran and to fix the
made-up scenarios when a falsification did not behave as its name says. The bars below were written before the first of those runs and have not been changed since.
What the seal freezes is the kernel, the scenarios, the run assembler and the bars, before the run that is committed. A reader should weigh it accordingly: the run
shows the kernel does what its tests say on made-up logs, and the tests, the mutation gate and the RFC test vectors are what carry the weight.

## Round two: what this run supersedes, said plainly

The first sealed run (seal `a2db4238be91`, committed at `e7e738d` and `b6b1b91`; 60 made-up logs; mutation gate 568 of 568; A1 to A7 passed, D1 red) is not deleted. It stays in
the git history, and the page says it was superseded. On 14 December 2026 an adversarial review of the twelve readings of the draft found defects in the kernel it had
sealed: a deletion the draft requires (9.3) read as tampering; a number outside the numeric profile (6.1) was a warning, not an indeterminate; an epoch that runs past one
log (6.4) could be called tampered; a heartbeat gap (8.4) was a failure; a completeness statement over a scope wider than the log (8.5) gave a false count failure.
Those were fixed in the kernel, the kernel was sealed again, and this run was made again from the new seal. The bars A1 to A7 and D1 are the same words as in round
one. A8 and A9 are new, written before this run, and ask for the fixed behaviour. A reading that is still open stays marked open on the page.

## The claims

**A1 · It emits conformant logs, and re-runs them true.** Every one of the made-up agent runs, written by the recorder, checks clean against the draft with nothing to say (no failure and no warning), ends in a close record that is signed, re-runs to TRUE, and written again from the same seed is byte for byte the same; and the runs hold all three decisions (approve, reject, escalate) at least 5 times each, so the run is not one easy case.

**A2 · A hash chain and a signature catch edits.** Every edit, deletion, insertion, reorder, edit of the close record and damaged signature, made without the recorder's key, is caught as TAMPERED, and by the check named for it in advance (the chain check for the first four, the signature check for the last two), every time.

**A3 · The format rules catch a log that is not the format.** A log changed by someone who holds the key (so its chain and every signature are good again) and that then breaks a rule of the draft (a timestamp moved back, the principal removed, the authority behind an L2 record blanked, a refusal written after the fact, a record id used twice) is caught as NONCONFORMANT, by the check named for it in advance, every time.

**A4 · Re-running catches what the chain cannot.** A log changed by someone who holds the key, whose rules all still hold and whose chain and every signature are good (so the conformance check alone accepts it), but which says a decision, a payment or an evidence trail that the recorded policy and the recorded inputs do not give (a different decision written in, a part of it rewritten, a bigger payment than the one approved, a decision on evidence the log never held), is accepted by the conformance check alone every time, and caught by re-running as NOT-TRUE, by the finding named for it in advance, every time.

**A5 · The honest limit: a coordinated rewrite is caught only by an anchor or a pin.** A log rewritten end to end by someone who holds the key (the evidence, the decision, the chain, the signatures, all agreeing) is NOT caught by checking and re-running alone, and that is reported as measured; it is caught every time once the chain head was anchored outside the writer's reach, and a swap to a laxer policy is caught every time once the policies that may be used are pinned.

**A6 · A cut tail is never called complete.** A log with its close and its last record cut off is never reported as closed or complete (it is reported as inconclusive), every time, and is caught as TAMPERED every time once the chain head was anchored.

**A7 · A model decision is called reproducible only on a closed closure.** A decision that claims to be reproducible (draft section 13) is refused as NOT-TRUE, naming the missing piece, whichever one of the six pieces of its closure (weights, tokenizer, chat template, engine build, decoding configuration, environment) is missing, every time; with the closure whole and a runner supplied, the decision is re-run and matches every time; with the output altered it is refused every time; a decision that does not say how it can be re-run is held as UNPROVEN every time.

**A8 · A lawful deletion verifies, and a forged one is caught.** A record deleted the way draft section 9.3 describes (replaced by a signed tombstone that carries the hash of what it replaced) leaves the log conformant, closed and protected, with the erasure reported as a finding and nothing else to say, and the decisions still re-run to TRUE, every time; a deleted decision leaves the log UNPROVEN, since it can no longer be re-run, every time; a tombstone left unsigned in a signed chain, or one that carries some other hash, is caught as TAMPERED, by the check named for it in advance, every time.

**A9 · A number outside the draft's profile gets no verdict.** A log changed by someone who holds the key, and carrying a number outside the numeric profile of draft section 6.1 (a non-integer real, an integer beyond 2^53 minus 1, a negative zero), is given no verdict, INDETERMINATE, by the check named for it in advance, every time: it is neither passed nor called tampered.

**D1 · The draft's own worked example is a usable test vector.** A log made from the shapes of the worked example in the draft's Appendix A (a session_id that is not a UUID, hash values cut short with an ellipsis) passes the conformance check, so that the draft's example can serve as a test vector for a verifier.

## What is not claimed

- That a log which re-runs TRUE is true about the world. Re-running proves the recorded decision follows from the recorded policy and the recorded inputs. It cannot
  show that a tool really returned what the log says it did; for that the tool's own signed reply, or an anchor outside the writer's reach, is needed. A5 measures this limit.
- That a log checked here is "compliant" with the EU AI Act, SOC 2 or ISO/IEC 42001. The mapping on the page says what a log can evidence; it is not a compliance assessment.
- Anything about a real agent, a real bank or a real government body. No real log was used.
- That the draft will not change: it is an individual Internet-Draft, not endorsed by the IETF, and this build follows revision -12.
