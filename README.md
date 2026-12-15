**Live: https://sjgant80-hub.github.io/agent-audit-conformance/**

# Agent Audit Trail: conformance and re-prover

Competitors build the recorder that makes an agent's log tamper-evident. This certifies that a log **conforms to the emerging IETF standard**, then **runs the recorded
decisions again** to show the log is **true**, not merely unedited. A hash chain proves nobody edited a log. It cannot prove the log is right.

It follows [`draft-sharif-agent-audit-trail-12`](https://datatracker.ietf.org/doc/html/draft-sharif-agent-audit-trail) (11 December 2026, an individual Internet-Draft, not
endorsed by the IETF), read in full at the datatracker.

| | |
| --- | --- |
| **6** | gated files: the kernel, the scenarios, the run, the claims, the cost sum and the genome cell |
| **639 / 639** | planted bugs caught by the mutation gate, none excused ([the record](data/gates.json)); the kernel alone 458 / 458 |
| **60** | made-up agent logs in the sealed run (seal `0fa64a20dd3f`, round two), with every falsification tried on each ([the run](data/run.json), made again by `node scripts/run.mjs --check`). It supersedes the first run (seal `a2db4238be91`), openly: see CLAIMS.md |
| **RFC 8785 · RFC 6962 · RFC 7638 · RFC 8037** | the kernel is checked against the RFCs' own test data: the number table, the sorting vector, the Merkle tree for every size to 70, the key thumbprint, an Ed25519 signature |

## Use

```
node scripts/check.mjs log.jsonl --tape tape.json --keys keys.json --head <anchored head> --tools payment_transfer
```

Exit code 0 TRUE · 1 NOT-TRUE, TAMPERED or NONCONFORMANT · 2 UNPROVEN or INDETERMINATE · 3 unreadable. Or open the live page and paste a log: nothing leaves your device.

```
node --test test/*.test.mjs     # the kernel, the scenarios, the run, the claims, the check command, the page and the house standard
node scripts/run.mjs --check    # the sealed run, made again from nothing, is the committed run, byte for byte
node scripts/gates.mjs --witness <witness.mjs> --check   # the mutation gate, with the committed counts
```

## What the verdict means

| Verdict | Meaning |
| --- | --- |
| TRUE | Conformant, and every decision ran again to the result in the log. True to the recorded inputs. |
| NOT-TRUE | A decision, a payment or an evidence trail does not re-run to what the log says. |
| TAMPERED | A hash, a signature, a batch or the anchored head does not match. |
| NONCONFORMANT | The log breaks a rule of the draft. |
| INDETERMINATE | No verdict can be given: a number outside the draft's numeric profile, an ES256 signature that verifies only under the other reading of its hash, or an epoch or a scope the log holds only part of. |
| UNPROVEN | Nothing shown false, but not every decision could be re-run. |

## What truly conforms to the draft, and what is only claimed

**Implemented and tested from the draft:** the mandatory and optional fields and their types (3.1, 3.2), size limits (3.3), the record-phase rules (4.2), high-risk
pre-execution (4.3), independent recording from L2 (5.2), the fail-safe trust level for payments (5.3), canonical form and the hash chain (6.1, 6.3), the bytes a signature
covers and the key id (6.2), Merkle batches (6.4), action detail by type (7), genesis, chain, close, heartbeat cadence and completeness statements (8), JSONL (10.1) and the
decision-reproducibility closure (13).

**Readings taken where the draft is silent or unclear** (all listed on [the page](https://sjgant80-hub.github.io/agent-audit-conformance/#draft)): ES256 as ECDSA over the
canonical bytes (one hash), with a signature that verifies only over the digest (two hashes) reported INDETERMINATE; the session hash over the prev_hash values the log carries;
every number outside the draft's profile INDETERMINATE (the reader's own coercions of 1.0 and 1e2 too, where the runtime shows how a number was written); payloads hashed in
canonical form; the draft's "promote the odd node" checked equal to RFC 6962 for every size to 70; an epoch that runs past one log (each proof must lead to the root, the log is
not called tampered); a completeness statement not counting itself, its digest accepted under either ordering, and a scope wider than the log INDETERMINATE when the log holds fewer records;
a heartbeat gap as a warning; and a tombstone (9.3) accepted through its `tombstone_hash`, signed in a signed chain.

**Reviewed adversarially on 14 Dec 2026 (Opus); the defects it found were fixed in round two, in the open.** The first sealed run (seal `a2db4238be91`, commits `e7e738d` and
`b6b1b91`, 568/568) found no fault in itself and was wrong about four readings: tombstones (9.3) were reported as tampering although the draft gives the rule; a non-integer
real was a warning where 6.1 says reject or report indeterminate; an epoch that spans sessions could be called tampered; a heartbeat gap was a failure; a scope wider than
the log gave a false completeness count failure. The kernel was fixed, sealed again, gated again and run again; the first run is superseded and stays in the history.
**Still open, and marked open on the page:** ES256 has not been run against the author's published vectors; a swapped `leaf_index` in an epoch the log holds only part of is not
caught (it is outside the leaf hash); a revision -06 log without `principal` fails where the draft then said SHOULD; 4.3 accepts any earlier successful pre-execution record
when the action names no authorisation; delegation (5.3) and the agent-key/recorder-key difference (5.2) are not checked; who may hold a deleting key (9.3) is policy, not checked.

**Not covered:** validation of platform attestations and RFC 3161 tokens (they need a trust anchor the checker does not hold; they are carried and reported as not checked),
ML-DSA-65 and hybrid signature checking (no browser can check them yet; the job is built and handed on), Syslog and CSV export, and retention (a property of storage, not of a log).

**Claimed but not a compliance assessment.** The mapping to EU AI Act Article 12, SOC 2 and ISO/IEC 42001 says what a log can evidence. The draft says the same of its own mapping.
Checked against the Act's text: Article 19 (not 12(1)) carries the six-month minimum; Article 72 is post-market monitoring, and reporting of serious incidents is Article 73.
The draft gets both of those slightly wrong. The application dates (2 December 2027 for Annex III) are from the consolidated text at artificialintelligenceact.eu, an unofficial
source; the Official Journal is the authority.

## The honest limits and the red

- **D1 is red and stays red.** The draft's own worked example (Appendix A) cannot be a test vector: its session id is not a UUID and its hashes are cut short with an ellipsis.
- **A5 measures the limit.** A log rewritten end to end by someone with the signing key (evidence, decision, chain, signatures, all agreeing) is not caught by checking and
  re-running. It is caught by an anchored chain head, and a swap to a laxer policy by a pinned list of policies. The run shows both.
- **Everything in the run is made up.** A payments agent for a bank that does not exist. The demo signing key is published and signs made-up data only. No real log has been run through this.
- **TRUE is true to the recorded inputs.** It cannot show a tool returned what the log says. That needs the tool's own signed reply, or an anchor.

<details><summary>How it is built</summary>

Built from [the house standard](https://github.com/sjgant80-hub/house-standard): claims registered in [CLAIMS.md](CLAIMS.md) before the run, a seal (`SEAL.json`) over the
kernel, the scenarios, the run assembler, the claims and the claims file, a mutation gate on every kernel, a page that re-derives its numbers in your browser, the estate
genome's birth check, and the quantum gate (the signature algorithms the draft names are accepted in [data/accepted.json](data/accepted.json), each with a reason).

`src/aat.mjs` is the kernel in one file: JCS, chain, Merkle, signature bytes, recorder, checker, policy engine, re-prover, verdict, mapping.

</details>

MIT licence (holder Simon Gant). Built by Kar. Supplied by [AI Native Solutions](https://www.ai-nativesolutions.com).

Powered by the Konomi architecture, created by Thomas Frumkin.
