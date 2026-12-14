**Live: https://sjgant80-hub.github.io/agent-audit-conformance/**

# Agent Audit Trail: conformance and re-prover

Competitors build the recorder that makes an agent's log tamper-evident. This certifies that a log **conforms to the emerging IETF standard**, then **runs the recorded
decisions again** to show the log is **true**, not merely unedited. A hash chain proves nobody edited a log. It cannot prove the log is right.

It follows [`draft-sharif-agent-audit-trail-12`](https://datatracker.ietf.org/doc/html/draft-sharif-agent-audit-trail) (11 December 2026, an individual Internet-Draft, not
endorsed by the IETF), read in full at the datatracker.

| | |
| --- | --- |
| **6** | gated files: the kernel, the scenarios, the run, the claims, the cost sum and the genome cell |
| **568 / 568** | planted bugs caught by the mutation gate, none excused ([the record](data/gates.json)) |
| **60** | made-up agent logs in the sealed run, with every falsification tried on each ([the run](data/run.json), made again by `node scripts/run.mjs --check`) |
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
| INDETERMINATE | A number outside the draft's numeric profile: the hash cannot be called verified. |
| UNPROVEN | Nothing shown false, but not every decision could be re-run. |

## What truly conforms to the draft, and what is only claimed

**Implemented and tested from the draft:** the mandatory and optional fields and their types (3.1, 3.2), size limits (3.3), the record-phase rules (4.2), high-risk
pre-execution (4.3), independent recording from L2 (5.2), the fail-safe trust level for payments (5.3), canonical form and the hash chain (6.1, 6.3), the bytes a signature
covers and the key id (6.2), Merkle batches (6.4), action detail by type (7), genesis, chain, close, heartbeat cadence and completeness statements (8), JSONL (10.1) and the
decision-reproducibility closure (13).

**Readings taken where the draft is silent or unclear** (all listed on [the page](https://sjgant80-hub.github.io/agent-audit-conformance/#draft)): ES256 as ECDSA over the
canonical bytes (one hash); the session hash over the record hashes of records 0 to N-1; non-integer numbers as a warning; payloads hashed in canonical form; the draft's
"promote the odd node" checked equal to RFC 6962 for every size to 70; leaf_index checked against the audit path when the whole epoch is present; a completeness
statement not counting itself; "materially longer" than the heartbeat as more than twice.

**Reviewed adversarially on 14 Dec 2026 (Opus), with defects found and not yet fixed** (they need a new seal and run): tombstones (9.3) are reported as tampering although the draft gives the rule (`tombstone_hash`); a non-integer real is a warning where 6.1 says reject or report indeterminate; an epoch that spans sessions can be wrongly called tampered; a heartbeat gap is a failure where the draft calls it evidence of missing records; a scope wider than the log gives a false completeness count failure; and ES256 (one hash) has not been checked against another implementation. Details on the page under "The draft".

**Not covered:** tombstones (9.3; the rule is in the draft, not implemented here), validation of platform attestations and RFC 3161 tokens (they need a trust anchor
the checker does not hold; they are carried and reported as not checked), ML-DSA-65 and hybrid signature checking (no browser can check them yet; the job is built and handed
on), Syslog and CSV export, and retention (a property of storage, not of a log).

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
