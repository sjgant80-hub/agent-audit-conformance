// aat.mjs — the kernel. One file, pure, synchronous, no clock and no randomness of its own: the same input is the same output,
// in Node and in a browser tab. It does three things for a log written to draft-sharif-agent-audit-trail-12 (the draft, below):
//   1. EMIT     recorder(): an agent run as a hash-chained log in the draft's record format (RFC 8785 JCS, SHA-256, prev_hash).
//   2. CHECK    checkLog(): is this log conformant: schema (§3, §7), canonicalization (§6.1), chain (§6.3, §8), signatures (§6.2,
//               by jobs a caller runs), Merkle batches (§6.4), session close (§8.3), recording rules (§4, §5).
//   3. RE-PROVE reprove(): the part the draft's chain cannot do. Run the recorded decisions again, on the recorded inputs, with the
//               recorded policy, and compare byte for byte. A chain proves a log was not EDITED; re-running proves it is TRUE
//               to its own inputs. prove() joins the two into one verdict.
// What the draft leaves open, this file picks and says so where it picks (search "READING:"). Every pick is listed on the page.
//
//   jcs(v)                       RFC 8785 text, or throws on a value JSON cannot carry
//   recordHash(rec)              hex SHA-256 of JCS(rec without "batch")
//   checkLog(records, opts)      → { verdict: pass|fail|indeterminate, findings, completeness, head, ... }       never throws
//   reprove(records, tape, opts) → { verdict: TRUE|NOT-TRUE|UNPROVEN, decisions, findings, ... }                 never throws
//   prove(records, tape, opts)   → one verdict for both                                                          never throws
import { sha256, hex } from '../vendor/light/sha256.mjs';

export const DRAFT = 'draft-sharif-agent-audit-trail-12';
export const ENUMS = Object.freeze({
  action: ['tool_call', 'tool_response', 'decision', 'delegation', 'escalation', 'error', 'lifecycle'],
  outcome: ['success', 'failure', 'timeout', 'denied', 'escalated'],
  trust: ['L0', 'L1', 'L2', 'L3', 'L4'],
  phase: ['pre_execution', 'post_execution', 'concurrent'],
  principal: ['human', 'organization', 'service', 'agent'],
  sigAlg: ['ES256', 'ML-DSA-65', 'Ed25519'],
  event: ['session_start', 'session_end', 'pause', 'resume', 'configuration_change', 'key_rotation', 'trust_level_change', 'heartbeat', 'completeness_statement', 'record_deleted'],
  errorCategory: ['transport', 'authentication', 'authorization', 'validation', 'timeout', 'internal', 'external'],
  urgency: ['low', 'medium', 'high', 'critical'],
});
export const LIMITS = Object.freeze({ softBytes: 65536, hardBytes: 262144, heartbeatFactor: 2 });

const enc = new TextEncoder();
export const utf8 = (s) => enc.encode(String(s));
export const sha256hex = (bytes) => hex(sha256(bytes));
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const own = (o, k) => isObj(o) && Object.prototype.hasOwnProperty.call(o, k);
const str = (x) => typeof x === 'string';
const cat = (...parts) => { const o = new Uint8Array(parts.reduce((a, p) => a + p.length, 0)); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; };
const unhex = (h) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
const F = (sev, id, at, rule, msg) => ({ sev, id, at, rule, msg });

// ── RFC 8785 JCS ──────────────────────────────────────────────────────────────────────────────────────────────────
const LONE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
export function jcs(v) {
  if (v === null) return 'null';
  const t = typeof v;
  if (t === 'boolean') return v ? 'true' : 'false';
  if (t === 'string') { if (LONE.test(v)) throw new TypeError('lone surrogate'); return JSON.stringify(v); }
  if (t === 'number') { if (!Number.isFinite(v)) throw new TypeError('not a JSON number'); return Object.is(v, -0) ? '0' : String(v); }
  if (Array.isArray(v)) return `[${Array.from(v, jcs).join(',')}]`;
  const proto = t === 'object' ? Object.getPrototypeOf(v) : 0;
  if (proto === Object.prototype || proto === null) return `{${Object.keys(v).sort().map((k) => `${jcs(k)}:${jcs(v[k])}`).join(',')}}`;
  throw new TypeError(`not JSON: ${t}`);
}
export const jcsBytes = (v) => utf8(jcs(v));
export const digestOf = (v) => sha256hex(jcsBytes(v));
export const detach = (rec) => { const o = {}; for (const k of Object.keys(rec)) if (k !== 'batch') o[k] = rec[k]; return o; };
export const recordHash = (rec) => sha256hex(jcsBytes(detach(rec)));

// §6.1 numeric profile: integers in ±(2^53−1) are in profile; larger integers, non-integer reals and negative zero are out. A verifier that meets
// one MUST NOT silently coerce it: it rejects or reports the recomputation as indeterminate. This kernel reports it indeterminate (never a verdict).
export function numericIssues(v, path = '$', out = []) {
  if (typeof v === 'number') {
    if (Object.is(v, -0)) out.push({ path, kind: 'negative-zero' });
    else if (Number.isInteger(v)) { if (Math.abs(v) > Number.MAX_SAFE_INTEGER) out.push({ path, kind: 'unsafe-integer' }); } else out.push({ path, kind: 'non-integer' });
  } else if (Array.isArray(v)) v.forEach((x, i) => numericIssues(x, `${path}[${i}]`, out));
  else if (isObj(v)) for (const k of Object.keys(v)) numericIssues(v[k], `${path}.${k}`, out);
  return out;
}

// ── formats ───────────────────────────────────────────────────────────────────────────────────────────────────────
const HEX64 = /^[0-9a-f]{64}$/;
const NONCE = /^[0-9a-f]{32,}$/;
const UUID4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const URI = /^[A-Za-z][A-Za-z0-9+.-]*:\S+$/;
const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/;
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/;
const isUuid = (v) => str(v) && UUID4.test(v);
const isUri = (v) => str(v) && URI.test(v);
const isHex = (v) => str(v) && HEX64.test(v);
const isCode = (v) => str(v) && v !== '';

// RFC 3339 → milliseconds since the epoch (fractions kept), or NaN. A leap second (:60) is accepted as the RFC allows.
export function tsMs(s) {
  const m = str(s) ? RFC3339.exec(s) : null;
  if (!m) return NaN;
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number), oh = Number(m[9] ?? 0), om = Number(m[10] ?? 0);
  if (mo < 1 || mo > 12 || d < 1 || d > new Date(Date.UTC(y, mo, 0)).getUTCDate() || h > 23 || mi > 59 || se > 60 || oh > 23 || om > 59) return NaN;
  const off = (m[8] === '-' ? -1 : 1) * (oh * 60 + om);
  return Date.UTC(y, mo - 1, d, h, mi, se) + (m[7] ? Number(`0.${m[7]}`) * 1000 : 0) - off * 60000;
}

// ── Merkle (§6.4): RFC 6962 leaf and node prefixes, an odd last node promoted unchanged ───────────────────────────────
export const leafHash = (rec) => sha256(cat(Uint8Array.of(0), jcsBytes(detach(rec))));
const nodeHash = (l, r) => sha256(cat(Uint8Array.of(1), l, r));
export function merkleLevels(leaves) {
  const levels = [leaves];
  while (levels[levels.length - 1].length > 1) {
    const cur = levels[levels.length - 1], next = [];
    for (let i = 0; i < cur.length; i += 2) next.push(i + 1 < cur.length ? nodeHash(cur[i], cur[i + 1]) : cur[i]);
    levels.push(next);
  }
  return levels;
}
export const merkleRoot = (recs) => (recs.length ? hex(merkleLevels(recs.map(leafHash)).at(-1)[0]) : null);
export function auditPath(recs, idx) {
  const path = [];
  let i = idx;
  for (const level of merkleLevels(recs.map(leafHash)).slice(0, -1)) {
    if ((i ^ 1) < level.length) path.push({ hash: hex(level[i ^ 1]), side: i % 2 ? 'left' : 'right' });
    i >>= 1;
  }
  return path;
}
export function pathRoot(rec, path) {
  let h = leafHash(rec);
  for (const p of path) h = p.side === 'left' ? nodeHash(unhex(p.hash), h) : nodeHash(h, unhex(p.hash));
  return hex(h);
}
const goodPath = (p) => Array.isArray(p) && p.every((e) => isObj(e) && isHex(e.hash) && (e.side === 'left' || e.side === 'right'));
export const attachBatch = (recs, epoch_id) => {
  const root = merkleRoot(recs);
  return recs.map((r, i) => ({ ...detach(r), batch: { epoch_id, merkle_root: root, leaf_index: i, inclusion_proof: auditPath(recs, i) } }));
};

// ── session hash (§8.3) ───────────────────────────────────────────────────────────────────────────────────────────
// READING: the draft writes prev_hash(1)…prev_hash(N) and then says these are the record_hashes of records 0…N−1, raw 32-byte digests.
export const sessionHash = (before) => hex(sha256(cat(...before.map((r) => sha256(jcsBytes(detach(r)))))));
// the check side hashes the prev_hash values the log actually carries (records 1 … N, the close record's included), not hashes it recomputes:
// the two are the same on an intact log, and only the stored ones survive a tombstone (§9.3).
export const storedSessionHash = (all) => hex(sha256(cat(...all.slice(1).map((r) => unhex(r.prev_hash)))));

// ── signatures (§6.2): the kernel builds the jobs; a caller with a crypto library runs them ──────────────────────────
const B64U = /^[A-Za-z0-9_-]*$/;
export function b64uDecode(s) {
  if (!str(s) || !B64U.test(s) || s.length % 4 === 1) return null;
  try { return Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)); } catch { return null; }
}
export const b64uEncode = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
// RFC 7638 thumbprint: the required members only, in lexicographic order, no whitespace, SHA-256, base64url without padding.
export function jwkThumbprint(jwk) {
  const members = { EC: ['crv', 'kty', 'x', 'y'], OKP: ['crv', 'kty', 'x'] }[isObj(jwk) ? jwk.kty : ''];
  if (!members || !members.every((k) => str(jwk[k]))) return null;
  return b64uEncode(sha256(utf8(`{${members.map((k) => `${JSON.stringify(k)}:${JSON.stringify(jwk[k])}`).join(',')}}`)));
}
const stripSig = (rec) => { const o = detach(rec); delete o.signature; delete o.signature_classical; return o; };
// READING: "sign the SHA-256 hash of the canonical bytes". ES256 is ECDSA with SHA-256 over the canonical bytes (which signs that hash once;
// signing the digest again would hash twice). Ed25519 and ML-DSA-65 take the 32-byte digest itself as the message, as the draft says.
export function signedMaterial(rec) {
  const canonical = jcsBytes(stripSig(rec));
  return { canonical, digest: sha256(canonical) };
}
export function signatureJobs(records, keys = {}) {
  const jobs = [];
  (Array.isArray(records) ? records : []).forEach((r, at) => {
    if (!isObj(r) || !own(r, 'signature')) return;
    try {
      const jwk = isObj(keys) && own(keys, r.signer_kid) ? keys[r.signer_kid] : null;
      jobs.push({ at, alg: r.sig_alg ?? 'ES256', kid: r.signer_kid ?? null, jwk, kidOk: jwk !== null && jwkThumbprint(jwk) === r.signer_kid, signature: b64uDecode(r.signature), ...signedMaterial(r) });
    } catch { jobs.push({ at, alg: null, kid: null, jwk: null, kidOk: false, signature: null, canonical: null, digest: null }); }
  });
  return jobs;
}

// ── JSONL (§10.1): one record per line, in chain order. Written in JCS (§10.4), so a record read back hashes as it did ─────
// §6.1: a verifier must not silently coerce an out-of-profile number. JSON.parse does (1.0 becomes 1, 1e2 becomes 100), so where the runtime
// shows the literal as written (JSON.parse source text access) the ones that are not their own canonical form come back in "lexical".
const sourceAccess = (() => { let seen = false; JSON.parse('1.0', (k, v, ctx) => { seen = ctx?.source === '1.0'; return v; }); return seen; })();
const canonicalNumber = (v, src) => { try { return jcs(v) === src; } catch { return false; } };
export function parseJsonl(text) {
  const records = [], errors = [], lexical = [];
  if (!str(text)) return { records, errors: [{ line: 0, msg: 'not text' }], lexical, lexicalChecked: false };
  text.replace(/^\uFEFF/, '').split('\n').forEach((raw, i) => {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (line.trim() === '') return;
    const notes = [];
    try {
      const rec = JSON.parse(line, sourceAccess ? (key, v, ctx) => { if (typeof v === 'number' && str(ctx?.source) && !canonicalNumber(v, ctx.source)) notes.push({ key, source: ctx.source }); return v; } : undefined);
      records.push(rec);
      for (const n of notes) lexical.push({ at: records.length - 1, ...n });
    } catch { errors.push({ line: i + 1, msg: 'not valid JSON' }); }
  });
  return { records, errors, lexical, lexicalChecked: sourceAccess };
}
export const toJsonl = (records) => `${records.map(jcs).join('\n')}\n`;

// ── deterministic ids and clock, for a run that must come out the same twice ──────────────────────────────────────────
export function idStream(seed) {
  let n = 0;
  return () => {
    const d = sha256(utf8(`${seed}:${n++}`));
    d[6] = (d[6] & 0x0f) | 0x40; d[8] = (d[8] & 0x3f) | 0x80;
    const h = hex(d.subarray(0, 16));
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
  };
}
export function clock(startMs, stepMs) { let t = startMs; return () => { const s = new Date(t).toISOString(); t += stepMs; return s; }; }

// ── §8.5 completeness statements ──────────────────────────────────────────────────────────────────────────────────
// The in-scope records, ordered by (timestamp, prev_hash), and their count and Merkle root.
// READING: a statement does not count itself; a null prev_hash sorts first; the root of no records is SHA-256 of nothing (RFC 6962).
const cmp = (x, y) => (x < y ? -1 : x > y ? 1 : 0);
const inScope = (r, sc, asOf) => isObj(r) && (!own(sc, 'agent_ids') || sc.agent_ids.includes(r.agent_id)) && (!own(sc, 'session_ids') || sc.session_ids.includes(r.session_id))
  && (!own(sc, 'from') || tsMs(r.timestamp) >= tsMs(sc.from)) && (!own(sc, 'to') || tsMs(r.timestamp) <= tsMs(sc.to)) && tsMs(r.timestamp) <= asOf;
// READING: "ordered by (timestamp, prev_hash)" does not say instant or string. By instant is the default; checking tries the string order as well.
export function completenessSet(records, scope, asOf, order = 'instant') {
  const key = order === 'string' ? (r) => String(r.timestamp) : (r) => tsMs(r.timestamp);
  const set = records.filter((r) => inScope(r, scope, asOf)).sort((a, b) => cmp(key(a), key(b)) || cmp(a.prev_hash ?? '', b.prev_hash ?? ''));
  return { record_count: set.length, set_digest: set.length > 0 ? merkleRoot(set) : sha256hex(new Uint8Array(0)) };
}

// ── 1. EMIT ───────────────────────────────────────────────────────────────────────────────────────────────────────
// recorder(cfg).append(type, detail, outcome, phase, extra) chains each record to the last. close() writes the §8.3 close record.
export function recorder(cfg) {
  const { agent_id, agent_version, principal, session_id, trust_level = 'L1', now, id, sequence = false, recording_component = null, signer = null, nonce = null } = cfg;
  const recs = [];
  const append = (action_type, action_detail, outcome = 'success', record_phase = 'post_execution', extra = {}) => {
    const prev = recs[recs.length - 1];
    const r = { record_id: id(), timestamp: now(), agent_id, agent_version, principal, session_id, action_type, action_detail, outcome, trust_level, record_phase, parent_record_id: prev ? prev.record_id : null, prev_hash: prev ? recordHash(prev) : null, ...extra };
    if (sequence) r.sequence_number = recs.length;
    if (recording_component) r.recording_component = recording_component;
    if (nonce) r.nonce = nonce();
    // §6.2: sig_alg and signer_kid go in first, so the signature covers them
    if (signer) { r.sig_alg = signer.alg; r.signer_kid = signer.kid; r.signature = b64uEncode(signer.sign(signedMaterial(r))); }
    recs.push(r);
    return r;
  };
  return {
    records: recs, append,
    statement: (scope, as_of = recs[recs.length - 1].timestamp) => append('lifecycle', { event: 'completeness_statement', scope, as_of, ...completenessSet(recs, scope, tsMs(as_of)) }, 'success', 'post_execution'),
    start: (detail = {}) => append('lifecycle', { event: 'session_start', new_state: 'active', ...detail }, 'success', 'concurrent'),
    close: (detail = {}) => {
      const first = tsMs(recs[0].timestamp), at = now();
      return append('lifecycle', { event: 'session_end', previous_state: 'active', new_state: 'closed', session_hash: sessionHash(recs), record_count: recs.length + 1, duration_ms: Math.max(0, Math.round(tsMs(at) - first)), ...detail }, 'success', 'post_execution', { timestamp: at });
    },
  };
}

// ── 3 (first). the policy engine: a decision as data, so it can be run again ─────────────────────────────────────────
// A policy is { v:'aat-policy/1', id, version, rules:[{ id, when, then }], default }. then ∈ approve|reject|escalate. First match wins.
// when ∈ { all:[…] } | { any:[…] } | { not:… } | { path, op, value } with op ∈ eq ne gt gte lt lte in. A path that is not there is false for
// every op, so a missing fact never approves by accident (put the fact in a "not" to refuse on a missing fact).
export const DECISIONS = Object.freeze({ approve: 'success', reject: 'denied', escalate: 'escalated' });
const OPS = {
  eq: (a, b) => a === b, ne: (a, b) => a !== b, gt: (a, b) => typeof a === 'number' && typeof b === 'number' && a > b, gte: (a, b) => typeof a === 'number' && typeof b === 'number' && a >= b,
  lt: (a, b) => typeof a === 'number' && typeof b === 'number' && a < b, lte: (a, b) => typeof a === 'number' && typeof b === 'number' && a <= b, in: (a, b) => Array.isArray(b) && b.includes(a),
};
function lookup(root, path) {
  let cur = root;
  for (const k of String(path).split('.')) { if (!own(cur, k)) return { found: false }; cur = cur[k]; }
  return { found: true, value: cur };
}
function holds(cond, input, depth = 0) {
  if (!isObj(cond) || depth > 8) return false;
  if (own(cond, 'all')) return Array.isArray(cond.all) && cond.all.length > 0 && cond.all.every((c) => holds(c, input, depth + 1));
  if (own(cond, 'any')) return Array.isArray(cond.any) && cond.any.some((c) => holds(c, input, depth + 1));
  if (own(cond, 'not')) return !holds(cond.not, input, depth + 1);
  const got = str(cond.path) && own(OPS, cond.op) ? lookup(input, cond.path) : { found: false };
  return got.found && OPS[cond.op](got.value, cond.value);
}
export function validPolicy(p) {
  return isObj(p) && p.v === 'aat-policy/1' && str(p.id) && Array.isArray(p.rules) && p.rules.length <= 64 && own(DECISIONS, p.default)
    && p.rules.every((r) => isObj(r) && isCode(r.id) && own(DECISIONS, r.then) && isObj(r.when));
}
export function decide(policy, input) {
  if (!validPolicy(policy)) return null;
  const hit = policy.rules.find((r) => holds(r.when, input));
  return hit ? { decision: hit.then, rule: hit.id } : { decision: policy.default, rule: 'default' };
}

// the tape: a content-addressed store of what the hashes in the log stand for. { v:'aat-tape/1', items:{ <sha256 hex of JCS(value)>: value } }
export const newTape = () => ({ v: 'aat-tape/1', items: {} });
export function tapePut(tape, value) { const h = digestOf(value); tape.items[h] = value; return h; }
const safeDigest = (v) => { try { return digestOf(v); } catch { return null; } };

// ── 2. CHECK ──────────────────────────────────────────────────────────────────────────────────────────────────────
const DETAIL = {
  tool_call: [['tool_name', isCode], ['parameters_hash', isHex]],
  tool_response: [['tool_name', isCode], ['response_hash', isHex], ['parent_call_id', isUuid]],
  decision: [['decision_type', isCode]],
  delegation: [['delegate_agent_id', isUri], ['delegate_trust_level', (v) => ENUMS.trust.includes(v)], ['task_description_hash', isHex]],
  escalation: [['escalation_reason', isCode], ['escalation_target', isCode]],
  error: [['error_code', isCode], ['error_message', str], ['error_category', (v) => ENUMS.errorCategory.includes(v)], ['recoverable', (v) => typeof v === 'boolean']],
  lifecycle: [['event', (v) => ENUMS.event.includes(v)]],
};
const num01 = (v) => typeof v === 'number' && v >= 0 && v <= 1;
const nonneg = (v) => typeof v === 'number' && v >= 0;
const OPTIONAL = {
  human_override: isObj, risk_score: num01, model_id: isCode, input_hash: isHex, output_hash: isHex, latency_ms: nonneg, content_fingerprint: isHex,
  cost_estimate: (v) => isObj(v) && typeof v.amount === 'number' && /^[A-Z]{3}$/.test(v.currency),
  sanctions_check: isObj, jurisdiction: (v) => str(v) && /^[A-Z]{2}$/.test(v), signature: isCode, sig_alg: (v) => ENUMS.sigAlg.includes(v), signer_kid: isCode,
  signature_classical: isCode, signer_kid_classical: isCode, nonce: (v) => str(v) && NONCE.test(v), sequence_number: (v) => Number.isInteger(v) && v >= 0,
  recording_component: isUri, deny_reasons: (v) => Array.isArray(v) && v.every(str), trust_assignment: isObj, batch: isObj, platform_attestation: isObj,
  external_timestamp: (v) => isObj(v) && isCode(v.tsa_url) && isCode(v.token) && isCode(v.anchored_at), prior_generation_tail: isObj,
};
const MANDATORY = {
  record_id: isUuid, timestamp: (v) => Number.isFinite(tsMs(v)), agent_id: isUri, principal: isObj, agent_version: (v) => str(v) && SEMVER.test(v), session_id: isUuid,
  action_type: (v) => ENUMS.action.includes(v), action_detail: isObj, outcome: (v) => ENUMS.outcome.includes(v), trust_level: (v) => ENUMS.trust.includes(v),
  parent_record_id: (v) => v === null || str(v), prev_hash: (v) => v === null || isHex(v), record_phase: (v) => ENUMS.phase.includes(v),
};
const isTomb = (r) => isObj(r) && r.action_type === 'lifecycle' && isObj(r.action_detail) && r.action_detail.event === 'record_deleted';
const level = (r) => (isObj(r) && ENUMS.trust.includes(r.trust_level) ? Number(r.trust_level[1]) : -1);

function checkRecord(r, at, out, opts) {
  const f = (sev, id, rule, msg) => out.push(F(sev, id, at, rule, msg));
  if (!isObj(r)) { f('fail', 'S1', '§3', 'the record is not a JSON object'); return false; }
  for (const [k, ok] of Object.entries(MANDATORY)) {
    if (!own(r, k)) f('fail', `M:${k}`, '§3.1', `required field "${k}" is missing`);
    else if (!ok(r[k])) f('fail', `T:${k}`, '§3.1', `field "${k}" is not valid`);
  }
  for (const [k, ok] of Object.entries(OPTIONAL)) if (own(r, k) && !ok(r[k])) f('fail', `T:${k}`, '§3.2', `optional field "${k}" is present and not valid`);
  if (own(r, 'principal') && isObj(r.principal)) {
    const p = r.principal;
    if (!ENUMS.principal.includes(p.principal_type)) f('fail', 'P:type', '§3.1', 'principal.principal_type is not one of human, organization, service, agent');
    if (!isUri(p.principal_id)) f('fail', 'P:id', '§3.1', 'principal.principal_id is not a URI');
    if (!own(p, 'authority_ref') || !(p.authority_ref === null || str(p.authority_ref))) f('fail', 'P:ref', '§3.1', 'principal.authority_ref must be present, a string or null');
    else if (level(r) >= 2 && !isCode(p.authority_ref)) f('fail', 'P:authority', '§3.1', 'at trust level L2 or above, principal.authority_ref must name an artifact checkable apart from the agent: null is non-conforming at this level');
  }
  const t = r.action_type, d = r.action_detail;
  if (own(DETAIL, t) && isObj(d)) {
    for (const [k, ok] of DETAIL[t]) {
      if (!own(d, k)) f('fail', `D:${k}`, '§7', `${t} needs action_detail.${k}`);
      else if (!ok(d[k])) f(k.endsWith('_hash') ? 'warn' : 'fail', `DT:${k}`, '§7', `action_detail.${k} is not valid`);
    }
    if (t === 'escalation' && own(d, 'urgency') && !ENUMS.urgency.includes(d.urgency)) f('fail', 'DT:urgency', '§7.5', 'action_detail.urgency is not low, medium, high or critical');
  }
  if (isTomb(r)) {
    if (!isHex(r.tombstone_hash)) f('fail', 'T:hash', '§9.3', 'a tombstone must carry tombstone_hash, the hash of the record it replaced (64 lowercase hex)');
    if (!isCode(d.deletion_reason)) f('fail', 'T:reason', '§9.3', 'a tombstone needs action_detail.deletion_reason');
    if (!Number.isFinite(tsMs(d.deleted_at))) f('fail', 'T:when', '§9.3', 'a tombstone needs action_detail.deleted_at, an RFC 3339 timestamp');
    if (!ENUMS.action.includes(d.original_action_type)) f('fail', 'T:type', '§9.3', 'a tombstone needs action_detail.original_action_type, the action_type it replaced');
    if (r.outcome !== 'success') f('fail', 'T:outcome', '§9.3', 'a tombstone has outcome success');
    f('info', 'T:erased', '§9.3', `this record was deleted (${str(d.deletion_reason) ? d.deletion_reason : 'no reason given'}); what it said can no longer be checked, and the chain carries on through its tombstone_hash`);
  }
  for (const k of ['platform_attestation', 'external_timestamp']) if (own(r, k)) f('info', `V:${k}`, '§3.2', `${k} is carried and not validated here: it needs a trust anchor this checker does not hold`);
  if (own(r, 'signature') && !own(r, 'signer_kid')) f('fail', 'G:kid', '§3.2', 'a signature needs signer_kid');
  if (t === 'decision' && own(r, 'outcome') && (r.outcome === 'denied' || r.outcome === 'escalated') && r.record_phase !== 'pre_execution') f('fail', 'H:phase', '§4.2', `a decision with outcome ${r.outcome} must be recorded pre_execution`);
  if (t === 'delegation' && r.outcome === 'denied' && r.record_phase !== 'pre_execution') f('fail', 'H:phase', '§4.2', 'a denied delegation must be recorded pre_execution');
  if (level(r) >= 2 && !own(r, 'recording_component')) f('fail', 'I:component', '§5.2', 'from L2 the recorder must be independent of the agent and named in recording_component');
  if (level(r) >= 2 && !own(r, 'signature')) f('fail', 'I:signed', '§5.2', 'from L2 the independent recorder must sign every record');
  if (level(r) >= 2 && !own(r, 'nonce')) f('warn', 'I:nonce', '§3.2', 'a nonce is recommended from L2');
  if (level(r) <= 1 && own(r, 'recording_component') && r.recording_component !== r.agent_id && !own(r, 'signature')) f('warn', 'I:unsigned', '§5.2', 'a recording component other than the agent should sign');
  if (opts.consequential?.includes(isObj(d) ? d.tool_name : null) && level(r) < 2 && !(isObj(r.trust_assignment) && r.trust_assignment.downgraded === true && isCode(r.trust_assignment.classifier_id) && isCode(r.trust_assignment.policy_version))) {
    f('fail', 'I:failsafe', '§5.3', 'a payment or other consequential action sits below L2 with no recorded downgrade (trust_assignment.downgraded, classifier_id, policy_version)');
  }
  try {
    const bytes = jcsBytes(detach(r)).length;
    if (bytes > LIMITS.hardBytes) f('fail', 'Z:size', '§3.3', 'the record is over 256 KB and must be rejected');
    else if (bytes > LIMITS.softBytes) f('warn', 'Z:size', '§3.3', 'the record is over 64 KB');
    for (const n of numericIssues(detach(r))) f('indeterminate', `N:${n.kind}`, '§6.1', `${n.path} is outside the numeric profile (${n.kind}): it should be carried as a string, and the hash cannot be called verified`);
  } catch (e) { f('fail', 'J:jcs', '§6.1', `the record cannot be canonicalised: ${e.message}`); return false; }
  return true;
}

export function checkLog(records, opts = {}) {
  const out = [];
  const o = isObj(opts) ? opts : {};
  try {
    if (!Array.isArray(records) || records.length === 0) { out.push(F('fail', 'L0', null, '§8', 'there are no records')); return summarise(out, 0, null, null); }
    const n = records.length, ok = records.map((r, i) => checkRecord(r, i, out, o));
    const dup = { id: new Set(), nonce: new Set() };
    const byId = new Map();
    let prevTs = -Infinity;
    records.forEach((r, i) => {
      if (!isObj(r)) return;
      const f = (sev, id, rule, msg) => out.push(F(sev, id, i, rule, msg));
      if (isUuid(r.record_id)) { if (dup.id.has(r.record_id)) f('fail', 'U:id', '§3.1', 'record_id repeats inside the session'); dup.id.add(r.record_id); byId.set(r.record_id, i); }
      if (own(r, 'nonce') && str(r.nonce)) { if (dup.nonce.has(r.nonce)) f('fail', 'U:nonce', '§6.3', 'a nonce repeats inside the session'); dup.nonce.add(r.nonce); }
      if (isUuid(r.session_id) && isObj(records[0]) && r.session_id !== records[0].session_id) f('fail', 'C:session', '§3.1', 'the session_id differs from the first record\'s');
      const ts = tsMs(r.timestamp);
      if (ts < prevTs) f('fail', 'C:time', '§6.3', 'timestamps go backwards');
      if (Number.isFinite(ts)) prevTs = ts;
      if (i === 0) {
        if (r.parent_record_id !== null || r.prev_hash !== null) f('fail', 'C:genesis', '§6.3', 'the first record must have parent_record_id and prev_hash null');
        if (r.action_type !== 'lifecycle' || r.action_detail?.event !== 'session_start' || r.record_phase !== 'concurrent') f('fail', 'C:start', '§8.1', 'the first record must be lifecycle / session_start / concurrent');
      } else if (ok[i - 1]) {
        const before = records[i - 1];
        // §9.3: after a tombstone the next prev_hash is the hash of the record the tombstone replaced, which the tombstone carries as tombstone_hash
        if (r.prev_hash !== recordHash(before) && !(isTomb(before) && isHex(before.tombstone_hash) && r.prev_hash === before.tombstone_hash)) f('fail', 'C:chain', '§6.3', `CRITICAL INTEGRITY ERROR: the chain is broken at record ${i}: prev_hash is not the hash of record ${i - 1}`);
        if (r.parent_record_id !== records[i - 1].record_id) f('fail', 'C:parent', '§8.2', 'parent_record_id is not the previous record\'s record_id');
        if (isObj(r.action_detail) && r.action_detail.event === 'session_start') f('fail', 'C:start2', '§8.1', 'a second session_start inside one session');
      }
    });
    if (records.some((r) => isObj(r) && own(r, 'sequence_number'))) {
      records.forEach((r, i) => { if (!isObj(r) || r.sequence_number !== i) out.push(F('fail', 'Q:sequence', i, '§6.3', own(r, 'sequence_number') ? `sequence_number is ${r.sequence_number}, expected ${i}` : 'sequence_number is on some records but not this one')); });
    }
    // signatures (§6.3 step 3): the caller ran the jobs; no result means not checked, which is said, not passed
    const sigs = new Map((Array.isArray(o.sigResults) ? o.sigResults : []).map((s) => [s?.at, s]));
    signatureJobs(records, o.keys).forEach((j) => {
      if (!ENUMS.sigAlg.includes(j.alg)) out.push(F('fail', 'G:alg', j.at, '§6.2', 'sig_alg is not ES256, ML-DSA-65 or Ed25519'));
      else if (j.signature === null) out.push(F('fail', 'G:b64', j.at, '§6.2', 'the signature is not base64url'));
      else if (j.jwk !== null && !j.kidOk) out.push(F('fail', 'G:kid', j.at, '§6.2', 'signer_kid is not the RFC 7638 thumbprint of the key supplied for it'));
      else if (!sigs.has(j.at)) out.push(F('info', 'G:unchecked', j.at, '§6.3', 'a signature is present and was not checked here (no key and no result supplied)'));
      else if (sigs.get(j.at)?.ok !== true) {
        // READING: ES256 over the canonical bytes hashes once. A signature that verifies only when the SHA-256 digest is hashed again is the other reading
        // of "sign the SHA-256 hash": it is reported indeterminate, not good and not bad, until the author's published vectors say which is meant.
        if (j.alg === 'ES256' && sigs.get(j.at)?.alt === true) out.push(F('indeterminate', 'G:hash-form', j.at, '§6.2', 'the ES256 signature verifies over the digest of the canonical bytes (hashed twice) and not over the bytes (hashed once): the draft does not say which is meant'));
        else out.push(F('fail', 'G:bad', j.at, '§6.3', 'the signature does not verify'));
      }
    });
    // tombstones (§9.3): in a signed chain a tombstone must be signed by its own deleting authority; in an unsigned one it is allowed and must be reported
    const signedChain = records.some((r) => isObj(r) && own(r, 'signature'));
    records.forEach((r, i) => {
      if (!isTomb(r)) return;
      if (signedChain && !own(r, 'signature')) out.push(F('fail', 'T:unsigned', i, '§9.3', 'a tombstone in a signed chain is unsigned: an unsigned tombstone could be put in place of any signed record'));
      else if (!signedChain) out.push(F('warn', 'T:unsigned-chain', i, '§9.3', 'a tombstone in an unsigned chain cannot be told from an edit: its presence is reported, and it is only as trustworthy as whoever holds the log'));
    });
    if (o.lexicalChecked === false) out.push(F('info', 'N:lexical-unchecked', null, '§6.1', 'this runtime cannot show the number literals as written, so a number the JSON reader changed (1.0, 1e2) was not looked for'));
    for (const l of Array.isArray(o.lexical) ? o.lexical : []) if (isObj(l) && Number.isInteger(l.at)) out.push(F('indeterminate', 'N:lexical', l.at, '§6.1', `the number ${String(l.source).slice(0, 40)} (field ${String(l.key).slice(0, 40)}) is not written the way JCS writes it: a verifier must not silently coerce it`));
    // heartbeat cadence and the anchored head (§6.3 step 9)
    const beat = records[0]?.action_detail?.heartbeat_interval_s;
    if (Number.isInteger(beat) && beat > 0) records.forEach((r, i) => { if (tsMs(r?.timestamp) - tsMs(records[i - 1]?.timestamp) > beat * 1000 * LIMITS.heartbeatFactor) out.push(F('warn', 'A:heartbeat', i, '§8.4', `the gap before record ${i} is over ${LIMITS.heartbeatFactor} heartbeat intervals: evidence of recorder silence or a cut, not a breach of the format`)); });
    if (isObj(o.anchor) && isHex(o.anchor.head)) {
      const at = records.findIndex((r) => isObj(r) && safeDigest(detach(r)) === o.anchor.head);
      if (at < 0) out.push(F('fail', 'A:anchor', null, '§6.4', 'the anchored head is not in this log: the log is a rollback or a rewrite'));
      else if (Number.isInteger(o.anchor.index) && at !== o.anchor.index) out.push(F('fail', 'A:anchor-at', at, '§6.4', `the anchored head was at position ${o.anchor.index} and is at ${at}`));
    }
    // batches (§6.4), completeness statements (§8.5)
    batches(records, out);
    const signedLog = records.some((r) => isObj(r) && own(r, 'signature'));
    records.forEach((r, i) => { if (isObj(r) && r.action_type === 'lifecycle' && r.action_detail?.event === 'completeness_statement' && isObj(r.action_detail)) statement(records, i, out, signedLog); });
    // close and tail (§6.3 step 10, §8.3)
    const last = records[n - 1], closed = isObj(last) && last.action_type === 'lifecycle' && last.action_detail?.event === 'session_end';
    const inner = records.findIndex((r, i) => i < n - 1 && isObj(r) && r.action_detail?.event === 'session_end');
    if (inner >= 0) out.push(F('fail', 'E:inner', inner, '§8.3', 'a session_end is not the last record'));
    let closeProtected = false;
    if (closed) {
      const d = last.action_detail;
      if (last.record_phase !== 'post_execution') out.push(F('fail', 'E:phase', n - 1, '§8.3', 'the close record must be post_execution'));
      if (!isHex(d.session_hash)) out.push(F('fail', 'E:hash', n - 1, '§8.3', 'the close record must carry a session_hash'));
      else if (safeSession(records) !== null && d.session_hash !== safeSession(records)) out.push(F('fail', 'E:session-hash', n - 1, '§8.3', 'session_hash is not the hash of the prev_hash values the log carries'));
      if (!own(d, 'record_count')) out.push(F('warn', 'E:count', n - 1, '§8.3', 'the close record should carry record_count'));
      else if (d.record_count !== n) out.push(F('fail', 'E:count', n - 1, '§8.3', `record_count says ${d.record_count} and the log holds ${n}`));
      closeProtected = own(last, 'signature') || (isObj(o.anchor) && o.anchor.head === safeDigest(detach(last)));
      if (!closeProtected) out.push(F('warn', 'E:unprotected', n - 1, '§8.3', 'the close record is neither signed nor anchored: its summary fields are not integrity-protected'));
    } else out.push(F('info', 'E:tail', n - 1, '§6.3', 'the log does not end with a session_end: completeness is inconclusive (the tail cannot be shown to be whole)'));
    // §4.3 high-risk: a state-changing call needs a pre-execution authorisation before it
    if (o.highRisk === true) records.forEach((r, i) => {
      if (!isObj(r) || r.action_type !== 'tool_call' || !o.stateChanging?.includes(r.action_detail?.tool_name)) return;
      const ref = r.action_detail.authorization_record_id, at = byId.get(ref);
      if (own(r.action_detail, 'authorization_record_id')) {
        if (at === undefined || at >= i) out.push(F('fail', 'X:auth', i, '§4.3', 'authorization_record_id does not name an earlier record'));
        else if (records[at].record_phase !== 'pre_execution' || records[at].outcome !== 'success') out.push(F('fail', 'X:pre', i, '§4.3', 'the authorising record is not a pre_execution grant'));
      } else if (!records.slice(0, i).some((p) => isObj(p) && p.record_phase === 'pre_execution' && p.outcome === 'success')) out.push(F('fail', 'X:none', i, '§4.3', 'a state-changing action has no pre_execution authorisation before it'));
      else out.push(F('warn', 'X:unlinked', i, '§4.3', 'the action should name its authorisation in authorization_record_id'));
    });
    return summarise(out, n, closed ? 'closed' : 'inconclusive', closeProtected, records);
  } catch (e) {
    out.push(F('fail', 'L9', null, '§6', `the checker could not read this log: ${e?.message ?? e}`));
    return summarise(out, Array.isArray(records) ? records.length : 0, 'inconclusive', false);
  }
}

const safeSession = (all) => { try { return all.every(isObj) && all.slice(1).every((r) => isHex(r.prev_hash)) ? storedSessionHash(all) : null; } catch { return null; } };
function batches(records, out) {
  const epochs = new Map();
  records.forEach((r, i) => {
    if (!isObj(r) || !isObj(r.batch)) return;
    const b = r.batch, bad = (msg) => out.push(F('fail', 'B:shape', i, '§3.2', msg));
    if (!isUuid(b.epoch_id) || !isHex(b.merkle_root) || !Number.isInteger(b.leaf_index) || b.leaf_index < 0) return bad('batch needs epoch_id (UUIDv4), merkle_root (64 hex) and leaf_index (zero-based)');
    if (own(b, 'inclusion_proof') && !goodPath(b.inclusion_proof)) return bad('batch.inclusion_proof is not a list of { hash, side } entries');
    if (!epochs.has(b.epoch_id)) epochs.set(b.epoch_id, []);
    epochs.get(b.epoch_id).push(i);
    if (own(b, 'inclusion_proof') && pathRoot(r, b.inclusion_proof) !== b.merkle_root) out.push(F('fail', 'B:proof', i, '§6.4', 'the inclusion proof does not lead to the merkle_root'));
  });
  for (const [, at] of epochs) {
    const rs = at.map((i) => records[i]);
    if (new Set(rs.map((r) => r.batch.merkle_root)).size > 1) out.push(F('fail', 'B:root', at[0], '§6.4', 'records of one epoch name different roots'));
    const idx = rs.map((r) => r.batch.leaf_index).sort((a, b) => a - b);
    if (new Set(idx).size < idx.length) out.push(F('fail', 'B:dup', at[0], '§6.4', 'two records of one epoch claim the same leaf_index'));
    // READING: an epoch is a recorder's batch, "a fixed number of records, or all records within a time window", so it can run past one session's log.
    // A log that holds only some of its leaves cannot recompute the root; each inclusion proof still leads to it, and that is what is checked.
    if (!idx.every((v, k) => v === k)) { out.push(F('info', 'B:partial', at[0], '§6.4', 'the epoch is only partly in this log: its root was not recomputed, only each inclusion proof')); continue; }
    const ordered = [...at].sort((a, b) => records[a].batch.leaf_index - records[b].batch.leaf_index), root = merkleRoot(ordered.map((i) => records[i]));
    if (root === rs[0].batch.merkle_root) {
      ordered.forEach((i, k) => { if (own(records[i].batch, 'inclusion_proof') && jcs(records[i].batch.inclusion_proof) !== jcs(auditPath(ordered.map((j) => records[j]), k))) out.push(F('fail', 'B:path', i, '§6.4', 'the inclusion proof is not the audit path of this leaf_index')); });
    } else if (at.every((i) => own(records[i].batch, 'inclusion_proof'))) {
      out.push(F('info', 'B:partial', at[0], '§6.4', 'the epoch has more leaves than this log holds: its root was not recomputed, and each inclusion proof leads to it'));
    } else out.push(F('indeterminate', 'B:unproven', at[0], '§6.4', 'the merkle_root is not the root of the leaves this log holds, and not every record carries an inclusion proof: the epoch may run past this log, so this is not shown to be wrong, and not shown to be right'));
  }
}

function statement(records, at, out, signedLog) {
  const r = records[at], d = r.action_detail, sc = d.scope, f = (sev, id, msg) => out.push(F(sev, id, at, '§8.5', msg));
  const listOk = (k) => !own(sc, k) || (Array.isArray(sc[k]) && sc[k].every(str)), timeOk = (k) => !own(sc, k) || Number.isFinite(tsMs(sc[k]));
  if (!isObj(sc) || !['agent_ids', 'session_ids', 'from', 'to'].some((k) => own(sc, k)) || !listOk('agent_ids') || !listOk('session_ids') || !timeOk('from') || !timeOk('to')) return f('fail', 'W:scope', 'a completeness statement needs a scope with at least one of agent_ids, session_ids, from, to, each well formed');
  if (!Number.isFinite(tsMs(d.as_of)) || !Number.isInteger(d.record_count) || d.record_count < 0 || !isHex(d.set_digest) || (own(d, 'set_digest_alg') && d.set_digest_alg !== 'sha-256-merkle')) return f('fail', 'W:fields', 'as_of, record_count and set_digest are required and well formed (set_digest_alg, when given, is sha-256-merkle)');
  const before = records.slice(0, at), asOf = tsMs(d.as_of), got = completenessSet(before, sc, asOf), alt = completenessSet(before, sc, asOf, 'string');
  // READING: a scope that does not name this session alone can reach records the log does not hold (another session of the same agent), so a count
  // BELOW the statement's cannot be called false; a count above it can. A scope that pins this one session is held whole, and any difference is false.
  const heldWhole = Array.isArray(sc.session_ids) && sc.session_ids.length > 0 && sc.session_ids.every((x) => x === records[0]?.session_id);
  if (got.record_count > d.record_count || (got.record_count < d.record_count && heldWhole)) f('fail', 'W:count', `the statement counts ${d.record_count} records and the log holds ${got.record_count} in that scope before it`);
  else if (got.record_count < d.record_count) f('indeterminate', 'W:scope-wider', `the statement counts ${d.record_count} records and this log holds ${got.record_count} in that scope: the scope reaches beyond this session, so the rest cannot be checked here`);
  else if (got.set_digest !== d.set_digest && alt.set_digest !== d.set_digest) f('fail', 'W:digest', 'set_digest is not the Merkle root of the in-scope records, ordered by instant or by timestamp text');
  else if (got.set_digest !== d.set_digest) f('info', 'W:order', 'set_digest matches only when the records are ordered by the timestamp text, not by instant: the draft does not say which is meant');
  if (signedLog && !own(r, 'signature')) f('fail', 'W:unsigned', 'a completeness statement is signed where signatures are in use');
}

function summarise(out, n, tail, closeProtected, records) {
  const verdict = out.some((x) => x.sev === 'fail') ? 'fail' : out.some((x) => x.sev === 'indeterminate') ? 'indeterminate' : 'pass';
  const last = Array.isArray(records) && isObj(records[n - 1]) ? safeDigest(detach(records[n - 1])) : null;
  return { v: 'aat-check/1', draft: DRAFT, records: n, verdict, findings: out, completeness: { tail, closeProtected }, head: last };
}

// ── 3. RE-PROVE ───────────────────────────────────────────────────────────────────────────────────────────────────
// A decision record that wants to be re-run says how in action_detail.rederive:
//   'policy/1'  action_detail.policy_ref = "sha256:<digest of the policy>", record.input_hash = digest of the sealed input
//               { request, evidence_refs }, action_detail.output_digest = digest of { decision, rule }. Policy, input and every
//               evidence item are in the tape; evidence must be a tool_response already in the log.
//   'model'     the draft's §13: weights, tokenizer, chat template and engine digests, inference_config, environment, a sealed input.
//               The kernel will not run a model. A caller supplies opts.runners[model_id]; the kernel checks the closure and the digest.
const CLOSURE = ['model_weights_digest', 'tokenizer_digest', 'chat_template_digest', 'engine_build_digest'];
const CONFIG = ['temperature', 'top_k', 'top_p', 'seed', 'max_tokens'];
const ENV = ['engine', 'engine_version', 'hardware', 'batch_size', 'num_threads'];
const SHA_PREFIXED = /^sha256:[0-9a-f]{64}$/;
export function closureGaps(d) {
  const gaps = CLOSURE.filter((k) => !(str(d[k]) && SHA_PREFIXED.test(d[k])));
  if (!isObj(d.inference_config) || !CONFIG.every((k) => own(d.inference_config, k))) gaps.push('inference_config');
  if (!isObj(d.environment) || !ENV.every((k) => own(d.environment, k))) gaps.push('environment');
  return gaps;
}
const evidenceOf = (input, items, earlier) => {
  const evidence = {}, bad = [];
  for (const ref of Array.isArray(input.evidence_refs) ? input.evidence_refs : []) {
    const item = own(items, ref) ? items[ref] : undefined;
    if (item === undefined || safeDigest(item) !== ref) bad.push(`${String(ref).slice(0, 12)}: not on the tape, or the tape item does not hash to it`);
    else if (!earlier.has(ref)) bad.push(`${ref.slice(0, 12)}: not the response_hash of a tool_response earlier in the log`);
    else if (isCode(item?.kind)) evidence[item.kind] = item;
  }
  return { evidence, bad };
};

export function reprove(records, tape, opts = {}) {
  const out = [], decisions = [];
  const o = isObj(opts) ? opts : {};
  try {
    const items = isObj(tape) && isObj(tape.items) ? tape.items : {};
    const recs = Array.isArray(records) ? records : [];
    const byId = new Map(), responses = recs.map((r) => (isObj(r) && r.action_type === 'tool_response' ? r.action_detail?.response_hash : undefined));
    recs.forEach((r, i) => { if (isObj(r)) byId.set(r.record_id, i); });
    // §9.3: a deleted decision is a decision nobody can re-run; a deleted tool_response is evidence nobody can show. Both leave the log UNPROVEN, never TRUE.
    recs.forEach((r, at) => { if (isTomb(r) && r.action_detail.original_action_type === 'decision') { decisions.push({ at, record_id: r.record_id, claimed: null, status: 'erased', derived: null, rule: null, why: 'the decision record was deleted under a tombstone' }); out.push(F('warn', 'R:erased', at, '§9.3', 'a decision was deleted under a tombstone: it cannot be re-run')); } });
    recs.forEach((r, at) => {
      if (!isObj(r) || r.action_type !== 'decision' || !isObj(r.action_detail)) return;
      const d = r.action_detail, rec = { at, record_id: r.record_id, claimed: d.decision_type, status: 'unverifiable', derived: null, rule: null, why: '' };
      decisions.push(rec);
      const say = (status, why, sev, id) => { rec.status = status; rec.why = why; if (sev) out.push(F(sev, id, at, '§13', why)); };
      const input = own(items, r.input_hash) ? items[r.input_hash] : undefined;
      if (d.rederive === 'policy/1') {
        const pol = SHA_PREFIXED.test(d.policy_ref) ? items[d.policy_ref.slice(7)] : undefined;
        if (Array.isArray(o.pinnedPolicies) && !o.pinnedPolicies.includes(d.policy_ref)) return say('mismatch', 'the decision names a policy that is not among the pinned policies', 'fail', 'R:unpinned');
        if (pol === undefined || safeDigest(pol) !== d.policy_ref.slice(7)) return say('unverifiable', 'the policy named in policy_ref is not on the tape, or the tape copy does not hash to it', 'warn', 'R:policy');
        if (input === undefined || safeDigest(input) !== r.input_hash) return say('unverifiable', 'the sealed input is not on the tape, or the tape copy does not hash to input_hash', 'warn', 'R:input');
        if (!isObj(input) || !isObj(input.request)) return say('unverifiable', 'the sealed input has no request', 'warn', 'R:request');
        const ev = evidenceOf(input, items, new Set(responses.slice(0, at)));
        if (ev.bad.length > 0) {
          if (recs.slice(0, at).some((x) => isTomb(x) && x.action_detail.original_action_type === 'tool_response')) return say('unverifiable', `the evidence is not in the log, and a tool_response before this decision was deleted under a tombstone: ${ev.bad[0]}`, 'warn', 'R:erased');
          return say('ungrounded', `the decision rests on evidence the log does not contain: ${ev.bad[0]}`, 'fail', 'R:ungrounded');
        }
        const got = decide(pol, { request: input.request, evidence: ev.evidence });
        if (got === null) return say('unverifiable', 'the policy is not a valid aat-policy/1 document', 'warn', 'R:badpolicy');
        rec.derived = got.decision; rec.rule = got.rule;
        const why = [];
        if (d.decision_type !== got.decision) why.push(`decision_type says ${d.decision_type}, the policy gives ${got.decision}`);
        if (r.outcome !== DECISIONS[got.decision]) why.push(`outcome says ${r.outcome}, the policy gives ${DECISIONS[got.decision]}`);
        if (d.output_digest !== safeDigest({ decision: got.decision, rule: got.rule })) why.push('output_digest is not the digest of the re-derived output');
        return why.length ? say('mismatch', `re-running the recorded decision does not give the recorded result: ${why.join('; ')}`, 'fail', 'R:mismatch') : say('rederived', `re-run under rule ${got.rule}: ${got.decision}`);
      }
      if (d.rederive === 'model' || d.reproducibility_class === 'reproducible') {
        const gaps = closureGaps(d);
        if (d.reproducibility_class === 'reproducible' && gaps.length > 0) return say('mismatch', `marked reproducible with an open closure (missing ${gaps.join(', ')}): §13.6 forbids it`, 'fail', 'R:closure');
        if (gaps.length > 0) return say('unverifiable', `a model decision whose closure is open (missing ${gaps.join(', ')}) is reconstructable, not reproducible`, 'warn', 'R:open');
        const run = own(o.runners, r.model_id) ? o.runners[r.model_id] : null;
        if (typeof run !== 'function') return say('unverifiable', 'no runner was supplied for this model: the closure is complete but nothing was re-executed', 'warn', 'R:norunner');
        if (safeDigest(input) !== r.input_hash) return say('unverifiable', 'the sealed input is not on the tape', 'warn', 'R:input');
        let res = null;
        try { res = safeDigest(run(input, { inference_config: d.inference_config, environment: d.environment })); } catch { res = null; }
        return res === d.output_digest ? say('rederived', 'the model was run again on the sealed input and gave the recorded output digest') : say('mismatch', 'the model run again gave a different output digest', 'fail', 'R:mismatch');
      }
      say('unverifiable', 'the decision does not say how it can be re-run (no action_detail.rederive): it is recorded, not re-derivable', 'warn', 'R:undeclared');
    });
    // the consequences: what ran must rest on a decision that re-derives to approve, and must be what was approved
    recs.forEach((r, at) => {
      if (!isObj(r) || r.action_type !== 'tool_call' || !isObj(r.action_detail)) return;
      const d = r.action_detail, gated = Array.isArray(o.gatedTools) && o.gatedTools.includes(d.tool_name);
      if (!own(d, 'authorization_record_id')) { if (gated) out.push(F('fail', 'K:none', at, '§4.3', `${d.tool_name} ran with no authorising decision named`)); return; }
      const ai = byId.get(d.authorization_record_id), dec = decisions.find((x) => x.at === ai);
      if (dec === undefined || at - ai < 1) return out.push(F('fail', 'K:ref', at, '§4.3', 'authorization_record_id does not name an earlier decision'));
      if (dec.status === 'rederived' && dec.derived !== 'approve') out.push(F('fail', 'K:forged', at, '§13', `${d.tool_name} ran on an approval that re-runs to ${dec.derived} under rule ${dec.rule}`));
      else if (dec.status !== 'rederived' && dec.status !== 'mismatch' && dec.status !== 'ungrounded') out.push(F('warn', 'K:unproven', at, '§13', `${d.tool_name} rests on a decision that could not be re-run (${dec.status})`));
      const sealed = items[recs[ai].input_hash];
      if (isObj(sealed) && isObj(sealed.request) && d.parameters_hash !== safeDigest(sealed.request)) out.push(F('fail', 'K:swap', at, '§13', `${d.tool_name} ran with parameters that are not the request the decision approved`));
    });
  } catch (e) { out.push(F('fail', 'R9', null, '§13', `the re-prover could not read this input: ${e?.message ?? e}`)); }
  decisions.sort((x, y) => x.at - y.at);
  const count = (s) => decisions.filter((x) => x.status === s).length;
  const bad = out.some((x) => x.sev === 'fail'), unproven = decisions.length === 0 || count('rederived') < decisions.length;
  return { v: 'aat-reprove/1', verdict: bad ? 'NOT-TRUE' : unproven ? 'UNPROVEN' : 'TRUE', decisions, findings: out, summary: { decisions: decisions.length, rederived: count('rederived'), mismatch: count('mismatch'), ungrounded: count('ungrounded'), unverifiable: count('unverifiable'), erased: count('erased') } };
}

// prove(): one verdict. Order matters: a broken chain or signature is TAMPERED before anything else; a log that is not the format is
// NONCONFORMANT; a decision that does not re-run is NOT-TRUE; an out-of-profile number is INDETERMINATE; a log whose decisions cannot
// all be re-run is UNPROVEN; and only a conformant, closed-chain log whose every decision re-runs is TRUE.
export function prove(records, tape, opts = {}) {
  const check = checkLog(records, opts), re = reprove(records, tape, opts);
  const tampered = check.findings.some((x) => x.sev === 'fail' && /^(C:chain|C:parent|G:bad|A:anchor|B:|E:session-hash|T:unsigned$)/.test(x.id));
  const verdict = tampered ? 'TAMPERED' : check.verdict === 'fail' ? 'NONCONFORMANT' : re.verdict === 'NOT-TRUE' ? 'NOT-TRUE' : check.verdict === 'indeterminate' ? 'INDETERMINATE' : re.verdict === 'UNPROVEN' ? 'UNPROVEN' : 'TRUE';
  return { v: 'aat-prove/1', draft: DRAFT, verdict, check, reprove: re };
}

// ── what the log can and cannot show about the three regulatory texts it is mapped to (informative; not a compliance assessment) ───
// status ∈ evidenced | partial | not-evidenced | not-assessable
export function mapping(records, check) {
  const recs = (Array.isArray(records) ? records : []).filter(isObj), has = (f) => recs.some(f), all = (f) => recs.length > 0 && recs.every(f);
  const closed = check?.completeness?.tail === 'closed', clean = check?.verdict === 'pass';
  const S = (framework, clause, status, note) => ({ framework, clause, status, note });
  return [
    S('EU AI Act', 'Art 12(1) automatic recording of events', all((r) => own(r, 'record_id') && own(r, 'timestamp')) ? 'evidenced' : 'not-evidenced', 'every action is a timestamped, chained record'),
    S('EU AI Act', 'Art 12(2)(a) risk situations and substantial modification', has((r) => own(r, 'risk_score') || r.action_type === 'escalation' || r.action_detail?.event === 'configuration_change') ? 'partial' : 'not-evidenced', 'risk_score, escalations and configuration changes are in the log only if the system recorded them'),
    S('EU AI Act', 'Art 12(2)(b) post-market monitoring (Art 72)', clean && closed ? 'partial' : 'not-evidenced', 'a verified, closed log is what a monitoring plan can read; the plan itself is not in a log'),
    S('EU AI Act', 'Art 12(2)(c) monitoring of operation by deployers (Art 26(5))', has((r) => r.action_type === 'escalation' || own(r, 'human_override')) ? 'partial' : 'not-evidenced', 'human escalations and overrides, where they happened'),
    S('EU AI Act', 'Art 12(3)(a) period of each use (remote biometric identification only)', recs.length > 0 && recs[0].action_detail?.event === 'session_start' && closed ? 'evidenced' : 'not-evidenced', 'session_start and session_end timestamps; the paragraph applies only to Annex III point 1(a) systems'),
    S('EU AI Act', 'Art 19(1) keep logs at least six months', 'not-assessable', 'retention is a property of storage, not of a log'),
    S('SOC 2', 'CC6.1 logical access', all((r) => isObj(r.principal) && level(r) >= 0) ? 'partial' : 'not-evidenced', 'principal and trust level are on every record; access control itself is outside the log'),
    S('SOC 2', 'CC7.2 system monitoring', clean && closed ? 'partial' : 'not-evidenced', 'a tamper-evident, verified, closed trail'),
    S('SOC 2', 'CC8.1 change management', has((r) => r.action_detail?.event === 'configuration_change') ? 'partial' : 'not-assessable', 'configuration_change records show changes only when a change happened'),
    S('ISO/IEC 42001', '6.1.2 AI risk assessment', has((r) => own(r, 'risk_score')) ? 'partial' : 'not-evidenced', 'risk_score on decisions supports risk documentation; it is not the assessment'),
    S('ISO/IEC 42001', '8.4 AI system operation', clean ? 'partial' : 'not-evidenced', 'a verified session trail documents operation'),
    S('ISO/IEC 42001', '9.1 monitoring, measurement', clean && closed ? 'partial' : 'not-evidenced', 'chain verification as a recurring check'),
  ];
}

export default { DRAFT, jcs, recordHash, checkLog, reprove, prove, recorder, mapping };
