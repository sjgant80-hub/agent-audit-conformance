// the kernel's primitives: canonicalisation (RFC 8785, with the RFC's own vectors), hashing, the Merkle tree (checked against RFC 6962's own
// definition), signatures' bytes (RFC 7638 / RFC 8037 vectors), the recorder, the policy engine.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as A from '../src/aat.mjs';
import { demoSigner, ecSigner, runJobs } from '../lib/node-crypto.mjs';

const nodeSha = (b) => createHash('sha256').update(b).digest('hex');
const bytesOf = (s) => new TextEncoder().encode(s);
const throwsType = (f) => assert.throws(f, TypeError);

test('sha256hex agrees with the platform on every length around the block edges', () => {
  for (let n = 0; n <= 130; n++) { const b = new Uint8Array(n).map((_, i) => (i * 31 + n) & 255); assert.equal(A.sha256hex(b), nodeSha(b), `length ${n}`); }
  assert.equal(A.sha256hex(A.utf8('abc')), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(A.utf8(7).length, 1);
});

test('JCS: the RFC 8785 sample, byte for byte (section 3.2.2 to 3.2.4)', () => {
  const input = JSON.parse('{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}');
  const want = '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}';
  assert.equal(A.jcs(input), want);
  const hexBytes = '7b 22 6c 69 74 65 72 61 6c 73 22 3a 5b 6e 75 6c 6c 2c 74 72 75 65 2c 66 61 6c 73 65 5d 2c 22 6e 75 6d 62 65 72 73 22 3a 5b 33 33 33 33 33 33 33 33 33 2e 33 33 33 33 33 33 33 2c 31 65 2b 33 30 2c 34 2e 35 2c 30 2e 30 30 32 2c 31 65 2d 32 37 5d 2c 22 73 74 72 69 6e 67 22 3a 22 e2 82 ac 24 5c 75 30 30 30 66 5c 6e 41 27 42 5c 22 5c 5c 5c 5c 5c 22 2f 22 7d';
  assert.equal(Buffer.from(A.jcsBytes(input)).toString('hex'), hexBytes.split(' ').join(''));
});

test('JCS: the RFC 8785 number table (appendix B), from the IEEE 754 bits', () => {
  const table = [['0000000000000000', '0'], ['8000000000000000', '0'], ['0000000000000001', '5e-324'], ['8000000000000001', '-5e-324'], ['7fefffffffffffff', '1.7976931348623157e+308'],
    ['ffefffffffffffff', '-1.7976931348623157e+308'], ['4340000000000000', '9007199254740992'], ['c340000000000000', '-9007199254740992'], ['4430000000000000', '295147905179352830000'],
    ['44b52d02c7e14af5', '9.999999999999997e+22'], ['44b52d02c7e14af6', '1e+23'], ['44b52d02c7e14af7', '1.0000000000000001e+23'], ['444b1ae4d6e2ef4e', '999999999999999700000'],
    ['444b1ae4d6e2ef4f', '999999999999999900000'], ['444b1ae4d6e2ef50', '1e+21'], ['3eb0c6f7a0b5ed8c', '9.999999999999997e-7'], ['3eb0c6f7a0b5ed8d', '0.000001'],
    ['41b3de4355555553', '333333333.3333332'], ['41b3de4355555554', '333333333.33333325'], ['41b3de4355555555', '333333333.3333333'], ['41b3de4355555556', '333333333.3333334'],
    ['41b3de4355555557', '333333333.33333343'], ['becbf647612f3696', '-0.0000033333333333333333'], ['43143ff3c1cb0959', '1424953923781206.2']];
  for (const [bits, want] of table) { const v = new DataView(new ArrayBuffer(8)); v.setBigUint64(0, BigInt(`0x${bits}`)); assert.equal(A.jcs(v.getFloat64(0)), want, bits); }
  for (const bits of ['7fffffffffffffff', '7ff0000000000000']) { const v = new DataView(new ArrayBuffer(8)); v.setBigUint64(0, BigInt(`0x${bits}`)); throwsType(() => A.jcs(v.getFloat64(0))); }
});

test('JCS: properties sort by UTF-16 code units, at every depth (the RFC\'s own test data)', () => {
  const obj = JSON.parse('{"\\u20ac":"Euro Sign","\\r":"Carriage Return","\\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\\ud83d\\ude00":"Emoji: Grinning Face","\\u0080":"Control","\\u00f6":"Latin Small Letter O With Diaeresis"}');
  const text = A.jcs(obj), order = ['Carriage Return', 'One', 'Control', 'Latin Small Letter O With Diaeresis', 'Euro Sign', 'Emoji: Grinning Face', 'Hebrew Letter Dalet With Dagesh'].map((v) => text.indexOf(`"${v}"`));
  assert.deepEqual(order, [...order].sort((a, b) => a - b)); assert.ok(order.every((i) => i >= 0));
  assert.equal(A.jcs({ b: 1, a: { d: [{ z: 1, y: 2 }], c: 0 } }), '{"a":{"c":0,"d":[{"y":2,"z":1}]},"b":1}');
  assert.equal(A.jcs({ '': 1, a: 2, aa: 3, ab: 4 }), '{"":1,"a":2,"aa":3,"ab":4}');
});

test('JCS: strings, literals, arrays, and everything JSON cannot carry', () => {
  assert.equal(A.jcs('a\u0001\b\t\n\f\r"\\/\u007f '), '"a\\u0001\\b\\t\\n\\f\\r\\"\\\\/\u007f "');
  assert.equal(A.jcs([null, true, false, '', [], {}]), '[null,true,false,"",[],{}]');
  assert.equal(A.jcs(Object.assign(Object.create(null), { b: 1, a: 2 })), '{"a":2,"b":1}');
  assert.equal(A.jcs(-0), '0'); assert.equal(A.jcs(0), '0'); assert.equal(A.jcs(1e21), '1e+21');
  assert.equal(A.jcs('😀'), '"😀"');
  for (const bad of ['\ud800', '\udc00', 'a\ud83d', '\ude00a', Infinity, NaN, undefined, () => 1, Symbol('x'), 10n, new Date(0), new Map(), new Uint8Array(2), [undefined], [, 1], { a: undefined }, { a: () => 1 }, /x/]) throwsType(() => A.jcs(bad));
  const cyc = {}; cyc.me = cyc; assert.throws(() => A.jcs(cyc), RangeError);
});

test('detach, recordHash: a batch object is never part of what is hashed', () => {
  const r = { b: 1, a: [1, { y: 2, x: 3 }], batch: { merkle_root: 'x' } };
  assert.deepEqual(A.detach(r), { b: 1, a: [1, { y: 2, x: 3 }] });
  assert.ok('batch' in r, 'the original is left alone');
  assert.equal(A.recordHash(r), nodeSha('{"a":[1,{"x":3,"y":2}],"b":1}'));
  assert.equal(A.recordHash({ a: 1, b: 2 }), A.recordHash({ b: 2, a: 1 }));
  assert.equal(A.digestOf({ k: 1 }), nodeSha('{"k":1}'));
  assert.notEqual(A.recordHash({ a: 1 }), A.recordHash({ a: 2 }));
});

test('numericIssues: the section 6.1 profile, with the boundary exactly where the draft puts it', () => {
  assert.deepEqual(A.numericIssues({ a: 9007199254740991, b: -9007199254740991, c: 0, d: 5 }), []);
  assert.deepEqual(A.numericIssues(9007199254740992), [{ path: '$', kind: 'unsafe-integer' }]);
  assert.deepEqual(A.numericIssues(-9007199254740992), [{ path: '$', kind: 'unsafe-integer' }]);
  assert.deepEqual(A.numericIssues(-0), [{ path: '$', kind: 'negative-zero' }]);
  assert.deepEqual(A.numericIssues({ r: 0.5, l: [1, 2.5, { z: -0 }], s: '1.5', n: null, t: true }), [{ path: '$.r', kind: 'non-integer' }, { path: '$.l[1]', kind: 'non-integer' }, { path: '$.l[2].z', kind: 'negative-zero' }]);
  assert.deepEqual(A.numericIssues(Infinity), [{ path: '$', kind: 'non-integer' }]);
  assert.deepEqual(A.numericIssues('x'), []);
});

test('tsMs: RFC 3339, with offsets, fractions, the leap second, and every way to be wrong', () => {
  const z = Date.UTC(2026, 11, 1, 9, 0, 0);
  assert.equal(A.tsMs('2026-12-01T09:00:00Z'), z);
  assert.equal(A.tsMs('2026-12-01t09:00:00z'), z);
  assert.equal(A.tsMs('2026-12-01T10:00:00+01:00'), z);
  assert.equal(A.tsMs('2026-12-01T04:00:00-05:00'), z);
  assert.equal(A.tsMs('2026-12-01T05:30:00-03:30'), z);
  assert.equal(A.tsMs('2026-12-01T09:00:00.123Z'), z + 123);
  assert.ok(Math.abs(A.tsMs('2026-12-01T09:00:00.000456Z') - (z + 0.456)) < 1e-6);
  assert.equal(A.tsMs('2026-12-01T23:59:60Z'), Date.UTC(2026, 11, 2, 0, 0, 0));
  assert.equal(A.tsMs('2028-02-29T00:00:00Z'), Date.UTC(2028, 1, 29));
  assert.equal(A.tsMs('2026-12-31T23:59:59Z'), Date.UTC(2026, 11, 31, 23, 59, 59));
  assert.equal(A.tsMs('2026-01-01T00:00:00+23:59'), Date.UTC(2026, 0, 1) - (23 * 60 + 59) * 60000);
  for (const bad of ['2026-13-01T00:00:00Z', '2026-00-01T00:00:00Z', '2026-04-31T00:00:00Z', '2027-02-29T00:00:00Z', '2026-12-00T00:00:00Z', '2026-12-01T24:00:00Z', '2026-12-01T00:60:00Z',
    '2026-12-01T00:00:61Z', '2026-12-01T00:00:00+24:00', '2026-12-01T00:00:00+00:60', '2026-12-01 09:00:00Z', '2026-12-01T09:00:00', '2026-12-01', '', 'nope', 20261201, null, undefined, {}]) assert.ok(Number.isNaN(A.tsMs(bad)), String(bad));
  assert.equal(A.tsMs('2026-12-01T00:00:00+23:00') < A.tsMs('2026-12-01T00:00:00Z'), true);
  assert.equal(A.tsMs('2026-12-01T00:00:00-00:00'), A.tsMs('2026-12-01T00:00:00Z'));
});

// RFC 6962 section 2.1, written out the other way (split at the largest power of two), as an independent check on the draft's "promote the odd node"
const sha = (b) => createHash('sha256').update(b).digest();
const MTH = (leaves) => (leaves.length === 1 ? leaves[0] : (() => { let k = 1; while (k * 2 < leaves.length) k *= 2; return sha(Buffer.concat([Buffer.from([1]), MTH(leaves.slice(0, k)), MTH(leaves.slice(k))])); })());
const rec = (i) => ({ i, name: `r${i}` });
const leaf6962 = (r) => sha(Buffer.concat([Buffer.from([0]), Buffer.from(A.jcs(r))]));

test('Merkle: the draft\'s tree equals RFC 6962\'s for every size from 1 to 70, and every audit path leads to the root', () => {
  for (let n = 1; n <= 70; n++) {
    const recs = Array.from({ length: n }, (_, i) => rec(i)), want = MTH(recs.map(leaf6962)).toString('hex');
    assert.equal(A.merkleRoot(recs), want, `size ${n}`);
    for (let i = 0; i < n; i++) {
      const path = A.auditPath(recs, i);
      assert.equal(A.pathRoot(recs[i], path), want, `size ${n} leaf ${i}`);
      assert.ok(path.length <= Math.ceil(Math.log2(n)), 'paths are logarithmic');
    }
  }
  assert.equal(A.merkleRoot([]), null);
});

test('Merkle: leaves and nodes are told apart, a wrong path leads nowhere, sides matter', () => {
  const recs = [rec(0), rec(1), rec(2)], root = A.merkleRoot(recs), p = A.auditPath(recs, 1);
  assert.equal(Buffer.from(A.leafHash(rec(0))).toString('hex'), leaf6962(rec(0)).toString('hex'));
  assert.deepEqual(p.map((e) => e.side), ['left', 'right']);
  assert.equal(A.auditPath(recs, 2).length, 1, 'an odd last node is promoted, so its path is one step');
  assert.deepEqual(A.auditPath(recs, 0).map((e) => e.side), ['right', 'right']);
  assert.notEqual(A.pathRoot(recs[0], p), root);
  assert.notEqual(A.pathRoot(recs[1], [{ ...p[0], side: 'right' }, p[1]]), root);
  assert.notEqual(A.pathRoot({ ...recs[1], name: 'x' }, p), root);
  assert.equal(A.pathRoot(recs[0], []), Buffer.from(A.leafHash(recs[0])).toString('hex'));
  const withBatch = { ...recs[1], batch: { merkle_root: 'ignored' } };
  assert.equal(A.pathRoot(withBatch, p), root, 'a record is hashed without its batch');
});

test('attachBatch: every record carries the root, its place and its path, and still hashes as before', () => {
  const recs = Array.from({ length: 5 }, (_, i) => rec(i)), epoch = '11111111-1111-4111-8111-111111111111', out = A.attachBatch(recs, epoch);
  assert.equal(out.length, 5);
  out.forEach((r, i) => { assert.equal(r.batch.epoch_id, epoch); assert.equal(r.batch.leaf_index, i); assert.equal(r.batch.merkle_root, A.merkleRoot(recs)); assert.equal(A.pathRoot(r, r.batch.inclusion_proof), r.batch.merkle_root); assert.equal(A.recordHash(r), A.recordHash(recs[i])); });
  assert.deepEqual(A.attachBatch(out, epoch).map((r) => r.batch.merkle_root), out.map((r) => r.batch.merkle_root), 'attaching again changes nothing');
});

test('sessionHash: the hash of the raw digests of the records before the close, in order', () => {
  const recs = [rec(0), rec(1), rec(2)];
  assert.equal(A.sessionHash(recs), nodeSha(Buffer.concat(recs.map((r) => sha(Buffer.from(A.jcs(r)))))));
  assert.notEqual(A.sessionHash(recs), A.sessionHash([recs[1], recs[0], recs[2]]));
  assert.equal(A.sessionHash([]), nodeSha(Buffer.alloc(0)));
  assert.equal(A.sessionHash([{ ...recs[0], batch: { x: 1 } }]), A.sessionHash([recs[0]]));
});

test('base64url: the RFC 4648 vectors, the url alphabet, and every malformed input', () => {
  for (const [plain, enc] of [['', ''], ['f', 'Zg'], ['fo', 'Zm8'], ['foo', 'Zm9v'], ['foob', 'Zm9vYg'], ['fooba', 'Zm9vYmE'], ['foobar', 'Zm9vYmFy']]) { assert.equal(A.b64uEncode(bytesOf(plain)), enc); assert.deepEqual(A.b64uDecode(enc), bytesOf(plain)); }
  assert.equal(A.b64uEncode(Uint8Array.of(0xfb, 0xff, 0xfe)), '-__-');
  assert.deepEqual(A.b64uDecode('-__-'), Uint8Array.of(0xfb, 0xff, 0xfe));
  for (const bad of ['a', 'abcde', 'ab+/', 'ab=', 'a b', 'ab\n', 7, null, undefined, {}]) assert.equal(A.b64uDecode(bad), null, String(bad));
  assert.deepEqual(A.b64uDecode('abcd'), Uint8Array.of(0x69, 0xb7, 0x1d));
});

test('jwkThumbprint: RFC 8037 appendix A.3, and the EC key type; nothing else', () => {
  assert.equal(A.jwkThumbprint({ kty: 'OKP', crv: 'Ed25519', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' }), 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k');
  assert.equal(A.jwkThumbprint({ x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo', kty: 'OKP', crv: 'Ed25519', d: 'private part is not hashed' }), 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k');
  const ec = { kty: 'EC', crv: 'P-256', x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU', y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0' };
  assert.equal(A.jwkThumbprint(ec), A.b64uEncode(Uint8Array.from(createHash('sha256').update(`{"crv":"P-256","kty":"EC","x":"${ec.x}","y":"${ec.y}"}`).digest())));
  for (const bad of [null, 7, {}, { kty: 'RSA', n: 'a', e: 'b' }, { kty: 'OKP', crv: 'Ed25519' }, { kty: 'EC', crv: 'P-256', x: 'a' }, { kty: 'OKP', crv: 'Ed25519', x: 5 }]) assert.equal(A.jwkThumbprint(bad), null);
});

test('the node adapter verifies the RFC 8037 appendix A.4 signature, and nothing it should not', () => {
  const jwk = { kty: 'OKP', crv: 'Ed25519', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' }, msg = bytesOf('eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc');
  const sig = A.b64uDecode('hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg');
  const job = { at: 4, alg: 'Ed25519', jwk, kidOk: true, digest: msg, signature: sig };
  assert.deepEqual(runJobs([job]), [{ at: 4, ok: true }]);
  assert.deepEqual(runJobs([{ ...job, digest: bytesOf('other') }]), [{ at: 4, ok: false }]);
  assert.deepEqual(runJobs([{ ...job, kidOk: false }, { ...job, jwk: null }, { ...job, signature: null }, { ...job, digest: null }, { ...job, alg: 'ML-DSA-65' }]), [], 'a job that cannot be run gets no result, so the kernel says it was not checked');
  assert.deepEqual(runJobs([{ ...job, jwk: { kty: 'nope' } }]), [{ at: 4, ok: false }], 'a key that is not a key is a failure');
  assert.deepEqual(runJobs([{ ...job, at: 1 }, { ...job, at: 2, kidOk: false }, { ...job, at: 3, digest: bytesOf('x') }]), [{ at: 1, ok: true }, { at: 3, ok: false }]);
});

test('signedMaterial and signatureJobs: the bytes a signature covers leave the signatures and the batch out, and cover the key id', () => {
  const s = demoSigner('jobs'), keys = { [s.kid]: s.jwk };
  const r = { a: 1, sig_alg: 'Ed25519', signer_kid: s.kid, batch: { z: 1 } };
  const m = A.signedMaterial({ ...r, signature: 'x', signature_classical: 'y' });
  assert.equal(Buffer.from(m.canonical).toString(), A.jcs({ a: 1, sig_alg: 'Ed25519', signer_kid: s.kid }));
  assert.equal(Buffer.from(m.digest).toString('hex'), nodeSha(m.canonical));
  assert.notEqual(Buffer.from(A.signedMaterial({ ...r, signer_kid: 'other' }).digest).toString('hex'), Buffer.from(m.digest).toString('hex'));
  const signed = { ...r, signature: A.b64uEncode(s.sign(A.signedMaterial(r))) };
  const [job] = A.signatureJobs([{ x: 1 }, signed], keys);
  assert.equal(job.at, 1); assert.equal(job.alg, 'Ed25519'); assert.equal(job.kid, s.kid); assert.equal(job.kidOk, true); assert.equal(job.signature.length, 64);
  assert.deepEqual(runJobs([job]), [{ at: 1, ok: true }]);
  assert.equal(A.signatureJobs([signed], {})[0].jwk, null);
  assert.equal(A.signatureJobs([signed], {})[0].kidOk, false);
  assert.equal(A.signatureJobs([signed], { [s.kid]: { ...s.jwk, x: A.jwkThumbprint({ kty: 'OKP', crv: 'Ed25519', x: 'AAAA' }) } })[0].kidOk, false);
  const { sig_alg: _a, ...noAlg } = signed, { signer_kid: _k, ...noKid } = signed;
  assert.equal(A.signatureJobs([noAlg], keys)[0].alg, 'ES256', 'ES256 is the default');
  assert.equal(A.signatureJobs([noKid], keys)[0].kid, null);
  assert.equal(A.signatureJobs([{ ...signed, signature: '***' }], keys)[0].signature, null);
  assert.deepEqual(A.signatureJobs([signed], null)[0].jwk, null);
  assert.deepEqual(A.signatureJobs(null), []); assert.deepEqual(A.signatureJobs(['x', null, 3]), []);
  const odd = A.signatureJobs([{ signature: 'AAAA', n: 10n }], keys)[0];
  assert.deepEqual([odd.alg, odd.kid, odd.kidOk, odd.canonical], [null, null, false, null], 'a record that cannot be serialised is a job that fails, not a throw');
  const ec = ecSigner(), er = { a: 1, sig_alg: 'ES256', signer_kid: ec.kid }, es = { ...er, signature: A.b64uEncode(ec.sign(A.signedMaterial(er))) };
  assert.deepEqual(runJobs(A.signatureJobs([es], { [ec.kid]: ec.jwk })), [{ at: 0, ok: true }]);
  assert.deepEqual(runJobs(A.signatureJobs([{ ...es, a: 2 }], { [ec.kid]: ec.jwk })), [{ at: 0, ok: false, alt: false }], 'neither hash form verifies');
});

test('idStream and clock: the same seed is the same run, and every id is a version 4 UUID', () => {
  const a = A.idStream('s'), b = A.idStream('s'), c = A.idStream('t');
  const xs = Array.from({ length: 50 }, a), ys = Array.from({ length: 50 }, b);
  assert.deepEqual(xs, ys);
  assert.equal(new Set(xs).size, 50);
  assert.notEqual(c(), xs[0]);
  for (const id of xs) assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  const now = A.clock(Date.UTC(2026, 0, 1), 250);
  assert.deepEqual([now(), now(), now()], ['2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.250Z', '2026-01-01T00:00:00.500Z']);
});

const base = (extra = {}) => ({ agent_id: 'urn:agent:t', agent_version: '1.0.0', principal: { principal_type: 'service', principal_id: 'urn:svc:t', authority_ref: null }, session_id: A.idStream('sess')(), now: A.clock(Date.UTC(2026, 0, 1), 1000), id: A.idStream('ids'), ...extra });

test('recorder: each record is chained to the last; the close carries the session hash, count and duration', () => {
  const r = A.recorder(base());
  const g = r.start({ recording_mode: 'self' });
  const t = r.append('tool_call', { tool_name: 'x', parameters_hash: 'a'.repeat(64) }, 'success', 'pre_execution', { risk_score: 0.1 });
  const e = r.append('error', { error_code: 'E', error_message: 'm', error_category: 'internal', recoverable: true });
  const c = r.close({ trigger: 'done' });
  assert.equal(r.records.length, 4);
  assert.deepEqual([g.parent_record_id, g.prev_hash, g.record_phase, g.action_detail.event, g.action_detail.recording_mode, g.action_detail.new_state], [null, null, 'concurrent', 'session_start', 'self', 'active']);
  assert.deepEqual([t.parent_record_id, t.prev_hash, t.risk_score, t.record_phase, t.outcome], [g.record_id, A.recordHash(g), 0.1, 'pre_execution', 'success']);
  assert.deepEqual([e.parent_record_id, e.prev_hash, e.record_phase], [t.record_id, A.recordHash(t), 'post_execution']);
  assert.equal(c.prev_hash, A.recordHash(e)); assert.equal(c.action_detail.event, 'session_end'); assert.equal(c.action_detail.trigger, 'done');
  assert.equal(c.action_detail.session_hash, A.sessionHash(r.records.slice(0, -1))); assert.equal(c.action_detail.record_count, 4);
  assert.equal(c.action_detail.duration_ms, 3000); assert.equal(c.action_detail.previous_state, 'active'); assert.equal(c.action_detail.new_state, 'closed');
  assert.equal(c.record_phase, 'post_execution'); assert.equal(c.timestamp, '2026-01-01T00:00:03.000Z');
  assert.equal(g.trust_level, 'L1'); assert.equal('sequence_number' in g, false); assert.equal('recording_component' in g, false); assert.equal('nonce' in g, false); assert.equal('signature' in g, false);
  assert.equal(g.session_id, c.session_id);
});

test('recorder: sequence numbers, a recording component, nonces and a signer when asked', () => {
  const s = demoSigner('rec'), r = A.recorder(base({ sequence: true, recording_component: 'urn:gw:x', trust_level: 'L2', signer: s, nonce: A.idStream('n') }));
  r.start(); r.append('lifecycle', { event: 'heartbeat' }); const c = r.close();
  assert.deepEqual(r.records.map((x) => x.sequence_number), [0, 1, 2]);
  assert.ok(r.records.every((x) => x.recording_component === 'urn:gw:x' && x.trust_level === 'L2' && x.sig_alg === 'Ed25519' && x.signer_kid === s.kid && /^[0-9a-f-]{36}$/.test(x.nonce)));
  const jobs = A.signatureJobs(r.records, { [s.kid]: s.jwk });
  assert.deepEqual(runJobs(jobs).map((x) => x.ok), [true, true, true]);
  assert.equal(c.signature.length, 86);
  const tampered = { ...r.records[1], timestamp: '2030-01-01T00:00:00.000Z' };
  assert.deepEqual(runJobs(A.signatureJobs([r.records[0], tampered], { [s.kid]: s.jwk })).map((x) => x.ok), [true, false]);
});

test('the policy engine: every operator, missing facts never approve, the first rule wins', () => {
  const when = (w) => A.decide({ v: 'aat-policy/1', id: 'p', default: 'approve', rules: [{ id: 'r', when: w, then: 'reject' }] }, { n: 5, s: 'a', o: { k: 1 }, l: [1] });
  const hit = (w) => when(w)?.decision === 'reject';
  for (const [op, v, want] of [['eq', 5, true], ['eq', 6, false], ['ne', 6, true], ['ne', 5, false], ['gt', 4, true], ['gt', 5, false], ['gte', 5, true], ['gte', 6, false], ['lt', 6, true], ['lt', 5, false], ['lte', 5, true], ['lte', 4, false]]) assert.equal(hit({ path: 'n', op, value: v }), want, `${op} ${v}`);
  assert.equal(hit({ path: 's', op: 'gt', value: 'A' }), false, 'ordering is for numbers only');
  assert.equal(hit({ path: 'n', op: 'gt', value: '4' }), false);
  assert.equal(hit({ path: 'n', op: 'lte', value: '9' }), false); assert.equal(hit({ path: 'n', op: 'lt', value: '9' }), false); assert.equal(hit({ path: 'n', op: 'gte', value: '1' }), false);
  assert.equal(hit({ path: 's', op: 'in', value: ['a', 'b'] }), true); assert.equal(hit({ path: 's', op: 'in', value: ['b'] }), false); assert.equal(hit({ path: 's', op: 'in', value: 'a' }), false);
  assert.equal(hit({ path: 'o.k', op: 'eq', value: 1 }), true);
  assert.equal(hit({ path: 'missing', op: 'ne', value: 1 }), false, 'a missing fact is false for every operator');
  assert.equal(hit({ path: 'o.missing.deeper', op: 'eq', value: 1 }), false);
  assert.equal(hit({ path: 'n.x', op: 'eq', value: 1 }), false);
  assert.equal(hit({ path: 'constructor', op: 'ne', value: 1 }), false); assert.equal(hit({ path: 'toString', op: 'ne', value: 1 }), false); assert.equal(hit({ path: '__proto__', op: 'ne', value: 1 }), false);
  assert.equal(hit({ path: 'n', op: 'toString', value: 1 }), false); assert.equal(hit({ path: 'n', op: 'constructor', value: 1 }), false);
  assert.equal(hit({ path: 5, op: 'eq', value: 5 }), false); assert.equal(hit({ op: 'eq', value: 5 }), false); assert.equal(hit({ path: 'n' }), false);
  assert.equal(hit({ not: { path: 'missing', op: 'eq', value: 1 } }), true, 'a "not" on a missing fact refuses');
  assert.equal(hit({ not: { path: 'n', op: 'eq', value: 5 } }), false);
  assert.equal(hit({ all: [{ path: 'n', op: 'eq', value: 5 }, { path: 's', op: 'eq', value: 'a' }] }), true);
  assert.equal(hit({ all: [{ path: 'n', op: 'eq', value: 5 }, { path: 's', op: 'eq', value: 'b' }] }), false);
  assert.equal(hit({ all: [] }), false, 'an empty all matches nothing'); assert.equal(hit({ all: 'x' }), false);
  assert.equal(hit({ any: [{ path: 'n', op: 'eq', value: 9 }, { path: 's', op: 'eq', value: 'a' }] }), true);
  assert.equal(hit({ any: [{ path: 'n', op: 'eq', value: 9 }] }), false); assert.equal(hit({ any: [] }), false); assert.equal(hit({ any: 7 }), false);
  for (const bad of [null, 7, 'x', [], {}, { path: 'n' }]) assert.equal(hit(bad), false);
  const leaf = { path: 'n', op: 'eq', value: 5 };
  const chain = (wrap, k) => { let x = leaf; for (let i = 0; i < k; i++) x = wrap(x); return hit(x); };
  for (const wrap of [(x) => ({ all: [x] }), (x) => ({ any: [x] })]) { assert.equal(chain(wrap, 8), true); assert.equal(chain(wrap, 9), false, 'nine levels is too deep'); }
  const nots = (x) => ({ not: x });
  assert.equal(chain(nots, 8), true); assert.equal(chain(nots, 9), true, 'at nine levels the leaf is refused, so an odd count of nots turns that false into true'); assert.equal(chain(nots, 10), true, 'a not at depth nine is itself refused'); assert.equal(chain(nots, 7), false);
  let deep = { path: 'n', op: 'eq', value: 5 }; for (let i = 0; i < 8; i++) deep = { all: [deep] };
  assert.equal(hit(deep), true, 'depth 8 is the limit');
  assert.equal(hit({ all: [deep] }), false, 'depth 9 is refused');
  const pol = { v: 'aat-policy/1', id: 'p', default: 'escalate', rules: [{ id: 'a', when: { path: 'n', op: 'gt', value: 1 }, then: 'reject' }, { id: 'b', when: { path: 'n', op: 'gt', value: 0 }, then: 'approve' }] };
  assert.deepEqual(A.decide(pol, { n: 5 }), { decision: 'reject', rule: 'a' });
  assert.deepEqual(A.decide(pol, { n: 1 }), { decision: 'approve', rule: 'b' });
  assert.deepEqual(A.decide(pol, { n: 0 }), { decision: 'escalate', rule: 'default' });
  assert.deepEqual(A.decide(pol, null), { decision: 'escalate', rule: 'default' });
});

test('validPolicy: only a whole, small, known-shape policy is accepted, and decide refuses the rest', () => {
  const ok = { v: 'aat-policy/1', id: 'p', default: 'approve', rules: [{ id: 'r', when: { path: 'a', op: 'eq', value: 1 }, then: 'reject' }] };
  assert.equal(A.validPolicy(ok), true); assert.equal(A.validPolicy({ ...ok, rules: [] }), true);
  for (const bad of [null, 1, 'x', [], {}, { ...ok, v: 'aat-policy/2' }, { ...ok, id: 5 }, { ...ok, rules: 'x' }, { ...ok, default: 'maybe' }, { ...ok, default: 'toString' }, { ...ok, rules: [{ ...ok.rules[0], id: '' }] },
    { ...ok, rules: [{ ...ok.rules[0], then: 'nope' }] }, { ...ok, rules: [{ ...ok.rules[0], when: 5 }] }, { ...ok, rules: [null] }, { ...ok, rules: [{ ...ok.rules[0], then: 'constructor' }] }]) { assert.equal(A.validPolicy(bad), false, JSON.stringify(bad)); assert.equal(A.decide(bad, {}), null); }
  const many = (n) => ({ ...ok, rules: Array.from({ length: n }, (_, i) => ({ id: `r${i}`, when: { path: 'a', op: 'eq', value: 1 }, then: 'reject' })) });
  assert.equal(A.validPolicy(many(64)), true); assert.equal(A.validPolicy(many(65)), false);
  assert.deepEqual(A.DECISIONS, { approve: 'success', reject: 'denied', escalate: 'escalated' });
});

test('the tape: a value is stored under the digest of its canonical form', () => {
  const t = A.newTape(); assert.deepEqual(t, { v: 'aat-tape/1', items: {} });
  const h = A.tapePut(t, { b: 1, a: 2 });
  assert.equal(h, nodeSha('{"a":2,"b":1}')); assert.deepEqual(t.items[h], { b: 1, a: 2 });
  assert.equal(A.tapePut(t, { a: 2, b: 1 }), h); assert.equal(Object.keys(t.items).length, 1);
});

test('closureGaps: the section 13.6 closure, one missing piece at a time', () => {
  const full = { model_weights_digest: `sha256:${'a'.repeat(64)}`, tokenizer_digest: `sha256:${'b'.repeat(64)}`, chat_template_digest: `sha256:${'c'.repeat(64)}`, engine_build_digest: `sha256:${'d'.repeat(64)}`,
    inference_config: { temperature: 0, top_k: 1, top_p: 1, seed: null, max_tokens: 64 }, environment: { engine: 'e', engine_version: '1', hardware: 'h', batch_size: 1, num_threads: 1 } };
  assert.deepEqual(A.closureGaps(full), []);
  for (const k of ['model_weights_digest', 'tokenizer_digest', 'chat_template_digest', 'engine_build_digest', 'inference_config', 'environment']) { const c = { ...full }; delete c[k]; assert.deepEqual(A.closureGaps(c), [k]); }
  assert.deepEqual(A.closureGaps({ ...full, model_weights_digest: 'a'.repeat(64) }), ['model_weights_digest'], 'the sha256: prefix is part of the form');
  assert.deepEqual(A.closureGaps({ ...full, tokenizer_digest: `sha256:${'B'.repeat(64)}` }), ['tokenizer_digest'], 'lowercase hex');
  assert.deepEqual(A.closureGaps({ ...full, engine_build_digest: `sha256:${'d'.repeat(63)}` }), ['engine_build_digest']);
  for (const k of ['temperature', 'top_k', 'top_p', 'seed', 'max_tokens']) { const ic = { ...full.inference_config }; delete ic[k]; assert.deepEqual(A.closureGaps({ ...full, inference_config: ic }), ['inference_config'], k); }
  for (const k of ['engine', 'engine_version', 'hardware', 'batch_size', 'num_threads']) { const en = { ...full.environment }; delete en[k]; assert.deepEqual(A.closureGaps({ ...full, environment: en }), ['environment'], k); }
  assert.deepEqual(A.closureGaps({}).length, 6);
});
