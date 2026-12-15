// node-crypto.mjs — the Node adapter for the kernel's signature jobs. The kernel builds the bytes; this runs the key.
// A demo signer is made from a text seed, so a run is the same every time. It is a published DEMO key for made-up data: never use it for anything real.
//   demoSigner(text)    → { alg: 'Ed25519', kid, jwk, sign(material) → Uint8Array }
//   ecSigner()          → { alg: 'ES256', ... } with a fresh P-256 key (tests only)
//   runJobs(jobs)       → [{ at, ok }] for the kernel's checkLog(…, { sigResults })
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { jwkThumbprint, utf8 } from '../src/aat.mjs';
import { sha256 } from '../vendor/light/sha256.mjs';

const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex');
export function demoSigner(text) {
  const key = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, Buffer.from(sha256(utf8(text)))]), format: 'der', type: 'pkcs8' });
  const jwk = createPublicKey(key).export({ format: 'jwk' });
  return { alg: 'Ed25519', kid: jwkThumbprint(jwk), jwk, sign: (m) => new Uint8Array(sign(null, Buffer.from(m.digest), key)) };
}
export function ecSigner() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' }), jwk = publicKey.export({ format: 'jwk' });
  return { alg: 'ES256', kid: jwkThumbprint(jwk), jwk, sign: (m) => new Uint8Array(sign('sha256', Buffer.from(m.canonical), { key: privateKey, dsaEncoding: 'ieee-p1363' })) };
}
// only a job with a key that hashes to its signer_kid, and a signature that decodes, is run: the rest get no result, and the kernel says why (not checked, wrong key, not base64url)
export function runJobs(jobs) {
  return jobs.filter((j) => j.jwk && j.kidOk && j.signature && j.digest).flatMap((j) => {
    try {
      const pub = createPublicKey({ key: j.jwk, format: 'jwk' });
      if (j.alg === 'Ed25519') return [{ at: j.at, ok: verify(null, Buffer.from(j.digest), pub, Buffer.from(j.signature)) }];
      if (j.alg === 'ES256') {
        const sig = Buffer.from(j.signature), opts = { key: pub, dsaEncoding: 'ieee-p1363' };
        if (verify('sha256', Buffer.from(j.canonical), opts, sig)) return [{ at: j.at, ok: true }];
        // the other reading of "sign the SHA-256 hash": the digest signed as the message, so hashed again. Reported as alt, never as ok.
        return [{ at: j.at, ok: false, alt: verify('sha256', Buffer.from(j.digest), opts, sig) }];
      }
      return [];
    } catch { return [{ at: j.at, ok: false }]; }
  });
}
