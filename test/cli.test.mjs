// the check command: the exit code says what the verdict is, and it reads what the page reads.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const sample = JSON.parse(readFileSync(new URL('../data/sample.json', import.meta.url), 'utf8'));
const run = (...args) => spawnSync(process.execPath, ['scripts/check.mjs', ...args], { cwd: root, encoding: 'utf8' });
const dir = mkdtempSync(join(tmpdir(), 'aac-'));
const files = { log: join(dir, 'log.jsonl'), tape: join(dir, 'tape.json'), keys: join(dir, 'keys.json'), bad: join(dir, 'bad.jsonl'), empty: join(dir, 'empty.jsonl') };
writeFileSync(files.log, readFileSync(new URL('../data/sample.jsonl', import.meta.url))); writeFileSync(files.tape, JSON.stringify(sample.tape)); writeFileSync(files.keys, JSON.stringify(sample.keys)); writeFileSync(files.empty, '');

test('the sample, with its tape and keys, is TRUE and exits 0', () => {
  const r = run(files.log, '--tape', files.tape, '--keys', files.keys, '--head', sample.head, '--tools', 'payment_transfer');
  assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /^TRUE · 7 records · conformance pass · re-run TRUE · tail closed/); assert.match(r.stdout, /decision at 3: log says approve, re-run says approve \(rederived\)/);
});

test('with no tape the log is conformant but UNPROVEN, and exits 2; with no keys the signatures are said to be unchecked', () => {
  const r = run(files.log, '--keys', files.keys);
  assert.equal(r.status, 2); assert.match(r.stdout, /^UNPROVEN · 7 records · conformance pass · re-run UNPROVEN/); assert.match(r.stdout, /R:policy/);
  const nokeys = run(files.log, '--tape', files.tape); assert.equal(nokeys.status, 0, 'unchecked signatures are information, not a failure'); assert.match(nokeys.stdout, /^TRUE/);
});

test('a wrong anchor, a broken line and a pinned policy that is not the one used each fail, and exit 1', () => {
  assert.equal(run(files.log, '--tape', files.tape, '--keys', files.keys, '--head', 'f'.repeat(64)).status, 1);
  assert.match(run(files.log, '--tape', files.tape, '--keys', files.keys, '--head', 'f'.repeat(64)).stdout, /^TAMPERED/);
  const pinned = run(files.log, '--tape', files.tape, '--keys', files.keys, '--pin', 'sha256:other'); assert.equal(pinned.status, 1); assert.match(pinned.stdout, /^NOT-TRUE/);
  const lines = readFileSync(files.log, 'utf8').split('\n'); lines[2] = lines[2].replace('sanctions_check', 'balance_query'); writeFileSync(files.bad, lines.join('\n'));
  const bad = run(files.bad, '--tape', files.tape, '--keys', files.keys); assert.equal(bad.status, 1); assert.match(bad.stdout, /^TAMPERED/); assert.match(bad.stdout, /C:chain/);
  const unreadable = run(files.log, '--tape', files.tape, '--keys', files.keys); assert.equal(unreadable.status, 0);
  writeFileSync(files.bad, `${readFileSync(files.log, 'utf8')}not json\n`); const extra = run(files.bad, '--tape', files.tape, '--keys', files.keys); assert.equal(extra.status, 0); assert.match(extra.stdout, /1 unreadable line\(s\) left out/);
});

test('--json says the same in machine form, and the mapping is in it', () => {
  const r = run(files.log, '--tape', files.tape, '--keys', files.keys, '--json'); assert.equal(r.status, 0);
  const j = JSON.parse(r.stdout); assert.equal(j.verdict, 'TRUE'); assert.equal(j.draft, 'draft-sharif-agent-audit-trail-12'); assert.equal(j.mapping.length, 12); assert.deepEqual(j.unreadableLines, []); assert.equal(j.reprove.decisions.length, 1);
});

test('what cannot be read exits 3 with a reason, and never a stack', () => {
  for (const args of [[], [join(dir, 'missing.jsonl')], [files.empty], [files.log, '--tape', join(dir, 'missing.json')], [files.log, '--keys', files.bad]]) {
    const r = run(...args); assert.equal(r.status, 3, args.join(' ')); assert.ok(r.stderr.length > 10); assert.doesNotMatch(r.stderr, /\n\s+at /);
  }
  assert.match(run().stderr, /usage: node scripts\/check.mjs/);
});
