import { test } from 'node:test';
import assert from 'node:assert/strict';
import { workOut } from '../src/cost.mjs';

const base = { requests: 12, hoursNow: 60, hoursWith: 12, rate: 80, annual: 20000 };

test('the arithmetic: today, with the log, saved, net, per request, break-even', () => {
  const r = workOut(base);
  assert.deepEqual([r.ok, r.today, r.withIt, r.saved, r.net, r.perRequest, r.breakEven], [true, 57600, 11520, 46080, 26080, 3840, 20000 / 3840]);
  assert.equal(r.says, 'Today, evidencing 12 requests a year costs you 57,600; with a log that checks and re-runs itself, on your estimate, 11,520: a difference of 46,080 a year. After the 20,000 a year you would pay to run it, you are 26,080 ahead. One request saves 3,840, so it pays for itself at 5.2 requests a year.');
});

test('behind, level and no saving each say so', () => {
  const behind = workOut({ ...base, annual: 100000 });
  assert.equal(behind.net, -53920); assert.match(behind.says, /you are 53,920 behind\. One request saves 3,840, so it pays for itself at 26 requests a year\./);
  assert.match(workOut({ ...base, annual: 46080 }).says, /you are 0 ahead/);
  const none = workOut({ ...base, hoursWith: 60 });
  assert.equal(none.perRequest, 0); assert.equal(none.breakEven, null); assert.equal(none.saved, 0); assert.match(none.says, /one request saves nothing, so there is no break-even\.$/);
  const worse = workOut({ ...base, hoursWith: 70 });
  assert.equal(worse.perRequest, -800); assert.equal(worse.breakEven, null); assert.equal(worse.saved, -9600); assert.match(worse.says, /a difference of -9,600 a year/);
  assert.equal(workOut({ ...base, annual: 0 }).breakEven, 0);
});

test('numbers typed into a box arrive as text and still count; blanks and negatives and words do not', () => {
  assert.equal(workOut({ requests: '12', hoursNow: ' 60 ', hoursWith: '12', rate: '80', annual: '20000' }).net, 26080);
  const LABEL = { requests: 'requests per year', hoursNow: 'hours to evidence one today', hoursWith: 'hours with a log that checks itself', rate: 'cost of one staff hour', annual: 'yearly cost to run it' };
  for (const k of Object.keys(base)) {
    for (const bad of ['', '  ', 'abc', -1, NaN, Infinity, null, undefined, {}, [], true]) {
      const r = workOut({ ...base, [k]: bad });
      assert.equal(r.ok, false, `${k}=${String(bad)}`); assert.equal(r.why, `Give a number, zero or more, for: ${LABEL[k]}.`);
    }
    assert.equal(workOut({ ...base, [k]: 0 }).ok, true, `${k}=0`);
  }
  assert.equal(workOut({ requests: 'x', hoursNow: -2, hoursWith: 1, rate: 1, annual: 1 }).why, 'Give a number, zero or more, for: requests per year; hours to evidence one today.');
});

test('fuzz: whatever it is given, it never throws and never answers a number it was not given', () => {
  const junk = [undefined, null, 0, -0, 1, -1, 1e308, 1e309, NaN, '', 'x', '1e3', [], [1], {}, { valueOf: () => 3 }, Symbol.iterator.toString(), true, 12n.toString()];
  for (const a of junk) for (const b of junk) {
    assert.doesNotThrow(() => workOut({ requests: a, hoursNow: b, hoursWith: a, rate: b, annual: a }));
    assert.doesNotThrow(() => workOut(a)); assert.doesNotThrow(() => workOut({ requests: a }));
  }
  assert.equal(workOut(undefined).ok, false); assert.equal(workOut(null).ok, false); assert.equal(workOut('x').ok, false);
  assert.equal(workOut({ requests: '1e3', hoursNow: 1, hoursWith: 0, rate: 1, annual: 0 }).today, 1000);
});
