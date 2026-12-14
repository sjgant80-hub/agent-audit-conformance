// cost.mjs — the arithmetic behind "your numbers": what it costs you today to evidence an agent's decisions to an auditor or a regulator (pulling the log, sampling,
// rebuilding what happened, arguing about whether the log is true), against what it costs with a log that checks itself against the standard and re-runs its own
// decisions. Every input is the buyer's own: this file has no figure of its own and guesses none.
//
//   workOut({ requests, hoursNow, hoursWith, rate, annual })
//     → { ok: false, why }                      when an input is missing, not a number, or negative
//     → { ok: true, today, withIt, saved, net, perRequest, breakEven, says }
//        today       = requests × hoursNow × rate           (what evidencing costs you each year now)
//        withIt      = requests × hoursWith × rate
//        saved       = today − withIt
//        net         = saved − annual                        (after what you would pay to run and support it)
//        perRequest  = (hoursNow − hoursWith) × rate         (what one request saves)
//        breakEven   = requests per year at which saved = annual, or null when one request saves nothing
// Pure and total: it never throws, whatever it is given.
const num = (x) => (typeof x === 'number' ? x : typeof x === 'string' && x.trim() !== '' ? Number(x) : NaN);
const LABEL = { requests: 'requests per year', hoursNow: 'hours to evidence one today', hoursWith: 'hours with a log that checks itself', rate: 'cost of one staff hour', annual: 'yearly cost to run it' };
const money = (n) => `${n < 0 ? '-' : ''}${Math.round(Math.abs(n)).toLocaleString('en-GB')}`;

export function workOut(i) {
  const v = { requests: num(i?.requests), hoursNow: num(i?.hoursNow), hoursWith: num(i?.hoursWith), rate: num(i?.rate), annual: num(i?.annual) };
  const bad = Object.keys(v).filter((k) => !(Number.isFinite(v[k]) && v[k] >= 0));
  if (bad.length > 0) return { ok: false, why: `Give a number, zero or more, for: ${bad.map((x) => LABEL[x]).join('; ')}.` };
  const today = v.requests * v.hoursNow * v.rate, withIt = v.requests * v.hoursWith * v.rate, saved = today - withIt, net = saved - v.annual, perRequest = (v.hoursNow - v.hoursWith) * v.rate;
  const breakEven = perRequest > 0 ? v.annual / perRequest : null;
  const says = `Today, evidencing ${v.requests} requests a year costs you ${money(today)}; with a log that checks and re-runs itself, on your estimate, ${money(withIt)}: a difference of ${money(saved)} a year. After the ${money(v.annual)} a year you would pay to run it, ${net >= 0 ? `you are ${money(net)} ahead` : `you are ${money(-net)} behind`}. `
    + (breakEven === null ? 'On your hours, one request saves nothing, so there is no break-even.' : `One request saves ${money(perRequest)}, so it pays for itself at ${Math.round(breakEven * 10) / 10} requests a year.`);
  return { ok: true, today, withIt, saved, net, perRequest, breakEven, says };
}

export default { workOut };
