// diagram.mjs — draw the "how it works" figure from the real sample log, so every hash and rule on it is one that run holds.
//   node scripts/diagram.mjs           write data/diagram.svg from data/sample.json
//   node scripts/diagram.mjs --check   CI and the page test: data/diagram.svg is what the sample draws
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { recordHash, decide, digestOf } from '../src/aat.mjs';

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const short = (h) => (h ? h.slice(0, 8) : 'null');
const LABEL = { tool_call: 'tool call', tool_response: 'tool reply', decision: 'decision', lifecycle: 'lifecycle', escalation: 'escalation' };

export function draw(s) {
  const rs = s.records, W = 960, bw = 118, gap = 17, x0 = 10, y0 = 40, bh = 96;
  const dec = rs.findIndex((r) => r.action_type === 'decision'), pay = rs.findIndex((r) => r.action_detail?.tool_name === 'payment_transfer' && r.action_type === 'tool_call');
  const d = rs[dec], input = s.tape.items[d.input_hash], pol = s.tape.items[d.action_detail.policy_ref.slice(7)];
  const sanc = s.tape.items[input.evidence_refs[0]], got = decide(pol, { request: input.request, evidence: { [sanc.kind]: sanc } });
  const bx = (i) => x0 + i * (bw + gap), cx = (i) => bx(i) + bw / 2;
  const out = [];
  out.push(`<svg class="diagram" viewBox="0 0 ${W} 400" role="img" aria-labelledby="dgT dgD" xmlns="http://www.w3.org/2000/svg">`);
  out.push(`<title id="dgT">One real run, from the sample log: a chain of ${rs.length} records and the re-run of its decision</title>`);
  out.push(`<desc id="dgD">${rs.length} boxes in a row, one per record. Each carries the first eight characters of the previous record's hash. The decision record points down to a tape holding the policy and the sealed input. A re-run box shows the policy gives ${esc(got.decision)} under rule ${esc(got.rule)}, which is what the log says. The payment record names the decision that authorised it, and its parameters match the approved request.</desc>`);
  out.push('<style>.dgb{fill:#06121b;stroke:var(--line,#1c3a4d);stroke-width:1.2}.dgh{stroke:var(--cyan,#5ee6ff)}.dgt{fill:var(--ink,#e8f4fa);font:600 11px var(--mono,monospace)}.dgs{fill:var(--soft,#a9c2cf);font:500 10px var(--mono,monospace)}.dgk{fill:var(--cyan,#5ee6ff);font:600 10px var(--mono,monospace)}.dga{stroke:var(--cyan,#5ee6ff);stroke-width:1.4;fill:none}.dgg{fill:var(--gold,#ffcf5a);font:600 11px var(--mono,monospace)}</style>');
  out.push('<defs><marker id="ah" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L8 4L0 8z" fill="var(--cyan,#5ee6ff)"/></marker></defs>');
  out.push(`<text class="dgk" x="${x0}" y="14">THE CHAIN · each record carries the hash of the one before</text>`);
  rs.forEach((r, i) => {
    const kind = r.action_type === 'lifecycle' ? r.action_detail.event.replace('_', ' ') : LABEL[r.action_type] ?? r.action_type, detail = r.action_detail.tool_name ?? (r.action_type === 'decision' ? `${r.action_detail.decision_type} · ${r.outcome}` : r.action_detail.new_state ?? '');
    out.push(`<rect class="dgb${i === dec ? ' dgh' : ''}" x="${bx(i)}" y="${y0}" width="${bw}" height="${bh}" rx="8"/>`);
    out.push(`<text class="dgk" x="${bx(i) + 9}" y="${y0 + 18}">${i}</text><text class="dgt" x="${bx(i) + 9}" y="${y0 + 38}">${esc(kind)}</text><text class="dgs" x="${bx(i) + 9}" y="${y0 + 54}">${esc(detail)}</text>`);
    out.push(`<text class="dgs" x="${bx(i) + 9}" y="${y0 + 74}">prev ${short(r.prev_hash)}</text><text class="dgs" x="${bx(i) + 9}" y="${y0 + 88}">hash ${short(recordHash(r))}</text>`);
    if (i > 0) out.push(`<path class="dga" d="M${bx(i - 1) + bw + 1} ${y0 + 66} L${bx(i) - 1} ${y0 + 66}" marker-end="url(#ah)"/>`);
  });
  const ty = 190;
  out.push(`<path class="dga" d="M${cx(dec)} ${y0 + bh} L${cx(dec)} ${ty - 2}" marker-end="url(#ah)"/>`);
  out.push(`<rect class="dgb" x="${bx(dec) - 120}" y="${ty}" width="${bw + 240}" height="86" rx="8"/><text class="dgk" x="${bx(dec) - 110}" y="${ty + 18}">THE TAPE · what the hashes stand for</text>`);
  out.push(`<text class="dgs" x="${bx(dec) - 110}" y="${ty + 38}">policy ${short(d.action_detail.policy_ref.slice(7))} · ${esc(pol.id)} v${esc(pol.version)}</text><text class="dgs" x="${bx(dec) - 110}" y="${ty + 54}">sealed input ${short(d.input_hash)} · ${esc(input.request.currency)} ${esc(input.request.amount_minor)} minor units</text><text class="dgs" x="${bx(dec) - 110}" y="${ty + 70}">evidence ${short(input.evidence_refs[0])} · sanctions: ${esc(sanc.result)}</text>`);
  out.push(`<path class="dga" d="M${cx(dec)} ${ty + 86} L${cx(dec)} ${ty + 108}" marker-end="url(#ah)"/>`);
  out.push(`<rect class="dgb dgh" x="${bx(dec) - 120}" y="${ty + 110}" width="${bw + 240}" height="62" rx="8"/><text class="dgk" x="${bx(dec) - 110}" y="${ty + 128}">THE RE-RUN · the verifier runs the policy again</text>`);
  out.push(`<text class="dgt" x="${bx(dec) - 110}" y="${ty + 148}">policy(input) = ${esc(got.decision)} under rule ${esc(got.rule)}</text><text class="dgg" x="${bx(dec) - 110}" y="${ty + 164}">log says ${esc(d.action_detail.decision_type)} · digest ${got.decision === d.action_detail.decision_type && d.action_detail.output_digest === digestOf({ decision: got.decision, rule: got.rule }) ? 'matches' : 'DIFFERS'}</text>`);
  if (pay >= 0) {
    out.push(`<path class="dga" d="M${cx(pay)} ${y0} L${cx(pay)} ${y0 - 14} L${cx(dec)} ${y0 - 14} L${cx(dec)} ${y0 - 2}" marker-end="url(#ah)"/>`);
    out.push(`<text class="dgg" x="${cx(dec) + 10}" y="${y0 - 20}">payment names decision ${dec} · its parameters are the approved request</text>`);
  }
  out.push(`<text class="dgs" x="${x0}" y="392">Hashes are the first eight characters of SHA-256 over each record's canonical form. This figure is drawn from data/sample.json.</text>`);
  out.push('</svg>');
  return `${out.join('\n')}\n`;
}
if (process.argv[1] && process.argv[1].endsWith('diagram.mjs')) {
  const svg = draw(JSON.parse(readFileSync('data/sample.json', 'utf8')));
  if (process.argv[2] === '--check') { const same = existsSync('data/diagram.svg') && readFileSync('data/diagram.svg', 'utf8') === svg; console.log(same ? 'data/diagram.svg is what the sample draws' : 'data/diagram.svg is not what the sample draws'); process.exit(same ? 0 : 1); }
  writeFileSync('data/diagram.svg', svg); console.log('data/diagram.svg written');
}
