import {h, meta, api, qs, go, fmt, when, cut, empty, head, bars, list, table, can, defang, toast, act, state} from './core.js';
import {splitView} from './cert.js';

const TYPE = {none: 'Email only', hash: 'Password hash', plaintext: 'Plaintext password', stealer: 'Infostealer login'}, KIND = {ipv4: 'IP address', domain: 'Domain', url: 'Link', cve: 'CVE', md5: 'MD5', sha1: 'SHA-1', sha256: 'SHA-256'};
const size = n => n > 1e9 ? (n / 1e9).toFixed(1) + ' GB' : n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1e3)) + ' KB';
const tone = t => /genuine/.test(t) ? 'high' : /made up|recycled/.test(t) ? 'mid' : '';
const cell = v => { v = String(v ?? ''); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return '"' + v.replaceAll('"', '""') + '"'; };
function save(name, cols, rows) {
  const a = h('a', {href: URL.createObjectURL(new Blob(['\ufeff' + [cols, ...rows].map(r => r.map(cell).join(',')).join('\r\n')], {type: 'text/csv'})), download: name});
  a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

// Body: one JSON line, then the file itself, so large files stream instead of being loaded into memory.
const upload = (file, info, onprogress) => new Promise((ok, no) => {
  const x = new XMLHttpRequest(); x.open('POST', '/api/files');
  x.upload.onprogress = e => onprogress(e.loaded / e.total); x.onerror = () => no(new Error('The connection was lost.'));
  x.onload = () => { let d = {}; try { d = JSON.parse(x.responseText); } catch {} x.status < 300 ? ok(d) : no(new Error(typeof d.detail === 'string' ? d.detail : 'The server returned error ' + x.status + '.')); };
  x.send(new Blob([JSON.stringify(info) + '\n', file]));
});

export async function files() {
  const past = await api('files'), out = h('div', {}), bar = h('progress', {max: 1, value: 0, hidden: true, 'aria-label': 'Progress'}), say = h('p', {className: 'soft', role: 'status'});
  const pick = h('input', {type: 'file', multiple: true, hidden: true, onchange: () => { run([...pick.files]); pick.value = ''; }}), keep = h('input', {type: 'checkbox', checked: true});
  const staff = h('textarea', {rows: 3, placeholder: 'Paste current user names, numbers or emails, in any format', 'aria-label': 'Current accounts'});
  let busy = false;
  async function run(fs) {
    if (busy || !fs.length) return;
    busy = true; out.replaceChildren();
    for (const [i, f] of fs.entries()) {
      bar.hidden = false; bar.value = 0; const which = fs.length > 1 ? `File ${i + 1} of ${fs.length}: ` : '';
      try {
        const r = await upload(f, {name: f.name, save: keep.checked, staff: staff.value}, p => { bar.value = p; say.textContent = which + (p < 1 ? `Reading ${f.name}, ${Math.round(p * 100)}%` : `Sorting ${f.name}`); });
        out.append(result(r));
      } catch (e) { out.append(h('p', {className: 'err'}, `${f.name}: ${e.message}`)); }
    }
    busy = false; bar.hidden = true; say.textContent = '';
  }
  const drop = h('div', {className: 'drop', ondragover: e => { e.preventDefault(); drop.classList.add('over'); }, ondragleave: () => drop.classList.remove('over'), ondrop: e => { e.preventDefault(); drop.classList.remove('over'); run([...e.dataTransfer.files]); }},
    h('p', {}, h('strong', {}, 'Drop files here'), ' or ', h('button', {className: 'main', onclick: () => pick.click()}, 'Choose files'), pick), h('p', {className: 'soft'}, 'Leaked data, logs, CSV, JSON, SQL or text, also as .gz or .zip. Up to 2 GB.'), bar, say);
  return [head('Files'), can('analyst') ? [drop, h('div', {className: 'filters'}, h('label', {}, keep, 'Keep the accounts we watch, and prepare a notice for each organisation')),
      h('details', {}, h('summary', {}, 'Check against current accounts'), h('p', {className: 'soft'}, 'The best test of a leak: how many of the logins are real accounts today. Ask the website owner for the user list. It is used once and not stored.'), staff), out] : h('p', {className: 'note'}, 'Viewers can see past results. Analysts can analyse files.'),
    h('section', {className: 'after'}, h('h2', {}, 'Analysed before'), table(['File', 'What it was', 'Verdict', '#Records', '#Our accounts', '#Known IOCs', 'By'], past.map(p => [[h('strong', {}, p.name), h('p', {}, size(p.bytes))], p.kind, h('span', {className: tone(p.trust || '')}, p.trust), fmt(p.lines), fmt(p.ours), fmt(p.ioc_known), [p.by, h('p', {}, when(p.at))]]), 'No files yet. A summary is kept here, never the file.')),
    h('p', {className: 'soft'}, 'The file is read once and not stored. Passwords are never tried, shown or kept. Other people’s accounts are only counted.')];
}

// Counts only: a case can be printed and passed on, so it names no accounts.
const brief = r => [`File: ${r.name}, SHA-256 ${r.sha256}`, `${r.kind}. ${fmt(r.lines)} records, ${r.duplicates}% repeats, from ${r.sources || 1} collection files.`, `Our accounts in it: ${fmt(r.ours.length)}.`, '', 'What to act on:', ...r.findings.map(f => '- ' + f[1]), '', ...(r.orgs.length ? ['Organisations to notify:', ...r.orgs.map(([d, n]) => `- ${d}: ${n}`), ''] : []), 'What we know about the source:', ...r.signs.map(s => '- ' + s[1]), '', 'The account list is on the Files page (Download for IT) and the Exposure page.'].join('\n');

function result(r) {
  const sorted = Object.entries(r.types).sort((a, b) => b[1] - a[1]).map(([k, n]) => ({label: TYPE[k], n})), b = (t, d, unit) => d.length > 0 && h('section', {}, h('h2', {}, t), bars(d, unit, true));
  const pairs = x => x.map(([label, n]) => ({label, n})), known = r.iocs.filter(x => x.id), shown = [...known, ...r.iocs.filter(x => !x.id)].slice(0, 100);
  return h('article', {className: 'result'}, h('div', {className: 'head'}, h('h2', {}, r.name), h('span', {className: 'soft'}, `${size(r.bytes)}, ${fmt(r.lines)} records, about ${r.duplicates}% repeats`)),
    r.seen_before && h('p', {className: 'note'}, `This exact file was analysed before, on ${when(r.seen_before.at)} by ${r.seen_before.by}.`),
    h('div', {className: 'verdict'}, h('div', {}, h('span', {className: 'soft'}, 'What it is'), h('strong', {}, r.kind)), r.trust && h('div', {}, h('span', {className: 'soft'}, 'Is it real?'), h('strong', {className: tone(r.trust)}, r.trust)),
      r.leak && h('div', {}, h('span', {className: 'soft'}, 'Accounts we watch'), h('strong', {className: r.ours.length ? 'high' : 'ok'}, r.watching.length ? fmt(r.ours.length) : 'Not checked')), !r.leak && r.ioc_count > 0 && h('div', {}, h('span', {className: 'soft'}, 'Known bad or vulnerable'), h('strong', {className: r.ioc_known ? 'high' : 'ok'}, `${fmt(r.ioc_known)} of ${fmt(r.ioc_count)} IOCs`))),
    r.signs.length > 0 && h('ul', {className: 'signs'}, r.signs.map(([s, t]) => h('li', {className: s === '+' ? 'for' : s === '-' ? 'against' : ''}, h('b', {}, s === '+' ? 'Points to real: ' : s === '-' ? 'Points away: ' : 'Note: '), t)), h('li', {className: 'soft'}, 'These are signs, not proof.')),
    r.findings.length > 0 && h('section', {}, h('div', {className: 'head'}, h('h2', {}, 'What to act on'), h('button', {className: 'main', onclick: act(async () => { const c = await api('case', {title: `Leaked logins: ${r.name}`, priority: 'high', tlp: 'amber', summary: brief(r)}); go('case', {id: c.id}); })}, 'Open a case')),
      h('ul', {className: 'signs'}, r.findings.map(([s, t]) => h('li', {className: s === 'high' ? 'for' : ''}, t)))),
    splitView(r),
    r.leak && !r.watching.length && h('p', {className: 'note'}, 'Add your domains and the tool will pick out your own accounts. ', h('a', {href: '#/orgs'}, 'Add an organisation')),
    r.ours.length > 0 && h('section', {}, h('div', {className: 'head'}, h('h2', {}, `Accounts we watch (${fmt(r.ours.length)})`), h('div', {className: 'filters'}, r.saved > 0 && h('a', {href: '#/exposure'}, `${fmt(r.saved)} added to Exposure`), h('button', {onclick: () => save(`our-accounts-${r.name}.csv`, ['account', 'worst exposure', 'readable passwords', 'weak because', 'times seen', 'collection files', 'administrator', 'logins for', 'current account', 'known before'], r.ours.map(o => [o.email, TYPE[o.worst], o.passwords, o.weak, o.seen, o.sources, o.admin ? 'yes' : '', o.sites.join(' '), o.staff == null ? '' : o.staff ? 'yes' : 'no', o.known ? 'yes' : 'no']))}, 'Download for IT'))),
      table(['Account', 'Worst exposure', 'Password', '#Files', 'Login was for', 'Current account', 'Known before'], r.ours.slice(0, 200).map(o => [[h('strong', {}, o.email), o.admin && h('p', {className: 'high'}, 'Administrator or shared')], h('span', {className: o.worst === 'stealer' || o.worst === 'plaintext' ? 'high' : ''}, TYPE[o.worst]), o.passwords ? h('span', {className: o.weak ? 'high' : ''}, o.weak ? 'Weak: ' + o.weak : 'Readable') : o.worst === 'stealer' ? 'Not readable' : '', fmt(o.sources || 1), o.sites.join(', '), o.staff == null ? 'Not checked' : o.staff ? 'Yes' : 'No', o.known ? 'Yes' : 'New']), ''), r.ours.length > 200 && h('p', {className: 'soft'}, 'Showing the 200 most serious. The download has all of them.')),
    h('div', {className: 'cols'}, b('Sorted by type', sorted, 'accounts'), b(`Sorted by mail domain${r.domain_count > 15 ? `, top 15 of ${fmt(r.domain_count)}` : ''}`, pairs(r.domains), 'accounts'), b('Websites the logins are for', pairs(r.sites), 'logins'), b('Organisations to notify', pairs(r.orgs), 'accounts'), b('Pages the logins were saved on', pairs(r.pages), 'logins'), b('Password hash types', pairs(Object.entries(r.hashes)), 'hashes'), b('IOCs by type', pairs(Object.entries(r.ioc_types)).map(x => ({...x, label: KIND[x.label]})), 'found')),
    r.iocs.length > 0 && h('section', {}, h('div', {className: 'head'}, h('h2', {}, 'IOCs, most dangerous first'), h('button', {onclick: () => save(`iocs-${r.name}.csv`, ['type', 'value', 'times seen', 'score', 'known from', 'ours'], r.iocs.map(x => [KIND[x.kind], x.value, x.count, x.score, x.sources.join(' '), x.ours ? 'yes' : '']))}, 'Download sorted list')),
      table(['Value', 'Type', '#Times seen', '#Score', 'Known from'], shown.map(x => [x.id ? h('button', {className: 'link', onclick: () => state.panel(x.id)}, x.kind === 'cve' ? x.value : defang(cut(x.value, 110))) : x.kind === 'cve' ? x.value : defang(cut(x.value, 110)), KIND[x.kind], fmt(x.count), h('span', {className: x.score >= 60 ? 'high' : ''}, x.score ?? ''), x.ours ? 'Our own domain' : x.id ? x.sources.join(', ') || 'CVE list' : h('span', {className: 'soft'}, 'Not known')]), ''), r.ioc_count > 100 && h('p', {className: 'soft'}, `Showing 100 of ${fmt(r.ioc_count)}. The download has up to 2,000.`)),
    r.columns.length > 0 && h('section', {}, h('h2', {}, 'Columns'), table(['Column', 'Holds', '#Filled', '#Different values in the sample'], r.columns.map(c => [c.name, c.type, c.filled + '%', fmt(c.distinct)]), '')));
}
