import {h, api, qs, go, fmt, when, head, table, select, can, toast, act, state, field, defang} from './core.js';

const VERDICT = {broken: ['Broken into', 'high'], exposed: ['Serious weaknesses', 'high'], check: ['Needs a closer look', 'mid'], attacked: ['Attacked, no sign it worked', 'ok'], nothing: ['No signs found', 'ok']};
const STAGE = {probe: 'Attack attempts', entry: 'Way in', foothold: 'Control', stay: 'Back doors', data: 'Data taken', hide: 'Hiding traces'}, STATE = {open: 'Open', reported: 'Reported', fixed: 'Fixed'};
const SEEN = {weblog: ['Web server logs', 'Without them we cannot tell how a website was attacked.'], auth: ['Sign-in logs', 'Without them we cannot tell who signed in.'], files: ['Website files', 'No recent or risky scripts were in the file.'], system: ['System settings', 'Accounts, tasks, services and running programs were not checked. Use our script for that.'],
  root: ['Administrator rights', 'The script ran without them, so much is missing. Ask them to run it again.'], proxy: ['Visitors’ addresses', 'The log shows one internal address for almost everyone. Ask for the log of the proxy in front.'], time: ['Some files', 'They were too many, too large or damaged. Look at them by hand.'], config: ['Configuration files', 'They stayed on the server because they hold passwords. Ask them to look for changes by hand.']};
const mb = n => n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1e3)) + ' KB', badge = v => h('span', {className: VERDICT[v][1]}, VERDICT[v][0]);

const upload = (file, info, onprogress) => new Promise((ok, no) => {
  const x = new XMLHttpRequest(); x.open('POST', '/api/checks');
  x.upload.onprogress = e => onprogress(e.loaded / e.total); x.onerror = () => no(new Error('The connection was lost.'));
  x.onload = () => { let d = {}; try { d = JSON.parse(x.responseText); } catch {} x.status < 300 ? ok(d) : no(new Error(typeof d.detail === 'string' ? d.detail : 'The server returned error ' + x.status + '.')); };
  x.send(new Blob([JSON.stringify(info) + '\n', file]));
});

export async function checks() {
  const [past, reg] = await Promise.all([api('checks'), api('orgs')]), bar = h('progress', {max: 1, value: 0, hidden: true, 'aria-label': 'Progress'}), say = h('p', {className: 'soft', role: 'status'});
  let org = '', busy = false; const pick = h('input', {type: 'file', hidden: true, onchange: () => { run(pick.files[0]); pick.value = ''; }});
  async function run(f) {
    if (busy || !f) return;
    busy = true; bar.hidden = false; bar.value = 0; say.className = 'soft';
    try { const r = await upload(f, {name: f.name, org}, p => { bar.value = p; say.textContent = p < 1 ? `Reading ${f.name}, ${Math.round(p * 100)}%` : `Working out what happened in ${f.name}`; }); go('check', {id: r.id}); }
    catch (e) { say.className = 'err'; say.textContent = e.message; }
    busy = false; bar.hidden = true;
  }
  const drop = h('div', {className: 'drop', ondragover: e => { e.preventDefault(); drop.classList.add('over'); }, ondragleave: () => drop.classList.remove('over'), ondrop: e => { e.preventDefault(); drop.classList.remove('over'); run(e.dataTransfer.files[0]); }},
    h('p', {}, h('strong', {}, 'Drop the file here'), ' or ', h('button', {className: 'main', onclick: () => pick.click()}, 'Choose file'), pick), h('p', {className: 'soft'}, 'The file from our script, or a web log, a sign-in log, or a zip of a website.'), bar, say);
  return [head('Hacked server'), can('analyst') ? [h('div', {className: 'cols'},
      h('section', {}, h('h2', {}, '1. Send them the script'), h('p', {}, 'They run it on the server as administrator and send you the one file it makes. It only reads. It changes nothing.'),
        h('div', {className: 'filters after'}, h('a', {href: '/api/check/script?os=linux', download: ''}, 'Script for Linux'), h('a', {href: '/api/check/script?os=windows', download: ''}, 'Script for Windows'))),
      h('section', {}, h('h2', {}, '2. Give the file to the desk'), h('div', {className: 'filters'}, select('Organisation', [['', 'Organisation not set'], ...reg.rows.map(o => [String(o.id), o.name])], '', v => { org = v; })), drop))] : h('p', {className: 'note'}, 'Viewers can see the list. Analysts can check servers.'),
    h('section', {className: 'after'}, h('h2', {}, 'Checked before'), table(['Check', 'Server', 'Organisation', 'Result', '#Serious findings', 'State', 'By'], past.map(r => [can('analyst') ? h('a', {href: '#/check?id=' + r.id}, r.ref) : r.ref, [h('strong', {}, r.host || r.name), r.host && h('p', {}, r.name)], r.org || h('span', {className: 'soft'}, 'Not set'), badge(r.verdict), fmt(r.high), STATE[r.status], [r.by, h('p', {}, when(r.at))]]), 'No server checked yet.')),
    h('p', {className: 'soft'}, 'The file is read once and not stored. Only the findings are kept. Nothing in it is ever run.')];
}

export async function check(a) {
  const [r, reg] = await Promise.all([api('check?' + qs({id: a.id})), api('orgs')]), post = (o, msg) => act(async () => { const x = await api('check', {id: r.id, ...o}); toast(msg || 'Saved'); x.case ? go('case', {id: x.case}) : state.render(); });
  const at = t => t ? when(t * 1000) : 'Time unknown', sent = r.status !== 'open', box = (t, v, c) => h('div', {}, h('span', {className: 'soft'}, t), h('strong', {className: c || ''}, v));
  let lang = 'ar'; const txt = h('textarea', {rows: 28, dir: 'rtl', value: r.text.ar, readOnly: sent, 'aria-label': 'Report text'});
  const keep = async () => { if (!sent && txt.value !== r.text[lang]) { await api('check', {id: r.id, ['text_' + lang]: txt.value}); r.text[lang] = txt.value; } };
  const real = r.findings.filter(f => f.level !== 'low'), noise = r.findings.filter(f => f.level === 'low'), more = Object.values(r.hidden).reduce((x, y) => x + y, 0);
  const rows = fs => fs.map(f => [h('span', {className: f.level === 'high' ? 'high' : f.level === 'mid' ? 'mid' : 'soft'}, {high: 'Serious', mid: 'Check', low: 'Noted'}[f.level]), [h('div', {className: 'wrap'}, f.say), f.evidence && h('code', {}, f.evidence)], STAGE[f.stage], [f.at ? when(f.at * 1000) : h('span', {className: 'soft'}, 'Unknown'), f.ok > 0 && h('p', {}, `${fmt(f.ok)} of ${fmt(f.n)} answered normally`)]]);
  return [head(`${r.ref}, ${r.host.host || r.name}`, h('div', {className: 'filters noprint'}, r.case_id ? h('a', {href: '#/case?id=' + r.case_id}, `Case ${r.case_id}`) : h('button', {onclick: post({case: true}, 'Case opened')}, 'Open a case'), select('State', Object.entries(STATE), r.status, v => act(async () => { await keep(); await post({status: v})(); })()))),
    h('div', {className: 'verdict'}, box('Result', VERDICT[r.verdict][0], VERDICT[r.verdict][1]), box('Attacking addresses', fmt(r.counts.attackers)), r.counts.requests > 0 && box('Web requests read', fmt(r.counts.requests)), r.counts.signins > 0 && box('Sign-in records', fmt(r.counts.signins)), r.counts.scripts > 0 && box('Scripts checked', fmt(r.counts.scripts))),
    h('dl', {}, h('dt', {}, 'Organisation'), h('dd', {}, select('Organisation', [['', 'Not set'], ...reg.rows.map(o => [String(o.id), o.name])], String(r.org_id || ''), v => post({org: v})()), r.contact && ' ' + r.contact), r.host.os && [h('dt', {}, 'System'), h('dd', {}, r.host.os)], h('dt', {}, 'File'), h('dd', {}, `${r.name}, ${mb(r.bytes)}, checked by ${r.by} ${when(r.at)}`)),
    r.same.length > 0 && h('p', {className: 'note'}, h('strong', {}, 'The same attacker hit other servers you checked: '), r.same.map((s, i) => [i ? ', ' : '', h('a', {href: '#/check?id=' + s.id}, `${s.ref} ${s.org || s.host || s.name}`), ` (${s.ips.slice(0, 3).join(', ')})`])),
    r.path.length > 0 && h('section', {className: 'after'}, h('h2', {}, 'What most likely happened'), h('ol', {className: 'steps'}, r.path.map(f => h('li', {className: f.level}, h('time', {}, at(f.at)), h('div', {}, h('b', {}, STAGE[f.stage]), h('p', {}, f.say), f.ips.length > 0 && !f.ips.every(i => f.say.includes(i)) && h('p', {className: 'soft'}, 'From ' + f.ips.slice(0, 4).join(', ')))))), h('p', {className: 'soft'}, 'Ordered by time from the evidence. File times can be faked, so confirm each step.')),
    r.fix.length > 0 && h('section', {className: 'after'}, h('h2', {}, 'What to do'), h('ol', {className: 'todo'}, r.fix.map(x => h('li', {}, x)))),
    h('section', {className: 'after'}, h('h2', {}, 'Findings'), table(['Level', 'What we found', 'Part of the attack', 'When'], rows(real), 'Nothing serious in this evidence.'), more > 0 && h('p', {className: 'soft'}, `${fmt(more)} more of the same kind are not listed.`),
      noise.length > 0 && h('details', {}, h('summary', {}, `Attack attempts and notes (${fmt(noise.length)})`), table(['Level', 'What we found', 'Part of the attack', 'When'], rows(noise), ''))),
    r.attackers.length > 0 && h('section', {className: 'after'}, h('div', {className: 'head'}, h('h2', {}, 'Attacking addresses'), h('button', {className: 'noprint', onclick: act(async () => { await navigator.clipboard.writeText(r.attackers.map(x => x.ip).join('\n')); toast('Copied'); })}, 'Copy for the firewall')),
      table(['Address', '#Web requests', '#Wrong passwords', 'First seen', 'Last seen', 'Known to us'], r.attackers.slice(0, 40).map(x => [[h('strong', {}, defang(x.ip)), x.did.some(k => ['shell_used', 'guess_ok', 'same_ip', 'login_ok'].includes(k)) && h('p', {className: 'high'}, 'Got in')], fmt(x.requests), fmt(x.wrong), x.first ? at(x.first) : '', x.last ? at(x.last) : '', x.score != null ? h('span', {className: 'high'}, `Yes, score ${x.score}`) : h('span', {className: 'soft'}, 'No')]), '')),
    h('section', {className: 'after'}, h('h2', {}, 'What this check covered'), h('ul', {className: 'signs'}, r.seen.map(s => h('li', {className: s[0] === 'no' ? 'against' : ''}, h('b', {}, SEEN[s[1]][0] + ': '), s[0] === 'no' ? 'not checked. ' + SEEN[s[1]][1] : s[1] === 'files' ? `${fmt(s[2])} scripts checked.` : s[1] === 'system' ? 'checked.' : `${at(s[2])} to ${at(s[3])}.`))), h('p', {className: 'soft'}, 'A result without findings does not prove that the server is clean.')),
    h('section', {className: 'after'}, h('div', {className: 'head'}, h('h2', {}, 'Report for the organisation'), h('div', {className: 'filters noprint'}, select('Language', [['ar', 'العربية'], ['en', 'English']], 'ar', v => act(async () => { await keep(); lang = v; txt.dir = v === 'ar' ? 'rtl' : 'ltr'; txt.value = r.text[v]; })()), select('TLP', ['amber+strict', 'amber', 'red', 'green', 'clear'].map(t => [t, 'TLP:' + t.toUpperCase()]), r.tlp, v => post({tlp: v})()), h('button', {onclick: act(async () => { await keep(); await navigator.clipboard.writeText(txt.value); toast('Copied'); })}, 'Copy text'))),
      h('p', {className: 'soft noprint'}, sent ? 'This is the wording that was reported.' : 'Read it and correct it, then send it yourself and set the state to Reported. Nothing is sent from here.'), txt),
    can('admin') && h('p', {className: 'after noprint'}, h('button', {onclick: e => confirm(`Delete ${r.ref} and its findings? This cannot be undone.`) && act(async () => { await api('check', {id: r.id, remove: true}); toast('Deleted'); go('checks'); })(e)}, 'Delete this check'))];
}

// Opened from "Who does it concern?" on the Organisations page.
export const warn = act(async cve => {
  const w = await api('warning?' + qs({cve})), txt = h('textarea', {rows: 24, dir: 'rtl', value: w.text.ar, 'aria-label': 'Warning text'}); let lang = 'ar';
  state.side(`Warning: ${w.cve}`, [w.known ? h('p', {}, w.title) : h('p', {className: 'note'}, 'This CVE is not in your data yet, so the letter has no details. Add them yourself.'), w.kev && h('p', {className: 'high'}, 'Already used in attacks'),
    h('h3', {}, `Organisations that look affected (${w.orgs.length})`), h('ul', {className: 'rel'}, w.orgs.map(o => h('li', {}, h('div', {}, h('strong', {}, o.name), h('p', {className: 'soft'}, o.hosts.join(', '))), h('span', {className: 'soft'}, o.email || 'No contact')))),
    h('p', {className: 'soft'}, 'Based on what Shodan and LeakIX saw from outside. Others may be affected too.'),
    h('div', {className: 'actions'}, select('Language', [['ar', 'العربية'], ['en', 'English']], 'ar', v => { w.text[lang] = txt.value; lang = v; txt.dir = v === 'ar' ? 'rtl' : 'ltr'; txt.value = w.text[v]; }), h('button', {className: 'main', onclick: act(async () => { await navigator.clipboard.writeText(txt.value); toast('Copied'); })}, 'Copy text')), txt]);
});
