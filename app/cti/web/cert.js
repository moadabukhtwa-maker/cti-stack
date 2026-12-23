import {h, api, qs, go, fmt, when, date, head, bars, list, table, select, can, toast, act, state, field, empty, meta} from './core.js';

import {warn} from './incidents.js';

const LEVEL = {3: 'Critical', 2: 'Normal', 1: 'Low'}, STATE = {draft: 'Draft', sent: 'Sent, waiting', confirmed: 'Confirmed', fixed: 'Fixed', cancelled: 'Cancelled'};
const inp = (n, label, v = '', o = {}) => field(label, h('input', {name: n, value: v, ...o}));
const values = f => Object.fromEntries(new FormData(f));
export const noticeState = n => h('span', {className: n.late ? 'high' : n.status === 'draft' ? 'mid' : ''}, n.late ? 'Overdue' : STATE[n.status]);

function orgForm(o, sectors) {
  return h('form', {className: 'stackform', onsubmit: e => { e.preventDefault(); act(async () => { await api('org', {...values(e.target), id: o.id}); toast('Saved'); state.render(); })(); }},
    inp('name', 'Name in English', o.name, {required: true}), inp('name_ar', 'Name in Arabic', o.name_ar, {dir: 'rtl'}), field('Domains, separated by spaces', h('textarea', {name: 'domains', rows: 2, value: (o.domains || []).join(' '), placeholder: 'example.edu.ly'})),
    field('Sector', h('select', {name: 'sector'}, sectors.map(s => h('option', {selected: s === o.sector}, s)))), field('Importance', h('select', {name: 'importance'}, [3, 2, 1].map(i => h('option', {value: i, selected: i === (o.importance || 2)}, LEVEL[i])))),
    inp('contact', 'Contact person', o.contact), inp('email', 'Contact email', o.email, {type: 'email'}), inp('phone', 'Contact phone', o.phone), h('button', {className: 'main'}, 'Save'),
    o.id && can('admin') && h('button', {type: 'button', onclick: e => confirm(`Remove ${o.name}? Its past notices stay.`) && act(async () => { await api('org', {remove: o.id}); toast('Removed'); state.render(); })(e)}, 'Remove'));
}

export async function orgs(a) {
  const d = await api('orgs'), rw = can('analyst'), paste = h('textarea', {rows: 6, 'aria-label': 'Rows from Excel', placeholder: 'Name\tArabic name\tSector\tDomains\tContact\tEmail\tPhone\tImportance'}), out = h('div', {}), found = h('div', {});
  const edit = o => state.side(o.id ? o.name : 'New organisation', [orgForm(o, d.sectors)]), q = h('input', {type: 'search', placeholder: 'Domain, address or CVE', 'aria-label': 'Who does it concern'});
  if (a.domain && rw) setTimeout(() => edit({domains: [a.domain]}), 50);
  const t = d.team, rows = a.sector ? d.rows.filter(r => r.sector === a.sector) : d.rows;
  return [head('Organisations', rw && h('button', {className: 'main', onclick: () => edit({})}, 'Add organisation')),
    !t.name && h('p', {className: 'note'}, 'Fill in your team details below. They sign every notice.'),
    h('form', {className: 'filters', onsubmit: e => { e.preventDefault(); act(async () => { const r = await api('orgs/find?' + qs({q: q.value})); found.replaceChildren(table(['Organisation', 'Host', 'Address', 'Contact'], r.map(x => [x.org ? h('strong', {}, x.org.name) : h('span', {className: 'soft'}, 'Not in the register'), x.host, x.ip, x.org ? [x.org.contact, x.org.email, x.org.phone].filter(Boolean).join(', ') || 'None yet' : '']), 'Nothing recorded for that on any registered website.'), rw && /^cve-/i.test(q.value.trim()) && h('p', {className: 'after'}, h('button', {className: 'main', onclick: () => warn(q.value)}, 'Write a warning'))); })(); }}, q, h('button', {}, 'Who does it concern?')), found,
    h('div', {className: 'filters'}, select('Sector', [['', 'All sectors'], ...d.sectors.map(s => [s, s])], a.sector || '', v => go('orgs', {sector: v})), h('span', {className: 'soft'}, `${fmt(rows.length)} organisations`)),
    table(['Organisation', 'Domains', 'Sector', 'Importance', '#Exposed accounts', '#Waiting', 'Seen from outside', 'Contact'], rows.map(o => [[rw ? h('button', {className: 'link', onclick: () => edit(o)}, o.name) : h('strong', {}, o.name), h('p', {dir: 'rtl'}, o.name_ar)], o.domains.join(', ') || h('span', {className: 'high'}, 'None'), o.sector, LEVEL[o.importance], fmt(o.accounts), o.late ? h('span', {className: 'high'}, `${o.waiting}, ${o.late} overdue`) : fmt(o.waiting), o.worst >= 50 ? h('span', {className: o.worst >= 65 ? 'high' : ''}, o.what) : '', o.email || o.phone ? [o.contact, h('p', {}, [o.email, o.phone].filter(Boolean).join(', '))] : h('span', {className: 'high'}, 'Missing')]), 'No organisations yet. Add one, or paste your list from Excel.'),
    rw && h('section', {className: 'after'}, h('h2', {}, 'Add many from Excel'), h('p', {className: 'soft'}, 'Copy the rows in Excel and paste them here. Columns, in this order: name, Arabic name, sector, domains, contact, email, phone, importance (critical, normal or low). Only the name is required. Pasting again updates.'),
      h('div', {className: 'stackform'}, paste, h('button', {className: 'main', onclick: act(async () => { const r = await api('orgs/import', {text: paste.value}); toast(`${r.added} saved`); if (r.problems.length) out.replaceChildren(h('div', {className: 'note'}, h('p', {}, `${r.problems.length} rows were not saved:`), r.problems.map(p => h('p', {}, p)))); else state.render(); })}, 'Add organisations')), out),
    can('admin') && h('section', {className: 'after'}, h('h2', {}, 'Our team, as it signs the notices'), h('form', {className: 'filters', onsubmit: e => { e.preventDefault(); act(async () => { await api('team', values(e.target)); toast('Saved'); state.render(); })(); }}, inp('name', 'Name in English', t.name, {required: true}), inp('name_ar', 'Name in Arabic', t.name_ar, {dir: 'rtl'}), inp('email', 'Email', t.email, {type: 'email'}), inp('phone', 'Phone', t.phone), h('button', {className: 'main'}, 'Save')))];
}

export async function notices(a) {
  const s = a.state || 'open', rows = await api('notices?' + qs({state: s}));
  return [head('Notices', h('a', {href: '#/report'}, 'Monthly report')), h('div', {className: 'filters'}, select('Show', [['open', 'Open'], ['late', 'Overdue'], ['done', 'Finished'], ['all', 'All']], s, v => go('notices', {state: v}))),
    table(['Notice', 'Organisation', 'State', '#Accounts', '#Readable passwords', 'Due', 'From file'], rows.map(n => [can('analyst') ? h('a', {href: '#/notice?id=' + n.id}, n.ref) : n.ref, [h('strong', {}, n.name), h('p', {}, `${n.sector}, ${LEVEL[n.importance].toLowerCase()} importance`)], noticeState(n), fmt(n.accounts), fmt(n.readable), date(n.due), n.file_name]),
      s === 'open' ? 'No open notices. Drop a leak on the Files page, and a draft is made for every registered organisation in it.' : 'Nothing here.')];
}

export async function notice(a) {
  const n = await api('notice?' + qs({id: a.id})), post = (o, msg) => act(async () => { await api('notice', {id: n.id, ...o}); toast(msg || 'Saved'); state.render(); }), draft = n.status === 'draft', late = ['sent', 'confirmed'].includes(n.status) && n.due && n.due < new Date().toISOString().slice(0, 10);
  let lang = 'ar'; const box = h('textarea', {rows: 26, dir: 'rtl', value: n.text.ar, readOnly: !draft, 'aria-label': 'Notice text'}), note = h('textarea', {rows: 2, placeholder: 'Call, reply or decision', 'aria-label': 'Note'});
  const keep = async () => { if (draft && box.value !== n.text[lang]) { await api('notice', {id: n.id, ['text_' + lang]: box.value}); n.text[lang] = box.value; } };
  const pick = select('Language', [['ar', 'العربية'], ['en', 'English']], 'ar', v => act(async () => { await keep(); lang = v; box.dir = v === 'ar' ? 'rtl' : 'ltr'; box.value = n.text[v]; })());
  const step = {draft: [['sent', 'I sent it'], ['cancelled', 'Cancel']], sent: [['confirmed', 'They confirmed'], ['fixed', 'They fixed it'], ['cancelled', 'Cancel']], confirmed: [['fixed', 'They fixed it'], ['cancelled', 'Cancel']], fixed: [['confirmed', 'Reopen']], cancelled: [['draft', 'Back to draft']]}[n.status];
  return [head(`${n.ref}, ${n.name}`, noticeState({...n, late})), h('div', {className: 'filters noprint'}, step.map(([s, t], i) => h('button', {className: i ? '' : 'main', onclick: act(async () => { await keep(); await post({status: s}, 'Saved')(); })}, t))),
    !n.team_ready && h('p', {className: 'note'}, 'Your team details are empty. ', h('a', {href: '#/orgs'}, 'Fill them in'), ' before sending.'),
    h('dl', {}, h('dt', {}, 'Contact'), h('dd', {}, [n.contact, n.email, n.phone].filter(Boolean).join(', ') || h('span', {className: 'high'}, 'Missing: add one on the Organisations page')), h('dt', {}, 'Due'), h('dd', {}, h('input', {type: 'date', value: n.due || '', 'aria-label': 'Due date', onchange: e => post({due: e.target.value})(e)}), draft && !n.due && ' Set when you send it, by importance'),
      h('dt', {}, 'Sharing level'), h('dd', {}, select('TLP', [['amber+strict', 'TLP:AMBER+STRICT'], ['amber', 'TLP:AMBER'], ['red', 'TLP:RED'], ['green', 'TLP:GREEN'], ['clear', 'TLP:CLEAR']], n.tlp, v => post({tlp: v})())), h('dt', {}, 'From file'), h('dd', {}, n.file_name)),
    h('section', {className: 'after'}, h('div', {className: 'head'}, h('h2', {}, 'The notice'), h('div', {className: 'filters noprint'}, pick, h('button', {onclick: act(async () => { await keep(); await navigator.clipboard.writeText(box.value); toast('Copied'); })}, 'Copy text'))), h('p', {className: 'soft noprint'}, 'Nothing is sent from here. Copy the text, send it in your usual way, then press “I sent it”.' + (draft ? ' You can edit it first.' : '')), box),
    h('section', {className: 'after'}, h('div', {className: 'head'}, h('h2', {}, `Accounts (${fmt(n.accounts.length)})`), h('a', {href: '/api/notice.csv?id=' + n.id, download: '', className: 'noprint'}, 'Download list')), h('p', {className: 'soft'}, 'The list holds no passwords. Send it protected, and give the password for the file by phone.'),
      table(['Account', 'Belongs to', 'Password', '#Files', 'Seen before'], n.accounts.slice(0, 200).map(x => [[h('strong', {}, x.account), x.privileged && h('p', {className: 'high'}, 'Administrator or shared')], x.why === 'site' ? 'Their website' : 'Their mail domain', x.readable ? h('span', {className: x.weak ? 'high' : ''}, x.weak ? 'Weak: ' + x.weak : 'Readable') : 'Not readable', fmt(x.files), x.back ? h('span', {className: 'high'}, 'Back after a fix') : 'New']), ''), n.accounts.length > 200 && h('p', {className: 'soft'}, 'Showing 200. The download has all of them.')),
    h('section', {className: 'after'}, h('h2', {}, 'Follow-up'), h('div', {className: 'stackform noprint'}, note, h('button', {onclick: act(async () => { if (note.value.trim()) await post({note: note.value})(); })}, 'Add note')), list(n.log, x => h('li', {}, h('strong', {}, `${x.by} ${x.action}`), h('p', {}, x.note), meta(when(x.at)))))];
}

export async function report(a) {
  const now = new Date().toISOString().slice(0, 7), r = await api('report?' + qs({month: a.month || now})), day = v => v == null ? 'No data' : v < 1 ? 'Under a day' : `${v} days`;
  const box = (t, v, c) => h('div', {}, h('span', {className: 'soft'}, t), h('strong', {className: c || ''}, v));
  return [head(`Report, ${new Date(r.month + '-15').toLocaleDateString('en-GB', {month: 'long', year: 'numeric'})}`, h('div', {className: 'filters noprint'}, h('input', {type: 'month', value: r.month, max: now, 'aria-label': 'Month', onchange: e => e.target.value && go('report', {month: e.target.value})}), h('button', {className: 'main', onclick: () => print()}, 'Print or save as PDF'))),
    r.team.name && h('p', {className: 'soft'}, r.team.name), h('div', {className: 'verdict'}, box('Leak files analysed', fmt(r.files)), box('Notices sent', fmt(r.notices)), box('Organisations', fmt(r.organisations)), box('Accounts reported', fmt(r.accounts)), box('Confirmed', fmt(r.confirmed)), box('Fixed', fmt(r.fixed)), box('Usual time to confirm', day(r.days_confirm)), box('Usual time to fix', day(r.days_fix))),
    r.pins > 0 && h('p', {className: 'note'}, `${fmt(r.pins)} reported accounts use a number of six digits or fewer as their password.`),
    h('section', {className: 'after'}, h('h2', {}, 'By sector'), table(['Sector', '#Accounts', '#Notices', '#Fixed'], r.sectors.map(s => [s.sector, fmt(s.accounts), fmt(s.notices), fmt(s.fixed)]), 'No notices were sent in this month.')),
    r.top.length > 0 && h('section', {className: 'after'}, h('h2', {}, 'Most affected organisations'), bars(r.top.map(([label, n]) => ({label, n})), 'accounts', true)),
    h('section', {className: 'after'}, h('h2', {}, 'Overdue today'), table(['Notice', 'Organisation', 'State', 'Due', '#Days late'], r.late.map(l => [l.ref, l.name, STATE[l.status], date(l.due), l.days]), 'Nothing is overdue.'))];
}

// Shown under a file result: who gets a notice, and who is missing from the register.
export const splitView = r => [r.split?.length > 0 && h('section', {}, h('div', {className: 'head'}, h('h2', {}, 'Split by organisation'), h('a', {href: '#/notices'}, 'All notices')), table(['Organisation', '#Accounts', '#Not reported yet', '#Back after a fix', 'Notice'], r.split.map(s => [[h('strong', {}, s.name), !s.contact && h('p', {className: 'high'}, 'No contact email')], fmt(s.accounts), fmt(s.new), fmt(s.back), s.notice ? h('a', {href: '#/notice?id=' + s.notice}, s.status === 'draft' ? 'Review draft' : 'Open') : 'Nothing new']), '')),
  r.unregistered?.length > 0 && h('section', {}, h('h2', {}, 'Not in the register'), h('p', {className: 'soft'}, 'These have accounts in the file but no organisation. Add them, then analyse the file again to get their notices.'), table(['Domain', '#Accounts', ''], r.unregistered.map(([d, n]) => [d, fmt(n), can('analyst') && h('a', {href: '#/orgs?' + qs({domain: d})}, 'Add')]), ''))];
