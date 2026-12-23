// All text from feeds goes through textContent. Nothing here uses innerHTML.
import {h, api, qs, go, fmt, date, when, label, kind, flags, show, open, root, state, can, link, toast, act, select, prio, cls} from './core.js';
import {files} from './files.js';
import {orgs, notices, notice, report} from './cert.js';
import {checks, check} from './incidents.js';
import {mail} from './mail.js';
import {graph} from './graph.js';
import {search, timeline, vulns, investigate, attack, detections, ransomware, ask, rule, facts} from './research.js';
import {overview, alerts, cases, caseview, exposure, brief, sources, settings} from './work.js';

// name: [label, page, needs lite mode, starts a new group]
const PAGES = {overview: ['Overview', overview, 1], brief: ['Brief', brief, 1], alerts: ['Alerts', alerts], cases: ['Cases', cases],
  files: ['Files', files, 0, 1], notices: ['Notices', notices], orgs: ['Organisations', orgs], checks: ['Hacked server', checks], mail: ['Phishing email', mail], report: ['Monthly report', report],
  vulns: ['Vulnerabilities', vulns, 1, 1], ransomware: ['Ransomware', ransomware, 1], exposure: ['Exposure', exposure],
  search: ['Intelligence', search, 1, 1], investigate: ['Investigate', investigate, 1], ask: ['Ask', ask, 1], graph: ['Graph', graph, 1], attack: ['ATT&CK', attack, 1], detections: ['Detection rules', detections, 1], timeline: ['Timeline', timeline, 1],
  sources: ['Sources', sources, 0, 1], settings: ['Settings', settings]};
const HIDDEN = {case: ['Case', caseview, 0, 0, 'cases'], notice: ['Notice', notice, 0, 0, 'notices'], check: ['Server check', check, 0, 0, 'checks']};

state.login = () => {
  state.view++; closePanel(); state.me = null;
  const err = h('p', {className: 'err', role: 'alert'}), u = h('input', {name: 'user', autocomplete: 'username', required: true}), p = h('input', {name: 'password', type: 'password', autocomplete: 'current-password', required: true});
  const c = h('input', {name: 'code', inputMode: 'numeric', autocomplete: 'one-time-code', maxLength: 7}), code = h('label', {hidden: true}, 'Code from your authenticator app', c);
  const see = h('input', {type: 'checkbox', onchange: () => p.type = see.checked ? 'text' : 'password'});
  root.replaceChildren(h('div', {className: 'login'}, h('h1', {}, 'CTI desk'), h('form', {onsubmit: async e => {
    e.preventDefault(); err.textContent = '';
    try { await api('login', {user: u.value, password: p.value, code: c.value}); start(); } catch (x) { err.textContent = x.message; if (/authenticator/.test(x.message)) { code.hidden = false; c.focus(); } else p.select(); }
  }}, h('label', {}, 'Username', u), h('label', {}, 'Password', p), h('label', {}, h('span', {}, see, ' Show password')), code, err, h('button', {className: 'main'}, 'Sign in'),
    h('p', {className: 'soft'}, 'First sign-in: username analyst, password in .env.lite or from copy-password.bat.'))));
  u.focus();
};

state.render = async () => {
  const [path, query] = location.hash.replace(/^#\//, '').split('?'), all = Object.entries(PAGES).filter(([, p]) => state.me.lite || !p[2]);
  const page = HIDDEN[path] || all.some(([k]) => k === path) ? path : all[0][0], P = PAGES[page] || HIDDEN[page], mine = ++state.view, a = Object.fromEntries(new URLSearchParams(query));
  closePanel();
  const box = h('div', {}, h('p', {className: 'soft'}, 'Loading…')), s = h('input', {type: 'search', value: page === 'search' ? a.q || '' : '', placeholder: 'Search a CVE, IP, domain, hash, group, malware or product', 'aria-label': 'Search intelligence'});
  root.replaceChildren(h('div', {className: 'shell'}, h('nav', {'aria-label': 'Main'}, h('strong', {}, 'CTI desk'),
    all.map(([k, p]) => h('a', {href: '#/' + k, className: p[3] ? 'gap' : '', 'aria-current': (k === page || P[4] === k) && 'page'}, p[0], k === 'alerts' && state.me.alerts > 0 && h('span', {className: 'count', id: 'alertcount'}, fmt(state.me.alerts)))),
    h('div', {className: 'who'}, h('span', {}, state.me.user), h('small', {}, `Version ${state.me.version}, in development`), h('button', {onclick: act(async () => { await api('logout', {}); state.login(); })}, 'Sign out'))),
    h('main', {}, state.me.lite && h('form', {className: 'top noprint', role: 'search', onsubmit: e => { e.preventDefault(); go('search', {q: s.value}); }}, s, h('button', {className: 'main'}, 'Search')), box)));
  document.title = P[0] + ' | CTI desk';
  try { const c = await P[1](a, () => mine === state.view); if (mine === state.view) box.replaceChildren(...[c].flat(5).filter(Boolean)); }
  catch (e) { if (mine === state.view) box.replaceChildren(h('p', {className: 'err'}, 'Could not load this page. ' + e.message)); }
};

let back;
function closePanel(focus) { const p = document.querySelector('aside'); if (p) { p.remove(); if (focus) back?.focus?.(); } }
addEventListener('keydown', e => e.key === 'Escape' && closePanel(true));
state.side = (title, kids) => {
  if (!document.querySelector('aside')) back = document.activeElement;
  closePanel();
  const close = h('button', {onclick: () => closePanel(true)}, 'Close');
  document.body.append(h('aside', {role: 'dialog', 'aria-label': title}, h('header', {}, h('h2', {}, title), close), kids.flat().filter(Boolean)));
  close.focus();
};
const plain = t => (t || '').replace(/\[([^\]]+)\]\(https?:[^)]+\)/g, '$1').replace(/\(Citation: [^)]+\)/g, '').replace(/<\/?code>/g, '');

state.panel = act(async id => {
  const o = await api('object?' + qs({id})), d = o.data, v = o.vuln, groups = {}, rw = can('analyst'), again = () => state.panel(id);
  const row = (k, x) => x != null && x !== '' && [h('dt', {}, k), h('dd', {}, x)];
  for (const l of o.links) (groups[label(l.type)] ||= []).push(l);
  const why = v && [v.kev && '45 exploited', v.ransomware && '10 ransomware', v.exploits > 0 && '15 public exploit', v.epss != null && `${(v.epss * 20).toFixed(1)} EPSS`, v.cvss != null && `${v.cvss.toFixed(1)} CVSS`].filter(Boolean).join(' + ');
  const more = h('div', {}), addTo = async () => {
    const cs = (await api('cases')).rows, pick = select('Case', [['', 'New case'], ...cs.map(c => [String(c.id), `${c.id}. ${c.title}`])], '');
    more.replaceChildren(h('div', {className: 'filters'}, pick, h('button', {className: 'main', onclick: act(async () => { const r = await api('case', pick.value ? {id: Number(pick.value), object: id} : {title: show(o), object: id}); toast('Added to case ' + r.id); again(); })}, 'Add')));
  };
  const sect = (t, kids) => [h('h3', {}, t), h('ul', {className: 'rel'}, kids)];
  state.side(show(o), [h('div', {className: 'filters'}, kind(o.type), flags(o), o.verdict && h('span', {className: 'flag ' + (o.verdict.verdict === 'confirmed' ? 'kev' : 'ransom')}, o.verdict.verdict === 'confirmed' ? 'Confirmed by ' + o.verdict.by : 'False positive, says ' + o.verdict.by)),
    h('div', {className: 'actions'}, o.links.length > 0 && h('button', {className: 'main', onclick: () => go('graph', {id})}, 'Open in graph'), rw && h('button', {onclick: act(addTo)}, 'Add to case'),
      o.type === 'intrusion-set' && h('button', {onclick: () => go('attack', {groups: id})}, 'ATT&CK map'),
      h('button', {onclick: async () => { await navigator.clipboard.writeText(o.name); toast('Copied'); }}, o.type === 'indicator' ? 'Copy live value' : 'Copy name'),
      o.type === 'indicator' && rw && [h('button', {onclick: act(async () => { more.replaceChildren(facts(await api('enrich', {kind: d.x_cti_kind, value: o.name}))); })}, 'Look up outside'),
        o.verdict ? h('button', {onclick: act(async () => { await api('verdict', {id}); again(); })}, 'Remove verdict') : [h('button', {onclick: act(async () => { await api('verdict', {id, verdict: 'false_positive'}); toast('Removed from blocklists'); again(); })}, 'False positive'), h('button', {onclick: act(async () => { await api('verdict', {id, verdict: 'confirmed'}); again(); })}, 'Confirm')]]), more,
    h('dl', {}, v && row('Priority', [prio(v.priority), h('div', {className: 'soft'}, why)]), row('Score', o.score == null ? null : `${o.score} of 100`), row('CVSS', o.cvss?.toFixed(1)), v && row('Chance of exploitation', v.epss == null ? null : (v.epss * 100).toFixed(1) + '% in 30 days'), row('Added to KEV', date(o.kev_added)), row('Patch by', date(o.kev_due)), row('ATT&CK ID', o.mitre), row('Vendor', o.vendor),
      row('Also known as', (d.aliases || []).filter(x => x !== o.name).join(', ')), row('Reported by', (d.x_cti_sources || []).join(', ')), row('Last reported', date((d.x_cti_last_reported || '').slice(0, 10))), row('Date', date(o.event_date)), row('First seen here', when(o.first_seen)), row('Labels', (d.labels || []).join(', '))),
    (o.stack || []).length > 0 && sect('Our products', o.stack.map(s => h('li', {}, `${s.vendor} ${s.product} ${s.version}`, h('span', {className: s.state === 'affected' ? 'flag kev' : 'soft'}, s.state === 'affected' ? 'Affected' : 'Check version')))),
    o.cases.length > 0 && sect('Cases', o.cases.map(c => h('li', {}, h('a', {href: '#/case?id=' + c.id}, `${c.id}. ${c.title}`), c.status))),
    h('p', {className: 'text'}, plain(d.description)),
    (o.exploits || []).length > 0 && sect('Public exploits', o.exploits.map(x => h('li', {}, link(x.url, x.title), h('span', {className: 'soft'}, x.source)))),
    (o.rules || []).length > 0 && sect(`Detection rules (${o.rules.length === 60 ? 'first 60' : o.rules.length})`, o.rules.slice(0, 15).map(r => h('li', {}, h('button', {className: 'link', onclick: act(() => rule(r.id))}, r.title), h('span', {className: 'soft'}, r.level)))),
    o.technique_rules > 0 && h('p', {}, h('a', {href: '#/detections?' + qs({groups: id})}, `${fmt(o.technique_rules)} detection rules cover its techniques`)),
    (d.external_references || []).some(r => /^https?:/.test(r.url || '')) && sect('References', d.external_references.filter(r => /^https?:/.test(r.url || '')).slice(0, 12).map(r => h('li', {}, link(r.url, r.source_name)))),
    Object.entries(groups).map(([g, ls]) => [h('h3', {}, `${g} (${ls.length})`), h('ul', {className: 'rel'}, ls.slice(0, 40).map(l => h('li', {}, open(l), h('span', {className: 'soft'}, l.rel)))), ls.length > 40 && h('p', {className: 'soft'}, `${ls.length - 40} more in the STIX export.`)])].flat(3));
});

async function start() { try { state.me = await api('me'); } catch { return; } state.render(); }
addEventListener('hashchange', () => state.me && state.render());
setInterval(async () => { if (state.me && !document.hidden) { try { const m = await api('me'), n = document.getElementById('alertcount'); if (m.alerts !== state.me.alerts && n) n.textContent = fmt(m.alerts); state.me = m; } catch {} } }, 60000);
start();
