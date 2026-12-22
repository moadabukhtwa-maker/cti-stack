import {h, meta, api, qs, go, fmt, date, when, kind, flags, show, open, cut, empty, head, bars, list, table, select, can, defang, prio, link, toast, act, field, state} from './core.js';

export async function overview() {
  const d = await api('overview'), c = d.counts;
  if (!Object.keys(c).length) return [head('Overview'), empty('Nothing collected yet. The first import takes a few minutes; check Sources for progress.')];
  const fig = (n, t, f, hot) => h('button', {onclick: f}, h('b', {className: hot && n ? 'high' : ''}, fmt(n)), h('span', {}, t)), month = (m, o) => new Date(m + '-01T00:00Z').toLocaleDateString('en-GB', {...o, timeZone: 'UTC'});
  return [head('Overview'),
    h('div', {className: 'figures'}, fig(d.open_alerts, 'open alerts', () => go('alerts'), 1), fig(d.stack.urgent, 'urgent CVEs in our products', () => go('vulns', {scope: 'stack', min: 45}), 1), fig(d.kev_30d, 'newly exploited CVEs in 30 days', () => go('vulns', {kev: 1, sort: 'date'})),
      fig(c.indicator, 'IOCs', () => go('search', {type: 'indicator'})), fig(c['intrusion-set'], 'threat groups', () => go('search', {type: 'intrusion-set'}))),
    h('div', {className: 'cols'},
      h('section', {}, h('h2', {}, 'Patch first in our products'), d.stack.products ? list(d.patch, r => h('li', {}, h('div', {className: 'split'}, h('button', {className: 'link', onclick: () => state.panel(r.id)}, r.cve), prio(r.priority)), h('p', {}, cut(r.title, 110)), meta(r.products, h('span', {className: r.sure ? 'flag kev' : ''}, r.sure ? 'Our version is affected' : 'Check our version'), r.kev_due && 'Patch by ' + date(r.kev_due))), 'No known vulnerabilities for your products yet. The CVE history loads in the background.')
        : h('div', {className: 'note'}, h('p', {}, 'Tell the platform what your company runs, and it will show and alert only on what matters to you.'), h('a', {href: '#/settings'}, 'Add your products'))),
      h('section', {}, h('h2', {}, 'Threat news'), list(d.news, r => h('li', {}, open(r), meta(date(r.event_date))))),
      h('section', {}, h('h2', {}, 'Latest exploited vulnerabilities'), list(d.kev_latest.slice(0, 6), r => h('li', {}, open(r), h('p', {}, r.title), meta(h('span', {}, 'Added ' + date(r.kev_added)), h('span', {}, 'Patch by ' + date(r.kev_due)), r.ransomware && flags({ransomware: 1}))))),
      h('div', {className: 'pile'}, h('section', {}, h('h2', {}, 'CVEs added to the exploited list, by month'), bars(d.kev_months.map(m => ({label: month(m.month, {month: 'long', year: 'numeric'}), short: month(m.month, {month: 'short'}), n: m.n})), 'CVEs')),
        h('section', {}, h('h2', {}, 'Most exploited vendors, last 12 months'), bars(d.vendors.map(v => ({label: v.name, n: v.n})), 'exploited CVEs', true, v => go('search', {q: v.label, kev: 1})))))];
}

export async function alerts(a) {
  const st = a.state || 'open', rows = await api('alerts?state=' + st), ack = ids => act(async () => { await api('alerts/ack', {ids}); state.render(); });
  return [head('Alerts', h('div', {className: 'filters'}, h('button', {onclick: () => go('alerts', {state: st === 'open' ? 'done' : ''})}, st === 'open' ? 'Show acknowledged' : 'Show open'),
      st === 'open' && rows.length > 0 && can('analyst') && h('button', {onclick: e => confirm(`Acknowledge all ${rows.length} alerts shown?`) && ack(rows.map(r => r.id))(e)}, 'Acknowledge all'))),
    table(['#Severity', 'Alert', 'Source', 'Raised', ''], rows.map(r => [h('span', {className: r.severity >= 70 ? 'high' : ''}, r.severity), [h('strong', {}, r.title), h('p', {}, r.detail)], r.source, when(r.created_at),
      r.case_id ? h('a', {href: '#/case?id=' + r.case_id}, 'Case ' + r.case_id) : st === 'open' ? can('analyst') && h('div', {className: 'filters'}, h('button', {onclick: ack([r.id])}, 'Acknowledge'), h('button', {onclick: act(async () => { const c = await api('case', {title: r.title, priority: r.severity >= 85 ? 'high' : 'medium', alert: r.id}); go('case', {id: c.id}); })}, 'Open case')) : 'By ' + r.acked_by]),
      st === 'open' ? 'No open alerts. You will be alerted when an exploited CVE hits your products, a lookalike domain appears, or a watched term turns up.' : 'No acknowledged alerts yet.')];
}

const STATUS = [['open', 'Open'], ['investigating', 'Investigating'], ['waiting', 'Waiting'], ['closed', 'Closed']], PRIO = [['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']], TLP = ['clear', 'green', 'amber', 'amber+strict', 'red'].map(x => [x, 'TLP:' + x.toUpperCase()]);
export async function cases(a) {
  const d = await api('cases?' + qs(a)), t = h('input', {placeholder: 'What are you looking into?', 'aria-label': 'Case title', required: true});
  return [head('Cases', h('button', {onclick: () => go('cases', {state: a.state ? '' : 'closed'})}, a.state ? 'Show open' : 'Show closed')),
    can('analyst') && !a.state && h('form', {className: 'filters', onsubmit: e => { e.preventDefault(); act(async () => { const c = await api('case', {title: t.value}); go('case', {id: c.id}); })(); }}, t, h('button', {className: 'main'}, 'Open case')),
    table(['Case', 'Status', 'Priority', 'Assigned to', 'Sharing', 'Updated'], d.rows.map(c => [[h('a', {href: '#/case?id=' + c.id}, `${c.id}. ${c.title}`), h('p', {}, `${c.objects} linked items, ${c.notes} notes`)], STATUS.find(s => s[0] === c.status)[1], h('span', {className: ['critical', 'high'].includes(c.priority) ? 'high' : ''}, c.priority), c.assignee || 'Nobody', 'TLP:' + c.tlp.toUpperCase(), when(c.updated_at)]), a.state ? 'No closed cases.' : 'No open cases. Open one here, from an alert, or from any item.')];
}
export async function caseview(a) {
  const c = await api('case?' + qs({id: a.id})), rw = can('analyst'), save = o => act(async () => { await api('case', {id: c.id, ...o}); state.render(); })();
  const sum = h('textarea', {rows: 7, value: c.summary, placeholder: 'What happened, what it means, what to do next.', readOnly: !rw, 'aria-label': 'Summary'}), note = h('textarea', {rows: 3, placeholder: 'Add a note for the team', 'aria-label': 'Note'});
  const pick = (k, o) => rw ? select(k, o, c[k] || '', v => save({[k]: v})) : h('span', {}, c[k]);
  return [head(c.title, h('div', {className: 'filters noprint'}, rw && h('button', {onclick: () => { const t = prompt('Case title', c.title); if (t) save({title: t}); }}, 'Rename'), h('button', {onclick: () => print()}, 'Print or save as PDF'))),
    h('div', {className: 'filters'}, pick('status', STATUS), pick('priority', PRIO), pick('tlp', TLP), pick('assignee', [['', 'Nobody assigned'], ...c.users.map(u => [u, u])]), h('span', {className: 'soft'}, `Case ${c.id}, opened by ${c.created_by} on ${when(c.created_at)}`)),
    h('div', {className: 'cols'}, h('div', {className: 'pile'}, h('section', {}, h('h2', {}, 'Summary'), sum, rw && h('button', {className: 'main noprint', onclick: () => save({summary: sum.value})}, 'Save summary')),
        h('section', {}, h('h2', {}, 'Notes'), list(c.notes, n => h('li', {}, h('p', {className: 'pre'}, n.body), meta(n.author, when(n.at))), 'No notes yet.'), rw && h('form', {className: 'stackform noprint', onsubmit: e => { e.preventDefault(); if (note.value.trim()) save({note: note.value}); }}, note, h('button', {className: 'main'}, 'Add note')))),
      h('div', {className: 'pile'}, h('section', {}, h('h2', {}, 'Linked intelligence'), list(c.objects, o => h('li', {className: 'split'}, h('span', {}, open(o), ' ', kind(o.type)), rw && h('button', {className: 'noprint', onclick: () => save({remove: o.id})}, 'Remove')), 'Open any item and choose “Add to case”.')),
        c.alerts.length > 0 && h('section', {}, h('h2', {}, 'Alerts'), list(c.alerts, x => h('li', {}, h('strong', {}, x.title), h('p', {}, x.detail), meta(when(x.created_at)))))))];
}

export async function exposure() {
  const d = await api('exposure'), worst = {none: 'Email only', hash: 'Password hash', plaintext: 'Plaintext password', stealer: 'Infostealer log'};
  if (!d.assets.length) return [head('Exposure'), h('div', {className: 'note'}, h('p', {}, 'Add your company domains to watch for lookalike domains, new certificates, leaked secrets and breached accounts.'), h('a', {href: '#/settings'}, 'Add a domain'))];
  return [head('Exposure', h('span', {className: 'soft'}, 'Watching ' + d.assets.join(', '))),
    h('section', {}, h('h2', {}, 'Lookalike domains'), table(['Domain', 'Looks like', 'Trick', 'Address', 'First seen', 'Verdict'], d.lookalikes.map(l => [h('strong', {}, defang(l.domain)), l.asset, l.technique, l.ip, when(l.first_seen), can('analyst') ? select('Verdict for ' + l.domain, [['new', 'To check'], ['ours', 'Ours'], ['harmless', 'Harmless'], ['malicious', 'Malicious']], l.status, v => act(() => api('lookalike', {domain: l.domain, status: v}).then(() => toast('Saved')))()) : l.status]), 'No lookalike of your domains resolves right now.')), h('br'),
    h('section', {}, h('div', {className: 'head'}, h('h2', {}, 'Breached accounts'), d.domains.length > 0 && can('analyst') && h('a', {href: '/api/exposure.csv', download: ''}, 'Download full addresses for IT')), d.domains.length ? [table(['#Risk', 'Domain', '#Accounts', '#High risk'], d.domains.map(x => [x.score, x.domain, x.accounts, x.high_risk]), ''), h('br'), table(['#Risk', 'Account', 'Worst exposure', '#Breaches'], d.accounts.map(x => [x.score, x.account, worst[x.worst], x.breaches]), '')] : empty('No breach data yet. Analyse a leaked file on the Files page, or turn on the hibp source with an HIBP_API_KEY.'))];
}

export async function brief(a) {
  const days = a.days || '1', b = await api('brief?days=' + days), c = b.counts, cve = r => h('button', {className: 'link', onclick: () => state.panel(r.id)}, r.cve);
  return [head(`Threat brief, ${date(new Date().toISOString().slice(0, 10))}`, h('div', {className: 'filters noprint'}, select('Period', [['1', 'Last day'], ['7', 'Last 7 days'], ['30', 'Last 30 days']], days, v => go('brief', {days: v})), h('a', {href: '/api/brief.md?days=' + days, download: ''}, 'Download text'), h('button', {onclick: () => print()}, 'Print or save as PDF'))),
    h('p', {className: 'lead'}, `${fmt(c.open_alerts)} open alerts (${fmt(c.new_alerts)} new), ${fmt(c.open_cases)} open cases, ${fmt(c.new_iocs)} new IOCs.`),
    h('div', {className: 'pile brief'}, h('section', {}, h('h2', {}, 'Affects our products'), list(b.stack, r => h('li', {}, h('div', {className: 'split'}, cve(r), prio(r.priority)), h('p', {}, cut(r.title, 200)), meta(r.products, r.kev_due && 'Patch by ' + date(r.kev_due), r.sure ? 'Our version is affected' : 'Check our version')), 'Nothing new for the products in our stack.')),
      h('section', {}, h('h2', {}, 'Newly exploited vulnerabilities'), list(b.kev, r => h('li', {}, cve(r), ' ', r.title, meta('Patch by ' + date(r.kev_due), r.ransomware && flags({ransomware: 1}))), 'None in this period.')),
      b.victims.length > 0 && h('section', {}, h('h2', {}, 'Ransomware claims'), list(b.victims, v => h('li', {}, h('strong', {}, v.name), ` claimed by ${v.grp}`, meta(v.country, v.sector)))),
      b.lookalikes.length > 0 && h('section', {}, h('h2', {}, 'New lookalike domains'), list(b.lookalikes, l => h('li', {}, h('strong', {}, defang(l.domain)), ` ${l.technique} of ${l.asset}`))),
      h('section', {}, h('h2', {}, 'News'), list(b.news, n => h('li', {}, h('button', {className: 'link', onclick: () => state.panel(n.id)}, n.name), meta(n.source, n.about && 'About ' + n.about.slice(0, 4).join(', '))), 'No news in this period.')))];
}

export async function sources() {
  const rows = await api('sources'), use = {ok: ['Business use allowed', 'ok'], check: ['Read the terms first', 'mid'], no: ['Not for business use', 'high']}, every = s => !s ? '' : s < 3600 ? `every ${s / 60} minutes` : s < 86400 ? `every ${Math.round(s / 3600)} hours` : `every ${Math.round(s / 86400)} days`.replace('every 1 days', 'every day');
  const row = r => [[h('strong', {}, r.name), h('p', {}, r.how + (r.enabled && r.interval ? ', ' + every(r.interval) : ''))], [h('span', {className: use[r.use][1]}, use[r.use][0]), h('p', {}, r.licence)], r.key ? r.key_set ? h('span', {className: 'ok'}, 'Set') : h('span', {}, r.key) : 'Not needed',
    !r.enabled ? h('span', {className: 'soft'}, 'Off') : r.queued ? 'Starting' : !r.run ? 'Waiting for first run' : r.run.error ? [h('span', {className: 'high'}, 'Failed'), h('p', {}, r.run.error)] : r.run.finished_at ? h('span', {className: 'ok'}, 'Working') : 'Running now',
    r.run ? [when(r.run.started_at), h('p', {}, fmt(r.run.new_items) + ' new or updated')] : '', r.enabled && can('analyst') ? h('button', {disabled: r.queued, onclick: act(async () => { await api('sources/run', {id: r.id}); toast('It starts within 10 seconds'); setTimeout(state.render, 1500); })}, 'Run now') : ''];
  return [head('Sources', h('button', {onclick: () => state.render()}, 'Refresh')), table(['Source and how it is collected', 'Licence', 'API key', 'Status', 'Last run', ''], rows.sort((x, y) => y.enabled - x.enabled).map(row), ''), h('p', {className: 'soft'}, 'Turn sources on and off in config/config.yml and put keys in .env.lite, then run start-windows.bat again.')];
}

export async function settings() {
  const d = await api('settings'), rw = can('analyst'), ad = can('admin'), post = (p, o, msg) => act(async () => { await api('settings/' + p, o); toast(msg || 'Saved'); state.render(); });
  const inp = (n, o = {}) => h('input', {name: n, 'aria-label': o.placeholder, required: true, ...o}), form = (p, kids, btn, map, msg) => h('form', {className: 'filters', onsubmit: e => { e.preventDefault(); const f = Object.fromEntries(new FormData(e.target)); post(p, map ? map(f) : f, msg)(); }}, kids, h('button', {className: 'main'}, btn));
  const lines = h('textarea', {rows: 5, placeholder: 'Fortinet, FortiOS, 7.4.3\nMicrosoft, Exchange Server, 2019\nApache, HTTP Server', 'aria-label': 'Products, one per line'}), tok = h('div', {});
  const old = h('input', {type: 'password', autocomplete: 'current-password', required: true}), nw = h('input', {type: 'password', autocomplete: 'new-password', minLength: 12, required: true});
  return [head('Settings'), h('div', {className: 'pile'},
    h('section', {}, h('h2', {}, 'Our products'), h('p', {className: 'soft'}, 'One per line: vendor, product, version. The version is optional. Use the names NVD uses. You can paste a CSV export from your inventory.'),
      rw && h('div', {className: 'stackform'}, lines, h('button', {className: 'main', onclick: act(async () => { const r = await api('settings/stack', {lines: lines.value}); toast(`Added ${r.added}. The full CVE history loads in the background.`); state.render(); })}, 'Add products')),
      table(['Vendor', 'Product', 'Version', '#Known CVEs', '#This week or sooner', ''], d.stack.map(s => [s.vendor, s.product, s.version || 'Any', fmt(s.hits), h('span', {className: s.urgent ? 'high' : ''}, fmt(s.urgent)), rw && h('button', {onclick: post('stack', {remove: s.id}, 'Removed')}, 'Remove')]), 'No products yet.')),
    h('section', {}, h('h2', {}, 'Our domains'), h('p', {className: 'soft'}, 'Only add domains your company owns or is authorised in writing to monitor.'),
      ad && form('asset', [inp('domain', {placeholder: 'example.com'}), inp('authorization', {placeholder: 'Why we may monitor it', size: 40})], 'Add domain'),
      table(['Domain', 'Authorization', 'Added by', ''], d.assets.map(s => [s.domain, s.authorization_note, s.added_by, ad && h('button', {onclick: post('asset', {remove: s.domain}, 'Removed')}, 'Remove')]), 'No domains yet.')),
    h('section', {}, h('h2', {}, 'Watchlist'), h('p', {className: 'soft'}, 'Raises an alert when the term appears in security news or in a ransomware claim.'),
      rw && form('watch', [select('kind', [['keyword', 'Keyword'], ['country', 'Country code'], ['sector', 'Sector']], 'keyword'), inp('term', {placeholder: 'Company, supplier or product'})], 'Watch', f => ({kind: document.querySelector('select[aria-label=kind]').value, term: f.term})),
      table(['Type', 'Term', 'Added by', ''], d.watch.map(w => [w.kind, w.term, w.added_by, rw && h('button', {onclick: post('watch', {remove: w.id}, 'Removed')}, 'Remove')]), 'Nothing watched yet.')),
    ad && h('section', {}, h('h2', {}, 'Team'), h('p', {className: 'soft'}, 'Viewers can read. Analysts can work alerts and cases. Admins manage users, domains and tokens.'),
      form('user', [inp('username', {placeholder: 'Username', autocomplete: 'off'}), inp('password', {placeholder: 'Password, 12 or more characters', type: 'password', autocomplete: 'new-password', size: 32}), select('role', [['analyst', 'Analyst'], ['viewer', 'Viewer'], ['admin', 'Admin']], 'analyst')], 'Add user', f => ({...f, role: document.querySelector('select[aria-label=role]').value})),
      table(['User', 'Role', 'Last sign-in', ''], d.users.map(u => [u.username + (u.active ? '' : ' (off)'), u.username === state.me.user ? u.role : select('Role of ' + u.username, [['viewer', 'Viewer'], ['analyst', 'Analyst'], ['admin', 'Admin']], u.role, v => post('user', {id: u.id, role: v})()), when(u.last_login) || 'Never', u.username !== state.me.user && h('button', {onclick: post('user', {id: u.id, active: !u.active})}, u.active ? 'Switch off' : 'Switch on')]), '')),
    ad && h('section', {}, h('h2', {}, 'Feeds for firewalls and SIEM'), h('p', {className: 'soft'}, 'Create one token per system. Send it as a Bearer token, or as the password with any username.'), h('form', {className: 'filters', onsubmit: e => { e.preventDefault(); act(async () => { const r = await api('settings/token', {name: new FormData(e.target).get('name')}); tok.replaceChildren(h('div', {className: 'note'}, h('p', {}, 'Copy this token now. It is not shown again.'), h('pre', {}, r.token), h('button', {onclick: async () => { await navigator.clipboard.writeText(r.token); toast('Copied'); }}, 'Copy token'))); e.target.reset(); })(); }}, inp('name', {placeholder: 'Where it is used, like Office firewall', size: 36}), h('button', {className: 'main'}, 'Create token')), tok,
      h('dl', {}, h('dt', {}, 'Blocklists'), h('dd', {}, ['ips', 'domains', 'urls', 'hashes'].map(x => h('div', {}, `${location.origin}/feeds/${x}.txt?min=60`))), h('dt', {}, 'TAXII 2.1'), h('dd', {}, `${location.origin}/taxii2/`)),
      table(['Token', 'Created by', 'Last used', ''], d.tokens.map(t => [t.name, t.created_by, when(t.last_used) || 'Never', h('button', {onclick: e => confirm(`Revoke ${t.name}? The system using it stops receiving updates.`) && post('token', {revoke: t.id}, 'Revoked')(e)}, 'Revoke')]), 'No tokens.')),
    h('section', {}, h('h2', {}, 'My password'), h('form', {className: 'filters', onsubmit: e => { e.preventDefault(); act(async () => { await api('password', {old: old.value, new: nw.value}); toast('Password changed'); e.target.reset(); })(); }}, field('Current', old), field('New, 12 or more characters', nw), h('button', {className: 'main'}, 'Change password'))),
    ad && h('section', {}, h('h2', {}, 'Audit log'), table(['Time', 'User', 'Action', 'Detail'], d.audit.map(x => [when(x.at), x.actor, x.action, x.detail]), '')))];
}
