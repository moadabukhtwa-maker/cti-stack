import {h, meta, api, qs, go, fmt, date, when, TYPES, kind, flags, show, open, cut, empty, head, list, table, select, pager, can, defang, prio, link, toast, act, field, state, bars} from './core.js';

export async function search(a) {
  const page = Number(a.page || 0), d = await api('search?' + qs({...a, page}));
  const set = o => go('search', {...a, page: 0, ...o});
  const type = h('select', {onchange: () => set({type: type.value}), 'aria-label': 'Type'}, h('option', {value: ''}, 'All types'), Object.entries(TYPES).map(([k, v]) => h('option', {value: k, selected: a.type === k}, v[0])));
  const check = (k, t) => h('label', {}, h('input', {type: 'checkbox', checked: !!a[k], onchange: e => set({[k]: e.target.checked ? 1 : 0})}), t);
  const cv = h('select', {onchange: () => set({cvss: cv.value}), 'aria-label': 'Minimum CVSS'}, [['', 'Any CVSS'], ['7', 'CVSS 7 or higher'], ['9', 'CVSS 9 or higher']].map(([k, v]) => h('option', {value: k, selected: (a.cvss || '') === k}, v)));
  const {page: _, ...f} = a, pages = Math.ceil(d.total / 50);
  return [head(a.q ? `Results for “${a.q}”` : 'Intelligence', h('div', {className: 'filters'}, h('span', {className: 'soft'}, 'Export results'),
      [['stix', 'STIX 2.1'], ['misp', 'MISP'], ['csv', 'CSV']].map(([k, v]) => h('a', {href: `/api/export/${k}?${qs(f)}`, download: ''}, v)))),
    h('div', {className: 'filters'}, type, cv, check('kev', 'Exploited (KEV)'), check('ransomware', 'Used in ransomware'), h('span', {className: 'soft'}, fmt(d.total) + (d.total === 1 ? ' result' : ' results'))),
    h('div', {className: 'sheet scroll'}, d.rows.length ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Type'), h('th', {className: 'n'}, 'CVSS or IOC score'), h('th', {className: 'n'}, 'Date'))),
      h('tbody', {}, d.rows.map(r => h('tr', {}, h('td', {}, open(r), ' ', r.mitre && h('span', {className: 'soft'}, r.mitre), ' ', r.vendor && h('span', {className: 'soft'}, r.vendor), h('p', {}, cut(r.title || r.description, 180)), h('div', {className: 'filters'}, flags(r))),
        h('td', {}, kind(r.type)), h('td', {className: 'n num' + ((r.cvss ?? r.score / 10) >= 9 ? ' high' : '')}, r.cvss != null ? r.cvss.toFixed(1) : r.score ?? ''), h('td', {className: 'n'}, date(r.event_date)))))) : empty('No matches. Try a shorter term or clear a filter.')),
    pages > 1 && h('div', {className: 'pager'}, h('button', {disabled: page < 1, onclick: () => go('search', {...a, page: page - 1})}, 'Previous'), `Page ${page + 1} of ${fmt(pages)}`, h('button', {disabled: page + 1 >= pages, onclick: () => go('search', {...a, page: page + 1})}, 'Next'))];
}

export async function timeline(a) {
  const days = a.days || '30', rows = await api('timeline?days=' + days), by = {};
  for (const r of rows) (by[r.day] ||= []).push(r);
  const sel = h('select', {onchange: () => go('timeline', {days: sel.value}), 'aria-label': 'Period'}, [['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['365', 'Last 12 months']].map(([k, v]) => h('option', {value: k, selected: k === days}, v)));
  return [head('Timeline', sel), h('div', {className: 'sheet'}, rows.length ? Object.entries(by).map(([d, rs]) => h('div', {className: 'day'}, h('h3', {}, date(d)), h('ul', {className: 'rows'}, rs.map(r => h('li', {}, open(r), r.title && h('p', {}, r.title), meta(kind(r.type), r.type === 'vulnerability' && 'Added to the exploited list', r.ransomware && flags({ransomware: 1}))))))) : empty('Nothing in this period.')),
    rows.length === 500 && h('p', {className: 'soft'}, 'Showing the newest 500 events.')];
}

export async function vulns(a) {
  const page = Number(a.page || 0), d = await api('vulns?' + qs({...a, page})), set = o => go('vulns', {...a, page: 0, ...o});
  const q = h('input', {type: 'search', value: a.q || '', placeholder: 'CVE or product', 'aria-label': 'Filter vulnerabilities'});
  const check = (k, t) => h('label', {}, h('input', {type: 'checkbox', checked: !!a[k], onchange: e => set({[k]: e.target.checked ? 1 : 0})}), t);
  const {page: _, ...f} = a;
  return [head('Vulnerabilities', h('a', {href: '/api/vulns.csv?' + qs(f), download: ''}, 'Export CSV')),
    !d.stack && h('p', {className: 'note'}, 'Add your products and this page shows what affects you first. ', h('a', {href: '#/settings'}, 'Add products')),
    h('form', {className: 'filters', onsubmit: e => { e.preventDefault(); set({q: q.value}); }}, q,
      select('Scope', [['', 'All vulnerabilities'], ['stack', 'In our products'], ['affected', 'Our version is affected']], a.scope || '', v => set({scope: v})),
      select('Priority', [['', 'Any priority'], ['65', 'Act now'], ['45', 'This week or higher'], ['20', 'Plan or higher']], a.min || '', v => set({min: v})),
      select('Sort', [['priority', 'Highest priority'], ['date', 'Newest'], ['due', 'Patch deadline']], a.sort || 'priority', v => set({sort: v})),
      check('kev', 'Exploited (KEV)'), check('exploit', 'Public exploit'), h('span', {className: 'soft'}, fmt(d.total) + ' found')),
    table(['Priority', 'Vulnerability', 'Affects us', '#CVSS', '#EPSS', '#Patch by'], d.rows.map(r => [prio(r.priority), [h('button', {className: 'link', onclick: () => state.panel(r.id)}, r.cve), h('p', {}, cut(r.title, 170)), h('div', {className: 'filters'}, flags(r), r.exploits > 0 && h('span', {className: 'flag ransom'}, 'Public exploit'))],
      (r.products || []).map(p => h('div', {}, p.name, h('span', {className: p.state === 'affected' ? 'flag kev' : 'soft'}, p.state === 'affected' ? ' affected' : ' check version'))),
      r.cvss == null ? '' : r.cvss.toFixed(1), r.epss == null ? '' : (r.epss * 100).toFixed(r.epss < .01 ? 1 : 0) + '%', date(r.kev_due)]), 'Nothing matches. Clear a filter to see more.'),
    pager(page, d.total, p => go('vulns', {...a, page: p})),
    h('p', {className: 'soft'}, 'Priority adds 45 if exploited, 10 if used in ransomware, 15 for a public exploit, up to 20 for EPSS and up to 10 for CVSS.' + (d.epss ? '' : ' EPSS scores have not loaded yet.'))];
}

export async function investigate(a) {
  const box = h('textarea', {rows: 9, placeholder: 'Paste a log, email, alert or report. IPs, domains, links, hashes and CVEs are picked out. Defanged text like hxxp://evil[.]com works too.', 'aria-label': 'Text to check'}), out = h('div', {});
  const run = async () => {
    if (!box.value.trim()) return;
    const rows = await api('investigate', {text: box.value}), bad = rows.filter(r => r.hit && r.hit.verdict !== 'false_positive').length;
    out.replaceChildren(h('h2', {}, rows.length ? `${bad} of ${rows.length} found in our intelligence` : 'No public IOCs in this text'), rows.length ? table(['Value', 'What we know', '#Score', 'Outside lookup'], rows.map(r => {
      const more = h('div', {});
      return [[h('strong', {}, r.kind === 'cve' ? r.value : defang(r.value)), h('p', {}, {ipv4: 'IP address', md5: 'MD5', sha1: 'SHA-1', sha256: 'SHA-256', cve: 'CVE', url: 'Link', domain: 'Domain', wallet: 'Crypto wallet'}[r.kind]), more],
        r.hit ? [h('button', {className: 'link', onclick: () => state.panel(r.hit.id)}, r.hit.verdict === 'false_positive' ? 'Marked as false positive' : (r.hit.malware || []).join(', ') || (r.hit.sources || []).join(', ') || 'Known'), h('p', {}, cut(r.hit.description, 140))] : h('span', {className: 'soft'}, r.ours ? 'Our own domain' : 'Not in our data'),
        r.hit?.score ?? r.priority ?? '', r.providers.length && can('analyst') ? h('button', {title: 'Sends this value to: ' + r.providers.join(', '), onclick: act(async () => { const ds = await api('enrich', {kind: r.kind, value: r.value}); more.replaceChildren(facts(ds)); })}, 'Look up') : ''];
    }), '') : h('span'));
  };
  if (a.v) { box.value = a.v; setTimeout(run, 0); }
  return [head('Investigate'), h('form', {className: 'stackform', onsubmit: e => { e.preventDefault(); act(run)({currentTarget: e.submitter}); }}, box, h('div', {className: 'filters'}, h('button', {className: 'main'}, 'Check'), h('span', {className: 'soft'}, 'The text stays on this server. “Look up” sends only that one value to outside services.'))), out];
}
export const facts = ds => h('div', {className: 'facts'}, ds.length ? ds.map(d => h('div', {}, h('strong', {className: d.verdict === 'bad' ? 'high' : d.verdict === 'good' ? 'ok' : ''}, d.provider + ({bad: ': malicious', good: ': clean', unsure: ': suspicious'}[d.verdict] || '')), h('ul', {}, d.facts.map(([k, v]) => h('li', {}, k + ': ' + v))), /^https:/.test(d.link) && link(d.link, 'Open report'))) : 'No lookup service is set up for this type.');

export async function attack(a) {
  const ids = (a.groups || '').split(',').filter(Boolean), d = await api('attack?' + qs({groups: a.groups})), max = Math.max(1, ...d.tactics.flatMap(t => t.techniques.map(x => x.used)));
  if (!d.groups.length) return [head('ATT&CK'), empty('MITRE ATT&CK has not loaded yet. Check Sources.')];
  const pick = select('Add a group', [['', 'Add a threat group'], ...d.groups.filter(g => !ids.includes(g.id)).map(g => [g.id, g.name])], '', v => v && go('attack', {groups: [...ids, v].join(',')}));
  const shown = ids.length ? d.tactics.map(t => ({...t, techniques: t.techniques.filter(x => x.used)})) : d.tactics.map(t => ({...t, techniques: t.techniques.filter(x => x.used).slice(0, 14)}));
  const used = new Map(shown.flatMap(t => t.techniques.map(x => [x.id, x]))), blind = [...used.values()].filter(x => !x.rules).length;
  return [head('ATT&CK', h('a', {href: '/api/attack/layer?' + qs({groups: a.groups}), download: ''}, 'Export Navigator layer')),
    h('div', {className: 'filters'}, pick, d.chosen.map(c => h('button', {className: 'chip', title: 'Remove', onclick: () => go('attack', {groups: ids.filter(i => i !== c.id).join(',')})}, c.name + ' ×'))),
    h('p', {className: 'soft'}, ids.length ? `${used.size} techniques. ${max > 1 ? 'Darker means more of the chosen groups use it. ' : ''}` : 'Most used techniques across all groups. Choose the groups that target you to focus this. ', ids.length > 0 && h('a', {href: '#/detections?' + qs({groups: a.groups})}, 'Detection rules for these techniques'), ids.length > 0 && (blind ? ` ${blind} with a red edge have no Sigma rule.` : '')),
    h('div', {className: 'matrix'}, shown.map(t => h('section', {}, h('h3', {}, t.name[0].toUpperCase() + t.name.slice(1).replaceAll('-', ' ')), t.techniques.map(x => h('button', {className: 'cell l' + (max > 1 ? Math.ceil(x.used / max * 4) : 2) + (x.rules ? '' : ' norule'), title: x.by ? x.by.join(', ') : `${x.used} groups`, onclick: () => state.panel(x.id)}, x.name, h('small', {}, `${x.mitre}, ${x.rules || 'no'} rules`))))))];
}

export async function detections(a) {
  const page = Number(a.page || 0), d = await api('detections?' + qs({...a, page})), set = o => go('detections', {...a, page: 0, ...o});
  const q = h('input', {type: 'search', value: a.q || '', placeholder: 'Rule, technique (T1059.001) or CVE', 'aria-label': 'Search rules'});
  return [head('Detection rules'), h('form', {className: 'filters', onsubmit: e => { e.preventDefault(); set({q: q.value}); }}, q, select('Level', [['', 'Any level'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']], a.level || '', v => set({level: v})),
      a.groups && h('button', {className: 'chip', type: 'button', onclick: () => set({groups: ''})}, 'Techniques of chosen groups ×'), h('span', {className: 'soft'}, fmt(d.total) + ' rules')),
    table(['Rule', 'Level', 'Log source', 'Covers'], d.rows.map(r => [[h('button', {className: 'link', onclick: () => rule(r.id)}, r.title), h('p', {}, r.description)], h('span', {className: ['critical', 'high'].includes(r.level) ? 'high' : ''}, r.level), r.logsource, [...r.techniques, ...r.cves].join(', ')]), 'No rules match.'),
    pager(page, d.total, p => go('detections', {...a, page: p})), h('p', {className: 'soft'}, 'Rules by the SigmaHQ community under the Detection Rule License 1.1. Convert them for your SIEM with sigma-cli and test before use.')];
}
export async function rule(id) {
  const r = await api('detection?' + qs({id}));
  state.side(r.title, [h('div', {className: 'actions'}, h('button', {className: 'main', onclick: async e => { await navigator.clipboard.writeText(r.body); toast('Rule copied'); }}, 'Copy rule'), link('https://github.com/SigmaHQ/sigma/blob/master/' + r.path, 'View on GitHub')),
    h('p', {className: 'text'}, r.description), h('p', {className: 'soft'}, 'Author: ' + r.author), h('pre', {}, r.body)]);
}

export async function ransomware(a) {
  const d = await api('ransomware?' + qs(a)), set = o => go('ransomware', {...a, ...o});
  if (!d.key && !d.total) return [head('Ransomware'), h('div', {className: 'note'}, h('p', {}, 'This page tracks victims that ransomware gangs claim on their leak sites. It needs a free API key:'), h('ol', {}, h('li', {}, 'Register at ', link('https://my.ransomware.live', 'my.ransomware.live'), ' and read the business terms.'), h('li', {}, 'Put the key after RANSOMWARE_LIVE_KEY= in .env.lite.'), h('li', {}, 'Run start-windows.bat again.')))];
  const q = h('input', {type: 'search', value: a.q || '', placeholder: 'Victim, gang, country or sector', 'aria-label': 'Filter victims'}), top = (t, rows) => h('section', {}, h('h2', {}, t), rows.length ? bars(rows.map(r => ({label: r.name, n: r.n})), 'victims', true, r => set({q: r.label})) : empty('No data.'));
  return [head('Ransomware'), h('form', {className: 'filters', onsubmit: e => { e.preventDefault(); set({q: q.value}); }}, q, select('Period', [['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['365', 'Last 12 months']], a.days || '30', v => set({days: v})), h('span', {className: 'soft'}, fmt(d.total) + ' claims')),
    h('div', {className: 'cols three'}, top('Gangs', d.groups), top('Countries', d.countries), top('Sectors', d.sectors)), h('br'),
    table(['Victim', 'Gang', 'Country', 'Sector', 'Claimed'], d.rows.map(r => [[h('strong', {}, r.name), h('p', {}, cut(r.description, 200)), r.url && link(r.url, 'Source')], r.grp, r.country, r.sector, when(r.discovered)]), 'No claims in this period.'), h('p', {className: 'soft'}, 'These are claims by criminals, not confirmed breaches.')];
}

export async function ask() {
  const st = state.me.ai, q = h('textarea', {rows: 3, placeholder: 'For example: Which groups use Cobalt Strike? What should we patch today?', 'aria-label': 'Question'}), out = h('div', {});
  if (!st) return [head('Ask'), h('div', {className: 'note'}, h('p', {}, 'The AI analyst answers questions from this platform’s own data and cites it. Choose one in .env.lite, then run start-windows.bat again:'), h('ul', {}, h('li', {}, h('strong', {}, 'AI_PROVIDER=ollama'), ' runs on this computer. Nothing leaves it.'), h('li', {}, h('strong', {}, 'AI_PROVIDER=anthropic'), ' with ANTHROPIC_API_KEY. Stronger answers, but the question and matching records are sent to Anthropic.')))];
  return [head('Ask'), h('form', {className: 'stackform', onsubmit: e => { e.preventDefault(); if (q.value.trim()) act(async () => { out.replaceChildren(h('p', {className: 'soft'}, 'Reading the records…')); try { const r = await api('ask', {question: q.value});
      out.replaceChildren(h('div', {className: 'sheet answer'}, r.answer.split(/(\[\d+\])/).map(t => { const m = /^\[(\d+)\]$/.exec(t), s = m && r.records[m[1] - 1]; return s?.id ? h('button', {className: 'cite', title: s.name, onclick: () => state.panel(s.id)}, t) : t; })), h('p', {className: 'soft'}, `Written by ${r.model}${r.local ? ' on this computer' : ''}. Check the cited records before you act.`), h('h2', {}, 'Records it was given'), h('ol', {}, r.records.map(s => h('li', {}, s.id ? open(s) : s.name)))); } catch (x) { out.replaceChildren(); throw x; } })({currentTarget: e.submitter}); }}, q, h('div', {className: 'filters'}, h('button', {className: 'main'}, 'Ask'), h('span', {className: 'soft'}, st.provider === 'ollama' ? 'Runs on this computer.' : 'The question and matching records are sent to Anthropic. Do not paste client secrets.'))), out];
}
