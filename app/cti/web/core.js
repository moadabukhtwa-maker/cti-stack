'use strict';
// All text from feeds goes through textContent. Nothing here uses innerHTML.
export const root = document.getElementById('app');
const NS = 'http://www.w3.org/2000/svg';
export const state = {me: null, view: 0, login: null, render: null};
export function h(tag, props, ...kids) {
  const svg = tag.startsWith('svg:');
  const e = svg ? document.createElementNS(NS, tag.slice(4)) : document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (!svg && k in e && k !== 'list') e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...kids.flat(9).filter(x => x != null && x !== false));
  return e;
}
export async function api(path, body) {
  const r = await fetch('/api/' + path, body ? {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)} : {});
  const d = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== 'login') { state.login(); throw new Error('signed out'); }
  if (!r.ok) throw new Error(typeof d.detail === 'string' ? d.detail : 'The server returned error ' + r.status + '.');
  return d;
}
export const qs = o => new URLSearchParams(Object.entries(o).filter(([, v]) => v)).toString();
export const go = (page, o = {}) => { const t = '#/' + page + (qs(o) ? '?' + qs(o) : ''); location.hash === t ? state.render() : location.hash = t; };
export const fmt = n => Number(n || 0).toLocaleString('en');
export const when = s => s ? new Date(s).toLocaleString('en-GB', {dateStyle: 'medium', timeStyle: 'short'}) : '';
export const date = s => s ? new Date(s + 'T00:00:00Z').toLocaleDateString('en-GB', {day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC'}) : '';
export const TYPES = {vulnerability: ['Vulnerability', 'vulnerability'], indicator: ['IOC', 'ioc'], report: ['News report', 'report'], 'intrusion-set': ['Threat group', 'threat'],
  campaign: ['Campaign', 'threat'], malware: ['Malware', 'malware'], tool: ['Tool', 'malware'], 'attack-pattern': ['Technique', 'technique'], software: ['Product', 'other']};
export const label = t => (TYPES[t] || [t.replaceAll('-', ' ')])[0];
export const cls = t => (TYPES[t] || [0, ['url', 'ipv4-addr', 'domain-name', 'file', 'cryptocurrency-wallet'].includes(t) ? 'ioc' : 'other'])[1];
export const kind = t => h('span', {className: 'kind'}, h('i', {className: 'dot ' + cls(t)}), label(t));
export const flags = r => [r.kev && h('span', {className: 'flag kev'}, 'Exploited (KEV)'), r.ransomware && h('span', {className: 'flag ransom'}, 'Used in ransomware')];
// Live malicious URLs are shown defanged so nobody opens one by accident.
export const show = r => r.type === 'indicator' || cls(r.type) === 'ioc' ? r.name.replace(/^http/i, 'hxxp').replaceAll('.', '[.]') : r.name;
export const open = r => h('button', {className: 'link', onclick: () => state.panel(r.id)}, show(r));
export const cut = (t, n) => { t = (t || '').replace(/\[([^\]]+)\]\(https?:[^)]+\)/g, '$1').replace(/\(Citation: [^)]+\)/g, ''); t = t.replace(/\[([^\]]+)\]\(https?:[^)]*$/, '$1').trim(); return t.length > n ? t.slice(0, n).replace(/\s+\S*$/, '') + '…' : t; };
export const empty = t => h('p', {className: 'empty'}, t);

export const head = (t, ...x) => h('div', {className: 'head'}, h('h1', {}, t), x);

export function bars(data, name, horizontal, onpick) {
  const max = Math.max(1, ...data.map(d => d.n)), W = 520, tip = h('div', {className: 'tip', hidden: true}), box = h('div', {className: 'chart'});
  const H = horizontal ? data.length * 27 + 4 : 210, parts = [];
  data.forEach((d, i) => {
    const say = `${d.label}: ${fmt(d.n)} ${name}`;
    const ev = {tabindex: 0, role: onpick ? 'button' : 'img', 'aria-label': say, onclick: () => onpick && onpick(d), onkeydown: e => e.key === 'Enter' && onpick && onpick(d),
      onpointerleave: () => tip.hidden = true, onblur: () => tip.hidden = true};
    const put = e => { const r = e.currentTarget.getBoundingClientRect(), b = box.getBoundingClientRect(); tip.textContent = say; tip.hidden = false;
      tip.style.left = Math.min(b.width - 90, Math.max(90, r.left - b.left + r.width / 2)) + 'px'; tip.style.top = Math.max(26, r.top - b.top + (horizontal ? 0 : 20)) + 'px'; };
    ev.onpointerenter = put; ev.onfocus = put;
    if (horizontal) {
      const y = i * 27 + 4, w = Math.max(3, d.n / max * (W - 200));
      parts.push(h('svg:text', {x: 148, y: y + 14, 'text-anchor': 'end', class: 'val'}, d.label.length > 21 ? d.label.slice(0, 20) + '…' : d.label),
        h('svg:rect', {x: 0, y: y - 3, width: W, height: 25, class: 'hit', ...ev}), h('svg:path', {class: 'bar', 'pointer-events': 'none', d: `M156 ${y}h${w - 3}a3 3 0 0 1 3 3v12a3 3 0 0 1 -3 3h${3 - w}z`}),
        h('svg:text', {x: 162 + w, y: y + 14, class: 'val'}, fmt(d.n)));
    } else {
      const step = W / data.length, x = i * step + step * .22, w = step * .56, t = d.n ? Math.max(4, d.n / max * 160) : 0;
      parts.push(h('svg:rect', {x: i * step, y: 0, width: step, height: 188, class: 'hit', ...ev}),
        t ? h('svg:path', {class: 'bar', 'pointer-events': 'none', d: `M${x} 186v${3 - t}a3 3 0 0 1 3 -3h${w - 6}a3 3 0 0 1 3 3v${t - 3}z`}) : h('svg:g', {}),
        h('svg:text', {x: x + w / 2, y: 204, 'text-anchor': 'middle'}, d.short));
      if (d.n === max || i === data.length - 1) parts.push(h('svg:text', {x: x + w / 2, y: 180 - t, 'text-anchor': 'middle', class: 'val'}, fmt(d.n)));
    }
  });
  box.append(h('svg:svg', {viewBox: `0 0 ${W} ${H}`}, parts), tip);
  return box;
}


export const table = (cols, rows, none) => h('div', {className: 'sheet scroll'}, rows.length ? h('table', {}, h('thead', {}, h('tr', {}, cols.map(c => h('th', {className: c[0] === '#' ? 'n' : ''}, c.replace(/^#/, ''))))),
  h('tbody', {}, rows.map(r => h('tr', {}, r.map((c, i) => h('td', {className: cols[i][0] === '#' ? 'n num' : ''}, c)))))) : empty(none));
export const list = (rows, f, none = 'Nothing yet.') => h('ul', {className: 'rows sheet'}, rows.length ? rows.map(f) : h('li', {className: 'soft'}, none));
export const select = (name, opts, value, onchange) => { const e = h('select', {'aria-label': name, onchange: () => onchange && onchange(e.value)}, opts.map(([k, v]) => h('option', {value: k, selected: k === value}, v))); return e; };
export const pager = (page, total, f) => total > 50 && h('div', {className: 'pager'}, h('button', {disabled: page < 1, onclick: () => f(page - 1)}, 'Previous'), `Page ${page + 1} of ${fmt(Math.ceil(total / 50))}`, h('button', {disabled: (page + 1) * 50 >= total, onclick: () => f(page + 1)}, 'Next'));
export const can = role => ({viewer: 0, analyst: 1, admin: 2})[state.me.role] >= ({viewer: 0, analyst: 1, admin: 2})[role];
export const defang = v => v.replace(/^http/i, 'hxxp').replaceAll('.', '[.]');
export const urgency = p => p >= 65 ? ['Act now', 'high'] : p >= 45 ? ['This week', 'mid'] : p >= 20 ? ['Plan', ''] : ['Track', 'soft'];
export const prio = p => { const [t, c] = urgency(p); return h('span', {className: 'prio ' + c}, h('b', {className: 'num'}, p), ' ', t); };
export const link = (href, text) => h('a', {href, target: '_blank', rel: 'noopener noreferrer'}, text);
export function toast(t, bad) { const e = h('div', {className: 'toast' + (bad ? ' bad' : ''), role: 'status'}, t); document.body.append(e); setTimeout(() => e.remove(), bad ? 6000 : 3000); }
export const act = f => async e => { const b = e?.currentTarget instanceof Element ? e.currentTarget : null; if (b) b.disabled = true; try { await f(e); } catch (x) { if (x.message !== 'signed out') toast(x.message, true); } finally { if (b) b.disabled = false; } };
export const field = (text, input) => h('label', {className: 'field'}, h('span', {}, text), input);
export const meta = (...k) => h('div', {className: 'meta'}, k.flat(3).filter(x => x != null && x !== false && x !== '').map(x => x instanceof Node ? x : h('span', {}, x)));
