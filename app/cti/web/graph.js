import {h, api, qs, go, label, cls, show, head, empty, state} from './core.js';
export async function graph(a, alive) {
  let id = a.id;
  if (!id) { const r = await api('search?' + qs({type: 'intrusion-set', q: 'Lazarus Group'})); id = (r.rows[0] || (await api('search?type=intrusion-set')).rows[0] || {}).id; }
  if (!id) return [head('Graph'), empty('The graph needs MITRE ATT&CK data. Check that the mitre source has finished in Sources.')];
  const first = await api('graph?' + qs({id})), nodes = new Map(), edges = new Map(), W = 1100, H = 560;
  const note = h('p', {className: 'soft'}), line = h('svg:g'), dots = h('svg:g'), world = h('svg:g', {}, line, dots), svg = h('svg:svg', {viewBox: `0 0 ${W} ${H}`, role: 'group', 'aria-label': 'Relationship graph'}, world);
  let t = {x: 0, y: 0, k: 1};
  const place = () => { world.setAttribute('transform', `translate(${t.x} ${t.y}) scale(${t.k})`); const m = svg.getScreenCTM(); svg.style.setProperty('--fs', Math.min(26, 12.5 / (t.k * (m ? m.a : 1)))); };
  requestAnimationFrame(() => requestAnimationFrame(place));
  function add(d, from) {
    const p = nodes.get(from) || {x: W / 2, y: H / 2};
    d.nodes.forEach((n, i) => { if (!nodes.has(n.id)) nodes.set(n.id, {...n, x: p.x + (i && 90 + i * 4) * Math.cos(i * 2.4), y: p.y + (i && 90 + i * 4) * Math.sin(i * 2.4)}); });
    d.edges.forEach(e => nodes.has(e.source) && nodes.has(e.target) && edges.set(e.source + e.target + e.type, e));
    nodes.get(from).open = true;
  }
  function settle(n = 260) {
    const v = [...nodes.values()], es = [...edges.values()].map(e => [nodes.get(e.source), nodes.get(e.target)]);
    for (let s = 0; s < n; s++) {
      const heat = 14 * (1 - s / n) + .5;
      for (const p of v) { p.fx = (W / 2 - p.x) * .012; p.fy = (H / 2 - p.y) * .02; }
      for (let i = 0; i < v.length; i++) for (let j = i + 1; j < v.length; j++) {
        const dx = (v[i].x - v[j].x) || .1, dy = ((v[i].y - v[j].y) || .1) * 1.9, q = 5200 / (dx * dx + dy * dy + 30);
        v[i].fx += dx * q * .1; v[j].fx -= dx * q * .1; v[i].fy += dy * q * .1; v[j].fy -= dy * q * .1;
      }
      for (const [p, q] of es) { const dx = q.x - p.x, dy = q.y - p.y, l = Math.hypot(dx, dy) || 1, f = (l - 150) * .02; p.fx += dx / l * f; p.fy += dy / l * f; q.fx -= dx / l * f; q.fy -= dy / l * f; }
      for (const p of v) if (!p.pin) { const l = Math.hypot(p.fx, p.fy) || 1, m = Math.min(l, heat); p.x += p.fx / l * m; p.y += p.fy / l * m; }
    }
  }
  function fit() { const v = [...nodes.values()], x = v.map(p => p.x), y = v.map(p => p.y), x0 = Math.min(...x) - 30, x1 = Math.max(...x) + 210, y0 = Math.min(...y) - 30, y1 = Math.max(...y) + 30;
    t.k = Math.min(1.6, W / (x1 - x0), H / (y1 - y0)); t.x = (W - (x0 + x1) * t.k) / 2; t.y = (H - (y0 + y1) * t.k) / 2; place(); }
  const pt = e => new DOMPoint(e.clientX, e.clientY).matrixTransform(svg.getScreenCTM().inverse());
  function draw() {
    const move = [];
    line.replaceChildren(...[...edges.values()].map(e => { const el = h('svg:line', {}, h('svg:title', {}, e.type)); el.e = e; move.push(() => { const p = nodes.get(e.source), q = nodes.get(e.target); el.setAttribute('x1', p.x); el.setAttribute('y1', p.y); el.setAttribute('x2', q.x); el.setAttribute('y2', q.y); }); return el; }));
    const all = [...nodes.values()].map(n => {
      const r = n.id === id ? 14 : 8, text = show(n);
      const hot = on => { const keep = new Set([n.id]); for (const l of line.children) { const hit = l.e.source === n.id || l.e.target === n.id; l.classList.toggle('on', on && hit); if (hit) keep.add(l.e.source).add(l.e.target); } all.forEach(x => x.classList.toggle('dim', on && !keep.has(x.n.id))); };
      let start, moved;
      const g = h('svg:g', {class: 'node' + (n.id === id ? ' root' : ''), tabindex: 0, role: 'button', 'aria-label': `${label(n.type)}: ${text}`, onpointerenter: () => hot(true), onpointerleave: () => hot(false), onfocus: () => hot(true), onblur: () => hot(false),
        onkeydown: e => { if (e.key === 'Enter') state.panel(n.id); if (e.key === '+') grow(n); },
        onpointerdown: e => { e.stopPropagation(); g.setPointerCapture(e.pointerId); start = pt(e); moved = false; },
        onpointermove: e => { if (!start) return; const p = pt(e); if (!moved && Math.hypot(p.x - start.x, p.y - start.y) < 4) return; moved = n.pin = true; n.x = (p.x - t.x) / t.k; n.y = (p.y - t.y) / t.k; move.forEach(f => f()); },
        onpointerup: () => { start = null; }, onclick: () => { if (!moved) { clearTimeout(g.w); g.w = setTimeout(() => state.panel(n.id), 260); } }, ondblclick: e => { e.stopPropagation(); clearTimeout(g.w); grow(n); }},
        h('svg:circle', {r, class: 'n-' + cls(n.type)}), h('svg:text', {x: r + 5, y: 4}, text.length > 34 ? text.slice(0, 33) + '…' : text), h('svg:title', {}, `${label(n.type)}: ${text}`));
      g.n = n; move.push(() => g.setAttribute('transform', `translate(${n.x} ${n.y})`)); return g;
    });
    dots.replaceChildren(...all); move.forEach(f => f());
  }
  async function grow(n) {
    if (n.open) { note.textContent = `${show(n)} is already expanded.`; return; }
    if (nodes.size > 220) { note.textContent = 'The graph is full. Open an item in its own graph instead.'; return; }
    const d = await api('graph?' + qs({id: n.id, limit: 25})), before = nodes.size; if (!alive()) return;
    add(d, n.id); settle(180); draw(); fit(); note.textContent = `Added ${nodes.size - before} connected to ${show(n)}.`;
  }
  const zoom = (f, c = {x: W / 2, y: H / 2}) => { const k = Math.min(4, Math.max(.2, t.k * f)); t.x = c.x - (c.x - t.x) * k / t.k; t.y = c.y - (c.y - t.y) * k / t.k; t.k = k; place(); };
  svg.addEventListener('wheel', e => { e.preventDefault(); zoom(e.deltaY < 0 ? 1.15 : 1 / 1.15, pt(e)); }, {passive: false});
  let pan; svg.addEventListener('pointerdown', e => { pan = pt(e); svg.setPointerCapture(e.pointerId); });
  svg.addEventListener('pointermove', e => { if (!pan) return; const p = pt(e); t.x += p.x - pan.x; t.y += p.y - pan.y; pan = p; place(); }); svg.addEventListener('pointerup', () => pan = null);
  add(first, id); settle(); draw(); fit();
  const s = nodes.get(id), used = new Set([...nodes.values()].map(n => cls(n.type)));
  const find = h('input', {type: 'search', placeholder: 'Start from another group, malware or CVE', 'aria-label': 'Start the graph from'});
  note.textContent = first.total > first.nodes.length - 1 ? `Showing ${first.nodes.length - 1} of ${first.total} connections.` : first.total ? `${first.total} connections.` : 'No connections recorded for this item yet.';
  return [head(show(s), h('form', {className: 'filters', onsubmit: async e => { e.preventDefault(); const r = await api('search?' + qs({q: find.value})); const m = r.rows.find(x => x.type !== 'report') || r.rows[0]; if (m) go('graph', {id: m.id}); else note.textContent = `Nothing found for “${find.value}”.`; }}, find, h('button', {}, 'Show graph'))),
    h('p', {className: 'soft'}, 'Click an item for details. Double-click to expand it. Drag to move, scroll to zoom.'), note,
    h('div', {className: 'legend'}, [['threat', 'Groups and campaigns'], ['malware', 'Malware and tools'], ['technique', 'Techniques'], ['vulnerability', 'Vulnerabilities'], ['report', 'News reports'], ['ioc', 'IOCs'], ['other', 'Products and other']].filter(x => used.has(x[0])).map(([c, n]) => h('span', {className: 'kind'}, h('i', {className: 'dot ' + c}), n))),
    h('div', {className: 'graph'}, svg, h('div', {className: 'zoom'}, h('button', {onclick: () => zoom(1.3), 'aria-label': 'Zoom in'}, '+'), h('button', {onclick: () => zoom(1 / 1.3), 'aria-label': 'Zoom out'}, '−'), h('button', {onclick: fit}, 'Fit')))];
}

