import {h, api, go, fmt, when, head, table, select, can, toast, act, state, defang} from './core.js';

const VERDICT = {bad: ['Phishing or malware', 'high'], suspicious: ['Suspicious', 'mid'], check: ['Needs a closer look', 'mid'], clear: ['No clear signs', 'ok']}, LEVEL = {high: 'Serious', mid: 'Check', low: 'Noted'};
const size = n => n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1e3)) + ' KB', out = (href, t) => h('a', {href, target: '_blank', rel: 'noopener noreferrer'}, t), safe = v => v.replace(/https?:\/\/\S+/gi, defang);
const copy = (get, label) => h('button', {onclick: act(async () => { await navigator.clipboard.writeText(get()); toast('Copied'); })}, label);

export async function mail() {
  if (!can('analyst')) return [head('Phishing email'), h('p', {className: 'note'}, 'Analysts can check emails.')];
  const res = h('div', {}), say = h('p', {className: 'soft', role: 'status'}), src = h('textarea', {rows: 6, placeholder: 'Received: from …', 'aria-label': 'Source of the email', dir: 'ltr'});
  const pick = h('input', {type: 'file', accept: '.eml,.msg,.txt', hidden: true, onchange: () => { run(pick.files[0]); pick.value = ''; }});
  let busy = false;
  async function run(body) {
    if (busy || !body) return;
    busy = true; say.className = 'soft'; say.textContent = 'Checking the email'; res.replaceChildren();
    try {
      const r = await fetch('/api/mail', {method: 'POST', headers: {'Content-Type': 'application/octet-stream'}, body}), d = await r.json().catch(() => ({}));
      if (r.status === 401) { state.login(); return; }
      if (!r.ok) throw new Error(typeof d.detail === 'string' ? d.detail : 'The server returned error ' + r.status + '.');
      say.textContent = ''; res.replaceChildren(...result(d)); res.scrollIntoView({block: 'start'});
    } catch (e) { say.className = 'err'; say.textContent = e.message; } finally { busy = false; }
  }
  const drop = h('div', {className: 'drop', ondragover: e => { e.preventDefault(); drop.classList.add('over'); }, ondragleave: () => drop.classList.remove('over'), ondrop: e => { e.preventDefault(); drop.classList.remove('over'); run(e.dataTransfer.files[0]); }},
    h('p', {}, h('strong', {}, 'Drop the email here'), ' or ', h('button', {className: 'main', onclick: () => pick.click()}, 'Choose file'), pick), h('p', {className: 'soft'}, 'An .eml or .msg file. Ask for the original file: a forwarded message loses who really sent it.'), say);
  return [head('Phishing email'), drop, h('details', {}, h('summary', {}, 'Paste the source instead'), h('p', {className: 'soft'}, 'In Gmail: More, Show original, Copy.'), src, h('p', {}, h('button', {onclick: () => run(src.value.trim())}, 'Check'))),
    h('p', {className: 'soft'}, 'The email is only read. No link is opened, no attachment is run and nothing is stored.'), res];
}

function result(r) {
  let lang = 'ar'; const txt = h('textarea', {rows: 24, dir: 'rtl', value: r.text.ar, 'aria-label': 'Warning text'}), box = (t, v, c) => h('div', {}, h('span', {className: 'soft'}, t), h('strong', {className: c || ''}, v));
  const real = r.findings.filter(f => f.level !== 'low'), row = (k, v) => v && [h('dt', {}, k), h('dd', {}, v)];
  const open = act(async () => {
    const lines = [`Subject: ${r.subject}`, `From: ${r.from_name} ${defang(r.from)}`, '', ...r.findings.map(f => `- ${safe(f.say)}`), '', 'To block:', ...r.block.map(b => `- ${b[0]}: ${defang(b[1])}`)];
    const c = await api('case', {title: `Phishing: ${r.subject || r.from}`.slice(0, 200), summary: lines.join('\n').slice(0, 20000), priority: r.verdict === 'bad' ? 'high' : 'medium'}); toast('Case opened'); go('case', {id: c.id});
  });
  return [h('section', {className: 'after'}, h('div', {className: 'head'}, h('h2', {}, r.subject || '(no subject)'), h('button', {onclick: open}, 'Open a case')),
      h('div', {className: 'verdict'}, box('Result', ...VERDICT[r.verdict]), box('Links', fmt(r.links.length)), box('Attachments', fmt(r.files.length)), r.imitates.length > 0 && box('Pretends to be', r.imitates.join(', '))),
      h('dl', {}, row('Shown sender', `${r.from_name} <${r.from}>`), row('Replies go to', r.reply_to), row('Sent to', r.to.join(', ')), row('Date', r.sent && when(r.sent)), row('Sender check', Object.entries(r.auth).map(([k, v]) => `${k.toUpperCase()} ${v}`).join(', ') || 'No result in this email'))),
    h('section', {className: 'after'}, h('h2', {}, 'Findings'), table(['Level', 'What we found'], r.findings.map(f => [h('span', {className: f.level === 'high' ? 'high' : f.level === 'mid' ? 'mid' : 'soft'}, LEVEL[f.level]), h('div', {className: 'wrap'}, safe(f.say))]), 'Nothing found.'), !real.length && h('p', {className: 'soft'}, 'That is not proof that the email is safe. Confirm by phone if it asks for money or a password.')),
    r.block.length > 0 && h('section', {className: 'after'}, h('div', {className: 'head'}, h('h2', {}, 'To block'), copy(() => r.block.map(b => b[1]).join('\n'), 'Copy for mail and firewall')), h('ul', {className: 'signs'}, r.block.map(b => h('li', {}, h('b', {}, {url: 'Link', domain: 'Domain', email: 'Sender', sha256: 'File', ipv4: 'Address'}[b[0]] + ': '), h('span', {className: 'wrap'}, defang(b[1])))))),
    r.links.length > 0 && h('section', {className: 'after'}, h('h2', {}, 'Links'), table(['Opens', 'Text shown', 'Found in'], r.links.slice(0, 60).map(l => [h('div', {className: 'wrap'}, h('strong', {}, defang(l.host)), h('code', {}, defang(l.url))), safe(l.shown), l.where]), '')),
    r.files.length > 0 && h('section', {className: 'after'}, h('h2', {}, 'Attachments'), table(['Name', 'Size', 'SHA-256'], r.files.map(f => [h('strong', {className: 'wrap'}, f.name), size(f.size), [h('code', {}, f.sha256), out('https://www.virustotal.com/gui/file/' + f.sha256, 'Look up on VirusTotal')]]), ''), h('p', {className: 'soft'}, 'The look-up sends only the fingerprint, not the file.')),
    r.path.length > 0 && h('section', {className: 'after'}, h('h2', {}, 'Way through the internet'), table(['#Step', 'From', 'Address', 'Received by', 'Time'], r.path.map((p, i) => [i + 1, p.from, p.ip, p.by, p.time]), ''), h('p', {className: 'soft'}, 'Attackers can invent the first steps. Trust only the lines that your own mail server added, at the end.')),
    r.body && h('details', {}, h('summary', {}, 'Text of the email'), h('p', {className: 'wrap', dir: 'auto'}, safe(r.body))),
    h('section', {className: 'after'}, h('div', {className: 'head'}, h('h2', {}, 'Warning to send'), h('div', {className: 'filters noprint'}, select('Language', [['ar', 'العربية'], ['en', 'English']], 'ar', v => { r.text[lang] = txt.value; lang = v; txt.dir = v === 'ar' ? 'rtl' : 'ltr'; txt.value = r.text[v]; }), copy(() => txt.value, 'Copy text'))), h('p', {className: 'soft'}, 'Read it and correct it, then send it yourself.'), txt)].filter(Boolean);
}
