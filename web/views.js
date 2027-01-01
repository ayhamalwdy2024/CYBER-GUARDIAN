'use strict';
const ICONS = {
  dashboard: '<path d="M3 11 12 4l9 7v9H3z"/><path d="M9 20v-6h6v6"/>',
  devices: '<rect x="3" y="4" width="13" height="10" rx="1"/><path d="M6 18h7"/><rect x="17" y="9" width="5" height="11" rx="1"/>',
  cameras: '<path d="m3 8 13-3 2 6-13 3z"/><path d="m8 13 2 5H4M18 8l3 1"/>',
  monitor: '<path d="M2 12h5l3-8 4 16 3-8h5"/>',
  security: '<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>',
  alerts: '<path d="M6 16V10a6 6 0 0 1 12 0v6l2 2H4zM10 21h4"/>',
  reports: '<path d="M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6"/>',
  settings: '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
  help: '<path d="M12 3v11m-4-4 4 4 4-4M4 20h16"/>',
  about: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>', next: '<path d="m9 5 7 7-7 7"/>', close: '<path d="m6 6 12 12M18 6 6 18"/>',
};
const icon = (name, cls = '') => `<svg class="ico ${cls}" viewBox="0 0 24 24" aria-hidden="true">${ICONS[name]}</svg>`;
const ROUTES = ['dashboard', 'devices', 'cameras', 'monitor', 'security', 'alerts', 'reports', 'settings', 'help', 'about'];

const btn = (act, label, cls = '', extra = '') => `<button type="button" class="btn ${cls}" data-act="${act}" ${extra}>${label}</button>`;
const card = (title, body, cls = '', more = '') => `<section class="card ${cls}"><div class="cardhead"><h2>${th(title)}</h2>${more}</div>${body}</section>`;
const link = route => `<a class="more" href="#${route}">${th('act.viewall')}${icon('next', 'flip')}</a>`;
const empty = (title, body, action = '') => `<div class="empty"><h3>${th(title)}</h3><p>${th(body)}</p>${action}</div>`;
const sev = s => `<span class="tag ${s}">${th(`sev.${s}`)}</span>`;
const known = d => `<span class="tag ${d.known ? 'ok' : 'medium'}">${th(d.known ? 'dev.known' : 'dev.new')}</span>`;
const online = d => `<span class="tag ${d.online ? 'ok' : ''}">${th(d.online ? 'dev.online' : 'dev.offline')}</span>`;
const mine = d => d.self ? `<span class="tag self">${th('dev.self')}</span>` : '';
/* The second hex digit shows an address the device made up itself. */
const hidden = d => !d.self && /^.[26AE]/.test(d.mac);
const vendor = d => hidden(d) ? `<span class="muted">${th('dev.private')}</span>` : value(d.vendor);
const connected = s => s.devices.filter(d => d.online);
/* This computer first, then connected devices, each in address order. */
const sorted = s => [...s.devices].sort((a, b) => b.self - a.self || b.online - a.online);
const selfLine = s => s.self?.ip ? `<p class="selfline">${icon('devices')}<span>${th('dev.self.line', { name: s.self.name })} <small>${bdi(s.self.ip)}</small></span></p>` : '';
const clock = seconds => new Intl.DateTimeFormat(I18N.current.locale, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).format(new Date(seconds * 1000));
const watchLine = s => !s.settings.watch ? th('dev.watch.off') : s.checked ? th('dev.watch', { time: clock(s.checked) }) : '';
const services = d => d.ports.length ? `<span class="chips">${[...new Set(d.ports.map(p => p.service))].slice(0, 4).map(s => `<span class="chip">${bdi(s)}</span>`).join('')}</span>`
  : `<span class="muted">${th('dev.noports')}</span>`;
const value = v => v ? bdi(v) : `<span class="muted">${th('dev.novalue')}</span>`;
const level = s => s.score === null ? 'none' : s.findings.some(f => f.severity === 'high') ? 'high' : s.score < 85 ? 'medium' : 'low';
const scanButton = s => s.scan.running ? btn('stop', th('act.stop'), 'line') : btn('scan', th('act.scan'), 'gold');
const levelClass = { none: 'muted', low: 'good', medium: 'warn', high: 'bad' };
/* Number and unit are one phrase: the unit follows the number in every language. */
const measure = ([n, unit]) => `<b>${n}</b> <span>${esc(unit)}</span>`;

function table(heads, rows) {
  return `<table><thead><tr>${heads.map(h => `<th scope="col">${h ? th(h) : ''}</th>`).join('')}</tr></thead><tbody>${rows.map(r =>
    `<tr>${r.map((c, i) => `<td${heads[i] ? ` data-l="${esc(t(heads[i]))}"` : ''}>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
}
const progress = s => s.scan.running ? `<div class="progress" role="status"><div><span>${th(`scan.${s.scan.phase || 'discover'}`)}</span>
  <span id="scantext">${th('scan.progress', { done: num(s.scan.done), total: num(s.scan.total) })}</span></div>
  <div class="track"><div id="scanbar" style="width:${s.scan.total ? 100 * s.scan.done / s.scan.total : 0}%"></div></div></div>` : '';
const findingItem = f => `<li><button type="button" class="row" data-act="device" data-ip="${esc(f.ip)}">${sev(f.severity)}
  <span class="grow"><strong>${th(`find.${f.code}.title`)}</strong><small>${bdi(f.port ? `${f.ip}:${f.port}` : f.ip)}</small></span>${icon('next', 'flip')}</button></li>`;
const trafficBox = tall => `<div class="legend"><span class="k down">${th('traffic.down')}</span><span class="k up">${th('traffic.up')}</span></div>
  <div class="chart ${tall ? 'tall' : ''}" id="chart" role="img" aria-label="${esc(t('traffic.chart'))}"></div>`;

const VIEWS = {
  dashboard(s) {
    const lv = level(s), p = s.ports, sum = p.open + p.closed + p.filtered;
    const status = s.scan.running ? 'scanning' : s.online ? 'ready' : 'offline';
    const counts = {};
    connected(s).forEach(d => new Set(d.ports.map(x => x.service)).forEach(n => { counts[n] = (counts[n] || 0) + 1; }));
    const top = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 5);
    const strip = `<div class="strip">
      <div><span>${th('dash.status')}</span><b class="${status === 'offline' ? 'bad' : 'good'}">${th(`dash.status.${status}`)}</b></div>
      <div><span>${th('dash.devices')}</span><b>${num(connected(s).length)}</b></div>
      <div><span>${th('dash.openports')}</span><b>${num(p.open)}</b></div>
      <div><span>${th('dash.level')}</span><b class="${levelClass[lv]}">${th(`level.${lv}`)}</b></div>${scanButton(s)}</div>${progress(s)}`;
    const none = empty('dash.empty', 'dash.empty.body');
    return selfLine(s) + strip + `<div class="grid">
      ${card('dash.ports', sum ? ring(p, sum) : none, 'c1')}
      ${card('dash.traffic', trafficBox(), 'c2', link('monitor'))}
      ${card('dash.services', top.length ? `<div class="bars">${top.map(([n, c]) => `<div><span>${bdi(n)}</span>
        <div class="track"><div style="width:${100 * c / connected(s).length}%"></div></div><b>${esc(plural('count.devices', c))}</b></div>`).join('')}</div>` : none, 'c1')}
      ${card('dash.recent', connected(s).length ? `<ul class="list">${connected(s).sort((a, b) => b.first - a.first || a.known - b.known).slice(0, 4).map(d => `<li><button type="button" class="row" data-act="device" data-ip="${esc(d.ip)}">
        <span class="grow"><strong>${bdi(d.hostname || d.ip)}</strong><small>${th(`type.${d.type}`)}${d.hostname ? ` · ${bdi(d.ip)}` : ''}</small></span>${d.self ? mine(d) : known(d)}</button></li>`).join('')}</ul>` : none, 'c1', link('devices'))}
      ${card('dash.alerts', s.findings.length ? `<ul class="list">${s.findings.slice(0, 4).map(findingItem).join('')}</ul>`
        : s.score === null ? none : empty('sec.none', 'sec.none.body'), 'c2', link('security'))}
      ${card('dash.stats', '<div id="totals" class="totals"></div>', 'c1')}</div>`;
  },

  devices(s) {
    const q = UI.query.trim().toLowerCase();
    const list = sorted(s).filter(d => !q || [d.ip, d.hostname, d.vendor, d.mac, t(`type.${d.type}`)].some(v => v.toLowerCase().includes(q)));
    const d = UI.draft;
    return `<p class="lead">${th('dev.lead')}</p>${selfLine(s)}
      ${card('set.scan', `<div class="form two">
        <label for="range">${th('dev.range')}<input id="range" data-draft="range" dir="ltr" value="${esc(d.range)}" placeholder="192.168.1.0/24" autocomplete="off" spellcheck="false">
        <small>${th('dev.range.hint', { example: '192.168.1.0/24' })}</small></label>
        <label for="profile">${th('dev.profile')}<select id="profile" data-draft="profile">${['quick', 'full'].map(p =>
          `<option value="${p}" ${d.profile === p ? 'selected' : ''}>${th(`dev.profile.${p}`, { n: num(s.profiles[p]) }).replace(/<\/?bdi[^>]*>/g, '')}</option>`).join('')}</select></label></div>
        <div class="actions">${scanButton(s)}${s.history[0] ? `<span class="muted">${th('scan.last', { time: when(s.history[0].time) })}</span>` : ''}</div>${progress(s)}`)}
      ${card('rep.devices', s.devices.length ? `<p class="muted watch" id="checked">${watchLine(s)}</p><input id="query" type="search" class="search" value="${esc(UI.query)}" placeholder="${esc(t('dev.search'))}" aria-label="${esc(t('dev.search'))}">
        ${list.length ? table(['dev.name', 'dev.ip', 'dev.type', 'dev.vendor', 'dev.services', 'dev.status', ''], list.map(x => [
          x.hostname ? bdi(x.hostname) : `<span class="muted">${th('dev.noname')}</span>`, `<span class="ip">${bdi(x.ip)}</span>`, th(`type.${x.type}`), vendor(x), services(x),
          `<span class="stack">${online(x)}${x.self ? mine(x) : known(x)}${x.online ? '' : `<small>${th('dev.since', { time: when(x.last) })}</small>`}</span>`,
          btn('device', th('act.details'), 'small', `data-ip="${esc(x.ip)}"`)])) : `<p class="muted">${th('dev.nomatch')}</p>`}`
        : empty('dash.empty', 'dash.empty.body'), '', `<span class="muted">${esc(plural('count.devices', connected(s).length))}</span>`)}`;
  },

  cameras(s) {
    const cams = s.devices.filter(d => d.camera);
    return `<p class="lead">${th('cam.lead')}</p>${s.score === null ? empty('dash.empty', 'dash.empty.body', scanButton(s)) + progress(s)
      : !cams.length ? empty('cam.none', 'cam.none.body') : `<p class="count">${esc(plural('count.cameras', cams.length))}</p><div class="cams">${cams.map(d => `<section class="card">
        <div class="cardhead"><h2>${bdi(d.hostname || d.ip)}</h2>${d.online ? '' : online(d)}${known(d)}</div><p class="${d.camera.confidence === 'high' ? 'gold' : 'warn'}">${th(`cam.conf.${d.camera.confidence}`)}</p>
        <h3>${th('cam.why')}</h3><ul class="dots">${d.camera.evidence.map(e => `<li>${th(`cam.ev.${e.code}`, e.params)}</li>`).join('')}</ul>
        ${btn('device', th('act.details'), 'small', `data-ip="${esc(d.ip)}"`)}</section>`).join('')}</div><p class="muted">${th('cam.none.body')}</p>`}`;
  },

  monitor(s) {
    return `<p class="lead">${th('mon.lead')}</p>
      ${card('dash.traffic', trafficBox(true), '', btn('pause', th(UI.paused ? 'act.resume' : 'act.pause'), 'small'))}
      ${card('dash.stats', '<div id="totals" class="totals wide"></div>')}
      ${card('mon.history', s.history.length ? table(['mon.time', 'dash.devices', 'dash.openports', 'mon.score', 'mon.duration'], s.history.slice(0, 15).map(h =>
        [bdi(when(h.time)), num(h.devices), num(h.open), num(h.score), th('unit.sec', { n: num(h.duration, 1) })])) : empty('dash.empty', 'dash.empty.body'))}`;
  },

  security(s) {
    if (s.score === null) return `<p class="lead">${th('sec.lead')}</p>${empty('dash.empty', 'dash.empty.body', scanButton(s))}${progress(s)}`;
    const lv = level(s), list = s.findings.filter(f => UI.filter === 'all' || f.severity === UI.filter);
    return `<div class="score"><div class="dial ${levelClass[lv]}" style="--v:${s.score}"><b>${num(s.score)}</b><span>${th('sec.score.of')}</span></div>
      <div><h2>${th('dash.level')}: <span class="${levelClass[lv]}">${th(`level.${lv}`)}</span></h2><p>${th('sec.lead')}</p></div></div>
      <div class="filters" role="group" aria-label="${esc(t('sec.severity'))}">${['all', 'high', 'medium', 'low', 'info'].map(f =>
        `<button type="button" id="f-${f}" data-act="filter" data-f="${f}" aria-pressed="${UI.filter === f}">${th(f === 'all' ? 'sec.all' : `sev.${f}`)}
        <b>${num(f === 'all' ? s.findings.length : s.findings.filter(x => x.severity === f).length)}</b></button>`).join('')}</div>
      ${list.map(f => `<section class="finding ${f.severity}"><div class="cardhead"><h2>${th(`find.${f.code}.title`)}</h2>${sev(f.severity)}</div>
        <p>${th(`find.${f.code}.desc`)}</p><p><strong>${th('sec.fix')}:</strong> ${th(`find.${f.code}.fix`)}</p>
        ${btn('device', bdi(f.port ? `${f.ip}:${f.port}` : f.ip) + icon('next', 'flip'), 'small', `data-ip="${esc(f.ip)}"`)}</section>`).join('') || empty('sec.none', s.findings.length ? 'sec.none' : 'sec.none.body')}`;
  },

  alerts(s) {
    if (!s.notes.length) return empty('note.empty', 'note.empty.body');
    const unread = s.notes.filter(n => !n.read).length;
    return `<div class="actions"><span class="count">${esc(plural('count.unread', unread))}</span>
      ${unread ? btn('read', th('act.readall'), 'small') : ''}${btn('clearnotes', th('act.clearalerts'), 'small')}</div>
      <section class="card"><ul class="list notes">${s.notes.map(n => `<li class="${n.read ? '' : 'unread'}">${sev(n.level)}
        <span class="grow"><strong>${th(`note.${n.code}`, n.params)}</strong><small>${bdi(when(n.time))}</small></span></li>`).join('')}</ul></section>`;
  },

  reports(s) {
    const off = s.score === null;
    const item = k => `<section class="card export"><h2>${th(`rep.${k}`)}</h2><p>${th(`rep.${k}.body`)}</p><div class="actions">
      ${window.PREVIEW ? '' : btn('export', th('rep.export'), 'gold', `data-kind="${k}" ${off ? 'disabled' : ''}`)}${btn('preview', th('act.preview'), window.PREVIEW ? 'gold' : '', `data-kind="${k}" ${off ? 'disabled' : ''}`)}</div></section>`;
    return `<p class="lead">${th('rep.lead')}</p>${off ? `<p class="notice">${th('err.nodata')}</p>` : ''}<div class="cams three">${['pdf', 'csv', 'json'].map(item).join('')}</div>
      ${window.PREVIEW ? `<p class="muted">${th('rep.previewnote')}</p>` : ''}`;
  },

  settings(s) {
    const d = UI.draft;
    return card('set.lang', `<div class="langs" role="group" aria-label="${esc(t('set.lang'))}">${I18N.languages.map(l =>
        `<button type="button" id="set-${l.code}" data-act="lang" data-lang="${l.code}" lang="${l.code}" aria-pressed="${l === I18N.current}">${l.name}</button>`).join('')}</div><p class="muted">${th('set.lang.hint')}</p>`)
      + card('set.scan', `<div class="form"><label for="timeout">${th('set.timeout')}<select id="timeout" data-draft="timeout">${[300, 600, 1000, 2000].map(v =>
        `<option value="${v}" ${+d.timeout === v ? 'selected' : ''}>${esc(t('unit.ms', { n: num(v) }))}</option>`).join('')}</select><small>${th('set.timeout.hint')}</small></label>
        <label class="check" for="watch"><input type="checkbox" id="watch" data-draft="watch" ${d.watch ? 'checked' : ''}><span>${th('set.watch')}<small>${th('set.watch.hint')}</small></span></label>
        ${window.PREVIEW ? '' : `<label class="check" for="demo"><input type="checkbox" id="demo" data-draft="demo" ${d.demo ? 'checked' : ''}><span>${th('set.demo')}<small>${th('set.demo.hint')}</small></span></label>`}</div>
        <div class="actions">${btn('save', th('act.save'), 'gold')}</div>`)
      + (s.portable ? card('set.icons', `<p>${th('set.icons.hint')}</p><div class="actions">${btn('icons', th('act.icons'), '', 'data-v="1"')}${btn('icons', th('act.noicons'))}</div>`) : '')
      + card('set.data', `<p>${th('set.data.hint')}</p>${btn('askclear', th('act.clear'), 'danger')}`);
  },

  help(s) {
    if (s.portable) return `<p class="lead">${th('help.portable')}</p><section class="card"><h2>${bdi('Windows')}</h2>
      <ul class="dots"><li>${th('help.portable.icons')}</li><li>${th('help.portable.close')}</li><li>${th('help.portable.warn')}</li><li>${th('help.portable.data')}</li></ul></section>`;
    const code = c => `<pre dir="ltr"><code>${esc(c)}</code></pre>`;
    return `<p class="lead">${th('help.lead')}</p><p>${th('help.unpack')}</p>
      <div class="cams">${[['Windows', 'windows', ''], ['Linux / Kali / macOS', 'linux', 'python3 app.py'], ['Termux', 'termux', 'pkg install python\npython app.py']].map(([name, key, cmd]) =>
        `<section class="card"><h2>${bdi(name)}</h2><p>${th(`help.${key}`)}</p>${cmd ? code(cmd) : ''}</section>`).join('')}
      <section class="card"><h2>${th('help.step.open')}</h2><p>${th('help.open')}</p>${code('http://127.0.0.1:8787')}<p>${th('help.stop')}</p></section></div>`;
  },

  about(s) {
    return `<section class="card about">${LOGO}<h2>${bdi('CYBER GUARDIAN')}</h2><p class="muted">${th('about.version', { v: s.version })}</p><p>${th('about.body')}</p>
      <p class="credit">${th('about.credit', { name: 'Ayham Alwdy' })}<br><a href="https://ayhamalwdy.online/" target="_blank" rel="noopener">${bdi('ayhamalwdy.online')}</a></p></section>
      ${card('about.limits', `<ul class="dots"><li>${th('about.limit1')}</li><li>${th('about.limit2')}</li><li>${th('about.limit3')}</li></ul>`)}<p class="muted">${th('about.fonts')}</p>`;
  },
};

const LOGO = `<svg class="logo" viewBox="0 0 48 52" aria-hidden="true"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#fff0b8"/><stop offset=".5" stop-color="#d2a53c"/><stop offset="1" stop-color="#8d6820"/></linearGradient></defs>
  <path fill="none" stroke="url(#g)" stroke-width="3" d="M24 3 5 10v14c0 12 7 20 19 25 12-5 19-13 19-25V10z"/><path fill="url(#g)" d="M24 13a11 11 0 1 0 10.5 14H29a6 6 0 1 1 0-6h5.5A11 11 0 0 0 24 13z"/></svg>`;

function ring(p, sum) {
  const R = 52, C = 2 * Math.PI * R, parts = [['open', p.open], ['closed', p.closed], ['filtered', p.filtered]];
  let at = 0;
  const arcs = parts.map(([k, n]) => {
    const len = C * n / sum, arc = `<circle class="arc ${k}" r="${R}" cx="70" cy="70" stroke-dasharray="${Math.max(0, len - 3)} ${C}" stroke-dashoffset="${-at}"/>`;
    at += len; return n ? arc : '';
  }).join('');
  // The ring fills in reading direction, so it runs the other way in Arabic.
  return `<div class="ring"><div class="dialbox"><svg viewBox="0 0 140 140" aria-hidden="true"><g transform="${I18N.rtl ? 'translate(140 0) scale(-1 1) ' : ''}rotate(-90 70 70)">${arcs}</g></svg>
    <div><b>${num(p.open)}</b><span>${th('port.open')}</span></div></div><dl>${parts.map(([k, n]) => `<div><dt class="k ${k}">${th(`port.${k}`)}</dt><dd>${num(n)}</dd></div>`).join('')}</dl></div>`;
}

function drawTraffic() {
  const box = document.getElementById('chart'), totals = document.getElementById('totals');
  const list = UI.traffic, last = list[list.length - 1];
  if (totals) {
    const cell = (label, html) => `<div><span>${th(label)}</span><div class="measure">${html}</div></div>`;
    totals.innerHTML = UI.trafficOff ? `<p class="muted">${th('err.traffic')}</p>` : !UI.counters ? `<p class="muted">${th('traffic.waiting')}</p>`
      : cell('traffic.received', measure(size(UI.counters.rx))) + cell('traffic.sent', measure(size(UI.counters.tx)))
        + (last ? cell('traffic.peak', measure(speed(Math.max(...list.map(x => x.rx))))) + cell('traffic.packets', `<b>${num(last.packets)}</b>`) : '');
  }
  if (!box) return;
  if (UI.trafficOff || list.length < 2) { box.innerHTML = `<p class="muted">${th(UI.trafficOff ? 'err.traffic' : 'traffic.waiting')}</p>`; return; }
  const w = box.clientWidth, h = box.clientHeight, top = 12, bottom = 26, axis = I18N.rtl ? 112 : 88, max = Math.max(1000, ...list.map(x => Math.max(x.rx, x.tx))) * 1.12;
  // Time runs in reading direction: newest at the right in English and German, at the left in Arabic.
  const rtl = I18N.rtl, flip = x => rtl ? w - x : x, X = i => flip(axis + (w - axis - 8) * (59 - (list.length - 1 - i)) / 59);
  const Y = v => top + (h - top - bottom) * (1 - v / max);
  const path = k => list.map((d, i) => `${i ? 'L' : 'M'}${X(i).toFixed(1)} ${Y(d[k]).toFixed(1)}`).join('');
  const grid = [0, 0.5, 1].map(f => { const v = max * f / 1.12;
    return `<line x1="${flip(axis)}" x2="${flip(w - 8)}" y1="${Y(v)}" y2="${Y(v)}"/><text x="${flip(axis - 8)}" y="${Y(v) + 4}" text-anchor="end">${esc(speed(v).join('\u00a0'))}</text>`; }).join('');
  const label = (s, anchor) => `<text x="${flip(axis + (w - axis - 8) * (60 - s) / 60)}" y="${h - 6}" text-anchor="${anchor}">${esc(s ? t('traffic.ago', { n: num(s) }) : t('traffic.now'))}</text>`;
  // text-anchor follows the text direction, so "start" and "end" stay correct in Arabic.
  box.innerHTML = `<svg width="${w}" height="${h}" direction="${I18N.current.dir}"><defs><linearGradient id="area" x2="0" y2="1"><stop stop-color="#e3b94f" stop-opacity=".38"/><stop offset="1" stop-color="#e3b94f" stop-opacity="0"/></linearGradient></defs>
    <g class="axis">${grid}${label(60, 'start')}${label(30, 'middle')}${label(0, 'end')}</g>
    <path fill="url(#area)" d="${path('rx')}L${X(list.length - 1)} ${Y(0)}L${X(0)} ${Y(0)}Z"/><path class="line down" d="${path('rx')}"/><path class="line up" d="${path('tx')}"/></svg>`;
}

const DIALOGS = {
  consent: () => `<h2>${th('dlg.scan.title')}</h2><p>${th('dlg.scan.body')}</p><div class="actions">${btn('consent', th('dlg.scan.ok'), 'gold')}${btn('close', th('act.cancel'))}</div>`,
  clear: () => `<h2>${th('dlg.clear.title')}</h2><p>${th('dlg.clear.body')}</p><div class="actions">${btn('clear', th('dlg.clear.ok'), 'danger')}${btn('close', th('act.cancel'))}</div>`,
  device(s, { ip }) {
    const d = s.devices.find(x => x.ip === ip);
    if (!d) return `<p>${th('dev.nomatch')}</p>${btn('close', th('act.close'))}`;
    const fs = s.findings.filter(f => f.ip === ip);
    const facts = [['dev.ip', bdi(d.ip)], ['dev.name', value(d.hostname)], ['dev.type', th(`type.${d.type}`)], ['dev.vendor', vendor(d)], ['dev.mac', value(d.mac)],
      ['dev.rtt', d.rtt === null ? value('') : th('unit.ms', { n: num(d.rtt, 1) })], ['dev.first', bdi(when(d.first))], ['dev.last', bdi(when(d.last))]];
    return `<div class="cardhead"><h2>${th('dev.info')}</h2>${online(d)}${d.self ? mine(d) : known(d)}<button type="button" class="iconbtn" data-act="close" aria-label="${esc(t('act.close'))}">${icon('close')}</button></div>
      <dl class="facts">${facts.map(([k, v]) => `<div><dt>${th(k)}</dt><dd>${v}</dd></div>`).join('')}</dl>${hidden(d) ? `<p class="muted hint">${th('dev.private.hint')}</p>` : ''}
      <h3>${th('dev.ports')}</h3>${d.ports.length ? `<p class="chips">${d.ports.map(p => `<span class="chip">${bdi(`${p.port} ${p.service}`)}</span>`).join('')}</p>` : `<p class="muted">${th('dev.noports')}</p>`}
      <h3>${th('dev.findings')}</h3>${fs.length ? fs.map(f => `<div class="mini">${sev(f.severity)}<div><strong>${th(`find.${f.code}.title`)}</strong><p>${th(`find.${f.code}.fix`)}</p></div></div>`).join('') : `<p class="muted">${th('sec.none')}</p>`}
      ${d.self ? '' : `<div class="actions">${btn('known', th(d.known ? 'act.untrust' : 'act.trust'), 'gold', `data-ip="${esc(ip)}" data-v="${d.known ? '' : '1'}"`)}</div>`}`;
  },
  preview(s, { kind }) {
    return `<div class="cardhead"><h2>${th(`rep.${kind}`)}</h2><button type="button" class="iconbtn" data-act="close" aria-label="${esc(t('act.close'))}">${icon('close')}</button></div>
      ${kind === 'pdf' ? `<iframe id="paper" title="${esc(t('rep.title'))}"></iframe>` : `<textarea id="text" readonly dir="${kind === 'json' ? 'ltr' : I18N.current.dir}" aria-label="${esc(t(`rep.${kind}`))}">${esc(Report[kind](s))}</textarea>`}
      <div class="actions">${kind !== 'pdf' ? btn('copy', th('act.copy'), 'gold') : window.PREVIEW ? '' : btn('print', th('act.print'), 'gold')}</div>`;
  },
};
