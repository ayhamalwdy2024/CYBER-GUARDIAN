'use strict';
const UI = { route: 'dashboard', data: null, draft: {}, query: '', filter: 'all', dialog: null, menu: false,
  paused: false, traffic: [], counters: null, trafficOff: false, offline: false };
const $ = id => document.getElementById(id);
const demoOn = () => window.PREVIEW || UI.server?.settings.demo;

async function request(path, body) {
  let response;
  try {
    response = await fetch(`/api/${path}`, { method: body ? 'POST' : 'GET', body: body && JSON.stringify(body),
      headers: { 'X-Token': document.documentElement.dataset.token } });
  } catch { throw { error: 'server', params: {} }; }
  if (!response.ok) throw await response.json().catch(() => ({ error: 'unknown', params: {} }));
  return path === 'pdf' ? response.blob() : response.json();
}

const previewSettings = { range: '', profile: 'quick', timeout: 600, demo: true, consent: false, watch: true };
/* Settings always go to the app. Everything else is simulated while sample data is on. */
async function call(path, body) {
  if (window.PREVIEW) {
    if (path === 'settings') Object.assign(previewSettings, body);
  } else if (!demoOn() || path === 'settings' || path === 'state') {
    UI.server = await request(path, body);
  }
  if (demoOn()) {
    Demo.run(path, body);
    UI.data = structuredClone({ ...Demo.state, settings: window.PREVIEW ? previewSettings : UI.server.settings, portable: UI.server?.portable });
  } else UI.data = UI.server;
}

function toast(key, params, bad) {
  const el = $('toast');
  el.innerHTML = `<div class="${bad ? 'badtoast' : ''}">${th(key, params)}</div>`;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { el.textContent = ''; }, 5000);
}
const fail = e => toast(e?.error ? `err.${e.error}` : 'err.unknown', e?.params || {}, true);

function renderShell() {
  const focus = document.activeElement?.id;
  document.title = `${t(`nav.${UI.route}`)} · Cyber Guardian`;
  const unread = UI.data.notes.filter(n => !n.read).length;
  $('shell').innerHTML = `<a class="skip" href="#main">${th('app.skip')}</a><header>
    <button type="button" id="menu" class="iconbtn" data-act="menu" aria-expanded="${UI.menu}" aria-label="${esc(t('app.menu'))}">${icon('menu')}</button>
    <a class="brand" href="#dashboard">${LOGO}<span><bdi dir="ltr">CYBER GUARDIAN</bdi><small>${th('app.tagline')}</small></span></a>
    <div class="switch" role="group" aria-label="${esc(t('app.language'))}">${I18N.languages.map(l => `<button type="button" id="lang-${l.code}" data-act="lang" data-lang="${l.code}" lang="${l.code}"
      title="${l.name}" aria-label="${l.name}" aria-pressed="${l === I18N.current}">${l.short}</button>`).join('')}</div>
    <a class="iconbtn bell" href="#alerts" aria-label="${esc(`${t('nav.alerts')}: ${plural('count.unread', unread)}`)}">${icon('alerts')}${unread ? `<b>${num(unread)}</b>` : ''}</a></header>
    <nav class="${UI.menu ? 'open' : ''}" aria-label="${esc(t('nav.main'))}">${ROUTES.map(r => `<a href="#${r}" ${r === UI.route ? 'aria-current="page"' : ''}>${icon(r)}<span>${th(`nav.${r}`)}</span></a>`).join('')}</nav>
    <main id="main" tabindex="-1">${UI.offline ? `<p class="notice badtoast">${th('err.server')}</p>` : ''}${demoOn() ? `<p class="notice">${th('app.demo')}</p>` : ''}
    <h1>${th(`nav.${UI.route}`)}</h1><div id="view"></div></main>`;
  if (focus && $('shell').contains($(focus))) $(focus).focus({ preventScroll: true });
  renderView();
}

/* Redraws the page content and puts the cursor back where it was. */
function renderView() {
  const a = document.activeElement, id = $('view').contains(a) && a.id, at = id && a.type !== 'checkbox' ? a.selectionStart : null;
  $('view').innerHTML = VIEWS[UI.route](UI.data);
  if (id && $(id)) {
    $(id).focus({ preventScroll: true });
    if (at !== null && at !== undefined) try { $(id).setSelectionRange(at, at); } catch { /* not a text field */ }
  }
  drawTraffic();
}

function renderDialog() {
  const box = $('dialog');
  if (!UI.dialog) { if (box.open) box.close(); box.innerHTML = ''; return; }
  box.className = UI.dialog.name;
  box.innerHTML = DIALOGS[UI.dialog.name](UI.data, UI.dialog);
  if ($('paper')) $('paper').srcdoc = Report.html(UI.data);
  if (!box.open) box.showModal();
}
const open = (name, extra = {}) => { UI.dialog = { name, ...extra }; renderDialog(); };
const close = () => { UI.dialog = null; renderDialog(); };
const redraw = () => { renderShell(); if (UI.dialog) renderDialog(); };

function setLanguage(code) {
  I18N.use(code);
  redraw();
  $('toast').textContent = '';
  if (!window.PREVIEW) request('settings', { language: code }).then(s => { UI.server = s; }).catch(fail);
}

async function startScan() {
  await call('settings', { range: UI.draft.range, profile: UI.draft.profile, consent: true });
  await call('scan', {});
  redraw();
  poll();
}

async function exportFile(kind) {
  const types = { csv: 'text/csv;charset=utf-8', json: 'application/json' };
  const blob = kind === 'pdf' ? await request('pdf', { html: Report.html(UI.data) }) : new Blob([Report[kind](UI.data)], { type: types[kind] });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `${t('rep.filename')}.${kind}`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  toast('ok.exported');
}

const ACTIONS = {
  lang: el => setLanguage(el.dataset.lang),
  menu() { UI.menu = !UI.menu; renderShell(); },
  scan: () => UI.data.settings.consent ? startScan() : open('consent'),
  consent() { close(); return startScan(); },
  async stop() { await call('stop', {}); redraw(); },
  device: el => open('device', { ip: el.dataset.ip }),
  async known(el) { await call('known', { ip: el.dataset.ip, known: !!el.dataset.v }); redraw(); },
  async read() { await call('read', {}); redraw(); },
  async clearnotes() { await call('clearnotes', {}); redraw(); },
  askclear: () => open('clear'),
  async clear() { close(); await call('clear', {}); redraw(); toast('ok.cleared'); },
  async save() {
    await call('settings', { timeout: +UI.draft.timeout, demo: !!UI.draft.demo, watch: !!UI.draft.watch });
    UI.traffic = []; UI.counters = null; UI.previous = null;
    await call('state'); redraw(); toast('ok.saved');
  },
  async icons(el) {
    UI.server = await request('icons', { on: !!el.dataset.v });
    toast(el.dataset.v ? 'ok.icons' : 'ok.noicons');
  },
  filter(el) { UI.filter = el.dataset.f; renderView(); },
  pause() { UI.paused = !UI.paused; renderView(); },
  async export(el) {
    try { el.disabled = true; await exportFile(el.dataset.kind); }
    catch (e) { if (e?.error === 'pdf') open('preview', { kind: 'pdf' }); throw e; }
    finally { el.disabled = false; }
  },
  preview: el => open('preview', { kind: el.dataset.kind }),
  async copy() {
    try { await navigator.clipboard.writeText($('text').value); close(); toast('ok.copied'); }
    catch { $('text').select(); close(); toast('err.copy', {}, true); }
  },
  print: () => $('paper').contentWindow.print(),
  close,
};
document.addEventListener('click', async e => {
  const el = e.target.closest('[data-act]');
  if (el) { try { await ACTIONS[el.dataset.act](el); } catch (error) { fail(error); } return; }
  if (UI.menu && !e.target.closest('nav')) { UI.menu = false; renderShell(); }
});
document.addEventListener('input', e => {
  const key = e.target.dataset.draft;
  if (key) UI.draft[key] = e.target.type === 'checkbox' ? e.target.checked : e.target.value;
  if (e.target.id === 'query') { UI.query = e.target.value; renderView(); }
});
$('dialog').addEventListener('close', () => { if (UI.dialog) { UI.dialog = null; $('dialog').innerHTML = ''; } });
document.addEventListener('keydown', e => { if (e.key === 'Escape' && UI.menu) { UI.menu = false; renderShell(); } });

function route() {
  const name = location.hash.slice(1);
  if (name === 'main') return;
  UI.route = ROUTES.includes(name) ? name : 'dashboard';
  UI.menu = false;
  renderShell();
  scrollTo(0, 0);
}
addEventListener('hashchange', route);
new ResizeObserver(() => drawTraffic()).observe(document.body);

async function poll() {
  clearTimeout(poll.timer);
  const before = UI.data, wasOffline = UI.offline;
  try { await call('state'); UI.offline = false; } catch { UI.offline = true; }
  const s = UI.data, strip = d => JSON.stringify({ ...d, checked: 0,
    scan: [d.scan.running, d.scan.phase], devices: d.devices.map(x => ({ ...x, last: 0 })) });
  if (wasOffline !== UI.offline || strip(before) !== strip(s)) redraw();
  else if ($('checked')) $('checked').innerHTML = watchLine(s);
  if (s.scan.running && $('scanbar')) {
    $('scanbar').style.width = `${s.scan.total ? 100 * s.scan.done / s.scan.total : 0}%`;
    $('scantext').innerHTML = th('scan.progress', { done: num(s.scan.done), total: num(s.scan.total) });
  }
  poll.timer = setTimeout(poll, s.scan.running ? 500 : 6000);
}

async function sample() {
  if (!UI.paused && !document.hidden) {
    try {
      const c = demoOn() ? Demo.counters() : (await request('traffic')).counters;
      UI.trafficOff = !c;
      const p = UI.previous;
      if (c && p && c.t > p.t && c.rx >= p.rx && c.tx >= p.tx) {
        const s = c.t - p.t;
        UI.traffic.push({ rx: (c.rx - p.rx) / s, tx: (c.tx - p.tx) / s, packets: (c.prx + c.ptx - p.prx - p.ptx) / s });
        UI.traffic = UI.traffic.slice(-60);
      }
      UI.previous = UI.counters = c;
      drawTraffic();
    } catch { /* poll() reports a stopped app */ }
  }
  setTimeout(sample, 1000);
}

(async () => {
  await I18N.load();
  I18N.use(I18N.saved());
  await call('state');
  UI.draft = { ...UI.data.settings };
  if (demoOn()) for (let i = 0; i < 46; i++) {  // start the sample chart with some history
    const c = Demo.counters(), p = UI.previous;
    if (p) UI.traffic.push({ rx: c.rx - p.rx, tx: c.tx - p.tx, packets: c.prx + c.ptx - p.prx - p.ptx });
    UI.previous = UI.counters = c;
  }
  route();
  poll();
  sample();
})();
