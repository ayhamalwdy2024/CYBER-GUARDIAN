'use strict';
/* Central translation system. Interface text lives only in locales/*.json. */
const I18N = {
  languages: [
    { code: 'en', name: 'English', short: 'EN', dir: 'ltr', locale: 'en-GB' },
    { code: 'ar', name: 'العربية', short: 'ع', dir: 'rtl', locale: 'ar-u-nu-latn' },
    { code: 'de', name: 'Deutsch', short: 'DE', dir: 'ltr', locale: 'de-DE' },
  ],
  dicts: {},
  current: null,

  async load() {
    await Promise.all(this.languages.map(async ({ code }) => {
      this.dicts[code] = window.PREVIEW_LOCALES ? window.PREVIEW_LOCALES[code]
        : await (await fetch(`/locales/${code}.json`)).json();
    }));
  },

  /* Saved on the server by the app, and in the browser as a second copy. */
  saved() {
    const server = document.documentElement.dataset.saved;
    if (this.languages.some(l => l.code === server)) return server;
    try { return localStorage.getItem('cg-language') || 'en'; } catch { return 'en'; }
  },

  use(code) {
    this.current = this.languages.find(l => l.code === code) || this.languages[0];
    const root = document.documentElement;
    root.lang = this.current.code;
    root.dir = this.current.dir;
    try { localStorage.setItem('cg-language', this.current.code); } catch { /* storage is optional */ }
  },
  get rtl() { return this.current.dir === 'rtl'; },
};

const esc = v => String(v ?? '').replace(/[&<>"']/g, c =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/* Technical values keep their own direction inside an Arabic sentence. */
const bdi = v => `<bdi dir="${/[\u0590-\u08ff]/.test(v) ? 'rtl' : 'ltr'}">${esc(v)}</bdi>`;

function template(key) {
  return I18N.dicts[I18N.current.code][key] ?? I18N.dicts.en[key] ?? key;
}
const fill = (key, params, wrap) =>
  template(key).replace(/\{(\w+)\}/g, (_, name) => wrap(params[name] ?? ''));

/* t: plain text.  th: escaped HTML with isolated values. */
const t = (key, params = {}) => fill(key, params, String);
function th(key, params = {}) {
  return esc(template(key)).replace(/\{(\w+)\}/g, (_, name) => bdi(params[name] ?? ''));
}
/* Arabic has six plural forms, English and German two. */
function plural(key, n) {
  const form = new Intl.PluralRules(I18N.current.code).select(n);
  const dict = I18N.dicts[I18N.current.code];
  return t(`${key}_${form}` in dict ? `${key}_${form}` : `${key}_other`, { n: num(n) });
}

const num = (n, digits = 0) =>
  new Intl.NumberFormat(I18N.current.locale, { maximumFractionDigits: digits }).format(n);
const percent = n => new Intl.NumberFormat(I18N.current.locale,
  { style: 'percent', maximumFractionDigits: 0 }).format(n);
const when = seconds => new Intl.DateTimeFormat(I18N.current.locale,
  { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false })
  .format(new Date(seconds * 1000)).replace(/\u200f/g, '');

function scaled(value, units, step) {
  let i = 0;
  while (value >= step && i < units.length - 1) { value /= step; i++; }
  return [num(value, value < 100 && i ? 1 : 0), t(units[i])];
}
const speed = bytes => scaled(bytes * 8, ['unit.bps', 'unit.kbps', 'unit.mbps', 'unit.gbps'], 1000);
const size = bytes => scaled(bytes, ['unit.b', 'unit.kb', 'unit.mb', 'unit.gb'], 1000);
