'use strict';
/* Builds CSV, JSON and the printable report from the last scan, in the current language. */
const Report = {
  /* Names come from devices on the network, so a cell must never start a spreadsheet formula. */
  cell(value, separator) {
    let s = String(value ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return s.includes(separator) || /["\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  },
  csv(data) {
    const separator = I18N.current.code === 'de' ? ';' : ',';  // what German Excel expects
    const head = ['dev.ip', 'dev.name', 'dev.type', 'dev.vendor', 'dev.mac', 'dev.ports', 'dev.services',
      'dev.connection', 'dev.status', 'dash.alerts', 'dev.last'].map(k => t(k));
    const rows = data.devices.map(d => [d.ip, d.hostname, t(`type.${d.type}`), d.vendor, d.mac,
      d.ports.map(p => p.port).join(' '), d.ports.map(p => p.service).join(' '),
      t(d.online ? 'dev.online' : 'dev.offline'), t(d.self ? 'dev.self' : d.known ? 'dev.known' : 'dev.new'),
      data.findings.filter(f => f.ip === d.ip).map(f => t(`find.${f.code}.title`)).join(' / '), when(d.last)]);
    // The byte order mark makes Excel read Arabic letters and umlauts correctly.
    return '\ufeff' + [head, ...rows].map(r => r.map(v => this.cell(v, separator)).join(separator)).join('\r\n') + '\r\n';
  },
  json(data) {
    const iso = s => new Date(s * 1000).toISOString();
    return JSON.stringify({
      application: 'Cyber Guardian', version: data.version, language: I18N.current.code,
      sample_data: !!data.settings.demo, created: new Date().toISOString(),
      network: data.range, security_score: data.score, ports: data.ports,
      devices: data.devices.map(d => ({ ip: d.ip, hostname: d.hostname, mac: d.mac, vendor: d.vendor, type: d.type,
        type_label: t(`type.${d.type}`), known: d.known, connected: d.online, this_device: d.self, response_ms: d.rtt, ports: d.ports, camera: d.camera,
        first_seen: iso(d.first), last_seen: iso(d.last) })),
      findings: data.findings.map(f => ({ ...f, severity_label: t(`sev.${f.severity}`),
        title: t(`find.${f.code}.title`), description: t(`find.${f.code}.desc`), recommendation: t(`find.${f.code}.fix`) })),
    }, null, 2);
  },
  html(data) {
    const row = d => `<tr><td>${bdi(d.ip)}<br><small>${d.hostname ? bdi(d.hostname) : ''}</small></td>
      <td>${th(`type.${d.type}`)}</td><td>${bdi(d.vendor)}</td>
      <td>${d.ports.map(p => bdi(`${p.port} ${p.service}`)).join('<br>')}</td>
      <td>${th(d.online ? 'dev.online' : 'dev.offline')}<br><small>${th(d.self ? 'dev.self' : d.known ? 'dev.known' : 'dev.new')}</small></td></tr>`;
    const finding = f => `<section><h3><i class="${f.severity}">${th(`sev.${f.severity}`)}</i> ${th(`find.${f.code}.title`)}</h3>
      <p class="where">${bdi(f.port ? `${f.ip}:${f.port}` : f.ip)}</p><p>${th(`find.${f.code}.desc`)}</p>
      <p><b>${th('sec.fix')}:</b> ${th(`find.${f.code}.fix`)}</p></section>`;
    const fact = (label, value) => `<div><b>${value}</b><span>${th(label)}</span></div>`;
    return `<!DOCTYPE html><html lang="${I18N.current.code}" dir="${I18N.current.dir}"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; font-src 'self' data:">
<title>${th('rep.title')}</title><style>
@font-face{font-family:CG;src:url(fonts/DejaVuSans.ttf)}@font-face{font-family:CG;font-weight:700;src:url(fonts/DejaVuSans-Bold.ttf)}
@page{size:A4;margin:14mm}*{box-sizing:border-box;-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:#fff;color:#1b1a17;font:10.5pt/1.6 CG,"Segoe UI","Noto Sans Arabic",Tahoma,sans-serif}
header{background:#0c0d10;color:#f3ecd9;padding:22px 24px;border-block-end:4px solid #c89b3c}
header p{margin:2px 0;color:#cfc8b6}h1{margin:0 0 6px;font-size:19pt;line-height:1.35;color:#e9c96b}
h2{font-size:13.5pt;margin:24px 0 8px;color:#6f5213;break-after:avoid}h3{font-size:11pt;margin:0}
.facts{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}.facts div{border:1px solid #d9c99c;padding:10px 12px}
.facts b{display:block;font-size:16pt;line-height:1.3}.facts span,small,.where{color:#625c4e}
table{width:100%;border-collapse:collapse;font-size:9.5pt}th{text-align:start;background:#0c0d10;color:#e9c96b}
th,td{padding:7px 9px;vertical-align:top;border-block-end:1px solid #ddd5bf}tr,section{break-inside:avoid}
section{padding:11px 0;border-block-end:1px solid #ddd5bf}section p{margin:3px 0}
i{font-style:normal;font-size:8.5pt;padding:2px 8px;border-radius:3px;background:#e6e2d6;margin-inline-end:6px}
i.high{background:#a32218;color:#fff}i.medium{background:#f0bd62}.sample{background:#fbf0cf;padding:9px 14px}
footer{margin-top:22px;color:#625c4e;font-size:9pt}@media screen{body{padding:14px;max-width:820px;margin:auto}}
@media screen and (max-width:560px){.facts{grid-template-columns:1fr 1fr}table{font-size:8pt}th,td{padding:5px 4px}}
</style></head><body><header><h1>${th('rep.title')}</h1><p>${th('rep.created', { time: when(Date.now() / 1000) })}</p>
<p>${th('rep.network', { range: data.range })}</p></header>
${data.settings.demo ? `<p class="sample">${th('rep.sample')}</p>` : ''}
<h2>${th('rep.summary')}</h2><div class="facts">${fact('sec.score', `${bdi(num(data.score))} <small>${th('sec.score.of')}</small>`)}
${fact('dash.devices', num(data.devices.filter(d => d.online).length))}${fact('dash.openports', num(data.ports.open))}${fact('nav.cameras', num(data.devices.filter(d => d.camera).length))}</div>
<h2>${th('rep.devices')}</h2><table><thead><tr>${['dev.ip', 'dev.type', 'dev.vendor', 'dev.ports', 'dev.status'].map(k => `<th>${th(k)}</th>`).join('')}</tr></thead>
<tbody>${data.devices.map(row).join('')}</tbody></table>
<h2>${th('rep.findings')}</h2>${data.findings.map(finding).join('') || `<p>${th('sec.none')}</p>`}
<footer>${th('sec.lead')}<br>${bdi('CYBER GUARDIAN')} · ${th('about.credit', { name: 'Ayham Alwdy' })}</footer></body></html>`;
  },
};
