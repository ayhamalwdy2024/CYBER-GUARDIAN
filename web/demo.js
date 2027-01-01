'use strict';
/* An invented network for exploring the app. Always labelled as sample data on screen. */
const Demo = (() => {
  const now = Date.now() / 1000;
  const names = { 21: 'FTP', 22: 'SSH', 23: 'Telnet', 53: 'DNS', 80: 'HTTP', 443: 'HTTPS', 445: 'SMB',
    554: 'RTSP', 631: 'IPP', 1883: 'MQTT', 3389: 'RDP', 9100: 'JetDirect' };
  const device = (ip, hostname, type, vendor, ports, known, rtt, camera = null) => ({
    ip, hostname, type, vendor, known, rtt, camera, online: true, self: false, mac: `${ip.endsWith('.73') ? '02:00:00:00:00' : '00:00:5E:00:53'}:${Number(ip.split('.')[3]).toString(16).padStart(2, '0').toUpperCase()}`,
    ports: ports.map(p => ({ port: p, service: names[p] })), first: now - 86400 * 9, last: now - 5 });
  const devices = [
    device('192.168.1.1', 'router.home', 'router', '', [53, 80, 443], true, 1.8),
    device('192.168.1.12', 'office-pc', 'computer', '', [445, 3389], true, 3.2),
    device('192.168.1.20', 'raspberrypi', 'server', 'Raspberry Pi', [22, 80, 1883], true, 4.1),
    device('192.168.1.31', 'printer', 'printer', '', [80, 443, 631, 9100], true, 7.9),
    device('192.168.1.45', 'front-door', 'camera', 'Hikvision', [80, 443, 554], true, 12.4, {
      confidence: 'high', evidence: [{ code: 'rtsp', params: { port: 554 } }, { code: 'onvif', params: {} },
        { code: 'vendor', params: { vendor: 'Hikvision' } }] }),
    device('192.168.1.58', '', 'camera', '', [23, 554], false, 21.7, {
      confidence: 'medium', evidence: [{ code: 'rtsp', params: { port: 554 } }] }),
    device('192.168.1.73', '', 'unknown', '', [], false, 34),
  ];
  devices[1].self = true;
  Object.assign(devices[3], { online: false, last: now - 5400 });
  const weight = { high: 15, medium: 6, low: 2, info: 0 };
  const f = (code, severity, ip, port) => ({ code, severity, ip, port });
  const fixed = [
    f('telnet', 'high', '192.168.1.58', 23), f('rdp', 'medium', '192.168.1.12', 3389),
    f('mqtt', 'medium', '192.168.1.20', 1883), f('rtsp', 'medium', '192.168.1.45', 554),
    f('rtsp', 'medium', '192.168.1.58', 554), f('smb', 'low', '192.168.1.12', 445),
    f('http', 'low', '192.168.1.20', 80)];
  const note = (id, code, level, params, ago, read) => ({ id, code, level, params, time: now - ago, read });
  const state = {
    devices, findings: [], score: 0, range: '192.168.1.0/24', ports: { open: 16, closed: 59, filtered: 9 },
    notes: [note(5, 'done', 'info', { n: 6 }, 240, false), note(4, 'risk', 'high', { ip: '192.168.1.58', port: 23 }, 241, false),
      note(3, 'camera', 'medium', { ip: '192.168.1.58' }, 242, false), note(2, 'newdevice', 'info', { ip: '192.168.1.73' }, 243, true),
      note(1, 'newdevice', 'info', { ip: '192.168.1.58' }, 244, true)],
    history: [[240, 6, 16, 51], [86400, 5, 17, 74], [172800, 5, 18, 68]].map(([ago, d, o, s]) =>
      ({ time: now - ago, duration: 11.4, devices: d, open: o, score: s })),
    scan: { running: false, phase: '', done: 0, total: 0 }, online: true, version: '1.1.0',
    self: { name: 'office-pc', ip: '192.168.1.12' }, checked: now - 5,
    profiles: { quick: 14, full: 27 },
  };
  function assess() {
    state.findings = state.devices.length ? [...fixed, ...state.devices.filter(d => !d.known)
      .map(d => f('unknown', 'info', d.ip, null))] : [];
    state.score = state.devices.length ? 100 - state.findings.reduce((s, x) => s + weight[x.severity], 0) : null;
    if (state.history[0]) state.history[0].score = state.score;
  }
  assess();

  let timer = null;
  const end = () => { clearInterval(timer); state.scan = { running: false, phase: '', done: 0, total: 0 }; };
  const addNote = (code, params = {}) => state.notes.unshift({ id: Math.max(0, ...state.notes.map(n => n.id)) + 1,
    code, level: 'info', params, time: Date.now() / 1000, read: false });
  const actions = {
    scan() {
      const began = Date.now() / 1000, phases = [['discover', 254], ['ports', 84], ['identify', 6]];
      let p = 0;
      state.scan = { running: true, phase: phases[0][0], done: 0, total: phases[0][1] };
      timer = setInterval(() => {
        const s = state.scan;
        s.done = Math.min(s.total, s.done + Math.ceil(s.total / 6));
        if (s.done < s.total) return;
        if (++p < phases.length) { state.scan = { running: true, phase: phases[p][0], done: 0, total: phases[p][1] }; return; }
        end();
        state.devices = devices;
        state.devices.forEach(d => { if (d.online) d.last = Date.now() / 1000; });
        state.ports = { open: 16, closed: 59, filtered: 9 };
        state.history.unshift({ time: began, duration: Date.now() / 1000 - began, devices: 6, open: 16, score: 0 });
        assess();
        addNote('done', { n: 6 });
      }, 250);
    },
    stop() { end(); addNote('stopped'); },
    known({ ip, known }) { state.devices.find(d => d.ip === ip).known = known; assess(); },
    read() { state.notes.forEach(n => { n.read = true; }); },
    clearnotes() { state.notes = []; },
    clear() {
      Object.assign(state, { devices: [], notes: [], history: [], ports: { open: 0, closed: 0, filtered: 0 } });
      assess();
    },
  };
  const wave = i => 3.4e6 + 1.6e6 * Math.sin(i / 5) + 1.1e6 * Math.sin(i / 2.3) + (i % 23 === 11 ? 5e6 : 0);
  const total = { rx: 1.84e9, tx: 3.1e8, prx: 1.41e6, ptx: 6.2e5 };
  let tick = 0;
  return {
    state,
    run(name, body) { actions[name]?.(body || {}); },
    counters() {
      const rx = wave(tick++), tx = rx * 0.16 + 2e5;
      total.rx += rx; total.tx += tx; total.prx += Math.round(rx / 1300); total.ptx += Math.round(tx / 900);
      return { ...total, t: tick };
    },
  };
})();
