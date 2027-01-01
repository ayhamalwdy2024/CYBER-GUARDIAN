package main

import (
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var services = map[int]string{21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "NetBIOS", 443: "HTTPS",
	445: "SMB", 554: "RTSP", 631: "IPP", 1883: "MQTT", 3306: "MySQL", 3389: "RDP", 5000: "UPnP", 5432: "PostgreSQL",
	5555: "ADB", 5900: "VNC", 6379: "Redis", 8000: "HTTP", 8080: "HTTP", 8443: "HTTPS", 8554: "RTSP", 8883: "MQTTS",
	9100: "JetDirect", 27017: "MongoDB", 37777: "Dahua DVR", 34567: "DVR"}
var quickPorts = []int{21, 22, 23, 53, 80, 443, 445, 554, 3389, 5900, 8000, 8080, 8554, 9100}
var probePorts = []int{80, 443, 22, 445, 53, 554, 8080}

const maxHosts = 1024

// A short list of well-known prefixes. An empty vendor only means "not in this list".
var vendors = map[string]string{"44:19:B6": "Hikvision", "C0:56:E3": "Hikvision", "28:57:BE": "Hikvision",
	"BC:AD:28": "Hikvision", "4C:BD:8F": "Hikvision", "3C:EF:8C": "Dahua", "90:02:A9": "Dahua", "4C:11:BF": "Dahua",
	"E0:50:8B": "Dahua", "00:40:8C": "Axis", "AC:CC:8E": "Axis", "B8:A4:4F": "Axis", "EC:71:DB": "Reolink",
	"B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi"}
var cameraVendors = map[string]bool{"Hikvision": true, "Dahua": true, "Axis": true, "Reolink": true}
var cameraWords = regexp.MustCompile(`(?i)hikvision|dahua|reolink|foscam|amcrest|axis communications|ip ?camera|ipcam|netcam|network camera|webcam|nvr|dvr`)
var private = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}

var rules = map[int][2]string{21: {"ftp", "medium"}, 23: {"telnet", "high"}, 445: {"smb", "low"}, 554: {"rtsp", "medium"},
	8554: {"rtsp", "medium"}, 1883: {"mqtt", "medium"}, 3306: {"database", "medium"}, 5432: {"database", "medium"},
	6379: {"database", "high"}, 27017: {"database", "high"}, 3389: {"rdp", "medium"}, 5555: {"adb", "high"}, 5900: {"vnc", "high"}}
var weight = map[string]int{"high": 15, "medium": 6, "low": 2, "info": 0}
var order = map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}

// assess turns open ports into findings. Only codes are stored; the interface translates them.
func assess(devices []Device) ([]Finding, *int) {
	out, score := []Finding{}, 100
	for _, d := range devices {
		if !d.Online {
			continue
		}
		plain, secure := 0, false
		for _, p := range d.Ports {
			port := p.Port
			if r, ok := rules[port]; ok {
				out = append(out, Finding{r[0], r[1], d.IP, &port})
			}
			if plain == 0 && (port == 80 || port == 8000 || port == 8080) {
				plain = port
			}
			secure = secure || port == 443 || port == 8443
		}
		if plain != 0 && !secure {
			out = append(out, Finding{"http", "low", d.IP, &plain})
		}
		if !d.Known {
			out = append(out, Finding{"unknown", "info", d.IP, nil})
		}
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return order[a.Severity] - order[b.Severity] })
	for _, f := range out {
		score -= weight[f.Severity]
	}
	score = max(0, score)
	return out, &score
}

func isPrivate(a netip.Addr) bool {
	return slices.ContainsFunc(private, func(p netip.Prefix) bool { return p.Contains(a) })
}

// localIP is the address of the active interface. A UDP connect sends no packet.
func localIP() string {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return ""
	}
	defer c.Close()
	a := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	if !isPrivate(a) {
		return ""
	}
	return a.String()
}

func parseRange(text string) (netip.Prefix, error) {
	if text == "" {
		ip := localIP()
		if ip == "" {
			return netip.Prefix{}, &appError{Code: "nonetwork"}
		}
		text = ip + "/24"
	}
	if !strings.Contains(text, "/") {
		text += "/32"
	}
	p, err := netip.ParsePrefix(text)
	if err != nil || !p.Addr().Is4() {
		return p, &appError{"range", map[string]any{"example": "192.168.1.0/24"}}
	}
	p = p.Masked()
	if !slices.ContainsFunc(private, func(n netip.Prefix) bool { return n.Contains(p.Addr()) && p.Bits() >= n.Bits() }) {
		return p, &appError{Code: "public"}
	}
	if p.Bits() < 22 {
		return p, &appError{"large", map[string]any{"max": maxHosts}}
	}
	return p, nil
}

func hostsIn(p netip.Prefix) []string {
	var all []string
	for a := p.Addr(); p.Contains(a); a = a.Next() {
		all = append(all, a.String())
	}
	if len(all) > 2 {
		all = all[1 : len(all)-1] // network and broadcast address
	}
	return all
}

func dial(ip string, port int, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout, Control: socketOptions}
	return d.Dial("tcp4", net.JoinHostPort(ip, strconv.Itoa(port)))
}

// probe returns the state and the time in ms. A refused connection proves the host is there.
func probe(ip string, port int, timeout time.Duration) (string, *float64) {
	start := time.Now()
	c, err := dial(ip, port, timeout)
	ms := math.Round(float64(time.Since(start).Microseconds())/100) / 10
	if err == nil {
		c.Close()
		return "open", &ms
	}
	if isRefused(err) {
		return "closed", &ms
	}
	return "filtered", nil
}

var ipPattern = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
var macPattern = regexp.MustCompile(`(?i)\b[0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5}\b`)

func parseARP(text string) map[string]string {
	table := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		ip, mac := ipPattern.FindString(line), macPattern.FindString(line)
		if ip == "" || mac == "" {
			continue
		}
		parts := strings.FieldsFunc(strings.ToUpper(mac), func(r rune) bool { return r == ':' || r == '-' })
		for i, p := range parts {
			if len(p) == 1 {
				parts[i] = "0" + p
			}
		}
		if v := strings.Join(parts, ":"); v != "00:00:00:00:00:00" && v != "FF:FF:FF:FF:FF:FF" {
			table[ip] = v
		}
	}
	return table
}

func exchange(ip string, port int, message string) string {
	c, err := dial(ip, port, 2*time.Second)
	if err != nil {
		return ""
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, message); err != nil {
		return ""
	}
	if strings.HasPrefix(message, "OPTIONS") {
		buf := make([]byte, 2048)
		n, _ := c.Read(buf)
		return string(buf[:n])
	}
	out, _ := io.ReadAll(io.LimitReader(c, 8192))
	return string(out)
}

const onvifProbe = `<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" ` +
	`xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" ` +
	`xmlns:n="http://www.onvif.org/ver10/network/wsdl"><e:Header><w:MessageID>uuid:5f0a2c1e-7b0d-4c55-9d3e-0c6a7e11ca3e</w:MessageID>` +
	`<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>` +
	`<e:Body><d:Probe><d:Types>n:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>`

// onvifHosts asks once by multicast which ONVIF devices are present.
func onvifHosts(source string) map[string]bool {
	found := map[string]bool{}
	if source == "" {
		return found
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(source)})
	if err != nil {
		return found
	}
	defer c.Close()
	c.WriteToUDP([]byte(onvifProbe), &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 3702})
	c.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return found
		}
		if strings.Contains(strings.ToLower(string(buf[:n])), "onvif") {
			found[from.Addr().Unmap().String()] = true
		}
	}
}

func cameraEvidence(ip string, ports map[int]bool, vendor string, onvif bool) *Camera {
	ev, points := []Evidence{}, 0
	add := func(code string, n int, params map[string]any) { ev = append(ev, Evidence{code, params}); points += n }
	for _, p := range []int{554, 8554} {
		if ports[p] && strings.HasPrefix(exchange(ip, p, fmt.Sprintf("OPTIONS rtsp://%s:%d/ RTSP/1.0\r\nCSeq: 1\r\n\r\n", ip, p)), "RTSP/") {
			add("rtsp", 2, map[string]any{"port": p})
		}
	}
	if onvif {
		add("onvif", 3, map[string]any{})
	}
	if cameraVendors[vendor] {
		add("vendor", 2, map[string]any{"vendor": vendor})
	}
	for _, p := range []int{80, 8000, 8080} {
		if !ports[p] {
			continue
		}
		if word := cameraWords.FindString(exchange(ip, p, "GET / HTTP/1.0\r\nHost: "+ip+"\r\n\r\n")); word != "" {
			add("web", 2, map[string]any{"word": word})
			break
		}
	}
	for _, p := range []int{34567, 37777} {
		if ports[p] {
			add("port", 1, map[string]any{"port": p})
		}
	}
	if points == 0 {
		return nil
	}
	if points >= 3 {
		return &Camera{"high", ev}
	}
	return &Camera{"medium", ev}
}

func deviceType(ports map[int]bool, camera *Camera, vendor string) string {
	switch {
	case camera != nil:
		return "camera"
	case ports[9100] || ports[631]:
		return "printer"
	case ports[53] && (ports[80] || ports[443]):
		return "router"
	case ports[3389] || ports[445]:
		return "computer"
	case ports[1883] || ports[5555] || vendor == "Raspberry Pi":
		return "iot"
	case ports[22]:
		return "server"
	}
	return "unknown"
}

type Progress struct {
	Running bool   `json:"running"`
	Phase   string `json:"phase"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
}

// Scanner shares the lock of its store.
type Scanner struct {
	store   *Store
	state   Progress
	stop    atomic.Bool
	round   int            // grows with every scan, so an older background check never overwrites it
	misses  map[string]int // unanswered background checks in a row
	checked float64
}

func (s *Scanner) running() bool {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	return s.state.Running
}

func (s *Scanner) start() error {
	s.store.mu.Lock()
	settings := s.store.Settings
	s.store.mu.Unlock()
	network, err := parseRange(settings.Range)
	if err != nil {
		return err
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if s.state.Running {
		return &appError{Code: "running"}
	}
	s.stop.Store(false)
	s.round++
	s.state = Progress{Running: true, Phase: "discover"}
	go s.run(network, settings)
	return nil
}

// runner does n jobs in parallel.
type runner func(phase string, n, workers int, work func(int))

func parallel(n, workers int, work func(int)) {
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, max(n, 1)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				work(i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
}

func quiet(_ string, n, workers int, work func(int)) { parallel(n, workers, work) }

// each also counts progress and honours stop.
func (s *Scanner) each(phase string, n, workers int, work func(int)) {
	s.store.mu.Lock()
	s.state = Progress{Running: true, Phase: phase, Total: n}
	s.store.mu.Unlock()
	parallel(n, workers, func(i int) {
		if !s.stop.Load() {
			work(i)
		}
		s.store.mu.Lock()
		s.state.Done++
		s.store.mu.Unlock()
	})
}

func unixNow() float64 { return float64(time.Now().UnixMilli()) / 1000 }

func addNote(d *Data, code, level string, params map[string]any) {
	id := 0
	for _, n := range d.Notes {
		id = max(id, n.ID)
	}
	if params == nil {
		params = map[string]any{}
	}
	d.Notes = slices.Insert(d.Notes, 0, Note{id + 1, code, level, params, unixNow(), false})
	d.Notes = d.Notes[:min(len(d.Notes), 100)]
}

// Self is the computer the program runs on.
type Self struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
	mac  string
	net  netip.Prefix // addresses reachable without a router
}

var thisComputer = func() Self {
	me := Self{IP: localIP()}
	me.Name, _ = os.Hostname()
	if me.IP == "" {
		return me
	}
	cards, _ := net.Interfaces()
	for _, card := range cards {
		addrs, _ := card.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().String() == me.IP {
				me.net, me.mac = p.Masked(), strings.ToUpper(card.HardwareAddr.String())
			}
		}
	}
	return me
}

// locate returns the devices that answer right now, with their hardware address where it is visible.
// Every device on the same network must answer an address request (ARP), even behind a firewall. So the
// old entries the system remembers, and routers or VPNs that answer for empty addresses, do not count.
func locate(hosts []string, me Self, timeout time.Duration, run runner, stopped func() bool) map[string]string {
	found := map[string]string{}
	var near, far []string
	for _, ip := range hosts {
		if a, err := netip.ParseAddr(ip); ip == me.IP {
			found[ip] = me.mac
		} else if err == nil && me.net.IsValid() && me.net.Contains(a) {
			near = append(near, ip)
		} else {
			far = append(far, ip)
		}
	}
	if len(near) > 0 {
		answers := linkLayer(near, run, stopped)
		if answers == nil { // the system hides this information, as Android does
			far = append(far, near...)
		}
		for ip, mac := range answers {
			found[ip] = mac
		}
	}
	var mu sync.Mutex
	if len(far) > 0 {
		run("discover", len(far), 128, func(i int) {
			a, _ := netip.ParseAddr(far[i])
			direct := me.net.IsValid() && me.net.Contains(a)
			for _, port := range probePorts {
				if stopped() {
					return
				}
				// Behind a router, a refusal can come from the router itself. Only an open port is proof.
				if state, ms := probe(far[i], port, timeout); state == "open" || ms != nil && direct {
					mu.Lock()
					found[far[i]] = ""
					mu.Unlock()
					return
				}
			}
		})
	}
	return found
}

// inspect checks the ports of the given devices and identifies them.
func inspect(found map[string]string, me Self, settings Settings, run runner, stopped func() bool) ([]Device, map[string]int) {
	timeout, ips := time.Duration(settings.Timeout)*time.Millisecond, sortedIPs(found)
	ports := quickPorts
	if settings.Profile == "full" {
		ports = nil
		for p := range services {
			ports = append(ports, p)
		}
		slices.Sort(ports)
	}
	states, times := make([]string, len(ips)*len(ports)), make([]*float64, len(ips)*len(ports))
	run("ports", len(states), 128, func(i int) {
		states[i], times[i] = probe(ips[i/len(ports)], ports[i%len(ports)], timeout)
	})
	totals := map[string]int{"open": 0, "closed": 0, "filtered": 0}
	if stopped() {
		return nil, totals
	}
	shared := map[string]int{}
	for _, mac := range found {
		shared[mac]++
	}
	onvif, devices := onvifHosts(me.IP), make([]*Device, len(ips))
	var mu sync.Mutex
	run("identify", len(ips), 16, func(i int) {
		ip, mac, open, list := ips[i], found[ips[i]], map[int]bool{}, []Port{}
		var rtt *float64
		count := map[string]int{}
		for j, p := range ports {
			state, ms := states[i*len(ports)+j], times[i*len(ports)+j]
			count[state]++
			if state == "open" {
				open[p] = true
				list = append(list, Port{p, services[p]})
			}
			if ms != nil && (rtt == nil || *ms < *rtt) {
				rtt = ms
			}
		}
		// One hardware address that answers for many addresses without any service is a proxy, not devices.
		if mac != "" && shared[mac] > 8 && len(list) == 0 {
			return
		}
		mu.Lock()
		for k, n := range count {
			totals[k] += n
		}
		mu.Unlock()
		vendor := vendors[mac[:min(8, len(mac))]]
		camera, now := (*Camera)(nil), unixNow()
		d := Device{IP: ip, MAC: mac, Vendor: vendor, Ports: list, RTT: rtt, First: now, Last: now, Online: true, Self: ip == me.IP}
		if d.Self {
			d.Hostname, d.Type = me.Name, "computer"
		} else {
			camera = cameraEvidence(ip, open, vendor, onvif[ip])
			d.Hostname, d.Type, d.Camera = hostname(ip), deviceType(open, camera, vendor), camera
		}
		devices[i] = &d
	})
	var out []Device
	for _, d := range devices {
		if d != nil {
			out = append(out, *d)
		}
	}
	return out, totals
}

func sortedIPs(found map[string]string) []string {
	ips := make([]string, 0, len(found))
	for ip := range found {
		ips = append(ips, ip)
	}
	slices.SortFunc(ips, compareIP)
	return ips
}

func compareIP(a, b string) int {
	x, _ := netip.ParseAddr(a)
	y, _ := netip.ParseAddr(b)
	return x.Compare(y)
}

// merge puts freshly inspected devices into the list and returns those never seen before.
// A device keeps its history when its address changes, because the hardware address stays the same.
func merge(data *Data, fresh []Device) []Device {
	var added []Device
	for _, d := range fresh {
		isNew := true
		data.Devices = slices.DeleteFunc(data.Devices, func(old Device) bool {
			same := d.MAC != "" && old.MAC == d.MAC && !d.shared(fresh) || old.IP == d.IP && (old.MAC == d.MAC || d.Self)
			if same {
				isNew, d.First = false, min(d.First, old.First)
			}
			return same || old.IP == d.IP
		})
		d.Known = d.Self || slices.Contains(data.Known, deviceKey(d))
		data.Devices = append(data.Devices, d)
		if isNew {
			added = append(added, d)
		}
	}
	slices.SortFunc(data.Devices, func(a, b Device) int { return compareIP(a.IP, b.IP) })
	data.Findings, data.Score = assess(data.Devices)
	return added
}

// shared tells whether several devices appear behind one hardware address, as with some Wi-Fi repeaters.
func (d Device) shared(all []Device) bool {
	return slices.ContainsFunc(all, func(o Device) bool { return o.MAC == d.MAC && o.IP != d.IP })
}

func announce(data *Data, added []Device) {
	for _, d := range added {
		if d.Known {
			continue
		}
		addNote(data, "newdevice", "info", map[string]any{"ip": d.IP})
		if d.Camera != nil {
			addNote(data, "camera", "medium", map[string]any{"ip": d.IP})
		}
		for _, f := range data.Findings {
			if f.IP == d.IP && f.Severity == "high" {
				addNote(data, "risk", "high", map[string]any{"ip": d.IP, "port": *f.Port})
			}
		}
	}
}

func (s *Scanner) run(network netip.Prefix, settings Settings) {
	finish := func(d *Data) {}
	defer func() {
		if r := recover(); r != nil { // keep the app alive and tell the user
			fmt.Fprintln(os.Stderr, "scan error:", r)
			finish = func(d *Data) { addNote(d, "failed", "high", nil) }
		}
		if err := s.store.change(func(d *Data) { finish(d); s.state = Progress{} }); err != nil {
			fmt.Fprintln(os.Stderr, "could not save results:", err)
		}
	}()
	finish = s.scan(network, settings)
	if finish == nil {
		finish = func(d *Data) { addNote(d, "stopped", "info", nil) }
	}
}

const keepOffline = 7 * 24 * 3600 // seconds a device stays listed after it was last seen

// scan returns the function that stores the results, or nil when it was stopped.
func (s *Scanner) scan(network netip.Prefix, settings Settings) func(*Data) {
	began, me := unixNow(), thisComputer()
	found := locate(hostsIn(network), me, time.Duration(settings.Timeout)*time.Millisecond, s.each, s.stop.Load)
	if s.stop.Load() {
		return nil
	}
	devices, totals := inspect(found, me, settings, s.each, s.stop.Load)
	if s.stop.Load() {
		return nil
	}
	return func(data *Data) {
		// Devices that did not answer stay listed as not connected, but only from this network and not forever.
		data.Devices = slices.DeleteFunc(data.Devices, func(d Device) bool {
			a, err := netip.ParseAddr(d.IP)
			return err != nil || !network.Contains(a) || d.Self && d.IP != me.IP || unixNow()-d.Last > keepOffline
		})
		for i := range data.Devices {
			data.Devices[i].Online = false
		}
		s.misses, s.checked = map[string]int{}, unixNow()
		announce(data, merge(data, devices))
		addNote(data, "done", "info", map[string]any{"n": len(devices)})
		data.Ports, data.Range = totals, network.String()
		took := math.Round((unixNow()-began)*10) / 10
		data.History = slices.Insert(data.History, 0, Run{began, took, len(devices), totals["open"], *data.Score})
		data.History = data.History[:min(len(data.History), 50)]
	}
}

const checkEvery = 30 * time.Second

// watch checks again and again which devices are still connected, while the window is open.
func (s *Scanner) watch(active func() bool) {
	s.store.mu.Lock()
	s.misses = map[string]int{}
	for _, d := range s.store.Data.Devices { // results of an earlier day: one missing answer is enough
		s.misses[d.IP] = 1
	}
	s.store.mu.Unlock()
	for n := 0; ; n++ {
		if active() {
			s.check(n%4 == 0) // every fourth time it also looks for new devices
		}
		time.Sleep(checkEvery)
	}
}

func (s *Scanner) check(wide bool) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintln(os.Stderr, "check error:", r)
		}
	}()
	s.store.mu.Lock()
	settings, round, data := s.store.Settings, s.round, s.store.Data
	skip := s.state.Running || !settings.Watch || !settings.Consent || settings.Demo || data.Score == nil
	known := map[string]Device{}
	for _, d := range data.Devices {
		known[d.IP] = d
	}
	s.store.mu.Unlock()
	if skip {
		return
	}
	stopped := func() bool {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		return s.round != round
	}
	me := thisComputer()
	targets := map[string]string{}
	for ip := range known {
		targets[ip] = ""
	}
	if network, err := netip.ParsePrefix(data.Range); wide && err == nil {
		for _, ip := range hostsIn(network) {
			targets[ip] = ""
		}
	}
	timeout, seen := time.Duration(settings.Timeout)*time.Millisecond, map[string]string{}
	if me.IP != "" {
		seen = locate(sortedIPs(targets), me, timeout, quiet, stopped)
	}
	// An address that now belongs to other hardware is a different device.
	fresh := map[string]string{}
	for ip, mac := range seen {
		if d, ok := known[ip]; !ok || d.MAC != mac && ip != me.IP || d.Self != (ip == me.IP) {
			fresh[ip] = mac
		}
	}
	devices, totals := []Device(nil), map[string]int(nil)
	if len(fresh) > 0 && !stopped() {
		devices, totals = inspect(fresh, me, settings, quiet, stopped)
	}
	if stopped() {
		return
	}
	err := s.store.change(func(d *Data) {
		if s.round != round || d.Score == nil { // a scan or a reset came first
			return
		}
		d.Devices = slices.DeleteFunc(d.Devices, func(x Device) bool { return x.Self && x.IP != me.IP && me.IP != "" })
		for i := range d.Devices {
			x := &d.Devices[i]
			if _, ok := seen[x.IP]; ok {
				x.Online, x.Last, s.misses[x.IP] = true, unixNow(), 0
			} else if s.misses[x.IP]++; s.misses[x.IP] >= 2 { // phones sometimes sleep through one check
				x.Online = false
			}
		}
		for k, n := range totals {
			d.Ports[k] += n
		}
		s.checked = unixNow()
		announce(d, merge(d, devices))
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not save results:", err)
	}
}
