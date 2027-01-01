package main

import (
	"net"
	"testing"
	"time"
)

func TestParseRange(t *testing.T) {
	for in, want := range map[string]string{"hello": "range", "8.8.8.0/24": "public", "10.0.0.0/8": "large", "192.0.0.0/8": "public"} {
		_, err := parseRange(in)
		if e, ok := err.(*appError); !ok || e.Code != want {
			t.Errorf("%s: got %v, want %s", in, err, want)
		}
	}
	p, err := parseRange("192.168.1.7/24")
	if err != nil || p.String() != "192.168.1.0/24" || len(hostsIn(p)) != 254 {
		t.Error(p, err)
	}
}

func TestARPOutputOfWindows(t *testing.T) {
	text := "Schnittstelle: 192.168.1.5 --- 0x7\r\n  Internetadresse  Physische Adresse  Typ\r\n  192.168.1.1   3c-ef-8c-00-00-01   dynamisch\r\n  192.168.1.255  ff-ff-ff-ff-ff-ff  statisch\r\n"
	got := parseARP(text)
	if len(got) != 1 || got["192.168.1.1"] != "3C:EF:8C:00:00:01" {
		t.Error(got)
	}
}

func TestCameraAndProbe(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:554")
	if err != nil {
		t.Skip("port 554 needs more rights")
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 500)
				c.SetDeadline(time.Now().Add(time.Second))
				if n, _ := c.Read(b); n > 0 {
					c.Write([]byte("RTSP/1.0 200 OK\r\n\r\n"))
				}
			}()
		}
	}()
	if s, ms := probe("127.0.0.1", 554, time.Second); s != "open" || ms == nil {
		t.Error(s)
	}
	cam := cameraEvidence("127.0.0.1", map[int]bool{554: true}, "Dahua", false)
	if cam == nil || cam.Confidence != "high" || len(cam.Evidence) != 2 {
		t.Error(cam)
	}
	l.Close()
	if s, _ := probe("127.0.0.1", 554, time.Second); s != "closed" {
		t.Error(s)
	}
}

func TestAssess(t *testing.T) {
	f, score := assess([]Device{{IP: "1", Known: true, Online: true, Ports: []Port{{23, ""}, {80, ""}}}})
	if len(f) != 2 || f[0].Code != "telnet" || f[1].Code != "http" || *score != 83 {
		t.Error(f, *score)
	}
}

// The following checks matter most on Windows, where they use system functions.
func TestRefusedConnectionIsFast(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	start := time.Now()
	if s, _ := probe("127.0.0.1", port, 1500*time.Millisecond); s != "closed" {
		t.Errorf("got %s after %v", s, time.Since(start))
	}
}

func TestTrafficCounters(t *testing.T) {
	c := counters()
	if c == nil {
		t.Skip("this system hides traffic figures")
	}
	t.Log(c)
}

func TestPDF(t *testing.T) {
	if findBrowser() == "" {
		t.Skip("no browser installed")
	}
	pdf, err := renderPDF(`<!DOCTYPE html><html lang="ar" dir="rtl"><meta charset="utf-8"><body>تقرير أمان الشبكة – Prüfung äöüß</body></html>`)
	if err != nil || len(pdf) < 1000 || string(pdf[:5]) != "%PDF-" {
		t.Error(len(pdf), err)
	}
}

func TestMergeFollowsHardwareAddress(t *testing.T) {
	d := emptyData()
	first := merge(&d, []Device{{IP: "192.168.1.9", MAC: "A", First: 5, Online: true}, {IP: "192.168.1.10", MAC: "B", First: 5, Online: true}})
	again := merge(&d, []Device{{IP: "192.168.1.30", MAC: "A", First: 50, Online: true}, {IP: "192.168.1.10", MAC: "C", First: 50, Online: true}})
	if len(first) != 2 || len(again) != 1 || again[0].MAC != "C" || len(d.Devices) != 2 || d.Devices[1].IP != "192.168.1.30" || d.Devices[1].First != 5 {
		t.Error(first, again, d.Devices)
	}
}

func TestOfflineDevicesDoNotCount(t *testing.T) {
	if f, score := assess([]Device{{IP: "1", Ports: []Port{{23, ""}}}}); len(f) != 0 || *score != 100 {
		t.Error(f, *score)
	}
}

func TestOldResultsAreDropped(t *testing.T) {
	t.Setenv("CYBER_GUARDIAN_HOME", t.TempDir())
	s, _ := openStore()
	s.write("state.json", map[string]any{"devices": []Device{{IP: "192.168.1.77"}}, "known": []string{"A"}, "score": 50})
	s, err := openStore()
	if err != nil || len(s.Data.Devices) != 0 || s.Data.Score != nil || len(s.Data.Known) != 1 || !s.Settings.Watch {
		t.Error(s.Data, err)
	}
}

func TestPresence(t *testing.T) {
	t.Setenv("CYBER_GUARDIAN_HOME", t.TempDir())
	s, _ := openStore()
	s.Settings.Consent = true
	score := 100
	s.Data.Score, s.Data.Range = &score, "192.168.77.0/30"
	s.Data.Devices = []Device{{IP: "192.168.77.1", MAC: "A", Online: true}}
	real := thisComputer
	defer func() { thisComputer = real }()
	thisComputer = func() Self { return Self{Name: "pc"} } // no network: nothing answers
	scan := &Scanner{store: s, misses: map[string]int{}}
	scan.check(false)
	if !s.Data.Devices[0].Online {
		t.Error("one missing answer must not be enough")
	}
	scan.check(false)
	if s.Data.Devices[0].Online {
		t.Error("still shown as connected")
	}
	thisComputer = func() Self { return Self{Name: "pc", IP: "192.168.77.2", mac: "P"} }
	scan.check(false)
	if len(s.Data.Devices) != 1 { // only the wide check looks for new addresses
		t.Error(s.Data.Devices)
	}
	scan.check(true)
	if n := len(s.Data.Devices); n != 2 || !s.Data.Devices[1].Self || s.Data.Devices[1].Hostname != "pc" {
		t.Error(s.Data.Devices)
	}
}

func TestNames(t *testing.T) {
	// The answer repeats the question and points back into it, as real devices do.
	msg := []byte{0, 1, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, '9', 4, 'a', 'r', 'p', 'a', 0, 0, 12, 0, 1,
		0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 9, 0, 13, 5, 'p', 'h', 'o', 'n', 'e', 5, 'l', 'o', 'c', 'a', 'l', 0}
	if got := parsePointer(msg); got != "phone" {
		t.Errorf("%q", got)
	}
	for i := range msg { // damaged answers must not crash
		parsePointer(msg[:i])
	}
	nb := append(make([]byte, 56), 2)
	nb = append(append(nb, "WORKGROUP      \x00\x80\x00"...), "LAPTOP-7       \x00\x04\x00"...)
	if got := parseNetBIOS(nb); got != "LAPTOP-7" {
		t.Errorf("%q", got)
	}
}
