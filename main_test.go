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
	f, score := assess([]Device{{IP: "1", Known: true, Ports: []Port{{23, ""}, {80, ""}}}})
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
