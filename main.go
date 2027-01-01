// Cyber Guardian as one portable program: the interface, translations and fonts are inside the file.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

const version = "1.1.0"

//go:embed web/index.html web/*.css web/*.js web/icon.png web/fonts/*.ttf locales/*.json
var files embed.FS

const csp = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
	"font-src 'self' data:; connect-src 'self'; frame-src 'self'; base-uri 'none'; " +
	"form-action 'none'; frame-ancestors 'self'"

var kinds = map[string]string{".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
	".js": "text/javascript; charset=utf-8", ".json": "application/json; charset=utf-8",
	".ttf": "font/ttf", ".png": "image/png"}

type server struct {
	store *Store
	scan  *Scanner
	token string
	host  string
	idle  atomic.Int64 // seconds since the window last asked for something
}

func (s *server) send(w http.ResponseWriter, status int, kind string, body []byte) {
	w.Header().Set("Content-Type", kind)
	w.WriteHeader(status)
	w.Write(body)
}

func (s *server) json(w http.ResponseWriter, status int, v any) {
	body, _ := json.Marshal(v)
	s.send(w, status, kinds[".json"], body)
}

func (s *server) fail(w http.ResponseWriter, status int, err error) {
	e, ok := err.(*appError)
	if !ok {
		e = &appError{Code: "unknown"}
	}
	if e.Params == nil {
		e.Params = map[string]any{}
	}
	s.json(w, status, map[string]any{"error": e.Code, "params": e.Params})
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", csp)
	// Blocks other websites: a fixed host name, plus a secret token for the API.
	if r.Host != s.host {
		s.fail(w, 403, nil)
		return
	}
	if name, ok := strings.CutPrefix(r.URL.Path, "/api/"); ok {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(s.token)) != 1 {
			s.fail(w, 403, nil)
			return
		}
		s.idle.Store(0)
		s.api(w, r, name)
		return
	}
	if r.Method != http.MethodGet {
		s.fail(w, 405, nil)
		return
	}
	path := "web" + r.URL.Path
	if r.URL.Path == "/" {
		path = "web/index.html"
	} else if strings.HasPrefix(r.URL.Path, "/locales/") {
		path = r.URL.Path[1:]
	}
	body, err := files.ReadFile(path)
	if err != nil {
		s.fail(w, 404, nil)
		return
	}
	if r.URL.Path == "/" {
		s.store.mu.Lock()
		lang := s.store.Settings.Language
		s.store.mu.Unlock()
		body = []byte(strings.NewReplacer("%TOKEN%", s.token, "%LANG%", lang, "%VERSION%", version).Replace(string(body)))
	}
	s.send(w, 200, kinds[filepath.Ext(path)], body)
}

func (s *server) snapshot() map[string]any {
	me := thisComputer()
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	d := s.store.Data
	// Encoded while locked, because a scan changes the same lists.
	out, _ := json.Marshal(map[string]any{"devices": d.Devices, "findings": d.Findings, "notes": d.Notes,
		"history": d.History, "score": d.Score, "range": d.Range, "ports": d.Ports,
		"settings": s.store.Settings, "scan": s.scan.state, "online": me.IP != "", "self": me,
		"checked": s.scan.checked, "version": version,
		"portable": runtime.GOOS == "windows", "profiles": map[string]int{"quick": len(quickPorts), "full": len(services)}})
	return map[string]any{"raw": json.RawMessage(out)}
}

func (s *server) api(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method == http.MethodGet {
		switch name {
		case "state":
			s.json(w, 200, s.snapshot()["raw"])
		case "traffic":
			s.json(w, 200, map[string]any{"counters": counters()})
		default:
			s.fail(w, 404, nil)
		}
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8_000_000))
	body := map[string]any{}
	if err != nil || json.Unmarshal(raw, &body) != nil {
		s.fail(w, 400, nil)
		return
	}
	text := func(k string) string { v, _ := body[k].(string); return v }
	switch name {
	case "pdf":
		pdf, err := renderPDF(text("html"))
		if err != nil {
			s.fail(w, 400, err)
			return
		}
		s.send(w, 200, "application/pdf", pdf)
		return
	case "settings":
		err = s.store.updateSettings(body)
	case "scan":
		err = s.scan.start()
	case "stop":
		s.scan.stop.Store(true)
	case "known":
		known, _ := body["known"].(bool)
		err = s.store.setKnown(text("ip"), known)
	case "icons":
		on, _ := body["on"].(bool)
		if err = setIcons(on); err != nil {
			fmt.Fprintln(os.Stderr, "icons:", err)
			err = &appError{Code: "icons"}
		} else {
			err = s.store.updateSettings(map[string]any{"icons": map[bool]string{true: "on", false: "off"}[on]})
		}
	case "read":
		err = s.store.change(func(d *Data) {
			for i := range d.Notes {
				d.Notes[i].Read = true
			}
		})
	case "clearnotes":
		err = s.store.change(func(d *Data) { d.Notes = []Note{} })
	case "clear":
		if s.scan.running() {
			err = &appError{Code: "running"}
		} else {
			err = s.store.change(func(d *Data) { *d = emptyData() })
		}
	default:
		err = &appError{Code: "unknown"}
	}
	if err != nil {
		s.fail(w, 400, err)
		return
	}
	s.json(w, 200, s.snapshot()["raw"])
}

// alreadyRunning tells whether the program is open, so a second start only shows the window.
func alreadyRunning(url string) bool {
	client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	res, err := client.Get(url)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	return strings.Contains(string(body), `data-version="`+version+`"`) // an older version is left alone
}

func main() {
	port := flag.Int("port", 8787, "local port")
	noWindow := flag.Bool("no-browser", false, "do not open a window and keep running")
	flag.Parse()
	store, err := openStore()
	if err != nil {
		fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		if alreadyRunning("http://" + addr) {
			openWindow("http://"+addr, store.folder)
			return
		}
		if listener, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			fatal(err)
		}
	}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		fatal(err)
	}
	s := &server{store: store, scan: &Scanner{store: store}, token: hex.EncodeToString(secret), host: listener.Addr().String()}
	url := "http://" + s.host
	fmt.Println("Cyber Guardian", version, url)
	go func() { fatal((&http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}).Serve(listener)) }()
	// Background checks stop shortly after the window has been closed.
	go s.scan.watch(func() bool { return *noWindow || s.idle.Load() < 30 })
	if *noWindow {
		select {}
	}
	openWindow(url, store.folder)
	go firstStart(store)
	// The open window asks every few seconds. When it has been closed, the program ends by itself.
	// Counting ticks instead of comparing clocks keeps it alive after the computer wakes up.
	for range time.Tick(time.Second) {
		if s.idle.Add(1) > 90 {
			return
		}
	}
}

// firstStart puts the program into the Start menu and on the desktop once. Later starts only refresh the copy
// behind these icons, so an icon the user has deleted does not come back.
func firstStart(store *Store) {
	store.mu.Lock()
	icons := store.Settings.Icons
	store.mu.Unlock()
	if runtime.GOOS != "windows" || icons == "off" {
		return
	}
	var err error
	if icons == "on" {
		err = refreshCopy()
	} else if err = setIcons(true); err == nil {
		err = errors.Join(store.updateSettings(map[string]any{"icons": "on"}),
			store.change(func(d *Data) { addNote(d, "icons", "info", nil) }))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "icons:", err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
