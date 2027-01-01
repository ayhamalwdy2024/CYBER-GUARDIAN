package main

import (
	"encoding/base64"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// openWindow shows the app in its own window, without address bar or tabs.
func openWindow(address, folder string) {
	if exe := findBrowser(); exe != "" {
		cmd := exec.Command(exe, "--app="+address, "--user-data-dir="+filepath.Join(folder, "window"),
			"--window-size=1320,880", "--no-first-run", "--no-default-browser-check", "--disable-sync",
			"--disable-background-mode", "--disable-background-timer-throttling")
		if cmd.Start() == nil {
			go cmd.Wait()
			return
		}
	}
	openDefault(address)
}

// renderPDF prints through the browser, which shapes and orders Arabic correctly.
func renderPDF(html string) ([]byte, error) {
	exe := findBrowser()
	if exe == "" {
		return nil, &appError{Code: "pdf"}
	}
	dir, err := os.MkdirTemp("", "cyber-guardian-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	for _, name := range []string{"DejaVuSans.ttf", "DejaVuSans-Bold.ttf"} {
		font, err := files.ReadFile("web/fonts/" + name)
		if err != nil {
			return nil, err
		}
		html = strings.ReplaceAll(html, "fonts/"+name, "data:font/ttf;base64,"+base64.StdEncoding.EncodeToString(font))
	}
	page, out := filepath.Join(dir, "report.html"), filepath.Join(dir, "report.pdf")
	if err := os.WriteFile(page, []byte(html), 0o600); err != nil {
		return nil, err
	}
	path := filepath.ToSlash(page)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path // file:///C:/...
	}
	args := []string{"--headless=new", "--disable-gpu", "--no-first-run", "--no-pdf-header-footer",
		"--user-data-dir=" + filepath.Join(dir, "profile"), "--print-to-pdf=" + out, (&url.URL{Scheme: "file", Path: path}).String()}
	if os.Geteuid() == 0 {
		args = append([]string{"--no-sandbox"}, args...) // the browser refuses to start as root otherwise
	}
	cmd := exec.Command(exe, args...)
	hideConsole(cmd)
	if err := cmd.Start(); err != nil {
		return nil, &appError{Code: "pdf"}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		cmd.Process.Kill()
	}
	// Edge may hand the work to another process, so the file can arrive a moment later.
	for range 40 {
		if pdf, err := os.ReadFile(out); err == nil && strings.Contains(string(pdf[max(0, len(pdf)-64):]), "%%EOF") {
			return pdf, nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return nil, &appError{Code: "pdf"}
}
