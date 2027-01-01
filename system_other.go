//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

func hideConsole(*exec.Cmd) {}

func isRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }

func socketOptions(_, _ string, _ syscall.RawConn) error { return nil }

func findBrowser() string {
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

func openDefault(address string) { _ = exec.Command("xdg-open", address).Start() }

var virtual = regexp.MustCompile(`^(lo|docker|veth|br-|virbr|tun|tap)`)

func counters() map[string]any {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil
	}
	var sum [10]uint64
	for _, line := range strings.Split(string(raw), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		v := strings.Fields(rest)
		if !ok || len(v) < 10 || virtual.MatchString(strings.TrimSpace(name)) {
			continue
		}
		for i := range sum {
			n, _ := strconv.ParseUint(v[i], 10, 64)
			sum[i] += n
		}
	}
	return map[string]any{"rx": sum[0], "prx": sum[1], "tx": sum[8], "ptx": sum[9], "t": unixNow()}
}
