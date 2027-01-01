//go:build !windows

package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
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

// linkLayer returns the addresses that answer ARP right now. Linux tests a remembered address again
// when it is used: after about nine seconds, devices that are gone have lost their entry.
func linkLayer(ips []string, run runner, stopped func() bool) map[string]string {
	if _, err := os.ReadFile("/proc/net/arp"); err != nil {
		return nil
	}
	run("discover", len(ips), 64, func(i int) {
		if c, err := net.Dial("udp4", net.JoinHostPort(ips[i], "9")); err == nil {
			c.Write([]byte{0})
			c.Close()
		}
	})
	for range 19 {
		if stopped() {
			return map[string]string{}
		}
		time.Sleep(500 * time.Millisecond)
	}
	raw, _ := os.ReadFile("/proc/net/arp")
	table, found := parseARP(validARP(string(raw))), map[string]string{}
	for _, ip := range ips {
		if mac := table[ip]; mac != "" {
			found[ip] = mac
		}
	}
	return found
}

// validARP drops entries without the "complete" flag. Linux still prints the address of a device that is gone.
func validARP(text string) string {
	var keep []string
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) > 3 {
			if flags, err := strconv.ParseUint(f[2], 0, 32); err == nil && flags&2 != 0 {
				keep = append(keep, line)
			}
		}
	}
	return strings.Join(keep, "\n")
}

func setIcons(bool) error { return errors.ErrUnsupported }

func refreshCopy() error { return nil }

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
