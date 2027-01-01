package main

import (
	"context"
	"net"
	"strings"
	"time"
)

// hostname asks the router first, then the device itself: mDNS (Apple, Linux, printers) and NetBIOS (Windows).
func hostname(ip string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if names, err := net.DefaultResolver.LookupAddr(ctx, ip); err == nil && len(names) > 0 {
		if name := strings.TrimSuffix(names[0], "."); name != ip {
			return name
		}
	}
	if name := mdnsName(ip); name != "" {
		return name
	}
	return netbiosName(ip)
}

func ask(address string, query []byte) []byte {
	c, err := net.DialTimeout("udp4", address, time.Second)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(900 * time.Millisecond))
	if _, err := c.Write(query); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func mdnsName(ip string) string {
	p := strings.Split(ip, ".")
	if len(p) != 4 {
		return ""
	}
	query := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range []string{p[3], p[2], p[1], p[0], "in-addr", "arpa"} {
		query = append(append(query, byte(len(label))), label...)
	}
	return parsePointer(ask(net.JoinHostPort(ip, "5353"), append(query, 0, 0, 12, 0, 1)))
}

// dnsName reads a possibly compressed name and returns the position after it, or -1.
func dnsName(msg []byte, at int) (string, int) {
	var labels []string
	end, jumps := -1, 0
	for at >= 0 && at < len(msg) {
		n := int(msg[at])
		switch {
		case n == 0:
			if end < 0 {
				end = at + 1
			}
			return strings.Join(labels, "."), end
		case n >= 0xC0:
			if jumps++; at+1 >= len(msg) || jumps > 20 {
				return "", -1
			}
			if end < 0 {
				end = at + 2
			}
			at = (n&0x3F)<<8 | int(msg[at+1])
		default:
			if n > 63 || at+1+n > len(msg) {
				return "", -1
			}
			labels = append(labels, string(msg[at+1:at+1+n]))
			at += 1 + n
		}
	}
	return "", -1
}

func parsePointer(msg []byte) string {
	if len(msg) < 12 {
		return ""
	}
	questions, answers, at := int(msg[4])<<8|int(msg[5]), int(msg[6])<<8|int(msg[7]), 12
	for range questions {
		if _, at = dnsName(msg, at); at < 0 {
			return ""
		}
		at += 4
	}
	for range answers {
		if _, at = dnsName(msg, at); at < 0 || at+10 > len(msg) {
			return ""
		}
		kind, size := int(msg[at])<<8|int(msg[at+1]), int(msg[at+8])<<8|int(msg[at+9])
		at += 10
		if kind == 12 {
			name, _ := dnsName(msg, at)
			return strings.TrimSuffix(name, ".local")
		}
		at += size
	}
	return ""
}

func netbiosName(ip string) string {
	query := append([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32}, "CK"+strings.Repeat("A", 30)...)
	return parseNetBIOS(ask(net.JoinHostPort(ip, "137"), append(query, 0, 0, 0x21, 0, 1)))
}

func parseNetBIOS(msg []byte) string {
	if len(msg) < 57 {
		return ""
	}
	for i := range int(msg[56]) {
		at := 57 + i*18
		if at+18 > len(msg) {
			break
		}
		if msg[at+15] == 0 && msg[at+16]&0x80 == 0 { // the computer itself, not its workgroup
			return strings.TrimSpace(string(msg[at : at+15]))
		}
	}
	return ""
}
