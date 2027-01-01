package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

func hideConsole(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

func isRefused(err error) bool { return errors.Is(err, syscall.Errno(10061)) }

// socketOptions makes a refused connection fail at once. Windows otherwise retries for about two seconds.
func socketOptions(_, _ string, c syscall.RawConn) error {
	const initialRTO = 0x98000011 // SIO_TCP_INITIAL_RTO
	in := struct {
		rtt    uint16
		maxSyn uint8
	}{0xFFFF, 0xFE} // keep the default time, no repeated attempts
	return c.Control(func(fd uintptr) {
		var n uint32
		// Older Windows versions do not know this option. The scan then works, only slower.
		_ = syscall.WSAIoctl(syscall.Handle(fd), initialRTO, (*byte)(unsafe.Pointer(&in)), uint32(unsafe.Sizeof(in)), nil, 0, &n, nil, 0)
	})
}

func findBrowser() string {
	for _, rel := range []string{`Microsoft\Edge\Application\msedge.exe`, `Google\Chrome\Application\chrome.exe`} {
		for _, root := range []string{"ProgramFiles(x86)", "ProgramFiles", "ProgramW6432", "LocalAppData"} {
			if base := os.Getenv(root); base != "" {
				if p := filepath.Join(base, rel); exists(p) {
					return p
				}
			}
		}
	}
	return ""
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func openDefault(address string) {
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", address).Start()
}

// neighbor is MIB_IPNET_ROW2 from netioapi.h. Its size must be 88 bytes.
type neighbor struct {
	family, port  uint16
	address       [4]byte
	_             [20]byte
	index         uint32
	luid          uint64
	mac           [32]byte
	macLength     uint32
	state         uint32
	flags         uint32
	reachableTime uint32
}

var _ [88]byte = [unsafe.Sizeof(neighbor{})]byte{}

var (
	bestInterface   = ipHelper.NewProc("GetBestInterface")
	resolveNeighbor = ipHelper.NewProc("ResolveIpNetEntry2")
	sendARP         = ipHelper.NewProc("SendARP")
)

// linkLayer asks every address by ARP. Windows first discards what it remembered, so only devices
// that answer now are returned.
func linkLayer(ips []string, run runner, stopped func() bool) map[string]string {
	if bestInterface.Find() != nil || resolveNeighbor.Find() != nil {
		return nil
	}
	found := map[string]string{}
	var mu sync.Mutex
	run("discover", len(ips), 128, func(i int) {
		if stopped() {
			return
		}
		if mac := resolveMAC(ips[i]); mac != "" {
			mu.Lock()
			found[ips[i]] = mac
			mu.Unlock()
		}
	})
	return found
}

func resolveMAC(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() {
		return ""
	}
	row := neighbor{family: syscall.AF_INET, address: a.As4()}
	if r, _, _ := bestInterface.Call(uintptr(binary.LittleEndian.Uint32(row.address[:])), uintptr(unsafe.Pointer(&row.index))); r != 0 {
		return ""
	}
	r, _, _ := resolveNeighbor.Call(uintptr(unsafe.Pointer(&row)), 0)
	if r == uintptr(syscall.ERROR_ACCESS_DENIED) { // the older function needs no special rights
		row.macLength = uint32(len(row.mac))
		r, _, _ = sendARP.Call(uintptr(binary.LittleEndian.Uint32(row.address[:])), 0,
			uintptr(unsafe.Pointer(&row.mac)), uintptr(unsafe.Pointer(&row.macLength)))
	}
	if r != 0 || row.macLength != 6 {
		return ""
	}
	mac := strings.ToUpper(net.HardwareAddr(row.mac[:6]).String())
	if mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
		return ""
	}
	return mac
}

// ifRow mirrors the start of MIB_IF_ROW2 from netioapi.h. Its size must be 1352 bytes.
type ifRow struct {
	luid                                          uint64
	index                                         uint32
	guid                                          [16]byte
	alias, description                            [257]uint16
	addressLength                                 uint32
	address, permanent                            [32]byte
	mtu, kind, tunnel, media, medium              uint32
	access, direction                             uint32
	flags                                         uint8
	oper, admin, connected                        uint32
	networkGUID                                   [16]byte
	connection                                    uint32
	sendSpeed, receiveSpeed                       uint64
	inBytes, inUnicast, inOther                   uint64
	inDiscards, inErrors, inUnknown               uint64
	inUnicastBytes, inMulticastBytes, inBroadcast uint64
	outBytes, outUnicast, outOther                uint64
	outDiscards, outErrors                        uint64
	outUnicastBytes, outMulticastBytes            uint64
	outBroadcast, outQueue                        uint64
}

var _ [1352]byte = [unsafe.Sizeof(ifRow{})]byte{}

var (
	ipHelper   = syscall.NewLazyDLL("iphlpapi.dll")
	getIfTable = ipHelper.NewProc("GetIfTable2")
	freeTable  = ipHelper.NewProc("FreeMibTable")
)

// counters adds up the physical network adapters of this computer.
func counters() map[string]any {
	if getIfTable.Find() != nil || freeTable.Find() != nil {
		return nil
	}
	var table *struct {
		n    uint32
		rows [1]ifRow
	}
	if r, _, _ := getIfTable.Call(uintptr(unsafe.Pointer(&table))); r != 0 || table == nil {
		return nil
	}
	defer freeTable.Call(uintptr(unsafe.Pointer(table)))
	var rx, tx, prx, ptx uint64
	for _, r := range unsafe.Slice(&table.rows[0], table.n) {
		if r.flags&1 == 0 || r.flags&2 != 0 { // hardware adapters only, without filter layers
			continue
		}
		rx, tx = rx+r.inBytes, tx+r.outBytes
		prx, ptx = prx+r.inUnicast+r.inOther, ptx+r.outUnicast+r.outOther
	}
	return map[string]any{"rx": rx, "tx": tx, "prx": prx, "ptx": ptx, "t": float64(time.Now().UnixMilli()) / 1000}
}
