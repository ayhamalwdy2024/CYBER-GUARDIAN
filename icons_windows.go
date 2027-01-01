package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	ole          = syscall.NewLazyDLL("ole32.dll")
	shell        = syscall.NewLazyDLL("shell32.dll")
	coInit       = ole.NewProc("CoInitializeEx")
	coUninit     = ole.NewProc("CoUninitialize")
	coCreate     = ole.NewProc("CoCreateInstance")
	coFree       = ole.NewProc("CoTaskMemFree")
	knownFolder  = shell.NewProc("SHGetKnownFolderPath")
	changeNotify = shell.NewProc("SHChangeNotify")

	desktopID    = syscall.GUID{Data1: 0xB4BFCC3A, Data2: 0xDB2C, Data3: 0x424C, Data4: [8]byte{0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41}}
	programsID   = syscall.GUID{Data1: 0xA77F5D77, Data2: 0x2E2B, Data3: 0x44C3, Data4: [8]byte{0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51}}
	localAppID   = syscall.GUID{Data1: 0xF1B32785, Data2: 0x6FBA, Data3: 0x4FCF, Data4: [8]byte{0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91}}
	shellLinkID  = syscall.GUID{Data1: 0x00021401, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	linkFaceID   = syscall.GUID{Data1: 0x000214F9, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	persistentID = syscall.GUID{Data1: 0x0000010B, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
)

const linkName = "Cyber Guardian.lnk"

func folderPath(id *syscall.GUID) (string, error) {
	var p *uint16
	r, _, _ := knownFolder.Call(uintptr(unsafe.Pointer(id)), 0, 0, uintptr(unsafe.Pointer(&p)))
	defer coFree.Call(uintptr(unsafe.Pointer(p)))
	if r != 0 || p == nil {
		return "", fmt.Errorf("folder not found: %#x", r)
	}
	return syscall.UTF16ToString(unsafe.Slice(p, 32768)[:length(p)]), nil
}

func length(p *uint16) int {
	n := 0
	for *(*uint16)(unsafe.Add(unsafe.Pointer(p), n*2)) != 0 {
		n++
	}
	return n
}

// object is a COM object: a pointer to its table of functions.
type object struct{ table *[32]uintptr }

func (o *object) call(method int, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(o.table[method], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	if int32(r) < 0 {
		return fmt.Errorf("shortcut error %#x", uint32(r))
	}
	return nil
}

// writeLink saves a shortcut through the Windows shell.
func writeLink(path, target string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, _ := coInit.Call(0, 2); int32(r) >= 0 {
		defer coUninit.Call()
	}
	var link, file *object
	if r, _, _ := coCreate.Call(uintptr(unsafe.Pointer(&shellLinkID)), 0, 1, uintptr(unsafe.Pointer(&linkFaceID)), uintptr(unsafe.Pointer(&link))); r != 0 {
		return fmt.Errorf("shortcut error %#x", r)
	}
	defer link.call(2)
	text := func(s string) uintptr { p, _ := syscall.UTF16PtrFromString(s); return uintptr(unsafe.Pointer(p)) }
	if err := errors.Join(link.call(20, text(target)), link.call(9, text(filepath.Dir(target))),
		link.call(17, text(target), 0), link.call(7, text("Cyber Guardian")),
		link.call(0, uintptr(unsafe.Pointer(&persistentID)), uintptr(unsafe.Pointer(&file)))); err != nil {
		return err
	}
	defer file.call(2)
	return file.call(6, text(path), 1)
}

// setIcons shows the program in the Start menu and on the desktop, or removes it from there.
// The icons open a copy in the user's program folder, so cleaning the downloads does not break them.
func setIcons(on bool) error {
	desktop, err1 := folderPath(&desktopID)
	programs, err2 := folderPath(&programsID)
	local, err3 := folderPath(&localAppID)
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	links := []string{filepath.Join(programs, linkName), filepath.Join(desktop, linkName)}
	target := filepath.Join(local, "Programs", "CyberGuardian", "CyberGuardian.exe")
	defer changeNotify.Call(0x08000000, 0, 0, 0) // refresh the icons
	if !on {
		for _, p := range links {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		os.Remove(target) // fails harmlessly while the program runs from there
		return nil
	}
	if err := updateCopy(target); err != nil {
		return err
	}
	for _, p := range links {
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), writeLink(p, target)); err != nil {
			return err
		}
	}
	return nil
}

func refreshCopy() error {
	local, err := folderPath(&localAppID)
	if err != nil {
		return err
	}
	return updateCopy(filepath.Join(local, "Programs", "CyberGuardian", "CyberGuardian.exe"))
}

func updateCopy(target string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if a, err := os.Stat(self); err == nil {
		if b, err := os.Stat(target); err == nil && os.SameFile(a, b) {
			return nil
		}
	}
	mine, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(target); err == nil && bytes.Equal(old, mine) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	// A running program cannot be overwritten, but it can be renamed.
	os.Remove(target + ".old")
	os.Rename(target, target+".old")
	if err := os.WriteFile(target, mine, 0o755); err != nil {
		os.Rename(target+".old", target)
		return err
	}
	os.Remove(target + ".old")
	return nil
}
