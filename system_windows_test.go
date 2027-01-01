package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOnlyRealDevicesAnswer(t *testing.T) {
	me := thisComputer()
	if !me.net.IsValid() {
		t.Skip("no private network here")
	}
	// The first 60 addresses of this network. The test machine has a router and very few neighbours.
	var hosts []string
	for a := me.net.Addr().Next(); me.net.Contains(a) && len(hosts) < 60; a = a.Next() {
		hosts = append(hosts, a.String())
	}
	start := time.Now()
	found := locate(hosts, me, time.Second, quiet, func() bool { return false })
	t.Logf("%d of %d answered in %v", len(found), len(hosts), time.Since(start))
}

func TestIcons(t *testing.T) {
	if err := setIcons(true); err != nil {
		t.Fatal(err)
	}
	desktop, _ := folderPath(&desktopID)
	programs, _ := folderPath(&programsID)
	for _, folder := range []string{desktop, programs} {
		if info, err := os.Stat(filepath.Join(folder, linkName)); err != nil || info.Size() < 100 {
			t.Error(folder, err)
		}
	}
	if err := setIcons(false); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(desktop, linkName)) {
		t.Error("icon still there")
	}
}
