//go:build windows && fespeed_admin

package wfp

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// TestAdminSmoke opens the real dynamic WFP session, installs every filter
// and closes it again; the filters vanish with the session. Needs an elevated
// prompt: go test -tags fespeed_admin ./internal/wfp/...
func TestAdminSmoke(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := winipcfg.GetIPInterfaceTable(windows.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	var loopback uint64
	for _, r := range rows {
		if uint64(r.InterfaceLUID)>>48 == 24 {
			loopback = uint64(r.InterfaceLUID)
		}
	}
	if loopback == 0 {
		t.Skip("no loopback interface")
	}
	fw, err := Open(exe, loopback, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := fw.SetIPv6Block([]uint64{loopback}); err != nil {
		t.Errorf("SetIPv6Block: %v", err)
	}
	if err := fw.SetIPv6Block(nil); err != nil {
		t.Errorf("SetIPv6Block(nil): %v", err)
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
