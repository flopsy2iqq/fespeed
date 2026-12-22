//go:build windows && fespeed_admin

package tun

// Admin-only smoke test: it creates the real "fespeed" adapter. Run it
// elevated with: go test -tags fespeed_admin -run TestAdmin ./internal/tun/

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// copyWintun puts the embedded wintun.dll next to the test binary, where
// wintun-go looks for it.
func copyWintun(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if _, err := os.Stat(dst); err == nil {
		return
	}
	src, err := os.Open(filepath.Join("..", "install", "wintun", "amd64", "wintun.dll"))
	if err != nil {
		t.Skipf("wintun.dll not available: %v", err)
	}
	defer src.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if _, err := io.Copy(out, src); err != nil {
		t.Fatal(err)
	}
}

func TestAdminOpenClose(t *testing.T) {
	copyWintun(t)
	if err := ClaimInstance(); errors.Is(err, ErrOtherInstance) {
		t.Skip("a fespeed service or run is active; its adapter and routes are left alone")
	} else if err != nil {
		t.Fatalf("ClaimInstance: %v", err)
	}
	defer ReleaseInstance()
	prefix, err := ChooseSubnet()
	if err != nil {
		t.Fatalf("ChooseSubnet: %v", err)
	}
	d, err := Open(prefix, DefaultMTU)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()
	if d.LUID() == 0 {
		t.Fatal("LUID is zero")
	}
	row, err := winipcfg.LUID(d.LUID()).IPAddress(d.Addr())
	if err != nil {
		t.Fatalf("address %s not on the adapter: %v", d.Addr(), err)
	}
	if int(row.OnLinkPrefixLength) != prefix.Bits() {
		t.Fatalf("prefix length = %d, want %d", row.OnLinkPrefixLength, prefix.Bits())
	}
	ipif, err := winipcfg.LUID(d.LUID()).IPInterface(2 /* AF_INET */)
	if err != nil {
		t.Fatal(err)
	}
	if ipif.UseAutomaticMetric || ipif.Metric != Metric {
		t.Fatalf("metric: automatic=%v metric=%d", ipif.UseAutomaticMetric, ipif.Metric)
	}
	if err := d.AddCaptureRoutes(); err != nil {
		t.Fatalf("AddCaptureRoutes: %v", err)
	}
	if err := d.RemoveCaptureRoutes(); err != nil {
		t.Fatalf("RemoveCaptureRoutes: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
}
