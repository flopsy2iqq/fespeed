// Command mkres writes the Windows resource object for fespeed.exe: the icon
// drawn by internal/iconart, the application manifest (asInvoker, per-monitor
// DPI awareness, common controls v6) and version information.
//
//	go run ./tools/mkres -out cmd/fespeed/rsrc_windows_amd64.syso -version 0.1.0
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"

	"github.com/flopsy2iqq/fespeed/internal/iconart"
)

func main() {
	out := flag.String("out", "rsrc_windows_amd64.syso", "output .syso file")
	ver := flag.String("version", "0.1.0", "version string")
	flag.Parse()
	if err := run(*out, *ver); err != nil {
		fmt.Fprintln(os.Stderr, "mkres:", err)
		os.Exit(1)
	}
}

func run(out, ver string) error {
	rs := winres.ResourceSet{}

	ico := iconart.ICO([]int{16, 20, 24, 32, 40, 48, 64, 256}, iconart.AppStyle)
	icon, err := winres.LoadICO(bytes.NewReader(ico))
	if err != nil {
		return fmt.Errorf("icon: %w", err)
	}
	// Wails looks up "APPICON" for the window and default tray icon.
	if err := rs.SetIcon(winres.Name("APPICON"), icon); err != nil {
		return err
	}

	rs.SetManifest(winres.AppManifest{
		ExecutionLevel:      winres.AsInvoker,
		DPIAwareness:        winres.DPIPerMonitorV2,
		UseCommonControlsV6: true,
		Compatibility:       winres.Win10AndAbove,
		LongPathAware:       true,
	})

	num := numericVersion(ver)
	vi := version.Info{FileVersion: num, ProductVersion: num}
	vi.Set(0, version.ProductName, "fespeed")
	vi.Set(0, version.FileDescription, "fespeed — объединение интернет-источников")
	vi.Set(0, version.ProductVersion, ver)
	vi.Set(0, version.FileVersion, ver)
	vi.Set(0, version.OriginalFilename, "fespeed.exe")
	rs.SetVersionInfo(vi)

	f, err := os.Create(out)
	if err != nil {
		return err
	}
	if err := rs.WriteObject(f, winres.ArchAMD64); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// numericVersion turns "1.2.3-anything" into {1, 2, 3, 0}.
func numericVersion(s string) [4]uint16 {
	var v [4]uint16
	core := strings.SplitN(s, "-", 2)[0]
	for i, p := range strings.SplitN(core, ".", 4) {
		n, err := strconv.Atoi(p)
		if err == nil && n >= 0 && n <= 65535 {
			v[i] = uint16(n)
		}
	}
	return v
}
