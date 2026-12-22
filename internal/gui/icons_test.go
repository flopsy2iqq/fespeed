package gui

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"testing"
)

// icoImages decodes every PNG entry of an .ico file, keyed by width.
func icoImages(t *testing.T, ico []byte) map[int]image.Image {
	t.Helper()
	if len(ico) < 6 {
		t.Fatal("ico too short")
	}
	var hdr [3]uint16
	if err := binary.Read(bytes.NewReader(ico[:6]), binary.LittleEndian, &hdr); err != nil {
		t.Fatal(err)
	}
	if hdr[0] != 0 || hdr[1] != 1 {
		t.Fatalf("bad ico header %v", hdr)
	}
	out := map[int]image.Image{}
	for i := range int(hdr[2]) {
		e := ico[6+16*i : 6+16*(i+1)]
		size := binary.LittleEndian.Uint32(e[8:12])
		off := binary.LittleEndian.Uint32(e[12:16])
		img, err := png.Decode(bytes.NewReader(ico[off : off+size]))
		if err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		out[img.Bounds().Dx()] = img
	}
	return out
}

func nrgba(img image.Image, x, y int) color.NRGBA {
	return color.NRGBAModel.Convert(img.At(x, y)).(color.NRGBA)
}

// stem samples the stem of a 32 px mark (grid point 12.5, 19).
func stem(img image.Image) color.NRGBA {
	k := 32.0 / 24
	return nrgba(img, int(12.5*k), int(19*k))
}

func TestTrayIconHasSmallAndLargeSizes(t *testing.T) {
	imgs := icoImages(t, trayIcon(trayOK))
	for _, sz := range []int{16, 32} {
		if _, ok := imgs[sz]; !ok {
			t.Fatalf("tray icon lacks a %d px image (has %v)", sz, len(imgs))
		}
	}
}

func TestTrayIconColours(t *testing.T) {
	green := stem(icoImages(t, trayIcon(trayOK))[32])
	if !(green.G > green.R+40 && green.G > green.B+20 && green.A > 200) {
		t.Fatalf("OK icon should be green, got %v", green)
	}
	yellow := stem(icoImages(t, trayIcon(trayPartial))[32])
	if !(yellow.R > 180 && yellow.G > 120 && yellow.B < 100) {
		t.Fatalf("partial icon should be yellow, got %v", yellow)
	}
	red := stem(icoImages(t, trayIcon(trayDown))[32])
	if !(red.R > red.G+80 && red.R > red.B+80) {
		t.Fatalf("down icon should be red, got %v", red)
	}
	grey := stem(icoImages(t, trayIcon(trayOff))[32])
	if d := int(grey.R) - int(grey.B); d > 20 || d < -20 || grey.A < 200 {
		t.Fatalf("off icon should be grey, got %v", grey)
	}
}

func TestTrayIconDots(t *testing.T) {
	at := func(l trayLevel) color.NRGBA {
		img := icoImages(t, trayIcon(l))[32]
		return nrgba(img, 25, 25) // iconart puts the dot centre at 0.8 * size

	}
	if c := at(trayOff); c.A != 0 {
		t.Fatalf("off icon has no dot, got %v at the dot position", c)
	}
	paused := at(trayPaused)
	if paused.A < 200 || paused.R < 180 || paused.B > 100 {
		t.Fatalf("paused icon should carry an amber dot, got %v", paused)
	}
	noSvc := at(trayNoService)
	if noSvc.A < 200 || noSvc.R < 180 || noSvc.G > 120 {
		t.Fatalf("no-service icon should carry a red dot, got %v", noSvc)
	}
}

func TestTrayIconsDistinctAndCached(t *testing.T) {
	seen := map[string]trayLevel{}
	for _, l := range []trayLevel{trayOff, trayPaused, trayNoService, trayDown, trayPartial, trayOK} {
		ico := trayIcon(l)
		if prev, dup := seen[string(ico)]; dup {
			t.Fatalf("levels %v and %v share an icon", prev, l)
		}
		seen[string(ico)] = l
		if again := trayIcon(l); &again[0] != &ico[0] {
			t.Fatalf("icon of level %v is rendered again instead of cached", l)
		}
	}
}
