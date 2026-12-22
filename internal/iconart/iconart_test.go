package iconart

import (
	"bytes"
	"encoding/binary"
	"image/color"
	"image/png"
	"testing"
)

// at samples a rendering of the bare mark (no tile) at a design-grid point.
func at(t *testing.T, s Style, size int, gx, gy float64) color.NRGBA {
	t.Helper()
	k := float64(size) / 24
	return Render(size, s).NRGBAAt(int(gx*k), int(gy*k))
}

func TestMarkIsAnFOfTwoLanes(t *testing.T) {
	bare := Style{Cable: Blue, Mobile: Amber}
	for _, c := range []struct {
		part   string
		gx, gy float64
		want   color.NRGBA
	}{
		{"stem", 12.5, 19, Blue},
		{"inner lane of the hook", 18, 7, Blue},
		{"right half of the crossbar", 17, 14.5, Blue},
		{"lane coming in from the left", 4.5, 14.5, Amber},
		{"outer lane of the hook", 18, 4, Amber},
		{"outer lane along the stem", 9.5, 10, Amber},
		{"space under the hook", 18, 11, color.NRGBA{}},
		{"past the end of the hook", 21.6, 4, color.NRGBA{}},
		{"below the crossbar", 6, 19, color.NRGBA{}},
	} {
		if got := at(t, bare, 256, c.gx, c.gy); got != c.want {
			t.Errorf("%s: %v, want %v", c.part, got, c.want)
		}
	}
}

// The lanes touch: an antialiased edge on each side would let the background
// shine through as a hairline.
func TestNoSeamBetweenTheLanes(t *testing.T) {
	bare := Style{Cable: Blue, Mobile: Amber}
	for _, size := range []int{16, 20, 24, 32, 40, 48, 64, 256} {
		img := Render(size, bare)
		k := float64(size) / 24
		for y := int(4 * k); y <= int(7*k); y++ {
			if c := img.NRGBAAt(int(18*k), y); c.A != 255 {
				t.Errorf("%d px: pixel row %d of the hook has alpha %d", size, y, c.A)
			}
		}
	}
}

func TestTile(t *testing.T) {
	img := Render(64, AppStyle)
	if c := img.NRGBAAt(32, 3); c != AppStyle.Background {
		t.Fatalf("tile background expected near the top edge, got %v", c)
	}
	if c := img.NRGBAAt(0, 0); c.A == 255 {
		t.Fatalf("rounded corner should be transparent, got %v", c)
	}
}

func TestTransparentWithoutBackground(t *testing.T) {
	img := Render(16, Style{Cable: Blue, Mobile: Amber})
	if c := img.NRGBAAt(15, 0); c.A != 0 {
		t.Fatalf("corner should be transparent, got %v", c)
	}
}

func TestICOStructure(t *testing.T) {
	sizes := []int{16, 32, 256}
	ico := ICO(sizes, AppStyle)
	var hdr [3]uint16
	if err := binary.Read(bytes.NewReader(ico[:6]), binary.LittleEndian, &hdr); err != nil {
		t.Fatal(err)
	}
	if hdr != [3]uint16{0, 1, 3} {
		t.Fatalf("bad header %v", hdr)
	}
	for i := range sizes {
		e := ico[6+16*i : 6+16*(i+1)]
		size := binary.LittleEndian.Uint32(e[8:12])
		off := binary.LittleEndian.Uint32(e[12:16])
		img, err := png.Decode(bytes.NewReader(ico[off : off+size]))
		if err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		if img.Bounds().Dx() != sizes[i] {
			t.Fatalf("entry %d is %d px, want %d", i, img.Bounds().Dx(), sizes[i])
		}
	}
	if ico[6] != 16 || ico[6+32] != 0 {
		t.Fatalf("width bytes: %d and %d (256 is stored as 0)", ico[6], ico[6+32])
	}
}
