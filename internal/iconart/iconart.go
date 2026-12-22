// Package iconart draws the fespeed mark at any pixel size, for the executable
// icon and the tray states. The mark is the letter f made of two lanes: the
// mobile lane comes in from the left as the crossbar, turns up beside the cable
// lane, which is the stem, and both leave to the right side by side.
package iconart

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
)

// Style describes one rendering of the mark.
type Style struct {
	Background color.NRGBA // zero alpha: transparent
	Cable      color.NRGBA // the stem and the right half of the crossbar
	Mobile     color.NRGBA // the lane that comes in from the left
	Dot        color.NRGBA // zero alpha: no status dot
}

// Colours of the brand mark.
var (
	Blue     = color.NRGBA{0x2f, 0x6f, 0xe4, 0xff}
	Amber    = color.NRGBA{0xe0, 0x90, 0x1c, 0xff}
	Graphite = color.NRGBA{0x1a, 0x1f, 0x27, 0xff}

	// On graphite.
	LightBlue  = color.NRGBA{0x5b, 0x8f, 0xf5, 0xff}
	LightAmber = color.NRGBA{0xf2, 0xa9, 0x3b, 0xff}
)

// AppStyle is the executable icon: the mark on a graphite tile.
var AppStyle = Style{Background: Graphite, Cable: LightBlue, Mobile: LightAmber}

type pt struct{ x, y float64 }

// lane is the width of one lane in the 24-unit design grid. The centre lines
// below are one lane apart, so the lanes touch.
const lane = 3.0

// The centre lines of the mark, as SVG paths in the 24x24 grid (the same ones
// are in docs/assets/logo.svg and internal/gui/frontend/index.html):
//
//	mobile  M3 14.5 H6.5 A3 3 0 0 0 9.5 11.5 V9.5 A5.5 5.5 0 0 1 15 4 H21
//	cable   M12.5 22 V9.5 A2.5 2.5 0 0 1 15 7 H21
//	bar     M12.5 14.5 H19
//
// seam runs where the two lanes touch and is painted under the cable lane, so
// that no background shows between two antialiased edges.
var (
	mobile = join([]pt{{3, 14.5}}, arc(6.5, 11.5, 3, 90, 0), arc(15, 9.5, 5.5, 180, 270), []pt{{21, 4}})
	seam   = join([]pt{{11, 11.5}}, arc(15, 9.5, 4, 180, 270), []pt{{21, 5.5}})
	cable  = join([]pt{{12.5, 22}}, arc(15, 9.5, 2.5, 180, 270), []pt{{21, 7}})
	bar    = []pt{{12.5, 14.5}, {19, 14.5}}
)

// arc samples a circular arc; angles are in degrees, clockwise on screen
// (y grows downwards), starting from the positive x axis.
func arc(cx, cy, r, from, to float64) []pt {
	const n = 24
	out := make([]pt, 0, n+1)
	for i := 0; i <= n; i++ {
		a := (from + (to-from)*float64(i)/n) * math.Pi / 180
		out = append(out, pt{cx + r*math.Cos(a), cy + r*math.Sin(a)})
	}
	return out
}

func join(parts ...[]pt) []pt {
	var out []pt
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// Render draws the mark into a size x size image.
func Render(size int, s Style) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	scale := float64(size) / 24
	// Inset the mark a little when it sits on a tile.
	inset := 0.0
	if s.Background.A > 0 {
		inset = 2.5
		if size <= 32 {
			inset = 1 // every pixel counts
		}
	}
	k := (24 - 2*inset) / 24 * scale
	radius := 5.0 * scale // tile corner radius
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			x, y := float64(px)+0.5, float64(py)+0.5
			var c color.NRGBA
			if s.Background.A > 0 {
				c = over(c, s.Background, roundedRectCoverage(x, y, float64(size), radius))
			}
			gx, gy := (x-inset*scale)/k, (y-inset*scale)/k
			c = over(c, s.Mobile, strokeCoverage(gx, gy, mobile, lane/2, k))
			c = over(c, s.Mobile, strokeCoverage(gx, gy, seam, 1, k))
			c = over(c, s.Cable, math.Max(
				strokeCoverage(gx, gy, cable, lane/2, k),
				strokeCoverage(gx, gy, bar, lane/2, k)))
			if s.Dot.A > 0 {
				d := math.Hypot(x-float64(size)*0.8, y-float64(size)*0.8)
				c = over(c, s.Dot, clamp01(float64(size)*0.19-d+0.5))
			}
			img.SetNRGBA(px, py, c)
		}
	}
	return img
}

// strokeCoverage is the antialiased coverage of a polyline of half-width hw
// (grid units) at grid point (x, y); k is pixels per grid unit. The ends are cut
// square: the path must lie wholly between the lines through its two ends.
func strokeCoverage(x, y float64, path []pt, hw, k float64) float64 {
	best := math.MaxFloat64
	for i := 0; i+1 < len(path); i++ {
		if d := segDist(x, y, path[i], path[i+1]); d < best {
			best = d
		}
	}
	n := len(path)
	inside := math.Min(ahead(x, y, path[0], path[1]), ahead(x, y, path[n-1], path[n-2]))
	return clamp01(math.Min(hw-best, inside)*k + 0.5)
}

// ahead is how far (x, y) lies past a in the direction of b.
func ahead(x, y float64, a, b pt) float64 {
	dx, dy := b.x-a.x, b.y-a.y
	return ((x-a.x)*dx + (y-a.y)*dy) / math.Hypot(dx, dy)
}

func segDist(x, y float64, a, b pt) float64 {
	dx, dy := b.x-a.x, b.y-a.y
	l2 := dx*dx + dy*dy
	t := 0.0
	if l2 > 0 {
		t = ((x-a.x)*dx + (y-a.y)*dy) / l2
		t = math.Max(0, math.Min(1, t))
	}
	return math.Hypot(x-(a.x+t*dx), y-(a.y+t*dy))
}

func roundedRectCoverage(x, y, size, r float64) float64 {
	cx := math.Max(r-x, math.Max(0, x-(size-r)))
	cy := math.Max(r-y, math.Max(0, y-(size-r)))
	if cx <= 0 || cy <= 0 {
		// Inside the straight edges.
		return clamp01(math.Min(math.Min(x, size-x), math.Min(y, size-y)) + 0.5)
	}
	return clamp01(r - math.Hypot(cx, cy) + 0.5)
}

func over(dst, src color.NRGBA, cov float64) color.NRGBA {
	if cov <= 0 || src.A == 0 {
		return dst
	}
	sa := float64(src.A) / 255 * cov
	da := float64(dst.A) / 255
	oa := sa + da*(1-sa)
	if oa <= 0 {
		return color.NRGBA{}
	}
	mix := func(s, d uint8) uint8 {
		return uint8(math.Round((float64(s)*sa + float64(d)*da*(1-sa)) / oa))
	}
	return color.NRGBA{mix(src.R, dst.R), mix(src.G, dst.G), mix(src.B, dst.B), uint8(math.Round(oa * 255))}
}

func clamp01(v float64) float64 { return math.Max(0, math.Min(1, v)) }

// PNG encodes Render(size, s).
func PNG(size int, s Style) []byte {
	var b bytes.Buffer
	_ = png.Encode(&b, Render(size, s))
	return b.Bytes()
}

// ICO builds a Windows .ico file with one PNG-compressed image per size.
func ICO(sizes []int, s Style) []byte {
	pngs := make([][]byte, len(sizes))
	for i, sz := range sizes {
		pngs[i] = PNG(sz, s)
	}
	var b bytes.Buffer
	le := binary.LittleEndian
	binary.Write(&b, le, [3]uint16{0, 1, uint16(len(sizes))})
	offset := 6 + 16*len(sizes)
	for i, sz := range sizes {
		dim := uint8(sz)
		if sz >= 256 {
			dim = 0
		}
		b.WriteByte(dim)
		b.WriteByte(dim)
		b.WriteByte(0)                   // palette
		b.WriteByte(0)                   // reserved
		binary.Write(&b, le, uint16(1))  // planes
		binary.Write(&b, le, uint16(32)) // bits per pixel
		binary.Write(&b, le, uint32(len(pngs[i])))
		binary.Write(&b, le, uint32(offset))
		offset += len(pngs[i])
	}
	for _, p := range pngs {
		b.Write(p)
	}
	return b.Bytes()
}
