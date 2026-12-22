package gui

import (
	"image/color"
	"sync"

	"github.com/flopsy2iqq/fespeed/internal/iconart"
)

// trayIconSizes are the images of each tray icon. Windows picks the one
// matching the small-icon size of the current DPI (16 px at 100 %, 32 px at
// 200 %).
var trayIconSizes = []int{16, 20, 24, 32}

var (
	trayGreen      = color.NRGBA{0x22, 0xa8, 0x5a, 0xff}
	trayGreenDeep  = color.NRGBA{0x17, 0x80, 0x44, 0xff}
	trayYellow     = color.NRGBA{0xe8, 0xa8, 0x1c, 0xff}
	trayYellowDeep = color.NRGBA{0xc4, 0x86, 0x10, 0xff}
	trayRed        = color.NRGBA{0xd9, 0x3a, 0x34, 0xff}
	trayRedDeep    = color.NRGBA{0xa9, 0x25, 0x22, 0xff}
	trayGrey       = color.NRGBA{0x8c, 0x92, 0x9a, 0xff}
	trayGreyDeep   = color.NRGBA{0x6b, 0x71, 0x79, 0xff}
	trayDotAmber   = color.NRGBA{0xf0, 0xa0, 0x20, 0xff}
	trayDotRed     = color.NRGBA{0xe5, 0x3e, 0x3e, 0xff}
)

// trayStyle colours both lanes of the mark by state; the mobile lane is a
// deeper shade so the two stay apart.
func trayStyle(l trayLevel) iconart.Style {
	s := iconart.Style{Cable: trayGrey, Mobile: trayGreyDeep}
	switch l {
	case trayOK:
		s.Cable, s.Mobile = trayGreen, trayGreenDeep
	case trayPartial:
		s.Cable, s.Mobile = trayYellow, trayYellowDeep
	case trayDown:
		s.Cable, s.Mobile = trayRed, trayRedDeep
	case trayPaused:
		s.Dot = trayDotAmber
	case trayNoService:
		s.Dot = trayDotRed
	}
	return s
}

var (
	trayIconsMu sync.Mutex
	trayIcons   = map[trayLevel][]byte{}
)

// trayIcon returns the .ico bytes for a level, rendered once.
func trayIcon(l trayLevel) []byte {
	trayIconsMu.Lock()
	defer trayIconsMu.Unlock()
	if b, ok := trayIcons[l]; ok {
		return b
	}
	b := iconart.ICO(trayIconSizes, trayStyle(l))
	trayIcons[l] = b
	return b
}
