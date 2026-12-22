//go:build windows

package gui

import (
	"errors"
	"fmt"
	"unicode/utf16"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/w32"
	"golang.org/x/sys/windows"
)

const (
	// wndClass is the window class of the GUI's Wails windows
	// (application.WindowsOptions.WndClass), the message-only window of the
	// tray icon included.
	wndClass = "fespeedWindow"

	// trayIconUID is the uID of the tray icon: Wails numbers the tray icons
	// of an app from 1 (windowsSystemTray.uid = SystemTray.id), and the GUI
	// has one.
	trayIconUID = 1

	// balloonTitle heads the tray notifications.
	balloonTitle = "fespeed"

	// maxMessageWindows bounds the search for the tray icon's window.
	maxMessageWindows = 1024
)

var procFindWindowExW = windows.NewLazySystemDLL("user32.dll").NewProc("FindWindowExW")

// showTrayBalloon shows text as a notification of the GUI's tray icon;
// Windows 10 shows it as a toast and keeps it in the action centre. Wails
// does not expose the icon's window, so it is looked up: the message-only
// window of class wndClass in this process (Wails' single-instance window
// has a class of its own). Call it on the UI thread, where Wails changes the
// icon too.
func showTrayBalloon(title, text string) error {
	hwnd, err := findMessageWindow(wndClass, windows.GetCurrentProcessId())
	if err != nil {
		return err
	}
	nid := w32.NOTIFYICONDATA{
		HWnd:        hwnd,
		UID:         trayIconUID,
		UFlags:      w32.NIF_INFO,
		DwInfoFlags: w32.NIIF_INFO | w32.NIIF_RESPECT_QUIET_TIME,
	}
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	putUTF16(nid.SzInfoTitle[:], title)
	putUTF16(nid.SzInfo[:], text)
	if !w32.ShellNotifyIcon(w32.NIM_MODIFY, &nid) {
		return errors.New("Shell_NotifyIcon did not accept the tray notification")
	}
	return nil
}

// findMessageWindow returns the first message-only window of class that
// belongs to process pid.
func findMessageWindow(class string, pid uint32) (w32.HWND, error) {
	cls, err := windows.UTF16PtrFromString(class)
	if err != nil {
		return 0, err
	}
	var after uintptr
	for range maxMessageWindows {
		h, _, _ := procFindWindowExW.Call(uintptr(w32.HWND_MESSAGE), after, uintptr(unsafe.Pointer(cls)), 0)
		if h == 0 {
			break
		}
		if _, p := w32.GetWindowThreadProcessId(w32.HWND(h)); uint32(p) == pid {
			return w32.HWND(h), nil
		}
		after = h
	}
	return 0, fmt.Errorf("no window %q of process %d: the tray icon is not there", class, pid)
}

// putUTF16 writes s into the fixed-size UTF-16 field dst with a terminating
// zero, cut to fit without splitting a surrogate pair.
func putUTF16(dst []uint16, s string) {
	if len(dst) == 0 {
		return
	}
	u := utf16.Encode([]rune(s))
	if n := len(dst) - 1; len(u) > n {
		u = u[:n]
		if n > 0 && u[n-1] >= 0xd800 && u[n-1] < 0xdc00 { // a high surrogate without its pair
			u = u[:n-1]
		}
	}
	clear(dst)
	copy(dst, u)
}
