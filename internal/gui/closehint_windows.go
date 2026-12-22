//go:build windows

package gui

import (
	"errors"
	"log/slog"
	"runtime"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// hintKeyPath holds the per-user flag of the close hint (a variable so tests
// can use a scratch key).
var hintKeyPath = `Software\fespeed`

// hintValueName is the DWORD that is 1 once the hint has been shown.
const hintValueName = "trayHintShown"

// takeCloseHint reports whether the close hint is still due for this account
// and, if so, records it as shown. When the flag cannot be read for any
// reason other than its absence, the hint is skipped rather than risk
// showing it on every close.
func takeCloseHint(log *slog.Logger) bool {
	if log == nil {
		log = slog.Default()
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, hintKeyPath, registry.QUERY_VALUE)
	switch {
	case err == nil:
		v, _, err := k.GetIntegerValue(hintValueName)
		k.Close()
		if err == nil && v != 0 {
			return false
		}
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			return false
		}
	case !errors.Is(err, registry.ErrNotExist):
		return false
	}
	k, _, err = registry.CreateKey(registry.CURRENT_USER, hintKeyPath, registry.SET_VALUE)
	if err != nil {
		// Shown anyway; the in-process once still limits it to this launch.
		log.Warn("gui: cannot record the close hint", "err", err)
		return true
	}
	defer k.Close()
	if err := k.SetDWordValue(hintValueName, 1); err != nil {
		log.Warn("gui: cannot record the close hint", "err", err)
	}
	return true
}

// showCloseHint shows the hint in a message box owned by no window (the
// fespeed window is hidden by then). MessageBox runs its own message loop,
// so it gets a locked OS thread of its own instead of the UI thread.
func showCloseHint(log *slog.Logger) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	text, _ := windows.UTF16PtrFromString(closeHintText)
	title, _ := windows.UTF16PtrFromString(closeHintTitle)
	flags := uint32(windows.MB_OK | windows.MB_ICONINFORMATION | windows.MB_SETFOREGROUND | windows.MB_TOPMOST)
	if _, err := windows.MessageBox(0, text, title, flags); err != nil {
		log.Warn("gui: close hint", "err", err)
	}
}
