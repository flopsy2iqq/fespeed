// Package setuplock serializes the driver setup of every fespeed process on
// the machine: unpacking wintun.dll, installing the Wintun driver and
// creating the adapter. The service, `fespeed run` and the elevated `install`
// started from the window would otherwise do it at the same time.
package setuplock

import "errors"

// ErrBusy is returned by Do when another process keeps the lock for longer
// than the wait. fn did not run. The text is shown to the user.
var ErrBusy = errors.New("другой процесс fespeed настраивает драйвер Wintun")
