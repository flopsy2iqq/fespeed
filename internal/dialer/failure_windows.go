package dialer

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// classifyPlatformErrno maps Winsock codes and their Win32 equivalents, which
// overlapped I/O may report instead (ERROR_CONNECTION_REFUSED and friends).
func classifyPlatformErrno(e syscall.Errno) (Failure, bool) {
	switch e {
	case windows.WSAECONNREFUSED, windows.ERROR_CONNECTION_REFUSED:
		return FailRefused, true
	case windows.WSAETIMEDOUT, windows.ERROR_SEM_TIMEOUT:
		return FailTimeout, true
	case windows.WSAENETUNREACH, windows.WSAEHOSTUNREACH, windows.WSAENETDOWN,
		windows.ERROR_NETWORK_UNREACHABLE, windows.ERROR_HOST_UNREACHABLE:
		return FailUnreachable, true
	case windows.WSAEADDRNOTAVAIL, windows.WSAEADDRINUSE:
		return FailBind, true
	}
	return FailNone, false
}
