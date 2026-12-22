package dialer

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
)

// Failure is the class of a failed connection attempt (spec 6.4).
type Failure int

const (
	FailNone        Failure = iota // no error
	FailRefused                    // RST or ECONNREFUSED from the destination: a final answer
	FailTimeout                    // no answer in time
	FailUnreachable                // network or host unreachable, network down
	FailBind                       // the socket could not be bound to the link
	FailCanceled                   // the caller gave up
	FailOther                      // anything else
)

func (f Failure) String() string {
	switch f {
	case FailNone:
		return "none"
	case FailRefused:
		return "refused"
	case FailTimeout:
		return "timeout"
	case FailUnreachable:
		return "unreachable"
	case FailBind:
		return "bind"
	case FailCanceled:
		return "canceled"
	case FailOther:
		return "other"
	}
	return "unknown"
}

// Retryable reports whether another link may succeed where this one failed.
// A refusal is the destination's own answer and a cancellation is the
// caller's decision, so neither is retried.
func (f Failure) Retryable() bool {
	switch f {
	case FailTimeout, FailUnreachable, FailBind, FailOther:
		return true
	}
	return false
}

// errNoBinding is returned when a Link lacks the IPv4 address or the
// interface index needed to pin a socket to it. The dialer never opens an
// unbound socket.
var errNoBinding = errors.New("link has no IPv4 address or interface index")

// Classify maps a dial error to its Failure class: WSAECONNREFUSED or
// ECONNREFUSED is Refused; WSAETIMEDOUT, a context deadline or an i/o timeout
// is Timeout; WSAENETUNREACH, WSAEHOSTUNREACH or WSAENETDOWN is Unreachable;
// WSAEADDRNOTAVAIL, WSAEADDRINUSE or any error from bind or setsockopt is
// Bind; context.Canceled is Canceled. The equivalent Win32 codes
// (ERROR_CONNECTION_REFUSED and friends) are mapped the same way.
func Classify(err error) Failure {
	if err == nil {
		return FailNone
	}
	if errors.Is(err, context.Canceled) {
		return FailCanceled
	}
	if errors.Is(err, errNoBinding) {
		return FailBind
	}
	var se *os.SyscallError
	if errors.As(err, &se) && (se.Syscall == "bind" || se.Syscall == "setsockopt") {
		return FailBind
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if f, ok := classifyPlatformErrno(errno); ok {
			return f
		}
		if f, ok := classifyErrno(errno); ok {
			return f
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return FailTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return FailTimeout
	}
	return FailOther
}

// classifyErrno maps the POSIX error names. On Windows these are values
// invented by package syscall; the real Winsock codes are handled by
// classifyPlatformErrno.
func classifyErrno(e syscall.Errno) (Failure, bool) {
	switch e {
	case syscall.ECONNREFUSED:
		return FailRefused, true
	case syscall.ETIMEDOUT:
		return FailTimeout, true
	case syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN:
		return FailUnreachable, true
	case syscall.EADDRNOTAVAIL, syscall.EADDRINUSE:
		return FailBind, true
	}
	return FailNone, false
}
