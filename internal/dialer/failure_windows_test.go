//go:build windows

package dialer

import (
	"syscall"
	"testing"
)

func TestClassifyWinsock(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want Failure
	}{
		{"WSAECONNREFUSED", opErr("connectex", syscall.Errno(10061)), FailRefused},
		{"ERROR_CONNECTION_REFUSED", opErr("connectex", syscall.Errno(1225)), FailRefused},
		{"WSAETIMEDOUT", opErr("connectex", syscall.Errno(10060)), FailTimeout},
		{"WSAENETUNREACH", opErr("connectex", syscall.Errno(10051)), FailUnreachable},
		{"WSAEHOSTUNREACH", opErr("connectex", syscall.Errno(10065)), FailUnreachable},
		{"WSAENETDOWN", opErr("connectex", syscall.Errno(10050)), FailUnreachable},
		{"ERROR_NETWORK_UNREACHABLE", opErr("connectex", syscall.Errno(1231)), FailUnreachable},
		{"ERROR_HOST_UNREACHABLE", opErr("connectex", syscall.Errno(1232)), FailUnreachable},
		{"WSAEADDRNOTAVAIL", opErr("connectex", syscall.Errno(10049)), FailBind},
		{"WSAEADDRINUSE", opErr("connectex", syscall.Errno(10048)), FailBind},
		{"bind syscall", opErr("bind", syscall.Errno(10013)), FailBind},
		{"setsockopt syscall", opErr("setsockopt", syscall.Errno(10022)), FailBind},
		{"other errno", opErr("connectex", syscall.Errno(10054)), FailOther},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Classify(tt.err); got != tt.want {
				t.Fatalf("Classify(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}
