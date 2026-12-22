package dialer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
)

// opErr wraps errno the way net.Dialer reports a failed ConnectEx on Windows.
func opErr(syscallName string, errno syscall.Errno) error {
	return &net.OpError{Op: "dial", Net: "tcp4", Err: os.NewSyscallError(syscallName, errno)}
}

type fakeTimeout struct{}

func (fakeTimeout) Error() string   { return "i/o timeout" }
func (fakeTimeout) Timeout() bool   { return true }
func (fakeTimeout) Temporary() bool { return true }

func TestClassify(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want Failure
	}{
		{"nil", nil, FailNone},
		{"ECONNREFUSED", opErr("connect", syscall.ECONNREFUSED), FailRefused},
		{"ETIMEDOUT", opErr("connect", syscall.ETIMEDOUT), FailTimeout},
		{"context deadline", context.DeadlineExceeded, FailTimeout},
		{"wrapped context deadline", fmt.Errorf("x: %w", context.DeadlineExceeded), FailTimeout},
		{"i/o timeout", &net.OpError{Op: "dial", Err: fakeTimeout{}}, FailTimeout},
		{"ENETUNREACH", opErr("connect", syscall.ENETUNREACH), FailUnreachable},
		{"EHOSTUNREACH", opErr("connect", syscall.EHOSTUNREACH), FailUnreachable},
		{"ENETDOWN", opErr("connect", syscall.ENETDOWN), FailUnreachable},
		{"EADDRNOTAVAIL", opErr("connect", syscall.EADDRNOTAVAIL), FailBind},
		{"EADDRINUSE", opErr("connect", syscall.EADDRINUSE), FailBind},
		{"bind syscall", opErr("bind", syscall.EACCES), FailBind},
		{"setsockopt syscall", opErr("setsockopt", syscall.EINVAL), FailBind},
		{"no binding", fmt.Errorf("dialer: %w", errNoBinding), FailBind},
		{"canceled", context.Canceled, FailCanceled},
		{"net canceled", &net.OpError{Op: "dial", Err: fmt.Errorf("operation was canceled: %w", context.Canceled)}, FailCanceled},
		{"other", errors.New("boom"), FailOther},
		{"other errno", opErr("connect", syscall.EPIPE), FailOther},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Classify(tt.err); got != tt.want {
				t.Fatalf("Classify(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestFailureRetryable(t *testing.T) {
	want := map[Failure]bool{
		FailNone:        false,
		FailRefused:     false,
		FailTimeout:     true,
		FailUnreachable: true,
		FailBind:        true,
		FailCanceled:    false,
		FailOther:       true,
	}
	for f, w := range want {
		if got := f.Retryable(); got != w {
			t.Errorf("%v.Retryable() = %v, want %v", f, got, w)
		}
	}
}

func TestFailureString(t *testing.T) {
	for f := FailNone; f <= FailOther; f++ {
		if s := f.String(); s == "" || s == "unknown" {
			t.Errorf("Failure(%d).String() = %q", int(f), s)
		}
	}
	if s := Failure(99).String(); s != "unknown" {
		t.Errorf("Failure(99).String() = %q, want unknown", s)
	}
}
