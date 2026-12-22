//go:build windows

package svc

import (
	"context"
	"errors"
	"fmt"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// pipeOwnerPID returns the process id of the server of the named pipe name,
// so the log can say who squats the service's pipe. The service runs as
// LocalSystem and the server may be hostile, so the client side is opened at
// the anonymous impersonation level (SECURITY_SQOS_PRESENT|SECURITY_ANONYMOUS):
// the server cannot impersonate the service. Only FILE_READ_ATTRIBUTES is
// requested, nothing is read or written, and the connection is closed at
// once. While every instance is busy it retries until ctx ends.
func pipeOwnerPID(ctx context.Context, name string) (uint32, error) {
	conn, err := winio.DialPipeAccessImpLevel(ctx, name, windows.FILE_READ_ATTRIBUTES, winio.PipeImpLevelAnonymous)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	f, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return 0, errors.New("pipe handle is not available")
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(f.Fd()), &pid); err != nil {
		return 0, fmt.Errorf("GetNamedPipeServerProcessId: %w", err)
	}
	return pid, nil
}
