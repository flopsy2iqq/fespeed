//go:build !windows

package dialer

import (
	"fmt"
	"os"
	"syscall"
)

// Control returns a Control func that fails: pinning a socket to an
// interface is implemented only on Windows, and the dialer never opens an
// unpinned socket.
func Control(l Link) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return fmt.Errorf("dialer: link %s: unicast interface not supported on this OS: %w",
			l.ID, os.NewSyscallError("setsockopt", syscall.ENOPROTOOPT))
	}
}
