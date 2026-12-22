//go:build !windows

package dialer

import "syscall"

// classifyPlatformErrno has nothing to add outside Windows: classifyErrno
// covers the POSIX codes.
func classifyPlatformErrno(syscall.Errno) (Failure, bool) { return FailNone, false }
