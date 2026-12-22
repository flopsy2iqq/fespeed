//go:build !windows

package sysconf

import (
	"fmt"
	"os"
)

// openRestoreFile refuses anything but a regular file and opens it. The
// metrics commands only run on Windows (restorefile_windows.go); this keeps
// the restore file format testable on any OS.
func openRestoreFile(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w: not a regular file", path, errUnsafeRestoreFile)
	}
	return os.Open(path)
}

// createRestoreTemp creates a new temporary file in dir (O_EXCL).
func createRestoreTemp(dir string) (*os.File, error) {
	return os.CreateTemp(dir, ".restore-*.tmp")
}
