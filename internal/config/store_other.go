//go:build !windows

package config

import (
	"fmt"
	"os"
)

// readConfigFile refuses symbolic links and reads the file. It exists so the
// core of the package builds and tests on any OS; the service only runs on
// Windows (store_windows.go).
func readConfigFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: symbolic link", ErrUnsafeFile)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readAllLimited(f)
}
