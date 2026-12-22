//go:build !windows

package engine

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"
)

// moveAside renames path (a symbolic link itself, never its target) to
// <path>.bad-<unix>[-n] and returns the new name. It exists so the engine
// builds and tests on any OS; the service only runs on Windows.
func moveAside(path string, now time.Time) (string, error) {
	base := fmt.Sprintf("%s.bad-%d", path, now.Unix())
	for i := range 100 {
		name := base
		if i > 0 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		if _, err := os.Lstat(name); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		if err := os.Rename(path, name); err != nil {
			return "", err
		}
		return name, nil
	}
	return "", fmt.Errorf("engine: no free name for %s", base)
}
