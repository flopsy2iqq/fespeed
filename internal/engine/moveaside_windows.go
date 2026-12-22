//go:build windows

package engine

import (
	"errors"
	"fmt"
	"io/fs"
	"time"

	"golang.org/x/sys/windows"
)

// moveAside renames path to <path>.bad-<unix>[-n] and returns the new name.
// MoveFileEx renames a reparse point itself, never its target, and without
// MOVEFILE_REPLACE_EXISTING it never replaces an earlier moved-aside file.
func moveAside(path string, now time.Time) (string, error) {
	from, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	base := fmt.Sprintf("%s.bad-%d", path, now.Unix())
	for i := range 100 {
		name := base
		if i > 0 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		to, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return "", err
		}
		err = windows.MoveFileEx(from, to, 0)
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			continue
		}
		if err != nil {
			return "", &fs.PathError{Op: "rename", Path: path, Err: err}
		}
		return name, nil
	}
	return "", fmt.Errorf("engine: no free name for %s", base)
}
