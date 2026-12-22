package install

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// oldSuffix marks files moved aside because they were in use. They are
// removed by CleanupOld on a later run.
const oldSuffix = ".old"

// writeFileReplace writes the content of r to a new temporary file next to
// dst (created exclusively, so it never follows an existing file or link),
// flushes it and renames it over dst. When dst is in use (a running exe or a
// loaded DLL can be renamed but not replaced), dst is first renamed to
// dst+".old" (or a unique *.old name when that one is in use too).
func writeFileReplace(dst string, r io.Reader) (err error) {
	f, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if _, err = io.Copy(f, r); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return replaceFile(tmp, dst)
}

// replaceFile renames tmp to dst, moving a locked dst aside first.
func replaceFile(tmp, dst string) error {
	err := os.Rename(tmp, dst)
	if err == nil {
		return nil
	}
	if _, statErr := os.Lstat(dst); statErr != nil {
		// dst does not exist, so it is not a lock: report the rename error.
		return err
	}
	old := dst + oldSuffix
	if rmErr := os.Remove(old); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
		old = fmt.Sprintf("%s.%d%s", dst, time.Now().UnixNano(), oldSuffix)
	}
	if asideErr := os.Rename(dst, old); asideErr != nil {
		return fmt.Errorf("%w (moving the old file aside also failed: %v)", err, asideErr)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Rename(old, dst) // put the previous file back
		return err
	}
	return nil
}

// CleanupOld removes the *.old files that an update left in dir because they
// were in use. It is best effort: files still in use stay.
func CleanupOld(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(strings.ToLower(e.Name()), oldSuffix) {
			continue
		}
		_ = os.Remove(filepath.Join(dir, e.Name()))
	}
}
