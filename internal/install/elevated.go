//go:build windows

package install

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/flopsy2iqq/fespeed/internal/config"
	"golang.org/x/sys/windows"
)

// The elevated helper (fespeed.exe install|uninstall|start|metrics started
// through UAC) runs hidden, so its error text would be lost. It records the
// last failure in %ProgramData%\fespeed\logs\elevated.json; the GUI, which
// only learns the exit code, reads it back.
//
// The helper writes with administrator rights, and until the service has
// secured %ProgramData%\fespeed once, any user may have created that folder
// (ProgramData lets Users create folders) and put a junction in it. So
// nothing is written unless the data directory and its logs folder are real
// directories (not reparse points) that only SYSTEM and Administrators own
// and can change; the file is created with CREATE_NEW without following
// reparse points and renamed into place (spec 11). The GUI checks the same
// before it reads, and refuses a reparse point, a file with several hard
// links and a file not owned by SYSTEM or Administrators.

const (
	elevatedLogsDir   = "logs"
	elevatedFileName  = "elevated.json"
	maxElevatedRecord = 64 << 10
)

// errUnsafeFile marks an elevated.json that is refused without being read.
var errUnsafeFile = errors.New("install: unsafe file")

// elevatedDataDir, ensureDataDir and trustedSID are variables so unelevated
// tests can use a temporary directory they own. trustedSID decides which
// owners, and which writers in a DACL, are acceptable.
var (
	elevatedDataDir = config.DataDir
	ensureDataDir   = config.EnsureSecureDataDir
	trustedSID      = isAdminSID
)

type elevatedError struct {
	Time  time.Time `json:"time"`
	Mode  string    `json:"mode"`
	Error string    `json:"error"`
}

// RecordElevatedError stores the failure of an elevated command. Best effort:
// when the data directory is unsafe nothing is written.
func RecordElevatedError(mode string, err error) {
	if err == nil {
		return
	}
	data, mErr := json.Marshal(elevatedError{Time: time.Now(), Mode: mode, Error: err.Error()})
	if mErr != nil {
		return
	}
	_ = writeElevatedError(data)
}

// LastElevatedError returns the recorded error of mode when it was written at
// or after since.
func LastElevatedError(mode string, since time.Time) (string, bool) {
	data, err := readElevatedError()
	if err != nil {
		return "", false
	}
	var e elevatedError
	if json.Unmarshal(data, &e) != nil || e.Mode != mode || e.Time.Before(since) {
		return "", false
	}
	return e.Error, true
}

func writeElevatedError(data []byte) error {
	dataDir := elevatedDataDir()
	err := checkTrustedDir(dataDir)
	if errors.Is(err, fs.ErrNotExist) {
		// Nothing has created the data directory yet (a first install): create
		// it the way the service does. An existing directory that fails the
		// check is left alone; the service moves it aside when it starts.
		if err = ensureDataDir(dataDir); err == nil {
			err = checkTrustedDir(dataDir)
		}
	}
	if err != nil {
		return err
	}
	logs := filepath.Join(dataDir, elevatedLogsDir)
	err = checkTrustedDir(logs)
	if errors.Is(err, fs.ErrNotExist) {
		// Inside the checked data directory: only SYSTEM and Administrators
		// can have put anything at this name, and the new folder inherits the
		// data directory's DACL.
		if err = createDirectory(logs); err == nil || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			err = checkTrustedDir(logs)
		}
	}
	if err != nil {
		return err
	}
	return replaceWithNewFile(logs, elevatedFileName, data)
}

func readElevatedError() ([]byte, error) {
	dataDir := elevatedDataDir()
	logs := filepath.Join(dataDir, elevatedLogsDir)
	for _, dir := range []string{dataDir, logs} {
		if err := checkTrustedDir(dir); err != nil {
			return nil, err
		}
	}
	return readTrustedFile(filepath.Join(logs, elevatedFileName), maxElevatedRecord)
}

// createDirectory creates dir owned by Administrators with the DACL it
// inherits from its parent.
func createDirectory(dir string) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	return withAdminOwner(func(sa *windows.SecurityAttributes) error {
		return windows.CreateDirectory(p, sa)
	})
}

// withAdminOwner calls create with security attributes that make
// Administrators the owner of the new object and leave its DACL to
// inheritance, so the object passes the owner checks even when the default
// owner of objects created by administrators is the creating account. When
// the token cannot assign that owner (an unelevated process), create is
// called again with the default security.
func withAdminOwner(create func(*windows.SecurityAttributes) error) error {
	sd, err := windows.SecurityDescriptorFromString("O:BA")
	if err != nil {
		return fmt.Errorf("install: owner security descriptor: %w", err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	err = create(sa)
	if errors.Is(err, windows.ERROR_INVALID_OWNER) {
		err = create(nil)
	}
	return err
}

// checkTrustedDir opens path itself (FILE_FLAG_OPEN_REPARSE_POINT) and
// returns nil when it is a directory, not a reparse point, owned by a trusted
// SID and writable by trusted SIDs only. A missing path yields an error
// matching fs.ErrNotExist.
func checkTrustedDir(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return &fs.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p,
		windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0)
	if err != nil {
		// ERROR_FILE_NOT_FOUND and ERROR_PATH_NOT_FOUND match fs.ErrNotExist.
		return &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	switch {
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return fmt.Errorf("%w: %s is a reparse point", ErrInsecureDir, path)
	case info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0:
		return fmt.Errorf("install: %s is not a directory", path)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return &fs.PathError{Op: "read security", Path: path, Err: err}
	}
	if err := checkAdminOnlyDir(sd, trustedSID); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// readTrustedFile reads at most limit bytes of path, opened without following
// reparse points. A reparse point, a directory, a file with several hard
// links and a file whose owner is not trusted are refused before any data is
// read.
func readTrustedFile(path string, limit int64) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p,
		windows.GENERIC_READ, // includes READ_CONTROL for the owner check
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		// BACKUP_SEMANTICS lets a directory or junction open, so that it is
		// refused below rather than by an access error.
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	switch {
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return nil, fmt.Errorf("%w: %s is a reparse point", errUnsafeFile, path)
	case info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
		return nil, fmt.Errorf("install: %s is a directory", path)
	case info.NumberOfLinks != 1:
		return nil, fmt.Errorf("%w: %s has %d hard links", errUnsafeFile, path, info.NumberOfLinks)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, &fs.PathError{Op: "read owner", Path: path, Err: err}
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !trustedSID(owner) {
		return nil, fmt.Errorf("%w: %s: owner %v is not trusted", errUnsafeFile, path, owner)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("install: %s is larger than %d bytes", path, limit)
	}
	return data, nil
}

// replaceWithNewFile writes data to a new temporary file in dir, created with
// CREATE_NEW and FILE_FLAG_OPEN_REPARSE_POINT so that it never opens an
// existing file or link, and renames it over dir\name. A link at dir\name is
// replaced itself; its target is never touched.
func replaceWithNewFile(dir, name string, data []byte) (err error) {
	f, err := createNewTemp(dir, "."+name+".")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

// createNewTemp creates a new file "<prefix><random>.tmp" in dir with
// CREATE_NEW and FILE_FLAG_OPEN_REPARSE_POINT, owned by Administrators
// (withAdminOwner) and with the DACL it inherits from dir.
func createNewTemp(dir, prefix string) (*os.File, error) {
	for range 16 {
		name := filepath.Join(dir, prefix+rand.Text()+".tmp")
		p, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return nil, &fs.PathError{Op: "create", Path: name, Err: err}
		}
		var h windows.Handle
		err = withAdminOwner(func(sa *windows.SecurityAttributes) error {
			var err error
			h, err = windows.CreateFile(p,
				windows.GENERIC_WRITE,
				0,
				sa,
				windows.CREATE_NEW,
				windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
				0)
			return err
		})
		if errors.Is(err, windows.ERROR_FILE_EXISTS) {
			continue
		}
		if err != nil {
			return nil, &fs.PathError{Op: "create", Path: name, Err: err}
		}
		return os.NewFile(uintptr(h), name), nil
	}
	return nil, fmt.Errorf("install: create a temporary file in %s: no unused name", dir)
}
