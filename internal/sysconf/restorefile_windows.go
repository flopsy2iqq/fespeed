package sysconf

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// adminRestoreSDDL is the security descriptor restore.json is created with
// (spec 11): owned by Administrators, so the non-elevated session of the
// administrator who ran "metrics fix" has no owner rights over it, and
// writable only by SYSTEM and Administrators.
const adminRestoreSDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"

// restoreFileSDDL and trustedRestoreOwner are variables so unelevated tests
// can create and read files with the default security. An empty
// restoreFileSDDL means the default security of the directory.
var (
	restoreFileSDDL     = adminRestoreSDDL
	trustedRestoreOwner = isTrustedRestoreOwner
)

// isTrustedRestoreOwner reports whether restore.json may be read with this
// owner: only SYSTEM and Administrators can be trusted with values that an
// elevated "metrics restore" applies.
func isTrustedRestoreOwner(owner *windows.SID) bool {
	return owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

// openRestoreFile opens restore.json for reading without following reparse
// points (spec 11) and refuses a reparse point, a directory, a file with
// several hard links and a file whose owner is not trusted.
func openRestoreFile(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p,
		windows.GENERIC_READ, // includes READ_CONTROL for the owner check
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0)
	if err != nil {
		// ERROR_FILE_NOT_FOUND and ERROR_PATH_NOT_FOUND match fs.ErrNotExist.
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	if err := checkRestoreHandle(h); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

func checkRestoreHandle(h windows.Handle) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("query file information: %w", err)
	}
	switch {
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return fmt.Errorf("%w: reparse point", errUnsafeRestoreFile)
	case info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
		return errors.New("is a directory")
	case info.NumberOfLinks != 1:
		return fmt.Errorf("%w: %d hard links", errUnsafeRestoreFile, info.NumberOfLinks)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("query owner: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("query owner: %w", err)
	}
	if owner == nil || !trustedRestoreOwner(owner) {
		return fmt.Errorf("%w: owner %v is neither SYSTEM nor Administrators", errUnsafeRestoreFile, owner)
	}
	return nil
}

// createRestoreTemp creates a new temporary file in dir (CREATE_NEW, spec 11)
// with restoreFileSDDL as its security descriptor.
func createRestoreTemp(dir string) (*os.File, error) {
	var sa *windows.SecurityAttributes
	if restoreFileSDDL != "" {
		sd, err := windows.SecurityDescriptorFromString(restoreFileSDDL)
		if err != nil {
			return nil, fmt.Errorf("security descriptor: %w", err)
		}
		sa = &windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
		}
	}
	for range 16 {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, err
		}
		name := filepath.Join(dir, ".restore-"+hex.EncodeToString(rnd[:])+".tmp")
		p, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return nil, &fs.PathError{Op: "create", Path: name, Err: err}
		}
		h, err := windows.CreateFile(p,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			sa,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL,
			0)
		if errors.Is(err, windows.ERROR_FILE_EXISTS) {
			continue
		}
		if err != nil {
			return nil, &fs.PathError{Op: "create", Path: name, Err: err}
		}
		return os.NewFile(uintptr(h), name), nil
	}
	return nil, fmt.Errorf("create temporary file in %s: no unused name", dir)
}
