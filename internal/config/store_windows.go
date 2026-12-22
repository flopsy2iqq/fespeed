//go:build windows

package config

import (
	"fmt"
	"io/fs"
	"os"
	"sync"

	"golang.org/x/sys/windows"
)

// readConfigFile opens path without following reparse points and refuses
// links and foreign files (spec 11): a reparse point, a file with several hard
// links or a file whose owner is not trusted could make the service read a
// file planted by someone else. The owner is checked before any data is read.
func readConfigFile(path string) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	// GENERIC_READ includes READ_CONTROL, needed for the owner check.
	h, err := windows.CreateFile(p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0)
	if err != nil {
		// syscall.Errno maps ERROR_FILE_NOT_FOUND and ERROR_PATH_NOT_FOUND to
		// fs.ErrNotExist.
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, fmt.Errorf("query file information: %w", err)
	}
	switch {
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return nil, fmt.Errorf("%w: reparse point", ErrUnsafeFile)
	case info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
		return nil, fmt.Errorf("is a directory")
	case info.NumberOfLinks > 1:
		return nil, fmt.Errorf("%w: %d hard links", ErrUnsafeFile, info.NumberOfLinks)
	}

	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("read owner: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return nil, fmt.Errorf("%w: no owner", ErrUnsafeFile)
	}
	if !fileOwnerTrusted(owner) {
		return nil, fmt.Errorf("%w: owner %s is not trusted", ErrUnsafeFile, owner)
	}
	return readAllLimited(f)
}

// fileOwnerTrusted reports whether a config file owned by sid may be read:
// SYSTEM, Administrators, or the account this process runs as. For the
// service that account is SYSTEM, so only SYSTEM and Administrators pass; a
// non-service process (tests, a developer's tools) may read its own files,
// which grants it nothing it did not already have. A variable so tests can
// apply the service's view.
var fileOwnerTrusted = func(sid *windows.SID) bool {
	if sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return true
	}
	user, err := processUser()
	return err == nil && sid.Equals(user)
}

// processUser is the user SID of the current process token.
var processUser = sync.OnceValues(func() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return tu.User.Sid.Copy()
})
