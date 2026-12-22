//go:build windows

package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrInsecureDir means ordinary users could modify the install directory, so
// a service binary placed there could be replaced by them.
var ErrInsecureDir = errors.New("install: directory is writable by ordinary users")

// installDirSDDL is applied when Install creates the install directory:
// owner Administrators, full control for SYSTEM and Administrators, read and
// execute for Users, not inherited from the parent.
const installDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"

const fileDeleteChild = 0x40 // FILE_DELETE_CHILD

// accessAllowedCallbackACEType is ACCESS_ALLOWED_CALLBACK_ACE_TYPE, the
// conditional allow ACE (SDDL "XA"). Its header, mask and SID sit where they
// do in ACCESS_ALLOWED_ACE.
const accessAllowedCallbackACEType = 0x9

// dirWriteMask holds every right that lets a trustee change the directory or
// the files in it.
const dirWriteMask = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | fileDeleteChild |
	windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.GENERIC_WRITE | windows.GENERIC_ALL | windows.MAXIMUM_ALLOWED

// broadGroups are the trustees that cover ordinary users.
var broadGroups = []windows.WELL_KNOWN_SID_TYPE{
	windows.WinBuiltinUsersSid,
	windows.WinAuthenticatedUserSid,
	windows.WinWorldSid,
	windows.WinInteractiveSid,
}

// checkDirSecurity returns an error wrapping ErrInsecureDir when the
// descriptor lets Users, Authenticated Users, Everyone or Interactive write to
// the directory or to files created in it (inherit-only and conditional
// ACEs count), when one of those groups owns it, or when it has no DACL.
func checkDirSecurity(sd *windows.SECURITY_DESCRIPTOR) error {
	groups := make([]*windows.SID, 0, len(broadGroups))
	for _, g := range broadGroups {
		sid, err := windows.CreateWellKnownSid(g)
		if err != nil {
			return fmt.Errorf("install: well-known SID %d: %w", g, err)
		}
		groups = append(groups, sid)
	}
	isBroad := func(sid *windows.SID) bool {
		for _, g := range groups {
			if sid.Equals(g) {
				return true
			}
		}
		return false
	}

	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("install: read owner: %w", err)
	}
	if owner != nil && isBroad(owner) {
		return fmt.Errorf("%w: owned by %s", ErrInsecureDir, owner)
	}
	return checkWriters(sd, isBroad)
}

// isAdminSID reports whether sid is SYSTEM or Administrators.
func isAdminSID(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

// checkAdminOnlyDir returns an error wrapping ErrInsecureDir unless the
// descriptor has an owner for which trusted returns true and its DACL lets
// nobody else write to the directory or to files created in it
// (inherit-only and conditional ACEs count).
func checkAdminOnlyDir(sd *windows.SECURITY_DESCRIPTOR, trusted func(*windows.SID) bool) error {
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("install: read owner: %w", err)
	}
	if owner == nil || !trusted(owner) {
		return fmt.Errorf("%w: owned by %v", ErrInsecureDir, owner)
	}
	return checkWriters(sd, func(sid *windows.SID) bool { return !trusted(sid) })
}

// checkWriters returns an error wrapping ErrInsecureDir when the descriptor
// has no DACL or an allow ACE (plain or conditional, inherit-only included)
// gives a right in dirWriteMask to a SID for which forbidden returns true.
func checkWriters(sd *windows.SECURITY_DESCRIPTOR, forbidden func(*windows.SID) bool) error {
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		// No DACL present: everyone has full access.
		return fmt.Errorf("%w: no DACL", ErrInsecureDir)
	}
	if err != nil {
		return fmt.Errorf("install: read DACL: %w", err)
	}
	if dacl == nil {
		return fmt.Errorf("%w: no DACL", ErrInsecureDir)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("install: read ACE %d: %w", i, err)
		}
		if t := ace.Header.AceType; t != windows.ACCESS_ALLOWED_ACE_TYPE && t != accessAllowedCallbackACEType {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if forbidden(sid) && ace.Mask&dirWriteMask != 0 {
			return fmt.Errorf("%w: %s has rights %#x", ErrInsecureDir, sid, uint32(ace.Mask))
		}
	}
	return nil
}

// prepareInstallDir creates dir with installDirSDDL when it is missing and
// then verifies it: it must be a real directory (not a junction or link) that
// passes checkDirSecurity.
func prepareInstallDir(dir string) error {
	st, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if err := createDirWithSDDL(dir, installDirSDDL); err != nil {
			return fmt.Errorf("install: create %s: %w", dir, err)
		}
		st, err = os.Lstat(dir)
	}
	if err != nil {
		return fmt.Errorf("install: stat %s: %w", dir, err)
	}
	if st.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return fmt.Errorf("%w: %s is a link or reparse point", ErrInsecureDir, dir)
	}
	if !st.IsDir() {
		return fmt.Errorf("install: %s is not a directory", dir)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("install: read security of %s: %w", dir, err)
	}
	if err := checkDirSecurity(sd); err != nil {
		return fmt.Errorf("install: check %s: %w", dir, err)
	}
	return nil
}

// createDirWithSDDL creates one directory with the given security
// descriptor. The parent must exist.
func createDirWithSDDL(dir, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse SDDL: %w", err)
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return windows.CreateDirectory(p, sa)
}
