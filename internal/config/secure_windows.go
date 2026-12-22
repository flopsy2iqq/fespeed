//go:build windows

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DataDirSDDL is the security descriptor %ProgramData%\fespeed must carry
// (spec 11): owner SYSTEM, a protected DACL with full access for SYSTEM and
// Administrators and read/execute for Users.
const DataDirSDDL = "O:SY" + dataDirDACL

const dataDirDACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"

// ErrDataDirInUse is wrapped by the error of EnsureSecureDataDir when dir is
// unsafe and must be replaced, but cannot be renamed aside because it, or a
// file under it, stays open: a program of another signed-in user, a console
// whose current directory it is, and so on. Ordinary users can create folders
// and files in %ProgramData%, so anyone can cause this before the service
// first creates the directory. The unsafe entry is left in place; nothing may
// be read from or written to it. The condition lasts as long as the handle,
// so a caller may try again later.
var ErrDataDirInUse = errors.New("data directory is in use")

// asideBusyWait is how long ensureSecureDir keeps trying to move aside an
// unsafe entry that is in use: scanners and indexers hold files for moments.
// It stays below the 15 s that install waits for the service to start, so a
// service that gives up is reported there. A variable so tests can change it.
var asideBusyWait = 10 * time.Second

// EnsureSecureDataDir makes sure dir is a plain directory owned by SYSTEM or
// Administrators whose DACL is exactly the one in DataDirSDDL. A reparse point,
// a non-directory, a wrong owner or a different DACL is renamed to
// "<dir>.bad-<unix seconds>" and the directory is created anew; a missing
// directory is created. While the entry to rename is in use, the rename is
// retried for up to 10 s; after that the error wraps ErrDataDirInUse.
//
// The service, which runs as LocalSystem, calls it at every start. Elevated
// helpers should call it too before they read or write files in dir; an
// elevated administrator gets the Administrators group as owner instead,
// because only SYSTEM may assign itself.
func EnsureSecureDataDir(dir string) error {
	p, err := dataDirPolicy()
	if err != nil {
		return err
	}
	return ensureSecureDir(dir, p, time.Now)
}

var dataDirPolicy = sync.OnceValues(func() (*dirPolicy, error) {
	return newDirPolicy(dataDirDACL, "SY", "BA")
})

// aceSpec is the comparable part of one ACE.
type aceSpec struct {
	aceType uint8
	flags   uint8
	mask    windows.ACCESS_MASK
	sid     string // "" for ACE types whose SID is not read
}

func (a aceSpec) String() string {
	return fmt.Sprintf("(%d;%#x;%#x;%s)", a.aceType, a.flags, uint32(a.mask), a.sid)
}

func compareACE(a, b aceSpec) int {
	switch {
	case a.aceType != b.aceType:
		return int(a.aceType) - int(b.aceType)
	case a.flags != b.flags:
		return int(a.flags) - int(b.flags)
	case a.mask != b.mask:
		if a.mask < b.mask {
			return -1
		}
		return 1
	}
	switch {
	case a.sid < b.sid:
		return -1
	case a.sid > b.sid:
		return 1
	}
	return 0
}

// dirPolicy describes the expected security of a directory.
type dirPolicy struct {
	createSDDL []string       // tried in order; the next one on ERROR_INVALID_OWNER
	owners     []*windows.SID // acceptable owners
	aces       []aceSpec      // expected DACL entries, sorted
}

// newDirPolicy builds a policy from a protected DACL in SDDL form ("D:P...")
// and the acceptable owners (SDDL aliases such as "SY" or SID strings), in the
// order creation should try them.
func newDirPolicy(dacl string, owners ...string) (*dirPolicy, error) {
	if len(owners) == 0 {
		return nil, errors.New("config: directory policy without owners")
	}
	p := &dirPolicy{}
	for i, o := range owners {
		sddl := "O:" + o + dacl
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return nil, fmt.Errorf("config: parse SDDL %q: %w", sddl, err)
		}
		owner, _, err := sd.Owner()
		if err != nil || owner == nil {
			return nil, fmt.Errorf("config: SDDL %q has no owner: %v", sddl, err)
		}
		p.createSDDL = append(p.createSDDL, sddl)
		p.owners = append(p.owners, owner)
		if i == 0 {
			acl, _, err := sd.DACL()
			if err != nil || acl == nil {
				return nil, fmt.Errorf("config: SDDL %q has no DACL: %v", sddl, err)
			}
			if p.aces, err = readACEs(acl); err != nil {
				return nil, fmt.Errorf("config: SDDL %q: %w", sddl, err)
			}
		}
	}
	return p, nil
}

func readACEs(acl *windows.ACL) ([]aceSpec, error) {
	out := make([]aceSpec, 0, acl.AceCount)
	for i := range uint32(acl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return nil, fmt.Errorf("read ACE %d: %w", i, err)
		}
		s := aceSpec{aceType: ace.Header.AceType, flags: ace.Header.AceFlags, mask: ace.Mask}
		// Allowed and denied ACEs share the layout; the SID follows Mask.
		if s.aceType == windows.ACCESS_ALLOWED_ACE_TYPE || s.aceType == windows.ACCESS_DENIED_ACE_TYPE {
			s.sid = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		}
		out = append(out, s)
	}
	slices.SortFunc(out, compareACE)
	return out, nil
}

// check returns nil when sd has an acceptable owner and exactly the expected
// protected DACL (entry order does not matter).
func (p *dirPolicy) check(sd *windows.SECURITY_DESCRIPTOR) error {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("no owner: %v", err)
	}
	if !slices.ContainsFunc(p.owners, owner.Equals) {
		return fmt.Errorf("owner %s is not allowed", owner)
	}
	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("read control bits: %w", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("DACL is not protected from inheritance")
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("no DACL: %w", err)
	}
	if acl == nil {
		return errors.New("null DACL")
	}
	got, err := readACEs(acl)
	if err != nil {
		return err
	}
	if !slices.EqualFunc(got, p.aces, func(a, b aceSpec) bool { return compareACE(a, b) == 0 }) {
		return fmt.Errorf("DACL %v differs from %v", got, p.aces)
	}
	return nil
}

// dirState is what inspectDir learns about a path without following links.
type dirState struct {
	attrs uint32
	sd    *windows.SECURITY_DESCRIPTOR
}

// problem returns why the path is not an acceptable directory, or nil.
func (st dirState) problem(p *dirPolicy) error {
	switch {
	case st.attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return errors.New("is a reparse point")
	case st.attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0:
		return errors.New("is not a directory")
	}
	return p.check(st.sd)
}

// inspectDir opens path itself (FILE_FLAG_OPEN_REPARSE_POINT) and reads its
// attributes, owner and DACL.
func inspectDir(path string) (dirState, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return dirState{}, err
	}
	h, err := windows.CreateFile(p,
		windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0)
	if err != nil {
		return dirState{}, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return dirState{}, &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return dirState{}, &fs.PathError{Op: "read security", Path: path, Err: err}
	}
	return dirState{attrs: info.FileAttributes, sd: sd}, nil
}

func ensureSecureDir(dir string, p *dirPolicy, now func() time.Time) error {
	for range 3 {
		var why error // what is wrong with the existing entry
		st, err := inspectDir(dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			err := createDir(dir, p)
			if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
				continue // someone created it meanwhile: inspect again
			}
			if err != nil {
				return fmt.Errorf("config: create data directory %s: %w", dir, err)
			}
			st, err := inspectDir(dir)
			if err != nil {
				return fmt.Errorf("config: inspect new data directory: %w", err)
			}
			if err := st.problem(p); err != nil {
				return fmt.Errorf("config: new data directory %s: %w", dir, err)
			}
			return nil
		case errors.Is(err, windows.ERROR_ACCESS_DENIED):
			// We cannot even read its security: someone else's directory.
			why = errors.New("its security cannot be read")
		case err != nil:
			return fmt.Errorf("config: inspect data directory: %w", err)
		default:
			if why = st.problem(p); why == nil {
				return nil
			}
		}
		err = moveAsideWhenFree(dir, now)
		if errors.Is(err, ErrDataDirInUse) {
			return fmt.Errorf("config: data directory %s is unsafe (%v) and cannot be replaced while it or "+
				"a file in it is open, for example by a program of another signed-in user; close that program, "+
				"sign that user out or restart Windows, then try again: %w", dir, why, err)
		}
		if err != nil {
			return fmt.Errorf("config: move unsafe data directory aside: %w", err)
		}
	}
	return fmt.Errorf("config: data directory %s keeps changing", dir)
}

// moveAsideWhenFree calls moveAside until it succeeds, fails for another
// reason than path being in use, or asideBusyWait has passed; in the last case
// the error wraps ErrDataDirInUse.
func moveAsideWhenFree(path string, now func() time.Time) error {
	deadline := time.Now().Add(asideBusyWait)
	pause := 50 * time.Millisecond
	for {
		err := moveAside(path, now())
		if err == nil || !inUse(path, err) {
			return err
		}
		left := time.Until(deadline)
		if left <= 0 {
			return fmt.Errorf("%w: %w", ErrDataDirInUse, err)
		}
		time.Sleep(min(pause, left))
		pause = min(2*pause, time.Second)
	}
}

// inUse reports whether the rename of path failed with err because path, or
// something under it, is open. A handle without FILE_SHARE_DELETE on path
// gives ERROR_SHARING_VIOLATION. NTFS refuses to rename a directory while a
// handle under it is open with ERROR_ACCESS_DENIED, the error a missing right
// gives too; opening path for DELETE, which the rename needs, tells the two
// apart.
func inUse(path string, err error) bool {
	switch {
	case errors.Is(err, windows.ERROR_SHARING_VIOLATION):
		return true
	case !errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return false
	}
	p, perr := windows.UTF16PtrFromString(path)
	if perr != nil {
		return false
	}
	h, oerr := windows.CreateFile(p, windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0)
	if oerr != nil {
		return errors.Is(oerr, windows.ERROR_SHARING_VIOLATION)
	}
	windows.CloseHandle(h)
	return true
}

func createDir(dir string, p *dirPolicy) error {
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	for _, sddl := range p.createSDDL {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return fmt.Errorf("parse SDDL %q: %w", sddl, err)
		}
		sa := windows.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(unsafe.Sizeof(sa))
		err = windows.CreateDirectory(path, &sa)
		if errors.Is(err, windows.ERROR_INVALID_OWNER) {
			continue // this owner cannot be assigned by our token; try the next
		}
		return err
	}
	return windows.ERROR_INVALID_OWNER
}

// moveAside renames path (a link itself, never its target) to
// "<path>.bad-<unix>", adding "-N" when that name is taken.
func moveAside(path string, now time.Time) error {
	from, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	base := fmt.Sprintf("%s.bad-%d", path, now.Unix())
	for i := range 100 {
		name := base
		if i > 0 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		to, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return err
		}
		err = windows.MoveFileEx(from, to, 0)
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			continue
		}
		if err != nil {
			return &fs.PathError{Op: "rename", Path: path, Err: err}
		}
		return nil
	}
	return fmt.Errorf("no free name for %s", base)
}
