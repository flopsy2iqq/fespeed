package ipc

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

// processToken opens the real (not pseudo) token of this process.
func processToken(t *testing.T) windows.Token {
	t.Helper()
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &tok); err != nil {
		t.Fatalf("OpenProcessToken: %v", err)
	}
	t.Cleanup(func() { _ = tok.Close() })
	return tok
}

func hasEnabledGroup(t *testing.T, tok windows.Token, sid *windows.SID) bool {
	t.Helper()
	groups, err := tok.GetTokenGroups()
	if err != nil {
		t.Fatalf("GetTokenGroups: %v", err)
	}
	for _, g := range groups.AllGroups() {
		if g.Sid.Equals(sid) && g.Attributes&windows.SE_GROUP_ENABLED != 0 {
			return true
		}
	}
	return false
}

// asInteractiveUserOnly runs f on an OS thread that impersonates this
// process's token with the user SID and Administrators turned into deny-only
// SIDs. An ACE for the test user then no longer applies, so the pipe ACEs
// for groups such as Interactive (IU) decide what f may do.
func asInteractiveUserOnly(t *testing.T, f func()) {
	t.Helper()
	tok := processToken(t)
	iu, err := windows.CreateWellKnownSid(windows.WinInteractiveSid)
	if err != nil {
		t.Fatal(err)
	}
	if !hasEnabledGroup(t, tok, iu) {
		t.Skip("the test process is not an interactive logon")
	}
	user, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	ba, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	disable := []windows.SIDAndAttributes{{Sid: user.User.Sid}, {Sid: ba}}
	var restricted windows.Token
	r, _, callErr := procCreateRestrictedToken.Call(uintptr(tok), 0,
		uintptr(len(disable)), uintptr(unsafe.Pointer(&disable[0])),
		0, 0, 0, 0, uintptr(unsafe.Pointer(&restricted)))
	if r == 0 {
		t.Fatalf("CreateRestrictedToken: %v", callErr)
	}
	defer restricted.Close()
	var imp windows.Token
	if err := windows.DuplicateTokenEx(restricted, windows.MAXIMUM_ALLOWED, nil,
		windows.SecurityImpersonation, windows.TokenImpersonation, &imp); err != nil {
		t.Fatalf("DuplicateTokenEx: %v", err)
	}
	defer imp.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if err := windows.SetThreadToken(nil, imp); err != nil {
			runtime.UnlockOSThread()
			t.Errorf("SetThreadToken: %v", err)
			return
		}
		f()
		// A thread that cannot revert stays locked and dies with the goroutine.
		if err := windows.RevertToSelf(); err == nil {
			runtime.UnlockOSThread()
		}
	}()
	<-done
}

// createPipeInstance tries to host one more instance of an existing pipe.
func createPipeInstance(name string) error {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	h, err := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, nil)
	if err != nil {
		return err
	}
	return windows.CloseHandle(h)
}

// TestPipeSDDLLetsInteractiveUsersCallButNotHost checks spec 9 against the
// real access check: with PipeSDDL a member of Interactive opens the pipe the
// way Dial does and talks to the service, but cannot create an instance of
// its own.
func TestPipeSDDLLetsInteractiveUsersCallButNotHost(t *testing.T) {
	user, err := processToken(t).GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// PipeSDDL plus the test user, who stands in for SYSTEM: this
	// non-elevated process must be able to host the pipe.
	sddl := PipeSDDL + "(A;;GA;;;" + user.User.Sid.String() + ")"
	_, name := startServerSDDL(t, sddl, echoHandler)

	var (
		c                *Client
		dialErr, hostErr error
	)
	asInteractiveUserOnly(t, func() {
		c, dialErr = dial(callCtx(t), name, nil)
		hostErr = createPipeInstance(name)
	})
	if dialErr != nil {
		t.Fatalf("an interactive user cannot open the pipe: %v", dialErr)
	}
	t.Cleanup(func() { _ = c.Close() })
	var out int
	if err := c.Call(callCtx(t), "echo", 9, &out); err != nil || out != 9 {
		t.Fatalf("Call as an interactive user: out=%d err=%v", out, err)
	}
	if !errors.Is(hostErr, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("an interactive user creating a pipe instance: %v, want access denied", hostErr)
	}
	// Control: the full token can create an instance, so the denial above
	// comes from the Interactive entry of PipeSDDL.
	if err := createPipeInstance(name); err != nil {
		t.Fatalf("control: the hosting user cannot create an instance: %v", err)
	}
}

// TestInteractiveOnlyTokenIsRestricted guards the helper above: without an
// ACE for Interactive the restricted thread must be denied.
func TestInteractiveOnlyTokenIsRestricted(t *testing.T) {
	user, err := processToken(t).GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	_, name := startServerSDDL(t, "D:P(A;;GA;;;"+user.User.Sid.String()+")", echoHandler)
	var dialErr error
	asInteractiveUserOnly(t, func() {
		var c *Client
		c, dialErr = dial(context.Background(), name, nil)
		if c != nil {
			_ = c.Close()
		}
	})
	if !errors.Is(dialErr, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("restricted dial = %v, want access denied", dialErr)
	}
}
