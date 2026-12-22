//go:build windows

package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrCancelled is returned by RunElevated when the user declines the UAC
// prompt.
var ErrCancelled error = errors.New("install: the administrator rights request was declined")

// ExitError is returned by RunElevated when the elevated process exits with
// a non-zero code.
type ExitError struct {
	Code uint32
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("install: elevated fespeed.exe exited with code %d", e.Code)
}

// ExitCode returns the exit code, like os/exec.ExitError.
func (e *ExitError) ExitCode() int { return int(e.Code) }

const (
	seeMaskNoCloseProcess = 0x00000040 // SEE_MASK_NOCLOSEPROCESS
	seeMaskNoAsync        = 0x00000100 // SEE_MASK_NOASYNC
)

// shellExecuteInfo is SHELLEXECUTEINFOW.
type shellExecuteInfo struct {
	size       uint32
	mask       uint32
	hwnd       windows.Handle
	verb       *uint16
	file       *uint16
	parameters *uint16
	directory  *uint16
	show       int32
	instApp    windows.Handle
	idList     uintptr
	class      *uint16
	keyClass   windows.Handle
	hotKey     uint32
	iconOrMon  windows.Handle
	process    windows.Handle
}

var (
	modshell32          = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW = modshell32.NewProc("ShellExecuteExW")
)

// RunElevated starts the current executable with args through
// ShellExecuteEx with the "runas" verb (a UAC prompt), with its window
// hidden, and waits for it to exit. A non-zero exit code is returned as
// *ExitError; a declined prompt as ErrCancelled.
func RunElevated(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("install: locate fespeed.exe: %w", err)
	}
	return runElevated(exe, args)
}

func runElevated(exe string, args []string) error {
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return fmt.Errorf("install: exe path: %w", err)
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return fmt.Errorf("install: exe dir: %w", err)
	}
	var params *uint16
	if s := composeParams(args); s != "" {
		if params, err = windows.UTF16PtrFromString(s); err != nil {
			return fmt.Errorf("install: arguments: %w", err)
		}
	}
	info := shellExecuteInfo{
		mask:       seeMaskNoCloseProcess | seeMaskNoAsync,
		verb:       verb,
		file:       file,
		parameters: params,
		directory:  dir,
		show:       windows.SW_HIDE,
	}
	info.size = uint32(unsafe.Sizeof(info))
	r, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		if errors.Is(callErr, windows.ERROR_CANCELLED) {
			return ErrCancelled
		}
		return fmt.Errorf("install: ShellExecuteEx runas: %w", callErr)
	}
	if info.process == 0 {
		return nil // no process handle to wait on
	}
	defer windows.CloseHandle(info.process)
	if _, err := windows.WaitForSingleObject(info.process, windows.INFINITE); err != nil {
		return fmt.Errorf("install: wait for elevated process: %w", err)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.process, &code); err != nil {
		return fmt.Errorf("install: exit code of elevated process: %w", err)
	}
	if code != 0 {
		return &ExitError{Code: code}
	}
	return nil
}

// composeParams joins args into a command-line tail that CommandLineToArgvW
// splits back into the same args.
func composeParams(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	return strings.Join(quoted, " ")
}
