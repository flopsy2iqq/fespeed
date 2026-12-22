//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

var (
	kernel32          = windows.NewLazySystemDLL("kernel32.dll")
	procAttachConsole = kernel32.NewProc("AttachConsole")
	procAllocConsole  = kernel32.NewProc("AllocConsole")
)

const attachParentProcess = ^uintptr(0) // ATTACH_PARENT_PROCESS (DWORD)-1

var consoleAttached bool

// attachConsole binds stdout/stderr to the parent console. The binary is
// linked as a GUI program, so without this nothing printed is visible.
func attachConsole() bool {
	if consoleAttached {
		return true
	}
	if r, _, _ := procAttachConsole.Call(attachParentProcess); r == 0 {
		return false
	}
	rebindStdio()
	consoleAttached = true
	return true
}

// ensureConsole attaches to the parent console or opens a new one (used by
// "run" when started through UAC, which has no parent console).
func ensureConsole() {
	if attachConsole() {
		return
	}
	if r, _, _ := procAllocConsole.Call(); r != 0 {
		rebindStdio()
		consoleAttached = true
	}
}

func rebindStdio() {
	if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
		os.Stdout = f
		os.Stderr = f
	}
	if f, err := os.OpenFile("CONIN$", os.O_RDONLY, 0); err == nil {
		os.Stdin = f
	}
}

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
