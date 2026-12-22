//go:build windows

package gui

import (
	"runtime"
	"testing"
	"unicode/utf16"

	"github.com/wailsapp/wails/v3/pkg/w32"
	"golang.org/x/sys/windows"
)

func TestFindMessageWindowOfThisProcess(t *testing.T) {
	// The tray icon belongs to a message-only window; a predefined class
	// stands in for the Wails window class here.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cls, _ := windows.UTF16PtrFromString("STATIC")
	hwnd := w32.CreateWindowEx(0, cls, nil, 0, 0, 0, 0, 0, w32.HWND_MESSAGE, 0, 0, nil)
	if hwnd == 0 {
		t.Fatal("cannot create a message-only window")
	}
	defer w32.DestroyWindow(hwnd)

	got, err := findMessageWindow("STATIC", windows.GetCurrentProcessId())
	if err != nil || got != hwnd {
		t.Fatalf("findMessageWindow = %v, %v; want %v", got, err, hwnd)
	}
	if _, err := findMessageWindow("STATIC", 0); err == nil {
		t.Fatal("a window of another process must not be used")
	}
	if _, err := findMessageWindow("fespeed.no.such.class", windows.GetCurrentProcessId()); err == nil {
		t.Fatal("no window of the class: want an error")
	}
}

func TestPutUTF16(t *testing.T) {
	var buf [8]uint16
	putUTF16(buf[:], "Кабель")
	if got := windows.UTF16ToString(buf[:]); got != "Кабель" {
		t.Fatalf("got %q", got)
	}

	// Too long: cut to leave the terminating zero.
	var short [5]uint16
	putUTF16(short[:], "abcdefgh")
	if got := windows.UTF16ToString(short[:]); got != "abcd" || short[4] != 0 {
		t.Fatalf("got %q, last %d", got, short[4])
	}

	// A surrogate pair is never split.
	var pair [4]uint16
	putUTF16(pair[:], "ab\U0001F600")
	if got := windows.UTF16ToString(pair[:]); got != "ab" {
		t.Fatalf("got %q (%v)", got, utf16.Decode(pair[:]))
	}

	// Leftovers of a longer earlier text are cleared.
	putUTF16(buf[:], "x")
	if got := windows.UTF16ToString(buf[:]); got != "x" || buf[2] != 0 {
		t.Fatalf("got %q, buffer %v", got, buf)
	}
}
