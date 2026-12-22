package procmap

import (
	"reflect"
	"testing"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

func TestNormalizeProcesses(t *testing.T) {
	in := []model.ProcessInfo{
		{PID: 0, Exe: "[System Process]"},
		{PID: 4, Exe: "System"},
		{PID: 120, Exe: "Registry"},
		{PID: 900, Exe: "svchost.exe"},
		{PID: 800, Exe: "SVCHOST.EXE"},
		{PID: 5000, Exe: "Telegram.exe"},
		{PID: 4100, Exe: "chrome.exe"},
		{PID: 4200, Exe: ""},
	}
	want := []model.ProcessInfo{
		{PID: 4100, Exe: "chrome.exe"},
		{PID: 800, Exe: "svchost.exe"}, // lowest PID kept for duplicates
		{PID: 5000, Exe: "telegram.exe"},
	}
	got := normalizeProcesses(in)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeProcesses = %+v, want %+v", got, want)
	}
}

func TestNormalizeProcessesEmpty(t *testing.T) {
	got := normalizeProcesses(nil)
	if got == nil || len(got) != 0 {
		t.Fatalf("normalizeProcesses(nil) = %#v, want empty non-nil slice", got)
	}
}
