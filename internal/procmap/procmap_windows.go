//go:build windows

package procmap

import (
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

var (
	modiphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modiphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modiphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	tcpTableOwnerPIDAll = 5 // TCP_TABLE_OWNER_PID_ALL
	udpTableOwnerPID    = 1 // UDP_TABLE_OWNER_PID

	initialTableSize = 16 << 10
	maxTableAttempts = 8
)

// New returns a Map that reads the system TCP and UDP tables (IPv4 and IPv6)
// and names processes with QueryFullProcessImageName.
func New() *Map {
	return newMap(loadTables, exeNameOf, time.Now)
}

// loadTables reads the four owner-PID tables. The IPv6 tables are optional:
// their failure (IPv6 removed from the system) leaves them empty.
func loadTables() (portTables, error) {
	tcp4, err := readRows(procGetExtendedTcpTable, windows.AF_INET, tcpTableOwnerPIDAll, parseTCP4Table)
	if err != nil {
		return portTables{}, fmt.Errorf("procmap: read TCP table: %w", err)
	}
	udp4, err := readRows(procGetExtendedUdpTable, windows.AF_INET, udpTableOwnerPID, parseUDP4Table)
	if err != nil {
		return portTables{}, fmt.Errorf("procmap: read UDP table: %w", err)
	}
	tcp6, _ := readRows(procGetExtendedTcpTable, windows.AF_INET6, tcpTableOwnerPIDAll, parseTCP6Table)
	udp6, _ := readRows(procGetExtendedUdpTable, windows.AF_INET6, udpTableOwnerPID, parseUDP6Table)
	return portTables{tcp: buildPortMap(tcp4, tcp6), udp: buildPortMap(udp4, udp6)}, nil
}

// readRows calls GetExtendedTcpTable or GetExtendedUdpTable (same signature),
// growing the buffer while the table does not fit.
func readRows(proc *windows.LazyProc, af, class uint32, parse func([]byte) ([]tableRow, error)) ([]tableRow, error) {
	if err := proc.Find(); err != nil {
		return nil, err
	}
	size := uint32(initialTableSize)
	for attempt := 0; attempt < maxTableAttempts; attempt++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, // unsorted
			uintptr(af),
			uintptr(class),
			0,
		)
		switch errno := windows.Errno(r); errno {
		case windows.ERROR_SUCCESS:
			return parse(buf)
		case windows.ERROR_INSUFFICIENT_BUFFER:
			// The table may grow before the next call: leave some room.
			size += size/4 + 1024
		default:
			return nil, fmt.Errorf("%s: %w", proc.Name, errno)
		}
	}
	return nil, fmt.Errorf("%s: table keeps growing", proc.Name)
}

// exeNameOf returns the lower-case exe file name of a process. Processes that
// cannot be opened (System, or anything when not elevated) are named from a
// process snapshot instead.
func exeNameOf(pid uint32) (string, error) {
	if path, err := imagePath(pid); err == nil {
		if name := exeBase(path); name != "" {
			return name, nil
		}
	}
	var name string
	err := walkProcesses(func(p uint32, exe string) bool {
		if p == pid {
			name = exeBase(exe)
			return false
		}
		return true
	})
	if err != nil {
		return "", err
	}
	if name == "" {
		return "", fmt.Errorf("procmap: process %d not found", pid)
	}
	return name, nil
}

func imagePath(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}

// Processes lists running programs for the application lists: unique
// lower-case exe names, sorted, each with one of its PIDs.
func Processes() ([]model.ProcessInfo, error) {
	var all []model.ProcessInfo
	err := walkProcesses(func(pid uint32, exe string) bool {
		all = append(all, model.ProcessInfo{PID: pid, Exe: exe})
		return true
	})
	if err != nil {
		return nil, err
	}
	return normalizeProcesses(all), nil
}

// walkProcesses calls fn for every process in a toolhelp snapshot until fn
// returns false.
func walkProcesses(fn func(pid uint32, exe string) bool) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return fmt.Errorf("procmap: process snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)

	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	err = windows.Process32First(snap, &e)
	for err == nil {
		if !fn(e.ProcessID, windows.UTF16ToString(e.ExeFile[:])) {
			return nil
		}
		err = windows.Process32Next(snap, &e)
	}
	if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil
	}
	return fmt.Errorf("procmap: walk processes: %w", err)
}
