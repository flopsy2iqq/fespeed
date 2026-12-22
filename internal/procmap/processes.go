package procmap

import (
	"sort"
	"strings"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// normalizeProcesses turns a raw process snapshot into the list shown in the
// GUI: lower-case exe names, one entry per name (the lowest PID), sorted by
// name. Kernel pseudo-processes (PID 0, "System", "Registry", ...) have no
// file extension and are left out.
func normalizeProcesses(in []model.ProcessInfo) []model.ProcessInfo {
	byName := make(map[string]uint32, len(in))
	for _, p := range in {
		exe := strings.ToLower(p.Exe)
		if p.PID == 0 || !strings.Contains(exe, ".") {
			continue
		}
		if pid, seen := byName[exe]; !seen || p.PID < pid {
			byName[exe] = p.PID
		}
	}
	out := make([]model.ProcessInfo, 0, len(byName))
	for exe, pid := range byName {
		out = append(out, model.ProcessInfo{PID: pid, Exe: exe})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Exe < out[j].Exe })
	return out
}
