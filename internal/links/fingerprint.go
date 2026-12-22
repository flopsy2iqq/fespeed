package links

import (
	"strings"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// usbVidPid extracts "VID_xxxx&PID_xxxx" (upper case) from a PnP device
// instance ID such as `USB\VID_2A70&PID_9024&MI_00\7&5270e31&3&0000`, falling
// back to the component ID. It returns "" for non-USB devices.
func usbVidPid(instanceID, componentID string) string {
	if v := parseVidPid(instanceID); v != "" {
		return v
	}
	return parseVidPid(componentID)
}

func parseVidPid(s string) string {
	u := strings.ToUpper(s)
	i := strings.Index(u, "VID_")
	if i < 0 {
		return ""
	}
	// "VID_xxxx&PID_xxxx" is 17 bytes.
	const n = len("VID_xxxx&PID_xxxx")
	if len(u)-i < n {
		return ""
	}
	v := u[i : i+n]
	if v[8:13] != "&PID_" || !isHex(v[4:8]) || !isHex(v[13:17]) {
		return ""
	}
	// The ID must end or continue with a separator, not with more hex digits.
	if len(u) > i+n {
		if c := u[i+n]; c != '&' && c != '\\' {
			return ""
		}
	}
	return v
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// fingerprintMatches reports whether an adapter fingerprint matches the one
// stored for a configured source: equal non-empty component IDs (ignoring
// case) and, when both carry one, equal USB VID/PID.
func fingerprintMatches(cfg, cur model.Fingerprint) bool {
	if cfg.ComponentID == "" || !strings.EqualFold(cfg.ComponentID, cur.ComponentID) {
		return false
	}
	if cfg.USBVidPid != "" && cur.USBVidPid != "" && !strings.EqualFold(cfg.USBVidPid, cur.USBVidPid) {
		return false
	}
	return true
}

// sameDescription compares two adapter descriptions ignoring case and the
// " #N" suffix Windows appends to the second and later instances of a driver,
// which changes when a phone is plugged into another USB port.
func sameDescription(a, b string) bool {
	return strings.EqualFold(baseDescription(a), baseDescription(b))
}

func baseDescription(s string) string {
	s = strings.TrimSpace(s)
	i := strings.LastIndex(s, " #")
	if i < 0 || i+2 == len(s) {
		return s
	}
	for _, c := range s[i+2:] {
		if c < '0' || c > '9' {
			return s
		}
	}
	return strings.TrimSpace(s[:i])
}
