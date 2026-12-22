package sysconf

import (
	"fmt"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// InterfaceFlags reads the IPv4 forwarding and weak host send flags of an
// interface (MIB_IPINTERFACE_ROW).
func InterfaceFlags(luid uint64) (IfFlags, error) {
	row, err := winipcfg.LUID(luid).IPInterface(windows.AF_INET)
	if err != nil {
		return IfFlags{}, fmt.Errorf("sysconf: interface flags %#x: %w", luid, err)
	}
	return IfFlags{Forwarding: row.ForwardingEnabled, WeakHostSend: row.WeakHostSend}, nil
}
