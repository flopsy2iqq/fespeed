//go:build windows

package icmpproxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modiphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = modiphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = modiphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho2Ex = modiphlpapi.NewProc("IcmpSendEcho2Ex")
)

// ipOptionInformation is IP_OPTION_INFORMATION.
type ipOptionInformation struct {
	TTL         uint8
	TOS         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData *byte
}

// icmpEchoReply is ICMP_ECHO_REPLY for the native pointer size.
type icmpEchoReply struct {
	Address       uint32 // IPAddr, network byte order in memory
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       ipOptionInformation
}

const (
	icmpErrorExtra    = 8  // room for an ICMP error message, per the IcmpSendEcho2Ex docs
	ioStatusBlockSize = 16 // IO_STATUS_BLOCK on 64-bit
)

// New returns a Proxy. write sends a raw IPv4 packet towards the apps; source
// returns the IPv4 address of the source chosen for dst (as for a sensitive
// flow), ok=false when no source is usable. If the system ICMP handle cannot
// be opened, the error is logged and every request is dropped.
func New(write func(pkt []byte) error, source func(dst netip.Addr) (netip.Addr, bool), log *slog.Logger) *Proxy {
	if log == nil {
		log = slog.Default()
	}
	h, err := openICMP()
	if err != nil {
		log.Warn("icmpproxy: ping and tracert are not proxied", "err", err)
		return newProxy(write, source, nil, nil, log)
	}
	return newProxy(write, source, h.echo, h.close, log)
}

// icmpHandle is a handle from IcmpCreateFile.
type icmpHandle struct {
	h windows.Handle
}

func openICMP() (*icmpHandle, error) {
	if err := procIcmpCreateFile.Find(); err != nil {
		return nil, fmt.Errorf("icmpproxy: find IcmpCreateFile: %w", err)
	}
	if err := procIcmpSendEcho2Ex.Find(); err != nil {
		return nil, fmt.Errorf("icmpproxy: find IcmpSendEcho2Ex: %w", err)
	}
	r, _, e := procIcmpCreateFile.Call()
	if h := windows.Handle(r); h != windows.InvalidHandle && h != 0 {
		return &icmpHandle{h: h}, nil
	}
	return nil, fmt.Errorf("icmpproxy: IcmpCreateFile: %w", e)
}

func (h *icmpHandle) close() {
	procIcmpCloseHandle.Call(uintptr(h.h))
}

// echo sends one echo request synchronously with IcmpSendEcho2Ex from src,
// with the given TTL and data. IP_STATUS failures (timeout, unreachable,
// TTL expired) are results, not errors.
func (h *icmpHandle) echo(src, dst netip.Addr, ttl uint8, payload []byte, timeout time.Duration) (echoResult, error) {
	src, dst = src.Unmap(), dst.Unmap()
	if !src.Is4() || !dst.Is4() {
		return echoResult{}, errors.New("icmpproxy: echo needs IPv4 addresses")
	}
	if len(payload) > 0xffff {
		return echoResult{}, errors.New("icmpproxy: echo data too long")
	}
	opts := ipOptionInformation{TTL: ttl}
	size := int(unsafe.Sizeof(icmpEchoReply{})) + len(payload) + icmpErrorExtra + ioStatusBlockSize
	reply := make([]uint64, (size+7)/8) // 8-byte aligned for ICMP_ECHO_REPLY
	var data *byte
	if len(payload) > 0 {
		data = &payload[0]
	}
	n, _, e := procIcmpSendEcho2Ex.Call(
		uintptr(h.h),
		0, 0, 0, // no event, no APC: synchronous
		uintptr(ipAddr(src)),
		uintptr(ipAddr(dst)),
		uintptr(unsafe.Pointer(data)),
		uintptr(len(payload)),
		uintptr(unsafe.Pointer(&opts)),
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)*8),
		uintptr(timeout.Milliseconds()),
	)
	runtime.KeepAlive(payload)
	r := (*icmpEchoReply)(unsafe.Pointer(&reply[0]))
	if n == 0 {
		errno, _ := e.(windows.Errno)
		if errno < ipStatusBase || errno > ipGeneralFailure {
			return echoResult{}, fmt.Errorf("icmpproxy: IcmpSendEcho2Ex: %w", e)
		}
		res := echoResult{status: uint32(errno)}
		if r.Status == uint32(errno) {
			res.from, res.ttl = addrFromIP(r.Address), r.Options.TTL
		}
		return res, nil
	}
	return echoResult{status: r.Status, from: addrFromIP(r.Address), ttl: r.Options.TTL}, nil
}

// ipAddr converts a to an IPAddr: a ULONG holding the address bytes in
// network order in memory (Windows is little-endian).
func ipAddr(a netip.Addr) uint32 {
	b := a.As4()
	return binary.LittleEndian.Uint32(b[:])
}

// addrFromIP is the inverse of ipAddr; 0.0.0.0 means unknown.
func addrFromIP(v uint32) netip.Addr {
	if v == 0 {
		return netip.Addr{}
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
