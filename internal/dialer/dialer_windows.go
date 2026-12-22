package dialer

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// udpReceiveBuffer is the SO_RCVBUF given to every UDP socket. The Windows
// default of 64 KiB holds about 2 ms of a 250 Mbit/s QUIC download, and Go
// keeps only one receive outstanding per socket, so any pause of the single
// reader (GC, scheduling, a slow write into gVisor) drops whole bursts in
// AFD. Chrome gives its own QUIC sockets 1 MiB; quic-go and wireguard-go use
// 7 MiB. SO_RCVBUF is only a limit: AFD charges memory for datagrams actually
// queued, so thousands of mappings do not reserve this much each.
const udpReceiveBuffer = 4 << 20

// Control returns a net.Dialer/ListenConfig Control func that sets
// IP_UNICAST_IF (IPv4 index in network byte order) on the socket. For an
// IPv6 socket it sets IPV6_UNICAST_IF, whose index is in host byte order.
// A zero interface index is rejected: the socket would not be pinned.
func Control(l Link) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if l.IfIndex == 0 {
			return fmt.Errorf("dialer: link %s: %w", l.ID, errNoBinding)
		}
		var serr error
		err := c.Control(func(fd uintptr) {
			var v [4]byte
			level := int32(windows.IPPROTO_IP)
			if strings.HasSuffix(network, "6") {
				level = windows.IPPROTO_IPV6
				binary.NativeEndian.PutUint32(v[:], l.IfIndex)
			} else {
				binary.BigEndian.PutUint32(v[:], l.IfIndex)
			}
			serr = windows.Setsockopt(windows.Handle(fd), level, IPUnicastIF, &v[0], int32(len(v)))
			if serr == nil && strings.HasPrefix(network, "udp") {
				// Without this, an ICMP port unreachable from any one remote makes
				// the next receive on a shared unconnected socket fail with
				// WSAECONNRESET (spec 6.6 shares one socket among remotes).
				off := uint32(0)
				var n uint32
				_ = windows.WSAIoctl(windows.Handle(fd), windows.SIO_UDP_CONNRESET,
					(*byte)(unsafe.Pointer(&off)), 4, nil, 0, &n, nil, 0)
				// Best effort: a socket that keeps the default buffer still works,
				// only with more loss under bursts.
				_ = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF, udpReceiveBuffer)
			}
			if serr == nil && strings.HasPrefix(network, "tcp") {
				// Fail connect() on ICMP unreachable instead of retrying SYNs until
				// the timeout, so the hedge moves to another source at once
				// (spec 6.4). Best effort: the option exists since Windows 10 1703.
				on := uint32(1)
				_ = windows.Setsockopt(windows.Handle(fd), windows.IPPROTO_TCP, windows.TCP_FAIL_CONNECT_ON_ICMP_ERROR,
					(*byte)(unsafe.Pointer(&on)), 4)
			}
		})
		if err != nil {
			return fmt.Errorf("dialer: link %s: %w", l.ID, err)
		}
		if serr != nil {
			return fmt.Errorf("dialer: link %s: set unicast interface %d: %w", l.ID, l.IfIndex, os.NewSyscallError("setsockopt", serr))
		}
		return nil
	}
}
