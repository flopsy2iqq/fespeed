//go:build windows

package procmap

import (
	"net"
	"os"
	"strings"
	"testing"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

func ownExe(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exeBase(path)
}

func TestLookupOwnTCPListener(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	exe, pid, ok := New().Lookup(model.ProtoTCP, port)
	if !ok || exe != ownExe(t) || pid != uint32(os.Getpid()) {
		t.Fatalf("Lookup(tcp, %d) = (%q, %d, %v), want (%q, %d, true)", port, exe, pid, ok, ownExe(t), os.Getpid())
	}
}

func TestLookupOwnTCPConnection(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			c.Read(buf)
		}
	}()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	port := uint16(conn.LocalAddr().(*net.TCPAddr).Port)

	exe, pid, ok := New().Lookup(model.ProtoTCP, port)
	if !ok || exe != ownExe(t) || pid != uint32(os.Getpid()) {
		t.Fatalf("Lookup(tcp, %d) = (%q, %d, %v)", port, exe, pid, ok)
	}
}

func TestLookupOwnUDPSocketAnyAddress(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)

	exe, pid, ok := New().Lookup(model.ProtoUDP, port)
	if !ok || exe != ownExe(t) || pid != uint32(os.Getpid()) {
		t.Fatalf("Lookup(udp, %d) = (%q, %d, %v)", port, exe, pid, ok)
	}
}

func TestLookupOwnIPv6Sockets(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer ln.Close()
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer pc.Close()

	m := New()
	tcpPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	if exe, _, ok := m.Lookup(model.ProtoTCP, tcpPort); !ok || exe != ownExe(t) {
		t.Errorf("Lookup(tcp6, %d) = (%q, %v)", tcpPort, exe, ok)
	}
	udpPort := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	if exe, _, ok := m.Lookup(model.ProtoUDP, udpPort); !ok || exe != ownExe(t) {
		t.Errorf("Lookup(udp6, %d) = (%q, %v)", udpPort, exe, ok)
	}
}

func TestExeNameOfSystemProcess(t *testing.T) {
	// PID 4 cannot be opened; the snapshot fallback must still name it.
	name, err := exeNameOf(4)
	if err != nil || name != "system" {
		t.Fatalf("exeNameOf(4) = (%q, %v), want system", name, err)
	}
}

func TestProcessesIncludesSelf(t *testing.T) {
	list, err := Processes()
	if err != nil {
		t.Fatal(err)
	}
	self := ownExe(t)
	found := false
	for i, p := range list {
		if p.Exe != strings.ToLower(p.Exe) {
			t.Errorf("exe %q is not lower case", p.Exe)
		}
		if i > 0 && list[i-1].Exe >= p.Exe {
			t.Errorf("list not sorted/unique at %d: %q, %q", i, list[i-1].Exe, p.Exe)
		}
		if p.Exe == self {
			found = true
		}
	}
	if !found {
		t.Fatalf("own exe %q not in %d processes", self, len(list))
	}
}
