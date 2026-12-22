package classify

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func utpHeader(typeVer, ext byte) []byte {
	b := make([]byte, 20)
	b[0] = typeVer
	b[1] = ext
	binary.BigEndian.PutUint16(b[2:], 0x1234) // connection id
	return b
}

func TestIsUTP(t *testing.T) {
	tests := []struct {
		name string
		b    []byte
		want bool
	}{
		{"ST_SYN", utpHeader(0x41, 0), true},
		{"ST_DATA", utpHeader(0x01, 0), true},
		{"ST_FIN", utpHeader(0x11, 0), true},
		{"ST_STATE with selective ack", utpHeader(0x21, 1), true},
		{"ST_RESET", utpHeader(0x31, 0), true},
		{"extension 4", utpHeader(0x41, 4), true},
		{"with payload", append(utpHeader(0x01, 0), []byte("payload")...), true},
		{"too short", utpHeader(0x41, 0)[:19], false},
		{"type 5", utpHeader(0x51, 0), false},
		{"version 2", utpHeader(0x42, 0), false},
		{"version 0", utpHeader(0x40, 0), false},
		{"extension 5", utpHeader(0x41, 5), false},
		{"dns query", []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}, false},
		{"empty", nil, false},
	}
	for _, tt := range tests {
		if got := IsUTP(tt.b); got != tt.want {
			t.Errorf("IsUTP(%s) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestIsKRPC(t *testing.T) {
	tests := []struct {
		name string
		b    string
		want bool
	}{
		{"ping query", "d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe", true},
		{"response", "d1:rd2:id20:mnopqrstuvwxyz123456e1:t2:aa1:y1:re", true},
		{"error", "d1:eli201e23:A Generic Error Ocurrede1:t2:aa1:y1:ee", true},
		{"no y key", "d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aae", false},
		{"not a dict", "l1:y1:qe", false},
		{"unknown y", "d1:t2:aa1:y1:xe", false},
		{"quic-ish", "\xc0\x00\x00\x00\x01 1:y1:q", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		if got := IsKRPC([]byte(tt.b)); got != tt.want {
			t.Errorf("IsKRPC(%s) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func trackerConnect(magic uint64) []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint64(b[0:], magic)
	binary.BigEndian.PutUint32(b[8:], 0)           // action: connect
	binary.BigEndian.PutUint32(b[12:], 0xdeadbeef) // transaction id
	return b
}

func TestIsUDPTracker(t *testing.T) {
	tests := []struct {
		name string
		b    []byte
		want bool
	}{
		{"connect request", trackerConnect(0x41727101980), true},
		{"longer datagram", append(trackerConnect(0x41727101980), 1, 2, 3), true},
		{"15 bytes", trackerConnect(0x41727101980)[:15], false},
		{"wrong magic", trackerConnect(0x41727101981), false},
		{"zeros", make([]byte, 16), false},
		{"empty", nil, false},
	}
	for _, tt := range tests {
		if got := IsUDPTracker(tt.b); got != tt.want {
			t.Errorf("IsUDPTracker(%s) = %v, want %v", tt.name, got, tt.want)
		}
	}
	// The magic must be big-endian 0x0000041727101980.
	want := []byte{0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80}
	if b := trackerConnect(0x41727101980); !bytes.Equal(b[:8], want) || !IsUDPTracker(b) {
		t.Errorf("magic bytes %x", b[:8])
	}
}

func TestIsLocalDest(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"172.16.0.1", true},
		{"172.31.255.254", true},
		{"172.15.255.255", false},
		{"172.32.0.1", false},
		{"192.168.0.1", true},
		{"192.169.0.1", false},
		{"100.64.0.1", true},
		{"100.127.255.255", true},
		{"100.63.255.255", false},
		{"100.128.0.0", false},
		{"169.254.10.20", true},
		{"169.255.0.1", false},
		{"8.8.8.8", false},
		{"77.88.8.8", false},
		{"11.0.0.1", false},
		{"::ffff:192.168.1.1", true},
		{"2001:db8::1", false},
	}
	for _, tt := range tests {
		if got := IsLocalDest(netip.MustParseAddr(tt.ip)); got != tt.want {
			t.Errorf("IsLocalDest(%s) = %v, want %v", tt.ip, got, tt.want)
		}
	}
	if IsLocalDest(netip.Addr{}) {
		t.Error("IsLocalDest(invalid) = true")
	}
}
