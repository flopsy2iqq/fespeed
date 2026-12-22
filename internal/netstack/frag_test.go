package netstack

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

var remoteEcho = netip.MustParseAddr("1.1.1.1")

// pattern returns n bytes of a repeating pattern, like the data of ping -l n.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'a' + byte(i%23)
	}
	return b
}

// echoRequest is an ICMP echo request from the app carrying n data bytes.
func echoRequest(n int) []byte {
	return icmpPacket(tunAddr, remoteEcho, header.ICMPv4Echo, pattern(n))
}

// setIPID sets the identification of an IPv4 packet and fixes its checksum.
func setIPID(pkt []byte, id uint16) []byte {
	ip := header.IPv4(pkt)
	ip.SetID(id)
	ip.SetChecksum(0)
	ip.SetChecksum(^ip.CalculateChecksum())
	return pkt
}

// ipFragment builds one fragment of the unfragmented IPv4 packet whole: its
// header followed by the payload bytes [off, off+n), with MF as given.
func ipFragment(whole []byte, off, n int, more bool) []byte {
	hl := int(header.IPv4(whole).HeaderLength())
	f := make([]byte, hl+n)
	copy(f, whole[:hl])
	copy(f[hl:], whole[hl+off:])
	ip := header.IPv4(f)
	ip.SetTotalLength(uint16(len(f)))
	var flags uint8
	if more {
		flags = header.IPv4FlagMoreFragments
	}
	ip.SetFlagsFragmentOffset(flags, uint16(off))
	ip.SetChecksum(0)
	ip.SetChecksum(^ip.CalculateChecksum())
	return f
}

// splitIPv4 fragments pkt the way the sending host does for mtu.
func splitIPv4(pkt []byte, mtu int) [][]byte {
	ip := header.IPv4(pkt)
	payload := int(ip.TotalLength()) - int(ip.HeaderLength())
	chunk := (mtu - int(ip.HeaderLength())) &^ 7
	var out [][]byte
	for off := 0; off < payload; off += chunk {
		n := min(chunk, payload-off)
		out = append(out, ipFragment(pkt, off, n, off+n < payload))
	}
	return out
}

func TestFragmentedEchoReachesHandlerWhole(t *testing.T) {
	tests := []struct {
		name    string
		data    int
		reverse bool
	}{
		{"ping -l 2000", 2000, false},
		{"fragments out of order", 2000, true},
		{"ping -l 65500", 65500, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			echoes := make(chan []byte, 2)
			s, dev := startStack(t, Handlers{ICMPEcho: func(p []byte) { echoes <- p }}, Options{})
			want := echoRequest(tt.data)
			frags := splitIPv4(want, dev.MTU())
			if len(frags) < 2 {
				t.Fatalf("%d fragments, want several", len(frags))
			}
			if tt.reverse {
				slices.Reverse(frags)
			}
			for _, f := range frags {
				dev.send(f)
			}
			got := waitFor(t, echoes)
			if !bytes.Equal(got, want) {
				t.Fatalf("ICMPEcho got %d bytes, want the reassembled %d-byte request", len(got), len(want))
			}
			if c := s.Counters(); c != (Counters{}) {
				t.Fatalf("Counters = %+v, want none: an echo request is not counted", c)
			}
			select {
			case extra := <-echoes:
				t.Fatalf("second ICMPEcho call with %d bytes", len(extra))
			case <-time.After(50 * time.Millisecond):
			}
		})
	}
}

func TestFragmentedNonEchoCountsEveryFragment(t *testing.T) {
	echoes := make(chan []byte, 1)
	s, dev := startStack(t, Handlers{ICMPEcho: func(p []byte) { echoes <- p }}, Options{})
	pkt := icmpPacket(tunAddr, remoteEcho, header.ICMPv4DstUnreachable, pattern(2000))
	for _, f := range splitIPv4(pkt, dev.MTU()) {
		dev.send(f)
	}
	deadline := time.Now().Add(3 * time.Second)
	for s.Counters() != (Counters{ICMPOther: 2}) {
		if time.Now().After(deadline) {
			t.Fatalf("Counters = %+v, want ICMPOther 2", s.Counters())
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-echoes:
		t.Fatal("a non-echo message reached ICMPEcho")
	default:
	}
}

// checkFragment verifies one fragment written to the device and returns its
// payload.
func checkFragment(t *testing.T, f header.IPv4, orig header.IPv4, mtu int) []byte {
	t.Helper()
	if len(f) > mtu {
		t.Fatalf("fragment of %d bytes exceeds MTU %d", len(f), mtu)
	}
	if !f.IsValid(len(f)) || int(f.TotalLength()) != len(f) || !f.IsChecksumValid() {
		t.Fatalf("fragment header invalid: % x", []byte(f[:header.IPv4MinimumSize]))
	}
	if f.HeaderLength() != header.IPv4MinimumSize {
		t.Fatalf("fragment header length %d, want 20", f.HeaderLength())
	}
	if f.Protocol() != orig.Protocol() || f.TTL() != orig.TTL() || f.SourceAddress() != orig.SourceAddress() || f.DestinationAddress() != orig.DestinationAddress() {
		t.Fatal("fragment protocol, TTL or addresses differ from the packet")
	}
	return f.Payload()
}

func TestWriteRawFragmentsPacketsOverMTU(t *testing.T) {
	s, dev := startStack(t, Handlers{}, Options{})
	// An echo reply as icmpproxy builds it: 2000 data bytes, IP id 0.
	reply := setIPID(icmpPacket(remoteEcho, tunAddr, header.ICMPv4EchoReply, pattern(2000)), 0)
	if len(reply) != 2028 {
		t.Fatalf("reply is %d bytes, want 2028", len(reply))
	}
	if err := s.WriteRaw(reply); err != nil {
		t.Fatalf("WriteRaw: %v", err)
	}
	orig := header.IPv4(reply)
	f1 := dev.next(t, nil)
	f2 := dev.next(t, nil)
	p1 := checkFragment(t, f1, orig, dev.MTU())
	p2 := checkFragment(t, f2, orig, dev.MTU())
	if f1.ID() == 0 || f1.ID() != f2.ID() {
		t.Fatalf("fragment ids %d and %d, want the same non-zero id", f1.ID(), f2.ID())
	}
	if !f1.More() || f1.FragmentOffset() != 0 || len(f1) != 1500 {
		t.Fatalf("first fragment: MF %v offset %d length %d, want MF, 0, 1500", f1.More(), f1.FragmentOffset(), len(f1))
	}
	if f2.More() || f2.FragmentOffset() != 1480 || len(f2) != 548 {
		t.Fatalf("last fragment: MF %v offset %d length %d, want no MF, 1480, 548", f2.More(), f2.FragmentOffset(), len(f2))
	}
	if got := append(append([]byte(nil), p1...), p2...); !bytes.Equal(got, orig.Payload()) {
		t.Fatal("fragment payloads do not add up to the ICMP message")
	}
	select {
	case p := <-dev.out:
		t.Fatalf("third packet of %d bytes on the device", len(p))
	case <-time.After(50 * time.Millisecond):
	}
	// The receiving side gets the reply back, under the fragments' id.
	r := newReassembler()
	r.add(f1, t0)
	whole, _, _ := r.add(f2, t0)
	if want := setIPID(bytes.Clone(reply), f1.ID()); !bytes.Equal(whole, want) {
		t.Fatal("the fragments do not reassemble into the reply")
	}
}

func TestWriteRawKeepsNonZeroIDAndFitsSmallMTU(t *testing.T) {
	dev := newMemDevice()
	dev.mtu = 576
	s, err := New(dev, Handlers{}, Options{TunAddr: tunAddr})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	reply := setIPID(icmpPacket(remoteEcho, tunAddr, header.ICMPv4EchoReply, pattern(1400)), 0x4242)
	if err := s.WriteRaw(reply); err != nil {
		t.Fatalf("WriteRaw: %v", err)
	}
	orig := header.IPv4(reply)
	var payload []byte
	for i := 0; ; i++ {
		f := dev.next(t, nil)
		payload = append(payload, checkFragment(t, f, orig, dev.mtu)...)
		if f.ID() != 0x4242 {
			t.Fatalf("fragment id %#x, want the packet's %#x", f.ID(), 0x4242)
		}
		if int(f.FragmentOffset()) != i*552 {
			t.Fatalf("fragment %d at offset %d, want %d", i, f.FragmentOffset(), i*552)
		}
		if !f.More() {
			break
		}
	}
	if !bytes.Equal(payload, orig.Payload()) {
		t.Fatal("fragment payloads do not add up to the ICMP message")
	}
}

func TestWriteRawSendsPacketAtMTUUnchanged(t *testing.T) {
	s, dev := startStack(t, Handlers{}, Options{})
	pkt := setIPID(icmpPacket(remoteEcho, tunAddr, header.ICMPv4EchoReply, pattern(1500-28)), 0)
	if err := s.WriteRaw(pkt); err != nil {
		t.Fatalf("WriteRaw: %v", err)
	}
	if got := dev.next(t, nil); !bytes.Equal(got, pkt) {
		t.Fatal("a packet of exactly the MTU was changed")
	}
}

var t0 = time.Unix(1_000_000, 0)

func TestReassemblerJoinsFragmentsInAnyOrder(t *testing.T) {
	r := newReassembler()
	want := echoRequest(3000)
	frags := splitIPv4(want, 1500)
	if len(frags) != 3 {
		t.Fatalf("%d fragments, want 3", len(frags))
	}
	for _, f := range [][]byte{frags[2], frags[0]} {
		if whole, _, dropped := r.add(f, t0); whole != nil || dropped != 0 {
			t.Fatalf("add = %d bytes, %d dropped; want nothing yet", len(whole), dropped)
		}
	}
	whole, n, dropped := r.add(frags[1], t0)
	if !bytes.Equal(whole, want) || n != 3 || dropped != 0 {
		t.Fatalf("add = %d bytes of %d fragments, %d dropped; want the %d-byte request of 3", len(whole), n, dropped, len(want))
	}
	if r.pending() != 0 {
		t.Fatalf("%d datagrams pending after reassembly", r.pending())
	}
}

func TestReassemblerKeepsFirstFragmentHeader(t *testing.T) {
	r := newReassembler()
	want := echoRequest(2000)
	frags := splitIPv4(want, 1500)
	header.IPv4(frags[1]).SetTTL(3) // a later fragment's header must not leak in
	setIPID(frags[1], 1)
	r.add(frags[1], t0)
	whole, _, _ := r.add(frags[0], t0)
	if !bytes.Equal(whole, want) {
		t.Fatal("reassembled packet does not carry the first fragment's header")
	}
}

func TestReassemblerExpiresIncompleteDatagrams(t *testing.T) {
	r := newReassembler()
	frags := splitIPv4(echoRequest(3000), 1500)
	r.add(frags[0], t0)
	r.add(frags[1], t0.Add(time.Second))
	if n := r.expire(t0.Add(fragTimeout - time.Millisecond)); n != 0 {
		t.Fatalf("expire before the timeout dropped %d fragments", n)
	}
	if n := r.expire(t0.Add(fragTimeout)); n != 2 {
		t.Fatalf("expire at the timeout dropped %d fragments, want 2", n)
	}
	if r.pending() != 0 {
		t.Fatalf("%d datagrams pending after expiry", r.pending())
	}
	// The straggler starts a datagram of its own, which add also sweeps.
	if whole, _, dropped := r.add(frags[2], t0.Add(fragTimeout)); whole != nil || dropped != 0 {
		t.Fatalf("straggler: add = %d bytes, %d dropped", len(whole), dropped)
	}
	other := splitIPv4(setIPID(echoRequest(2000), 9), 1500)
	if _, _, dropped := r.add(other[0], t0.Add(2*fragTimeout)); dropped != 1 {
		t.Fatalf("add after another timeout dropped %d fragments, want the straggler", dropped)
	}
}

func TestReassemblerLimitsConcurrentDatagrams(t *testing.T) {
	r := newReassembler()
	var lasts [][]byte
	for i := range maxFragDatagrams + 1 {
		frags := splitIPv4(setIPID(echoRequest(2000), uint16(100+i)), 1500)
		_, _, dropped := r.add(frags[0], t0.Add(time.Duration(i)*time.Millisecond))
		want := 0
		if i == maxFragDatagrams {
			want = 1 // the oldest datagram makes room
		}
		if dropped != want {
			t.Fatalf("datagram %d: dropped %d, want %d", i, dropped, want)
		}
		lasts = append(lasts, frags[1])
	}
	if r.pending() != maxFragDatagrams {
		t.Fatalf("%d datagrams pending, want %d", r.pending(), maxFragDatagrams)
	}
	t1 := t0.Add(time.Second)
	if whole, n, _ := r.add(lasts[maxFragDatagrams], t1); whole == nil || n != 2 {
		t.Fatal("the newest datagram did not complete")
	}
	if whole, _, _ := r.add(lasts[0], t1); whole != nil {
		t.Fatal("the evicted datagram completed")
	}
}

func TestReassemblerDropsBadDatagrams(t *testing.T) {
	whole := echoRequest(2000) // payload 2008 bytes
	// beyond is a last fragment at the highest offset: it would end past
	// the 64 KiB an IPv4 packet can hold.
	beyond := ipv4Packet(tunAddr, remoteEcho, header.ICMPv4ProtocolNumber, make([]byte, 16))
	header.IPv4(beyond).SetFlagsFragmentOffset(0, 65528)
	setIPID(beyond, 1)
	tests := []struct {
		name    string
		frags   [][]byte
		dropped int
	}{
		{"overlap", [][]byte{ipFragment(whole, 0, 1480, true), ipFragment(whole, 1472, 536, false)}, 2},
		{"duplicate", [][]byte{ipFragment(whole, 0, 1480, true), ipFragment(whole, 0, 1480, true)}, 2},
		{"length not a multiple of 8", [][]byte{ipFragment(whole, 0, 1477, true)}, 1},
		{"empty middle fragment", [][]byte{ipFragment(whole, 8, 0, true)}, 1},
		{"two different ends", [][]byte{ipFragment(whole, 1480, 528, false), ipFragment(whole, 0, 8, true), ipFragment(whole, 1472, 8, false)}, 3},
		{"fragment past the end", [][]byte{ipFragment(whole, 1480, 520, false), ipFragment(whole, 2000, 8, true)}, 2},
		{"end before a fragment", [][]byte{ipFragment(whole, 2000, 8, true), ipFragment(whole, 1480, 520, false)}, 2},
		{"larger than 64 KiB", [][]byte{ipFragment(whole, 0, 1480, true), beyond}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newReassembler()
			dropped := 0
			for _, f := range tt.frags {
				w, _, d := r.add(f, t0)
				if w != nil {
					t.Fatalf("a bad datagram was reassembled into %d bytes", len(w))
				}
				dropped += d
			}
			if dropped != tt.dropped || r.pending() != 0 {
				t.Fatalf("dropped %d with %d pending, want %d with none", dropped, r.pending(), tt.dropped)
			}
		})
	}
}

func TestStaleFragmentsAreCountedWithoutMoreFragments(t *testing.T) {
	dev := newMemDevice()
	s, err := New(dev, Handlers{}, Options{TunAddr: tunAddr})
	if err != nil {
		t.Fatal(err)
	}
	var skew atomic.Int64
	s.now = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer func() {
		cancel()
		s.Close()
		dev.Close()
		<-done
	}()

	frags := splitIPv4(echoRequest(2000), dev.MTU())
	dev.send(frags[0])
	dev.send(udpPacket(appUDP, remoteUDP, []byte("x"))) // marker: the fragment is stored
	deadline := time.Now().Add(3 * time.Second)
	for s.Counters().Injected != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("Counters = %+v", s.Counters())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c := s.Counters(); c.ICMPOther != 0 {
		t.Fatalf("ICMPOther = %d before the timeout", c.ICMPOther)
	}
	// Any later packet sweeps the datagram once it is too old.
	skew.Store(int64(fragTimeout))
	dev.send(udpPacket(appUDP, remoteUDP, []byte("y")))
	deadline = time.Now().Add(3 * time.Second)
	for s.Counters() != (Counters{ICMPOther: 1, Injected: 2}) {
		if time.Now().After(deadline) {
			t.Fatalf("Counters = %+v, want ICMPOther 1 and Injected 2", s.Counters())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
