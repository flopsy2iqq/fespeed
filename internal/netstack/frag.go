package netstack

import (
	"bytes"
	"slices"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// ICMP never enters gVisor, so its fragments are not reassembled there: an
// echo request larger than the TUN MTU, which Windows fragments before it
// reaches the adapter, is put back together here before the ICMP check.
const (
	// maxFragDatagrams bounds the datagrams being reassembled at once; a
	// new one beyond it evicts the oldest.
	maxFragDatagrams = 16
	// fragTimeout is how long a datagram may wait for its missing
	// fragments, counted from its first one.
	fragTimeout = 2 * time.Second
	// maxIPv4Total is the largest IPv4 packet, header included (64 KiB).
	maxIPv4Total = 0xffff
)

// fragKey identifies the fragments of one datagram (RFC 791). The protocol
// is not part of it: only ICMP fragments are reassembled.
type fragKey struct {
	src, dst [4]byte
	id       uint16
}

// fragPiece is the payload of one fragment at its byte offset.
type fragPiece struct {
	off  int
	data []byte
}

// fragDatagram is a datagram whose fragments are still arriving.
type fragDatagram struct {
	deadline time.Time
	hdr      []byte      // header of the fragment at offset 0, nil until it arrives
	pieces   []fragPiece // sorted by offset, never overlapping
	end      int         // payload length, set by the fragment without MF; -1 until then
	have     int         // payload bytes in pieces
	frags    int         // fragments taken, for the counters
}

// reassembler joins the fragments of ICMP datagrams. It is used by the read
// loop only and is not safe for concurrent use.
type reassembler struct {
	dgrams map[fragKey]*fragDatagram
}

func newReassembler() *reassembler {
	return &reassembler{dgrams: make(map[fragKey]*fragDatagram)}
}

// pending returns the number of datagrams being reassembled.
func (r *reassembler) pending() int { return len(r.dgrams) }

// expire gives up on the datagrams whose time is up and returns the number
// of fragments they held.
func (r *reassembler) expire(now time.Time) int {
	dropped := 0
	for k, d := range r.dgrams {
		if !now.Before(d.deadline) {
			dropped += d.frags
			delete(r.dgrams, k)
		}
	}
	return dropped
}

// discard gives up on one datagram and returns the number of its fragments.
func (r *reassembler) discard(k fragKey, d *fragDatagram) int {
	delete(r.dgrams, k)
	return d.frags
}

// add takes one fragment: a valid IPv4 packet with MF set or a non-zero
// fragment offset; pkt is not kept. When it completes its datagram, whole is
// the reassembled packet (the first fragment's header with flags and offset
// cleared, the new total length and checksum) and frags the number of
// fragments it was made of. dropped counts the fragments given up on by this
// call: those of expired, evicted, overlapping, inconsistent or oversized
// datagrams, and this fragment when it cannot be used.
func (r *reassembler) add(pkt []byte, now time.Time) (whole []byte, frags, dropped int) {
	dropped = r.expire(now)

	ip := header.IPv4(pkt)
	hl := int(ip.HeaderLength())
	data := pkt[hl:ip.TotalLength()]
	off := int(ip.FragmentOffset())
	more := ip.More()
	k := fragKey{src: [4]byte(pkt[12:16]), dst: [4]byte(pkt[16:20]), id: ip.ID()}
	d := r.dgrams[k]

	if more && (len(data) == 0 || len(data)%8 != 0) {
		// Every fragment but the last carries a non-empty multiple of 8 bytes.
		return nil, 0, dropped + 1
	}
	if off+len(data)+header.IPv4MinimumSize > maxIPv4Total {
		if d != nil {
			dropped += r.discard(k, d)
		}
		return nil, 0, dropped + 1
	}

	if d == nil {
		if len(r.dgrams) >= maxFragDatagrams {
			dropped += r.evictOldest()
		}
		d = &fragDatagram{deadline: now.Add(fragTimeout), end: -1}
		r.dgrams[k] = d
	}
	d.frags++

	pieceEnd := off + len(data)
	if !more {
		if d.end >= 0 && d.end != pieceEnd {
			return nil, 0, dropped + r.discard(k, d) // two different ends
		}
		if n := len(d.pieces); n > 0 && d.pieces[n-1].off+len(d.pieces[n-1].data) > pieceEnd {
			return nil, 0, dropped + r.discard(k, d) // data past the end
		}
		d.end = pieceEnd
	} else if d.end >= 0 && pieceEnd > d.end {
		return nil, 0, dropped + r.discard(k, d) // data past the end
	}

	if len(data) > 0 {
		i, _ := slices.BinarySearchFunc(d.pieces, off, func(p fragPiece, off int) int { return p.off - off })
		if i > 0 && d.pieces[i-1].off+len(d.pieces[i-1].data) > off ||
			i < len(d.pieces) && pieceEnd > d.pieces[i].off {
			return nil, 0, dropped + r.discard(k, d) // overlap, a duplicate included
		}
		d.pieces = slices.Insert(d.pieces, i, fragPiece{off: off, data: bytes.Clone(data)})
		d.have += len(data)
	}
	if off == 0 {
		d.hdr = bytes.Clone(pkt[:hl])
	}

	// No overlaps and nothing past the end: end bytes stored means no holes.
	if d.hdr == nil || d.end < 0 || d.have != d.end {
		return nil, 0, dropped
	}
	delete(r.dgrams, k)
	if len(d.hdr)+d.end > maxIPv4Total {
		return nil, 0, dropped + d.frags
	}
	whole = make([]byte, len(d.hdr)+d.end)
	copy(whole, d.hdr)
	for _, p := range d.pieces {
		copy(whole[len(d.hdr)+p.off:], p.data)
	}
	wip := header.IPv4(whole)
	wip.SetTotalLength(uint16(len(whole)))
	wip.SetFlagsFragmentOffset(0, 0)
	wip.SetChecksum(0)
	wip.SetChecksum(^wip.CalculateChecksum())
	return whole, d.frags, dropped
}

// evictOldest gives up on the datagram that started first and returns the
// number of its fragments.
func (r *reassembler) evictOldest() int {
	var oldest fragKey
	var od *fragDatagram
	for k, d := range r.dgrams {
		if od == nil || d.deadline.Before(od.deadline) {
			oldest, od = k, d
		}
	}
	if od == nil {
		return 0
	}
	return r.discard(oldest, od)
}

// writeFragments writes the IPv4 packet pkt with write, split into fragments
// of at most mtu bytes when it is longer (RFC 791): payload chunks of
// (mtu-20) rounded down to a multiple of 8, each behind a 20-byte copy of the
// header (IP options are not copied) with the packet's identification, or a
// fresh one from id when that is zero, its offset, MF on all but the last and
// its own checksum. DF is ignored: the packet is ours to deliver, and the app
// on the other side of the TUN cannot be told to send smaller ones. A packet
// that is not valid IPv4, or an MTU too small to carry 8 bytes, leaves pkt
// unchanged. write must not keep its argument: the fragments share a buffer.
func writeFragments(pkt []byte, mtu int, id func() uint16, write func([]byte) error) error {
	chunk := (mtu - header.IPv4MinimumSize) &^ 7
	ip := header.IPv4(pkt)
	if chunk < 8 || len(pkt) < header.IPv4MinimumSize || header.IPVersion(pkt) != header.IPv4Version || !ip.IsValid(len(pkt)) {
		return write(pkt)
	}
	pkt = pkt[:ip.TotalLength()]
	hl := int(ip.HeaderLength())
	payload := pkt[hl:]
	base := int(ip.FragmentOffset())
	if len(pkt) <= mtu || base+len(payload) > maxIPv4Total-header.IPv4MinimumSize {
		return write(pkt)
	}
	ident := ip.ID()
	if ident == 0 {
		ident = id()
	}
	buf := make([]byte, header.IPv4MinimumSize+chunk)
	for off := 0; off < len(payload); off += chunk {
		n := min(chunk, len(payload)-off)
		f := header.IPv4(buf[:header.IPv4MinimumSize+n])
		copy(f, pkt[:header.IPv4MinimumSize])
		f.SetHeaderLength(header.IPv4MinimumSize)
		f.SetTotalLength(uint16(len(f)))
		f.SetID(ident)
		var flags uint8
		if off+n < len(payload) || ip.More() {
			flags = header.IPv4FlagMoreFragments
		}
		f.SetFlagsFragmentOffset(flags, uint16(base+off))
		f.SetChecksum(0)
		f.SetChecksum(^f.CalculateChecksum())
		copy(f[header.IPv4MinimumSize:], payload[off:off+n])
		if err := write(f); err != nil {
			return err
		}
	}
	return nil
}
