// Package sniff extracts the name of the server a client is about to talk to
// from the first bytes of a flow (spec 6.2): the SNI of a TLS ClientHello, the
// Host header of an HTTP/1.x request, or the SNI inside QUIC Initial packets.
// It also reports whether a ClientHello asks for 0-RTT, which decides whether
// the first-response watchdog may replay it on another link (spec 6.4).
//
// The parsers are pure functions and Peek works on a caller-owned connection,
// so everything here is safe for concurrent use.
package sniff

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

// Kind is the protocol recognised in the first bytes of a stream.
type Kind int

const (
	KindUnknown Kind = iota
	KindTLS
	KindHTTP
)

// String returns a short lower-case name for logs.
func (k Kind) String() string {
	switch k {
	case KindTLS:
		return "tls"
	case KindHTTP:
		return "http"
	}
	return "unknown"
}

// Result is what the parsers learned from the first bytes of a stream.
type Result struct {
	Kind        Kind
	Host        string // SNI or Host, lower case, no port; "" when absent, IP literal, or outer ECH name "cloudflare-ech.com"
	ClientHello bool   // a complete TLS ClientHello handshake message was parsed
	EarlyData   bool   // the ClientHello carries the early_data (42) extension
}

const (
	// maxInput is how many bytes the parsers accept before giving up on
	// finding a complete ClientHello or HTTP header block.
	maxInput = 16 << 10

	recordHeaderLen    = 5
	handshakeHeaderLen = 4
	maxRecordLen       = 1 << 14 // TLSPlaintext.length limit, RFC 8446 5.1

	recordTypeHandshake = 22
	typeClientHello     = 1

	extServerName = 0
	extEarlyData  = 42
	sniHostName   = 0

	// echPublicName is the outer SNI Cloudflare puts in ECH ClientHellos; it
	// says nothing about the real site.
	echPublicName = "cloudflare-ech.com"
)

var (
	errNotTLS        = errors.New("sniff: not a TLS handshake record")
	errRecordVersion = errors.New("sniff: unsupported TLS record version")
	errRecordLength  = errors.New("sniff: bad TLS record length")
	errNotHello      = errors.New("sniff: handshake message is not a ClientHello")
	errTooLarge      = errors.New("sniff: no complete message within 16 KiB")
	errMalformed     = errors.New("sniff: malformed ClientHello")
)

// ParseTLS parses buf as the start of a TLS stream. It reassembles the Handshake message across
// several TLS records (5-byte record headers, content type 22) using the 4-byte handshake header
// length, so a ClientHello split over 2 records or 2 TCP segments works. need=true when more
// bytes are required. Inputs over 16 KiB without a complete ClientHello -> error.
//
// With need=true the result only carries Kind (KindTLS once at least one byte
// is seen). On error the result is zero. Bytes after the ClientHello are
// ignored and buf is never modified.
func ParseTLS(buf []byte) (res Result, need bool, err error) {
	var msg []byte // handshake bytes collected from the record fragments so far
	rest := buf
	for len(rest) > 0 {
		if err := checkRecordHeader(rest); err != nil {
			return Result{}, false, err
		}
		if len(rest) < recordHeaderLen {
			break
		}
		n := int(binary.BigEndian.Uint16(rest[3:5]))
		frag := rest[recordHeaderLen:]
		if len(frag) > n {
			frag = frag[:n]
		}
		msg = append(msg, frag...)
		rest = rest[recordHeaderLen+len(frag):]

		total, err := clientHelloLen(msg)
		if err != nil {
			return Result{}, false, err
		}
		if total > 0 && len(msg) >= total {
			res, err := parseClientHello(msg[handshakeHeaderLen:total])
			if err != nil {
				return Result{}, false, err
			}
			return res, false, nil
		}
		if len(frag) < n {
			break // the record itself is incomplete
		}
	}
	if len(buf) > maxInput {
		return Result{}, false, errTooLarge
	}
	if len(buf) == 0 {
		return Result{}, true, nil
	}
	return Result{Kind: KindTLS}, true, nil
}

// checkRecordHeader validates as much of a TLS record header as b holds.
func checkRecordHeader(b []byte) error {
	if b[0] != recordTypeHandshake {
		return errNotTLS
	}
	if len(b) >= 2 && b[1] != 3 {
		return errRecordVersion
	}
	if len(b) >= recordHeaderLen {
		if n := int(binary.BigEndian.Uint16(b[3:5])); n == 0 || n > maxRecordLen {
			return errRecordLength
		}
	}
	return nil
}

// clientHelloLen validates the start of a handshake message and returns its
// total length including the 4-byte header, or 0 while the header is
// incomplete.
func clientHelloLen(msg []byte) (int, error) {
	if len(msg) == 0 {
		return 0, nil
	}
	if msg[0] != typeClientHello {
		return 0, errNotHello
	}
	if len(msg) < handshakeHeaderLen {
		return 0, nil
	}
	total := handshakeHeaderLen + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]))
	if total+recordHeaderLen > maxInput {
		return 0, errTooLarge
	}
	return total, nil
}

// parseClientHello parses a ClientHello body (the handshake message without
// its 4-byte header). QUIC uses it too: CRYPTO frames carry bare handshake
// messages.
func parseClientHello(body []byte) (Result, error) {
	r := cursor(body)
	if !r.skip(2+32) || // legacy_version, random
		!r.skipVec8() || // legacy_session_id
		!r.skipVec16() || // cipher_suites
		!r.skipVec8() { // legacy_compression_methods
		return Result{}, errMalformed
	}
	res := Result{Kind: KindTLS, ClientHello: true}
	if len(r) == 0 {
		return res, nil // pre-TLS 1.3 hello without extensions
	}
	exts, ok := r.vec16()
	if !ok {
		return Result{}, errMalformed
	}
	sniSeen := false
	for len(exts) > 0 {
		typ, ok1 := exts.u16()
		data, ok2 := exts.vec16()
		if !ok1 || !ok2 {
			return Result{}, errMalformed
		}
		switch typ {
		case extServerName:
			if sniSeen {
				continue
			}
			sniSeen = true
			host, err := parseServerName(data)
			if err != nil {
				return Result{}, err
			}
			res.Host = host
		case extEarlyData:
			res.EarlyData = true
		}
	}
	if res.Host == echPublicName {
		res.Host = ""
	}
	return res, nil
}

// parseServerName returns the first host_name entry of a server_name
// extension, normalised.
func parseServerName(data cursor) (string, error) {
	list, ok := data.vec16()
	if !ok {
		return "", errMalformed
	}
	for len(list) > 0 {
		typ, ok1 := list.u8()
		name, ok2 := list.vec16()
		if !ok1 || !ok2 {
			return "", errMalformed
		}
		if typ == sniHostName {
			return normalizeHost(string(name)), nil
		}
	}
	return "", nil
}

// normalizeHost lower-cases a host name and drops a trailing dot. It returns
// "" for IP literals and for anything that is not a plausible DNS name.
func normalizeHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" || len(h) > 253 {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_') {
			return ""
		}
	}
	return h
}

// cursor is a bounds-checked reader over TLS wire data. Every method returns
// false and leaves the cursor unchanged when the data is too short.
type cursor []byte

func (c *cursor) skip(n int) bool {
	if n < 0 || len(*c) < n {
		return false
	}
	*c = (*c)[n:]
	return true
}

func (c *cursor) u8() (byte, bool) {
	if len(*c) < 1 {
		return 0, false
	}
	v := (*c)[0]
	*c = (*c)[1:]
	return v, true
}

func (c *cursor) u16() (uint16, bool) {
	if len(*c) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(*c)
	*c = (*c)[2:]
	return v, true
}

// vec8 reads a vector with a 1-byte length prefix.
func (c *cursor) vec8() (cursor, bool) {
	if len(*c) < 1 || len(*c) < 1+int((*c)[0]) {
		return nil, false
	}
	n := int((*c)[0])
	v := (*c)[1 : 1+n]
	*c = (*c)[1+n:]
	return v, true
}

// vec16 reads a vector with a 2-byte length prefix.
func (c *cursor) vec16() (cursor, bool) {
	if len(*c) < 2 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(*c))
	if len(*c) < 2+n {
		return nil, false
	}
	v := (*c)[2 : 2+n]
	*c = (*c)[2+n:]
	return v, true
}

func (c *cursor) skipVec8() bool  { _, ok := c.vec8(); return ok }
func (c *cursor) skipVec16() bool { _, ok := c.vec16(); return ok }
