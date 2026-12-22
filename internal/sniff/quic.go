package sniff

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

const (
	quicV1 = 0x00000001 // RFC 9000
	quicV2 = 0x6b3343cf // RFC 9369

	maxConnIDLen = 20
	hpSampleLen  = 16
	aeadTagLen   = 16

	// Long header packet types in QUIC v1 numbering (RFC 9000 17.2).
	packetInitial   = 0
	packetZeroRTT   = 1
	packetHandshake = 2
	packetRetry     = 3

	// Frames a client may put in an Initial packet (RFC 9000 12.4).
	framePadding      = 0x00
	framePing         = 0x01
	frameAck          = 0x02
	frameAckECN       = 0x03
	frameCrypto       = 0x06
	frameConnClose    = 0x1c
	frameConnCloseApp = 0x1d
)

var (
	// Initial salts: RFC 9001 5.2 and RFC 9369 3.3.1.
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}

	errQUICHeader  = errors.New("sniff: malformed QUIC long header")
	errQUICVersion = errors.New("sniff: unsupported QUIC version")
	errQUICFrame   = errors.New("sniff: malformed or unexpected frame in QUIC Initial")
	errNoInitial   = errors.New("sniff: no QUIC Initial packet")
)

// ParseQUICInitial extracts the SNI from client Initial packets (QUIC v1 0x00000001 and v2
// 0x6b3343cf, RFC 9001 / RFC 9369): derive client initial secret with the version salt (HKDF-SHA256,
// crypto/hkdf), remove header protection (AES-128-ECB sample), decrypt AES-128-GCM, collect CRYPTO
// frames by offset across all given datagrams (coalesced packets allowed), then parse the
// ClientHello with the TLS code. need=true when the CRYPTO stream is incomplete.
//
// The host follows the Result.Host rules of ParseTLS ("" for no SNI, IP
// literals and the ECH outer name). 0-RTT and Handshake packets are skipped; a
// short header packet ends its datagram. Datagrams that hold no Initial at
// all but a skipped long header packet give need=true; anything that is not
// QUIC v1/v2 gives an error. The datagrams are never modified.
func ParseQUICInitial(datagrams [][]byte) (host string, need bool, err error) {
	if len(datagrams) == 0 {
		return "", true, nil
	}
	var (
		stream     cryptoStream
		keys       = map[string]*initialKeys{} // by version and DCID
		sawInitial bool
		sawSkipped bool
	)
	for _, d := range datagrams {
		for len(d) > 0 && d[0]&0x80 != 0 { // long header; a short header or padding ends the datagram
			p, err := parseLongHeader(d)
			if err != nil {
				return "", false, err
			}
			if p.typ == packetRetry {
				break // no Length field, nothing after it
			}
			if p.typ == packetInitial {
				id := string(binary.BigEndian.AppendUint32(nil, p.version)) + string(p.dcid)
				k := keys[id]
				if k == nil {
					if k, err = newInitialKeys(p.version, p.dcid); err != nil {
						return "", false, err
					}
					keys[id] = k
				}
				payload, err := k.open(d[:p.end], p.pnOffset)
				if err != nil {
					return "", false, err
				}
				if err := stream.addFrames(payload); err != nil {
					return "", false, err
				}
				sawInitial = true
			} else {
				sawSkipped = true
			}
			d = d[p.end:]
		}
	}
	if !sawInitial {
		if sawSkipped {
			return "", true, nil
		}
		return "", false, errNoInitial
	}

	msg := stream.contiguous()
	total, err := clientHelloLen(msg)
	if err != nil {
		return "", false, err
	}
	if total == 0 || len(msg) < total {
		return "", true, nil
	}
	res, err := parseClientHello(msg[handshakeHeaderLen:total])
	if err != nil {
		return "", false, err
	}
	return res.Host, false, nil
}

// longHeader is the unprotected part of a long header packet.
type longHeader struct {
	version  uint32
	typ      int // packet type in v1 numbering
	dcid     []byte
	pnOffset int // offset of the protected packet number
	end      int // offset just past the packet
}

// parseLongHeader parses the long header packet at the start of d (RFC 9000
// 17.2, RFC 9369 3.2).
func parseLongHeader(d []byte) (longHeader, error) {
	var p longHeader
	if len(d) < 7 {
		return p, errQUICHeader
	}
	p.version = binary.BigEndian.Uint32(d[1:5])
	bits := int(d[0]>>4) & 3
	switch p.version {
	case quicV1:
		p.typ = bits
	case quicV2:
		p.typ = (bits + 3) & 3 // v2: Initial 1, 0-RTT 2, Handshake 3, Retry 0
	default:
		return p, errQUICVersion
	}
	pos := 5
	dcidLen := int(d[pos])
	pos++
	if dcidLen > maxConnIDLen || len(d) < pos+dcidLen+1 {
		return p, errQUICHeader
	}
	p.dcid = d[pos : pos+dcidLen]
	pos += dcidLen
	scidLen := int(d[pos])
	pos++
	if scidLen > maxConnIDLen || len(d) < pos+scidLen {
		return p, errQUICHeader
	}
	pos += scidLen
	if p.typ == packetRetry {
		p.end = len(d)
		return p, nil
	}
	if p.typ == packetInitial {
		tokenLen, n := readVarint(d[pos:])
		if n == 0 || uint64(len(d)-pos-n) < tokenLen {
			return p, errQUICHeader
		}
		pos += n + int(tokenLen)
	}
	length, n := readVarint(d[pos:])
	if n == 0 || uint64(len(d)-pos-n) < length {
		return p, errQUICHeader
	}
	p.pnOffset = pos + n
	p.end = p.pnOffset + int(length)
	return p, nil
}

// initialKeys protect the client's Initial packets.
type initialKeys struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

// initialSecrets derives the client Initial key, IV and header protection key
// for a version and the client's Destination Connection ID (RFC 9001 5.2,
// RFC 9369 3.3).
func initialSecrets(version uint32, dcid []byte) (key, iv, hp []byte, err error) {
	salt, prefix := saltV1, "quic "
	switch version {
	case quicV1:
	case quicV2:
		salt, prefix = saltV2, "quicv2 "
	default:
		return nil, nil, nil, errQUICVersion
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sniff: derive initial secret: %w", err)
	}
	client, err := expandLabel(initial, "client in", sha256.Size)
	if err == nil {
		key, err = expandLabel(client, prefix+"key", 16)
	}
	if err == nil {
		iv, err = expandLabel(client, prefix+"iv", 12)
	}
	if err == nil {
		hp, err = expandLabel(client, prefix+"hp", 16)
	}
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sniff: derive initial keys: %w", err)
	}
	return key, iv, hp, nil
}

// expandLabel is HKDF-Expand-Label from RFC 8446 7.1 with an empty context.
func expandLabel(secret []byte, label string, length int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0) // empty context
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

func newInitialKeys(version uint32, dcid []byte) (*initialKeys, error) {
	key, iv, hp, err := initialSecrets(version, dcid)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("sniff: initial packet cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("sniff: initial packet cipher: %w", err)
	}
	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil, fmt.Errorf("sniff: header protection cipher: %w", err)
	}
	return &initialKeys{aead: aead, iv: iv, hp: hpBlock}, nil
}

// open removes header protection from a copy of pkt (one whole Initial
// packet whose packet number starts at pnOffset) and decrypts its payload
// (RFC 9001 5.3, 5.4).
func (k *initialKeys) open(pkt []byte, pnOffset int) ([]byte, error) {
	if len(pkt) < pnOffset+4+hpSampleLen {
		return nil, errQUICHeader
	}
	pkt = slices.Clone(pkt)
	var mask [aes.BlockSize]byte
	k.hp.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+4+hpSampleLen])
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&0x03) + 1
	var pn uint64
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
		pn = pn<<8 | uint64(pkt[pnOffset+i])
	}
	// No packet has been received before, so the truncated packet number is
	// the full one (RFC 9000 A.3 with largest_pn unknown).
	nonce := slices.Clone(k.iv)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	hdrEnd := pnOffset + pnLen
	if len(pkt)-hdrEnd < aeadTagLen {
		return nil, errQUICHeader
	}
	payload, err := k.aead.Open(nil, nonce, pkt[hdrEnd:], pkt[:hdrEnd])
	if err != nil {
		return nil, fmt.Errorf("sniff: decrypt QUIC Initial: %w", err)
	}
	return payload, nil
}

// cryptoStream collects CRYPTO frame data by offset.
type cryptoStream struct {
	frags []cryptoFrag
}

type cryptoFrag struct {
	off  int
	data []byte
}

// addFrames walks the frames of a decrypted Initial payload and keeps the
// CRYPTO data.
func (s *cryptoStream) addFrames(b []byte) error {
	for len(b) > 0 {
		typ := b[0]
		b = b[1:]
		var ok bool
		switch typ {
		case framePadding, framePing:
			ok = true
		case frameAck, frameAckECN:
			b, ok = skipAck(b, typ == frameAckECN)
		case frameCrypto:
			b, ok = s.addCrypto(b)
		case frameConnClose, frameConnCloseApp:
			return errQUICFrame // the client gave up on this connection
		}
		if !ok {
			return errQUICFrame
		}
	}
	return nil
}

func (s *cryptoStream) addCrypto(b []byte) ([]byte, bool) {
	off, n1 := readVarint(b)
	if n1 == 0 {
		return nil, false
	}
	length, n2 := readVarint(b[n1:])
	if n2 == 0 {
		return nil, false
	}
	b = b[n1+n2:]
	if length > uint64(len(b)) || off+length > maxInput {
		return nil, false
	}
	s.frags = append(s.frags, cryptoFrag{off: int(off), data: b[:length]})
	return b[length:], true
}

// contiguous returns the CRYPTO stream from offset 0 up to the first gap.
func (s *cryptoStream) contiguous() []byte {
	slices.SortFunc(s.frags, func(a, b cryptoFrag) int { return a.off - b.off })
	var out []byte
	for _, f := range s.frags {
		if f.off > len(out) {
			break
		}
		if end := f.off + len(f.data); end > len(out) {
			out = append(out, f.data[len(out)-f.off:]...)
		}
	}
	return out
}

// skipAck skips the body of an ACK frame (RFC 9000 19.3).
func skipAck(b []byte, ecn bool) ([]byte, bool) {
	var fields [4]uint64 // largest acked, delay, range count, first range
	for i := range fields {
		v, n := readVarint(b)
		if n == 0 {
			return nil, false
		}
		fields[i], b = v, b[n:]
	}
	extra := 2 * fields[2] // gap and length per additional range
	if ecn {
		extra += 3
	}
	if extra > uint64(len(b)) {
		return nil, false
	}
	for ; extra > 0; extra-- {
		_, n := readVarint(b)
		if n == 0 {
			return nil, false
		}
		b = b[n:]
	}
	return b, true
}

// readVarint decodes a QUIC variable-length integer (RFC 9000 16); n=0 when b
// is too short.
func readVarint(b []byte) (v uint64, n int) {
	if len(b) == 0 {
		return 0, 0
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v = uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n
}
