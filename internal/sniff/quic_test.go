package sniff

import (
	"bytes"
	"encoding/binary"
	"testing"
)

const (
	testQUICv1 = 0x00000001
	testQUICv2 = 0x6b3343cf
)

// RFC 9001 Appendix A: the client's Destination Connection ID.
var rfc9001DCID = unhex(`8394c8f03e515708`)

// RFC 9001 Appendix A.2: the CRYPTO frame of the client Initial (the packet
// payload is this frame followed by PADDING up to 1162 bytes).
var rfc9001CryptoFrame = unhex(`
	060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
	04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
	616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
	04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
	baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
	0d0010000e0403050306030203080408 050806002d00020101001c0002400100
	3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
	75300901100f088394c8f03e51570806 048000ffff
`)

// RFC 9001 Appendix A.2: the protected client Initial packet (packet number 2).
var rfc9001ClientInitial = unhex(`
	c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
	d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
	1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
	8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
	30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
	457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
	4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
	4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
	485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
	059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
	7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
	9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
	be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
	68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
	c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
	f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
	291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
	25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
	14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
	ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
	e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
	c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
	203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
	cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
	fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
	a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
	90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
	162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
	40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
	6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
	8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
	be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
	54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
	760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
	f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
	056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
	7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
	e221af44860018ab0856972e194cd934
`)

func pad(n int, b []byte) []byte {
	out := append([]byte{}, b...)
	for len(out) < n {
		out = append(out, 0)
	}
	return out
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, uint16(v)|0x4000)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(v)|0x80000000)
	}
	return binary.BigEndian.AppendUint64(b, v|0xc000000000000000)
}

func cryptoFrame(offset int, data []byte) []byte {
	b := appendVarint([]byte{0x06}, uint64(offset))
	b = appendVarint(b, uint64(len(data)))
	return append(b, data...)
}

// longHeaderTypeBits returns the two packet type bits for a packet type
// (0 Initial, 1 0-RTT, 2 Handshake, 3 Retry) in the given version.
func longHeaderTypeBits(version uint32, typ byte) byte {
	if version == testQUICv2 {
		return (typ + 1) & 3
	}
	return typ
}

// sealInitial builds a protected client Initial packet: header with the given
// packet number length, AEAD-sealed payload, header protection applied.
func sealInitial(t *testing.T, version uint32, dcid []byte, pn uint32, pnLen int, payload []byte) []byte {
	t.Helper()
	return sealInitialToken(t, version, dcid, nil, pn, pnLen, payload)
}

// sealInitialToken is sealInitial with a Token field (a client Initial sent
// after a Retry or with a NEW_TOKEN token).
func sealInitialToken(t *testing.T, version uint32, dcid, token []byte, pn uint32, pnLen int, payload []byte) []byte {
	t.Helper()
	k, err := newInitialKeys(version, dcid)
	if err != nil {
		t.Fatal(err)
	}
	hdr := []byte{0xc0 | longHeaderTypeBits(version, 0)<<4 | byte(pnLen-1)}
	hdr = binary.BigEndian.AppendUint32(hdr, version)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0) // SCID length
	hdr = appendVarint(hdr, uint64(len(token)))
	hdr = append(hdr, token...)
	length := pnLen + len(payload) + 16
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(length)|0x4000)
	pnOff := len(hdr)
	for i := pnLen - 1; i >= 0; i-- {
		hdr = append(hdr, byte(pn>>(8*i)))
	}
	nonce := append([]byte{}, k.iv...)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(uint64(pn) >> (8 * i))
	}
	aad := append([]byte{}, hdr...)
	pkt := k.aead.Seal(hdr, nonce, payload, aad)
	mask := make([]byte, 16)
	k.hp.Encrypt(mask, pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt
}

// plainLongHeader builds an unprotected long header packet of the given type
// with an opaque body; the parser must skip it by its Length field.
func plainLongHeader(version uint32, typ byte, dcid []byte, body []byte) []byte {
	b := []byte{0xc0 | longHeaderTypeBits(version, typ)<<4}
	b = binary.BigEndian.AppendUint32(b, version)
	b = append(b, byte(len(dcid)))
	b = append(b, dcid...)
	b = append(b, 0)
	b = appendVarint(b, uint64(len(body)))
	return append(b, body...)
}

func TestInitialSecretsRFC9001(t *testing.T) {
	key, iv, hp, err := initialSecrets(testQUICv1, rfc9001DCID)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, got, want []byte) {
		if !bytes.Equal(got, want) {
			t.Errorf("%s = %x, want %x", name, got, want)
		}
	}
	check("key", key, unhex("1f369613dd76d5467730efcbe3b1a22d"))
	check("iv", iv, unhex("fa044b2f42a3fd3b46fb255c"))
	check("hp", hp, unhex("9f50449e04a0e810283a1e9933adedd2"))
}

func TestInitialSecretsRFC9369(t *testing.T) {
	key, iv, hp, err := initialSecrets(testQUICv2, rfc9001DCID)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, got, want []byte) {
		if !bytes.Equal(got, want) {
			t.Errorf("%s = %x, want %x", name, got, want)
		}
	}
	check("key", key, unhex("8b1a0bc121284290a29e0971b5cd045d"))
	check("iv", iv, unhex("91f73e2351d8fa91660e909f"))
	check("hp", hp, unhex("45b95e15235d6f45a6b19cbcb0294ba9"))
}

// The test-side sealer must reproduce the RFC packet, which validates every
// packet the other tests build with it.
func TestSealInitialMatchesRFC9001(t *testing.T) {
	got := sealInitial(t, testQUICv1, rfc9001DCID, 2, 4, pad(1162, rfc9001CryptoFrame))
	if !bytes.Equal(got, rfc9001ClientInitial) {
		t.Fatalf("sealed packet differs from RFC 9001 A.2:\n got %x\nwant %x", got, rfc9001ClientInitial)
	}
}

func TestParseQUICInitialRFC9001(t *testing.T) {
	in := append([]byte{}, rfc9001ClientInitial...)
	host, need, err := ParseQUICInitial([][]byte{in})
	if err != nil || need || host != "example.com" {
		t.Fatalf("got host=%q need=%v err=%v", host, need, err)
	}
	if !bytes.Equal(in, rfc9001ClientInitial) {
		t.Fatal("input datagram modified")
	}
}

func TestParseQUICInitialVersion2(t *testing.T) {
	pkt := sealInitial(t, testQUICv2, rfc9001DCID, 0, 1, pad(1162, rfc9001CryptoFrame))
	host, need, err := ParseQUICInitial([][]byte{pkt})
	if err != nil || need || host != "example.com" {
		t.Fatalf("got host=%q need=%v err=%v", host, need, err)
	}
}

func TestParseQUICInitialCryptoSplitAcrossPacketsOutOfOrder(t *testing.T) {
	msg := clientHelloMessage(t, "Video.Example.COM") // a real crypto/tls ClientHello
	cut := len(msg) / 2
	first := cryptoFrame(0, msg[:cut])
	second := cryptoFrame(cut, msg[cut:])
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	// Packet 0 carries the tail of the ClientHello, packet 1 the head, the
	// way Chrome scatters CRYPTO frames among PING and PADDING.
	p0 := sealInitial(t, testQUICv1, dcid, 0, 2, pad(1150, append(append([]byte{0x01, 0x00, 0x00}, second...), 0x01)))
	p1 := sealInitial(t, testQUICv1, dcid, 1, 2, pad(1150, append([]byte{0x00, 0x01}, first...)))

	if host, need, err := ParseQUICInitial([][]byte{p0}); err != nil || !need || host != "" {
		t.Fatalf("tail only: host=%q need=%v err=%v", host, need, err)
	}
	if host, need, err := ParseQUICInitial([][]byte{p1}); err != nil || !need || host != "" {
		t.Fatalf("head only: host=%q need=%v err=%v", host, need, err)
	}
	host, need, err := ParseQUICInitial([][]byte{p0, p1})
	if err != nil || need || host != "video.example.com" {
		t.Fatalf("both: host=%q need=%v err=%v", host, need, err)
	}
}

// The RFC 9001 A.2 ClientHello split across 2 Initial packets in 2 datagrams:
// the datagram with the tail arrives first and the head is itself split into
// 2 CRYPTO frames in reverse order.
func TestParseQUICInitialRFCCryptoSplitAcrossDatagramsOutOfOrder(t *testing.T) {
	data := rfc9001CryptoFrame[4:] // the ClientHello inside the RFC CRYPTO frame
	const cut = 120
	tail := sealInitial(t, testQUICv1, rfc9001DCID, 1, 1, pad(1162, append(cryptoFrame(cut, data[cut:]), 0x01)))
	head := sealInitial(t, testQUICv1, rfc9001DCID, 0, 1, pad(1162, append(cryptoFrame(60, data[60:cut]), cryptoFrame(0, data[:60])...)))

	for _, in := range [][][]byte{{tail}, {head}} {
		if host, need, err := ParseQUICInitial(in); err != nil || !need || host != "" {
			t.Fatalf("one datagram: host=%q need=%v err=%v", host, need, err)
		}
	}
	host, need, err := ParseQUICInitial([][]byte{tail, head})
	if err != nil || need || host != "example.com" {
		t.Fatalf("both: host=%q need=%v err=%v", host, need, err)
	}
}

// After a Retry the client sends a new Initial with the token and a new DCID;
// both its first Initial and the new one must decrypt with their own keys.
func TestParseQUICInitialWithTokenAndNewDCID(t *testing.T) {
	token := bytes.Repeat([]byte{0x5a}, 100) // 2-byte Token Length varint
	newDCID := []byte{0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9}
	retried := sealInitialToken(t, testQUICv1, newDCID, token, 0, 2, pad(1162, rfc9001CryptoFrame))

	host, need, err := ParseQUICInitial([][]byte{retried})
	if err != nil || need || host != "example.com" {
		t.Fatalf("token only: host=%q need=%v err=%v", host, need, err)
	}
	host, need, err = ParseQUICInitial([][]byte{rfc9001ClientInitial, retried})
	if err != nil || need || host != "example.com" {
		t.Fatalf("original and retried: host=%q need=%v err=%v", host, need, err)
	}
}

func TestParseQUICInitialAckECNFrameAllowed(t *testing.T) {
	// ACK_ECN: largest 5, delay 0, no extra ranges, first range 1, then the
	// three ECN counts (the last one a 2-byte varint), then the CRYPTO frame.
	payload := append([]byte{0x03, 0x05, 0x00, 0x00, 0x01, 0x01, 0x00, 0x40, 0x10}, rfc9001CryptoFrame...)
	pkt := sealInitial(t, testQUICv1, rfc9001DCID, 1, 2, pad(1162, payload))
	host, need, err := ParseQUICInitial([][]byte{pkt})
	if err != nil || need || host != "example.com" {
		t.Fatalf("got host=%q need=%v err=%v", host, need, err)
	}
}

// RFC 9369 3.2: in QUIC v2 the long header type bits are Initial 0b01,
// 0-RTT 0b10, Handshake 0b11, Retry 0b00. The test-side helper must agree, so
// the v2 tests build real v2 packets.
func TestQUICv2LongHeaderTypeBits(t *testing.T) {
	for typ, want := range map[byte]byte{0: 0b01, 1: 0b10, 2: 0b11, 3: 0b00} {
		if got := longHeaderTypeBits(testQUICv2, typ); got != want {
			t.Errorf("v2 type %d: bits %02b, want %02b", typ, got, want)
		}
	}
	// A v2 packet whose type bits are 0b00 is a Retry, not an Initial.
	d := []byte{0xc0, 0x6b, 0x33, 0x43, 0xcf, 0, 0, 0xaa, 0xbb}
	p, err := parseLongHeader(d)
	if err != nil || p.typ != packetRetry {
		t.Fatalf("v2 0b00: typ=%d err=%v, want Retry", p.typ, err)
	}
}

func TestParseQUICInitialVersion2SkipsOtherLongHeaders(t *testing.T) {
	dcid := []byte{7, 7, 7, 7, 7, 7, 7, 7}
	initial := sealInitial(t, testQUICv2, dcid, 0, 1, pad(1000, rfc9001CryptoFrame))
	zeroRTT := plainLongHeader(testQUICv2, 1, dcid, bytes.Repeat([]byte{0xee}, 60))
	hs := plainLongHeader(testQUICv2, 2, dcid, bytes.Repeat([]byte{0xdd}, 40))
	datagram := append(append(append([]byte{}, initial...), zeroRTT...), hs...)
	host, need, err := ParseQUICInitial([][]byte{datagram})
	if err != nil || need || host != "example.com" {
		t.Fatalf("got host=%q need=%v err=%v", host, need, err)
	}
	if host, need, err := ParseQUICInitial([][]byte{zeroRTT}); err != nil || !need || host != "" {
		t.Fatalf("0-RTT only: host=%q need=%v err=%v", host, need, err)
	}
}

func TestParseQUICInitialFramesOutOfOrderInOnePacket(t *testing.T) {
	data := rfc9001CryptoFrame[4:] // the ClientHello inside the RFC CRYPTO frame
	var payload []byte
	payload = append(payload, cryptoFrame(200, data[200:])...)
	payload = append(payload, 0x01, 0x00) // PING, PADDING
	payload = append(payload, cryptoFrame(50, data[50:220])...)
	payload = append(payload, cryptoFrame(0, data[:60])...) // overlaps the previous frame
	pkt := sealInitial(t, testQUICv1, rfc9001DCID, 0, 4, pad(1162, payload))
	host, need, err := ParseQUICInitial([][]byte{pkt})
	if err != nil || need || host != "example.com" {
		t.Fatalf("got host=%q need=%v err=%v", host, need, err)
	}
}

func TestParseQUICInitialCoalescedPackets(t *testing.T) {
	data := rfc9001CryptoFrame[4:]
	dcid := []byte{9, 9, 9, 9}
	p0 := sealInitial(t, testQUICv1, dcid, 0, 1, cryptoFrame(0, data[:100]))
	p1 := sealInitial(t, testQUICv1, dcid, 1, 1, cryptoFrame(100, data[100:]))
	zeroRTT := plainLongHeader(testQUICv1, 1, dcid, bytes.Repeat([]byte{0xee}, 60))
	datagram := append(append(append(append([]byte{}, p0...), p1...), zeroRTT...), make([]byte, 40)...)
	host, need, err := ParseQUICInitial([][]byte{datagram})
	if err != nil || need || host != "example.com" {
		t.Fatalf("got host=%q need=%v err=%v", host, need, err)
	}
}

func TestParseQUICInitialAckFrameAllowed(t *testing.T) {
	// ACK (largest 0, delay 0, 1 extra range), then the CRYPTO frame.
	payload := append([]byte{0x02, 0x05, 0x00, 0x01, 0x00, 0x01, 0x01}, rfc9001CryptoFrame...)
	pkt := sealInitial(t, testQUICv1, rfc9001DCID, 3, 4, pad(1162, payload))
	host, need, err := ParseQUICInitial([][]byte{pkt})
	if err != nil || need || host != "example.com" {
		t.Fatalf("got host=%q need=%v err=%v", host, need, err)
	}
}

func TestParseQUICInitialHostRules(t *testing.T) {
	tests := []struct {
		name string
		msg  []byte
		want string
	}{
		{"ECH outer name", clientHelloMsg(sniExt("cloudflare-ech.com"), echOuterExt()), ""},
		{"IP literal", clientHelloMsg(sniExt("203.0.113.5")), ""},
		{"no SNI", clientHelloMsg(), ""},
		{"normal", clientHelloMsg(sniExt("Game.Example.NET.")), "game.example.net"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pkt := sealInitial(t, testQUICv1, rfc9001DCID, 0, 1, pad(1162, cryptoFrame(0, tc.msg)))
			host, need, err := ParseQUICInitial([][]byte{pkt})
			if err != nil || need || host != tc.want {
				t.Fatalf("got host=%q need=%v err=%v, want %q", host, need, err, tc.want)
			}
		})
	}
}

func TestParseQUICInitialNeedsMore(t *testing.T) {
	if host, need, err := ParseQUICInitial(nil); err != nil || !need || host != "" {
		t.Fatalf("no datagrams: host=%q need=%v err=%v", host, need, err)
	}
	// Only a Handshake packet (the Initial was reordered or lost): wait.
	hs := plainLongHeader(testQUICv1, 2, rfc9001DCID, bytes.Repeat([]byte{1}, 40))
	if host, need, err := ParseQUICInitial([][]byte{hs}); err != nil || !need || host != "" {
		t.Fatalf("handshake only: host=%q need=%v err=%v", host, need, err)
	}
	// Only the first 3 bytes of the ClientHello.
	pkt := sealInitial(t, testQUICv1, rfc9001DCID, 0, 1, pad(1162, cryptoFrame(0, rfc9001CryptoFrame[4:7])))
	if host, need, err := ParseQUICInitial([][]byte{pkt}); err != nil || !need || host != "" {
		t.Fatalf("3 bytes: host=%q need=%v err=%v", host, need, err)
	}
}

func TestParseQUICInitialErrors(t *testing.T) {
	withVersion := func(v uint32) []byte {
		b := append([]byte{}, rfc9001ClientInitial...)
		binary.BigEndian.PutUint32(b[1:5], v)
		return b
	}
	tampered := append([]byte{}, rfc9001ClientInitial...)
	tampered[100] ^= 0x01
	tooLong := append([]byte{}, rfc9001ClientInitial...)
	tooLong[16], tooLong[17] = 0x7f, 0xff // Length field: 16383 bytes, more than the datagram
	serverHello := sealInitial(t, testQUICv1, rfc9001DCID, 0, 1, pad(1162, cryptoFrame(0, handshake(2, clientHelloBody()))))
	badFrame := sealInitial(t, testQUICv1, rfc9001DCID, 0, 1, pad(1162, append([]byte{0x08, 0x00}, rfc9001CryptoFrame...)))
	hugeOffset := sealInitial(t, testQUICv1, rfc9001DCID, 0, 1, pad(1162, cryptoFrame(1<<20, []byte{1, 2, 3})))
	// CONNECTION_CLOSE (0x1c, error 0, frame type 0, empty reason) after a complete ClientHello.
	connClose := sealInitial(t, testQUICv1, rfc9001DCID, 0, 1, pad(1162, append(append([]byte{}, rfc9001CryptoFrame...), 0x1c, 0x00, 0x00, 0x00)))

	tests := []struct {
		name string
		in   [][]byte
	}{
		{"draft-29 version", [][]byte{withVersion(0xff00001d)}},
		{"version negotiation", [][]byte{withVersion(0)}},
		{"short header", [][]byte{append([]byte{0x40}, make([]byte, 1199)...)}},
		{"DNS query", [][]byte{unhex("abcd0100000100000000000007657861 6d706c6503636f6d0000010001")}},
		{"tampered payload", [][]byte{tampered}},
		{"truncated packet", [][]byte{rfc9001ClientInitial[:600]}},
		{"truncated header", [][]byte{rfc9001ClientInitial[:7]}},
		{"length overruns datagram", [][]byte{tooLong}},
		{"not a ClientHello", [][]byte{serverHello}},
		{"unexpected frame type", [][]byte{badFrame}},
		{"CRYPTO offset beyond 16 KiB", [][]byte{hugeOffset}},
		{"CONNECTION_CLOSE", [][]byte{connClose}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host, need, err := ParseQUICInitial(tc.in)
			if err == nil {
				t.Fatalf("no error: host=%q need=%v", host, need)
			}
			if need || host != "" {
				t.Fatalf("error %v came with host=%q need=%v", err, host, need)
			}
		})
	}
}
