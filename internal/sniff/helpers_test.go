package sniff

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// captureClientHello returns the first TLS record a crypto/tls client writes
// when it connects with the given server name.
func captureClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	return captureClientHelloConfig(t, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
}

// captureClientHelloConfig returns the first TLS record a crypto/tls client
// with cfg writes.
func captureClientHelloConfig(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		tc := tls.Client(client, cfg)
		_ = tc.Handshake() // fails once the server side closes
		client.Close()
	}()
	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(server, hdr); err != nil {
		t.Fatalf("read record header: %v", err)
	}
	if hdr[0] != 22 {
		t.Fatalf("first record type %d, want 22", hdr[0])
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[3:5]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatalf("read record body: %v", err)
	}
	if body[0] != 1 {
		t.Fatalf("handshake type %d, want ClientHello", body[0])
	}
	if n := int(body[1])<<16 | int(body[2])<<8 | int(body[3]); n+4 != len(body) {
		t.Fatalf("crypto/tls ClientHello spans several records (%d of %d bytes)", len(body), n+4)
	}
	return append(hdr, body...)
}

// clientHelloMessage returns the bare handshake message (no record header)
// that a crypto/tls client sends.
func clientHelloMessage(t *testing.T, serverName string) []byte {
	t.Helper()
	return captureClientHello(t, serverName)[5:]
}

// frameRecords wraps a handshake byte stream in TLS records, starting a new
// record at every cut offset.
func frameRecords(msg []byte, cuts ...int) []byte {
	var out []byte
	prev := 0
	for _, c := range append(cuts, len(msg)) {
		frag := msg[prev:c]
		out = append(out, 22, 3, 1, byte(len(frag)>>8), byte(len(frag)))
		out = append(out, frag...)
		prev = c
	}
	return out
}

type ext struct {
	typ  uint16
	data []byte
}

// handshake wraps a ClientHello body in a 4-byte handshake header.
func handshake(typ byte, body []byte) []byte {
	n := len(body)
	return append([]byte{typ, byte(n >> 16), byte(n >> 8), byte(n)}, body...)
}

// clientHelloBody builds a minimal TLS 1.3 style ClientHello body.
func clientHelloBody(exts ...ext) []byte {
	b := []byte{3, 3}
	b = append(b, make([]byte, 32)...) // random
	b = append(b, 0)                   // session id
	b = append(b, 0, 2, 0x13, 0x01)    // cipher suites
	b = append(b, 1, 0)                // compression methods
	var e []byte
	for _, x := range exts {
		e = binary.BigEndian.AppendUint16(e, x.typ)
		e = binary.BigEndian.AppendUint16(e, uint16(len(x.data)))
		e = append(e, x.data...)
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(e)))
	return append(b, e...)
}

// clientHelloMsg builds a ClientHello handshake message with the given extensions.
func clientHelloMsg(exts ...ext) []byte { return handshake(1, clientHelloBody(exts...)) }

// sniExt builds a server_name extension with one host_name entry.
func sniExt(name string) ext {
	return sniEntriesExt(sniEntry{0, name})
}

type sniEntry struct {
	typ  byte
	name string
}

func sniEntriesExt(entries ...sniEntry) ext {
	var list []byte
	for _, e := range entries {
		list = append(list, e.typ)
		list = binary.BigEndian.AppendUint16(list, uint16(len(e.name)))
		list = append(list, e.name...)
	}
	data := binary.BigEndian.AppendUint16(nil, uint16(len(list)))
	return ext{typ: 0, data: append(data, list...)}
}

func earlyDataExt() ext { return ext{typ: 42} }

// echOuterExt is an encrypted_client_hello extension of the outer type with a
// short fake payload.
func echOuterExt() ext {
	return ext{typ: 0xfe0d, data: []byte{0, 0, 1, 0, 1, 7, 0, 2, 0xaa, 0xbb, 0, 2, 0xcc, 0xdd}}
}

// echConfigList builds an ECHConfigList (version 0xfe0d) holding one
// DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM config with the given
// public name, so a crypto/tls client sends a genuine ECH outer ClientHello.
func echConfigList(t *testing.T, publicName string) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Bytes()
	c := []byte{1}                               // config_id
	c = binary.BigEndian.AppendUint16(c, 0x0020) // kem_id
	c = binary.BigEndian.AppendUint16(c, uint16(len(pub)))
	c = append(c, pub...)
	c = binary.BigEndian.AppendUint16(c, 4)      // cipher_suites length
	c = binary.BigEndian.AppendUint16(c, 0x0001) // kdf_id HKDF-SHA256
	c = binary.BigEndian.AppendUint16(c, 0x0001) // aead_id AES-128-GCM
	c = append(c, 0)                             // maximum_name_length
	c = append(c, byte(len(publicName)))
	c = append(c, publicName...)
	c = binary.BigEndian.AppendUint16(c, 0) // extensions
	cfg := binary.BigEndian.AppendUint16(nil, 0xfe0d)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(c)))
	cfg = append(cfg, c...)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(cfg))), cfg...)
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		panic(err)
	}
	return b
}
