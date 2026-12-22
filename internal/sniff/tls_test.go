package sniff

import (
	"bytes"
	"crypto/tls"
	"testing"
)

func TestParseTLSRealClientHello(t *testing.T) {
	rec := captureClientHello(t, "Example.COM")
	res, need, err := ParseTLS(rec)
	if err != nil || need {
		t.Fatalf("ParseTLS: need=%v err=%v", need, err)
	}
	want := Result{Kind: KindTLS, Host: "example.com", ClientHello: true}
	if res != want {
		t.Fatalf("got %+v, want %+v", res, want)
	}
}

// capturedClientHello is one TLS record written by a Go 1.26 crypto/tls client
// (ServerName "www.Example.org", ALPN h2 and http/1.1, X25519 only), captured
// through a net.Pipe and stored as hex so the test does not depend on what the
// current crypto/tls happens to send.
var capturedClientHello = unhex(`
	16030101200100011c03031ce0a3cafe 6525a37caa43a52e381bee2908b618c5
	c0d132f1dccba40031a0cf209705301f 862226e79e7802e79d52573fee90a3aa
	f4608b2bb4735d6b81d2a718001ac02b c02fc02cc030cca9cca8c009c013c00a
	c014130113021303010000b900000014 001200000f7777772e4578616d706c65
	2e6f7267000b00020100ff0100010000 17000000120000000500050100000000
	000a00040002001d000d001600140804 04030807080508060401050106010503
	06030032001a00180804040308070805 08060401050106010503060302010203
	0010000e000c02683208687474702f31 2e31002b000504030403030033002600
	24001d0020a53c5f17129ed754b1b9f8 45f09ed2805b3a8b3035ccf4050bd0fb
	452c42f502
`)

func TestParseTLSCapturedHexClientHello(t *testing.T) {
	want := Result{Kind: KindTLS, Host: "www.example.org", ClientHello: true}
	res, need, err := ParseTLS(capturedClientHello)
	if err != nil || need || res != want {
		t.Fatalf("whole record: got %+v need=%v err=%v, want %+v", res, need, err, want)
	}

	// The same message split into 2 records and delivered in 2 TCP segments.
	msg := capturedClientHello[5:]
	for _, cut := range []int{2, 4, 50, len(msg) - 10} {
		stream := frameRecords(msg, cut)
		seg1 := stream[:5+cut+3] // the first record plus part of the second header
		if res, need, err := ParseTLS(seg1); err != nil || !need || res.ClientHello || res.Host != "" {
			t.Fatalf("cut %d, first segment: got %+v need=%v err=%v", cut, res, need, err)
		}
		if res, need, err := ParseTLS(stream); err != nil || need || res != want {
			t.Fatalf("cut %d, both segments: got %+v need=%v err=%v", cut, res, need, err)
		}
	}
}

// A real ECH ClientHello: crypto/tls encrypts the inner hello (with the real
// name) and puts the config's public name in the outer SNI.
func TestParseTLSRealECHOuterClientHello(t *testing.T) {
	rec := captureClientHelloConfig(t, &tls.Config{
		ServerName:                     "secret.example.com",
		MinVersion:                     tls.VersionTLS13,
		EncryptedClientHelloConfigList: echConfigList(t, "cloudflare-ech.com"),
	})
	if !bytes.Contains(rec, []byte("cloudflare-ech.com")) || bytes.Contains(rec, []byte("secret.example.com")) {
		t.Fatal("captured record is not an ECH outer ClientHello")
	}
	res, need, err := ParseTLS(rec)
	if err != nil || need {
		t.Fatalf("need=%v err=%v", need, err)
	}
	if want := (Result{Kind: KindTLS, ClientHello: true}); res != want {
		t.Fatalf("got %+v, want %+v", res, want)
	}
}

func TestParseTLSTrailingBytesAfterClientHello(t *testing.T) {
	rec := captureClientHello(t, "example.com")
	stream := append(append([]byte{}, rec...), 0x17, 3, 3, 0, 4, 1, 2, 3, 4)
	res, need, err := ParseTLS(stream)
	if err != nil || need || res.Host != "example.com" || !res.ClientHello {
		t.Fatalf("got %+v need=%v err=%v", res, need, err)
	}
}

func TestParseTLSEveryPrefixNeedsMore(t *testing.T) {
	rec := captureClientHello(t, "example.com")
	for n := 0; n < len(rec); n++ {
		res, need, err := ParseTLS(rec[:n])
		if err != nil || !need || res.ClientHello || res.Host != "" {
			t.Fatalf("prefix %d of %d: got %+v need=%v err=%v", n, len(rec), res, need, err)
		}
		if n > 0 && res.Kind != KindTLS {
			t.Fatalf("prefix %d: kind %v, want TLS", n, res.Kind)
		}
	}
}

func TestParseTLSClientHelloSplitOverTwoRecords(t *testing.T) {
	msg := clientHelloMessage(t, "example.com")
	for _, cut := range []int{1, 3, 4, 40, len(msg) / 2, len(msg) - 1} {
		stream := frameRecords(msg, cut)
		first := 5 + cut
		// The first TCP segment ends inside or right after the first record.
		for _, seg := range []int{first - 1, first, first + 2, first + 5 + 1, len(stream) - 1} {
			if seg >= len(stream) {
				continue // the second record is too short for this segment point
			}
			_, need, err := ParseTLS(stream[:seg])
			if err != nil || !need {
				t.Fatalf("cut %d, segment %d: need=%v err=%v", cut, seg, need, err)
			}
		}
		res, need, err := ParseTLS(stream)
		if err != nil || need {
			t.Fatalf("cut %d: need=%v err=%v", cut, need, err)
		}
		if res.Host != "example.com" || !res.ClientHello || res.Kind != KindTLS {
			t.Fatalf("cut %d: got %+v", cut, res)
		}
	}
}

func TestParseTLSClientHelloInManyRecords(t *testing.T) {
	msg := clientHelloMsg(sniExt("many.example.net"))
	var cuts []int
	for i := 1; i < len(msg); i += 7 {
		cuts = append(cuts, i)
	}
	res, need, err := ParseTLS(frameRecords(msg, cuts...))
	if err != nil || need || res.Host != "many.example.net" {
		t.Fatalf("got %+v need=%v err=%v", res, need, err)
	}
}

func TestParseTLSEarlyData(t *testing.T) {
	res, need, err := ParseTLS(frameRecords(clientHelloMsg(sniExt("example.com"), earlyDataExt())))
	if err != nil || need {
		t.Fatalf("need=%v err=%v", need, err)
	}
	if !res.EarlyData || !res.ClientHello || res.Host != "example.com" {
		t.Fatalf("with early_data: got %+v", res)
	}
	res, _, err = ParseTLS(frameRecords(clientHelloMsg(earlyDataExt(), sniExt("example.com"))))
	if err != nil || !res.EarlyData || res.Host != "example.com" {
		t.Fatalf("early_data first: got %+v err=%v", res, err)
	}
	res, _, err = ParseTLS(frameRecords(clientHelloMsg(sniExt("example.com"))))
	if err != nil || res.EarlyData {
		t.Fatalf("without early_data: got %+v err=%v", res, err)
	}
}

func TestParseTLSHostRules(t *testing.T) {
	tests := []struct {
		name string
		exts []ext
		want string
	}{
		{"plain", []ext{sniExt("example.com")}, "example.com"},
		{"upper case and trailing dot", []ext{sniExt("WWW.Example.ORG.")}, "www.example.org"},
		{"after other extensions", []ext{{typ: 10, data: []byte{0, 2, 0, 29}}, earlyDataExt(), sniExt("late.example.com")}, "late.example.com"},
		{"ECH outer name", []ext{sniExt("cloudflare-ech.com"), echOuterExt()}, ""},
		{"ECH outer name upper case", []ext{sniExt("Cloudflare-ECH.com."), echOuterExt()}, ""},
		{"GREASE ECH keeps a real name", []ext{sniExt("example.com"), echOuterExt()}, "example.com"},
		{"IPv4 literal", []ext{sniExt("192.0.2.1")}, ""},
		{"IPv6 literal", []ext{sniExt("2001:db8::1")}, ""},
		{"no SNI", []ext{earlyDataExt()}, ""},
		{"no extensions at all", nil, ""},
		{"invalid characters", []ext{sniExt("exa mple.com")}, ""},
		{"empty name", []ext{sniExt("")}, ""},
		{"non host_name entry first", []ext{sniEntriesExt(sniEntry{7, "junk"}, sniEntry{0, "second.example"})}, "second.example"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, need, err := ParseTLS(frameRecords(clientHelloMsg(tc.exts...)))
			if err != nil || need {
				t.Fatalf("need=%v err=%v", need, err)
			}
			if !res.ClientHello || res.Kind != KindTLS || res.Host != tc.want {
				t.Fatalf("got %+v, want host %q", res, tc.want)
			}
		})
	}
}

func TestParseTLSWithoutExtensionsBlock(t *testing.T) {
	body := clientHelloBody()
	body = body[:len(body)-2] // TLS 1.0 style: no extensions length at all
	res, need, err := ParseTLS(frameRecords(handshake(1, body)))
	if err != nil || need || !res.ClientHello || res.Host != "" {
		t.Fatalf("got %+v need=%v err=%v", res, need, err)
	}
}

func TestParseTLSErrors(t *testing.T) {
	ch := clientHelloMsg(sniExt("example.com"))
	badExtLen := clientHelloBody(sniExt("example.com"))
	badExtLen[2+32+1+4+2] = 0xff // extensions length points past the body
	badSNI := clientHelloBody(ext{typ: 0, data: []byte{0, 9, 0, 0, 3, 'a'}})

	tests := []struct {
		name string
		buf  []byte
	}{
		{"application data record", []byte{0x17, 3, 3, 0, 4, 1, 2, 3, 4}},
		{"alert record", []byte{0x15, 3, 3, 0, 2, 2, 40}},
		{"SSLv2 style hello", []byte{0x80, 0x2e, 0x01, 0x03, 0x01}},
		{"HTTP", []byte("GET / HTTP/1.1\r\n\r\n")},
		{"bad record major version", []byte{0x16, 2, 0}},
		{"zero length record", []byte{0x16, 3, 1, 0, 0}},
		{"oversized record", []byte{0x16, 3, 1, 0x40, 0x01}},
		{"server hello", frameRecords(handshake(2, clientHelloBody()))},
		{"server hello header only", []byte{0x16, 3, 3, 0, 40, 2}},
		{"handshake longer than 16 KiB", []byte{0x16, 3, 1, 0x3f, 0xff, 1, 0, 0x40, 0x00}},
		{"body shorter than fixed fields", frameRecords(handshake(1, []byte{3, 3, 0, 0}))},
		{"extensions overrun", frameRecords(handshake(1, badExtLen))},
		{"malformed server_name", frameRecords(handshake(1, badSNI))},
		{"non-handshake record in the middle", append(frameRecords(ch[:10]), 0x17, 3, 3, 0, 1, 0)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, need, err := ParseTLS(tc.buf)
			if err == nil {
				t.Fatalf("no error: got %+v need=%v", res, need)
			}
			if need || res != (Result{}) {
				t.Fatalf("error %v came with need=%v res=%+v", err, need, res)
			}
		})
	}
}

func TestParseTLSInputOver16KiBWithoutClientHello(t *testing.T) {
	// A 4000-byte ClientHello sent one byte per record needs 24000 bytes of
	// input; the parser must give up once it has seen more than 16 KiB.
	body := clientHelloBody(sniExt("example.com"), ext{typ: 21, data: make([]byte, 3900)})
	msg := handshake(1, body)
	cuts := make([]int, 0, len(msg))
	for i := 1; i < len(msg); i++ {
		cuts = append(cuts, i)
	}
	stream := frameRecords(msg, cuts...)
	if _, need, err := ParseTLS(stream[:16<<10]); err != nil || !need {
		t.Fatalf("at 16 KiB: need=%v err=%v", need, err)
	}
	if _, _, err := ParseTLS(stream[:16<<10+1]); err == nil {
		t.Fatal("over 16 KiB: no error")
	}
	// The same message in one record is fine.
	res, need, err := ParseTLS(frameRecords(msg))
	if err != nil || need || res.Host != "example.com" {
		t.Fatalf("single record: got %+v need=%v err=%v", res, need, err)
	}
}

func TestParseTLSDoesNotModifyInput(t *testing.T) {
	stream := frameRecords(clientHelloMessage(t, "example.com"), 100)
	orig := append([]byte{}, stream...)
	if _, _, err := ParseTLS(stream); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stream, orig) {
		t.Fatal("input modified")
	}
}

func TestKindString(t *testing.T) {
	for k, want := range map[Kind]string{KindUnknown: "unknown", KindTLS: "tls", KindHTTP: "http", Kind(9): "unknown"} {
		if got := k.String(); got != want {
			t.Errorf("Kind(%d).String() = %q, want %q", int(k), got, want)
		}
	}
}
