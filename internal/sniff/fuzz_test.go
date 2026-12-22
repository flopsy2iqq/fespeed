package sniff

import (
	"testing"
)

// The fuzz targets check that no input makes the parsers panic and that the
// documented result shapes hold. `go test` runs them on the seeds only.

func FuzzParseTLS(f *testing.F) {
	f.Add(frameRecords(clientHelloMsg(sniExt("example.com"), earlyDataExt())))
	f.Add(frameRecords(clientHelloMsg(sniExt("example.com")), 7))
	f.Add([]byte{0x16, 3, 1, 0, 5, 1, 0, 0, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		res, need, err := ParseTLS(b)
		if err != nil && (need || res != (Result{})) {
			t.Fatalf("error with need=%v res=%+v", need, res)
		}
		if need && (res.ClientHello || res.Host != "") {
			t.Fatalf("need with %+v", res)
		}
		if res.ClientHello && res.Kind != KindTLS {
			t.Fatalf("ClientHello with kind %v", res.Kind)
		}
	})
}

func FuzzParseHTTP(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com:80\r\n\r\n"))
	f.Add([]byte("CONNECT a.example:443 HTTP/1.1\n\n"))
	f.Add([]byte("GET http://u@[::1]:8/ HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		res, need, err := ParseHTTP(b)
		if err != nil && (need || res != (Result{})) {
			t.Fatalf("error with need=%v res=%+v", need, res)
		}
		if need && res.Host != "" {
			t.Fatalf("need with %+v", res)
		}
	})
}

func FuzzParseQUICInitial(f *testing.F) {
	f.Add(rfc9001ClientInitial, []byte{})
	f.Add(rfc9001ClientInitial[:600], rfc9001ClientInitial[600:])
	f.Add([]byte{0xc0, 0, 0, 0, 1, 0, 0, 0, 0}, []byte{0x40})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		host, need, err := ParseQUICInitial([][]byte{a, b})
		if err != nil && (need || host != "") {
			t.Fatalf("error with need=%v host=%q", need, host)
		}
		if need && host != "" {
			t.Fatalf("need with host %q", host)
		}
	})
}
