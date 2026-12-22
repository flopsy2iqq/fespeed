package sniff

import (
	"strings"
	"testing"
)

func TestParseHTTPHost(t *testing.T) {
	tests := []struct {
		name string
		req  string
		want string
	}{
		{"host without port", "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", "example.com"},
		{"host with port", "GET /x?y=1 HTTP/1.1\r\nUser-Agent: t\r\nHost: Example.COM:8080\r\nAccept: */*\r\n\r\n", "example.com"},
		{"header name case", "POST /api HTTP/1.1\r\nhOsT:   api.example.net.  \r\nContent-Length: 0\r\n\r\n", "api.example.net"},
		{"tab around value", "HEAD / HTTP/1.0\r\nHost:\tcdn.example.org\t\r\n\r\n", "cdn.example.org"},
		{"first host header wins", "GET / HTTP/1.1\r\nHost: one.example\r\nHost: two.example\r\n\r\n", "one.example"},
		{"IPv4 literal", "GET / HTTP/1.1\r\nHost: 192.0.2.10:80\r\n\r\n", ""},
		{"IPv6 literal with port", "GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n", ""},
		{"IPv6 literal without port", "GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n", ""},
		{"no host header", "GET / HTTP/1.0\r\nAccept: */*\r\n\r\n", ""},
		{"empty host header", "GET / HTTP/1.1\r\nHost:\r\n\r\n", ""},
		{"absolute form without host header", "GET http://proxy.example/x HTTP/1.1\r\n\r\n", "proxy.example"},
		{"absolute form with port and userinfo", "GET http://u:p@Proxy.Example:3128/x HTTP/1.1\r\n\r\n", "proxy.example"},
		{"CONNECT authority", "CONNECT tunnel.example:443 HTTP/1.1\r\n\r\n", "tunnel.example"},
		{"host header beats target", "CONNECT tunnel.example:443 HTTP/1.1\r\nHost: header.example:443\r\n\r\n", "header.example"},
		{"bare LF line endings", "GET / HTTP/1.1\nHost: lf.example\n\n", "lf.example"},
		{"body after headers", "POST / HTTP/1.1\r\nHost: body.example\r\nContent-Length: 4\r\n\r\nabcd", "body.example"},
		{"folded line ignored", "GET / HTTP/1.1\r\nX-A: a\r\n b\r\nHost: fold.example\r\n\r\n", "fold.example"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, need, err := ParseHTTP([]byte(tc.req))
			if err != nil || need {
				t.Fatalf("need=%v err=%v", need, err)
			}
			want := Result{Kind: KindHTTP, Host: tc.want}
			if res != want {
				t.Fatalf("got %+v, want %+v", res, want)
			}
		})
	}
}

func TestParseHTTPAllMethods(t *testing.T) {
	for _, m := range []string{"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"} {
		res, need, err := ParseHTTP([]byte(m + " / HTTP/1.1\r\nHost: m.example\r\n\r\n"))
		if err != nil || need || res.Host != "m.example" || res.Kind != KindHTTP {
			t.Errorf("%s: got %+v need=%v err=%v", m, res, need, err)
		}
	}
}

func TestParseHTTPNeedsMore(t *testing.T) {
	full := "OPTIONS * HTTP/1.1\r\nHost: example.com:8080\r\n\r\n"
	for n := 0; n < len(full); n++ {
		res, need, err := ParseHTTP([]byte(full[:n]))
		if err != nil || !need || res.Host != "" {
			t.Fatalf("prefix %q: got %+v need=%v err=%v", full[:n], res, need, err)
		}
		wantKind := KindUnknown
		if n >= len("OPTIONS ") {
			wantKind = KindHTTP
		}
		if res.Kind != wantKind {
			t.Fatalf("prefix %q: kind %v, want %v", full[:n], res.Kind, wantKind)
		}
	}
}

func TestParseHTTPErrors(t *testing.T) {
	tests := []struct {
		name string
		buf  string
	}{
		{"unknown method", "BREW /pot HTTP/1.1\r\n\r\n"},
		{"lower case method", "get / HTTP/1.1\r\n\r\n"},
		{"method without space", "GETX / HTTP/1.1\r\n\r\n"},
		{"HTTP/2 preface", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"},
		{"TLS", "\x16\x03\x01\x00\x10"},
		{"SMTP command", "EHLO mail.example\r\n"},
		{"request line without version", "GET /\r\n\r\n"},
		{"over 16 KiB without end of headers", "GET /" + strings.Repeat("a", 16<<10) + " HTTP/1.1\r\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, need, err := ParseHTTP([]byte(tc.buf))
			if err == nil {
				t.Fatalf("no error: got %+v need=%v", res, need)
			}
			if need || res != (Result{}) {
				t.Fatalf("error %v came with need=%v res=%+v", err, need, res)
			}
		})
	}
}
