package sniff

import (
	"bytes"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// pipe returns the server end of a net.Pipe whose client end runs write in a
// goroutine. Both ends are closed when the test ends.
func pipe(t *testing.T, write func(c net.Conn)) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		write(client)
	}()
	t.Cleanup(func() {
		client.Close()
		server.Close()
		<-done
	})
	return server
}

func writeChunks(chunks ...[]byte) func(c net.Conn) {
	return func(c net.Conn) {
		for i, ch := range chunks {
			if i > 0 {
				time.Sleep(20 * time.Millisecond)
			}
			if _, err := c.Write(ch); err != nil {
				return
			}
		}
	}
}

func TestPeekTLSClientHelloInTwoSegments(t *testing.T) {
	rec := captureClientHello(t, "Example.COM")
	s := pipe(t, writeChunks(rec[:100], rec[100:]))
	res, got := Peek(s, 2*time.Second, 16<<10)
	want := Result{Kind: KindTLS, Host: "example.com", ClientHello: true}
	if res != want {
		t.Fatalf("got %+v, want %+v", res, want)
	}
	if !bytes.Equal(got, rec) {
		t.Fatalf("returned %d bytes, want the %d bytes written", len(got), len(rec))
	}
}

func TestPeekTLSClientHelloInTwoRecords(t *testing.T) {
	stream := frameRecords(clientHelloMessage(t, "example.com"), 300)
	s := pipe(t, writeChunks(stream[:5+300], stream[5+300:]))
	res, got := Peek(s, 2*time.Second, 16<<10)
	if res.Host != "example.com" || !res.ClientHello {
		t.Fatalf("got %+v", res)
	}
	if !bytes.Equal(got, stream) {
		t.Fatal("bytes differ from what was written")
	}
}

func TestPeekHTTPRequestInTwoSegments(t *testing.T) {
	a := []byte("GET /index.html HTTP/1.1\r\nHo")
	b := []byte("st: www.example.com:8080\r\nAccept: */*\r\n\r\n")
	s := pipe(t, writeChunks(a, b))
	res, got := Peek(s, 2*time.Second, 16<<10)
	if want := (Result{Kind: KindHTTP, Host: "www.example.com"}); res != want {
		t.Fatalf("got %+v, want %+v", res, want)
	}
	if !bytes.Equal(got, append(a, b...)) {
		t.Fatalf("got bytes %q", got)
	}
}

func TestPeekReturnsAtOnceWhenFirstByteIsNotTLSOrHTTP(t *testing.T) {
	for _, first := range []string{"SSH-2.0-OpenSSH_9.6\r\n", "\x00\x01binary", "EHLO mail.example\r\n"} {
		s := pipe(t, writeChunks([]byte(first)))
		start := time.Now()
		res, got := Peek(s, 5*time.Second, 16<<10)
		if el := time.Since(start); el > time.Second {
			t.Fatalf("%q: Peek took %v", first, el)
		}
		if res != (Result{}) {
			t.Fatalf("%q: got %+v", first, res)
		}
		if string(got) != first {
			t.Fatalf("%q: returned %q", first, got)
		}
	}
}

func TestPeekStopsOnBrokenTLS(t *testing.T) {
	junk := []byte{0x16, 0x01, 0x02, 0x03}
	s := pipe(t, writeChunks(junk))
	start := time.Now()
	res, got := Peek(s, 5*time.Second, 16<<10)
	if el := time.Since(start); el > time.Second {
		t.Fatalf("Peek took %v", el)
	}
	if res != (Result{}) || !bytes.Equal(got, junk) {
		t.Fatalf("got %+v %x", res, got)
	}
}

// A server-first protocol (SMTP): the client waits for the greeting and sends
// nothing, so Peek must give up after the timeout and leave the connection
// usable without a deadline.
func TestPeekTimeoutOnServerFirstProtocol(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	start := time.Now()
	res, got := Peek(server, 150*time.Millisecond, 16<<10)
	el := time.Since(start)
	if el < 150*time.Millisecond || el > 2*time.Second {
		t.Fatalf("Peek returned after %v, want about 150ms", el)
	}
	if res != (Result{}) || len(got) != 0 {
		t.Fatalf("got %+v %q", res, got)
	}

	// The deadline must be cleared: a read now waits for data instead of
	// failing with a timeout.
	go func() {
		time.Sleep(50 * time.Millisecond)
		client.Write([]byte("QUIT\r\n"))
	}()
	buf := make([]byte, 16)
	n, err := server.Read(buf)
	if err != nil || string(buf[:n]) != "QUIT\r\n" {
		t.Fatalf("read after Peek: %q %v", buf[:n], err)
	}
}

func TestPeekTimeoutWithPartialClientHello(t *testing.T) {
	rec := captureClientHello(t, "example.com")
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go client.Write(rec[:50])

	res, got := Peek(server, 150*time.Millisecond, 16<<10)
	if res.Kind != KindTLS || res.ClientHello || res.Host != "" {
		t.Fatalf("got %+v", res)
	}
	if !bytes.Equal(got, rec[:50]) {
		t.Fatalf("returned %d bytes, want 50", len(got))
	}
}

func TestPeekClearsDeadlineAfterSuccess(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go client.Write(req)

	if res, _ := Peek(server, 50*time.Millisecond, 16<<10); res.Host != "example.com" {
		t.Fatalf("got %+v", res)
	}
	time.Sleep(100 * time.Millisecond) // past the Peek deadline
	go client.Write([]byte("more"))
	buf := make([]byte, 8)
	n, err := server.Read(buf)
	if err != nil || string(buf[:n]) != "more" {
		t.Fatalf("read after Peek: %q %v", buf[:n], err)
	}
}

func TestPeekLimit(t *testing.T) {
	data := []byte("GET /" + strings.Repeat("a", 100) + " HTTP/1.1\r\n\r\n")
	s := pipe(t, writeChunks(data))
	res, got := Peek(s, 2*time.Second, 10)
	if len(got) != 10 || !bytes.Equal(got, data[:10]) {
		t.Fatalf("returned %q, want the first 10 bytes", got)
	}
	if res.Kind != KindHTTP || res.Host != "" {
		t.Fatalf("got %+v", res)
	}
}

func TestPeekEOF(t *testing.T) {
	part := []byte("GET / HT")
	s := pipe(t, func(c net.Conn) {
		c.Write(part)
		c.Close()
	})
	start := time.Now()
	res, got := Peek(s, 5*time.Second, 16<<10)
	if el := time.Since(start); el > time.Second {
		t.Fatalf("Peek took %v", el)
	}
	if res.Kind != KindHTTP || !bytes.Equal(got, part) {
		t.Fatalf("got %+v %q", res, got)
	}
}

func TestPeekConcurrent(t *testing.T) {
	rec := captureClientHello(t, "example.com")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			go writeChunks(rec[:10], rec[10:])(client)
			if res, got := Peek(server, 2*time.Second, 16<<10); res.Host != "example.com" || !bytes.Equal(got, rec) {
				t.Errorf("got %+v, %d bytes", res, len(got))
			}
		}()
	}
	wg.Wait()
}

func TestPeekLargeClientHelloGrowsBuffer(t *testing.T) {
	// A ClientHello bigger than the first read buffer, written in one go.
	msg := clientHelloMsg(sniExt("big.example.com"), ext{typ: 21, data: make([]byte, 9000)})
	rec := frameRecords(msg)
	s := pipe(t, writeChunks(rec))
	res, got := Peek(s, 2*time.Second, 16<<10)
	if res.Host != "big.example.com" || !res.ClientHello {
		t.Fatalf("got %+v", res)
	}
	if !bytes.Equal(got, rec) {
		t.Fatalf("returned %d bytes, want %d", len(got), len(rec))
	}
}

func TestPeekDefaultLimit(t *testing.T) {
	// An endless request line: with limit <= 0 Peek stops after 16 KiB.
	data := []byte("GET /" + strings.Repeat("a", 20<<10))
	s := pipe(t, writeChunks(data))
	res, got := Peek(s, 2*time.Second, 0)
	if len(got) != 16<<10 || !bytes.Equal(got, data[:16<<10]) {
		t.Fatalf("limit 0 returned %d bytes, want the first 16 KiB", len(got))
	}
	if want := (Result{Kind: KindHTTP}); res != want {
		t.Fatalf("got %+v, want %+v", res, want)
	}
}
