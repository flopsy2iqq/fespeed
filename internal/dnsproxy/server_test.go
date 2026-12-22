package dnsproxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

func TestWatchdogNameAnsweredLocally(t *testing.T) {
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 300), doh: answerA("203.0.113.2", 300)})
	m := e.ask("Watchdog.Fespeed.Invalid.", dns.TypeA)
	wantA(t, m, "192.0.2.1")
	if ttl := m.Answer[0].Header().Ttl; ttl != 0 {
		t.Errorf("TTL = %d, want 0", ttl)
	}
	if n := e.best.total() + e.primary.total(); n != 0 {
		t.Errorf("dials = %d, want 0", n)
	}
	if len(e.onAnswers()) != 0 {
		t.Errorf("OnAnswer called for the watchdog name: %v", e.onAnswers())
	}
	// The name must equal model.WatchdogDNSName.
	if !strings.EqualFold(strings.TrimSuffix(m.Question[0].Name, "."), model.WatchdogDNSName) {
		t.Fatalf("test name drifted from model.WatchdogDNSName")
	}
}

func TestWatchdogOtherTypesNoData(t *testing.T) {
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 300)})
	m := e.ask(model.WatchdogDNSName+".", dns.TypeTXT)
	wantRcode(t, m, dns.RcodeSuccess)
	if len(m.Answer) != 0 {
		t.Errorf("answers = %v, want none", m.Answer)
	}
	if e.best.total() != 0 {
		t.Errorf("watchdog name went upstream")
	}
}

func TestAAAAEmptyNoError(t *testing.T) {
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 300), primary: answerA("192.168.3.10", 60)})
	for _, name := range []string{"Example.COM.", "nas.lan."} {
		m := e.ask(name, dns.TypeAAAA)
		wantRcode(t, m, dns.RcodeSuccess)
		if len(m.Answer)+len(m.Ns) != 0 {
			t.Errorf("%s: answers = %v %v, want none", name, m.Answer, m.Ns)
		}
	}
	if n := e.best.total() + e.primary.total(); n != 0 {
		t.Errorf("dials = %d, want 0", n)
	}
}

func TestOnAnswerCalled(t *testing.T) {
	cnameChain := func(q *dns.Msg) *dns.Msg {
		name := q.Question[0].Name
		return reply(q, dns.RcodeSuccess,
			&dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 600}, Target: "edge.cdn.example."},
			rrA("edge.cdn.example.", "203.0.113.7", 120),
			rrA("edge.cdn.example.", "203.0.113.8", 60),
		)
	}
	e := newEnv(t, envConfig{udp: cnameChain})
	m := e.ask("WWW.Example.COM.", dns.TypeA)
	wantA(t, m, "203.0.113.7", "203.0.113.8")

	got := e.onAnswers()
	want := answerRec{
		name: "www.example.com",
		ips:  []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.8")},
		ttl:  60 * time.Second,
	}
	if len(got) != 1 || got[0].name != want.name || !slices.Equal(got[0].ips, want.ips) || got[0].ttl != want.ttl {
		t.Fatalf("OnAnswer = %+v, want [%+v]", got, want)
	}

	// A cache hit feeds OnAnswer again with the remaining TTL.
	e.clock.Advance(10 * time.Second)
	e.ask("www.example.com.", dns.TypeA)
	got = e.onAnswers()
	if len(got) != 2 || got[1].ttl != 50*time.Second {
		t.Fatalf("OnAnswer after cache hit = %+v, want ttl 50s", got)
	}

	// Non-A answers do not feed OnAnswer.
	e2 := newEnv(t, envConfig{udp: answerRcode(dns.RcodeNameError)})
	e2.ask("missing.example.", dns.TypeA)
	if len(e2.onAnswers()) != 0 {
		t.Fatalf("OnAnswer called for NXDOMAIN: %+v", e2.onAnswers())
	}
}

func httpsAnswer(q *dns.Msg) *dns.Msg {
	name := q.Question[0].Name
	rr := &dns.HTTPS{SVCB: dns.SVCB{
		Hdr:      dns.RR_Header{Name: name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
		Priority: 1,
		Target:   ".",
		Value: []dns.SVCBKeyValue{
			&dns.SVCBAlpn{Alpn: []string{"h3", "h2"}},
			&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("203.0.113.9").To4()}},
			&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::9")}},
		},
	}}
	svcb := &dns.SVCB{
		Hdr:      dns.RR_Header{Name: "_dns." + name, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 300},
		Priority: 1,
		Target:   "dns.example.",
		Value: []dns.SVCBKeyValue{
			&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::53")}},
			&dns.SVCBPort{Port: 853},
		},
	}
	return reply(q, dns.RcodeSuccess, rr, svcb)
}

func TestIPv6HintStripped(t *testing.T) {
	e := newEnv(t, envConfig{udp: httpsAnswer})
	for i := range 2 { // upstream, then cache
		m := e.ask("example.com.", dns.TypeHTTPS)
		wantRcode(t, m, dns.RcodeSuccess)
		if len(m.Answer) != 2 {
			t.Fatalf("pass %d: answers = %v", i, m.Answer)
		}
		var keys []string
		for _, rr := range m.Answer {
			var v []dns.SVCBKeyValue
			switch rr := rr.(type) {
			case *dns.HTTPS:
				v = rr.Value
			case *dns.SVCB:
				v = rr.Value
			}
			for _, kv := range v {
				keys = append(keys, kv.Key().String())
			}
		}
		if want := []string{"alpn", "ipv4hint", "port"}; !slices.Equal(keys, want) {
			t.Fatalf("pass %d: SVCB keys = %v, want %v", i, keys, want)
		}
	}
	if n := e.udp.queries.Load(); n != 1 {
		t.Errorf("upstream queries = %d, want 1", n)
	}
}

func TestIPv6HintMandatoryKey(t *testing.T) {
	// A "mandatory" key that names ipv6hint must not outlive the key itself,
	// or clients drop the whole record as malformed.
	mandatory := func(q *dns.Msg) *dns.Msg {
		name := q.Question[0].Name
		rr := func(keys []dns.SVCBKey) *dns.HTTPS {
			return &dns.HTTPS{SVCB: dns.SVCB{
				Hdr:      dns.RR_Header{Name: name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
				Priority: 1,
				Target:   ".",
				Value: []dns.SVCBKeyValue{
					&dns.SVCBMandatory{Code: keys},
					&dns.SVCBAlpn{Alpn: []string{"h2"}},
					&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::9")}},
				},
			}}
		}
		return reply(q, dns.RcodeSuccess,
			rr([]dns.SVCBKey{dns.SVCB_ALPN, dns.SVCB_IPV6HINT}),
			rr([]dns.SVCBKey{dns.SVCB_IPV6HINT}))
	}
	e := newEnv(t, envConfig{udp: mandatory})
	for i := range 2 { // upstream, then cache
		m := e.ask("example.com.", dns.TypeHTTPS)
		if len(m.Answer) != 2 {
			t.Fatalf("pass %d: answers = %v", i, m.Answer)
		}
		var got []string
		for _, rr := range m.Answer {
			var s []string
			for _, kv := range rr.(*dns.HTTPS).Value {
				s = append(s, kv.Key().String()+"="+kv.String())
			}
			got = append(got, strings.Join(s, " "))
		}
		want := []string{"mandatory=alpn alpn=h2", "alpn=h2"}
		if !slices.Equal(got, want) {
			t.Fatalf("pass %d: SVCB params = %q, want %q", i, got, want)
		}
	}
}

func TestOnAnswerManyNamesOneIP(t *testing.T) {
	// Several names on one CDN address each reach OnAnswer, so the name table
	// can keep a set of names per IP (spec 13).
	e := newEnv(t, envConfig{udp: answerA("203.0.113.5", 300)})
	names := []string{"a.example.", "b.example.org.", "c.example.net."}
	for _, n := range names {
		wantA(t, e.ask(n, dns.TypeA), "203.0.113.5")
	}
	got := e.onAnswers()
	if len(got) != len(names) {
		t.Fatalf("OnAnswer calls = %+v, want %d", got, len(names))
	}
	ip := netip.MustParseAddr("203.0.113.5")
	for i, n := range names {
		if got[i].name != strings.TrimSuffix(n, ".") || !slices.Equal(got[i].ips, []netip.Addr{ip}) {
			t.Errorf("OnAnswer[%d] = %+v, want %s -> %s", i, got[i], n, ip)
		}
	}
}

func TestDefaultTuning(t *testing.T) {
	// The numbers of plan Task 9 and spec 6.9.
	tu := defaultTuning()
	if tu.raceTimeout != 3*time.Second || tu.localTimeout != 2*time.Second || tu.idleTimeout != 30*time.Second {
		t.Errorf("race %v, local %v, idle %v; want 3s, 2s, 30s", tu.raceTimeout, tu.localTimeout, tu.idleTimeout)
	}
	if tu.rootCAs != nil {
		t.Error("DoH must trust the system roots by default")
	}
	if minCacheTTL != 30*time.Second || maxCacheTTL != time.Hour || negativeTTL != 30*time.Second {
		t.Errorf("cache TTLs %v..%v, negative %v; want 30s..1h, 30s", minCacheTTL, maxCacheTTL, negativeTTL)
	}
	if yandexDNS.String() != "77.88.8.8:53" || cloudflareIP.String() != "1.1.1.1:443" ||
		dohURL != "https://cloudflare-dns.com/dns-query" || dohHost != "cloudflare-dns.com" {
		t.Errorf("upstreams %v %v %s %s", yandexDNS, cloudflareIP, dohURL, dohHost)
	}
}

func TestMalformedQueries(t *testing.T) {
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 300)})
	ctx := context.Background()

	if _, err := e.s.Handle(ctx, []byte{1, 2, 3}); err == nil {
		t.Error("short garbage: want error")
	}

	// A header that promises a question that is not there: FORMERR.
	bad := make([]byte, 12)
	binary.BigEndian.PutUint16(bad[0:], 0xbeef)
	binary.BigEndian.PutUint16(bad[4:], 1)
	out, err := e.s.Handle(ctx, bad)
	if err != nil {
		t.Fatalf("truncated question: %v", err)
	}
	var m dns.Msg
	if err := m.Unpack(out); err != nil {
		t.Fatal(err)
	}
	if m.Id != 0xbeef || !m.Response || m.Rcode != dns.RcodeFormatError {
		t.Errorf("truncated question reply = id %#x qr %v rcode %d, want FORMERR", m.Id, m.Response, m.Rcode)
	}

	// A response is never answered.
	q, _ := query(t, "example.com.", dns.TypeA)
	q.Response = true
	wire, _ := q.Pack()
	if _, err := e.s.Handle(ctx, wire); err == nil {
		t.Error("response as query: want error")
	}

	// Two questions: FORMERR.
	q, _ = query(t, "example.com.", dns.TypeA)
	q.Question = append(q.Question, dns.Question{Name: "example.org.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	wire, _ = q.Pack()
	out, err = e.s.Handle(ctx, wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Unpack(out); err != nil {
		t.Fatal(err)
	}
	if m.Rcode != dns.RcodeFormatError {
		t.Errorf("two questions rcode = %d, want FORMERR", m.Rcode)
	}

	// Other opcodes: NOTIMP.
	q, _ = query(t, "example.com.", dns.TypeA)
	q.Opcode = dns.OpcodeNotify
	wire, _ = q.Pack()
	out, err = e.s.Handle(ctx, wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Unpack(out); err != nil {
		t.Fatal(err)
	}
	if m.Rcode != dns.RcodeNotImplemented {
		t.Errorf("NOTIFY rcode = %d, want NOTIMP", m.Rcode)
	}
	if e.best.total() != 0 {
		t.Errorf("malformed queries went upstream")
	}
}

func TestEDNSMirrorsQuery(t *testing.T) {
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 300)})
	q, wire := query(t, "example.com.", dns.TypeA)
	m := e.exchange(q, wire)
	if m.IsEdns0() != nil {
		t.Error("reply has OPT although the query had none")
	}
	q, _ = query(t, "example.com.", dns.TypeA)
	q.SetEdns0(4096, false)
	wire, _ = q.Pack()
	m = e.exchange(q, wire)
	if m.IsEdns0() == nil {
		t.Error("reply lacks OPT although the query had one")
	}
	wantA(t, m, "203.0.113.1")
}

// manyA answers with n A records, too many for 512 bytes.
func manyA(n int) handler {
	return func(q *dns.Msg) *dns.Msg {
		m := reply(q, dns.RcodeSuccess)
		for i := range n {
			m.Answer = append(m.Answer, rrA(q.Question[0].Name, fmt.Sprintf("203.0.113.%d", i+1), 300))
		}
		return m
	}
}

// udpPair returns a server-side connected UDP conn and the client socket.
func udpPair(t *testing.T) (server net.Conn, client *net.UDPConn) {
	t.Helper()
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	server, err = net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, client.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server, client
}

func readMsg(t *testing.T, c *net.UDPConn) *dns.Msg {
	t.Helper()
	m, _ := readMsgSize(t, c)
	return m
}

// readMsgSize reads one datagram and returns it decoded with its wire size.
func readMsgSize(t *testing.T, c *net.UDPConn) (*dns.Msg, int) {
	t.Helper()
	buf := make([]byte, 65535)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := c.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	m := new(dns.Msg)
	if err := m.Unpack(buf[:n]); err != nil {
		t.Fatalf("unpack reply: %v", err)
	}
	return m, n
}

func TestServeUDP(t *testing.T) {
	e := newEnv(t, envConfig{udp: delayed(100*time.Millisecond, answerA("203.0.113.1", 300))})
	server, client := udpPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.s.ServeUDP(ctx, server); close(done) }()

	// Two queries in flight at once are both answered.
	q1, w1 := query(t, "one.example.", dns.TypeA)
	q2, w2 := query(t, "two.example.", dns.TypeA)
	for _, w := range [][]byte{w1, w2} {
		if _, err := client.WriteTo(w, server.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	got := map[uint16]*dns.Msg{}
	for range 2 {
		m := readMsg(t, client)
		got[m.Id] = m
	}
	for _, q := range []*dns.Msg{q1, q2} {
		m, ok := got[q.Id]
		if !ok {
			t.Fatalf("no reply for %s", q.Question[0].Name)
		}
		checkReplyHeader(t, q, m)
		wantA(t, m, "203.0.113.1")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeUDP did not return after ctx was cancelled")
	}
}

func TestServeUDPTruncatesLargeAnswers(t *testing.T) {
	e := newEnv(t, envConfig{udp: manyA(100)})
	server, client := udpPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.s.ServeUDP(ctx, server)

	// Without EDNS the reply must fit 512 bytes and carry TC.
	q, w := query(t, "big.example.", dns.TypeA)
	if _, err := client.WriteTo(w, server.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	m, size := readMsgSize(t, client)
	checkReplyHeader(t, q, m)
	if !m.Truncated {
		t.Error("TC bit not set on an oversized UDP reply")
	}
	if size > dns.MinMsgSize || len(m.Answer) == 0 {
		t.Errorf("UDP reply: %d bytes with %d answers, want <= 512 bytes and some answers", size, len(m.Answer))
	}

	// With EDNS the client's buffer size is honoured.
	q, _ = query(t, "big.example.", dns.TypeA)
	q.SetEdns0(1000, false)
	w, _ = q.Pack()
	if _, err := client.WriteTo(w, server.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	m, size = readMsgSize(t, client)
	checkReplyHeader(t, q, m)
	if !m.Truncated || size > 1000 || size <= dns.MinMsgSize {
		t.Errorf("EDNS 1000 reply: TC=%v %d bytes, want TC and 512 < size <= 1000", m.Truncated, size)
	}

	// Handle (the TCP path) returns everything.
	full := e.ask("big.example.", dns.TypeA)
	if full.Truncated || len(full.Answer) != 100 {
		t.Errorf("Handle: TC=%v answers=%d, want all 100", full.Truncated, len(full.Answer))
	}
}

func TestServeUDPIdleTimeout(t *testing.T) {
	e := newEnv(t, envConfig{tune: func(tu *tuning) { tu.idleTimeout = 200 * time.Millisecond }})
	server, _ := udpPair(t)
	start := time.Now()
	done := make(chan struct{})
	go func() { e.s.ServeUDP(context.Background(), server); close(done) }()
	select {
	case <-done:
		if d := time.Since(start); d < 150*time.Millisecond {
			t.Errorf("ServeUDP returned after %v, before the idle timeout", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeUDP did not return after the idle timeout")
	}
}

func TestServeUDPPaddedQuery(t *testing.T) {
	// A query well above 512 bytes (EDNS padding) still fits the read buffer.
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 300)})
	server, client := udpPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.s.ServeUDP(ctx, server)

	q, _ := query(t, "padded.example.", dns.TypeA)
	q.SetEdns0(1232, false)
	opt := q.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, 2000)})
	w, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.WriteTo(w, server.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	m := readMsg(t, client)
	checkReplyHeader(t, q, m)
	wantA(t, m, "203.0.113.1")
}

func tcpPair(t *testing.T) (server, client net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return server, client
}

func writeFrame(t *testing.T, c net.Conn, wire []byte) {
	t.Helper()
	buf := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
	if _, err := c.Write(append(buf, wire...)); err != nil {
		t.Fatal(err)
	}
}

func readFrame(t *testing.T, c net.Conn) *dns.Msg {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatalf("read length: %v", err)
	}
	buf := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read message: %v", err)
	}
	m := new(dns.Msg)
	if err := m.Unpack(buf); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	return m
}

func TestServeTCP(t *testing.T) {
	e := newEnv(t, envConfig{udp: manyA(100)})
	server, client := tcpPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.s.ServeTCP(ctx, server); close(done) }()

	// Two pipelined queries; replies may come in any order.
	q1, w1 := query(t, "big.example.", dns.TypeA)
	q2, w2 := query(t, "Example.com.", dns.TypeAAAA)
	writeFrame(t, client, w1)
	writeFrame(t, client, w2)
	got := map[uint16]*dns.Msg{}
	for range 2 {
		m := readFrame(t, client)
		got[m.Id] = m
	}
	m1, m2 := got[q1.Id], got[q2.Id]
	if m1 == nil || m2 == nil {
		t.Fatalf("missing replies: %v", got)
	}
	checkReplyHeader(t, q1, m1)
	checkReplyHeader(t, q2, m2)
	if m1.Truncated || len(m1.Answer) != 100 {
		t.Errorf("TCP reply TC=%v answers=%d, want all 100", m1.Truncated, len(m1.Answer))
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeTCP did not return after ctx was cancelled")
	}
}

func TestServeTCPIdleTimeout(t *testing.T) {
	e := newEnv(t, envConfig{tune: func(tu *tuning) { tu.idleTimeout = 200 * time.Millisecond }})
	server, client := tcpPair(t)
	done := make(chan struct{})
	go func() { e.s.ServeTCP(context.Background(), server); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("ServeTCP did not return after the idle timeout")
	}
	// ServeTCP closes the connection, so the client sees EOF.
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Error("connection still open after ServeTCP returned")
	}
}

func TestConcurrentHandle(t *testing.T) {
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 300), primary: answerA("192.168.3.10", 60)})
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			names := []string{"a.example.", "b.example.", "nas.lan.", "c.example."}
			name := names[i%len(names)]
			q, wire := query(t, name, dns.TypeA)
			out, err := e.s.Handle(context.Background(), wire)
			if err != nil {
				t.Error(err)
				return
			}
			var m dns.Msg
			if err := m.Unpack(out); err != nil || m.Id != q.Id || m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
				t.Errorf("%s: bad reply %v (%v)", name, &m, err)
			}
			if i%7 == 0 {
				e.s.FlushCache()
			}
		})
	}
	wg.Wait()
}
