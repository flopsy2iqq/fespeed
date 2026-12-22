package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/dialer"
)

// Speed measurement (spec 6.3, "Замер"): a short HTTPS download through one
// source seeds its receive capacity estimate, so a cold start does not leave
// every source at the same floor.
const (
	// minSpeedBody is the least body that gives a result: a shorter
	// download shows TCP slow start more than the link.
	minSpeedBody = 256 << 10
	// minSlowBody is enough for a result when maxTime ran out first: a very
	// slow source (well under 1 Mbit/s) must still get a measurement.
	minSlowBody = 64 << 10
	// speedSetupTime is the time allowed on top of maxTime for the name
	// lookup, the TCP and TLS handshakes and the response headers.
	speedSetupTime = 5 * time.Second
	speedReadSize  = 32 << 10
)

// SpeedURLs are the files MeasureDownload fetches, tried in order. They are
// large, served from Russia, and need no account. Tests replace them.
var SpeedURLs = []string{
	"https://mirror.truenetwork.ru/ubuntu/ls-lR.gz", // ~37 MB, Russia
	"https://mirror.truenetwork.ru/debian/ls-lR.gz", // ~15 MB, Russia
	"https://deb.debian.org/debian/ls-lR.gz",        // ~15 MB, Fastly CDN
}

// speedDNS is the resolver the speed host is looked up at: Yandex DNS, the
// public upstream of spec 6.9. Tests replace it.
var speedDNS = netip.MustParseAddrPort("77.88.8.8:53")

// dialUDP opens a UDP socket to dst through the link. Tests replace it.
var dialUDP = func(ctx context.Context, l dialer.Link, dst netip.AddrPort) (net.Conn, error) {
	c, err := dialer.DialUDP(ctx, l, dst)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// lookupNetIP resolves the host of a speed URL to its IPv4 addresses
// through l. Tests replace it.
var lookupNetIP = lookupThrough

// lookupThrough asks speedDNS through sockets bound to l, like every other
// probe socket. The system resolver is not used: its queries follow the
// default route, into fespeed's own TUN while interception runs (and that
// is just starting when the first source comes Up), or out through another
// source, so the measurement of a working source could fail for want of a
// name.
func lookupThrough(ctx context.Context, l dialer.Link, host string) ([]netip.Addr, error) {
	r := &net.Resolver{
		PreferGo: true,
		// The Go resolver asks each configured server in turn; every
		// attempt goes to speedDNS through l instead.
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network == "tcp" || network == "tcp4" || network == "tcp6" {
				return dialTCP(ctx, l, speedDNS)
			}
			return dialUDP(ctx, l, speedDNS)
		},
	}
	return r.LookupNetIP(ctx, "ip4", host)
}

// speedRootCAs verifies the speed servers; nil means the system roots.
// Tests replace it.
var speedRootCAs *x509.CertPool

// MeasureDownload downloads up to maxBytes over HTTPS through the link and returns the receive rate in bits/s measured from the first body byte (connection setup excluded). It stops at maxBytes or maxTime, whichever comes first, and needs at least 256 KiB of body for a result, or 64 KiB when maxTime ran out first (a very slow source).
//
// maxTime counts from the first body byte; the whole download of one URL is
// bounded by maxTime + 5 s. The URLs of SpeedURLs are tried in order until
// one gives a result. The certificate is fully verified, no proxy is used,
// and the body is not decompressed, so the bytes on the wire are counted.
// The bytes of the first read are not counted: they may have waited in the
// socket while the headers were parsed.
func MeasureDownload(ctx context.Context, l dialer.Link, maxBytes int64, maxTime time.Duration) (float64, error) {
	if maxBytes < minSpeedBody {
		return 0, fmt.Errorf("probe: speed measurement limit of %d bytes is below the %d bytes a result needs", maxBytes, minSpeedBody)
	}
	if maxTime <= 0 {
		return 0, fmt.Errorf("probe: speed measurement time limit %v", maxTime)
	}
	urls := slices.Clone(SpeedURLs)
	if len(urls) == 0 {
		return 0, errors.New("probe: no speed measurement URL")
	}
	var errs []error
	for _, u := range urls {
		bps, err := measureURL(ctx, l, u, maxBytes, maxTime)
		if err == nil {
			return bps, nil
		}
		if ctx.Err() != nil {
			return 0, fmt.Errorf("probe: speed measurement via %s: %w", l.ID, ctx.Err())
		}
		errs = append(errs, fmt.Errorf("%s: %w", u, err))
	}
	return 0, fmt.Errorf("probe: speed measurement via %s: %w", l.ID, errors.Join(errs...))
}

// measureURL downloads one URL and returns its rate.
func measureURL(ctx context.Context, l dialer.Link, url string, maxBytes int64, maxTime time.Duration) (float64, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	tr := &http.Transport{
		Proxy: nil, // the measurement is of the link itself
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialSpeed(ctx, l, addr)
		},
		TLSClientConfig:    &tls.Config{RootCAs: speedRootCAs},
		DisableKeepAlives:  true,
		DisableCompression: true, // count the bytes on the wire
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   maxTime + speedSetupTime,
		// A redirect could lead to plain HTTP or another host; the next URL is
		// a better use of the time.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	// Closing a body that is not read to its end closes the connection, so
	// the server stops sending.
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("status %s", resp.Status)
	}
	return readRate(resp.Body, maxBytes, maxTime, cancel)
}

// readRate reads body until maxBytes, maxTime after the first body byte, or
// its end, and returns the rate from the first read on. stop aborts a read
// still blocked at maxTime (a stalled body).
func readRate(body io.Reader, maxBytes int64, maxTime time.Duration, stop context.CancelFunc) (float64, error) {
	buf := make([]byte, speedReadSize)
	var (
		total, first int64
		start, last  time.Time
		expired      atomic.Bool
	)
	for total < maxBytes {
		n, err := body.Read(buf[:min(int64(len(buf)), maxBytes-total)])
		if n > 0 {
			now := time.Now()
			if total == 0 {
				start, first = now, int64(n)
				t := time.AfterFunc(maxTime, func() {
					expired.Store(true)
					stop()
				})
				defer t.Stop()
			}
			total += int64(n)
			last = now
			if now.Sub(start) >= maxTime {
				break
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) || expired.Load() {
				break
			}
			return 0, err
		}
	}
	slow := expired.Load() || last.Sub(start) >= maxTime
	if total < minSpeedBody && !(slow && total >= minSlowBody) {
		return 0, fmt.Errorf("body of %d bytes, a result needs %d", total, minSpeedBody)
	}
	d := last.Sub(start)
	if d <= 0 {
		return 0, fmt.Errorf("body of %d bytes arrived in one read", total)
	}
	return float64(total-first) * 8 / d.Seconds(), nil
}

// dialSpeed connects to addr, the host:port of a speed URL, through l. A
// host name is resolved through l to its IPv4 addresses, tried in order.
func dialSpeed(ctx context.Context, l dialer.Link, addr string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("probe: speed address %q: %w", addr, err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("probe: speed address %q: %w", addr, err)
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		if ips, err = lookupNetIP(ctx, l, host); err != nil {
			return nil, fmt.Errorf("probe: resolve %s: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("probe: resolve %s: no IPv4 address", host)
		}
	}
	var errs []error
	for _, ip := range ips {
		c, err := dialTCP(ctx, l, netip.AddrPortFrom(ip.Unmap(), uint16(port)))
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}
