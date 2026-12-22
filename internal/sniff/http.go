package sniff

import (
	"bytes"
	"errors"
	"strings"
)

// httpMethods are the request methods ParseHTTP accepts.
var httpMethods = [...]string{"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"}

var (
	errNotHTTP     = errors.New("sniff: not an HTTP/1.x request")
	errRequestLine = errors.New("sniff: malformed HTTP request line")
)

// ParseHTTP accepts GET, POST, HEAD, PUT, DELETE, OPTIONS, PATCH, CONNECT, TRACE request lines and
// reads headers until CRLFCRLF (need=true before that); Host header without port.
//
// Bare LF line endings are accepted too. Without a Host header the host comes
// from an absolute-form request target or a CONNECT authority. With need=true
// the result only carries Kind (KindHTTP once the method and its space are
// seen). Over 16 KiB without the end of the headers -> error; on error the
// result is zero.
func ParseHTTP(buf []byte) (res Result, need bool, err error) {
	method, need, err := matchMethod(buf)
	if err != nil || need {
		return Result{}, need, err
	}
	head, ok := headerBlock(buf)
	if !ok {
		if len(buf) > maxInput {
			return Result{}, false, errTooLarge
		}
		return Result{Kind: KindHTTP}, true, nil
	}

	lines := strings.Split(string(head), "\n")
	reqLine := strings.TrimSuffix(lines[0], "\r")
	parts := strings.SplitN(reqLine, " ", 3)
	if len(parts) != 3 || parts[0] != method || parts[1] == "" || !strings.HasPrefix(parts[2], "HTTP/") {
		return Result{}, false, errRequestLine
	}
	target := parts[1]

	res = Result{Kind: KindHTTP}
	for _, line := range lines[1:] {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // obsolete line folding
		}
		name, value, found := strings.Cut(line, ":")
		if found && strings.EqualFold(name, "host") {
			res.Host = normalizeHost(stripPort(strings.Trim(value, " \t")))
			return res, false, nil
		}
	}
	res.Host = normalizeHost(stripPort(targetAuthority(method, target)))
	return res, false, nil
}

// matchMethod returns the method buf starts with (followed by a space).
// need=true while buf is still a prefix of some "METHOD ".
func matchMethod(buf []byte) (method string, need bool, err error) {
	for _, m := range httpMethods {
		n := len(m) + 1
		switch {
		case len(buf) >= n && string(buf[:len(m)]) == m && buf[len(m)] == ' ':
			return m, false, nil
		case len(buf) < n && strings.HasPrefix(m+" ", string(buf)):
			need = true
		}
	}
	if need {
		return "", true, nil
	}
	return "", false, errNotHTTP
}

// headerBlock returns buf up to and including the empty line that ends the
// request headers.
func headerBlock(buf []byte) ([]byte, bool) {
	for i := 0; ; {
		j := bytes.IndexByte(buf[i:], '\n')
		if j < 0 {
			return nil, false
		}
		end := i + j + 1 // just past this line's LF
		switch {
		case end < len(buf) && buf[end] == '\n':
			return buf[:end+1], true
		case end+1 < len(buf) && buf[end] == '\r' && buf[end+1] == '\n':
			return buf[:end+2], true
		}
		i = end
	}
}

// targetAuthority returns the authority of an absolute-form request target or
// of a CONNECT target, or "" for origin-form targets.
func targetAuthority(method, target string) string {
	if method == "CONNECT" {
		return target
	}
	_, rest, ok := strings.Cut(target, "://")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	return rest
}

// stripPort removes a ":port" suffix and the brackets of an IPv6 literal.
func stripPort(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			return h[1:i]
		}
		return h
	}
	if strings.Count(h, ":") == 1 {
		h, _, _ = strings.Cut(h, ":")
	}
	return h
}
