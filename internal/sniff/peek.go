package sniff

import (
	"net"
	"time"
)

// peekChunk is the initial read buffer size; most ClientHellos and request
// headers fit, larger ones grow the buffer up to the limit.
const peekChunk = 4 << 10

// Peek reads from c until a TLS ClientHello or HTTP request is complete, the first byte is
// neither 0x16 nor an ASCII method letter, limit bytes were read, or timeout elapsed. It always
// returns every byte it read (to be replayed upstream) and clears the read deadline before
// returning.
//
// limit <= 0 means 16 KiB. A malformed ClientHello or request stops reading
// at once with a zero Result. When reading stops early (timeout, limit, EOF)
// the Result describes the partial data: Kind is set when the bytes so far
// look like TLS or HTTP, Host stays "". If the read deadline cannot be set
// Peek reads nothing.
func Peek(c net.Conn, timeout time.Duration, limit int) (Result, []byte) {
	if limit <= 0 {
		limit = maxInput
	}
	if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return Result{}, nil
	}
	defer c.SetReadDeadline(time.Time{})

	buf := make([]byte, 0, min(limit, peekChunk))
	var res Result
	for len(buf) < limit {
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), min(limit, 2*cap(buf)))
			copy(grown, buf)
			buf = grown
		}
		n, err := c.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if n > 0 {
			var done bool
			res, done = inspect(buf)
			if done {
				return res, buf
			}
		}
		if err != nil {
			break
		}
	}
	return res, buf
}

// inspect parses what Peek has read so far; done=true when reading more
// cannot change the result.
func inspect(buf []byte) (Result, bool) {
	var (
		res  Result
		need bool
		err  error
	)
	switch {
	case buf[0] == recordTypeHandshake:
		res, need, err = ParseTLS(buf)
	case isMethodLetter(buf[0]):
		res, need, err = ParseHTTP(buf)
	default:
		return Result{}, true
	}
	if err != nil {
		return Result{}, true
	}
	return res, !need
}

// isMethodLetter reports whether b starts one of the accepted HTTP methods.
func isMethodLetter(b byte) bool {
	for _, m := range httpMethods {
		if m[0] == b {
			return true
		}
	}
	return false
}
