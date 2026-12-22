package balancer

import (
	_ "embed"
	"strings"
)

//go:embed lists/cdn.txt
var cdnText string

//go:embed lists/sensitive.txt
var sensitiveText string

var (
	cdnHosts      = parseList(cdnText)
	sensitiveKeys = parseList(sensitiveText)
)

// IsCDN reports whether host (the full host name, not the site key) equals an
// entry of lists/cdn.txt or is a subdomain of one.
func IsCDN(host string) bool {
	h := normalizeName(host)
	for h != "" {
		if _, ok := cdnHosts[h]; ok {
			return true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			return false
		}
		h = h[i+1:]
	}
	return false
}

// IsSensitiveSite reports whether the site key equals an entry of
// lists/sensitive.txt.
func IsSensitiveSite(key string) bool {
	k := normalizeName(key)
	if k == "" {
		return false
	}
	_, ok := sensitiveKeys[k]
	return ok
}

// parseList reads one name per line. Text after '#' is a comment; blank lines
// are skipped; a leading "*." or "." and a trailing "." are removed; names are
// lower-cased.
func parseList(text string) map[string]struct{} {
	out := make(map[string]struct{})
	for line := range strings.Lines(text) {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimPrefix(strings.TrimSpace(line), "*")
		if name := normalizeName(strings.TrimPrefix(line, ".")); name != "" {
			out[name] = struct{}{}
		}
	}
	return out
}

func normalizeName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}
