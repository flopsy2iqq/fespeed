package gui

import (
	"io/fs"
	"regexp"
	"testing"
)

func TestFrontendIsEmbedded(t *testing.T) {
	fsys := frontendFS()
	for _, name := range []string{"index.html", "app.js", "app.css", "chart.js", "demo.js"} {
		if _, err := fs.Stat(fsys, name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFrontendBridgeName(t *testing.T) {
	src, err := fs.ReadFile(frontendFS(), "app.js")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`const BRIDGE = "([^"]+)"`).FindSubmatch(src)
	if m == nil {
		t.Fatal("app.js has no BRIDGE constant")
	}
	if string(m[1]) != bridgeBindingName {
		t.Fatalf("app.js calls %q, the bound method is %q", m[1], bridgeBindingName)
	}
}

func TestFrontendEventNames(t *testing.T) {
	src, err := fs.ReadFile(frontendFS(), "app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{eventService, eventStats, eventToast} {
		if !regexp.MustCompile(`on\("` + regexp.QuoteMeta(name) + `"`).Match(src) {
			t.Errorf("app.js does not listen for %q", name)
		}
	}
}

func TestFrontendHasAViewForEveryServiceState(t *testing.T) {
	src, err := fs.ReadFile(frontendFS(), "app.js")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)const SERVICE_VIEW = \{(.*?)\n\};`).FindSubmatch(src)
	if block == nil {
		t.Fatal("app.js has no SERVICE_VIEW table")
	}
	states := []ServiceState{StateConnecting, StateNotInstalled, StateStopped, StateStarting, StateUnresponsive, StateMismatch, StateOutdated}
	for _, st := range states {
		re := regexp.MustCompile(`(?m)^\s*"?` + regexp.QuoteMeta(string(st)) + `"?\s*:\s*\{`)
		if !re.Match(block[1]) {
			t.Errorf("app.js SERVICE_VIEW has no view for %q", st)
		}
	}
}
