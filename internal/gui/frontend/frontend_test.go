// Package frontend_test checks the window's HTML, CSS and JavaScript.
//
// The behaviour tests of app.js are JavaScript (node:test) in the _test
// directory, which go:embed and "go ./..." both skip; TestScripts runs them
// with Node.js when it is installed (22.15 or newer, for module.registerHooks)
// and skips otherwise. The CSS checks below need nothing but Go.
package frontend_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestScripts(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is not installed; the app.js tests in _test need node 22.15 or newer")
	}
	out, err := exec.Command(node, "--version").Output()
	if err != nil {
		t.Skipf("node --version: %v", err)
	}
	if v := strings.TrimSpace(string(out)); !nodeAtLeast(v, 22, 15) {
		t.Skipf("Node.js %s is too old for the app.js tests (need 22.15 or newer)", v)
	}
	files, err := filepath.Glob(filepath.Join("_test", "*.test.mjs"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no app.js tests in _test: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, append([]string{"--test", "--test-reporter=spec"}, files...)...)
	cmd.Env = append(os.Environ(), "NO_COLOR=1", "NODE_NO_WARNINGS=1")
	res, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node --test: %v\n%s", err, res)
	}
	if testing.Verbose() {
		t.Logf("%s", res)
	}
}

// nodeAtLeast reports whether version ("v22.15.0") is at least major.minor.
func nodeAtLeast(version string, major, minor int) bool {
	parts := strings.SplitN(strings.TrimPrefix(version, "v"), ".", 3)
	if len(parts) < 2 {
		return false
	}
	ma, err1 := strconv.Atoi(parts[0])
	mi, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return ma > major || ma == major && mi >= minor
}

func TestNodeAtLeast(t *testing.T) {
	for v, want := range map[string]bool{"v25.6.0": true, "v22.15.0": true, "v22.14.1": false, "v20.9.0": false, "junk": false} {
		if got := nodeAtLeast(v, 22, 15); got != want {
			t.Errorf("nodeAtLeast(%q) = %v, want %v", v, got, want)
		}
	}
}

// cssRule is one rule of app.css: its selectors and declarations in order.
type cssRule struct {
	selectors []string
	decls     [][2]string
}

func readCSS(t *testing.T) []cssRule {
	t.Helper()
	b, err := os.ReadFile("app.css")
	if err != nil {
		t.Fatal(err)
	}
	src := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(b), "")
	var rules []cssRule
	// Innermost blocks only: @media wrappers fall away, their rules stay.
	for _, m := range regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`).FindAllStringSubmatch(src, -1) {
		var r cssRule
		for _, s := range strings.Split(m[1], ",") {
			r.selectors = append(r.selectors, strings.Join(strings.Fields(s), " "))
		}
		for _, d := range strings.Split(m[2], ";") {
			k, v, ok := strings.Cut(d, ":")
			if ok {
				r.decls = append(r.decls, [2]string{strings.TrimSpace(k), strings.Join(strings.Fields(v), " ")})
			}
		}
		rules = append(rules, r)
	}
	return rules
}

// declared returns the declarations of every rule with exactly the selector
// sel, in source order.
func declared(rules []cssRule, sel string) [][2]string {
	var out [][2]string
	for _, r := range rules {
		for _, s := range r.selectors {
			if s == sel {
				out = append(out, r.decls...)
			}
		}
	}
	return out
}

func px(t *testing.T, v string) int {
	t.Helper()
	if v == "0" {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSuffix(v, "px"))
	if err != nil || !strings.HasSuffix(v, "px") {
		t.Fatalf("not a px length: %q", v)
	}
	return n
}

// The window is frameless: the title bar is the only way to drag, minimise
// or hide it, so the service overlay must start below it.
func TestOverlayLeavesTheTitleBarUncovered(t *testing.T) {
	rules := readCSS(t)
	height := -1
	for _, d := range declared(rules, ".titlebar") {
		if d[0] == "height" {
			height = px(t, d[1])
		}
	}
	if height <= 0 {
		t.Fatal("app.css: .titlebar has no height")
	}
	top := -1
	for _, d := range declared(rules, ".overlay") {
		switch d[0] {
		case "inset":
			top = px(t, strings.Fields(d[1])[0])
		case "top":
			top = px(t, d[1])
		}
	}
	if top < height {
		t.Fatalf("app.css: .overlay starts at top %dpx and covers the %dpx title bar", top, height)
	}
}

// app.js hides controls with the hidden attribute; classes such as .icon-btn
// and .primary-btn set display and would otherwise override it.
func TestHiddenAttributeWins(t *testing.T) {
	for _, d := range declared(readCSS(t), "[hidden]") {
		if d[0] == "display" && d[1] == "none !important" {
			return
		}
	}
	t.Fatal("app.css: no [hidden] { display: none !important } rule")
}
