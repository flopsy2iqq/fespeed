package gui

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCloseHintShownOnceAfterFirstClose(t *testing.T) {
	var takes atomic.Int32
	shown := make(chan struct{}, 4)
	h := &closeHint{
		take: func() bool { return takes.Add(1) == 1 },
		show: func() { shown <- struct{}{} },
	}
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.closed()
		}()
	}
	wg.Wait()
	select {
	case <-shown:
	case <-time.After(2 * time.Second):
		t.Fatal("the hint was not shown after the first close")
	}
	time.Sleep(20 * time.Millisecond)
	if n := len(shown); n != 0 {
		t.Fatalf("hint shown %d more times", n)
	}
	if n := takes.Load(); n != 1 {
		t.Fatalf("persisted flag checked %d times, want 1", n)
	}
}

func TestCloseHintAlreadySeen(t *testing.T) {
	shown := make(chan struct{}, 1)
	h := &closeHint{take: func() bool { return false }, show: func() { shown <- struct{}{} }}
	h.closed()
	time.Sleep(20 * time.Millisecond)
	if len(shown) != 0 {
		t.Fatal("a hint seen in an earlier session must not be shown again")
	}
}

func TestCloseHintDoesNotBlockTheCaller(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	h := &closeHint{take: func() bool { return true }, show: func() { <-release }}
	done := make(chan struct{})
	go func() {
		h.closed()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("closed() waited for the hint to be dismissed")
	}
}

func TestCloseHintText(t *testing.T) {
	for _, want := range []string{"продолжает работать", "«Закрыть окно»", "трее"} {
		if !strings.Contains(closeHintText, want) {
			t.Errorf("hint %q does not mention %q", closeHintText, want)
		}
	}
}
