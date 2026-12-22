//go:build windows

package links

import (
	"net"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// TestListSmoke only reads the machine state; it asserts no specific adapter.
func TestListSmoke(t *testing.T) {
	infos, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	byIndex := map[uint32]model.LinkInfo{}
	ids := map[model.LinkID]bool{}
	for _, l := range infos {
		if l.ID == "" || model.NormalizeLinkID(string(l.ID)) != l.ID {
			t.Errorf("adapter %q: ID %q is not a canonical GUID", l.Alias, l.ID)
		}
		if ids[l.ID] {
			t.Errorf("duplicate ID %s", l.ID)
		}
		ids[l.ID] = true
		if l.LUID == 0 {
			t.Errorf("adapter %q: LUID is 0", l.Alias)
		}
		if l.IfType == ifTypeLoopback {
			t.Errorf("adapter %q: loopback must not be listed", l.Alias)
		}
		if l.IPv4.IsValid() && !l.IPv4.Is4() {
			t.Errorf("adapter %q: IPv4 %v is not IPv4", l.Alias, l.IPv4)
		}
		if l.IPv4.IsValid() && (l.PrefixLen <= 0 || l.PrefixLen > 32) {
			t.Errorf("adapter %q: prefix length %d", l.Alias, l.PrefixLen)
		}
		if l.Gateway.IsValid() && !l.Gateway.Is4() {
			t.Errorf("adapter %q: gateway %v is not IPv4", l.Alias, l.Gateway)
		}
		for _, d := range l.DNS {
			if !d.Is4() {
				t.Errorf("adapter %q: DNS %v is not IPv4", l.Alias, d)
			}
		}
		switch l.Kind {
		case model.KindEthernet, model.KindWiFi, model.KindMobile, model.KindOther:
		default:
			t.Errorf("adapter %q: kind %q", l.Alias, l.Kind)
		}
		if l.Fingerprint.Description != l.Description {
			t.Errorf("adapter %q: fingerprint description %q != %q", l.Alias, l.Fingerprint.Description, l.Description)
		}
		if l.SignalPct < 0 || l.SignalPct > 100 {
			t.Errorf("adapter %q: signal %d", l.Alias, l.SignalPct)
		}
		ok, reason := Eligible(l)
		if ok != (reason == "") {
			t.Errorf("adapter %q: Eligible = (%v, %q)", l.Alias, ok, reason)
		}
		byIndex[l.IfIndex] = l
		t.Logf("%-40s %-8s up=%-5v ipv4=%-15v gw=%-15v def=%-5v hidden=%-5v eligible=%v %s comp=%q usb=%q",
			l.Alias, l.Kind, l.OperUp, l.IPv4, l.Gateway, l.HasDefaultRoute, l.Hidden, ok, reason,
			l.Fingerprint.ComponentID, l.Fingerprint.USBVidPid)
	}

	// Every non-loopback interface that has an IPv4 address must be listed.
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("net.Interfaces: %v", err)
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		has4 := false
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				has4 = true
			}
		}
		if !has4 {
			continue
		}
		if _, ok := byIndex[uint32(ifc.Index)]; !ok {
			t.Errorf("interface %q (index %d) with IPv4 is missing from List", ifc.Name, ifc.Index)
		}
	}
}

func TestWatchSmoke(t *testing.T) {
	w, err := Watch()
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	if w.Changes() == nil {
		t.Fatal("Changes() is nil")
	}
	if cap(w.Changes()) != 1 {
		t.Fatalf("Changes() capacity = %d, want 1", cap(w.Changes()))
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestWatchDeliversCoalescedEvents(t *testing.T) {
	w, err := Watch()
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	defer w.Close()
	// Simulate a burst of OS notifications as the callbacks would.
	for i := 0; i < 5; i++ {
		w.co.kick()
	}
	select {
	case <-w.Changes():
	case <-time.After(3 * time.Second):
		t.Fatal("no change signal after kicks")
	}
}

func TestWatchSilentAfterClose(t *testing.T) {
	w, err := Watch()
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	w.co.kick() // a change that is still pending when Close runs
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	w.co.kick() // a late OS callback after Close
	select {
	case <-w.Changes():
		t.Fatal("change signal after Close")
	case <-time.After(watchMaxWait + 200*time.Millisecond):
	}
}

func TestWatchTwice(t *testing.T) {
	a, err := Watch()
	if err != nil {
		t.Fatalf("Watch a: %v", err)
	}
	b, err := Watch()
	if err != nil {
		a.Close()
		t.Fatalf("Watch b: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Errorf("Close a: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Errorf("Close b: %v", err)
	}
}
