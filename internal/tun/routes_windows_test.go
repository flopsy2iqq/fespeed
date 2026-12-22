package tun

import (
	"errors"
	"slices"
	"testing"
)

// These tests only read the routing and address tables; they change nothing.

func TestReadRouteRows(t *testing.T) {
	rows, err := readRouteRows()
	if err != nil {
		t.Fatalf("readRouteRows: %v", err)
	}
	// Every Windows machine has IPv4 loopback routes.
	found := slices.ContainsFunc(rows, func(r routeRow) bool {
		return r.Dst.String() == "127.0.0.0/8" && r.LUID != 0
	})
	if !found {
		t.Fatalf("no 127.0.0.0/8 route among %d rows", len(rows))
	}
}

func TestChooseSubnetReadOnly(t *testing.T) {
	p, err := ChooseSubnet()
	if errors.Is(err, ErrNoSubnet) {
		t.Skip("every candidate is in use on this machine")
	}
	if err != nil {
		t.Fatalf("ChooseSubnet: %v", err)
	}
	if !slices.Contains(SubnetCandidates, p) {
		t.Fatalf("ChooseSubnet = %s, not a candidate", p)
	}
}
