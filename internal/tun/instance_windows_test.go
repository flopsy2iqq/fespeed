package tun

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// guardHelperEnv makes the test binary act as another fespeed instance: it
// takes the guard named by the variable and holds it until it is killed.
const guardHelperEnv = "FESPEED_TUN_GUARD_HELPER"

var guardSeq atomic.Int32

// useTestGuard points the instance guard at a private Local name, so the
// tests never meet a running fespeed, and drops the guard before and after.
func useTestGuard(t *testing.T) string {
	t.Helper()
	ReleaseInstance()
	old := instanceName
	name := fmt.Sprintf(`Local\fespeed-tun-test-%d-%d`, os.Getpid(), guardSeq.Add(1))
	instanceName = name
	t.Cleanup(func() {
		ReleaseInstance()
		instanceName = old
	})
	return name
}

// holdGuard creates the guard through its own handle, the way another
// fespeed process would, and returns a function that drops it.
func holdGuard(t *testing.T, name, sddl string) func() {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(%q): %v", sddl, err)
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateMutex(&sa, false, name16)
	if err != nil {
		t.Fatalf("CreateMutex(%s): %v", name, err)
	}
	var once bool
	release := func() {
		if !once {
			once = true
			windows.CloseHandle(h)
		}
	}
	t.Cleanup(release)
	return release
}

// osRecorder replaces every route-table and adapter call of Cleanup, Open
// and the multicast functions, so the tests change nothing on the machine.
type osRecorder struct {
	rows  []routeRow
	calls []string
	ops   []routeOp
}

func stubOS(t *testing.T, rows []routeRow) *osRecorder {
	t.Helper()
	r := &osRecorder{rows: rows}
	oldRead, oldApply, oldDrop, oldCreate := readRoutes, applyRoutes, deleteLeftoverRoutes, createAdapter
	readRoutes = func() ([]routeRow, error) {
		r.calls = append(r.calls, "readRoutes")
		return r.rows, nil
	}
	applyRoutes = func(ops []routeOp) error {
		r.calls = append(r.calls, "applyRoutes")
		r.ops = append(r.ops, ops...)
		return nil
	}
	deleteLeftoverRoutes = func() error {
		r.calls = append(r.calls, "deleteLeftoverRoutes")
		return nil
	}
	oldOpen, oldSetup := openAdapter, withSetup
	withSetup = func(fn func() error) error { return fn() }
	openAdapter = func(string) (tunAdapter, error) {
		r.calls = append(r.calls, "openAdapter")
		return nil, windows.ERROR_NOT_FOUND
	}
	createAdapter = func(string, string, *windows.GUID) (tunAdapter, error) {
		r.calls = append(r.calls, "createAdapter")
		return nil, errFakeCreate
	}
	t.Cleanup(func() {
		readRoutes, applyRoutes, deleteLeftoverRoutes, createAdapter = oldRead, oldApply, oldDrop, oldCreate
		openAdapter, withSetup = oldOpen, oldSetup
	})
	return r
}

var errFakeCreate = errors.New("fake: create adapter")

var testPrefix = netip.MustParsePrefix("172.19.0.0/30")

// liveInstanceRows are the multicast routes a running fespeed instance put
// on its primary source (metric 3); a second instance must leave them alone.
func liveInstanceRows() []routeRow {
	return []routeRow{
		{LUID: 7, Dst: mcast, NextHop: onLnk, Metric: MulticastRouteMetric},
		{LUID: 7, Dst: bcast, NextHop: onLnk, Metric: MulticastRouteMetric},
	}
}

func TestCleanupLeavesAnotherInstanceAlone(t *testing.T) {
	// A second instance (fespeed run next to the service) must not delete
	// the running instance's capture routes or reset its multicast routes.
	name := useTestGuard(t)
	holdGuard(t, name, instanceSDDL)
	rec := stubOS(t, liveInstanceRows())

	err := Cleanup()
	if !errors.Is(err, ErrOtherInstance) {
		t.Fatalf("Cleanup = %v, want ErrOtherInstance", err)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("Cleanup touched the machine while another instance runs: %v", rec.calls)
	}
}

func TestOpenLeavesAnotherInstanceAlone(t *testing.T) {
	name := useTestGuard(t)
	holdGuard(t, name, instanceSDDL)
	rec := stubOS(t, liveInstanceRows())

	d, err := Open(testPrefix, DefaultMTU)
	if d != nil {
		d.Close()
	}
	if !errors.Is(err, ErrOtherInstance) {
		t.Fatalf("Open = %v, want ErrOtherInstance", err)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("Open touched the machine while another instance runs: %v", rec.calls)
	}
}

func TestMulticastRoutesLeaveAnotherInstanceAlone(t *testing.T) {
	name := useTestGuard(t)
	holdGuard(t, name, instanceSDDL)
	rec := stubOS(t, liveInstanceRows())

	if err := SetMulticastRoutes(9); !errors.Is(err, ErrOtherInstance) {
		t.Fatalf("SetMulticastRoutes = %v, want ErrOtherInstance", err)
	}
	if err := ClearMulticastRoutes(); !errors.Is(err, ErrOtherInstance) {
		t.Fatalf("ClearMulticastRoutes = %v, want ErrOtherInstance", err)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("multicast functions touched the machine while another instance runs: %v", rec.calls)
	}
}

func TestCleanupRemovesLeftoversWhenAlone(t *testing.T) {
	// With no other instance the leftovers of a crash are still cleared: the
	// lowered multicast routes get metric 256 back (spec 11).
	useTestGuard(t)
	rec := stubOS(t, liveInstanceRows())

	if err := Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	wantCalls := []string{"readRoutes", "applyRoutes", "deleteLeftoverRoutes"}
	if !reflect.DeepEqual(rec.calls, wantCalls) {
		t.Fatalf("calls = %v, want %v", rec.calls, wantCalls)
	}
	wantOps := []routeOp{
		{Kind: opSetMetric, LUID: 7, Dst: mcast, Metric: defaultRouteMetric},
		{Kind: opSetMetric, LUID: 7, Dst: bcast, Metric: defaultRouteMetric},
	}
	if !reflect.DeepEqual(rec.ops, wantOps) {
		t.Fatalf("ops = %+v, want %+v", rec.ops, wantOps)
	}
	// This process now holds the guard: the next Cleanup is not refused.
	if err := Cleanup(); err != nil {
		t.Fatalf("second Cleanup: %v", err)
	}
}

func TestOpenProceedsOnceTheOtherInstanceIsGone(t *testing.T) {
	// The engine retries a failed start; the retry must succeed as soon as
	// the other instance has exited.
	name := useTestGuard(t)
	release := holdGuard(t, name, instanceSDDL)
	rec := stubOS(t, nil)

	if _, err := Open(testPrefix, DefaultMTU); !errors.Is(err, ErrOtherInstance) {
		t.Fatalf("Open while held = %v, want ErrOtherInstance", err)
	}
	release()
	_, err := Open(testPrefix, DefaultMTU)
	if !errors.Is(err, errFakeCreate) || errors.Is(err, ErrOtherInstance) {
		t.Fatalf("Open after release = %v, want the fake create error", err)
	}
	if !slices.Contains(rec.calls, "createAdapter") {
		t.Fatalf("Open after release did not create the adapter: %v", rec.calls)
	}
}

func TestClaimInstanceTreatsAccessDeniedAsHeld(t *testing.T) {
	// A guard this token may not open (other DACL, higher integrity) is
	// still a held guard.
	name := useTestGuard(t)
	holdGuard(t, name, "D:P(A;;GA;;;SY)")
	if err := ClaimInstance(); !errors.Is(err, ErrOtherInstance) {
		t.Fatalf("ClaimInstance = %v, want ErrOtherInstance", err)
	}
}

func TestClaimInstanceIsIdempotent(t *testing.T) {
	useTestGuard(t)
	for i := 0; i < 3; i++ {
		if err := ClaimInstance(); err != nil {
			t.Fatalf("ClaimInstance #%d: %v", i, err)
		}
	}
	ReleaseInstance()
	ReleaseInstance()
	if err := ClaimInstance(); err != nil {
		t.Fatalf("ClaimInstance after release: %v", err)
	}
}

func TestInstanceGuardDACL(t *testing.T) {
	// Only LocalSystem (the service) and Administrators (an elevated
	// fespeed run) get access, and the DACL is protected from inheritance.
	name := useTestGuard(t)
	if err := ClaimInstance(); err != nil {
		t.Fatalf("ClaimInstance: %v", err)
	}
	name16, _ := windows.UTF16PtrFromString(name)
	h, err := windows.OpenMutex(windows.READ_CONTROL, false, name16)
	if err != nil {
		t.Fatalf("OpenMutex(READ_CONTROL): %v", err)
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetSecurityInfo: %v", err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("DACL is not protected: %s", sd)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("DACL: %v (nil=%v)", err, dacl == nil)
	}
	var sids []string
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce(%d): %v", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("ACE %d type %d, want allow: %s", i, ace.Header.AceType, sd)
		}
		if ace.Mask != windows.MUTANT_ALL_ACCESS && ace.Mask != windows.GENERIC_ALL {
			t.Errorf("ACE %d mask %#x, want full access: %s", i, ace.Mask, sd)
		}
		sids = append(sids, (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String())
	}
	slices.Sort(sids)
	want := []string{"S-1-5-18", "S-1-5-32-544"}
	if !reflect.DeepEqual(sids, want) {
		t.Fatalf("DACL SIDs = %v, want %v (%s)", sids, want, sd)
	}
}

// TestInstanceGuardHelperProcess is not a test: it is the other instance
// started by TestInstanceGuardReleasedWhenHolderDies.
func TestInstanceGuardHelperProcess(t *testing.T) {
	name := os.Getenv(guardHelperEnv)
	if name == "" {
		return
	}
	instanceName = name
	if err := ClaimInstance(); err != nil {
		fmt.Println("ERR", err)
		os.Exit(3)
	}
	fmt.Println("HELD")
	io.Copy(io.Discard, os.Stdin) // hold until killed
	os.Exit(0)
}

func TestInstanceGuardReleasedWhenHolderDies(t *testing.T) {
	// Another process holds the guard; once it dies (killed like a crash)
	// the kernel drops the guard and this process can start.
	name := useTestGuard(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestInstanceGuardHelperProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), guardHelperEnv+"="+name)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "HELD\n" && line != "HELD\r\n" {
		t.Fatalf("helper said %q, %v", line, err)
	}

	if err := ClaimInstance(); !errors.Is(err, ErrOtherInstance) {
		t.Fatalf("ClaimInstance while the helper holds the guard = %v, want ErrOtherInstance", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill helper: %v", err)
	}
	cmd.Wait()
	deadline := time.Now().Add(3 * time.Second)
	for {
		err := ClaimInstance()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ClaimInstance after the helper died = %v, want nil", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
