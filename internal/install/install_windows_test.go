package install

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/flopsy2iqq/fespeed/internal/model"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func skipIfElevated(t *testing.T) {
	t.Helper()
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("running elevated: this test would change the real system")
	}
}

func TestInstallDir(t *testing.T) {
	dir := InstallDir()
	if !filepath.IsAbs(dir) {
		t.Fatalf("InstallDir() = %q is not absolute", dir)
	}
	if filepath.Base(dir) != "fespeed" {
		t.Fatalf("InstallDir() = %q, want a fespeed folder", dir)
	}
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(filepath.Dir(dir), pf) {
		t.Fatalf("InstallDir() = %q, want it inside %q", dir, pf)
	}
}

func TestQueryStateSmoke(t *testing.T) {
	st, pid, err := QueryState()
	if err != nil {
		t.Fatalf("QueryState: %v", err)
	}
	switch st {
	case NotInstalled, Stopped:
		if pid != 0 {
			t.Fatalf("state %v with pid %d", st, pid)
		}
	case StartPending, StopPending, Running, Unknown:
	default:
		t.Fatalf("QueryState returned invalid state %d", st)
	}
	t.Logf("fespeed service: %v pid %d", st, pid)
}

func TestQueryServiceStateOfRunningService(t *testing.T) {
	// The RPC service runs on every working Windows system.
	st, pid, err := queryState("RpcSs")
	if err != nil {
		t.Fatalf("queryState(RpcSs): %v", err)
	}
	if st != Running || pid == 0 {
		t.Fatalf("RpcSs: state %v pid %d, want running with a pid", st, pid)
	}
}

func TestQueryServiceStateOfMissingService(t *testing.T) {
	st, pid, err := queryState("fespeed-test-no-such-service")
	if err != nil || st != NotInstalled || pid != 0 {
		t.Fatalf("missing service: %v %d %v, want not-installed", st, pid, err)
	}
}

func TestStartStopMissingServiceIsErrNotInstalled(t *testing.T) {
	if err := startService("fespeed-test-no-such-service"); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("start = %v, want ErrNotInstalled", err)
	}
	if err := stopService("fespeed-test-no-such-service"); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("stop = %v, want ErrNotInstalled", err)
	}
}

func TestInstallWithoutAdminFailsWithoutSideEffects(t *testing.T) {
	skipIfElevated(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stBefore, _, _ := QueryState()
	err = Install(exe)
	if err == nil {
		t.Fatal("Install succeeded without administrator rights")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("Install error = %v, want access denied", err)
	}
	if stAfter, _, _ := QueryState(); stAfter != stBefore {
		t.Fatalf("service state changed from %v to %v", stBefore, stAfter)
	}
}

func TestUninstallWithoutAdminFails(t *testing.T) {
	skipIfElevated(t)
	if err := Uninstall(); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("Uninstall error = %v, want access denied", err)
	}
}

func TestServiceCommandQuotesPath(t *testing.T) {
	got := serviceCommand(`C:\Program Files\fespeed\fespeed.exe`)
	if want := `"C:\Program Files\fespeed\fespeed.exe" svc`; got != want {
		t.Fatalf("serviceCommand = %s, want %s", got, want)
	}
}

func TestServiceConfig(t *testing.T) {
	exe := `C:\Program Files\fespeed\fespeed.exe`
	c := serviceConfig(exe)
	if c.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS {
		t.Errorf("ServiceType = %#x", c.ServiceType)
	}
	if c.StartType != mgr.StartAutomatic {
		t.Errorf("StartType = %d, want automatic", c.StartType)
	}
	if c.DelayedAutoStart {
		t.Error("DelayedAutoStart must be off")
	}
	if c.BinaryPathName != serviceCommand(exe) {
		t.Errorf("BinaryPathName = %s", c.BinaryPathName)
	}
	if strings.Join(c.Dependencies, ",") != "BFE,Nsi,Tcpip" {
		t.Errorf("Dependencies = %v", c.Dependencies)
	}
	if c.DisplayName != model.ServiceDisplayName {
		t.Errorf("DisplayName = %q", c.DisplayName)
	}
	if c.ServiceStartName != "" && !strings.EqualFold(c.ServiceStartName, "LocalSystem") {
		t.Errorf("ServiceStartName = %q, want LocalSystem", c.ServiceStartName)
	}
}

func TestRecoveryActions(t *testing.T) {
	acts, reset := recoveryActions()
	want := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.NoAction},
	}
	if len(acts) != len(want) {
		t.Fatalf("actions = %+v", acts)
	}
	for i := range want {
		if acts[i] != want[i] {
			t.Fatalf("action %d = %+v, want %+v", i, acts[i], want[i])
		}
	}
	if reset != 3600 {
		t.Fatalf("reset period = %d s, want 3600", reset)
	}
}

func TestCheckDirSecurity(t *testing.T) {
	cases := []struct {
		name string
		sddl string
		ok   bool
	}{
		{"service layout", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", true},
		{"program files default", "O:S-1-5-80-956008885-3418522649-1831038044-1850103748-2112145309D:PAI(A;;FA;;;S-1-5-80-956008885-3418522649-1831038044-1850103748-2112145309)(A;OICIIO;GA;;;S-1-5-80-956008885-3418522649-1831038044-1850103748-2112145309)(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;BA)(A;OICIIO;GA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;AC)(A;OICIIO;GXGR;;;AC)", true},
		{"users full control", "O:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BU)", false},
		{"users modify", "O:BAD:(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BU)", false},
		{"users write data", "O:BAD:(A;OICI;FA;;;SY)(A;;FW;;;BU)", false},
		{"users add file only", "O:BAD:(A;OICI;FA;;;SY)(A;;0x2;;;BU)", false},
		{"authenticated users inherit-only write", "O:BAD:(A;OICI;FA;;;SY)(A;OICIIO;GW;;;AU)", false},
		{"authenticated users delete child", "O:BAD:(A;OICI;FA;;;SY)(A;;0x40;;;AU)", false},
		{"everyone generic all", "O:BAD:(A;OICI;FA;;;SY)(A;;GA;;;WD)", false},
		{"interactive write dac", "O:BAD:(A;OICI;FA;;;SY)(A;;WD;;;IU)", false},
		{"users read only plus deny", "O:BAD:(D;;FW;;;BU)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)", true},
		{"owned by users", "O:BUD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false},
		{"null dacl", "O:BAD:NO_ACCESS_CONTROL", false},
		{"no dacl at all", "O:BA", false},
		// A conditional (callback) ACE grants its rights whenever the
		// condition holds, so it counts like a plain allow ACE.
		{"users conditional write", "O:BAD:P(A;OICI;FA;;;SY)(XA;OICI;FA;;;BU;(WIN://SYSAPPID Contains \"x\"))", false},
		{"users conditional read only", "O:BAD:P(A;OICI;FA;;;SY)(XA;OICI;0x1200a9;;;BU;(WIN://SYSAPPID Contains \"x\"))", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatalf("bad test SDDL: %v", err)
			}
			err = checkDirSecurity(sd)
			if tc.ok && err != nil {
				t.Fatalf("checkDirSecurity = %v, want ok", err)
			}
			if !tc.ok {
				if err == nil {
					t.Fatal("checkDirSecurity accepted an insecure descriptor")
				}
				if !errors.Is(err, ErrInsecureDir) {
					t.Fatalf("error %v does not wrap ErrInsecureDir", err)
				}
			}
		})
	}
}

func currentUserSID(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

func TestCreateSecureDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fespeed")
	// The production layout plus the current user, so the test can clean up.
	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;FA;;;" + currentUserSID(t) + ")"
	if err := createDirWithSDDL(dir, sddl); err != nil {
		t.Fatalf("createDirWithSDDL: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkDirSecurity(sd); err != nil {
		t.Fatalf("created dir fails the check: %v", err)
	}
	ctl, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("DACL of the created dir inherits from its parent")
	}
}

func TestInstallDirSDDLIsSecure(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(installDirSDDL)
	if err != nil {
		t.Fatalf("installDirSDDL does not parse: %v", err)
	}
	if err := checkDirSecurity(sd); err != nil {
		t.Fatalf("installDirSDDL fails the check: %v", err)
	}
}

func TestPrepareInstallDirRejectsJunction(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "fespeed")
	mklinkJunction(t, link, target)
	err := prepareInstallDir(link)
	if err == nil {
		t.Fatal("prepareInstallDir accepted a junction")
	}
	if !errors.Is(err, ErrInsecureDir) {
		t.Fatalf("error %v does not wrap ErrInsecureDir", err)
	}
}

func TestPrepareInstallDirRejectsFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fespeed")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := prepareInstallDir(p); err == nil {
		t.Fatal("prepareInstallDir accepted a regular file")
	}
}

func TestCopyExe(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.exe")
	if err := os.WriteFile(src, []byte("MZ new build"), 0o644); err != nil {
		t.Fatal(err)
	}
	dstDir := filepath.Join(dir, "inst")
	if err := os.Mkdir(dstDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dstDir, "fespeed.exe")
	if err := os.WriteFile(dst, []byte("MZ old build"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := copyExe(src, dst); err != nil {
		t.Fatalf("copyExe: %v", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "MZ new build" {
		t.Fatalf("dst = %q %v", b, err)
	}
	assertOnlyFiles(t, dstDir, "fespeed.exe")
}

func TestCopyExeOntoItselfIsNoop(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "fespeed.exe")
	if err := os.WriteFile(p, []byte("MZ same"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A differently spelled path to the same file.
	alias := filepath.Join(dir, ".", "FESPEED.EXE")
	if err := copyExe(alias, p); err != nil {
		t.Fatalf("copyExe onto itself: %v", err)
	}
	b, err := os.ReadFile(p)
	if err != nil || string(b) != "MZ same" {
		t.Fatalf("file = %q %v", b, err)
	}
	assertOnlyFiles(t, dir, "fespeed.exe")
}

func TestCopyExeRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := copyExe(dir, filepath.Join(dir, "fespeed.exe")); err == nil {
		t.Fatal("copyExe accepted a directory as source")
	}
}

// lockAsImage maps path as an image, the way Windows maps a running exe or a
// loaded DLL: the file can be renamed but not overwritten or deleted.
func lockAsImage(t *testing.T, path string) {
	t.Helper()
	h, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_AS_IMAGE_RESOURCE)
	if err != nil {
		t.Fatalf("map %s: %v", path, err)
	}
	t.Cleanup(func() { _ = windows.FreeLibrary(h) })
	if err := os.WriteFile(path, []byte("x"), 0o644); err == nil {
		t.Skip("mapping an image does not lock the file on this system")
	}
}

func TestWriteFileReplaceRenamesLockedTarget(t *testing.T) {
	requireAMD64(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "target.dll")
	if err := os.WriteFile(target, wintunDLL, 0o644); err != nil {
		t.Fatal(err)
	}
	lockAsImage(t, target)

	if err := writeFileReplace(target, strings.NewReader("replacement")); err != nil {
		t.Fatalf("writeFileReplace over a locked file: %v", err)
	}
	b, err := os.ReadFile(target)
	if err != nil || string(b) != "replacement" {
		t.Fatalf("target = %q %v", b, err)
	}
	if got := fileSHA256(t, target+".old"); got != pinnedWintunSHA256 {
		t.Fatalf("locked file was not moved to .old (sha256 %s)", got)
	}
}

func TestWriteFileReplaceWhenOldIsLockedToo(t *testing.T) {
	requireAMD64(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "target.dll")
	old := target + ".old"
	for _, p := range []string{target, old} {
		if err := os.WriteFile(p, wintunDLL, 0o644); err != nil {
			t.Fatal(err)
		}
		lockAsImage(t, p)
	}
	if err := writeFileReplace(target, strings.NewReader("replacement")); err != nil {
		t.Fatalf("writeFileReplace: %v", err)
	}
	b, err := os.ReadFile(target)
	if err != nil || string(b) != "replacement" {
		t.Fatalf("target = %q %v", b, err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, "*.old"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 2 {
		t.Fatalf("old files = %v, want the previous .old and one more", matches)
	}
}

func TestShellExecuteInfoLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout checked for 64-bit only")
	}
	if got := unsafe.Sizeof(shellExecuteInfo{}); got != 112 {
		t.Fatalf("sizeof(SHELLEXECUTEINFOW) = %d, want 112", got)
	}
	if got := unsafe.Offsetof(shellExecuteInfo{}.process); got != 104 {
		t.Fatalf("offsetof(hProcess) = %d, want 104", got)
	}
}

func TestComposeParams(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"install"}, "install"},
		{[]string{"metrics", "fix"}, "metrics fix"},
		{[]string{"run", "--source", "Ethernet 2"}, `run --source "Ethernet 2"`},
		{[]string{`a"b`}, `a\"b`},
	}
	for _, tc := range cases {
		if got := composeParams(tc.args); got != tc.want {
			t.Errorf("composeParams(%q) = %s, want %s", tc.args, got, tc.want)
		}
	}
}

func TestExitError(t *testing.T) {
	var err error = &ExitError{Code: 3}
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 3 {
		t.Fatalf("errors.As failed for %v", err)
	}
	if !strings.Contains(err.Error(), "3") {
		t.Fatalf("Error() = %q does not carry the exit code", err.Error())
	}
	if errors.Is(err, ErrCancelled) {
		t.Fatal("an exit error must not look like a cancelled prompt")
	}
	var ec interface{ ExitCode() int }
	if !errors.As(err, &ec) || ec.ExitCode() != 3 {
		t.Fatal("ExitError must report its code through ExitCode() like os/exec")
	}
}

func mklinkJunction(t *testing.T, link, target string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Skipf("cannot create a junction: %v %s", err, out)
	}
}

func TestRemoveDirBestEffortDoesNotFollowJunctions(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	precious := filepath.Join(outside, "precious.txt")
	if err := os.WriteFile(precious, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	inst := filepath.Join(base, "inst")
	if err := os.MkdirAll(filepath.Join(inst, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(inst, "fespeed.exe"), filepath.Join(inst, "sub", "x.dll")} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mklinkJunction(t, filepath.Join(inst, "escape"), outside)

	removeDirBestEffort(inst)

	if _, err := os.Lstat(inst); !os.IsNotExist(err) {
		t.Fatalf("install dir still exists: %v", err)
	}
	if b, err := os.ReadFile(precious); err != nil || string(b) != "keep" {
		t.Fatalf("a file behind a junction was touched: %q %v", b, err)
	}
}

func TestRemoveDirBestEffortOnJunctionRemovesOnlyTheLink(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	precious := filepath.Join(target, "precious.txt")
	if err := os.WriteFile(precious, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "fespeed")
	mklinkJunction(t, link, target)

	removeDirBestEffort(link)

	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("junction still exists: %v", err)
	}
	if b, err := os.ReadFile(precious); err != nil || string(b) != "keep" {
		t.Fatalf("junction target content was touched: %q %v", b, err)
	}
}

func TestRemoveDirBestEffortMissingDir(t *testing.T) {
	removeDirBestEffort(filepath.Join(t.TempDir(), "missing")) // must not panic
}
