//go:build windows

package setup

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/pc-hub/pc-hub/internal/config"
	"github.com/pc-hub/pc-hub/internal/mesh"
	"golang.org/x/sys/windows"
)

func answers(lines ...string) *prompt {
	return &prompt{in: bufio.NewReader(strings.NewReader(strings.Join(lines, "\n") + "\n")), out: io.Discard}
}

func testConfig(t *testing.T, lines ...string) (config.Config, error) {
	t.Helper()
	cfg := defaultConfig()
	cfg.OwnerSID = "S-1-5-21-1-2-3-1001"
	return askConfig(answers(lines...), cfg)
}

func TestSetupWritesLoadableConfig(t *testing.T) {
	shared := t.TempDir()
	cfg, err := testConfig(t, "PC_1", "peer", "allow_selected", "relative", shared, "", "yes")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := saveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Tailnet.Hostname != "pc-hub-pc-1" || !loaded.KeepAwake || len(loaded.SelectedFolders) != 1 || loaded.SelectedFolders[0] != shared {
		t.Fatalf("config = %+v", loaded)
	}
	if _, err := testConfig(t, "bad name!", "peer", "no_file_access", "no"); err == nil {
		t.Fatal("bad device name was accepted")
	}
}

func TestPairingNeedsAnExplicitYes(t *testing.T) {
	cfg, err := testConfig(t, "PC1", "peer", "no_file_access", "no")
	if err != nil {
		t.Fatal(err)
	}
	laptop := mesh.Node{Name: "pc-hub-laptop", Key: "nodekey:" + strings.Repeat("a", 64)}
	if _, err := choosePins(answers(""), cfg, []mesh.Node{laptop}); err == nil || len(cfg.Tailnet.PinnedDeviceKeys) != 0 {
		t.Fatal("a device was paired without confirmation")
	}
	paired, err := choosePins(answers("yes", "Laptop"), cfg, []mesh.Node{laptop})
	if err != nil || paired.Tailnet.PinnedDeviceKeys["Laptop"] != laptop.Key {
		t.Fatalf("pins = %v, err = %v", paired.Tailnet.PinnedDeviceKeys, err)
	}
	other := mesh.Node{Name: "pc-hub-pc2", Key: "nodekey:" + strings.Repeat("b", 64)}
	if _, err := choosePins(answers("yes", "PC2"), paired, []mesh.Node{other}); err == nil || len(paired.Tailnet.PinnedDeviceKeys) != 1 {
		t.Fatal("a peer accepted a second controller")
	}
}

func TestRoleChangeEndsPairings(t *testing.T) {
	cfg, err := testConfig(t, "Laptop", "controller", "no_file_access", "no")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Tailnet.PinnedDeviceKeys["PC1"] = "nodekey:" + strings.Repeat("a", 64)
	if cfg, err = askConfig(answers("", "controller", "", "no"), cfg); err != nil || len(cfg.Tailnet.PinnedDeviceKeys) != 1 {
		t.Fatalf("same role: pins = %v, err = %v", cfg.Tailnet.PinnedDeviceKeys, err)
	}
	if cfg, err = askConfig(answers("", "peer", "", "no"), cfg); err != nil || len(cfg.Tailnet.PinnedDeviceKeys) != 0 {
		t.Fatalf("new role: pins = %v, err = %v", cfg.Tailnet.PinnedDeviceKeys, err)
	}
}

func TestDashboardLink(t *testing.T) {
	if !dashboardLink.MatchString("http://127.0.0.1:8080/#aB3_-x") {
		t.Error("the real link was refused")
	}
	for _, link := range []string{"", `C:\Windows\System32\calc.exe`, "http://127.0.0.1:8080/", "http://127.0.0.1:8080.evil.test/#a",
		"http://127.0.0.1:8080/#a\nb", "file:///C:/x.exe", "http://127.0.0.1:8080/#a b"} {
		if dashboardLink.MatchString(link) {
			t.Errorf("%q was accepted", link)
		}
	}
}

// A thumbnail worker that was taken over must not read the index or the keys.
func TestLowIntegrityCannotReadDataFolder(t *testing.T) {
	dir := t.TempDir()
	if err := applyLabel(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "index.db") // inherits the label
	if err := os.WriteFile(path, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); err != nil {
		t.Fatalf("normal integrity: %v", err)
	}
	var own, low windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &own); err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	if err := windows.DuplicateTokenEx(own, windows.TOKEN_ALL_ACCESS, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &low); err != nil {
		t.Fatal(err)
	}
	defer low.Close()
	sid, err := windows.CreateWellKnownSid(windows.WinLowLabelSid)
	if err != nil {
		t.Fatal(err)
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: sid, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(low, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size()); err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.SetThreadToken(nil, low); err != nil {
		t.Fatal(err)
	}
	_, err = os.ReadFile(path)
	if revert := windows.RevertToSelf(); revert != nil {
		t.Fatal(revert)
	}
	if !os.IsPermission(err) {
		t.Fatalf("low integrity read the file: %v", err)
	}
}

func TestSignatureCheck(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if verifySignature(self) == nil {
		t.Fatal("unsigned program was trusted")
	}
	// Embedded Authenticode signature, present on every Windows installation with Defender.
	matches, _ := filepath.Glob(os.Getenv("ProgramFiles") + `\Windows Defender\MsMpEng.exe`)
	for _, signed := range matches {
		if err := verifySignature(signed); err != nil {
			t.Fatalf("%s: %v", signed, err)
		}
	}
	if err := confirmSignature(answers("yes"), self); err == nil {
		t.Fatal("unsigned build was accepted without typing UNSIGNED")
	}
}

func TestSwapKeepsPreviousBuild(t *testing.T) {
	dir := t.TempDir()
	next, current, old := filepath.Join(dir, "new"), filepath.Join(dir, "current"), filepath.Join(dir, "old")
	for path, text := range map[string]string{next: "v2", current: "v1", old: "v0"} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := swapIn(next, current, old); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{current: "v2", old: "v1"} {
		if got, _ := os.ReadFile(path); string(got) != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if err := swapIn(next, current, old); err == nil {
		t.Fatal("missing build was swapped in")
	}
	if got, _ := os.ReadFile(current); string(got) != "v2" {
		t.Fatalf("failed swap left %q", got)
	}
}

func TestDataFolderACLs(t *testing.T) {
	for _, sddl := range []string{dataACL, writableACL, auditACL} {
		descriptor, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatalf("%s: %v", sddl, err)
		}
		if text := descriptor.String(); strings.Contains(text, ";;;WD)") || strings.Contains(text, ";;;BU)") || strings.Contains(text, ";;;AU)") {
			t.Fatalf("ordinary users have access: %s", text)
		}
	}
	if err := checkOwner(t.TempDir()); err == nil && !isElevated() {
		t.Fatal("a folder prepared by a normal user was accepted")
	}
	if err := checkOwner(filepath.Join(t.TempDir(), "missing")); err != nil {
		t.Fatal(err)
	}
}
