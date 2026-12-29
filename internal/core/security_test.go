//go:build windows

package core

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/pc-hub/pc-hub/internal/pipe"
	"golang.org/x/sys/windows"
)

func mustWrite(t *testing.T, parts ...string) string {
	t.Helper()
	path := filepath.Join(parts...)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("content of "+path), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPolicyEscapes(t *testing.T) {
	shared, outside := t.TempDir(), t.TempDir()
	inside := mustWrite(t, shared, "sub", "a long file name.txt")
	mustWrite(t, outside, "secret.txt")
	junction := filepath.Join(shared, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	policy := Policy{Mode: AllowSelected, SelectedFolders: []string{shared}}
	if _, err := policy.Resolve(inside); err != nil {
		t.Fatalf("shared file refused: %v", err)
	}
	denied := map[string]string{
		"junction":      filepath.Join(junction, "secret.txt"),
		"outside":       filepath.Join(outside, "secret.txt"),
		"traversal":     shared + `\sub\..\..\` + filepath.Base(outside) + `\secret.txt`,
		"inner dots":    shared + `\sub\..\sub\a long file name.txt`,
		"stream":        inside + ":hidden",
		"data stream":   inside + "::$DATA",
		"trailing dot":  inside + ".",
		"trailing gap":  inside + " ",
		"device path":   `\\?\` + inside,
		"network path":  `\\127.0.0.1\C$\Windows\win.ini`,
		"relative path": "policy.go",
		"sibling":       shared + "x",
	}
	source, _ := windows.UTF16PtrFromString(inside)
	buffer := make([]uint16, 1024)
	if _, err := windows.GetShortPathName(source, &buffer[0], uint32(len(buffer))); err == nil {
		if short := windows.UTF16ToString(buffer); short != inside {
			denied["short name"] = short
		}
	}
	for name, path := range denied {
		if _, err := policy.Resolve(path); err == nil {
			t.Errorf("%s: %s was accepted", name, path)
		}
	}
	listing, err := policy.List(shared, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range listing.Entries {
		if entry.Name == "junction" {
			t.Error("junction was listed")
		}
	}
}

func TestPolicyBlocksBelowBlockedFolders(t *testing.T) {
	root := t.TempDir()
	policy := Policy{Mode: AllowSelected, SelectedFolders: []string{root}}
	for _, parts := range [][]string{{".ssh", "config"}, {"Chrome", "User Data", "Login Data"}, {"tsnet-state", "state"}, {".env.local"}} {
		path := mustWrite(t, append([]string{root}, parts...)...)
		if _, err := policy.Resolve(path); err == nil {
			t.Errorf("%s was accepted", path)
		}
	}
	for _, path := range []string{`C:\Windows\win.ini`, os.Getenv("ProgramData"), os.Getenv("ProgramFiles")} {
		if _, err := (Policy{Mode: AllowAll}).Resolve(path); err == nil {
			t.Errorf("%s was accepted", path)
		}
	}
}

func TestPolicyHidesPrivateFiles(t *testing.T) {
	all := Policy{Mode: AllowAll}
	for _, path := range []string{
		`C:\Windows.old\Windows\System32\config\SAM`, `D:\Windows\System32\config\SAM`, `C:\Users\a\NTUSER.DAT`,
		`C:\Users\a\AppData\Roaming\Thunderbird\Profiles\x\logins.json`, `C:\Users\a\.codex\auth.json`, `C:\Users\a\.codex`,
	} {
		if all.checkResolved(path) == nil {
			t.Errorf("%s was accepted", path)
		}
	}
	for _, path := range []string{`C:\`, `C:\Users\a\Pictures\a.b.jpg`} {
		if err := all.checkResolved(path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	root := t.TempDir() // lies in AppData, which is fine when chosen on purpose
	selected := Policy{Mode: AllowSelected, SelectedFolders: []string{root}}
	if _, err := selected.Resolve(mustWrite(t, root, ".codex", "auth.json")); err == nil {
		t.Error("a file in a dot folder was accepted")
	}
}

func TestSharedFolderReplacedByJunction(t *testing.T) {
	parent, outside := t.TempDir(), t.TempDir()
	mustWrite(t, outside, "secret.txt")
	shared := filepath.Join(parent, "shared")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", shared, outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	policy := Policy{Mode: AllowSelected, SelectedFolders: []string{shared}}
	if roots, _ := policy.Roots(); len(roots) != 0 {
		t.Errorf("shares %v", roots)
	}
	if _, err := policy.Resolve(filepath.Join(outside, "secret.txt")); err == nil {
		t.Error("the junction's target was shared")
	}
}

func TestListPages(t *testing.T) {
	root := t.TempDir()
	for n := range listPageSize + 3 {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("%05d", n)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	policy := Policy{Mode: AllowSelected, SelectedFolders: []string{root}}
	first, err := policy.List(root, "")
	if err != nil || !first.More || len(first.Entries) != listPageSize {
		t.Fatalf("first page: %d entries, more %v, err %v", len(first.Entries), first.More, err)
	}
	second, err := policy.List(root, first.Entries[listPageSize-1].Name)
	if err != nil || second.More || len(second.Entries) != 3 {
		t.Fatalf("second page: %d entries, more %v, err %v", len(second.Entries), second.More, err)
	}
}

// startPipe serves core on a private pipe that the test user may open.
func startPipe(t *testing.T, server *Server) *pipe.Client {
	t.Helper()
	name := fmt.Sprintf(`\\.\pipe\PC-Hub-Test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	listener, err := winio.ListenPipe(name, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go (&PipeServer{Listener: listener, Core: server}).Serve()
	return &pipe.Client{Name: name, Timeout: 10 * time.Second}
}

func TestPipeHandsOverReadOnlyHandle(t *testing.T) {
	root := t.TempDir()
	path := mustWrite(t, root, "photo.jpg")
	secret := mustWrite(t, root, "secret.pem")
	client := startPipe(t, &Server{Policy: &Policy{Mode: AllowSelected, SelectedFolders: []string{root}}})
	file, err := client.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil || string(data) != "content of "+path {
		t.Fatalf("read %q, %v", data, err)
	}
	if _, err := file.WriteString("x"); err == nil {
		t.Fatal("handle accepted a write")
	}
	for _, refused := range []string{secret, root, `C:\Windows\win.ini`} {
		if file, err := client.OpenFile(refused); err != pipe.ErrRefused {
			t.Errorf("%s: file %v, err %v", refused, file, err)
		}
	}
	// A response far above the 64 KiB request limit must still arrive.
	var processes []ProcessInfo
	if err := client.Call("processes", nil, &processes); err != nil || len(processes) == 0 {
		t.Fatalf("%d processes, %v", len(processes), err)
	}
	if err := client.Call("set_policy", map[string]any{"access_mode": "allow_all"}, nil); err == nil {
		t.Fatal("policy could be changed through the pipe")
	}
}

func TestPipeRefusesNormalUser(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs a normal user")
	}
	name := fmt.Sprintf(`\\.\pipe\PC-Hub-ACL-%d`, os.Getpid())
	listener, err := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: PipeSecurityDescriptor})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if connection, err := winio.DialPipe(name, nil); err == nil {
		connection.Close()
		t.Fatal("a normal user connected to the core pipe")
	}
}

func TestClientChecksPipeOwner(t *testing.T) {
	client := startPipe(t, &Server{}) // owned by whoever runs this test
	if err := client.Call("ping", nil, new(string)); err != nil {
		t.Fatal(err)
	}
	client.Owner = NetServiceSID
	if err := client.Call("ping", nil, new(string)); err != pipe.ErrCoreUnavailable {
		t.Fatalf("a pipe of another user answered: %v", err)
	}
}

func TestKillChecksStartTimeAndProtection(t *testing.T) {
	child := exec.Command("ping", "-n", "60", "127.0.0.1")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer child.Process.Kill()
	pid := int32(child.Process.Pid)
	var start int64
	processes, err := ListProcesses()
	if err != nil {
		t.Fatal(err)
	}
	for _, process := range processes {
		if process.PID == pid {
			start = process.StartTimeUnixMS
		}
	}
	if !isCritical(0) {
		t.Error("a process that cannot be checked counts as harmless")
	}
	if err := KillProcess(pid, start+1); err == nil {
		t.Fatal("stale start time was accepted")
	}
	if err := KillProcess(pid, start); err != nil {
		t.Fatalf("valid kill failed: %v", err)
	}
	self := processStartTime(windows.CurrentProcess())
	if err := KillProcess(int32(os.Getpid()), self); err != ErrProtectedProcess {
		t.Fatalf("own process: %v, want protected", err)
	}
	for _, name := range []string{"lsass.exe", "CSRSS.exe", "pc-hub.exe"} {
		if !isProtectedPID(1234, name) {
			t.Errorf("%s is not protected", name)
		}
	}
}

func TestStatusAndAudit(t *testing.T) {
	var audit bytes.Buffer
	server := &Server{Policy: &Policy{Mode: NoFileAccess}, Audit: &audit}
	response := server.Dispatch(pipe.Request{Command: "status"})
	stats, ok := response.Data.(Stats)
	if !ok || stats.RAMTotalBytes == 0 || stats.RAMUsedBytes == 0 || stats.RAMUsedBytes > stats.RAMTotalBytes || stats.CPUPercent > 100 {
		t.Fatalf("stats = %+v", response)
	}
	server.Dispatch(pipe.Request{Command: "kill", Fields: map[string]any{
		"process_id": float64(4), "start_time_unix_ms": float64(1), "confirmed": true, "device_id": "Laptop"}})
	if line := audit.String(); !strings.Contains(line, `"device_id":"Laptop"`) || !strings.Contains(line, `"success":false`) || !strings.HasSuffix(line, "\n") {
		t.Fatalf("audit = %q", line)
	}
}

func TestWatcherReportsChangedFolder(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	server := &Server{Policy: &Policy{Mode: AllowSelected, SelectedFolders: []string{root}}}
	server.Watch()
	deadline := time.Now().Add(10 * time.Second)
	for n := 0; time.Now().Before(deadline); n++ {
		mustWrite(t, sub, fmt.Sprintf("new%d.txt", n))
		time.Sleep(50 * time.Millisecond)
		for _, folder := range server.changes.take().Folders {
			if strings.EqualFold(folder, sub) {
				return
			}
		}
	}
	t.Fatal("change was not reported")
}
