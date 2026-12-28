//go:build windows

package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/pc-hub/pc-hub/internal/config"
	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/pipe"
	"github.com/pc-hub/pc-hub/internal/thumbs"
	"golang.org/x/sys/windows"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == thumbs.WorkerArg {
		if thumbs.RunWorker(os.Stdin, os.Stdout) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestScanGap(t *testing.T) {
	for scan, want := range map[time.Duration]time.Duration{
		time.Second: 2 * time.Hour, 3 * time.Minute: 5 * time.Hour, time.Hour: 12 * time.Hour,
	} {
		if got := scanGap(scan); got != want {
			t.Errorf("scan of %s waits %s, want %s", scan, got, want)
		}
	}
}

func TestShouldTrim(t *testing.T) {
	stats := core.Stats{RAMUsedBytes: 85, RAMTotalBytes: 100}
	if !shouldTrim(stats, 85) || shouldTrim(stats, 86) || shouldTrim(core.Stats{}, 50) {
		t.Fatal("wrong trim decision")
	}
}

func TestMagicPacket(t *testing.T) {
	packet, err := magicPacket("02:00:00:00:00:01")
	if err != nil || len(packet) != 102 || !bytes.HasSuffix(packet, []byte{2, 0, 0, 0, 0, 1}) {
		t.Fatalf("packet = %x, err = %v", packet, err)
	}
	for _, bad := range []string{"", "02:00", "02:00:00:00:00:00:00:01", "x"} {
		if _, err := magicPacket(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// TestServiceEndToEnd runs the core and the network service together over real
// pipes, signs in as the owner, and finds, previews and thumbnails a photo.
func TestServiceEndToEnd(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	shared, dataDir := t.TempDir(), t.TempDir()
	suffix := fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano())
	corePipe, signInPipe := `\\.\pipe\PC-Hub-E2E-Core-`+suffix, `\\.\pipe\PC-Hub-E2E-SignIn-`+suffix

	policy := core.Policy{Mode: core.AllowSelected, SelectedFolders: []string{shared}}
	coreServer := &core.Server{Policy: &policy}
	coreServer.Watch()
	coreListener, err := winio.ListenPipe(corePipe, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer coreListener.Close()
	go (&core.PipeServer{Listener: coreListener, Core: coreServer}).Serve()

	cfg := config.Config{
		Device: config.Device{Name: "Laptop", Role: "controller"}, OwnerSID: user.User.Sid.String(),
		AccessMode: "allow_selected", SelectedFolders: []string{shared}, DataDir: dataDir,
		AutomaticTrim: config.AutomaticTrim{ThresholdPercent: 85}, Log: config.Log{MaxBytes: 1 << 20, MaxFiles: 1},
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() {
		stopped <- Run(ctx, cfg, Options{CorePipe: corePipe, SignInPipe: signInPipe, Listen: "127.0.0.1:0", NoTailnet: true})
	}()
	defer func() {
		cancel()
		if err := <-stopped; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()

	var link struct{ URL string }
	signIn := &pipe.Client{Name: signInPipe, Timeout: 10 * time.Second}
	for range 100 {
		if err = signIn.Call("sign_in", nil, &link); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	base, code, _ := strings.Cut(link.URL, "/#")
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, Timeout: 30 * time.Second}
	response, err := browser.Post(base+"/api/session", "application/json", strings.NewReader(`{"code":"`+code+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	var session struct{ Token string }
	_ = json.NewDecoder(response.Body).Decode(&session)
	response.Body.Close()
	get := func(path string) (int, []byte) {
		t.Helper()
		request, _ := http.NewRequest(http.MethodGet, base+path, nil)
		request.Header.Set("X-PC-Hub-Token", session.Token)
		response, err := browser.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var body bytes.Buffer
		_, _ = body.ReadFrom(response.Body)
		return response.StatusCode, body.Bytes()
	}

	// Added while running, so either the first scan or the watcher must find it.
	time.Sleep(time.Second)
	var photo bytes.Buffer
	if err := jpeg.Encode(&photo, image.NewRGBA(image.Rect(0, 0, 1000, 500)), nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shared, "holiday.jpg"), photo.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shared, "secret.pem"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	var found struct {
		Results []struct{ ID, Name string }
	}
	for range 100 {
		status, body := get("/api/search?type=photo")
		if status != http.StatusOK {
			t.Fatalf("search gave %d %s", status, body)
		}
		if _ = json.Unmarshal(body, &found); len(found.Results) > 0 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if len(found.Results) != 1 || found.Results[0].Name != "holiday.jpg" {
		t.Fatalf("results = %+v", found.Results)
	}
	id := found.Results[0].ID
	if status, body := get("/api/devices/Laptop/file?preview=1&id=" + id); status != http.StatusOK || !bytes.Equal(body, photo.Bytes()) {
		t.Fatalf("preview gave %d, %d bytes", status, len(body))
	}
	status, body := get("/api/devices/Laptop/thumb?id=" + id)
	if thumb, err := jpeg.Decode(bytes.NewReader(body)); status != http.StatusOK || err != nil || thumb.Bounds().Dx() != 320 {
		t.Fatalf("thumbnail gave %d, err %v", status, err)
	}
	if _, body := get("/api/search?q=secret"); bytes.Contains(body, []byte("secret.pem")) {
		t.Fatal("blocked file was indexed")
	}
	if _, body := get("/api/devices"); !bytes.Contains(body, []byte(`"online":true`)) {
		t.Fatalf("devices = %s", body)
	}
}
