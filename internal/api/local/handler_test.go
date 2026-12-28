//go:build windows

package local

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pc-hub/pc-hub/internal/api/peer"
	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/index"
	"github.com/pc-hub/pc-hub/internal/mesh"
	"github.com/pc-hub/pc-hub/internal/pipe"
	"github.com/pc-hub/pc-hub/internal/security"
	"github.com/pc-hub/pc-hub/internal/store"
	"github.com/pc-hub/pc-hub/internal/thumbs"
)

func newTestHandler(t *testing.T) *Handler {
	t.Helper()
	guard, err := security.NewLocalGuard()
	if err != nil {
		t.Fatal(err)
	}
	client := &peer.Client{HTTPClient: http.DefaultClient}
	registry := peer.NewRegistry(client, func(context.Context, string) (string, error) {
		return "", peer.ErrPeerUnavailable
	})
	return NewHandler(guard, "Laptop", registry)
}

// call sends a request as the signed-in dashboard would.
func call(handler *Handler, method, target, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "http://127.0.0.1:8080"+target, strings.NewReader(body))
	request.Header.Set("Origin", handler.Guard.AllowedOrigin)
	request.Header.Set("X-PC-Hub-Token", handler.Guard.Token)
	request.AddCookie(handler.Guard.SessionCookieHeader())
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestLocalHandlerRejectsWrongHost(t *testing.T) {
	handler := newTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "http://evil.example/", nil)
	request.Host = "evil.example"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
}

func TestLocalHandlerHostileOriginFails(t *testing.T) {
	handler := newTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/devices", nil)
	request.Host = handler.Guard.AllowedHost
	request.Header.Set("Origin", "https://evil.example")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
}

func TestLocalHandlerSessionAndDevices(t *testing.T) {
	handler := newTestHandler(t)
	signIn := func(method, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "http://127.0.0.1:8080/api/session", strings.NewReader(body))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	// Another local process or Windows user can reach the port but has no code.
	for _, response := range []*httptest.ResponseRecorder{
		signIn(http.MethodGet, ""), signIn(http.MethodPost, `{}`), signIn(http.MethodPost, `{"code":"guess"}`),
	} {
		if response.Code == http.StatusOK || len(response.Result().Cookies()) != 0 ||
			strings.Contains(response.Body.String(), handler.Guard.Token) {
			t.Fatalf("session given without a code: %d %s", response.Code, response.Body)
		}
	}
	code, err := handler.Guard.NewSignInCode()
	if err != nil {
		t.Fatal(err)
	}
	session := signIn(http.MethodPost, `{"code":"`+code+`"}`)
	if session.Code != http.StatusOK || len(session.Result().Cookies()) != 1 {
		t.Fatalf("session status = %d", session.Code)
	}
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/devices", nil)
	request.AddCookie(session.Result().Cookies()[0])
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("cookie without token gave %d", response.Code)
	}
	request.Header.Set("X-PC-Hub-Token", handler.Guard.Token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("devices status = %d, want 200", response.Code)
	}
}

func TestLocalHandlerStrictCSP(t *testing.T) {
	handler := newTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	request.Host = handler.Guard.AllowedHost
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	csp := response.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "'unsafe-inline'") {
		t.Fatalf("unsafe CSP: %q", csp)
	}
}

func TestTrimSettingsRejectsInvalidThreshold(t *testing.T) {
	handler := newTestHandler(t)
	response := call(handler, http.MethodPost, "/api/trim-settings", `{"enabled":true,"threshold_percent":20}`)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.Code)
	}
}

func TestTrimSettingsDefaultsOff(t *testing.T) {
	handler := newTestHandler(t)
	if handler.autoTrimEnabled {
		t.Fatal("automatic trim must default off")
	}
	if handler.trimThresholdPercent != 85 {
		t.Fatalf("default threshold = %d, want 85", handler.trimThresholdPercent)
	}
}

func TestTrimSettingsAreSavedAndReturned(t *testing.T) {
	handler := newTestHandler(t)
	saved := 0
	handler.SaveTrim = func(enabled bool, threshold int) error { saved = threshold; return nil }
	call(handler, http.MethodPost, "/api/trim-settings", `{"enabled":true,"threshold_percent":70}`)
	response := call(handler, http.MethodGet, "/api/trim-settings", "")
	if saved != 70 || !strings.Contains(response.Body.String(), `"enabled":true,"threshold_percent":70`) {
		t.Fatalf("saved %d, returned %s", saved, response.Body)
	}
}

type policyOpener struct{ core.Policy }

func (o policyOpener) OpenFile(path string) (*os.File, error) {
	file, _, err := o.Open(path)
	return file, err
}

// withFiles gives the Laptop one shared folder and pairs a PC1 that shares another.
func withFiles(t *testing.T, laptopFiles, pc1Files map[string]string) (*Handler, *peer.Files) {
	t.Helper()
	share := func(device string, contents map[string]string) *peer.Files {
		root := t.TempDir()
		for name, content := range contents {
			if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		db, err := store.Open(filepath.Join(t.TempDir(), "index.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		cache, err := thumbs.NewCache(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		policy := core.Policy{Mode: core.AllowSelected, SelectedFolders: []string{root}}
		files := &peer.Files{Index: index.New(db, device, policy), Opener: policyOpener{policy}, Thumbs: cache}
		if _, err := files.Index.FullScan(); err != nil {
			t.Fatal(err)
		}
		return files
	}
	handler := newTestHandler(t)
	handler.Files = share("Laptop", laptopFiles)
	pc1 := share("pc1", pc1Files)

	remote := peer.NewHandler(mesh.NewPairingStore("peer"), okCore{})
	remote.WhoIs, remote.Files = laptopCaller{}, pc1
	server := httptest.NewServer(remote)
	t.Cleanup(server.Close)
	host, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	handler.Registry.Client = &peer.Client{HTTPClient: server.Client(), Port: port}
	handler.Registry.Address = func(context.Context, string) (string, error) { return host, nil }
	copyOfPC1 := index.New(handler.Files.Index.DB, "pc1", nil)
	copyOfPC1.PublicKey = "nodekey:pc1"
	handler.Registry.Add(copyOfPC1, peer.Device{})
	handler.Registry.Refresh(context.Background())
	return handler, pc1
}

type okCore struct{}

func (okCore) Dispatch(pipe.Request) pipe.Response {
	return pipe.Response{OK: true, Data: map[string]any{}}
}

type laptopCaller struct{}

func (laptopCaller) WhoIsRequest(*http.Request) (mesh.Identity, error) {
	return mesh.Identity{ID: "Laptop", Role: "controller", PublicKey: "k", Tagged: true}, nil
}

func fileURL(t *testing.T, files *peer.Files, name string) string {
	t.Helper()
	records, err := files.Index.Search(name, "", files.Index.DeviceID, 1, 0)
	if err != nil || len(records) != 1 {
		t.Fatalf("%s: %v %v", name, records, err)
	}
	return "/api/devices/" + files.Index.DeviceID + "/file?id=" + records[0].ID
}

func TestFilesAreSafeInTheBrowser(t *testing.T) {
	contents := map[string]string{"page.html": "<script>1</script>", "drawing.svg": "<svg/>", "note.txt": "hello", "big.txt": strings.Repeat("x", security.MaxTextPreview+1)}
	handler, pc1 := withFiles(t, contents, contents)
	for _, files := range []*peer.Files{handler.Files, pc1} {
		for _, name := range []string{"page.html", "drawing.svg"} {
			target := fileURL(t, files, name)
			response := call(handler, http.MethodGet, target, "")
			if response.Code != http.StatusOK || response.Body.String() != contents[name] ||
				response.Header().Get("Content-Type") != "application/octet-stream" ||
				!strings.HasPrefix(response.Header().Get("Content-Disposition"), "attachment") ||
				!strings.HasPrefix(response.Header().Get("Content-Security-Policy"), "sandbox") {
				t.Errorf("%s: %d %v", name, response.Code, response.Header())
			}
			if response := call(handler, http.MethodGet, target+"&preview=1", ""); response.Code != http.StatusUnsupportedMediaType {
				t.Errorf("%s preview gave %d", name, response.Code)
			}
		}
		response := call(handler, http.MethodGet, fileURL(t, files, "note")+"&preview=1", "")
		if response.Code != http.StatusOK || response.Body.String() != "hello" || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") {
			t.Errorf("text preview: %d %q %v", response.Code, response.Body, response.Header())
		}
		if response := call(handler, http.MethodGet, fileURL(t, files, "big")+"&preview=1", ""); response.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("large preview gave %d", response.Code)
		}
	}
	for _, target := range []string{
		`/api/devices/pc1/file?id=C:%5CWindows%5Cwin.ini`,
		`/api/devices/pc1/file?path=C:%5CWindows%5Cwin.ini`,
		`/api/devices/pc1/file?id=..%5C..%5Csecret.txt`,
		strings.Replace(fileURL(t, handler.Files, "note"), "Laptop", "pc1", 1),
		"/api/devices/pc9/file?id=" + strings.Repeat("0", 64),
	} {
		if response := call(handler, http.MethodGet, target, ""); response.Code < 400 {
			t.Errorf("%s gave %d", target, response.Code)
		}
	}
}

func TestDownloadTicketRoute(t *testing.T) {
	handler, pc1 := withFiles(t, nil, map[string]string{"a.bin": "0123456789", "b.bin": "other"})
	target := fileURL(t, pc1, "a.bin")
	issued := call(handler, http.MethodGet, strings.Replace(target, "/file", "/ticket", 1), "")
	var body struct{ Ticket string }
	if err := json.Unmarshal(issued.Body.Bytes(), &body); err != nil || body.Ticket == "" {
		t.Fatalf("ticket: %s", issued.Body)
	}
	download := func(target string, cookie bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+target+"&ticket="+body.Ticket, nil)
		request.Header.Set("Range", "bytes=4-")
		if cookie {
			request.AddCookie(handler.Guard.SessionCookieHeader())
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	if response := download(target, true); response.Code != http.StatusPartialContent || response.Body.String() != "456789" {
		t.Fatalf("resume through the Laptop: %d %q", response.Code, response.Body)
	}
	if response := download(target, false); response.Code != http.StatusForbidden {
		t.Fatalf("ticket without cookie gave %d", response.Code)
	}
	if response := download(fileURL(t, pc1, "b.bin"), true); response.Code != http.StatusForbidden {
		t.Fatalf("ticket for another file gave %d", response.Code)
	}
}

func TestSearchMarksOfflineDevices(t *testing.T) {
	handler, _ := withFiles(t, map[string]string{"mine.txt": "1"}, map[string]string{"theirs.txt": "2"})
	if body := call(handler, http.MethodGet, "/api/search?q=theirs", "").Body.String(); !strings.Contains(body, `"offline":false`) {
		t.Fatalf("online: %s", body)
	}
	handler.Registry.Address = func(context.Context, string) (string, error) { return "", peer.ErrPeerUnavailable }
	handler.Registry.Refresh(context.Background())
	if body := call(handler, http.MethodGet, "/api/search?q=theirs", "").Body.String(); !strings.Contains(body, `"offline":true`) {
		t.Fatalf("offline: %s", body)
	}
	if body := call(handler, http.MethodGet, "/api/search?q=mine", "").Body.String(); !strings.Contains(body, `"offline":false`) {
		t.Fatalf("own file: %s", body)
	}
	if body := call(handler, http.MethodGet, "/api/devices", "").Body.String(); !strings.Contains(body, `"online":false`) {
		t.Fatalf("devices: %s", body)
	}
}
