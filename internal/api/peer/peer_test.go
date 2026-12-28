//go:build windows

package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/index"
	"github.com/pc-hub/pc-hub/internal/mesh"
	"github.com/pc-hub/pc-hub/internal/store"
)

type policyOpener struct{ core.Policy }

func (o policyOpener) OpenFile(path string) (*os.File, error) {
	file, _, err := o.Open(path)
	return file, err
}

type deniedWhoIs struct{}

func (deniedWhoIs) WhoIsRequest(*http.Request) (mesh.Identity, error) {
	return mesh.Identity{}, mesh.ErrCallerDenied
}

func newIndex(t *testing.T, device string, source index.Source) *index.Indexer {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return index.New(db, device, source)
}

// startPC1 runs a real peer server that shares root.
func startPC1(t *testing.T, root string) (*Handler, *Registry) {
	t.Helper()
	policy := core.Policy{Mode: core.AllowSelected, SelectedFolders: []string{root}}
	files := &Files{Index: newIndex(t, "pc1", policy), Opener: policyOpener{policy}}
	if _, err := files.Index.FullScan(); err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(mesh.NewPairingStore("peer"), testCore{})
	handler.WhoIs, handler.Files = allowedWhoIs{}, files
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	host, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	registry := NewRegistry(&Client{HTTPClient: server.Client(), Port: port},
		func(context.Context, string) (string, error) { return host, nil })
	laptop := newIndex(t, "pc1", nil)
	laptop.PublicKey = "nodekey:pc1"
	registry.Add(laptop, Device{LastSeenMS: 42})
	return handler, registry
}

func TestRegistrySyncsAndReportsRealReachability(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "photo.jpg"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	_, registry := startPC1(t, root)
	if device, _ := registry.Get("pc1"); device.Online || device.LastSeenMS != 42 {
		t.Fatalf("before contact: %+v", device)
	}
	registry.Refresh(context.Background())
	device, _ := registry.Get("pc1")
	if !device.Online || device.RAMTotalBytes != 2 || device.LastSeenMS == 42 {
		t.Fatalf("after contact: %+v", device)
	}
	if records, err := device.index.Search("photo", "", "pc1", 10, 0); err != nil || len(records) != 1 {
		t.Fatalf("records = %v, err = %v", records, err)
	}
	registry.Address = func(context.Context, string) (string, error) { return "", mesh.ErrPeerOffline }
	registry.Refresh(context.Background())
	offline, _ := registry.Get("pc1")
	if offline.Online || offline.LastSeenMS != device.LastSeenMS {
		t.Fatalf("after losing contact: %+v", offline)
	}
	if _, err := registry.Host("pc1"); err == nil {
		t.Fatal("offline device still has a host")
	}
}

func TestFileDownloadAndResume(t *testing.T) {
	root := t.TempDir()
	content := bytes.Repeat([]byte("0123456789abcdef"), 1<<18) // 4 MiB
	path := filepath.Join(root, "page.html")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	handler, registry := startPC1(t, root)
	registry.Refresh(context.Background())
	host, err := registry.Host("pc1")
	if err != nil {
		t.Fatal(err)
	}
	records, _ := handler.Files.Index.Search("page", "", "", 1, 0)
	get := func(id string, header http.Header) (*http.Response, []byte) {
		t.Helper()
		response, err := registry.Client.Forward(context.Background(), host, "/peer/file", url.Values{"id": {id}}, header, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response, data
	}
	response, whole := get(records[0].ID, nil)
	if !bytes.Equal(whole, content) || response.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("got %d bytes as %s", len(whole), response.Header.Get("Content-Type"))
	}
	tag := response.Header.Get("ETag")
	response, rest := get(records[0].ID, http.Header{"Range": {"bytes=1000-"}, "If-Range": {tag}})
	if response.StatusCode != http.StatusPartialContent || !bytes.Equal(rest, content[1000:]) {
		t.Fatalf("resume: %d, %d bytes", response.StatusCode, len(rest))
	}
	if err := os.WriteFile(path, content[:2000], 0600); err != nil {
		t.Fatal(err)
	}
	if response, _ = get(records[0].ID, http.Header{"Range": {"bytes=1000-"}, "If-Range": {tag}}); response.StatusCode != http.StatusOK {
		t.Fatalf("changed file resumed with %d", response.StatusCode)
	}
	for _, id := range []string{"", path, `..\page.html`, strings.Repeat("0", 64)} {
		if response, _ := get(id, nil); response.StatusCode != http.StatusNotFound {
			t.Errorf("id %q gave %d", id, response.StatusCode)
		}
	}
	// Still indexed, but no longer shared: the check at open time refuses.
	handler.Files.Opener = policyOpener{core.Policy{Mode: core.NoFileAccess}}
	if response, _ := get(records[0].ID, nil); response.StatusCode != http.StatusNotFound {
		t.Fatalf("file outside policy gave %d", response.StatusCode)
	}
}

func TestEveryRouteRefusesUnknownCallers(t *testing.T) {
	handler := NewHandler(mesh.NewPairingStore("peer"), testCore{})
	handler.WhoIs = deniedWhoIs{}
	for route, method := range peerRoutes {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, route, nil))
		if response.Code != http.StatusForbidden {
			t.Errorf("%s gave %d", route, response.Code)
		}
	}
}

func TestFloodIsLimited(t *testing.T) {
	handler := NewHandler(mesh.NewPairingStore("peer"), testCore{})
	handler.WhoIs = allowedWhoIs{}
	limited := 0
	for range 50 {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/peer/status", nil))
		if response.Code == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited < 35 {
		t.Fatalf("only %d of 50 requests were limited", limited)
	}
}

type failingTransport struct{ calls int }

func (f *failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.calls++
	return nil, errors.New("network changed")
}

func TestOnlyReadsAreRetried(t *testing.T) {
	for route, want := range map[string]int{"/peer/status": 5, "/peer/kill": 1} {
		transport := &failingTransport{}
		client := &Client{HTTPClient: &http.Client{Transport: transport}}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if _, err := client.Forward(ctx, "pc1", route, nil, nil, map[string]any{}); err == nil {
			t.Fatal("forward succeeded")
		}
		cancel()
		if transport.calls != want {
			t.Errorf("%s was tried %d times, want %d", route, transport.calls, want)
		}
	}
}

func TestWakeUsesOnlinePeersAsRelays(t *testing.T) {
	handler, registry := startPC1(t, t.TempDir())
	var relayed string
	handler.Wake = func(mac string) error { relayed = mac; return nil }
	registry.Refresh(context.Background())
	registry.Add(newIndex(t, "pc2", nil), Device{Status: Status{MACs: []string{"02:00:00:00:00:01"}}})
	err := registry.Wake(context.Background(), "pc2", func(string) error { return errors.New("not on this network") })
	if err != nil || relayed != "02:00:00:00:00:01" {
		t.Fatalf("relayed %q, err %v", relayed, err)
	}
}
