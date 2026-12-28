package peer

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pc-hub/pc-hub/internal/mesh"
	"github.com/pc-hub/pc-hub/internal/pipe"
)

type allowedWhoIs struct{}

func (allowedWhoIs) WhoIsRequest(*http.Request) (mesh.Identity, error) {
	return mesh.Identity{ID: "Laptop", Name: "Laptop", Role: "controller", PublicKey: "nodekey:test", Tagged: true}, nil
}

type testCore struct{}

func (testCore) Dispatch(request pipe.Request) pipe.Response {
	switch request.Command {
	case "status":
		return pipe.Response{OK: true, Data: map[string]any{"cpu_percent": 5, "ram_used_bytes": 1, "ram_total_bytes": 2}}
	case "processes":
		return pipe.Response{OK: true, Data: []any{}}
	case "trim":
		if request.Fields["confirmed"] == true {
			return pipe.Response{OK: true}
		}
	case "kill":
		if request.Fields["confirmed"] == true {
			return pipe.Response{OK: true}
		}
	}
	return pipe.Response{OK: false, Error: "refused"}
}

func TestPeerHandlerRejectsUnknownRoute(t *testing.T) {
	handler := NewHandler(mesh.NewPairingStore("peer"), testCore{})
	handler.WhoIs = allowedWhoIs{}
	request := httptest.NewRequest(http.MethodGet, "/peer/not-real", nil)
	request.RemoteAddr = "100.64.0.2:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", response.Code)
	}
}

func TestPeerHandlerStatusAndProcesses(t *testing.T) {
	handler := NewHandler(mesh.NewPairingStore("peer"), testCore{})
	handler.WhoIs = allowedWhoIs{}

	for _, path := range []string{"/peer/status", "/peer/processes"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, response.Code)
		}
	}
}

func TestPeerHandlerTrimRequiresConfirmation(t *testing.T) {
	handler := NewHandler(mesh.NewPairingStore("peer"), testCore{})
	handler.WhoIs = allowedWhoIs{}
	body := `{"process_id":1234,"confirmed":false}`
	request := httptest.NewRequest(http.MethodPost, "/peer/trim", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
}
