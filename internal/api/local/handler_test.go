package local

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pc-hub/pc-hub/internal/security"
)

func newTestHandler(t *testing.T) *Handler {
	t.Helper()
	guard, err := security.NewLocalGuard("TEST\\User")
	if err != nil {
		t.Fatal(err)
	}
	return NewHandler(guard, map[string]PeerTarget{
		"pc1": {Host: "pc1"},
	}, nil)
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
	sessionRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/session", nil)
	sessionRequest.Host = handler.Guard.AllowedHost
	sessionResponse := httptest.NewRecorder()
	handler.ServeHTTP(sessionResponse, sessionRequest)
	if sessionResponse.Code != http.StatusOK {
		t.Fatalf("session status = %d", sessionResponse.Code)
	}

	deviceRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/devices", nil)
	deviceRequest.Host = handler.Guard.AllowedHost
	deviceRequest.Header.Set("Origin", handler.Guard.AllowedOrigin)
	deviceRequest.Header.Set("X-PC-Hub-Token", handler.Guard.Token)
	cookies := sessionResponse.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("session cookie missing")
	}
	deviceRequest.AddCookie(cookies[0])
	deviceResponse := httptest.NewRecorder()
	handler.ServeHTTP(deviceResponse, deviceRequest)
	if deviceResponse.Code != http.StatusOK {
		t.Fatalf("devices status = %d, want 200", deviceResponse.Code)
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
