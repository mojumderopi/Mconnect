package security

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLocalGuardRejectsWrongHostOriginAndToken(t *testing.T) {
	guard, err := NewLocalGuard("TEST\\User")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/devices", nil)
	request.Host = "evil.example"
	if guard.CheckHost(request) {
		t.Fatal("wrong Host was accepted")
	}

	request.Host = guard.AllowedHost
	request.Header.Set("Origin", "https://evil.example")
	if guard.CheckOrigin(request) {
		t.Fatal("wrong Origin was accepted")
	}
	if guard.CheckAPI(request) {
		t.Fatal("API request was accepted without token and cookie")
	}
}

func TestLocalGuardAcceptsSession(t *testing.T) {
	guard, err := NewLocalGuard("TEST\\User")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/devices", nil)
	request.Host = guard.AllowedHost
	request.Header.Set("Origin", guard.AllowedOrigin)
	request.Header.Set("X-PC-Hub-Token", guard.Token)
	request.AddCookie(guard.SessionCookieHeader())
	if !guard.CheckAPI(request) {
		t.Fatal("valid session was rejected")
	}
}
