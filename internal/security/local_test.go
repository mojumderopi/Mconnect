package security

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLocalGuardRejectsWrongHostOriginAndToken(t *testing.T) {
	guard, err := NewLocalGuard()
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
	guard, err := NewLocalGuard()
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

func TestSignInCodeWorksOnce(t *testing.T) {
	guard, err := NewLocalGuard()
	if err != nil {
		t.Fatal(err)
	}
	code, err := guard.NewSignInCode()
	if err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{"", "guess"} {
		if _, ok := guard.SignIn(httptest.NewRecorder(), wrong); ok {
			t.Fatalf("code %q was accepted", wrong)
		}
	}
	if token, ok := guard.SignIn(httptest.NewRecorder(), code); !ok || token != guard.Token {
		t.Fatal("valid code was refused")
	}
	if _, ok := guard.SignIn(httptest.NewRecorder(), code); ok {
		t.Fatal("code worked twice")
	}
	expired, _ := guard.NewSignInCode()
	guard.codes[expired] = time.Now().Add(-time.Second)
	if _, ok := guard.SignIn(httptest.NewRecorder(), expired); ok {
		t.Fatal("expired code was accepted")
	}
}

func TestDownloadTicketCoversOneFile(t *testing.T) {
	guard, err := NewLocalGuard()
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/?ticket="+guard.DownloadTicket("pc1", "a"), nil)
	if guard.CheckTicket(request, "pc1", "a") {
		t.Fatal("ticket worked without the session cookie")
	}
	request.AddCookie(guard.SessionCookieHeader())
	if !guard.CheckTicket(request, "pc1", "a") {
		t.Fatal("valid ticket was refused")
	}
	if guard.CheckTicket(request, "pc1", "b") || guard.CheckTicket(request, "pc2", "a") {
		t.Fatal("ticket covered another file")
	}
}

func TestActiveContentIsOnlyDownloaded(t *testing.T) {
	for _, name := range []string{"page.html", "drawing.SVG", "x.xhtml", "app.js", "a.pdf", "noextension", "photo.jpg.html"} {
		if _, _, ok := PreviewType(name); ok {
			t.Errorf("%s may be previewed", name)
		}
	}
	header := http.Header{}
	SetFileHeaders(header, "évil\"\r\nX-Bad: 1.html", "")
	if header.Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("headers = %v", header)
	}
	if strings.ContainsAny(header.Get("Content-Disposition"), "\r\n") {
		t.Fatal("file name broke out of the header")
	}
}
