package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"sync"
	"time"
)

const (
	signInLifetime  = time.Minute
	maxPendingCodes = 16
	cookieName      = "pc_hub_session"
)

// LocalGuard protects the dashboard. Its secrets change on every run.
type LocalGuard struct {
	AllowedHost   string
	AllowedOrigin string
	SessionCookie string
	Token         string
	mu            sync.Mutex
	codes         map[string]time.Time
}

func NewLocalGuard() (*LocalGuard, error) {
	token, err := randomSecret(32)
	if err != nil {
		return nil, err
	}
	cookie, err := randomSecret(32)
	if err != nil {
		return nil, err
	}
	return &LocalGuard{
		AllowedHost:   "127.0.0.1:8080",
		AllowedOrigin: "http://127.0.0.1:8080",
		SessionCookie: cookie,
		Token:         token,
		codes:         make(map[string]time.Time),
	}, nil
}

func randomSecret(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func same(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (g *LocalGuard) CheckHost(r *http.Request) bool {
	return r.Host == g.AllowedHost
}

func (g *LocalGuard) CheckOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	return origin == "" || origin == g.AllowedOrigin
}

func (g *LocalGuard) CheckAPI(r *http.Request) bool {
	return g.CheckHost(r) && g.CheckOrigin(r) && g.hasCookie(r) && same(r.Header.Get("X-PC-Hub-Token"), g.Token)
}

func (g *LocalGuard) hasCookie(r *http.Request) bool {
	cookie, err := r.Cookie(cookieName)
	return err == nil && same(cookie.Value, g.SessionCookie)
}

func (g *LocalGuard) SessionCookieHeader() *http.Cookie {
	return &http.Cookie{
		Name:     cookieName,
		Value:    g.SessionCookie,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	}
}

// NewSignInCode returns a one-time code. It is handed out only through the
// sign-in pipe, which Windows opens for the owning user alone.
func (g *LocalGuard) NewSignInCode() (string, error) {
	code, err := randomSecret(32)
	if err != nil {
		return "", err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for old, expires := range g.codes {
		if now.After(expires) || len(g.codes) >= maxPendingCodes {
			delete(g.codes, old)
		}
	}
	g.codes[code] = now.Add(signInLifetime)
	return code, nil
}

// SignIn exchanges a one-time code for the session cookie and request token.
func (g *LocalGuard) SignIn(w http.ResponseWriter, code string) (string, bool) {
	g.mu.Lock()
	expires, ok := g.codes[code]
	delete(g.codes, code)
	g.mu.Unlock()
	if !ok || time.Now().After(expires) {
		return "", false
	}
	http.SetCookie(w, g.SessionCookieHeader())
	return g.Token, true
}

// DownloadTicket lets the browser's own downloader, which cannot send the token
// header, fetch exactly one file during this run.
func (g *LocalGuard) DownloadTicket(device, id string) string {
	mac := hmac.New(sha256.New, []byte(g.Token))
	mac.Write([]byte(device + "\x00" + id))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (g *LocalGuard) CheckTicket(r *http.Request, device, id string) bool {
	return g.CheckHost(r) && g.CheckOrigin(r) && g.hasCookie(r) &&
		same(r.URL.Query().Get("ticket"), g.DownloadTicket(device, id))
}
