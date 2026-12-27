package security

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"os/user"
	"strings"
	"sync"
)

var ErrLocalDenied = errors.New("local request denied")

type LocalGuard struct {
	AllowedHost   string
	AllowedOrigin string
	SessionCookie string
	Token         string
	Owner         string
	mu            sync.Mutex
	sessionIssued bool
}

func NewLocalGuard(owner string) (*LocalGuard, error) {
	if strings.TrimSpace(owner) == "" {
		current, err := user.Current()
		if err != nil {
			return nil, err
		}
		owner = current.Username
	}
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
		Owner:         owner,
	}, nil
}

func randomSecret(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func (g *LocalGuard) CheckHost(r *http.Request) bool {
	return r.Host == g.AllowedHost
}

func (g *LocalGuard) CheckOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	return origin == "" || origin == g.AllowedOrigin
}

func (g *LocalGuard) CheckAPI(r *http.Request) bool {
	if !g.CheckHost(r) {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin != "" && origin != g.AllowedOrigin {
		return false
	}
	if r.Header.Get("X-PC-Hub-Token") != g.Token {
		return false
	}
	cookie, err := r.Cookie("pc_hub_session")
	if err != nil || cookie.Value != g.SessionCookie {
		return false
	}
	return true
}

func (g *LocalGuard) SessionCookieHeader() *http.Cookie {
	return &http.Cookie{
		Name:     "pc_hub_session",
		Value:    g.SessionCookie,
		Path:     "/",
		HttpOnly: true,
		Secure:   false,
		SameSite: http.SameSiteStrictMode,
	}
}

func (g *LocalGuard) IssueSession(w http.ResponseWriter) (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.sessionIssued {
		return "", false
	}
	g.sessionIssued = true
	http.SetCookie(w, g.SessionCookieHeader())
	return g.Token, true
}

func (g *LocalGuard) HasSession(r *http.Request) bool {
	cookie, err := r.Cookie("pc_hub_session")
	return err == nil && cookie.Value == g.SessionCookie
}
