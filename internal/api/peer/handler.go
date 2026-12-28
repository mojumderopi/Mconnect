package peer

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pc-hub/pc-hub/internal/mesh"
	"github.com/pc-hub/pc-hub/internal/pipe"
)

type Core interface {
	Dispatch(pipe.Request) pipe.Response
}

type Handler struct {
	Pairings *mesh.PairingStore
	WhoIs    interface {
		WhoIsRequest(*http.Request) (mesh.Identity, error)
	}
	Core  Core
	Files *Files                 // nil when this PC shares nothing
	MACs  func() []string        // this PC's wake-up addresses
	Wake  func(mac string) error // sends a wake-up packet on the local network
	mu    sync.Mutex
	rate  map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func NewHandler(pairings *mesh.PairingStore, core Core) *Handler {
	return &Handler{
		Pairings: pairings,
		Core:     core,
		rate:     make(map[string]*bucket),
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")

	if r.URL.RequestURI() == "" || len(r.URL.RequestURI()) > 16384 {
		writeError(w, 414, "request_too_large")
		return
	}
	if r.ContentLength > 64*1024 {
		writeError(w, http.StatusRequestEntityTooLarge, "body_too_large")
		return
	}

	identity, ok := h.checkCaller(r)
	if !ok {
		writeError(w, http.StatusForbidden, "caller_denied")
		return
	}
	// Photo grids and file lists need many small requests; everything else is rare.
	bulk := r.URL.Path == "/peer/thumb" || r.URL.Path == "/peer/file" || r.URL.Path == "/peer/manifest"
	if !h.allow(identity.PublicKey, bulk) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/peer/status":
		h.status(w)
	case r.Method == http.MethodGet && r.URL.Path == "/peer/manifest":
		h.manifest(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/peer/processes":
		h.processes(w)
	case r.Method == http.MethodPost && r.URL.Path == "/peer/trim":
		h.control(w, r, "trim", identity)
	case r.Method == http.MethodPost && r.URL.Path == "/peer/kill":
		h.control(w, r, "kill", identity)
	case r.Method == http.MethodPost && r.URL.Path == "/peer/wake":
		h.wake(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/peer/thumb":
		h.Files.ServeThumb(w, r, r.URL.Query().Get("id"))
	case r.Method == http.MethodGet && r.URL.Path == "/peer/file":
		h.Files.ServeFile(w, r, r.URL.Query().Get("id"), "")
	default:
		writeError(w, http.StatusNotFound, "route_not_found")
	}
}

func (h *Handler) checkCaller(r *http.Request) (mesh.Identity, bool) {
	if h.WhoIs != nil {
		identity, err := h.WhoIs.WhoIsRequest(r)
		return identity, err == nil
	}
	return mesh.Identity{}, false
}

func (h *Handler) allow(key string, bulk bool) bool {
	perSecond, burst := 1.0, 10.0
	if bulk {
		key, perSecond, burst = key+" bulk", 20, 100
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	b, ok := h.rate[key]
	if !ok {
		b = &bucket{tokens: burst, last: now}
		h.rate[key] = b
	}
	b.tokens = min(burst, b.tokens+now.Sub(b.last).Seconds()*perSecond)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (h *Handler) status(w http.ResponseWriter) {
	status, ok := ReadStatus(h.Core)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "core_unavailable")
		return
	}
	if h.MACs != nil {
		status.MACs = h.MACs()
	}
	writeJSON(w, http.StatusOK, status)
}

func (h *Handler) manifest(w http.ResponseWriter, r *http.Request) {
	since, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	if err != nil || since < 0 {
		writeError(w, http.StatusBadRequest, "invalid_since")
		return
	}
	if h.Files == nil {
		writeError(w, http.StatusNotFound, "manifest_unavailable")
		return
	}
	page, err := h.Files.Index.ManifestSince(since)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "manifest_failed")
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (h *Handler) wake(w http.ResponseWriter, r *http.Request) {
	fields, err := decodeControl(r)
	mac, _ := fields["mac"].(string)
	if err != nil || len(fields) != 1 || mac == "" {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if h.Wake == nil || h.Wake(mac) != nil {
		writeError(w, http.StatusBadRequest, "wake_failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) processes(w http.ResponseWriter) {
	if h.Core == nil {
		writeError(w, http.StatusServiceUnavailable, "core_unavailable")
		return
	}
	result := h.Core.Dispatch(pipe.Request{Command: "processes", Fields: map[string]any{}})
	writeJSON(w, http.StatusOK, result)
}

func decodeControl(r *http.Request) (map[string]any, error) {
	if r.Header.Get("Content-Type") != "application/json" {
		return nil, strconv.ErrSyntax
	}
	defer r.Body.Close()
	decoder := json.NewDecoder(io.LimitReader(r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	var fields map[string]any
	if err := decoder.Decode(&fields); err != nil {
		return nil, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, strconv.ErrSyntax
	}
	return fields, nil
}

func (h *Handler) control(w http.ResponseWriter, r *http.Request, command string, identity mesh.Identity) {
	if h.Core == nil {
		writeError(w, http.StatusServiceUnavailable, "core_unavailable")
		return
	}
	fields, err := decodeControl(r)
	if err != nil || fields == nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	fields["device_id"] = identity.ID // the audit log records the verified caller
	result := h.Core.Dispatch(pipe.Request{Command: command, Fields: fields})
	status := http.StatusOK
	if !result.OK {
		status = http.StatusForbidden
	}
	writeJSON(w, status, result)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": strings.TrimSpace(code),
		},
	})
}
