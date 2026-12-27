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
	Core Core
	mu   sync.Mutex
	rate map[string]*bucket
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
	if !h.allow(identity.PublicKey) {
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
		h.trim(w, r, identity)
	case r.Method == http.MethodPost && r.URL.Path == "/peer/kill":
		h.kill(w, r, identity)
	case r.Method == http.MethodGet && r.URL.Path == "/peer/thumb":
		h.notAvailable(w)
	case r.Method == http.MethodGet && r.URL.Path == "/peer/file":
		h.notAvailable(w)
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

func (h *Handler) allow(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	b, ok := h.rate[key]
	if !ok {
		b = &bucket{tokens: 10, last: now}
		h.rate[key] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed
	if b.tokens > 10 {
		b.tokens = 10
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (h *Handler) status(w http.ResponseWriter) {
	response := map[string]any{
		"online":            true,
		"cpu_percent":       0,
		"ram_used_bytes":    uint64(0),
		"ram_total_bytes":   uint64(0),
		"last_seen_unix_ms": time.Now().UnixMilli(),
	}
	if h.Core != nil {
		result := h.Core.Dispatch(pipe.Request{Command: "status", Fields: map[string]any{}})
		response["core"] = result
	}
	writeJSON(w, http.StatusOK, response)
}

func (h *Handler) manifest(w http.ResponseWriter, r *http.Request) {
	since := r.URL.Query().Get("since")
	if len(since) > 64 {
		writeError(w, http.StatusBadRequest, "invalid_since")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"since":   since,
		"changed": []any{},
		"deleted": []any{},
	})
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

func (h *Handler) trim(w http.ResponseWriter, r *http.Request, identity mesh.Identity) {
	if h.Core == nil {
		writeError(w, http.StatusServiceUnavailable, "core_unavailable")
		return
	}
	fields, err := decodeControl(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	fields["device_id"] = identity.ID
	result := h.Core.Dispatch(pipe.Request{Command: "trim", Fields: fields})
	status := http.StatusOK
	if !result.OK {
		status = http.StatusForbidden
	}
	writeJSON(w, status, result)
}

func (h *Handler) kill(w http.ResponseWriter, r *http.Request, identity mesh.Identity) {
	if h.Core == nil {
		writeError(w, http.StatusServiceUnavailable, "core_unavailable")
		return
	}
	fields, err := decodeControl(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	fields["device_id"] = identity.ID
	result := h.Core.Dispatch(pipe.Request{Command: "kill", Fields: fields})
	status := http.StatusOK
	if !result.OK {
		status = http.StatusForbidden
	}
	writeJSON(w, status, result)
}

func (h *Handler) notAvailable(w http.ResponseWriter) {
	writeError(w, http.StatusNotImplemented, "route_not_available")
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
