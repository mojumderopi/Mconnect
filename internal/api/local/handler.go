package local

import (
	"encoding/json"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pc-hub/pc-hub/internal/api/peer"
	indexstore "github.com/pc-hub/pc-hub/internal/index"
	"github.com/pc-hub/pc-hub/internal/pipe"
	"github.com/pc-hub/pc-hub/internal/security"
	"github.com/pc-hub/pc-hub/web"
)

var deviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

type PeerTarget struct {
	Host string
}

type Handler struct {
	Guard                *security.LocalGuard
	Peers                map[string]PeerTarget
	PeerClient           *peer.Client
	Core                 pipeCore
	Indexer              *indexstore.Indexer
	mu                   sync.RWMutex
	autoTrimEnabled      bool
	trimThresholdPercent int
}

type pipeCore interface {
	Dispatch(pipe.Request) pipe.Response
}

func NewHandler(guard *security.LocalGuard, peers map[string]PeerTarget, peerClient *peer.Client) *Handler {
	return &Handler{
		Guard:                guard,
		Peers:                peers,
		PeerClient:           peerClient,
		autoTrimEnabled:      false,
		trimThresholdPercent: 85,
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if h.Guard == nil || !h.Guard.CheckHost(r) {
		writeLocalError(w, http.StatusForbidden, "host_denied")
		return
	}
	if r.URL.RequestURI() == "" || len(r.URL.RequestURI()) > 16384 {
		writeLocalError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		return
	}
	if r.URL.Path == "/api/session" {
		h.session(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Header.Get("Origin") != "" && r.Header.Get("Origin") != h.Guard.AllowedOrigin {
			writeLocalError(w, http.StatusForbidden, "origin_denied")
			return
		}
		if !h.Guard.CheckAPI(r) {
			writeLocalError(w, http.StatusForbidden, "session_denied")
			return
		}
		h.api(w, r)
		return
	}
	h.static(w, r)
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}

func (h *Handler) session(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeLocalError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if r.Header.Get("Origin") != "" && r.Header.Get("Origin") != h.Guard.AllowedOrigin {
		writeLocalError(w, http.StatusForbidden, "origin_denied")
		return
	}
	if h.Guard.HasSession(r) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"token": h.Guard.Token})
		return
	}
	token, issued := h.Guard.IssueSession(w)
	if !issued {
		writeLocalError(w, http.StatusConflict, "session_already_created")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"token": token})
}

func (h *Handler) api(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/devices":
		h.devices(w)
	case r.Method == http.MethodGet && r.URL.Path == "/api/search":
		h.search(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/trim-settings":
		h.trimSettings(w, r)
	default:
		h.forwardDevice(w, r)
	}
}

func (h *Handler) devices(w http.ResponseWriter) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	devices := make([]map[string]any, 0, len(h.Peers)+1)
	ramUsed := uint64(0)
	if h.Core != nil {
		result := h.Core.Dispatch(pipe.Request{Command: "processes", Fields: map[string]any{}})
		if result.OK {
			var processes []struct {
				MemoryBytes uint64 `json:"memory_bytes"`
			}
			if payload, err := json.Marshal(result.Data); err == nil {
				_ = json.Unmarshal(payload, &processes)
			}
			for _, process := range processes {
				ramUsed += process.MemoryBytes
			}
		}
	}
	devices = append(devices, map[string]any{
		"id": "laptop", "name": "Laptop", "online": h.Core != nil,
		"ram_used_bytes": ramUsed, "ram_total_bytes": uint64(0),
		"last_seen_unix_ms": time.Now().UnixMilli(),
	})
	for id, target := range h.Peers {
		devices = append(devices, map[string]any{
			"id": id, "name": id, "online": target.Host != "", "last_seen_unix_ms": time.Now().UnixMilli(),
		})
	}
	writeLocalJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

func (h *Handler) search(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.Query().Get("q")) > 256 || len(r.URL.Query().Get("device")) > 128 {
		writeLocalError(w, http.StatusBadRequest, "invalid_search")
		return
	}
	if h.Indexer == nil {
		writeLocalJSON(w, http.StatusOK, map[string]any{"results": []indexstore.Record{}, "offline": []indexstore.Record{}})
		return
	}
	query := r.URL.Query().Get("q")
	typeFilter := r.URL.Query().Get("type")
	deviceID := r.URL.Query().Get("device")
	results, err := h.Indexer.Search(query, typeFilter, deviceID, 500)
	if err != nil {
		writeLocalError(w, http.StatusBadRequest, "invalid_search")
		return
	}
	offline := make([]indexstore.Record, 0)
	for _, record := range results {
		if record.Offline {
			offline = append(offline, record)
		}
	}
	writeLocalJSON(w, http.StatusOK, map[string]any{"results": results, "offline": offline})
}

func (h *Handler) trimSettings(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > 64*1024 {
		writeLocalError(w, http.StatusRequestEntityTooLarge, "body_too_large")
		return
	}
	var settings struct {
		Enabled          bool `json:"enabled"`
		ThresholdPercent int  `json:"threshold_percent"`
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&settings); err != nil {
		writeLocalError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if settings.ThresholdPercent < 50 || settings.ThresholdPercent > 100 {
		writeLocalError(w, http.StatusBadRequest, "invalid_threshold")
		return
	}
	h.mu.Lock()
	h.autoTrimEnabled = settings.Enabled
	h.trimThresholdPercent = settings.ThresholdPercent
	h.mu.Unlock()
	writeLocalJSON(w, http.StatusOK, map[string]any{
		"enabled":           settings.Enabled,
		"threshold_percent": settings.ThresholdPercent,
	})
}

func (h *Handler) forwardCore(w http.ResponseWriter, r *http.Request, routeName string) {
	if h.Core == nil {
		writeLocalError(w, http.StatusServiceUnavailable, "core_unavailable")
		return
	}
	fields := map[string]any{"device_id": "laptop"}
	command := ""
	switch routeName {
	case "processes":
		if r.Method != http.MethodGet {
			writeLocalError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		command = "processes"
	case "trim":
		command = "trim"
	case "kill":
		command = "kill"
	default:
		writeLocalError(w, http.StatusNotFound, "route_not_found")
		return
	}
	if command != "processes" {
		if r.Method != http.MethodPost {
			writeLocalError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if r.ContentLength > 64*1024 {
			writeLocalError(w, http.StatusRequestEntityTooLarge, "body_too_large")
			return
		}
		decoder := json.NewDecoder(io.LimitReader(r.Body, 64*1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&fields); err != nil {
			writeLocalError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		fields["device_id"] = "laptop"
	}
	result := h.Core.Dispatch(pipe.Request{Command: command, Fields: fields})
	status := http.StatusOK
	if !result.OK {
		status = http.StatusForbidden
	}
	writeLocalJSON(w, status, result)
}

func (h *Handler) forwardDevice(w http.ResponseWriter, r *http.Request) {
	parts := splitCleanPath(r.URL.Path)
	if len(parts) != 4 || parts[0] != "api" || parts[1] != "devices" {
		writeLocalError(w, http.StatusNotFound, "route_not_found")
		return
	}
	deviceID := parts[2]
	routeName := parts[3]
	if !deviceIDPattern.MatchString(deviceID) {
		writeLocalError(w, http.StatusBadRequest, "invalid_device")
		return
	}
	if deviceID == "laptop" {
		h.forwardCore(w, r, routeName)
		return
	}
	h.mu.RLock()
	target, exists := h.Peers[deviceID]
	h.mu.RUnlock()
	if !exists {
		writeLocalError(w, http.StatusNotFound, "device_not_found")
		return
	}

	peerRoute := ""
	switch routeName {
	case "thumb":
		peerRoute = "/peer/thumb"
	case "file":
		peerRoute = "/peer/file"
	case "processes":
		peerRoute = "/peer/processes"
	case "trim":
		peerRoute = "/peer/trim"
	case "kill":
		peerRoute = "/peer/kill"
	default:
		writeLocalError(w, http.StatusNotFound, "route_not_found")
		return
	}
	if peerRoute == "/peer/processes" && r.Method != http.MethodGet {
		writeLocalError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if (peerRoute == "/peer/trim" || peerRoute == "/peer/kill") && r.Method != http.MethodPost {
		writeLocalError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if peerRoute == "/peer/thumb" || peerRoute == "/peer/file" {
		if r.Method != http.MethodGet {
			writeLocalError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if len(r.URL.Query().Get("id")) == 0 || len(r.URL.Query().Get("id")) > 128 {
			writeLocalError(w, http.StatusBadRequest, "invalid_file_id")
			return
		}
	}

	var body any
	if r.Method == http.MethodPost {
		if r.ContentLength > 64*1024 {
			writeLocalError(w, http.StatusRequestEntityTooLarge, "body_too_large")
			return
		}
		decoder := json.NewDecoder(io.LimitReader(r.Body, 64*1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil {
			writeLocalError(w, http.StatusBadRequest, "invalid_request")
			return
		}
	}

	if h.PeerClient == nil {
		writeLocalError(w, http.StatusServiceUnavailable, "peer_unavailable")
		return
	}
	response, err := h.PeerClient.Forward(r.Context(), target.Host, peerRoute, r.URL.RawQuery, body)
	if err != nil {
		writeLocalError(w, http.StatusBadGateway, "peer_unavailable")
		return
	}
	defer response.Body.Close()
	for _, header := range []string{"Content-Type", "Content-Length", "Accept-Ranges", "Content-Range"} {
		if value := response.Header.Get(header); value != "" {
			w.Header().Set(header, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(response.Body, 2*1024*1024*1024))
}

func splitCleanPath(value string) []string {
	clean := path.Clean(value)
	return strings.Split(strings.TrimPrefix(clean, "/"), "/")
}

func (h *Handler) static(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeLocalError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	sub, err := web.Files.ReadDir("dist")
	if err != nil || sub == nil {
		writeLocalError(w, http.StatusInternalServerError, "ui_unavailable")
		return
	}
	urlPath := r.URL.Path
	if urlPath == "/" {
		urlPath = "/index.html"
	}
	if strings.HasPrefix(urlPath, "/assets/") {
		urlPath = strings.TrimPrefix(urlPath, "/assets/")
		urlPath = "/dist/" + urlPath
	} else {
		urlPath = "/dist" + urlPath
	}
	data, err := web.Files.ReadFile(strings.TrimPrefix(urlPath, "/"))
	if err != nil {
		writeLocalError(w, http.StatusNotFound, "not_found")
		return
	}
	contentType := "application/octet-stream"
	switch path.Ext(urlPath) {
	case ".html":
		contentType = "text/html; charset=utf-8"
	case ".css":
		contentType = "text/css; charset=utf-8"
	case ".js":
		contentType = "application/javascript; charset=utf-8"
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func writeLocalJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeLocalError(w http.ResponseWriter, status int, code string) {
	writeLocalJSON(w, status, map[string]any{
		"error": map[string]string{"code": code, "message": strings.TrimSpace(code)},
	})
}
