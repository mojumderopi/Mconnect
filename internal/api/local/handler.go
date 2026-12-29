package local

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pc-hub/pc-hub/internal/api/peer"
	indexstore "github.com/pc-hub/pc-hub/internal/index"
	"github.com/pc-hub/pc-hub/internal/pipe"
	"github.com/pc-hub/pc-hub/internal/security"
	"github.com/pc-hub/pc-hub/internal/thumbs"
	"github.com/pc-hub/pc-hub/web"
)

const (
	maxBody       = 64 * 1024
	maxPeerJSON   = 16 << 20
	maxThumbBytes = 1 << 20
)

var deviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// Handler serves the dashboard and its API on the loopback address.
type Handler struct {
	Guard    *security.LocalGuard
	LocalID  string // this PC's device name
	Registry *peer.Registry
	Core     peer.Core
	Files    *peer.Files
	SendWake func(mac string) error
	SaveTrim func(enabled bool, thresholdPercent int) error
	// ScanPaused reports that indexing waits for mains power or a quieter PC.
	ScanPaused func() bool

	mu                   sync.RWMutex
	autoTrimEnabled      bool
	trimThresholdPercent int
}

func NewHandler(guard *security.LocalGuard, localID string, registry *peer.Registry) *Handler {
	return &Handler{
		Guard:                guard,
		LocalID:              localID,
		Registry:             registry,
		trimThresholdPercent: 85,
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if h.Guard == nil || !h.Guard.CheckHost(r) {
		writeLocalError(w, http.StatusForbidden, "host_denied")
		return
	}
	if len(r.URL.RequestURI()) > 16384 {
		writeLocalError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		h.static(w, r)
		return
	}
	if !h.Guard.CheckOrigin(r) {
		writeLocalError(w, http.StatusForbidden, "origin_denied")
		return
	}
	if r.URL.Path == "/api/session" {
		h.session(w, r)
		return
	}
	if !h.Guard.CheckAPI(r) && !h.validTicket(r) {
		writeLocalError(w, http.StatusForbidden, "session_denied")
		return
	}
	h.api(w, r)
}

// validTicket accepts a download ticket for the one file it was issued for.
func (h *Handler) validTicket(r *http.Request) bool {
	parts := splitCleanPath(r.URL.Path)
	return r.Method == http.MethodGet && len(parts) == 4 && parts[1] == "devices" && parts[3] == "file" &&
		h.Guard.CheckTicket(r, parts[2], r.URL.Query().Get("id"))
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}

// session exchanges the one-time code that pc-hub.exe received over the
// owner-only pipe. Reaching this port proves nothing about the caller.
func (h *Handler) session(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeLocalError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if !readBody(w, r, &body) {
		return
	}
	token, ok := h.Guard.SignIn(w, body.Code)
	if !ok {
		writeLocalError(w, http.StatusForbidden, "sign_in_denied")
		return
	}
	writeLocalJSON(w, http.StatusOK, map[string]string{"token": token})
}

// readBody decodes one bounded JSON value and answers the request itself on failure.
func readBody(w http.ResponseWriter, r *http.Request, out any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(out)
	if err == nil {
		if _, extra := decoder.Token(); extra != io.EOF {
			err = errors.New("extra data")
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeLocalError(w, http.StatusRequestEntityTooLarge, "body_too_large")
	} else if err != nil {
		writeLocalError(w, http.StatusBadRequest, "invalid_request")
	}
	return err == nil
}

func (h *Handler) api(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/devices":
		h.devices(w)
	case r.Method == http.MethodGet && r.URL.Path == "/api/search":
		h.search(w, r)
	case r.URL.Path == "/api/trim-settings":
		h.trimSettings(w, r)
	default:
		h.device(w, r)
	}
}

func (h *Handler) devices(w http.ResponseWriter) {
	status, online := peer.ReadStatus(h.Core)
	devices := []peer.Device{{
		ID: h.LocalID, Name: h.LocalID, Online: online, LastSeenMS: time.Now().UnixMilli(), Status: status,
	}}
	writeLocalJSON(w, http.StatusOK, map[string]any{
		"devices":     append(devices, h.Registry.Devices()...),
		"scan_paused": h.ScanPaused != nil && h.ScanPaused(),
	})
}

func (h *Handler) search(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	number := func(name string) int {
		value, err := strconv.Atoi(query.Get(name))
		if query.Get(name) != "" && err != nil {
			return -1
		}
		return value
	}
	limit, offset := number("limit"), number("offset")
	if h.Files == nil {
		writeLocalJSON(w, http.StatusOK, map[string]any{"results": []indexstore.Record{}})
		return
	}
	if limit < 0 || offset < 0 {
		writeLocalError(w, http.StatusBadRequest, "invalid_search")
		return
	}
	results, err := h.Files.Index.Search(query.Get("q"), query.Get("type"), query.Get("device"), limit, offset)
	if err != nil {
		writeLocalError(w, http.StatusBadRequest, "invalid_search")
		return
	}
	offline := map[string]bool{}
	for _, device := range h.Registry.Devices() {
		offline[device.ID] = !device.Online
	}
	for i := range results {
		results[i].Offline = offline[results[i].DeviceID]
	}
	writeLocalJSON(w, http.StatusOK, map[string]any{"results": results})
}

// Trim returns the automatic trim settings.
func (h *Handler) Trim() (enabled bool, thresholdPercent int) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.autoTrimEnabled, h.trimThresholdPercent
}

func (h *Handler) SetTrim(enabled bool, thresholdPercent int) {
	h.mu.Lock()
	h.autoTrimEnabled, h.trimThresholdPercent = enabled, thresholdPercent
	h.mu.Unlock()
}

func (h *Handler) trimSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		var settings struct {
			Enabled          bool `json:"enabled"`
			ThresholdPercent int  `json:"threshold_percent"`
		}
		if !readBody(w, r, &settings) {
			return
		}
		if settings.ThresholdPercent < 50 || settings.ThresholdPercent > 100 {
			writeLocalError(w, http.StatusBadRequest, "invalid_threshold")
			return
		}
		if h.SaveTrim != nil {
			if err := h.SaveTrim(settings.Enabled, settings.ThresholdPercent); err != nil {
				writeLocalError(w, http.StatusInternalServerError, "save_failed")
				return
			}
		}
		h.SetTrim(settings.Enabled, settings.ThresholdPercent)
	default:
		writeLocalError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	enabled, threshold := h.Trim()
	writeLocalJSON(w, http.StatusOK, map[string]any{"enabled": enabled, "threshold_percent": threshold})
}

// deviceRoutes is the allowlist of /api/devices/{device}/{route}, by method.
var deviceRoutes = map[string]string{
	"thumb":     http.MethodGet,
	"file":      http.MethodGet,
	"ticket":    http.MethodGet,
	"processes": http.MethodGet,
	"trim":      http.MethodPost,
	"kill":      http.MethodPost,
	"wake":      http.MethodPost,
}

func (h *Handler) device(w http.ResponseWriter, r *http.Request) {
	parts := splitCleanPath(r.URL.Path)
	if len(parts) != 4 || parts[0] != "api" || parts[1] != "devices" {
		writeLocalError(w, http.StatusNotFound, "route_not_found")
		return
	}
	id, route := parts[2], parts[3]
	method, known := deviceRoutes[route]
	if !known {
		writeLocalError(w, http.StatusNotFound, "route_not_found")
		return
	}
	if r.Method != method {
		writeLocalError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if !deviceIDPattern.MatchString(id) {
		writeLocalError(w, http.StatusBadRequest, "invalid_device")
		return
	}
	if _, paired := h.Registry.Get(id); !paired && id != h.LocalID {
		writeLocalError(w, http.StatusNotFound, "device_not_found")
		return
	}
	switch route {
	case "thumb", "file", "ticket":
		h.file(w, r, id, route)
	case "wake":
		h.wake(w, r, id)
	default:
		h.control(w, r, id, route)
	}
}

// file handles the routes that name an indexed file.
func (h *Handler) file(w http.ResponseWriter, r *http.Request, device, route string) {
	id := r.URL.Query().Get("id")
	if len(id) == 0 || len(id) > 128 {
		writeLocalError(w, http.StatusBadRequest, "invalid_file_id")
		return
	}
	var record indexstore.Record
	found := false
	if h.Files != nil {
		record, found = h.Files.Index.File(device, id)
	}
	if !found {
		writeLocalError(w, http.StatusNotFound, "file_not_found")
		return
	}
	switch route {
	case "ticket":
		writeLocalJSON(w, http.StatusOK, map[string]string{"ticket": h.Guard.DownloadTicket(device, id)})
	case "thumb":
		if device == h.LocalID {
			h.Files.ServeThumb(w, r, id)
		} else {
			h.peerThumb(w, r, record)
		}
	case "file":
		preview := ""
		if r.URL.Query().Get("preview") != "" {
			kind, limit, ok := security.PreviewType(record.Name)
			if !ok {
				writeLocalError(w, http.StatusUnsupportedMediaType, "no_preview")
				return
			}
			if record.SizeBytes > limit {
				writeLocalError(w, http.StatusRequestEntityTooLarge, "preview_too_large")
				return
			}
			preview = kind
		}
		if device == h.LocalID {
			h.Files.ServeFile(w, r, id, preview)
		} else {
			h.peerFile(w, r, record, preview)
		}
	}
}

// forward calls a paired PC and answers the request itself on failure.
func (h *Handler) forward(w http.ResponseWriter, r *http.Request, device, route string, query map[string][]string, body any) *http.Response {
	host, err := h.Registry.Host(device)
	if err != nil {
		writeLocalError(w, http.StatusBadGateway, "peer_unavailable")
		return nil
	}
	response, err := h.Registry.Client.Forward(r.Context(), host, "/peer/"+route, query, r.Header, body)
	if err != nil {
		writeLocalError(w, http.StatusBadGateway, "peer_unavailable")
		return nil
	}
	return response
}

func (h *Handler) peerFile(w http.ResponseWriter, r *http.Request, record indexstore.Record, preview string) {
	response := h.forward(w, r, record.DeviceID, "file", map[string][]string{"id": {record.ID}}, nil)
	if response == nil {
		return
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK, http.StatusPartialContent, http.StatusRequestedRangeNotSatisfiable:
	default:
		writeLocalError(w, http.StatusNotFound, "file_not_found")
		return
	}
	for _, name := range []string{"Content-Length", "Accept-Ranges", "Content-Range", "ETag", "Last-Modified"} {
		if value := response.Header.Get(name); value != "" {
			w.Header().Set(name, value)
		}
	}
	// Decided here, never taken from the other PC.
	security.SetFileHeaders(w.Header(), record.Name, preview)
	peer.AllowLongTransfer(w)
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}

// peerThumb keeps a copy, so photos of a PC that is off still show.
func (h *Handler) peerThumb(w http.ResponseWriter, r *http.Request, record indexstore.Record) {
	if !thumbs.Supports(record.FileType, record.SizeBytes) {
		writeLocalError(w, http.StatusUnsupportedMediaType, "no_thumbnail")
		return
	}
	key := record.ID + "-" + record.DeviceID // another PC may claim the same ID
	if data, cached := h.Files.Thumbs.Get(key, record.ModifiedUnixMS); cached && len(data) > 0 {
		peer.WriteThumb(w, data)
		return
	}
	response := h.forward(w, r, record.DeviceID, "thumb", map[string][]string{"id": {record.ID}}, nil)
	if response == nil {
		return
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxThumbBytes+1))
	if err != nil || response.StatusCode != http.StatusOK || len(data) == 0 || len(data) > maxThumbBytes {
		writeLocalError(w, http.StatusUnsupportedMediaType, "no_thumbnail")
		return
	}
	_ = h.Files.Thumbs.Put(key, record.ModifiedUnixMS, data)
	peer.WriteThumb(w, data)
}

func (h *Handler) wake(w http.ResponseWriter, r *http.Request, device string) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if h.SendWake == nil || h.Registry.Wake(ctx, device, h.SendWake) != nil {
		writeLocalError(w, http.StatusBadGateway, "wake_failed")
		return
	}
	writeLocalJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// control handles process listing, trim and kill.
func (h *Handler) control(w http.ResponseWriter, r *http.Request, device, route string) {
	var fields map[string]any
	if r.Method == http.MethodPost {
		if !readBody(w, r, &fields) {
			return
		}
		if fields == nil {
			writeLocalError(w, http.StatusBadRequest, "invalid_request")
			return
		}
	}
	if device == h.LocalID {
		if h.Core == nil {
			writeLocalError(w, http.StatusServiceUnavailable, "core_unavailable")
			return
		}
		if fields != nil {
			fields["device_id"] = h.LocalID
		}
		result := h.Core.Dispatch(pipe.Request{Command: route, Fields: fields})
		status := http.StatusOK
		if !result.OK {
			status = http.StatusForbidden
		}
		writeLocalJSON(w, status, result)
		return
	}
	var body any
	if fields != nil {
		body = fields
	}
	response := h.forward(w, r, device, route, nil, body)
	if response == nil {
		return
	}
	defer response.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(response.Body, maxPeerJSON))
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
