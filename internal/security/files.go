package security

import (
	"mime"
	"net/http"
	"path/filepath"
	"strings"
)

const (
	MaxTextPreview  = 1 << 20
	MaxImagePreview = 20 << 20
)

var imagePreviews = map[string]string{
	".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".gif": "image/gif", ".webp": "image/webp",
}

var textPreviews = map[string]bool{
	".txt": true, ".md": true, ".log": true, ".csv": true, ".json": true, ".ini": true, ".yaml": true, ".yml": true,
}

// PreviewType returns the content type and size limit for a safe preview.
// Everything else, HTML and SVG included, can only be downloaded.
func PreviewType(name string) (contentType string, limit int64, ok bool) {
	extension := strings.ToLower(filepath.Ext(name))
	if kind, ok := imagePreviews[extension]; ok {
		return kind, MaxImagePreview, true
	}
	return "text/plain; charset=utf-8", MaxTextPreview, textPreviews[extension]
}

// SetFileHeaders makes sure a browser never runs file content. An empty
// previewType means download.
func SetFileHeaders(header http.Header, name, previewType string) {
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	header.Set("Cache-Control", "private, no-store")
	header.Set("Content-Type", "application/octet-stream")
	disposition := "attachment"
	if previewType != "" {
		header.Set("Content-Type", previewType)
		disposition = "inline"
	}
	header.Set("Content-Disposition", mime.FormatMediaType(disposition, map[string]string{"filename": name}))
}
