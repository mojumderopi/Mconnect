package peer

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/pc-hub/pc-hub/internal/index"
	"github.com/pc-hub/pc-hub/internal/security"
	"github.com/pc-hub/pc-hub/internal/thumbs"
)

// transferLimit bounds one download. The server's normal write timeout is far
// too short for large files.
const transferLimit = 12 * time.Hour

// Files serves this PC's indexed files. Callers name a file by its ID; the core
// checks policy again when it opens the path stored for that ID.
type Files struct {
	Index  *index.Indexer
	Opener interface {
		OpenFile(path string) (*os.File, error)
	}
	Thumbs *thumbs.Cache
}

func (f *Files) open(id string) (index.Record, *os.File, bool) {
	if f == nil {
		return index.Record{}, nil, false
	}
	record, ok := f.Index.File(f.Index.DeviceID, id)
	if !ok {
		return record, nil, false
	}
	file, err := f.Opener.OpenFile(record.Path)
	return record, file, err == nil
}

// ServeFile streams a file with range support.
func (f *Files) ServeFile(w http.ResponseWriter, r *http.Request, id, previewType string) {
	record, file, ok := f.open(id)
	if !ok {
		writeError(w, http.StatusNotFound, "file_not_found")
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		writeError(w, http.StatusNotFound, "file_not_found")
		return
	}
	AllowLongTransfer(w)
	security.SetFileHeaders(w.Header(), record.Name, previewType)
	// The tag lets an interrupted download resume only if the file is unchanged.
	w.Header().Set("ETag", fmt.Sprintf(`"%x-%x"`, info.ModTime().UnixNano(), info.Size()))
	http.ServeContent(w, r, "", info.ModTime(), file)
}

// AllowLongTransfer lifts the server's write timeout for one response.
func AllowLongTransfer(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(transferLimit))
}

// ServeThumb sends a cached or new thumbnail.
func (f *Files) ServeThumb(w http.ResponseWriter, r *http.Request, id string) {
	if f == nil {
		writeError(w, http.StatusNotFound, "file_not_found")
		return
	}
	record, ok := f.Index.File(f.Index.DeviceID, id)
	if !ok {
		writeError(w, http.StatusNotFound, "file_not_found")
		return
	}
	if !thumbs.Decodable[record.FileType] || record.SizeBytes > thumbs.MaxSourceBytes {
		writeError(w, http.StatusUnsupportedMediaType, "no_thumbnail")
		return
	}
	data, err := f.Thumbs.Make(r.Context(), id, record.ModifiedUnixMS, func() (io.ReadCloser, error) {
		return f.Opener.OpenFile(record.Path)
	})
	if err != nil {
		writeError(w, http.StatusUnsupportedMediaType, "no_thumbnail")
		return
	}
	WriteThumb(w, data)
}

func WriteThumb(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", "image/jpeg")
	_, _ = w.Write(data)
}
