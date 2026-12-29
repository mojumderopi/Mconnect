package thumbs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const maxCacheBytes = 512 << 20

var ErrNoThumbnail = errors.New("no thumbnail")

// decodable lists the types the worker understands and whether they are videos.
// Others get a placeholder in the dashboard.
var decodable = map[string]bool{
	"jpg": false, "jpeg": false, "png": false, "gif": false, "webp": false, "heic": false, "heif": false,
	"mp4": true, "mov": true, "mkv": true,
}

// Supports reports whether a file may get a thumbnail. Only images have a size
// limit, because a video is read in parts.
func Supports(fileType string, size int64) bool {
	video, ok := decodable[fileType]
	return ok && (video || size <= MaxSourceBytes)
}

// Cache keeps thumbnails on disk, named by file ID and modified time so an
// edited file never shows its old picture.
type Cache struct {
	Dir   string
	slots chan struct{}
}

func NewCache(dir string) (*Cache, error) {
	return &Cache{Dir: dir, slots: make(chan struct{}, 2)}, os.MkdirAll(dir, 0700)
}

func (c *Cache) path(id string, modified int64) string {
	return filepath.Join(c.Dir, fmt.Sprintf("%s-%d.jpg", id, modified))
}

// Get returns a cached thumbnail. An empty file records an image that failed.
func (c *Cache) Get(id string, modified int64) (data []byte, cached bool) {
	data, err := os.ReadFile(c.path(id, modified))
	return data, err == nil
}

func (c *Cache) Put(id string, modified int64, data []byte) error {
	temporary, err := os.CreateTemp(c.Dir, "new-*")
	if err != nil {
		return err
	}
	_, err = temporary.Write(data)
	if err = errors.Join(err, temporary.Close()); err == nil {
		err = os.Rename(temporary.Name(), c.path(id, modified))
	}
	if err != nil {
		os.Remove(temporary.Name())
	}
	return err
}

// Make returns the thumbnail for a file, creating it from source if needed.
func (c *Cache) Make(ctx context.Context, id string, modified int64, fileType string, source func() (io.ReadCloser, error)) ([]byte, error) {
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	data, cached := c.Get(id, modified)
	if !cached {
		file, err := source()
		if err != nil {
			return nil, err
		}
		defer file.Close()
		data, err = generate(ctx, file, decodable[fileType])
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err // the viewer left or this PC is busy; says nothing about the file
		}
		if err != nil {
			data = nil
		}
		if err := c.Put(id, modified, data); err != nil {
			return nil, err
		}
	}
	if len(data) == 0 {
		return nil, ErrNoThumbnail
	}
	return data, nil
}

// Sweep deletes thumbnails whose file is no longer indexed, then the oldest
// ones above the size limit.
func (c *Cache) Sweep(indexed func(id string) bool) error {
	return c.sweep(indexed, maxCacheBytes)
}

func (c *Cache) sweep(indexed func(id string) bool, limit int64) error {
	entries, err := os.ReadDir(c.Dir)
	if err != nil {
		return err
	}
	var kept []os.FileInfo
	var total int64
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue
		}
		id, _, _ := strings.Cut(entry.Name(), "-")
		if id == "new" && time.Since(info.ModTime()) < time.Hour {
			continue // being written right now
		}
		if !indexed(id) {
			_ = os.Remove(filepath.Join(c.Dir, entry.Name()))
			continue
		}
		kept = append(kept, info)
		total += info.Size()
	}
	slices.SortFunc(kept, func(a, b os.FileInfo) int { return a.ModTime().Compare(b.ModTime()) })
	for _, info := range kept {
		if total <= limit {
			break
		}
		if os.Remove(filepath.Join(c.Dir, info.Name())) == nil {
			total -= info.Size()
		}
	}
	return nil
}
