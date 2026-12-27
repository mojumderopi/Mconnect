package logx

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bauthorization\s*[:=]\s*[^\s,;"']+(?:\s+[^\s,;"']+)?`),
	regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`),
	regexp.MustCompile(`(?i)(token|auth_key|api_key)\s*[:=]\s*[^\s,;"']+`),
	regexp.MustCompile(`(?i)(password|secret)\s*[:=]\s*"[^"]*"`),
	regexp.MustCompile(`(?i)(password|secret)\s*[:=]\s*[^\s,;"']+`),
}

type Logger struct {
	mu       sync.Mutex
	file     *os.File
	path     string
	maxBytes int64
	maxFiles int
	size     int64
}

func Open(path string, maxBytes int64, maxFiles int) (*Logger, error) {
	if maxBytes < 1024*1024 || maxFiles < 1 || maxFiles > 10 {
		return nil, fmt.Errorf("invalid log limits")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	return &Logger{file: file, path: path, maxBytes: maxBytes, maxFiles: maxFiles, size: info.Size()}, nil
}

func Redact(text string) string {
	result := text
	for _, pattern := range secretPatterns {
		result = pattern.ReplaceAllString(result, `$1=[REDACTED]`)
	}
	return strings.ReplaceAll(result, "\r", "\\r")
}

func (l *Logger) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	safe := Redact(string(p))
	if l.size+int64(len(safe)) > l.maxBytes {
		if err := l.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := l.file.WriteString(safe)
	l.size += int64(n)
	return n, err
}

func (l *Logger) rotate() error {
	if err := l.file.Close(); err != nil {
		return err
	}
	latest := fmt.Sprintf("%s.%d", l.path, l.maxFiles)
	os.Remove(latest)
	for i := l.maxFiles - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", l.path, i)
		dst := fmt.Sprintf("%s.%d", l.path, i+1)
		os.Rename(src, dst)
	}
	if err := os.Rename(l.path, l.path+".1"); err != nil && !os.IsNotExist(err) {
		return err
	}
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	l.file = file
	l.size = 0
	return nil
}

func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file.Close()
}

var _ io.Writer = (*Logger)(nil)
