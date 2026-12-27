package logx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	text := `authorization=Bearer abc token: xyz password="secret"`
	result := Redact(text)
	for _, secret := range []string{"Bearer abc", "xyz", "secret"} {
		if strings.Contains(result, secret) {
			t.Fatalf("secret %q remained in %q", secret, result)
		}
	}
	if !strings.Contains(result, "[REDACTED]") {
		t.Fatalf("redaction marker missing: %q", result)
	}
}

func TestRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pc-hub.log")
	logger, err := Open(path, 1024*1024, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	if _, err := logger.Write([]byte(strings.Repeat("x", 1024*1024+1))); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("active log missing: %v", err)
	}
}
