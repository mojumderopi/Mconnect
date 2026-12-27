package core

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pc-hub/pc-hub/internal/pipe"
)

func TestServerPingAndStatus(t *testing.T) {
	server := &Server{Policy: &Policy{Mode: NoFileAccess}}
	for _, command := range []string{"ping", "status", "processes"} {
		response := server.Dispatch(pipe.Request{Command: command, Fields: map[string]any{}})
		if command == "ping" && !response.OK {
			t.Fatalf("ping failed: %s", response.Error)
		}
		if command == "status" && !response.OK {
			t.Fatalf("status failed: %s", response.Error)
		}
	}
}

func TestServerOpenFileIsReadOnlyAndPolicyChecked(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "photo.jpg")
	if err := os.WriteFile(path, []byte("photo"), 0600); err != nil {
		t.Fatal(err)
	}
	server := &Server{Policy: &Policy{Mode: AllowSelected, SelectedFolders: []string{dir}}}
	file, err := server.openFile(path)
	if err != nil {
		t.Fatalf("openFile: %v", err)
	}
	defer file.Close()
	if _, err := file.Write([]byte("x")); err == nil {
		t.Fatal("read-only file handle accepted a write")
	}

	server.Policy = &Policy{Mode: NoFileAccess}
	if _, err := server.openFile(path); err == nil {
		t.Fatal("file opened after file access was disabled")
	}
}

func TestServerRejectsUnconfirmedTrimAndKill(t *testing.T) {
	server := &Server{Policy: &Policy{Mode: NoFileAccess}}
	trim := server.Dispatch(pipe.Request{
		Command: "trim",
		Fields:  map[string]any{"process_id": float64(1234), "confirmed": false, "device_id": "Laptop"},
	})
	if trim.OK {
		t.Fatal("unconfirmed trim was accepted")
	}
	kill := server.Dispatch(pipe.Request{
		Command: "kill",
		Fields: map[string]any{
			"process_id":         float64(1234),
			"start_time_unix_ms": float64(123),
			"confirmed":          false,
			"device_id":          "Laptop",
		},
	})
	if kill.OK {
		t.Fatal("unconfirmed kill was accepted")
	}
}
