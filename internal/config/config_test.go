package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeConfig(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func validConfig() string {
	return `{
		"device":{"name":"Laptop","role":"controller"},
		"listen":"127.0.0.1:8080",
		"access_mode":"allow_selected",
		"selected_folders":["C:\\\\Users"],
		"tailnet":{"hostname":"pc-hub-laptop","log_upload":false,"pinned_device_keys":{}},
		"automatic_trim":{"enabled":false,"threshold_percent":85},
		"data_dir":"C:\\\\ProgramData\\\\PCHub",
		"log":{"max_bytes":10485760,"max_files":3}
	}`
}

func TestLoadValidConfig(t *testing.T) {
	cfg, err := Load(writeConfig(t, validConfig()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Device.Name != "Laptop" {
		t.Fatalf("unexpected device name: %q", cfg.Device.Name)
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	text := validConfig()
	text = text[:len(text)-1] + `,"unknown":true}`
	if _, err := Load(writeConfig(t, text)); err == nil {
		t.Fatal("unknown field was accepted")
	}
}

func TestLoadRejectsNetworkListen(t *testing.T) {
	path := writeConfig(t, `{
		"device":{"name":"Laptop","role":"controller"},
		"listen":"0.0.0.0:8080",
		"access_mode":"no_file_access",
		"selected_folders":[] ,
		"tailnet":{"hostname":"pc-hub-laptop","log_upload":false,"pinned_device_keys":{}},
		"automatic_trim":{"enabled":false,"threshold_percent":85},
		"data_dir":"C:\\\\ProgramData\\\\PCHub",
		"log":{"max_bytes":10485760,"max_files":3}
	}`)
	if _, err := Load(path); err == nil {
		t.Fatal("network listen was accepted")
	}
}
