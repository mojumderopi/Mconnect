package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

var ErrInvalidConfig = errors.New("invalid configuration")

type Config struct {
	Device          Device        `json:"device"`
	Listen          string        `json:"listen"`
	AccessMode      string        `json:"access_mode"`
	SelectedFolders []string      `json:"selected_folders"`
	Tailnet         Tailnet       `json:"tailnet"`
	AutomaticTrim   AutomaticTrim `json:"automatic_trim"`
	DataDir         string        `json:"data_dir"`
	Log             Log           `json:"log"`
}

type Device struct {
	Name string `json:"name"`
	Role string `json:"role"`
}

type Tailnet struct {
	Hostname         string            `json:"hostname"`
	LogUpload        bool              `json:"log_upload"`
	PinnedDeviceKeys map[string]string `json:"pinned_device_keys"`
}

type AutomaticTrim struct {
	Enabled          bool `json:"enabled"`
	ThresholdPercent int  `json:"threshold_percent"`
}

type Log struct {
	MaxBytes int64 `json:"max_bytes"`
	MaxFiles int   `json:"max_files"`
}

func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}

	var cfg Config
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	if err := ensureNoTrailingJSON(decoder); err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	return cfg, nil
}

func ensureNoTrailingJSON(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func (c Config) Validate() error {
	if c.Device.Name == "" || len(c.Device.Name) > 128 {
		return errors.New("device.name must contain 1-128 characters")
	}
	if c.Device.Role != "controller" && c.Device.Role != "peer" {
		return errors.New("device.role must be controller or peer")
	}
	if c.Listen != "127.0.0.1:8080" {
		return errors.New("listen must be 127.0.0.1:8080")
	}
	switch c.AccessMode {
	case "allow_all", "allow_selected", "no_file_access":
	default:
		return errors.New("invalid access_mode")
	}
	if c.AccessMode == "allow_selected" && c.SelectedFolders == nil {
		return errors.New("selected_folders is required")
	}
	if len(c.SelectedFolders) > 1024 {
		return errors.New("too many selected folders")
	}
	for _, folder := range c.SelectedFolders {
		if folder == "" || len(folder) > 32767 {
			return errors.New("invalid selected folder")
		}
	}
	if c.Tailnet.Hostname == "" || len(c.Tailnet.Hostname) > 63 {
		return errors.New("tailnet.hostname is invalid")
	}
	if c.Tailnet.LogUpload {
		return errors.New("tailnet.log_upload must be false")
	}
	if c.Tailnet.PinnedDeviceKeys == nil {
		return errors.New("pinned_device_keys is required")
	}
	if c.AutomaticTrim.ThresholdPercent < 50 || c.AutomaticTrim.ThresholdPercent > 100 {
		if c.AutomaticTrim.Enabled {
			return errors.New("automatic_trim threshold must be 50-100")
		}
	}
	if c.DataDir == "" || len(c.DataDir) > 32767 {
		return errors.New("data_dir is invalid")
	}
	if c.Log.MaxBytes < 1024*1024 || c.Log.MaxBytes > 100*1024*1024 {
		return errors.New("log.max_bytes must be 1-100 MiB")
	}
	if c.Log.MaxFiles < 1 || c.Log.MaxFiles > 10 {
		return errors.New("log.max_files must be 1-10")
	}
	return nil
}
