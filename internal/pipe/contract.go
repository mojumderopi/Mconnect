package pipe

import "errors"

const (
	MaxRequestBytes       = 64 * 1024
	MaxResponseBytes      = 16 * 1024 * 1024
	MaxPathBytes          = 32767
	MaxFileIDLength       = 128
	MaxFolders            = 1024
	RequestTimeoutSeconds = 5
	OpenTimeoutSeconds    = 30
)

var (
	ErrUnknownCommand = errors.New("unknown pipe command")
	ErrInvalidRequest = errors.New("invalid pipe request")
)

type Request struct {
	Command string         `json:"command"`
	Fields  map[string]any `json:"fields"`
}

type Response struct {
	OK    bool   `json:"ok"`
	Data  any    `json:"data,omitempty"`
	Error string `json:"error,omitempty"`
}

type KillFields struct {
	ProcessID       int32  `json:"process_id"`
	StartTimeUnixMS int64  `json:"start_time_unix_ms"`
	Confirmed       bool   `json:"confirmed"`
	DeviceID        string `json:"device_id"`
}
