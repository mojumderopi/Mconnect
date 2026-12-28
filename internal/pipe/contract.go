package pipe

import (
	"encoding/json"
	"errors"
)

const (
	MaxRequestBytes       = 64 * 1024
	MaxResponseBytes      = 16 * 1024 * 1024
	MaxPathBytes          = 32767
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

// Decode converts the untyped Data of a decoded response into out.
func (r Response) Decode(out any) error {
	if !r.OK {
		return errors.New(r.Error)
	}
	payload, err := json.Marshal(r.Data)
	if err != nil {
		return err
	}
	return json.Unmarshal(payload, out)
}
