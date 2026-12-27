package pipe

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

var allowedCommands = map[string]bool{
	"ping":        true,
	"status":      true,
	"list_folder": true,
	"open_file":   true,
	"processes":   true,
	"trim":        true,
	"kill":        true,
	"set_policy":  true,
}

var allowedFields = map[string]map[string]bool{
	"ping":        {},
	"status":      {},
	"list_folder": {"path": true, "access_mode": true, "device_id": true},
	"open_file":   {"file_id": true, "access_mode": true, "device_id": true, "offset": true, "length": true},
	"processes":   {},
	"trim":        {"process_id": true, "confirmed": true, "device_id": true},
	"kill":        {"process_id": true, "start_time_unix_ms": true, "confirmed": true, "device_id": true},
	"set_policy":  {"access_mode": true, "folders": true, "device_id": true},
}

func DecodeFrame(frame []byte) (Request, error) {
	if len(frame) == 0 || len(frame) > MaxRequestBytes {
		return Request{}, ErrInvalidRequest
	}
	decoder := json.NewDecoder(bytes.NewReader(frame))
	decoder.DisallowUnknownFields()
	var request Request
	if err := decoder.Decode(&request); err != nil {
		return Request{}, ErrInvalidRequest
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return Request{}, ErrInvalidRequest
	}
	request.Command = strings.TrimSpace(request.Command)
	if !allowedCommands[request.Command] {
		return Request{}, ErrUnknownCommand
	}
	if request.Fields == nil {
		request.Fields = map[string]any{}
	}
	for field := range request.Fields {
		if !allowedFields[request.Command][field] {
			return Request{}, ErrInvalidRequest
		}
	}
	return request, nil
}

func ReadFrame(reader io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	size := binary.LittleEndian.Uint32(header[:])
	if size == 0 || size > MaxRequestBytes {
		return nil, errors.New("invalid frame size")
	}
	frame := make([]byte, int(size))
	if _, err := io.ReadFull(reader, frame); err != nil {
		return nil, err
	}
	return frame, nil
}

func EncodeResponse(response Response) ([]byte, error) {
	payload, err := json.Marshal(response)
	if err != nil {
		return nil, err
	}
	if len(payload) > MaxResponseBytes {
		return nil, errors.New("response too large")
	}
	frame := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	return frame, nil
}

func DecodeString(fields map[string]any, name string, max int) (string, error) {
	value, ok := fields[name]
	if !ok {
		return "", fmt.Errorf("missing %s", name)
	}
	text, ok := value.(string)
	if !ok || text == "" || len(text) > max {
		return "", fmt.Errorf("invalid %s", name)
	}
	return text, nil
}
