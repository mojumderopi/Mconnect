//go:build windows

package pipe

import (
	"encoding/binary"
	"encoding/json"
	"time"

	"github.com/Microsoft/go-winio"
)

const CorePipeName = `\\.\pipe\PC-Hub-Core`

type Client struct {
	Timeout time.Duration
}

func (c *Client) Dispatch(request Request) Response {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	connection, err := winio.DialPipe(CorePipeName, nil)
	if err != nil {
		return Response{OK: false, Error: "core unavailable"}
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return Response{OK: false, Error: "core unavailable"}
	}
	payload, err := json.Marshal(request)
	if err != nil || len(payload) > MaxRequestBytes {
		return Response{OK: false, Error: "invalid core request"}
	}
	frame := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	if _, err := connection.Write(frame); err != nil {
		return Response{OK: false, Error: "core unavailable"}
	}
	responseFrame, err := ReadFrame(connection)
	if err != nil {
		return Response{OK: false, Error: "core unavailable"}
	}
	var response Response
	if err := json.Unmarshal(responseFrame, &response); err != nil {
		return Response{OK: false, Error: "invalid core response"}
	}
	return response
}
