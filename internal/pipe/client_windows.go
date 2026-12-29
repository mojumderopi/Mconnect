//go:build windows

package pipe

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const CorePipeName = `\\.\pipe\PC-Hub-Core`

var (
	ErrCoreUnavailable = errors.New("core unavailable")
	ErrRefused         = errors.New("core refused the request")
)

type Client struct {
	Name    string // empty means CorePipeName
	Owner   string // SID that must own a named pipe; the core pipe is always checked
	Timeout time.Duration
}

func (c *Client) Dispatch(request Request) Response {
	response, err := c.roundTrip(request)
	if err != nil {
		return Response{OK: false, Error: err.Error()}
	}
	return response
}

// Call sends a request and decodes its data into out. It separates a core that
// cannot be reached from a core that said no.
func (c *Client) Call(command string, fields map[string]any, out any) error {
	response, err := c.roundTrip(Request{Command: command, Fields: fields})
	if err != nil {
		return err
	}
	if !response.OK {
		return ErrRefused
	}
	return response.Decode(out)
}

// OpenFile returns a read-only handle that the core opened, checked and
// duplicated into this process.
func (c *Client) OpenFile(path string) (*os.File, error) {
	var opened struct {
		Handle uint64 `json:"handle"`
	}
	if err := c.Call("open_file", map[string]any{"path": path}, &opened); err != nil {
		return nil, err
	}
	if opened.Handle == 0 {
		return nil, ErrRefused
	}
	return os.NewFile(uintptr(opened.Handle), path), nil
}

func (c *Client) roundTrip(request Request) (Response, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	name := c.Name
	if name == "" {
		name = CorePipeName
	}
	payload, err := json.Marshal(request)
	if err != nil || len(payload) > MaxRequestBytes {
		return Response{}, ErrInvalidRequest
	}
	connection, err := winio.DialPipe(name, &timeout)
	if err != nil {
		return Response{}, ErrCoreUnavailable
	}
	defer connection.Close()
	if (c.Name == "" || c.Owner != "") && !ownedBy(connection, c.Owner) {
		return Response{}, ErrCoreUnavailable
	}
	if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return Response{}, ErrCoreUnavailable
	}
	frame := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	if _, err := connection.Write(frame); err != nil {
		return Response{}, ErrCoreUnavailable
	}
	responseFrame, err := ReadFrame(connection, MaxResponseBytes)
	if err != nil {
		return Response{}, ErrCoreUnavailable
	}
	var response Response
	if err := json.Unmarshal(responseFrame, &response); err != nil {
		return Response{}, ErrCoreUnavailable
	}
	return response, nil
}

// ownedBy rejects a pipe that another user created under a service's name while
// the service was not running. No SID means SYSTEM or administrators.
func ownedBy(connection net.Conn, sid string) bool {
	handle, ok := connection.(interface{ Fd() uintptr })
	if !ok {
		return false
	}
	descriptor, err := windows.GetSecurityInfo(windows.Handle(handle.Fd()), windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil {
		return false
	}
	if sid != "" {
		return owner.String() == sid
	}
	return owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.IsWellKnown(windows.WinLocalSystemSid)
}
