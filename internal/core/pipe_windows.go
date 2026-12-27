//go:build windows

package core

import (
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/pc-hub/pc-hub/internal/pipe"
)

const PipeName = `\\.\pipe\PC-Hub-Core`

// D:P = protected DACL; deny normal users, allow SYSTEM, Built-in Administrators,
// and the Network Service account used by the low-rights peer service.
var PipeSecurityDescriptor = `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-20)`

type PipeServer struct {
	Listener net.Listener
	Core     *Server
}

func ListenPipe(core *Server) (*PipeServer, error) {
	listener, err := winio.ListenPipe(PipeName, &winio.PipeConfig{
		SecurityDescriptor: PipeSecurityDescriptor,
	})
	if err != nil {
		return nil, err
	}
	return &PipeServer{Listener: listener, Core: core}, nil
}

func (p *PipeServer) Serve() error {
	for {
		connection, err := p.Listener.Accept()
		if err != nil {
			return err
		}
		go p.handle(connection)
	}
}

func (p *PipeServer) handle(connection net.Conn) {
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(pipe.RequestTimeoutSeconds * time.Second))
	frame, err := pipe.ReadFrame(connection)
	if err != nil {
		return
	}
	request, err := pipe.DecodeFrame(frame)
	if err != nil {
		response := pipe.Response{OK: false, Error: "invalid request"}
		payload, _ := pipe.EncodeResponse(response)
		_, _ = connection.Write(payload)
		return
	}
	response := p.Core.Dispatch(request)
	payload, err := pipe.EncodeResponse(response)
	if err == nil {
		_, _ = connection.Write(payload)
	}
}
