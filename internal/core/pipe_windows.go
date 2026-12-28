//go:build windows

package core

import (
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/pc-hub/pc-hub/internal/pipe"
	"golang.org/x/sys/windows"
)

// NetServiceSID is the virtual account NT SERVICE\PCHubNet that runs the
// low-rights network service (see: sc.exe showsid PCHubNet).
const NetServiceSID = "S-1-5-80-2556247228-3540502605-1502765618-843739330-4286929866"

// Protected DACL: only SYSTEM, administrators and the network service connect.
const PipeSecurityDescriptor = `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;` + NetServiceSID + `)`

type PipeServer struct {
	Listener net.Listener
	Core     *Server
}

func ListenPipe(core *Server) (*PipeServer, error) {
	listener, err := winio.ListenPipe(pipe.CorePipeName, &winio.PipeConfig{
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
	frame, err := pipe.ReadFrame(connection, pipe.MaxRequestBytes)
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
	_ = connection.SetDeadline(time.Now().Add(pipe.OpenTimeoutSeconds * time.Second))
	var response pipe.Response
	if request.Command == "open_file" {
		response = p.openFile(connection, request)
	} else {
		response = p.Core.Dispatch(request)
	}
	payload, err := pipe.EncodeResponse(response)
	if err == nil {
		_, _ = connection.Write(payload)
	}
}

func (p *PipeServer) openFile(connection net.Conn, request pipe.Request) pipe.Response {
	var client uint32
	handle, ok := connection.(interface{ Fd() uintptr })
	if !ok || windows.GetNamedPipeClientProcessId(windows.Handle(handle.Fd()), &client) != nil {
		return pipe.Response{OK: false, Error: "file refused"}
	}
	return p.Core.openFor(client, request)
}
