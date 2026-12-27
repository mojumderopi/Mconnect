//go:build windows

package core

import (
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
)

type serviceHandler struct {
	server *PipeServer
}

func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	for request := range requests {
		switch request.Cmd {
		case svc.Interrogate:
			changes <- svc.Status{State: svc.Running, Accepts: accepted}
		case svc.Stop, svc.Shutdown:
			if h.server != nil {
				_ = h.server.Listener.Close()
			}
			changes <- svc.Status{State: svc.StopPending, Accepts: 0, WaitHint: 5000}
			return false, 0
		}
	}
	return false, 0
}

func RunCoreService() error {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	auditPath := filepath.Join(programData, "PCHub", "logs", "core-audit.jsonl")
	server := &Server{
		Policy:    &Policy{Mode: NoFileAccess},
		AuditPath: auditPath,
	}
	pipeServer, err := ListenPipe(server)
	if err != nil {
		return err
	}
	go func() {
		for {
			if err := pipeServer.Serve(); err != nil {
				time.Sleep(time.Second)
			}
		}
	}()

	return svc.Run("PCHubCore", &serviceHandler{server: pipeServer})
}
