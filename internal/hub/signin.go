//go:build windows

package hub

import (
	"context"
	"encoding/json"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/mesh"
	"github.com/pc-hub/pc-hub/internal/pipe"
	"golang.org/x/sys/windows"
)

const SignInPipeName = `\\.\pipe\PC-Hub-SignIn`

// listenSignIn opens the pipe that hands out sign-in codes. Windows itself
// refuses everyone except the owner of this installation and administrators.
func (h *hub) listenSignIn(name string) (net.Listener, error) {
	if name == "" {
		name = SignInPipeName
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	// Setup checks this owner, so that nobody else can answer in our name.
	return winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: `O:` + user.User.Sid.String() + `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;` +
		core.NetServiceSID + `)(A;;GRGW;;;` + h.cfg.OwnerSID + `)`})
}

func (h *hub) serveSignIn(listener net.Listener) error {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer connection.Close()
			_ = connection.SetDeadline(time.Now().Add(10 * time.Second))
			frame, err := pipe.ReadFrame(connection, 1024)
			var request pipe.Request
			if err != nil || json.Unmarshal(frame, &request) != nil {
				return
			}
			if payload, err := pipe.EncodeResponse(h.signIn(request.Command)); err == nil {
				_, _ = connection.Write(payload)
			}
		}()
	}
}

func (h *hub) signIn(command string) pipe.Response {
	switch command {
	case "sign_in":
		code, err := h.guard.NewSignInCode()
		if err != nil {
			return pipe.Response{Error: "sign-in failed"}
		}
		return pipe.Response{OK: true, Data: map[string]string{"url": h.guard.AllowedOrigin + "/#" + code}}
	case "state":
		network := h.network.Load()
		if network == nil {
			return pipe.Response{OK: true, Data: mesh.State{}}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		state, err := network.State(ctx)
		if err != nil {
			return pipe.Response{Error: "tailnet unavailable"}
		}
		return pipe.Response{OK: true, Data: state}
	default:
		return pipe.Response{Error: "unknown command"}
	}
}
