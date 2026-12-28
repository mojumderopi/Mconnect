//go:build windows

// Package service runs a function as a Windows service, or in the foreground
// when started from a terminal.
package service

import (
	"context"
	"log"
	"os"
	"os/signal"
	"time"

	"golang.org/x/sys/windows/svc"
)

const stopTimeout = 10 * time.Second

const (
	CoreName = "PCHubCore"
	NetName  = "PCHubNet"
)

type handler struct {
	run func(context.Context) error
}

func (h handler) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	changes <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case err := <-done:
			log.Printf("service ended: %v", err)
			return true, 1 // the service manager restarts it
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				changes <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending, WaitHint: uint32(stopTimeout.Milliseconds())}
				cancel()
				select {
				case <-done:
				case <-time.After(stopTimeout):
				}
				return false, 0
			}
		}
	}
}

func Run(name string, run func(context.Context) error) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if isService {
		return svc.Run(name, handler{run: run})
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return run(ctx)
}
