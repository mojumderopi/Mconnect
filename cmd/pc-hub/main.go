//go:build windows

package main

import (
	"context"
	"fmt"
	"os"

	"github.com/pc-hub/pc-hub/internal/config"
	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/hub"
	"github.com/pc-hub/pc-hub/internal/service"
	"github.com/pc-hub/pc-hub/internal/setup"
	"github.com/pc-hub/pc-hub/internal/thumbs"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(arguments []string) error {
	if len(arguments) == 1 {
		switch arguments[0] {
		case thumbs.WorkerArg:
			return thumbs.RunWorker(os.Stdin, os.Stdout)
		case "core":
			return runService(service.CoreName, core.Run)
		case "net":
			return runService(service.NetName, func(ctx context.Context, cfg config.Config) error {
				return hub.Run(ctx, cfg, hub.Options{})
			})
		}
	}
	return setup.Main(arguments)
}

func runService(name string, run func(context.Context, config.Config) error) error {
	return service.Run(name, func(ctx context.Context) error {
		cfg, err := config.Load(config.DefaultPath())
		if err != nil {
			return err
		}
		return run(ctx, cfg)
	})
}
