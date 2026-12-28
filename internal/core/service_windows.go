//go:build windows

package core

import (
	"context"
	"path/filepath"

	"github.com/pc-hub/pc-hub/internal/config"
	"github.com/pc-hub/pc-hub/internal/logx"
)

// PolicyFrom returns the file policy an administrator stored in the configuration.
func PolicyFrom(cfg config.Config) Policy {
	return Policy{Mode: AccessMode(cfg.AccessMode), SelectedFolders: cfg.SelectedFolders}
}

// Run serves the privileged pipe until ctx ends.
func Run(ctx context.Context, cfg config.Config) error {
	audit, err := logx.Open(filepath.Join(cfg.DataDir, "audit", "core-audit.jsonl"), cfg.Log.MaxBytes, cfg.Log.MaxFiles)
	if err != nil {
		return err
	}
	defer audit.Close()
	policy := PolicyFrom(cfg)
	server := &Server{Policy: &policy, Audit: audit}
	server.writeAudit(map[string]any{"action": "policy", "access_mode": policy.Mode, "folders": policy.SelectedFolders})
	server.Watch()

	pipeServer, err := ListenPipe(server)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { pipeServer.Listener.Close() })
	defer stop()
	if err := pipeServer.Serve(); ctx.Err() == nil {
		return err
	}
	return nil
}
