package mesh

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"tailscale.com/logtail"
	"tailscale.com/tsnet"
)

type Network struct {
	Server     *tsnet.Server
	StateDir   string
	Listener   net.Listener
	HTTPClient *http.Client
	closeOnce  sync.Once
}

func StartNetwork(ctx context.Context, hostname, stateDir string) (*Network, error) {
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return nil, err
	}
	logtail.Disable()

	ts := &tsnet.Server{
		Hostname:     hostname,
		Dir:          stateDir,
		AuthKey:      os.Getenv("PCHUB_TAILSCALE_AUTH_KEY"),
		RunWebClient: false,
		Ephemeral:    false,
		Logf:         func(format string, args ...any) {},
		UserLogf:     func(format string, args ...any) {},
	}
	if err := ts.Start(); err != nil {
		return nil, fmt.Errorf("start tsnet: %w", err)
	}
	if _, err := ts.Up(ctx); err != nil {
		_ = ts.Close()
		return nil, fmt.Errorf("join tailnet: %w", err)
	}

	listener, err := ts.Listen("tcp", ":8080")
	if err != nil {
		_ = ts.Close()
		return nil, fmt.Errorf("listen tailnet: %w", err)
	}
	return &Network{
		Server:     ts,
		StateDir:   stateDir,
		Listener:   listener,
		HTTPClient: ts.HTTPClient(),
	}, nil
}

func (n *Network) Close() error {
	var err error
	n.closeOnce.Do(func() {
		if n.Listener != nil {
			_ = n.Listener.Close()
		}
		err = n.Server.Close()
	})
	return err
}

func (n *Network) DialRetry(ctx context.Context, network, address string) (net.Conn, error) {
	var last error
	for attempt := 0; attempt < 5; attempt++ {
		conn, err := n.Server.Dial(ctx, network, address)
		if err == nil {
			return conn, nil
		}
		last = err
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 200 * time.Millisecond):
		}
	}
	return nil, last
}
