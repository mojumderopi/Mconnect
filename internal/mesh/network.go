package mesh

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/logtail"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
)

var ErrPeerOffline = errors.New("peer offline")

// Network is this PC's own tailnet node. All use of tsnet stays in this package.
type Network struct {
	Server *tsnet.Server
	Local  *local.Client
}

// Node is a tailnet device as shown while pairing.
type Node struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// State describes the connection for setup and the dashboard.
type State struct {
	Running bool   `json:"running"`
	AuthURL string `json:"auth_url,omitempty"`
	Key     string `json:"key,omitempty"`
	Tagged  []Node `json:"tagged,omitempty"`
}

// StartNetwork starts the node. It returns before the node is signed in; see State.
func StartNetwork(hostname, stateDir string) (*Network, error) {
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return nil, err
	}
	logtail.Disable()
	state, err := openSealedStore(filepath.Join(stateDir, "state.sealed"))
	if err != nil {
		return nil, fmt.Errorf("open tailnet state: %w", err)
	}
	ts := &tsnet.Server{
		Hostname:      hostname,
		Dir:           stateDir,
		Store:         state,
		AuthKey:       os.Getenv("PCHUB_TAILSCALE_AUTH_KEY"),
		AdvertiseTags: []string{Tag},
		Logf:          func(string, ...any) {},
		UserLogf:      func(string, ...any) {}, // would log the sign-in link
	}
	if err := ts.Start(); err != nil {
		return nil, fmt.Errorf("start tsnet: %w", err)
	}
	client, err := ts.LocalClient()
	if err != nil {
		_ = ts.Close()
		return nil, err
	}
	return &Network{Server: ts, Local: client}, nil
}

func (n *Network) Close() error { return n.Server.Close() }

// HTTPClient reaches other nodes. It limits the wait for headers but not the
// body, so large downloads can finish.
func (n *Network) HTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext:           n.Server.Dial,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// State reports sign-in progress and the tagged nodes that could be paired.
func (n *Network) State(ctx context.Context) (State, error) {
	status, err := n.Local.Status(ctx)
	if err != nil {
		return State{}, err
	}
	state := State{Running: status.BackendState == "Running", AuthURL: status.AuthURL}
	if status.Self != nil && state.Running {
		state.Key = status.Self.PublicKey.String()
	}
	for publicKey, peer := range status.Peer {
		if peer.Tags != nil && peer.Tags.ContainsFunc(func(tag string) bool { return tag == Tag }) {
			state.Tagged = append(state.Tagged, Node{Name: peer.HostName, Key: publicKey.String()})
		}
	}
	return state, nil
}

// Address finds the tailnet address that belongs to a pinned key. Dialling by
// key means a renamed or impostor device is never contacted.
func (n *Network) Address(ctx context.Context, pinnedKey string) (string, error) {
	var publicKey key.NodePublic
	if err := publicKey.UnmarshalText([]byte(pinnedKey)); err != nil {
		return "", err
	}
	status, err := n.Local.Status(ctx)
	if err != nil {
		return "", err
	}
	peer, ok := status.Peer[publicKey]
	if !ok || !peer.Online || len(peer.TailscaleIPs) == 0 {
		return "", ErrPeerOffline
	}
	return peer.TailscaleIPs[0].String(), nil
}
