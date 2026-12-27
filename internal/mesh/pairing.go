package mesh

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
)

var ErrCallerDenied = errors.New("caller denied")

type Device struct {
	ID        string
	Name      string
	Role      string
	PublicKey string
	Blocked   bool
}

type PairingStore struct {
	mu        sync.RWMutex
	devices   map[string]Device
	localRole string
}

func NewPairingStore(localRole string) *PairingStore {
	return &PairingStore{devices: make(map[string]Device), localRole: localRole}
}

func (s *PairingStore) Add(device Device) error {
	if device.ID == "" || device.PublicKey == "" {
		return errors.New("device ID and public key are required")
	}
	if device.Role != "controller" && device.Role != "peer" {
		return errors.New("invalid device role")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices[device.PublicKey] = device
	return nil
}

func (s *PairingStore) Block(publicKey string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if device, ok := s.devices[publicKey]; ok {
		device.Blocked = true
		s.devices[publicKey] = device
	}
}

func (s *PairingStore) Remove(publicKey string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.devices, publicKey)
}

func (s *PairingStore) LocalRole() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.localRole
}

type Identity struct {
	ID        string
	Name      string
	Role      string
	PublicKey string
	Tagged    bool
}

type WhoIsChecker struct {
	Pairings *PairingStore
	Client   *local.Client
}

func (c *WhoIsChecker) WhoIsRequest(r *http.Request) (Identity, error) {
	if c == nil || c.Client == nil || c.Pairings == nil {
		return Identity{}, ErrCallerDenied
	}
	return c.Pairings.Check(r.RemoteAddr, c.Client)
}

func (s *PairingStore) Check(remoteAddress string, localClient *local.Client) (Identity, error) {
	if remoteAddress == "" {
		return Identity{}, ErrCallerDenied
	}

	host, _, err := net.SplitHostPort(remoteAddress)
	if err != nil {
		host = remoteAddress
	}
	if host == "" {
		return Identity{}, ErrCallerDenied
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	who, err := localClient.WhoIs(ctx, host)
	if err != nil || who == nil || who.Node == nil {
		return Identity{}, ErrCallerDenied
	}
	publicKey := who.Node.Key.String()
	tagged := slices.Contains(who.Node.Tags, "tag:pchub")
	if !tagged {
		return Identity{}, ErrCallerDenied
	}

	s.mu.RLock()
	device, ok := s.devices[publicKey]
	s.mu.RUnlock()
	if !ok || device.Blocked {
		return Identity{}, ErrCallerDenied
	}

	if s.localRole == "peer" && device.Role != "controller" {
		return Identity{}, ErrCallerDenied
	}
	if strings.TrimSpace(device.Name) == "" {
		return Identity{}, ErrCallerDenied
	}
	return Identity{
		ID:        device.ID,
		Name:      device.Name,
		Role:      device.Role,
		PublicKey: publicKey,
		Tagged:    true,
	}, nil
}

func StatusOnline(status *ipnstate.Status) bool {
	return status != nil && status.BackendState == "Running"
}
