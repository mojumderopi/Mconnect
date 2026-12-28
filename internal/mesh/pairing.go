package mesh

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"tailscale.com/client/local"
)

// Tag must be on every PC Hub node in the tailnet policy.
const Tag = "tag:pchub"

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
	return s.authorize(who.Node.Key.String(), who.Node.Tags)
}

// authorize admits only the tagged, pinned controller, and only on a peer. The
// controller accepts no calls at all: PC1 and PC2 can never control the Laptop.
func (s *PairingStore) authorize(publicKey string, tags []string) (Identity, error) {
	s.mu.RLock()
	device, ok := s.devices[publicKey]
	localRole := s.localRole
	s.mu.RUnlock()
	if !ok || device.Blocked || !slices.Contains(tags, Tag) || localRole != "peer" || device.Role != "controller" {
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
