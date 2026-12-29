package peer

import (
	"context"
	"errors"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pc-hub/pc-hub/internal/index"
	"github.com/pc-hub/pc-hub/internal/pipe"
)

const (
	probeTimeout = 10 * time.Second
	syncTimeout  = 2 * time.Minute
)

// Status is what a PC reports about itself.
type Status struct {
	CPUPercent    int      `json:"cpu_percent"`
	RAMUsedBytes  uint64   `json:"ram_used_bytes"`
	RAMTotalBytes uint64   `json:"ram_total_bytes"`
	MACs          []string `json:"macs,omitempty"`
}

// Device is the last known state of a paired PC.
type Device struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Online     bool   `json:"online"`
	LastSeenMS int64  `json:"last_seen_unix_ms"`
	Status
	index *index.Indexer
	host  string
}

// Registry tracks the PCs this Laptop controls. A PC is online only after it
// has really answered.
type Registry struct {
	Client  *Client
	Address func(ctx context.Context, pinnedKey string) (string, error)
	Seen    func(Device) // called after every successful contact
	mu      sync.RWMutex
	devices map[string]*Device
}

func NewRegistry(client *Client, address func(context.Context, string) (string, error)) *Registry {
	return &Registry{Client: client, Address: address, devices: map[string]*Device{}}
}

// Add registers a paired PC. known carries what was stored about it earlier.
func (r *Registry) Add(indexer *index.Indexer, known Device) {
	known.ID, known.Name, known.index, known.Online = indexer.DeviceID, indexer.DeviceID, indexer, false
	r.mu.Lock()
	r.devices[known.ID] = &known
	r.mu.Unlock()
}

func (r *Registry) Devices() []Device {
	r.mu.RLock()
	defer r.mu.RUnlock()
	devices := make([]Device, 0, len(r.devices))
	for _, device := range r.devices {
		devices = append(devices, *device)
	}
	slices.SortFunc(devices, func(a, b Device) int { return strings.Compare(a.ID, b.ID) })
	return devices
}

func (r *Registry) Get(id string) (Device, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	device, ok := r.devices[id]
	if !ok {
		return Device{}, false
	}
	return *device, true
}

// Host returns the address of a PC that is online.
func (r *Registry) Host(id string) (string, error) {
	device, ok := r.Get(id)
	if !ok || !device.Online {
		return "", ErrPeerUnavailable
	}
	return device.host, nil
}

// Refresh contacts every PC at once and brings its file list up to date.
func (r *Registry) Refresh(ctx context.Context) {
	var group sync.WaitGroup
	for _, device := range r.Devices() {
		group.Go(func() {
			if r.probe(ctx, device) {
				syncContext, cancel := context.WithTimeout(ctx, syncTimeout)
				defer cancel()
				if err := r.sync(syncContext, device.ID); err != nil { // resumes at the next refresh
					log.Printf("sync files of %s: %v", device.ID, err)
				}
			}
		})
	}
	group.Wait()
}

func (r *Registry) probe(ctx context.Context, device Device) bool {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	host, err := r.Address(ctx, device.index.PublicKey)
	var status Status
	if err == nil {
		status, err = r.Client.Status(ctx, host)
	}
	r.mu.Lock()
	current := r.devices[device.ID]
	current.Online = err == nil
	if err == nil {
		current.host, current.Status, current.LastSeenMS = host, status, time.Now().UnixMilli()
	}
	seen := *current
	r.mu.Unlock()
	if err == nil && r.Seen != nil {
		r.Seen(seen)
	}
	return err == nil
}

func (r *Registry) sync(ctx context.Context, id string) error {
	device, _ := r.Get(id)
	for more := true; more; {
		cursor, err := device.index.ManifestCursor()
		if err != nil {
			return err
		}
		page, err := r.Client.Manifest(ctx, device.host, cursor)
		if err != nil {
			return err
		}
		if more, err = device.index.ApplyManifest(page); err != nil {
			return err
		}
	}
	return nil
}

// Wake sends a wake-up packet for a PC from here and from every other online PC,
// because only a device on the same local network can reach it.
func (r *Registry) Wake(ctx context.Context, id string, send func(mac string) error) error {
	device, ok := r.Get(id)
	if !ok || len(device.MACs) == 0 {
		return errors.New("no known network address")
	}
	sent := 0
	for _, mac := range device.MACs {
		attempts := []func() error{func() error { return send(mac) }}
		for _, other := range r.Devices() {
			if other.Online && other.ID != id {
				attempts = append(attempts, func() error { return r.Client.Wake(ctx, other.host, mac) })
			}
		}
		for _, attempt := range attempts {
			if attempt() == nil {
				sent++
			}
		}
	}
	if sent == 0 {
		return ErrPeerUnavailable
	}
	return nil
}

// ReadStatus asks the core for this PC's own numbers.
func ReadStatus(core Core) (Status, bool) {
	var status Status
	if core == nil {
		return status, false
	}
	response := core.Dispatch(pipe.Request{Command: "status", Fields: map[string]any{}})
	err := response.Decode(&status)
	return status, err == nil
}
