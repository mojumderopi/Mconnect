//go:build windows

// Package hub is the low-rights network service: tailnet, peer server, local
// dashboard, database and background work.
package hub

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	localapi "github.com/pc-hub/pc-hub/internal/api/local"
	"github.com/pc-hub/pc-hub/internal/api/peer"
	"github.com/pc-hub/pc-hub/internal/config"
	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/index"
	"github.com/pc-hub/pc-hub/internal/logx"
	"github.com/pc-hub/pc-hub/internal/mesh"
	"github.com/pc-hub/pc-hub/internal/pipe"
	"github.com/pc-hub/pc-hub/internal/security"
	"github.com/pc-hub/pc-hub/internal/store"
	"github.com/pc-hub/pc-hub/internal/thumbs"
)

const refreshInterval = 30 * time.Second

// Options are the parts a test replaces. The zero value is what the service uses.
type Options struct {
	CorePipe   string
	SignInPipe string
	Listen     string
	NoTailnet  bool
}

type hub struct {
	cfg       config.Config
	db        *sql.DB
	core      *pipe.Client
	guard     *security.LocalGuard
	files     *peer.Files
	registry  *peer.Registry
	local     *localapi.Handler
	network   atomic.Pointer[mesh.Network]
	rescan    chan struct{}
	paused    atomic.Int64 // nanoseconds the current scan spent waiting
	waiting   atomic.Bool  // a scan is on hold right now
	nextCheck atomic.Int64 // when a scan next checks battery and load
}

// Run serves until ctx ends or a part that cannot recover fails.
func Run(ctx context.Context, cfg config.Config, options Options) error {
	logger, err := logx.Open(filepath.Join(cfg.DataDir, "logs", "net.log"), cfg.Log.MaxBytes, cfg.Log.MaxFiles)
	if err != nil {
		return err
	}
	defer logger.Close()
	log.SetOutput(logger)

	h, err := open(cfg, options)
	if err != nil {
		return err
	}
	defer h.db.Close()
	if options.Listen == "" {
		options.Listen = cfg.Listen
	}
	listener, err := net.Listen("tcp4", options.Listen)
	if err != nil {
		return err
	}
	h.guard.AllowedHost = listener.Addr().String()
	h.guard.AllowedOrigin = "http://" + h.guard.AllowedHost
	signIn, err := h.listenSignIn(options.SignInPipe)
	if err != nil {
		listener.Close()
		return err
	}
	server := newServer(h.local)
	failed := make(chan error, 2)
	go func() { failed <- server.Serve(listener) }()
	go func() { failed <- h.serveSignIn(signIn) }()
	defer server.Close()
	defer signIn.Close()

	go h.housekeeping(ctx)
	if cfg.AccessMode != string(core.NoFileAccess) {
		go h.scanLoop(ctx)
		go h.watchLoop(ctx)
	} else if err := h.files.Index.PurgeExcluded(core.PolicyFrom(cfg)); err != nil {
		return err
	} else {
		h.sweepThumbs()
	}
	if !options.NoTailnet {
		go h.meshLoop(ctx)
	}
	log.Printf("PC Hub network service started as %s (%s)", cfg.Device.Name, cfg.Device.Role)
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		return err
	}
}

func newServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
}

func open(cfg config.Config, options Options) (*hub, error) {
	h := &hub{
		cfg:    cfg,
		core:   &pipe.Client{Name: options.CorePipe, Timeout: pipe.OpenTimeoutSeconds * time.Second},
		rescan: make(chan struct{}, 1),
	}
	var err error
	if h.guard, err = security.NewLocalGuard(); err != nil {
		return nil, err
	}
	cache, err := thumbs.NewCache(filepath.Join(cfg.DataDir, "cache", "thumbnails"))
	if err != nil {
		return nil, err
	}
	if h.db, err = store.Open(filepath.Join(cfg.DataDir, "data", "index.db")); err != nil {
		return nil, err
	}
	if err := h.prepare(cache); err != nil {
		h.db.Close()
		return nil, err
	}
	return h, nil
}

func (h *hub) prepare(cache *thumbs.Cache) error {
	name := h.cfg.Device.Name
	own := index.New(h.db, name, index.CoreSource{Client: h.core})
	own.Pause = h.pauseScan
	h.files = &peer.Files{Index: own, Opener: h.core, Thumbs: cache}
	h.registry = peer.NewRegistry(&peer.Client{}, h.address)
	h.registry.Seen = h.recordSeen

	keep := []any{name}
	if h.cfg.Device.Role == "controller" {
		for id, key := range h.cfg.Tailnet.PinnedDeviceKeys {
			keep = append(keep, id)
			if err := h.addPeer(id, key); err != nil {
				return err
			}
		}
	}
	// Forget the files of PCs that are no longer paired.
	marks := "?" + strings.Repeat(",?", len(keep)-1)
	for _, table := range []string{"devices WHERE id", "manifest_sync WHERE device_id"} {
		if _, err := h.db.Exec(`DELETE FROM `+table+` NOT IN (`+marks+`)`, keep...); err != nil {
			return err
		}
	}

	h.local = localapi.NewHandler(h.guard, name, h.registry)
	h.local.Core, h.local.Files, h.local.SendWake = h.core, h.files, sendWake
	h.local.ScanPaused = h.waiting.Load
	h.local.SaveTrim = func(enabled bool, threshold int) error {
		return store.SetSetting(h.db, "auto_trim", fmt.Sprintf("%t %d", enabled, threshold))
	}
	enabled, threshold := h.cfg.AutomaticTrim.Enabled, h.cfg.AutomaticTrim.ThresholdPercent
	saved, err := store.Setting(h.db, "auto_trim")
	if err != nil {
		return err
	}
	if first, second, ok := strings.Cut(saved, " "); ok {
		if number, err := strconv.Atoi(second); err == nil {
			enabled, threshold = first == "true", number
		}
	}
	h.local.SetTrim(enabled, threshold)
	return nil
}

func (h *hub) addPeer(id, key string) error {
	macs, err := store.Setting(h.db, "macs:"+id)
	if err != nil {
		return err
	}
	var lastSeen sql.NullInt64
	err = h.db.QueryRow(`SELECT last_seen_unix_ms FROM devices WHERE id=?`, id).Scan(&lastSeen)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	indexer := index.New(h.db, id, nil)
	indexer.PublicKey = key
	h.registry.Add(indexer, peer.Device{LastSeenMS: lastSeen.Int64, Status: peer.Status{MACs: strings.Fields(macs)}})
	return nil
}

func (h *hub) recordSeen(device peer.Device) {
	_, err := h.db.Exec(`UPDATE devices SET last_seen_unix_ms=? WHERE id=?`, device.LastSeenMS, device.ID)
	if err == nil && len(device.MACs) > 0 {
		err = store.SetSetting(h.db, "macs:"+device.ID, strings.Join(device.MACs, " "))
	}
	if err != nil {
		log.Printf("store state of %s: %v", device.ID, err)
	}
}

func (h *hub) address(ctx context.Context, key string) (string, error) {
	network := h.network.Load()
	if network == nil {
		return "", mesh.ErrPeerOffline
	}
	return network.Address(ctx, key)
}

// sleep waits and reports whether ctx is still alive.
func sleep(ctx context.Context, wait time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(wait):
		return true
	}
}

// meshLoop keeps this PC on the tailnet; the dashboard works without it.
func (h *hub) meshLoop(ctx context.Context) {
	for {
		err := h.runMesh(ctx)
		if ctx.Err() != nil {
			return
		}
		log.Printf("tailnet stopped: %v", err)
		if !sleep(ctx, refreshInterval) {
			return
		}
	}
}

func (h *hub) runMesh(ctx context.Context) error {
	network, err := mesh.StartNetwork(h.cfg.Tailnet.Hostname, filepath.Join(h.cfg.DataDir, "tsnet-state"))
	if err != nil {
		return err
	}
	defer network.Close()
	h.network.Store(network)
	defer h.network.Store(nil)
	for {
		state, err := network.State(ctx)
		if err != nil {
			return err
		}
		if state.Running {
			break
		}
		if !sleep(ctx, 2*time.Second) {
			return nil
		}
	}
	log.Print("tailnet connected")
	if h.cfg.Device.Role == "peer" {
		return h.servePeer(ctx, network)
	}
	// The controller opens no tailnet port at all.
	h.registry.Client.HTTPClient = network.HTTPClient()
	for {
		h.registry.Refresh(ctx)
		if !sleep(ctx, refreshInterval) {
			return nil
		}
	}
}

func (h *hub) servePeer(ctx context.Context, network *mesh.Network) error {
	pairings := mesh.NewPairingStore("peer")
	for name, key := range h.cfg.Tailnet.PinnedDeviceKeys {
		// A peer pins only its controller; other PCs are never pinned here.
		if err := pairings.Add(mesh.Device{ID: name, Name: name, Role: "controller", PublicKey: key}); err != nil {
			return err
		}
	}
	handler := peer.NewHandler(pairings, h.core)
	handler.WhoIs = &mesh.WhoIsChecker{Pairings: pairings, Client: network.Local}
	handler.Files, handler.MACs, handler.Wake = h.files, macAddresses, sendWake
	listener, err := network.Server.Listen("tcp", ":8080")
	if err != nil {
		return err
	}
	server := newServer(handler)
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	return server.Serve(listener)
}
