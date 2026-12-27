package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	localapi "github.com/pc-hub/pc-hub/internal/api/local"
	"github.com/pc-hub/pc-hub/internal/api/peer"
	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/mesh"
	"github.com/pc-hub/pc-hub/internal/pipe"
	"github.com/pc-hub/pc-hub/internal/security"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "core" {
		if err := core.RunCoreService(); err != nil {
			fmt.Fprintln(os.Stderr, "core service failed:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "net" {
		if err := runNetworkService(); err != nil {
			fmt.Fprintln(os.Stderr, "network service failed:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "ui" {
		if err := runLocalDashboard(); err != nil {
			fmt.Fprintln(os.Stderr, "dashboard failed:", err)
			os.Exit(1)
		}
		return
	}
	fmt.Println("PC Hub")
}

func runLocalDashboard() error {
	guard, err := security.NewLocalGuard("")
	if err != nil {
		return err
	}
	peers := make(map[string]localapi.PeerTarget)
	if value := os.Getenv("PCHUB_PEER_MAP"); value != "" {
		var encoded map[string]string
		if err := json.Unmarshal([]byte(value), &encoded); err != nil {
			return fmt.Errorf("invalid PCHUB_PEER_MAP")
		}
		for id, host := range encoded {
			if id == "" || host == "" {
				return fmt.Errorf("invalid PCHUB_PEER_MAP")
			}
			peers[id] = localapi.PeerTarget{Host: host}
		}
	}
	peerClient := &peer.Client{
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
		Timeout:    30 * time.Second,
	}
	handler := localapi.NewHandler(guard, peers, peerClient)
	handler.Core = &pipe.Client{Timeout: 30 * time.Second}
	server := &http.Server{
		Addr:              "127.0.0.1:8080",
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
	return server.ListenAndServe()
}

func runNetworkService() error {
	role := strings.TrimSpace(os.Getenv("PCHUB_ROLE"))
	if role != "controller" && role != "peer" {
		return fmt.Errorf("PCHUB_ROLE must be controller or peer")
	}
	hostname := strings.TrimSpace(os.Getenv("PCHUB_HOSTNAME"))
	if hostname == "" {
		hostname = "pc-hub"
	}
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	stateDir := filepath.Join(programData, "PCHub", "tsnet-state")
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return err
	}
	pairings := mesh.NewPairingStore(role)

	type pairedDevice struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		Role      string `json:"role"`
		PublicKey string `json:"public_key"`
	}
	var devices []pairedDevice
	if value := os.Getenv("PCHUB_PINNED_DEVICES"); value != "" {
		if err := json.Unmarshal([]byte(value), &devices); err != nil {
			return fmt.Errorf("invalid PCHUB_PINNED_DEVICES")
		}
		for _, device := range devices {
			if err := pairings.Add(mesh.Device{
				ID:        device.ID,
				Name:      device.Name,
				Role:      device.Role,
				PublicKey: device.PublicKey,
			}); err != nil {
				return err
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	network, err := mesh.StartNetwork(ctx, hostname, stateDir)
	if err != nil {
		return err
	}
	defer network.Close()

	localClient, err := network.Server.LocalClient()
	if err != nil {
		return err
	}
	coreClient := &pipe.Client{Timeout: 30 * time.Second}
	handler := peer.NewHandler(pairings, coreClient)
	handler.WhoIs = &mesh.WhoIsChecker{Pairings: pairings, Client: localClient}

	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
	fmt.Println("PC Hub network service listening")
	return server.Serve(network.Listener)
}
