//go:build windows

package mesh

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/ipn"
)

func TestSealedStoreHidesAndRestoresState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sealed")
	store, err := openSealedStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteState("node", []byte("private-node-key")); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteState("gone", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteState("gone", nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte("node")) {
		t.Fatalf("state is readable on disk (err %v)", err)
	}
	reopened, err := openSealedStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if value, err := reopened.ReadState("node"); err != nil || string(value) != "private-node-key" {
		t.Fatalf("value = %q, err = %v", value, err)
	}
	if _, err := reopened.ReadState("gone"); err != ipn.ErrStateNotExist {
		t.Fatalf("deleted state: %v", err)
	}
	raw[len(raw)/2] ^= 1
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openSealedStore(path); err == nil {
		t.Fatal("damaged state was accepted")
	}
}
