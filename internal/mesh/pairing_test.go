package mesh

import "testing"

func TestPairingStoreAddBlockAndRemove(t *testing.T) {
	store := NewPairingStore("controller")
	device := Device{
		ID:        "laptop",
		Name:      "Laptop",
		Role:      "controller",
		PublicKey: "nodekey:test",
	}
	if err := store.Add(device); err != nil {
		t.Fatalf("Add: %v", err)
	}
	store.Block("nodekey:test")
	store.mu.RLock()
	if !store.devices["nodekey:test"].Blocked {
		store.mu.RUnlock()
		t.Fatal("device was not blocked")
	}
	store.mu.RUnlock()
	store.Remove("nodekey:test")
	store.mu.RLock()
	_, exists := store.devices["nodekey:test"]
	store.mu.RUnlock()
	if exists {
		t.Fatal("device was not removed")
	}
}

func TestPairingStoreRejectsInvalidRole(t *testing.T) {
	store := NewPairingStore("peer")
	err := store.Add(Device{ID: "bad", Name: "Bad", Role: "admin", PublicKey: "key"})
	if err == nil {
		t.Fatal("invalid role was accepted")
	}
}
