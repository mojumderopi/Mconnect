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

func TestOnlyPinnedTaggedControllerMayCallPeer(t *testing.T) {
	build := func(localRole string) *PairingStore {
		store := NewPairingStore(localRole)
		for _, device := range []Device{
			{ID: "Laptop", Name: "Laptop", Role: "controller", PublicKey: "nodekey:laptop"},
			{ID: "PC1", Name: "PC1", Role: "peer", PublicKey: "nodekey:pc1"},
			{ID: "Lost", Name: "Lost", Role: "controller", PublicKey: "nodekey:lost"},
		} {
			if err := store.Add(device); err != nil {
				t.Fatal(err)
			}
		}
		store.Block("nodekey:lost")
		return store
	}
	tagged := []string{Tag}
	for _, test := range []struct {
		name, localRole, key string
		tags                 []string
		allowed              bool
	}{
		{"laptop to PC", "peer", "nodekey:laptop", tagged, true},
		{"PC1 to PC2", "peer", "nodekey:pc1", tagged, false},
		{"PC1 to laptop", "controller", "nodekey:pc1", tagged, false},
		{"controller to controller", "controller", "nodekey:laptop", tagged, false},
		{"untagged", "peer", "nodekey:laptop", nil, false},
		{"other tag", "peer", "nodekey:laptop", []string{"tag:other"}, false},
		{"unpinned", "peer", "nodekey:stranger", tagged, false},
		{"blocked", "peer", "nodekey:lost", tagged, false},
	} {
		identity, err := build(test.localRole).authorize(test.key, test.tags)
		if (err == nil) != test.allowed {
			t.Errorf("%s: identity %+v, err %v", test.name, identity, err)
		}
	}
}
