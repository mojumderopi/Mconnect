package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyDeniesNoFileAccess(t *testing.T) {
	p := Policy{Mode: NoFileAccess}
	if _, err := p.Resolve(`C:\photo.jpg`); err != ErrPolicyDenied {
		t.Fatalf("got %v, want policy denied", err)
	}
}

func TestPolicyDeniesTraversalAndStreams(t *testing.T) {
	p := Policy{Mode: AllowAll}
	if _, err := p.Resolve(`C:\Users\test\..\..\secret.txt`); err == nil {
		t.Fatal("traversal-like path was accepted")
	}
	if _, err := p.Resolve(`C:\Users\test.txt:stream`); err == nil {
		t.Fatal("alternate data stream was accepted")
	}
}

func TestPolicyDeniesAlwaysBlocked(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.pem")
	if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	p := Policy{Mode: AllowAll}
	if _, err := p.Resolve(path); err != ErrPolicyDenied {
		t.Fatalf("got %v, want blocked pem", err)
	}
}

func TestPolicySelectedFolder(t *testing.T) {
	dir := t.TempDir()
	inside := filepath.Join(dir, "photo.jpg")
	if err := os.WriteFile(inside, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	p := Policy{Mode: AllowSelected, SelectedFolders: []string{dir}}
	resolved, err := p.Resolve(inside)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !strings.EqualFold(resolved, inside) {
		t.Fatalf("resolved = %q, want %q", resolved, inside)
	}
}

func TestPolicyBlocksSecretAndSystemFolders(t *testing.T) {
	p := Policy{Mode: AllowAll}
	names := []string{".env", "private.pem", "passwords.kdbx", ".ssh"}
	for _, name := range names {
		if !p.IsBlockedName(name) {
			t.Fatalf("%q was not blocked", name)
		}
	}
}
