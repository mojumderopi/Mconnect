package index

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/store"
)

func openTestIndexer(t *testing.T, policy core.Policy) (*Indexer, string) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return New(db, "test-device", policy), filepath.Join(t.TempDir(), "unused")
}

func TestFullScanAndSearch(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Holiday Photo.JPG"), []byte("photo"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secret.pem"), []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	indexer, _ := openTestIndexer(t, core.Policy{Mode: core.AllowSelected, SelectedFolders: []string{root}})
	count, err := indexer.FullScan()
	if err != nil {
		t.Fatalf("FullScan: %v", err)
	}
	if count != 1 {
		t.Fatalf("indexed count = %d, want 1", count)
	}
	results, err := indexer.Search("Holiday", "", "", 500)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(results) != 1 || results[0].Name != "Holiday Photo.JPG" {
		t.Fatalf("unexpected search results: %#v", results)
	}
}

func TestPurgeExcludedFiles(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "file.txt")
	if err := os.WriteFile(path, []byte("text"), 0600); err != nil {
		t.Fatal(err)
	}
	indexer, _ := openTestIndexer(t, core.Policy{Mode: core.AllowSelected, SelectedFolders: []string{root}})
	if _, err := indexer.FullScan(); err != nil {
		t.Fatal(err)
	}
	if err := indexer.PurgeExcluded(core.Policy{Mode: core.AllowSelected, SelectedFolders: []string{t.TempDir()}}); err != nil {
		t.Fatal(err)
	}
	results, err := indexer.Search("", "", "", 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 0 {
		t.Fatalf("excluded file remained: %#v", results)
	}
}

func TestManifestCursorResumes(t *testing.T) {
	indexer, _ := openTestIndexer(t, core.Policy{Mode: core.NoFileAccess})
	cursor, err := indexer.ManifestCursor()
	if err != nil {
		t.Fatal(err)
	}
	if cursor != 0 {
		t.Fatalf("cursor = %d, want 0", cursor)
	}
	if err := indexer.SaveManifestCursor(42); err != nil {
		t.Fatal(err)
	}
	cursor, err = indexer.ManifestCursor()
	if err != nil {
		t.Fatal(err)
	}
	if cursor != 42 {
		t.Fatalf("cursor = %d, want 42", cursor)
	}
}
