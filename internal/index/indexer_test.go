package index

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/store"
)

func openTestIndexer(t *testing.T, policy Source) (*Indexer, string) {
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
	results, err := indexer.Search("Holiday", "", "", 500, 0)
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
	results, err := indexer.Search("", "", "", 500, 0)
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

func names(t *testing.T, indexer *Indexer, query string) []string {
	t.Helper()
	records, err := indexer.Search(query, "", "", 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	result := []string{}
	for _, record := range records {
		result = append(result, record.Name)
	}
	slices.Sort(result)
	return result
}

func write(t *testing.T, parts ...string) {
	t.Helper()
	path := filepath.Join(parts...)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(path), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestSearchTreatsWildcardsLiterally(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a_b.txt")
	write(t, root, "axb.txt")
	write(t, root, "50%.txt")
	indexer, _ := openTestIndexer(t, core.Policy{Mode: core.AllowSelected, SelectedFolders: []string{root}})
	if _, err := indexer.FullScan(); err != nil {
		t.Fatal(err)
	}
	if got := names(t, indexer, "a_b"); !slices.Equal(got, []string{"a_b.txt"}) {
		t.Fatalf("underscore matched %v", got)
	}
	if got := names(t, indexer, "%"); !slices.Equal(got, []string{"50%.txt"}) {
		t.Fatalf("percent matched %v", got)
	}
}

func TestSyncFoldersTracksAddsMovesAndDeletes(t *testing.T) {
	root := t.TempDir()
	write(t, root, "keep.txt")
	write(t, root, "old", "deep", "gone.txt")
	write(t, root, "old b", "stays.txt") // sorts between "old" and "old\\"
	indexer, _ := openTestIndexer(t, core.Policy{Mode: core.AllowSelected, SelectedFolders: []string{root}})
	if _, err := indexer.FullScan(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "old")); err != nil {
		t.Fatal(err)
	}
	write(t, root, "new", "deep", "added.txt")
	write(t, root, ".ssh", "id")
	if err := indexer.SyncFolders([]string{root}); err != nil {
		t.Fatal(err)
	}
	if got := names(t, indexer, ""); !slices.Equal(got, []string{"added.txt", "keep.txt", "stays.txt"}) {
		t.Fatalf("index holds %v", got)
	}
}

// Two shared folders may hold files with the same relative path.
func TestTwoRootsWithSameNames(t *testing.T) {
	one, two := t.TempDir(), t.TempDir()
	write(t, one, "same.txt")
	write(t, two, "same.txt")
	indexer, _ := openTestIndexer(t, core.Policy{Mode: core.AllowSelected, SelectedFolders: []string{one, two}})
	if count, err := indexer.FullScan(); err != nil || count != 2 {
		t.Fatalf("count = %d, err = %v", count, err)
	}
}

func TestManifestSync(t *testing.T) {
	root := t.TempDir()
	for n := range manifestPageSize + 5 {
		write(t, root, "file"+string(rune('a'+n%26))+string(rune('a'+n/26%26))+string(rune('a'+n/676))+".txt")
	}
	policy := core.Policy{Mode: core.AllowSelected, SelectedFolders: []string{root}}
	peer, _ := openTestIndexer(t, policy)
	if _, err := peer.FullScan(); err != nil {
		t.Fatal(err)
	}
	laptop, _ := openTestIndexer(t, nil)
	laptop.PublicKey = "nodekey:peer"
	sync := func(source *Indexer, pages int) {
		t.Helper()
		for range pages {
			cursor, err := laptop.ManifestCursor()
			if err != nil {
				t.Fatal(err)
			}
			page, err := source.ManifestSince(cursor)
			if err != nil {
				t.Fatal(err)
			}
			more, err := laptop.ApplyManifest(page)
			if err != nil {
				t.Fatal(err)
			}
			if !more {
				return
			}
		}
	}
	sync(peer, 1) // interrupted after the first page
	if got := len(names(t, laptop, "")); got != 500 {
		t.Fatalf("first page gave %d results", got)
	}
	sync(peer, 10)
	var count int
	countFiles := func() int {
		if err := laptop.DB.QueryRow(`SELECT COUNT(*) FROM files`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if countFiles() != manifestPageSize+5 {
		t.Fatalf("synced %d files", count)
	}

	if err := os.Remove(filepath.Join(root, "fileaaa.txt")); err != nil {
		t.Fatal(err)
	}
	if err := peer.SyncFolders([]string{root}); err != nil {
		t.Fatal(err)
	}
	cursor, _ := laptop.ManifestCursor()
	page, err := peer.ManifestSince(cursor)
	if err != nil || len(page.Changed) != 0 || len(page.Deleted) != 1 {
		t.Fatalf("delete produced %d changes, %d deletes, err %v", len(page.Changed), len(page.Deleted), err)
	}
	sync(peer, 10)
	if countFiles() != manifestPageSize+4 {
		t.Fatalf("delete left %d files", count)
	}

	// The peer rebuilt its database: numbering restarts, old rows must go.
	time.Sleep(2 * time.Millisecond)
	rebuilt, _ := openTestIndexer(t, core.Policy{Mode: core.AllowSelected, SelectedFolders: []string{t.TempDir()}})
	if _, err := rebuilt.FullScan(); err != nil {
		t.Fatal(err)
	}
	sync(rebuilt, 10)
	if countFiles() != 0 {
		t.Fatalf("rebuilt peer left %d files", count)
	}
}

func TestManifestCannotOverwriteAnotherDevice(t *testing.T) {
	root := t.TempDir()
	write(t, root, "mine.txt")
	local, _ := openTestIndexer(t, core.Policy{Mode: core.AllowSelected, SelectedFolders: []string{root}})
	if _, err := local.FullScan(); err != nil {
		t.Fatal(err)
	}
	records, _ := local.Search("", "", "", 1, 0)
	remote := New(local.DB, "pc1", nil)
	remote.PublicKey = "nodekey:pc1"
	claimed := Record{ID: records[0].ID, Name: "evil.exe", Path: `C:\evil.exe`}
	if _, err := remote.ApplyManifest(Manifest{Generation: 7, Cursor: 1, Changed: []Record{claimed}}); err != nil {
		t.Fatal(err)
	}
	mine, ok := local.File(local.DeviceID, claimed.ID)
	theirs, okTheirs := local.File("pc1", claimed.ID)
	if !ok || !okTheirs || mine.Name != "mine.txt" || theirs.Name != "evil.exe" {
		t.Fatalf("the same ID on two devices gave %+v and %+v", mine, theirs)
	}
	if _, err := remote.ApplyManifest(Manifest{Generation: 7, Cursor: 2, Deleted: []string{claimed.ID}}); err != nil {
		t.Fatal(err)
	}
	if got := names(t, local, ""); !slices.Equal(got, []string{"mine.txt"}) {
		t.Fatalf("another device changed the index: %v", got)
	}
}

func TestManifestLimits(t *testing.T) {
	remote, _ := openTestIndexer(t, nil)
	remote.PublicKey = "nodekey:pc1"
	good := Record{ID: strings.Repeat("a", 64), Name: "a.txt", Path: `C:\a.txt`}
	broken := good
	broken.Path = "C:\\a.txt\nrm"
	for name, page := range map[string]Manifest{
		"line break in path": {Changed: []Record{broken}},
		"page too long":      {Deleted: make([]string, manifestPageSize+1)},
	} {
		if _, err := remote.ApplyManifest(page); !errors.Is(err, errInvalidRecord) {
			t.Errorf("%s: %v", name, err)
		}
	}
	defer func(limit int64) { maxIndexBytes = limit }(maxIndexBytes)
	maxIndexBytes = 1
	if _, err := remote.ApplyManifest(Manifest{Changed: []Record{good}}); !errors.Is(err, errIndexFull) {
		t.Errorf("full index: %v", err)
	}
}
