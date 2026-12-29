package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestMigrateEmptyDatabase(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	version, err := SchemaVersion(db)
	if err != nil {
		t.Fatalf("SchemaVersion: %v", err)
	}
	if version != schemaVersion {
		t.Fatalf("schema version = %d, want %d", version, schemaVersion)
	}

	for _, table := range []string{"devices", "files", "scan_log", "file_changes", "settings"} {
		var count int
		if err := db.QueryRow(
			`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`,
			table,
		).Scan(&count); err != nil {
			t.Fatalf("check table %s: %v", table, err)
		}
		if count != 1 {
			t.Fatalf("table %s was not created", table)
		}
	}
}

// An index from before version 3 keeps its files and lets two PCs use one ID.
func TestMigrateOldDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = old.Exec(`
		CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_unix_ms INTEGER NOT NULL);
		INSERT INTO schema_migrations VALUES (2, 0);
		CREATE TABLE devices (id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, public_key TEXT NOT NULL, last_seen_unix_ms INTEGER);
		INSERT INTO devices(id, name, role, public_key) VALUES ('me', 'me', 'peer', ''), ('pc1', 'pc1', 'peer', 'key');
		CREATE TABLE files (id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
			relative_path TEXT NOT NULL, absolute_path TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, size_bytes INTEGER NOT NULL,
			modified_unix_ms INTEGER NOT NULL, file_type TEXT NOT NULL, UNIQUE(device_id, relative_path));
		INSERT INTO files VALUES ('one', 'me', 'a', 'a', 'a', 1, 1, '');
		CREATE TABLE thumbnails (file_id TEXT PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE);`)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second start must change nothing
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, statement := range []string{
		`INSERT INTO files VALUES ('one', 'pc1', 'a', 'a', '', 'a', 1, 1, '')`,
		`DELETE FROM files WHERE device_id='me'`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	var files, changes, deleted int
	if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM files), COUNT(*), SUM(deleted) FROM file_changes`).Scan(&files, &changes, &deleted); err != nil {
		t.Fatal(err)
	}
	if files != 1 || changes != 1 || deleted != 1 {
		t.Fatalf("%d files, %d changes, %d deletes", files, changes, deleted)
	}
}
