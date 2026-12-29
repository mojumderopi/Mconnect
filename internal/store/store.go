package store

import (
	"database/sql"
	"errors"
	"fmt"

	_ "modernc.org/sqlite"
)

const schemaVersion = 4

func Open(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000"); err != nil {
		db.Close()
		return nil, err
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func migrate(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	statements := []string{
		`CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at_unix_ms INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS devices (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			role TEXT NOT NULL CHECK(role IN ('controller','peer')),
			public_key TEXT NOT NULL,
			last_seen_unix_ms INTEGER,
			online INTEGER NOT NULL DEFAULT 0 CHECK(online IN (0,1))
		)`,
		`CREATE TABLE IF NOT EXISTS files (
			id TEXT PRIMARY KEY,
			device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
			relative_path TEXT NOT NULL,
			absolute_path TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL,
			size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
			modified_unix_ms INTEGER NOT NULL,
			file_type TEXT NOT NULL,
			UNIQUE(device_id, relative_path)
		)`,
		`CREATE TABLE IF NOT EXISTS scan_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			device_id TEXT NOT NULL,
			started_unix_ms INTEGER NOT NULL,
			duration_ms INTEGER NOT NULL CHECK(duration_ms >= 0),
			cpu_ms INTEGER NOT NULL CHECK(cpu_ms >= 0),
			peak_memory_bytes INTEGER NOT NULL CHECK(peak_memory_bytes >= 0)
		)`,
		`CREATE TABLE IF NOT EXISTS manifest_sync (
			device_id TEXT PRIMARY KEY,
			cursor INTEGER NOT NULL DEFAULT 0,
			generation INTEGER NOT NULL DEFAULT 1,
			updated_unix_ms INTEGER NOT NULL DEFAULT 0
		)`,
	}
	for _, statement := range statements {
		if _, err := tx.Exec(statement); err != nil {
			return fmt.Errorf("apply schema migration: %w", err)
		}
	}
	var columnCount int
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM pragma_table_info('files') WHERE name='absolute_path'`,
	).Scan(&columnCount); err != nil {
		return err
	}
	if columnCount == 0 {
		if _, err := tx.Exec(`ALTER TABLE files ADD COLUMN absolute_path TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	if err := migrateChangeLog(tx); err != nil {
		return fmt.Errorf("apply change log migration: %w", err)
	}
	if err := migrateFileKeys(tx); err != nil {
		return fmt.Errorf("apply file key migration: %w", err)
	}
	if _, err := tx.Exec(
		`INSERT OR IGNORE INTO schema_migrations(version, applied_at_unix_ms)
		 VALUES (?, CAST(strftime('%s','now') AS INTEGER) * 1000)`,
		schemaVersion,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// migrateChangeLog adds version 3: folder tracking, settings, and a change log
// that numbers every change to this PC's own files. Paired PCs ask for changes
// after the last number they stored. An empty public key marks this PC.
func migrateChangeLog(tx *sql.Tx) error {
	var version int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return err
	}
	if version >= 3 {
		return nil
	}
	for _, statement := range append([]string{
		`ALTER TABLE files ADD COLUMN folder TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`CREATE TABLE file_changes (
			seq INTEGER PRIMARY KEY AUTOINCREMENT,
			file_id TEXT NOT NULL UNIQUE,
			device_id TEXT NOT NULL,
			deleted INTEGER NOT NULL CHECK(deleted IN (0,1))
		)`,
		`INSERT INTO file_changes(file_id, device_id, deleted)
			SELECT id, device_id, 0 FROM files
			WHERE device_id IN (SELECT id FROM devices WHERE public_key = '')`,
	}, fileIndexesAndTriggers()...) {
		if _, err := tx.Exec(statement); err != nil {
			return err
		}
	}
	return nil
}

// migrateFileKeys adds version 4: a file is known by its device and its ID, so
// no PC can take the IDs of another PC's files. It also drops an unused table.
func migrateFileKeys(tx *sql.Tx) error {
	var version int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return err
	}
	if version >= 4 {
		return nil
	}
	const columns = `id,device_id,relative_path,absolute_path,folder,name,size_bytes,modified_unix_ms,file_type`
	for _, statement := range append([]string{
		`DROP TABLE IF EXISTS thumbnails`,
		`CREATE TABLE files_new (
			id TEXT NOT NULL,
			device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
			relative_path TEXT NOT NULL,
			absolute_path TEXT NOT NULL,
			folder TEXT NOT NULL,
			name TEXT NOT NULL,
			size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
			modified_unix_ms INTEGER NOT NULL,
			file_type TEXT NOT NULL,
			PRIMARY KEY(device_id, id),
			UNIQUE(device_id, relative_path)
		)`,
		`INSERT INTO files_new(` + columns + `) SELECT ` + columns + ` FROM files`,
		`DROP TABLE files`,
		`ALTER TABLE files_new RENAME TO files`,
		`CREATE INDEX files_id ON files(id)`,
	}, fileIndexesAndTriggers()...) {
		if _, err := tx.Exec(statement); err != nil {
			return err
		}
	}
	return nil
}

func fileIndexesAndTriggers() []string {
	const record = `
		DELETE FROM file_changes WHERE file_id = %[1]s.id;
		INSERT INTO file_changes(file_id, device_id, deleted) VALUES (%[1]s.id, %[1]s.device_id, %[2]d);`
	const local = `(SELECT public_key FROM devices WHERE id = %s.device_id) = ''`
	return []string{
		`CREATE INDEX files_folder ON files(device_id, folder)`,
		`CREATE INDEX files_modified ON files(modified_unix_ms)`,
		`CREATE TRIGGER files_inserted AFTER INSERT ON files WHEN ` + fmt.Sprintf(local, "NEW") +
			` BEGIN ` + fmt.Sprintf(record, "NEW", 0) + ` END`,
		`CREATE TRIGGER files_updated AFTER UPDATE ON files WHEN ` + fmt.Sprintf(local, "NEW") +
			` BEGIN ` + fmt.Sprintf(record, "NEW", 0) + ` END`,
		`CREATE TRIGGER files_deleted AFTER DELETE ON files WHEN ` + fmt.Sprintf(local, "OLD") +
			` BEGIN ` + fmt.Sprintf(record, "OLD", 1) + ` END`,
	}
}

// Setting returns a stored value, or "" when it was never set.
func Setting(db *sql.DB, key string) (string, error) {
	var value string
	err := db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

func SetSetting(db *sql.DB, key, value string) error {
	_, err := db.Exec(`INSERT INTO settings(key,value) VALUES(?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func SchemaVersion(db *sql.DB) (int, error) {
	var version int
	err := db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version)
	return version, err
}
