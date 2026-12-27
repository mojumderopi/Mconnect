package store

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite"
)

const schemaVersion = 2

func Open(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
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
		`CREATE TABLE IF NOT EXISTS thumbnails (
			file_id TEXT PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
			cache_path TEXT NOT NULL,
			width INTEGER NOT NULL CHECK(width >= 0),
			height INTEGER NOT NULL CHECK(height >= 0),
			modified_unix_ms INTEGER NOT NULL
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
	if _, err := tx.Exec(
		`INSERT OR IGNORE INTO schema_migrations(version, applied_at_unix_ms)
		 VALUES (?, CAST(strftime('%s','now') AS INTEGER) * 1000)`,
		schemaVersion,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func SchemaVersion(db *sql.DB) (int, error) {
	var version int
	err := db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version)
	return version, err
}
