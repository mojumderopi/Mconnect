package index

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/pc-hub/pc-hub/internal/core"
)

var ErrNoRoots = errors.New("no indexed roots")

type Record struct {
	ID             string `json:"id"`
	DeviceID       string `json:"device_id"`
	RelativePath   string `json:"relative_path"`
	Name           string `json:"name"`
	SizeBytes      int64  `json:"size_bytes"`
	ModifiedUnixMS int64  `json:"modified_unix_ms"`
	FileType       string `json:"file_type"`
	Offline        bool   `json:"offline"`
}

type Indexer struct {
	DB       *sql.DB
	DeviceID string
	Policy   core.Policy
	mu       sync.Mutex
	watcher  *fsnotify.Watcher
}

func New(db *sql.DB, deviceID string, policy core.Policy) *Indexer {
	return &Indexer{DB: db, DeviceID: deviceID, Policy: policy}
}

func (i *Indexer) roots() ([]string, error) {
	switch i.Policy.Mode {
	case core.AllowAll:
		roots := []string{}
		for _, drive := range "ABCDEFGHIJKLMNOPQRSTUVWXYZ" {
			path := string(drive) + `:\`
			if info, err := os.Stat(path); err == nil && info.IsDir() {
				roots = append(roots, path)
			}
		}
		return roots, nil
	case core.AllowSelected:
		if len(i.Policy.SelectedFolders) == 0 {
			return nil, ErrNoRoots
		}
		return i.Policy.SelectedFolders, nil
	default:
		return nil, ErrNoRoots
	}
}

func fileID(deviceID, absolutePath string) string {
	sum := sha256.Sum256([]byte(deviceID + "\x00" + strings.ToLower(filepath.Clean(absolutePath))))
	return hex.EncodeToString(sum[:])
}

func (i *Indexer) ensureDevice() error {
	_, err := i.DB.Exec(
		`INSERT OR IGNORE INTO devices(id,name,role,public_key,online)
		 VALUES(?,?,?,?,1)`,
		i.DeviceID, i.DeviceID, "peer", "",
	)
	return err
}

func (i *Indexer) FullScan() (int, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := i.ensureDevice(); err != nil {
		return 0, err
	}
	roots, err := i.roots()
	if err != nil {
		return 0, err
	}
	started := time.Now()
	seen := make(map[string]bool)
	total := 0
	for _, root := range roots {
		resolved, err := i.Policy.Resolve(root)
		if err != nil {
			continue
		}
		err = filepath.WalkDir(resolved, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if entry.IsDir() {
				if i.Policy.IsBlockedName(entry.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if i.Policy.IsBlockedName(entry.Name()) {
				return nil
			}
			info, err := entry.Info()
			if err != nil || info.Mode().IsDir() {
				return nil
			}
			id := fileID(i.DeviceID, path)
			seen[id] = true
			total++
			if total%500 == 0 {
				time.Sleep(time.Millisecond)
			}
			relative, _ := filepath.Rel(resolved, path)
			_, err = i.DB.Exec(
				`INSERT INTO files(id,device_id,relative_path,absolute_path,name,size_bytes,modified_unix_ms,file_type)
				 VALUES(?,?,?,?,?,?,?,?)
				 ON CONFLICT(id) DO UPDATE SET
				 relative_path=excluded.relative_path,
				 absolute_path=excluded.absolute_path,
				 name=excluded.name,
				 size_bytes=excluded.size_bytes,
				 modified_unix_ms=excluded.modified_unix_ms,
				 file_type=excluded.file_type`,
				id, i.DeviceID, relative, path, entry.Name(), info.Size(), info.ModTime().UnixMilli(),
				strings.TrimPrefix(strings.ToLower(filepath.Ext(entry.Name())), "."),
			)
			return err
		})
		if err != nil {
			return total, err
		}
	}
	if err := i.purgeMissing(seen); err != nil {
		return total, err
	}
	duration := time.Since(started).Milliseconds()
	_, err = i.DB.Exec(
		`INSERT INTO scan_log(device_id,started_unix_ms,duration_ms,cpu_ms,peak_memory_bytes)
		 VALUES(?,?,?,0,0)`,
		i.DeviceID, started.UnixMilli(), duration,
	)
	return total, err
}

func (i *Indexer) purgeMissing(seen map[string]bool) error {
	rows, err := i.DB.Query(`SELECT id FROM files WHERE device_id=?`, i.DeviceID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var stale []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if !seen[id] {
			stale = append(stale, id)
		}
	}
	tx, err := i.DB.Begin()
	if err != nil {
		return err
	}
	for _, id := range stale {
		if _, err := tx.Exec(`DELETE FROM thumbnails WHERE file_id=?`, id); err != nil {
			tx.Rollback()
			return err
		}
		if _, err := tx.Exec(`DELETE FROM files WHERE id=?`, id); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (i *Indexer) PurgeExcluded(policy core.Policy) error {
	i.Policy = policy
	if policy.Mode == core.NoFileAccess {
		_, err := i.DB.Exec(`DELETE FROM thumbnails WHERE file_id IN (SELECT id FROM files WHERE device_id=?); DELETE FROM files WHERE device_id=?`, i.DeviceID, i.DeviceID)
		return err
	}
	if policy.Mode != core.AllowSelected {
		return nil
	}
	rows, err := i.DB.Query(`SELECT id,absolute_path FROM files WHERE device_id=?`, i.DeviceID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var stale []string
	for rows.Next() {
		var id, absolute string
		if err := rows.Scan(&id, &absolute); err != nil {
			return err
		}
		allowed := false
		for _, selected := range policy.SelectedFolders {
			selected, err := filepath.Abs(selected)
			if err != nil {
				continue
			}
			selected = filepath.Clean(selected)
			absolute = filepath.Clean(absolute)
			if strings.EqualFold(absolute, selected) || strings.HasPrefix(strings.ToLower(absolute), strings.ToLower(selected)+string(filepath.Separator)) {
				allowed = true
				break
			}
		}
		if !allowed {
			stale = append(stale, id)
		}
	}
	for _, id := range stale {
		_, _ = i.DB.Exec(`DELETE FROM thumbnails WHERE file_id=?`, id)
		_, _ = i.DB.Exec(`DELETE FROM files WHERE id=?`, id)
	}
	return nil
}

func (i *Indexer) IncrementalScan() (int, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	rows, err := i.DB.Query(
		`SELECT id,absolute_path,size_bytes,modified_unix_ms FROM files WHERE device_id=?`,
		i.DeviceID,
	)
	if err != nil {
		return 0, err
	}
	type existing struct {
		id       string
		path     string
		size     int64
		modified int64
	}
	var entries []existing
	for rows.Next() {
		var entry existing
		if err := rows.Scan(&entry.id, &entry.path, &entry.size, &entry.modified); err != nil {
			rows.Close()
			return 0, err
		}
		entries = append(entries, entry)
	}
	rows.Close()

	changed := 0
	for _, entry := range entries {
		info, err := os.Stat(entry.path)
		if errors.Is(err, os.ErrNotExist) {
			_, _ = i.DB.Exec(`DELETE FROM thumbnails WHERE file_id=?`, entry.id)
			_, _ = i.DB.Exec(`DELETE FROM files WHERE id=?`, entry.id)
			changed++
			continue
		}
		if err != nil {
			continue
		}
		if info.Size() != entry.size || info.ModTime().UnixMilli() != entry.modified {
			if _, err := i.DB.Exec(
				`UPDATE files SET size_bytes=?,modified_unix_ms=?,name=? WHERE id=?`,
				info.Size(), info.ModTime().UnixMilli(), filepath.Base(entry.path), entry.id,
			); err != nil {
				return changed, err
			}
			changed++
		}
	}

	roots, err := i.roots()
	if err != nil {
		return changed, err
	}
	for _, root := range roots {
		resolved, err := i.Policy.Resolve(root)
		if err != nil {
			continue
		}
		_ = filepath.WalkDir(resolved, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if entry.IsDir() {
				if i.Policy.IsBlockedName(entry.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if i.Policy.IsBlockedName(entry.Name()) {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return nil
			}
			id := fileID(i.DeviceID, path)
			var count int
			if err := i.DB.QueryRow(`SELECT COUNT(*) FROM files WHERE id=?`, id).Scan(&count); err == nil && count == 0 {
				relative, _ := filepath.Rel(resolved, path)
				_, _ = i.DB.Exec(
					`INSERT INTO files(id,device_id,relative_path,absolute_path,name,size_bytes,modified_unix_ms,file_type)
					 VALUES(?,?,?,?,?,?,?,?)`,
					id, i.DeviceID, relative, path, entry.Name(), info.Size(), info.ModTime().UnixMilli(),
					strings.TrimPrefix(strings.ToLower(filepath.Ext(entry.Name())), "."),
				)
				changed++
			}
			return nil
		})
	}
	return changed, nil
}

func (i *Indexer) Search(query, typeFilter, deviceID string, limit int) ([]Record, error) {
	if len(query) > 256 || len(typeFilter) > 32 || len(deviceID) > 128 {
		return nil, errors.New("invalid search")
	}
	if limit < 1 || limit > 500 {
		limit = 500
	}
	where := []string{"1=1"}
	args := []any{}
	if query != "" {
		where = append(where, "name LIKE ?")
		args = append(args, "%"+escapeLike(query)+"%")
	}
	if typeFilter != "" {
		where = append(where, "file_type=?")
		args = append(args, strings.TrimPrefix(strings.ToLower(typeFilter), "."))
	}
	if deviceID != "" {
		where = append(where, "device_id=?")
		args = append(args, deviceID)
	}
	args = append(args, limit)
	rows, err := i.DB.Query(
		`SELECT id,device_id,relative_path,name,size_bytes,modified_unix_ms,file_type
		 FROM files WHERE `+strings.Join(where, " AND ")+` ORDER BY modified_unix_ms DESC LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := []Record{}
	for rows.Next() {
		var record Record
		if err := rows.Scan(&record.ID, &record.DeviceID, &record.RelativePath, &record.Name,
			&record.SizeBytes, &record.ModifiedUnixMS, &record.FileType); err != nil {
			return nil, err
		}
		record.Offline = i.DeviceID != record.DeviceID
		records = append(records, record)
	}
	return records, nil
}

func (i *Indexer) ManifestCursor() (int64, error) {
	var cursor int64
	err := i.DB.QueryRow(
		`SELECT cursor FROM manifest_sync WHERE device_id=?`,
		i.DeviceID,
	).Scan(&cursor)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = i.DB.Exec(
			`INSERT INTO manifest_sync(device_id,cursor,generation,updated_unix_ms)
			 VALUES(?,0,1,?)`,
			i.DeviceID, time.Now().UnixMilli(),
		)
		return 0, err
	}
	return cursor, err
}

func (i *Indexer) SaveManifestCursor(cursor int64) error {
	_, err := i.DB.Exec(
		`INSERT INTO manifest_sync(device_id,cursor,generation,updated_unix_ms)
		 VALUES(?, ?, 1, ?)
		 ON CONFLICT(device_id) DO UPDATE SET
		 cursor=excluded.cursor,
		 updated_unix_ms=excluded.updated_unix_ms`,
		i.DeviceID, cursor, time.Now().UnixMilli(),
	)
	return err
}

func escapeLike(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `_`, `\_`, `%`, `\%`)
	return replacer.Replace(value)
}

func (i *Indexer) StartWatcher() error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	i.watcher = watcher
	roots, err := i.roots()
	if err != nil {
		watcher.Close()
		return err
	}
	for _, root := range roots {
		resolved, err := i.Policy.Resolve(root)
		if err != nil {
			continue
		}
		_ = filepath.WalkDir(resolved, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr == nil && entry.IsDir() {
				if i.Policy.IsBlockedName(entry.Name()) {
					return filepath.SkipDir
				}
				_ = watcher.Add(path)
			}
			return nil
		})
	}
	return nil
}

func (i *Indexer) Watch() {
	if i.watcher == nil {
		return
	}
	timer := time.NewTimer(0)
	if !timer.Stop() {
		<-timer.C
	}
	var pending bool
	var overflow bool
	for {
		select {
		case event, ok := <-i.watcher.Events:
			if !ok {
				return
			}
			if event.Op&(fsnotify.Create|fsnotify.Write|fsnotify.Remove|fsnotify.Rename) != 0 {
				pending = true
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(750 * time.Millisecond)
			}
		case err, ok := <-i.watcher.Errors:
			if !ok {
				return
			}
			if err != nil {
				pending = true
				overflow = true
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(0)
			}
		case <-timer.C:
			if pending {
				pending = false
				if overflow {
					overflow = false
					_, _ = i.FullScan()
				} else {
					_, _ = i.IncrementalScan()
				}
			}
		}
	}
}
