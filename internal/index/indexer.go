package index

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/pipe"
)

const maxSearchResults = 500

// photoTypes is what the "photo" search type means.
var photoTypes = []string{"jpg", "jpeg", "png", "gif", "webp", "heic", "heif", "mp4", "mov", "mkv", "avi", "webm"}

type Record struct {
	ID             string `json:"id"`
	DeviceID       string `json:"device_id"`
	Path           string `json:"path"`
	Name           string `json:"name"`
	SizeBytes      int64  `json:"size_bytes"`
	ModifiedUnixMS int64  `json:"modified_unix_ms"`
	FileType       string `json:"file_type"`
	Offline        bool   `json:"offline"`
}

// Source lists shared folders. core.Policy reads them directly; CoreSource asks
// the privileged core.
type Source interface {
	Roots() ([]string, error)
	List(path, after string) (core.Listing, error)
}

// CoreSource is the Source used by the low-rights network service.
type CoreSource struct{ Client *pipe.Client }

func (s CoreSource) Roots() ([]string, error) {
	var roots []string
	err := s.Client.Call("roots", nil, &roots)
	return roots, err
}

func (s CoreSource) List(path, after string) (core.Listing, error) {
	var listing core.Listing
	err := s.Client.Call("list_folder", map[string]any{"path": path, "after": after}, &listing)
	return listing, err
}

// Indexer maintains the stored files of one device.
type Indexer struct {
	DB        *sql.DB
	DeviceID  string
	PublicKey string // pinned key of a paired PC; empty for this PC
	Source    Source
	Pause     func() // called before each folder of a full scan; may block
	mu        sync.Mutex
}

func New(db *sql.DB, deviceID string, source Source) *Indexer {
	return &Indexer{DB: db, DeviceID: deviceID, Source: source}
}

func fileID(deviceID, absolutePath string) string {
	sum := sha256.Sum256([]byte(deviceID + "\x00" + strings.ToLower(filepath.Clean(absolutePath))))
	return hex.EncodeToString(sum[:])
}

func fileType(name string) string {
	return strings.TrimPrefix(strings.ToLower(filepath.Ext(name)), ".")
}

func (i *Indexer) ensureDevice() error {
	_, err := i.DB.Exec(
		`INSERT INTO devices(id,name,role,public_key) VALUES(?,?,'peer',?)
		 ON CONFLICT(id) DO UPDATE SET public_key=excluded.public_key`,
		i.DeviceID, i.DeviceID, i.PublicKey,
	)
	return err
}

// FullScan reconciles every shared folder and returns the number of files seen.
// Only files whose size, time or path changed are written.
func (i *Indexer) FullScan() (int, error) {
	if err := i.ensureDevice(); err != nil {
		return 0, err
	}
	started := time.Now()
	cpuBefore, _ := core.SelfUsage()
	if err := i.PurgeExcluded(i.Source); err != nil {
		return 0, err
	}
	roots, err := i.Source.Roots()
	if err != nil {
		return 0, err
	}
	total := 0
	for _, root := range roots {
		count, err := i.syncTree(root, true)
		total += count
		if err != nil {
			return total, err
		}
	}
	cpuAfter, peak := core.SelfUsage()
	_, err = i.DB.Exec(
		`INSERT INTO scan_log(device_id,started_unix_ms,duration_ms,cpu_ms,peak_memory_bytes)
		 VALUES(?,?,?,?,?)`,
		i.DeviceID, started.UnixMilli(), time.Since(started).Milliseconds(), cpuAfter-cpuBefore, int64(peak),
	)
	return total, err
}

// SyncFolders reconciles folders in which the core reported a change.
func (i *Indexer) SyncFolders(folders []string) error {
	if err := i.ensureDevice(); err != nil {
		return err
	}
	for _, folder := range folders {
		if _, err := i.syncTree(folder, false); err != nil {
			return err
		}
	}
	return nil
}

// syncTree reconciles a folder and then its subfolders: all of them in a full
// scan, otherwise only those the index does not know yet.
func (i *Indexer) syncTree(root string, full bool) (int, error) {
	total := 0
	pending := []string{root}
	for len(pending) > 0 {
		folder := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if full && i.Pause != nil {
			i.Pause()
		}
		count, subfolders, err := i.syncFolder(folder, full)
		if err != nil {
			return total, err
		}
		total += count
		pending = append(pending, subfolders...)
	}
	return total, nil
}

func (i *Indexer) list(folder string) (core.Listing, error) {
	listing, err := i.Source.List(folder, "")
	for page := listing; err == nil && page.More && len(page.Entries) > 0; {
		page, err = i.Source.List(folder, page.Entries[len(page.Entries)-1].Name)
		listing.Entries = append(listing.Entries, page.Entries...)
	}
	return listing, err
}

func (i *Indexer) syncFolder(folder string, full bool) (int, []string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	listing, err := i.list(folder)
	if errors.Is(err, pipe.ErrCoreUnavailable) {
		return 0, nil, err
	}
	if err != nil { // gone, or no longer shared
		return 0, nil, i.deleteTree(i.DB, folder)
	}
	folder = listing.Path

	known, err := i.childFolders(folder)
	if err != nil {
		return 0, nil, err
	}
	stored, err := i.storedFiles(folder)
	if err != nil {
		return 0, nil, err
	}
	tx, err := i.DB.Begin()
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()

	count := 0
	var subfolders []string
	present := map[string]bool{}
	for _, entry := range listing.Entries {
		path := filepath.Join(folder, entry.Name)
		if entry.Dir {
			present[entry.Name] = true
			if full || !known[entry.Name] {
				subfolders = append(subfolders, path)
			}
			continue
		}
		count++
		id := fileID(i.DeviceID, path)
		old, exists := stored[id]
		delete(stored, id)
		if exists && old == (Record{ID: id, Path: path, SizeBytes: entry.Size, ModifiedUnixMS: entry.ModifiedUnixMS}) {
			continue
		}
		if err := i.upsert(tx, Record{ID: id, Path: path, Name: entry.Name, SizeBytes: entry.Size,
			ModifiedUnixMS: entry.ModifiedUnixMS, FileType: fileType(entry.Name)}); err != nil {
			return 0, nil, err
		}
	}
	for id := range stored {
		if _, err := tx.Exec(`DELETE FROM files WHERE id=?`, id); err != nil {
			return 0, nil, err
		}
	}
	for name := range known {
		if !present[name] {
			if err := i.deleteTree(tx, filepath.Join(folder, name)); err != nil {
				return 0, nil, err
			}
		}
	}
	return count, subfolders, tx.Commit()
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func (i *Indexer) upsert(db execer, record Record) error {
	_, err := db.Exec(
		`INSERT INTO files(id,device_id,relative_path,absolute_path,folder,name,size_bytes,modified_unix_ms,file_type)
		 VALUES(?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(id) DO UPDATE SET
		 relative_path=excluded.relative_path,
		 absolute_path=excluded.absolute_path,
		 folder=excluded.folder,
		 name=excluded.name,
		 size_bytes=excluded.size_bytes,
		 modified_unix_ms=excluded.modified_unix_ms,
		 file_type=excluded.file_type
		 WHERE files.device_id=excluded.device_id`,
		record.ID, i.DeviceID, record.Path, record.Path, filepath.Dir(record.Path), record.Name,
		record.SizeBytes, record.ModifiedUnixMS, record.FileType,
	)
	return err
}

func (i *Indexer) storedFiles(folder string) (map[string]Record, error) {
	rows, err := i.DB.Query(
		`SELECT id,absolute_path,size_bytes,modified_unix_ms FROM files WHERE device_id=? AND folder=?`,
		i.DeviceID, folder)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stored := map[string]Record{}
	for rows.Next() {
		var record Record
		if err := rows.Scan(&record.ID, &record.Path, &record.SizeBytes, &record.ModifiedUnixMS); err != nil {
			return nil, err
		}
		stored[record.ID] = record
	}
	return stored, rows.Err()
}

// below returns the index range that holds every folder under the given one:
// ']' is the character after '\'.
func below(folder string) (from, to string) {
	folder = strings.TrimSuffix(folder, `\`)
	return folder + `\`, folder + `]`
}

func (i *Indexer) folders(query string, args ...any) ([]string, error) {
	rows, err := i.DB.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var folders []string
	for rows.Next() {
		var folder string
		if err := rows.Scan(&folder); err != nil {
			return nil, err
		}
		folders = append(folders, folder)
	}
	return folders, rows.Err()
}

// childFolders names the direct subfolders that have indexed files below them.
func (i *Indexer) childFolders(folder string) (map[string]bool, error) {
	from, to := below(folder)
	folders, err := i.folders(
		`SELECT DISTINCT folder FROM files WHERE device_id=? AND folder>? AND folder<?`, i.DeviceID, from, to)
	children := map[string]bool{}
	for _, path := range folders {
		name, _, _ := strings.Cut(strings.TrimPrefix(path, from), `\`)
		children[name] = true
	}
	return children, err
}

func (i *Indexer) deleteTree(db execer, folder string) error {
	from, to := below(folder)
	_, err := db.Exec(`DELETE FROM files WHERE device_id=? AND (folder=? OR (folder>=? AND folder<?))`,
		i.DeviceID, folder, from, to)
	return err
}

// deleteOutside removes files that are not below any of the given folders.
func (i *Indexer) deleteOutside(roots []string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	folders, err := i.folders(`SELECT DISTINCT folder FROM files WHERE device_id=?`, i.DeviceID)
	if err != nil {
		return err
	}
	for _, folder := range folders {
		if slices.ContainsFunc(roots, func(root string) bool { return core.Within(folder, root) }) {
			continue
		}
		if _, err := i.DB.Exec(`DELETE FROM files WHERE device_id=? AND folder=?`, i.DeviceID, folder); err != nil {
			return err
		}
	}
	return nil
}

// PurgeExcluded drops files outside the folders that source shares now.
func (i *Indexer) PurgeExcluded(source Source) error {
	roots, err := source.Roots()
	if err != nil {
		return err
	}
	return i.deleteOutside(roots)
}

// Search returns the newest matching files. The type "photo" matches every
// image and video type.
func (i *Indexer) Search(query, typeFilter, deviceID string, limit, offset int) ([]Record, error) {
	if len(query) > 256 || len(typeFilter) > 32 || len(deviceID) > 128 || offset < 0 {
		return nil, errors.New("invalid search")
	}
	if limit < 1 || limit > maxSearchResults {
		limit = maxSearchResults
	}
	where := []string{"1=1"}
	args := []any{}
	if query != "" {
		where = append(where, `name LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(query)+"%")
	}
	if typeFilter = strings.TrimPrefix(strings.ToLower(typeFilter), "."); typeFilter == "photo" {
		where = append(where, "file_type IN (?"+strings.Repeat(",?", len(photoTypes)-1)+")")
		for _, name := range photoTypes {
			args = append(args, name)
		}
	} else if typeFilter != "" {
		where = append(where, "file_type=?")
		args = append(args, typeFilter)
	}
	if deviceID != "" {
		where = append(where, "device_id=?")
		args = append(args, deviceID)
	}
	return i.records(strings.Join(where, " AND ")+` ORDER BY modified_unix_ms DESC, id LIMIT ? OFFSET ?`,
		append(args, limit, offset)...)
}

// File looks up one indexed file. Callers only ever name files by this ID.
func (i *Indexer) File(deviceID, id string) (Record, bool) {
	records, err := i.records(`device_id=? AND id=?`, deviceID, id)
	if err != nil || len(records) != 1 {
		return Record{}, false
	}
	return records[0], true
}

func (i *Indexer) records(where string, args ...any) ([]Record, error) {
	rows, err := i.DB.Query(
		`SELECT id,device_id,absolute_path,name,size_bytes,modified_unix_ms,file_type
		 FROM files WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := []Record{}
	for rows.Next() {
		var record Record
		if err := rows.Scan(&record.ID, &record.DeviceID, &record.Path, &record.Name,
			&record.SizeBytes, &record.ModifiedUnixMS, &record.FileType); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func escapeLike(value string) string {
	return strings.NewReplacer(`\`, `\\`, `_`, `\_`, `%`, `\%`).Replace(value)
}
