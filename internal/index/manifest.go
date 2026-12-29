package index

import (
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const manifestPageSize = 1000

// maxIndexBytes stops a paired PC from filling this disk: room for millions of files.
var maxIndexBytes int64 = 4 << 30

var (
	validFileID      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errInvalidRecord = errors.New("invalid manifest record")
	errIndexFull     = errors.New("the file index is full")
)

// Manifest is one page of a PC's changes. Generation identifies the database
// that numbered them; a different one means the numbering started again.
type Manifest struct {
	Generation int64    `json:"generation"`
	Cursor     int64    `json:"cursor"`
	More       bool     `json:"more"`
	Changed    []Record `json:"changed"`
	Deleted    []string `json:"deleted"`
}

func (i *Indexer) syncState() (cursor, generation int64, err error) {
	if _, err = i.DB.Exec(
		`INSERT OR IGNORE INTO manifest_sync(device_id,cursor,generation,updated_unix_ms) VALUES(?,0,?,?)`,
		i.DeviceID, time.Now().UnixMilli(), time.Now().UnixMilli()); err != nil {
		return 0, 0, err
	}
	err = i.DB.QueryRow(`SELECT cursor,generation FROM manifest_sync WHERE device_id=?`, i.DeviceID).
		Scan(&cursor, &generation)
	return cursor, generation, err
}

func (i *Indexer) ManifestCursor() (int64, error) {
	cursor, _, err := i.syncState()
	return cursor, err
}

func saveCursor(db execer, deviceID string, cursor, generation int64) error {
	_, err := db.Exec(`UPDATE manifest_sync SET cursor=?,generation=?,updated_unix_ms=? WHERE device_id=?`,
		cursor, generation, time.Now().UnixMilli(), deviceID)
	return err
}

func (i *Indexer) SaveManifestCursor(cursor int64) error {
	_, generation, err := i.syncState()
	if err != nil {
		return err
	}
	return saveCursor(i.DB, i.DeviceID, cursor, generation)
}

// ManifestSince returns this PC's changes numbered after since.
func (i *Indexer) ManifestSince(since int64) (Manifest, error) {
	_, generation, err := i.syncState()
	if err != nil {
		return Manifest{}, err
	}
	page := Manifest{Generation: generation, Cursor: since, Changed: []Record{}, Deleted: []string{}}
	rows, err := i.DB.Query(
		`SELECT c.seq,c.file_id,f.absolute_path,f.name,f.size_bytes,f.modified_unix_ms,f.file_type
		 FROM file_changes c LEFT JOIN files f ON f.id=c.file_id
		 WHERE c.device_id=? AND c.seq>? ORDER BY c.seq LIMIT ?`, i.DeviceID, since, manifestPageSize)
	if err != nil {
		return Manifest{}, err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var id string
		var path, name, kind sql.NullString
		var size, modified sql.NullInt64
		if err := rows.Scan(&page.Cursor, &id, &path, &name, &size, &modified, &kind); err != nil {
			return Manifest{}, err
		}
		count++
		if !path.Valid {
			page.Deleted = append(page.Deleted, id)
			continue
		}
		page.Changed = append(page.Changed, Record{ID: id, DeviceID: i.DeviceID, Path: path.String, Name: name.String,
			SizeBytes: size.Int64, ModifiedUnixMS: modified.Int64, FileType: kind.String})
	}
	page.More = count == manifestPageSize
	return page, rows.Err()
}

// ApplyManifest stores one page and its cursor together, so an interrupted sync
// resumes where it stopped. It reports whether another request is needed.
func (i *Indexer) ApplyManifest(page Manifest) (more bool, err error) {
	if len(page.Changed)+len(page.Deleted) > manifestPageSize {
		return false, errInvalidRecord
	}
	var size int64
	if err := i.DB.QueryRow(`SELECT page_count*page_size FROM pragma_page_count, pragma_page_size`).Scan(&size); err != nil {
		return false, err
	}
	if size > maxIndexBytes && len(page.Changed) > 0 {
		return false, errIndexFull
	}
	if err := i.ensureDevice(); err != nil {
		return false, err
	}
	cursor, generation, err := i.syncState()
	if err != nil {
		return false, err
	}
	tx, err := i.DB.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if page.Generation != generation {
		if _, err := tx.Exec(`DELETE FROM files WHERE device_id=?`, i.DeviceID); err != nil {
			return false, err
		}
		if cursor != 0 { // this page began in the middle of the new numbering
			if err := saveCursor(tx, i.DeviceID, 0, page.Generation); err != nil {
				return false, err
			}
			return true, tx.Commit()
		}
	}
	for _, record := range page.Changed {
		if !validFileID.MatchString(record.ID) || record.Name == "" || record.Path == "" || record.SizeBytes < 0 ||
			strings.ContainsFunc(record.Name+record.Path, unicode.IsControl) {
			return false, errInvalidRecord
		}
		record.FileType = fileType(record.Name)
		if err := i.upsert(tx, record); err != nil {
			return false, err
		}
	}
	for _, id := range page.Deleted {
		if _, err := tx.Exec(`DELETE FROM files WHERE id=? AND device_id=?`, id, i.DeviceID); err != nil {
			return false, err
		}
	}
	if err := saveCursor(tx, i.DeviceID, page.Cursor, page.Generation); err != nil {
		return false, err
	}
	return page.More && page.Cursor > cursor, tx.Commit()
}
