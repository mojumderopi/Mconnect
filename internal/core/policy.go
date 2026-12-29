//go:build windows

package core

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
)

type AccessMode string

const (
	AllowAll      AccessMode = "allow_all"
	AllowSelected AccessMode = "allow_selected"
	NoFileAccess  AccessMode = "no_file_access"
)

// listPageSize bounds one list_folder response well below the pipe limit.
const listPageSize = 5000

var ErrPolicyDenied = errors.New("file policy denied")

// Blocked wherever they appear in a path, so everything below them is blocked.
var alwaysBlockedNames = map[string]bool{
	".aws": true, ".azure": true, ".docker": true, ".env": true, ".gnupg": true,
	".kube": true, ".ssh": true, "1password": true, "bitwarden": true,
	"browser": true, "chrome": true, "credentialmanager": true, "credentials": true,
	"id_ed25519": true, "id_rsa": true, "keepass": true, "mozilla": true,
	"opera software": true, "tsnet-state": true, "user data": true,
	"$recycle.bin": true, "system volume information": true,
}

// Blocked below a shared folder, but not in the path of the folder itself: an
// administrator who picks a folder inside AppData means it.
var privateNames = map[string]bool{
	"appdata": true, "application data": true, "ntuser.dat": true, "system32": true, "windows.old": true,
}

var alwaysBlockedSuffixes = []string{".pem", ".key", ".kdbx", ".pfx", ".p12", ".ppk"}

var drivePath = regexp.MustCompile(`^[A-Za-z]:\\`)

type Policy struct {
	Mode            AccessMode
	SelectedFolders []string
}

type Entry struct {
	Name           string `json:"name"`
	Dir            bool   `json:"dir,omitempty"`
	Size           int64  `json:"size,omitempty"`
	ModifiedUnixMS int64  `json:"modified_unix_ms,omitempty"`
}

type Listing struct {
	Path    string  `json:"path"`
	Entries []Entry `json:"entries"`
	More    bool    `json:"more,omitempty"`
}

// Open opens candidate read-only and checks policy on the path Windows reports
// for the open handle, so nothing can be swapped between check and use.
func (p Policy) Open(candidate string) (*os.File, string, error) {
	if p.Mode == NoFileAccess || !drivePath.MatchString(candidate) ||
		strings.ContainsAny(candidate[2:], ":\x00") ||
		slices.Contains(strings.FieldsFunc(candidate, func(r rune) bool { return r == '\\' || r == '/' }), "..") {
		return nil, "", ErrPolicyDenied
	}
	file, err := os.Open(candidate)
	if err != nil {
		return nil, "", ErrPolicyDenied
	}
	final, err := finalPath(file)
	// A final path that differs means a junction, link, short name or trailing-dot
	// alias. The index only stores final paths, so no legitimate request differs.
	if err != nil || !strings.EqualFold(final, filepath.Clean(candidate)) || p.checkResolved(final) != nil {
		file.Close()
		return nil, "", ErrPolicyDenied
	}
	return file, final, nil
}

func (p Policy) Resolve(candidate string) (string, error) {
	file, final, err := p.Open(candidate)
	if err != nil {
		return "", err
	}
	file.Close()
	return final, nil
}

// finalPath returns the long, link-free drive path of an open handle.
func finalPath(file *os.File) (string, error) {
	buffer := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(windows.Handle(file.Fd()), &buffer[0], uint32(len(buffer)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buffer) {
			path := strings.TrimPrefix(windows.UTF16ToString(buffer[:n]), `\\?\`)
			if !drivePath.MatchString(path) { // network share or device
				return "", ErrPolicyDenied
			}
			return path, nil
		}
		buffer = make([]uint16, n+1)
	}
}

// FinalFolder returns the link-free path of a folder.
func FinalFolder(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return finalPath(file)
}

// Within reports whether path is folder or lies below it.
func Within(path, folder string) bool {
	path, folder = strings.ToLower(path), strings.ToLower(strings.TrimSuffix(folder, `\`))
	return strings.TrimSuffix(path, `\`) == folder || strings.HasPrefix(path, folder+`\`)
}

func (p Policy) checkResolved(resolved string) error {
	for _, part := range strings.Split(resolved, `\`) {
		if p.IsBlockedName(part) {
			return ErrPolicyDenied
		}
	}
	for _, name := range []string{"WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"} {
		if folder := os.Getenv(name); folder != "" && Within(resolved, folder) {
			return ErrPolicyDenied
		}
	}
	switch p.Mode {
	case AllowAll:
		if !p.hidesBelow(filepath.VolumeName(resolved), resolved) {
			return nil
		}
	case AllowSelected:
		for _, folder := range p.SelectedFolders {
			selected, err := selectedFolder(folder)
			if err == nil && Within(resolved, selected) && !p.hidesBelow(selected, resolved) {
				return nil
			}
		}
	}
	return ErrPolicyDenied
}

// selectedFolder refuses a folder that is no longer where the administrator
// chose it, such as one that a user replaced with a junction. Setup stores
// final paths.
func selectedFolder(folder string) (string, error) {
	final, err := FinalFolder(folder)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(final, filepath.Clean(folder)) {
		return "", ErrPolicyDenied
	}
	return final, nil
}

// hidesBelow reports whether a hidden name lies between folder and path.
func (p Policy) hidesBelow(folder, path string) bool {
	return slices.ContainsFunc(strings.Split(path[len(folder):], `\`), p.hides)
}

func (p Policy) hides(name string) bool {
	return strings.HasPrefix(name, ".") || privateNames[strings.ToLower(name)] || p.IsBlockedName(name)
}

func (p Policy) IsBlockedName(name string) bool {
	lower := strings.ToLower(name)
	if alwaysBlockedNames[lower] || strings.HasPrefix(lower, ".env.") {
		return true
	}
	return slices.ContainsFunc(alwaysBlockedSuffixes, func(suffix string) bool {
		return strings.HasSuffix(lower, suffix)
	})
}

// Roots returns the final paths of the folders this policy shares.
func (p Policy) Roots() ([]string, error) {
	candidates := p.SelectedFolders
	switch p.Mode {
	case AllowAll:
		candidates = nil
		for drive := 'A'; drive <= 'Z'; drive++ {
			root := string(drive) + `:\`
			pointer, _ := windows.UTF16PtrFromString(root)
			if kind := windows.GetDriveType(pointer); kind == windows.DRIVE_FIXED || kind == windows.DRIVE_REMOVABLE {
				candidates = append(candidates, root)
			}
		}
	case AllowSelected:
	default:
		candidates = nil
	}
	roots := []string{}
	for _, candidate := range candidates {
		final, err := selectedFolder(candidate)
		if err == nil && p.checkResolved(final) == nil && !slices.Contains(roots, final) {
			roots = append(roots, final)
		}
	}
	return roots, nil
}

// List returns one page of the plain files and folders in path whose names sort
// after the given name. Links and hidden names are left out.
func (p Policy) List(path, after string) (Listing, error) {
	folder, final, err := p.Open(path)
	if err != nil {
		return Listing{}, err
	}
	defer folder.Close()
	items, err := folder.ReadDir(-1)
	if err != nil {
		return Listing{}, ErrPolicyDenied
	}
	slices.SortFunc(items, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	listing := Listing{Path: final, Entries: []Entry{}}
	for _, item := range items {
		name := item.Name()
		if name <= after || p.hides(name) {
			continue
		}
		if !item.IsDir() && !item.Type().IsRegular() {
			continue
		}
		if len(listing.Entries) == listPageSize {
			listing.More = true
			break
		}
		entry := Entry{Name: name, Dir: item.IsDir()}
		if !entry.Dir {
			info, err := item.Info()
			if err != nil {
				continue
			}
			entry.Size, entry.ModifiedUnixMS = info.Size(), info.ModTime().UnixMilli()
		}
		listing.Entries = append(listing.Entries, entry)
	}
	return listing, nil
}
