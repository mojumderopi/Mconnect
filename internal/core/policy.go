package core

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type AccessMode string

const (
	AllowAll      AccessMode = "allow_all"
	AllowSelected AccessMode = "allow_selected"
	NoFileAccess  AccessMode = "no_file_access"
)

var ErrPolicyDenied = errors.New("file policy denied")

var alwaysBlockedBasenames = map[string]bool{
	".env":              true,
	".ssh":              true,
	"browser":           true,
	"chrome":            true,
	"credentials":       true,
	"credentialmanager": true,
	"tsnet-state":       true,
}

var alwaysBlockedSuffixes = []string{".pem", ".key", ".kdbx"}

type Policy struct {
	Mode            AccessMode
	SelectedFolders []string
}

func (p Policy) Resolve(candidate string) (string, error) {
	if p.Mode == NoFileAccess {
		return "", ErrPolicyDenied
	}
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return "", ErrPolicyDenied
	}
	if strings.Contains(candidate, "::") {
		return "", ErrPolicyDenied
	}
	if len(candidate) > 2 && candidate[1] == ':' && strings.Contains(candidate[2:], ":") {
		return "", ErrPolicyDenied
	}
	if strings.Contains(candidate, "~") {
		parts := strings.Split(filepath.Base(candidate), "~")
		if len(parts) == 2 && len(parts[0]) <= 6 {
			return "", ErrPolicyDenied
		}
	}
	if strings.Contains(candidate, "\x00") {
		return "", ErrPolicyDenied
	}

	absolute, err := filepath.Abs(candidate)
	if err != nil {
		return "", ErrPolicyDenied
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		if os.IsNotExist(err) {
			return "", ErrPolicyDenied
		}
		return "", ErrPolicyDenied
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", ErrPolicyDenied
	}
	if err := p.checkResolved(resolved); err != nil {
		return "", err
	}

	info, err := os.Lstat(resolved)
	if err != nil {
		return "", ErrPolicyDenied
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", ErrPolicyDenied
	}
	return resolved, nil
}

func (p Policy) checkResolved(resolved string) error {
	lower := strings.ToLower(filepath.Clean(resolved))
	base := strings.ToLower(filepath.Base(lower))
	if alwaysBlockedBasenames[base] {
		return ErrPolicyDenied
	}
	for _, suffix := range alwaysBlockedSuffixes {
		if strings.HasSuffix(base, suffix) {
			return ErrPolicyDenied
		}
	}
	windows := strings.ToLower(os.Getenv("WINDIR"))
	if windows != "" {
		if lower == windows || strings.HasPrefix(lower, windows+string(filepath.Separator)) {
			return ErrPolicyDenied
		}
	}
	programFiles := strings.ToLower(os.Getenv("ProgramFiles"))
	if programFiles != "" {
		if lower == programFiles || strings.HasPrefix(lower, programFiles+string(filepath.Separator)) {
			return ErrPolicyDenied
		}
	}
	if p.Mode == AllowAll {
		return nil
	}
	if p.Mode != AllowSelected {
		return ErrPolicyDenied
	}
	for _, folder := range p.SelectedFolders {
		selected, err := filepath.Abs(folder)
		if err != nil {
			continue
		}
		selected, err = filepath.EvalSymlinks(selected)
		if err != nil {
			continue
		}
		selected = filepath.Clean(selected)
		if lower == strings.ToLower(selected) || strings.HasPrefix(lower, strings.ToLower(selected)+string(filepath.Separator)) {
			return nil
		}
	}
	return ErrPolicyDenied
}

func (p Policy) IsBlockedName(name string) bool {
	lower := strings.ToLower(filepath.Base(name))
	if alwaysBlockedBasenames[lower] {
		return true
	}
	for _, suffix := range alwaysBlockedSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}
