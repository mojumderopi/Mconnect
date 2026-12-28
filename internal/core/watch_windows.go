//go:build windows

package core

import (
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const maxPendingFolders = 4096

type Changes struct {
	Folders  []string `json:"folders"`
	Overflow bool     `json:"overflow"`
}

// changeTracker collects the folders in which something changed until the
// network service asks for them. Overflow tells it to rescan everything.
type changeTracker struct {
	mu       sync.Mutex
	folders  map[string]bool
	overflow bool
}

func (t *changeTracker) add(folder string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.folders == nil {
		t.folders = map[string]bool{}
	}
	if len(t.folders) >= maxPendingFolders {
		t.overflow = true
		return
	}
	t.folders[folder] = true
}

func (t *changeTracker) setOverflow() {
	t.mu.Lock()
	t.overflow = true
	t.mu.Unlock()
}

func (t *changeTracker) take() Changes {
	t.mu.Lock()
	defer t.mu.Unlock()
	changes := Changes{Folders: make([]string, 0, len(t.folders)), Overflow: t.overflow}
	for folder := range t.folders {
		changes.Folders = append(changes.Folders, folder)
	}
	t.folders, t.overflow = nil, false
	return changes
}

// watch reports changes below root for the life of the process.
func (t *changeTracker) watch(policy Policy, root string) {
	for {
		_ = t.watchOnce(policy, root)
		t.setOverflow() // changes may have been missed while not watching
		time.Sleep(30 * time.Second)
	}
}

func (t *changeTracker) watchOnce(policy Policy, root string) error {
	name, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)

	const mask = windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_DIR_NAME |
		windows.FILE_NOTIFY_CHANGE_SIZE | windows.FILE_NOTIFY_CHANGE_LAST_WRITE
	buffer := make([]uint32, 16*1024) // the API needs a DWORD-aligned buffer
	for {
		var length uint32
		if err := windows.ReadDirectoryChanges(handle, (*byte)(unsafe.Pointer(&buffer[0])),
			uint32(len(buffer)*4), true, mask, &length, nil, 0); err != nil {
			return err
		}
		if length == 0 {
			t.setOverflow()
			continue
		}
		for offset := uint32(0); ; {
			info := (*windows.FileNotifyInformation)(unsafe.Add(unsafe.Pointer(&buffer[0]), offset))
			relative := windows.UTF16ToString(unsafe.Slice(&info.FileName, info.FileNameLength/2))
			folder := filepath.Dir(filepath.Join(root, relative))
			if policy.checkResolved(folder) == nil {
				t.add(folder)
			}
			if info.NextEntryOffset == 0 {
				break
			}
			offset += info.NextEntryOffset
		}
	}
}
