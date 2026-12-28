//go:build windows

package mesh

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"tailscale.com/ipn"
)

// sealedStore keeps the node's private keys encrypted for the service account
// with Windows data protection (DPAPI).
type sealedStore struct {
	path   string
	mu     sync.Mutex
	values map[ipn.StateKey][]byte
}

func openSealedStore(path string) (*sealedStore, error) {
	store := &sealedStore{path: path, values: map[ipn.StateKey][]byte{}}
	sealed, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, err
	}
	plain, err := protect(sealed, false)
	if err != nil {
		return nil, err
	}
	return store, json.Unmarshal(plain, &store.values)
}

func (s *sealedStore) ReadState(id ipn.StateKey) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, ok := s.values[id]
	if !ok {
		return nil, ipn.ErrStateNotExist
	}
	return append([]byte(nil), value...), nil
}

func (s *sealedStore) WriteState(id ipn.StateKey, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if value == nil {
		delete(s.values, id)
	} else {
		s.values[id] = append([]byte(nil), value...)
	}
	plain, err := json.Marshal(s.values)
	if err != nil {
		return err
	}
	sealed, err := protect(plain, true)
	if err != nil {
		return err
	}
	temporary := s.path + ".new"
	if err := os.WriteFile(temporary, sealed, 0600); err != nil {
		return err
	}
	return os.Rename(temporary, s.path)
}

func protect(data []byte, seal bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, windows.ERROR_INVALID_DATA
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	var err error
	if seal {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}
