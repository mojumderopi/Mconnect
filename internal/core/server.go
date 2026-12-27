package core

import (
	"encoding/json"
	"os"
	"strings"
	"sync"

	"github.com/pc-hub/pc-hub/internal/pipe"
)

type Server struct {
	Policy    *Policy
	mu        sync.RWMutex
	AuditPath string
}

func (s *Server) Dispatch(request pipe.Request) pipe.Response {
	switch request.Command {
	case "ping":
		return pipe.Response{OK: true, Data: "pong"}
	case "status":
		return pipe.Response{OK: true, Data: map[string]string{"state": "ready"}}
	case "processes":
		processes, err := ListProcesses()
		if err != nil {
			return pipe.Response{OK: false, Error: "process query failed"}
		}
		return pipe.Response{OK: true, Data: processes}
	case "trim":
		pid, err := requiredInt32(request.Fields, "process_id")
		device, _ := pipe.DecodeString(request.Fields, "device_id", 128)
		if err != nil || request.Fields["confirmed"] != true {
			return pipe.Response{OK: false, Error: "invalid trim request"}
		}
		before, after, err := TrimWorkingSet(pid)
		if err != nil {
			s.audit("trim", device, pid, 0, false)
			return pipe.Response{OK: false, Error: "trim refused"}
		}
		s.audit("trim", device, pid, 0, true)
		return pipe.Response{OK: true, Data: map[string]uint64{"before": before, "after": after}}
	case "kill":
		pid, err := requiredInt32(request.Fields, "process_id")
		startTime, err2 := requiredInt64(request.Fields, "start_time_unix_ms")
		device, err3 := pipe.DecodeString(request.Fields, "device_id", 128)
		if err != nil || err2 != nil || err3 != nil || request.Fields["confirmed"] != true {
			return pipe.Response{OK: false, Error: "invalid kill request"}
		}
		err = KillProcess(pid, startTime)
		s.audit("kill", device, pid, startTime, err == nil)
		if err != nil {
			return pipe.Response{OK: false, Error: "kill refused"}
		}
		return pipe.Response{OK: true}
	case "list_folder":
		path, err := pipe.DecodeString(request.Fields, "path", pipe.MaxPathBytes)
		if err != nil {
			return pipe.Response{OK: false, Error: "invalid folder"}
		}
		names, err := s.listFolder(path)
		if err != nil {
			return pipe.Response{OK: false, Error: "folder refused"}
		}
		return pipe.Response{OK: true, Data: names}
	case "open_file":
		path, err := pipe.DecodeString(request.Fields, "file_id", pipe.MaxFileIDLength)
		if err != nil {
			return pipe.Response{OK: false, Error: "invalid file"}
		}
		file, err := s.openFile(path)
		if err != nil {
			return pipe.Response{OK: false, Error: "file refused"}
		}
		defer file.Close()
		return pipe.Response{OK: true, Data: map[string]string{"handle": "read-only"}}
	case "set_policy":
		mode, err := pipe.DecodeString(request.Fields, "access_mode", 32)
		folders, _ := request.Fields["folders"].([]any)
		device, err2 := pipe.DecodeString(request.Fields, "device_id", 128)
		if err != nil || err2 != nil {
			return pipe.Response{OK: false, Error: "invalid policy"}
		}
		selected := make([]string, 0, len(folders))
		for _, value := range folders {
			text, ok := value.(string)
			if !ok || text == "" || len(text) > pipe.MaxPathBytes {
				return pipe.Response{OK: false, Error: "invalid folder"}
			}
			selected = append(selected, text)
		}
		s.mu.Lock()
		s.Policy = &Policy{Mode: AccessMode(mode), SelectedFolders: selected}
		s.mu.Unlock()
		s.audit("policy", device, 0, 0, true)
		_ = device
		return pipe.Response{OK: true}
	default:
		return pipe.Response{OK: false, Error: "unknown command"}
	}
}

func requiredInt32(fields map[string]any, name string) (int32, error) {
	value, ok := fields[name]
	number, okNumber := value.(float64)
	if !ok || !okNumber || number < 1 || number > 4294967295 || number != float64(int32(number)) {
		return 0, os.ErrInvalid
	}
	return int32(number), nil
}

func requiredInt64(fields map[string]any, name string) (int64, error) {
	value, ok := fields[name]
	number, okNumber := value.(float64)
	if !ok || !okNumber || number < 0 {
		return 0, os.ErrInvalid
	}
	return int64(number), nil
}

func (s *Server) listFolder(path string) ([]string, error) {
	s.mu.RLock()
	policy := s.Policy
	s.mu.RUnlock()
	if policy == nil {
		return nil, os.ErrPermission
	}
	resolved, err := policy.Resolve(path)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(resolved)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if policy.IsBlockedName(entry.Name()) || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		names = append(names, entry.Name())
	}
	return names, nil
}

func (s *Server) openFile(fileID string) (*os.File, error) {
	s.mu.RLock()
	policy := s.Policy
	s.mu.RUnlock()
	if policy == nil {
		return nil, os.ErrPermission
	}
	resolved, err := policy.Resolve(fileID)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return nil, os.ErrPermission
	}
	return os.Open(resolved)
}

func (s *Server) audit(action, device string, pid int32, start int64, success bool) {
	if s.AuditPath == "" {
		return
	}
	record := map[string]any{
		"action":             action,
		"device_id":          device,
		"process_id":         pid,
		"start_time_unix_ms": start,
		"success":            success,
	}
	payload, _ := json.Marshal(record)
	_ = AuditWrite(s.AuditPath, string(payload))
}
