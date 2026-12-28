//go:build windows

package core

import (
	"encoding/json"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/pc-hub/pc-hub/internal/pipe"
	"golang.org/x/sys/windows"
)

// Server answers pipe commands. Its policy is fixed for the life of the
// process: changing it means editing the administrator-only configuration and
// restarting the service.
type Server struct {
	Policy  *Policy
	Audit   io.Writer
	cpu     cpuMeter
	changes changeTracker
}

// Watch starts change tracking for every shared folder.
func (s *Server) Watch() {
	roots, _ := s.Policy.Roots()
	for _, root := range roots {
		go s.changes.watch(*s.Policy, root)
	}
}

func (s *Server) Dispatch(request pipe.Request) pipe.Response {
	switch request.Command {
	case "ping":
		return pipe.Response{OK: true, Data: "pong"}
	case "status":
		stats, err := readStats(&s.cpu)
		if err != nil {
			return pipe.Response{OK: false, Error: "status query failed"}
		}
		return pipe.Response{OK: true, Data: stats}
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
	case "roots":
		roots, err := s.policy().Roots()
		if err != nil {
			return pipe.Response{OK: false, Error: "folders refused"}
		}
		return pipe.Response{OK: true, Data: roots}
	case "changes":
		return pipe.Response{OK: true, Data: s.changes.take()}
	case "list_folder":
		path, err := pipe.DecodeString(request.Fields, "path", pipe.MaxPathBytes)
		after, _ := request.Fields["after"].(string)
		if err != nil {
			return pipe.Response{OK: false, Error: "invalid folder"}
		}
		listing, err := s.listFolder(path, after)
		if err != nil {
			return pipe.Response{OK: false, Error: "folder refused"}
		}
		return pipe.Response{OK: true, Data: listing}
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

func (s *Server) policy() Policy {
	if s.Policy == nil {
		return Policy{Mode: NoFileAccess}
	}
	return *s.Policy
}

// listFolder runs in Windows background mode so scans yield CPU and disk to
// whatever the user is doing.
func (s *Server) listFolder(path, after string) (Listing, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	thread := uintptr(windows.CurrentThread())
	const backgroundBegin, backgroundEnd = 0x10000, 0x20000
	_, _, _ = procSetThreadPriority.Call(thread, backgroundBegin)
	defer procSetThreadPriority.Call(thread, backgroundEnd)
	return s.policy().List(path, after)
}

func (s *Server) openFile(path string) (*os.File, error) {
	file, _, err := s.policy().Open(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, ErrPolicyDenied
	}
	return file, nil
}

// openFor duplicates a read-only handle for path into the client process.
func (s *Server) openFor(client uint32, request pipe.Request) pipe.Response {
	refused := pipe.Response{OK: false, Error: "file refused"}
	path, err := pipe.DecodeString(request.Fields, "path", pipe.MaxPathBytes)
	if err != nil {
		return refused
	}
	file, err := s.openFile(path)
	if err != nil {
		return refused
	}
	defer file.Close()
	process, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, client)
	if err != nil {
		return refused
	}
	defer windows.CloseHandle(process)
	var remote windows.Handle
	if err := windows.DuplicateHandle(windows.CurrentProcess(), windows.Handle(file.Fd()), process, &remote,
		windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, false, 0); err != nil {
		return refused
	}
	return pipe.Response{OK: true, Data: map[string]uint64{"handle": uint64(remote)}}
}

func (s *Server) audit(action, device string, pid int32, start int64, success bool) {
	s.writeAudit(map[string]any{
		"action":             action,
		"device_id":          device,
		"process_id":         pid,
		"start_time_unix_ms": start,
		"success":            success,
	})
}

func (s *Server) writeAudit(record map[string]any) {
	if s.Audit == nil {
		return
	}
	record["time"] = time.Now().UTC().Format(time.RFC3339)
	payload, _ := json.Marshal(record)
	_, _ = s.Audit.Write(append(payload, '\n'))
}
