//go:build windows

package core

import (
	"encoding/binary"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type ProcessInfo struct {
	PID             int32  `json:"pid"`
	StartTimeUnixMS int64  `json:"start_time_unix_ms"`
	Name            string `json:"name"`
	MemoryBytes     uint64 `json:"memory_bytes"`
	Protected       bool   `json:"protected"`
}

type processEntry struct {
	Size            uint32
	CntUsage        uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	CntThreads      uint32
	ParentProcessID uint32
	PriorityClass   uint32
	Flags           uint32
	ExeFile         [260]uint16
}

type memoryCounters struct {
	Size                       uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

func ListProcesses() ([]ProcessInfo, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snapshot)

	entry := processEntry{Size: uint32(unsafe.Sizeof(processEntry{}))}
	result, _, callErr := windows.NewLazySystemDLL("kernel32.dll").NewProc("Process32FirstW").Call(
		uintptr(snapshot),
		uintptr(unsafe.Pointer(&entry)),
	)
	if result == 0 {
		return nil, callErr
	}

	var processes []ProcessInfo
	for {
		name := syscall.UTF16ToString(entry.ExeFile[:])
		info := ProcessInfo{
			PID:       int32(entry.ProcessID),
			Name:      name,
			Protected: isProtectedPID(entry.ProcessID, name),
		}
		if handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_SET_QUOTA, false, entry.ProcessID); err == nil {
			info.MemoryBytes = workingSet(handle)
			info.StartTimeUnixMS = processStartTime(handle)
			windows.CloseHandle(handle)
		}
		processes = append(processes, info)

		result, _, _ = windows.NewLazySystemDLL("kernel32.dll").NewProc("Process32NextW").Call(
			uintptr(snapshot),
			uintptr(unsafe.Pointer(&entry)),
		)
		if result == 0 {
			break
		}
		entry.Size = uint32(unsafe.Sizeof(processEntry{}))
	}
	return processes, nil
}

func isProtectedPID(pid uint32, name string) bool {
	if pid == 0 || pid == 4 {
		return true
	}
	lower := strings.ToLower(name)
	if strings.Contains(lower, "pc-hub") || strings.Contains(lower, "pchub") {
		return true
	}
	if pid == uint32(os.Getpid()) {
		return true
	}
	return false
}

func workingSet(handle windows.Handle) uint64 {
	psapi := windows.NewLazySystemDLL("psapi.dll")
	proc := psapi.NewProc("GetProcessMemoryInfo")
	counters := memoryCounters{Size: uint32(unsafe.Sizeof(memoryCounters{}))}
	result, _, _ := proc.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&counters)),
		uintptr(counters.Size),
	)
	if result == 0 {
		return 0
	}
	return uint64(counters.WorkingSetSize)
}

func processStartTime(handle windows.Handle) int64 {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(handle, &creation, &exit, &kernel, &user); err != nil {
		return 0
	}
	value := (uint64(creation.HighDateTime) << 32) | uint64(creation.LowDateTime)
	return int64(value/10000 - 11644473600000)
}

func TrimWorkingSet(pid int32) (uint64, uint64, error) {
	if pid <= 0 || isProtectedPID(uint32(pid), "") {
		return 0, 0, ErrProtectedProcess
	}
	handle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return 0, 0, err
	}
	defer windows.CloseHandle(handle)

	before := workingSet(handle)
	if err := windows.SetProcessWorkingSetSizeEx(handle, ^uintptr(0), ^uintptr(0), 0); err != nil {
		return before, before, err
	}
	after := workingSet(handle)
	return before, after, nil
}

func ProcessStartTime(pid int32) (int64, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(handle)
	value := processStartTime(handle)
	if value == 0 {
		return 0, os.ErrInvalid
	}
	return value, nil
}

var ErrProtectedProcess = os.ErrPermission

func KillProcess(pid int32, startTime int64) error {
	if pid <= 0 {
		return os.ErrInvalid
	}
	actual, err := ProcessStartTime(pid)
	if err != nil {
		return err
	}
	if actual != startTime {
		return os.ErrInvalid
	}
	list, err := ListProcesses()
	if err != nil {
		return err
	}
	for _, process := range list {
		if process.PID == pid {
			if process.Protected {
				return ErrProtectedProcess
			}
		}
	}
	handle, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	return windows.TerminateProcess(handle, 1)
}

func CPUStats() (uint64, error) {
	return 0, nil
}

func AuditWrite(path, line string) error {
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	buf := make([]byte, 4)
	binary.LittleEndian.PutUint32(buf, uint32(len(line)))
	_, err = file.Write(buf)
	if err == nil {
		_, err = file.WriteString(line)
	}
	return err
}
