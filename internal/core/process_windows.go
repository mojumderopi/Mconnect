//go:build windows

package core

import (
	"os"
	"path/filepath"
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
		if handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID); err == nil {
			info.MemoryBytes = workingSet(handle)
			info.StartTimeUnixMS = processStartTime(handle)
			info.Protected = info.Protected || isCritical(handle)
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

// Windows stops or signs the user out when one of these ends.
var protectedNames = map[string]bool{
	"system": true, "registry": true, "memory compression": true, "smss.exe": true,
	"csrss.exe": true, "wininit.exe": true, "winlogon.exe": true, "services.exe": true,
	"lsass.exe": true, "lsaiso.exe": true, "svchost.exe": true, "fontdrvhost.exe": true,
	"dwm.exe": true,
}

func isProtectedPID(pid uint32, name string) bool {
	lower := strings.ToLower(name)
	return pid == 0 || pid == 4 || pid == uint32(os.Getpid()) || protectedNames[lower] ||
		strings.Contains(lower, "pc-hub") || strings.Contains(lower, "pchub")
}

// isCritical fails closed: a process it cannot check counts as critical.
func isCritical(handle windows.Handle) bool {
	var critical int32
	ok, _, _ := procIsProcessCritical.Call(uintptr(handle), uintptr(unsafe.Pointer(&critical)))
	return ok == 0 || critical != 0
}

// isProtectedHandle fails closed: a process it cannot identify is protected.
func isProtectedHandle(handle windows.Handle, pid int32) bool {
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(handle, 0, &buffer[0], &size); err != nil {
		return true
	}
	name := filepath.Base(windows.UTF16ToString(buffer[:size]))
	return isProtectedPID(uint32(pid), name) || isCritical(handle)
}

func processMemory(handle windows.Handle) (memoryCounters, bool) {
	counters := memoryCounters{Size: uint32(unsafe.Sizeof(memoryCounters{}))}
	result, _, _ := windows.NewLazySystemDLL("psapi.dll").NewProc("GetProcessMemoryInfo").Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&counters)),
		uintptr(counters.Size),
	)
	return counters, result != 0
}

func workingSet(handle windows.Handle) uint64 {
	counters, _ := processMemory(handle)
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
	if pid <= 0 {
		return 0, 0, os.ErrInvalid
	}
	handle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return 0, 0, err
	}
	defer windows.CloseHandle(handle)
	if isProtectedHandle(handle, pid) {
		return 0, 0, ErrProtectedProcess
	}

	before := workingSet(handle)
	if err := windows.SetProcessWorkingSetSizeEx(handle, ^uintptr(0), ^uintptr(0), 0); err != nil {
		return before, before, err
	}
	after := workingSet(handle)
	return before, after, nil
}

var ErrProtectedProcess = os.ErrPermission

// KillProcess checks identity and protection through the same handle it
// terminates, so a reused PID can never be hit.
func KillProcess(pid int32, startTime int64) error {
	if pid <= 0 || startTime <= 0 {
		return os.ErrInvalid
	}
	handle, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	if processStartTime(handle) != startTime {
		return os.ErrInvalid
	}
	if isProtectedHandle(handle, pid) {
		return ErrProtectedProcess
	}
	return windows.TerminateProcess(handle, 1)
}
