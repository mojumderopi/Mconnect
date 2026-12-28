//go:build windows

package core

import (
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetSystemTimes       = kernel32.NewProc("GetSystemTimes")
	procGetSystemPowerStatus = kernel32.NewProc("GetSystemPowerStatus")
	procIsProcessCritical    = kernel32.NewProc("IsProcessCritical")
	procSetThreadPriority    = kernel32.NewProc("SetThreadPriority")
)

type Stats struct {
	CPUPercent    int    `json:"cpu_percent"`
	RAMUsedBytes  uint64 `json:"ram_used_bytes"`
	RAMTotalBytes uint64 `json:"ram_total_bytes"`
	OnBattery     bool   `json:"on_battery"`
}

type cpuMeter struct {
	mu          sync.Mutex
	at          time.Time
	idle, total uint64
	percent     int
}

func filetimeTicks(value windows.Filetime) uint64 {
	return uint64(value.HighDateTime)<<32 | uint64(value.LowDateTime)
}

// sample returns average CPU use since the previous sample.
func (m *cpuMeter) sample() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if time.Since(m.at) < time.Second {
		return m.percent
	}
	var idle, kernel, user windows.Filetime
	if ok, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&idle)),
		uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user))); ok == 0 {
		return m.percent
	}
	idleNow, totalNow := filetimeTicks(idle), filetimeTicks(kernel)+filetimeTicks(user) // kernel includes idle
	if span := totalNow - m.total; span > 0 {
		m.percent = int(100 - min(100, (idleNow-m.idle)*100/span))
	}
	m.at, m.idle, m.total = time.Now(), idleNow, totalNow
	return m.percent
}

func readStats(cpu *cpuMeter) (Stats, error) {
	memory := struct {
		length, load uint32
		total, avail uint64
		rest         [5]uint64
	}{}
	memory.length = uint32(unsafe.Sizeof(memory))
	if ok, _, err := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&memory))); ok == 0 {
		return Stats{}, err
	}
	var power struct {
		acLine, batteryFlag, batteryPercent, saver byte
		life, fullLife                             uint32
	}
	if ok, _, err := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&power))); ok == 0 {
		return Stats{}, err
	}
	return Stats{
		CPUPercent:    cpu.sample(),
		RAMUsedBytes:  memory.total - memory.avail,
		RAMTotalBytes: memory.total,
		OnBattery:     power.acLine == 0,
	}, nil
}

// SelfUsage reports this process's total CPU time and peak working set.
func SelfUsage() (cpuMS int64, peakBytes uint64) {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(windows.CurrentProcess(), &creation, &exit, &kernel, &user); err == nil {
		cpuMS = int64((filetimeTicks(kernel) + filetimeTicks(user)) / 10000)
	}
	if counters, ok := processMemory(windows.CurrentProcess()); ok {
		peakBytes = uint64(counters.PeakWorkingSetSize)
	}
	return cpuMS, peakBytes
}
