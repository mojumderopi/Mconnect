//go:build windows

package hub

import (
	"context"
	"log"
	"slices"
	"time"

	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/pipe"
	"golang.org/x/sys/windows"
)

const (
	minScanGap    = 2 * time.Hour
	maxScanGap    = 12 * time.Hour
	minRescanGap  = 10 * time.Minute
	scanRetry     = time.Minute
	watchInterval = 5 * time.Second
	busyCPU       = 80
	trimInterval  = 10 * time.Minute
	trimProcesses = 20
)

var procSetThreadExecutionState = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetThreadExecutionState")

// scanGap keeps scanning near one percent of the time.
func scanGap(scan time.Duration) time.Duration {
	return min(maxScanGap, max(minScanGap, 100*scan))
}

func (h *hub) stats() (core.Stats, error) {
	var stats core.Stats
	err := h.core.Call("status", nil, &stats)
	return stats, err
}

// pauseScan holds a full scan while the PC is on battery or busy.
func (h *hub) pauseScan() {
	now := time.Now()
	if now.UnixNano() < h.nextCheck.Load() {
		return
	}
	for {
		stats, err := h.stats()
		if err != nil || (!stats.OnBattery && stats.CPUPercent < busyCPU) {
			break // without a core the scan itself stops
		}
		if !h.waiting.Swap(true) {
			log.Printf("scan paused: on battery %t, CPU %d%%", stats.OnBattery, stats.CPUPercent)
		}
		time.Sleep(30 * time.Second)
	}
	h.waiting.Store(false)
	h.paused.Add(int64(time.Since(now)))
	h.nextCheck.Store(time.Now().Add(5 * time.Second).UnixNano())
}

func (h *hub) scanLoop(ctx context.Context) {
	for {
		started := time.Now()
		h.paused.Store(0)
		count, err := h.files.Index.FullScan()
		active := time.Since(started) - time.Duration(h.paused.Load())
		wait := scanGap(active)
		if err != nil {
			log.Printf("scan failed: %v", err)
			wait = scanRetry
		} else {
			log.Printf("scan found %d files in %s; next in %s", count, active.Round(time.Millisecond), wait)
			h.sweepThumbs()
		}
		// A watcher overflow brings the next scan forward, but not at once.
		if !sleep(ctx, min(wait, minRescanGap)) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-h.rescan:
		case <-time.After(max(0, wait-minRescanGap)):
		}
	}
}

func (h *hub) requestRescan() {
	select {
	case h.rescan <- struct{}{}:
	default:
	}
}

func (h *hub) watchLoop(ctx context.Context) {
	for sleep(ctx, watchInterval) {
		var changes core.Changes
		if h.core.Call("changes", nil, &changes) != nil {
			h.requestRescan() // changes in a lost answer are not reported again
			continue
		}
		if len(changes.Folders) > 0 {
			if err := h.files.Index.SyncFolders(changes.Folders); err != nil {
				log.Printf("update changed folders: %v", err)
				changes.Overflow = true
			}
		}
		if changes.Overflow {
			h.requestRescan()
		}
	}
}

func (h *hub) sweepThumbs() {
	if err := h.files.Thumbs.Sweep(func(id string) bool {
		var one int
		return h.db.QueryRow(`SELECT 1 FROM files WHERE id=?`, id).Scan(&one) == nil
	}); err != nil {
		log.Printf("clean thumbnails: %v", err)
	}
}

// housekeeping handles keep-awake, automatic trim and, on the controller, the
// thumbnails of files that other PCs stopped sharing.
func (h *hub) housekeeping(ctx context.Context) {
	var lastTrim, lastSweep time.Time
	for sleep(ctx, time.Minute) {
		if time.Since(lastSweep) > time.Hour {
			h.sweepThumbs()
			lastSweep = time.Now()
		}
		stats, err := h.stats()
		if err != nil {
			continue
		}
		if h.cfg.KeepAwake && !stats.OnBattery {
			const systemRequired = 1 // restarts the idle timer; the screen may still turn off
			_, _, _ = procSetThreadExecutionState.Call(systemRequired)
		}
		enabled, threshold := h.local.Trim()
		if enabled && shouldTrim(stats, threshold) && time.Since(lastTrim) >= trimInterval {
			h.trimLargest()
			lastTrim = time.Now()
		}
	}
}

func shouldTrim(stats core.Stats, threshold int) bool {
	return stats.RAMTotalBytes > 0 && stats.RAMUsedBytes*100/stats.RAMTotalBytes >= uint64(threshold)
}

func (h *hub) trimLargest() {
	var processes []core.ProcessInfo
	if err := h.core.Call("processes", nil, &processes); err != nil {
		log.Printf("automatic trim: %v", err)
		return
	}
	processes = slices.DeleteFunc(processes, func(p core.ProcessInfo) bool { return p.Protected })
	slices.SortFunc(processes, func(a, b core.ProcessInfo) int {
		return int(b.MemoryBytes>>10) - int(a.MemoryBytes>>10)
	})
	trimmed := 0
	for _, process := range processes[:min(trimProcesses, len(processes))] {
		if h.core.Dispatch(pipe.Request{Command: "trim", Fields: map[string]any{
			"process_id": process.PID, "confirmed": true, "device_id": h.cfg.Device.Name + " (automatic)",
		}}).OK {
			trimmed++
		}
	}
	log.Printf("automatic trim: %d processes", trimmed)
}
