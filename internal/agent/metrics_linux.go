//go:build linux

package agent

import (
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type linuxCPUState struct {
	mu        sync.Mutex
	havePrev  bool
	prevIdle  uint64
	prevTotal uint64
}

var linuxCPU linuxCPUState

func readLinuxCPUTotals() (idle, total uint64, ok bool) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	firstLine := strings.SplitN(string(data), "\n", 2)[0]
	fields := strings.Fields(firstLine)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	for idx, raw := range fields[1:] {
		val, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return 0, 0, false
		}
		total += val
		// idle (index 3) + iowait (index 4)
		if idx == 3 || idx == 4 {
			idle += val
		}
	}
	return idle, total, total > 0
}

// sampleCPUUsagePercent computes overall CPU usage percentage (0-100, 1 decimal) from /proc/stat.
func sampleCPUUsagePercent() *float64 {
	linuxCPU.mu.Lock()
	defer linuxCPU.mu.Unlock()
	if !linuxCPU.havePrev {
		idle1, total1, ok := readLinuxCPUTotals()
		if !ok {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
		idle2, total2, ok := readLinuxCPUTotals()
		if !ok || total2 <= total1 {
			linuxCPU.havePrev = true
			linuxCPU.prevIdle = idle1
			linuxCPU.prevTotal = total1
			return nil
		}
		linuxCPU.havePrev = true
		linuxCPU.prevIdle = idle2
		linuxCPU.prevTotal = total2
		return calcCPUPercent(idle1, total1, idle2, total2)
	}
	idle, total, ok := readLinuxCPUTotals()
	if !ok {
		return nil
	}
	prevIdle, prevTotal := linuxCPU.prevIdle, linuxCPU.prevTotal
	linuxCPU.prevIdle = idle
	linuxCPU.prevTotal = total
	if total <= prevTotal {
		return nil
	}
	return calcCPUPercent(prevIdle, prevTotal, idle, total)
}

func calcCPUPercent(idle1, total1, idle2, total2 uint64) *float64 {
	if total2 <= total1 || idle2 < idle1 {
		return nil
	}
	dTotal := float64(total2 - total1)
	dIdle := float64(idle2 - idle1)
	usage := (1.0 - dIdle/dTotal) * 100.0
	if usage < 0 {
		usage = 0
	}
	if usage > 100 {
		usage = 100
	}
	rounded := math.Round(usage*10) / 10
	return &rounded
}
