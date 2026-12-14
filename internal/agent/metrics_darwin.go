//go:build darwin

package agent

import (
	"context"
	"math"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// sampleCPUUsagePercent estimates host CPU utilization on macOS without CGO.
func sampleCPUUsagePercent() *float64 {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-A", "-o", "%cpu").Output()
	if err != nil {
		return nil
	}
	var sum float64
	for _, line := range strings.Split(string(out), "\n") {
		val, err := strconv.ParseFloat(strings.TrimSpace(line), 64)
		if err == nil && val >= 0 {
			sum += val
		}
	}
	cpus := float64(runtime.NumCPU())
	if cpus < 1 {
		cpus = 1
	}
	usage := sum / cpus
	if usage > 100 {
		usage = 100
	}
	rounded := math.Round(usage*10) / 10
	return &rounded
}
