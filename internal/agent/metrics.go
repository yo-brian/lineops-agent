package agent

import (
	"lineops-agent/internal/traffic"
	"sync"
	"time"
)

type netSpeedState struct {
	mu       sync.Mutex
	havePrev bool
	prevAt   time.Time
	prevRx   uint64
	prevTx   uint64
}

var hostNetSpeed netSpeedState

// computeHostNetSpeed derives real-time RX/TX bytes per second from hardware NIC counter deltas.
func computeHostNetSpeed(samples []traffic.Sample) (*uint64, *uint64) {
	if len(samples) == 0 {
		return nil, nil
	}
	var totalRx, totalTx uint64
	var observedAt time.Time
	for _, s := range samples {
		totalRx += s.Download
		totalTx += s.Upload
		if s.ObservedAt.After(observedAt) {
			observedAt = s.ObservedAt
		}
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}

	hostNetSpeed.mu.Lock()
	defer hostNetSpeed.mu.Unlock()
	if !hostNetSpeed.havePrev {
		hostNetSpeed.havePrev = true
		hostNetSpeed.prevAt = observedAt
		hostNetSpeed.prevRx = totalRx
		hostNetSpeed.prevTx = totalTx
		return nil, nil
	}
	elapsed := observedAt.Sub(hostNetSpeed.prevAt).Seconds()
	prevRx, prevTx := hostNetSpeed.prevRx, hostNetSpeed.prevTx
	hostNetSpeed.prevAt = observedAt
	hostNetSpeed.prevRx = totalRx
	hostNetSpeed.prevTx = totalTx
	if elapsed < 0.5 || totalRx < prevRx || totalTx < prevTx {
		return nil, nil
	}
	rxBps := uint64(float64(totalRx-prevRx) / elapsed)
	txBps := uint64(float64(totalTx-prevTx) / elapsed)
	return &rxBps, &txBps
}
