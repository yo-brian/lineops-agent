//go:build !linux && !darwin

package agent

func sampleCPUUsagePercent() *float64 { return nil }
