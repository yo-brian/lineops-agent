package agent

import (
	"context"
	"encoding/json"
	"lineops-agent/internal/agentconfig"
	"lineops-agent/internal/agentproto"
	"lineops-agent/internal/traffic"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestComputeHostNetSpeed(t *testing.T) {
	hostNetSpeed.mu.Lock()
	hostNetSpeed.havePrev = false
	hostNetSpeed.mu.Unlock()

	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	rx, tx := computeHostNetSpeed([]traffic.Sample{{Source: "nic0", Download: 1000, Upload: 500, ObservedAt: t0}})
	if rx != nil || tx != nil {
		t.Fatalf("expected nil speed on first sample, got rx=%v tx=%v", rx, tx)
	}

	t1 := t0.Add(10 * time.Second)
	rx, tx = computeHostNetSpeed([]traffic.Sample{{Source: "nic0", Download: 11000, Upload: 5500, ObservedAt: t1}})
	if rx == nil || tx == nil || *rx != 1000 || *tx != 500 {
		t.Fatalf("expected rx=1000 tx=500, got rx=%v tx=%v", rx, tx)
	}
}

func TestStaticCompactHeartbeat(t *testing.T) {
	var seen []agentproto.Heartbeat
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var h agentproto.Heartbeat
		if err := json.NewDecoder(r.Body).Decode(&h); err != nil {
			t.Errorf("decode heartbeat: %v", err)
			w.WriteHeader(400)
			return
		}
		seen = append(seen, h)
		_ = json.NewEncoder(w).Encode(agentproto.HeartbeatAck{
			Received:     true,
			Capabilities: []string{agentproto.HeartbeatGzip, agentproto.HeartbeatDelta, agentproto.HeartbeatStaticCompact},
		})
	}))
	defer srv.Close()

	c := &Client{
		BaseURL: srv.URL,
		HTTP:    srv.Client(),
		identity: identity{
			Token:   "test-token",
			AgentID: agentproto.ID(),
			VPSID:   agentproto.ID(),
			Version: 1,
		},
	}
	inv := agentproto.Inventory{
		Hostname:           "probe-1",
		OS:                 "Ubuntu 24.04",
		Architecture:       "amd64",
		CPUCount:           4,
		MemoryTotalKB:      8192000,
		DiskTotalBytes:     50000000000,
		AgentVersion:       "0.10.33",
		ConfigurationState: "read_only",
		ProtocolState:      "not_verified",
		MonitorOnly:        true,
	}
	if err := c.sendHeartbeat(context.Background(), inv); err != nil {
		t.Fatalf("first heartbeat failed: %v", err)
	}
	if err := c.sendHeartbeat(context.Background(), inv); err != nil {
		t.Fatalf("second heartbeat failed: %v", err)
	}
	if len(seen) != 2 {
		t.Fatalf("expected 2 heartbeats, got %d", len(seen))
	}
	if seen[0].StaticUnchanged || seen[0].Hostname != "probe-1" {
		t.Fatalf("first heartbeat must include full static metadata: %+v", seen[0])
	}
	if !seen[1].StaticUnchanged || seen[1].Hostname != "" || seen[1].OS != "" || seen[1].CPUCount != 0 {
		t.Fatalf("second heartbeat must strip unchanged static metadata: %+v", seen[1])
	}
	restored := seen[1].Inventory
	agentproto.RestoreStaticFields(&restored, seen[0].Inventory)
	if restored.Hostname != "probe-1" || restored.OS != "Ubuntu 24.04" || restored.CPUCount != 4 {
		t.Fatalf("restored static metadata mismatch: %+v", restored)
	}
}

func TestMonitorOnlyConfigValidation(t *testing.T) {
	cfg := agentconfig.Default()
	cfg.Panel.URL = "https://panel.example.test"
	cfg.Mode = "monitor_only"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid monitor_only config rejected: %v", err)
	}
	if !cfg.IsMonitorOnly() || cfg.EffectiveHeartbeatSeconds() != 60 {
		t.Fatalf("unexpected monitor_only defaults: %v %d", cfg.IsMonitorOnly(), cfg.EffectiveHeartbeatSeconds())
	}
	cfg.HeartbeatIntervalSeconds = 5
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for heartbeat_interval_seconds < 10")
	}
}
