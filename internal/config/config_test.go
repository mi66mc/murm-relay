package config

import (
	"strings"
	"testing"
)

func TestConfigInvariants(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}

	// response_bytes too small relative to event_bytes -> must fail at startup.
	bad := DefaultConfig()
	bad.Limits.ResponseBytes = bad.Limits.EventBytes
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "response_bytes") {
		t.Fatalf("expected response_bytes invariant error, got %v", err)
	}

	// onion_only with peers but no tor_socks5_addr -> must fail (no direct clearnet outbound!).
	onion := DefaultConfig()
	onion.NetworkMode = NetworkModeOnionOnly
	onion.Peers = []string{"http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:8080"}
	if err := onion.Validate(); err == nil || !strings.Contains(err.Error(), "tor_socks5_addr") {
		t.Fatalf("expected tor_socks5_addr requirement error, got %v", err)
	}

	// onion_only with peers but no tor_socks5_addr -> must fail even if only sync_recovery is enabled.
	onionSyncOnly := DefaultConfig()
	onionSyncOnly.NetworkMode = NetworkModeOnionOnly
	onionSyncOnly.Propagation.Enabled = false
	onionSyncOnly.SyncRecovery.Enabled = true
	onionSyncOnly.Peers = []string{"http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:8080"}
	if err := onionSyncOnly.Validate(); err == nil || !strings.Contains(err.Error(), "tor_socks5_addr") {
		t.Fatalf("expected tor_socks5_addr requirement error for sync_recovery, got %v", err)
	}

	// onion_only filters out scope="ip" rate limits automatically.
	onion.TorSOCKS5Addr = "127.0.0.1:9050"
	if err := onion.Validate(); err != nil {
		t.Fatalf("valid onion_only config failed: %v", err)
	}
	for _, r := range onion.EffectiveRateLimits() {
		if r.Scope == "ip" {
			t.Fatalf("scope=ip rule must not be active in onion_only mode: %+v", r)
		}
	}
}
