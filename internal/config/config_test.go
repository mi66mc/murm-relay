package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigInvariants(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}

	// event_bytes too small for a single ML-DSA-65 envelope -> must fail at startup.
	smallEv := DefaultConfig()
	smallEv.Limits.EventBytes = 4096
	if err := smallEv.Validate(); err == nil || !strings.Contains(err.Error(), "event_bytes") {
		t.Fatalf("expected event_bytes minimum error, got %v", err)
	}

	// response_bytes too small relative to event_bytes -> must fail at startup.
	bad := DefaultConfig()
	bad.Limits.ResponseBytes = bad.Limits.EventBytes
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "response_bytes") {
		t.Fatalf("expected response_bytes invariant error, got %v", err)
	}

	// Malformed relay_signer -> must fail at startup.
	badPub := DefaultConfig()
	badPub.RelaySigner = "not-a-valid-signer"
	if err := badPub.Validate(); err == nil || !strings.Contains(err.Error(), "relay_signer") {
		t.Fatalf("expected relay_signer validation error, got %v", err)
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

	// onion_only self_announcement MUST NOT allow clearnet https transports (MIP-06 anonymity guard).
	onionClearAnn := DefaultConfig()
	onionClearAnn.NetworkMode = NetworkModeOnionOnly
	onionClearAnn.SelfAnnouncement = SelfAnnouncementConfig{
		Enabled:    true,
		TTLSeconds: 3600,
		Transports: []RelayTransportConfig{{Type: "https", URL: "https://leak.example"}},
	}
	if err := onionClearAnn.Validate(); err == nil || !strings.Contains(err.Error(), "non-onion") {
		t.Fatalf("expected onion_only clearnet self_announcement rejected, got %v", err)
	}

	// onion_only with lookup_enabled and peers requires tor_socks5_addr.
	onionLookup := DefaultConfig()
	onionLookup.NetworkMode = NetworkModeOnionOnly
	onionLookup.Propagation.Enabled = false
	onionLookup.SyncRecovery.Enabled = false
	onionLookup.LookupEnabled = true
	onionLookup.Peers = []string{"http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:8080"}
	if err := onionLookup.Validate(); err == nil || !strings.Contains(err.Error(), "tor_socks5_addr") {
		t.Fatalf("expected tor_socks5_addr error for lookup_enabled, got %v", err)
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

func TestKindPolicyExplicitNullRetentionOverride(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "relay.json")
	raw := `{
  "kind_policies": {
    "default": {
      "event_bytes": 65536,
      "retention_seconds": 3600,
      "max_retention_seconds": 7200
    },
    "overrides": [
      {
        "kind": 1,
        "retention_seconds": null,
        "max_retention_seconds": null
      }
    ]
  }
}`
	if err := os.WriteFile(cfgFile, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(cfgFile)
	if err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}
	eff := cfg.EffectiveKindPolicy(1)
	if eff.RetentionSeconds != nil || eff.MaxRetentionSeconds != nil {
		t.Fatalf("expected explicit null retention overrides to yield nil, got ret=%v max=%v", eff.RetentionSeconds, eff.MaxRetentionSeconds)
	}
}
