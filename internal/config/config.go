package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/mi66mc/murm-relay/internal/protocol"
)

const (
	NetworkModeClearnet  = "clearnet"
	NetworkModeOnionOnly = "onion_only"
	NetworkModeOHTTP     = "ohttp"

	// MinEventBytes is the minimum practical event_bytes limit for a 9-field
	// FIPS 204 ML-DSA-65 envelope (~7.2 KB minimum serialized JSON).
	MinEventBytes int64 = 8192
)

// SyncRecoveryConfig controls periodic MIP-06 peer catch-up via POST /events/sync.
type SyncRecoveryConfig struct {
	Enabled          bool  `json:"enabled"`
	IntervalSeconds  int64 `json:"interval_seconds"`
	BatchLimit       int64 `json:"batch_limit"`
	MaxPagesPerCycle int   `json:"max_pages_per_cycle"`
}

// AdaptivePowConfig controls automatic RAM-only PoW difficulty scaling under publish bursts.
type AdaptivePowConfig struct {
	Enabled           bool  `json:"enabled"`
	BaseAttackBits    int   `json:"base_attack_bits"`
	StepBits          int   `json:"step_bits"`
	WindowSeconds     int64 `json:"window_seconds"`
	ThresholdRequests int64 `json:"threshold_requests"`
	CooldownWindows   int   `json:"cooldown_windows"`
}

// RelayTransportConfig declares one public reachable endpoint for self-announcements.
type RelayTransportConfig struct {
	Type string `json:"type"` // "https" | "onion" (stealth-https forbidden in public announcements)
	URL  string `json:"url"`
}

// SelfAnnouncementConfig controls automatic signing and periodic renewal of this
// relay's own MIP-06 kind 4 announcement (and automatic relay_signer exposure in GET /info).
type SelfAnnouncementConfig struct {
	Enabled     bool                   `json:"enabled"`
	Name        string                 `json:"name,omitempty"`
	Description string                 `json:"description,omitempty"`
	TTLSeconds  int64                  `json:"ttl_seconds"`
	Transports  []RelayTransportConfig `json:"transports,omitempty"`
}

// Config holds the full relay runtime configuration.
type Config struct {
	ListenAddr                string                     `json:"listen_addr"`
	DBPath                    string                     `json:"db_path"`
	RelayID                   string                     `json:"relay_id"`
	RelaySigner               string                     `json:"relay_signer,omitempty"`
	NetworkMode               string                     `json:"network_mode"`       // "clearnet" | "onion_only" | "ohttp"
	TorSOCKS5Addr             string                     `json:"tor_socks5_addr"`    // required for outbound peers in onion_only mode
	TrustProxyHeader          bool                       `json:"trust_proxy_header"` // only when behind trusted reverse proxy in clearnet
	CORSAllowedOrigins        []string                   `json:"cors_allowed_origins,omitempty"`
	MaxStorageBytes           int64                      `json:"max_storage_bytes"`
	AcceptedKinds             []int64                    `json:"accepted_kinds"`
	AcceptUnknown             bool                       `json:"accept_unknown_kinds"`
	RelayAnnouncementsEnabled bool                       `json:"relay_announcements_enabled"`
	SelfAnnouncement          SelfAnnouncementConfig     `json:"self_announcement"`
	DelegationEnabled         bool                       `json:"delegation_enabled"`
	LookupEnabled             bool                       `json:"lookup_enabled"`
	LookupMaxPeers            int                        `json:"lookup_max_peers"`
	LookupTimeoutMs           int                        `json:"lookup_timeout_ms"`
	Limits                    protocol.Limits            `json:"limits"`
	KindPolicies              protocol.KindPolicies      `json:"kind_policies"`
	RateLimits                []protocol.RateLimitRule   `json:"rate_limits"`
	Pow                       protocol.PowPolicy         `json:"pow"`
	CurrentPowBits            int                        `json:"current_pow_bits"`
	PowChallengeTTL           int64                      `json:"pow_challenge_ttl_seconds"`
	AdaptivePow               AdaptivePowConfig          `json:"adaptive_pow"`
	Policies                  protocol.Policies          `json:"policies"`
	Propagation               protocol.PropagationPolicy `json:"propagation"`
	SyncRecovery              SyncRecoveryConfig         `json:"sync_recovery"`
	Peers                     []string                   `json:"peers"`
	MaxOutboundPow            int                        `json:"max_outbound_pow_bits"`
	PropagationJitterMs       int                        `json:"propagation_jitter_ms"`
}

// DefaultConfig returns a hardened publications-test-v1 configuration matching MIP-03.
func DefaultConfig() Config {
	defRet := int64(604800)
	defMax := int64(2592000)
	k1Ret := int64(2592000)
	k1Max := int64(7776000)
	k1Bytes := int64(1048576)

	return Config{
		ListenAddr:                "127.0.0.1:8080",
		DBPath:                    ".murm-data/relay.db",
		RelayID:                   "local-relay",
		NetworkMode:               NetworkModeClearnet,
		MaxStorageBytes:           512 * 1024 * 1024,
		AcceptedKinds:             []int64{0, 1, 2, 4, 5, 6, 7},
		AcceptUnknown:             false,
		RelayAnnouncementsEnabled: true,
		SelfAnnouncement: SelfAnnouncementConfig{
			Enabled:    false,
			TTLSeconds: 86400,
		},
		DelegationEnabled: true,
		LookupEnabled:     false,
		LookupMaxPeers:    3,
		LookupTimeoutMs:   5000,
		Limits: protocol.Limits{
			EventBytes:                  1048576,
			RequestBytes:                1048576,
			JSONDepth:                   32,
			QueryBytes:                  65536,
			QueryResults:                100,
			ResponseBytes:               4194304,
			Filters:                     10,
			HeaderConditions:            20,
			FilterValues:                100,
			CursorBytes:                 4096,
			QueryCursorSeconds:          1800,
			SyncCursorSeconds:           604800,
			PublicationStates:           100000,
			PublicationTombstoneSeconds: 2592000,
			FutureSkewSeconds:           1800,
		},
		KindPolicies: protocol.KindPolicies{
			Default: protocol.KindPolicy{
				EventBytes:          1048576,
				RetentionSeconds:    &defRet,
				MaxRetentionSeconds: &defMax,
			},
			Overrides: []protocol.KindPolicyOverride{
				{
					Kind:                1,
					EventBytes:          &k1Bytes,
					RetentionSeconds:    &k1Ret,
					MaxRetentionSeconds: &k1Max,
					HasRetention:        true,
					HasMaxRetention:     true,
				},
			},
		},
		RateLimits: []protocol.RateLimitRule{
			{Operation: "publish", Scope: "ip", Requests: 60, WindowSeconds: 60},
			{Operation: "query", Scope: "ip", Requests: 120, WindowSeconds: 60},
			{Operation: "sync", Scope: "ip", Requests: 60, WindowSeconds: 60},
			{Operation: "sync", Scope: "global", Requests: 600, WindowSeconds: 60},
		},
		Pow: protocol.PowPolicy{
			DefaultMinBits:  0,
			MaxRequiredBits: 24,
		},
		CurrentPowBits:  0,
		PowChallengeTTL: 120,
		AdaptivePow: AdaptivePowConfig{
			Enabled:           false,
			BaseAttackBits:    12,
			StepBits:          2,
			WindowSeconds:     60,
			ThresholdRequests: 30,
			CooldownWindows:   3,
		},
		Policies: protocol.Policies{
			EarlyRemoval: []string{"policy", "legal"},
			Description:  "Public articles; local storage and bounded peer propagation.",
		},
		Propagation: protocol.PropagationPolicy{
			Enabled:       true,
			MaxPeers:      2,
			MaxAttempts:   6,
			MaxAgeSeconds: 3600,
			QueueEvents:   1000,
			SeenSeconds:   86400,
		},
		SyncRecovery: SyncRecoveryConfig{
			Enabled:          true,
			IntervalSeconds:  60,
			BatchLimit:       100,
			MaxPagesPerCycle: 16,
		},
		MaxOutboundPow:      16,
		PropagationJitterMs: 0,
	}
}

// LoadFile loads a JSON config overlaid on DefaultConfig and validates invariants.
func LoadFile(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Validate checks all MIP-03 startup invariants (including response_bytes overhead
// against sync poison pills and onion_only outbound Tor isolation).
func (c *Config) Validate() error {
	if c.ListenAddr == "" {
		return errors.New("listen_addr is required")
	}
	if c.DBPath == "" {
		return errors.New("db_path is required")
	}
	if c.RelayID == "" {
		return errors.New("relay_id is required")
	}
	if c.RelaySigner != "" && !protocol.IsLowerHex(c.RelaySigner, 64) {
		return errors.New("relay_signer must be 64 lowercase hexadecimal characters")
	}
	if c.NetworkMode == "" {
		c.NetworkMode = NetworkModeClearnet
	}
	switch c.NetworkMode {
	case NetworkModeClearnet, NetworkModeOnionOnly, NetworkModeOHTTP:
	default:
		return fmt.Errorf("invalid network_mode %q", c.NetworkMode)
	}

	if c.Limits.EventBytes <= 0 || c.Limits.RequestBytes <= 0 || c.Limits.JSONDepth <= 0 ||
		c.Limits.QueryBytes <= 0 || c.Limits.QueryResults <= 0 || c.Limits.ResponseBytes <= 0 ||
		c.Limits.Filters <= 0 || c.Limits.HeaderConditions <= 0 || c.Limits.FilterValues <= 0 ||
		c.Limits.CursorBytes <= 0 || c.Limits.QueryCursorSeconds <= 0 || c.Limits.SyncCursorSeconds <= 0 ||
		c.Limits.PublicationStates <= 0 {
		return errors.New("all positive limits must be > 0")
	}
	if c.Limits.EventBytes < MinEventBytes {
		return fmt.Errorf("event_bytes (%d) must be >= %d for ML-DSA-65 events", c.Limits.EventBytes, MinEventBytes)
	}
	if c.Limits.FutureSkewSeconds < 0 || c.Limits.PublicationTombstoneSeconds < 0 {
		return errors.New("future_skew_seconds and publication_tombstone_seconds must be >= 0")
	}

	// MIP-03 response_bytes invariant: must strictly exceed event_bytes + cursor_bytes + JSON wrapper overhead.
	const minWrapperOverhead = 256
	if c.Limits.ResponseBytes <= c.Limits.EventBytes+c.Limits.CursorBytes+minWrapperOverhead {
		return fmt.Errorf("response_bytes (%d) must strictly exceed event_bytes (%d) + cursor_bytes (%d) + %d",
			c.Limits.ResponseBytes, c.Limits.EventBytes, c.Limits.CursorBytes, minWrapperOverhead)
	}

	if err := validateKindPolicy(c.KindPolicies.Default); err != nil {
		return fmt.Errorf("default kind policy: %w", err)
	}
	for _, ov := range c.KindPolicies.Overrides {
		eff := c.EffectiveKindPolicy(ov.Kind)
		if err := validateKindPolicy(eff); err != nil {
			return fmt.Errorf("kind %d policy: %w", ov.Kind, err)
		}
	}

	if c.Pow.DefaultMinBits < 0 || c.Pow.DefaultMinBits > 64 ||
		c.Pow.MaxRequiredBits < c.Pow.DefaultMinBits || c.Pow.MaxRequiredBits > 64 {
		return errors.New("invalid pow bit bounds")
	}
	if c.CurrentPowBits < int(c.Pow.DefaultMinBits) || c.CurrentPowBits > int(c.Pow.MaxRequiredBits) {
		return errors.New("current_pow_bits must be within [default_min_bits, max_required_bits]")
	}
	if c.PowChallengeTTL <= 0 {
		c.PowChallengeTTL = 120
	}

	if c.SyncRecovery.IntervalSeconds <= 0 {
		c.SyncRecovery.IntervalSeconds = 60
	}
	if c.SyncRecovery.BatchLimit <= 0 {
		c.SyncRecovery.BatchLimit = 100
	}
	if c.SyncRecovery.MaxPagesPerCycle <= 0 {
		c.SyncRecovery.MaxPagesPerCycle = 16
	}
	if c.LookupMaxPeers <= 0 {
		c.LookupMaxPeers = 3
	}
	if c.LookupTimeoutMs <= 0 {
		c.LookupTimeoutMs = 5000
	}

	if c.SelfAnnouncement.Enabled {
		if c.SelfAnnouncement.TTLSeconds <= 0 {
			c.SelfAnnouncement.TTLSeconds = 86400
		}
		if len(c.SelfAnnouncement.Transports) == 0 || len(c.SelfAnnouncement.Transports) > 10 {
			return errors.New("self_announcement.transports must have 1-10 entries when enabled")
		}
		for _, tr := range c.SelfAnnouncement.Transports {
			if err := protocol.ValidateRelayTransportURL(tr.Type, tr.URL); err != nil {
				return fmt.Errorf("self_announcement transport: %w", err)
			}
			// MIP-06 operator-anonymity rule: an onion_only core relay MUST NEVER announce clearnet URLs.
			if c.NetworkMode == NetworkModeOnionOnly && tr.Type != "onion" {
				return fmt.Errorf("onion_only self_announcement forbids non-onion transport %q", tr.Type)
			}
		}
	}

	// MIP-06 / MIP-09: onion_only mode MUST route 100% of outbound peer traffic through Tor.
	if c.NetworkMode == NetworkModeOnionOnly && (c.Propagation.Enabled || c.SyncRecovery.Enabled || c.LookupEnabled) && len(c.Peers) > 0 {
		if strings.TrimSpace(c.TorSOCKS5Addr) == "" {
			return errors.New("onion_only mode with peers requires tor_socks5_addr (no direct clearnet outbound allowed)")
		}
	}

	for _, p := range c.Peers {
		u, err := url.Parse(p)
		if err != nil || u.Host == "" {
			return fmt.Errorf("invalid peer url %q", p)
		}
		if u.User != nil {
			return fmt.Errorf("peer url %q must not contain credentials", p)
		}
		host := strings.ToLower(u.Hostname())
		isOnion := strings.HasSuffix(host, ".onion")
		isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
		switch u.Scheme {
		case "https":
		case "http":
			if !isOnion && !isLoopback {
				return fmt.Errorf("plain http peer %q allowed only for .onion or loopback", p)
			}
		default:
			return fmt.Errorf("unsupported peer scheme in %q", p)
		}
	}

	return nil
}

func validateKindPolicy(p protocol.KindPolicy) error {
	if p.EventBytes < MinEventBytes {
		return fmt.Errorf("event_bytes (%d) must be >= %d for ML-DSA-65 events", p.EventBytes, MinEventBytes)
	}
	if p.RetentionSeconds != nil && *p.RetentionSeconds < 0 {
		return errors.New("retention_seconds must be >= 0")
	}
	if p.MaxRetentionSeconds != nil && *p.MaxRetentionSeconds < 0 {
		return errors.New("max_retention_seconds must be >= 0")
	}
	if p.RetentionSeconds != nil && p.MaxRetentionSeconds != nil && *p.MaxRetentionSeconds < *p.RetentionSeconds {
		return errors.New("max_retention_seconds cannot be smaller than retention_seconds")
	}
	return nil
}

// IsKindAccepted reports whether kind is admitted under local accepted_kinds
// or accept_unknown_kinds policy.
func (c *Config) IsKindAccepted(kind int64) bool {
	for _, k := range c.AcceptedKinds {
		if k == kind {
			return true
		}
	}
	return c.AcceptUnknown
}

// EffectiveKindPolicy resolves global + default + override policy for a kind.
func (c *Config) EffectiveKindPolicy(kind int64) protocol.KindPolicy {
	eff := c.KindPolicies.Default
	if eff.EventBytes > c.Limits.EventBytes {
		eff.EventBytes = c.Limits.EventBytes
	}
	for _, ov := range c.KindPolicies.Overrides {
		if ov.Kind == kind {
			if ov.EventBytes != nil && *ov.EventBytes < eff.EventBytes {
				eff.EventBytes = *ov.EventBytes
			}
			if ov.HasRetention {
				eff.RetentionSeconds = ov.RetentionSeconds
			}
			if ov.HasMaxRetention {
				eff.MaxRetentionSeconds = ov.MaxRetentionSeconds
			}
			break
		}
	}
	return eff
}

// EffectiveRateLimits filters out scope="ip" rules in onion_only / ohttp modes
// per MIP-03 so 127.0.0.1 / gateway IP never collapses into a global kill-switch.
func (c *Config) EffectiveRateLimits() []protocol.RateLimitRule {
	out := make([]protocol.RateLimitRule, 0, len(c.RateLimits))
	for _, r := range c.RateLimits {
		if r.Scope == "ip" && (c.NetworkMode == NetworkModeOnionOnly || c.NetworkMode == NetworkModeOHTTP) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// BuildInfoResponse constructs the MIP-03 GET /info document.
func (c *Config) BuildInfoResponse() protocol.InfoResponse {
	accepted := append([]int64(nil), c.AcceptedKinds...)
	validated := make([]int64, 0, len(accepted))
	current := make([]int64, 0, len(accepted))
	headerFilters := make([]protocol.HeaderFilterCapability, 0, 16)

	for _, k := range accepted {
		if protocol.IsValidatedKind(k) {
			validated = append(validated, k)
		}
		if protocol.IsCurrentViewKind(k) {
			current = append(current, k)
		}
		switch k {
		case protocol.KindProfile:
			headerFilters = append(headerFilters,
				protocol.HeaderFilterCapability{Kind: 0, Path: "/revision", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 0, Path: "/status", Ops: []string{"eq"}},
			)
		case protocol.KindPublication:
			headerFilters = append(headerFilters,
				protocol.HeaderFilterCapability{Kind: 1, Path: "/publication", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 1, Path: "/revision", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 1, Path: "/status", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 1, Path: "/topics", Ops: []string{"contains"}},
				protocol.HeaderFilterCapability{Kind: 1, Path: "/language", Ops: []string{"eq"}},
			)
		case protocol.KindComment:
			headerFilters = append(headerFilters,
				protocol.HeaderFilterCapability{Kind: 2, Path: "/comment", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 2, Path: "/revision", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 2, Path: "/status", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 2, Path: "/reply_to", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 2, Path: "/root", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 2, Path: "/language", Ops: []string{"eq"}},
			)
		case protocol.KindRelayAnnouncement:
			headerFilters = append(headerFilters,
				protocol.HeaderFilterCapability{Kind: 4, Path: "/revision", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 4, Path: "/status", Ops: []string{"eq"}},
			)
		case protocol.KindRelayList:
			headerFilters = append(headerFilters,
				protocol.HeaderFilterCapability{Kind: 5, Path: "/revision", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 5, Path: "/status", Ops: []string{"eq"}},
			)
		case protocol.KindDelegation:
			headerFilters = append(headerFilters,
				protocol.HeaderFilterCapability{Kind: 6, Path: "/delegate", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 6, Path: "/allowed_kinds", Ops: []string{"contains"}},
			)
		case protocol.KindRevocation:
			headerFilters = append(headerFilters,
				protocol.HeaderFilterCapability{Kind: 7, Path: "/revoked_delegation", Ops: []string{"eq"}},
				protocol.HeaderFilterCapability{Kind: 7, Path: "/revoked_delegate", Ops: []string{"eq"}},
			)
		}
	}

	return protocol.InfoResponse{
		Protocol:           "murm",
		Versions:           []int64{1},
		Profiles:           []string{"publications-test-v1"},
		RelaySigner:        c.RelaySigner,
		AcceptedKinds:      accepted,
		ValidatedKinds:     validated,
		AcceptUnknownKinds: c.AcceptUnknown,
		Features: protocol.Features{
			Sync:               true,
			CurrentKinds:       current,
			RelayAnnouncements: c.RelayAnnouncementsEnabled,
			Delegation:         c.DelegationEnabled,
			Lookup:             c.LookupEnabled,
		},
		Limits:        c.Limits,
		KindPolicies:  c.KindPolicies,
		RateLimits:    c.EffectiveRateLimits(),
		Pow:           c.Pow,
		Policies:      c.Policies,
		Propagation:   c.Propagation,
		HeaderFilters: headerFilters,
	}
}
