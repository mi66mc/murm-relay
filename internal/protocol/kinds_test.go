package protocol

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

func TestValidateProfileKind0(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)

	ev, err := SignEvent(priv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      KindProfile,
		Header:    map[string]any{"revision": int64(1), "status": "published"},
		Content: map[string]any{
			"name":         "ana",
			"display_name": "Ana Silva",
			"about":        "Researcher",
			"links":        []any{map[string]any{"label": "Site", "url": "https://ana.example"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	kv, err := ValidateEventKind(ev)
	if err != nil || kv.Entity == nil || kv.Entity.Slot != "" || kv.Entity.Revision != 1 || kv.Entity.Status != "published" {
		t.Fatalf("valid profile failed: kv=%+v err=%v", kv, err)
	}

	// Withdrawn profile requires content: null.
	evBadW, _ := SignEvent(priv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000001,
		Kind:      KindProfile,
		Header:    map[string]any{"revision": int64(2), "status": "withdrawn"},
		Content:   map[string]any{"name": "still-here"},
	})
	if _, err := ValidateEventKind(evBadW); err == nil {
		t.Fatal("expected withdrawn profile with non-null content to fail")
	}
}

func TestValidateCommentKind2(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	target := strings.Repeat("a", 64)

	ev, _ := SignEvent(priv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      KindComment,
		Header: map[string]any{
			"comment":  "c-01",
			"revision": int64(1),
			"status":   "published",
			"reply_to": target,
			"root":     target,
			"language": "pt-BR",
		},
		Content: "Great article!",
	})
	kv, err := ValidateEventKind(ev)
	if err != nil || kv.Entity == nil || kv.Entity.Slot != "c-01" {
		t.Fatalf("valid comment failed: kv=%+v err=%v", kv, err)
	}

	// Missing reply_to must fail.
	evBad, _ := SignEvent(priv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000001,
		Kind:      KindComment,
		Header:    map[string]any{"comment": "c-02", "revision": int64(1), "status": "published"},
		Content:   "orphan",
	})
	if _, err := ValidateEventKind(evBad); err == nil {
		t.Fatal("expected comment without reply_to to fail")
	}
}

func TestValidateRelayAnnouncementKind4AndRelayListKind5(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	onionURL := "http://" + strings.Repeat("a", 56) + ".onion:8080"

	// Valid kind 4 announcement with both https and onion transports.
	ev4, _ := SignEvent(priv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      KindRelayAnnouncement,
		Header: map[string]any{
			"revision":   int64(1),
			"status":     "published",
			"expires_at": int64(1720000000),
			"transports": []any{
				map[string]any{"type": "https", "url": "https://relay.example"},
				map[string]any{"type": "onion", "url": onionURL},
			},
		},
		Content: map[string]any{"name": "Alpha Relay"},
	})
	kv4, err := ValidateEventKind(ev4)
	if err != nil || kv4.Entity == nil || kv4.Entity.ExpiresAt == nil || *kv4.Entity.ExpiresAt != 1720000000 {
		t.Fatalf("valid kind 4 failed: kv=%+v err=%v", kv4, err)
	}

	// Reject stealth-https in public kind 4 announcements (MIP-06 privacy rule).
	evStealth, _ := SignEvent(priv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      KindRelayAnnouncement,
		Header: map[string]any{
			"revision":   int64(1),
			"status":     "published",
			"expires_at": int64(1720000000),
			"transports": []any{
				map[string]any{"type": "stealth-https", "url": "https://decoy.example/secretprefix123456789012"},
			},
		},
		Content: nil,
	})
	if _, err := ValidateEventKind(evStealth); err == nil {
		t.Fatal("expected stealth-https transport in kind 4 to be rejected")
	}

	// Reject private/link-local IPs in public kind 4 announcements (SSRF defense).
	for _, badIP := range []string{"https://10.0.0.1", "https://192.168.1.5", "https://169.254.169.254"} {
		if err := ValidateRelayTransportURL("https", badIP); err == nil {
			t.Fatalf("expected private/link-local IP %s rejected", badIP)
		}
	}

	// Valid kind 5 user relay list.
	ev5, _ := SignEvent(priv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      KindRelayList,
		Header:    map[string]any{"revision": int64(1), "status": "published"},
		Content: map[string]any{
			"relays": []any{
				map[string]any{"url": onionURL, "transport": "onion", "role": "both"},
			},
		},
	})
	if _, err := ValidateEventKind(ev5); err != nil {
		t.Fatalf("valid kind 5 failed: %v", err)
	}
}

func TestValidateDelegationKind6AndRevocationKind7(t *testing.T) {
	masterPub, masterPriv, _ := ed25519.GenerateKey(nil)
	devPub, _, _ := ed25519.GenerateKey(nil)
	devHex := hex.EncodeToString(devPub)
	masterHex := hex.EncodeToString(masterPub)

	// Valid kind 6 delegation.
	ev6, _ := SignEvent(masterPriv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      KindDelegation,
		Header: map[string]any{
			"delegate":      devHex,
			"allowed_kinds": []any{int64(0), int64(1), int64(2), int64(5)},
			"can_withdraw":  false,
		},
		Content: nil,
	})
	kv6, err := ValidateEventKind(ev6)
	if err != nil || kv6.Delegation == nil || kv6.Delegation.CanWithdraw || kv6.Delegation.Delegate != devHex {
		t.Fatalf("valid kind 6 failed: kv=%+v err=%v", kv6, err)
	}

	// Transitive delegation (allowing kind 4, 6, or 7) MUST be rejected.
	for _, forbiddenKind := range []int64{4, 6, 7} {
		evTrans, _ := SignEvent(masterPriv, UnsignedEvent{
			Version:   1,
			CreatedAt: 1710000001,
			Kind:      KindDelegation,
			Header: map[string]any{
				"delegate":      devHex,
				"allowed_kinds": []any{int64(1), forbiddenKind},
			},
			Content: nil,
		})
		if _, err := ValidateEventKind(evTrans); err == nil {
			t.Fatalf("expected delegation of kind %d to fail", forbiddenKind)
		}
	}

	// Self-delegation MUST be rejected.
	evSelf, _ := SignEvent(masterPriv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000002,
		Kind:      KindDelegation,
		Header: map[string]any{
			"delegate":      masterHex,
			"allowed_kinds": []any{int64(1)},
		},
		Content: nil,
	})
	if _, err := ValidateEventKind(evSelf); err == nil {
		t.Fatal("expected self-delegation to fail")
	}

	// Valid kind 7 revocation.
	ev7, _ := SignEvent(masterPriv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000003,
		Kind:      KindRevocation,
		Header: map[string]any{
			"revoked_delegation": ev6.ID,
			"revoked_delegate":   devHex,
		},
		Content: nil,
	})
	kv7, err := ValidateEventKind(ev7)
	if err != nil || kv7.Revocation == nil || kv7.Revocation.RevokedDelegation != ev6.ID {
		t.Fatalf("valid kind 7 failed: kv=%+v err=%v", kv7, err)
	}

	// Empty kind 7 revocation MUST be rejected.
	ev7Empty, _ := SignEvent(masterPriv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000004,
		Kind:      KindRevocation,
		Header:    map[string]any{},
		Content:   nil,
	})
	if _, err := ValidateEventKind(ev7Empty); err == nil {
		t.Fatal("expected empty revocation to fail")
	}
}
