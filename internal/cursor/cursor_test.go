package cursor

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestQueryCursorRoundTripAndScopeValidation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	c := NewCodec([]byte("super-secret-cursor-key-32-bytes"), "relay-alpha")
	c.nowFn = func() time.Time { return now }

	fh := FilterHash([]byte(`{"filters":[{}],"view":"current"}`))
	tok, err := c.EncodeQuery(fh, 1_699_999_900, strings.Repeat("a", 64), 300)
	if err != nil {
		t.Fatalf("EncodeQuery: %v", err)
	}

	// Valid decode with matching filterHash (limit is intentionally unbound).
	p, err := c.DecodeQuery(tok, fh)
	if err != nil {
		t.Fatalf("DecodeQuery: %v", err)
	}
	if p.CreatedAt != 1_699_999_900 || p.EventID != strings.Repeat("a", 64) {
		t.Fatalf("unexpected payload: %+v", p)
	}

	// Different filter/view hash must fail with ErrInvalidCursor.
	otherFH := FilterHash([]byte(`{"filters":[{}],"view":"all"}`))
	if _, err := c.DecodeQuery(tok, otherFH); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("expected ErrInvalidCursor on filter mismatch, got %v", err)
	}

	// Tampered signature must fail with ErrInvalidCursor.
	parts := strings.Split(tok, ".")
	tampered := parts[0] + "." + "A" + parts[1][1:]
	if tampered == tok {
		tampered = parts[0] + "." + "B" + parts[1][1:]
	}
	if _, err := c.DecodeQuery(tampered, fh); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("expected ErrInvalidCursor on tampered token, got %v", err)
	}

	// Different relay ID with same secret must fail with ErrInvalidCursor.
	otherRelay := NewCodec([]byte("super-secret-cursor-key-32-bytes"), "relay-beta")
	otherRelay.nowFn = func() time.Time { return now }
	if _, err := otherRelay.DecodeQuery(tok, fh); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("expected ErrInvalidCursor on wrong relay ID, got %v", err)
	}

	// Wrong cursor kind (query token passed to DecodeSync) must fail with ErrInvalidCursor.
	if _, err := c.DecodeSync(tok, fh, "epoch-1"); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("expected ErrInvalidCursor when decoding query cursor as sync, got %v", err)
	}

	// Expired cursor must fail with ErrExpiredCursor.
	now = now.Add(301 * time.Second)
	if _, err := c.DecodeQuery(tok, fh); !errors.Is(err, ErrExpiredCursor) {
		t.Fatalf("expected ErrExpiredCursor after TTL, got %v", err)
	}
}

func TestSyncCursorRoundTripAndEpochReset(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	c := NewCodec([]byte("super-secret-cursor-key-32-bytes"), "relay-alpha")
	c.nowFn = func() time.Time { return now }

	fh := FilterHash([]byte(`{"filters":[{"kinds":[1]}]}`))
	tok, err := c.EncodeSync(fh, "epoch-1", 42, 600)
	if err != nil {
		t.Fatalf("EncodeSync: %v", err)
	}

	p, err := c.DecodeSync(tok, fh, "epoch-1")
	if err != nil {
		t.Fatalf("DecodeSync: %v", err)
	}
	if p.AdmissionSeq != 42 || p.StoreEpoch != "epoch-1" {
		t.Fatalf("unexpected sync payload: %+v", p)
	}

	// Filter mismatch -> ErrInvalidCursor.
	if _, err := c.DecodeSync(tok, FilterHash([]byte(`{"filters":[{}]}`)), "epoch-1"); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("expected ErrInvalidCursor on filter mismatch, got %v", err)
	}

	// Store epoch change (DB rebuild/reset) -> ErrExpiredCursor (410 cursor_expired).
	if _, err := c.DecodeSync(tok, fh, "epoch-2"); !errors.Is(err, ErrExpiredCursor) {
		t.Fatalf("expected ErrExpiredCursor on store epoch change, got %v", err)
	}

	// Expiry -> ErrExpiredCursor.
	now = now.Add(601 * time.Second)
	if _, err := c.DecodeSync(tok, fh, "epoch-1"); !errors.Is(err, ErrExpiredCursor) {
		t.Fatalf("expected ErrExpiredCursor after TTL, got %v", err)
	}

	// Malformed strings -> ErrInvalidCursor.
	for _, bad := range []string{"", "nodot", ".sig", "payload.", "a.b.c"} {
		if _, err := c.DecodeSync(bad, fh, "epoch-1"); !errors.Is(err, ErrInvalidCursor) {
			t.Fatalf("expected ErrInvalidCursor for %q, got %v", bad, err)
		}
	}
}
