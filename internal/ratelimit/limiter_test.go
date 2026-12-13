package ratelimit

import (
	"testing"
	"time"

	"github.com/mi66mc/murm-relay/internal/protocol"
)

func TestAllowFixedWindowAndRetryAfter(t *testing.T) {
	cur := time.Unix(1_700_000_040, 0).UTC() // 20s before next 60s UTC boundary (1700000040 % 60 == 0? Wait: check!)
	// 1700000040 % 60 == 0, so let's pick 1700000040 + 40 = 1700000080 (20s left in 60s window).
	cur = time.Unix(1_700_000_080, 0).UTC()

	lim := New([]protocol.RateLimitRule{
		{Operation: "submit_event", Scope: "ip", Requests: 2, WindowSeconds: 60},
		{Operation: "submit_event", Scope: "global", Requests: 3, WindowSeconds: 300},
	})
	lim.nowFn = func() time.Time { return cur }

	// First two requests allowed for ip1.
	for i := 0; i < 2; i++ {
		ok, retry := lim.Allow("submit_event", "192.0.2.1")
		if !ok || retry != 0 {
			t.Fatalf("req %d expected allowed, got ok=%v retry=%d", i+1, ok, retry)
		}
	}

	// Third request from ip1 exceeds 60s per-IP rule (20s remaining).
	ok, retry := lim.Allow("submit_event", "192.0.2.1")
	if ok {
		t.Fatalf("expected rate limit hit")
	}
	if retry != 20 {
		t.Fatalf("expected retry_after=20, got %d", retry)
	}

	// Failed attempt above ALSO counted toward the global 300s rule (now at 3/3),
	// so even a different IP must now be rejected with the 300s reset remaining.
	// 1700000080 / 300 = 5666666 -> next boundary = 5666667 * 300 = 1700000100 (20s left).
	ok, retry = lim.Allow("submit_event", "192.0.2.2")
	if ok {
		t.Fatalf("expected global rule to trip after failed ip1 attempt counted")
	}
	if retry != 20 {
		t.Fatalf("expected global retry_after=20, got %d", retry)
	}

	// Advance past both window boundaries (to 1700000100).
	cur = time.Unix(1_700_000_100, 0).UTC()
	ok, retry = lim.Allow("submit_event", "192.0.2.1")
	if !ok || retry != 0 {
		t.Fatalf("expected fresh window allowed, got ok=%v retry=%d", ok, retry)
	}
}

func TestAllowMaxRetryAcrossMultipleTrippedRules(t *testing.T) {
	// 1700000110 % 60 == 50 (10s left), 1700000110 % 3600 == 1710 (1890s left).
	cur := time.Unix(1_700_000_110, 0).UTC()
	lim := New([]protocol.RateLimitRule{
		{Operation: "query_events", Scope: "ip", Requests: 1, WindowSeconds: 60},
		{Operation: "query_events", Scope: "global", Requests: 1, WindowSeconds: 3600},
	})
	lim.nowFn = func() time.Time { return cur }

	if ok, _ := lim.Allow("query_events", "198.51.100.1"); !ok {
		t.Fatalf("first request should pass")
	}
	ok, retry := lim.Allow("query_events", "198.51.100.1")
	if ok {
		t.Fatalf("second request should fail")
	}
	want := (cur.Unix()/3600+1)*3600 - cur.Unix()
	if retry != want {
		t.Fatalf("expected max retry_after=%d, got %d", want, retry)
	}
}

func TestGCMixedWindowSizesNoLeak(t *testing.T) {
	// Regression test: previously gcLocked multiplied k.win by maxWin (3600),
	// causing 60s buckets to never expire when mixed with a 3600s rule.
	cur := time.Unix(1_700_000_040, 0).UTC()
	lim := New([]protocol.RateLimitRule{
		{Operation: "submit_event", Scope: "ip", Requests: 10, WindowSeconds: 60},
		{Operation: "submit_event", Scope: "global", Requests: 1000, WindowSeconds: 3600},
	})
	lim.nowFn = func() time.Time { return cur }

	// Populate 10 distinct IP buckets in the 60s window plus 1 global 3600s bucket.
	for i := 0; i < 10; i++ {
		lim.Allow("submit_event", "192.0.2."+string(rune('1'+i)))
	}
	if got := len(lim.counts); got != 11 {
		t.Fatalf("expected 11 buckets before GC, got %d", got)
	}

	// Advance 120 seconds: all 10 60s buckets are expired, while the 3600s bucket is still active.
	cur = cur.Add(120 * time.Second)
	lim.Allow("submit_event", "203.0.113.9")

	// Expect only the 1 still-active 3600s global bucket + the 1 new 60s IP bucket = 2 buckets.
	if got := len(lim.counts); got != 2 {
		t.Fatalf("expected 2 active buckets after mixed-window GC, got %d", got)
	}
}

func TestEmptyRulesAlwaysAllow(t *testing.T) {
	lim := New(nil)
	if ok, retry := lim.Allow("submit_event", "127.0.0.1"); !ok || retry != 0 {
		t.Fatalf("expected empty limiter to allow, got ok=%v retry=%d", ok, retry)
	}
}
