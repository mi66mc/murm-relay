package ratelimit

import (
	"sync"
	"time"

	"github.com/mi66mc/murm-relay/internal/protocol"
)

type bucketKey struct {
	op            string
	scope         string
	ip            string
	windowSeconds int64
	win           int64
}

// Limiter implements MIP-03 UTC-aligned fixed-window rate limits strictly in RAM
// (zero IP logs persisted to disk per MIP-09 operator hygiene).
type Limiter struct {
	mu      sync.Mutex
	rules   []protocol.RateLimitRule
	counts  map[bucketKey]int64
	lastGC  int64
	nowFn   func() time.Time
}

func New(rules []protocol.RateLimitRule) *Limiter {
	cp := append([]protocol.RateLimitRule(nil), rules...)
	return &Limiter{
		rules:  cp,
		counts: make(map[bucketKey]int64),
		nowFn:  time.Now,
	}
}

// Allow checks and increments all matching fixed UTC-aligned windows.
// Returns (allowed=true, 0) or (allowed=false, retryAfterSeconds).
func (l *Limiter) Allow(operation, clientIP string) (bool, int64) {
	if len(l.rules) == 0 {
		return true, 0
	}
	now := l.nowFn().Unix()

	l.mu.Lock()
	defer l.mu.Unlock()

	// Periodically evict stale buckets to keep RAM bounded.
	if now-l.lastGC >= 60 {
		l.gcLocked(now)
		l.lastGC = now
	}

	var maxRetry int64
	matched := make([]bucketKey, 0, 2)

	for _, r := range l.rules {
		if r.Operation != operation || r.WindowSeconds <= 0 {
			continue
		}
		win := now / r.WindowSeconds
		ip := ""
		if r.Scope == "ip" {
			ip = clientIP
		}
		key := bucketKey{
			op:            operation,
			scope:         r.Scope,
			ip:            ip,
			windowSeconds: r.WindowSeconds,
			win:           win,
		}
		matched = append(matched, key)
		if l.counts[key] >= r.Requests {
			resetAt := (win + 1) * r.WindowSeconds
			retry := resetAt - now
			if retry < 1 {
				retry = 1
			}
			if retry > maxRetry {
				maxRetry = retry
			}
		}
	}

	// MIP-03: failed attempts count as requests too.
	for _, k := range matched {
		l.counts[k]++
	}

	if maxRetry > 0 {
		return false, maxRetry
	}
	return true, 0
}

func (l *Limiter) gcLocked(now int64) {
	// Delete every bucket whose fixed UTC window has ended at or before now.
	for k := range l.counts {
		if (k.win+1)*k.windowSeconds <= now {
			delete(l.counts, k)
		}
	}
}
