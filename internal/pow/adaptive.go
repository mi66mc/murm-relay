package pow

import (
	"sync"
	"time"
)

// AdaptiveConfig configures RAM-only automatic PoW difficulty scaling under publish flood.
type AdaptiveConfig struct {
	Enabled           bool
	MinBits           int
	MaxBits           int
	InitialBits       int
	BaseAttackBits    int   // first escalation jump when starting from < BaseAttackBits (default 12)
	StepBits          int   // bits added per overloaded window / removed per cooldown (default 2)
	WindowSeconds     int64 // evaluation window in seconds (default 60)
	ThresholdRequests int64 // publish attempts per window that trigger escalation (default 30)
	CooldownWindows   int   // consecutive quiet windows before stepping down (default 3)
}

// AdaptiveController dynamically adjusts required PoW bits within [MinBits, MaxBits]
// based purely on global in-memory publish attempt volume (zero IP tracking).
type AdaptiveController struct {
	mu                  sync.Mutex
	cfg                 AdaptiveConfig
	currentBits         int
	windowID            int64
	windowCount         int64
	escalatedThisWindow bool
	quietStreak         int
	nowFn               func() time.Time
}

func NewAdaptiveController(cfg AdaptiveConfig) *AdaptiveController {
	if cfg.MinBits < 0 {
		cfg.MinBits = 0
	}
	if cfg.MaxBits < cfg.MinBits {
		cfg.MaxBits = cfg.MinBits
	}
	if cfg.MaxBits > 64 {
		cfg.MaxBits = 64
	}
	if cfg.InitialBits < cfg.MinBits {
		cfg.InitialBits = cfg.MinBits
	}
	if cfg.InitialBits > cfg.MaxBits {
		cfg.InitialBits = cfg.MaxBits
	}
	if cfg.BaseAttackBits <= 0 {
		cfg.BaseAttackBits = 12
	}
	if cfg.BaseAttackBits > cfg.MaxBits {
		cfg.BaseAttackBits = cfg.MaxBits
	}
	if cfg.BaseAttackBits < cfg.MinBits {
		cfg.BaseAttackBits = cfg.MinBits
	}
	if cfg.StepBits <= 0 {
		cfg.StepBits = 2
	}
	if cfg.WindowSeconds <= 0 {
		cfg.WindowSeconds = 60
	}
	if cfg.ThresholdRequests <= 0 {
		cfg.ThresholdRequests = 30
	}
	if cfg.CooldownWindows <= 0 {
		cfg.CooldownWindows = 3
	}

	nowFn := time.Now
	return &AdaptiveController{
		cfg:         cfg,
		currentBits: cfg.InitialBits,
		windowID:    nowFn().Unix() / cfg.WindowSeconds,
		nowFn:       nowFn,
	}
}

func (a *AdaptiveController) SetClock(fn func() time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nowFn = fn
	a.windowID = fn().Unix() / a.cfg.WindowSeconds
}

func (a *AdaptiveController) SetBits(bits int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if bits < 0 {
		bits = 0
	}
	if bits > 64 {
		bits = 64
	}
	a.currentBits = bits
}

// CurrentBits returns the active PoW requirement after advancing any elapsed quiet windows.
func (a *AdaptiveController) CurrentBits() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg.Enabled {
		a.advanceWindowLocked(a.nowFn().Unix() / a.cfg.WindowSeconds)
	}
	return a.currentBits
}

// RecordPublishAttempt records one POST /events attempt and returns the active PoW bits.
func (a *AdaptiveController) RecordPublishAttempt() int {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.cfg.Enabled {
		return a.currentBits
	}

	win := a.nowFn().Unix() / a.cfg.WindowSeconds
	a.advanceWindowLocked(win)

	a.windowCount++
	if a.windowCount >= a.cfg.ThresholdRequests && !a.escalatedThisWindow {
		a.escalateLocked()
		a.escalatedThisWindow = true
		a.quietStreak = 0
	}
	return a.currentBits
}

func (a *AdaptiveController) advanceWindowLocked(nowWin int64) {
	if nowWin <= a.windowID {
		return
	}
	elapsed := nowWin - a.windowID

	// The just-finished window was quiet if it did not hit the threshold.
	if !a.escalatedThisWindow {
		a.quietStreak++
	} else {
		a.quietStreak = 0
	}
	// Any completely empty windows strictly between windowID and nowWin are also quiet.
	if elapsed > 1 {
		a.quietStreak += int(elapsed - 1)
	}

	for a.quietStreak >= a.cfg.CooldownWindows && a.currentBits > a.cfg.MinBits {
		a.quietStreak -= a.cfg.CooldownWindows
		a.deescalateLocked()
	}

	a.windowID = nowWin
	a.windowCount = 0
	a.escalatedThisWindow = false
}

func (a *AdaptiveController) escalateLocked() {
	if a.currentBits >= a.cfg.MaxBits {
		return
	}
	if a.currentBits < a.cfg.BaseAttackBits {
		a.currentBits = a.cfg.BaseAttackBits
	} else {
		a.currentBits += a.cfg.StepBits
	}
	if a.currentBits > a.cfg.MaxBits {
		a.currentBits = a.cfg.MaxBits
	}
}

func (a *AdaptiveController) deescalateLocked() {
	if a.currentBits <= a.cfg.MinBits {
		return
	}
	next := a.currentBits - a.cfg.StepBits
	if next < a.cfg.BaseAttackBits {
		next = a.cfg.MinBits
	}
	if next < a.cfg.MinBits {
		next = a.cfg.MinBits
	}
	a.currentBits = next
}
