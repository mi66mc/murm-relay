package pow

import (
	"testing"
	"time"
)

func TestAdaptiveControllerEscalatesAndCoolsDown(t *testing.T) {
	now := time.Unix(1_720_000_020, 0)
	ac := NewAdaptiveController(AdaptiveConfig{
		Enabled:           true,
		MinBits:           0,
		MaxBits:           16,
		InitialBits:       0,
		BaseAttackBits:    12,
		StepBits:          2,
		WindowSeconds:     60,
		ThresholdRequests: 5,
		CooldownWindows:   2,
	})
	ac.SetClock(func() time.Time { return now })

	// Below threshold -> stays at 0.
	for i := 0; i < 4; i++ {
		if b := ac.RecordPublishAttempt(); b != 0 {
			t.Fatalf("req %d expected 0 bits, got %d", i+1, b)
		}
	}

	// 5th request hits threshold -> escalates immediately to BaseAttackBits (12).
	if b := ac.RecordPublishAttempt(); b != 12 {
		t.Fatalf("threshold hit expected 12 bits, got %d", b)
	}
	// Further requests in the same window do not over-escalate.
	if b := ac.RecordPublishAttempt(); b != 12 {
		t.Fatalf("same-window burst expected 12 bits, got %d", b)
	}

	// Next window also floods -> steps up to 14.
	now = now.Add(60 * time.Second)
	for i := 0; i < 5; i++ {
		ac.RecordPublishAttempt()
	}
	if b := ac.CurrentBits(); b != 14 {
		t.Fatalf("second flood window expected 14 bits, got %d", b)
	}

	// Third flood window -> caps at MaxBits (16).
	now = now.Add(60 * time.Second)
	for i := 0; i < 5; i++ {
		ac.RecordPublishAttempt()
	}
	if b := ac.CurrentBits(); b != 16 {
		t.Fatalf("third flood window expected 16 bits, got %d", b)
	}

	// Advance 3 quiet windows (1 finishing the flood window = 0 streak, + 2 empty quiet windows) -> steps down 16 -> 14.
	now = now.Add(3 * 60 * time.Second)
	if b := ac.CurrentBits(); b != 14 {
		t.Fatalf("after cooldown expected 14 bits, got %d", b)
	}

	// Advance 6 more quiet windows -> drops 14 -> 12 -> 0 (MinBits).
	now = now.Add(6 * 60 * time.Second)
	if b := ac.CurrentBits(); b != 0 {
		t.Fatalf("after full cooldown expected 0 bits, got %d", b)
	}
}

func TestAdaptiveControllerDisabledStaysFixed(t *testing.T) {
	ac := NewAdaptiveController(AdaptiveConfig{
		Enabled:           false,
		MinBits:           0,
		MaxBits:           20,
		InitialBits:       8,
		ThresholdRequests: 2,
	})
	for i := 0; i < 10; i++ {
		if b := ac.RecordPublishAttempt(); b != 8 {
			t.Fatalf("disabled controller changed bits to %d", b)
		}
	}
}
