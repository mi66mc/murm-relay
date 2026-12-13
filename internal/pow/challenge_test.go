package pow

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/mi66mc/murm-relay/internal/protocol"
)

func TestStatelessChallengeLifecycle(t *testing.T) {
	now := time.Unix(1710000000, 0)
	ci := NewChallengeIssuer(60)
	ci.nowFn = func() time.Time { return now }

	rawID := sha256.Sum256([]byte("test-event"))
	challenge, exp := ci.Issue(10)
	if exp != 1710000060 {
		t.Fatalf("unexpected expiry: %d", exp)
	}
	if !protocol.IsPowToken(challenge, 16, 128) {
		t.Fatalf("challenge syntax invalid: %q", challenge)
	}

	nonce, err := protocol.MineSubmissionPoW(context.Background(), challenge, rawID, 10)
	if err != nil {
		t.Fatal(err)
	}

	if err := ci.VerifySubmission(challenge, nonce, rawID, 10); err != nil {
		t.Fatalf("valid submission rejected: %v", err)
	}

	// Secret rotation must keep previous secret valid for in-flight challenges.
	ci.RotateSecret()
	if err := ci.VerifySubmission(challenge, nonce, rawID, 10); err != nil {
		t.Fatalf("valid submission after 1 rotation rejected: %v", err)
	}

	// Second rotation invalidates old secret.
	ci.RotateSecret()
	if err := ci.VerifySubmission(challenge, nonce, rawID, 10); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("expected ErrInvalidChallenge after 2 rotations, got %v", err)
	}

	// Expiry check.
	challenge2, _ := ci.Issue(8)
	nonce2, _ := protocol.MineSubmissionPoW(context.Background(), challenge2, rawID, 8)
	now = now.Add(61 * time.Second)
	if err := ci.VerifySubmission(challenge2, nonce2, rawID, 8); !errors.Is(err, ErrExpiredChallenge) {
		t.Fatalf("expected ErrExpiredChallenge, got %v", err)
	}
}
