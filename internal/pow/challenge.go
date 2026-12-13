package pow

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/mi66mc/murm-relay/internal/protocol"
)

var (
	ErrInvalidChallenge = errors.New("invalid or forged pow challenge")
	ErrExpiredChallenge = errors.New("expired pow challenge")
	ErrInsufficientPoW  = errors.New("insufficient pow difficulty")
)

// ChallengeIssuer issues and verifies stateless HMAC-authenticated PoW
// challenges kept strictly in RAM (zero per-challenge state, MIP-03 & MIP-09).
//
// Token binary layout (33 bytes -> 44 base64url chars, matching [A-Za-z0-9._~-]+):
//   [0..8)   expires_at (uint64 big-endian Unix seconds)
//   [8]      required_bits (uint8)
//   [9..17)  random salt (8 bytes)
//   [17..33) truncated HMAC-SHA256 (16 bytes) over bytes[0..17)
type ChallengeIssuer struct {
	mu          sync.RWMutex
	currSecret  [32]byte
	prevSecret  [32]byte
	hasPrev     bool
	ttlSeconds  int64
	nowFn       func() time.Time
}

func NewChallengeIssuer(ttlSeconds int64) *ChallengeIssuer {
	if ttlSeconds <= 0 {
		ttlSeconds = 120
	}
	ci := &ChallengeIssuer{
		ttlSeconds: ttlSeconds,
		nowFn:      time.Now,
	}
	_, _ = rand.Read(ci.currSecret[:])
	return ci
}

// RotateSecret rotates the in-memory HMAC secret while keeping the previous
// secret briefly valid for in-flight challenges.
func (ci *ChallengeIssuer) RotateSecret() {
	ci.mu.Lock()
	defer ci.mu.Unlock()
	ci.prevSecret = ci.currSecret
	ci.hasPrev = true
	_, _ = rand.Read(ci.currSecret[:])
}

// Issue returns a stateless challenge string and its Unix expiration timestamp.
func (ci *ChallengeIssuer) Issue(requiredBits int) (challenge string, expiresAt int64) {
	if requiredBits < 1 {
		requiredBits = 1
	}
	if requiredBits > 64 {
		requiredBits = 64
	}
	now := ci.nowFn().Unix()
	expiresAt = now + ci.ttlSeconds

	var buf [33]byte
	binary.BigEndian.PutUint64(buf[0:8], uint64(expiresAt))
	buf[8] = byte(requiredBits)
	_, _ = rand.Read(buf[9:17])

	ci.mu.RLock()
	mac := computeMAC(ci.currSecret[:], buf[0:17])
	ci.mu.RUnlock()
	copy(buf[17:33], mac[:16])

	return base64.RawURLEncoding.EncodeToString(buf[:]), expiresAt
}

// VerifySubmission verifies a Murm-Pow <challenge>:<nonce> submission against
// rawID and the relay's current requiredBits (requiring max(challengeBits, currentBits)).
func (ci *ChallengeIssuer) VerifySubmission(challenge, nonce string, rawID [32]byte, currentRequiredBits int) error {
	raw, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil || len(raw) != 33 {
		return ErrInvalidChallenge
	}

	ci.mu.RLock()
	currOK := hmacEqual(ci.currSecret[:], raw[0:17], raw[17:33])
	prevOK := ci.hasPrev && hmacEqual(ci.prevSecret[:], raw[0:17], raw[17:33])
	ci.mu.RUnlock()
	if !currOK && !prevOK {
		return ErrInvalidChallenge
	}

	expiresAt := int64(binary.BigEndian.Uint64(raw[0:8]))
	if ci.nowFn().Unix() > expiresAt {
		return ErrExpiredChallenge
	}

	boundBits := int(raw[8])
	needed := currentRequiredBits
	if boundBits > needed {
		needed = boundBits
	}

	h := protocol.SubmissionPoWHash(challenge, rawID, nonce)
	if protocol.LeadingZeroBits(h[:]) < needed {
		return ErrInsufficientPoW
	}
	return nil
}

func computeMAC(secret, msg []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("murm-challenge-v1\x00"))
	m.Write(msg)
	return m.Sum(nil)
}

func hmacEqual(secret, msg, tag16 []byte) bool {
	expected := computeMAC(secret, msg)
	return hmac.Equal(expected[:16], tag16)
}
