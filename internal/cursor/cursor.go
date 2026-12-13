package cursor

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	ErrInvalidCursor = errors.New("invalid cursor")
	ErrExpiredCursor = errors.New("cursor expired")
)

// QueryPayload is encoded inside an opaque MIP-03 query cursor.
// Bound to relayID + canonical(filters, view) — limit is intentionally NOT bound.
type QueryPayload struct {
	Kind      string `json:"k"` // "q"
	RelayID   string `json:"r"`
	FilterSig string `json:"f"` // hex SHA-256 of canonical(filters, view)
	CreatedAt int64  `json:"t"`
	EventID   string `json:"i"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// SyncPayload is encoded inside an opaque MIP-03 sync cursor.
// Bound to relayID + canonical(filters) + storeEpoch — limit is NOT bound.
type SyncPayload struct {
	Kind         string `json:"k"` // "s"
	RelayID      string `json:"r"`
	FilterSig    string `json:"f"`
	StoreEpoch   string `json:"e"`
	AdmissionSeq int64  `json:"seq"`
	IssuedAt     int64  `json:"iat"`
	ExpiresAt    int64  `json:"exp"`
}

// Codec encodes and verifies HMAC-SHA256 authenticated opaque cursors.
type Codec struct {
	secret  []byte
	relayID string
	nowFn   func() time.Time
}

func NewCodec(secret []byte, relayID string) *Codec {
	cp := append([]byte(nil), secret...)
	return &Codec{
		secret:  cp,
		relayID: relayID,
		nowFn:   time.Now,
	}
}

// FilterHash hashes canonical filters (+ optional view) for cursor scope binding.
func FilterHash(canonical []byte) string {
	h := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(h[:16])
}

func (c *Codec) EncodeQuery(filterHash string, createdAt int64, eventID string, ttlSeconds int64) (string, error) {
	now := c.nowFn().Unix()
	p := QueryPayload{
		Kind:      "q",
		RelayID:   c.relayID,
		FilterSig: filterHash,
		CreatedAt: createdAt,
		EventID:   eventID,
		IssuedAt:  now,
		ExpiresAt: now + ttlSeconds,
	}
	return c.seal(p)
}

func (c *Codec) DecodeQuery(token, expectedFilterHash string) (*QueryPayload, error) {
	raw, err := c.open(token)
	if err != nil {
		return nil, err
	}
	var p QueryPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, ErrInvalidCursor
	}
	if p.Kind != "q" || p.RelayID != c.relayID || p.FilterSig != expectedFilterHash || p.EventID == "" {
		return nil, ErrInvalidCursor
	}
	if c.nowFn().Unix() > p.ExpiresAt {
		return nil, ErrExpiredCursor
	}
	return &p, nil
}

func (c *Codec) EncodeSync(filterHash, storeEpoch string, admissionSeq, ttlSeconds int64) (string, error) {
	now := c.nowFn().Unix()
	p := SyncPayload{
		Kind:         "s",
		RelayID:      c.relayID,
		FilterSig:    filterHash,
		StoreEpoch:   storeEpoch,
		AdmissionSeq: admissionSeq,
		IssuedAt:     now,
		ExpiresAt:    now + ttlSeconds,
	}
	return c.seal(p)
}

func (c *Codec) DecodeSync(token, expectedFilterHash, currentStoreEpoch string) (*SyncPayload, error) {
	raw, err := c.open(token)
	if err != nil {
		return nil, err
	}
	var p SyncPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, ErrInvalidCursor
	}
	if p.Kind != "s" || p.RelayID != c.relayID || p.FilterSig != expectedFilterHash {
		return nil, ErrInvalidCursor
	}
	if p.StoreEpoch != currentStoreEpoch || c.nowFn().Unix() > p.ExpiresAt {
		return nil, ErrExpiredCursor
	}
	return &p, nil
}

func (c *Codec) seal(v any) (string, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	b64 := base64.RawURLEncoding.EncodeToString(payload)
	m := hmac.New(sha256.New, c.secret)
	m.Write([]byte("murm-cursor-v1\x00"))
	m.Write([]byte(b64))
	sig := base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
	return b64 + "." + sig, nil
}

func (c *Codec) open(token string) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, ErrInvalidCursor
	}
	m := hmac.New(sha256.New, c.secret)
	m.Write([]byte("murm-cursor-v1\x00"))
	m.Write([]byte(parts[0]))
	wantSig := base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
	if !hmac.Equal([]byte(wantSig), []byte(parts[1])) {
		return nil, ErrInvalidCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidCursor
	}
	return raw, nil
}
