package protocol

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
)

const (
	EventDomainSeparator = "murm-event-v1\x00"
	PowDomainSeparator   = "murm-pow-v1\x00"
)

var (
	ErrUnsupportedVersion = errors.New("unsupported event version")
	ErrInvalidEvent       = errors.New("invalid event")
	ErrInvalidID          = errors.New("invalid event id")
	ErrInvalidSignature   = errors.New("invalid event signature")
)

// EventPow represents the optional reserved header.pow object (MIP-01, MIP-02).
type EventPow struct {
	Nonce      string
	TargetBits int64
}

// Event is a verified MIP-01 v1 event with its canonical JSON representation.
type Event struct {
	Version   int64
	ID        string
	RawID     [32]byte
	Signer    string
	PubKey    ed25519.PublicKey
	CreatedAt int64
	Kind      int64
	Header    map[string]any
	Content   any
	Signature string
	SigBytes  []byte
	Pow       *EventPow
	Canonical []byte // full 8-field canonical JSON for storage/serving
}

// UnsignedEvent contains the 6 signed fields hashed by MIP-02.
type UnsignedEvent struct {
	Version   int64
	Signer    string
	CreatedAt int64
	Kind      int64
	Header    map[string]any
	Content   any
}

// ParseAndVerifyEvent parses raw UTF-8 JSON bytes and executes MIP-01 + MIP-02
// validation in strict order: JSON -> envelope/version -> header.pow shape ->
// SHA-256 ID -> Ed25519 signature over "murm-event-v1\0" || raw_id.
func ParseAndVerifyEvent(raw []byte, maxDepth int) (*Event, error) {
	val, err := ParseStrictJSON(raw, maxDepth)
	if err != nil {
		return nil, err
	}
	return ValidateAndVerifyEventValue(val)
}

// ParseStoredEvent parses an already-verified canonical event loaded from trusted
// local storage without re-running JCS canonicalization, SHA-256, or Ed25519
// verification on every read (prevents CPU amplification on query/sync scans).
func ParseStoredEvent(raw []byte, maxDepth int) (*Event, error) {
	val, err := ParseStrictJSON(raw, maxDepth)
	if err != nil {
		return nil, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: stored event must be a JSON object", ErrInvalidEvent)
	}
	version, ok := obj["version"].(int64)
	if !ok {
		return nil, fmt.Errorf("%w: missing stored version", ErrInvalidEvent)
	}
	idStr, ok := obj["id"].(string)
	if !ok {
		return nil, fmt.Errorf("%w: missing stored id", ErrInvalidEvent)
	}
	signerStr, ok := obj["signer"].(string)
	if !ok {
		return nil, fmt.Errorf("%w: missing stored signer", ErrInvalidEvent)
	}
	createdAt, ok := obj["created_at"].(int64)
	if !ok {
		return nil, fmt.Errorf("%w: missing stored created_at", ErrInvalidEvent)
	}
	kind, ok := obj["kind"].(int64)
	if !ok {
		return nil, fmt.Errorf("%w: missing stored kind", ErrInvalidEvent)
	}
	header, ok := obj["header"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: missing stored header", ErrInvalidEvent)
	}
	sigStr, ok := obj["signature"].(string)
	if !ok {
		return nil, fmt.Errorf("%w: missing stored signature", ErrInvalidEvent)
	}
	return &Event{
		Version:   version,
		ID:        idStr,
		Signer:    signerStr,
		CreatedAt: createdAt,
		Kind:      kind,
		Header:    header,
		Content:   obj["content"],
		Signature: sigStr,
		Canonical: raw,
	}, nil
}

// ValidateAndVerifyEventValue validates a strict-JSON value as a MIP-01/MIP-02 event.
func ValidateAndVerifyEventValue(val any) (*Event, error) {
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: event must be a JSON object", ErrInvalidEvent)
	}

	// Check version first if present so unknown versions yield unsupported_version.
	vRaw, hasVersion := obj["version"]
	if !hasVersion {
		return nil, fmt.Errorf("%w: missing version", ErrInvalidEvent)
	}
	version, ok := vRaw.(int64)
	if !ok {
		return nil, fmt.Errorf("%w: version must be an integer", ErrInvalidEvent)
	}
	if version != 1 {
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedVersion, version)
	}

	// Exactly 8 top-level fields required; unknown top-level fields rejected.
	if len(obj) != 8 {
		return nil, fmt.Errorf("%w: envelope must have exactly 8 fields", ErrInvalidEvent)
	}
	required := []string{"version", "id", "signer", "created_at", "kind", "header", "content", "signature"}
	for _, k := range required {
		if _, exists := obj[k]; !exists {
			return nil, fmt.Errorf("%w: missing field %q", ErrInvalidEvent, k)
		}
	}

	idStr, ok := obj["id"].(string)
	if !ok || !IsLowerHex(idStr, 64) {
		return nil, fmt.Errorf("%w: id must be 64 lowercase hex chars", ErrInvalidEvent)
	}
	signerStr, ok := obj["signer"].(string)
	if !ok || !IsLowerHex(signerStr, 64) {
		return nil, fmt.Errorf("%w: signer must be 64 lowercase hex chars", ErrInvalidEvent)
	}
	createdAt, ok := obj["created_at"].(int64)
	if !ok || createdAt < 0 {
		return nil, fmt.Errorf("%w: created_at must be a non-negative safe integer", ErrInvalidEvent)
	}
	kind, ok := obj["kind"].(int64)
	if !ok || kind < 0 {
		return nil, fmt.Errorf("%w: kind must be a non-negative safe integer", ErrInvalidEvent)
	}
	header, ok := obj["header"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: header must be a JSON object", ErrInvalidEvent)
	}
	sigStr, ok := obj["signature"].(string)
	if !ok || !IsLowerHex(sigStr, 128) {
		return nil, fmt.Errorf("%w: signature must be 128 lowercase hex chars", ErrInvalidEvent)
	}

	// MIP-01 / MIP-02: if header.pow is present, validate its closed-object shape unconditionally.
	var evPow *EventPow
	if powRaw, hasPow := header["pow"]; hasPow {
		parsedPow, err := validateEventPow(powRaw)
		if err != nil {
			return nil, err
		}
		evPow = parsedPow
	}

	content := obj["content"]

	// MIP-02 Step 2-4: Recompute SHA-256 over JCS of the 6-field unsigned object.
	unsignedMap := map[string]any{
		"version":    version,
		"signer":     signerStr,
		"created_at": createdAt,
		"kind":       kind,
		"header":     header,
		"content":    content,
	}
	canonicalUnsigned, err := MarshalJCS(unsignedMap)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEvent, err)
	}
	rawID := sha256.Sum256(canonicalUnsigned)
	computedID := hex.EncodeToString(rawID[:])
	if subtle.ConstantTimeCompare([]byte(computedID), []byte(idStr)) != 1 {
		return nil, ErrInvalidID
	}

	// MIP-02 Step 5-6: Decode pubkey + signature and verify Ed25519 over "murm-event-v1\0" || raw_id.
	pubBytes, err := hex.DecodeString(signerStr)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, ErrInvalidSignature
	}
	sigBytes, err := hex.DecodeString(sigStr)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, ErrInvalidSignature
	}

	signingInput := BuildSigningInput(rawID)
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), signingInput, sigBytes) {
		return nil, ErrInvalidSignature
	}

	canonicalFull, err := MarshalJCS(obj)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEvent, err)
	}

	return &Event{
		Version:   version,
		ID:        idStr,
		RawID:     rawID,
		Signer:    signerStr,
		PubKey:    ed25519.PublicKey(pubBytes),
		CreatedAt: createdAt,
		Kind:      kind,
		Header:    header,
		Content:   content,
		Signature: sigStr,
		SigBytes:  sigBytes,
		Pow:       evPow,
		Canonical: canonicalFull,
	}, nil
}

// BuildSigningInput builds the 46-byte MIP-02 domain-separated Ed25519 input:
// UTF8("murm-event-v1\0") || raw_id.
func BuildSigningInput(rawID [32]byte) []byte {
	out := make([]byte, len(EventDomainSeparator)+32)
	copy(out, EventDomainSeparator)
	copy(out[len(EventDomainSeparator):], rawID[:])
	return out
}

// SignEvent hashes and signs an UnsignedEvent under MIP-02.
func SignEvent(priv ed25519.PrivateKey, u UnsignedEvent) (*Event, error) {
	if u.Version != 1 {
		return nil, ErrUnsupportedVersion
	}
	pub := priv.Public().(ed25519.PublicKey)
	signerHex := hex.EncodeToString(pub)
	if u.Signer != "" && u.Signer != signerHex {
		return nil, fmt.Errorf("%w: signer does not match private key", ErrInvalidEvent)
	}
	if u.Header == nil {
		u.Header = map[string]any{}
	}
	unsignedMap := map[string]any{
		"version":    u.Version,
		"signer":     signerHex,
		"created_at": u.CreatedAt,
		"kind":       u.Kind,
		"header":     u.Header,
		"content":    u.Content,
	}
	canonicalUnsigned, err := MarshalJCS(unsignedMap)
	if err != nil {
		return nil, err
	}
	rawID := sha256.Sum256(canonicalUnsigned)
	idHex := hex.EncodeToString(rawID[:])
	sig := ed25519.Sign(priv, BuildSigningInput(rawID))
	sigHex := hex.EncodeToString(sig)

	full := map[string]any{
		"version":    u.Version,
		"id":         idHex,
		"signer":     signerHex,
		"created_at": u.CreatedAt,
		"kind":       u.Kind,
		"header":     u.Header,
		"content":    u.Content,
		"signature":  sigHex,
	}
	return ValidateAndVerifyEventValue(full)
}

func validateEventPow(raw any) (*EventPow, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: header.pow must be an object", ErrInvalidEvent)
	}
	if len(obj) != 2 {
		return nil, fmt.Errorf("%w: header.pow must have exactly nonce and target_bits", ErrInvalidEvent)
	}
	nonce, ok := obj["nonce"].(string)
	if !ok || !IsPowToken(nonce, 1, 64) {
		return nil, fmt.Errorf("%w: header.pow.nonce invalid", ErrInvalidEvent)
	}
	tb, ok := obj["target_bits"].(int64)
	if !ok || tb < 1 || tb > 256 {
		return nil, fmt.Errorf("%w: header.pow.target_bits must be 1..256", ErrInvalidEvent)
	}
	return &EventPow{
		Nonce:      nonce,
		TargetBits: tb,
	}, nil
}

// LeadingZeroBits counts consecutive 0 bits starting from MSB of digest[0].
func LeadingZeroBits(digest []byte) int {
	total := 0
	for _, b := range digest {
		if b == 0 {
			total += 8
		} else {
			total += bits.LeadingZeros8(b)
			return total
		}
	}
	return total
}

// CheckEventPoW verifies event-bound header.pow against requiredBits.
func CheckEventPoW(ev *Event, requiredBits int) bool {
	if requiredBits <= 0 {
		return true
	}
	if ev.Pow == nil || ev.Pow.TargetBits < int64(requiredBits) {
		return false
	}
	return LeadingZeroBits(ev.RawID[:]) >= requiredBits
}

// SubmissionPoWInput constructs the domain-separated murm-pow-v1 input bytes.
func SubmissionPoWInput(challenge string, rawID [32]byte, nonce string) []byte {
	out := make([]byte, 0, len(PowDomainSeparator)+len(challenge)+1+32+1+len(nonce))
	out = append(out, PowDomainSeparator...)
	out = append(out, challenge...)
	out = append(out, 0x00)
	out = append(out, rawID[:]...)
	out = append(out, 0x00)
	out = append(out, nonce...)
	return out
}

// SubmissionPoWHash computes SHA256("murm-pow-v1\0" || challenge || 0x00 || raw_id || 0x00 || nonce).
func SubmissionPoWHash(challenge string, rawID [32]byte, nonce string) [32]byte {
	return sha256.Sum256(SubmissionPoWInput(challenge, rawID, nonce))
}

// ParseMurmPowHeader parses "Murm-Pow: <challenge>:<nonce>" per MIP-02/MIP-03.
func ParseMurmPowHeader(v string) (challenge, nonce string, err error) {
	v = strings.TrimSpace(v)
	parts := strings.Split(v, ":")
	if len(parts) != 2 {
		return "", "", errors.New("Murm-Pow must have format <challenge>:<nonce>")
	}
	challenge, nonce = parts[0], parts[1]
	if !IsPowToken(challenge, 16, 128) {
		return "", "", errors.New("invalid Murm-Pow challenge syntax")
	}
	if !IsPowToken(nonce, 1, 64) {
		return "", "", errors.New("invalid Murm-Pow nonce syntax")
	}
	return challenge, nonce, nil
}

// MineSubmissionPoW finds a nonce satisfying leading_zero_bits(SubmissionPoWHash) >= requiredBits.
func MineSubmissionPoW(ctx context.Context, challenge string, rawID [32]byte, requiredBits int) (string, error) {
	if requiredBits <= 0 {
		return "0", nil
	}
	for n := uint64(0); ; n++ {
		if n&0xfff == 0 {
			if err := ctx.Err(); err != nil {
				return "", err
			}
		}
		nonce := strconv.FormatUint(n, 10)
		h := SubmissionPoWHash(challenge, rawID, nonce)
		if LeadingZeroBits(h[:]) >= requiredBits {
			return nonce, nil
		}
	}
}

// MineEventPoW mines header.pow for an unsigned event and signs it under MIP-02.
func MineEventPoW(ctx context.Context, priv ed25519.PrivateKey, u UnsignedEvent, targetBits int) (*Event, error) {
	if targetBits <= 0 {
		return SignEvent(priv, u)
	}
	pub := priv.Public().(ed25519.PublicKey)
	signerHex := hex.EncodeToString(pub)
	if u.Header == nil {
		u.Header = map[string]any{}
	}
	for n := uint64(0); ; n++ {
		if n&0xfff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		u.Header["pow"] = map[string]any{
			"nonce":       strconv.FormatUint(n, 10),
			"target_bits": int64(targetBits),
		}
		unsignedMap := map[string]any{
			"version":    u.Version,
			"signer":     signerHex,
			"created_at": u.CreatedAt,
			"kind":       u.Kind,
			"header":     u.Header,
			"content":    u.Content,
		}
		canonicalUnsigned, err := MarshalJCS(unsignedMap)
		if err != nil {
			return nil, err
		}
		rawID := sha256.Sum256(canonicalUnsigned)
		if LeadingZeroBits(rawID[:]) >= targetBits {
			return SignEvent(priv, u)
		}
	}
}

// IsLowerHex returns true if s has exact length n and contains only 0-9a-f.
func IsLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// IsPowToken checks [A-Za-z0-9._~-] with length in [minLen, maxLen].
func IsPowToken(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '~' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}
