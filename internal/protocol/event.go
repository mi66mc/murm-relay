package protocol

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	SignerDomainSeparator  = "murm-signer-v1\x00"
	EventDomainSeparator   = "murm-event-v1\x00"
	PowDomainSeparator     = "murm-pow-v1\x00"
	MLDSA65SeedSize        = mldsa65.SeedSize      // 32 bytes
	MLDSA65PublicKeySize   = mldsa65.PublicKeySize // 1,952 bytes
	MLDSA65SignatureSize   = mldsa65.SignatureSize // 3,309 bytes
	MLDSA65PublicKeyB64Len = 2603                  // canonical unpadded base64url(1952 bytes)
	MLDSA65SignatureB64Len = 4412                  // canonical unpadded base64url(3309 bytes)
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

// Event is a verified MIP-01 v1 post-quantum event with its canonical 9-field JSON.
type Event struct {
	Version   int64
	ID        string
	RawID     [32]byte
	Signer    string // 64 lowercase hex SHA256("murm-signer-v1\0" || raw_public_key)
	PublicKey string // 2,603-char canonical unpadded base64url ML-DSA-65 public key
	PubKey    *mldsa65.PublicKey
	RawPubKey []byte // 1,952 bytes
	CreatedAt int64
	Kind      int64
	Header    map[string]any
	Content   any
	Signature string // 4,412-char canonical unpadded base64url ML-DSA-65 signature
	SigBytes  []byte // 3,309 bytes
	Pow       *EventPow
	Canonical []byte // full 9-field canonical JSON for storage/serving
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

// GenerateKey generates a fresh NIST FIPS 204 ML-DSA-65 key pair from CSPRNG.
func GenerateKey() (*mldsa65.PublicKey, *mldsa65.PrivateKey, error) {
	return mldsa65.GenerateKey(rand.Reader)
}

// NewKeyFromSeed deterministically derives a FIPS 204 ML-DSA-65 key pair from a 32-byte seed.
func NewKeyFromSeed(seed [MLDSA65SeedSize]byte) (*mldsa65.PublicKey, *mldsa65.PrivateKey) {
	return mldsa65.NewKeyFromSeed(&seed)
}

// DeriveSignerFingerprint computes the 64-char lowercase hex signer identity
// fingerprint SHA256("murm-signer-v1\0" || rawPubKey) per MIP-02.
func DeriveSignerFingerprint(rawPubKey []byte) string {
	buf := make([]byte, len(SignerDomainSeparator)+len(rawPubKey))
	copy(buf, SignerDomainSeparator)
	copy(buf[len(SignerDomainSeparator):], rawPubKey)
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

// SignerFromPublicKey returns the 64-hex signer fingerprint of an ML-DSA-65 public key.
func SignerFromPublicKey(pub *mldsa65.PublicKey) string {
	return DeriveSignerFingerprint(pub.Bytes())
}

// SignerFromPrivateKey returns the 64-hex signer fingerprint of an ML-DSA-65 private key.
func SignerFromPrivateKey(priv *mldsa65.PrivateKey) string {
	return DeriveSignerFingerprint(priv.Public().(*mldsa65.PublicKey).Bytes())
}

// ParseAndVerifyEvent parses raw UTF-8 JSON bytes and executes MIP-01 + MIP-02
// validation in strict order: JSON -> 9-field envelope/version -> strict base64url
// public_key/signature -> signer fingerprint binding -> header.pow shape ->
// SHA-256 ID -> FIPS 204 ML-DSA-65 signature over "murm-event-v1\0" || raw_id.
func ParseAndVerifyEvent(raw []byte, maxDepth int) (*Event, error) {
	val, err := ParseStrictJSON(raw, maxDepth)
	if err != nil {
		return nil, err
	}
	return ValidateAndVerifyEventValue(val)
}

// ParseStoredEvent parses an already-verified canonical event loaded from trusted
// local storage without re-running JCS canonicalization, SHA-256, or ML-DSA-65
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
	pubKeyStr, ok := obj["public_key"].(string)
	if !ok {
		return nil, fmt.Errorf("%w: missing stored public_key", ErrInvalidEvent)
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
		PublicKey: pubKeyStr,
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

	// Exactly 9 top-level fields required; unknown top-level fields rejected.
	if len(obj) != 9 {
		return nil, fmt.Errorf("%w: envelope must have exactly 9 fields", ErrInvalidEvent)
	}
	required := []string{"version", "id", "signer", "public_key", "created_at", "kind", "header", "content", "signature"}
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
	pubKeyStr, ok := obj["public_key"].(string)
	if !ok {
		return nil, fmt.Errorf("%w: public_key must be a string", ErrInvalidEvent)
	}
	rawPubKey, err := decodeStrictBase64URL(pubKeyStr, MLDSA65PublicKeyB64Len, MLDSA65PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("%w: public_key: %v", ErrInvalidEvent, err)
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
	if !ok {
		return nil, fmt.Errorf("%w: signature must be a string", ErrInvalidEvent)
	}
	sigBytes, err := decodeStrictBase64URL(sigStr, MLDSA65SignatureB64Len, MLDSA65SignatureSize)
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrInvalidEvent, err)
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

	// MIP-02 Step 3: Verify SHA256("murm-signer-v1\0" || raw_public_key) == signer.
	computedSigner := DeriveSignerFingerprint(rawPubKey)
	if subtle.ConstantTimeCompare([]byte(computedSigner), []byte(signerStr)) != 1 {
		return nil, ErrInvalidSignature
	}

	// MIP-02 Step 4: Recompute SHA-256 over JCS of the 6-field unsigned object.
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

	// MIP-02 Step 5: Unpack ML-DSA-65 public key and verify over "murm-event-v1\0" || raw_id (ctx="").
	var pubKey mldsa65.PublicKey
	if err := pubKey.UnmarshalBinary(rawPubKey); err != nil {
		return nil, ErrInvalidSignature
	}
	signingInput := BuildSigningInput(rawID)
	if !mldsa65.Verify(&pubKey, signingInput, nil, sigBytes) {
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
		PublicKey: pubKeyStr,
		PubKey:    &pubKey,
		RawPubKey: rawPubKey,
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

// BuildSigningInput builds the 46-byte MIP-02 domain-separated signing input:
// UTF8("murm-event-v1\0") || raw_id.
func BuildSigningInput(rawID [32]byte) []byte {
	out := make([]byte, len(EventDomainSeparator)+32)
	copy(out, EventDomainSeparator)
	copy(out[len(EventDomainSeparator):], rawID[:])
	return out
}

// SignEvent hashes and signs an UnsignedEvent using hedged (randomized) FIPS 204 ML-DSA-65.
func SignEvent(priv *mldsa65.PrivateKey, u UnsignedEvent) (*Event, error) {
	return signEventInternal(priv, u, true)
}

// SignEventDeterministic hashes and signs an UnsignedEvent using deterministic
// FIPS 204 ML-DSA-65 (rnd = 0^32, ctx = "") for reproducible test vectors.
func SignEventDeterministic(priv *mldsa65.PrivateKey, u UnsignedEvent) (*Event, error) {
	return signEventInternal(priv, u, false)
}

func signEventInternal(priv *mldsa65.PrivateKey, u UnsignedEvent, randomized bool) (*Event, error) {
	if priv == nil {
		return nil, fmt.Errorf("%w: private key is nil", ErrInvalidEvent)
	}
	if u.Version != 1 {
		return nil, ErrUnsupportedVersion
	}
	pub := priv.Public().(*mldsa65.PublicKey)
	rawPub := pub.Bytes()
	pubB64 := base64.RawURLEncoding.EncodeToString(rawPub)
	signerHex := DeriveSignerFingerprint(rawPub)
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

	var sig [MLDSA65SignatureSize]byte
	if err := mldsa65.SignTo(priv, BuildSigningInput(rawID), nil, randomized, sig[:]); err != nil {
		return nil, fmt.Errorf("ml-dsa-65 sign: %w", err)
	}
	sigB64 := base64.RawURLEncoding.EncodeToString(sig[:])

	full := map[string]any{
		"version":    u.Version,
		"id":         idHex,
		"signer":     signerHex,
		"public_key": pubB64,
		"created_at": u.CreatedAt,
		"kind":       u.Kind,
		"header":     u.Header,
		"content":    u.Content,
		"signature":  sigB64,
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

// MineEventPoW mines header.pow for an unsigned event and signs it under MIP-02 (ML-DSA-65).
func MineEventPoW(ctx context.Context, priv *mldsa65.PrivateKey, u UnsignedEvent, targetBits int) (*Event, error) {
	if priv == nil {
		return nil, fmt.Errorf("%w: private key is nil", ErrInvalidEvent)
	}
	if targetBits <= 0 {
		return SignEvent(priv, u)
	}
	signerHex := SignerFromPrivateKey(priv)
	hdr := make(map[string]any, len(u.Header)+1)
	for k, v := range u.Header {
		hdr[k] = v
	}
	u.Header = hdr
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

// decodeStrictBase64URL decodes canonical unpadded RFC 4648 §5 base64url with
// exact character length, strict alphabet check, zero trailing padding bits,
// and exact decoded byte length.
func decodeStrictBase64URL(s string, wantB64Len, wantRawLen int) ([]byte, error) {
	if len(s) != wantB64Len {
		return nil, fmt.Errorf("expected %d base64url chars, got %d", wantB64Len, len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_'
		if !ok {
			return nil, errors.New("non-canonical base64url character")
		}
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("non-canonical base64url encoding")
	}
	if len(raw) != wantRawLen {
		return nil, fmt.Errorf("expected %d decoded bytes, got %d", wantRawLen, len(raw))
	}
	return raw, nil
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
