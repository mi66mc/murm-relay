package protocol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestMIP02CanonicalEventVector(t *testing.T) {
	const (
		seedHex   = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
		signerHex = "f0c4a8bd7a2ce8bd826bc0a0e511ef7f1587728a5309ca38b9c902a87ed89709"
		idHex     = "347b26530c6c4e776f0f33c9dee99f9e06690125dd6fb829964c5304cb94ed23"
		inHex     = "6d75726d2d6576656e742d763100347b26530c6c4e776f0f33c9dee99f9e06690125dd6fb829964c5304cb94ed23"
		sigSHA256 = "fcc084259f6083d8052367cfd772190205fab9546b64f2b6318808c50995beb2"
		pkPrefix  = "KEFSipXlzaNdmbyNeXd0tXeyVMoGgN5aB7D9t1hptaalufbg"
		sigPrefix = "76uuPhNQNO8IOLPoq8nrKzI3PXLRuY6-hQUjMcJjtNOJD2l4"
	)

	seedSlice, err := hex.DecodeString(seedHex)
	if err != nil {
		t.Fatal(err)
	}
	var seed [MLDSA65SeedSize]byte
	copy(seed[:], seedSlice)
	_, priv := NewKeyFromSeed(seed)

	ev, err := SignEventDeterministic(priv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      1,
		Header: map[string]any{
			"publication": "hello-murm",
			"revision":    int64(1),
			"status":      "published",
		},
		Content: "Hello Murm.",
	})
	if err != nil {
		t.Fatalf("SignEventDeterministic failed: %v", err)
	}
	if ev.Signer != signerHex {
		t.Fatalf("signer mismatch: got %s want %s", ev.Signer, signerHex)
	}
	if len(ev.PublicKey) != MLDSA65PublicKeyB64Len || !strings.HasPrefix(ev.PublicKey, pkPrefix) {
		t.Fatalf("unexpected public_key len=%d prefix=%s", len(ev.PublicKey), ev.PublicKey[:48])
	}
	if ev.ID != idHex {
		t.Fatalf("id mismatch: got %s want %s", ev.ID, idHex)
	}
	if gotIn := hex.EncodeToString(BuildSigningInput(ev.RawID)); gotIn != inHex {
		t.Fatalf("signing_input mismatch: got %s want %s", gotIn, inHex)
	}
	if len(ev.Signature) != MLDSA65SignatureB64Len || !strings.HasPrefix(ev.Signature, sigPrefix) {
		t.Fatalf("unexpected signature len=%d", len(ev.Signature))
	}
	gotSigHash := sha256.Sum256(ev.SigBytes)
	if hex.EncodeToString(gotSigHash[:]) != sigSHA256 {
		t.Fatalf("signature sha256 mismatch: got %x want %s", gotSigHash, sigSHA256)
	}

	// Re-parse with completely reordered keys and formatting whitespace.
	raw := []byte(`{
		"signature": "` + ev.Signature + `",
		"public_key": "` + ev.PublicKey + `",
		"content": "Hello Murm.",
		"header": { "status": "published", "revision": 1.0, "publication": "hello-murm" },
		"kind": 1e0,
		"created_at": 1710000000,
		"signer": "` + signerHex + `",
		"id": "` + idHex + `",
		"version": 1
	}`)
	parsed, err := ParseAndVerifyEvent(raw, 32)
	if err != nil {
		t.Fatalf("ParseAndVerifyEvent failed: %v", err)
	}
	if parsed.ID != idHex {
		t.Fatalf("parsed ID mismatch: %s", parsed.ID)
	}

	// Signer / public_key binding mismatch MUST fail with ErrInvalidSignature.
	otherPub, _, _ := GenerateKey()
	wrongSigner := SignerFromPublicKey(otherPub)
	rawWrongBind := strings.Replace(string(ev.Canonical), signerHex, wrongSigner, 1)
	if _, err := ParseAndVerifyEvent([]byte(rawWrongBind), 32); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on signer/public_key mismatch, got %v", err)
	}

	// Non-canonical base64url trailing bits in public_key MUST be rejected.
	// MLDSA65PublicKeySize=1952 (1952%3==2 -> last char has 2 trailing bits that must be 0).
	const b64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	lastIdx := strings.IndexByte(b64URLAlphabet, ev.PublicKey[len(ev.PublicKey)-1])
	if lastIdx < 0 {
		t.Fatalf("unexpected last char in public_key")
	}
	nonCanon := ev.PublicKey[:len(ev.PublicKey)-1] + string(b64URLAlphabet[lastIdx^1])
	if _, err := decodeStrictBase64URL(nonCanon, MLDSA65PublicKeyB64Len, MLDSA65PublicKeySize); err == nil {
		t.Fatalf("expected non-canonical base64url trailing bits to be rejected")
	}

	// Padded base64url ('=') and standard base64 chars ('+', '/') MUST be rejected.
	if _, err := decodeStrictBase64URL(ev.PublicKey+"=", MLDSA65PublicKeyB64Len, MLDSA65PublicKeySize); err == nil {
		t.Fatalf("expected padded base64url to be rejected")
	}
	if _, err := decodeStrictBase64URL("+"+ev.PublicKey[1:], MLDSA65PublicKeyB64Len, MLDSA65PublicKeySize); err == nil {
		t.Fatalf("expected standard base64 '+' to be rejected")
	}
	if _, err := decodeStrictBase64URL("/"+ev.PublicKey[1:], MLDSA65PublicKeyB64Len, MLDSA65PublicKeySize); err == nil {
		t.Fatalf("expected standard base64 '/' to be rejected")
	}

	// Tampered ID MUST fail with ErrInvalidID.
	badID := "0" + idHex[1:]
	if idHex[0] == '0' {
		badID = "1" + idHex[1:]
	}
	rawBadID := strings.Replace(string(ev.Canonical), idHex, badID, 1)
	if _, err := ParseAndVerifyEvent([]byte(rawBadID), 32); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("expected ErrInvalidID on tampered id, got %v", err)
	}

	// Forged signature with valid signer/public_key/id MUST fail with ErrInvalidSignature.
	sigIdx := strings.IndexByte(b64URLAlphabet, ev.Signature[0])
	forgedSig := string(b64URLAlphabet[sigIdx^1]) + ev.Signature[1:]
	rawBadSig := strings.Replace(string(ev.Canonical), ev.Signature, forgedSig, 1)
	if _, err := ParseAndVerifyEvent([]byte(rawBadSig), 32); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on forged signature, got %v", err)
	}

	// Legacy 8-field Ed25519 event (missing public_key) MUST fail with ErrInvalidEvent.
	legacy8Field := []byte(`{"version":1,"id":"` + idHex + `","signer":"` + signerHex + `","created_at":1710000000,"kind":1,"header":{},"content":"x","signature":"` + ev.Signature + `"}`)
	if _, err := ParseAndVerifyEvent(legacy8Field, 32); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("expected ErrInvalidEvent on legacy 8-field envelope, got %v", err)
	}

	// Nil private key MUST return an error instead of panicking.
	if _, err := SignEvent(nil, UnsignedEvent{Version: 1}); err == nil {
		t.Fatalf("expected error on SignEvent(nil, ...)")
	}
	if _, err := MineEventPoW(context.Background(), nil, UnsignedEvent{Version: 1}, 4); err == nil {
		t.Fatalf("expected error on MineEventPoW(ctx, nil, ...)")
	}
}

func TestMIP02SubmissionPoWVector(t *testing.T) {
	const (
		rawIDHex = "347b26530c6c4e776f0f33c9dee99f9e06690125dd6fb829964c5304cb94ed23"
		inHex    = "6d75726d2d706f772d7631006578616d706c652d6368616c6c656e67652d303100347b26530c6c4e776f0f33c9dee99f9e06690125dd6fb829964c5304cb94ed2300343433393331"
		hashHex  = "0000844a2744a9ab591974695acde7b657efe41be94deaa3de30fb00fc148f30"
	)
	rawIDSlice, _ := hex.DecodeString(rawIDHex)
	var rawID [32]byte
	copy(rawID[:], rawIDSlice)

	challenge, nonce, err := ParseMurmPowHeader("example-challenge-01:443931")
	if err != nil {
		t.Fatalf("ParseMurmPowHeader failed: %v", err)
	}
	in := SubmissionPoWInput(challenge, rawID, nonce)
	if len(in) != 72 {
		t.Fatalf("expected 72-byte submission input, got %d", len(in))
	}
	if hex.EncodeToString(in) != inHex {
		t.Fatalf("submission input mismatch: %s", hex.EncodeToString(in))
	}
	h := SubmissionPoWHash(challenge, rawID, nonce)
	if hex.EncodeToString(h[:]) != hashHex {
		t.Fatalf("submission hash mismatch: %s", hex.EncodeToString(h[:]))
	}
	if lzb := LeadingZeroBits(h[:]); lzb != 16 {
		t.Fatalf("expected 16 leading zero bits, got %d", lzb)
	}
}

func TestStrictJSONRejection(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		maxDep  int
		wantErr error
	}{
		{"duplicate top key", `{"a":1,"a":2}`, 10, ErrDuplicateKey},
		{"duplicate nested key", `{"x":{"k":1,"k":1}}`, 10, ErrDuplicateKey},
		{"lone high surrogate", `{"a":"\uD800"}`, 10, ErrLoneSurrogate},
		{"lone low surrogate", `{"a":"\uDC00"}`, 10, ErrLoneSurrogate},
		{"float decimal", `{"a":1.5}`, 10, ErrNonIntegerNumber},
		{"float neg exp", `{"a":1e-1}`, 10, ErrNonIntegerNumber},
		{"lossy float rounding", `{"a":0.99999999999999999}`, 10, ErrNonIntegerNumber},
		{"above max safe int", `{"a":9007199254740992}`, 10, ErrNumberOutOfRange},
		{"below min safe int", `{"a":-9007199254740992}`, 10, ErrNumberOutOfRange},
		{"huge exp int", `{"a":1e20}`, 10, ErrNumberOutOfRange},
		{"depth exceeded", `{"a":{"b":{"c":1}}}`, 2, ErrJSONDepthExceeded},
		{"invalid utf8", "{\"a\":\"\xff\"}", 10, ErrInvalidJSON},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseStrictJSON([]byte(tc.input), tc.maxDep)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want %v", err, tc.wantErr)
			}
		})
	}

	// Valid edge cases: surrogate pair, -0, 1.0, 1e2, MaxSafeInt.
	v, err := ParseStrictJSON([]byte(`{"emoji":"\uD83D\uDE00","nz":-0,"f":1.0,"e":1e2,"max":9007199254740991,"min":-9007199254740991}`), 2)
	if err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
	m := v.(map[string]any)
	if m["emoji"] != "😀" || m["nz"] != int64(0) || m["f"] != int64(1) || m["e"] != int64(100) || m["max"] != MaxSafeInt || m["min"] != MinSafeInt {
		t.Fatalf("unexpected parsed values: %#v", m)
	}
}

func TestJCSUTF16Ordering(t *testing.T) {
	// RFC 8785: U+10000 encodes as UTF-16 [0xD800, 0xDC00] which sorts BEFORE U+E000 [0xE000].
	obj := map[string]any{
		"\uE000":     int64(1),
		"\U00010000": int64(2),
	}
	b, err := MarshalJCS(obj)
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"𐀀\":2,\"\uE000\":1}"
	if string(b) != want {
		t.Fatalf("UTF-16 JCS sort failed:\ngot:  %s\nwant: %s", string(b), want)
	}
}

func TestEventPowValidationAndMining(t *testing.T) {
	_, priv, _ := GenerateKey()
	origHeader := map[string]any{
		"publication": "pow-post",
		"revision":    int64(1),
		"status":      "published",
	}
	ev, err := MineEventPoW(context.Background(), priv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      1,
		Header:    origHeader,
		Content:   "mined",
	}, 10)
	if err != nil {
		t.Fatalf("MineEventPoW failed: %v", err)
	}
	if _, mutated := origHeader["pow"]; mutated {
		t.Fatalf("MineEventPoW must not mutate caller header map")
	}
	if !CheckEventPoW(ev, 10) {
		t.Fatalf("expected PoW >= 10 bits, got %d", LeadingZeroBits(ev.RawID[:]))
	}
	if CheckEventPoW(ev, 11) && ev.Pow.TargetBits < 11 {
		t.Fatalf("target_bits check failed")
	}

	// Malformed header.pow must be rejected unconditionally by ParseAndVerifyEvent.
	badEv, err := SignEvent(priv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      1,
		Header: map[string]any{
			"pow": "not-an-object",
		},
		Content: "x",
	})
	if err == nil || badEv != nil {
		t.Fatalf("expected malformed header.pow to fail validation")
	}
}

func TestPublicationValidationAndBundle(t *testing.T) {
	_, priv, _ := GenerateKey()
	ev, err := SignEvent(priv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      1,
		Header: map[string]any{
			"publication": "article-123",
			"revision":    int64(1),
			"status":      "published",
			"title":       "Network blocking",
			"topics":      []any{"technology"},
			"language":    "en-US",
			"references": []any{
				map[string]any{
					"id":        "rfc9505",
					"title":     "A Survey of Worldwide Censorship Techniques",
					"published": "2024",
					"url":       "https://www.rfc-editor.org/rfc/rfc9505.html",
					"doi":       "10.17487/RFC9505", // unknown extra optional field allowed
				},
			},
		},
		Content: "## Body [@rfc9505]",
	})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := ValidatePublication(ev)
	if err != nil || meta.Publication != "article-123" || meta.Revision != 1 || meta.Status != "published" {
		t.Fatalf("ValidatePublication failed: meta=%+v err=%v", meta, err)
	}

	// .murm bundle: valid line + duplicate with CRLF + corrupted line.
	var buf bytes.Buffer
	_ = WriteBundleEvent(&buf, ev)
	buf.Write(ev.Canonical)
	buf.WriteString("\r\n")
	buf.WriteString(`{"broken":true}` + "\n")

	var got []*Event
	res, err := ReadBundle(&buf, BundleOptions{MaxLineBytes: 16384}, func(e *Event) error {
		got = append(got, e)
		return nil
	})
	if err != nil {
		t.Fatalf("ReadBundle failed: %v", err)
	}
	if res.Valid != 1 || res.Duplicates != 1 || len(res.Errors) != 1 || len(got) != 1 {
		t.Fatalf("unexpected bundle result: %+v", res)
	}

	// Single oversized line must abort with ErrBundleLineTooLong.
	huge := strings.Repeat("a", 1024)
	_, err = ReadBundle(strings.NewReader(huge), BundleOptions{MaxLineBytes: 100}, func(e *Event) error { return nil })
	if !errors.Is(err, ErrBundleLineTooLong) {
		t.Fatalf("expected ErrBundleLineTooLong, got %v", err)
	}
}
