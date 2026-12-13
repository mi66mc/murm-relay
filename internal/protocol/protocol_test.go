package protocol

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestMIP02CanonicalEventVector(t *testing.T) {
	const (
		seedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
		pubHex  = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
		idHex   = "945708370d265a3825922c890b2ac7f09fb0d5a68fa5e12e9b768ec0e3790791"
		inHex   = "6d75726d2d6576656e742d763100945708370d265a3825922c890b2ac7f09fb0d5a68fa5e12e9b768ec0e3790791"
		sigHex  = "d30f034ebad9ab92134afa4949a64620c16544c220deaf0cfdb76797629b8c87570834b45f8602cec2bf5e7629a4953489ae1177dcfb9d86b1d6c0f2181cf200"
	)

	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.NewKeyFromSeed(seed)

	ev, err := SignEvent(priv, UnsignedEvent{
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
		t.Fatalf("SignEvent failed: %v", err)
	}
	if ev.Signer != pubHex {
		t.Fatalf("signer mismatch: got %s want %s", ev.Signer, pubHex)
	}
	if ev.ID != idHex {
		t.Fatalf("id mismatch: got %s want %s", ev.ID, idHex)
	}
	if gotIn := hex.EncodeToString(BuildSigningInput(ev.RawID)); gotIn != inHex {
		t.Fatalf("signing_input mismatch: got %s want %s", gotIn, inHex)
	}
	if ev.Signature != sigHex {
		t.Fatalf("signature mismatch: got %s want %s", ev.Signature, sigHex)
	}

	// Re-parse with completely reordered keys and formatting whitespace.
	raw := []byte(`{
		"signature": "` + sigHex + `",
		"content": "Hello Murm.",
		"header": { "status": "published", "revision": 1.0, "publication": "hello-murm" },
		"kind": 1e0,
		"created_at": 1710000000,
		"signer": "` + pubHex + `",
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
}

func TestMIP02SubmissionPoWVector(t *testing.T) {
	const (
		rawIDHex = "945708370d265a3825922c890b2ac7f09fb0d5a68fa5e12e9b768ec0e3790791"
		inHex    = "6d75726d2d706f772d7631006578616d706c652d6368616c6c656e67652d303100945708370d265a3825922c890b2ac7f09fb0d5a68fa5e12e9b768ec0e37907910037303832"
		hashHex  = "00005e940d48d31a69ea545f9b5d7d014405b279d8501255b090c56135836a87"
	)
	rawIDSlice, _ := hex.DecodeString(rawIDHex)
	var rawID [32]byte
	copy(rawID[:], rawIDSlice)

	challenge, nonce, err := ParseMurmPowHeader("example-challenge-01:7082")
	if err != nil {
		t.Fatalf("ParseMurmPowHeader failed: %v", err)
	}
	in := SubmissionPoWInput(challenge, rawID, nonce)
	if len(in) != 70 {
		t.Fatalf("expected 70-byte submission input, got %d", len(in))
	}
	if hex.EncodeToString(in) != inHex {
		t.Fatalf("submission input mismatch: %s", hex.EncodeToString(in))
	}
	h := SubmissionPoWHash(challenge, rawID, nonce)
	if hex.EncodeToString(h[:]) != hashHex {
		t.Fatalf("submission hash mismatch: %s", hex.EncodeToString(h[:]))
	}
	if lzb := LeadingZeroBits(h[:]); lzb != 17 {
		t.Fatalf("expected 17 leading zero bits, got %d", lzb)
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
	_, priv, _ := ed25519.GenerateKey(nil)
	ev, err := MineEventPoW(context.Background(), priv, UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      1,
		Header: map[string]any{
			"publication": "pow-post",
			"revision":    int64(1),
			"status":      "published",
		},
		Content: "mined",
	}, 10)
	if err != nil {
		t.Fatalf("MineEventPoW failed: %v", err)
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
	_, priv, _ := ed25519.GenerateKey(nil)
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
	res, err := ReadBundle(&buf, BundleOptions{MaxLineBytes: 4096}, func(e *Event) error {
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
