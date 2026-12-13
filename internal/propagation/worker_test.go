package propagation

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mi66mc/murm-relay/internal/pow"
	"github.com/mi66mc/murm-relay/internal/protocol"
)

func TestPropagationSolvesMurmPowAndRefusesRedirects(t *testing.T) {
	issuer := pow.NewChallengeIssuer(120)
	var accepted atomic.Int32
	var redirectHits atomic.Int32

	// Peer 1 requires 10-bit submission PoW via 422 pow_required challenge.
	powPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		hdr := r.Header.Get("Murm-Pow")
		if hdr == "" {
			ch, exp := issuer.Issue(10)
			bits := 10
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(protocol.ProblemDetails{
				Type:               "urn:murm:problem:pow_required",
				Title:              "Proof of work required",
				Status:             422,
				Code:               "pow_required",
				RequiredBits:       &bits,
				Challenge:          ch,
				ChallengeExpiresAt: &exp,
			})
			return
		}
		ch, nonce, err := protocol.ParseMurmPowHeader(hdr)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ev, _ := protocol.ValidateAndVerifyEventValue(mustStrict(t, body))
		if err := issuer.VerifySubmission(ch, nonce, ev.RawID, 10); err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		accepted.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))
	defer powPeer.Close()

	// Peer 2 attempts a 302 redirect (must NOT be followed!).
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))
	defer redirectTarget.Close()

	redirectPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL+"/events", http.StatusFound)
	}))
	defer redirectPeer.Close()

	w, err := NewWorker(Options{
		Policy: protocol.PropagationPolicy{
			Enabled:       true,
			MaxPeers:      2,
			MaxAttempts:   6,
			MaxAgeSeconds: 30,
			QueueEvents:   10,
			SeenSeconds:   60,
		},
		Peers:          []string{powPeer.URL, redirectPeer.URL},
		MaxOutboundPow: 14,
	})
	if err != nil {
		t.Fatal(err)
	}
	w.Start()
	defer w.Stop()

	_, priv, _ := ed25519.GenerateKey(nil)
	ev, err := protocol.SignEvent(priv, protocol.UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      1,
		Header: map[string]any{
			"publication": "prop-1",
			"revision":    int64(1),
			"status":      "published",
		},
		Content: "hello peer",
	})
	if err != nil {
		t.Fatal(err)
	}

	if !w.Enqueue(ev) {
		t.Fatal("failed to enqueue event")
	}
	// Second enqueue of same event must be suppressed by seen-ID memory.
	if w.Enqueue(ev) {
		t.Fatal("duplicate event should have been suppressed")
	}

	deadline := time.Now().Add(5 * time.Second)
	for accepted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if accepted.Load() != 1 {
		t.Fatalf("expected powPeer to accept after Murm-Pow solve, got %d", accepted.Load())
	}
	if redirectHits.Load() != 0 {
		t.Fatalf("worker followed 302 redirect! hits=%d", redirectHits.Load())
	}
}

func mustStrict(t *testing.T, m map[string]any) any {
	t.Helper()
	b, _ := json.Marshal(m)
	v, err := protocol.ParseStrictJSON(b, 32)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
