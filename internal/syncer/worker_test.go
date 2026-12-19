package syncer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/mi66mc/murm-relay/internal/config"
	"github.com/mi66mc/murm-relay/internal/protocol"
	"github.com/mi66mc/murm-relay/internal/server"
	"github.com/mi66mc/murm-relay/internal/storage"
)

func openMemStore(t *testing.T, cfg config.Config) *storage.Store {
	t.Helper()
	st, err := storage.Open(storage.Options{
		Path:                        ":memory:",
		MaxStorageBytes:             cfg.MaxStorageBytes,
		MaxPublicationStates:        cfg.Limits.PublicationStates,
		PublicationTombstoneSeconds: cfg.Limits.PublicationTombstoneSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func signPub(t *testing.T, priv *mldsa65.PrivateKey, pub string, rev int64, createdAt int64, body string) (*protocol.Event, *protocol.PublicationMeta) {
	t.Helper()
	ev, err := protocol.SignEvent(priv, protocol.UnsignedEvent{
		Version:   1,
		CreatedAt: createdAt,
		Kind:      1,
		Header: map[string]any{
			"publication": pub,
			"revision":    rev,
			"status":      "published",
		},
		Content: body,
	})
	if err != nil {
		t.Fatal(err)
	}
	pm, err := protocol.ValidatePublication(ev)
	if err != nil {
		t.Fatal(err)
	}
	return ev, pm
}

func TestSyncRecoveryCatchUpResumeAndCursorExpiredReset(t *testing.T) {
	now := time.Unix(1_710_000_000, 0)
	_, priv, _ := protocol.GenerateKey()

	// Peer relay A with 3 admitted events.
	cfgA := config.DefaultConfig()
	cfgA.RelayID = "relay-a"
	cfgA.Propagation.Enabled = false
	cfgA.SyncRecovery.Enabled = false
	storeA := openMemStore(t, cfgA)
	storeA.SetClock(func() time.Time { return now })

	pol := protocol.KindPolicy{EventBytes: 65536}
	ev1, pm1 := signPub(t, priv, "p1", 1, 1_710_000_000, "one")
	ev2, pm2 := signPub(t, priv, "p2", 1, 1_710_000_001, "two")
	ev3, pm3 := signPub(t, priv, "p3", 1, 1_710_000_002, "three")
	_, _ = storeA.AdmitEvent(ev1, pm1, pol)
	_, _ = storeA.AdmitEvent(ev2, pm2, pol)
	_, _ = storeA.AdmitEvent(ev3, pm3, pol)

	srvA := server.New(cfgA, storeA, nil)
	srvA.SetClock(func() time.Time { return now })

	var currentHandler http.Handler = srvA
	peerHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		currentHandler.ServeHTTP(w, r)
	}))
	defer peerHTTP.Close()

	// Local relay B syncs with batch_limit=2 so pagination across multiple pages is exercised.
	cfgB := config.DefaultConfig()
	cfgB.RelayID = "relay-b"
	cfgB.Propagation.Enabled = false
	cfgB.SyncRecovery.Enabled = true
	cfgB.SyncRecovery.BatchLimit = 2
	cfgB.Peers = []string{peerHTTP.URL}
	storeB := openMemStore(t, cfgB)
	storeB.SetClock(func() time.Time { return now })

	w, err := NewWorker(Options{
		Config: cfgB,
		Store:  storeB,
		NowFn:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Initial catch-up fetches all 3 events across 2 pages and persists cursor.
	stats, err := w.SyncPeerOnce(context.Background(), peerHTTP.URL)
	if err != nil {
		t.Fatalf("initial sync failed: %v", err)
	}
	if stats.Pages != 2 || stats.Admitted != 3 {
		t.Fatalf("expected 2 pages / 3 admitted, got %+v", stats)
	}
	cur1, ok, err := storeB.GetPeerSyncCursor(peerHTTP.URL)
	if err != nil || !ok || cur1 == "" {
		t.Fatalf("expected persisted cursor, got cur=%q ok=%v err=%v", cur1, ok, err)
	}

	// 2. Admit a 4th event on peer A (even with an older created_at) and resume from persisted cursor.
	ev4, pm4 := signPub(t, priv, "p4", 1, 1_700_000_000, "late-old")
	_, _ = storeA.AdmitEvent(ev4, pm4, pol)

	stats2, err := w.SyncPeerOnce(context.Background(), peerHTTP.URL)
	if err != nil {
		t.Fatalf("incremental sync failed: %v", err)
	}
	if stats2.Admitted != 1 || stats2.Duplicates != 0 {
		t.Fatalf("expected 1 new event and 0 duplicates on cursor resume, got %+v", stats2)
	}
	if servable, _, err := storeB.LookupServable(ev4.ID); err != nil || !servable {
		t.Fatalf("expected ev4 locally stored in B")
	}

	// 3. Peer A returns 410 cursor_expired -> syncer resets cursor and recovers idempotently.
	expiredOnce := false
	ev5, pm5 := signPub(t, priv, "p5", 1, 1_710_000_010, "after-410")
	_, _ = storeA.AdmitEvent(ev5, pm5, pol)
	currentHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !expiredOnce {
			expiredOnce = true
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusGone)
			_ = json.NewEncoder(w).Encode(protocol.ProblemDetails{
				Type:   "urn:murm:problem:cursor_expired",
				Title:  "Cursor expired",
				Status: http.StatusGone,
				Code:   "cursor_expired",
			})
			return
		}
		srvA.ServeHTTP(w, r)
	})

	stats3, err := w.SyncPeerOnce(context.Background(), peerHTTP.URL)
	if err != nil {
		t.Fatalf("sync after 410 cursor_expired failed: %v", err)
	}
	if stats3.CursorResets != 1 || stats3.Duplicates != 4 || stats3.Admitted != 1 {
		t.Fatalf("expected 1 reset, 4 dups, 1 admitted (ev5) after 410, got %+v", stats3)
	}
	if servable, _, err := storeB.LookupServable(ev5.ID); err != nil || !servable {
		t.Fatalf("expected ev5 locally stored after 410 recovery")
	}

	// 4. Peer A completely rebuilds its SQLite DB (new cursor_secret -> 400 invalid_cursor) with ev1 + ev6.
	storeA2 := openMemStore(t, cfgA)
	storeA2.SetClock(func() time.Time { return now })
	ev6, pm6 := signPub(t, priv, "p6", 1, 1_710_000_020, "after-rebuild")
	_, _ = storeA2.AdmitEvent(ev1, pm1, pol)
	_, _ = storeA2.AdmitEvent(ev6, pm6, pol)
	srvA2 := server.New(cfgA, storeA2, nil)
	srvA2.SetClock(func() time.Time { return now })
	currentHandler = srvA2

	stats4, err := w.SyncPeerOnce(context.Background(), peerHTTP.URL)
	if err != nil {
		t.Fatalf("sync after peer DB rebuild failed: %v", err)
	}
	if stats4.CursorResets != 1 || stats4.Duplicates != 1 || stats4.Admitted != 1 {
		t.Fatalf("expected 1 reset, 1 dup (ev1), 1 admitted (ev6) after rebuild, got %+v", stats4)
	}
	if servable, _, err := storeB.LookupServable(ev6.ID); err != nil || !servable {
		t.Fatalf("expected ev6 locally stored after DB rebuild recovery")
	}
}

func TestSyncRejectsForgedBatchWithoutAdvancingCursor(t *testing.T) {
	now := time.Unix(1_710_000_000, 0)
	_, priv, _ := protocol.GenerateKey()

	evGood, _ := signPub(t, priv, "good", 1, 1_710_000_000, "legit")
	evBad, _ := signPub(t, priv, "bad", 1, 1_710_000_001, "tamper")

	// Tamper with evBad's signature in raw JSON.
	var obj map[string]any
	_ = json.Unmarshal(evBad.Canonical, &obj)
	sig := obj["signature"].(string)
	if sig[0] == 'a' {
		obj["signature"] = "b" + sig[1:]
	} else {
		obj["signature"] = "a" + sig[1:]
	}
	tamperedRaw, _ := json.Marshal(obj)

	maliciousPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.SyncResponse{
			Events:  []json.RawMessage{evGood.Canonical, tamperedRaw},
			Cursor:  "forged-batch-cursor",
			HasMore: false,
		})
	}))
	defer maliciousPeer.Close()

	cfg := config.DefaultConfig()
	cfg.Propagation.Enabled = false
	cfg.SyncRecovery.Enabled = true
	cfg.Peers = []string{maliciousPeer.URL}
	st := openMemStore(t, cfg)
	st.SetClock(func() time.Time { return now })

	w, err := NewWorker(Options{Config: cfg, Store: st, NowFn: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}

	_, err = w.SyncPeerOnce(context.Background(), maliciousPeer.URL)
	if !errors.Is(err, ErrInvalidBatch) {
		t.Fatalf("expected ErrInvalidBatch, got %v", err)
	}

	// Cursor MUST NOT have been saved, and even evGood from the poisoned batch must not have been stored.
	if _, ok, _ := st.GetPeerSyncCursor(maliciousPeer.URL); ok {
		t.Fatal("cursor advanced despite forged event in batch")
	}
	if servable, _, _ := st.LookupServable(evGood.ID); servable {
		t.Fatal("partial batch stored despite invalid event in same batch")
	}
}

func TestSyncRefusesHTTPRedirect(t *testing.T) {
	redirectPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/evil", http.StatusFound)
	}))
	defer redirectPeer.Close()

	cfg := config.DefaultConfig()
	cfg.Propagation.Enabled = false
	cfg.SyncRecovery.Enabled = true
	cfg.Peers = []string{redirectPeer.URL}
	st := openMemStore(t, cfg)

	w, err := NewWorker(Options{Config: cfg, Store: st})
	if err != nil {
		t.Fatal(err)
	}

	_, err = w.SyncPeerOnce(context.Background(), redirectPeer.URL)
	if !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("expected ErrRedirectRefused on 302, got %v", err)
	}
}
