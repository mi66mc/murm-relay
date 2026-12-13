package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mi66mc/murm-relay/internal/config"
	"github.com/mi66mc/murm-relay/internal/protocol"
	"github.com/mi66mc/murm-relay/internal/storage"
)

func newTestRelay(t *testing.T, modify func(*config.Config)) (*RelayServer, *storage.Store) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.DBPath = ":memory:"
	cfg.Propagation.Enabled = false
	if modify != nil {
		modify(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("invalid test config: %v", err)
	}
	st, err := storage.Open(storage.Options{
		Path:                        cfg.DBPath,
		MaxStorageBytes:             cfg.MaxStorageBytes,
		MaxPublicationStates:        cfg.Limits.PublicationStates,
		PublicationTombstoneSeconds: cfg.Limits.PublicationTombstoneSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New(cfg, st, nil), st
}

func TestEndToEndPublishDuplicateFetchQuerySyncAndPoW(t *testing.T) {
	now := time.Unix(1710000000, 0)
	srv, st := newTestRelay(t, func(c *config.Config) {
		c.CurrentPowBits = 10
		c.Pow.DefaultMinBits = 10
		c.Limits.EventBytes = 4096
		c.Limits.RequestBytes = 4096
		c.Limits.ResponseBytes = 16384
	})
	srv.SetClock(func() time.Time { return now })
	st.SetClock(func() time.Time { return now })

	_, priv, _ := ed25519.GenerateKey(nil)
	ev, err := protocol.SignEvent(priv, protocol.UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      1,
		Header: map[string]any{
			"publication": "article-01",
			"revision":    int64(1),
			"status":      "published",
			"topics":      []any{"censorship"},
		},
		Content: "## Report",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Submit 0-bit event -> 422 pow_required with stateless challenge!
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev.Canonical))
	req.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 pow_required, got %d: %s", rec.Code, rec.Body.String())
	}
	var prob protocol.ProblemDetails
	_ = json.Unmarshal(rec.Body.Bytes(), &prob)
	if prob.Code != "pow_required" || prob.RequiredBits == nil || *prob.RequiredBits != 10 || prob.Challenge == "" {
		t.Fatalf("unexpected pow_required problem: %+v", prob)
	}

	// 2. Malformed Murm-Pow -> 400 invalid_request.
	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev.Canonical))
	reqBad.Header.Set("Content-Type", "application/json")
	reqBad.Header.Set("Murm-Pow", "bad-header")
	srv.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed Murm-Pow, got %d", recBad.Code)
	}

	// 3. Third-party carrier solves Murm-Pow and submits the SAME signed event -> 201 Created!
	nonce, err := protocol.MineSubmissionPoW(context.Background(), prob.Challenge, ev.RawID, 10)
	if err != nil {
		t.Fatal(err)
	}
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev.Canonical))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Murm-Pow", prob.Challenge+":"+nonce)
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created with Murm-Pow, got %d: %s", rec2.Code, rec2.Body.String())
	}
	if rec2.Header().Get("Location") != "/events/"+ev.ID {
		t.Fatalf("unexpected Location: %s", rec2.Header().Get("Location"))
	}

	// 4. Duplicate submission WITHOUT PoW still returns 200 already_stored (MIP-03 idempotency)!
	recDup := httptest.NewRecorder()
	reqDup := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev.Canonical))
	reqDup.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusOK {
		t.Fatalf("expected 200 already_stored on duplicate without PoW, got %d: %s", recDup.Code, recDup.Body.String())
	}

	// 5. GET /events/{id} returns 200 with ETag + immutable Cache-Control.
	recGet := httptest.NewRecorder()
	srv.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "/events/"+ev.ID, nil))
	if recGet.Code != http.StatusOK || recGet.Header().Get("ETag") != `"`+ev.ID+`"` || !strings.Contains(recGet.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("unexpected GET /events/{id}: code=%d etag=%s cc=%s", recGet.Code, recGet.Header().Get("ETag"), recGet.Header().Get("Cache-Control"))
	}

	// 6. POST /events/query with header contains filter and view: current.
	qBody := `{"filters":[{"kinds":[1],"header":[{"path":"/topics","op":"contains","value":"censorship"}]}],"limit":10,"view":"current"}`
	recQ := httptest.NewRecorder()
	reqQ := httptest.NewRequest(http.MethodPost, "/events/query", strings.NewReader(qBody))
	reqQ.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(recQ, reqQ)
	if recQ.Code != http.StatusOK {
		t.Fatalf("query failed: %d %s", recQ.Code, recQ.Body.String())
	}
	var qResp protocol.QueryResponse
	_ = json.Unmarshal(recQ.Body.Bytes(), &qResp)
	if len(qResp.Events) != 1 || qResp.NextCursor != nil {
		t.Fatalf("unexpected query response: %+v", qResp)
	}

	// 7. POST /events/sync returns the admitted event and cursor.
	sBody := `{"filters":[{"kinds":[1]}],"cursor":null,"limit":10}`
	recS := httptest.NewRecorder()
	reqS := httptest.NewRequest(http.MethodPost, "/events/sync", strings.NewReader(sBody))
	reqS.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(recS, reqS)
	if recS.Code != http.StatusOK {
		t.Fatalf("sync failed: %d %s", recS.Code, recS.Body.String())
	}
	var sResp protocol.SyncResponse
	_ = json.Unmarshal(recS.Body.Bytes(), &sResp)
	if len(sResp.Events) != 1 || sResp.Cursor == "" || sResp.HasMore {
		t.Fatalf("unexpected sync response: %+v", sResp)
	}
}

func TestGzipBombRejectedInStreaming(t *testing.T) {
	srv, _ := newTestRelay(t, func(c *config.Config) {
		c.Limits.EventBytes = 1024
		c.Limits.RequestBytes = 1024
		c.Limits.ResponseBytes = 8192
	})

	// Compress 50 KB of zeros -> tiny gzip payload (~100 bytes) expanding far beyond 1024 bytes!
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(bytes.Repeat([]byte("A"), 50*1024))
	_ = gw.Close()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/events", &gzBuf)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 content_too_large for gzip bomb, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestGetInfoMatchesMIP03(t *testing.T) {
	srv, _ := newTestRelay(t, nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/info", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /info failed: %d", rec.Code)
	}
	var info protocol.InfoResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if info.Protocol != "murm" || !info.Features.Sync || info.Limits.PublicationTombstoneSeconds != 2592000 {
		t.Fatalf("unexpected /info: %+v", info)
	}
}

func TestCORSAllowlistAndPreflight(t *testing.T) {
	srv, _ := newTestRelay(t, func(c *config.Config) {
		c.CORSAllowedOrigins = []string{"https://reader.example"}
	})

	// 1. Preflight OPTIONS from allowed origin -> 204 with CORS headers.
	recPre := httptest.NewRecorder()
	reqPre := httptest.NewRequest(http.MethodOptions, "/events/query", nil)
	reqPre.Header.Set("Origin", "https://reader.example")
	srv.ServeHTTP(recPre, reqPre)
	if recPre.Code != http.StatusNoContent {
		t.Fatalf("expected 204 preflight, got %d", recPre.Code)
	}
	if recPre.Header().Get("Access-Control-Allow-Origin") != "https://reader.example" {
		t.Fatalf("unexpected ACAO: %q", recPre.Header().Get("Access-Control-Allow-Origin"))
	}
	if !strings.Contains(recPre.Header().Get("Access-Control-Allow-Headers"), "Murm-Pow") {
		t.Fatalf("expected Murm-Pow in ACAH, got %q", recPre.Header().Get("Access-Control-Allow-Headers"))
	}
	if !strings.Contains(recPre.Header().Get("Access-Control-Expose-Headers"), "Retry-After") {
		t.Fatalf("expected Retry-After in ACEH, got %q", recPre.Header().Get("Access-Control-Expose-Headers"))
	}
	if recPre.Header().Get("Vary") != "Origin" {
		t.Fatalf("expected Vary: Origin, got %q", recPre.Header().Get("Vary"))
	}

	// 2. Normal GET /info from allowed origin includes ACAO and Expose-Headers.
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodGet, "/info", nil)
	reqOK.Header.Set("Origin", "https://reader.example")
	srv.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK || recOK.Header().Get("Access-Control-Allow-Origin") != "https://reader.example" {
		t.Fatalf("expected 200 with ACAO, got code=%d acao=%q", recOK.Code, recOK.Header().Get("Access-Control-Allow-Origin"))
	}

	// 3. Disallowed origin gets NO ACAO header and OPTIONS falls through to 405.
	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodOptions, "/info", nil)
	reqBad.Header.Set("Origin", "https://evil.example")
	srv.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusMethodNotAllowed || recBad.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected 405 without ACAO for disallowed origin, got code=%d acao=%q", recBad.Code, recBad.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestIfNoneMatchReturns304AndPoWRotation(t *testing.T) {
	now := time.Unix(1_710_000_000, 0)
	srv, st := newTestRelay(t, func(c *config.Config) {
		c.CurrentPowBits = 8
		c.Pow.DefaultMinBits = 8
	})
	srv.SetClock(func() time.Time { return now })
	st.SetClock(func() time.Time { return now })

	_, priv, _ := ed25519.GenerateKey(nil)
	ev1, _ := protocol.SignEvent(priv, protocol.UnsignedEvent{
		Version:   1,
		CreatedAt: 1_710_000_000,
		Kind:      1,
		Header: map[string]any{
			"publication": "etag-pub",
			"revision":    int64(1),
			"status":      "published",
		},
		Content: "hello",
	})

	// Obtain a stateless PoW challenge before rotation.
	recCh := httptest.NewRecorder()
	reqCh := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev1.Canonical))
	reqCh.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(recCh, reqCh)
	var prob protocol.ProblemDetails
	_ = json.Unmarshal(recCh.Body.Bytes(), &prob)
	nonce, err := protocol.MineSubmissionPoW(context.Background(), prob.Challenge, ev1.RawID, 8)
	if err != nil {
		t.Fatal(err)
	}

	// Rotate PoW secret once -> previously issued challenge MUST still succeed (grace window).
	srv.RotatePoWSecret()

	recPub := httptest.NewRecorder()
	reqPub := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev1.Canonical))
	reqPub.Header.Set("Content-Type", "application/json")
	reqPub.Header.Set("Murm-Pow", prob.Challenge+":"+nonce)
	srv.ServeHTTP(recPub, reqPub)
	if recPub.Code != http.StatusCreated {
		t.Fatalf("expected 201 across single secret rotation, got %d: %s", recPub.Code, recPub.Body.String())
	}

	// Rotate twice -> old challenge must now be rejected on a fresh event.
	srv.RotatePoWSecret()
	ev2, _ := protocol.SignEvent(priv, protocol.UnsignedEvent{
		Version:   1,
		CreatedAt: 1_710_000_001,
		Kind:      1,
		Header: map[string]any{
			"publication": "etag-pub-2",
			"revision":    int64(1),
			"status":      "published",
		},
		Content: "world",
	})
	nonce2, _ := protocol.MineSubmissionPoW(context.Background(), prob.Challenge, ev2.RawID, 8)
	recOld := httptest.NewRecorder()
	reqOld := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev2.Canonical))
	reqOld.Header.Set("Content-Type", "application/json")
	reqOld.Header.Set("Murm-Pow", prob.Challenge+":"+nonce2)
	srv.ServeHTTP(recOld, reqOld)
	if recOld.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 after double rotation invalidated old challenge, got %d", recOld.Code)
	}

	// Test If-None-Match variants on GET /events/{id}.
	for _, inm := range []string{`"` + ev1.ID + `"`, `W/"` + ev1.ID + `"`, `"other", "` + ev1.ID + `"`, `*`} {
		rec304 := httptest.NewRecorder()
		req304 := httptest.NewRequest(http.MethodGet, "/events/"+ev1.ID, nil)
		req304.Header.Set("If-None-Match", inm)
		srv.ServeHTTP(rec304, req304)
		if rec304.Code != http.StatusNotModified {
			t.Fatalf("If-None-Match=%s expected 304, got %d", inm, rec304.Code)
		}
		if rec304.Body.Len() != 0 {
			t.Fatalf("304 response must have empty body, got %d bytes", rec304.Body.Len())
		}
		if rec304.Header().Get("ETag") != `"`+ev1.ID+`"` {
			t.Fatalf("304 missing ETag header: %q", rec304.Header().Get("ETag"))
		}
	}

	// Non-matching If-None-Match returns 200 OK with body.
	rec200 := httptest.NewRecorder()
	req200 := httptest.NewRequest(http.MethodGet, "/events/"+ev1.ID, nil)
	req200.Header.Set("If-None-Match", `"deadbeef"`)
	srv.ServeHTTP(rec200, req200)
	if rec200.Code != http.StatusOK || rec200.Body.Len() == 0 {
		t.Fatalf("non-matching If-None-Match expected 200 with body, got code=%d len=%d", rec200.Code, rec200.Body.Len())
	}
}
