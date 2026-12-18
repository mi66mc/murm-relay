package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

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
		c.Limits.EventBytes = 16384
		c.Limits.RequestBytes = 16384
		c.Limits.ResponseBytes = 32768
	})
	srv.SetClock(func() time.Time { return now })
	st.SetClock(func() time.Time { return now })

	_, priv, _ := protocol.GenerateKey()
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

	_, priv, _ := protocol.GenerateKey()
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

func TestTracks1And2EndToEndProfilesCommentsRelaysAndDelegation(t *testing.T) {
	now := time.Unix(1_720_000_000, 0)
	srv, st := newTestRelay(t, nil)
	srv.SetClock(func() time.Time { return now })
	st.SetClock(func() time.Time { return now })

	// 1. GET /info advertises all Track 1 + Track 2 capabilities.
	recInfo := httptest.NewRecorder()
	srv.ServeHTTP(recInfo, httptest.NewRequest(http.MethodGet, "/info", nil))
	var info protocol.InfoResponse
	_ = json.Unmarshal(recInfo.Body.Bytes(), &info)
	if !info.Features.RelayAnnouncements || !info.Features.Delegation || len(info.AcceptedKinds) != 7 {
		t.Fatalf("unexpected /info features: %+v", info)
	}

	_, masterPriv, _ := protocol.GenerateKey()
	devPub, devPriv, _ := protocol.GenerateKey()
	devHex := protocol.SignerFromPublicKey(devPub)

	postEvent := func(priv *mldsa65.PrivateKey, u protocol.UnsignedEvent) *protocol.Event {
		t.Helper()
		ev, err := protocol.SignEvent(priv, u)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev.Canonical))
		req.Header.Set("Content-Type", "application/json")
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /events kind=%d failed: %d %s", u.Kind, rec.Code, rec.Body.String())
		}
		return ev
	}

	// 2. Kind 0 profile + Kind 1 publication + Kind 2 comment + Kind 5 relay list.
	postEvent(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1_720_000_000, Kind: protocol.KindProfile,
		Header:  map[string]any{"revision": int64(1), "status": "published"},
		Content: map[string]any{"name": "alice", "display_name": "Alice"},
	})
	pub := postEvent(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1_720_000_001, Kind: protocol.KindPublication,
		Header:  map[string]any{"publication": "post-1", "revision": int64(1), "status": "published"},
		Content: "Hello world",
	})
	postEvent(devPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1_720_000_002, Kind: protocol.KindComment,
		Header:  map[string]any{"comment": "c-1", "revision": int64(1), "status": "published", "reply_to": pub.ID, "root": pub.ID},
		Content: "Nice post!",
	})
	postEvent(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1_720_000_003, Kind: protocol.KindRelayList,
		Header:  map[string]any{"revision": int64(1), "status": "published"},
		Content: map[string]any{"relays": []any{map[string]any{"url": "https://relay.example", "transport": "https", "role": "both"}}},
	})

	// Query comments by /reply_to.
	qComBody := `{"filters":[{"kinds":[2],"header":[{"path":"/reply_to","op":"eq","value":"` + pub.ID + `"}]}],"limit":10,"view":"current"}`
	recQ := httptest.NewRecorder()
	reqQ := httptest.NewRequest(http.MethodPost, "/events/query", strings.NewReader(qComBody))
	reqQ.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(recQ, reqQ)
	var qRes protocol.QueryResponse
	_ = json.Unmarshal(recQ.Body.Bytes(), &qRes)
	if recQ.Code != http.StatusOK || len(qRes.Events) != 1 {
		t.Fatalf("expected 1 comment for pub, got code=%d events=%d", recQ.Code, len(qRes.Events))
	}

	// 3. Kind 4 relay announcement -> served by GET /relays until withdrawn.
	_, relayPriv, _ := protocol.GenerateKey()
	ann := postEvent(relayPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1_720_000_004, Kind: protocol.KindRelayAnnouncement,
		Header: map[string]any{
			"revision":   int64(1),
			"status":     "published",
			"expires_at": int64(1_720_003_600),
			"transports": []any{map[string]any{"type": "https", "url": "https://public.example"}},
		},
		Content: map[string]any{"name": "Public Relay"},
	})
	recRel := httptest.NewRecorder()
	srv.ServeHTTP(recRel, httptest.NewRequest(http.MethodGet, "/relays", nil))
	var relResp protocol.RelaysResponse
	_ = json.Unmarshal(recRel.Body.Bytes(), &relResp)
	if recRel.Code != http.StatusOK || len(relResp.Relays) != 1 || !strings.Contains(string(relResp.Relays[0]), ann.ID) {
		t.Fatalf("GET /relays expected active announcement, got code=%d body=%s", recRel.Code, recRel.Body.String())
	}

	// Withdraw announcement -> GET /relays becomes empty.
	postEvent(relayPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1_720_000_005, Kind: protocol.KindRelayAnnouncement,
		Header:  map[string]any{"revision": int64(2), "status": "withdrawn", "expires_at": int64(1_720_003_600)},
		Content: nil,
	})
	recRel2 := httptest.NewRecorder()
	srv.ServeHTTP(recRel2, httptest.NewRequest(http.MethodGet, "/relays", nil))
	var relResp2 protocol.RelaysResponse
	_ = json.Unmarshal(recRel2.Body.Bytes(), &relResp2)
	if recRel2.Code != http.StatusOK || len(relResp2.Relays) != 0 {
		t.Fatalf("GET /relays expected 0 after withdrawal, got %d", len(relResp2.Relays))
	}

	// 4. Kind 6 delegation + delegated post + Kind 7 revocation over HTTP.
	del := postEvent(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1_720_000_006, Kind: protocol.KindDelegation,
		Header:  map[string]any{"delegate": devHex, "allowed_kinds": []any{int64(1)}},
		Content: nil,
	})
	postEvent(devPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1_720_000_007, Kind: protocol.KindPublication,
		Header:  map[string]any{"delegation": del.ID, "publication": "post-1", "revision": int64(2), "status": "published"},
		Content: "Delegated edit",
	})
	postEvent(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1_720_000_008, Kind: protocol.KindRevocation,
		Header:  map[string]any{"revoked_delegation": del.ID},
		Content: nil,
	})

	// Submitting another event using the revoked delegation MUST return 403 policy_rejected!
	evRevoked, _ := protocol.SignEvent(devPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1_720_000_009, Kind: protocol.KindPublication,
		Header:  map[string]any{"delegation": del.ID, "publication": "post-1", "revision": int64(3), "status": "published"},
		Content: "after revocation",
	})
	recRev := httptest.NewRecorder()
	reqRev := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(evRevoked.Canonical))
	reqRev.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(recRev, reqRev)
	if recRev.Code != http.StatusForbidden {
		t.Fatalf("expected 403 policy_rejected for revoked delegation, got %d: %s", recRev.Code, recRev.Body.String())
	}
}

func TestAdaptivePoWTriggersOnBurstAndAcceptsMurmPow(t *testing.T) {
	now := time.Unix(1_720_000_000, 0)
	srv, st := newTestRelay(t, func(c *config.Config) {
		c.CurrentPowBits = 0
		c.Pow.DefaultMinBits = 0
		c.Pow.MaxRequiredBits = 16
		c.AdaptivePow = config.AdaptivePowConfig{
			Enabled:           true,
			BaseAttackBits:    8,
			StepBits:          2,
			WindowSeconds:     60,
			ThresholdRequests: 3,
			CooldownWindows:   2,
		}
	})
	srv.SetClock(func() time.Time { return now })
	st.SetClock(func() time.Time { return now })

	_, priv, _ := protocol.GenerateKey()
	makeEv := func(slug string, ts int64) *protocol.Event {
		ev, err := protocol.SignEvent(priv, protocol.UnsignedEvent{
			Version: 1, CreatedAt: ts, Kind: protocol.KindPublication,
			Header:  map[string]any{"publication": slug, "revision": int64(1), "status": "published"},
			Content: "burst body",
		})
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}

	// First 2 requests succeed without PoW.
	for i, slug := range []string{"b1", "b2"} {
		ev := makeEv(slug, 1_720_000_000+int64(i))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev.Canonical))
		req.Header.Set("Content-Type", "application/json")
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("burst req %d expected 201, got %d", i+1, rec.Code)
		}
	}

	// 3rd request crosses threshold -> adaptive PoW escalates to 8 bits and returns 422 pow_required!
	ev3 := makeEv("b3", 1_720_000_002)
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev3.Canonical))
	req3.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusUnprocessableEntity {
		t.Fatalf("3rd burst req expected 422 pow_required, got %d: %s", rec3.Code, rec3.Body.String())
	}
	var prob protocol.ProblemDetails
	_ = json.Unmarshal(rec3.Body.Bytes(), &prob)
	if prob.Code != "pow_required" || prob.RequiredBits == nil || *prob.RequiredBits != 8 {
		t.Fatalf("expected adaptive 8-bit pow_required, got %+v", prob)
	}

	// Solve Murm-Pow and resubmit -> 201 Created!
	nonce, err := protocol.MineSubmissionPoW(context.Background(), prob.Challenge, ev3.RawID, 8)
	if err != nil {
		t.Fatal(err)
	}
	rec3OK := httptest.NewRecorder()
	req3OK := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev3.Canonical))
	req3OK.Header.Set("Content-Type", "application/json")
	req3OK.Header.Set("Murm-Pow", prob.Challenge+":"+nonce)
	srv.ServeHTTP(rec3OK, req3OK)
	if rec3OK.Code != http.StatusCreated {
		t.Fatalf("resubmission with Murm-Pow expected 201, got %d: %s", rec3OK.Code, rec3OK.Body.String())
	}

	// Next window: 2 honest users hitting 422 + retrying with valid Murm-Pow (= 4 HTTP calls,
	// but only 2 non-PoW attempts < threshold 3) MUST NOT escalate 8 -> 10!
	now = now.Add(60 * time.Second)
	for i, slug := range []string{"h1", "h2"} {
		ev := makeEv(slug, 1_720_000_060+int64(i))
		rec422 := httptest.NewRecorder()
		req422 := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev.Canonical))
		req422.Header.Set("Content-Type", "application/json")
		srv.ServeHTTP(rec422, req422)
		if rec422.Code != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 for %s, got %d", slug, rec422.Code)
		}
		var p protocol.ProblemDetails
		_ = json.Unmarshal(rec422.Body.Bytes(), &p)
		n, err := protocol.MineSubmissionPoW(context.Background(), p.Challenge, ev.RawID, *p.RequiredBits)
		if err != nil {
			t.Fatal(err)
		}
		recOK := httptest.NewRecorder()
		reqOK := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(ev.Canonical))
		reqOK.Header.Set("Content-Type", "application/json")
		reqOK.Header.Set("Murm-Pow", p.Challenge+":"+n)
		srv.ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusCreated {
			t.Fatalf("retry for %s expected 201, got %d", slug, recOK.Code)
		}
	}
	if bits := srv.CurrentPowBits(); bits != 8 {
		t.Fatalf("honest Murm-Pow retries self-amplified difficulty from 8 to %d", bits)
	}
}

func TestSelfAnnouncementPublishesAndExposesRelaySigner(t *testing.T) {
	now := time.Unix(1_720_000_000, 0)
	srv, st := newTestRelay(t, func(c *config.Config) {
		c.SelfAnnouncement = config.SelfAnnouncementConfig{
			Enabled:     true,
			Name:        "Self Relay",
			Description: "Auto-announced test relay",
			TTLSeconds:  3600,
			Transports:  []config.RelayTransportConfig{{Type: "https", URL: "https://self.example"}},
		}
	})
	srv.SetClock(func() time.Time { return now })
	st.SetClock(func() time.Time { return now })

	ev1, err := srv.PublishSelfAnnouncement()
	if err != nil || ev1 == nil {
		t.Fatalf("PublishSelfAnnouncement rev 1 failed: %v", err)
	}

	// GET /info must expose the exact ML-DSA-65 signer fingerprint that signed kind 4.
	recInfo := httptest.NewRecorder()
	srv.ServeHTTP(recInfo, httptest.NewRequest(http.MethodGet, "/info", nil))
	var info protocol.InfoResponse
	_ = json.Unmarshal(recInfo.Body.Bytes(), &info)
	if info.RelaySigner != ev1.Signer {
		t.Fatalf("GET /info relay_signer mismatch: got %q want %q", info.RelaySigner, ev1.Signer)
	}

	// GET /relays must return the self-announcement.
	recRel := httptest.NewRecorder()
	srv.ServeHTTP(recRel, httptest.NewRequest(http.MethodGet, "/relays", nil))
	var relResp protocol.RelaysResponse
	_ = json.Unmarshal(recRel.Body.Bytes(), &relResp)
	if len(relResp.Relays) != 1 || !strings.Contains(string(relResp.Relays[0]), ev1.ID) {
		t.Fatalf("GET /relays missing self-announcement: %s", recRel.Body.String())
	}

	// Second call increments revision monotonically to 2 and replaces winner.
	ev2, err := srv.PublishSelfAnnouncement()
	if err != nil || ev2 == nil || ev2.Header["revision"].(int64) != 2 || ev2.Signer != ev1.Signer {
		t.Fatalf("PublishSelfAnnouncement rev 2 failed: ev=%+v err=%v", ev2, err)
	}
}

func TestOneHopAssistedLookupVerifiesAndBlocksRecursion(t *testing.T) {
	now := time.Unix(1_720_000_000, 0)
	_, priv, _ := protocol.GenerateKey()
	ev, _ := protocol.SignEvent(priv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1_720_000_000, Kind: protocol.KindPublication,
		Header:  map[string]any{"publication": "remote-doc", "revision": int64(1), "status": "published"},
		Content: "stored on peer B only",
	})

	// Peer B serves ev and asserts the incoming lookup param is strictly "false" (no recursion!).
	var seenLookupParam string
	peerB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenLookupParam = r.URL.Query().Get("lookup")
		if r.URL.Path == "/events/"+ev.ID {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(ev.Canonical)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer peerB.Close()

	// Malicious peer returning a tampered signature MUST be ignored.
	badPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"bad":"forged"}`))
	}))
	defer badPeer.Close()

	// Relay A does not store ev locally, has badPeer then peerB configured.
	srvA, stA := newTestRelay(t, func(c *config.Config) {
		c.LookupEnabled = true
		c.LookupMaxPeers = 2
		c.Peers = []string{badPeer.URL, peerB.URL}
	})
	srvA.SetClock(func() time.Time { return now })
	stA.SetClock(func() time.Time { return now })

	// 1. Local-only GET without lookup=true -> 404.
	recLocal := httptest.NewRecorder()
	srvA.ServeHTTP(recLocal, httptest.NewRequest(http.MethodGet, "/events/"+ev.ID, nil))
	if recLocal.Code != http.StatusNotFound {
		t.Fatalf("expected 404 without lookup=true, got %d", recLocal.Code)
	}

	// 2. GET with ?lookup=true skips forged badPeer, fetches verified copy from peerB with ?lookup=false!
	recLookup := httptest.NewRecorder()
	srvA.ServeHTTP(recLookup, httptest.NewRequest(http.MethodGet, "/events/"+ev.ID+"?lookup=true", nil))
	if recLookup.Code != http.StatusOK || !strings.Contains(recLookup.Body.String(), ev.ID) {
		t.Fatalf("assisted lookup failed: code=%d body=%s", recLookup.Code, recLookup.Body.String())
	}
	if seenLookupParam != "false" {
		t.Fatalf("assisted lookup MUST force ?lookup=false on peer requests, got %q", seenLookupParam)
	}
	if recLookup.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("assisted lookup response must be Cache-Control: no-store, got %q", recLookup.Header().Get("Cache-Control"))
	}
}
