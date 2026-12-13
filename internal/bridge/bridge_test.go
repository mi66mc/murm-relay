package bridge

import (
	"bytes"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mi66mc/murm-relay/internal/config"
	"github.com/mi66mc/murm-relay/internal/protocol"
	"github.com/mi66mc/murm-relay/internal/server"
	"github.com/mi66mc/murm-relay/internal/storage"
)

func TestStealthBridgeBlocksActiveProbesAndForwardsValidTraffic(t *testing.T) {
	// Spin up an upstream Murm relay representing the .onion core.
	cfg := config.DefaultConfig()
	cfg.DBPath = ":memory:"
	cfg.NetworkMode = config.NetworkModeOnionOnly
	cfg.Propagation.Enabled = false
	st, err := storage.Open(storage.Options{
		Path:                        ":memory:",
		MaxStorageBytes:             cfg.MaxStorageBytes,
		MaxPublicationStates:        cfg.Limits.PublicationStates,
		PublicationTombstoneSeconds: cfg.Limits.PublicationTombstoneSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	var seenXFF string
	relayHandler := server.New(cfg, st, nil)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenXFF = r.Header.Get("X-Forwarded-For")
		relayHandler.ServeHTTP(w, r)
	}))
	defer upstream.Close()

	// Reject weak secrets (< 22 chars).
	if _, err := New(Options{Secret: "short", UpstreamURL: upstream.URL}); err == nil {
		t.Fatal("expected short bridge secret to be rejected")
	}

	const secret = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
	br, err := New(Options{
		Secret:      secret,
		UpstreamURL: upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Active-probe battery: ANY unprefixed path or method MUST return decoy, ZERO Murm fingerprint!
	probes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/"},
		{http.MethodGet, "/info"},
		{http.MethodGet, "/relays"},
		{http.MethodPost, "/events"},
		{http.MethodPost, "/events/query"},
		{http.MethodPost, "/events/sync"},
		{http.MethodGet, "/wrong-secret-prefix-000000000000/info"},
	}
	for _, p := range probes {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(p.method, p.path, strings.NewReader(`{"bad":true}`))
		req.Header.Set("Content-Type", "application/json")
		br.ServeHTTP(rec, req)
		ct := rec.Header().Get("Content-Type")
		body := rec.Body.String()
		if strings.Contains(ct, "problem+json") || strings.Contains(body, "urn:murm:problem") || strings.Contains(body, `"protocol":"murm"`) {
			t.Fatalf("active probe %s %s fingerprinted Murm! ct=%s body=%s", p.method, p.path, ct, body)
		}
	}

	// 2. Valid prefixed GET /<secret>/info works and strips X-Forwarded-For + sets no-store.
	recInfo := httptest.NewRecorder()
	reqInfo := httptest.NewRequest(http.MethodGet, "/"+secret+"/info", nil)
	reqInfo.Header.Set("X-Forwarded-For", "203.0.113.55")
	br.ServeHTTP(recInfo, reqInfo)
	if recInfo.Code != http.StatusOK || !strings.Contains(recInfo.Body.String(), `"protocol":"murm"`) {
		t.Fatalf("prefixed /info failed: %d %s", recInfo.Code, recInfo.Body.String())
	}
	if seenXFF != "" {
		t.Fatalf("bridge leaked X-Forwarded-For to upstream: %q", seenXFF)
	}
	if recInfo.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on bridge response, got %q", recInfo.Header().Get("Cache-Control"))
	}

	// 3. Valid prefixed POST /<secret>/events preserves prefix in Location header!
	_, priv, _ := ed25519.GenerateKey(nil)
	ev, _ := protocol.SignEvent(priv, protocol.UnsignedEvent{
		Version:   1,
		CreatedAt: 1710000000,
		Kind:      1,
		Header: map[string]any{
			"publication": "stealth-post",
			"revision":    int64(1),
			"status":      "published",
		},
		Content: "via stealth bridge",
	})
	recPost := httptest.NewRecorder()
	reqPost := httptest.NewRequest(http.MethodPost, "/"+secret+"/events", bytes.NewReader(ev.Canonical))
	reqPost.Header.Set("Content-Type", "application/json")
	br.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusCreated {
		t.Fatalf("prefixed POST /events failed: %d %s", recPost.Code, recPost.Body.String())
	}
	wantLoc := "/" + secret + "/events/" + ev.ID
	if recPost.Header().Get("Location") != wantLoc {
		t.Fatalf("Location mismatch: got %q want %q", recPost.Header().Get("Location"), wantLoc)
	}
}

func TestStealthBridgeDecoyDirAndRedirectPassThrough(t *testing.T) {
	const secret = "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4"

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/info":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"protocol":"murm"}`))
		case "/redir":
			w.Header().Set("Location", "/events/abc")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	// Missing decoy dir must fail cleanly at startup.
	if _, err := New(Options{
		Secret:      secret,
		UpstreamURL: upstream.URL,
		DecoyDir:    filepath.Join(t.TempDir(), "does-not-exist"),
	}); err == nil {
		t.Fatal("expected error for non-existent DecoyDir")
	}

	// Real static decoy directory.
	decoyDir := t.TempDir()
	const decoyHTML = "<!doctype html><html><body><h1>Static Decoy Blog</h1></body></html>"
	if err := os.WriteFile(filepath.Join(decoyDir, "index.html"), []byte(decoyHTML), 0o600); err != nil {
		t.Fatal(err)
	}

	br, err := New(Options{
		Secret:      secret,
		UpstreamURL: upstream.URL,
		DecoyDir:    decoyDir,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unprefixed "/" serves custom static decoy site.
	recHome := httptest.NewRecorder()
	br.ServeHTTP(recHome, httptest.NewRequest(http.MethodGet, "/", nil))
	if recHome.Code != http.StatusOK || !strings.Contains(recHome.Body.String(), "Static Decoy Blog") {
		t.Fatalf("expected custom decoy HTML on /, got %d %q", recHome.Code, recHome.Body.String())
	}

	// 2. Unprefixed "/info" returns plain 404 without Murm fingerprint.
	recProbe := httptest.NewRecorder()
	br.ServeHTTP(recProbe, httptest.NewRequest(http.MethodGet, "/info", nil))
	if recProbe.Code != http.StatusNotFound || strings.Contains(recProbe.Body.String(), "murm") {
		t.Fatalf("expected clean 404 on /info probe, got %d %q", recProbe.Code, recProbe.Body.String())
	}

	// 3. Prefixed "/<secret>/info" still reaches upstream.
	recValid := httptest.NewRecorder()
	br.ServeHTTP(recValid, httptest.NewRequest(http.MethodGet, "/"+secret+"/info", nil))
	if recValid.Code != http.StatusOK || !strings.Contains(recValid.Body.String(), `"protocol":"murm"`) {
		t.Fatalf("expected prefixed /info to reach upstream, got %d %q", recValid.Code, recValid.Body.String())
	}

	// 4. Upstream 302 redirect is NOT auto-followed by the bridge and preserves the prefix in Location.
	recRedir := httptest.NewRecorder()
	br.ServeHTTP(recRedir, httptest.NewRequest(http.MethodGet, "/"+secret+"/redir", nil))
	if recRedir.Code != http.StatusFound {
		t.Fatalf("expected 302 passed through without following, got %d", recRedir.Code)
	}
	if got := recRedir.Header().Get("Location"); got != "/"+secret+"/events/abc" {
		t.Fatalf("expected prefixed redirect Location, got %q", got)
	}
}
