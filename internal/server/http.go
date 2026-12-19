package server

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mi66mc/murm-relay/internal/config"
	"github.com/mi66mc/murm-relay/internal/cursor"
	"github.com/mi66mc/murm-relay/internal/netutil"
	"github.com/mi66mc/murm-relay/internal/pow"
	"github.com/mi66mc/murm-relay/internal/propagation"
	"github.com/mi66mc/murm-relay/internal/protocol"
	"github.com/mi66mc/murm-relay/internal/ratelimit"
	"github.com/mi66mc/murm-relay/internal/storage"
)

// RelayServer implements the MIP-03 POST-only HTTP interface.
type RelayServer struct {
	cfg          config.Config
	infoMu       sync.RWMutex
	info         protocol.InfoResponse
	store        *storage.Store
	cursors      *cursor.Codec
	limiter      *ratelimit.Limiter
	challenges   *pow.ChallengeIssuer
	adaptivePow  *pow.AdaptiveController
	prop         *propagation.Worker
	lookupClient *http.Client
	nowFn        func() time.Time
	mux          *http.ServeMux
}

func New(cfg config.Config, store *storage.Store, prop *propagation.Worker) *RelayServer {
	var lookupClient *http.Client
	if cfg.LookupEnabled && len(cfg.Peers) > 0 {
		timeout := time.Duration(cfg.LookupTimeoutMs) * time.Millisecond
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		if c, err := netutil.NewPeerHTTPClient(cfg.TorSOCKS5Addr, timeout, 8); err == nil {
			lookupClient = c
		}
	}

	s := &RelayServer{
		cfg:        cfg,
		info:       cfg.BuildInfoResponse(),
		store:      store,
		cursors:    cursor.NewCodec(store.CursorSecret(), cfg.RelayID),
		limiter:    ratelimit.New(cfg.EffectiveRateLimits()),
		challenges: pow.NewChallengeIssuer(cfg.PowChallengeTTL),
		adaptivePow: pow.NewAdaptiveController(pow.AdaptiveConfig{
			Enabled:           cfg.AdaptivePow.Enabled,
			MinBits:           int(cfg.Pow.DefaultMinBits),
			MaxBits:           int(cfg.Pow.MaxRequiredBits),
			InitialBits:       cfg.CurrentPowBits,
			BaseAttackBits:    cfg.AdaptivePow.BaseAttackBits,
			StepBits:          cfg.AdaptivePow.StepBits,
			WindowSeconds:     cfg.AdaptivePow.WindowSeconds,
			ThresholdRequests: cfg.AdaptivePow.ThresholdRequests,
			CooldownWindows:   cfg.AdaptivePow.CooldownWindows,
		}),
		prop:         prop,
		lookupClient: lookupClient,
		nowFn:        time.Now,
		mux:          http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *RelayServer) SetLookupHTTPClient(c *http.Client) {
	s.lookupClient = c
}

// PublishSelfAnnouncement signs and stores this relay's own MIP-06 kind 4
// announcement using its persistent ML-DSA-65 identity key, updates GET /info
// relay_signer, and enqueues propagation to peers.
func (s *RelayServer) PublishSelfAnnouncement() (*protocol.Event, error) {
	if !s.cfg.SelfAnnouncement.Enabled {
		return nil, nil
	}
	priv, signerHex, err := s.store.EnsureRelayIdentity()
	if err != nil {
		return nil, err
	}
	rev, err := s.store.NextSelfAnnouncementRevision()
	if err != nil {
		return nil, err
	}

	now := s.nowFn().Unix()
	ttl := s.cfg.SelfAnnouncement.TTLSeconds
	if ttl <= 0 {
		ttl = 86400
	}

	transports := make([]any, 0, len(s.cfg.SelfAnnouncement.Transports))
	for _, tr := range s.cfg.SelfAnnouncement.Transports {
		transports = append(transports, map[string]any{
			"type": tr.Type,
			"url":  tr.URL,
		})
	}

	var content any
	if s.cfg.SelfAnnouncement.Name != "" || s.cfg.SelfAnnouncement.Description != "" {
		c := map[string]any{}
		if s.cfg.SelfAnnouncement.Name != "" {
			c["name"] = s.cfg.SelfAnnouncement.Name
		}
		if s.cfg.SelfAnnouncement.Description != "" {
			c["description"] = s.cfg.SelfAnnouncement.Description
		}
		content = c
	}

	ev, err := protocol.SignEvent(priv, protocol.UnsignedEvent{
		Version:   1,
		CreatedAt: now,
		Kind:      protocol.KindRelayAnnouncement,
		Header: map[string]any{
			"revision":   rev,
			"status":     "published",
			"expires_at": now + ttl,
			"transports": transports,
		},
		Content: content,
	})
	if err != nil {
		return nil, err
	}

	kv, err := protocol.ValidateEventKind(ev)
	if err != nil {
		return nil, err
	}
	effPolicy := s.cfg.EffectiveKindPolicy(protocol.KindRelayAnnouncement)
	if _, err := s.store.AdmitEventValidated(ev, kv, effPolicy); err != nil {
		return nil, err
	}

	s.infoMu.Lock()
	s.info.RelaySigner = signerHex
	s.infoMu.Unlock()

	if s.prop != nil {
		s.prop.Enqueue(ev)
	}
	return ev, nil
}

func (s *RelayServer) SetClock(fn func() time.Time) {
	s.nowFn = fn
	s.adaptivePow.SetClock(fn)
}

func (s *RelayServer) SetCurrentPowBits(bits int) {
	s.adaptivePow.SetBits(bits)
}

// CurrentPowBits returns the currently active PoW difficulty (including adaptive scaling).
func (s *RelayServer) CurrentPowBits() int {
	return s.adaptivePow.CurrentBits()
}

// RotatePoWSecret rotates the stateless HMAC-SHA256 PoW challenge secret while
// retaining the previous secret for one rotation window so in-flight challenges succeed.
func (s *RelayServer) RotatePoWSecret() {
	s.challenges.RotateSecret()
}

func (s *RelayServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.handleCORS(w, r) {
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *RelayServer) handleCORS(w http.ResponseWriter, r *http.Request) bool {
	if len(s.cfg.CORSAllowedOrigins) == 0 {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}

	allowOrigin := ""
	for _, allowed := range s.cfg.CORSAllowedOrigins {
		if allowed == "*" {
			allowOrigin = "*"
			break
		}
		if allowed == origin {
			allowOrigin = origin
			break
		}
	}
	if allowOrigin == "" {
		return false
	}

	w.Header().Set("Access-Control-Allow-Origin", allowOrigin)
	if allowOrigin != "*" {
		w.Header().Add("Vary", "Origin")
	}
	w.Header().Set("Access-Control-Expose-Headers", "Location, Retry-After, ETag")

	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Murm-Pow")
		w.Header().Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

func (s *RelayServer) registerRoutes() {
	s.mux.HandleFunc("/info", s.handleInfo)
	s.mux.HandleFunc("/relays", s.handleRelays)
	s.mux.HandleFunc("/events", s.handleEvents)
	s.mux.HandleFunc("/events/query", s.handleQuery)
	s.mux.HandleFunc("/events/sync", s.handleSync)
	s.mux.HandleFunc("/events/", s.handleEventByID)
}

func (s *RelayServer) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.checkRate(w, r, "info") {
		return
	}
	s.infoMu.RLock()
	infoCopy := s.info
	s.infoMu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(infoCopy)
}

func (s *RelayServer) handleRelays(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.checkRate(w, r, "relays") {
		return
	}
	if !s.cfg.RelayAnnouncementsEnabled {
		writeProblem(w, http.StatusUnprocessableEntity, "unsupported_feature", "Unsupported feature",
			"Signed relay announcements are not enabled on this relay.", "")
		return
	}
	relays, err := s.store.ListActiveRelayAnnouncements(100)
	if err != nil {
		writeUnavailable(w, "Failed to list relay announcements.", 5)
		return
	}
	// Bound serialized response size strictly within limits.response_bytes.
	budget := s.cfg.Limits.ResponseBytes - 64
	bounded := make([]json.RawMessage, 0, len(relays))
	var used int64
	for _, raw := range relays {
		need := int64(len(raw)) + 1
		if len(bounded) > 0 && used+need > budget {
			break
		}
		if len(bounded) == 0 && need > budget {
			break
		}
		bounded = append(bounded, raw)
		used += need
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(protocol.RelaysResponse{Relays: bounded})
}

func (s *RelayServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.checkRate(w, r, "publish") {
		return
	}
	if !requireJSONMediaType(w, r) {
		return
	}

	raw, ok := readBoundedBody(w, r, s.cfg.Limits.RequestBytes)
	if !ok {
		return
	}
	if int64(len(raw)) > s.cfg.Limits.EventBytes {
		writeProblem(w, http.StatusRequestEntityTooLarge, "content_too_large", "Content too large",
			"Event exceeds advertised event_bytes limit.", "")
		return
	}

	ev, err := protocol.ParseAndVerifyEvent(raw, int(s.cfg.Limits.JSONDepth))
	if err != nil {
		writeEventError(w, err)
		return
	}

	// MIP-03: once verified, if ID is already stored and locally servable, return
	// 200 already_stored WITHOUT re-evaluating mutable admission policies.
	servable, existingRetain, err := s.store.LookupServable(ev.ID)
	if err != nil {
		writeUnavailable(w, "Storage lookup failed.", 5)
		return
	}
	if servable {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(protocol.PublishResponse{
			ID:          ev.ID,
			Status:      "already_stored",
			RetainUntil: existingRetain,
		})
		return
	}

	// Kind acceptance and semantic validation.
	if !s.cfg.IsKindAccepted(ev.Kind) {
		writeProblem(w, http.StatusUnprocessableEntity, "unsupported_kind", "Unsupported kind",
			fmt.Sprintf("Kind %d is not accepted by local policy.", ev.Kind), "/kind")
		return
	}

	effPolicy := s.cfg.EffectiveKindPolicy(ev.Kind)
	if int64(len(raw)) > effPolicy.EventBytes {
		writeProblem(w, http.StatusRequestEntityTooLarge, "content_too_large", "Content too large",
			"Event exceeds kind event_bytes limit.", "")
		return
	}

	kv, kerr := protocol.ValidateEventKind(ev)
	if kerr != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "invalid_event", "Invalid event", kerr.Error(), "")
		return
	}
	if !s.cfg.DelegationEnabled && kv != nil {
		kv.Delegation = nil
		kv.Revocation = nil
		if kv.Entity != nil {
			kv.Entity.DelegationID = ""
		}
	}

	// Local admission policy: future clock skew.
	now := s.nowFn().Unix()
	if ev.CreatedAt > now+s.cfg.Limits.FutureSkewSeconds {
		writeProblem(w, http.StatusForbidden, "policy_rejected", "Policy rejected",
			"Event created_at exceeds future_skew_seconds.", "/created_at")
		return
	}

	// Local admission policy: optional PoW (adaptive or fixed; header.pow OR Murm-Pow).
	// Validate any supplied Murm-Pow header first so honest retries after 422 do not
	// double-count toward adaptive escalation (avoiding a self-amplifying feedback loop).
	curBits := s.adaptivePow.CurrentBits()
	validMurmPow := false
	if hdr := r.Header.Get("Murm-Pow"); hdr != "" {
		ch, nonce, perr := protocol.ParseMurmPowHeader(hdr)
		if perr != nil {
			writeProblem(w, http.StatusBadRequest, "invalid_request", "Invalid Murm-Pow header", perr.Error(), "")
			return
		}
		if curBits > 0 && s.challenges.VerifySubmission(ch, nonce, ev.RawID, curBits) == nil {
			validMurmPow = true
		}
	}

	reqBits := curBits
	if !validMurmPow {
		reqBits = s.adaptivePow.RecordPublishAttempt()
	}

	if reqBits > 0 && !validMurmPow && !protocol.CheckEventPoW(ev, reqBits) {
		ch, exp := s.challenges.Issue(reqBits)
		w.Header().Set("Content-Type", "application/problem+json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(protocol.ProblemDetails{
			Type:               "urn:murm:problem:pow_required",
			Title:              "Proof of work required",
			Status:             http.StatusUnprocessableEntity,
			Code:               "pow_required",
			Detail:             fmt.Sprintf("Event requires at least %d leading zero bits (header.pow or Murm-Pow).", reqBits),
			RequiredBits:       &reqBits,
			Challenge:          ch,
			ChallengeExpiresAt: &exp,
		})
		return
	}

	admit, err := s.store.AdmitEventValidated(ev, kv, effPolicy)
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrUnauthorizedDelegation):
			writeProblem(w, http.StatusForbidden, "policy_rejected", "Policy rejected",
				"Delegation is revoked or does not authorize this signer/kind/status.", "/header/delegation")
		case errors.Is(err, storage.ErrPublicationStateBudgetFull):
			writeProblem(w, http.StatusUnprocessableEntity, "limit_exceeded", "Limit exceeded",
				"Active publication_states budget exhausted.", "")
		case errors.Is(err, storage.ErrStorageFull):
			writeUnavailable(w, "Relay storage capacity exhausted.", 60)
		default:
			writeUnavailable(w, "Failed to persist event.", 5)
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if admit.AlreadyStored {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(protocol.PublishResponse{
			ID:          admit.ID,
			Status:      "already_stored",
			RetainUntil: admit.RetainUntil,
		})
		return
	}

	if s.prop != nil {
		s.prop.Enqueue(ev)
	}

	w.Header().Set("Location", "/events/"+admit.ID)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(protocol.PublishResponse{
		ID:          admit.ID,
		Status:      "stored",
		RetainUntil: admit.RetainUntil,
	})
}

func (s *RelayServer) handleEventByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.checkRate(w, r, "fetch") {
		return
	}

	id := strings.TrimPrefix(r.URL.Path, "/events/")
	if !protocol.IsLowerHex(id, 64) {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Invalid event ID",
			"Event ID must be 64 lowercase hexadecimal characters.", "")
		return
	}

	wantLookup := false
	if lookup := r.URL.Query().Get("lookup"); lookup != "" {
		switch lookup {
		case "true":
			if !s.cfg.LookupEnabled {
				writeProblem(w, http.StatusUnprocessableEntity, "unsupported_feature", "Unsupported feature",
					"Assisted lookup is not enabled on this relay.", "")
				return
			}
			wantLookup = true
		case "false":
		default:
			writeProblem(w, http.StatusBadRequest, "invalid_request", "Invalid lookup parameter",
				"lookup must be true or false.", "")
			return
		}
	}

	raw, retainUntil, err := s.store.GetEvent(id)
	if errors.Is(err, storage.ErrNotFound) {
		if wantLookup {
			if foundRaw, ok := s.lookupFromPeers(r.Context(), id); ok {
				etag := `"` + id + `"`
				w.Header().Set("ETag", etag)
				w.Header().Set("Cache-Control", "no-store")
				if etagMatches(r.Header.Get("If-None-Match"), etag) {
					w.WriteHeader(http.StatusNotModified)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(foundRaw)
				return
			}
		}
		writeProblem(w, http.StatusNotFound, "not_found", "Not found",
			"Event is not locally available.", "")
		return
	}
	if err != nil {
		writeUnavailable(w, "Storage fetch failed.", 5)
		return
	}

	etag := `"` + id + `"`
	w.Header().Set("ETag", etag)
	if retainUntil != nil {
		rem := *retainUntil - s.nowFn().Unix()
		if rem < 0 {
			rem = 0
		}
		if rem > 86400 {
			rem = 86400
		}
		w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d, immutable", rem))
	} else {
		w.Header().Set("Cache-Control", "public, max-age=3600, immutable")
	}

	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func etagMatches(headerVal, etag string) bool {
	if strings.TrimSpace(headerVal) == "" {
		return false
	}
	for _, part := range strings.Split(headerVal, ",") {
		cand := strings.TrimSpace(part)
		if cand == "*" {
			return true
		}
		// RFC 9110 §13.1.2: If-None-Match uses weak comparison.
		cand = strings.TrimPrefix(cand, "W/")
		if cand == etag {
			return true
		}
	}
	return false
}

// lookupFromPeers performs strict one-hop MIP-06 exact-ID assisted lookup
// against up to LookupMaxPeers configured peers (always forcing ?lookup=false,
// never following 3xx redirects, and cryptographically verifying the response).
func (s *RelayServer) lookupFromPeers(ctx context.Context, id string) ([]byte, bool) {
	if s.lookupClient == nil || len(s.cfg.Peers) == 0 {
		return nil, false
	}
	maxPeers := s.cfg.LookupMaxPeers
	if maxPeers <= 0 {
		maxPeers = 3
	}
	if maxPeers > len(s.cfg.Peers) {
		maxPeers = len(s.cfg.Peers)
	}
	timeout := time.Duration(s.cfg.LookupTimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	for _, peer := range s.cfg.Peers[:maxPeers] {
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		endpoint := strings.TrimRight(peer, "/") + "/events/" + id + "?lookup=false"
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			cancel()
			continue
		}
		resp, err := s.lookupClient.Do(req)
		if err != nil {
			cancel()
			continue
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, s.cfg.Limits.EventBytes+1))
		_ = resp.Body.Close()
		cancel()

		if rerr != nil || resp.StatusCode != http.StatusOK || int64(len(raw)) > s.cfg.Limits.EventBytes {
			continue
		}
		ev, verr := protocol.ParseAndVerifyEvent(raw, int(s.cfg.Limits.JSONDepth))
		if verr != nil || ev.ID != id {
			continue
		}
		if _, kerr := protocol.ValidateEventKind(ev); kerr != nil {
			continue
		}
		return ev.Canonical, true
	}
	return nil, false
}

func (s *RelayServer) handleQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.checkRate(w, r, "query") {
		return
	}
	if !requireJSONMediaType(w, r) {
		return
	}

	maxBody := s.cfg.Limits.QueryBytes
	if s.cfg.Limits.RequestBytes < maxBody {
		maxBody = s.cfg.Limits.RequestBytes
	}
	raw, ok := readBoundedBody(w, r, maxBody)
	if !ok {
		return
	}

	req, ptr, err := protocol.ParseQueryRequest(raw, int(s.cfg.Limits.JSONDepth))
	if err != nil {
		writeRequestParseError(w, err, ptr)
		return
	}

	if !s.validateQueryLimitsAndCaps(w, req.Filters, req.Limit, req.Cursor, req.View) {
		return
	}

	canonF, err := protocol.CanonicalFiltersJSON(req.Filters, req.View)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Invalid filters", err.Error(), "/filters")
		return
	}
	fHash := cursor.FilterHash(canonF)

	var curPayload *cursor.QueryPayload
	if req.Cursor != nil {
		cp, err := s.cursors.DecodeQuery(*req.Cursor, fHash)
		if errors.Is(err, cursor.ErrExpiredCursor) {
			writeProblem(w, http.StatusGone, "cursor_expired", "Cursor expired",
				"Query cursor has expired.", "/cursor")
			return
		}
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "invalid_cursor", "Invalid cursor",
				"Query cursor is malformed, forged, or bound to different filters/view.", "/cursor")
			return
		}
		curPayload = cp
	}

	res, err := s.store.QueryEvents(req, storage.QueryOptions{
		MaxResponseBytes: s.cfg.Limits.ResponseBytes,
		MaxJSONDepth:     int(s.cfg.Limits.JSONDepth),
		CursorTTLSeconds: s.cfg.Limits.QueryCursorSeconds,
		FilterHash:       fHash,
		CursorPayload:    curPayload,
	}, s.cursors)
	if errors.Is(err, storage.ErrOversizedServableEvent) {
		writeUnavailable(w, "Stored event exceeds response_bytes limit.", 30)
		return
	}
	if err != nil {
		writeUnavailable(w, "Query execution failed.", 5)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(res)
}

func (s *RelayServer) handleSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.checkRate(w, r, "sync") {
		return
	}
	if !requireJSONMediaType(w, r) {
		return
	}

	maxBody := s.cfg.Limits.QueryBytes
	if s.cfg.Limits.RequestBytes < maxBody {
		maxBody = s.cfg.Limits.RequestBytes
	}
	raw, ok := readBoundedBody(w, r, maxBody)
	if !ok {
		return
	}

	req, ptr, err := protocol.ParseSyncRequest(raw, int(s.cfg.Limits.JSONDepth))
	if err != nil {
		writeRequestParseError(w, err, ptr)
		return
	}

	if !s.validateQueryLimitsAndCaps(w, req.Filters, req.Limit, req.Cursor, "") {
		return
	}

	canonF, err := protocol.CanonicalFiltersJSON(req.Filters, "")
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Invalid filters", err.Error(), "/filters")
		return
	}
	fHash := cursor.FilterHash(canonF)

	var startSeq int64
	if req.Cursor != nil {
		cp, err := s.cursors.DecodeSync(*req.Cursor, fHash, s.store.StoreEpoch())
		if errors.Is(err, cursor.ErrExpiredCursor) {
			writeProblem(w, http.StatusGone, "cursor_expired", "Cursor expired",
				"Sync cursor expired or store epoch reset.", "/cursor")
			return
		}
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "invalid_cursor", "Invalid cursor",
				"Sync cursor is malformed, forged, or bound to different filters.", "/cursor")
			return
		}
		startSeq = cp.AdmissionSeq
	}

	res, err := s.store.SyncEvents(req, storage.SyncOptions{
		MaxResponseBytes: s.cfg.Limits.ResponseBytes,
		MaxJSONDepth:     int(s.cfg.Limits.JSONDepth),
		CursorTTLSeconds: s.cfg.Limits.SyncCursorSeconds,
		FilterHash:       fHash,
		StartAfterSeq:    startSeq,
	}, s.cursors)
	if errors.Is(err, storage.ErrOversizedServableEvent) {
		writeUnavailable(w, "Stored event exceeds response_bytes limit.", 30)
		return
	}
	if err != nil {
		writeUnavailable(w, "Sync execution failed.", 5)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(res)
}

func (s *RelayServer) validateQueryLimitsAndCaps(w http.ResponseWriter, filters []protocol.Filter, limit int64, cur *string, view string) bool {
	if int64(len(filters)) > s.cfg.Limits.Filters {
		writeProblem(w, http.StatusUnprocessableEntity, "limit_exceeded", "Limit exceeded",
			"Too many filters.", "/filters")
		return false
	}
	if limit > s.cfg.Limits.QueryResults {
		writeProblem(w, http.StatusUnprocessableEntity, "limit_exceeded", "Limit exceeded",
			"limit exceeds advertised query_results.", "/limit")
		return false
	}
	if cur != nil && int64(len(*cur)) > s.cfg.Limits.CursorBytes {
		writeProblem(w, http.StatusUnprocessableEntity, "limit_exceeded", "Limit exceeded",
			"cursor exceeds advertised cursor_bytes.", "/cursor")
		return false
	}

	for i, f := range filters {
		base := fmt.Sprintf("/filters/%d", i)
		if int64(len(f.Kinds)) > s.cfg.Limits.FilterValues {
			writeProblem(w, http.StatusUnprocessableEntity, "limit_exceeded", "Limit exceeded",
				"kinds array exceeds filter_values.", base+"/kinds")
			return false
		}
		if int64(len(f.Signers)) > s.cfg.Limits.FilterValues {
			writeProblem(w, http.StatusUnprocessableEntity, "limit_exceeded", "Limit exceeded",
				"signers array exceeds filter_values.", base+"/signers")
			return false
		}
		if int64(len(f.Header)) > s.cfg.Limits.HeaderConditions {
			writeProblem(w, http.StatusUnprocessableEntity, "limit_exceeded", "Limit exceeded",
				"header conditions exceed header_conditions.", base+"/header")
			return false
		}

		if view == "current" {
			if len(f.Kinds) == 0 {
				writeProblem(w, http.StatusUnprocessableEntity, "unsupported_feature", "Unsupported current view",
					"view: current requires explicit supported kinds in every filter.", base+"/kinds")
				return false
			}
			for _, k := range f.Kinds {
				if !s.isCurrentKind(k) {
					writeProblem(w, http.StatusUnprocessableEntity, "unsupported_feature", "Unsupported current view",
						fmt.Sprintf("Kind %d does not support view: current.", k), base+"/kinds")
					return false
				}
			}
		}

		if len(f.Header) > 0 {
			if len(f.Kinds) == 0 {
				writeProblem(w, http.StatusUnprocessableEntity, "unsupported_filter", "Unsupported filter",
					"Header conditions require explicit kinds.", base+"/kinds")
				return false
			}
			for j, cond := range f.Header {
				for _, k := range f.Kinds {
					if !s.isHeaderFilterSupported(k, cond.Path, cond.Op) {
						writeProblem(w, http.StatusUnprocessableEntity, "unsupported_filter", "Unsupported filter",
							fmt.Sprintf("Header filter (%d, %s, %s) is not advertised.", k, cond.Path, cond.Op),
							fmt.Sprintf("%s/header/%d/path", base, j))
						return false
					}
				}
			}
		}
	}
	return true
}

func (s *RelayServer) isCurrentKind(kind int64) bool {
	for _, k := range s.info.Features.CurrentKinds {
		if k == kind {
			return true
		}
	}
	return false
}

func (s *RelayServer) isHeaderFilterSupported(kind int64, path, op string) bool {
	for _, hf := range s.info.HeaderFilters {
		if hf.Kind == kind && hf.Path == path {
			for _, o := range hf.Ops {
				if o == op {
					return true
				}
			}
		}
	}
	return false
}

func (s *RelayServer) checkRate(w http.ResponseWriter, r *http.Request, op string) bool {
	ip := s.clientIP(r)
	allowed, retryAfter := s.limiter.Allow(op, ip)
	if !allowed {
		w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
		writeProblem(w, http.StatusTooManyRequests, "rate_limited", "Rate limited",
			"Advertised request window exhausted.", "")
		return false
	}
	return true
}

func (s *RelayServer) clientIP(r *http.Request) string {
	if s.cfg.TrustProxyHeader && s.cfg.NetworkMode == config.NetworkModeClearnet {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if first, _, _ := strings.Cut(xff, ","); strings.TrimSpace(first) != "" {
				return strings.TrimSpace(first)
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func requireJSONMediaType(w http.ResponseWriter, r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		writeProblem(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Unsupported media type",
			"Content-Type: application/json is required.", "")
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil || mt != "application/json" {
		writeProblem(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Unsupported media type",
			"Content-Type must be application/json.", "")
		return false
	}
	return true
}

// readBoundedBody enforces streaming decompression limits (zip-bomb proof per MIP-03).
func readBoundedBody(w http.ResponseWriter, r *http.Request, maxDecoded int64) ([]byte, bool) {
	defer func() { _ = r.Body.Close() }()

	// Bound raw wire bytes too (1:1 or slightly above maxDecoded for compressed bodies).
	wireReader := io.LimitReader(r.Body, maxDecoded+1)
	var reader io.Reader = wireReader

	ce := strings.TrimSpace(strings.ToLower(r.Header.Get("Content-Encoding")))
	switch ce {
	case "", "identity":
	case "gzip":
		gr, err := gzip.NewReader(wireReader)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "invalid_request", "Invalid gzip body", err.Error(), "")
			return nil, false
		}
		defer func() { _ = gr.Close() }()
		// Stream-cut decompressed bytes strictly at maxDecoded + 1!
		reader = io.LimitReader(gr, maxDecoded+1)
	default:
		writeProblem(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Unsupported Content-Encoding",
			"Only uncompressed or gzip request bodies are supported.", "")
		return nil, false
	}

	data, err := io.ReadAll(reader)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Failed to read request body", err.Error(), "")
		return nil, false
	}
	if int64(len(data)) > maxDecoded {
		writeProblem(w, http.StatusRequestEntityTooLarge, "content_too_large", "Content too large",
			fmt.Sprintf("Decoded body exceeds %d bytes.", maxDecoded), "")
		return nil, false
	}
	return data, true
}

func writeEventError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, protocol.ErrJSONDepthExceeded):
		writeProblem(w, http.StatusUnprocessableEntity, "limit_exceeded", "Limit exceeded", err.Error(), "")
	case errors.Is(err, protocol.ErrInvalidJSON),
		errors.Is(err, protocol.ErrDuplicateKey),
		errors.Is(err, protocol.ErrLoneSurrogate),
		errors.Is(err, protocol.ErrNonIntegerNumber),
		errors.Is(err, protocol.ErrNumberOutOfRange):
		writeProblem(w, http.StatusBadRequest, "invalid_json", "Invalid JSON", err.Error(), "")
	case errors.Is(err, protocol.ErrUnsupportedVersion):
		writeProblem(w, http.StatusUnprocessableEntity, "unsupported_version", "Unsupported version", err.Error(), "/version")
	case errors.Is(err, protocol.ErrInvalidID):
		writeProblem(w, http.StatusUnprocessableEntity, "invalid_id", "Invalid event ID", err.Error(), "/id")
	case errors.Is(err, protocol.ErrInvalidSignature):
		writeProblem(w, http.StatusUnprocessableEntity, "invalid_signature", "Invalid signature", err.Error(), "/signature")
	default:
		writeProblem(w, http.StatusUnprocessableEntity, "invalid_event", "Invalid event", err.Error(), "")
	}
}

func writeRequestParseError(w http.ResponseWriter, err error, ptr string) {
	switch {
	case errors.Is(err, protocol.ErrJSONDepthExceeded):
		writeProblem(w, http.StatusUnprocessableEntity, "limit_exceeded", "Limit exceeded", err.Error(), ptr)
	case errors.Is(err, protocol.ErrInvalidJSON),
		errors.Is(err, protocol.ErrDuplicateKey),
		errors.Is(err, protocol.ErrLoneSurrogate),
		errors.Is(err, protocol.ErrNonIntegerNumber),
		errors.Is(err, protocol.ErrNumberOutOfRange):
		writeProblem(w, http.StatusBadRequest, "invalid_json", "Invalid JSON", err.Error(), ptr)
	default:
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Invalid request", err.Error(), ptr)
	}
}

func writeProblem(w http.ResponseWriter, status int, code, title, detail, pointer string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(protocol.ProblemDetails{
		Type:    "urn:murm:problem:" + code,
		Title:   title,
		Status:  status,
		Code:    code,
		Detail:  detail,
		Pointer: pointer,
	})
}

func writeUnavailable(w http.ResponseWriter, detail string, retryAfter int) {
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	}
	writeProblem(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Temporarily unavailable", detail, "")
}
