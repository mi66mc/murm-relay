package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"github.com/mi66mc/murm-relay/internal/config"
	"github.com/mi66mc/murm-relay/internal/propagation"
	"github.com/mi66mc/murm-relay/internal/protocol"
	"github.com/mi66mc/murm-relay/internal/storage"
)

var (
	ErrRedirectRefused = errors.New("sync peer returned HTTP redirect (refused)")
	ErrInvalidBatch    = errors.New("sync peer returned cryptographically or semantically invalid event")
)

// Options configures the MIP-06 periodic peer sync recovery worker.
type Options struct {
	Config      config.Config
	Store       *storage.Store
	Propagation *propagation.Worker
	HTTPClient  *http.Client // optional override for tests
	NowFn       func() time.Time
}

// SyncStats summarizes one sync pass against a peer.
type SyncStats struct {
	Pages        int
	Admitted     int
	Duplicates   int
	PolicySkip   int
	CursorResets int
}

// Worker periodically pulls missed events from configured peers using
// POST /events/sync, persisting opaque cursors in SQLite only after each batch
// passes cryptographic verification and local storage admission (MIP-06).
type Worker struct {
	cfg     config.Config
	store   *storage.Store
	prop    *propagation.Worker
	client  *http.Client
	filters []protocol.Filter
	nowFn   func() time.Time
	stopCh  chan struct{}
	cancel  context.CancelFunc
	ctx     context.Context
	wg      sync.WaitGroup
}

func NewWorker(opts Options) (*Worker, error) {
	if opts.Store == nil {
		return nil, errors.New("syncer requires non-nil store")
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		if opts.Config.NetworkMode == config.NetworkModeOnionOnly &&
			opts.Config.SyncRecovery.Enabled &&
			len(opts.Config.Peers) > 0 &&
			strings.TrimSpace(opts.Config.TorSOCKS5Addr) == "" {
			return nil, errors.New("onion_only syncer with peers requires tor_socks5_addr")
		}

		tr := &http.Transport{
			DisableCompression: false,
			MaxIdleConns:       8,
			IdleConnTimeout:    30 * time.Second,
		}
		if opts.Config.TorSOCKS5Addr != "" {
			dialer, err := proxy.SOCKS5("tcp", opts.Config.TorSOCKS5Addr, nil, proxy.Direct)
			if err != nil {
				return nil, fmt.Errorf("init syncer tor socks5 dialer: %w", err)
			}
			if cd, ok := dialer.(proxy.ContextDialer); ok {
				tr.DialContext = cd.DialContext
			} else {
				tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return dialer.Dial(network, addr)
				}
			}
		}
		httpClient = &http.Client{
			Timeout:   20 * time.Second,
			Transport: tr,
			// MIP-06 / MIP-09: NEVER follow HTTP 3xx redirects on outbound peer sync.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &Worker{
		cfg:     opts.Config,
		store:   opts.Store,
		prop:    opts.Propagation,
		client:  httpClient,
		filters: buildSyncFilters(opts.Config),
		nowFn:   nowFn,
		stopCh:  make(chan struct{}),
		ctx:     ctx,
		cancel:  cancel,
	}, nil
}

func buildSyncFilters(cfg config.Config) []protocol.Filter {
	if cfg.AcceptUnknown || len(cfg.AcceptedKinds) == 0 {
		return []protocol.Filter{{}}
	}
	kinds := append([]int64(nil), cfg.AcceptedKinds...)
	slices.Sort(kinds)
	kinds = slices.Compact(kinds)
	return []protocol.Filter{{Kinds: kinds}}
}

func (w *Worker) Start() {
	if !w.cfg.SyncRecovery.Enabled || len(w.cfg.Peers) == 0 {
		return
	}
	w.wg.Add(1)
	go w.loop()
}

func (w *Worker) Stop() {
	select {
	case <-w.stopCh:
	default:
		close(w.stopCh)
		w.cancel()
	}
	w.wg.Wait()
}

func (w *Worker) loop() {
	defer w.wg.Done()

	// Immediate catch-up pass on startup.
	w.syncAll()

	interval := time.Duration(w.cfg.SyncRecovery.IntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 60 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-w.stopCh:
			return
		case <-ticker.C:
			w.syncAll()
		}
	}
}

func (w *Worker) syncAll() {
	for _, peer := range w.cfg.Peers {
		select {
		case <-w.stopCh:
			return
		default:
		}
		_, _ = w.SyncPeerOnce(w.ctx, peer)
	}
}

// SyncPeerOnce pulls up to MaxPagesPerCycle sync pages from one peer,
// verifying every event before admitting and advancing the persisted cursor.
func (w *Worker) SyncPeerOnce(ctx context.Context, peer string) (SyncStats, error) {
	var stats SyncStats
	maxPages := w.cfg.SyncRecovery.MaxPagesPerCycle
	if maxPages <= 0 {
		maxPages = 16
	}
	batchLimit := w.cfg.SyncRecovery.BatchLimit
	if batchLimit <= 0 {
		batchLimit = 100
	}

	resetUsed := false
	for page := 0; page < maxPages; page++ {
		if ctx.Err() != nil {
			return stats, ctx.Err()
		}

		savedCur, hasCur, err := w.store.GetPeerSyncCursor(peer)
		if err != nil {
			return stats, err
		}
		var curPtr *string
		if hasCur && savedCur != "" {
			curPtr = &savedCur
		}

		resp, status, prob, err := w.fetchSyncPage(ctx, peer, curPtr, batchLimit)
		if err != nil {
			return stats, err
		}

		if status >= 300 && status < 400 {
			return stats, ErrRedirectRefused
		}
		isCursorResettable := (status == http.StatusGone && (prob == nil || prob.Code == "" || prob.Code == "cursor_expired")) ||
			(status == http.StatusBadRequest && prob != nil && prob.Code == "invalid_cursor")
		if isCursorResettable && hasCur && !resetUsed {
			// MIP-06: cursor expired (410) or peer rebuilt its store/secret (400 invalid_cursor) ->
			// wipe persisted cursor and restart cleanly from cursor: null (idempotent deduplication).
			if derr := w.store.DeletePeerSyncCursor(peer); derr != nil {
				return stats, derr
			}
			stats.CursorResets++
			resetUsed = true
			continue
		}
		if status != http.StatusOK || resp == nil {
			return stats, fmt.Errorf("sync peer %s returned HTTP %d", peer, status)
		}
		if resp.Cursor == "" {
			return stats, fmt.Errorf("sync peer %s returned empty cursor", peer)
		}

		// Phase 1: cryptographically and semantically verify the entire batch BEFORE
		// mutating local storage or advancing the cursor.
		type verifiedItem struct {
			ev      *protocol.Event
			pubMeta *protocol.PublicationMeta
			policy  protocol.KindPolicy
		}
		toAdmit := make([]verifiedItem, 0, len(resp.Events))
		now := w.nowFn().Unix()

		for _, raw := range resp.Events {
			ev, verr := protocol.ParseAndVerifyEvent(raw, int(w.cfg.Limits.JSONDepth))
			if verr != nil {
				return stats, fmt.Errorf("%w: %v", ErrInvalidBatch, verr)
			}

			var pubMeta *protocol.PublicationMeta
			if ev.Kind == protocol.KindPublication {
				pm, perr := protocol.ValidatePublication(ev)
				if perr != nil {
					return stats, fmt.Errorf("%w: %v", ErrInvalidBatch, perr)
				}
				pubMeta = pm
			}

			// Local policy checks (valid signed event refused by policy -> skip without wedging cursor).
			if !w.isKindAccepted(ev.Kind) {
				stats.PolicySkip++
				continue
			}
			effPolicy := w.cfg.EffectiveKindPolicy(ev.Kind)
			if int64(len(ev.Canonical)) > w.cfg.Limits.EventBytes || int64(len(ev.Canonical)) > effPolicy.EventBytes {
				stats.PolicySkip++
				continue
			}
			if ev.CreatedAt > now+w.cfg.Limits.FutureSkewSeconds {
				stats.PolicySkip++
				continue
			}

			toAdmit = append(toAdmit, verifiedItem{
				ev:      ev,
				pubMeta: pubMeta,
				policy:  effPolicy,
			})
		}

		// Phase 2: admit verified events into local storage.
		for _, item := range toAdmit {
			admit, aerr := w.store.AdmitEvent(item.ev, item.pubMeta, item.policy)
			if aerr != nil {
				if errors.Is(aerr, storage.ErrPublicationStateBudgetFull) {
					stats.PolicySkip++
					continue
				}
				// Transient/capacity error: do NOT advance cursor so we retry on next cycle.
				return stats, aerr
			}
			if admit.AlreadyStored {
				stats.Duplicates++
			} else {
				stats.Admitted++
				if w.prop != nil {
					w.prop.Enqueue(item.ev)
				}
			}
		}

		// Phase 3: commit cursor ONLY after full batch verification and admission.
		if err := w.store.UpsertPeerSyncCursor(peer, resp.Cursor); err != nil {
			return stats, err
		}
		stats.Pages++

		if !resp.HasMore {
			break
		}
	}

	return stats, nil
}

func (w *Worker) fetchSyncPage(ctx context.Context, peerBase string, cur *string, limit int64) (*protocol.SyncResponse, int, *protocol.ProblemDetails, error) {
	endpoint := strings.TrimRight(peerBase, "/") + "/events/sync"

	payload := struct {
		Filters []protocol.Filter `json:"filters"`
		Cursor  *string           `json:"cursor"`
		Limit   int64             `json:"limit"`
	}{
		Filters: w.filters,
		Cursor:  cur,
		Limit:   limit,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, nil, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := w.client.Do(req)
	if err != nil {
		return nil, 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	maxResp := w.cfg.Limits.ResponseBytes
	if maxResp < 4*1024*1024 {
		maxResp = 4 * 1024 * 1024
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	if err != nil {
		return nil, resp.StatusCode, nil, err
	}
	if int64(len(raw)) > maxResp {
		return nil, resp.StatusCode, nil, errors.New("peer sync response exceeded byte limit")
	}

	if resp.StatusCode != http.StatusOK {
		var prob protocol.ProblemDetails
		if json.Unmarshal(raw, &prob) == nil && prob.Code != "" {
			return nil, resp.StatusCode, &prob, nil
		}
		return nil, resp.StatusCode, nil, nil
	}

	var syncResp protocol.SyncResponse
	if err := json.Unmarshal(raw, &syncResp); err != nil {
		return nil, resp.StatusCode, nil, fmt.Errorf("decode sync response: %w", err)
	}
	return &syncResp, resp.StatusCode, nil, nil
}

func (w *Worker) isKindAccepted(kind int64) bool {
	for _, k := range w.cfg.AcceptedKinds {
		if k == kind {
			return true
		}
	}
	return w.cfg.AcceptUnknown
}
