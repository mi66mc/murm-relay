package propagation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"github.com/mi66mc/murm-relay/internal/protocol"
)

type Job struct {
	EventID   string
	RawID     [32]byte
	Canonical []byte
	Enqueued  time.Time
}

type Options struct {
	Policy         protocol.PropagationPolicy
	Peers          []string
	OnionOnly      bool
	TorSOCKS5Addr  string
	MaxOutboundPow int
	JitterMs       int
	HTTPClient     *http.Client // optional override for tests
}

// Worker performs bounded best-effort peer propagation with:
// - finite queue and RAM-only seen-ID suppression
// - zero HTTP 3xx redirects (MIP-06 SSRF + .onion anti-leak)
// - mandatory Tor SOCKS5 dialing in onion_only mode
// - optional random delay jitter (MIP-09 timing correlation defense)
// - optional Murm-Pow challenge solving on 422 pow_required (MIP-03)
type Worker struct {
	opts       Options
	client     *http.Client
	queue      chan Job
	seenMu     sync.Mutex
	seenUntil  map[string]int64
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewWorker(opts Options) (*Worker, error) {
	httpClient := opts.HTTPClient
	if httpClient == nil {
		tr := &http.Transport{
			DisableCompression: false,
			MaxIdleConns:       16,
			IdleConnTimeout:    30 * time.Second,
		}
		if opts.TorSOCKS5Addr != "" {
			dialer, err := proxy.SOCKS5("tcp", opts.TorSOCKS5Addr, nil, proxy.Direct)
			if err != nil {
				return nil, err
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
			Timeout:   15 * time.Second,
			Transport: tr,
			// MIP-06 / MIP-09: NEVER follow HTTP 3xx redirects during automatic propagation.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	qSize := int(opts.Policy.QueueEvents)
	if qSize < 1 {
		qSize = 1
	}

	w := &Worker{
		opts:      opts,
		client:    httpClient,
		queue:     make(chan Job, qSize),
		seenUntil: make(map[string]int64),
		stopCh:    make(chan struct{}),
	}
	return w, nil
}

func (w *Worker) Start() {
	if !w.opts.Policy.Enabled || w.opts.Policy.MaxPeers <= 0 || len(w.opts.Peers) == 0 {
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
	}
	w.wg.Wait()
}

// Enqueue schedules a newly admitted event if enabled, not suppressed by seen
// memory, and queue capacity permits. Full queue never undoes local storage.
func (w *Worker) Enqueue(ev *protocol.Event) bool {
	if !w.opts.Policy.Enabled || w.opts.Policy.MaxPeers <= 0 || len(w.opts.Peers) == 0 {
		return false
	}
	now := time.Now().Unix()

	w.seenMu.Lock()
	if exp, ok := w.seenUntil[ev.ID]; ok && exp > now {
		w.seenMu.Unlock()
		return false
	}
	if w.opts.Policy.SeenSeconds > 0 {
		w.seenUntil[ev.ID] = now + w.opts.Policy.SeenSeconds
		if len(w.seenUntil) > 100000 {
			for id, exp := range w.seenUntil {
				if exp <= now {
					delete(w.seenUntil, id)
				}
			}
		}
	}
	w.seenMu.Unlock()

	cp := append([]byte(nil), ev.Canonical...)
	select {
	case w.queue <- Job{
		EventID:   ev.ID,
		RawID:     ev.RawID,
		Canonical: cp,
		Enqueued:  time.Now(),
	}:
		return true
	default:
		return false
	}
}

func (w *Worker) loop() {
	defer w.wg.Done()
	for {
		select {
		case <-w.stopCh:
			return
		case job := <-w.queue:
			w.processJob(job)
		}
	}
}

func (w *Worker) processJob(job Job) {
	if w.opts.JitterMs > 0 {
		delay := time.Duration(cryptoRandIntn(w.opts.JitterMs)) * time.Millisecond
		select {
		case <-time.After(delay):
		case <-w.stopCh:
			return
		}
	}

	deadline := job.Enqueued.Add(time.Duration(w.opts.Policy.MaxAgeSeconds) * time.Second)
	maxPeers := int(w.opts.Policy.MaxPeers)
	if maxPeers > len(w.opts.Peers) {
		maxPeers = len(w.opts.Peers)
	}
	targets := w.opts.Peers[:maxPeers]

	// Per-event total attempt cap across ALL peers (MIP-06).
	remainingBudget := int(w.opts.Policy.MaxAttempts)
	if remainingBudget <= 0 {
		return
	}

	pending := make([]string, len(targets))
	copy(pending, targets)
	backoff := 250 * time.Millisecond

	for len(pending) > 0 && remainingBudget > 0 && time.Now().Before(deadline) {
		var nextRound []string
		var waitBeforeRetry time.Duration

		for _, peer := range pending {
			if remainingBudget <= 0 || time.Now().After(deadline) {
				break
			}
			remainingBudget--

			retry, retryAfter := w.sendOnce(peer, job, "")
			if retry {
				nextRound = append(nextRound, peer)
				if retryAfter > waitBeforeRetry {
					waitBeforeRetry = retryAfter
				}
			}
		}

		pending = nextRound
		if len(pending) > 0 && remainingBudget > 0 {
			if waitBeforeRetry < backoff {
				waitBeforeRetry = backoff
			}
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
			select {
			case <-time.After(waitBeforeRetry):
			case <-w.stopCh:
				return
			}
		}
	}
}

// sendOnce submits the event to one peer. Returns (shouldRetry, retryAfter).
func (w *Worker) sendOnce(peerBase string, job Job, murmPow string) (bool, time.Duration) {
	endpoint := strings.TrimRight(peerBase, "/") + "/events"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(job.Canonical))
	if err != nil {
		return false, 0
	}
	req.Header.Set("Content-Type", "application/json")
	if murmPow != "" {
		req.Header.Set("Murm-Pow", murmPow)
	}

	resp, err := w.client.Do(req)
	if err != nil {
		return true, 0
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	_ = resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK:
		return false, 0
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode >= 500:
		return true, parseRetryAfter(resp.Header.Get("Retry-After"))
	case resp.StatusCode == http.StatusUnprocessableEntity && murmPow == "":
		// MIP-03: if 422 pow_required with challenge within our CPU budget, solve Murm-Pow once!
		var prob protocol.ProblemDetails
		if json.Unmarshal(body, &prob) == nil &&
			prob.Code == "pow_required" &&
			prob.RequiredBits != nil &&
			*prob.RequiredBits > 0 &&
			*prob.RequiredBits <= w.opts.MaxOutboundPow &&
			prob.Challenge != "" {
			mineCtx, mineCancel := context.WithTimeout(context.Background(), 10*time.Second)
			nonce, merr := protocol.MineSubmissionPoW(mineCtx, prob.Challenge, job.RawID, *prob.RequiredBits)
			mineCancel()
			if merr == nil {
				return w.sendOnce(peerBase, job, prob.Challenge+":"+nonce)
			}
		}
		return false, 0
	default:
		// 3xx redirects and other 4xx refusals are never retried.
		return false, 0
	}
}

func parseRetryAfter(val string) time.Duration {
	if val == "" {
		return 0
	}
	if secs, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return 0
}

func cryptoRandIntn(max int) int {
	if max <= 1 {
		return 0
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(max))
}
