package bridge

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/net/proxy"

	"github.com/mi66mc/murm-relay/internal/protocol"
)

// Options configures a stateless RAM-only stealth entry bridge (MIP-03, MIP-06, MIP-09).
type Options struct {
	Secret        string       // >= 22 chars (~128+ bits entropy) in [A-Za-z0-9._~-]
	UpstreamURL   string       // e.g. http://<56-char>.onion:8080
	TorSOCKS5Addr string       // e.g. 127.0.0.1:9050 (required for .onion upstreams)
	DecoyDir      string       // optional directory served as a static decoy site when DecoyHandler is nil
	DecoyHandler  http.Handler // optional custom decoy; overrides DecoyDir and built-in HTML
}

// StealthBridge sits on a disposable clearnet domain/CDN, serves an innocuous
// decoy site to every unprefixed probe (zero urn:murm:problem:* leakage), and
// forwards valid /<secret>/* requests over Tor to an .onion-only core relay.
type StealthBridge struct {
	secretBytes []byte
	prefix      string
	proxy       *httputil.ReverseProxy
	decoy       http.Handler
}

func New(opts Options) (*StealthBridge, error) {
	if len(opts.Secret) < 22 || !protocol.IsPowToken(opts.Secret, 22, 128) {
		return nil, errors.New("bridge secret must be 22-128 chars of [A-Za-z0-9._~-] (>= 128 bits entropy)")
	}
	u, err := url.Parse(opts.UpstreamURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream url %q", opts.UpstreamURL)
	}
	if u.User != nil {
		return nil, errors.New("upstream url must not contain credentials")
	}
	host := strings.ToLower(u.Hostname())
	isOnion := strings.HasSuffix(host, ".onion")
	if isOnion && strings.TrimSpace(opts.TorSOCKS5Addr) == "" {
		return nil, errors.New(".onion upstream requires TorSOCKS5Addr")
	}

	tr := &http.Transport{
		MaxIdleConns:    16,
		IdleConnTimeout: 30 * time.Second,
	}
	if opts.TorSOCKS5Addr != "" {
		dialer, err := proxy.SOCKS5("tcp", opts.TorSOCKS5Addr, nil, proxy.Direct)
		if err != nil {
			return nil, fmt.Errorf("init tor socks5 dialer: %w", err)
		}
		if cd, ok := dialer.(proxy.ContextDialer); ok {
			tr.DialContext = cd.DialContext
		} else {
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			}
		}
	}

	prefix := "/" + opts.Secret
	rp := &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = u.Host
			// Strip capability prefix before forwarding to upstream relay.
			stripped := strings.TrimPrefix(pr.In.URL.Path, prefix)
			if stripped == "" {
				stripped = "/"
			}
			pr.Out.URL.Path = stripped
			pr.Out.URL.RawPath = ""
			// MIP-09 privacy hygiene: never forward client IP headers to the .onion core!
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("X-Real-IP")
			pr.Out.Header.Del("Forwarded")
		},
		ModifyResponse: func(resp *http.Response) error {
			// Preserve stealth prefix on relative Location headers (MIP-03).
			if loc := resp.Header.Get("Location"); strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, prefix+"/") {
				resp.Header.Set("Location", prefix+loc)
			}
			// Never let intermediary CDNs cache stealth bridge responses.
			resp.Header.Set("Cache-Control", "no-store")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// Generic 502 without Murm Problem Details fingerprinting.
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}

	decoy := opts.DecoyHandler
	if decoy == nil && strings.TrimSpace(opts.DecoyDir) != "" {
		info, err := os.Stat(opts.DecoyDir)
		if err != nil {
			return nil, fmt.Errorf("invalid decoy dir %q: %w", opts.DecoyDir, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("decoy path %q is not a directory", opts.DecoyDir)
		}
		decoy = http.FileServer(http.Dir(opts.DecoyDir))
	}
	if decoy == nil {
		decoy = http.HandlerFunc(defaultDecoy)
	}

	return &StealthBridge{
		secretBytes: []byte(opts.Secret),
		prefix:      prefix,
		proxy:       rp,
		decoy:       decoy,
	}, nil
}

func (b *StealthBridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !b.matchesSecretPrefix(r.URL.Path) {
		// MIP-03: ANY request missing the exact capability prefix MUST go exclusively
		// to the decoy handler and NEVER emit urn:murm:problem:*.
		b.decoy.ServeHTTP(w, r)
		return
	}
	b.proxy.ServeHTTP(w, r)
}

func (b *StealthBridge) matchesSecretPrefix(path string) bool {
	if !strings.HasPrefix(path, "/") {
		return false
	}
	rest := path[1:]
	seg, _, hasSlash := strings.Cut(rest, "/")
	if !hasSlash && len(seg) != len(b.secretBytes) {
		return false
	}
	if len(seg) != len(b.secretBytes) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(seg), b.secretBytes) == 1
}

func defaultDecoy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.URL.Path == "/" && r.Method == http.MethodGet {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!doctype html><html><head><title>Notes</title></head><body><h1>Under Maintenance</h1></body></html>"))
		return
	}
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("<!doctype html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"))
}
