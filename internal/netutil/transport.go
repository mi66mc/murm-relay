package netutil

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"

	"golang.org/x/net/proxy"
)

// NewTransport builds an HTTP transport that optionally routes 100% of dials
// through a Tor SOCKS5 proxy (MIP-06 / MIP-09).
func NewTransport(torSOCKS5Addr string, maxIdleConns int) (*http.Transport, error) {
	if maxIdleConns <= 0 {
		maxIdleConns = 16
	}
	tr := &http.Transport{
		DisableCompression: false,
		MaxIdleConns:       maxIdleConns,
		IdleConnTimeout:    30 * time.Second,
	}
	if torSOCKS5Addr != "" {
		dialer, err := proxy.SOCKS5("tcp", torSOCKS5Addr, nil, proxy.Direct)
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
	return tr, nil
}

// NewPeerHTTPClient builds a hardened HTTP client for relay-to-relay traffic:
// optional Tor SOCKS5 isolation and strict refusal of HTTP 3xx redirects.
func NewPeerHTTPClient(torSOCKS5Addr string, timeout time.Duration, maxIdleConns int) (*http.Client, error) {
	tr, err := NewTransport(torSOCKS5Addr, maxIdleConns)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		// MIP-06 / MIP-09: NEVER follow HTTP 3xx redirects on outbound peer requests.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}
