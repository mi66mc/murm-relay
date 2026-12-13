package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mi66mc/murm-relay/internal/bridge"
)

// murm-bridge is a stateless, RAM-only stealth entry proxy (MIP-03, MIP-06, MIP-09).
// Supply secrets via environment variables (MURM_BRIDGE_SECRET) rather than CLI flags
// so they do not appear in process lists.
func main() {
	listenAddr := flag.String("listen", "127.0.0.1:8443", "Listen address (put HTTPS/TLS or CDN in front)")
	upstream := flag.String("upstream", os.Getenv("MURM_UPSTREAM_URL"), "Upstream .onion or relay URL")
	torSocks := flag.String("tor-socks5", os.Getenv("MURM_TOR_SOCKS5"), "Tor SOCKS5 address (e.g. 127.0.0.1:9050)")
	decoyDir := flag.String("decoy-dir", os.Getenv("MURM_DECOY_DIR"), "Optional directory serving a static decoy site on unprefixed routes")
	flag.Parse()

	secret := os.Getenv("MURM_BRIDGE_SECRET")
	if secret == "" {
		log.Fatal("MURM_BRIDGE_SECRET environment variable is required (>= 22 chars, >= 128 bits entropy)")
	}
	if *upstream == "" {
		log.Fatal("upstream URL is required (-upstream or MURM_UPSTREAM_URL)")
	}

	br, err := bridge.New(bridge.Options{
		Secret:        secret,
		UpstreamURL:   *upstream,
		TorSOCKS5Addr: *torSocks,
		DecoyDir:      *decoyDir,
	})
	if err != nil {
		log.Fatalf("init stealth bridge: %v", err)
	}

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           br,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		// Never print MURM_BRIDGE_SECRET or client IPs to logs!
		fmt.Fprintf(os.Stderr, "murm-bridge listening on %s (stateless RAM-only stealth mode)\n", *listenAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("bridge server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
