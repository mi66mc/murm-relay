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

	"github.com/mi66mc/murm-relay/internal/config"
	"github.com/mi66mc/murm-relay/internal/propagation"
	"github.com/mi66mc/murm-relay/internal/server"
	"github.com/mi66mc/murm-relay/internal/storage"
)

func main() {
	cfgPath := flag.String("config", "", "Path to JSON relay configuration file (uses defaults if omitted)")
	flag.Parse()

	var cfg config.Config
	var err error
	if *cfgPath != "" {
		cfg, err = config.LoadFile(*cfgPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
	} else {
		cfg = config.DefaultConfig()
		if err := cfg.Validate(); err != nil {
			log.Fatalf("invalid default config: %v", err)
		}
	}

	store, err := storage.Open(storage.Options{
		Path:                        cfg.DBPath,
		MaxStorageBytes:             cfg.MaxStorageBytes,
		MaxPublicationStates:        cfg.Limits.PublicationStates,
		PublicationTombstoneSeconds: cfg.Limits.PublicationTombstoneSeconds,
	})
	if err != nil {
		log.Fatalf("open storage: %v", err)
	}
	defer func() { _ = store.Close() }()

	prop, err := propagation.NewWorker(propagation.Options{
		Policy:         cfg.Propagation,
		Peers:          cfg.Peers,
		OnionOnly:      cfg.NetworkMode == config.NetworkModeOnionOnly,
		TorSOCKS5Addr:  cfg.TorSOCKS5Addr,
		MaxOutboundPow: cfg.MaxOutboundPow,
		JitterMs:       cfg.PropagationJitterMs,
	})
	if err != nil {
		log.Fatalf("init propagation worker: %v", err)
	}
	prop.Start()
	defer prop.Stop()

	// Background retention and orphan-tombstone sweeper.
	sweepStop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				_ = store.SweepExpired()
			case <-sweepStop:
				return
			}
		}
	}()
	defer close(sweepStop)

	handler := server.New(cfg, store, prop)
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		// MIP-09 operator hygiene: log startup mode only; never log client IPs or queries.
		fmt.Fprintf(os.Stderr, "murm-relay listening on %s (mode=%s, db=%s)\n", cfg.ListenAddr, cfg.NetworkMode, cfg.DBPath)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}
