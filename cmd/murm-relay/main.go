package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mi66mc/murm-relay/internal/config"
	"github.com/mi66mc/murm-relay/internal/propagation"
	"github.com/mi66mc/murm-relay/internal/protocol"
	"github.com/mi66mc/murm-relay/internal/server"
	"github.com/mi66mc/murm-relay/internal/storage"
	"github.com/mi66mc/murm-relay/internal/syncer"
)

func main() {
	cfgPath := flag.String("config", "", "Path to JSON relay configuration file (uses defaults if omitted)")
	importPath := flag.String("import-bundle", "", "Import verified events from a .murm NDJSON bundle file (or '-' for stdin) and exit")
	exportPath := flag.String("export-bundle", "", "Export servable events to a .murm NDJSON bundle file (or '-' for stdout) and exit")
	flag.Parse()

	if *importPath != "" && *exportPath != "" {
		log.Fatal("cannot combine -import-bundle and -export-bundle in the same invocation")
	}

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

	if *exportPath != "" {
		if err := runExportBundle(cfg, store, *exportPath); err != nil {
			log.Fatalf("export bundle: %v", err)
		}
		return
	}

	if *importPath != "" {
		if err := runImportBundle(cfg, store, *importPath); err != nil {
			log.Fatalf("import bundle: %v", err)
		}
		return
	}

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

	syncWorker, err := syncer.NewWorker(syncer.Options{
		Config:      cfg,
		Store:       store,
		Propagation: prop,
	})
	if err != nil {
		log.Fatalf("init syncer worker: %v", err)
	}
	syncWorker.Start()
	defer syncWorker.Stop()

	handler := server.New(cfg, store, prop)

	// Background maintenance: retention/tombstone sweep (60s) and stateless PoW secret rotation (30m).
	maintStop := make(chan struct{})
	go func() {
		sweepTicker := time.NewTicker(60 * time.Second)
		powTicker := time.NewTicker(30 * time.Minute)
		defer sweepTicker.Stop()
		defer powTicker.Stop()
		for {
			select {
			case <-sweepTicker.C:
				_ = store.SweepExpired()
			case <-powTicker.C:
				handler.RotatePoWSecret()
			case <-maintStop:
				return
			}
		}
	}()
	defer close(maintStop)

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

func runExportBundle(cfg config.Config, store *storage.Store, path string) error {
	var out io.Writer
	if path == "-" {
		out = os.Stdout
	} else {
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		out = f
	}

	n, err := store.ExportBundle(out, int(cfg.Limits.JSONDepth))
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "exported %d servable event(s) to %s\n", n, path)
	return nil
}

func runImportBundle(cfg config.Config, store *storage.Store, path string) error {
	var in io.Reader
	if path == "-" {
		in = os.Stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		in = f
	}

	now := time.Now().Unix()
	var admitted, alreadyStored, skipped int

	isAccepted := func(kind int64) bool {
		for _, k := range cfg.AcceptedKinds {
			if k == kind {
				return true
			}
		}
		return cfg.AcceptUnknown
	}

	res, err := protocol.ReadBundle(in, protocol.BundleOptions{
		MaxLineBytes: int(cfg.Limits.EventBytes),
		MaxJSONDepth: int(cfg.Limits.JSONDepth),
	}, func(ev *protocol.Event) error {
		if !isAccepted(ev.Kind) {
			skipped++
			return nil
		}
		effPolicy := cfg.EffectiveKindPolicy(ev.Kind)
		if int64(len(ev.Canonical)) > cfg.Limits.EventBytes || int64(len(ev.Canonical)) > effPolicy.EventBytes {
			skipped++
			return nil
		}
		if ev.CreatedAt > now+cfg.Limits.FutureSkewSeconds {
			skipped++
			return nil
		}

		var pubMeta *protocol.PublicationMeta
		if ev.Kind == protocol.KindPublication {
			pm, perr := protocol.ValidatePublication(ev)
			if perr != nil {
				skipped++
				return nil
			}
			pubMeta = pm
		}

		ar, aerr := store.AdmitEvent(ev, pubMeta, effPolicy)
		if aerr != nil {
			return aerr
		}
		if ar.AlreadyStored {
			alreadyStored++
		} else {
			admitted++
		}
		return nil
	})
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "bundle import complete: admitted=%d already_stored=%d bundle_dups=%d policy_skipped=%d invalid_lines=%d\n",
		admitted, alreadyStored, res.Duplicates, skipped, len(res.Errors))
	return nil
}
