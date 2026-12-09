// Package daemon is the composition root for `blocky run`.
//
// It wires the DI graph (samber/do), starts the long-running goroutines under
// an errgroup, and orchestrates graceful shutdown on context cancellation.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"blocky/internal/api"
	"blocky/internal/bpf"
	"blocky/internal/config"
	"blocky/internal/configsrc"
	dnscache "blocky/internal/dns"
	"blocky/internal/docker"
	"blocky/internal/exclude"
	"blocky/internal/graph"
	"blocky/internal/history"
	"blocky/internal/reconciler"
	"blocky/internal/tap"
	"github.com/rs/zerolog"
	"github.com/samber/do/v2"
	"golang.org/x/sync/errgroup"
)

// Run constructs the daemon's component graph and blocks until ctx is canceled.
func Run(ctx context.Context, cfg config.Config, log zerolog.Logger) error {
	i := do.New()
	defer func() {
		if err := i.Shutdown(); err != nil {
			log.Error().Err(err).Msg("samber/do shutdown error")
		}
	}()

	do.ProvideValue(i, cfg)
	do.ProvideValue(i, log)

	// BPF Manager: pulls in eBPF program; needs CAP_BPF + CAP_NET_ADMIN.
	bpfMgr, err := bpf.New(log, bpf.Options{CTMapSize: cfg.CTMapSize, PinDir: cfg.BPFPinDir})
	if err != nil {
		return fmt.Errorf("bpf manager: %w", err)
	}
	defer func() { _ = bpfMgr.Close() }()
	do.ProvideValue(i, bpfMgr)

	// Docker client.
	dc, err := docker.New(cfg.DockerHost)
	if err != nil {
		return fmt.Errorf("docker client: %w", err)
	}
	defer func() { _ = dc.Close() }()
	do.ProvideValue(i, dc)

	// DNS cache: per-container IP→domain LRU, populated from BPF response events,
	// consumed by the tap hub to enrich flow events with the queried domain.
	dnsCache := dnscache.New(cfg.DNSCachePerContainer)
	do.ProvideValue(i, dnsCache)

	// Flow cache: bounded ring of recent decorated flow events; powers the
	// /v1/flows JSON endpoint and the dashboard WS replay-on-connect path.
	flowCache := tap.NewFlowCache(cfg.FlowCacheSize)
	do.ProvideValue(i, flowCache)

	// Config store: merges policy objects from every source.
	labels := configsrc.NewDockerLabels()
	sources := []configsrc.Source{
		labels,
		configsrc.NewLocal(configsrc.OriginAPI, filepath.Join(cfg.DataDir, "api-policies.json")),
		configsrc.NewLocal(configsrc.OriginUI, filepath.Join(cfg.DataDir, "ui-policies.json")),
	}
	if cfg.ConfigFile != "" {
		sources = append(sources, configsrc.NewFile(cfg.ConfigFile, 2*time.Second))
	}
	store, err := configsrc.NewStore(log, cfg.MaxRulesPerContainer, sources...)
	if err != nil {
		return fmt.Errorf("config store: %w", err)
	}
	store.LockAPI(cfg.LockAPIObjects)
	if err := store.Start(ctx); err != nil {
		return fmt.Errorf("config store: %w", err)
	}
	do.ProvideValue(i, store)

	// Exclusions: flows left out of everything blocky collects. Global IP
	// and port rules go to the datapath, the rest are applied by the hub.
	exSources := []configsrc.ExclusionSource{
		configsrc.NewLocalExclusions(configsrc.OriginAPI, filepath.Join(cfg.DataDir, "api-exclusions.json")),
		configsrc.NewLocalExclusions(configsrc.OriginUI, filepath.Join(cfg.DataDir, "ui-exclusions.json")),
	}
	if cfg.ConfigFile != "" {
		exSources = append(exSources, configsrc.NewFileExclusions(cfg.ConfigFile, 2*time.Second))
	}
	exclusions, err := configsrc.NewExclusionStore(log, exSources...)
	if err != nil {
		return fmt.Errorf("exclusion store: %w", err)
	}
	exclusions.LockAPI(cfg.LockAPIObjects)
	if err := exclusions.Start(ctx); err != nil {
		return fmt.Errorf("exclusion store: %w", err)
	}
	exFilter := exclude.NewFilter(bpfMgr)

	// Reconciler: docker events + config changes → bpf attach/detach; also
	// forgets DNS cache entries on detach so a reused ifindex doesn't surface
	// stale mappings.
	rec := reconciler.New(cfg, log, dc, bpfMgr, dnsCache, store, labels)
	do.ProvideValue(i, rec)

	// Tap hub: flow events + dns-resolved events → fan-out to WS subscribers.
	hub := tap.New(bpfMgr.Events(), bpfMgr.ResolvedNames(), dnsCache, flowCache, rec, log)
	do.ProvideValue(i, hub)

	// Connection graph: per-container destinations aggregated from every flow.
	g := graph.New(graph.Limits{
		MaxEdges:            cfg.GraphMaxEdges,
		MaxDestPerContainer: cfg.GraphMaxDestPerContainer,
		Retention:           cfg.GraphRetention,
	}, rec)
	hub.AddObserver(g)
	hub.SetExcluder(exFilter)
	do.ProvideValue(i, g)

	// Traffic history: per-container counts and destinations on disk. Without
	// it the daemon still runs; only the history views stay empty.
	hist, err := history.Open(filepath.Join(cfg.DataDir, "history.db"), history.Options{
		Retention:           cfg.HistoryRetention,
		MaxDestPerContainer: cfg.HistoryMaxDestPerContainer,
	}, rec, log)
	if err != nil {
		log.Error().Err(err).Msg("traffic history disabled")
	} else {
		defer func() { _ = hist.Close() }()
		hub.AddObserver(hist)
	}

	applyExclusions := func() {
		if err := exFilter.Update(exclusions.Rules()); err != nil {
			log.Error().Err(err).Msg("datapath exclusions not applied; filtering them in userspace")
		}
		hub.Purge(exFilter.Hidden)
		g.Purge(exFilter.Hidden)
		if hist != nil {
			hist.Purge(exFilter.Hidden)
		}
	}
	applyExclusions()
	exChanged := exclusions.Subscribe()

	// HTTP/WS server.
	srv, err := api.New(cfg, log, api.Deps{Rec: rec, Hub: hub, DNS: dnsCache, FlowCache: flowCache, Store: store, Graph: g,
		Exclusions: exclusions, Excluded: exFilter, History: hist})
	if err != nil {
		return err
	}
	do.ProvideValue(i, srv)

	log.Info().Str("api_addr", cfg.APIAddr).Str("docker_host", cfg.DockerHost).
		Bool("auth", cfg.AuthEnabled()).Bool("lock_api_objects", cfg.LockAPIObjects).
		Msg("blocky daemon starting")

	eg, gctx := errgroup.WithContext(ctx)
	eg.Go(func() error { return hub.Run(gctx) })
	eg.Go(func() error { return rec.Run(gctx) })
	eg.Go(func() error { return srv.Run(gctx) })
	eg.Go(func() error { return g.Run(gctx) })
	if hist != nil {
		eg.Go(func() error { return hist.Run(gctx) })
	}
	eg.Go(func() error {
		for {
			select {
			case <-gctx.Done():
				return nil
			case <-exChanged:
				applyExclusions()
			}
		}
	})

	err = eg.Wait()
	switch {
	case err == nil, errors.Is(err, context.Canceled):
		log.Info().Msg("blocky daemon stopped")
		return nil
	default:
		return fmt.Errorf("daemon: %w", err)
	}
}
