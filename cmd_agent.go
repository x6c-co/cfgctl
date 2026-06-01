package main

import (
	"context"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/urfave/cli/v3"
	"github.com/x6c-co/cfgctl/internal/caddy"
	"github.com/x6c-co/cfgctl/internal/config"
	"github.com/x6c-co/cfgctl/internal/metrics"
	"github.com/x6c-co/cfgctl/internal/rqlite"
	"github.com/x6c-co/cfgctl/internal/state"
)

func agentCommand() *cli.Command {
	// Field flags carry no default so the YAML file can win; precedence is
	// flag/env > file > built-in default (applied after the merge).
	return &cli.Command{
		Name:  "agent",
		Usage: "run the per-POP daemon (also reachable as cfgctld)",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "config", Value: config.DefaultConfigPath, Sources: cli.EnvVars("CFGCTL_CONFIG"), Usage: "path to agent.yaml"},
			&cli.StringFlag{Name: "region", Sources: cli.EnvVars("CFGCTL_REGION")},
			&cli.StringFlag{Name: "rqlite-url", Sources: cli.EnvVars("CFGCTL_RQLITE_URL")},
			&cli.StringFlag{Name: "caddy-admin", Sources: cli.EnvVars("CFGCTL_CADDY_ADMIN")},
			&cli.StringFlag{Name: "poll-interval", Sources: cli.EnvVars("CFGCTL_POLL_INTERVAL")},
			&cli.StringFlag{Name: "metrics-addr", Sources: cli.EnvVars("CFGCTL_METRICS_ADDR")},
			&cli.StringFlag{Name: "state-path", Sources: cli.EnvVars("CFGCTL_STATE_PATH")},
			&cli.StringFlag{Name: "log-level", Sources: cli.EnvVars("CFGCTL_LOG_LEVEL")},
			&cli.BoolFlag{Name: "once", Usage: "perform a single reconcile pass and exit (no metrics server)"},
		},
		Action: runAgent,
	}
}

func runAgent(ctx context.Context, c *cli.Command) error {
	cfg, err := config.LoadAgentFile(c.String("config"))
	if err != nil {
		return err
	}
	// flag/env override file.
	override(&cfg.Region, c.String("region"))
	override(&cfg.RqliteURL, c.String("rqlite-url"))
	override(&cfg.CaddyAdmin, c.String("caddy-admin"))
	override(&cfg.PollInterval, c.String("poll-interval"))
	override(&cfg.MetricsAddr, c.String("metrics-addr"))
	override(&cfg.StatePath, c.String("state-path"))
	override(&cfg.LogLevel, c.String("log-level"))
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return err
	}
	interval, _ := cfg.PollIntervalDuration() // Validate ensured it parses

	log := SetupLogger(cfg.LogLevel)

	if err := os.MkdirAll(filepath.Dir(cfg.StatePath), 0o755); err != nil {
		return err
	}
	st, err := state.Load(cfg.StatePath)
	if err != nil {
		return err
	}

	m := metrics.New()
	a := &agent{
		rq:        rqlite.New(cfg.RqliteURL),
		cd:        caddy.New(cfg.CaddyAdmin),
		m:         m,
		log:       log,
		region:    cfg.Region,
		statePath: cfg.StatePath,
		st:        st,
	}

	if c.Bool("once") {
		log.Info("cfgctl agent: single reconcile pass", "region", cfg.Region)
		return a.reconcile(ctx, true) // exit non-zero on a hard failure
	}

	// Signal-handled: the loop stops BETWEEN passes on SIGINT/SIGTERM. Reconcile
	// work runs on a context NOT cancelled by the signal, so an in-flight /load or
	// rqlite read finishes rather than being aborted mid-apply.
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	applyCtx := context.WithoutCancel(sigCtx)

	// Metrics server, with bounded bind retry (the WG mesh IP may not be routable
	// at boot). The agent stays up regardless — a dead scrape target is itself
	// alertable.
	go func() {
		backoff := time.Second
		for attempt := 0; attempt < 6 && sigCtx.Err() == nil; attempt++ {
			if err := m.Serve(sigCtx, cfg.MetricsAddr); err == nil {
				return // clean shutdown
			} else {
				log.Error("metrics server; retrying", "addr", cfg.MetricsAddr, "attempt", attempt+1, "err", err)
			}
			select {
			case <-sigCtx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
		}
		if sigCtx.Err() == nil {
			log.Error("metrics server gave up after retries; agent continues headless", "addr", cfg.MetricsAddr)
		}
	}()

	log.Info("cfgctl agent starting", "region", cfg.Region, "rqlite", cfg.RqliteURL,
		"caddy", cfg.CaddyAdmin, "interval", interval, "metrics", cfg.MetricsAddr)

	// Startup: force one reconcile to reconverge a Caddy that may have restarted
	// to its baseline config (DESIGN.md §8). Subsequent passes only act on a bump.
	_ = a.reconcile(applyCtx, true)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-sigCtx.Done():
			log.Info("received signal, shutting down")
			return nil
		case <-ticker.C:
			_ = a.reconcile(applyCtx, false)
		}
	}
}

func override(dst *string, v string) {
	if v != "" {
		*dst = v
	}
}
