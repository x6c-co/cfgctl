package main

import (
	"os/exec"

	"github.com/urfave/cli/v3"
	"github.com/x6c-co/cfgctl/internal/config"
)

// rqliteURLFlag is the shared rqlite endpoint flag (CLI write path; the local
// node forwards writes to the leader over the mTLS raft port).
func rqliteURLFlag() cli.Flag {
	return &cli.StringFlag{
		Name:    "rqlite-url",
		Usage:   "rqlite HTTP API endpoint",
		Value:   config.DefaultRqliteURL,
		Sources: cli.EnvVars("CFGCTL_RQLITE_URL"),
	}
}

// caddyBinFlag selects the caddy binary for the push adapt dry-run. Empty +
// none on PATH ⇒ the dry-run is skipped with a warning.
func caddyBinFlag() cli.Flag {
	return &cli.StringFlag{
		Name:    "caddy-bin",
		Usage:   "path to the custom caddy binary for the adapt dry-run (default: caddy on PATH; skipped if absent)",
		Sources: cli.EnvVars("CFGCTL_CADDY_BIN"),
	}
}

// resolveCaddyBin returns the caddy binary to use for adapt, or "" to skip.
func resolveCaddyBin(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	if p, err := exec.LookPath("caddy"); err == nil {
		return p
	}
	return ""
}
