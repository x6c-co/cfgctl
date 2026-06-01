// Command cfgctl distributes Caddy config to anycast edge POPs via rqlite. It
// has two roles in one binary: an operator CLI (push / site) that writes the
// intended config to the rqlite leader, and a per-POP daemon (agent, also
// reachable as cfgctld) that polls, renders, and applies it to the local Caddy.
// See DESIGN.md.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/urfave/cli/v3"
)

// Build metadata, injected at release time by goreleaser via -ldflags.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// SetupLogger builds a structured slog logger writing to stderr at the given
// level (debug/info/warn/error; default info).
func SetupLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}

// rootCommand builds the cfgctl CLI tree (exported via this function so tests
// can drive it).
func rootCommand() *cli.Command {
	return &cli.Command{
		Name:    "cfgctl",
		Usage:   "distribute Caddy config to edge POPs via rqlite",
		Version: version,
		Commands: []*cli.Command{
			pushCommand(),
			siteCommand(),
			agentCommand(),
			{
				Name:  "version",
				Usage: "print build version information",
				Action: func(_ context.Context, _ *cli.Command) error {
					fmt.Printf("cfgctl %s (commit %s, built %s)\n", version, commit, date)
					return nil
				},
			},
		},
	}
}

func main() {
	args := os.Args
	// cfgctld alias: invoking the binary as cfgctld runs the agent.
	if filepath.Base(args[0]) == "cfgctld" {
		args = append([]string{args[0], "agent"}, args[1:]...)
	}
	if err := rootCommand().Run(context.Background(), args); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
