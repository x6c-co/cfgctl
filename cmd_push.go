package main

import (
	"context"
	"fmt"
	"os"

	"github.com/urfave/cli/v3"
	"github.com/x6c-co/cfgctl/internal/hash"
	"github.com/x6c-co/cfgctl/internal/rqlite"
)

func pushCommand() *cli.Command {
	return &cli.Command{
		Name:  "push",
		Usage: "write the global platform config and/or one region's overrides",
		Description: "Validates the resulting full config (render + caddy adapt) and, " +
			"if changed, writes the rows plus the version bump in one transaction.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "global", Usage: "path to the global values JSON file"},
			&cli.StringFlag{Name: "region", Usage: "region code to set overrides for"},
			&cli.StringFlag{Name: "overrides", Usage: "path to the region overrides JSON file (required with --region)"},
			rqliteURLFlag(),
			caddyBinFlag(),
			&cli.BoolFlag{Name: "dry-run", Usage: "validate and report, but write nothing"},
		},
		Action: func(ctx context.Context, c *cli.Command) error {
			globalFile := c.String("global")
			region := c.String("region")
			ovFile := c.String("overrides")
			if globalFile == "" && region == "" {
				return fmt.Errorf("provide --global and/or --region")
			}
			if region != "" && ovFile == "" {
				return fmt.Errorf("--overrides is required with --region")
			}

			var newGlobal, newOverrides string
			if globalFile != "" {
				var err error
				if newGlobal, err = readCanonJSON(globalFile); err != nil {
					return fmt.Errorf("--global: %w", err)
				}
			}
			if region != "" {
				var err error
				if newOverrides, err = readCanonJSON(ovFile); err != nil {
					return fmt.Errorf("--overrides: %w", err)
				}
			}

			rq := rqlite.New(c.String("rqlite-url"))
			caddyBin := resolveCaddyBin(c.String("caddy-bin"))

			mutate := func(p *prospective) {
				if globalFile != "" {
					p.global = newGlobal
				}
				if region != "" {
					p.regions[region] = newOverrides
				}
			}
			rowStmtsFor := func(v int64) []rqlite.Statement {
				var s []rqlite.Statement
				if globalFile != "" {
					s = append(s, upsertGlobal(v, newGlobal))
				}
				if region != "" {
					s = append(s, upsertRegion(v, region, newOverrides))
				}
				return s
			}
			return runChange(ctx, rq, caddyBin, c.Bool("dry-run"), mutate, rowStmtsFor)
		},
	}
}

// readCanonJSON reads a file and returns its canonical JSON (validates it is
// JSON; canonicalization makes stored data and hashes stable).
func readCanonJSON(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	cb, err := hash.Canon(b)
	if err != nil {
		return "", fmt.Errorf("not valid JSON: %w", err)
	}
	return string(cb), nil
}
