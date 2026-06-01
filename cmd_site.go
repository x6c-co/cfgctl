package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/urfave/cli/v3"
	"github.com/x6c-co/cfgctl/internal/hash"
	"github.com/x6c-co/cfgctl/internal/render"
	"github.com/x6c-co/cfgctl/internal/rqlite"
)

func siteCommand() *cli.Command {
	return &cli.Command{
		Name:  "site",
		Usage: "manage tenant proxy domains (the CDN site list)",
		Commands: []*cli.Command{
			siteSetCommand(),
			siteRmCommand(),
			siteEnableDisableCommand("disable", false),
			siteEnableDisableCommand("enable", true),
			siteListCommand(),
		},
	}
}

func siteSetCommand() *cli.Command {
	return &cli.Command{
		Name:      "set",
		Usage:     "create or update a proxied domain",
		ArgsUsage: "<domain>",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "file", Aliases: []string{"f"}, Usage: "path to a JSON site config (overrides the convenience flags)"},
			&cli.StringFlag{Name: "upstream", Usage: "upstream address host:port"},
			&cli.StringFlag{Name: "scheme", Value: "https", Usage: "upstream scheme (http|https)"},
			&cli.BoolFlag{Name: "no-verify-upstream", Usage: "do not verify the upstream TLS cert (https origins behind a bare IP)"},
			&cli.StringFlag{Name: "tls-server-name", Usage: "upstream TLS SNI/validation name"},
			&cli.StringFlag{Name: "cert-ref", Value: "wildcard", Usage: `cert reference ("wildcard" or a knit cert name)`},
			&cli.StringSliceFlag{Name: "cache", Usage: "per-path cache rule path=ttl (repeatable)"},
			&cli.StringFlag{Name: "waf", Value: "off", Usage: "WAF mode: off|detection|on"},
			&cli.StringSliceFlag{Name: "waf-exclude", Usage: "path to exclude from the WAF (repeatable)"},
			rqliteURLFlag(),
			caddyBinFlag(),
			&cli.BoolFlag{Name: "dry-run", Usage: "validate and report, but write nothing"},
		},
		Action: func(ctx context.Context, c *cli.Command) error {
			domain := c.Args().First()
			if domain == "" {
				return fmt.Errorf("usage: cfgctl site set <domain>")
			}
			site, err := buildSite(c, domain)
			if err != nil {
				return err
			}
			if err := site.Validate(); err != nil {
				return err
			}
			b, err := json.Marshal(site)
			if err != nil {
				return err
			}
			cb, err := hash.Canon(b)
			if err != nil {
				return err
			}
			data := string(cb)

			rq := rqlite.New(c.String("rqlite-url"))
			caddyBin := resolveCaddyBin(c.String("caddy-bin"))
			mutate := func(p *prospective) {
				p.sites[domain] = rqlite.SiteRow{Domain: domain, Enabled: true, Data: data}
			}
			rowStmtsFor := func(v int64) []rqlite.Statement {
				return []rqlite.Statement{upsertSite(v, domain, data)}
			}
			return runChange(ctx, rq, caddyBin, c.Bool("dry-run"), mutate, rowStmtsFor)
		},
	}
}

// buildSite constructs a render.Site from --file (JSON) or the convenience flags.
func buildSite(c *cli.Command, domain string) (render.Site, error) {
	var s render.Site
	if f := c.String("file"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return s, err
		}
		if err := json.Unmarshal(b, &s); err != nil {
			return s, fmt.Errorf("parse site file %s: %w", f, err)
		}
	} else {
		up := c.String("upstream")
		if up == "" {
			return s, fmt.Errorf("--upstream is required (or use --file)")
		}
		s.Hostnames = []string{domain}
		s.Upstream = render.Upstream{
			Address:           up,
			Scheme:            c.String("scheme"),
			VerifyUpstreamTLS: !c.Bool("no-verify-upstream"),
			TLSServerName:     c.String("tls-server-name"),
		}
		s.TLS = render.SiteTLS{CertRef: c.String("cert-ref")}
		if rules := c.StringSlice("cache"); len(rules) > 0 {
			s.Cache.Enabled = true
			for _, r := range rules {
				path, ttl, ok := strings.Cut(r, "=")
				if !ok {
					return s, fmt.Errorf("--cache %q must be path=ttl", r)
				}
				s.Cache.Rules = append(s.Cache.Rules, render.CacheRule{Path: path, TTL: ttl})
			}
		}
		if waf := c.String("waf"); waf != "off" && waf != "" {
			s.WAF = render.SiteWAF{Enabled: true, Mode: waf, ExcludePaths: c.StringSlice("waf-exclude")}
		}
	}
	s.Domain = domain
	if len(s.Hostnames) == 0 {
		s.Hostnames = []string{domain}
	}
	return s, nil
}

func siteRmCommand() *cli.Command {
	return &cli.Command{
		Name:      "rm",
		Usage:     "delete a proxied domain",
		ArgsUsage: "<domain>",
		Flags:     []cli.Flag{rqliteURLFlag(), caddyBinFlag(), &cli.BoolFlag{Name: "dry-run"}},
		Action: func(ctx context.Context, c *cli.Command) error {
			domain := c.Args().First()
			if domain == "" {
				return fmt.Errorf("usage: cfgctl site rm <domain>")
			}
			rq := rqlite.New(c.String("rqlite-url"))
			caddyBin := resolveCaddyBin(c.String("caddy-bin"))
			mutate := func(p *prospective) { delete(p.sites, domain) }
			rowStmtsFor := func(v int64) []rqlite.Statement {
				return []rqlite.Statement{deleteSite(domain)}
			}
			return runChange(ctx, rq, caddyBin, c.Bool("dry-run"), mutate, rowStmtsFor)
		},
	}
}

func siteEnableDisableCommand(name string, enable bool) *cli.Command {
	return &cli.Command{
		Name:      name,
		Usage:     name + " a proxied domain (keeps the row)",
		ArgsUsage: "<domain>",
		Flags:     []cli.Flag{rqliteURLFlag(), caddyBinFlag(), &cli.BoolFlag{Name: "dry-run"}},
		Action: func(ctx context.Context, c *cli.Command) error {
			domain := c.Args().First()
			if domain == "" {
				return fmt.Errorf("usage: cfgctl site %s <domain>", name)
			}
			rq := rqlite.New(c.String("rqlite-url"))
			caddyBin := resolveCaddyBin(c.String("caddy-bin"))
			mutate := func(p *prospective) {
				if row, ok := p.sites[domain]; ok {
					row.Enabled = enable
					p.sites[domain] = row
				}
			}
			rowStmtsFor := func(v int64) []rqlite.Statement {
				return []rqlite.Statement{setSiteEnabled(v, domain, enable)}
			}
			return runChange(ctx, rq, caddyBin, c.Bool("dry-run"), mutate, rowStmtsFor)
		},
	}
}

func siteListCommand() *cli.Command {
	return &cli.Command{
		Name:  "list",
		Usage: "list proxied domains",
		Flags: []cli.Flag{rqliteURLFlag()},
		Action: func(ctx context.Context, c *cli.Command) error {
			rq := rqlite.New(c.String("rqlite-url"))
			if err := rq.EnsureSchema(ctx); err != nil {
				return err
			}
			sites, err := rq.ReadAllSites(ctx)
			if err != nil {
				return err
			}
			if len(sites) == 0 {
				fmt.Println("no sites")
				return nil
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "DOMAIN\tENABLED\tUPSTREAM\tCACHE\tWAF\tCERT_REF")
			for _, row := range sites {
				var s render.Site
				_ = json.Unmarshal([]byte(row.Data), &s)
				certRef := s.TLS.CertRef
				if certRef == "" {
					certRef = "wildcard"
				}
				fmt.Fprintf(w, "%s\t%t\t%s://%s\t%t\t%t\t%s\n",
					row.Domain, row.Enabled, s.Upstream.Scheme, s.Upstream.Address,
					s.Cache.Enabled, s.WAF.Enabled, certRef)
			}
			return w.Flush()
		},
	}
}
