package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/x6c-co/cfgctl/internal/caddy"
	"github.com/x6c-co/cfgctl/internal/hash"
	"github.com/x6c-co/cfgctl/internal/merge"
	"github.com/x6c-co/cfgctl/internal/render"
	"github.com/x6c-co/cfgctl/internal/rqlite"
)

// prospective is an in-memory view of the full intended cluster state, used by
// push/site to validate and hash a change before committing it (DESIGN.md §3b,
// §6b, §10).
type prospective struct {
	global  string                    // values_data ("" if unset)
	regions map[string]string         // region -> overrides_data
	sites   map[string]rqlite.SiteRow // domain -> row
}

// loadProspective reads the current full state from rqlite.
func loadProspective(ctx context.Context, c *rqlite.Client) (*prospective, error) {
	g, _, err := c.ReadGlobal(ctx)
	if err != nil {
		return nil, fmt.Errorf("read global: %w", err)
	}
	regions, err := c.ReadAllRegions(ctx)
	if err != nil {
		return nil, fmt.Errorf("read regions: %w", err)
	}
	sites, err := c.ReadAllSites(ctx)
	if err != nil {
		return nil, fmt.Errorf("read sites: %w", err)
	}
	p := &prospective{global: g, regions: map[string]string{}, sites: map[string]rqlite.SiteRow{}}
	for _, r := range regions {
		p.regions[r.Region] = r.Data
	}
	for _, s := range sites {
		p.sites[s.Domain] = s
	}
	return p, nil
}

// enabledSites returns the enabled tenant sites as validated render.Site values,
// sorted by domain for deterministic rendering/errors.
func (p *prospective) enabledSites() ([]render.Site, error) {
	domains := make([]string, 0, len(p.sites))
	for d := range p.sites {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	var out []render.Site
	for _, d := range domains {
		row := p.sites[d]
		if !row.Enabled {
			continue
		}
		var s render.Site
		if err := json.Unmarshal([]byte(row.Data), &s); err != nil {
			return nil, fmt.Errorf("site %q: parse config_data: %w", d, err)
		}
		s.Domain = d
		if err := s.Validate(); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// validateAll renders and (when caddyBin != "") adapt-validates the full config
// that would result, once per existing region. Returns the number of regions
// validated (0 means nothing was renderable yet — e.g. global set before any
// region) so callers can warn.
func (p *prospective) validateAll(ctx context.Context, caddyBin string) (int, error) {
	sites, err := p.enabledSites()
	if err != nil {
		return 0, err
	}
	if p.global == "" {
		return 0, nil
	}
	var globalMap map[string]any
	if err := json.Unmarshal([]byte(p.global), &globalMap); err != nil {
		return 0, fmt.Errorf("parse global values_data: %w", err)
	}

	regions := make([]string, 0, len(p.regions))
	for r := range p.regions {
		regions = append(regions, r)
	}
	sort.Strings(regions)

	validated := 0
	for _, region := range regions {
		var regionMap map[string]any
		if err := json.Unmarshal([]byte(p.regions[region]), &regionMap); err != nil {
			return validated, fmt.Errorf("region %q: parse overrides_data: %w", region, err)
		}
		mergedMap, err := merge.DeepMerge(globalMap, regionMap)
		if err != nil {
			return validated, fmt.Errorf("region %q: merge: %w", region, err)
		}
		mb, err := json.Marshal(mergedMap)
		if err != nil {
			return validated, err
		}
		var v render.Values
		if err := json.Unmarshal(mb, &v); err != nil {
			return validated, fmt.Errorf("region %q: decode merged values: %w", region, err)
		}
		if err := v.Validate(); err != nil {
			return validated, fmt.Errorf("region %q: %w", region, err)
		}
		if err := render.CheckSiteCerts(v, sites); err != nil {
			return validated, fmt.Errorf("region %q: %w", region, err)
		}
		cf, err := render.Render(v, sites)
		if err != nil {
			return validated, fmt.Errorf("region %q: %w", region, err)
		}
		if caddyBin != "" {
			if err := caddy.Adapt(ctx, caddyBin, cf); err != nil {
				return validated, fmt.Errorf("region %q: %w", region, err)
			}
		}
		validated++
	}
	// Bootstrap path: a global-only push with no region rows can't be rendered
	// (no per-POP identity), but we still semantically validate the global fields
	// so an invalid global is rejected before it commits (DESIGN.md §3b).
	if validated == 0 && p.global != "" {
		if err := render.ValidateGlobalData([]byte(p.global)); err != nil {
			return 0, fmt.Errorf("global: %w", err)
		}
	}
	return validated, nil
}

// fleetHash computes the content hash of the prospective state (DESIGN.md §6b).
func (p *prospective) fleetHash() (string, error) {
	gd := p.global
	if gd == "" {
		gd = "{}"
	}
	var regions []hash.RegionRow
	for r, d := range p.regions {
		regions = append(regions, hash.RegionRow{Region: r, Data: []byte(d)})
	}
	var sites []hash.SiteRow
	for d, row := range p.sites {
		sites = append(sites, hash.SiteRow{Domain: d, Enabled: row.Enabled, Data: []byte(row.Data)})
	}
	return hash.FleetContentHash([]byte(gd), regions, sites)
}

// runChange is the shared push/site path: load → mutate → validate → hash →
// no-op check → CAS-guarded write. rowStmtsFor(version) returns the row
// upsert/delete statements stamped with the new version (the meta seed + CAS are
// added by commit). caddyBin "" skips the adapt dry-run (warned by the caller).
func runChange(
	ctx context.Context,
	c *rqlite.Client,
	caddyBin string,
	dryRun bool,
	mutate func(*prospective),
	rowStmtsFor func(version int64) []rqlite.Statement,
) error {
	if err := c.EnsureSchema(ctx); err != nil {
		return fmt.Errorf("ensure schema: %w", err)
	}
	p, err := loadProspective(ctx, c)
	if err != nil {
		return err
	}
	mutate(p)

	validated, err := p.validateAll(ctx, caddyBin)
	if err != nil {
		return fmt.Errorf("validation failed (no write performed): %w", err)
	}
	if validated == 0 {
		fmt.Println("note: no region rows present yet — config not render-validated; will validate once a region exists / by the agent")
	} else if caddyBin == "" {
		fmt.Printf("note: rendered+validated %d region(s); caddy adapt skipped (no caddy binary)\n", validated)
	} else {
		fmt.Printf("validated (render + caddy adapt) for %d region(s)\n", validated)
	}

	newHash, err := p.fleetHash()
	if err != nil {
		return err
	}
	meta, err := c.ReadMeta(ctx)
	if err != nil {
		return err
	}
	if meta.Exists && meta.Hash == newHash {
		fmt.Println("no-op: intended state unchanged; not bumping version")
		return nil
	}
	if dryRun {
		fmt.Printf("dry-run: would bump version %d -> %d (no write performed)\n", meta.Version, meta.Version+1)
		return nil
	}

	newVersion, err := commitTxn(ctx, c, mutate, rowStmtsFor)
	if err != nil {
		return err
	}
	fmt.Printf("committed: version %d\n", newVersion)
	return nil
}

// commitTxn writes the change in a single transaction with a true atomic
// compare-and-set on the meta version (metaCAS: a stale version raises a SQL
// CHECK error so rqlite rolls back the whole transaction — rows included, so
// there is no "reported-failed but silently applied" outcome).
//
// Each attempt RE-DERIVES the prospective state (re-read all rows, re-apply the
// mutation, recompute the fleet hash) so a retry after a concurrent push writes a
// hash that reflects the actual current content, not a stale snapshot. Retries
// are bounded. See DESIGN.md §8.
func commitTxn(ctx context.Context, c *rqlite.Client, mutate func(*prospective), rowStmtsFor func(int64) []rqlite.Statement) (int64, error) {
	const maxAttempts = 4
	var lastErr error
	for range maxAttempts {
		meta, err := c.ReadMeta(ctx)
		if err != nil {
			return 0, err
		}
		p, err := loadProspective(ctx, c)
		if err != nil {
			return 0, err
		}
		mutate(p)
		newHash, err := p.fleetHash()
		if err != nil {
			return 0, err
		}
		if meta.Exists && meta.Hash == newHash {
			return meta.Version, nil // already current (e.g. a concurrent identical push won)
		}
		newV := meta.Version + 1

		stmts := append([]rqlite.Statement{seedMeta()}, rowStmtsFor(newV)...)
		stmts = append(stmts, metaCAS(meta.Version, newV, newHash))

		if _, err := c.Execute(ctx, true, stmts...); err == nil {
			return newV, nil
		} else {
			lastErr = err
			// A CAS miss raises a CHECK error and rolls the txn back. Distinguish a
			// miss (version moved) from a genuine error (version unchanged) by
			// re-reading; retry only on a move.
			cur, rerr := c.ReadMeta(ctx)
			if rerr != nil {
				return 0, err
			}
			if cur.Version == meta.Version {
				return 0, fmt.Errorf("commit failed: %w", err)
			}
		}
	}
	return 0, fmt.Errorf("commit: version kept moving under concurrent pushes after %d attempts; re-run: %w", maxAttempts, lastErr)
}
