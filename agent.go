package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/x6c-co/cfgctl/internal/caddy"
	"github.com/x6c-co/cfgctl/internal/hash"
	"github.com/x6c-co/cfgctl/internal/merge"
	"github.com/x6c-co/cfgctl/internal/metrics"
	"github.com/x6c-co/cfgctl/internal/render"
	"github.com/x6c-co/cfgctl/internal/rqlite"
	"github.com/x6c-co/cfgctl/internal/state"
)

// agent is the per-POP daemon runtime.
type agent struct {
	rq        *rqlite.Client
	cd        *caddy.Client
	m         *metrics.Metrics
	log       *slog.Logger
	region    string
	statePath string
	st        state.State

	// lastRejectedVersion is the meta version whose config was rejected and could
	// not be isolated. The agent skips re-attempting it until the version bumps
	// again, so it does not spin-retry a broken config every poll (DESIGN.md §8).
	// In-memory only: a restart legitimately re-attempts.
	lastRejectedVersion int64
}

// buildPlatform merges global ⊕ region into validated platform render.Values.
func buildPlatform(globalData, regionData string) (render.Values, error) {
	var gm, rm map[string]any
	if err := json.Unmarshal([]byte(globalData), &gm); err != nil {
		return render.Values{}, err
	}
	if err := json.Unmarshal([]byte(regionData), &rm); err != nil {
		return render.Values{}, err
	}
	merged, err := merge.DeepMerge(gm, rm)
	if err != nil {
		return render.Values{}, err
	}
	mb, err := json.Marshal(merged)
	if err != nil {
		return render.Values{}, err
	}
	var v render.Values
	if err := json.Unmarshal(mb, &v); err != nil {
		return render.Values{}, err
	}
	return v, v.Validate()
}

// siteContentHash hashes a site row's config_data (canonicalized) for change
// detection / quarantine offender-id (DESIGN.md §6a2: the intent hash, not the
// rendered block — a platform cert-path change must not flag every site).
func siteContentHash(data string) string {
	cb, err := hash.Canon([]byte(data))
	if err != nil {
		return hash.SumString(data)
	}
	return hash.Sum(cb)
}

// reconcile performs one fetch→merge→render→/load pass. force=true (agent
// startup) applies even when the version/hash is unchanged, to reconverge a Caddy
// that may have restarted to its baseline config (DESIGN.md §8). It returns an
// error on a hard failure (so `agent --once` can exit non-zero); the daemon loop
// ignores the return (log-not-fatal).
func (a *agent) reconcile(ctx context.Context, force bool) error {
	meta, err := a.rq.ReadMeta(ctx)
	if err != nil {
		a.log.Error("read meta", "err", err)
		return err
	}
	if !meta.Exists {
		a.log.Debug("no config published yet")
		return nil
	}
	if !force && (meta.Version == a.st.AppliedVersion || meta.Version == a.lastRejectedVersion) {
		return nil // up to date, or already hard-failed this version (wait for next bump)
	}

	globalData, gok, err := a.rq.ReadGlobal(ctx)
	if err != nil {
		a.log.Error("read global", "err", err)
		return err
	}
	if !gok {
		a.log.Warn("no global config row")
		return nil
	}
	regionData, rok, err := a.rq.ReadRegion(ctx, a.region)
	if err != nil {
		a.log.Error("read region", "region", a.region, "err", err)
		return err
	}
	if !rok {
		a.log.Warn("no region row for this POP; nothing to apply", "region", a.region)
		return nil
	}

	platform, err := buildPlatform(globalData, regionData)
	if err != nil {
		a.log.Error("invalid platform config; keeping old config", "err", err)
		a.m.MarkApplyFailure()
		a.lastRejectedVersion = meta.Version
		return err
	}

	siteRows, err := a.rq.ReadEnabledSites(ctx)
	if err != nil {
		a.log.Error("read sites", "err", err)
		return err
	}
	parsed := map[string]render.Site{}
	contentHash := map[string]string{}
	for _, r := range siteRows {
		var s render.Site
		if err := json.Unmarshal([]byte(r.Data), &s); err != nil {
			a.log.Error("skipping site with unparseable config_data", "domain", r.Domain, "err", err)
			continue
		}
		s.Domain = r.Domain
		if err := s.Validate(); err != nil {
			a.log.Error("skipping invalid site", "domain", r.Domain, "err", err)
			continue
		}
		parsed[r.Domain] = s
		contentHash[r.Domain] = siteContentHash(r.Data)
	}

	// renderWith builds the Caddyfile from all parsed sites minus the quarantined.
	renderWith := func(q map[string]bool) (string, error) {
		domains := make([]string, 0, len(parsed))
		for d := range parsed {
			if !q[d] {
				domains = append(domains, d)
			}
		}
		sort.Strings(domains)
		sites := make([]render.Site, 0, len(domains))
		for _, d := range domains {
			sites = append(sites, parsed[d])
		}
		if err := render.CheckSiteCerts(platform, sites); err != nil {
			return "", err
		}
		return render.Render(platform, sites)
	}

	// Attempt 0: the FULL enabled set (no exclusions) — gives a previously-
	// quarantined-but-now-fixed site a chance to come back (§3c self-heal).
	cf, err := renderWith(nil)
	if err != nil {
		a.log.Error("render failed; keeping old config", "err", err)
		a.m.MarkApplyFailure()
		a.lastRejectedVersion = meta.Version
		return err
	}
	renderedHash := hash.SumString(cf)
	if renderedHash == a.st.RenderedHash && !force {
		// Output unchanged from the last good apply ⇒ nothing is excluded now;
		// record the version and CLEAR any stale quarantine (covers the
		// disable/remove-the-offender remediation path).
		a.st.AppliedVersion = meta.Version
		a.st.Quarantined = nil
		a.lastRejectedVersion = 0
		a.persist()
		a.m.SetAppliedVersion(meta.Version)
		a.m.SetQuarantined(0)
		return nil
	}

	if loadErr := a.cd.Load(ctx, cf); loadErr == nil {
		a.lastRejectedVersion = 0
		a.recordSuccess(meta.Version, renderedHash, contentHash, nil)
		a.log.Info("applied config", "version", meta.Version, "sites", len(parsed))
		return nil
	} else if !errors.As(loadErr, new(*caddy.ErrRejected)) {
		// Transport error (Caddy unreachable): transient, retry next poll. Do NOT
		// set lastRejectedVersion.
		a.log.Error("/load transport error; will retry next poll", "err", loadErr)
		a.m.MarkApplyFailure()
		return loadErr
	}

	// Hard rejection: isolate the genuine offender(s) by greedy add-back so a
	// healthy edited/new site is never dropped just because another site is broken
	// (§3a/§3c). Suspects = sites changed/new since the last good apply, plus any
	// previously quarantined site still enabled (it may still be the offender).
	a.log.Error("/load rejected the full config; isolating offenders", "version", meta.Version)
	a.m.MarkApplyFailure()

	suspect := map[string]bool{}
	for d := range parsed {
		if a.st.Sites[d] != contentHash[d] {
			suspect[d] = true
		}
	}
	for _, d := range a.st.Quarantined {
		if _, ok := parsed[d]; ok {
			suspect[d] = true
		}
	}

	// Base: exclude all suspects. If even this is rejected, the breakage is
	// platform-level (or an unchanged previously-good site) and quarantine can't
	// fix it — keep the old config and don't spin-retry this version.
	quarantine := map[string]bool{}
	for d := range suspect {
		quarantine[d] = true
	}
	baseCf, err := renderWith(quarantine)
	if err == nil {
		err = a.cd.Load(ctx, baseCf)
	}
	if err != nil {
		if errors.As(err, new(*caddy.ErrRejected)) {
			a.log.Error("could not isolate the rejection (base subset still rejected); keeping old config", "version", meta.Version)
			a.lastRejectedVersion = meta.Version
			a.recordQuarantineOnly(quarantine)
			return fmt.Errorf("config version %d rejected and could not be isolated", meta.Version)
		}
		a.log.Error("/load transport error during isolation; will retry next poll", "err", err)
		return err // transient: do not gate the version
	}
	goodCf := baseCf

	// Greedily add each suspect back; keep the ones that still load. A failed
	// trial leaves Caddy on the previous good config (goodCf), so it stays valid.
	for _, d := range sortedKeys(suspect) {
		trial := map[string]bool{}
		for q := range quarantine {
			if q != d {
				trial[q] = true
			}
		}
		cfT, rerr := renderWith(trial)
		if rerr != nil {
			continue // keep d quarantined
		}
		if a.cd.Load(ctx, cfT) == nil {
			quarantine = trial
			goodCf = cfT
		}
	}

	a.lastRejectedVersion = 0
	a.recordSuccess(meta.Version, hash.SumString(goodCf), contentHash, quarantine)
	if len(quarantine) > 0 {
		a.log.Warn("applied good subset; offenders quarantined", "quarantined", sortedKeys(quarantine))
	} else {
		a.log.Info("applied config after isolation", "version", meta.Version)
	}
	return nil
}

// recordSuccess persists applied state after a successful /load and updates
// metrics. Per-site hashes reflect only the sites actually applied (non-
// quarantined), so a quarantined site is treated as "changed" until it applies.
func (a *agent) recordSuccess(version int64, renderedHash string, contentHash map[string]string, quarantined map[string]bool) {
	sites := map[string]string{}
	for d, h := range contentHash {
		if !quarantined[d] {
			sites[d] = h
		}
	}
	a.st.AppliedVersion = version
	a.st.RenderedHash = renderedHash
	a.st.Sites = sites
	a.st.Quarantined = sortedKeys(quarantined)
	a.persist()
	a.m.SetAppliedVersion(version)
	a.m.MarkApplySuccess(time.Now())
	a.m.SetQuarantined(len(quarantined))
}

// recordQuarantineOnly persists/sets the quarantine metric when even the reduced
// config failed (no version applied).
func (a *agent) recordQuarantineOnly(quarantined map[string]bool) {
	a.st.Quarantined = sortedKeys(quarantined)
	a.persist()
	a.m.SetQuarantined(len(quarantined))
}

func (a *agent) persist() {
	if err := state.Store(a.statePath, a.st); err != nil {
		a.log.Error("persist state", "path", a.statePath, "err", err)
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		if v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
