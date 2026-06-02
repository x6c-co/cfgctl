package render

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Validation enforces two things (DESIGN.md §2):
//   - structural correctness (required fields, enums, durations, IPs/hosts), so an
//     incomplete or malformed payload is rejected at push dry-run rather than
//     panicking the cache-handler adapter or rendering an invalid directive;
//   - input hygiene (defence-in-depth, not a trust boundary — pushes are
//     operator-only): values interpolated into the Caddyfile are checked so a
//     stray quote/brace/newline/space cannot break out of or extend a directive.
//
// Fields rendered at an UNQUOTED token position (IPs, hostnames, paths, cache
// tokens) get type-specific validators (net.ParseIP / reDNSName / strict) — these
// reject space and '#' too, which the quote-breaker set alone would not, closing
// the "extra token / comment-truncation" class. Quoted fields
// (default_cache_control) use the looser breaker set so legitimate spaces/commas
// are allowed.

var (
	reDNSName = regexp.MustCompile(`^(\*\.)?([a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?\.)*[a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?$`)
	rePath    = regexp.MustCompile(`^/[^\s{}"` + "`" + `]*$`)
	reCertRef = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

// breakers: characters that escape a quoted/heredoc Caddyfile string or a block.
const breakers = "\n\r\t\"`{}"

// strict: breakers plus space, '#' (line comment), and backslash — disallowed in
// any value rendered at an unquoted token position (paths, cache tokens).
const strict = breakers + " #\\"

func hasBreaker(s string) bool { return strings.ContainsAny(s, breakers) }
func hasStrict(s string) bool  { return strings.ContainsAny(s, strict) }

// token requires a non-empty value free of strict metacharacters (for unquoted
// single-token fields and filesystem paths).
func token(field, v string) error {
	if v == "" {
		return fmt.Errorf("%s is required", field)
	}
	if hasStrict(v) {
		return fmt.Errorf("%s contains a disallowed character (space/#/quote/brace/newline/backslash): %q", field, v)
	}
	return nil
}

// dnsField requires a value that is a valid DNS name (or leading-*. wildcard).
func dnsField(field, v string) error {
	if v == "" {
		return fmt.Errorf("%s is required", field)
	}
	if hasStrict(v) || !reDNSName.MatchString(v) {
		return fmt.Errorf("%s is not a valid hostname: %q", field, v)
	}
	return nil
}

// ipField requires a value that parses as an IP address.
func ipField(field, v string) error {
	if v == "" {
		return fmt.Errorf("%s is required", field)
	}
	if net.ParseIP(v) == nil {
		return fmt.Errorf("%s is not a valid IP address: %q", field, v)
	}
	return nil
}

// hostAddr accepts a bare IP, or host:port (host an IP or DNS name, port numeric).
func hostAddr(field, v string) error {
	if v == "" {
		return fmt.Errorf("%s is required", field)
	}
	if net.ParseIP(v) != nil {
		return nil
	}
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return fmt.Errorf("%s must be an IP or host:port: %q", field, v)
	}
	if net.ParseIP(host) == nil && (hasStrict(host) || !reDNSName.MatchString(host)) {
		return fmt.Errorf("%s host invalid: %q", field, host)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("%s port invalid: %q", field, port)
	}
	return nil
}

// validateGlobalFields checks only the global-sourced fields (no region identity),
// so it can validate a global-only push that has no region rows yet (DESIGN.md
// §3b bootstrap path).
func (v Values) validateGlobalFields() error {
	if err := ipField("anycast_v6", v.AnycastV6); err != nil { // mandatory bind anchor
		return err
	}
	if v.AnycastV4 != "" {
		if err := ipField("anycast_v4", v.AnycastV4); err != nil {
			return err
		}
	}
	if v.MetricsPort < 1 || v.MetricsPort > 65535 {
		return fmt.Errorf("metrics_port %d out of range 1-65535", v.MetricsPort)
	}
	if v.CertDir != "" && hasStrict(v.CertDir) {
		return fmt.Errorf("cert_dir contains a disallowed character: %q", v.CertDir)
	}

	if v.Cache.Enabled {
		// ttl/name/mode must be present and single-token: an empty value panics
		// the cache-handler adapter at configuration.go.
		for _, f := range []struct{ name, val string }{
			{"cache.name", v.Cache.Name}, {"cache.mode", v.Cache.Mode}, {"cache.ttl", v.Cache.TTL},
		} {
			if err := token(f.name, f.val); err != nil {
				return err
			}
		}
		switch v.Cache.Backend {
		case "redis":
			if err := token("cache.redis_url", v.Cache.RedisURL); err != nil {
				return err
			}
		case "otter":
		default:
			return fmt.Errorf("cache.backend %q must be redis or otter", v.Cache.Backend)
		}
		if _, err := time.ParseDuration(v.Cache.TTL); err != nil {
			return fmt.Errorf("cache.ttl %q: %w", v.Cache.TTL, err)
		}
		// default_cache_control is rendered quoted, so spaces/commas are fine; only
		// reject quote-breakers.
		if hasBreaker(v.Cache.DefaultCacheControl) {
			return fmt.Errorf("cache.default_cache_control contains a disallowed character")
		}
	}

	// Wildcard cert paths are optional here (CheckSiteCerts enforces presence when
	// a site uses cert_ref=wildcard); reject bad chars if set.
	if v.Wildcard.CertPath != "" && hasStrict(v.Wildcard.CertPath) {
		return fmt.Errorf("wildcard.cert_path contains a disallowed character")
	}
	if v.Wildcard.KeyPath != "" && hasStrict(v.Wildcard.KeyPath) {
		return fmt.Errorf("wildcard.key_path contains a disallowed character")
	}

	// Platform sites.
	if err := dnsField("sites.pop.suffix", v.Sites.Pop.Suffix); err != nil {
		return err
	}
	// Per-POP cert is optional: empty -> automatic HTTPS; set -> the distributed
	// *.<suffix> wildcard. Require both-or-neither and token-check when set.
	if (v.Sites.Pop.CertPath != "") != (v.Sites.Pop.KeyPath != "") {
		return fmt.Errorf("sites.pop requires both cert_path and key_path, or neither")
	}
	if v.Sites.Pop.CertPath != "" {
		if err := token("sites.pop.cert_path", v.Sites.Pop.CertPath); err != nil {
			return err
		}
		if err := token("sites.pop.key_path", v.Sites.Pop.KeyPath); err != nil {
			return err
		}
	}
	if err := dnsField("sites.lg.hostname", v.Sites.LG.Hostname); err != nil {
		return err
	}
	if err := token("sites.lg.cert_path", v.Sites.LG.CertPath); err != nil {
		return err
	}
	if err := token("sites.lg.key_path", v.Sites.LG.KeyPath); err != nil {
		return err
	}
	if err := dnsField("sites.apex.hostname", v.Sites.Apex.Hostname); err != nil {
		return err
	}
	if err := dnsField("sites.apex.origin", v.Sites.Apex.Origin); err != nil {
		return err
	}
	if err := hostAddr("sites.apex.origin_addr", v.Sites.Apex.OriginAddr); err != nil {
		return err
	}
	if err := token("sites.apex.cert_path", v.Sites.Apex.CertPath); err != nil {
		return err
	}
	return token("sites.apex.key_path", v.Sites.Apex.KeyPath)
}

// Validate checks the full merged platform values (identity + global).
func (v Values) Validate() error {
	if err := dnsField("pop_airport", v.PopAirport); err != nil {
		return err
	}
	if err := dnsField("inventory_hostname", v.InventoryHostname); err != nil {
		return err
	}
	if err := ipField("wg_mesh_v4", v.WGMeshV4); err != nil {
		return err
	}
	return v.validateGlobalFields()
}

// ValidateGlobalData validates a raw global values_data JSON blob against the
// global-only field rules (used to gate a global-only push before any region
// exists — DESIGN.md §3b).
func ValidateGlobalData(data []byte) error {
	var v Values
	if err := json.Unmarshal(data, &v); err != nil {
		return fmt.Errorf("parse global values_data: %w", err)
	}
	return v.validateGlobalFields()
}

// Validate checks one tenant site row. Domain is the row key (used in errors).
func (s Site) Validate() error {
	if len(s.Hostnames) == 0 {
		return fmt.Errorf("site %q: hostnames is empty", s.Domain)
	}
	for _, h := range s.Hostnames {
		if err := dnsField("hostname", h); err != nil {
			return fmt.Errorf("site %q: %w", s.Domain, err)
		}
	}

	switch s.Upstream.Scheme {
	case "http", "https":
	default:
		return fmt.Errorf("site %q: upstream.scheme %q must be http or https", s.Domain, s.Upstream.Scheme)
	}
	if err := hostAddr("upstream.address", s.Upstream.Address); err != nil {
		return fmt.Errorf("site %q: %w", s.Domain, err)
	}
	if s.Upstream.TLSServerName != "" {
		if err := dnsField("upstream.tls_server_name", s.Upstream.TLSServerName); err != nil {
			return fmt.Errorf("site %q: %w", s.Domain, err)
		}
	}

	if ref := s.TLS.CertRef; ref != "" && ref != "wildcard" {
		if !reCertRef.MatchString(ref) || strings.Contains(ref, "..") {
			return fmt.Errorf("site %q: tls.cert_ref %q must be 'wildcard' or a safe cert name", s.Domain, ref)
		}
	}

	for i, r := range s.Cache.Rules {
		if !rePath.MatchString(r.Path) {
			return fmt.Errorf("site %q: cache.rules[%d].path %q must be a plain URL path", s.Domain, i, r.Path)
		}
		if _, err := time.ParseDuration(r.TTL); err != nil {
			return fmt.Errorf("site %q: cache.rules[%d].ttl %q: %w", s.Domain, i, r.TTL, err)
		}
	}

	if s.WAF.Enabled {
		switch s.WAF.Mode {
		case "on", "detection":
		default:
			return fmt.Errorf("site %q: waf.mode %q must be on or detection", s.Domain, s.WAF.Mode)
		}
		for _, p := range s.WAF.ExcludePaths {
			if !rePath.MatchString(p) {
				return fmt.Errorf("site %q: waf.exclude_paths entry %q must be a plain URL path", s.Domain, p)
			}
		}
	}
	return nil
}

// CheckSiteCerts is the combined platform+sites check: a site using
// cert_ref=wildcard requires the platform wildcard cert paths to be set.
func CheckSiteCerts(platform Values, sites []Site) error {
	for _, s := range sites {
		if (s.TLS.CertRef == "" || s.TLS.CertRef == "wildcard") &&
			(platform.Wildcard.CertPath == "" || platform.Wildcard.KeyPath == "") {
			return fmt.Errorf("site %q uses the wildcard cert but platform wildcard cert_path/key_path is unset", s.Domain)
		}
	}
	return nil
}
