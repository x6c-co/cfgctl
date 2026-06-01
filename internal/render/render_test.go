package render

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// sampleValues mirrors the live a5t platform config (DESIGN.md §1a), merged with
// the r2.ewr region overrides.
func sampleValues() Values {
	return Values{
		PopAirport:        "ewr",
		InventoryHostname: "r2.ewr.us.v.a5t.dev",
		WGMeshV4:          "10.10.16.2",
		AnycastV6:         "2602:f9f4:10::1",
		AnycastV4:         "153.76.7.1",
		MetricsPort:       2020,
		CertDir:           "/etc/caddy",
		Cache: Cache{
			Enabled: true, Backend: "redis", Name: "a5t", Mode: "bypass_request",
			TTL: "120s", DefaultCacheControl: "public, max-age=120", RedisURL: "127.0.0.1:6380",
		},
		Wildcard: CertPair{CertPath: "/etc/caddy/wildcard.a5t.dev.crt", KeyPath: "/etc/caddy/wildcard.a5t.dev.key"},
		Sites: PlatformSites{
			Pop:  PopSite{Suffix: "lg.a5t.dev", CertPath: "/etc/caddy/wildcard.lg.a5t.dev.crt", KeyPath: "/etc/caddy/wildcard.lg.a5t.dev.key"},
			LG:   AnycastSite{Hostname: "lg.a5t.dev", CertPath: "/etc/caddy/lg.a5t.dev.crt", KeyPath: "/etc/caddy/lg.a5t.dev.key"},
			Apex: ApexSite{Hostname: "a5t.dev", Origin: "origin.a5t.dev", OriginAddr: "23.165.136.141", CertPath: "/etc/caddy/a5t.dev.crt", KeyPath: "/etc/caddy/a5t.dev.key"},
		},
	}
}

func sampleSites() []Site {
	return []Site{
		{ // plain proxy, wildcard cert, upstream TLS verify off
			Domain:    "api.a5t.dev",
			Hostnames: []string{"api.a5t.dev"},
			Upstream:  Upstream{Address: "10.0.0.5:8443", Scheme: "https", VerifyUpstreamTLS: false},
			TLS:       SiteTLS{CertRef: "wildcard"},
		},
		{ // external domain, named cert, per-path cache, WAF detection with excludes
			Domain:    "taskd.sh",
			Hostnames: []string{"taskd.sh", "www.taskd.sh"},
			Upstream:  Upstream{Address: "10.0.0.9:80", Scheme: "http"},
			TLS:       SiteTLS{CertRef: "taskd.sh"},
			Cache:     SiteCache{Enabled: true, Rules: []CacheRule{{Path: "/static/*", TTL: "300s"}}},
			WAF:       SiteWAF{Enabled: true, Mode: "detection", ExcludePaths: []string{"/stream/*"}},
		},
	}
}

func TestRenderValidatesAndContainsKeyDirectives(t *testing.T) {
	v := sampleValues()
	if err := v.Validate(); err != nil {
		t.Fatalf("platform Validate: %v", err)
	}
	sites := sampleSites()
	for _, s := range sites {
		if err := s.Validate(); err != nil {
			t.Fatalf("site %q Validate: %v", s.Domain, err)
		}
	}
	if err := CheckSiteCerts(v, sites); err != nil {
		t.Fatalf("CheckSiteCerts: %v", err)
	}

	out, err := Render(v, sites)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.HasSuffix(out, "\n") {
		t.Errorf("render output must end with a newline")
	}
	for _, want := range []string{
		"\tmetrics\n",
		"ewr.lg.a5t.dev {",
		"tls /etc/caddy/wildcard.lg.a5t.dev.crt /etc/caddy/wildcard.lg.a5t.dev.key",
		"X-Served-By \"ewr\"",
		"tls /etc/caddy/wildcard.a5t.dev.crt /etc/caddy/wildcard.a5t.dev.key",
		"reverse_proxy https://10.0.0.5:8443",
		"tls_insecure_skip_verify",
		"tls /etc/caddy/taskd.sh.crt /etc/caddy/taskd.sh.key",
		"order coraza_waf first",
		"@waf_protected not path /stream/*", // WAF exclude is rendered (review fold-in)
		"coraza_waf @waf_protected {",
		"@cache0 path /static/*", // per-path cache rule rendered (review fold-in)
		"cache @cache0 {",
		"ttl 300s",
		"http://10.10.16.2:2020 {",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered config missing %q\n---\n%s", want, out)
		}
	}
	// per-POP block carries the distributed *.lg wildcard cert (no per-POP ACME).
	// The "ewr.lg.a5t.dev {" want above already confirms the router FQDN is gone
	// from the host line (the old "ewr.lg.a5t.dev, r2…" form would not match it).
	popBlock := out[strings.Index(out, "ewr.lg.a5t.dev"):]
	popBlock = popBlock[:strings.Index(popBlock, "}")]
	if !strings.Contains(popBlock, "tls /etc/caddy/wildcard.lg.a5t.dev.crt") {
		t.Errorf("per-POP block must carry the distributed wildcard tls cert:\n%s", popBlock)
	}
}

// adapt runs `caddy adapt --adapter caddyfile --config -` (the push dry-run,
// DESIGN.md §5/§10) over the given Caddyfile and returns any error + stderr.
func adapt(bin, cfg string) (string, error) {
	cmd := exec.Command(bin, "adapt", "--adapter", "caddyfile", "--config", "-")
	cmd.Stdin = strings.NewReader(cfg)
	stderr := &strings.Builder{}
	cmd.Stderr = stderr
	_, err := cmd.Output()
	return stderr.String(), err
}

// caddyHasCoraza reports whether the binary registers the coraza WAF directive.
func caddyHasCoraza(bin string) bool {
	out, err := exec.Command(bin, "list-modules").Output()
	return err == nil && strings.Contains(string(out), "http.handlers.waf")
}

// wafFreeSites is sampleSites with WAF off, so the config adapts on any custom
// binary (cache + desec + redis), including pre-Coraza builds.
func wafFreeSites() []Site {
	sites := sampleSites()
	for i := range sites {
		sites[i].WAF = SiteWAF{}
	}
	return sites
}

// TestRenderAdaptsWithRealCaddy validates the WAF-free render (platform + cache +
// proxy) against the real custom caddy adapter. Set CADDY_BIN to run it.
func TestRenderAdaptsWithRealCaddy(t *testing.T) {
	bin := os.Getenv("CADDY_BIN")
	if bin == "" {
		t.Skip("CADDY_BIN not set; skipping real-adapter validation")
	}
	out, err := Render(sampleValues(), wafFreeSites())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if stderr, err := adapt(bin, out); err != nil {
		t.Fatalf("caddy adapt rejected the rendered config: %v\nstderr:\n%s\n---rendered---\n%s", err, stderr, out)
	}
}

// TestRenderWAFAdaptsIfAvailable validates the WAF render only when CADDY_BIN
// registers Coraza; otherwise it skips (the local dev binary may predate the WAF
// build — CI must run this against the coraza-enabled fleet binary).
func TestRenderWAFAdaptsIfAvailable(t *testing.T) {
	bin := os.Getenv("CADDY_BIN")
	if bin == "" {
		t.Skip("CADDY_BIN not set")
	}
	if !caddyHasCoraza(bin) {
		t.Skip("CADDY_BIN lacks the Coraza WAF module (http.handlers.waf); skipping WAF adapt validation")
	}
	out, err := Render(sampleValues(), sampleSites()) // sampleSites enables WAF on taskd.sh
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if stderr, err := adapt(bin, out); err != nil {
		t.Fatalf("caddy adapt rejected the WAF render: %v\nstderr:\n%s\n---rendered---\n%s", err, stderr, out)
	}
}
