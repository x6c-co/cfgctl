// Package render turns the merged platform values plus the enabled tenant site
// rows into a single Caddyfile, using a go:embed'd template. The rendered
// Caddyfile is what the agent POSTs to Caddy's /load endpoint (text/caddyfile).
//
// Two input shapes:
//   - Values: the fleet-wide platform config merged with this POP's region
//     overrides (global ⊕ region). Drives the global options block and the three
//     platform sites (per-POP, anycast lg, apex).
//   - Site: one tenant reverse-proxy domain (a caddy_config_site row).
//
// See DESIGN.md §1, §2, §5.
package render

// Values is the merged platform config (global values_data ⊕ region
// overrides_data) used to render the global options block and the platform
// sites. Region identity fields (PopAirport/InventoryHostname/WGMeshV4) are
// added by the region row; the rest come from global.
type Values struct {
	// Identity — from the region row.
	PopAirport        string `json:"pop_airport"`
	InventoryHostname string `json:"inventory_hostname"`
	WGMeshV4          string `json:"wg_mesh_v4"`

	// Global platform config.
	AnycastV6   string        `json:"anycast_v6"`
	AnycastV4   string        `json:"anycast_v4"`
	MetricsPort int           `json:"metrics_port"`
	CertDir     string        `json:"cert_dir"` // where named certs live; default /etc/caddy
	Cache       Cache         `json:"cache"`
	Wildcard    CertPair      `json:"wildcard"` // the *.a5t.dev wildcard cert paths
	Sites       PlatformSites `json:"sites"`
}

// Cache is the global Souin cache-handler config. Backend may be overridden
// per-region (e.g. "otter" on a non-amd64 POP).
type Cache struct {
	Enabled             bool   `json:"enabled"`
	Backend             string `json:"backend"` // "redis" | "otter"
	Name                string `json:"name"`
	Mode                string `json:"mode"`
	TTL                 string `json:"ttl"`
	DefaultCacheControl string `json:"default_cache_control"`
	RedisURL            string `json:"redis_url"`
}

// CertPair is a cert/key path pair.
type CertPair struct {
	CertPath string `json:"cert_path"`
	KeyPath  string `json:"key_path"`
}

// PlatformSites are the three fixed, fleet-defining sites.
type PlatformSites struct {
	Pop  PopSite     `json:"pop"`
	LG   AnycastSite `json:"lg"`
	Apex ApexSite    `json:"apex"`
}

// PopSite is the per-POP single-box site (<airport>.<suffix>). When CertPath is
// set it serves the centrally-issued, DISTRIBUTED *.<suffix> wildcard (e.g.
// *.lg.a5t.dev) so no POP self-issues a cert; when empty it falls back to
// automatic HTTPS (TLS-ALPN-01). See DESIGN.md §4.
type PopSite struct {
	Suffix   string `json:"suffix"`    // e.g. "lg.a5t.dev" -> <airport>.lg.a5t.dev
	CertPath string `json:"cert_path"` // distributed *.<suffix> wildcard; empty -> automatic HTTPS
	KeyPath  string `json:"key_path"`
}

// AnycastSite is an anycast-bound site served with a static (knit) cert.
type AnycastSite struct {
	Hostname string `json:"hostname"`
	CertPath string `json:"cert_path"`
	KeyPath  string `json:"key_path"`
}

// ApexSite is the anycast apex reverse proxy to the off-fleet origin.
type ApexSite struct {
	Hostname   string `json:"hostname"`
	Origin     string `json:"origin"`      // SNI/Host name, e.g. origin.a5t.dev
	OriginAddr string `json:"origin_addr"` // dial IP[:port]
	CertPath   string `json:"cert_path"`
	KeyPath    string `json:"key_path"`
}

// Site is one tenant reverse-proxy domain (a caddy_config_site row's
// config_data). Domain is the row key, set by the caller, not unmarshalled.
type Site struct {
	Domain    string    `json:"-"`
	Hostnames []string  `json:"hostnames"`
	Upstream  Upstream  `json:"upstream"`
	TLS       SiteTLS   `json:"tls"`
	Cache     SiteCache `json:"cache"`
	WAF       SiteWAF   `json:"waf"`
}

// Upstream is the reverse-proxy target.
type Upstream struct {
	Address           string `json:"address"`             // host:port
	Scheme            string `json:"scheme"`              // "http" | "https"
	VerifyUpstreamTLS bool   `json:"verify_upstream_tls"` // https: verify origin cert
	TLSServerName     string `json:"tls_server_name"`     // optional SNI/validation name
}

// SiteTLS selects the cert for the site. CertRef "wildcard" uses the global
// wildcard; any other value is a cert basename resolved under Values.CertDir.
type SiteTLS struct {
	CertRef string `json:"cert_ref"`
}

// SiteCache is per-site edge-cache policy. Enabled adds the `cache` directive;
// v1 caches the whole site per the global cache block (per-path Rules is a
// documented follow-up — see render.go).
type SiteCache struct {
	Enabled bool        `json:"enabled"`
	Rules   []CacheRule `json:"rules"`
}

// CacheRule is a per-path cache directive (path matcher + ttl).
type CacheRule struct {
	Path string `json:"path"`
	TTL  string `json:"ttl"`
}

// SiteWAF is per-site Coraza WAF policy.
type SiteWAF struct {
	Enabled      bool     `json:"enabled"`
	Mode         string   `json:"mode"` // "detection" (DetectionOnly) | "on"
	ExcludePaths []string `json:"exclude_paths"`
}
