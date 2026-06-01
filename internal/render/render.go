package render

import (
	"bytes"
	_ "embed"
	"fmt"
	"path/filepath"
	"strings"
	"text/template"
)

//go:embed caddyfile.tmpl
var caddyfileTmpl string

// DefaultCertDir is where named (non-wildcard) certs are resolved when
// Values.CertDir is unset.
const DefaultCertDir = "/etc/caddy"

// tmpl is parsed once at init; a parse error here is a programming error (the
// template is embedded and tested), so it panics rather than returning an error.
var tmpl = template.Must(template.New("caddyfile").Funcs(template.FuncMap{
	"join": strings.Join,
}).Parse(caddyfileTmpl))

// siteView is the per-tenant-site data handed to the template, with cert paths
// already resolved from CertRef so the template carries no resolution logic.
type siteView struct {
	HostLine string // hostnames joined by ", "
	CertPath string
	KeyPath  string
	Upstream Upstream
	Cache    SiteCache
	WAF      SiteWAF
}

// tmplData is the root object passed to the template.
type tmplData struct {
	Platform Values
	Sites    []siteView
	AnyWAF   bool // true if any site enables the WAF (gates `order coraza_waf first`)
}

// Render produces the complete Caddyfile for one POP from the merged platform
// values and the enabled tenant sites. Callers MUST have validated platform and
// each site (Values.Validate / Site.Validate) first; Render assumes valid input
// and does not re-validate (the agent and push both validate up front — see
// DESIGN.md §2). It returns an error only on a template-execution failure, which
// indicates a bug.
func Render(platform Values, sites []Site) (string, error) {
	views := make([]siteView, 0, len(sites))
	for _, s := range sites {
		cert, key := s.resolveCert(platform)
		views = append(views, siteView{
			HostLine: strings.Join(s.Hostnames, ", "),
			CertPath: cert,
			KeyPath:  key,
			Upstream: s.Upstream,
			Cache:    s.Cache,
			WAF:      s.WAF,
		})
	}

	anyWAF := false
	for _, s := range sites {
		if s.WAF.Enabled {
			anyWAF = true
			break
		}
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, tmplData{Platform: platform, Sites: views, AnyWAF: anyWAF}); err != nil {
		return "", fmt.Errorf("render caddyfile: %w", err)
	}
	out := buf.String()
	// Guarantee a trailing newline: a missing one makes `caddy adapt` flag the
	// config "not formatted", which on base v2.11.3 can make /load return 200 on
	// a rejected config (caddy #7246). See DESIGN.md §8.
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	return out, nil
}

// resolveCert maps a site's CertRef to (certPath, keyPath). "wildcard" uses the
// global wildcard cert; any other ref is a basename under CertDir as
// <ref>.crt / <ref>.key. Validate() guarantees ref is "wildcard" or a safe
// basename, so no path traversal reaches here.
func (s Site) resolveCert(platform Values) (cert, key string) {
	if s.TLS.CertRef == "" || s.TLS.CertRef == "wildcard" {
		return platform.Wildcard.CertPath, platform.Wildcard.KeyPath
	}
	dir := platform.CertDir
	if dir == "" {
		dir = DefaultCertDir
	}
	return filepath.Join(dir, s.TLS.CertRef+".crt"), filepath.Join(dir, s.TLS.CertRef+".key")
}
