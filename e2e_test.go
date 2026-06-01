//go:build integration

// Package main integration test: exercises the full push → rqlite → agent →
// /load pipeline against a real single-node rqlite (v10.2.0) and a mock Caddy
// admin endpoint. The push validation runs the real custom caddy adapter when
// CADDY_BIN is set. Run with:
//
//	CFGCTL_IT_RQLITED=/tmp/rqlite/rqlited \
//	CADDY_BIN=/home/levi/Projects/x6c-co/caddy/caddy-linux-amd64 \
//	go test -tags integration -run TestE2E -v .
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/x6c-co/cfgctl/internal/state"
)

// startRqlite launches a single-node rqlite on the given ports and returns its
// HTTP API URL. It is killed at test cleanup.
func startRqlite(t *testing.T, httpPort, raftPort string) string {
	t.Helper()
	bin := os.Getenv("CFGCTL_IT_RQLITED")
	if bin == "" {
		t.Skip("CFGCTL_IT_RQLITED not set; skipping e2e")
	}
	dir := t.TempDir()
	cmd := exec.Command(bin,
		"-node-id", "it"+httpPort,
		"-http-addr", "127.0.0.1:"+httpPort,
		"-raft-addr", "127.0.0.1:"+raftPort,
		filepath.Join(dir, "data"),
	)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start rqlited: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })

	url := "http://127.0.0.1:" + httpPort
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url + "/readyz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return url
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("rqlited did not become ready in time")
	return ""
}

// globalJSON / regionJSON are the shared platform fixtures.
const globalJSON = `{
	"anycast_v6":"2602:f9f4:10::1","anycast_v4":"153.76.7.1","metrics_port":2020,
	"cert_dir":"/etc/caddy","cache":{"enabled":false},
	"wildcard":{"cert_path":"/etc/caddy/wildcard.a5t.dev.crt","key_path":"/etc/caddy/wildcard.a5t.dev.key"},
	"sites":{
		"pop":{"suffix":"lg.a5t.dev"},
		"lg":{"hostname":"lg.a5t.dev","cert_path":"/etc/caddy/lg.a5t.dev.crt","key_path":"/etc/caddy/lg.a5t.dev.key"},
		"apex":{"hostname":"a5t.dev","origin":"origin.a5t.dev","origin_addr":"23.165.136.141","cert_path":"/etc/caddy/a5t.dev.crt","key_path":"/etc/caddy/a5t.dev.key"}
	}
}`
const regionJSON = `{"pop_airport":"ewr","inventory_hostname":"r2.ewr.us.v.a5t.dev","wg_mesh_v4":"10.10.16.2"}`

// mockCaddy records /load bodies. If rejectSubstr is set, any config containing
// it is rejected (HTTP 400 + an {"error":...} body) — simulating a config that
// passes the central adapt dry-run but is refused at runtime on the POP.
type mockCaddy struct {
	mu           sync.Mutex
	rejectSubstr string
	lastBody     string // last body received
	lastAccepted string // last body that was accepted (returned 200)
	loads        int
	rejects      int
}

func (m *mockCaddy) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/load", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		m.mu.Lock()
		defer m.mu.Unlock()
		m.lastBody = string(b)
		m.loads++
		if m.rejectSubstr != "" && strings.Contains(string(b), m.rejectSubstr) {
			m.rejects++
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"rejected by mock caddy"}`))
			return
		}
		m.lastAccepted = string(b)
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func run(t *testing.T, args ...string) {
	t.Helper()
	full := append([]string{"cfgctl"}, args...)
	if err := rootCommand().Run(context.Background(), full); err != nil {
		t.Fatalf("cfgctl %s: %v", strings.Join(args, " "), err)
	}
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// setupPlatform pushes global + region and returns (url, caddyArgs, dir).
func setupPlatform(t *testing.T, httpPort, raftPort string) (url string, caddyArgs []string, dir string) {
	url = startRqlite(t, httpPort, raftPort)
	dir = t.TempDir()
	if bin := os.Getenv("CADDY_BIN"); bin != "" {
		caddyArgs = []string{"--caddy-bin", bin}
	}
	gf := writeFile(t, dir, "global.json", globalJSON)
	rf := writeFile(t, dir, "region.json", regionJSON)
	run(t, append([]string{"push", "--global", gf, "--rqlite-url", url}, caddyArgs...)...)
	run(t, append([]string{"push", "--region", "ewr", "--overrides", rf, "--rqlite-url", url}, caddyArgs...)...)
	return url, caddyArgs, dir
}

func TestE2E(t *testing.T) {
	url, caddyArgs, dir := setupPlatform(t, "14001", "14002")
	mc := &mockCaddy{}
	srv := httptest.NewServer(mc.handler())
	defer srv.Close()

	run(t, append([]string{"site", "set", "api.a5t.dev", "--upstream", "10.0.0.5:8443", "--scheme", "https", "--no-verify-upstream", "--rqlite-url", url}, caddyArgs...)...)

	statePath := filepath.Join(dir, "state.json")
	run(t, "agent", "--once", "--region", "ewr", "--rqlite-url", url, "--caddy-admin", srv.URL, "--state-path", statePath, "--log-level", "warn")

	mc.mu.Lock()
	body, loads := mc.lastAccepted, mc.loads
	mc.mu.Unlock()
	if loads != 1 {
		t.Fatalf("expected 1 /load, got %d", loads)
	}
	for _, want := range []string{"a5t.dev {", "api.a5t.dev {", "reverse_proxy https://10.0.0.5:8443", "tls_insecure_skip_verify", "http://10.10.16.2:2020 {"} {
		if !strings.Contains(body, want) {
			t.Errorf("applied config missing %q\n---\n%s", want, body)
		}
	}

	st, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.AppliedVersion == 0 {
		t.Fatalf("agent did not persist an applied version: %+v", st)
	}
	if _, ok := st.Sites["api.a5t.dev"]; !ok {
		t.Errorf("state missing per-site hash for api.a5t.dev: %+v", st.Sites)
	}

	fmt.Println("=== re-running identical site set (expect no-op) ===")
	run(t, append([]string{"site", "set", "api.a5t.dev", "--upstream", "10.0.0.5:8443", "--scheme", "https", "--no-verify-upstream", "--rqlite-url", url}, caddyArgs...)...)
}

// TestE2EQuarantine verifies the agent applies a good site and quarantines a site
// the (mock) Caddy refuses at runtime — without dropping the good one. The bad
// site passes the central adapt dry-run (it is valid Caddyfile); only the mock's
// /load rejects any config containing it, modelling a runtime-only failure.
func TestE2EQuarantine(t *testing.T) {
	url, caddyArgs, dir := setupPlatform(t, "14011", "14021")
	mc := &mockCaddy{rejectSubstr: "bad.a5t.dev"}
	srv := httptest.NewServer(mc.handler())
	defer srv.Close()

	run(t, append([]string{"site", "set", "api.a5t.dev", "--upstream", "10.0.0.5:8443", "--scheme", "https", "--rqlite-url", url}, caddyArgs...)...)
	run(t, append([]string{"site", "set", "bad.a5t.dev", "--upstream", "10.0.0.9:80", "--scheme", "http", "--rqlite-url", url}, caddyArgs...)...)

	statePath := filepath.Join(dir, "state.json")
	run(t, "agent", "--once", "--region", "ewr", "--rqlite-url", url, "--caddy-admin", srv.URL, "--state-path", statePath, "--log-level", "warn")

	mc.mu.Lock()
	accepted, rejects := mc.lastAccepted, mc.rejects
	mc.mu.Unlock()

	if rejects == 0 {
		t.Fatalf("expected the mock to reject at least one config containing bad.a5t.dev")
	}
	if !strings.Contains(accepted, "api.a5t.dev {") {
		t.Errorf("good site api.a5t.dev was NOT applied:\n%s", accepted)
	}
	if strings.Contains(accepted, "bad.a5t.dev {") {
		t.Errorf("bad site should have been quarantined but appears in the applied config:\n%s", accepted)
	}

	st, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Sites["api.a5t.dev"]; !ok {
		t.Errorf("good site not recorded as applied: %+v", st.Sites)
	}
	gotQ := strings.Join(st.Quarantined, ",")
	if gotQ != "bad.a5t.dev" {
		t.Errorf("expected quarantined=[bad.a5t.dev], got [%s]", gotQ)
	}
}
