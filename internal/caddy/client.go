// Package caddy applies config to a local Caddy: POST /load (text/caddyfile) for
// the agent, and an `adapt` shell-out for the push dry-run. See DESIGN.md §5/§8.
package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

// Client POSTs Caddyfiles to a local Caddy admin endpoint.
type Client struct {
	admin string
	http  *http.Client
}

// New returns a client for adminURL (e.g. http://localhost:2019).
func New(adminURL string) *Client {
	return &Client{
		admin: strings.TrimRight(adminURL, "/"),
		http:  &http.Client{Timeout: 30 * time.Second},
	}
}

// ErrRejected wraps a config rejection (Caddy kept the previous config). Callers
// treat it as a hard apply failure (metrics + quarantine), distinct from a
// transport error.
type ErrRejected struct{ Msg string }

func (e *ErrRejected) Error() string { return "caddy /load rejected config: " + e.Msg }

// Load POSTs a Caddyfile to /load. It returns nil only on a genuine success.
//
// Critically (DESIGN.md §8, caddy #7246): a 2xx status is NOT sufficient — on
// base v2.11.3 a rejected config returns HTTP 200 when the adapter also emitted a
// warning, with a body of a warnings array followed by a trailing {"error":…}
// object. Load therefore decodes the response body and treats the presence of any
// {"error":…} object as a rejection regardless of status.
func (c *Client) Load(ctx context.Context, caddyfile string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.admin+"/load", strings.NewReader(caddyfile))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/caddyfile")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("caddy /load request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read /load response: %w", err)
	}
	return interpretLoad(resp.StatusCode, body)
}

// interpretLoad applies the body-over-status rule. Exported-for-test via the
// package test; kept unexported here.
func interpretLoad(status int, body []byte) error {
	if msg := errorInBody(body); msg != "" {
		return &ErrRejected{Msg: msg}
	}
	if status < 200 || status >= 300 {
		return &ErrRejected{Msg: fmt.Sprintf("HTTP %d: %s", status, truncate(body))}
	}
	return nil
}

// errorInBody scans a (possibly multi-value, concatenated) JSON body for any
// object carrying a non-empty "error" field, and returns it. Warning objects use
// "message"/"file", not "error", so they are ignored.
func errorInBody(body []byte) string {
	dec := json.NewDecoder(bytes.NewReader(body))
	var found string
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			break // EOF or trailing junk: stop scanning
		}
		t := bytes.TrimSpace(raw)
		if len(t) == 0 || t[0] != '{' {
			continue // arrays (warnings) and scalars are not errors
		}
		var obj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(t, &obj) == nil && obj.Error != "" {
			found = obj.Error
		}
	}
	return found
}

// Adapt runs the push dry-run: `caddy adapt --adapter caddyfile --config -` over
// the Caddyfile on stdin, using the deployed custom binary at binPath. The
// `--config -` (stdin) is required — a bare `caddy adapt` ignores stdin and reads
// an adjacent Caddyfile (DESIGN.md §5). Returns the adapter's stderr on failure.
func Adapt(ctx context.Context, binPath, caddyfile string) error {
	cmd := exec.CommandContext(ctx, binPath, "adapt", "--adapter", "caddyfile", "--config", "-")
	cmd.Stdin = strings.NewReader(caddyfile)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if _, err := cmd.Output(); err != nil {
		return fmt.Errorf("caddy adapt rejected the config: %w\n%s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func truncate(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
