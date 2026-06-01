// Package rqlite is a small HTTP client for the rqlite data API (v8+): reads via
// /db/query with read-consistency level=none against the local node, writes via
// /db/execute?transaction (the statement array committed as one Raft entry). It
// also holds cfgctl's schema and typed row reads. See DESIGN.md §8/§9.
package rqlite

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to one rqlite node's HTTP API (typically the localhost node).
type Client struct {
	base string
	http *http.Client
}

// New returns a client for baseURL (e.g. http://127.0.0.1:4001).
func New(baseURL string) *Client {
	return &Client{
		base: strings.TrimRight(baseURL, "/"),
		http: &http.Client{Timeout: 15 * time.Second},
	}
}

// Statement is one SQL statement with positional (?) parameters.
type Statement struct {
	SQL  string
	Args []any
}

// S builds a Statement.
func S(sql string, args ...any) Statement { return Statement{SQL: sql, Args: args} }

// QueryResult is one statement's read result.
type QueryResult struct {
	Columns []string `json:"columns"`
	Types   []string `json:"types"`
	Values  [][]any  `json:"values"`
	Error   string   `json:"error"`
}

// ExecResult is one statement's write result.
type ExecResult struct {
	LastInsertID int64  `json:"last_insert_id"`
	RowsAffected int64  `json:"rows_affected"`
	Error        string `json:"error"`
}

type queryResponse struct {
	Results []QueryResult `json:"results"`
	Error   string        `json:"error"`
}

type execResponse struct {
	Results []ExecResult `json:"results"`
	Error   string       `json:"error"`
}

// encodeStatements renders statements as rqlite's array-of-arrays request body:
// each statement is ["SQL", arg1, arg2, ...].
func encodeStatements(stmts []Statement) ([]byte, error) {
	body := make([][]any, len(stmts))
	for i, s := range stmts {
		row := make([]any, 0, len(s.Args)+1)
		row = append(row, s.SQL)
		row = append(row, s.Args...)
		body[i] = row
	}
	return json.Marshal(body)
}

func (c *Client) post(ctx context.Context, path, rawQuery string, stmts []Statement) ([]byte, error) {
	body, err := encodeStatements(stmts)
	if err != nil {
		return nil, fmt.Errorf("encode statements: %w", err)
	}
	u := c.base + path
	if rawQuery != "" {
		u += "?" + rawQuery
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("rqlite request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	rb, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read rqlite response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rqlite %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	return rb, nil
}

// Query runs read statements at the given consistency level (e.g. "none").
func (c *Client) Query(ctx context.Context, level string, stmts ...Statement) ([]QueryResult, error) {
	q := url.Values{}
	if level != "" {
		q.Set("level", level)
	}
	rb, err := c.post(ctx, "/db/query", q.Encode(), stmts)
	if err != nil {
		return nil, err
	}
	var qr queryResponse
	dec := json.NewDecoder(bytes.NewReader(rb))
	dec.UseNumber() // keep INTEGER columns exact (version), not float64
	if err := dec.Decode(&qr); err != nil {
		return nil, fmt.Errorf("decode query response: %w (%s)", err, truncate(rb))
	}
	if qr.Error != "" {
		return nil, fmt.Errorf("rqlite query error: %s", qr.Error)
	}
	for i, r := range qr.Results {
		if r.Error != "" {
			return nil, fmt.Errorf("rqlite query statement %d error: %s", i, r.Error)
		}
	}
	return qr.Results, nil
}

// Execute runs write statements. When transaction is true they are wrapped in a
// single server-side BEGIN/COMMIT (one Raft entry). Per-statement results are
// returned so callers can inspect rows_affected (used for the meta CAS guard).
func (c *Client) Execute(ctx context.Context, transaction bool, stmts ...Statement) ([]ExecResult, error) {
	// Build the raw query directly: rqlite expects the valueless flag
	// "?transaction", which url.Values would render as "transaction=".
	raw := ""
	if transaction {
		raw = "transaction"
	}
	rb, err := c.post(ctx, "/db/execute", raw, stmts)
	if err != nil {
		return nil, err
	}
	var er execResponse
	dec := json.NewDecoder(bytes.NewReader(rb))
	dec.UseNumber()
	if err := dec.Decode(&er); err != nil {
		return nil, fmt.Errorf("decode execute response: %w (%s)", err, truncate(rb))
	}
	if er.Error != "" {
		return nil, fmt.Errorf("rqlite execute error: %s", er.Error)
	}
	for i, r := range er.Results {
		if r.Error != "" {
			return nil, fmt.Errorf("rqlite execute statement %d error: %s", i, r.Error)
		}
	}
	return er.Results, nil
}

func truncate(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
