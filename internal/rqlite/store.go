package rqlite

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
)

// DDL is the cfgctl schema (DESIGN.md §1). Idempotent; coexists with other
// cluster state via the caddy_config_ prefix.
var DDL = []string{
	`CREATE TABLE IF NOT EXISTS caddy_config_global (
		id          INTEGER PRIMARY KEY CHECK (id = 1),
		version     INTEGER NOT NULL,
		values_data TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS caddy_config_region (
		region         TEXT PRIMARY KEY,
		version        INTEGER NOT NULL,
		overrides_data TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS caddy_config_site (
		domain      TEXT PRIMARY KEY,
		version     INTEGER NOT NULL,
		enabled     INTEGER NOT NULL DEFAULT 1,
		config_data TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS caddy_config_meta (
		id      INTEGER PRIMARY KEY CHECK (id = 1),
		version INTEGER NOT NULL,
		hash    TEXT NOT NULL
	)`,
}

// RegionRow is a caddy_config_region row.
type RegionRow struct {
	Region string
	Data   string // overrides_data
}

// SiteRow is a caddy_config_site row.
type SiteRow struct {
	Domain  string
	Enabled bool
	Data    string // config_data
}

// EnsureSchema creates the cfgctl tables if absent (one transaction).
func (c *Client) EnsureSchema(ctx context.Context) error {
	stmts := make([]Statement, len(DDL))
	for i, q := range DDL {
		stmts[i] = S(q)
	}
	_, err := c.Execute(ctx, true, stmts...)
	return err
}

// Meta is the caddy_config_meta marker.
type Meta struct {
	Version int64
	Hash    string
	Exists  bool
}

// ReadMeta reads the fleet marker (level=none).
func (c *Client) ReadMeta(ctx context.Context) (Meta, error) {
	res, err := c.Query(ctx, "none", S("SELECT version, hash FROM caddy_config_meta WHERE id = 1"))
	if err != nil {
		return Meta{}, err
	}
	rows := firstRows(res)
	if len(rows) == 0 {
		return Meta{Exists: false}, nil
	}
	v, err := asInt64(rows[0][0])
	if err != nil {
		return Meta{}, fmt.Errorf("meta.version: %w", err)
	}
	return Meta{Version: v, Hash: asString(rows[0][1]), Exists: true}, nil
}

// ReadGlobal reads caddy_config_global.values_data (level=none).
func (c *Client) ReadGlobal(ctx context.Context) (data string, exists bool, err error) {
	res, err := c.Query(ctx, "none", S("SELECT values_data FROM caddy_config_global WHERE id = 1"))
	if err != nil {
		return "", false, err
	}
	rows := firstRows(res)
	if len(rows) == 0 {
		return "", false, nil
	}
	return asString(rows[0][0]), true, nil
}

// ReadRegion reads one region's overrides_data (level=none).
func (c *Client) ReadRegion(ctx context.Context, region string) (data string, exists bool, err error) {
	res, err := c.Query(ctx, "none", S("SELECT overrides_data FROM caddy_config_region WHERE region = ?", region))
	if err != nil {
		return "", false, err
	}
	rows := firstRows(res)
	if len(rows) == 0 {
		return "", false, nil
	}
	return asString(rows[0][0]), true, nil
}

// ReadAllRegions reads every region row (for the fleet content hash on push).
func (c *Client) ReadAllRegions(ctx context.Context) ([]RegionRow, error) {
	res, err := c.Query(ctx, "none", S("SELECT region, overrides_data FROM caddy_config_region"))
	if err != nil {
		return nil, err
	}
	var out []RegionRow
	for _, r := range firstRows(res) {
		out = append(out, RegionRow{Region: asString(r[0]), Data: asString(r[1])})
	}
	return out, nil
}

// ReadEnabledSites reads enabled tenant sites (for the agent's render).
func (c *Client) ReadEnabledSites(ctx context.Context) ([]SiteRow, error) {
	return c.readSites(ctx, "SELECT domain, enabled, config_data FROM caddy_config_site WHERE enabled = 1")
}

// ReadAllSites reads every tenant site (for the fleet content hash on push).
func (c *Client) ReadAllSites(ctx context.Context) ([]SiteRow, error) {
	return c.readSites(ctx, "SELECT domain, enabled, config_data FROM caddy_config_site")
}

func (c *Client) readSites(ctx context.Context, q string) ([]SiteRow, error) {
	res, err := c.Query(ctx, "none", S(q))
	if err != nil {
		return nil, err
	}
	var out []SiteRow
	for _, r := range firstRows(res) {
		en, _ := asInt64(r[1])
		out = append(out, SiteRow{Domain: asString(r[0]), Enabled: en != 0, Data: asString(r[2])})
	}
	return out, nil
}

func firstRows(res []QueryResult) [][]any {
	if len(res) == 0 {
		return nil
	}
	return res[0].Values
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func asInt64(v any) (int64, error) {
	switch t := v.(type) {
	case json.Number:
		return t.Int64()
	case float64:
		return int64(t), nil
	case string:
		return strconv.ParseInt(t, 10, 64)
	case nil:
		return 0, fmt.Errorf("nil integer")
	default:
		return 0, fmt.Errorf("unexpected integer type %T", v)
	}
}
