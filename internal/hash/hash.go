// Package hash provides the canonicalization and SHA-256 digests cfgctl uses:
// the per-POP rendered hash (apply-idempotency), the per-site content hash
// (quarantine offender-id), and the fleet content hash (push no-op detection).
// See DESIGN.md §6.
package hash

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

// Canon returns a deterministic canonical JSON encoding of b: object keys sorted
// recursively, numbers preserved exactly (json.Number via UseNumber, so large
// int64s are not rounded through float64 — DESIGN.md §6). Byte-identical inputs
// (modulo key order / whitespace) produce identical output.
func Canon(b []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("canon decode: %w", err)
	}
	out, err := json.Marshal(v) // marshals map keys in sorted order
	if err != nil {
		return nil, fmt.Errorf("canon marshal: %w", err)
	}
	return out, nil
}

// Sum returns the hex SHA-256 of b.
func Sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// SumString returns the hex SHA-256 of s (used for the per-POP rendered hash).
func SumString(s string) string { return Sum([]byte(s)) }

// SiteRow is one tenant site for the fleet content hash.
type SiteRow struct {
	Domain  string
	Enabled bool
	Data    []byte // raw config_data JSON
}

// RegionRow is one region for the fleet content hash.
type RegionRow struct {
	Region string
	Data   []byte // raw overrides_data JSON
}

// FleetContentHash computes the fleet content hash over the entire intended
// CONTENT — global values, all regions, all sites — with NO version integers
// (folding versions in would defeat push no-op detection; DESIGN.md §6b). Rows
// are ordered by key for determinism and each data blob is canonicalized.
func FleetContentHash(globalData []byte, regions []RegionRow, sites []SiteRow) (string, error) {
	h := sha256.New()
	sep := []byte{0x00}

	cg, err := Canon(globalData)
	if err != nil {
		return "", fmt.Errorf("global: %w", err)
	}
	h.Write(cg)

	rs := append([]RegionRow(nil), regions...)
	sort.Slice(rs, func(i, j int) bool { return rs[i].Region < rs[j].Region })
	for _, r := range rs {
		cd, err := Canon(r.Data)
		if err != nil {
			return "", fmt.Errorf("region %q: %w", r.Region, err)
		}
		h.Write(sep)
		h.Write([]byte(r.Region))
		h.Write(sep)
		h.Write(cd)
	}

	ss := append([]SiteRow(nil), sites...)
	sort.Slice(ss, func(i, j int) bool { return ss[i].Domain < ss[j].Domain })
	for _, s := range ss {
		cd, err := Canon(s.Data)
		if err != nil {
			return "", fmt.Errorf("site %q: %w", s.Domain, err)
		}
		h.Write(sep)
		h.Write([]byte(s.Domain))
		h.Write(sep)
		if s.Enabled {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
		h.Write(sep)
		h.Write(cd)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
