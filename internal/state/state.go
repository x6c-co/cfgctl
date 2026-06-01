// Package state persists the agent's applied state across restarts: the applied
// fleet version, the per-POP rendered hash, per-site content hashes (for
// quarantine offender-id), and the quarantined-site list. Writes are atomic
// (temp file + rename in the same dir). See DESIGN.md §8, §12.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// State is the on-disk agent state.
type State struct {
	AppliedVersion int64             `json:"applied_version"`
	RenderedHash   string            `json:"rendered_hash"`
	Sites          map[string]string `json:"sites"`       // domain -> content hash at last good apply
	Quarantined    []string          `json:"quarantined"` // domains excluded from render
}

// Load reads state from path. A missing file is not an error: it returns a zero
// State (a fresh POP has applied nothing yet).
func Load(path string) (State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return State{Sites: map[string]string{}}, nil
		}
		return State{}, fmt.Errorf("read state %s: %w", path, err)
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, fmt.Errorf("parse state %s: %w", path, err)
	}
	if s.Sites == nil {
		s.Sites = map[string]string{}
	}
	return s, nil
}

// Store writes state to path atomically (temp + rename within the dest dir, so a
// crash mid-write never leaves a torn file). The dest directory must exist.
func Store(path string, s State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after a successful rename

	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp state to %s: %w", path, err)
	}
	return nil
}
