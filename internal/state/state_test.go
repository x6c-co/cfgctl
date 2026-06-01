package state

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadMissingReturnsZero(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatalf("Load missing: %v", err)
	}
	if s.AppliedVersion != 0 || s.RenderedHash != "" || len(s.Sites) != 0 {
		t.Fatalf("expected zero state, got %+v", s)
	}
}

func TestStoreLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	want := State{
		AppliedVersion: 42,
		RenderedHash:   "abc",
		Sites:          map[string]string{"api.a5t.dev": "h1", "taskd.sh": "h2"},
		Quarantined:    []string{"bad.a5t.dev"},
	}
	if err := Store(path, want); err != nil {
		t.Fatalf("Store: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", got, want)
	}
}
