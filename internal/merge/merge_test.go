package merge

import (
	"reflect"
	"testing"
)

func TestDeepMergeRecursesObjectsReplacesScalars(t *testing.T) {
	base := map[string]any{
		"cache":     map[string]any{"backend": "redis", "ttl": "120s"},
		"anycast":   "::1",
		"resolvers": []any{"1.1.1.1"},
	}
	over := map[string]any{
		"cache":       map[string]any{"backend": "otter"}, // recurse: keep ttl, replace backend
		"pop_airport": "ewr",                              // region-only key: add
		"resolvers":   []any{"8.8.8.8"},                   // array: replace wholesale
	}
	got, err := DeepMerge(base, over)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"cache":       map[string]any{"backend": "otter", "ttl": "120s"},
		"anycast":     "::1",
		"pop_airport": "ewr",
		"resolvers":   []any{"8.8.8.8"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("merge mismatch:\n got %#v\nwant %#v", got, want)
	}
	// inputs untouched.
	if base["cache"].(map[string]any)["backend"] != "redis" {
		t.Fatal("DeepMerge mutated base")
	}
}

func TestDeepMergeTypeMismatchErrors(t *testing.T) {
	base := map[string]any{"cache": map[string]any{"backend": "redis"}}
	over := map[string]any{"cache": "oops-a-scalar"}
	if _, err := DeepMerge(base, over); err == nil {
		t.Fatal("expected type-mismatch error, got nil")
	}
}
