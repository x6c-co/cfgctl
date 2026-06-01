// Package merge implements the global ⊕ region deep-merge (DESIGN.md §3/§6):
// objects merge recursively, scalars and arrays replace wholesale (region wins),
// region-only keys are added, and an object-vs-scalar type mismatch at a key is a
// hard error. Region cannot delete a global key (no null-tombstones in v1).
package merge

import "fmt"

// DeepMerge returns base with override applied. Neither input is mutated.
func DeepMerge(base, override map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(base)+len(override))
	for k, v := range base {
		out[k] = clone(v)
	}
	for k, ov := range override {
		bv, exists := out[k]
		if !exists {
			out[k] = clone(ov)
			continue
		}
		bm, bIsMap := bv.(map[string]any)
		om, oIsMap := ov.(map[string]any)
		switch {
		case bIsMap && oIsMap:
			merged, err := DeepMerge(bm, om)
			if err != nil {
				return nil, fmt.Errorf("under key %q: %w", k, err)
			}
			out[k] = merged
		case bIsMap != oIsMap:
			return nil, fmt.Errorf("key %q: type mismatch (object vs scalar/array) between global and region", k)
		default:
			// both scalars or arrays: region replaces wholesale.
			out[k] = clone(ov)
		}
	}
	return out, nil
}

// clone deep-copies maps and slices so the merged result shares no mutable state
// with the inputs.
func clone(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, val := range t {
			m[k] = clone(val)
		}
		return m
	case []any:
		s := make([]any, len(t))
		for i, val := range t {
			s[i] = clone(val)
		}
		return s
	default:
		return v
	}
}
