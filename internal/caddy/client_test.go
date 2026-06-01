package caddy

import (
	"errors"
	"testing"
)

func TestInterpretLoad(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      string
		wantError bool
	}{
		{"empty 200", 200, "", false},
		{"warnings-only 200", 200, `[{"file":"Caddyfile","line":4,"message":"input is not formatted"}]`, false},
		// the caddy #7246 bug: 200 with a trailing error object after a warnings array.
		{"warnings+error 200 (bug)", 200, `[{"file":"Caddyfile","message":"not formatted"}]{"error":"loading config: open /x.crt: no such file"}`, true},
		{"plain error 400", 400, `{"error":"loading config: bad"}`, true},
		{"plain error 200", 200, `{"error":"loading config: bad"}`, true},
		{"empty 400", 400, "", true},
		{"empty 500", 500, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := interpretLoad(tc.status, []byte(tc.body))
			if tc.wantError && err == nil {
				t.Fatalf("expected rejection, got nil")
			}
			if !tc.wantError && err != nil {
				t.Fatalf("expected success, got %v", err)
			}
			if tc.wantError && err != nil {
				var rej *ErrRejected
				if !errors.As(err, &rej) {
					t.Fatalf("expected *ErrRejected, got %T", err)
				}
			}
		})
	}
}
