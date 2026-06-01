package hash

import "testing"

func TestCanonKeyOrderIndependent(t *testing.T) {
	a, err := Canon([]byte(`{"b":1,"a":{"y":2,"x":3}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Canon([]byte(`{"a":{"x":3,"y":2},"b":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("canon not order-independent: %s vs %s", a, b)
	}
}

func TestCanonPreservesLargeInt(t *testing.T) {
	got, err := Canon([]byte(`{"x":9223372036854775807}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"x":9223372036854775807}`; string(got) != want {
		t.Fatalf("big int corrupted: got %s want %s", got, want)
	}
}

func TestFleetContentHashOrderIndependentAndContentSensitive(t *testing.T) {
	global := []byte(`{"anycast_v6":"::1"}`)
	regions := []RegionRow{{Region: "ewr", Data: []byte(`{"wg_mesh_v4":"10.10.16.2"}`)}}
	sites := []SiteRow{
		{Domain: "b.a5t.dev", Enabled: true, Data: []byte(`{"x":1}`)},
		{Domain: "a.a5t.dev", Enabled: true, Data: []byte(`{"y":2}`)},
	}
	h1, err := FleetContentHash(global, regions, sites)
	if err != nil {
		t.Fatal(err)
	}
	// reorder sites: hash must be identical (ordered internally by domain).
	h2, err := FleetContentHash(global, regions, []SiteRow{sites[1], sites[0]})
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatalf("fleet hash not order-independent: %s vs %s", h1, h2)
	}
	// flip enabled: hash must change.
	flipped := []SiteRow{{Domain: "a.a5t.dev", Enabled: false, Data: []byte(`{"y":2}`)}, sites[0]}
	h3, err := FleetContentHash(global, regions, flipped)
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h3 {
		t.Fatal("fleet hash unchanged after flipping enabled")
	}
}
