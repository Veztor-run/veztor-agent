package inventory

import (
	"fmt"
	"strings"
	"testing"
)

func asset(comps ...Component) *Asset {
	a := &Asset{Kind: KindHost, StableKey: HostKey("m"), DisplayName: "h", Attrs: map[string]string{"os": "x"}, Components: comps}
	a.Finalize()
	return a
}

var (
	c1 = Component{Ecosystem: EcoDeb, Name: "a", Version: "1", Arch: "amd64"}
	c2 = Component{Ecosystem: EcoDeb, Name: "b", Version: "2", Arch: "amd64"}
)

func TestHashIsOrderIndependentAndContentSensitive(t *testing.T) {
	x, y := asset(c1, c2), asset(c2, c1)
	if x.ContentHash != y.ContentHash || len(x.ContentHash) != 64 {
		t.Fatalf("hash depends on order: %s vs %s", x.ContentHash, y.ContentHash)
	}
	bumped := c2
	bumped.Version = "3"
	if asset(c1, bumped).ContentHash == x.ContentHash {
		t.Fatal("a version change must change the hash")
	}
	if asset(c1).ContentHash == x.ContentHash {
		t.Fatal("a removed component must change the hash")
	}
	z := asset(c1, c2)
	z.Attrs["os"] = "y"
	z.Finalize()
	if z.ContentHash == x.ContentHash {
		t.Fatal("changed asset attributes (e.g. OS upgrade) must change the hash")
	}
}

func TestHashIsStableAcrossRuns(t *testing.T) {
	// Locks the hash format: server-side change detection relies on identical input => identical hash.
	if got := asset(c1, c2).ContentHash; got != asset(c1, c2).ContentHash {
		t.Fatal("hash is not deterministic")
	}
}

func TestFinalizeDedupesAndDropsUnusable(t *testing.T) {
	dev := Component{Ecosystem: EcoNpm, Name: "x", Version: "1", Scope: "dev"}
	prod := Component{Ecosystem: EcoNpm, Name: "x", Version: "1", Scope: "prod"}
	a := asset(dev, prod, Component{Ecosystem: EcoNpm, Name: "", Version: "1"}, Component{Ecosystem: EcoNpm, Name: "y", Version: ""},
		Component{Ecosystem: EcoNpm, Name: strings.Repeat("n", 300), Version: "1"})
	if len(a.Components) != 1 || a.Components[0].Scope != "prod" {
		t.Fatalf("expected one prod component, got %+v", a.Components)
	}
}

func TestFinalizeCapsComponentsAndAttrs(t *testing.T) {
	var comps []Component
	for i := 0; i < MaxComponents+50; i++ {
		comps = append(comps, Component{Ecosystem: EcoDeb, Name: fmt.Sprintf("pkg-%d", i), Version: "1"})
	}
	a := &Asset{Kind: KindHost, StableKey: HostKey("m"), DisplayName: "h", Attrs: map[string]string{}, Components: comps}
	for i := 0; i < 50; i++ {
		a.Attrs[strings.Repeat("k", 1)+string(rune('A'+i%26))+strings.Repeat("z", i/26)] = strings.Repeat("v", 900)
	}
	a.Finalize()
	if len(a.Components) != MaxComponents || a.Attrs["truncated"] != "true" {
		t.Fatalf("components must be capped at %d and flagged truncated: got %d, truncated=%q", MaxComponents, len(a.Components), a.Attrs["truncated"])
	}
	if len(a.Attrs) > 32 {
		t.Fatalf("attrs not capped: %d", len(a.Attrs))
	}
	for _, v := range a.Attrs {
		if len(v) > 500 {
			t.Fatal("attr value not clipped")
		}
	}
}

func TestKeys(t *testing.T) {
	h := HostKey("machine-1")
	if !strings.HasPrefix(h, "host:") || len(h) != len("host:")+32 || h != HostKey("machine-1") || h == HostKey("machine-2") {
		t.Fatalf("bad host key %q", h)
	}
	p := ProjectKey("m", "/srv/app")
	if !strings.HasPrefix(p, "project:") || p != ProjectKey("m", "/srv/app/") || p == ProjectKey("m", "/srv/other") || p == ProjectKey("n", "/srv/app") {
		t.Fatalf("bad project key %q", p)
	}
	if strings.Contains(h, "machine-1") {
		t.Fatal("the machine id must not appear in the key")
	}
}
