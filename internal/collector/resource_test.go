package collector

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

// The agent runs under systemd with MemoryMax=96M and CPUQuota=20%. These tests check that the work that
// scales with the machine (parsing and hashing a very large package list) stays well inside that.

func bigDpkgStatus(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "Package: pkg-%d\nStatus: install ok installed\nPriority: optional\nSection: libs\nInstalled-Size: 1024\nMaintainer: Someone <someone@example.com>\nArchitecture: amd64\nVersion: 1.%d.%d-1ubuntu1\nDescription: %s\n %s\n\n",
			i, i%50, i%7, strings.Repeat("short description ", 3), strings.Repeat("long description line ", 20))
	}
	return b.String()
}

func heapInUse() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapInuse
}

func TestLargePackageListStaysSmallAndFast(t *testing.T) {
	const n = 25000 // far more than a typical server (a full Debian desktop has ~3,500)
	data := bigDpkgStatus(n)
	before := heapInUse()
	start := time.Now()
	comps, err := ParseDpkgStatus(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	a := &inventory.Asset{Kind: inventory.KindHost, StableKey: inventory.HostKey("m"), DisplayName: "h", Components: comps}
	a.Finalize()
	elapsed := time.Since(start)
	after := heapInUse()

	if len(a.Components) != inventory.MaxComponents {
		t.Fatalf("components = %d, want the cap of %d", len(a.Components), inventory.MaxComponents)
	}
	if a.Attrs["truncated"] != "true" {
		t.Fatal("a capped list must say so")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("parsing %d packages took %v", n, elapsed)
	}
	// Live heap after the work (the input text itself is ~%d MB and is included).
	if grown := after - before; after > before && grown > 80<<20 {
		t.Fatalf("heap grew by %d MB", grown>>20)
	}
}

func TestParsingAllocationIsBoundedPerPackage(t *testing.T) {
	// Total allocation grows linearly with the number of packages and stays small per package, so a large
	// machine costs proportionally more but never explodes (no quadratic copying, no whole-file duplicates).
	const n = 10000
	data := bigDpkgStatus(n)
	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	base := ms.TotalAlloc
	comps, err := ParseDpkgStatus(strings.NewReader(data))
	if err != nil || len(comps) != n {
		t.Fatalf("parse: %v (%d)", err, len(comps))
	}
	runtime.ReadMemStats(&ms)
	perPackage := (ms.TotalAlloc - base) / n
	if perPackage > 4096 {
		t.Fatalf("%d bytes allocated per package", perPackage)
	}
}
