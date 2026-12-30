package collector

import (
	"os"
	"strings"
	"testing"

	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

// A Debian 13 machine upgraded from 12, with programs installed from .deb files.
const neededStatus = `Package: libavcodec59
Status: install ok installed
Section: libs
Architecture: amd64
Depends: libavutil57 (= 7:5.1.8), libjxl0.7 (>= 0.7.0), libc6

Package: libavutil57
Status: install ok installed
Section: libs
Architecture: amd64
Depends: libc6

Package: libjxl0.7
Status: install ok installed
Section: libs
Architecture: amd64

Package: firefox-esr
Status: install ok installed
Section: web
Architecture: amd64
Depends: libavcodec61 | libavcodec59

Package: libavcodec61
Status: install ok installed
Section: libs
Architecture: amd64

Package: libwebkit2gtk-4.0-37
Status: install ok installed
Section: libs
Architecture: amd64
Depends: libavif15 (>= 0.11.1)

Package: libavif15
Status: install ok installed
Section: non-free/libs
Architecture: amd64

Package: tinyrdm
Status: install ok installed
Section: base
Architecture: amd64
Depends: libwebkit2gtk-4.0-37

Package: libqt5concurrent5
Status: install ok installed
Section: libs
Architecture: amd64

Package: ocenaudio
Status: install ok installed
Architecture: amd64
Pre-Depends: libqt5concurrent5:any (>= 5.3.2)

Package: ntp
Status: install ok installed
Section: net
Architecture: amd64

Package: libold
Status: install ok installed
Section: libs
Architecture: amd64
Provides: virtual-thing (= 1)

Package: user-of-virtual
Status: install ok installed
Section: utils
Architecture: amd64
Depends: virtual-thing

Package: libssl
Status: install ok installed
Section: libs
Architecture: i386

Package: needs-amd64-ssl
Status: install ok installed
Section: utils
Architecture: amd64
Depends: libssl

Package: libssl
Status: install ok installed
Section: libs
Architecture: amd64

Package: gone
Status: deinstall ok config-files
Architecture: amd64
Depends: libjxl0.7
`

func TestMarkNeededBy(t *testing.T) {
	comp := func(name, arch string, obsolete bool) inventory.Component {
		return inventory.Component{Ecosystem: inventory.EcoDeb, Name: name, Arch: arch, Version: "1", Obsolete: obsolete}
	}
	var comps []inventory.Component
	for _, n := range []string{"libavcodec59", "libavutil57", "libjxl0.7", "libwebkit2gtk-4.0-37", "libavif15",
		"tinyrdm", "libqt5concurrent5", "ocenaudio", "ntp", "libold"} {
		comps = append(comps, comp(n, "amd64", true))
	}
	comps = append(comps, comp("libssl", "i386", true), comp("libssl", "amd64", false), comp("firefox-esr", "amd64", false))
	if err := markNeededBy(comps, strings.NewReader(neededStatus)); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"libavcodec59:amd64": "", // firefox takes the newer one
		"libavutil57:amd64":  "", // only the other old library goes with it
		"libjxl0.7:amd64":    "",
		// a .deb program is "obsolete" too, and must be named
		"libwebkit2gtk-4.0-37:amd64": "tinyrdm",
		"libavif15:amd64":            "tinyrdm",
		"libqt5concurrent5:amd64":    "ocenaudio",
		"tinyrdm:amd64":              "unknown", // a program: nothing needing it says nothing
		"ocenaudio:amd64":            "unknown",
		"ntp:amd64":                  "unknown",
		"libold:amd64":               "user-of-virtual",
		"libssl:i386":                "", // the amd64 program uses the amd64 one
		"libssl:amd64":               "unknown",
		"firefox-esr:amd64":          "unknown",
	}
	for _, c := range comps {
		got := "unknown"
		if c.NeededBy != nil {
			got = strings.Join(*c.NeededBy, ",")
		}
		if k := c.Name + ":" + c.Arch; got != want[k] {
			t.Errorf("%s: needed by %q, want %q", k, got, want[k])
		}
	}
}

func TestNeededByChangesTheHashOnlyWhenKnown(t *testing.T) {
	asset := func(needed *[]string) string {
		a := inventory.Asset{Kind: inventory.KindHost, Components: []inventory.Component{
			{Ecosystem: inventory.EcoDeb, Name: "libx", Version: "1", Obsolete: true, NeededBy: needed},
		}}
		a.Finalize()
		return a.ContentHash
	}
	unknown, none, some := asset(nil), asset(&[]string{}), asset(&[]string{"app"})
	if unknown == none || none == some {
		t.Fatal("what needs a leftover must change the hash, so the server hears about it")
	}
}

// Against this machine's own package database, only when asked: go test -run Machine -v ./internal/collector
func TestNeededByOnThisMachine(t *testing.T) {
	if os.Getenv("VEZTOR_TEST_MACHINE") == "" {
		t.Skip("set VEZTOR_TEST_MACHINE=1")
	}
	f, err := os.Open("/var/lib/dpkg/status")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	comps, err := ParseDpkgStatus(f)
	if err != nil {
		t.Fatal(err)
	}
	markObsolete(comps)
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if err := markNeededBy(comps, f); err != nil {
		t.Fatal(err)
	}
	for _, c := range comps {
		if c.Obsolete {
			needed := "unknown"
			if c.NeededBy != nil {
				needed = "[" + strings.Join(*c.NeededBy, " ") + "]"
			}
			t.Log(c.Name, needed)
		}
	}
}
