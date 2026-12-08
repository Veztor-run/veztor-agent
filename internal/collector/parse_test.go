package collector

import (
	"strings"
	"testing"

	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

const dpkgFixture = `Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.0.2-0ubuntu1.12
Description: Secure Sockets Layer toolkit
 This is a multi-line description
 Package: not-a-field-because-indented

Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl (3.0.2-0ubuntu1.12)
Version: 3.0.2-0ubuntu1.12+esm1

Package: libc6
Status: install ok installed
Architecture: i386
Source: glibc
Version: 2.35-0ubuntu3.8

Package: libc6
Status: install ok installed
Architecture: amd64
Source: glibc
Version: 2.35-0ubuntu3.8

Package: oldthing
Status: deinstall ok config-files
Architecture: all
Version: 1.0

Package: held
Status: hold ok installed
Architecture: all
Version: 9.9

Package: broken
Status: install ok installed
Architecture: all
`

func TestParseDpkgStatus(t *testing.T) {
	got, err := ParseDpkgStatus(strings.NewReader(dpkgFixture))
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]inventory.Component{}
	for _, c := range got {
		by[c.Name+"/"+c.Arch] = c
	}
	if len(got) != 5 {
		t.Fatalf("want 5 installed packages (oldthing and broken excluded), got %d: %+v", len(got), got)
	}
	if c := by["openssl/amd64"]; c.SourceName != "openssl" || c.SourceVersion != "3.0.2-0ubuntu1.12" {
		t.Errorf("package without Source should use itself: %+v", c)
	}
	if c := by["libssl3/amd64"]; c.SourceName != "openssl" || c.SourceVersion != "3.0.2-0ubuntu1.12" || c.Version != "3.0.2-0ubuntu1.12+esm1" {
		t.Errorf("Source with version must be split, binary version kept: %+v", c)
	}
	if c := by["libc6/i386"]; c.SourceName != "glibc" || c.SourceVersion != "2.35-0ubuntu3.8" {
		t.Errorf("Source without version should reuse the binary version: %+v", c)
	}
	if _, ok := by["libc6/amd64"]; !ok {
		t.Error("multi-arch packages must both be kept")
	}
	if _, ok := by["held/all"]; !ok {
		t.Error("held packages are installed and must be reported")
	}
	if _, ok := by["oldthing/all"]; ok {
		t.Error("removed packages with leftover config must not be reported")
	}
}

func TestParseDpkgStatusEmpty(t *testing.T) {
	got, err := ParseDpkgStatus(strings.NewReader(""))
	if err != nil || len(got) != 0 {
		t.Fatalf("empty input: %v %v", got, err)
	}
}

const npmV3 = `{
  "name": "app", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/express": {"version": "4.17.1"},
    "node_modules/express/node_modules/qs": {"version": "6.7.0"},
    "node_modules/@scope/pkg": {"version": "2.0.0", "dev": true},
    "node_modules/shared": {"version": "1.0.0", "dev": true},
    "node_modules/other/node_modules/shared": {"version": "1.0.0"},
    "packages/local": {"name": "local", "version": "0.0.1"},
    "node_modules/local": {"resolved": "packages/local", "link": true},
    "node_modules/aliased": {"name": "real-name", "version": "3.0.0"}
  }
}`

func TestParseNpmLockV3(t *testing.T) {
	got, err := ParseNpmLock(strings.NewReader(npmV3))
	if err != nil {
		t.Fatal(err)
	}
	a := &inventory.Asset{Components: got}
	a.Finalize()
	by := map[string]inventory.Component{}
	for _, c := range a.Components {
		by[c.Name] = c
	}
	for _, want := range []string{"express", "qs", "@scope/pkg", "shared", "real-name", "local"} {
		if _, ok := by[want]; !ok {
			t.Errorf("missing %s in %+v", want, a.Components)
		}
	}
	if _, ok := by["app"]; ok {
		t.Error("the root project must not be listed as a dependency")
	}
	if by["@scope/pkg"].Scope != "dev" || by["express"].Scope != "prod" {
		t.Errorf("scope wrong: %+v %+v", by["@scope/pkg"], by["express"])
	}
	if by["shared"].Scope != "prod" {
		t.Error("a package used by both prod and dev paths must count as prod")
	}
	n := 0
	for _, c := range a.Components {
		if c.Name == "shared" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("same name@version at several paths must collapse to one, got %d", n)
	}
}

func TestParseNpmLockV1(t *testing.T) {
	v1 := `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0","dev":true}}},"c":{"version":"3.0.0"}}}`
	got, err := ParseNpmLock(strings.NewReader(v1))
	if err != nil || len(got) != 3 {
		t.Fatalf("v1: %v %+v", err, got)
	}
}

func TestParseNpmLockInvalid(t *testing.T) {
	if _, err := ParseNpmLock(strings.NewReader("{not json")); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseComposerLock(t *testing.T) {
	lock := `{"packages":[{"name":"symfony/http-foundation","version":"v5.4.10"}],"packages-dev":[{"name":"phpunit/phpunit","version":"9.5.0"}]}`
	got, err := ParseComposerLock(strings.NewReader(lock))
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %+v", err, got)
	}
	if got[0].Scope != "prod" || got[1].Scope != "dev" || got[0].Version != "v5.4.10" {
		t.Fatalf("unexpected: %+v", got)
	}
	if _, err := ParseComposerLock(strings.NewReader("nope")); err == nil {
		t.Fatal("expected error")
	}
}
