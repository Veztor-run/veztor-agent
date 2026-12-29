package collector

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Veztor-run/veztor-agent/internal/config"
	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

// testdata/alpine-installed is /lib/apk/db/installed from alpine:latest (Alpine 3.24), as is.
func realApkDB(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/alpine-installed")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseApkInstalledRealDatabase(t *testing.T) {
	comps, err := ParseApkInstalled(strings.NewReader(realApkDB(t)))
	if err != nil {
		t.Fatal(err)
	}
	if len(comps) != 16 {
		t.Fatalf("want 16 packages, got %d", len(comps))
	}
	by := map[string]inventory.Component{}
	for _, c := range comps {
		by[c.Name] = c
	}
	// A subpackage is keyed by the package it was built from: advisories name "openssl", not "libssl3".
	want := inventory.Component{Ecosystem: "apk", Name: "libssl3", Version: "3.5.8-r0", Arch: "x86_64", SourceName: "openssl", SourceVersion: "3.5.8-r0"}
	if by["libssl3"] != want {
		t.Fatalf("libssl3: %+v", by["libssl3"])
	}
	if c := by["busybox-binsh"]; c.SourceName != "busybox" || c.Version != "1.37.0-r31" {
		t.Fatalf("busybox-binsh: %+v", c)
	}
	if c := by["alpine-release"]; c.SourceName != "alpine-base" {
		t.Fatalf("alpine-release: %+v", c)
	}
}

func TestParseApkInstalledEdgeCases(t *testing.T) {
	in := "P:a\nV:1.0-r0\n\n" + // no origin: the package is its own source; no trailing blank line needed
		"V:2.0-r1\nP:b\no:src\nA:aarch64\nF:usr/bin\nR:tool\nZ:Q1abc=\n\n" + // fields in another order, file lists ignored
		"garbage line\n\nP:no-version\n\n" + // unusable blocks are skipped
		"P:c\nV:3-r0"
	comps, err := ParseApkInstalled(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range comps {
		got = append(got, c.Name+" "+c.Version+" "+c.SourceName+" "+c.Arch)
	}
	if strings.Join(got, "|") != "a 1.0-r0 a |b 2.0-r1 src aarch64|c 3-r0 c " {
		t.Fatalf("got %q", got)
	}
	if c, err := ParseApkInstalled(strings.NewReader("")); err != nil || len(c) != 0 {
		t.Fatalf("empty db: %v %v", c, err)
	}
}

func TestCollectAlpineHost(t *testing.T) {
	dir := fixture(t)
	if err := os.WriteFile(filepath.Join(dir, "installed"), []byte(realApkDB(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	dpkgStatusPath = filepath.Join(dir, "no-dpkg-here")
	apkInstalledDB = filepath.Join(dir, "installed")
	osReleasePath = filepath.Join(dir, "os-release")
	if err := os.WriteFile(osReleasePath, []byte("NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.24.2\nPRETTY_NAME=\"Alpine Linux v3.24\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	col := Collect(context.Background(), config.Config{Scan: config.Scan{System: true}})
	if len(col.Assets) != 1 {
		t.Fatalf("results: %+v", col.Results)
	}
	h := col.Assets[0]
	if len(h.Components) != 16 || h.Components[0].Ecosystem != inventory.EcoApk {
		t.Fatalf("components: %+v", h.Components)
	}
	a := h.Attrs
	if a["package_manager"] != "apk" || a["os_id"] != "alpine" || a["os_version_id"] != "3.24.2" {
		t.Fatalf("attrs: %+v", a)
	}
	if r := find(col.Results, "System"); r.Status.Status != StatusOK || r.Status.Detail != "16 packages" {
		t.Fatalf("status: %+v", r)
	}
}

func TestDebianIsPreferredWhenBothDatabasesExist(t *testing.T) {
	dir := fixture(t)
	apkInstalledDB = filepath.Join(dir, "installed")
	_ = os.WriteFile(apkInstalledDB, []byte(realApkDB(t)), 0o600)
	col := Collect(context.Background(), config.Config{Scan: config.Scan{System: true}})
	if h := col.Assets[0]; h.Attrs["package_manager"] != "dpkg" || h.Components[0].Ecosystem != inventory.EcoDeb {
		t.Fatalf("a Debian host with an apk db lying around must stay dpkg: %+v", h.Attrs)
	}
}

func TestHostWithNoPackageDatabaseKeepsTheRef(t *testing.T) {
	fixture(t)
	dpkgStatusPath = filepath.Join(t.TempDir(), "missing")
	col := Collect(context.Background(), config.Config{Scan: config.Scan{System: true}})
	r := find(col.Results, "System")
	if len(col.Assets) != 0 || r.Error == nil || r.Error.Code != "dpkg_unreadable" || col.Refs[0].ContentHash != nil {
		t.Fatalf("%+v %+v", r, col.Refs)
	}
}

func TestDockerReadsAlpineImages(t *testing.T) {
	fixture(t)
	alpine := fakeImage{id: "sha256:aaa", files: map[string]string{
		"/etc/os-release":       "PRETTY_NAME=\"Alpine Linux v3.24\"\nID=alpine\nVERSION_ID=3.24.2\n",
		"/lib/apk/db/installed": realApkDB(t),
	}}
	bare := fakeImage{id: "sha256:bbb", files: map[string]string{"/etc/os-release": "ID=alpine\nVERSION_ID=3.19.1\n"}} // scratch-like: no database
	fd := &fakeDocker{
		containers: []map[string]any{ctr("c1", "sha256:aaa", "a", "running"), ctr("c2", "sha256:bbb", "b", "running")},
		images:     map[string]fakeImage{"sha256:aaa": alpine, "sha256:bbb": bare},
	}
	startDocker(t, fd)
	col := Collect(context.Background(), dockerCfg())
	if len(col.Assets) != 2 {
		t.Fatalf("assets: %d", len(col.Assets))
	}
	var full, empty *inventory.Asset
	for _, a := range col.Assets {
		if len(a.Components) > 0 {
			full = a
		} else {
			empty = a
		}
	}
	if full == nil || len(full.Components) != 16 || full.Attrs["package_manager"] != "apk" || full.Attrs["os_id"] != "alpine" {
		t.Fatalf("alpine image: %+v", full)
	}
	if empty == nil || !strings.Contains(empty.Attrs["note"], "no apk package database") {
		t.Fatalf("image without a database: %+v", empty)
	}
	if r := find(col.Results, "Docker"); !strings.Contains(r.Status.Detail, "1 not matched yet") {
		t.Fatalf("status: %+v", r)
	}
}
