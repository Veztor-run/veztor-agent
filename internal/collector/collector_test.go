package collector

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Veztor-run/veztor-agent/internal/config"
	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

func find(rs []Result, prefix string) Result {
	for _, r := range rs {
		if strings.HasPrefix(r.Status.Name, prefix) {
			return r
		}
	}
	return Result{}
}

// fixture points the collector at a temp "machine": package db, os-release and machine id.
func fixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	oldD, oldO, oldM, oldS, oldA := dpkgStatusPath, osReleasePath, machineIDPaths, dockerSocket, apkInstalledDB
	apkInstalledDB = filepath.Join(dir, "no-apk-db")
	oldL, oldK := aptListsDir, kernelReleasePath
	aptListsDir = filepath.Join(dir, "lists") // none: nothing is marked obsolete
	kernelReleasePath = write("osrelease", "6.1.0-18-amd64\n")
	t.Cleanup(func() { aptListsDir, kernelReleasePath = oldL, oldK })
	dpkgStatusPath = write("status", "Package: a\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\nPackage: b\nStatus: install ok installed\nVersion: 2\nArchitecture: amd64\n\nPackage: c\nStatus: install ok installed\nVersion: 3\nArchitecture: all\n")
	osReleasePath = write("os-release", "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\nID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n")
	machineIDPaths = []string{write("machine-id", "abc123\n")}
	dockerSocket = filepath.Join(dir, "docker.sock")
	t.Cleanup(func() {
		dpkgStatusPath, osReleasePath, machineIDPaths, dockerSocket, apkInstalledDB = oldD, oldO, oldM, oldS, oldA
	})
	return dir
}

func TestCollectHost(t *testing.T) {
	fixture(t)
	col := Collect(context.Background(), config.Config{Scan: config.Scan{System: true}})
	if len(col.Assets) != 1 || len(col.Refs) != 1 {
		t.Fatalf("want one host asset and ref, got %d/%d", len(col.Assets), len(col.Refs))
	}
	h := col.Assets[0]
	if h.Kind != inventory.KindHost || h.StableKey != inventory.HostKey("abc123") || len(h.Components) != 3 {
		t.Fatalf("unexpected host: %+v", h)
	}
	if h.Attrs["kernel"] != "6.1.0-18-amd64" {
		t.Fatalf("kernel attr: %+v", h.Attrs)
	}
	if h.Attrs["os"] != "Ubuntu 22.04.4 LTS" || h.Attrs["os_id"] != "ubuntu" || h.Attrs["os_version_id"] != "22.04" || h.Attrs["os_codename"] != "jammy" {
		t.Fatalf("os attrs wrong: %+v", h.Attrs)
	}
	if col.Refs[0].ContentHash == nil || *col.Refs[0].ContentHash != h.ContentHash {
		t.Fatal("ref must carry the asset's hash")
	}
	if r := find(col.Results, "System"); r.Status.Status != StatusOK || r.Status.Detail != "3 packages" {
		t.Fatalf("status: %+v", r)
	}
}

func TestCollectIsStableBetweenRuns(t *testing.T) {
	fixture(t)
	cfg := config.Config{Scan: config.Scan{System: true}}
	a, b := Collect(context.Background(), cfg), Collect(context.Background(), cfg)
	if a.Assets[0].ContentHash != b.Assets[0].ContentHash {
		t.Fatal("unchanged host must hash identically so nothing is re-uploaded")
	}
}

func TestUnreadableDpkgKeepsTheRefWithoutAHash(t *testing.T) {
	fixture(t)
	dpkgStatusPath = filepath.Join(t.TempDir(), "missing")
	col := Collect(context.Background(), config.Config{Scan: config.Scan{System: true}})
	if len(col.Assets) != 0 || len(col.Refs) != 1 || col.Refs[0].ContentHash != nil {
		t.Fatalf("a failed collection must report the asset as present-but-unknown: %+v", col.Refs)
	}
	if r := find(col.Results, "System"); r.Status.Status != StatusWarning || r.Error == nil || r.Error.Code != "dpkg_unreadable" {
		t.Fatalf("%+v", r)
	}
}

func TestSystemDisabledReportsNoHost(t *testing.T) {
	fixture(t)
	col := Collect(context.Background(), config.Config{Scan: config.Scan{System: false}})
	if len(col.Assets) != 0 || len(col.Refs) != 0 {
		t.Fatalf("disabled system scan must not report a host: %+v", col.Refs)
	}
	if r := find(col.Results, "System"); r.Status.Status != StatusDisabled {
		t.Fatalf("%+v", r)
	}
}

func TestCollectProjects(t *testing.T) {
	fixture(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/express":{"version":"4.17.1"}}}`), 0o600)
	cfg := config.Config{Scan: config.Scan{Projects: []config.Project{{Path: dir, Type: "npm", Name: "shop"}, {Path: dir, Type: "composer", Name: "blog"}}}}
	col := Collect(context.Background(), cfg)
	if len(col.Assets) != 1 || len(col.Refs) != 2 {
		t.Fatalf("assets=%d refs=%d", len(col.Assets), len(col.Refs))
	}
	p := col.Assets[0]
	if p.Kind != inventory.KindProject || p.DisplayName != "shop" || p.StableKey != inventory.ProjectKey("abc123", dir) || len(p.Components) != 1 || p.Attrs["ecosystem"] != "npm" {
		t.Fatalf("unexpected project: %+v", p)
	}
	// The folder path stays on the machine: it is in neither the snapshot nor the collector statuses.
	if sent, _ := json.Marshal([]any{col.Assets, col.Results}); strings.Contains(string(sent), dir) {
		t.Fatalf("project path leaked: %s", sent)
	}
	if r := find(col.Results, "npm"); r.Status.Status != StatusOK || r.Status.Detail != "1 dependencies" {
		t.Fatalf("%+v", r)
	}
	r := find(col.Results, "Composer")
	if r.Status.Status != StatusWarning || r.Error == nil || r.Error.Code != "lockfile_missing" {
		t.Fatalf("%+v", r)
	}
	var composerRef = col.Refs[1]
	if composerRef.ContentHash != nil || composerRef.Kind != inventory.KindProject {
		t.Fatalf("missing lockfile must be a hash-less ref: %+v", composerRef)
	}
}

func TestInvalidLockfileIsReportedWithoutLeakingContent(t *testing.T) {
	fixture(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "composer.lock"), []byte("SECRET-TOKEN-IN-FILE not json"), 0o600)
	col := Collect(context.Background(), config.Config{Scan: config.Scan{Projects: []config.Project{{Path: dir, Type: "composer"}}}})
	r := find(col.Results, "Composer")
	if r.Error == nil || r.Error.Code != "lockfile_invalid" || strings.Contains(r.Error.Message, "SECRET") || strings.Contains(r.Status.Detail, "SECRET") {
		t.Fatalf("parse errors must not echo file contents: %+v", r)
	}
}

func TestSymlinkedLockfileIsRefused(t *testing.T) {
	fixture(t)
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret.json")
	_ = os.WriteFile(secret, []byte(`{"packages":[{"name":"x/y","version":"1"}]}`), 0o600)
	if err := os.Symlink(secret, filepath.Join(dir, "composer.lock")); err != nil {
		t.Skip("symlinks unsupported")
	}
	col := Collect(context.Background(), config.Config{Scan: config.Scan{Projects: []config.Project{{Path: dir, Type: "composer"}}}})
	if len(col.Assets) != 0 || find(col.Results, "Composer").Status.Status != StatusWarning {
		t.Fatalf("symlinked lockfile must be refused: %+v", col.Results)
	}
}

func TestDockerProbe(t *testing.T) {
	dir := fixture(t)
	if r := find(Collect(context.Background(), config.Config{}).Results, "Docker"); r.Status.Status != StatusDisabled {
		t.Fatalf("docker should be disabled by default: %+v", r)
	}
	cfg := config.Config{Scan: config.Scan{Docker: true}}
	if r := find(Collect(context.Background(), cfg).Results, "Docker"); r.Status.Status != StatusWarning || r.Error == nil {
		t.Fatalf("missing socket should warn: %+v", r)
	}
	// Something that is not a Docker socket is reported, and Docker assets are kept rather than dropped.
	_ = os.WriteFile(filepath.Join(dir, "docker.sock"), nil, 0o600)
	col := Collect(context.Background(), cfg)
	if r := find(col.Results, "Docker"); r.Status.Status != StatusWarning || r.Error == nil {
		t.Fatalf("a non-socket must warn: %+v", r)
	}
	if len(col.IncompleteKinds) != 1 || col.IncompleteKinds[0] != inventory.KindContainer {
		t.Fatalf("a failed Docker listing must be flagged incomplete: %v", col.IncompleteKinds)
	}
}

func TestMachineIDFallsBackToHostname(t *testing.T) {
	old := machineIDPaths
	machineIDPaths = []string{filepath.Join(t.TempDir(), "none")}
	defer func() { machineIDPaths = old }()
	if id := MachineID(); !strings.HasPrefix(id, "hostname:") {
		t.Fatalf("got %q", id)
	}
}
