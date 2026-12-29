// Package collector discovers what is installed on this host and in the configured project
// directories. It parses package databases and lockfiles directly; it never executes package
// managers or other programs, never follows symlinked lockfiles, and only reads the paths the
// user configured. Assets are labelled with the names from agent.yaml, never with the hostname
// or a folder path.
package collector

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Veztor-run/veztor-agent/internal/config"
	"github.com/Veztor-run/veztor-agent/internal/inventory"
	"github.com/Veztor-run/veztor-agent/internal/transport"
)

const (
	StatusOK       = "ok"
	StatusWarning  = "warning"
	StatusDisabled = "disabled"
	StatusError    = "error"

	// maxLockfileBytes bounds how much of a lockfile the agent will read.
	maxLockfileBytes = 50 << 20
)

// Result is one collector's status plus, when something is wrong, a reportable error.
type Result struct {
	Status transport.CollectorStatus
	Error  *transport.ReportedError
}

// Collection is everything gathered in one pass.
type Collection struct {
	CollectedAt time.Time
	Assets      []*inventory.Asset
	Refs        []transport.InventoryRef
	Results     []Result
	// IncompleteKinds lists asset kinds whose list could not be fully enumerated this round, so the
	// server keeps (and does not mark as removed) what it already has of those kinds.
	IncompleteKinds []string
}

// Overridable in tests.
var (
	osStat         = os.Stat
	dpkgStatusPath = "/var/lib/dpkg/status"
	dockerSocket   = "/var/run/docker.sock"
	osReleasePath  = "/etc/os-release"
	machineIDPaths = []string{"/etc/machine-id", "/var/lib/dbus/machine-id"}
)

// Collect gathers the host inventory (when system scanning is on), each configured project's
// dependencies, and a readiness check for Docker.
func Collect(ctx context.Context, cfg config.Config) Collection {
	col := Collection{CollectedAt: time.Now().UTC()}
	machineID := MachineID()

	if cfg.Scan.System {
		asset, res := collectSystem(machineID, cfg.Name)
		col.Results = append(col.Results, res)
		col.addRef(inventory.KindHost, inventory.HostKey(machineID), asset)
		if asset != nil {
			col.Assets = append(col.Assets, asset)
		}
	} else {
		col.Results = append(col.Results, Result{Status: transport.CollectorStatus{Name: "System packages", Status: StatusDisabled, Detail: "Turned off in agent.yaml"}})
	}

	dk := collectDocker(ctx, cfg, machineID)
	col.Results = append(col.Results, dk.result)
	col.Assets = append(col.Assets, dk.assets...)
	col.Refs = append(col.Refs, dk.refs...)
	if dk.incomplete {
		col.IncompleteKinds = append(col.IncompleteKinds, inventory.KindContainer)
	}

	for _, p := range cfg.Scan.Projects {
		asset, res := collectProject(machineID, p)
		col.Results = append(col.Results, res)
		col.addRef(inventory.KindProject, inventory.ProjectKey(machineID, p.Path), asset)
		if asset != nil {
			col.Assets = append(col.Assets, asset)
		}
	}
	return col
}

// addRef records that an asset exists. A nil asset means collection failed this round: the ref
// carries no hash, so the server keeps what it already has instead of treating it as removed.
func (c *Collection) addRef(kind, key string, a *inventory.Asset) {
	ref := transport.InventoryRef{Kind: kind, StableKey: key}
	if a != nil {
		h := a.ContentHash
		ref.ContentHash = &h
	}
	c.Refs = append(c.Refs, ref)
}

func failure(name, collector, code, msg string) Result {
	return Result{
		Status: transport.CollectorStatus{Name: name, Status: StatusWarning, Detail: msg},
		Error:  &transport.ReportedError{Collector: collector, Code: code, Message: msg},
	}
}

func shortErr(err error) string {
	if pe, ok := err.(*os.PathError); ok {
		return pe.Err.Error()
	}
	return err.Error()
}

func collectSystem(machineID, label string) (*inventory.Asset, Result) {
	name := "System packages"
	f, err := os.Open(dpkgStatusPath)
	if err != nil {
		return nil, failure(name, "system", "dpkg_unreadable", fmt.Sprintf("cannot read %s: %v", dpkgStatusPath, shortErr(err)))
	}
	defer f.Close()
	comps, err := ParseDpkgStatus(f)
	if err != nil {
		return nil, failure(name, "system", "dpkg_read_error", shortErr(err))
	}
	markObsolete(comps)
	osr := readOSRelease()
	attrs := map[string]string{
		"os": osr.pretty, "os_id": osr.id, "os_version_id": osr.versionID, "os_codename": osr.codename,
		"arch": runtime.GOARCH, "package_manager": "dpkg",
	}
	if k := kernelRelease(); k != "" {
		attrs["kernel"] = k
	}
	asset := &inventory.Asset{
		Kind:        inventory.KindHost,
		StableKey:   inventory.HostKey(machineID),
		DisplayName: label,
		Attrs:       attrs,
		Components:  comps,
	}
	asset.Finalize()
	return asset, Result{Status: transport.CollectorStatus{Name: name, Status: StatusOK, Detail: fmt.Sprintf("%d packages", len(asset.Components))}}
}

func collectProject(machineID string, p config.Project) (*inventory.Asset, Result) {
	lock, label, parse := "package-lock.json", "npm", ParseNpmLock
	eco := inventory.EcoNpm
	if p.Type == "composer" {
		lock, label, parse, eco = "composer.lock", "Composer", ParseComposerLock, inventory.EcoComposer
	}
	name := fmt.Sprintf("%s (%s)", label, p.Name)
	// Only the single named lockfile in the configured directory is read. A symlink is refused so a
	// lockfile cannot be used to make the agent read some other file.
	path := filepath.Join(p.Path, lock)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, failure(name, p.Type, "lockfile_missing", lock+" not found")
	}
	if info.Size() > maxLockfileBytes {
		return nil, failure(name, p.Type, "lockfile_too_large", lock+" is larger than the 50 MB limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, failure(name, p.Type, "lockfile_unreadable", lock+": "+shortErr(err))
	}
	defer f.Close()
	comps, err := parse(io.LimitReader(f, maxLockfileBytes))
	if err != nil {
		return nil, failure(name, p.Type, "lockfile_invalid", lock+" could not be parsed")
	}
	asset := &inventory.Asset{
		Kind:        inventory.KindProject,
		StableKey:   inventory.ProjectKey(machineID, p.Path),
		DisplayName: p.Name,
		Attrs:       map[string]string{"type": p.Type, "lockfile": lock, "ecosystem": eco},
		Components:  comps,
	}
	asset.Finalize()
	return asset, Result{Status: transport.CollectorStatus{Name: name, Status: StatusOK, Detail: fmt.Sprintf("%d dependencies", len(asset.Components))}}
}

type osRelease struct{ pretty, id, versionID, codename string }

func readOSRelease() osRelease {
	f, err := os.Open(osReleasePath)
	if err != nil {
		return osRelease{pretty: runtime.GOOS}
	}
	defer f.Close()
	r := parseOSRelease(f)
	if r.pretty == "" {
		r.pretty = runtime.GOOS
	}
	return r
}

// parseOSRelease reads the fields of an os-release file. It does not substitute a default name.
func parseOSRelease(in io.Reader) osRelease {
	var r osRelease
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "PRETTY_NAME":
			r.pretty = v
		case "ID":
			r.id = v
		case "VERSION_ID":
			r.versionID = v
		case "VERSION_CODENAME":
			r.codename = v
		}
	}
	return r
}

// OSName returns a human-readable OS description (PRETTY_NAME).
func OSName() string { return readOSRelease().pretty }

// MachineID returns a per-machine identifier used (only ever hashed) to derive stable asset keys.
// The identifier itself never leaves the machine.
func MachineID() string {
	for _, p := range machineIDPaths {
		if b, err := os.ReadFile(p); err == nil {
			if id := strings.TrimSpace(string(b)); id != "" {
				return id
			}
		}
	}
	h, _ := os.Hostname()
	return "hostname:" + h
}
