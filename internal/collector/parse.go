package collector

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

// ParseDpkgStatus reads a dpkg "status" file and returns the installed binary packages, with the
// source package name and version that distribution security advisories are keyed by.
func ParseDpkgStatus(r io.Reader) ([]inventory.Component, error) {
	var out []inventory.Component
	var pkg, version, arch, source, status string
	flush := func() {
		defer func() { pkg, version, arch, source, status = "", "", "", "", "" }()
		if pkg == "" || version == "" || !isInstalled(status) {
			return
		}
		sn, sv := pkg, version
		if source != "" {
			sn, sv = source, version
			if i := strings.Index(source, " ("); i > 0 && strings.HasSuffix(source, ")") {
				sn, sv = source[:i], source[i+2:len(source)-1]
			}
		}
		out = append(out, inventory.Component{
			Ecosystem: inventory.EcoDeb, Name: pkg, Version: version, Arch: arch, SourceName: sn, SourceVersion: sv,
		})
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // continuation of a multi-line field such as Description
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch name {
		case "Package":
			pkg = value
		case "Version":
			version = value
		case "Architecture":
			arch = value
		case "Source":
			source = value
		case "Status":
			status = value
		}
	}
	flush()
	return out, sc.Err()
}

// isInstalled accepts "install ok installed" and "hold ok installed", not removed packages whose
// configuration files remain ("deinstall ok config-files").
func isInstalled(status string) bool {
	f := strings.Fields(status)
	return len(f) == 3 && f[2] == "installed"
}

type npmEntry struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Dev     bool   `json:"dev"`
	Link    bool   `json:"link"`
}

type npmDep struct {
	Version      string            `json:"version"`
	Dev          bool              `json:"dev"`
	Dependencies map[string]npmDep `json:"dependencies"`
}

type npmLock struct {
	Packages     map[string]npmEntry `json:"packages"`     // lockfileVersion 2 and 3
	Dependencies map[string]npmDep   `json:"dependencies"` // lockfileVersion 1 (and 2, for compatibility)
}

// nameFromPath derives a package name from a lockfile key such as
// "node_modules/a/node_modules/@scope/b" -> "@scope/b".
func nameFromPath(p string) string {
	const marker = "node_modules/"
	i := strings.LastIndex(p, marker)
	if i < 0 {
		return ""
	}
	return p[i+len(marker):]
}

// ParseNpmLock extracts dependencies from package-lock.json (any lockfileVersion).
func ParseNpmLock(r io.Reader) ([]inventory.Component, error) {
	var lock npmLock
	if err := json.NewDecoder(r).Decode(&lock); err != nil {
		return nil, fmt.Errorf("not a valid package-lock.json: %w", err)
	}
	scope := func(dev bool) string {
		if dev {
			return "dev"
		}
		return "prod"
	}
	var out []inventory.Component
	if len(lock.Packages) > 0 {
		keys := make([]string, 0, len(lock.Packages))
		for k := range lock.Packages {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := lock.Packages[k]
			if k == "" || p.Link { // "" is the root project; links are local workspace packages
				continue
			}
			name := p.Name
			if name == "" {
				name = nameFromPath(k)
			}
			out = append(out, inventory.Component{Ecosystem: inventory.EcoNpm, Name: name, Version: p.Version, Scope: scope(p.Dev)})
		}
		return out, nil
	}
	var walk func(map[string]npmDep)
	walk = func(deps map[string]npmDep) {
		for name, d := range deps {
			out = append(out, inventory.Component{Ecosystem: inventory.EcoNpm, Name: name, Version: d.Version, Scope: scope(d.Dev)})
			walk(d.Dependencies)
		}
	}
	walk(lock.Dependencies)
	return out, nil
}

type composerPkg struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ParseComposerLock extracts packages and dev packages from composer.lock.
func ParseComposerLock(r io.Reader) ([]inventory.Component, error) {
	var lock struct {
		Packages    []composerPkg `json:"packages"`
		PackagesDev []composerPkg `json:"packages-dev"`
	}
	if err := json.NewDecoder(r).Decode(&lock); err != nil {
		return nil, fmt.Errorf("not a valid composer.lock: %w", err)
	}
	var out []inventory.Component
	for _, p := range lock.Packages {
		out = append(out, inventory.Component{Ecosystem: inventory.EcoComposer, Name: p.Name, Version: p.Version, Scope: "prod"})
	}
	for _, p := range lock.PackagesDev {
		out = append(out, inventory.Component{Ecosystem: inventory.EcoComposer, Name: p.Name, Version: p.Version, Scope: "dev"})
	}
	return out, nil
}
