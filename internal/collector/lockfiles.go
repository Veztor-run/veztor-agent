package collector

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

// Lockfile parsers for Python, Go and Rust projects. Like the npm and Composer ones they only parse text:
// no package manager is run and nothing is fetched. A dependency is reported only when it comes from the
// public registry (PyPI, crates.io) or is a Go module, because those are the names advisories are filed
// under; a package from a git checkout, a local path or a private index could share a name with an
// unrelated public one, so it is left out rather than matched wrongly.

// ---- Python -----------------------------------------------------------------------------------------

// isPyPIIndex reports whether an index URL is the public PyPI.
func isPyPIIndex(u string) bool {
	u = strings.TrimRight(strings.TrimSpace(strings.ToLower(u)), "/")
	return u == "https://pypi.org/simple" || u == "https://pypi.org/pypi"
}

// stripExtras turns "requests[security]" into "requests".
func stripExtras(name string) string {
	if i := strings.IndexByte(name, '['); i >= 0 {
		return name[:i]
	}
	return name
}

type uvPackage struct {
	Name    string `toml:"name"`
	Version string `toml:"version"`
	Source  struct {
		Registry string `toml:"registry"`
	} `toml:"source"`
}

// ParseUvLock extracts the packages of a uv.lock that were resolved from PyPI. The project itself and
// local, editable and git packages carry another kind of source and are skipped. uv.lock does not say
// which packages are development-only, so no scope is reported.
func ParseUvLock(r io.Reader) ([]inventory.Component, error) {
	var lock struct {
		Package []uvPackage `toml:"package"`
	}
	if _, err := toml.NewDecoder(r).Decode(&lock); err != nil {
		return nil, fmt.Errorf("not a valid uv.lock: %w", err)
	}
	var out []inventory.Component
	for _, p := range lock.Package {
		if p.Version == "" || !isPyPIIndex(p.Source.Registry) {
			continue
		}
		out = append(out, inventory.Component{Ecosystem: inventory.EcoPyPI, Name: p.Name, Version: p.Version})
	}
	return out, nil
}

// ParsePoetryLock extracts the packages of a poetry.lock that come from PyPI. Scope comes from the package's
// `category` (Poetry before 1.5) or `groups` (Poetry 2): "main" is production, anything else development.
func ParsePoetryLock(r io.Reader) ([]inventory.Component, error) {
	var lock struct {
		Package []struct {
			Name     string   `toml:"name"`
			Version  string   `toml:"version"`
			Category string   `toml:"category"`
			Groups   []string `toml:"groups"`
			Source   *struct {
				Type string `toml:"type"`
				URL  string `toml:"url"`
			} `toml:"source"`
		} `toml:"package"`
	}
	if _, err := toml.NewDecoder(r).Decode(&lock); err != nil {
		return nil, fmt.Errorf("not a valid poetry.lock: %w", err)
	}
	var out []inventory.Component
	for _, p := range lock.Package {
		if p.Version == "" {
			continue
		}
		// No source table means PyPI. An explicit one is kept only if it is PyPI's own index.
		if p.Source != nil && !(p.Source.Type == "legacy" && isPyPIIndex(p.Source.URL)) {
			continue
		}
		scope := ""
		switch {
		case p.Category == "main":
			scope = "prod"
		case p.Category != "":
			scope = "dev"
		case len(p.Groups) > 0:
			scope = "dev"
			for _, g := range p.Groups {
				if g == "main" {
					scope = "prod"
				}
			}
		}
		out = append(out, inventory.Component{Ecosystem: inventory.EcoPyPI, Name: p.Name, Version: p.Version, Scope: scope})
	}
	return out, nil
}

// ParsePdmLock extracts the packages of a pdm.lock. A package in the "default" group is a production
// dependency, any other group is development. Local, editable, git and URL packages are skipped.
func ParsePdmLock(r io.Reader) ([]inventory.Component, error) {
	var lock struct {
		Package []struct {
			Name     string   `toml:"name"`
			Version  string   `toml:"version"`
			Groups   []string `toml:"groups"`
			Git      string   `toml:"git"`
			Path     string   `toml:"path"`
			URL      string   `toml:"url"`
			Editable bool     `toml:"editable"`
		} `toml:"package"`
	}
	if _, err := toml.NewDecoder(r).Decode(&lock); err != nil {
		return nil, fmt.Errorf("not a valid pdm.lock: %w", err)
	}
	var out []inventory.Component
	for _, p := range lock.Package {
		if p.Version == "" || p.Git != "" || p.Path != "" || p.URL != "" || p.Editable {
			continue
		}
		scope := ""
		if len(p.Groups) > 0 {
			scope = "dev"
			for _, g := range p.Groups {
				if g == "default" {
					scope = "prod"
				}
			}
		}
		// PDM lists a package once per set of extras ("requests[socks]"); they are the same installed package.
		out = append(out, inventory.Component{Ecosystem: inventory.EcoPyPI, Name: stripExtras(p.Name), Version: p.Version, Scope: scope})
	}
	return out, nil
}

type pipEntry struct {
	Version  string `json:"version"`
	Index    string `json:"index"`
	Git      string `json:"git"`
	Path     string `json:"path"`
	File     string `json:"file"`
	Ref      string `json:"ref"`
	Editable bool   `json:"editable"`
}

// ParsePipfileLock extracts the "default" (production) and "develop" packages of a Pipfile.lock. Entries
// from another index, a git repository, a path or a file are skipped.
func ParsePipfileLock(r io.Reader) ([]inventory.Component, error) {
	var lock struct {
		Default map[string]pipEntry `json:"default"`
		Develop map[string]pipEntry `json:"develop"`
	}
	if err := json.NewDecoder(r).Decode(&lock); err != nil {
		return nil, fmt.Errorf("not a valid Pipfile.lock: %w", err)
	}
	var out []inventory.Component
	add := func(m map[string]pipEntry, scope string) {
		for name, e := range m {
			v := strings.TrimPrefix(e.Version, "==")
			if v == "" || v != strings.TrimSpace(v) || strings.ContainsAny(v, "<>=!~,* ") {
				continue
			}
			if e.Git != "" || e.Path != "" || e.File != "" || e.Ref != "" || e.Editable || (e.Index != "" && e.Index != "pypi") {
				continue
			}
			out = append(out, inventory.Component{Ecosystem: inventory.EcoPyPI, Name: name, Version: v, Scope: scope})
		}
	}
	add(lock.Default, "prod")
	add(lock.Develop, "dev")
	return out, nil
}

// errNoPinnedVersions means a requirements.txt had requirements but none fixed to a version.
var errNoPinnedVersions = errors.New("no pinned versions")

var requirementLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)$`)

// ParseRequirements extracts `name==version` lines from a requirements.txt. A requirements file is a wish
// list, not a resolved lock: only lines that fix one exact version say what is installed, so ranges
// (`>=1.0`), URLs, editable installs and includes (`-r other.txt`) are skipped. If there were requirements
// but none was pinned it returns errNoPinnedVersions, so the person is told why nothing was checked.
// No scope is reported: a requirements file does not say.
func ParseRequirements(r io.Reader) ([]inventory.Component, error) {
	var out []inventory.Component
	seen := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	var cont string
	for sc.Scan() {
		line := cont + sc.Text()
		cont = ""
		if strings.HasSuffix(line, "\\") {
			cont = strings.TrimSuffix(line, "\\") + " "
			continue
		}
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '-' {
			continue
		}
		// Options after the requirement (`--hash=...`) and environment markers (`; python_version < "3.9"`)
		// do not change which version is pinned.
		if i := strings.Index(line, " --"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if i := strings.IndexByte(line, ';'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if strings.Contains(line, "://") || strings.Contains(line, " @ ") {
			continue
		}
		seen++
		if m := requirementLine.FindStringSubmatch(line); m != nil {
			out = append(out, inventory.Component{Ecosystem: inventory.EcoPyPI, Name: m[1], Version: m[3]})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 && seen > 0 {
		return nil, errNoPinnedVersions
	}
	return out, nil
}

// ---- Go ---------------------------------------------------------------------------------------------

func unquoteGo(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '`') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

func goFields(line string) []string {
	if i := strings.Index(line, "//"); i >= 0 {
		line = line[:i]
	}
	var f []string
	for _, t := range strings.Fields(line) {
		f = append(f, unquoteGo(t))
	}
	return f
}

type goReplace struct{ old, oldVer, new, newVer string }

// ParseGoMod extracts the modules a Go program requires, direct and indirect (since Go 1.17 go.mod lists
// them all, at the versions the build uses). A `replace` to another module version applies; a `replace` to a
// folder on this machine means the code is not the published module, so that module is left out. go.sum is
// not read: it also lists versions that were considered but never built. The `go` and `toolchain` lines are
// minimums, not the compiler that built the program, so the standard library is not reported.
func ParseGoMod(r io.Reader) ([]inventory.Component, error) {
	reqs := map[string]string{}
	var repl []goReplace
	sawModule := false
	block := ""
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	handle := func(verb string, f []string) {
		switch verb {
		case "require":
			if len(f) == 2 {
				reqs[f[0]] = f[1]
			}
		case "replace":
			// old [oldver] => new [newver]
			for i, t := range f {
				if t != "=>" {
					continue
				}
				left, right := f[:i], f[i+1:]
				if len(left) < 1 || len(left) > 2 || len(right) < 1 || len(right) > 2 {
					return
				}
				rp := goReplace{old: left[0], new: right[0]}
				if len(left) == 2 {
					rp.oldVer = left[1]
				}
				if len(right) == 2 {
					rp.newVer = right[1]
				}
				repl = append(repl, rp)
				return
			}
		}
	}
	for sc.Scan() {
		f := goFields(sc.Text())
		if len(f) == 0 {
			continue
		}
		if block != "" {
			if f[0] == ")" {
				block = ""
				continue
			}
			handle(block, f)
			continue
		}
		switch f[0] {
		case "module":
			sawModule = true
		case "require", "replace", "exclude", "retract", "tool", "godebug", "ignore":
			if len(f) == 2 && f[1] == "(" {
				block = f[0]
			} else {
				handle(f[0], f[1:])
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if !sawModule {
		return nil, errors.New("not a valid go.mod")
	}
	var out []inventory.Component
	for path, ver := range reqs {
		for _, rp := range repl {
			if rp.old == path && (rp.oldVer == "" || rp.oldVer == ver) {
				path, ver = rp.new, rp.newVer
				break
			}
		}
		if ver == "" { // replaced by a local folder
			continue
		}
		out = append(out, inventory.Component{Ecosystem: inventory.EcoGo, Name: path, Version: ver})
	}
	return out, nil
}

// ---- Rust -------------------------------------------------------------------------------------------

// ParseCargoLock extracts the crates of a Cargo.lock that come from crates.io. Workspace members have no
// source, and git, path and other-registry crates have another one: all are skipped. Cargo.lock does not say
// which crates are development-only, so no scope is reported.
func ParseCargoLock(r io.Reader) ([]inventory.Component, error) {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  string `toml:"source"`
		} `toml:"package"`
	}
	if _, err := toml.NewDecoder(r).Decode(&lock); err != nil {
		return nil, fmt.Errorf("not a valid Cargo.lock: %w", err)
	}
	var out []inventory.Component
	for _, p := range lock.Package {
		if p.Version == "" || !(strings.HasPrefix(p.Source, "registry+https://github.com/rust-lang/crates.io-index") ||
			strings.HasPrefix(p.Source, "sparse+https://index.crates.io/")) {
			continue
		}
		out = append(out, inventory.Component{Ecosystem: inventory.EcoCargo, Name: p.Name, Version: p.Version})
	}
	return out, nil
}
