package collector

import (
	"bufio"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

// maxNeededBy bounds how many package names one leftover reports.
const maxNeededBy = 10

// Sections of packages that are only there for other packages (or are old kernels): when nothing
// depends on such a leftover, it can go. A leftover from any other section may be a program someone
// uses, so the absence of dependents says nothing about it.
var librarySections = map[string]bool{"libs": true, "oldlibs": true, "libdevel": true, "debug": true, "kernel": true}

type pkgKey struct{ name, arch string }

type depPackage struct {
	arch      string
	section   string
	foreignOK bool       // Multi-Arch: foreign
	depends   [][]string // Depends and Pre-Depends: each group needs one of its alternatives
	provides  []string
}

// markNeededBy says, for every obsolete deb package, which installed packages would have to go
// with it, from the Depends, Pre-Depends and Provides fields of the dpkg status file. Removing
// advice is only given when this is known, so the server never tells someone to remove a library
// a program still needs.
//
// Another obsolete library on the way is not reported (it is being cleaned up too), but anything
// else is, obsolete or not: a program installed from a .deb file is "obsolete" as well. An empty
// list means no installed package needs it. It is left unset (unknown) for a package outside the
// library sections that nothing depends on: that may be a program in use.
//
// Programs installed without dpkg (built from source, copied files) cannot be seen here.
func markNeededBy(comps []inventory.Component, status io.Reader) error {
	pkgs, err := parseDependencies(status)
	if err != nil {
		return err
	}
	// Every installed package that satisfies a name, real or provided. An obsolete one never counts
	// as a stand-in for another: it may be removed in the same command.
	obsolete := map[pkgKey]bool{}
	for _, c := range comps {
		if c.Ecosystem == inventory.EcoDeb && c.Obsolete {
			obsolete[pkgKey{c.Name, c.Arch}] = true
		}
	}
	satisfiers := map[string][]pkgKey{}
	for k, p := range pkgs {
		satisfiers[k.name] = append(satisfiers[k.name], k)
		for _, v := range p.provides {
			satisfiers[v] = append(satisfiers[v], k)
		}
	}
	fits := func(dependent *depPackage, s pkgKey) bool {
		return dependent.arch == "all" || s.arch == "all" || s.arch == dependent.arch || pkgs[s].foreignOK
	}
	// For each package, the dependency groups of others that it helps to satisfy.
	type group struct {
		owner pkgKey
		by    []pkgKey
	}
	uses := map[pkgKey][]group{}
	for k, p := range pkgs {
		for _, alternatives := range p.depends {
			g := group{owner: k}
			for _, name := range alternatives {
				for _, s := range satisfiers[name] {
					if s != k && fits(p, s) {
						g.by = append(g.by, s)
					}
				}
			}
			for _, s := range g.by {
				uses[s] = append(uses[s], g)
			}
		}
	}

	for i := range comps {
		c := &comps[i]
		if c.Ecosystem != inventory.EcoDeb || !c.Obsolete {
			continue
		}
		start := pkgKey{c.Name, c.Arch}
		p := pkgs[start]
		if p == nil {
			continue
		}
		gone := map[pkgKey]bool{start: true}
		queue := []pkgKey{start}
		names := []string{}
		for len(queue) > 0 {
			k := queue[0]
			queue = queue[1:]
			for _, g := range uses[k] {
				if gone[g.owner] || slices.ContainsFunc(g.by, func(s pkgKey) bool { return !gone[s] && !obsolete[s] }) {
					continue
				}
				gone[g.owner] = true
				queue = append(queue, g.owner)
				if !obsolete[g.owner] || !librarySections[pkgs[g.owner].section] {
					names = append(names, g.owner.name)
				}
			}
		}
		if len(names) == 0 && !librarySections[p.section] {
			continue
		}
		slices.Sort(names)
		names = slices.Compact(names)
		if len(names) > maxNeededBy {
			names = names[:maxNeededBy]
		}
		c.NeededBy = &names
	}
	return nil
}

// parseDependencies reads the installed packages of a dpkg status file with what they depend on.
func parseDependencies(r io.Reader) (map[pkgKey]*depPackage, error) {
	out := map[pkgKey]*depPackage{}
	var name, status string
	p := &depPackage{}
	flush := func() {
		if name != "" && isInstalled(status) {
			out[pkgKey{name, p.arch}] = p
		}
		name, status, p = "", "", &depPackage{}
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
			continue
		}
		field, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch field {
		case "Package":
			name = value
		case "Status":
			status = value
		case "Architecture":
			p.arch = value
		case "Section":
			p.section = path.Base(value) // "non-free/libs" is "libs"
		case "Multi-Arch":
			p.foreignOK = value == "foreign"
		case "Depends", "Pre-Depends":
			for _, group := range strings.Split(value, ",") {
				if names := packageNames(strings.Split(group, "|")); len(names) > 0 {
					p.depends = append(p.depends, names)
				}
			}
		case "Provides":
			p.provides = packageNames(strings.Split(value, ","))
		}
	}
	flush()
	return out, sc.Err()
}

// packageNames strips version constraints and architecture qualifiers: "libc6:any (>= 2)" is "libc6".
func packageNames(entries []string) []string {
	var out []string
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if i := strings.IndexAny(e, " (:["); i >= 0 {
			e = e[:i]
		}
		if e != "" {
			out = append(out, e)
		}
	}
	return out
}
