// Package patcher upgrades Debian/Ubuntu packages that Veztor reports as vulnerable.
//
// It is the only part of the agent that changes the machine, and it runs only when a person
// starts `veztor-agent patch --apply` as root. The server's answer is treated as data and is
// never trusted to decide what to run: every item is re-checked against this machine (the package
// is installed, its version really is older than the fix, and the version apt would install
// really contains the fix), and the only command ever run is
// `apt-get install --only-upgrade --no-remove -- <validated package names>`.
package patcher

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"

	"github.com/Veztor-run/veztor-agent/internal/transport"
)

const (
	maxItems = 500
	aptGet   = "/usr/bin/apt-get"
	aptCache = "/usr/bin/apt-cache"
	dpkg     = "/usr/bin/dpkg"
	dpkgQ    = "/usr/bin/dpkg-query"
)

// Package and version text from the server must look like Debian names before it goes anywhere
// near a command line. A name can never start with "-", so it cannot be read as an option.
var (
	pkgRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9+.\-]{0,127}$`)
	archRe = regexp.MustCompile(`^[a-z0-9\-]{1,32}$`)
	verRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~:\-]{0,127}$`)
)

// Runner runs an external program. Tests replace it; production uses ExecRunner.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (stdout string, err error)
}

// ExecRunner runs real programs with a clean, non-interactive environment.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l"}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		if msg := strings.TrimSpace(errb.String()); msg != "" {
			err = fmt.Errorf("%w: %s", err, lastLine(msg))
		}
	}
	return out.String(), err
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// Status of one planned item.
type Status string

const (
	Upgrade Status = "upgrade" // apt can install a version that contains the fix
	Skip    Status = "skip"    // nothing to do, or not safe/possible to do automatically
)

// Item is one package, after being checked against this machine.
type Item struct {
	Package    string
	Arch       string
	Installed  string // binary version installed now
	Candidate  string // binary version apt would install
	Fixed      string // source version that contains the fix
	Advisories []string
	Status     Status
	Reason     string // why it is skipped, or what to know
}

// Plan is what would change. Nothing has been changed yet.
type Plan struct {
	Items   []Item
	Changes []string // lines from apt's own simulation: what it would install, including new dependencies
}

// Upgrades returns the items that would be upgraded.
func (p Plan) Upgrades() []Item {
	var out []Item
	for _, it := range p.Items {
		if it.Status == Upgrade {
			out = append(out, it)
		}
	}
	return out
}

// Patcher builds and applies plans.
type Patcher struct {
	Run Runner
}

func New() *Patcher { return &Patcher{Run: ExecRunner{}} }

// group merges items for the same package and keeps the highest fixed version, so one upgrade
// resolves all of its advisories.
type group struct {
	pkg, arch string
	fixed     string
	advisory  []string
}

// Plan checks the server's items against this machine and asks apt (read-only) what it would do.
func (p *Patcher) Plan(ctx context.Context, items []transport.PatchItem) (Plan, error) {
	if len(items) > maxItems {
		items = items[:maxItems]
	}
	var plan Plan
	groups := map[string]*group{}
	var order []string
	for _, it := range items {
		if !pkgRe.MatchString(it.Package) || !verRe.MatchString(it.FixedVersion) || (it.Arch != "" && !archRe.MatchString(it.Arch)) {
			continue // not a Debian-looking name or version: ignored, never passed on
		}
		key := it.Package + ":" + it.Arch
		g := groups[key]
		if g == nil {
			g = &group{pkg: it.Package, arch: it.Arch, fixed: it.FixedVersion}
			groups[key] = g
			order = append(order, key)
		} else if p.versionGE(ctx, it.FixedVersion, g.fixed) {
			g.fixed = it.FixedVersion
		}
		if it.AdvisoryID != "" && len(g.advisory) < 50 {
			g.advisory = append(g.advisory, safeText(it.AdvisoryID))
		}
	}
	sort.Strings(order)

	var targets []string
	for _, key := range order {
		g := groups[key]
		item := p.check(ctx, g)
		plan.Items = append(plan.Items, item)
		if item.Status == Upgrade {
			targets = append(targets, target(item))
		}
	}
	if len(targets) > 0 {
		args := append([]string{"-s", "install", "--only-upgrade", "--no-remove", "-y", "--"}, targets...)
		out, err := p.Run.Run(ctx, aptGet, args...)
		if err != nil {
			return plan, fmt.Errorf("apt could not plan this upgrade (nothing was changed): %w", err)
		}
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "Inst ") || strings.HasPrefix(l, "Remv ") {
				plan.Changes = append(plan.Changes, strings.TrimSpace(l))
			}
		}
		for _, l := range plan.Changes {
			if strings.HasPrefix(l, "Remv ") {
				return plan, errors.New("apt would remove packages to do this; refusing (nothing was changed)")
			}
		}
	}
	return plan, nil
}

func target(it Item) string {
	if it.Arch != "" && it.Arch != "all" {
		return it.Package + ":" + it.Arch
	}
	return it.Package
}

// check decides, from this machine's own state, what can be done for one package.
func (p *Patcher) check(ctx context.Context, g *group) Item {
	it := Item{Package: g.pkg, Arch: g.arch, Fixed: g.fixed, Advisories: g.advisory, Status: Skip}
	if strings.HasPrefix(g.pkg, "linux-image") || strings.HasPrefix(g.pkg, "linux-headers") || g.pkg == "linux" {
		it.Reason = "kernel: update it yourself, because it needs a reboot you should schedule"
		return it
	}
	inst, instSrc, err := p.installed(ctx, g.pkg, g.arch)
	if err != nil {
		it.Reason = "not installed here any more (it will clear on the next check-in)"
		return it
	}
	it.Installed = inst
	if p.versionGE(ctx, instSrc, g.fixed) {
		it.Reason = "already fixed here (it will clear on the next check-in)"
		return it
	}
	cand, candSrc, err := p.candidate(ctx, g.pkg, g.arch)
	if err != nil || cand == "" {
		it.Reason = "apt shows no newer version"
		return it
	}
	it.Candidate = cand
	if !p.versionGE(ctx, candSrc, g.fixed) {
		it.Reason = "the newest version in your apt sources (" + cand + ") does not contain the fix yet; enable the security repository or wait for the distribution"
		return it
	}
	it.Status = Upgrade
	return it
}

func (p *Patcher) installed(ctx context.Context, pkg, arch string) (binVer, srcVer string, err error) {
	name := pkg
	if arch != "" {
		name += ":" + arch
	}
	out, err := p.Run.Run(ctx, dpkgQ, "-W", "-f", "${db:Status-Abbrev}\t${Version}\t${source:Version}\n", name)
	if err != nil {
		return "", "", err
	}
	f := strings.Split(strings.TrimRight(out, "\n"), "\t")
	if len(f) < 3 || !strings.HasPrefix(strings.TrimSpace(f[0]), "ii") {
		return "", "", errors.New("not installed")
	}
	return f[1], f[2], nil
}

// candidate returns the version apt would install and that version's source version.
func (p *Patcher) candidate(ctx context.Context, pkg, arch string) (binVer, srcVer string, err error) {
	name := pkg
	if arch != "" {
		name += ":" + arch
	}
	out, err := p.Run.Run(ctx, aptCache, "policy", name)
	if err != nil {
		return "", "", err
	}
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "Candidate:"); ok {
			binVer = strings.TrimSpace(v)
			break
		}
	}
	if binVer == "" || binVer == "(none)" || !verRe.MatchString(binVer) {
		return "", "", errors.New("no candidate")
	}
	show, err := p.Run.Run(ctx, aptCache, "show", "--no-all-versions", name+"="+binVer)
	if err != nil {
		return binVer, "", err
	}
	return binVer, sourceVersion(show, binVer), nil
}

// sourceVersion reads the "Source: name (version)" line of an apt-cache stanza; with no version
// given, the source version is the binary version.
func sourceVersion(stanza, binVer string) string {
	for _, l := range strings.Split(stanza, "\n") {
		if v, ok := strings.CutPrefix(l, "Source:"); ok {
			if i := strings.Index(v, "("); i >= 0 {
				if j := strings.Index(v[i:], ")"); j > 0 {
					return strings.TrimSpace(v[i+1 : i+j])
				}
			}
			break
		}
	}
	return binVer
}

// versionGE reports a >= b using dpkg's own comparison. Anything dpkg cannot compare counts as
// "no", so an unreadable version never causes an upgrade or a false "already fixed".
func (p *Patcher) versionGE(ctx context.Context, a, b string) bool {
	if !verRe.MatchString(a) || !verRe.MatchString(b) {
		return false
	}
	_, err := p.Run.Run(ctx, dpkg, "--compare-versions", a, "ge", b)
	return err == nil
}

// Result of applying a plan.
type Result struct {
	Package  string
	Fixed    bool
	Detail   string
	Previous string
	Now      string
}

// Apply refreshes apt's package lists, re-plans against fresh data, upgrades only the packages
// that still qualify, then checks each one really contains the fix afterwards.
func (p *Patcher) Apply(ctx context.Context, items []transport.PatchItem) ([]Result, Plan, error) {
	if _, err := p.Run.Run(ctx, aptGet, "update"); err != nil {
		return nil, Plan{}, fmt.Errorf("apt-get update failed (nothing was changed): %w", err)
	}
	plan, err := p.Plan(ctx, items)
	if err != nil {
		return nil, plan, err
	}
	ups := plan.Upgrades()
	if len(ups) == 0 {
		return nil, plan, nil
	}
	args := []string{"install", "--only-upgrade", "--no-remove", "-y", "-o", "Dpkg::Options::=--force-confold", "--"}
	for _, it := range ups {
		args = append(args, target(it))
	}
	_, runErr := p.Run.Run(ctx, aptGet, args...)

	var results []Result
	for _, it := range ups {
		now, src, err := p.installed(ctx, it.Package, it.Arch)
		r := Result{Package: it.Package, Previous: it.Installed, Now: now}
		switch {
		case err != nil:
			r.Detail = "could not read the installed version afterwards"
		case p.versionGE(ctx, src, it.Fixed):
			r.Fixed = true
			r.Detail = "now contains the fix"
		default:
			r.Detail = "still older than the fix"
		}
		results = append(results, r)
	}
	if runErr != nil {
		return results, plan, fmt.Errorf("apt-get reported an error: %w", runErr)
	}
	return results, plan, nil
}

// safeText keeps server-provided advisory ids printable and short.
func safeText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == ':' || r == '.' {
			b.WriteRune(r)
		}
		if b.Len() >= 48 {
			break
		}
	}
	return b.String()
}
