// Package patcher upgrades Debian/Ubuntu packages that Veztor reports as vulnerable.
//
// It is the only part of the agent that changes the machine, and it runs only when a person
// starts `veztor-agent patch --apply` as root. The server's answer is treated as data and is
// never trusted to decide what to run: every item is re-checked against this machine (the package
// is installed, its version really is older than the fix, and the version apt would install
// really contains the fix), and the only command that changes anything is
// `apt-get install --only-upgrade --no-remove -- <validated package names>`.
//
// What it cannot upgrade it explains: a package no apt source offers any more (a leftover from an
// older release, or an old kernel) has to be removed, so the plan names the installed programs that
// still use it (`apt-cache rdepends`) and checks with apt's simulation (`apt-get -s remove`) what
// removing the others would take. It never removes anything itself.
package patcher

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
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

// Kind says, in one word, what a person should do about an item.
type Kind string

const (
	KindUpgrade    Kind = "upgrade"     // the patch command upgrades it
	KindLeftover   Kind = "leftover"    // no apt source offers it any more: remove it
	KindOldKernel  Kind = "old_kernel"  // a package of a kernel the machine no longer runs: remove it
	KindKernel     Kind = "kernel"      // the running kernel: update it and restart, at a time you choose
	KindNotYet     Kind = "not_yet"     // the fix is announced but not published for this system yet: wait
	KindNoSecurity Kind = "no_security" // the fix is published, but the security source is not set up
	KindNoNewer    Kind = "no_newer"    // apt shows no newer version (nothing published for this system)
	KindDone       Kind = "done"        // already fixed, or not installed any more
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
	Kind       Kind
	Reason     string   // why it is skipped, or what to know
	UsedBy     []string // leftovers only: installed packages that still depend on it (other leftovers left out)
}

// Plan is what would change. Nothing has been changed yet.
type Plan struct {
	Items   []Item
	Changes []string // lines from apt's own simulation: what it would install, including new dependencies
	// Kernel is the running kernel release, for example "6.12.122+deb13-amd64" (empty when unknown).
	Kernel string
	// RemoveAlso lists packages that removing the leftovers nothing needs would also remove, from
	// apt's own simulation. Normally empty.
	RemoveAlso []string
}

// ByKind returns the items of one kind, in plan order.
func (p Plan) ByKind(k Kind) []Item {
	var out []Item
	for _, it := range p.Items {
		if it.Kind == k {
			out = append(out, it)
		}
	}
	return out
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
	// KernelRelease returns the running kernel ("6.12.122+deb13-amd64"); tests replace it.
	KernelRelease func() string

	security *bool // whether apt has a security source, read once per plan
}

func New() *Patcher { return &Patcher{Run: ExecRunner{}, KernelRelease: runningKernel} }

// runningKernel reads the running kernel release; empty when unreadable or odd-looking.
func runningKernel() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	k := strings.TrimSpace(string(b))
	if !kernelRe.MatchString(k) {
		return ""
	}
	return k
}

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
	p.security = nil
	if p.KernelRelease != nil {
		plan.Kernel = p.KernelRelease()
	}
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
		item := p.check(ctx, g, plan.Kernel)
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
	p.explainLeftovers(ctx, &plan)
	return plan, nil
}

// explainLeftovers finds, for each leftover, which installed programs still depend on it, and asks
// apt (simulation only) what removing the ones nothing needs would remove. It changes nothing.
func (p *Patcher) explainLeftovers(ctx context.Context, plan *Plan) {
	removable := map[string]bool{}
	for _, it := range plan.Items {
		if it.Kind == KindLeftover || it.Kind == KindOldKernel {
			removable[it.Package] = true
		}
	}
	if len(removable) == 0 {
		return
	}
	// Who depends on each leftover. A leftover needed only by another leftover is needed by whatever
	// needs that one, so follow such chains until nothing changes.
	direct := map[string][]string{}
	for _, it := range plan.Items {
		if it.Kind != KindLeftover {
			continue
		}
		out, err := p.Run.Run(ctx, aptCache, "rdepends", "--installed", "--no-recommends", "--no-suggests",
			"--no-conflicts", "--no-breaks", "--no-replaces", "--no-enhances", target(it))
		if err != nil {
			direct[it.Package] = []string{"(unknown)"} // cannot tell: never offered as free to remove
			continue
		}
		direct[it.Package] = reverseDepends(out, it.Package)
	}
	users := map[string]map[string]bool{}
	for pkg, deps := range direct {
		users[pkg] = map[string]bool{}
		for _, d := range deps {
			if !removable[d] {
				users[pkg][d] = true
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for pkg, deps := range direct {
			for _, d := range deps {
				for u := range users[d] {
					if !users[pkg][u] {
						users[pkg][u] = true
						changed = true
					}
				}
			}
		}
	}
	for i := range plan.Items {
		it := &plan.Items[i]
		if it.Kind != KindLeftover {
			continue
		}
		for u := range users[it.Package] {
			it.UsedBy = append(it.UsedBy, u)
		}
		sort.Strings(it.UsedBy)
	}
	var names []string
	for _, it := range plan.Items {
		if (it.Kind == KindLeftover && len(it.UsedBy) == 0) || it.Kind == KindOldKernel {
			names = append(names, target(it))
		}
	}
	if len(names) == 0 {
		return
	}
	out, err := p.Run.Run(ctx, aptGet, append([]string{"-s", "remove", "--"}, names...)...)
	if err != nil {
		return
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "Remv" {
			name := strings.SplitN(f[1], ":", 2)[0]
			if !removable[name] && pkgRe.MatchString(name) {
				plan.RemoveAlso = append(plan.RemoveAlso, name)
			}
		}
	}
	sort.Strings(plan.RemoveAlso)
}

// reverseDepends reads `apt-cache rdepends` output: the installed packages that depend on pkg,
// leaving out pkg itself and "|" alternatives (another package can satisfy those).
func reverseDepends(out, pkg string) []string {
	seen := map[string]bool{}
	var users []string
	started := false
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		if !started {
			started = t == "Reverse Depends:"
			continue
		}
		if t == "" || strings.HasPrefix(t, "|") {
			continue
		}
		name := strings.SplitN(t, ":", 2)[0]
		if name == pkg || seen[name] || !pkgRe.MatchString(name) {
			continue
		}
		seen[name] = true
		users = append(users, name)
	}
	sort.Strings(users)
	return users
}

func target(it Item) string {
	if it.Arch != "" && it.Arch != "all" {
		return it.Package + ":" + it.Arch
	}
	return it.Package
}

// kernelPkgRe matches the packages of one kernel version: linux-image-6.12.122+deb13-amd64,
// linux-headers-6.8.0-45, linux-kbuild-6.12.122+deb13, linux-modules-extra-6.8.0-45-generic.
var kernelPkgRe = regexp.MustCompile(`^linux-[a-z-]+-[0-9]`)

var kernelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}$`)

// kernelBase drops the flavour: "6.12.122+deb13-amd64" gives "6.12.122+deb13", "6.8.0-45-generic" gives "6.8.0-45".
var flavourRe = regexp.MustCompile(`-[a-z][a-z0-9-]*$`)

// ofRunningKernel reports whether a kernel package belongs to the running kernel. With the running
// kernel unknown, every kernel package counts as running (never called old by mistake).
func ofRunningKernel(pkg, kernel string) bool {
	base := flavourRe.ReplaceAllString(kernel, "")
	if base == "" {
		return true
	}
	return strings.Contains(pkg+"-", "-"+base+"-")
}

// check decides, from this machine's own state, what can be done for one package.
func (p *Patcher) check(ctx context.Context, g *group, kernel string) Item {
	it := Item{Package: g.pkg, Arch: g.arch, Fixed: g.fixed, Advisories: g.advisory, Status: Skip}
	inst, instSrc, err := p.installed(ctx, g.pkg, g.arch)
	if err != nil {
		it.Kind, it.Reason = KindDone, "not installed here any more (it clears at the next check-in)"
		return it
	}
	it.Installed = inst
	if p.versionGE(ctx, instSrc, g.fixed) {
		it.Kind, it.Reason = KindDone, "already fixed here (it clears at the next check-in)"
		return it
	}
	isKernel := kernelPkgRe.MatchString(g.pkg) || g.pkg == "linux"
	cand, candSrc, offered, err := p.candidate(ctx, g.pkg, g.arch)
	if !offered {
		if isKernel && !ofRunningKernel(g.pkg, kernel) {
			it.Kind, it.Reason = KindOldKernel, "belongs to an older kernel this server no longer runs: remove it"
		} else if isKernel {
			it.Kind, it.Reason = KindKernel, "the running kernel: install the newer one and restart"
		} else {
			it.Kind, it.Reason = KindLeftover, "none of your package sources offer it any more, so no update will reach it: remove it"
		}
		return it
	}
	if isKernel {
		it.Kind, it.Reason = KindKernel, "kernel: install it and restart, at a time you choose"
		return it
	}
	if err != nil || cand == "" {
		it.Kind, it.Reason = KindNoNewer, "apt shows no newer version"
		return it
	}
	it.Candidate = cand
	if !p.versionGE(ctx, candSrc, g.fixed) {
		if p.hasSecuritySource(ctx) {
			it.Kind, it.Reason = KindNotYet, "the fix is announced but not published for your system yet: nothing to do now"
		} else {
			it.Kind, it.Reason = KindNoSecurity, "the fix comes from the security updates source, which this server does not use"
		}
		return it
	}
	it.Status, it.Kind = Upgrade, KindUpgrade
	return it
}

// hasSecuritySource reports whether apt is set up to receive security updates (Debian's
// debian-security or Ubuntu's -security suites). Read once per plan.
func (p *Patcher) hasSecuritySource(ctx context.Context) bool {
	if p.security != nil {
		return *p.security
	}
	out, err := p.Run.Run(ctx, aptCache, "policy")
	has := err == nil && (strings.Contains(out, "-security") || strings.Contains(out, "/debian-security"))
	p.security = &has
	return has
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

// candidate returns the version apt would install and that version's source version, and whether
// any apt source offers the package at all (false when its version table names only the dpkg
// status file: apt calls such a package "obsolete").
func (p *Patcher) candidate(ctx context.Context, pkg, arch string) (binVer, srcVer string, offered bool, err error) {
	name := pkg
	if arch != "" {
		name += ":" + arch
	}
	out, err := p.Run.Run(ctx, aptCache, "policy", name)
	if err != nil {
		return "", "", true, err
	}
	offered = offeredBySource(out)
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "Candidate:"); ok {
			binVer = strings.TrimSpace(v)
			break
		}
	}
	if binVer == "" || binVer == "(none)" || !verRe.MatchString(binVer) {
		return "", "", offered, errors.New("no candidate")
	}
	show, err := p.Run.Run(ctx, aptCache, "show", "--no-all-versions", name+"="+binVer)
	if err != nil {
		return binVer, "", offered, err
	}
	return binVer, sourceVersion(show, binVer), offered, nil
}

// sourceLineRe matches a source line of `apt-cache policy` ("        500 http://deb.debian.org/debian
// trixie/main amd64 Packages", "        100 /var/lib/dpkg/status"), not a version line ("     2.6.1 100").
var sourceLineRe = regexp.MustCompile(`^\s+-?[0-9]+ (\S.*)$`)

// offeredBySource reads `apt-cache policy <pkg>`. Without a version table it cannot tell, and says
// "offered", so an unreadable answer never makes a package look obsolete.
func offeredBySource(policy string) bool {
	_, table, found := strings.Cut(policy, "Version table:")
	if !found {
		return true
	}
	sawStatus := false
	for _, l := range strings.Split(table, "\n") {
		m := sourceLineRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if strings.TrimSpace(m[1]) == "/var/lib/dpkg/status" {
			sawStatus = true
			continue
		}
		return true
	}
	return !sawStatus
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
