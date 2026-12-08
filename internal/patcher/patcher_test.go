package patcher

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/Veztor-run/veztor-agent/internal/transport"
)

// fakeRunner answers apt/dpkg calls from a table and records every command run. Version
// comparison uses the real dpkg when available, else a trivial string compare.
type fakeRunner struct {
	installed map[string]string // pkg -> "bin\tsrc"
	policy    map[string]string // pkg -> candidate binary version
	source    map[string]string // pkg=ver -> source version
	calls     [][]string
	installOK bool
	afterSrc  map[string]string // pkg -> source version once installed
	done      bool
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	switch {
	case strings.HasSuffix(name, "dpkg-query"):
		pkg := args[len(args)-1]
		if f.done {
			if s, ok := f.afterSrc[pkg]; ok {
				return "ii \t" + s + "\t" + s + "\n", nil
			}
		}
		v, ok := f.installed[pkg]
		if !ok {
			return "", errors.New("not found")
		}
		return "ii \t" + v + "\n", nil
	case strings.HasSuffix(name, "apt-cache") && args[0] == "policy":
		c, ok := f.policy[args[1]]
		if !ok {
			return "", errors.New("unknown")
		}
		return "x:\n  Installed: 1\n  Candidate: " + c + "\n", nil
	case strings.HasSuffix(name, "apt-cache") && args[0] == "show":
		if s, ok := f.source[args[2]]; ok {
			return "Package: x\nSource: x (" + s + ")\nVersion: y\n", nil
		}
		return "Package: x\nVersion: y\n", nil
	case strings.HasSuffix(name, "dpkg"):
		if _, err := exec.LookPath("dpkg"); err == nil {
			return "", exec.Command("dpkg", args...).Run()
		}
		return "", errors.New("no dpkg")
	case strings.HasSuffix(name, "apt-get"):
		if args[0] == "-s" {
			return "Inst openssl [3.0.1-1] (3.0.2-1 Debian-Security)\n", nil
		}
		if args[0] == "install" {
			f.done = f.installOK
			if !f.installOK {
				return "", errors.New("exit 100")
			}
		}
		return "", nil
	}
	return "", errors.New("unexpected: " + name)
}

func needDpkg(t *testing.T) {
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg not available")
	}
}

func item(pkg, fixed string) transport.PatchItem {
	return transport.PatchItem{FindingID: "f", AdvisoryID: "CVE-2024-0001", Package: pkg, FixedVersion: fixed}
}

func TestPlanUpgradeWhenCandidateHasFix(t *testing.T) {
	needDpkg(t)
	r := &fakeRunner{
		installed: map[string]string{"openssl": "3.0.1-1\t3.0.1-1"},
		policy:    map[string]string{"openssl": "3.0.2-1"},
	}
	plan, err := (&Patcher{Run: r}).Plan(context.Background(), []transport.PatchItem{item("openssl", "3.0.2-1")})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Upgrades()) != 1 || plan.Items[0].Candidate != "3.0.2-1" {
		t.Fatalf("plan: %+v", plan)
	}
	if len(plan.Changes) != 1 {
		t.Fatalf("changes: %v", plan.Changes)
	}
}

func TestPlanSkips(t *testing.T) {
	needDpkg(t)
	r := &fakeRunner{
		installed: map[string]string{
			"fixedpkg": "2.0-1\t2.0-1",
			"oldpkg":   "1.0-1\t1.0-1",
			"nofix":    "1.0-1\t1.0-1",
		},
		policy: map[string]string{"fixedpkg": "2.0-1", "oldpkg": "1.0-1", "nofix": "1.1-1"},
	}
	plan, err := (&Patcher{Run: r}).Plan(context.Background(), []transport.PatchItem{
		item("fixedpkg", "2.0-1"),    // already fixed
		item("oldpkg", "1.5-1"),      // apt has nothing newer than installed
		item("nofix", "1.5-1"),       // candidate exists but is still too old
		item("gone", "1.0"),          // not installed
		item("linux-image-6.1", "9"), // kernel: never automatic
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Upgrades()) != 0 {
		t.Fatalf("expected no upgrades: %+v", plan.Items)
	}
	for _, c := range r.calls {
		if c[0] == aptGet && c[1] == "install" {
			t.Fatal("must not install anything")
		}
	}
}

func TestPlanIgnoresUnsafeNames(t *testing.T) {
	r := &fakeRunner{}
	plan, err := (&Patcher{Run: r}).Plan(context.Background(), []transport.PatchItem{
		item("--allow-unauthenticated", "1"),
		item("bash; rm -rf /", "1"),
		item("Openssl", "1"),
		{Package: "ok", FixedVersion: "1 --force-yes"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Items) != 0 || len(r.calls) != 0 {
		t.Fatalf("unsafe input reached a command: %+v %v", plan.Items, r.calls)
	}
}

func TestApplyUpgradesAndVerifies(t *testing.T) {
	needDpkg(t)
	r := &fakeRunner{
		installed: map[string]string{"openssl": "3.0.1-1\t3.0.1-1"},
		policy:    map[string]string{"openssl": "3.0.2-1"},
		installOK: true,
		afterSrc:  map[string]string{"openssl": "3.0.2-1"},
	}
	results, _, err := (&Patcher{Run: r}).Apply(context.Background(), []transport.PatchItem{item("openssl", "3.0.2-1")})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || !results[0].Fixed {
		t.Fatalf("results: %+v", results)
	}
	var install []string
	for _, c := range r.calls {
		if c[0] == aptGet && c[1] == "install" {
			install = c
		}
	}
	got := strings.Join(install, " ")
	if !strings.Contains(got, "--only-upgrade") || !strings.Contains(got, "--no-remove") || !strings.HasSuffix(got, "-- openssl") {
		t.Fatalf("install command: %s", got)
	}
}

func TestApplyReportsFailure(t *testing.T) {
	needDpkg(t)
	r := &fakeRunner{
		installed: map[string]string{"openssl": "3.0.1-1\t3.0.1-1"},
		policy:    map[string]string{"openssl": "3.0.2-1"},
		installOK: false,
	}
	results, _, err := (&Patcher{Run: r}).Apply(context.Background(), []transport.PatchItem{item("openssl", "3.0.2-1")})
	if err == nil {
		t.Fatal("expected an error")
	}
	if len(results) != 1 || results[0].Fixed {
		t.Fatalf("a failed install must not be reported fixed: %+v", results)
	}
}

func TestSourceVersion(t *testing.T) {
	if got := sourceVersion("Package: a\nSource: glibc (2.36-9)\n", "2.36-9+b1"); got != "2.36-9" {
		t.Fatal(got)
	}
	if got := sourceVersion("Package: a\nVersion: 1\n", "1"); got != "1" {
		t.Fatal(got)
	}
}
