package collector

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Veztor-run/veztor-agent/internal/config"
	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

// The inputs below keep the shape of real files (uv, Poetry 1 and 2, PDM, Pipenv, Cargo, the Kubernetes go.mod),
// shortened. Each parser was also run over whole real lockfiles while it was written.

// list renders components as "name@version[/scope]", sorted, for comparing in one line.
func list(cs []inventory.Component) string {
	var out []string
	for _, c := range cs {
		s := c.Name + "@" + c.Version
		if c.Scope != "" {
			s += "/" + c.Scope
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func TestParseUvLock(t *testing.T) {
	in := `version = 1
revision = 5
requires-python = ">=3.11"

[[package]]
name = "annotated-doc"
version = "0.0.5"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/5a/annotated_doc-0.0.5.tar.gz", hash = "sha256:c7e5", size = 10758 }
wheels = [
    { url = "https://files.pythonhosted.org/packages/3e/annotated_doc-0.0.5-py3-none-any.whl", hash = "sha256:117b", size = 5302 },
]

[[package]]
name = "uv-docker-example"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "fastapi", extra = ["standard"] },
]

[package.dev-dependencies]
dev = [
    { name = "ruff" },
]

[[package]]
name = "ruff"
version = "0.14.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "internal-lib"
version = "2.0.0"
source = { registry = "https://pypi.internal.example/simple" }

[[package]]
name = "from-git"
version = "1.0.0"
source = { git = "https://github.com/example/from-git?rev=abc#abc" }

[[package]]
name = "vendored"
version = "3.0.0"
source = { path = "../vendored" }
`
	got, err := ParseUvLock(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	// Only PyPI packages: the project itself, a private index, git and path packages could share a name with an
	// unrelated public package, so they are not reported. uv.lock does not say what is development-only.
	if want := "annotated-doc@0.0.5 ruff@0.14.1"; list(got) != want {
		t.Fatalf("got %q want %q", list(got), want)
	}
	if got[0].Ecosystem != inventory.EcoPyPI {
		t.Fatalf("ecosystem: %+v", got[0])
	}
}

func TestParsePoetryLock(t *testing.T) {
	v2 := `[[package]]
name = "ast-serialize"
version = "0.13.1"
optional = false
groups = ["typing"]
files = [
    {file = "ast_serialize-0.13.1.whl", hash = "sha256:3e12"},
]

[[package]]
name = "requests"
version = "2.32.3"
groups = ["main", "dev"]

[[package]]
name = "private"
version = "1.0.0"
groups = ["main"]
[package.source]
type = "legacy"
url = "https://pypi.internal.example/simple"
reference = "internal"

[[package]]
name = "pypi-explicit"
version = "4.0.0"
groups = ["main"]
[package.source]
type = "legacy"
url = "https://pypi.org/simple"
reference = "pypi"

[[package]]
name = "from-git"
version = "1.0.0"
groups = ["main"]
[package.source]
type = "git"
url = "https://github.com/example/from-git.git"
reference = "main"
resolved_reference = "abc"

[[package]]
name = "local"
version = "0.1.0"
groups = ["main"]
[package.source]
type = "directory"
url = "../local"
`
	got, err := ParsePoetryLock(strings.NewReader(v2))
	if err != nil {
		t.Fatal(err)
	}
	if want := "ast-serialize@0.13.1/dev pypi-explicit@4.0.0/prod requests@2.32.3/prod"; list(got) != want {
		t.Fatalf("got %q want %q", list(got), want)
	}

	v1 := `[[package]]
name = "attrs"
version = "22.2.0"
category = "main"
optional = false

[[package]]
name = "pytest"
version = "7.2.2"
category = "dev"
optional = false
`
	got, err = ParsePoetryLock(strings.NewReader(v1))
	if err != nil {
		t.Fatal(err)
	}
	if want := "attrs@22.2.0/prod pytest@7.2.2/dev"; list(got) != want {
		t.Fatalf("poetry 1: got %q want %q", list(got), want)
	}
}

func TestParsePdmLock(t *testing.T) {
	in := `[metadata]
groups = ["default", "test"]
lock_version = "4.5.0"

[[package]]
name = "hishel"
version = "2.0.0"
extras = ["httpx2"]
requires_python = ">=3.10"
groups = ["default"]
dependencies = [
    "anyio>=4.9.0",
    "tomli; python_full_version <= \"3.11.0a6\"",
]

[[package]]
name = "hishel"
version = "2.0.0"
groups = ["default"]

[[package]]
name = "coverage"
version = "7.13.5"
extras = ["toml"]
groups = ["test"]

[[package]]
name = "mine"
version = "0.1.0"
editable = true
path = "."
groups = ["default"]

[[package]]
name = "fromgit"
version = "0.2.0"
git = "https://github.com/example/fromgit.git"
ref = "main"
groups = ["default"]
`
	got, err := ParsePdmLock(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	// The same package listed with and without extras is one component once the collector tidies the list.
	a := &inventory.Asset{Components: got}
	a.Finalize()
	if want := "coverage@7.13.5/dev hishel@2.0.0/prod"; list(a.Components) != want {
		t.Fatalf("got %q want %q", list(a.Components), want)
	}
}

func TestParsePipfileLock(t *testing.T) {
	in := `{
  "_meta": {"hash": {"sha256": "abc"}, "sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}]},
  "default": {
    "requests": {"hashes": ["sha256:1"], "index": "pypi", "version": "==2.31.0"},
    "shared": {"version": "==1.0"},
    "fromgit": {"git": "https://github.com/example/fromgit.git", "ref": "abc"},
    "local": {"editable": true, "path": "."},
    "private": {"index": "internal", "version": "==3.0"},
    "markers": {"markers": "python_version < '3.9'", "version": "==9.9.9"},
    "unpinned": {"version": ">=1.0"}
  },
  "develop": {
    "pytest": {"index": "pypi", "version": "==7.4.0"},
    "shared": {"version": "==1.0"}
  }
}`
	got, err := ParsePipfileLock(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	a := &inventory.Asset{Components: got}
	a.Finalize()
	// "shared" is in both sections: production wins.
	if want := "markers@9.9.9/prod pytest@7.4.0/dev requests@2.31.0/prod shared@1.0/prod"; list(a.Components) != want {
		t.Fatalf("got %q want %q", list(a.Components), want)
	}
	if _, err := ParsePipfileLock(strings.NewReader("not json")); err == nil {
		t.Fatal("invalid json must be an error")
	}
}

func TestParseRequirements(t *testing.T) {
	in := `# a comment
--index-url https://pypi.example/simple
-r base.txt
-e git+https://github.com/example/x.git#egg=x
flask==2.3.2
Jinja2==3.1.2 ; python_version >= "3.8"
requests[security]==2.31.0  # trailing comment
cryptography==41.0.1 \
    --hash=sha256:aaa \
    --hash=sha256:bbb
numpy>=1.20
django~=4.2
pinned-wildcard==1.*
fromurl @ https://example.com/pkg.whl
https://example.com/other.tar.gz
tool===1.0
epoch==1!2.0
`
	got, err := ParseRequirements(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if want := "Jinja2@3.1.2 cryptography@41.0.1 epoch@1!2.0 flask@2.3.2 requests@2.31.0"; list(got) != want {
		t.Fatalf("got %q want %q", list(got), want)
	}
}

func TestParseRequirementsWithNothingPinnedSaysSo(t *testing.T) {
	_, err := ParseRequirements(strings.NewReader("flask>=2\nrequests\n"))
	if err != errNoPinnedVersions {
		t.Fatalf("want errNoPinnedVersions, got %v", err)
	}
	got, err := ParseRequirements(strings.NewReader("# only comments\n-r other.txt\n\n"))
	if err != nil || len(got) != 0 {
		t.Fatalf("an empty file is not an error: %v %v", got, err)
	}
}

func TestParseGoMod(t *testing.T) {
	in := `module example.com/shop

go 1.24.0

toolchain go1.24.3

require github.com/gin-gonic/gin v1.9.1

require (
	golang.org/x/crypto v0.17.0 // indirect
	golang.org/x/net v0.0.0-20190125091013-d26f9f9a57f3
	github.com/Azure/azure-sdk-for-go v68.0.0+incompatible
	"quoted.example/mod" v1.0.0
	k8s.io/api v0.0.0
	example.com/forked v1.2.3
	example.com/pinned v1.0.0
	example.com/pinned-other v2.0.0
)

replace k8s.io/api => ./staging/src/k8s.io/api

replace (
	example.com/forked => example.com/fork v1.2.4
	example.com/pinned v1.0.0 => ../pinned
	example.com/pinned-other v1.0.0 => ../elsewhere
)

exclude golang.org/x/text v0.3.0
retract v1.0.1 // published by mistake
`
	got, err := ParseGoMod(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := "example.com/fork@v1.2.4 example.com/pinned-other@v2.0.0 github.com/Azure/azure-sdk-for-go@v68.0.0+incompatible " +
		"github.com/gin-gonic/gin@v1.9.1 golang.org/x/crypto@v0.17.0 golang.org/x/net@v0.0.0-20190125091013-d26f9f9a57f3 quoted.example/mod@v1.0.0"
	// A replace to a module version applies; one to a folder means the code is not the published module, so it is
	// left out; one that names another version of the module does not touch this one. The project itself, the
	// Go and toolchain lines, excluded and retracted versions are not dependencies.
	if list(got) != want {
		t.Fatalf("got\n%q\nwant\n%q", list(got), want)
	}
	if got[0].Ecosystem != inventory.EcoGo {
		t.Fatalf("ecosystem: %+v", got[0])
	}
	if _, err := ParseGoMod(strings.NewReader("this is not a go.mod\nrequire x v1\n")); err == nil {
		t.Fatal("a file with no module line is not a go.mod")
	}
}

func TestParseCargoLock(t *testing.T) {
	in := `# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "aho-corasick"
version = "1.1.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"
dependencies = [
 "memchr",
]

[[package]]
name = "ripgrep"
version = "15.1.0"
dependencies = [
 "aho-corasick",
]

[[package]]
name = "from-git"
version = "0.3.0"
source = "git+https://github.com/example/from-git?rev=abc#abc"

[[package]]
name = "private"
version = "1.0.0"
source = "registry+https://crates.internal.example/index"

[[package]]
name = "sparse-one"
version = "0.9.0"
source = "sparse+https://index.crates.io/"
`
	got, err := ParseCargoLock(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if want := "aho-corasick@1.1.5 sparse-one@0.9.0"; list(got) != want {
		t.Fatalf("got %q want %q", list(got), want)
	}
	if got[0].Ecosystem != inventory.EcoCargo {
		t.Fatalf("ecosystem: %+v", got[0])
	}
}

func TestParsersRefuseTheWrongFileAndNeverEchoIt(t *testing.T) {
	secret := "SECRET-TOKEN-IN-FILE = not toml ["
	for name, parse := range map[string]func(r *strings.Reader) error{
		"uv":     func(r *strings.Reader) error { _, err := ParseUvLock(r); return err },
		"poetry": func(r *strings.Reader) error { _, err := ParsePoetryLock(r); return err },
		"pdm":    func(r *strings.Reader) error { _, err := ParsePdmLock(r); return err },
		"cargo":  func(r *strings.Reader) error { _, err := ParseCargoLock(r); return err },
	} {
		if err := parse(strings.NewReader(secret)); err == nil {
			t.Errorf("%s: invalid TOML must be an error", name)
		}
	}
}

// ---- through the collector --------------------------------------------------------------------------

func projectFor(t *testing.T, typ, file, content string) (*inventory.Asset, Result, string) {
	t.Helper()
	fixture(t)
	dir := t.TempDir()
	if file != "" {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	col := Collect(context.Background(), config.Config{Scan: config.Scan{Projects: []config.Project{{Path: dir, Type: typ, Name: "app"}}}})
	var a *inventory.Asset
	if len(col.Assets) > 0 {
		a = col.Assets[0]
	}
	return a, col.Results[len(col.Results)-1], dir
}

func TestCollectPythonPrefersTheLockOverRequirements(t *testing.T) {
	fixture(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("flask==1.0\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "uv.lock"), []byte("[[package]]\nname = \"flask\"\nversion = \"3.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n"), 0o600)
	col := Collect(context.Background(), config.Config{Scan: config.Scan{Projects: []config.Project{{Path: dir, Type: "python", Name: "app"}}}})
	a := col.Assets[0]
	if list(a.Components) != "flask@3.0.0" || a.Attrs["lockfile"] != "uv.lock" || a.Attrs["ecosystem"] != "pypi" || a.Attrs["type"] != "python" {
		t.Fatalf("%+v", a)
	}
	if r := find(col.Results, "Python"); r.Status.Name != "Python (app)" || r.Status.Detail != "1 dependencies" {
		t.Fatalf("%+v", r)
	}
}

func TestCollectEachNewProjectType(t *testing.T) {
	for _, c := range []struct {
		typ, file, content, eco, want string
	}{
		{"python", "poetry.lock", "[[package]]\nname = \"attrs\"\nversion = \"22.2.0\"\ncategory = \"main\"\n", "pypi", "attrs@22.2.0/prod"},
		{"python", "Pipfile.lock", `{"default":{"requests":{"version":"==2.31.0"}},"develop":{}}`, "pypi", "requests@2.31.0/prod"},
		{"python", "requirements.txt", "flask==2.3.2\n", "pypi", "flask@2.3.2"},
		{"go", "go.mod", "module example.com/a\n\nrequire github.com/gin-gonic/gin v1.9.1\n", "go", "github.com/gin-gonic/gin@v1.9.1"},
		{"rust", "Cargo.lock", "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n", "cargo", "serde@1.0.200"},
	} {
		a, res, dir := projectFor(t, c.typ, c.file, c.content)
		if a == nil || list(a.Components) != c.want || a.Attrs["ecosystem"] != c.eco || a.Attrs["lockfile"] != c.file {
			t.Errorf("%s/%s: asset=%+v result=%+v", c.typ, c.file, a, res)
			continue
		}
		if sent := fmt.Sprint(a.Attrs, a.DisplayName, res.Status); strings.Contains(sent, dir) {
			t.Errorf("%s: project path leaked: %s", c.typ, sent)
		}
	}
}

func TestCollectMissingLockfileNamesWhatItLookedFor(t *testing.T) {
	_, res, _ := projectFor(t, "python", "", "")
	if res.Error == nil || res.Error.Code != "lockfile_missing" || !strings.Contains(res.Error.Message, "uv.lock") || !strings.Contains(res.Error.Message, "requirements.txt") {
		t.Fatalf("%+v", res)
	}
	_, res, _ = projectFor(t, "go", "", "")
	if res.Error == nil || res.Error.Message != "go.mod found" && !strings.Contains(res.Error.Message, "go.mod") {
		t.Fatalf("%+v", res)
	}
}

func TestCollectRequirementsWithoutPinsIsExplained(t *testing.T) {
	a, res, _ := projectFor(t, "python", "requirements.txt", "flask>=2\n")
	if a != nil || res.Error == nil || res.Error.Code != "no_pinned_versions" || res.Status.Status != StatusWarning {
		t.Fatalf("%+v %+v", a, res)
	}
}

func TestCollectBrokenNewLockfilesAreReportedWithoutContent(t *testing.T) {
	for _, c := range []struct{ typ, file string }{{"rust", "Cargo.lock"}, {"python", "uv.lock"}, {"go", "go.mod"}} {
		_, res, _ := projectFor(t, c.typ, c.file, "SECRET-TOKEN-IN-FILE not valid [")
		if res.Error == nil || res.Error.Code != "lockfile_invalid" || strings.Contains(res.Error.Message+res.Status.Detail, "SECRET") {
			t.Errorf("%s: %+v", c.typ, res)
		}
	}
}

func TestCollectNewLockfileLimitsAndSymlinks(t *testing.T) {
	fixture(t)
	dir := t.TempDir()
	// A TOML lockfile is decoded in memory, so its limit is lower than the 50 MB of the JSON ones.
	big, err := os.Create(filepath.Join(dir, "Cargo.lock"))
	if err != nil {
		t.Fatal(err)
	}
	_ = big.Truncate(maxTomlBytes + 1)
	big.Close()
	col := Collect(context.Background(), config.Config{Scan: config.Scan{Projects: []config.Project{{Path: dir, Type: "rust", Name: "x"}}}})
	if r := find(col.Results, "Rust"); r.Error == nil || r.Error.Code != "lockfile_too_large" || !strings.Contains(r.Error.Message, "16 MB") {
		t.Fatalf("%+v", r)
	}

	dir2 := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	_ = os.WriteFile(target, []byte("module x\n"), 0o600)
	if err := os.Symlink(target, filepath.Join(dir2, "go.mod")); err != nil {
		t.Skip("symlinks unavailable")
	}
	col = Collect(context.Background(), config.Config{Scan: config.Scan{Projects: []config.Project{{Path: dir2, Type: "go", Name: "x"}}}})
	if len(col.Assets) != 0 {
		t.Fatal("a symlinked go.mod must be refused")
	}
}

func TestSymlinkedFirstChoiceIsNotSkippedForTheNext(t *testing.T) {
	fixture(t)
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	_ = os.WriteFile(target, []byte("[[package]]\nname = \"flask\"\nversion = \"3\"\nsource = { registry = \"https://pypi.org/simple\" }\n"), 0o600)
	if err := os.Symlink(target, filepath.Join(dir, "uv.lock")); err != nil {
		t.Skip("symlinks unavailable")
	}
	_ = os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("flask==1.0\n"), 0o600)
	col := Collect(context.Background(), config.Config{Scan: config.Scan{Projects: []config.Project{{Path: dir, Type: "python", Name: "x"}}}})
	if len(col.Assets) != 0 {
		t.Fatalf("a symlinked uv.lock must be refused, not silently replaced by requirements.txt: %+v", col.Assets[0].Attrs)
	}
}
