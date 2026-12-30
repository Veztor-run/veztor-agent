// Package inventory defines what the agent reports: assets (a host, an application project)
// and the components (packages, dependencies) installed on them.
package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
)

// Limits mirror the server's validation so one odd package cannot cause a whole snapshot to be rejected.
const (
	MaxComponents = 20000
	maxName       = 255
	maxVersion    = 128
	maxField      = 255
	maxAttrs      = 32
	maxAttrValue  = 500
)

const (
	KindHost    = "host"
	KindProject = "project"
	// KindContainer is the image behind one or more running containers.
	KindContainer = "container"

	EcoDeb      = "deb"
	EcoApk      = "apk"
	EcoNpm      = "npm"
	EcoComposer = "composer"
	EcoPyPI     = "pypi"
	EcoGo       = "go"
	EcoCargo    = "cargo"
)

type Component struct {
	Ecosystem     string `json:"ecosystem"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	SourceName    string `json:"source_name,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
	Arch          string `json:"arch,omitempty"`
	Scope         string `json:"scope,omitempty"` // prod | dev
	// Obsolete: deb only, no apt source on the machine offers this package any more (left over
	// from an older release, or an old kernel). Omitted when false.
	Obsolete bool `json:"obsolete,omitempty"`
	// NeededBy: obsolete packages only, the installed packages that would have to be removed with
	// this one. Empty means none does; nil (omitted) means unknown.
	NeededBy *[]string `json:"needed_by,omitempty"`
}

type Asset struct {
	Kind        string            `json:"kind"`
	StableKey   string            `json:"stable_key"`
	DisplayName string            `json:"display_name"`
	Attrs       map[string]string `json:"attrs"`
	ContentHash string            `json:"content_hash"`
	Components  []Component       `json:"components"`
}

func sum32(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:16])
}

// The "rorschach-" prefixes below are the project's former name. They are hash salts, so changing them would
// give every connected server, project and image a new id; they stay as they are.

// HostKey is stable across restarts and reinstalls of the agent on the same machine, and does not
// reveal the machine id itself.
func HostKey(machineID string) string { return "host:" + sum32("rorschach-host-v1:"+machineID) }

// ProjectKey identifies a configured application directory on a given machine.
func ProjectKey(machineID, path string) string {
	return "project:" + sum32("rorschach-project-v1:"+machineID+":"+filepath.Clean(path))
}

// ImageKey identifies a container image on a given machine (images are shared by their containers).
func ImageKey(machineID, imageID string) string {
	return "container:" + sum32("rorschach-image-v1:"+machineID+":"+imageID)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// Finalize cleans the component list, applies the server's limits, orders it deterministically and
// computes the content hash. Two snapshots with the same content always hash equally, regardless
// of the order in which packages were discovered.
func (a *Asset) Finalize() {
	type key struct{ eco, name, ver, arch string }
	seen := map[key]int{}
	out := make([]Component, 0, len(a.Components))
	for _, c := range a.Components {
		c.Name, c.Version = strings.TrimSpace(c.Name), strings.TrimSpace(c.Version)
		if c.Name == "" || c.Version == "" || len(c.Name) > maxName || len(c.Version) > maxVersion {
			continue // unusable entry; skipping one is better than losing the whole snapshot
		}
		c.SourceName, c.SourceVersion = clip(c.SourceName, maxField), clip(c.SourceVersion, maxVersion)
		c.Arch = clip(c.Arch, 32)
		k := key{c.Ecosystem, c.Name, c.Version, c.Arch}
		if i, dup := seen[k]; dup {
			if c.Scope == "prod" { // a package used in production wins over a dev-only mention
				out[i].Scope = "prod"
			}
			continue
		}
		seen[k] = len(out)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.Ecosystem != y.Ecosystem {
			return x.Ecosystem < y.Ecosystem
		}
		if x.Name != y.Name {
			return x.Name < y.Name
		}
		if x.Version != y.Version {
			return x.Version < y.Version
		}
		return x.Arch < y.Arch
	})
	if len(out) > MaxComponents {
		out = out[:MaxComponents]
		a.setAttr("truncated", "true")
	}
	a.Components = out
	a.limitAttrs()
	a.ContentHash = a.hash()
}

func (a *Asset) setAttr(k, v string) {
	if a.Attrs == nil {
		a.Attrs = map[string]string{}
	}
	a.Attrs[k] = v
}

func (a *Asset) limitAttrs() {
	if a.Attrs == nil {
		a.Attrs = map[string]string{}
	}
	keys := make([]string, 0, len(a.Attrs))
	for k := range a.Attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	kept := 0
	for _, k := range keys {
		// "truncated" is set by Finalize itself and must always survive the attribute cap.
		if k == "truncated" {
			continue
		}
		if kept >= maxAttrs-1 || len(k) > 64 {
			delete(a.Attrs, k)
			continue
		}
		kept++
		a.Attrs[k] = clip(a.Attrs[k], maxAttrValue)
	}
}

func (a *Asset) hash() string {
	h := sha256.New()
	attrs, _ := json.Marshal(a.Attrs) // map keys are sorted by encoding/json
	h.Write([]byte(a.Kind + "\n" + a.StableKey + "\n" + a.DisplayName + "\n" + string(attrs) + "\n"))
	for _, c := range a.Components {
		line := strings.Join([]string{c.Ecosystem, c.Name, c.Version, c.SourceName, c.SourceVersion, c.Arch, c.Scope}, "\x00")
		if c.Obsolete { // only then, so assets with no obsolete package keep the hash they had
			line += "\x00obsolete"
		}
		if c.NeededBy != nil {
			line += "\x00needed:" + strings.Join(*c.NeededBy, ",")
		}
		h.Write([]byte(line + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}
