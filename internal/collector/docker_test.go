package collector

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Veztor-run/veztor-agent/internal/config"
	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

const debianStatus = "Package: libssl3\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u1\nArchitecture: amd64\nSource: openssl\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.2.15-2+b2\nArchitecture: amd64\n"

type fakeImage struct {
	id        string
	tags      []string
	osID      string
	files     map[string]string // path -> contents; "->target" values are symlinks
	secretEnv string
	local     bool // built on this machine: the Engine reports no RepoDigests
}

type fakeDocker struct {
	mu         sync.Mutex
	requests   []string
	uris       []string
	methods    map[string]bool
	containers []map[string]any
	images     map[string]fakeImage
	hubName    string // when set, RepoDigests are "<hubName>@sha256:dddd…" (a Docker Hub image)
	failList   int    // HTTP status to return for the container list (0 = ok)
	archiveHit int
}

func tarOf(name, content string, link string) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if link != "" {
		_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: link})
	} else {
		_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(content))})
		_, _ = tw.Write([]byte(content))
	}
	_ = tw.Close()
	return b.Bytes()
}

// startDocker serves a minimal Docker Engine API on a unix socket and points the collector at it.
func startDocker(t *testing.T, fd *fakeDocker) {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	fd.methods = map[string]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fd.mu.Lock()
		fd.requests = append(fd.requests, r.URL.Path)
		fd.uris = append(fd.uris, r.URL.RequestURI())
		fd.methods[r.Method] = true
		fd.mu.Unlock()
		switch {
		case r.URL.Path == "/containers/json":
			if fd.failList != 0 {
				w.WriteHeader(fd.failList)
				return
			}
			_ = json.NewEncoder(w).Encode(fd.containers)
		case strings.HasPrefix(r.URL.Path, "/images/") && strings.HasSuffix(r.URL.Path, "/json"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/images/"), "/json")
			img, ok := fd.images[id]
			if !ok {
				w.WriteHeader(404)
				return
			}
			// Like the real API, the response carries secrets (Config.Env) the collector must ignore.
			digests := []string{"repo@sha256:dead"}
			if fd.hubName != "" {
				digests = []string{fd.hubName + "@sha256:" + strings.Repeat("d", 64)}
			}
			if img.local {
				digests = nil
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Id": img.id, "RepoTags": img.tags, "RepoDigests": digests, "Architecture": "amd64", "Os": "linux",
				"Config": map[string]any{"Env": []string{"DB_PASSWORD=" + img.secretEnv}},
			})
		case strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/archive"):
			fd.mu.Lock()
			fd.archiveHit++
			fd.mu.Unlock()
			cid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/archive")
			var img fakeImage
			for _, c := range fd.containers {
				if c["Id"] == cid {
					img = fd.images[c["ImageID"].(string)]
				}
			}
			p := r.URL.Query().Get("path")
			content, ok := img.files[p]
			if !ok {
				w.WriteHeader(404)
				return
			}
			if strings.HasPrefix(content, "->") {
				_, _ = w.Write(tarOf(filepath.Base(p), "", strings.TrimPrefix(content, "->")))
				return
			}
			_, _ = w.Write(tarOf(filepath.Base(p), content, ""))
		default:
			w.WriteHeader(404)
		}
	}))
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	old := dockerSocket
	dockerSocket = sock
	t.Cleanup(func() { dockerSocket = old })
}

func debianImage(id string, tags ...string) fakeImage {
	return fakeImage{id: id, tags: tags, secretEnv: "hunter2-super-secret", files: map[string]string{
		"/etc/os-release":      "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
		"/var/lib/dpkg/status": debianStatus,
	}}
}

func ctr(id, image, name, state string) map[string]any {
	return map[string]any{
		"Id": id, "ImageID": image, "Names": []string{"/" + name}, "State": state,
		"Command": "run --token=abc-secret", "Labels": map[string]string{"api_key": "label-secret"},
		"Mounts": []map[string]string{{"Source": "/etc/secrets"}},
	}
}

func dockerCfg() config.Config { return config.Config{Scan: config.Scan{Docker: true}} }

func TestDockerInventoriesImagesOfRunningContainers(t *testing.T) {
	fixture(t)
	fd := &fakeDocker{
		containers: []map[string]any{
			ctr("c1", "sha256:aaa", "web-1", "running"),
			ctr("c2", "sha256:aaa", "web-2", "running"), // same image: one asset
			ctr("c3", "sha256:bbb", "old", "exited"),    // not running: ignored
		},
		images: map[string]fakeImage{"sha256:aaa": debianImage("sha256:aaa", "shop/web:1.4"), "sha256:bbb": debianImage("sha256:bbb")},
	}
	startDocker(t, fd)

	// Until Veztor says container names are allowed, none is sent.
	if sent, _ := json.Marshal(Collect(context.Background(), dockerCfg()).Assets); strings.Contains(string(sent), "web-1") {
		t.Fatalf("container name sent without being allowed: %s", sent)
	}
	cfg := dockerCfg()
	cfg.Scan.ContainerNames = true
	col := Collect(context.Background(), cfg)

	var img *inventory.Asset
	for _, a := range col.Assets {
		if a.Kind == inventory.KindContainer {
			img = a
		}
	}
	if img == nil {
		t.Fatalf("no image asset: %+v", col.Results)
	}
	if img.StableKey != inventory.ImageKey("abc123", "sha256:aaa") {
		t.Fatalf("identity: %+v", img)
	}
	if len(img.Components) != 2 || img.Components[0].Name != "bash" && img.Components[1].Name != "bash" {
		t.Fatalf("components: %+v", img.Components)
	}
	for _, c := range img.Components {
		if c.Ecosystem != inventory.EcoDeb {
			t.Fatalf("ecosystem: %+v", c)
		}
	}
	a := img.Attrs
	if a["os_id"] != "debian" || a["os_version_id"] != "12" || a["os_codename"] != "bookworm" || a["package_manager"] != "dpkg" || a["runtime"] != "docker" || a["image_id"] != "sha256:aaa" {
		t.Fatalf("attrs: %+v", a)
	}
	// Tags and container names are sent so people can recognise the image; the registry digest is only used to tell
	// a downloaded image from a built one and is never kept.
	if a["tags"] != "shop/web:1.4" || a["containers"] != "web-1, web-2" || a["source"] != "registry" || img.DisplayName != "shop/web:1.4" {
		t.Fatalf("names: %+v display=%q", a, img.DisplayName)
	}
	sent, _ := json.Marshal([]any{col.Assets, col.Results})
	if strings.Contains(string(sent), "repo@sha256") {
		t.Fatalf("registry digest leaked: %s", sent)
	}
	if r := find(col.Results, "Docker"); r.Status.Status != StatusOK || !strings.Contains(r.Status.Detail, "1 image from 2 running containers") {
		t.Fatalf("status: %+v", r)
	}
	if len(col.IncompleteKinds) != 0 {
		t.Fatalf("complete run flagged incomplete: %v", col.IncompleteKinds)
	}
	var ref *string
	for _, r := range col.Refs {
		if r.Kind == inventory.KindContainer {
			ref = r.ContentHash
		}
	}
	if ref == nil || *ref != img.ContentHash {
		t.Fatal("container ref must carry the image's hash")
	}
}

func TestDockerNeverKeepsSecretsAndOnlyReads(t *testing.T) {
	fixture(t)
	fd := &fakeDocker{
		containers: []map[string]any{ctr("c1", "sha256:aaa", "web", "running")},
		images:     map[string]fakeImage{"sha256:aaa": debianImage("sha256:aaa", "x:1")},
	}
	startDocker(t, fd)
	col := Collect(context.Background(), dockerCfg())
	blob, _ := json.Marshal(col)
	for _, secret := range []string{"hunter2-super-secret", "abc-secret", "label-secret", "/etc/secrets", "DB_PASSWORD"} {
		if strings.Contains(string(blob), secret) {
			t.Fatalf("%q leaked into the inventory: %s", secret, blob)
		}
	}
	if len(fd.methods) != 1 || !fd.methods["GET"] {
		t.Fatalf("only GET is allowed, saw %v", fd.methods)
	}
	allowed := func(p string) bool {
		return p == "/containers/json" || (strings.HasPrefix(p, "/images/") && strings.HasSuffix(p, "/json")) ||
			(strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/archive"))
	}
	for _, p := range fd.requests {
		if !allowed(p) {
			t.Fatalf("unexpected endpoint %s", p)
		}
	}
}

func TestDockerFollowsOsReleaseSymlinkButOnlyToSystemPaths(t *testing.T) {
	fixture(t)
	img := debianImage("sha256:aaa", "x:1")
	img.files["/etc/os-release"] = "->../usr/lib/os-release"
	img.files["/usr/lib/os-release"] = "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\nID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n"
	evil := debianImage("sha256:bbb", "y:1")
	evil.files["/etc/os-release"] = "->/root/.ssh/id_rsa"
	fd := &fakeDocker{
		containers: []map[string]any{ctr("c1", "sha256:aaa", "a", "running"), ctr("c2", "sha256:bbb", "b", "running")},
		images:     map[string]fakeImage{"sha256:aaa": img, "sha256:bbb": evil},
	}
	startDocker(t, fd)
	col := Collect(context.Background(), dockerCfg())
	var ok *inventory.Asset
	for _, a := range col.Assets {
		if a.Attrs["image_id"] == "sha256:aaa" {
			ok = a
		}
	}
	if ok == nil || ok.Attrs["os_id"] != "ubuntu" {
		t.Fatalf("symlink not followed: %+v", col.Assets)
	}
	for _, u := range fd.uris {
		if strings.Contains(u, "root") || strings.Contains(u, "ssh") {
			t.Fatalf("a path outside the system directories was requested: %s", u)
		}
	}
	// The hostile link was refused: that image failed, nothing outside system directories was requested.
	if r := find(col.Results, "Docker"); r.Status.Status != StatusWarning || !strings.Contains(r.Status.Detail, "1 of 2 images") {
		t.Fatalf("status: %+v", r)
	}
}

func TestDockerOtherDistributionsAreRecordedButNotMatched(t *testing.T) {
	fixture(t)
	alpine := fakeImage{id: "sha256:aaa", tags: []string{"alpine:3.19"}, files: map[string]string{"/etc/os-release": "PRETTY_NAME=\"Alpine Linux v3.19\"\nID=alpine\nVERSION_ID=3.19.1\n"}}
	distroless := fakeImage{id: "sha256:bbb", tags: []string{"gcr.io/distroless/base"}, files: map[string]string{
		"/etc/os-release": "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n"}}
	fd := &fakeDocker{
		containers: []map[string]any{ctr("c1", "sha256:aaa", "a", "running"), ctr("c2", "sha256:bbb", "b", "running")},
		images:     map[string]fakeImage{"sha256:aaa": alpine, "sha256:bbb": distroless},
	}
	startDocker(t, fd)
	col := Collect(context.Background(), dockerCfg())
	if len(col.Assets) != 2 {
		t.Fatalf("want both images recorded, got %d", len(col.Assets))
	}
	for _, a := range col.Assets {
		if len(a.Components) != 0 {
			t.Fatalf("%s must have no components", a.DisplayName)
		}
	}
	if col.Assets[0].Attrs["package_manager"] != "apk" || !strings.Contains(col.Assets[1].Attrs["note"], "no dpkg package database") {
		t.Fatalf("attrs: %+v %+v", col.Assets[0].Attrs, col.Assets[1].Attrs)
	}
	if r := find(col.Results, "Docker"); r.Status.Status != StatusOK || !strings.Contains(r.Status.Detail, "2 not matched yet") {
		t.Fatalf("status: %+v", r)
	}
}

func TestDockerFailuresKeepWhatTheServerHas(t *testing.T) {
	fixture(t)
	// The list call fails: nothing is reported and the kind is flagged so the server does not drop images.
	fd := &fakeDocker{failList: 500}
	startDocker(t, fd)
	col := Collect(context.Background(), dockerCfg())
	if r := find(col.Results, "Docker"); r.Status.Status != StatusWarning || r.Error == nil || r.Error.Code != "docker_api_error" {
		t.Fatalf("status: %+v", r)
	}
	if len(col.IncompleteKinds) != 1 {
		t.Fatalf("must be incomplete: %v", col.IncompleteKinds)
	}
	for _, r := range col.Refs {
		if r.Kind == inventory.KindContainer {
			t.Fatalf("no container refs expected: %+v", r)
		}
	}

	// One image cannot be read: it is listed with no hash (kept as-is), the other is reported.
	fd2 := &fakeDocker{
		containers: []map[string]any{ctr("c1", "sha256:aaa", "a", "running"), ctr("c2", "sha256:missing", "b", "running")},
		images:     map[string]fakeImage{"sha256:aaa": debianImage("sha256:aaa", "x:1")},
	}
	startDocker(t, fd2)
	col = Collect(context.Background(), dockerCfg())
	var withHash, without int
	for _, r := range col.Refs {
		if r.Kind != inventory.KindContainer {
			continue
		}
		if r.ContentHash == nil {
			without++
		} else {
			withHash++
		}
	}
	if withHash != 1 || without != 1 || len(col.Assets) != 1 {
		t.Fatalf("refs with/without hash = %d/%d, assets %d", withHash, without, len(col.Assets))
	}
}

func TestDockerLimitsTheNumberOfImages(t *testing.T) {
	fixture(t)
	fd := &fakeDocker{images: map[string]fakeImage{}}
	for i := 0; i < maxDockerImages+5; i++ {
		id := fmt.Sprintf("sha256:%04d", i)
		fd.containers = append(fd.containers, ctr(fmt.Sprintf("c%d", i), id, fmt.Sprintf("n%d", i), "running"))
		fd.images[id] = debianImage(id, fmt.Sprintf("img:%d", i))
	}
	startDocker(t, fd)
	col := Collect(context.Background(), dockerCfg())
	if len(col.Assets) != maxDockerImages {
		t.Fatalf("assets = %d", len(col.Assets))
	}
	if r := find(col.Results, "Docker"); r.Status.Status != StatusWarning || !strings.Contains(r.Status.Detail, "5 more images were skipped") {
		t.Fatalf("status: %+v", r)
	}
	if len(col.IncompleteKinds) != 1 {
		t.Fatal("a truncated list must not cause the server to drop the skipped images")
	}
}

func TestDockerRejectsHostileArchives(t *testing.T) {
	// Entry name that is not the requested file.
	if _, _, err := firstFileFromTar(bytes.NewReader(tarOf("passwd", "x", "")), "status"); err == nil {
		t.Fatal("a different file name must be refused")
	}
	// Not a regular file or symlink.
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	_ = tw.WriteHeader(&tar.Header{Name: "status", Typeflag: tar.TypeDir})
	_ = tw.Close()
	if _, _, err := firstFileFromTar(&b, "status"); err == nil {
		t.Fatal("a directory must be refused")
	}
	// Oversized and truncated archives.
	big := tar.Header{Name: "status", Typeflag: tar.TypeReg, Size: maxDockerFile + 1}
	var bb bytes.Buffer
	tw = tar.NewWriter(&bb)
	_ = tw.WriteHeader(&big)
	if _, _, err := firstFileFromTar(&bb, "status"); err == nil {
		t.Fatal("an oversized file must be refused")
	}
	if _, _, err := firstFileFromTar(bytes.NewReader([]byte("not a tar")), "status"); err == nil {
		t.Fatal("garbage must be refused")
	}
}

func TestDockerNamesCanBeTurnedOffAndLocalBuildsAreRecognised(t *testing.T) {
	fixture(t)
	fd := &fakeDocker{
		containers: []map[string]any{ctr("c1", "sha256:aaa", "web-1", "running")},
		images:     map[string]fakeImage{"sha256:aaa": debianImage("sha256:aaa", "shop/web:1.4")},
	}
	startDocker(t, fd)
	off := false
	cfg := dockerCfg()
	cfg.Scan.DockerNames = &off
	cfg.Scan.ContainerNames = true // refusing on the server wins over allowing in Veztor
	col := Collect(context.Background(), cfg)
	sent, _ := json.Marshal(col)
	for _, private := range []string{"web-1", "shop/web", "repo@sha256"} {
		if strings.Contains(string(sent), private) {
			t.Fatalf("%q sent with docker_names: false: %s", private, sent)
		}
	}
	for _, a := range col.Assets {
		if a.Kind == inventory.KindContainer && (a.DisplayName != "image aaa" || a.Attrs["source"] != "registry") {
			t.Fatalf("identity without names: %q %+v", a.DisplayName, a.Attrs)
		}
	}
}

func TestUsableTagsAndOrdering(t *testing.T) {
	got := usableTags([]string{"b:1", "<none>:<none>", "a:1", "b:1"})
	if len(got) != 2 || got[0] != "a:1" || got[1] != "b:1" {
		t.Fatalf("tags: %v", got)
	}
}

func TestDockerMarksImagesBuiltOnThisMachine(t *testing.T) {
	fixture(t)
	built := debianImage("sha256:aaa", "myapp-web:latest")
	built.local = true
	fd := &fakeDocker{
		containers: []map[string]any{ctr("c1", "sha256:aaa", "myapp-web-1", "running")},
		images:     map[string]fakeImage{"sha256:aaa": built},
	}
	startDocker(t, fd)
	col := Collect(context.Background(), dockerCfg())
	for _, a := range col.Assets {
		if a.Kind == inventory.KindContainer && a.Attrs["source"] != "local" {
			t.Fatalf("a locally built image must be marked local: %+v", a.Attrs)
		}
	}
}

func TestHubReference(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	cases := []struct {
		name         string
		digests, tag []string
		want         hubRef
	}{
		{"official image", []string{"postgres@" + d}, []string{"postgres:16"}, hubRef{"library/postgres", d, "16"}},
		{"user image", []string{"shop/web@" + d}, []string{"shop/web:1.4", "shop/web:latest"}, hubRef{"shop/web", d, "1.4"}},
		{"explicit docker.io", []string{"docker.io/library/redis@" + d}, []string{"redis:7"}, hubRef{"library/redis", d, "7"}},
		{"digest only, no tag", []string{"nginx@" + d}, nil, hubRef{"library/nginx", d, ""}},
		{"tag of another repo is ignored", []string{"nginx@" + d}, []string{"other/thing:1"}, hubRef{"library/nginx", d, ""}},
		{"other registry", []string{"ghcr.io/acme/web@" + d}, []string{"ghcr.io/acme/web:1"}, hubRef{}},
		{"private registry with port", []string{"registry.local:5000/web@" + d}, nil, hubRef{}},
		{"localhost", []string{"localhost/web@" + d}, nil, hubRef{}},
		{"too many path parts", []string{"a/b/c@" + d}, nil, hubRef{}},
		{"built here: no digests", nil, []string{"myapp:latest"}, hubRef{}},
		{"malformed digest", []string{"nginx@sha256:zz"}, nil, hubRef{}},
		{"uppercase is not a Docker Hub name", []string{"Nginx@" + d}, nil, hubRef{}},
	}
	for _, c := range cases {
		if got := hubReference(c.digests, c.tag); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestDockerSendsHubReferenceOnlyWithNames(t *testing.T) {
	fixture(t)
	fd := &fakeDocker{
		containers: []map[string]any{ctr("c1", "sha256:aaa", "db", "running")},
		images:     map[string]fakeImage{"sha256:aaa": debianImage("sha256:aaa", "postgres:16")},
		hubName:    "postgres",
	}
	startDocker(t, fd)
	col := Collect(context.Background(), dockerCfg())
	var a map[string]string
	for _, as := range col.Assets {
		if as.Kind == inventory.KindContainer {
			a = as.Attrs
		}
	}
	if a["hub_repo"] != "library/postgres" || a["hub_tag"] != "16" || a["hub_digest"] != "sha256:"+strings.Repeat("d", 64) {
		t.Fatalf("hub attrs: %+v", a)
	}
	off := false
	cfg := dockerCfg()
	cfg.Scan.DockerNames = &off
	cfg.Scan.ContainerNames = true // refusing on the server wins over allowing in Veztor
	for _, as := range Collect(context.Background(), cfg).Assets {
		for k := range as.Attrs {
			if strings.HasPrefix(k, "hub_") {
				t.Fatalf("%s sent with docker_names: false", k)
			}
		}
	}
}
