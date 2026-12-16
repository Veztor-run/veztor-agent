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
	// Container names are sent once allowed. The image is known by its id: its names and digest stay here.
	if a["containers"] != "web-1, web-2" || a["source"] != "registry" || img.DisplayName != "image aaa" {
		t.Fatalf("identity: %+v display=%q", a, img.DisplayName)
	}
	sent, _ := json.Marshal([]any{col.Assets, col.Results})
	for _, private := range []string{"shop/web", "repo@sha256"} {
		if strings.Contains(string(sent), private) {
			t.Fatalf("%q sent: %s", private, sent)
		}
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

func TestDockerNamesFalseRefusesContainerNames(t *testing.T) {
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
	if sent, _ := json.Marshal(Collect(context.Background(), cfg)); strings.Contains(string(sent), "web-1") {
		t.Fatalf("container name sent with docker_names: false: %s", sent)
	}
}

func TestDockerNeverSendsImageNames(t *testing.T) {
	fixture(t)
	fd := &fakeDocker{
		containers: []map[string]any{ctr("c1", "sha256:aaa", "db", "running")},
		images:     map[string]fakeImage{"sha256:aaa": debianImage("sha256:aaa", "registry.acme.internal/clientx/api:prod")},
		hubName:    "acme/clientx-db",
	}
	startDocker(t, fd)
	cfg := dockerCfg()
	cfg.Scan.ContainerNames = true
	sent, _ := json.Marshal(Collect(context.Background(), cfg))
	for _, private := range []string{"acme", "clientx", ":prod", "\"tags\"", "hub_"} {
		if strings.Contains(string(sent), private) {
			t.Fatalf("%q sent: %s", private, sent)
		}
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
