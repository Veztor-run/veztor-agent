package collector

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Veztor-run/veztor-agent/internal/config"
	"github.com/Veztor-run/veztor-agent/internal/inventory"
	"github.com/Veztor-run/veztor-agent/internal/transport"
)

// Docker inventory is opt-in (scan.docker). Access to the Docker socket is effectively root on the host,
// so this collector is deliberately narrow:
//   - it only ever issues GET requests (the client has no way to send anything else);
//   - it uses three endpoints: list running containers, inspect an image, and read a single named file
//     out of a container's filesystem (the OS release and package database);
//   - it decodes only the few fields it needs, so container names, environment variables, labels, mounts
//     and commands (where secrets tend to live) are never kept, even though the API returns them;
//   - image tags and registry digests are not sent either, since they can name private registries
//     and internal projects; an image is shown by its short id and operating system;
//   - it never starts, stops, execs into or modifies anything.
//
// The unit of inventory is the image a running container uses, not the container: the same image in five
// containers is one asset, and its vulnerabilities are the image's.
const (
	maxDockerImages = 40
	maxDockerJSON   = 4 << 20
	maxDockerFile   = 50 << 20
	dockerCallLimit = 30 * time.Second
	dockerTotal     = 3 * time.Minute
)

var errDockerNotFound = errors.New("not found")

type dockerClient struct{ http *http.Client }

func newDockerClient(socket string) *dockerClient {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		DisableKeepAlives: true,
	}
	return &dockerClient{http: &http.Client{Transport: tr, Timeout: dockerCallLimit}}
}

// get is the only way to talk to Docker: a read-only GET.
func (c *dockerClient) get(ctx context.Context, p string, q url.Values) (*http.Response, error) {
	u := "http://docker" + p
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, errDockerNotFound
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("docker API returned HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

func (c *dockerClient) getJSON(ctx context.Context, p string, q url.Values, v any) error {
	resp, err := c.get(ctx, p, q)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(io.LimitReader(resp.Body, maxDockerJSON)).Decode(v)
}

// Only these fields are decoded; everything else in the responses is ignored.
type dockerContainer struct {
	ID      string   `json:"Id"`
	ImageID string   `json:"ImageID"`
	State   string   `json:"State"`
	Names   []string `json:"Names"`
}

type dockerImage struct {
	ID           string `json:"Id"`
	Architecture string `json:"Architecture"`
	Os           string `json:"Os"`
	// RepoTags are the names the image is known by here (shop/web:1.4). RepoDigests exist only for images that were
	// pulled from or pushed to a registry, so an image without any was built on this machine.
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
}

// readFile returns one regular file from a container's filesystem. A symlink (for example
// /etc/os-release -> ../usr/lib/os-release) is followed at most twice and only to system locations.
func (c *dockerClient) readFile(ctx context.Context, containerID, p string) ([]byte, error) {
	for hop := 0; hop < 3; hop++ {
		resp, err := c.get(ctx, "/containers/"+url.PathEscape(containerID)+"/archive", url.Values{"path": {p}})
		if err != nil {
			return nil, err
		}
		data, link, err := firstFileFromTar(resp.Body, path.Base(p))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if link == "" {
			return data, nil
		}
		next := link
		if !path.IsAbs(next) {
			next = path.Join(path.Dir(p), next)
		}
		next = path.Clean(next)
		if !(strings.HasPrefix(next, "/usr/lib/") || strings.HasPrefix(next, "/etc/") || strings.HasPrefix(next, "/lib/")) {
			return nil, fmt.Errorf("%s links outside the system directories", p)
		}
		p = next
	}
	return nil, fmt.Errorf("too many symbolic links")
}

// firstFileFromTar reads the single entry Docker returns for a path: file contents (bounded), or the
// target of a symlink. The entry must carry the name that was asked for.
func firstFileFromTar(r io.Reader, base string) (data []byte, link string, err error) {
	tr := tar.NewReader(io.LimitReader(r, maxDockerFile+1<<20))
	h, err := tr.Next()
	if err != nil {
		return nil, "", fmt.Errorf("unreadable archive: %w", err)
	}
	if path.Base(h.Name) != base {
		return nil, "", errors.New("unexpected archive entry")
	}
	switch h.Typeflag {
	case tar.TypeSymlink:
		return nil, h.Linkname, nil
	case tar.TypeReg:
		if h.Size > maxDockerFile {
			return nil, "", errors.New("file is larger than the 50 MB limit")
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxDockerFile+1))
		if err != nil {
			return nil, "", err
		}
		return b, "", nil
	default:
		return nil, "", errors.New("not a regular file")
	}
}

// shortImageID is the familiar 12-character form of an image id.
func shortImageID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		id = id[:12]
	}
	return id
}

type dockerOutcome struct {
	assets     []*inventory.Asset
	refs       []transport.InventoryRef
	result     Result
	incomplete bool
}

// collectDocker inventories the images behind running containers.
func collectDocker(ctx context.Context, cfg config.Config, machineID string) dockerOutcome {
	name := "Docker"
	if !cfg.Scan.Docker {
		return dockerOutcome{result: Result{Status: transport.CollectorStatus{Name: name, Status: StatusDisabled, Detail: "Turn on in agent.yaml"}}}
	}
	if _, err := osStat(dockerSocket); err != nil {
		return dockerOutcome{incomplete: true, result: failure(name, "docker", "socket_unavailable", fmt.Sprintf("cannot access %s: %v", dockerSocket, shortErr(err)))}
	}
	ctx, cancel := context.WithTimeout(ctx, dockerTotal)
	defer cancel()
	c := newDockerClient(dockerSocket)

	var containers []dockerContainer
	if err := c.getJSON(ctx, "/containers/json", nil, &containers); err != nil {
		code := "docker_api_error"
		if strings.Contains(err.Error(), "permission denied") {
			code = "socket_permission_denied"
		}
		return dockerOutcome{incomplete: true, result: failure(name, "docker", code, "cannot list containers: "+shortErr(err))}
	}

	// One entry per image, remembering a running container to read files from.
	type group struct {
		imageID string
		rep     string
		names   []string // names of the running containers that use the image
	}
	var order []*group
	byImage := map[string]*group{}
	for _, ct := range containers {
		if ct.State != "running" || ct.ImageID == "" {
			continue
		}
		if byImage[ct.ImageID] == nil {
			g := &group{imageID: ct.ImageID, rep: ct.ID}
			byImage[ct.ImageID] = g
			order = append(order, g)
		}
		for _, n := range ct.Names {
			byImage[ct.ImageID].names = append(byImage[ct.ImageID].names, strings.TrimPrefix(n, "/"))
		}
	}

	out := dockerOutcome{}
	var failed, notMatched int
	var firstErr string
	truncated := 0
	if len(order) > maxDockerImages {
		truncated = len(order) - maxDockerImages
		order = order[:maxDockerImages]
		out.incomplete = true
	}
	for _, g := range order {
		key := inventory.ImageKey(machineID, g.imageID)
		asset, supported, err := collectImage(ctx, c, machineID, g.imageID, g.rep, g.names, cfg.Scan.SendDockerNames(), cfg.Scan.SendContainerNames())
		if err != nil {
			failed++
			if firstErr == "" {
				firstErr = shortErr(err)
			}
			out.refs = append(out.refs, transport.InventoryRef{Kind: inventory.KindContainer, StableKey: key})
			continue
		}
		if !supported {
			notMatched++
		}
		h := asset.ContentHash
		out.refs = append(out.refs, transport.InventoryRef{Kind: inventory.KindContainer, StableKey: key, ContentHash: &h})
		out.assets = append(out.assets, asset)
	}

	detail := fmt.Sprintf("%d %s from %d running %s", len(order), plural(len(order), "image", "images"), countRunning(containers), plural(countRunning(containers), "container", "containers"))
	if notMatched > 0 {
		detail += fmt.Sprintf("; %d not matched yet (only Debian and Ubuntu images are supported)", notMatched)
	}
	switch {
	case failed > 0:
		out.result = failure(name, "docker", "image_unreadable", fmt.Sprintf("%d of %d images could not be read: %s", failed, len(order), firstErr))
	case truncated > 0:
		out.result = failure(name, "docker", "too_many_images", fmt.Sprintf("%s; %d more images were skipped (limit %d)", detail, truncated, maxDockerImages))
	default:
		out.result = Result{Status: transport.CollectorStatus{Name: name, Status: StatusOK, Detail: detail}}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func countRunning(cs []dockerContainer) int {
	n := 0
	for _, c := range cs {
		if c.State == "running" {
			n++
		}
	}
	return n
}

// collectImage builds the asset for one image. `supported` is false when the image is not Debian or
// Ubuntu based (it is still recorded, with no components, so it shows up and can be matched later).
func collectImage(ctx context.Context, c *dockerClient, machineID, imageID, container string, containerNames []string, sendNames, sendContainers bool) (*inventory.Asset, bool, error) {
	var img dockerImage
	if err := c.getJSON(ctx, "/images/"+url.PathEscape(imageID)+"/json", nil, &img); err != nil {
		return nil, false, fmt.Errorf("image %s: %w", shortImageID(imageID), err)
	}
	if img.Os != "" && img.Os != "linux" {
		return nil, false, fmt.Errorf("image %s: unsupported operating system %q", shortImageID(imageID), img.Os)
	}
	osr := osRelease{}
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		b, err := c.readFile(ctx, container, p)
		if errors.Is(err, errDockerNotFound) {
			continue
		}
		if err != nil {
			return nil, false, fmt.Errorf("image %s: %w", shortImageID(imageID), err)
		}
		osr = parseOSRelease(strings.NewReader(string(b)))
		break
	}

	attrs := map[string]string{
		"runtime": "docker", "image_id": img.ID, "arch": img.Architecture,
		"os": osr.pretty, "os_id": osr.id, "os_version_id": osr.versionID, "os_codename": osr.codename,
	}
	if attrs["image_id"] == "" {
		attrs["image_id"] = imageID
	}
	// Registry or local: the only thing the digests are used for; the digests themselves are never kept.
	attrs["source"] = "local"
	if len(img.RepoDigests) > 0 {
		attrs["source"] = "registry"
	}
	display := "image " + shortImageID(imageID) // matches the IMAGE ID column of `docker images`
	if sendNames {
		if tags := usableTags(img.RepoTags); len(tags) > 0 {
			attrs["tags"] = strings.Join(tags, ", ")
			display = tags[0]
		}
		// A public Docker Hub image: lets Veztor's server ask Docker Hub whether this exact image is there and
		// whether its tag has moved on. Only the three values below leave the machine, and only for Docker Hub.
		if h := hubReference(img.RepoDigests, img.RepoTags); h.digest != "" {
			attrs["hub_repo"], attrs["hub_digest"] = h.repo, h.digest
			if h.tag != "" {
				attrs["hub_tag"] = h.tag
			}
		}
	}
	if sendContainers {
		if names := uniqueSorted(containerNames, maxDockerNames); len(names) > 0 {
			attrs["containers"] = strings.Join(names, ", ")
		}
	}
	asset := &inventory.Asset{
		Kind:        inventory.KindContainer,
		StableKey:   inventory.ImageKey(machineID, imageID),
		DisplayName: display,
		Attrs:       attrs,
	}

	supported := osr.id == "debian" || osr.id == "ubuntu"
	if supported {
		attrs["package_manager"] = "dpkg"
		b, err := c.readFile(ctx, container, "/var/lib/dpkg/status")
		switch {
		case errors.Is(err, errDockerNotFound):
			// Minimal and "distroless" images keep no dpkg status file: nothing to match, say so.
			attrs["note"] = "no dpkg package database in this image"
			supported = false
		case err != nil:
			return nil, false, fmt.Errorf("image %s: %w", shortImageID(imageID), err)
		default:
			comps, err := ParseDpkgStatus(strings.NewReader(string(b)))
			if err != nil {
				return nil, false, fmt.Errorf("image %s: package database could not be parsed", shortImageID(imageID))
			}
			asset.Components = comps
		}
	} else if osr.id == "alpine" {
		attrs["package_manager"] = "apk"
	} else {
		attrs["package_manager"] = "unknown"
	}
	asset.Finalize()
	return asset, supported, nil
}

const (
	maxDockerTags  = 5
	maxDockerNames = 10
)

// usableTags are an image's tags without the "<none>" placeholders Docker uses for untagged images.
func usableTags(tags []string) []string {
	var out []string
	for _, t := range tags {
		if t != "" && !strings.HasPrefix(t, "<none>") {
			out = append(out, t)
		}
	}
	return uniqueSorted(out, maxDockerTags)
}

// uniqueSorted returns at most max distinct values in a stable order, so the inventory hash does not change
// when Docker lists the same names in a different order.
func uniqueSorted(in []string, max int) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	if len(out) > max {
		out = out[:max]
	}
	return out
}

var (
	hubComponent = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)
	hubDigest    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hubTag       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
)

type hubRef struct{ repo, digest, tag string }

// hubRepo turns an image name into its Docker Hub repository ("postgres" -> "library/postgres"), or reports that
// the name belongs to another registry (ghcr.io/..., registry.example.com:5000/..., localhost/...).
func hubRepo(name string) (string, bool) {
	for _, host := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/"} {
		name = strings.TrimPrefix(name, host)
	}
	parts := strings.Split(name, "/")
	if len(parts) == 1 {
		parts = []string{"library", parts[0]}
	}
	if len(parts) != 2 {
		return "", false
	}
	for _, p := range parts {
		// A first component with a dot or a colon (or "localhost") is a registry host, not a Docker Hub user.
		if !hubComponent.MatchString(p) || p == "localhost" {
			return "", false
		}
	}
	return parts[0] + "/" + parts[1], true
}

// hubReference finds the image's Docker Hub repository, registry digest and a tag of the same repository. It returns
// the zero value for images from any other registry, and for images that were only ever built here.
func hubReference(digests, tags []string) hubRef {
	sorted := append([]string(nil), digests...)
	sort.Strings(sorted)
	for _, d := range sorted {
		name, dig, ok := strings.Cut(d, "@")
		if !ok || !hubDigest.MatchString(dig) {
			continue
		}
		repo, ok := hubRepo(name)
		if !ok {
			continue
		}
		ref := hubRef{repo: repo, digest: dig}
		for _, t := range uniqueSorted(tags, maxDockerTags*4) {
			i := strings.LastIndex(t, ":")
			if i < 0 || strings.Contains(t[i:], "/") {
				continue
			}
			if r, ok := hubRepo(t[:i]); ok && r == repo && hubTag.MatchString(t[i+1:]) {
				ref.tag = t[i+1:]
				break
			}
		}
		return ref
	}
	return hubRef{}
}
