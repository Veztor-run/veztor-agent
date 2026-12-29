# Veztor agent

A small program that lists the software installed on a Linux server and reports it to Veztor, which tells you
which known vulnerabilities affect it. This is its complete source code, published so you can check what it does
before you run it.

## Safety first

The agent is built so that installing it can't make your server less safe, and so it collects as little about you as
possible:

- **Read-only, unless you say otherwise.** The running service reads package lists and the lockfiles you name and
  writes only its own credentials file. It changes your system only when _you_ run `sudo veztor-agent patch --apply`
  (see "Patching" below).
- **No remote control.** It listens on no port, and nothing the server sends can make it run a command, read another
  file, or change anything. The server's answer to `patch` is a list of package names and versions; the agent
  re-checks each against your machine and the only command it can ever run is
  `apt-get install --only-upgrade --no-remove -- <names>`.
- **Minimal data.** It sends package names and versions, the OS version, and names _you_ choose. Your hostname,
  folder paths and environment variables stay on the machine. With Docker scanning, images are identified by their id;
  container names, image names and tags are never sent. [DATA.md](DATA.md) lists every field.
- **Checkable.** `veztor-agent preview` prints exactly what would be sent, without sending it.
- **Small.** About 2,400 lines of Go and one dependency (`gopkg.in/yaml.v3`). Under systemd it runs as its own
  unprivileged user with a read-only filesystem, a 96 MB memory cap and 20% of one CPU.

Docker inventory is off by default. Access to the Docker socket is close to root access, so turn it on only if you
need it. Even then the agent makes only `GET` requests.

## Install

The quickest way is the one-line installer that Veztor shows under **Agents → Connect a server**. It downloads a
release from this repository and checks it against SHA-256 checksums built into the installer. To install by hand, or
to build from source, see [docs/install.md](docs/install.md).

## Build and check

Requires Go 1.26.12 or newer.

```bash
make test                      # go test -race ./...
make build                     # ./veztor-agent
./veztor-agent preview --config ./agent.yaml
```

A minimal `agent.yaml`:

```yaml
server_url: https://veztor.example.com
name: web-server # shown in Veztor instead of the hostname
scan:
  system: true # Debian, Ubuntu or Alpine packages
  docker: false # opt-in
  projects: # only these folders; the paths never leave the machine
    - path: /srv/app
      type: npm # or composer, python, go, rust
      name: main app
```

## Patching (Debian/Ubuntu packages)

```bash
veztor-agent patch                 # show the plan; changes nothing
sudo veztor-agent patch --apply    # refresh apt, show the plan, ask, upgrade, verify
```

For each vulnerable package that Veztor knows a fix for, the agent checks on your machine that the package is
installed, that its version is older than the fix, and that the version apt would install contains the fix (compared
with `dpkg --compare-versions`). Only then does it upgrade, with `--only-upgrade --no-remove`, so it never installs a
new program you didn't have, and never removes one. Afterwards it checks that the fix is really in place and says so.
Run it by hand or from your own cron job; the systemd service never does it. Programs already running keep the old code
until restarted.

What it cannot upgrade, it explains in plain words, grouped by what to do:

- **Leftovers from an older version of the system** (packages none of your apt sources offer any more, usually left
  behind by an upgrade to a newer release): no update will reach them. It lists the ones nothing uses, with the
  `sudo apt remove` command to copy (checked first with apt's own simulation), and names the program that still uses
  each of the others. It never removes anything itself.
- **Files of old kernels** the server no longer runs: the command that removes them.
- **The running kernel**: update it and restart at a time you choose.
- **Fixes announced but not published yet** for your system: nothing to do; and, only when your server has no
  security updates source, that it needs one.

## Where to look

| File                                   | What it does                                                |
| -------------------------------------- | ----------------------------------------------------------- |
| `cmd/veztor-agent/main.go`          | the commands: `enroll`, `run`, `once`, `preview`, `patch`   |
| `internal/collector/collector.go`      | reads the package database, `os-release` and lockfiles      |
| `internal/collector/apk.go`            | parses the Alpine package database                          |
| `internal/collector/lockfiles.go`      | parses Python, Go and Rust lockfiles                        |
| `internal/collector/parse.go`          | parses dpkg status, `package-lock.json` and `composer.lock` |
| `internal/collector/docker.go`         | the opt-in, `GET`-only Docker inventory                     |
| `internal/inventory/inventory.go`      | the shape of what is reported, and the hashed stable ids    |
| `internal/transport/client.go`         | every request the agent makes, and how it signs them        |
| `internal/scheduler/scheduler.go`      | the heartbeat loop                                          |
| `internal/patcher`, `cmd/.../patch.go` | the opt-in `patch` command: checks, then `apt-get` upgrade  |
| `internal/config`, `internal/identity` | configuration, and the credentials file                     |
| `packaging/veztor-agent.service`    | the hardened systemd unit                                   |

## License

Apache License 2.0. See [LICENSE](LICENSE).

## Releases

Pushing a `v*` tag runs [the release workflow](.github/workflows/release.yml). It runs the tests, builds with
`make dist`, records a [build attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations)
for each file and publishes them as a GitHub release.

### Check a release against the source

The build leaves out the build folder and git state, so the same source and Go version always give the same bytes. To
check a release yourself (here `v0.1.0`):

```bash
git clone https://github.com/Veztor-run/veztor-agent.git && cd veztor-agent
git checkout v0.1.0
make dist VERSION=0.1.0        # uses the Go version in go.mod (GOTOOLCHAIN=auto downloads it if needed)
curl -fsSL https://github.com/Veztor-run/veztor-agent/releases/download/v0.1.0/SHA256SUMS | diff - dist/SHA256SUMS
```

No output from `diff` means the published files are exactly what this source builds. Or ask GitHub which workflow
run built a file: `gh attestation verify veztor-agent_linux_amd64 --repo Veztor-run/veztor-agent`.

## Security and contributing

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). For anything else, see
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache License 2.0](LICENSE). The Veztor service the agent reports to is not open source.
