# Installing the Veztor agent

The agent is a small program that lists the software on a Linux server and sends it to Veztor over HTTPS. It is
read-only unless you ask it to patch. It makes outbound connections only, listens on no port, and never reads source
code, secrets or environment variables. It does not run commands sent by the server (there is no such mechanism). The
only thing that changes the machine is `sudo veztor-agent patch --apply`, which you run yourself (see "Patching"
below).

Measured on a real Debian 13 host with 3,582 packages plus 4 Docker images: about 15 MB of memory at peak, 0.08 s of
CPU time per full inventory, 0.3 s per heartbeat when nothing changed (the service limit is 96 MB and 20% of one CPU).

The quickest way is the one-line installer that Veztor shows under **Agents → Connect a server**. It runs the steps
below for you. This page is for people who would rather do them by hand.

## Supported systems

Debian, Ubuntu and Alpine hosts (package inventory from `/var/lib/dpkg/status` or `/lib/apk/db/installed`), Docker
images based on Debian, Ubuntu or Alpine, and npm, Composer, Python, Go and Rust projects you name explicitly. Other
distributions are recorded but not yet matched against vulnerabilities. The steps below and the shipped unit file
assume systemd; on Alpine, run the binary under your own service manager. `veztor-agent patch` uses apt and does
not apply to Alpine.

## 1. Download and install

Each [release](https://github.com/Veztor-run/veztor-agent/releases) has static binaries for 64-bit Intel (`amd64`)
and ARM (`arm64`) Linux, the systemd unit and a `SHA256SUMS` file. GitHub Actions builds them from the tagged source.

```bash
VERSION=v0.1.0                              # the release to install
BASE=https://github.com/Veztor-run/veztor-agent/releases/download/$VERSION
ARCH=$(dpkg --print-architecture)          # amd64 or arm64
cd "$(mktemp -d)" && curl -fsSLO "$BASE/veztor-agent_linux_$ARCH" -O "$BASE/veztor-agent.service" -O "$BASE/SHA256SUMS" \
  && sha256sum --ignore-missing -c SHA256SUMS
sudo install -m 0755 "veztor-agent_linux_$ARCH" /usr/local/bin/veztor-agent
id veztor >/dev/null 2>&1 || sudo useradd --system --no-create-home --shell /usr/sbin/nologin veztor
sudo install -d -m 0755 /etc/veztor
sudo install -m 0644 veztor-agent.service /etc/systemd/system/veztor-agent.service
```

`SHA256SUMS` comes from the same place as the binaries, so on its own it only catches a damaged download. To check
that a file was built by this repository's release workflow from the tagged source, use the build attestation (needs
the [GitHub CLI](https://cli.github.com)):

```bash
gh attestation verify "veztor-agent_linux_$ARCH" --repo Veztor-run/veztor-agent
```

You can also rebuild the release yourself and compare checksums: see "Check a release against the source" in the
[README](../README.md#check-a-release-against-the-source).

### Or build from source

Requires Go 1.26.12 or newer (older Go releases have known standard-library vulnerabilities).

```bash
git clone https://github.com/Veztor-run/veztor-agent.git && cd veztor-agent
make build
sudo install -m 0755 veztor-agent /usr/local/bin/veztor-agent
id veztor >/dev/null 2>&1 || sudo useradd --system --no-create-home --shell /usr/sbin/nologin veztor
sudo install -d -m 0755 /etc/veztor
sudo install -m 0644 packaging/veztor-agent.service /etc/systemd/system/veztor-agent.service
```

## 2. Configure

`/etc/veztor/agent.yaml`:

```yaml
server_url: https://veztor.example.com
name: web-server # how this server appears in Veztor (default "server"); the hostname is never sent
scan:
  system: true # OS packages (default)
  docker: false # see "Docker" below
  projects: # only the folders you list; the agent never crawls the disk
    - path: /srv/app
      type: npm # reads /srv/app/package-lock.json
      name: main app # shown instead of the path (default "npm project 1"); paths never leave the server
    - path: /var/www/shop
      type: composer # reads /var/www/shop/composer.lock
      name: shop
    - path: /srv/api
      type: python # reads uv.lock, poetry.lock, pdm.lock, Pipfile.lock or requirements.txt (first found)
      name: api
    - path: /srv/gateway
      type: go # reads go.mod
    - path: /srv/worker
      type: rust # reads Cargo.lock
```

`http://` is accepted only for `localhost`; anything else must be `https://`.

To see exactly what the agent would send with this configuration, without enrolling or connecting anywhere:

```bash
veztor-agent preview --config /etc/veztor/agent.yaml | less
```

Every field is explained in [`DATA.md`](../DATA.md).

## 3. Enroll

In Veztor choose **Agents → Connect a server**, pick the environment, and copy the one-time token (valid 60
minutes, shown once). On the server:

```bash
sudo VEZTOR_ENROLL_TOKEN=rsc_enroll_... veztor-agent enroll --config /etc/veztor/agent.yaml
sudo chown -R veztor:veztor /var/lib/veztor
sudo systemctl enable --now veztor-agent
```

Enrollment generates a key pair on the server (the private key never leaves it). Every later request is signed with it
and carries a counter, so captured requests cannot be replayed. An owner or admin can revoke an agent from its page;
revoked agents stop within one heartbeat and the unit does not restart-loop (exit code 3).

## 4. Check it works

```bash
sudo -u veztor veztor-agent once --config /etc/veztor/agent.yaml   # one heartbeat and any needed upload
journalctl -u veztor-agent -f
```

The agent appears under **Agents** with its collectors' status, and the host under **Assets** within a minute.

## Docker (optional, off by default)

Set `scan.docker: true`. **Reading the Docker socket is roughly equivalent to root on that host.** The agent limits
what it does with it:

- only `GET` requests (list running containers, inspect an image, read the OS release and package database from a
  container's filesystem); it never starts, stops, execs into or changes anything;
- it decodes only the few fields it needs, so environment variables, labels, mounts and commands are never kept;
- images appear as `image` plus their id; container names, image names and tags are never sent. Run
  `docker image inspect <id>` to see which one it is;
- the unit of inventory is the image behind running containers, up to 40 images; Debian, Ubuntu and Alpine images are matched.

The `veztor` user must be able to use the socket, for example `sudo usermod -aG docker veztor`. The shipped
systemd unit allows `AF_UNIX` for this; remove it if you never enable Docker inventory. If the Docker API cannot be
listed in a round, the server keeps the images it already has rather than marking them removed.

## Uninstall

```bash
sudo systemctl disable --now veztor-agent
sudo rm /usr/local/bin/veztor-agent /etc/systemd/system/veztor-agent.service
sudo rm -r /etc/veztor /var/lib/veztor
sudo userdel veztor
```

Then revoke the agent in the web app so its credentials stop working.

## Troubleshooting

| Symptom                                                                    | Cause and fix                                                                                 |
| -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `server_url ... http:// to a non-local host`                               | Use https, or `allow_insecure_http: true` on a private test network only.                     |
| `enrollment token is invalid or expired`                                   | Tokens last 60 minutes and work once; generate a new one.                                     |
| Docker shows `socket_permission_denied`                                    | The agent user is not in the `docker` group.                                                  |
| Agent shows "not reporting"                                                | Service stopped, host offline, or clock far off (requests are timestamped; keep NTP running). |
| `replay` / counter errors after restoring a backup of `/var/lib/veztor` | The agent jumps ahead automatically on the next heartbeat.                                    |

## Patching

When Veztor shows a finding with a fixed version, the agent can install that upgrade for you:

```bash
veztor-agent patch                # what would be upgraded, and why anything is skipped; changes nothing
sudo veztor-agent patch --apply   # asks first; add --yes for unattended use
```

It is a separate command on purpose: the systemd service stays unprivileged and read-only and never patches.
`--apply` needs root because it runs `apt-get`. It upgrades only packages that are already installed (it never adds or
removes software), only to a version it has checked contains the fix, and then verifies the result. Kernels are left to
you. Services that were running keep the old code until restarted. Veztor marks the finding resolved at the next
check-in. Take a backup or snapshot before patching a production server, as with any upgrade.
