# What the Veztor agent reads, sends and keeps

This is the complete list. If the agent did anything not written here, that would be a bug: please report it.
You don't have to take this page's word for it:

```bash
veztor-agent preview --config /etc/veztor/agent.yaml | less
```

`preview` collects once and prints the request bodies the agent would send. The real send path builds them with the
same functions (`transport.HeartbeatBody`, `transport.InventoryBody`). It needs no enrollment and opens no network
connection.

## What it reads on your machine

| What                                                          | Why                                                                                  |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `/var/lib/dpkg/status`                                        | the list of installed Debian/Ubuntu packages and their versions                      |
| `/lib/apk/db/installed`                                       | the same for Alpine, only when there is no dpkg database                             |
| `/etc/os-release`                                             | the OS name and version, so the right security data is used                          |
| `/var/lib/apt/lists/*_Packages`                               | only their `Package:` lines: which installed packages no apt source offers any more  |
| `/proc/sys/kernel/osrelease`                                  | the running kernel version, so files of old kernels are told apart from the running one |
| `/etc/machine-id` (or `/var/lib/dbus/machine-id`)             | hashed on the machine into stable ids (see below); never sent                        |
| One lockfile in each folder **you** list: `package-lock.json`, `composer.lock`, `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `requirements.txt`, `go.mod` or `Cargo.lock` | your application's dependencies. Only one file per folder (for Python, the first one found in that order); symlinks are refused. Files are parsed, never run: no `pip`, `go` or `cargo` is executed |
| `/etc/veztor/agent.yaml`                                   | its configuration                                                                    |
| the dpkg and apt databases, via `dpkg-query` / `apt-cache`    | only when you run `patch`: installed and candidate versions of the packages it names, and which installed programs still use a leftover one |
| `/var/lib/veztor/identity.json`                            | its own credentials                                                                  |

With `docker: true` only, it also makes read-only `GET` requests to the Docker socket: it lists running containers,
inspects their images, and reads `/etc/os-release`, `/usr/lib/os-release`, `/var/lib/dpkg/status` and `/lib/apk/db/installed` from inside each
image. Of the Docker API responses it keeps only the container id, image id, state, architecture and OS, and
whether the image came from a registry (it has a registry digest) or was built on this machine. Container names, image names, tags and registry digests are never sent: they can reveal
private registries, customers and projects.

It reads nothing else: no source code, no other files, no environment variables, no shell history, no process list, no
network configuration, no user accounts.

## What it sends

All requests go to the `server_url` you configured, over HTTPS (plain HTTP only to `localhost`, or with
`allow_insecure_http`). Like any web server, that server also sees the IP address the requests come from.

### Once, at enrollment

| Field           | Content                                                                                                                         |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `token`         | the one-time enrollment token you pasted                                                                                        |
| `public_key`    | the public half of a key pair generated on the machine; the private half never leaves it                                        |
| `hostname`      | the `name` from `agent.yaml` (default `server`), **not** the machine's hostname. The field keeps its old name for compatibility |
| `os`            | the OS name, for example `Ubuntu 24.04.1 LTS`                                                                                   |
| `agent_version` | for example `0.1.0`                                                                                                             |

### Every few minutes: heartbeat

| Field                             | Content                                                                                                                                                     |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `seq`                             | a counter, so old requests can't be replayed                                                                                                                |
| `agent_version`, `os`, `hostname` | as above                                                                                                                                                    |
| `collectors`                      | one line per collector: its label (`npm (main app)`), `ok` / `warning` / `disabled`, and a short detail such as `612 packages` or `composer.lock not found` |
| `errors`                          | the same problems as a code and message, sent once rather than on every beat                                                                                |
| `inventory`                       | for each server, project and image: its kind, its stable id and a hash of its contents, so the server can ask only for what changed                         |
| `incomplete_kinds`                | which kinds could not be fully listed this time (for example Docker was unreachable)                                                                        |

### Only when something changed: inventory snapshot

| Field                                | Content                                                                                                                                                                  |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `collected_at`                       | when it was collected                                                                                                                                                    |
| `kind`, `stable_key`, `content_hash` | as above                                                                                                                                                                 |
| `display_name`                       | the server's `name`, the project's `name` (default `npm project 1`), or `image` plus the 12-character image id                                                         |
| `attrs` (server)                     | OS name, id, version and codename, CPU architecture, `package_manager: dpkg` or `apk`, and the running kernel version (`kernel`, for example `6.12.122+deb13-amd64`) |
| `attrs` (project)                    | `type`, `lockfile` (the file name that was read, such as `uv.lock` or `Cargo.lock`), `ecosystem`                                                                                                 |
| `attrs` (image)                      | `runtime: docker`, the image id, CPU architecture, OS fields, package manager, `source` (`registry` or `local`), and a note when the image has no package list                                             |
| `components`                         | per package: ecosystem (`deb`, `apk`, `npm`, `composer`, `pypi`, `go`, `cargo`), name, version, and where relevant the distribution source package and version, architecture, and whether a project dependency is `prod` or `dev`. Python `requirements.txt` files report only exactly pinned `name==version` lines; Go reports `go.mod` requirements (with `replace` applied; local-path replacements are dropped); Rust reports crates.io packages only. A Debian/Ubuntu package none of your apt sources offer any more (left over from an older release, or an old kernel) carries `obsolete: true`, and, where known, `needed_by`: the names of installed packages that would have to be removed along with it (an empty list when none would). It is worked out from the dependency lines of the dpkg database |

Snapshots are gzip-compressed on the wire.

### Only when you run `veztor-agent patch`

A signed `GET /api/agent/v1/patches` with **no body**: it sends nothing about your machine. The server replies with the
fixes it knows for this server: advisory id, package name, architecture, installed and fixed versions. That is data,
not instructions; see "Patching" in the [README](README.md) for how the agent treats it. `patch` also runs
`dpkg-query`, `dpkg --compare-versions`, `apt-cache` and `apt-get` on the machine (`apt-get -s`, a simulation, to see
what removing leftovers would remove; and, with `--apply`, upgrades the named packages), and sends nothing back: Veztor learns of the result from the next normal inventory.

## What it never sends

Your hostname, machine id, folder paths, user names, file contents (other than the package lists above), environment
variables, secrets, labels, mounts or commands, container names, image names, tags or registry digests.

### About the stable ids

`stable_key` values look like `project:f49e0fe399385ea94444c1afe8edbb9d`. Each is a SHA-256 hash, computed on the
machine, of the machine id plus the folder path or image id. It lets the server recognise the same project from one day
to the next. Nobody can read the path back out of it. Someone who already knew both your machine id and the exact path
could confirm a guess, but the machine id itself never leaves the machine.

## What it receives

The server's reply is data, never commands: how often to check in, whether to rotate credentials, and which snapshots it
needs. There is no way for the server to make the agent run a program, read a different file, or change anything. The one
thing that changes your system, `patch --apply`, only runs when you start it, and only ever runs
`apt-get install --only-upgrade --no-remove` on package names that passed the checks.

## What it changes

Nothing, except: your credentials file, and, only if you run `sudo veztor-agent patch --apply`, the Debian/Ubuntu
packages named in the plan it showed you (via apt, so apt's logs and the usual dpkg history record it).

## What it stores

`/var/lib/veztor/identity.json` (readable by the agent's user only): the server URL, the agent id, its secret, its
private key and the heartbeat counter. Nothing else is written to disk; logs go to the systemd journal.
