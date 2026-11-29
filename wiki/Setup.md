# Setup and updates

Jail requires Python 3.12 or newer, Git, and rootless Podman. CI tests the bootstrap installer on Ubuntu 24.04, Debian 12, and Fedora 41. macOS runs rootless Podman inside a Podman machine. Other Linux distributions and WSL2 are best effort.

## Table of contents

- [Standard installation](#standard-installation)
- [How the installed copy works](#how-the-installed-copy-works)
- [Platform notes](#platform-notes)
- [Diagnostics with jail doctor](#diagnostics-with-jail-doctor)
- [Updating and rolling back](#updating-and-rolling-back)

## Standard installation

Clone the repository into a folder outside any project you plan to open with an agent, then run `install.sh` as the regular user account that will run Jail.

```sh
git clone https://github.com/sn8kesec/jail.git ~/jail
~/jail/install.sh
```

The installer shows each step and asks for confirmation before running it. When it finishes, open a new terminal so `~/.local/bin` is on your `PATH`.

Useful installer flags:

| Flag | Behavior |
| --- | --- |
| `--dry-run` | Print every command the installer would run without making changes. |
| `--prereqs-only` | Install prerequisites and clone Jail if needed, then stop before running `jail setup`. |
| `--dir PATH` | Choose where to clone when running `install.sh` outside an existing Jail checkout. |
| `--repo URL` | Override the repository URL when cloning from outside a checkout. |
| `--lift-apparmor-userns` | Opt in to the host-wide AppArmor user-namespace setting required by Codex on Ubuntu 24.04. |
| `--undo-apparmor-userns` | Remove the AppArmor sysctl file written by Jail and restore the runtime restriction. |

Root can run `--prereqs-only` or `--undo-apparmor-userns`. In those modes, the installer uses the system root home and selects Python from system locations or that home. For normal user installs, you can point `JAIL_PYTHON` to a specific Python 3.12+ binary if needed.

## How the installed copy works

Running `jail setup` stages a read-only controller snapshot from committed source (or from the working tree when you pass `--allow-dirty`), builds the container image, and validates both before switching the active symlink. Host commands and saved desktop SSH entries run from this installed copy, so edits inside a checkout do not affect your running Jail installation until you install or update from it.

Because `jail setup` executes code from the checkout you install from, keep that checkout outside every directory mounted writable by a Jail container. See the [Security model](Security.md) for details.

### Multiple Podman connections

Each Podman connection tracks its own image record for the active controller version. If you switch to a new connection, or if `jail doctor` reports a missing image record on a connection, run setup against it:

```sh
jail setup --connection NAME
```

You can select a connection for any command with `--connection NAME` or by setting `JAIL_PODMAN_CONNECTION`.

## Platform notes

### macOS

If prerequisites are missing, `install.sh` installs them with Homebrew. When Homebrew itself is not installed, the bootstrap offers to run the official Homebrew installer; install Homebrew yourself beforehand if you prefer to review that script first. `jail setup` creates and starts the Podman machine automatically if none exists.

### Debian 12

Debian 12 ships an older system Python, so the bootstrap fetches Python 3.12 via `uv`. Jail pins the `uv` release and verifies its archive SHA-256 before unpacking it.

### Linux subordinate IDs

Rootless Podman needs subordinate user and group ID ranges in `/etc/subuid` and `/etc/subgid`. If your account does not have them, the bootstrap reads both files and allocates ranges after the highest existing entries. Commands that require `sudo` are called via fixed system paths; configure any HTTP proxy in your package manager's own settings.

### Ubuntu 24.04 and AppArmor

Ubuntu 24.04 restricts unprivileged user namespaces by default, which blocks Codex's inner sandbox inside the container. Pass `--lift-apparmor-userns` to opt in to lifting this restriction host-wide:

```sh
~/jail/install.sh --lift-apparmor-userns
```

The installer writes `/etc/sysctl.d/60-jail-userns.conf` so the setting persists across reboots. If that file already exists, the installer refuses to overwrite it so you can review its contents first.

To revert the change later, run `install.sh` from a current Jail checkout. It verifies that the file still matches what Jail wrote, restores the runtime sysctl, and deletes the file:

```sh
~/jail/install.sh --undo-apparmor-userns
```

Older pre-release versions wrote `/etc/sysctl.d/60-jail-userns.conf` without a `# Managed by Jail bootstrap` header. If you installed with an older version and confirm that the file contains only `kernel.apparmor_restrict_unprivileged_userns=0`, revert it manually:

```sh
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=1 &&
  sudo rm /etc/sysctl.d/60-jail-userns.conf
```

## Diagnostics with jail doctor

Run `jail doctor` whenever a project fails to start or after changing your Podman environment:

```sh
jail doctor
jail doctor --json
```

Doctor separates output into runtime readiness checks and pending account sign-ins. Runtime checks verify Python, rootless Podman, user ID mappings, the macOS Podman machine size, the installed controller, update source configuration, the container image, `config.toml`, legacy state roots, running relays, and saved desktop SSH entries. Doctor exits with status `1` if any runtime check fails.

If an older custom state root is still present on the host, Jail refuses to start containers until it is retired. Follow the retirement steps printed by `jail doctor` and check every Podman connection that used that root. For memory, PID, and VM size settings, see [Configuration](Configuration.md).

## Updating and rolling back

Jail records the upstream Git branch and source URL at install time. To update, run:

```sh
jail update
```

`jail update` fetches the tracked branch, lists the candidate commits, and asks before building and switching. To return to the previous controller and its image on the selected connection, run:

```sh
jail rollback
```

### Git transport and update trust rules

Updates support HTTPS, SSH, and local Git repositories. Jail preserves your Git credential helper, SSH agent, and trusted configuration files. For SSH remotes, use your system OpenSSH configuration and static `Include` paths outside Jail projects; Jail ignores `GIT_SSH_COMMAND` and `core.sshCommand` during updates.

Jail also inspects conditional Git config includes even when their conditions do not match the update mirror. Move any included Git config file outside agent-writable projects, or remove the include, before updating. If an existing installation tracks an unsupported `http://` or `git://` URL, update the remote in a trusted checkout and reinstall with `jail setup --from <checkout>`.

### Pre-release rollback boundary

Current versions refuse to install an older pre-release controller that reads only the legacy image-record format. If such a controller is already your previous installed snapshot and its image record is still present, `jail rollback` can switch back to it. From that rolled-back state, the old controller can switch forward only while it can still read the newer image record. If rebuilding the image breaks forward switching, recover by running `bin/jail setup` directly from a current checkout.

[Back to Wiki Home](Home.md)
