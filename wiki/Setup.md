# Setup and updates

Ubuntu 24.04 with rootless Podman is the tested host path. WSL 2 on Windows 11 is best-effort, native Windows provides diagnostics only, and macOS (Podman machine) is secondary; Debian 12 and Fedora 41 have bootstrap checks only, and Linux with SELinux enforcing is unqualified.

Before installing, confirm your host has:

- A normal (non-root) user account and terminal
- Python 3.12 or newer (or `curl` on Debian 12 so the installer can fetch Python 3.12 via `uv`)
- Git
- Rootless Podman with `uidmap` and subordinate ID ranges in `/etc/subuid` and `/etc/subgid`
- `openssh-client` (`/usr/bin/ssh` and `/usr/bin/ssh-keygen`), required when starting containers (`install.sh` installs it automatically only on WSL; on minimal Ubuntu, install it with `sudo apt-get install -y openssh-client`)
- Network access and a browser on the same machine

On Ubuntu, Debian and Fedora, `install.sh` asks before it installs whatever is missing of Git, Podman, `uidmap` (Ubuntu and Debian) and Python (through `uv` on Debian 12), and before it adds subordinate ID ranges. It installs `openssh-client` only on WSL.

## Standard installation

Decide on Ubuntu 24.04 AppArmor user-namespace access before installing, whichever tool you plan to run; see [Ubuntu 24.04 and AppArmor](#ubuntu-2404-and-apparmor). Always extract or clone Jail outside any project directory you plan to open with an agent, and run `install.sh` as your normal user.

To install a specific release from its source archive, download the archive for its tag and extract it with `tar`, which keeps the executable permissions. GitHub names the folder inside without the tag's `v`:

```sh
wget -O jail-0.2.2.tar.gz https://github.com/sn8kesec/jail/archive/refs/tags/v0.2.2.tar.gz &&
  tar -xzf jail-0.2.2.tar.gz &&
  cd jail-0.2.2 &&
  sh install.sh
```

The archive route still requires Git and network access because `install.sh` reads `.archive-commit` and fetches that exact commit into `~/jail-<commit>`, where later commands such as the AppArmor undo can run from.

To install from a Git clone instead (Ubuntu Desktop does not include Git, so install it first):

```sh
sudo apt-get install -y git &&
  git clone https://github.com/sn8kesec/jail.git ~/jail &&
  ~/jail/install.sh
```

The installer prints each step and asks before running it. When setup finishes, open a new terminal so `~/.local/bin` is on `PATH`, then verify the install:

```sh
jail --version
jail doctor
```

Useful installer flags:

| Flag | Behavior |
| --- | --- |
| `--yes` | Run every step without asking and skip the template prompt. An existing `config.toml` is kept as it is; without one, projects use the `standard` rules. AppArmor changes still need their own flag. |
| `--dry-run` | Print every command the installer would run without changing anything. |
| `--prereqs-only` | Install prerequisites and fetch Jail if needed, then stop before running `jail setup`. |
| `--dir PATH` | Choose the checkout to use or the directory where Jail clones. |
| `--repo URL` | Override the repository URL when cloning from outside a checkout. |
| `--lift-apparmor-userns` | Opt in to the host-wide AppArmor user-namespace setting that every Jail container needs on Ubuntu 24.04, because each one checks Codex's sandbox at start. |
| `--undo-apparmor-userns` | Remove Jail's AppArmor sysctl file and restore the runtime restriction. |

Root may run only `--prereqs-only` or `--undo-apparmor-userns`. For normal user installs, set `JAIL_PYTHON` to choose a specific Python 3.12+ binary. An existing checkout at `--dir` must match any explicit `--repo` origin.

### Choosing a template on the first install

When `~/.config/jail/config.toml` does not exist, the first interactive `jail setup` ends by listing the [profile templates](Profiles.md#starting-from-a-template) (`research` first) and asking which one projects start from. Pressing Enter chooses `research`, which adds reviewed documentation sites and package registries to the default network rules.

Type `standard` for the default rules without writing `config.toml`. Entering an unknown answer, pressing Ctrl-C, or hitting an error at that question leaves the installation in place. Jail then reports what it kept: the standard rules when no `config.toml` exists, or the `config.toml` it finds, because an interruption can come after a new profile was written.

Choosing another template writes `config.toml` with a profile named after that template as `[defaults] profile` (numbering it such as `research-2` if a profile or home of that name already exists). `jail update`, a later `jail setup`, setups without a terminal, `jail setup --no-prompt`, and `install.sh --yes` skip this prompt. They keep whatever `config.toml` already says, or the standard rules when it does not exist. To create a profile from a template later, run `jail profile new NAME --template TEMPLATE`. Projects without a profile of their own use it only after you also set `[defaults] profile = "NAME"` in `config.toml`.

## Diagnostics with jail doctor

Run `jail doctor` after installation, after changing Podman settings, or when a project fails to start:

```sh
jail doctor
jail doctor --json
```

Doctor separates runtime readiness checks (Python, rootless Podman, ID mappings, macOS Podman machine size, installed controller, update source, container image, `config.toml`, legacy state roots, running relays, and desktop SSH entries) from pending account sign-ins. It exits with status `1` if any runtime check fails, while pending account sign-ins alone still allow exit `0`. Note that `jail --version` can succeed on a checkout even when controller readiness fails.

If an older custom state root remains on the host, Jail refuses container starts until you retire it following the steps `jail doctor` prints on every affected Podman connection.

## How the installed copy works

`jail setup` stages a read-only controller snapshot from committed source (or from the working tree with `--allow-dirty`), builds the container image, and validates both before switching the active symlink. Host commands and desktop SSH entries run from this installed copy, so edits inside a checkout do not affect your running Jail until you install or update from it. Keep the checkout outside any folder mounted writable by Jail; see [Security model](Security.md).

### Multiple Podman connections

Each Podman connection tracks its own image record for the active controller version. If you switch connections or `jail doctor` reports a missing image record on one, verify the selected connection and run setup against it:

```sh
jail setup --connection NAME
```

Select a connection for any command with `--connection NAME` or `JAIL_PODMAN_CONNECTION`.

## Platform notes

### Ubuntu 24.04 and AppArmor

Ubuntu 24.04 restricts unprivileged user namespaces by default, which blocks Codex's inner sandbox inside the Jail container. Every Jail container runs that sandbox as a start-up check, so with the restriction active on the machine that runs Podman, no container starts, including for Claude Code. With a remote Podman connection, the engine host's setting is the one that counts. `jail doctor` does not run this check. Without `--lift-apparmor-userns`, `install.sh` warns and leaves the restriction active even when `--yes` is passed. To opt in to lifting this restriction host-wide, run the installer again from the Jail checkout or the extracted archive folder:

```sh
sh install.sh --lift-apparmor-userns
```

OpenAI's [sandboxing guide](https://learn.chatgpt.com/docs/sandboxing) loads the `bwrap-userns-restrict` AppArmor profile instead and lifts the restriction only as a last resort. That profile targets bubblewrap on the host; it has not been verified for bubblewrap inside a Jail container, so Jail lifts the sysctl restriction when you opt in.

The installer writes `/etc/sysctl.d/60-jail-userns.conf` so the setting persists across reboots. If that file already exists, the installer refuses to overwrite it so you can inspect it first.

To revert the change later, run `install.sh --undo-apparmor-userns` from a current Jail checkout: `~/jail` after a Git clone, or `~/jail-<commit>` after an archive install (the extracted archive folder works too). It verifies that `/etc/sysctl.d/60-jail-userns.conf` still matches what Jail wrote, restores the runtime sysctl, and deletes the file:

```sh
cd ~/jail && sh install.sh --undo-apparmor-userns    # or cd ~/jail-<commit>
```

Older pre-release versions wrote `/etc/sysctl.d/60-jail-userns.conf` without a `# Managed by Jail bootstrap` header. If you installed with an older version and confirm the file contains only `kernel.apparmor_restrict_unprivileged_userns=0`, revert it manually:

```sh
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=1 &&
  sudo rm /etc/sysctl.d/60-jail-userns.conf
```

On minimal Ubuntu installations, install `openssh-client` before starting a container (`sudo apt-get install -y openssh-client`), because `install.sh` adds it automatically only on WSL.

### Linux subordinate IDs

Rootless Podman needs subordinate user and group ID ranges in `/etc/subuid` and `/etc/subgid`. If your account lacks them, the bootstrap reads both files and allocates ranges after the highest existing entries. Commands requiring `sudo` use fixed system paths; configure any HTTP proxy in your package manager settings.

### Windows 11 and WSL 2

WSL 2 is best-effort and is not yet qualified on a live Windows 11 machine. The target setup runs Linux Jail and local rootless Podman in a dedicated `Ubuntu-24.04` distribution on Windows 11 x64 under Windows Terminal. Confirm that `Ubuntu-24.04` shows version 2 in `wsl --list --verbose` on Windows, and use WSL's NAT network mode. [WSL installation](https://learn.microsoft.com/en-us/windows/wsl/install) · [WSL networking](https://learn.microsoft.com/en-us/windows/wsl/networking)

Merge these settings into the dedicated distribution's `/etc/wsl.conf`:

```ini
[boot]
systemd=true

[automount]
enabled=false

[interop]
enabled=false
appendWindowsPath=false
```

From Windows, run `wsl --terminate Ubuntu-24.04` and reopen the distribution as your normal Linux user. Run the Linux installer from a checkout inside your Linux home directory (it adds `openssh-client` automatically under WSL), then run `jail doctor`. WSL can share an interop handler across distributions, so stop any other running distributions that keep Windows interop enabled if Jail reports that the handler is active. Keep Podman inside Ubuntu and clear any Podman connection overrides. [WSL configuration](https://learn.microsoft.com/en-us/windows/wsl/wsl-config) · [WSL interop internals](https://github.com/microsoft/WSL/blob/master/doc/docs/technical-documentation/interop.md)

Keep projects, worktrees, `--input` folders, and Jail state on the distribution's Linux filesystem; Jail refuses Windows-backed mounts such as `/mnt/c`, including drives mounted elsewhere. Windows-native launch and desktop SSH registration are outside this setup. Codex browser login uses port `1455` on WSL loopback; a Windows browser needs NAT localhost forwarding and a free port, and real Windows browser sign-in remains unverified.

### Native Windows diagnostics

Native Windows has no local launch route. Two read-only helpers inspect a Windows host from a checkout without starting WSL or altering files:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\jail.ps1 -Project C:\src\app -Distro Ubuntu-24.04 > report.json
python containers\windows.py report.json
```

`scripts/jail.ps1` inspects the project folder, installed WSL distributions, and `%USERPROFILE%\.ssh`; `containers/windows.py` evaluates that report with Python 3.12+. `windows.py` exits with `1` when a check fails or `3` when nothing failed and part was skipped. Review the report for folder names and account IDs before sharing it. See [VERIFICATION.md](https://github.com/sn8kesec/jail/blob/main/VERIFICATION.md) for current Windows test scope.

### macOS

macOS is secondary. If prerequisites are missing, `install.sh` installs them with Homebrew (offering the official Homebrew installer if missing). `jail setup` creates and starts the default Podman machine if none exists. Prior Apple silicon integration checks ran against a separate Podman service; default machine startup, Intel Macs, and current desktop app flows remain unverified on this release.

### Debian 12

Debian 12 ships an older system Python, so the bootstrap fetches Python 3.12 via `uv`, verifying the pinned `uv` archive SHA-256 before unpacking. CI checks bootstrap only; running Jail containers on a live Debian 12 host is not qualified yet (see [Qualifying Debian 12](https://github.com/sn8kesec/jail/blob/main/VERIFICATION.md#qualifying-debian-12)).

## Updating and rolling back

Archive-pinned installations report as pinned in `jail doctor`. To upgrade a pinned installation, extract the next release archive and run `sh install.sh` inside it.

When installed from a tracked branch checkout, update with:

```sh
jail update
```

`jail update` fetches the tracked branch, shows candidate commits, and asks before building and switching. To return to the previous controller and its image on the selected connection, run:

```sh
jail rollback
```

To downgrade to an older revision directly, stop each shared project on every Podman connection where it runs, then run `jail rollback` or `jail setup --from /path/to/older-checkout`. An installer shipped before `0.2.0` cannot convert the newer profile layout.

### Recovering project records after upgrades

The first launch after upgrading to `0.2.0` may need to replace mount points in a profile home. If Jail reports that another project still uses that home, stop that project on its Podman engine and retry.

If a profile layout change reports incomplete project records, stop that project on every engine where you used it (including URL-selected engines and removed connections), then run:

```sh
jail stop --confirm-all-engines-stopped PROJECT
```

Jail checks the current engine, default engine, named connections, and local Linux engine. An unreachable configured engine, a running shared project, or an active temporary session blocks recovery; restore access to each configured connection first.

### Git transport and update trust rules

Updates support HTTPS, SSH, and local Git repositories, preserving your Git credential helper, SSH agent, and trusted config files. For SSH remotes, use your system OpenSSH config and static `Include` paths outside Jail projects; Jail ignores `GIT_SSH_COMMAND` and `core.sshCommand` during updates.

Jail inspects conditional Git config includes even when their conditions do not match the update mirror. Move any included Git config file outside agent-writable projects, or remove the include, before updating. If an installation tracks an unsupported `http://` or `git://` URL, update the remote in a trusted checkout and reinstall with `jail setup --from <checkout>`.

Rolling back leaves running containers alone when the previous version can keep their relay policies, and otherwise stops containers whose policy it cannot read. See [relay updates](Network.md#ipv6-translation-and-relay-updates).

### Pre-release rollback boundary

Current versions refuse to install an older pre-release controller that reads only the legacy image-record format. If such a controller is already your previous installed snapshot and its image record remains, `jail rollback` can switch back to it; from there, forward switching works only while it can read the newer image record, or else recover by running `bin/jail setup` from a current checkout.

[Back to Wiki Home](Home.md)
