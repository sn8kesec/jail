# Setup and updates

Jail requires Python 3.12 or newer, Git, and rootless Podman. CI tests the bootstrap installer on Ubuntu 24.04, Debian 12, and Fedora 41. macOS runs rootless Podman inside a Podman machine. Other Linux distributions and WSL2 are best effort.

## Table of contents

- [Standard installation](#standard-installation)
- [How the installed copy works](#how-the-installed-copy-works)
- [Platform notes](#platform-notes)
- [Diagnostics with jail doctor](#diagnostics-with-jail-doctor)
- [Updating and rolling back](#updating-and-rolling-back)

To install a release archive, extract it, enter the new folder and run `sh install.sh`. The installer fetches the commit identified by the archive. Doctor reports that the installation is pinned. Install a newer archive to upgrade it. An explicit `--dir` selects the checkout destination, and an existing checkout must match any explicit `--repo` origin. For a downgrade, stop each shared project on every Podman connection where it runs. Then use the installed command, `jail rollback` or `jail setup --from /path/to/older-checkout`. An installer shipped before 0.2.0 cannot convert the newer profile layout.

The first launch after upgrading to 0.2.0 may need to replace the mount points in a profile home. If Jail reports that another project still uses that home, stop the project on its Podman engine and retry the launch.

If a profile layout change reports incomplete project records, stop that project on every engine where you used it. This includes engines selected by URL and connections you later removed. Then run `jail stop --confirm-all-engines-stopped PROJECT`. Jail checks the current engine, the default engine, named connections, and the local engine on Linux. An unreachable configured engine, a running shared project, or a temporary session for that project prevents recovery. Restore access to each configured connection before retrying. The confirmation covers any other engine you used. This step is needed when older records cannot identify every copy or an engine's identity changed.

On Linux with SELinux enforcing, profile and project labels can prevent container startup. This configuration is unqualified.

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
| `--yes` | Run every step without asking, and keep the `standard` rules without the template question. AppArmor changes still need their own flag. |
| `--dry-run` | Print every command the installer would run without making changes. |
| `--prereqs-only` | Install prerequisites and clone Jail if needed, then stop before running `jail setup`. |
| `--dir PATH` | Choose the checkout to use or the path where Jail should clone it. |
| `--repo URL` | Override the repository URL when cloning from outside a checkout. |
| `--lift-apparmor-userns` | Opt in to the host-wide AppArmor user-namespace setting required by Codex on Ubuntu 24.04. |
| `--undo-apparmor-userns` | Remove the AppArmor sysctl file written by Jail and restore the runtime restriction. |

Root can run `--prereqs-only` or `--undo-apparmor-userns`. In those modes, the installer uses the system root home and selects Python from system locations or that home. For normal user installs, you can point `JAIL_PYTHON` to a specific Python 3.12+ binary if needed.

### Choosing a template on the first install

The first `jail setup` at a terminal ends with one question when there is no `~/.config/jail/config.toml`. It lists the [profile templates](Profiles.md#starting-from-a-template), `research` first, with their descriptions and risks, and asks which one projects start from. Enter takes `research`, so read its risk line first.

Choosing a listed template other than `standard` creates `config.toml` with a new profile named after the template, set as `[defaults] profile`. If a profile or home of that name is already there, the new one gets a number (`research-2`), so it never takes over existing sign-ins. The new profile has its own home. Projects without a profile in `config.toml` use it from their next start, so sign in there.

`standard` writes nothing: without `config.toml`, Jail uses the default rules. An answer Jail does not know, Ctrl-C at the question, or an error before the file is in place also leaves no `config.toml` and no new home. The install is complete by then, so none of these undo it. The last line says what projects start with.

`jail update`, a later `jail setup`, a setup without a terminal, `jail setup --no-prompt` and `install.sh --yes` never ask. To choose later, run `jail profile new NAME --template TEMPLATE` and set that name as [`[defaults] profile`](Configuration.md#example-configtoml).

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

Debian 12 ships an older system Python, so the bootstrap fetches Python 3.12 via `uv`. Jail pins the `uv` release and verifies its archive SHA-256 before unpacking it. CI checks this bootstrap in a Debian 12 container. Running Jail's containers on a Debian 12 host is not qualified yet; see [Verification](https://github.com/sn8kesec/jail/blob/main/VERIFICATION.md#qualifying-debian-12).

### Linux subordinate IDs

Rootless Podman needs subordinate user and group ID ranges in `/etc/subuid` and `/etc/subgid`. If your account does not have them, the bootstrap reads both files and allocates ranges after the highest existing entries. Commands that require `sudo` are called via fixed system paths; configure any HTTP proxy in your package manager's own settings.

### Ubuntu 24.04 and AppArmor

Ubuntu 24.04 restricts unprivileged user namespaces by default, which blocks Codex's inner sandbox inside the container. Pass `--lift-apparmor-userns` to opt in to lifting this restriction host-wide:

```sh
~/jail/install.sh --lift-apparmor-userns
```

OpenAI's [sandboxing guide](https://learn.chatgpt.com/docs/sandboxing) loads the `bwrap-userns-restrict` AppArmor profile instead, and lifts the restriction only as a last resort. That profile is for bubblewrap on the host. Nobody has checked whether it lets the bubblewrap inside a Jail container create its namespaces, so Jail still lifts the restriction.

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

### Windows 11 and WSL 2

WSL 2 is best effort. The terminal setup under qualification runs Linux Jail and local rootless Podman in an Ubuntu 24.04 distribution on Windows 11 x64. Open Ubuntu in Windows Terminal as your normal Linux user. Confirm that `Ubuntu-24.04` appears with version 2 in `wsl --list --verbose` on Windows. The setup expects WSL's NAT network. [WSL installation](https://learn.microsoft.com/en-us/windows/wsl/install) · [WSL networking](https://learn.microsoft.com/en-us/windows/wsl/networking)

Set these options in the dedicated distribution's `/etc/wsl.conf`. Merge the settings into any sections already present.

```ini
[boot]
systemd=true

[automount]
enabled=false

[interop]
enabled=false
appendWindowsPath=false
```

From Windows, run `wsl --terminate Ubuntu-24.04` and reopen the distribution. Run the normal Linux installer from a checkout under your Linux home, then run `jail doctor`. The installer can add Ubuntu's `openssh-client` package. Jail checks the effective configuration before starting a session. WSL can share an interop handler across distributions, so stop other distributions using Windows interop if Jail reports the handler is still enabled. Keep Podman in Ubuntu and clear any Podman connection overrides. [WSL configuration](https://learn.microsoft.com/en-us/windows/wsl/wsl-config) · [WSL interop internals](https://github.com/microsoft/WSL/blob/master/doc/docs/technical-documentation/interop.md)

Keep the project, worktrees, inputs and Jail state on the distribution's Linux filesystem. Jail refuses Windows-backed mounts such as `/mnt/c`, including drives mounted under another name. Use profiles provisioned from inside Jail. Windows-native launch and desktop SSH registration are outside this setup. Codex's browser login uses port 1455 on WSL loopback. A Windows browser needs NAT localhost forwarding and a free port, and real Windows browser sign-in is still unverified.

Two read-only helpers inspect the Windows host. From a Jail checkout, `scripts/jail.ps1` prints a report about a project folder, the installed WSL distributions, and `%USERPROFILE%\.ssh`; it changes nothing. It does not start WSL or contact a server, so it reports a network or WSL path without looking at it. `containers/windows.py` then explains the report with any Python 3.12 or newer:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\jail.ps1 -Project C:\src\app -Distro Ubuntu-24.04 > report.json
python containers\windows.py report.json
```

The report contains folder names and account IDs, so read it before sharing it. `windows.py` exits with status 1 when a check fails, or 3 when nothing failed and part was not looked at. See [Verification](https://github.com/sn8kesec/jail/blob/main/VERIFICATION.md) for what has been tested.

## Diagnostics with jail doctor

Run `jail doctor` whenever a project fails to start or after changing your Podman environment:

```sh
jail doctor
jail doctor --json
```

Doctor separates output into runtime readiness checks and pending account sign-ins. Runtime checks verify Python, rootless Podman, user ID mappings, the macOS Podman machine size, the installed controller, update source configuration, the container image, `config.toml`, legacy state roots, running relays, and saved desktop SSH entries with their aliases. Doctor exits with status `1` if any runtime check fails.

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

Rolling back leaves running containers alone when the previous version can keep their relay policies, and otherwise stops those whose policy it may not read. See [relay updates](Network.md#ipv6-translation-and-relay-updates).

### Pre-release rollback boundary

Current versions refuse to install an older pre-release controller that reads only the legacy image-record format. If such a controller is already your previous installed snapshot and its image record is still present, `jail rollback` can switch back to it. From that rolled-back state, the old controller can switch forward only while it can still read the newer image record. If rebuilding the image breaks forward switching, recover by running `bin/jail setup` directly from a current checkout.

[Back to Wiki Home](Home.md)
