# Jail

Jail runs Claude Code and Codex inside rootless Podman containers with a read-only root filesystem, dropped Linux capabilities, and an allowlisted HTTPS egress relay. Host credentials, SSH keys, shell history, and other projects stay outside the container.

The project folder you open is mounted writable inside the container, so the agent can edit and delete files in it. By default, every project using the same profile shares one persistent home directory (`~/.local/share/jail/homes/<profile>`), including sign-ins, settings, hooks, and history; create separate profiles across trust boundaries ([Profiles](wiki/Profiles.md#profiles-and-account-isolation)). Projects bound to the GitHub App broker get a home of their own, `--temp` runs use a separate home volume that stays between runs unless you pass `--fresh-home`, and open network mode replaces the allowlist with any public HTTPS host.

## Ubuntu 24.04 setup

Prerequisites: a normal (non-root) user, Git, Python 3.12+, rootless Podman with `uidmap` and subordinate IDs, `openssh-client`, network access, and a browser on the same machine. `install.sh` installs Git, Podman, Python and `uidmap` if they are missing, but not `openssh-client` outside WSL, so on a minimal Ubuntu run `sudo apt-get install -y openssh-client` first.

Before installing, decide whether to lift Ubuntu's unprivileged user-namespace restriction (`--lift-apparmor-userns`). Every Jail container checks Codex's sandbox before it starts, so while the restriction is active on the machine that runs Podman, no container starts, for Claude Code either, even though `jail doctor` passes. See [Ubuntu 24.04 and AppArmor](wiki/Setup.md#ubuntu-2404-and-apparmor) for the host-wide opt-in and how to undo it.

Install outside any project folder an agent will open, either from the `v0.2.2` release archive ([Setup](wiki/Setup.md#standard-installation) has the download and extract commands) or from a Git clone (`sudo apt-get install -y git && git clone https://github.com/sn8kesec/jail.git ~/jail && ~/jail/install.sh`; Ubuntu Desktop does not include Git). Add `--lift-apparmor-userns` if you opted in. The archive route still needs Git and network access, because `install.sh` fetches the recorded commit. During `jail setup`, before the installer finishes with `jail doctor`, type `standard` at the template prompt (pressing Enter selects `research`).

## First run

Open a new terminal if `~/.local/bin` was not on `PATH` yet, verify the install, and create one disposable project folder to try it in:

```sh
jail --version
jail doctor
mkdir -p ~/jail-try && cd ~/jail-try && pwd
```

Jail mounts the current folder writable, so run the next commands only after `pwd` printed the new folder:

```sh
jail claude -i             # run /login inside Claude
jail codex --login         # sign in via browser; it exits non-zero if sign-in failed
jail doctor                # lists any tool that still needs a sign-in
jail codex -i
jail claude -i -- --help   # pass agent options after --

# After exiting the tool:
jail status
jail stop
```

Running `jail claude` or `jail codex` without `-i` starts the container and returns to your shell without opening the tool. For upgrades, rollbacks, and engine recovery, see [Updating and rolling back](wiki/Setup.md#updating-and-rolling-back).

Platforms: [Ubuntu 24.04](wiki/Setup.md#ubuntu-2404-and-apparmor) is the tested path; [WSL 2](wiki/Setup.md#windows-11-and-wsl-2) is best-effort and not yet qualified on Windows; [native Windows](wiki/Setup.md#native-windows-diagnostics) has diagnostics only; [Mac](wiki/Setup.md#macos) is secondary.

## Documentation

- [Wiki home](wiki/Home.md) gives a short overview and the guide index.
- [Setup and updates](wiki/Setup.md) covers installation, AppArmor opt-in and undo, platform notes, `jail doctor`, updates, rollbacks, and recovery.
- [Projects, profiles, and sign-ins](wiki/Profiles.md) explains shared vs. temporary containers, profile isolation, tool sign-ins, and Claude privacy settings.
- [Configuration](wiki/Configuration.md) documents `~/.config/jail/config.toml`, profile defaults, provider files, worktrees, custom images, and plugins.
- [Network rules](wiki/Network.md) covers the egress relay, presets, live allow/deny rules, and temporary network modes.
- [Desktop apps](wiki/Desktop-apps.md) walks through connecting Claude Desktop, the ChatGPT app, and T3 Code Desktop over SSH.
- [GitHub](wiki/GitHub.md) covers ordinary `gh` login and the optional GitHub App broker for scoped, short-lived tokens.
- [Remote Control](wiki/Remote-Control.md) explains driving a Jail session from claude.ai/code, the Claude app, or the ChatGPT app.
- [Security model](wiki/Security.md) details the isolation boundaries, trust assumptions, and explicit non-goals.
- [Roadmap](wiki/Roadmap.md) lists current status, platform gaps, experimental features and planned work.

## Verification and license

- [Verification](VERIFICATION.md) lists what the offline test suite, rootless Podman integration suite, and bootstrap checks verify.
- [Contributing](CONTRIBUTING.md) explains how to run the fast and container test suites locally and preview wiki changes.
- Released under the [MIT License](LICENSE).
