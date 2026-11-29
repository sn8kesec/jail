# Jail

Jail runs AI coding agents (Claude Code and Codex) inside rootless Podman containers. Each project gets a hardened container with a read-only root filesystem, a writable bind mount for that project directory, a persistent profile home (or an isolated project home when using the GitHub App broker), and an allowlisted HTTPS egress relay. Host credentials, SSH keys, shell history, and other projects stay outside the container.

Jail is designed for operators and developers who want to run coding agents in auto mode without exposing the rest of their workstation. You can use it from the terminal or connect Claude Desktop, the ChatGPT app, and T3 Code Desktop to the same project container over a loopback SSH bridge.

## Table of contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Common commands](#common-commands)
- [Documentation](#documentation)
- [Verification and contributing](#verification-and-contributing)
- [TODO](#todo)
- [License](#license)

## Requirements

- macOS (with a Podman machine), Ubuntu 24.04, Debian 12, or Fedora 41
- Python 3.12 or newer
- Git
- Rootless Podman

Other Linux distributions and WSL2 are best effort. The bootstrap script installs missing prerequisites on supported platforms.

## Quick start

Clone Jail into a directory outside any project you plan to open with an agent, then run the installer. The installer prints each step and asks before running it.

```sh
# 1. Clone outside your agent-writable projects
git clone https://github.com/sn8kesec/jail.git ~/jail

# 2. Install prerequisites, stage the read-only controller, and build the image
~/jail/install.sh
```

Open a new terminal when setup finishes so `~/.local/bin` is on your `PATH`. From inside a project directory you want to test on, launch an agent:

```sh
# Start the project's shared container and open Claude Code
jail claude -i

# Start or attach to the same container with Codex
jail codex -i

# Open an interactive shell in the container
jail shell

# Register the project for Claude Desktop, ChatGPT, or T3 Code Desktop over SSH
jail claude --apps
```

Run the host commands above to sign in once per profile: use `/login` inside Claude Code, run `jail codex -i` or `jail codex --login` from the host for Codex browser sign-in, and run `jail shell` from the host followed by `github-login` inside the container for GitHub. Sign-ins are saved in the profile's home directory on the host, so they persist across container restarts and image updates.

## How it works

Each project gets a shared container that Claude Code, Codex, and connected desktop apps use together. The container mounts your project folder directly, so edits appear immediately in your local working tree.

| Component | Role |
| --- | --- |
| Agent container | Rootless Podman container with a read-only root filesystem, dropped Linux capabilities, and no direct external network. Codex also runs its inner sandbox inside the container. |
| Egress relay | Sidecar container on an internal network that inspects CONNECT requests and TLS SNI against a per-project allowlist. No TLS interception. |
| Profiles | Host-side home directories (`~/.local/share/jail/homes/<profile>`) that keep tool sign-ins, settings, and history separate across different accounts or trust boundaries. |
| Installed controller | Read-only snapshot staged by `jail setup`. Host commands and saved desktop SSH entries run from this installed copy instead of a live checkout. |
| Optional integrations | Per-project loopback SSH bridge for desktop apps (`--apps`), a scoped GitHub App token broker (`jail github`), and Remote Control (`--remote`). |

## Common commands

```sh
# Check runtime readiness, Podman health, and sign-in status
jail doctor

# See what is running for the current project
jail status

# Stop the project container (keeps profile sign-ins on disk)
jail stop

# Run a separate one-off container without touching the shared container
jail claude . --temp -i

# Allow a host for 2 hours or block a default destination live
jail net allow api.example.com --for 2h
jail net deny registry.npmjs.org

# Inspect effective network rules and recent relay refusals
jail net show
jail net blocked

# Update to the latest commit on the tracked upstream branch, or roll back
jail update
jail rollback
```

Run `jail --help` for the full command list.

## Documentation

Full guides live in the [wiki](wiki/Home.md):

- [Setup and updates](wiki/Setup.md) covers installation, platform notes, `jail doctor`, updates, and rollbacks.
- [Projects, profiles, and sign-ins](wiki/Profiles.md) explains shared vs. temporary containers, profile isolation, and tool sign-ins.
- [Configuration](wiki/Configuration.md) documents `~/.config/jail/config.toml`, profile defaults, provider files, and resource limits.
- [Network rules](wiki/Network.md) covers the egress relay, presets, live allow/deny rules, and temporary network modes.
- [Desktop apps](wiki/Desktop-apps.md) walks through connecting Claude Desktop, the ChatGPT app, and T3 Code Desktop over SSH.
- [GitHub](wiki/GitHub.md) covers ordinary `gh` login and the optional GitHub App broker for scoped, short-lived tokens.
- [Remote Control](wiki/Remote-Control.md) explains driving a Jail session from claude.ai/code, the Claude app, or the ChatGPT app.
- [Security model](wiki/Security.md) details the isolation boundaries, trust assumptions, and explicit non-goals.

## Verification and contributing

- [Verification](VERIFICATION.md) lists what the offline test suite, rootless Podman integration suite, and bootstrap checks verify.
- [Contributing](CONTRIBUTING.md) explains how to run the fast and container test suites locally and preview wiki changes.
- [Git workflow defaults](git-workflow/README.md) and [Claude Code status line](statusline/README.md) document the standalone helper kits included in the image.

## TODO

Planned work after the initial public release, in rough order. These are plans rather than commitments; each item must pass the applicable isolation, mount, and egress checks (adding coverage where behavior changes and recording results in [VERIFICATION.md](VERIFICATION.md)) before release.

| Area | Planned work |
| --- | --- |
| Host and engine foundation | Separate container-engine calls from controller policy behind a shared contract, record macOS/Podman integration qualification (on a dedicated macOS host for trusted commits or via manual runs, since hosted runners cannot run a Podman machine) alongside the Ubuntu suite, and define the Windows/WSL2 host boundary. |
| Configurable workload images | Add persistent host-only image selection for shared containers (building on `--image` for temporary runs; never configurable from the project folder): official lean and developer variants first, then organization-maintained custom images with digest pinning, provenance checks, inner-sandbox preflight, and rollback. |
| Predictable app aliases | Register readable SSH aliases (such as `jail-my-project`, adding a stable short suffix on folder-name collisions) while keeping existing `jail-env-<id>` aliases working across upgrades and retaining hashed internal identities and pinned host keys. |
| Windows support and Debian/Ubuntu qualification | Extend the real-container suite to Debian (with Fedora deferred), add upgrade and recovery checks on Debian and Ubuntu, and qualify Windows 11 with a WSL2 controller (currently best effort) and Windows OpenSSH. |
| Docker parity | Add Docker as an opt-in backend alongside default Podman, qualifying rootless Docker Engine on Linux, rootless Docker Engine on WSL2, and Docker Desktop Linux containers (under its separate VM trust boundary) each against the full isolation suite. |
| Additional harnesses and apps | Add terminal and Agent Client Protocol (ACP) harnesses (starting with Grok Build and Toad, later GitHub Copilot CLI), then qualify desktop routes (Antigravity Remote SSH, OpenCode loopback server, Cursor, and VS Code Remote SSH) one surface at a time. |
| Controlled web search broker | Prototype an opt-in, query-only search broker with host-side per-query approval and a destination-restricted egress gateway. When enabled, disable provider built-in search in shared containers and relay-mode temporary runs, and mark providers unqualified for controlled search if native search cannot be disabled and verified. |

## License

Released under the [MIT License](LICENSE). Pinned third-party packages retain their upstream licenses; image builds fetch base images and CLI tools from their distributors.
