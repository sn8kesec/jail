# Jail documentation

Jail isolates AI coding agents (Claude Code and Codex) in rootless Podman containers with per-project mounts, separate profile homes, and an allowlisted HTTPS egress relay.

## Architecture at a glance

When you open a project in Jail, the host controller starts a small set of cooperating containers for that project:

1. The agent container mounts your selected project directory, its profile home (`/home/agent`), per-project T3 Code state (mounted at `/run/jail-t3` and linked from `/home/agent/.t3`), and tmpfs scratch space writable, plus its own read-only SSH server host key and `authorized_keys` (`/run/jail-sshd`) and session policy (`/run/codex-policy`). Its root filesystem is read-only, all Linux capabilities are dropped, and it has no direct route to the internet.
2. The egress relay runs in a sidecar container with the project's compiled allowlist mounted read-only. Proxy-aware tools send outbound HTTPS requests to `agent-proxy:3128` via `HTTP_PROXY`/`HTTPS_PROXY`, where the relay verifies the destination host, port, resolved IP, and TLS server name. Clients that ignore proxy settings have no route off the internal network.
3. Optional sidecars add a loopback-only SSH bridge for desktop apps (`jail claude --apps`) or a scoped GitHub App token broker (`jail github bind`).

Host commands run from a read-only installed copy created by `jail setup`, separate from your source checkout and outside every container mount.

## Guide index

Start with setup and profiles if this is your first time running Jail.

| Page | Topics covered |
| --- | --- |
| [Setup and updates](Setup.md) | Prerequisites, `install.sh`, platform notes (macOS, Ubuntu, Debian, Fedora), `jail doctor`, updates, and rollbacks |
| [Projects, profiles, and sign-ins](Profiles.md) | Shared vs. temporary containers, profile isolation, signing in to Claude/Codex/GitHub, and Claude privacy settings |
| [Configuration](Configuration.md) | `~/.config/jail/config.toml` syntax, profile defaults, `provider_env`, custom CAs, and memory/PID limits |
| [Network rules](Network.md) | How the egress relay works, default presets, live `allow`/`deny` commands, and `--temp` network modes |
| [Desktop apps](Desktop-apps.md) | Connecting Claude Desktop, the ChatGPT app, and T3 Code Desktop over the loopback SSH bridge; Grok Build, Toad, OpenCode, Antigravity, Cursor and Copilot CLIs; ACP clients |
| [GitHub](GitHub.md) | Ordinary `gh` login, the built-in Git workflow kit, and the optional GitHub App broker for repository-scoped tokens |
| [Remote Control](Remote-Control.md) | Running Claude Code and Codex Remote Control sessions from a browser or mobile/desktop app |
| [Security model](Security.md) | Filesystem, account, network, and sandbox boundaries, plus operational risks that remain in scope |
| [Roadmap](Roadmap.md) | Planned work after the initial public release, in rough order |

## Planning your profiles first

Projects assigned to the same profile share one home directory (`~/.local/share/jail/homes/<profile>`), including tool sign-ins, settings, and history. Before signing in, decide which repositories can share credentials and create separate profiles for separate accounts or clients. See [Projects, profiles, and sign-ins](Profiles.md) for the commands.
