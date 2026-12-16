# Jail documentation

Jail runs AI coding agents (Claude Code and Codex) in rootless Podman containers. Each project opens in its own container with a writable mount for that project folder, a persistent profile home for sign-ins and settings, and an allowlisted HTTPS egress relay. Those are the defaults: projects bound to the GitHub App broker get a home of their own, `--temp` runs use a separate home volume that stays between runs unless you pass `--fresh-home`, and open network mode allows any public HTTPS host.

## Start here

Choose the guide for what you need to do:

- First install, AppArmor setup, `jail doctor`, or upgrades: [Setup and updates](Setup.md)
- Open Claude Code or Codex, sign in, pass options, or manage profiles: [Projects, profiles, and sign-ins](Profiles.md)
- Fix a blocked download or change network mode: [Network rules](Network.md)

## All pages

| Page | Covers |
| --- | --- |
| [Setup and updates](Setup.md) | Prerequisites (`openssh-client`, Python 3.12+, Git, rootless Podman), `install.sh`, AppArmor opt-in and undo, template choice, `jail doctor`, platform limits, updates, rollbacks, and per-project recovery |
| [Projects, profiles, and sign-ins](Profiles.md) | Opening both tools, passing agent options after `--`, sign-in (`jail codex --login` and `/login`), shared vs. temporary containers, `jail resume`, and Claude privacy settings |
| [Configuration](Configuration.md) | `~/.config/jail/config.toml` syntax, profile precedence, `provider_env`, custom CAs, `managed_settings`, resource limits, Git worktrees, workload images, and plugins |
| [Network rules](Network.md) | Diagnosing blocked hosts, live `allow`/`deny` rules, `network` presets vs. `allow_hosts`, `open` and `none` modes, strict profiles, and relay internals |
| [Desktop apps](Desktop-apps.md) | Registering and removing Claude Desktop, the ChatGPT app, and T3 Code Desktop over SSH, SSH aliases, experimental harnesses, and ACP clients |
| [GitHub](GitHub.md) | Ordinary `gh` login (`github-login`), the Git workflow kit, and the optional GitHub App token broker |
| [Remote Control](Remote-Control.md) | Turning Remote Control on and off separately from desktop app registration |
| [Security model](Security.md) | Writable project and home boundaries, strict profiles, gateway recipe, and operator responsibilities |
| [Roadmap](Roadmap.md) | Shipped features, platform gaps, experimental work, and planned items |

## How profiles and containers fit together

When you run a command in a project folder, Jail by default starts a shared agent container and an egress relay sidecar for that project (offline mode runs no relay). Host commands run from a read-only installed copy created by `jail setup`, outside every container mount.

By default, projects assigned to the same profile share one home directory (`~/.local/share/jail/homes/<profile>`), including sign-ins, tool settings, hooks, and history. Create separate profiles before signing in whenever repositories belong to different accounts or should not share credentials. See [Projects, profiles, and sign-ins](Profiles.md).
