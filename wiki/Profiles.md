# Projects, profiles, and sign-ins

Jail separates your work along two axes: each project gets its own container, and each profile gets its own persistent home directory for sign-ins and tool settings.

## Table of contents

- [Shared project containers](#shared-project-containers)
- [Profiles and account isolation](#profiles-and-account-isolation)
- [Signing in](#signing-in)
- [Temporary containers](#temporary-containers)
- [Claude privacy settings](#claude-privacy-settings)

## Shared project containers

By default, every command for a project uses that project's shared container. Claude Code, Codex, interactive shells, and connected desktop apps all share the same container instance and see the same project directory mounted writable at `/workspace` (and at its host path where supported). Other projects stay outside the mount.

```sh
# Start the shared container and open Claude Code or Codex interactively
jail claude -i
jail codex -i

# Start the container and enable desktop app SSH connections or Remote Control
jail claude --apps
jail claude --remote

# Open a shell or run a single command inside the shared container
jail shell
jail exec -- pytest -q

# Inspect or stop the shared container (profile sign-ins remain on disk)
jail status
jail stop
```

When an image update, profile change, provider file edit, or shared allowlist change requires replacing a container, Jail replaces it automatically on the next start if no sessions are active. If a terminal, desktop app, or Remote Control session is still running, finish those sessions first or pass `--restart` to force replacement.

## Profiles and account isolation

A profile maps to a host directory at `~/.local/share/jail/homes/<profile>`. Unless a project is bound to the GitHub App broker, every shared container running under that profile mounts that directory as `/home/agent`.

Suppose you open two repositories with the `work` profile. Each repository runs in its own container, so one cannot read the other's source files directly. Both containers mount the same profile home, so they share Claude Code, Codex, and GitHub sign-ins, tool settings, and conversation history. One project can also write shell startup files or hooks in that home that the other project executes. Create a separate profile whenever two projects need different accounts or must not share a home directory.

Projects bound to the [GitHub App broker](GitHub.md#scoped-access-with-the-github-app-broker) are an exception: each bound project gets an isolated home scoped to that project and its current App grant.

### Creating and assigning profiles

```sh
# Create a new profile
jail profile new work

# Assign a project to that profile in config.toml
jail profile use work /path/to/project

# Show the profile's settings and assigned projects
jail profile show work
```

### Profile selection order

When you run a command, Jail picks the profile in this order:

1. `--profile NAME` on the command line (wins for that invocation).
2. The project's entry in `~/.config/jail/config.toml`.
3. `[defaults] profile` in `config.toml`.
4. If none of the above is set, a shared container keeps the profile it last ran with, and a temporary container uses `default`.

See [Configuration](Configuration.md) for the full `config.toml` format.

## Signing in

Host credentials are never imported automatically. Sign in once per profile from inside a container:

```sh
# 1. Claude Code: run /login inside the session
jail claude -i

# 2. Codex: opens the browser sign-in flow over a local callback tunnel
jail codex -i
# Or run the login flow directly without opening a session:
jail codex --login

# 3. GitHub: ordinary gh login stored in the profile home
jail shell
github-login
```

Sign-ins persist in `~/.local/share/jail/homes/<profile>` across container restarts and updates. For narrower, repository-scoped GitHub access, see [GitHub](GitHub.md).

## Temporary containers

Pass `--temp` to launch a separate one-off container beside the project's shared container. When you exit, Jail removes the temporary container, its egress relay, and its networks.

```sh
# Run an isolated one-off Claude Code session
jail claude . --temp -i

# Run a single command with no network access
jail exec . --network none -- python --version

# Throw away the temporary home volume on exit
jail claude . --temp --fresh-home -i
```

By default, a temporary run keeps its Podman home volume after exit so you only have to sign in once per tool and profile. Add `--fresh-home` to delete that volume on exit, or `--volume jail-<id>-home` to attach an existing Jail home volume.

Passing `--input`, `--settings-dir`, `--provider-env`, `--ca-file`, `--image`, or a non-`relay` `--network` mode also selects a temporary run. Add `--dry-run` to print the generated `podman run` arguments without starting a container. For temporary network options, see [Network modes](Network.md#network-modes).

## Claude privacy settings

Unless a profile overrides them, Jail disables Claude Code error reporting and automatic updates. Setting `privacy = "strict"` in `config.toml` also disables nonessential traffic and account plugin sync. If any project in a strict-privacy profile enables Claude Remote Control, Jail relaxes those flags while Remote Control is active and restores them once every project in that profile turns it off. See [Remote Control](Remote-Control.md).

[Back to Wiki Home](Home.md)
