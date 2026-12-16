# GitHub

Jail gives a container GitHub access in two separate ways. Choose an ordinary `gh` login when projects on a profile can share your GitHub account, or bind a single project to the optional GitHub App broker for repository-scoped tokens.

| Route | Credential scope | Home directory | Setup |
| --- | --- | --- | --- |
| Ordinary `gh` login | Your GitHub account across every project on the profile | Shared profile home (`~/.local/share/jail/homes/<profile>`) | `jail shell`, then `github-login` |
| GitHub App broker (optional) | Short-lived installation tokens (at most 1 hour) scoped to one project's bound repositories | Dedicated per-project home isolated from the shared profile | `jail github configure` and `jail github bind` |

## Ordinary GitHub sign-in

Sign in inside the container when every project on the profile can share your GitHub CLI credentials:

```sh
jail shell
github-login
```

`github-login` runs `gh auth login`, configures HTTPS Git credentials, and preserves any Git name or email you already set. If GitHub is unreachable (for example, blocked by relay rules), it exits without altering saved credentials.

Because the login lives in `~/.local/share/jail/homes/<profile>`, every shared project on that profile can use it. If you instead pass a `GH_TOKEN` via `provider_env`, the agent can read and use that token directly, so scope any personal token to the minimum repositories and permissions required.

Both Claude Code and Codex ship with the [Git workflow kit](https://github.com/sn8kesec/jail/blob/main/git-workflow/README.md), which instructs agents to work on branches and open pull requests instead of pushing to `main` or merging. Claude Code's command-prefix deny rules are workflow guidance only; enforce review with GitHub branch protection or rulesets. See [Security model](Security.md).

Jail applies the kit to both tools whenever it sets up a profile's session, `jail shell` included, and again only when the kit's version changes. To keep it out of a new profile, create the profile first (`jail profile new PROFILE`; the `default` profile needs no step), then write its markers on your computer before the profile's first start. A project bound to the GitHub App broker has a home of its own, which these lines do not cover.

```sh
home=~/.local/share/jail/homes/PROFILE
(umask 077 && mkdir -p "$home/.claude" "$home/.codex")
echo off > "$home/.claude/.jail-git-workflow"
echo off > "$home/.codex/.jail-git-workflow"
```

In a profile that has started before, write the same two markers in `jail shell` (as `~/.claude/.jail-git-workflow` and `~/.codex/.jail-git-workflow`). The markers stop later updates only, so also remove what the kit wrote: the section from `<!-- git-workflow:start` to `<!-- git-workflow:end -->`, both marker lines included, in `~/.claude/CLAUDE.md` and `~/.codex/AGENTS.md`, and its entries under `permissions.deny` in `~/.claude/settings.json` (`Bash(gh pr merge:*)`, and `Bash(git push origin main:*)` with the same rule for `master`, `HEAD:main` and `HEAD:master`, each also with `-u ` or `--set-upstream ` before `origin`), if you do not want them.

## Scoped access with the GitHub App broker

A profile with `network_strict = true` refuses to start a project bound to the broker, because the broker reaches GitHub outside the relay.

When a shared project container should open pull requests only on specific repositories with limited permissions, bind it to a GitHub App. A host-managed broker sidecar holds the App private key and requests short-lived installation tokens scoped strictly to that project's binding.

### 1. Create a GitHub App

Create a GitHub App with webhooks disabled and install it on the repositories Jail needs. For standard pull-request workflows, grant Metadata (read-only), Contents (read and write), and Pull requests (read and write). Copy the App ID and Installation ID, and download a private key (`.pem`).

### 2. Configure and bind on the host

Run these commands on the host from the project directory, substituting your own IDs, key path, and repository:

```sh
# Store the App private key in host-only Jail state
jail github configure --app-id 123456 --installation-id 7890123 --key ~/Downloads/app.pem

# Bind the current project to one or more repositories (repeat --repo as needed)
jail github bind --repo owner/repo --assignee your-login

# Restart the project container so the broker sidecar starts with the binding
jail stop
jail claude

# Inspect the active binding
jail github status
```

To manage multiple GitHub Apps, pass `--app NAME` to `jail github configure` and set `github_app = "NAME"` in the profile in [Configuration](Configuration.md).

You may need an explicit `--assignee` username when using an App token, because `@me` does not resolve to your personal user for a GitHub App. Set your Git author identity inside the new broker home with `jail shell`, then `git config --global user.name "Your Name"` and `git config --global user.email "you@example.com"`.

## How broker isolation works

| Property | Behavior |
| --- | --- |
| Host-only secrets | The App private key and binding files stay in host-only Jail state. The broker sidecar mounts only its project's key and binding read-only and serves only that project's container IP. |
| Strict scope checks | The broker refuses any token GitHub returns with wider repositories or permissions than requested. Tokens are cached in memory and never written to disk or logs. |
| Dedicated project home | A broker-bound shared container gets its own home directory keyed to the project and its current grant, separate from the shared profile home. A new grant starts with a fresh home, so you sign in to Claude Code or Codex again and keep other credentials out of that home. |
| No mixed `GH_TOKEN` | Jail refuses to start a broker-bound container if `provider_env` also defines `GH_TOKEN`. |
| Token lifetime | The agent can read a minted installation token and use it until it expires (up to one hour), even if you unbind and restart the project sooner. |
| Temporary runs | `--temp` containers do not use the broker; they continue to use ordinary sign-in with [their own home volumes](Profiles.md#temporary-containers). |

## Seeding tool settings into a broker home

Because a new broker binding starts with an empty home, you can copy trusted `settings.json` or `config.toml` files into it from a directory you control before opening the container:

```sh
jail github seed-settings --settings-dir /path/to/trusted-settings
```

Pass the same `--profile` you will use when opening the project. Jail copies only files that do not already exist in the broker home, and older homes remain on disk.

## Changing bindings and retiring engines

A running broker keeps the binding it started with. After changing repositories, permissions, or turning the broker off with `jail github off`, restart the project container (`jail stop`, then start it again).

### Named connections and removing engines

Use a named Podman connection for remote engines so desktop apps can reconnect to broker-bound projects. Stop broker-bound projects on their original engine before removing a Podman connection. If that engine and all of its containers are already gone, turn off the binding with `jail github off` and clear the old engine record and staged key:

```sh
jail github retire-engine --project /path/to/project --confirm-retired
```

### Upgrading from an older broker layout

If you used an older broker layout alongside an ordinary GitHub login, review that login's access and rotate the token if you suspect exposure. Jail blocks rollback to the old layout while broker bindings or containers exist. If Jail asks you to confirm the original engine for staged broker state (for a project stopped before the broker home upgrade), select that engine and run:

```sh
jail stop --confirm-original-engine /path/to/project
```

[Back to Wiki Home](Home.md)
