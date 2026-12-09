# Projects, profiles, and sign-ins

Jail separates your work along two axes: each project gets its own container, and each profile gets its own persistent home directory for sign-ins and tool settings.

## Table of contents

- [Shared project containers](#shared-project-containers)
- [Profiles and account isolation](#profiles-and-account-isolation)
- [Signing in](#signing-in)
- [Your own rules and skills](#your-own-rules-and-skills)
- [Continuing a session in Jail](#continuing-a-session-in-jail)
- [Temporary containers](#temporary-containers)
- [Claude privacy settings](#claude-privacy-settings)

## Shared project containers

By default, every command for a project uses that project's shared container. Claude Code, Codex, interactive shells, and connected desktop apps all share the same container instance and see the same project directory mounted writable at its host path (falling back to `/workspace` when the host path is reserved inside the container). Other projects stay outside the mount.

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

When an image update, profile change, network mode change, provider file edit, or shared allowlist change requires replacing a container, Jail replaces it automatically on the next start if no sessions are active. If a terminal, desktop app, or Remote Control session is still running, finish those sessions first or pass `--restart` to force replacement.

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

### Starting from a template

A template is a reviewed set of profile settings that ships with Jail. `jail profile templates` lists each one with what it sets and its main risk. `jail profile new NAME --template TEMPLATE` writes those settings into the new `[profiles.NAME]` table, where you can read and edit them like any other setting.

```sh
# List the shipped templates
jail profile templates

# Create a profile from one
jail profile new work --template standard
```

The `standard` template writes `network = ["default"]`, the same [relay presets](Network.md#presets-and-default-allowlist) a profile gets with no `network` setting. The `open` template writes `network_mode = "open"`, which allows any public hostname on port 443 through the relay and logs each connection on the host; read [Open mode](Network.md#open-mode) before you use it. The `research` template writes `network = ["default", "research", "registries"]`, which adds reviewed documentation sites and package registries to the default rules; see [Presets](Network.md#presets-and-default-allowlist) for what it does not prevent. The `sealed` template writes `network = ["anthropic", "openai"]` and `network_strict = true`: the model providers' hosts and no other source of hosts. Jail also mounts files that deny CLI web tools. Claude Code uses organization policy by default when the organization supplies it, and that policy can leave the tools available. Remove the provider you do not use, and read [Strict profiles](Security.md#strict-profiles) first. Use it with `--temp --fresh-home --profile NAME` when a run should leave no home behind. The `offline` template writes `network_mode = "none"`: no relay and no route out, so no agent CLI can reach its model. It is for `jail shell` and `jail exec`; read [No network](Network.md#no-network). A template sets only `privacy`, `network`, `network_mode` and `network_strict`. Settings tied to one machine or account (`github_app`, `provider_env`, `ca_file` and the ChatGPT workspace pin) are yours to add. Templates live in [profiles/templates.json](https://github.com/sn8kesec/jail/blob/main/profiles/templates.json) and change through a pull request. A later change to a template does not alter profiles already created from it.

The first `jail setup` at a terminal offers the same templates for the [default profile](Setup.md#choosing-a-template-on-the-first-install).

### Choosing a provider

A provider preset sets up a profile for one public model provider. `jail profile providers` lists the presets with their hosts. `jail profile new NAME --provider PROVIDER`, with or without `--template`, writes two ordinary settings into the new profile: `allow_hosts` with the provider's hosts, and `provider_env` with the path `~/secure/NAME.json`.

```sh
# List the shipped providers
jail profile providers

# Create a profile for one
jail profile new work --provider zai

# Create a profile whose rules allow that provider alone
jail profile new work-eval --template sealed --provider zai
```

The command prints an example key file and the provider's guide. You create the file and put the key in it. Jail creates no key file, and sessions of the profile refuse to start until it is there and its placeholders are replaced. Do not open `~/secure`, or a folder around it, as a project or `--input`: an agent there could read the key. A preset holds hosts, variable names and the provider's public address; it holds no key and no model ID. Set model names in the profile's own Claude Code or Codex settings.

With `--template sealed`, `network` becomes `[]`, so the profile's rules allow the provider's hosts and nothing else. A project bound to the GitHub broker cannot use such a profile. It is not verified whether Claude Code's first start in an empty home needs an Anthropic host; if it stops there, create another profile, under another name, without `sealed`. With the other templates the default rules still allow `api.anthropic.com` and `api.openai.com`:

- If `ANTHROPIC_BASE_URL` is missing from the key file, Claude Code sends the provider's key to Anthropic.
- If the file holds `OPENAI_API_KEY`, a program that uses that variable for OpenAI itself sends the provider's key to OpenAI.

`offline` reaches no provider and is refused. An `env` value in the profile's `settings.json` overrides the key file, and an agent can write that file.

Codex also needs a provider table in its `config.toml`, because the table names a model. Copy it from the guide the command prints, with the changes printed beside it, or seed it with `--settings-dir`. A temporary run has a home of its own: pass `--settings-dir` when a run first creates it. Presets without a Codex line have no checked setup for Codex.

The command refuses a name whose key file, home, broker home or T3 Code home already exists: an old home can hold a sign-in, or settings that send the new key to another address. A temporary run's home volume from an earlier profile of the same name is not checked. If there was one, use `--fresh-home` on every temporary run until you remove that volume. Outside `sealed`, a project bound to the GitHub broker starts in a home of its own; seed its settings with `jail github seed-settings`.

After the command, nothing reads the preset again. Presets live in [profiles/providers.json](https://github.com/sn8kesec/jail/blob/main/profiles/providers.json) and change through a pull request. The shipped ones follow each provider's guide for its international service. None was tried with a live account.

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

Jail sets Claude Code's status line to its own (`/opt/venv/bin/python -I /opt/jail-statusline/statusline.py`) whenever the profile's `~/.claude/settings.json` has no `statusLine` or sets it to `null`. A profile that sets its own keeps it at every start.

## Your own rules and skills

Jail ships no personal skills or rules beyond the [Git workflow kit](GitHub.md). To use your own, install them once from `jail shell`, the same way as on any Linux machine. What an installer writes in the profile's home, such as `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, skill folders, and hooks in `~/.claude/settings.json` and `~/.codex/config.toml`, stays across container restarts and Jail updates. Every project that uses the profile's shared container sees it. A project bound to the [GitHub App broker](GitHub.md#scoped-access-with-the-github-app-broker) has a separate home, and a [temporary container](#temporary-containers) has its own volume, so install there too if you need the rules in those.

Jail keeps your other settings, hooks and instruction text. At each start it changes only these:

- Claude settings: its status line when none is set, its quiet-traffic variables when missing, the proxy variables (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`) while the profile uses the relay (removed again with `network_mode = "none"`), its own marker keys in `env`, and the profile's [privacy setting](#claude-privacy-settings), which can add, remove or set aside flags.
- In `~/.codex/config.toml`, Jail sets `approvals_reviewer = "auto_review"` and `project_doc_max_bytes = 65536` when those keys are unset. Profiles upgrading from 0.1.0 with no reviewer setting switch from human to automatic review. To keep or restore human review, open the profile with `jail shell` and set `approvals_reviewer = "user"` at the top level of that file. Profiles with an explicit reviewer keep their choice. Jail also applies the profile's ChatGPT workspace pin and `forced_login_method`. A different pin stops the start instead of being overwritten.
- The Git workflow kit's section between its own markers and its deny rules, once per kit version. A section you delete stays deleted until the kit changes; see [GitHub](GitHub.md) to opt out.

An installer that writes its rules between its own markers and adds a session-start hook that updates them keeps itself current through that hook, as it would on any machine. The check behind this page ran the installer and its update command by hand in a disposable profile home; it did not start a real session.

Every agent on the profile can use the profile's `gh` sign-in. If that account can push to your rules repository, an agent can change the rules that every project of the profile, and every other machine that installs them, picks up at its next start. Give the profile read-only access to that repository, for example a fine-grained token with read-only Contents on it or a separate account, or protect its default branch. Branch protection stops the spread to other machines; any project on the profile can still edit the installed copy in the shared home.

## Continuing a session in Jail

`jail resume` continues a Claude Code session from this computer in the project's shared container. It finds sessions written by Claude Code in a terminal, T3 Code, Claude Desktop's local Code sessions, and cmux, because all of them keep their history in Claude's own folder (`~/.claude`, or `CLAUDE_CONFIG_DIR`). It also lists sessions that already run in the profile's Jail home, and reopens those without copying.

```sh
# Choose from the sessions of this folder, its subfolders, and its Git worktrees
jail resume

# List them, or those of every folder
jail resume --list
jail resume --list --all

# Continue one by ID, by the start of its ID, or by its title
jail resume 1a2b3c4d

# See the plan; this and --list write nothing at all
jail resume 1a2b3c4d --dry-run
```

Close the session on this computer first. Jail refuses one that is open in a Claude process. It also refuses one written in the last two minutes, unless you pass `--force`, and one whose files change while they are copied.

Before anything is copied, Jail shows a plan and asks. The plan names what is copied, who can read it, what is mounted, which worktrees it would add, and what stays behind. The copy goes into the profile's home, so every project on that profile can read it (a project bound to the GitHub broker has a home of its own).

| What | What happens |
| --- | --- |
| Transcript, tool results, subagent transcripts | Copied as they are. Earlier messages name tool results by their path on this computer, so Jail's copy is also mounted there, read-only. |
| Scratch files | Copied to `/home/agent/.jail-imports/<import>/scratch`, up to 200 MB and 20,000 files. Git checkouts, links, sockets, and credential files (by name, such as `.npmrc`, `.netrc`, `.env` and `.env.local`) are left out and listed. `--no-scratch` leaves all of it out. |
| Project memory | Copied only with `--memory`, to `/home/agent/.jail-imports/<import>/memory`. Claude does not load it by itself there. |
| Git worktrees the session used | Each one is proposed, and each needs your yes. It then stays mounted as with [`jail worktree add`](Configuration.md#git-worktrees). `--no-worktrees` proposes none. |
| Settings, hooks, MCP servers, sign-ins, background tasks | Never copied. The plan lists the MCP servers the session used and the commands that the project's image lacks, or says that is unknown. |
| Permission mode | `jail resume` passes `--permission-mode default` at every launch. It has not been verified with the image's Claude that this wins over a mode in the profile's settings or the copied session, so check the mode before you work. Choose another one in the session. |

The session opens in its own folder if the container has that folder, otherwise at the project root. When it ran in a linked worktree, the project is the repository's main worktree, whose network rules, GitHub binding, profile and desktop entry apply.

Claude opens a fork of the copy under a new session ID. The session on this computer never changes. Run `jail resume` again to reopen the fork. `--again` starts a second fork, beside a running one when the tool results are unchanged. If the session on this computer went on since the copy, Jail asks which of the two you want. To replace its copy with the newer one, Jail must have written that copy itself and the file must be unchanged since.

Use `jail resume` to come back, not `claude --resume` in the container. Claude keeps the system prompt it recorded on your computer, and `jail resume` turns that off at every launch. It also tells the agent which paths moved: scratch files, the project when it opens at `/workspace`, and tool results when they cannot be mounted where they were. A plain `claude --resume` in the container shows the agent the old prompt.

With `--yes` Jail accepts the plan without asking, for scripts. It then mounts only worktrees named with `--worktree PATH`, and refuses possible secrets unless you add `--allow-secrets`. A changed mount replaces the project's container. While something runs in it, that needs `--restart`. When an import fails after you approved a worktree, the worktree stays approved and Jail says so.

Refused, with the reason: Codex sessions, T3 thread links (name the Claude session instead), handoff briefs for another tool (`--into`), a session of a newer Claude Code than the image's, and a session of another folder (open that folder with `--project`).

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

Passing `--input`, `--settings-dir`, `--provider-env`, `--ca-file`, `--image`, or most `--network` values also selects a temporary run; [Network modes](Network.md#network-modes) lists which. Add `--dry-run` to print the generated `podman run` arguments without starting a container. For the images Jail can build, see [Workload images](Configuration.md#workload-images).

## Claude privacy settings

Unless a profile overrides them, Jail disables Claude Code error reporting and automatic updates. Setting `privacy = "strict"` in `config.toml` also disables nonessential traffic and account plugin sync. If any project in a strict-privacy profile enables Claude Remote Control, Jail relaxes those flags while Remote Control is active and restores them once every project in that profile turns it off. See [Remote Control](Remote-Control.md).

[Back to Wiki Home](Home.md)
