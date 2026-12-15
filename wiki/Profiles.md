# Projects, profiles, and sign-ins

Run Jail from inside a project folder. Each project gets its own container with that folder mounted writable, while each profile keeps a persistent host-side home directory (`~/.local/share/jail/homes/<profile>`) shared by projects that use that profile.

| Task | Command |
| --- | --- |
| Start container and open Claude Code | `jail claude -i` (then run `/login` inside Claude) |
| Sign in to Codex, check sign-ins, and open Codex | `jail codex --login`, then `jail doctor`, then `jail codex -i` |
| Pass options or prompts to the agent | `jail claude -i -- --help` or `jail codex -i -- -i photo.png` |
| Open a shell or run one command in the container | `jail shell` or `jail exec -- pytest -q` |
| Check running state or stop the container | `jail status` or `jail stop` |
| Run a separate one-off container | `jail claude . --temp -i` |
| Create and assign a separate profile | `jail profile new work`, then `jail profile use work /path/to/project` |

Without `-i`, `jail claude` and `jail codex` start or reuse the project's shared container, print a checklist, and return to your shell; pass `-i` to open the tool interactively. Put any project path and Jail flags before `--`, and pass agent flags or prompts after `--`.

## Shared project containers

By default, every command for a project uses that project's shared container. Claude Code, Codex, `jail shell`, `jail exec`, and connected desktop apps all share that container and see the project directory mounted writable at its host path (falling back to `/workspace` when the host path is reserved inside the container). Other host projects stay outside the mount.

```sh
# Start the shared container and enable desktop app SSH connections or Remote Control
jail claude --apps
jail claude --remote

# Force replacement if sessions are still active
jail claude -i --restart
```

When an image update, profile change, network mode change, provider file edit, or shared allowlist change requires replacing the container, Jail replaces it automatically on the next start if no sessions are active. If a terminal, desktop app, or Remote Control session is running, close those sessions first or pass `--restart`. `jail stop` stops the container while keeping profile sign-ins on disk (and prints JSON status even for a project that never ran).

## Signing in

Host credentials are never imported automatically. Sign in once per profile:

- Claude Code: run `jail claude -i`, then type `/login` inside Claude Code. (Claude rejects Jail's `--login` flag.)
- Codex: run `jail codex --login` from the host, check that `jail doctor` no longer lists Codex as needing a sign-in in the row for your profile, then open Codex with `jail codex -i`. The `--login` command opens browser sign-in over a loopback callback on port `1455` using a browser on the same machine and returns the login exit status. (`jail codex -i` can also start login on an interactive TTY when online and unsigned, though it continues without checking the login return code.)
- GitHub: run `jail shell`, then `github-login` inside the container. See [GitHub](GitHub.md) for ordinary sign-in vs. the GitHub App broker.

Sign-ins persist in `~/.local/share/jail/homes/<profile>` across container restarts and updates. If an agent asks you to sign in again, check the profile in `jail status` first: passing a mistyped `--profile` or running in a `--temp` container uses a different home directory.

## Profiles and account isolation

A profile maps to `~/.local/share/jail/homes/<profile>`. Unless a project is bound to the [GitHub App broker](GitHub.md#scoped-access-with-the-github-app-broker), every shared container using that profile mounts that directory as `/home/agent`.

Two repositories opened with the same `work` profile run in separate containers so neither reads the other's source files directly, but both mount the same `/home/agent`. They share Claude Code, Codex, and GitHub sign-ins, tool settings, hooks, shell startup files, and conversation history. Create separate profiles whenever repositories belong to different accounts or trust boundaries.

### Creating and assigning profiles

```sh
jail profile new work
jail profile use work /path/to/project
jail profile show work
jail profile list
```

### Profile selection order

When you run a command, Jail selects the profile in this order:

1. `--profile NAME` on the command line (when neither `[projects."<path>"]` nor `[defaults]` sets a profile, a shared container remembers that profile for future starts without `--profile`).
2. `[projects."<path>"]` in `~/.config/jail/config.toml`.
3. `[defaults] profile` in `config.toml`.
4. The profile the shared container last started with, or `default` for a temporary run.

See [Configuration](Configuration.md) for the full `config.toml` format.

### Starting from a template

A template is a reviewed set of profile settings in [profiles/templates.json](https://github.com/sn8kesec/jail/blob/main/profiles/templates.json). `jail profile templates` lists each template with what it sets and its main risk. `jail profile new NAME --template TEMPLATE` copies those settings once into `[profiles.NAME]` in `config.toml`; later edits belong in `config.toml`, because Jail never re-reads templates for existing profiles.

```sh
jail profile templates
jail profile new work --template standard
```

The five shipped templates:

- `standard`: writes `network = ["default"]` (model providers, GitHub, PyPI, and npm).
- `research`: writes `network = ["default", "research", "registries"]`, adding reviewed documentation sites, Stack Exchange, Wikipedia, and more package registries; see [Presets](Network.md#presets-and-default-allowlist).
- `open`: writes `network_mode = "open"`, allowing any public hostname on port `443` through the relay with a host connection log; see [Open mode](Network.md#open-mode).
- `sealed`: writes `network = ["anthropic", "openai"]` and `network_strict = true`, mounting files that deny CLI web tools (Claude Code still applies organization server-managed policy by default if present). Remove the provider you do not use, and read [Strict profiles](Security.md#strict-profiles) first.
- `offline`: writes `network_mode = "none"`, disabling the relay and all outbound routes (for `jail shell` and `jail exec`); see [No network](Network.md#no-network).

A template sets only `privacy`, `network`, `network_mode`, and `network_strict`. Machine- or account-specific settings (`github_app`, `provider_env`, `ca_file`, and `codex.chatgpt_workspace`) are added by you. The first interactive `jail setup` offers the same templates for the [default profile](Setup.md#choosing-a-template-on-the-first-install).

### Choosing a provider

A provider preset configures a profile for one public model provider. `jail profile providers` lists the presets and their hosts; `jail profile new NAME --provider PROVIDER` (with or without `--template`) writes `allow_hosts` and `provider_env = "~/secure/NAME.json"` into the profile:

```sh
jail profile providers
jail profile new work --provider zai
jail profile new work-eval --template sealed --provider zai
```

The command prints an example key file and the provider's guide. Create the key file yourself and replace its placeholders before starting a session. Never open `~/secure` or an enclosing directory as a project or `--input`, because the agent could read the key. Presets live in [profiles/providers.json](https://github.com/sn8kesec/jail/blob/main/profiles/providers.json), hold no key or model ID, and were written from vendor guides without live-account runs.

With `--template sealed`, `network` becomes `[]`, allowing only the provider's hosts (and refusing GitHub App broker projects). Whether Claude Code's first start in an empty home needs an Anthropic host is unverified; if it stops, create another profile under a new name without `sealed`. With other templates, the default rules still allow `api.anthropic.com` and `api.openai.com`, so the key can reach those companies in two ways. If `ANTHROPIC_BASE_URL` is missing from the key file, Claude Code sends the provider's key to Anthropic. If the file holds `OPENAI_API_KEY`, a program that uses that variable for OpenAI itself sends the provider's key to OpenAI. `offline` reaches no provider and is refused. An `env` value in the profile's `settings.json` overrides the key file, and an agent can write that file.

Codex also needs a provider table in `~/.codex/config.toml` that names a model; copy the printed snippet or seed it with `--settings-dir`. A temporary run has a home of its own: pass `--settings-dir` when a run first creates it. Presets without a Codex line have no checked setup for Codex. Jail refuses a profile name whose key file, home, broker home, or T3 Code home already exists. That check does not cover a temporary run's home volume from an earlier profile of the same name, and an old home can hold a sign-in or settings that send the new key elsewhere. If there was one, pass `--fresh-home` on every temporary run until you remove that volume. For broker-bound projects outside `sealed`, seed settings with `jail github seed-settings`.

## Your own rules and skills

Jail ships no personal skills or rules beyond the [Git workflow kit](GitHub.md). Install your own `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, skills, or hooks once from `jail shell`; they persist in `/home/agent` for every project on that profile (projects bound to the [GitHub App broker](GitHub.md#scoped-access-with-the-github-app-broker) or `--temp` containers have separate homes).

At each start, Jail touches only these settings:

- Claude settings: sets `statusLine` to `/opt/venv/bin/python -I /opt/jail-statusline/statusline.py` when unset or `null`, adds quiet-traffic defaults when missing, manages `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` for relay vs. `none` modes, updates Jail marker keys in `env`, and applies the profile's [privacy setting](#claude-privacy-settings).
- Codex `~/.codex/config.toml`: sets `approvals_reviewer = "auto_review"` and `project_doc_max_bytes = 65536` when unset, plus any `codex.chatgpt_workspace` pin and `forced_login_method`. Profiles upgrading from `0.1.0` with no reviewer setting switch from human to automatic review; run `jail shell` and set `approvals_reviewer = "user"` at the top level of `~/.codex/config.toml` to keep human review.
- The Git workflow kit block between its markers and its `permissions.deny` rules once per kit version (see [GitHub](GitHub.md) to opt out).

An agent on the profile can use the profile's `gh` sign-in. If that sign-in can push to your rules repository, an agent can alter rules picked up by every project on the profile or other machines; give the profile read-only access or protect that repository's default branch. Branch protection stops the spread to other machines; any project on the profile can still edit the installed copy in the shared home.

## Continuing a session in Jail

`jail resume` copies a Claude Code session from this computer into the project's shared container (reading sessions created by Claude Code in a terminal, T3 Code, Claude Desktop local Code sessions, and cmux) or reopens sessions already in the Jail profile home.

```sh
jail resume
jail resume --list
jail resume --list --all
jail resume 1a2b3c4d
jail resume 1a2b3c4d --dry-run
```

Close the session on this computer first: Jail refuses sessions open in a Claude process, written within the last two minutes (unless `--force`), or changing during copy. Before copying, Jail shows a plan listing what is copied, mounted, and left behind, and asks for confirmation.

| Item | Behavior |
| --- | --- |
| Transcript, tool results, subagent transcripts | Copied as-is into the destination home, so every project that uses this profile can read them (a GitHub App broker home belongs to one project and grant). Tool results are also mounted read-only at their original host path when Jail allows that mount target; otherwise only the copies remain. |
| Scratch files | Copied to `/home/agent/.jail-imports/<import>/scratch` (up to 200 MB and 20,000 files). Git checkouts, links, sockets, and credential files (`.npmrc`, `.netrc`, `.env`, `.env.local`) are skipped and listed; `--no-scratch` omits all scratch files. |
| Project memory | Copied only with `--memory` to `/home/agent/.jail-imports/<import>/memory` (not auto-loaded by Claude). |
| Git worktrees | Each used worktree is proposed for approval and mounted as with [`jail worktree add`](Configuration.md#git-worktrees); `--no-worktrees` skips them. When an import fails after you approved a worktree, the worktree stays approved and Jail says so. |
| Settings, hooks, MCP servers, sign-ins, background tasks | Never copied. Missing commands and MCP servers are listed. |
| Permission mode | Passes `--permission-mode default` at launch. It has not been verified that this wins over a mode in the profile's settings or the copied session, so check the active mode in the session before you work. |

Claude opens a fork of the copy under a new session ID without modifying the host session. Always use `jail resume` to return to it (not plain `claude --resume` inside the container, which keeps the host system prompt). `--again` starts a second fork. `--yes` accepts the plan for scripts (requiring `--worktree PATH` for any worktrees and `--allow-secrets` if secrets are detected). Codex sessions, T3 thread links, `--into`, sessions from a newer Claude Code than the image's, and sessions from another folder (open that folder with `--project`) are refused.

## Temporary containers

Pass `--temp` to run a separate one-off container beside the shared container; Jail removes the container, its relay, and its networks on exit.

```sh
jail claude . --temp -i
jail exec . --network none -- python --version
jail claude . --temp --fresh-home -i
```

By default, temporary runs keep their Podman home volume across runs so you sign in once per tool and profile. Pass `--fresh-home` to delete the volume on exit, or `--volume jail-<id>-home` to attach an existing volume.

Passing `--input`, `--settings-dir`, `--provider-env`, `--ca-file`, `--image`, or a `--network` value that triggers a separate run (see [Network modes](Network.md#network-modes)) also selects a temporary container. Add `--dry-run` to print the container plan without starting anything. For workload images, see [Workload images](Configuration.md#workload-images).

## Claude privacy settings

Unless overridden, Jail disables Claude Code error reporting and automatic updates. Setting `privacy = "strict"` in `config.toml` also disables nonessential traffic and account plugin sync. When any project on a strict-privacy profile enables Claude Remote Control, Jail relaxes those flags while Remote Control stays active and restores them once every project on that profile turns it off. See [Remote Control](Remote-Control.md).

[Back to Wiki Home](Home.md)
