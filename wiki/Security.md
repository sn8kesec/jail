# Security model

Jail limits what an AI coding agent can reach on your workstation and on the network when you run it in auto mode. The primary filesystem boundary is the project folder and the container's profile home: anything inside the project folder you open is writable by the agent, Git worktrees you add with `jail worktree add` are writable too, shared containers on the same profile share `/home/agent` (unless bound to the GitHub App broker), and other projects and host credentials stay outside the container unless you explicitly pass them in.

## Table of contents

- [Boundary summary](#boundary-summary)
- [Filesystem and host boundaries](#filesystem-and-host-boundaries)
- [Account and credential boundaries](#account-and-credential-boundaries)
- [Network and inner sandbox](#network-and-inner-sandbox)
- [Strict profiles](#strict-profiles)
- [What stays in scope for the operator](#what-stays-in-scope-for-the-operator)

## Boundary summary

| Surface | Inside the container | Outside the container |
| --- | --- | --- |
| Project and profile files | Selected project folder mounted writable at its host path (falling back to `/workspace` when the host path is reserved), approved worktrees mounted writable in the shared container, profile home at `/home/agent` (or a dedicated broker home), T3 state mounted at `/run/jail-t3` and linked from `/home/agent/.t3`, tmpfs scratch, and read-only `/run/jail-sshd` and `/run/codex-policy`. | All other projects and host directories. |
| Container OS | Rootless Podman, read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`. | Host kernel and host root; container root maps to your unprivileged user. |
| Host credentials | None mounted by default. Agent sees only what you sign in to inside the profile or pass via `--provider-env` / `ca_file`. | `~/.ssh`, `~/.aws`, `~/.config/gh`, shell histories, and host credential folders. |
| Jail controller | Not mounted. | Installed read-only controller, client SSH keys, relay policy rules, and GitHub App private keys. |
| Network egress | Internal container network only; proxy-aware HTTPS goes through the project's relay, which allows listed destinations or, in [open mode](Network.md#open-mode), any public hostname on port 443. A profile with `network_mode = "none"` has [no relay](Network.md#no-network). Temporary runs can opt into `--network unrestricted` for direct Podman bridge networking or `--network none` for loopback only. | Direct internet access, host loopback, gateway, link-local, and cloud metadata endpoints (unless `--temp --network unrestricted` is passed, which bypasses the relay so those destinations may be reachable). |

## Filesystem and host boundaries

Open the smallest directory the agent needs. Before launching a container, Jail validates the project path and refuses to mount host credential folders, its own host state, or any tree containing host sockets, FIFOs, device nodes, or nested mounts. It also checks for path overlaps against writable mounts of already-running Jail containers so one container cannot swap a parent directory beneath another.

Host commands and saved desktop SSH entries execute from the read-only controller copy installed by `jail setup`. During an install or update, Jail builds and validates the new controller and image before switching versions. Keep the Git checkout you install from outside any folder an agent can write to, because installing runs code from that checkout. See [Setup and updates](Setup.md).

Sidecar containers receive only the files they need. The egress relay mounts only the compiled policy directory read-only (a shared relay, and a temporary relay in open mode, also mounts a log folder it can write), and the optional GitHub App broker mounts only its project's binding and App key read-only.

The host decides which image a project runs. Its choice comes from `config.toml` or `jail image use` and is saved outside every container mount, so no file in a project can select an image. The relay, the GitHub broker, and the SSH bridge always run the image installed with Jail. See [Workload images](Configuration.md#workload-images).

A Git worktree outside the project is mounted only after you name it with [`jail worktree add`](Configuration.md#git-worktrees). What Git's files say only proposes or refuses a folder, because an agent can write them; Jail reads them without running Git. The folder passes the same checks as a project, must be linked with the project's own Git folder in both directions, and must not overlap another mount. Its identity is recorded on the host and compared again before each mount. Sessions in a shared container can write to the worktrees mounted there. Temporary runs receive no worktree mounts. After `jail worktree remove`, each container with the mount keeps write access until it stops or is replaced. See [Git worktrees](Configuration.md#git-worktrees) for how to stop the project on each affected engine.

[`jail resume`](Profiles.md#continuing-a-session-in-jail) copies one Claude session that you name or pick, and only after you accept a plan. Nothing is imported automatically. The listing is read on the host, and no agent takes part. Everything in a transcript counts as untrusted text: no path it names is opened, and no word of it reaches the note that the agent gets. The copy goes to a host-only folder first, is read twice to see that nobody still writes it, and is searched for secrets there. Copies into the profile home follow no symlink and replace only files that Jail wrote and nobody changed. Jail never renames over a file there: the old one moves aside and is compared, and goes back when an agent changed it. If that name is taken again by then, both files stay and Jail names them. A failed or interrupted import is undone, by the next `jail resume` if need be. When an undo fails, its record and backups stay until a later one succeeds. `--list` and `--dry-run` undo nothing and say that an import is waiting. The read-only mount of tool results comes from the host-only folder, for that project and that profile's home.

### Custom images

A [custom image](Configuration.md#custom-images) is a program that you install and trust. `jail image add` compares the files Jail runs or reads with those of the official base and refuses a changed one. This catches accidents, such as a package that replaces a CLI, and images made for another version of Jail's startup files. A base with only older CLIs is accepted with a notice. It does not make a hostile image safe. Files outside the compared paths are not checked, including the shared libraries in `/usr/lib`, which package upgrades change, and the login shell files `/etc/profile.d/*` and `/etc/bash.bashrc`, which can set variables and `PATH` in terminals. Code in those files can run in every session and read what the session can: the project, the profile home with its sign-ins, and provider keys.

The mounts, user, capabilities, resource limits and relay rules of the container are the same as for an official image. Jail does not check set-user-ID bits or file capabilities, because the container drops all capabilities, sets `no-new-privileges` and runs as your user. The relay, the GitHub broker and the SSH bridge never run a custom image.

A strict profile refuses a custom image each time its container starts or is used again, because the [tool denials](#what-the-tool-denials-cover) were checked with the official images' CLIs only. Sessions that are already open keep running, as with any change of a profile. If the container runs when Jail refuses it, Jail first narrows the relay to the profile's list. A project that you moved from another profile keeps that profile's network until you stop it or choose `env`.

### Plugins

[Native plugins](Configuration.md#claude-code-and-codex-plugins) follow the provider's installation and trust rules inside the container. Install them from sources you trust with your project files and profile.

A [Jail command plugin](Configuration.md#jail-command-plugins) runs with everything its profile has in Jail: the project, sign-ins, provider variables and allowed hosts. Approving one is trusting its author with those, and approval is the only judgment made of its code. Read the files before you approve. The address of a Git source does not prove the author of a commit: GitHub also serves commits of forks under the original repository's address. If someone gave you a commit ID, check that it is on a branch or tag of that repository.

Jail runs nothing from a plugin on the host. It fetches one commit over HTTPS with Git, without your Git configuration, hooks, filters or submodules, and reads the files from Git's own objects. Fetches use no credentials by default. For a private GitHub repository, Jail can ask to use your `gh` sign-in for that fetch. For a local folder, Jail resolves the path once each time it reads it and shows the result; from there it follows no link, on the way to the folder or in it. The files are kept under a digest in host-only state that no container mounts writable, and Jail checks that digest again before each start. Only `config.toml` on the host enables a plugin. No file in a project can.

In a container the plugin folder is read-only. Plugin commands come after the image's on `PATH`, so they do not stand in for `git` or `claude` by accident. That is no protection against the agent, which can change its own `PATH` or run a plugin in any way it likes. An installed plugin stays at the version you approved until you run `jail plugin update`.

The check in a throwaway container shows that a command starts. It says nothing about what the command does with a project and a network.

## Account and credential boundaries

Shared containers on the same profile mount the same host-side home directory (`~/.local/share/jail/homes/<profile>`). Every project on that profile can use its Claude Code, Codex, and GitHub sign-ins, as well as its tool settings and shell startup files. Give projects separate profiles before signing in whenever they should not share accounts. See [Profiles](Profiles.md).

If you pass provider API keys (`provider_env`), custom CAs (`ca_file`) or a Claude Code managed policy (`managed_settings`), the agent can read those files inside the container. All three are mounted read-only.

A session you bring in with `jail resume` can hold secrets: everything you, the model, and its tools wrote. Jail searches every copied file for known token shapes and private keys, shows how many of each kind it found, and asks before copying them. The search knows common shapes only and can miss a secret. Credential files in the scratch folder, known by name, are left out. After the copy, every project on that profile can read it, and the agent sends the conversation to the model provider as it would have on your computer. Jail copies no sign-in, settings, hook, or MCP configuration, and removes no copy by itself.

For GitHub access, Claude Code's command-prefix deny rules catch common push and merge commands, but they are workflow guidance and cannot stop an agent with a broad write token from modifying repositories through other commands or API calls. Use GitHub branch protection or rulesets to enforce pull-request review, or bind the project to the [GitHub App broker](GitHub.md) for repository-scoped, short-lived tokens. Restart the project after changing a broker binding; any token already issued remains valid until it expires.

## Network and inner sandbox

The egress relay enforces destination hostname, port, resolved IP, and TLS SNI. Compiled policy rejects loopback, link-local, multicast, unspecified, private, reserved, site-local IPv6, and special-use ranges (such as 6to4 anycast, 6bone, and documentation prefixes, plus standard NAT64, 6to4, and Teredo translation ranges), and the relay rejects Encrypted Client Hello because it hides the server name. When you deny a destination or a timed grant expires, the relay closes existing tunnels within about one second and rechecks policy before the first upstream write.

The `research` and `registries` presets widen the allowlist with reviewed hosts, three of them with all their subdomains. Many of these hosts serve content anyone can publish, and some accept uploads from anyone with an account. They narrow which hosts are reachable; the relay still cannot see or limit what is exchanged with them.

In open mode (`network_mode = "open"`), the relay allows any public hostname on port 443 that is not denied. What limits an agent there is the container's small view of your machine. It can send anything it can read to any public host, and the relay's address checks do not cover a host or LAN device with a globally routable address. The connection log on the host records which hosts were reached. It is bounded, and it is a record that stops nothing. [`jail net mode open`](Network.md#network-modes) gives a running shared container the same access until it stops or is switched back. The experimental [search broker](Network.md#search-broker-experimental) is a separate way for query text to leave, and it is off unless you turn it on.

Because the relay does not intercept TLS, it cannot inspect URL paths, headers, or request bodies, and it cannot prevent uploads to an allowed service. With `network_mode = "none"` a shared container has no relay and no broker. Its own SSH server stays reachable from this machine through the bridge, and code in it can still change the project folder and the profile home, which other containers of that profile use. For temporary runs, `--network none` leaves loopback only, and `--network unrestricted` explicitly opts into direct Podman bridge networking without the relay. See [Network rules](Network.md).

Inside the container, Codex runs a second sandbox layer. Jail allows only `read-only` or `workspace-write`, with approval `on-request`. Jail sets `approvals_reviewer = "auto_review"` for new profiles and when the key is unset. The reviewer can approve a command to run outside Codex's sandbox, inside the Jail container. Profiles that already set `approvals_reviewer = "user"` keep human review. Change that value to `"auto_review"` in the profile's `~/.codex/config.toml` to switch.

A container started before the change keeps its older requirements until it is replaced. After updating Jail, close the desktop apps and run `jail stop` in the project before reconnecting. Rebuild and reselect a saved `lean` or `dev` image first. See [Workload images](Configuration.md#workload-images). At startup, Jail runs the image's own Codex binary and refuses to start unless the inner sandbox blocks network access.

Desktop app connections use a loopback-only SSH bridge with a per-project key pair and pinned host key, disabling agent, X11, socket, and remote forwarding. See [Desktop apps](Desktop-apps.md).

`--acp` connects an ACP client on the host to an agent in the container. Jail answers the agent's file and terminal requests with an error, so the client never sees them. It also withholds the client's MCP servers, extension fields and the contents of host files. Messages the agent may send are session updates, permission requests and answers to the client. See [ACP clients on the host](Desktop-apps.md#acp-clients-on-the-host).

## Strict profiles

A profile with `network_strict = true`, such as one from the `sealed` template, is for work where the agent should reach its model and nothing else. It has three parts:

- The relay allows only the profile's own presets and `allow_hosts`. [Network rules](Network.md#strict-profiles) lists what is left out or refused.
- Jail mounts two host files read-only. `/etc/claude-code/managed-settings.json` denies Claude Code's `WebSearch` and `WebFetch`. `/etc/codex/requirements.toml` repeats the image's sandbox and approval constraints and turns Codex web search off. The agent's own settings, which it can write, cannot override either file. Claude Code uses an organization's server-managed settings in place of its local managed file by default. With that policy in effect, Claude Code can offer those tools unless the policy denies them. Jail combines its strict-profile denials with any operator `managed_settings` in the local file. These mounts take effect when a container starts. A running container keeps the policy files mounted at its start until Jail replaces it.
- A project bound to the GitHub App broker is refused, for temporary runs too, because the broker reaches GitHub outside the relay.

### What the tool denials cover

The check runs the CLIs of the image, Claude Code 2.1.332 and Codex 0.174.0, against a fake model provider on Ubuntu 24.04. It reads which tools they offer the model. It covers terminal sessions and SSH commands in a shared container, `--temp` runs, and `--temp --fresh-home` runs. The fake-provider check does not cover a Claude Code sign-in that receives server-managed settings from an organization.

Claude Desktop, the ChatGPT app, T3 Code and Remote Control are not qualified for a strict profile, and neither is an image of your own (`--image`). They bring a client of their own or start the CLI through one, and nobody has checked what those do with the two files. Jail says so when you use one with a strict profile, and does not stop you. Their relay rules are the same.

### What a strict profile does not prevent

The model provider receives everything the agent sends it. Allowing the model host is allowing data to leave to that provider.

The container holds a credential for the model API and can reach that API. A process in the container can call the API directly and ask for provider-side tools (web search, web fetch, code execution) without the CLI and its denials. The relay cannot see or stop that. A model-only guarantee needs one of these:

- an account, organization or workspace whose provider-side tools are all turned off at the provider, code execution included;
- a provider route that has no such tools;
- a model gateway that you operate, as the only allowed host, that serves only the inference routes you intend and rejects every provider-side tool you did not choose.

Turning off web search alone is not enough.

The provider presets hold sign-in and product hosts besides the API, and the relay cannot tell what is sent to them. `--fresh-home` discards the home volume; writes to the mounted project folder stay.

A `sealed` profile made with [`--provider`](Profiles.md#choosing-a-provider) has the same limit: the provider's own web tools stay reachable through its API.

### Gateway recipe

1. Run a model gateway you control on a public hostname with TLS. Have it hold the provider's key, accept a key of its own from the container, serve only the inference routes you intend, and reject every provider-side tool that is not on your list, web search, web fetch and code execution included.
2. Allow that host alone:

   ```toml
   [profiles.work-eval]
   network = []
   allow_hosts = ["gateway.example.com"]
   network_strict = true
   provider_env = "~/secure/work-eval.json"
   ```

3. Put the client settings in the `provider_env` file, with the gateway's own key. For Claude Code:

   ```json
   {
     "ANTHROPIC_BASE_URL": "https://gateway.example.com",
     "ANTHROPIC_AUTH_TOKEN": "the gateway key"
   }
   ```

   For Codex:

   ```json
   {
     "OPENAI_API_KEY": "the gateway key"
   }
   ```

4. Codex also needs a config that selects the gateway. Write it as `config.toml` in a folder of its own, such as `~/secure/work-eval-codex`, with the model name your gateway serves:

   ```toml
   model_provider = "gateway"
   model = "your-model"

   [model_providers.gateway]
   name = "gateway"
   base_url = "https://gateway.example.com/v1"
   env_key = "OPENAI_API_KEY"
   wire_api = "responses"
   ```

5. Start the run. A fresh home is empty, so `--settings-dir` copies the Codex config into it:

   ```sh
   jail claude . --profile work-eval --temp --fresh-home
   jail codex . --profile work-eval --temp --fresh-home --settings-dir ~/secure/work-eval-codex
   ```

The agent can change these client settings, and a changed one fails: the relay allows no other host. Codex 0.172.0 loads this config and selects the provider; no gateway was used in that check. What the gateway lets through is yours to check, and Jail ships no gateway. The relay refuses a gateway whose name resolves to a private address.

## What stays in scope for the operator

An ACP client on the host is an ordinary host program in a folder the agent can write. Toad's own shell prompt runs on the host, outside Jail. `jail exec -- grok agent stdio` connects a client without Jail's message filter; use `--acp`.

Container isolation does not protect you from malicious files an agent writes into your writable project folder and you later execute on the host. An agent can modify `.git/hooks`, `.git/config`, `Makefile` targets, package scripts, or editor tasks inside the mounted project. Running host Git, `make`, package managers, or `direnv` directly inside an agent-writable clone can execute those changes outside the container. The same holds in every worktree you added with `jail worktree add`: its `.git` file and everything else in it can be changed by an agent, and host Git there follows what the agent wrote. Use a separate clone outside Jail for host-side Git operations and fetch the agent's branch from GitHub.

Isolation also depends on rootless Podman, the host kernel, the container image, and the coding tools themselves. Jail cannot evaluate whether a particular model provider or allowlisted service is appropriate for your data; use dedicated profiles and least-privilege accounts for sensitive work.

For details on what automated tests and real-container checks verify, see [Verification](https://github.com/sn8kesec/jail/blob/main/VERIFICATION.md).

[Back to Wiki Home](Home.md)
