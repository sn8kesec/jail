# Desktop apps

Connecting Claude Desktop, the ChatGPT app, or T3 Code Desktop is an explicit opt-in per project. Registering a project writes persistent SSH entries on your computer (`~/.ssh/config` `Include` and a `ProxyCommand` that starts the project's shared container on demand) and keeps them active across restarts until you remove them.

| Task | Command |
| --- | --- |
| Register project for desktop apps | `jail claude --apps` or `jail codex --apps` |
| Check alias, engine, and connection status | `jail status` |
| Choose a custom SSH alias | `jail apps on --alias jail-backend` |
| Disconnect apps and stop container (keeps alias reserved) | `jail apps off` or `jail stop --apps` |
| Disconnect apps and release the reserved SSH alias | `jail apps off --forget` |

## Registering a project

From the project folder, enable desktop app integration deliberately with `jail claude --apps` or `jail codex --apps`:

```sh
cd /path/to/project
jail claude --apps
```

Jail writes two SSH names for the project, included from `~/.ssh/config`: a readable alias such as `jail-my-project`, and `jail-env-<id>`. It registers `Jail: <folder name>` in Claude Desktop's SSH menu and starts Codex browser sign-in if the profile is not signed in yet. The output names the alias, the app name, the engine, the profile, and the connection status. `jail status` shows the alias, engine, and connection status again later.

### Claude Desktop

1. Open the Code tab and open the environment menu (it defaults to Local).
2. Choose SSH, select the `Jail: <folder name>` entry, and open the project at its host path (or `/workspace` when the host path is under a reserved system prefix). If you previously saved `/workspace` for an ordinary host path, reopen the project at its host path after upgrading.
3. Restart Claude Desktop if the new entry does not appear yet.

### ChatGPT app

1. Open Settings -> Connections.
2. Enable the project's SSH alias (`jail-my-project` in the example above) and select the project folder.
3. Choose "Approve for me" under the composer to use [Codex's automatic reviewer](https://learn.chatgpt.com/docs/sandboxing). Choose "Ask for approval" if you want to review requests yourself. A Custom preset must use the `read-only` or `workspace-write` sandbox and the `on-request` approval policy. Jail refuses the unrestricted sandbox used by Full access. The current Jail release has not tested the app's preset behavior over SSH.

Codex's own sandbox runs in the container, with the image's bubblewrap, so the app needs nothing installed on your computer for it.

### T3 Code Desktop

1. Open Settings -> Environments and add an SSH environment using the project's SSH alias.
2. Point it at the Codex binary installed inside the container, and select Auto for Codex's automatic reviewer. Auto-accept edits keeps approval requests with you. Jail refuses the unrestricted sandbox used by Full access.
3. If a cold macOS Podman machine takes longer to boot than T3 Code's connection timeout, start Jail once from your terminal (`jail claude` or `podman machine start`) and reconnect.

The desktop apps and T3 Code are not qualified for a profile with `network_strict`. See [Strict profiles](Security.md#strict-profiles).

If a desktop app enforces an organization SSH allowlist or workspace policy, check with your administrator before connecting.

## Starting on demand and disconnecting

Once registered, you do not need to start the container manually before opening a desktop app. The saved SSH `ProxyCommand` runs the installed Jail controller, which starts the macOS Podman machine (if stopped) and the project's shared container before relaying SSH traffic.

To remove the desktop registration and stop the container, run:

```sh
jail apps off
```

This removes the Claude Desktop entry and both SSH names and stops the project container while keeping profile sign-ins on disk. Your SSH alias stays reserved unless you pass `--forget`. To remove every Jail SSH trace from `~/.ssh/config`, run `jail apps off --forget` for each project and delete the `Include` line added by Jail (Jail saves a backup at `~/.ssh/config.before-agent-<time>` when it adds the `Include` line). See [Projects, profiles, and sign-ins](Profiles.md).

## SSH aliases

The alias is `jail-` followed by the folder name in lowercase ASCII, at most 32 characters of it. If that name is taken, Jail adds the first six characters of the project's ID. A folder name with no ASCII letters or digits becomes `jail-<short id>`. The project keeps its alias across restarts, and while the apps are off. Claude Desktop shows the short ID after the folder name when two connected projects share one.

To choose the alias yourself, pass a name that starts with `jail-`:

```sh
jail apps on --alias jail-backend
```

An alias is only a name. Containers, profiles, and SSH host keys stay tied to the project folder, and both names check the same pinned host key.

| Situation | What happens |
| --- | --- |
| A connection saved with `jail-env-<id>` | It keeps working. Jail still writes that name for every project, and release notes will say so before that changes. |
| Your SSH configuration has a `Host` or `Match` rule for the alias | Jail leaves the name to you and picks another one. It refuses `--alias` for that name. A plain `Host *` does not count. A negated rule such as `Match !originalhost web` counts for every name it covers. A rule whose effect Jail cannot work out from the text, such as `Match exec`, `Match user`, or `Match final`, counts for every name its `originalhost` allows. The project then has only `jail-env-<id>`. |
| Your rule covers every alias, such as `Host jail-*` | The project has only `jail-env-<id>`. |
| A rule above Jail's `Include` in `~/.ssh/config` changes or hides Jail's entry | Jail asks `ssh -G` for the settings SSH would use. Registration and `jail doctor` name the settings that differ, and `jail status` shows no alias that SSH cannot reach. Move the `Include` to the top of the file. |
| Your SSH configuration has a `Match exec` line | `ssh -G` would run its command, so Jail does not call it. Status shows `jail-env-<id>` and says that Jail cannot tell whether SSH reaches it. |
| You turn the apps off | Both SSH names and the Claude Desktop entry go away. The alias stays reserved for the project. `jail apps off --forget` releases it. |
| The project folder moved | Run `jail stop` with the old path, then `jail apps on --moved-from OLD` in the new folder. |
| You roll back to a version without aliases | Both names keep working, but that version does not update or remove the alias. Its `jail apps off` leaves the alias in place until the next upgrade. After you change the Podman connection there, use `jail-env-<id>`. |

A move keeps the alias only when Jail can verify it: the old folder is gone, the new folder is the one Jail recorded, and Podman confirms the old containers are stopped. Jail asks the connection saved in the old entry and the one selected now. If the old entry names no connection, Jail asks Podman's default one, so run `jail stop` before you change that default. A move that fails partway can be run again. A copy, or a move to another disk, is refused, and the message gives the two commands that release the alias and choose it again. After a move, the alias checks the new folder's own host key, and the app entries for the old folder are removed.

Jail keeps its aliases in `~/.local/share/jail/env-projects/app-aliases`, which no container mounts.

## SSH boundary

| Control | Behavior |
| --- | --- |
| Exposure | SSH bridge sidecar binds strictly to host loopback (`127.0.0.1`) on an ephemeral port. |
| Authentication | Per-project ED25519 client key and host-generated server host key with pinned `UserKnownHostsFile`. |
| Forwarding | Agent forwarding, X11 forwarding, Unix socket forwarding, and remote forwarding are disabled. |
| Local forwards | Restricted to container loopback port `1455` (Codex sign-in callback) and port `3773` (T3 Code server). |
| Environment | Interactive SSH sessions with a terminal start in the project directory; SFTP, `scp`, and non-interactive commands start in `/home/agent` (`HOME` stays `/home/agent`). All sessions run the same entry wrapper as terminal sessions, receiving profile `provider_env` and `ca_file`. |
| State isolation | T3 Code server state (`~/.t3`) is isolated per profile and project. The client private key, `known_hosts`, `client_config`, and `ssh_config` stay in host-only state outside container mounts; the container mounts only the server host key and authorized client public key read-only at `/run/jail-sshd`, and its session policy read-only at `/run/codex-policy`. |

See [Security model](Security.md) for the broader isolation model.

## Other harnesses

`--apps` works for harnesses whose app Jail can connect. For the others, Jail gives the reason and starts nothing.

| Harness | Terminal | ACP agent | `--apps` |
| --- | --- | --- | --- |
| Claude Code, Codex | `jail claude -i`, `jail codex -i` | No | Yes |
| Grok Build | `jail grok --temp --image IMAGE` | `jail grok --acp --temp --image IMAGE` | No; there is no desktop app Jail can connect |
| Toad | `jail toad --temp --image IMAGE` | No; Toad is an ACP client | No; Toad is a terminal program |
| OpenCode | `jail opencode --temp --image IMAGE` | `jail opencode --acp --temp --image IMAGE` | No; see [OpenCode's server](#opencodes-server) |
| Antigravity CLI (`agy`) | `jail antigravity --temp --image IMAGE` | `jail antigravity --acp --temp --image IMAGE` | No; see [apps over SSH](#antigravity-cursor-and-vs-code-over-ssh) |
| Cursor CLI (`agent`) | `jail cursor --temp --image IMAGE` | `jail cursor --acp --temp --image IMAGE` | No; see [apps over SSH](#antigravity-cursor-and-vs-code-over-ssh) |
| GitHub Copilot CLI | `jail copilot --temp --image IMAGE` | `jail copilot --acp --temp --image IMAGE` | No; see [apps over SSH](#antigravity-cursor-and-vs-code-over-ssh) |

All but Claude Code and Codex are experimental. Jail's handling of them is tested offline with stand-in programs. None of them has run in Jail with its real binary, an account, or a live session.

Jail's image contains none of these programs, so `IMAGE` in the table is one you build. Pin the versions, and check each vendor's terms (Toad is AGPL-3.0). Build on the image your installed Jail runs, because `localhost/jail:env` may be an older one that does not know these commands. These `Containerfile` examples have not been built; the versions are in the npm and PyPI registries.

```dockerfile
# Containerfile.grok
ARG BASE
FROM ${BASE}
USER root
RUN npm install -g --prefix /usr/local @xai-official/grok@1.0.92
USER agent
```

```dockerfile
# Containerfile.toad: Grok Build and Toad. Toad 0.6.20 needs Python 3.14, which uv adds.
FROM localhost/jail-grok
USER root
RUN python3 -m venv /opt/uv && /opt/uv/bin/pip install uv==0.13.10 \
    && UV_PYTHON_INSTALL_DIR=/opt/uv-python UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin \
       /opt/uv/bin/uv tool install --managed-python --python 3.14 batrachian-toad==0.6.20
USER agent
```

```sh
base=$(jail shell --dry-run | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["services"]["agent"]["image"])')
podman build --pull=never --build-arg BASE="$base" -t localhost/jail-grok -f Containerfile.grok .
podman build --pull=never -t localhost/jail-toad -f Containerfile.toad .
```

For OpenCode and GitHub Copilot CLI, use the same recipe with `@opencode/cli@2.4.3` or `@github/copilot@1.0.117`. Antigravity and Cursor publish install scripts and no npm package. Those scripts install to the home, where Jail ignores the program; put a version you have checked in `/usr/local/bin` as `agy` or `agent`.

Run these in a new folder that no agent can write, with the `Containerfile`s in it. Build each custom image you use again after each Jail update. Then start the harness in your project, which Jail mounts writable:

```sh
jail grok /path/to/project --temp --image localhost/jail-grok
```

Run the commands below from your project folder, too.

The shared container runs the image chosen for its project. With one of Jail's official images, `jail grok` there stops with exit code 127 and says what is missing. Jail starts these programs only from the image's own folders. A copy in the profile home is ignored, because every project of the profile can write there.

Sign in inside the container with `jail grok --temp --image localhost/jail-grok -- login --device-auth`, or set `XAI_API_KEY` in the profile's [`provider_env`](Configuration.md#provider-files-and-custom-cas). Grok Build keeps its sign-in in `~/.grok` in the container's home. A temporary container's home belongs to one tool and profile, so `jail toad --temp` has its own, and Grok Build needs a sign-in there too. Grok Build's hosts are not in the default allowlist; see [Hosts for Grok Build](Network.md#hosts-for-grok-build). Its permission prompts and sandbox are its own, and Jail does not change them.

Sign in to the others the same way, with arguments after `--`:

| Harness | Sign-in | Keep in mind |
| --- | --- | --- |
| OpenCode | `auth login` | Its terminal starts a server on the container's loopback, which nothing on the host can reach. Never allow a host for `opencode pair --remote`, which publishes that server. |
| Antigravity CLI | `acp --login`, or `GEMINI_API_KEY` in `provider_env` | It can update itself only where it can write, so a copy in the image stays as built. |
| Cursor CLI | `login` with a link, or `CURSOR_API_KEY` in `provider_env` | It updates itself into the home. Whether it then runs that copy is unverified. |
| GitHub Copilot CLI | `login` | Outside the [GitHub App broker](GitHub.md#how-broker-isolation-works) it also uses a `GH_TOKEN` from `provider_env` or a `gh` sign-in in its home. A shared container bound to the broker refuses that `GH_TOKEN`, and `login` there puts a GitHub token of its own in the project's home. Jail adds `--no-auto-update`, since it otherwise runs a newer copy of itself from the home. |

With an image that holds both programs, Toad and its agent run inside the container, and their file and terminal requests reach only the container. This is the route to prefer:

```sh
jail toad --temp --image localhost/jail-toad -- acp "grok agent stdio" .
```

### ACP clients on the host

`--acp` runs a harness from the table as an ACP agent on stdin and stdout, for a client on the host. With Grok Build:

```sh
jail grok . --acp --temp --image localhost/jail-grok
```

Toad on the host starts that command itself:

```sh
toad acp "jail grok . --acp --temp --image localhost/jail-grok" .
```

Stdout holds only ACP messages. Jail's notices and the container's other output go to stderr. `--acp` takes no arguments for the agent.

| Message | What Jail does |
| --- | --- |
| Agent asks the client to read or write a file, use a terminal, open a form or reach an MCP server | Refuses it. The client never sees it. |
| Client's capabilities | Replaced with none. |
| Sign-in methods that the client would run | Removed. Sign in inside the container first. |
| Client's MCP servers, extra folders and extension fields | Removed; they can hold host commands and credentials. |
| Other client methods, and parameters outside the ACP v1 schema | Methods are refused. Parameters are removed. |
| Session folder | Must be in the project; translated to the container's path. |
| File contents in a prompt | Replaced with a link to the file's path in the container, which the agent opens. Images and audio are refused. |
| Permission requests and session updates | Passed on, without extension fields. |

Questions that a harness asks through its own extension, such as Cursor's, are refused too, so it has to ask in the chat.

Toad on the host is not qualified. Its shell prompt, file browser and settings work on the host, in a folder the agent can write. A file link outside the project does not open in the container.

## Routes that are not qualified

Jail ships none of the routes in this section and opens no port for them. Its SSH entry allows the two local forwards listed under [SSH boundary](#ssh-boundary). Each check below needs a disposable project and profile with no real sign-in, and a test account on the host with nothing to lose.

### OpenCode's server

OpenCode Desktop and its web page can connect to an OpenCode server. Jail does not connect either one to a server in the container, for three reasons:

- The loopback bridge copies TCP without reading HTTP, and SSH forwards only two ports. Nothing on the host would check a password or a browser's origin.
- OpenCode's own password and origin checks run in the container, where the agent can change them.
- OpenCode supports [plugins](https://opencode.ai/docs/plugins/). Jail has not verified whether OpenCode Desktop executes plugins supplied by a remote server in a host process. A request observed at the server shows contact. Even proof that the app received the response would leave host execution unverified. The web page also runs code from the container in a browser on the host.

This route needs a test of where server-supplied code runs before it can qualify. It also needs a host-side access check with a token for each launch, an exact `Host` and `Origin` check, and web pages served from the host.

### Antigravity, Cursor and VS Code over SSH

| App | Known from the vendor | Check that would settle it |
| --- | --- | --- |
| [Antigravity App](https://antigravity.google/docs/ssh) | Needs local forwarding, HTTPS and a writable home. Reads the environment with `$SHELL -l -i`, which runs the profile home's startup files. Relays sign-ins and opens links on the host. | Point `ANTIGRAVITY_SSH_BIN` at a script that logs its arguments and runs `ssh`, then connect to the project's alias. It passes if the server installs from hosts you can allow exactly, every forward is to a fixed port, and a reconnect works. A remote page or plugin must not open a local program or read a local file without a prompt. `FORWARDING_PROHIBITED` is the expected first result. |
| [Cursor Desktop](https://cursor.com/help/troubleshooting/network) | Sends AI requests from the host, so the relay does not see them. | With the host's network off except for SSH, ask its agent to run a command and edit a file. It passes only if inference works through the project's relay, and both operations happen in the container. |
| [VS Code Remote SSH](https://code.visualstudio.com/docs/remote/troubleshooting) | Forwards a port it chooses, or a Unix socket; Jail refuses both. Its [extension page](https://marketplace.visualstudio.com/items?itemName=ms-vscode-remote.remote-ssh) says a compromised remote can run code on your computer. | No setting in Jail settles the second point. Reconsider only if VS Code documents a mode in which the remote cannot run local code; then log the `ssh` arguments with `remote.SSH.path` and confirm one fixed port is enough. |

Connecting one of these apps to a Jail alias by hand has the same limits.

[Back to Wiki Home](Home.md)
