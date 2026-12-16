# Configuration

Jail works with defaults out of the box. Create `~/.config/jail/config.toml` on the host to set a default profile, assign projects to profiles, customize network presets, configure provider files, or set resource limits. Shipped templates in `profiles/templates.json` are copied into `[profiles.<name>]` once when you create a profile and are never re-read, so edit `~/.config/jail/config.toml` directly to change an existing profile.

## Example config.toml

Start the file with `version = 1`. Every profile named under `[defaults]` or under `[projects."<path>"]` must be defined in `[profiles.<name>]`, except the built-in `default` profile. Jail rejects unknown keys, invalid values, and a symlinked `config.toml`.

```toml
version = 1

[host]
resources = { reserve_gib = 1, pids = 4096, min_vm_cpus = 4, min_vm_gib = 8 }

[defaults]
profile = "personal"

[profiles.personal]
privacy = "standard"

[profiles.work]
privacy = "strict"
network = ["default", "github-extended"]
allow_hosts = ["api.provider.example"]
github_app = "work"

[projects."~/work/api"]
profile = "work"
allow_hosts = ["api.example.com"]
```

Profile selection precedence when running a command:

1. `--profile NAME` on the command line (when neither `[projects."<path>"]` nor `[defaults]` sets a profile, a shared container remembers that profile for future starts without `--profile`).
2. `[projects."<path>"]` `profile` in `config.toml` (`~/work/api` uses `work`).
3. `[defaults] profile` in `config.toml` (any project without a `[projects."<path>"]` entry uses `personal`).
4. The profile the shared container last started with, or `default` for a temporary run.

In the example above, `work` allows `api.provider.example` for every project on that profile, and `~/work/api` adds `api.example.com` to its own shared container.

## Profile settings

Each `[profiles.<name>]` table accepts these keys:

| Setting | Description |
| --- | --- |
| `privacy` | `"standard"` or `"strict"` for Claude Code. When unset, the profile's `JAIL_STRICT_PRIVACY` marker applies. Explicit `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` values in Claude settings are preserved. |
| `codex.chatgpt_workspace` | Pins Codex sign-ins to a specific ChatGPT workspace UUID for this profile. Conflicting `--chatgpt-workspace` flags are rejected. |
| `network` | List of [relay presets](Network.md#presets-and-default-allowlist) applied to shared and temporary containers using this profile, such as `["default", "research", "registries"]`. Setting this list replaces `"default"`, so include `"default"` if you want the default hosts; an empty list needs `allow_hosts`. |
| `network_mode` | `"relay"` (default), `"open"` or `"none"`: how containers using this profile reach the network. `--network` overrides it for a temporary run. With `"none"` a shared container has [no relay and no route out](Network.md#no-network). See [Network modes](Network.md#network-modes). |
| `network_strict` | `true` limits containers to this profile's presets and `allow_hosts`. Jail mounts settings that deny CLI web tools. Claude Code uses organization policy by default when supplied, so its web tools can still be available. See [Strict profiles](Security.md#strict-profiles). |
| `allow_hosts` | Exact public hostnames (with optional `:port`) added to shared and temporary containers using this profile. Project-level denies still apply. |
| `github_app` | Name of a GitHub App configured with `jail github configure --app NAME`. Rebind projects if you switch Apps. |
| `provider_env` | Path to a JSON object mapping supported provider environment variable names to string values, such as `OPENAI_API_KEY`, `XAI_API_KEY`, `GEMINI_API_KEY` or `CURSOR_API_KEY`. An earlier version refuses a file that holds a name it does not know, so remove newer names before `jail rollback`. |
| `image` | Official image a project using this profile starts with, when the project has no saved choice: `"env"`, `"lean"` or `"dev"`. See [Workload images](#workload-images). |
| `plugins` | List of installed [plugins](#plugins) this profile's containers get, such as `["formatter"]`. |
| `ca_file` | Path to a PEM certificate authority file that Jail adds to the container's system trust bundle. |
| `managed_settings` | Path to a JSON object of Claude Code settings that Jail mounts read-only as Claude Code's managed policy. |

Jail reads profile network settings when it starts or reuses a container. Changing `network_mode` or `network_strict` replaces a shared container on its next start. An older Jail version does not know these two keys, so `jail rollback` to one refuses until you remove them. `jail net allow` and `jail net deny` refresh every running relay for the selected project immediately, including running temporary containers.

`jail profile new NAME --template TEMPLATE` copies the settings a shipped template defines (`standard` and `research` set only `network`; `open` and `offline` only `network_mode`; `sealed` sets `network` and `network_strict`). See [Starting from a template](Profiles.md#starting-from-a-template).

### Provider files and custom CAs

`jail profile new NAME --provider PROVIDER` writes `provider_env` and `allow_hosts` for a [public provider](Profiles.md#choosing-a-provider). Store `provider_env`, `ca_file` and `managed_settings` outside Jail's own state directories and in a location Podman can bind-mount. Jail mounts these files read-only and applies them consistently across terminal, desktop SSH, and Remote Control sessions. A custom CA augments the system trust store without replacing it.

`managed_settings` is mounted at `/etc/claude-code/managed-settings.json`, where Claude Code reads its [managed settings](https://code.claude.com/docs/en/settings#settings-files). Those settings take precedence over user and project settings, and the agent cannot change the file. Use it to pin a profile to a provider or a model allowlist, for example `availableModels` with `enforceAvailableModels`. Keep the file outside every project folder. Jail refuses overlapping writable mounts on the selected Podman connection while that policy is mounted. If the Claude account signed in on the profile belongs to an organization that sends server-managed settings, Claude Code applies those instead of this file by default. Jail checks only that the file is a strict UTF-8 JSON object; run `/status` in a session to confirm Claude Code accepted it. The same settings apply to shared and temporary containers on the profile. For strict profiles, Jail adds `WebSearch` and `WebFetch` denials to this local policy and preserves the other operator settings. An organization's server-managed policy can leave those tools available unless it denies them.

For a single temporary run, `--provider-env FILE` and `--ca-file FILE` override the profile settings. On a shared container, changing the path or contents of any of these files requires replacing the container on the next start; if a terminal, desktop app, or Remote Control session is still active, Jail refuses replacement and tells you to finish those sessions or pass `--restart`.

## Project settings

Each `[projects."<path>"]` table accepts:

| Setting | Description |
| --- | --- |
| `profile` | Profile name assigned to this project. |
| `allow_hosts` | Extra hostnames (with optional `:port`) added to the project's shared container allowlist. |
| `image` | Official image the project starts with when it has no saved choice. It wins over the profile's `image`. |

A project-level `allow_hosts` applies only to its shared container. For rules that apply to both shared and temporary containers (or for timed grants and denies), use `jail net allow` and `jail net deny`. See [Network rules](Network.md) and [Projects, profiles, and sign-ins](Profiles.md).

## Resource limits

Shared and temporary containers share the same resource defaults: no CPU cap, a process limit (`pids`), and memory sized from Podman's reported total (`host.memTotal`, the Podman machine on macOS or the host on native Linux) as `max(total - reserve_gib * 1 GiB, total // 2)` so the VM or host keeps headroom without shrinking the container below half of available memory.

| Key | Default | Meaning |
| --- | --- | --- |
| `reserve_gib` | `1` | GiB of memory reserved for the Podman VM or host. |
| `pids` | `4096` | Maximum number of processes per agent container. |
| `min_vm_cpus` | `4` | Minimum macOS Podman machine CPUs expected by `jail doctor`. |
| `min_vm_gib` | `8` | Minimum macOS Podman machine memory (GiB) expected by `jail doctor`. |

`[host] resources` overrides keys from the legacy `~/.config/jail/resources.json` file. If `jail doctor` reports an undersized macOS Podman machine, stop running workloads and follow its `podman machine set` resize command.

## Git worktrees

A linked worktree that lies outside the project folder is not visible in the container. `jail worktree add` mounts one in the project's shared container, writable and at the same path as on your computer. Changes and commits are live in both directions.

```sh
jail worktree list
jail worktree add /private/tmp/feature
jail worktree remove /private/tmp/feature
jail worktree unlock
```

Run these in the project folder, or pass `--project DIR`. `add` shows the folder and asks. `list` shows what is approved and what the running container has. `--yes` approves the folder you named without asking. A shared container mounts approved worktrees for the project. Temporary (`--temp`) runs do not get them.

Adding or removing a worktree changes the mounts when Jail replaces the container. If something still runs in it, Jail refuses to replace it until you finish those sessions or pass `--restart`. A removed worktree stays writable in each running shared container that mounted it until that container stops or is replaced. To revoke access now, run `jail stop /path/to/project` on each engine that still has the mount. For a named Podman connection, use `jail stop --connection NAME /path/to/project`. If you selected the engine with `CONTAINER_HOST`, use the same setting when you run `jail stop`.

Jail mounts worktrees of a repository whose Git folder is `.git` in the project. Separate Git folders, bare repositories, submodules, and another repository's worktrees are refused. A path the container uses itself, such as `/tmp` on Linux, is refused too: run `git worktree move` first. The macOS path `/private/tmp` works when the Podman machine shares it, which `add` and each new container check. The check writes a small `.jail-probe-*` file in the worktree for a moment and reads it in a container, so another folder at that path is refused.

A worktree that is gone, was replaced by another folder, or is no longer linked is skipped with a warning, and the project starts without it. If you put a folder back, run `jail worktree add` again. Jail compares the folder's device and inode numbers, so a disk that gets another device number after a restart also needs a new `add`.

An open project that is itself a linked worktree has no Git folder in the container. `jail claude` names its main worktree; open that one and add the linked worktree to it. Network rules, the GitHub binding, the profile, and the desktop entry belong to each project folder, and Jail moves none of them.

Make new worktrees in a folder inside the project, such as `.claude/worktrees`. The container's `/tmp` is memory, and a worktree made there is lost with the container.

### Pruning

In the container, a worktree that is not mounted looks deleted. Two guards keep Git from dropping its record:

- Every session in a shared container sets `gc.worktreePruneExpire=never`, which `git gc` and `git maintenance` follow. Temporary runs do not set it.
- `jail worktree add` puts Git's own lock on every worktree outside the project folder, mounted ones included, so `git worktree prune` keeps it. A running container may not have a new mount yet, and a later one may skip it. The lock also stops `git worktree move` and `git worktree remove` on your computer. Removing an approved worktree keeps the locks. Once the project has stopped on every Podman connection, use `jail worktree unlock` to remove Jail's locks. `jail worktree add --no-locks` adds no locks and removes any Jail locks already in the repository, even if a container is running. Both commands keep locks you made yourself.

A worktree you create later has no lock until the next `jail worktree add`; adding a mounted one again is enough. An agent can still delete Git's records on purpose.

## Workload images

`jail setup` builds one image, `env`, which shared containers run unless you choose another. Two other official images are available:

| Image | Contents |
| --- | --- |
| `env` | The bundled image: LibreOffice, pandoc, GCC, data analysis and test packages for Python, network diagnostics. |
| `lean` | Office and document work: LibreOffice Writer and Calc, pandoc, Poppler, and Python document libraries. It leaves out compilers, network diagnostics, and the data analysis packages. |
| `dev` | Everything in `env`, plus Clang, CMake, Ninja, GDB, Go, Rust, SQLite, and ShellCheck. |

All three include Claude Code, Codex, T3 Code, the GitHub CLI, Node.js, pnpm, and Python at the same pinned versions. Debian packages, including Go and Rust in `dev`, come from Debian 12. Package inventories are listed in `containers/build-images.json`.

```sh
# Build an image
jail build --target lean

# Run a temporary container on it, or switch a project's shared container to it
jail claude . --image localhost/jail:lean -i
jail image use lean .

# Show the project's choice and what runs now
jail image show .
```

`jail build --target lean` and `jail build --target dev` check the new image the way `jail setup` does before they move the tag `localhost/jail:lean` or `localhost/jail:dev` (or the name you pass with `--image`). `jail build` without `--target` rebuilds `env` from a checkout without those checks. A build refuses a name that belongs to another official image. Jail does not rebuild `lean` or `dev` on an update, so run the command again after `jail update`.

An image only supplies tools. The mounts, user, capabilities, resource limits, network rules, and profile are the same whichever image runs. The egress relay always runs on the bundled image. A compiler or debugger in `dev` gets no extra access, and downloading modules or crates still needs an [allowed host](Network.md#managing-project-rules).

The integration workflow builds `env` and `lean` and tests both on amd64 Linux; `dev` is not in it. `lean` and `dev` were built on arm64 macOS with Podman 6.2.1 (2026-11-30), where they passed the same image checks and started a session with no network. An amd64 build of `dev`, and either image with a signed-in profile, have not been tested.

### Choosing a project's image

Set `image` in a project's or profile's table in `config.toml` to choose what a new project starts with. The project's setting wins over its profile's, and without either it starts on `env`. Jail reads the choice once, at the first start, and saves it in its own host-only state. Later changes to `config.toml`, the project's profile, or an image tag leave a saved choice alone, and a project that Jail started before this setting existed stays on `env`. A first start on `lean` or `dev` saves the choice before the container starts; a first start on `env` saves it once the container answers. Files in a project never choose an image.

`jail image use TARGET PROJECT` changes a saved choice. It holds the project's lock and checks the new image on throwaway state: with no network, project, profile, or sign-in. It then starts the project's container on the new image and saves the choice only after the container answers over SSH. If a step fails or you interrupt it, the earlier choice stays saved, and a container that was running starts again on the earlier image. If the command is killed, the next start replaces what it left. The command refuses while a session is open unless you pass `--restart`. A Jail run from a checkout also refuses to save `lean` or `dev` while the installed Jail is a version that cannot read image choices. A project that was stopped is stopped again afterwards. The profile is mounted during that start, and Jail does not undo what the new container wrote to it.

Jail accepts `lean` and `dev` only if its own `jail build --target` made them in the image store it is using now, whichever connection name leads there. It keeps a host-only record of those image IDs, so an image that was only tagged `localhost/jail:lean` is refused. The record says that your Jail built the image from its own Containerfile. It is not a signature: it does not vouch for the packages the build downloaded, or protect against someone who can write your files or image store. Images built before this record existed have to be built again. So do images built before the Podman host or connection address changed. If Jail cannot identify the image store, for example because `CONTAINER_HOST` names an unlisted address, it refuses `lean` and `dev`; select a connection with `--connection`.

A choice of `lean` or `dev` is the exact image that was checked, which Jail keeps from a `podman image prune`. If that image is gone, or its startup files differ from the installed Jail's (after most updates), the project refuses to start and names the commands that repair it: rebuild the image, then choose it again. A choice of `env` follows the installed Jail: `jail update` and `jail rollback` switch the controller and that image together.

`jail rollback` and `jail setup` refuse to install a version that cannot read a project's saved choice. A version from before image choices reads none. Others may read `lean` and `dev` but no custom image. The refusal lists the `jail image use env` commands to run first. Both also refuse a version that cannot read your current `config.toml`, such as one that does not know `image`.

### Custom images

You can add packages to an official image and run a project's shared container on the result. Build it yourself with Podman, then have Jail check it and record it under a name. Jail never pulls or builds a custom image, and no project file or `config.toml` setting can choose one.

A Containerfile starts from the official image, works as root, and ends as `agent`:

```Containerfile
ARG BASE
FROM ${BASE}
USER root
RUN export PYTHONDONTWRITEBYTECODE=1 && apt-get update && apt-get install -y --no-install-recommends ffmpeg && rm -rf /var/lib/apt/lists/*
USER agent
```

```sh
# Build on the official image this Jail uses now (env, lean or dev)
podman build --build-arg BASE="$(jail image base lean)" -t localhost/my-lean .

# Check it, record it, and switch a project to it
jail image add my-lean localhost/my-lean
jail image use my-lean .

# Show every image and its state
jail image list

# Forget one that no project has chosen
jail image use env .
jail image remove my-lean
```

`jail image base` prints the image ID. Use it instead of `localhost/jail:env`, because that tag can stay on an older image after an update. With another Podman connection, pass it to both commands: `jail image base lean --connection NAME` and `podman --connection NAME build`. Records belong to one image store, so add the image again on each engine.

A name uses lowercase letters, digits and hyphens, and cannot be `env`, `lean` or `dev`. `jail image use custom:NAME` also works, in case a later Jail has an official image with that name.

`jail image add` checks the following. It takes minutes, because it reads every file of both images.

- The image is for Linux on the engine's architecture, and its layers start with all layers of an official image of the installed Jail. An image made for another version of Jail's startup files has to be built again. One whose base has only older CLIs is accepted, and Jail says that the base is not the current one.
- Its user, entry point, command, working directory, environment, volumes, health check, stop signal, build triggers and exposed ports are the base's, as far as Podman reports them. Added `ENV` variables are refused: they would reach terminal sessions but no desktop app.
- The files Jail runs or reads are the base's, compared by type, link target, mode, owner, size and content. These are Jail's own programs and settings, the CLIs, `/opt/venv`, Python in `/usr/local/lib`, `/etc/ssh`, `/etc/codex`, `sshd` and its `sftp-server`, `git`, `gh`, `bash`, `dash`, `sh`, `env`, and everything the base has in `/usr/local/bin`. Jail reads them without running any code of either image.
- `/etc/passwd` and `/etc/group` may gain rows, so packages that add a system user work. A row of the base may not change, and no added row may reuse a name of the base or the ID of root or `agent`.
- The image passes the same checks as its official base, and a session starts on it with no network, project, profile or sign-in. `jail image use` makes these two checks again.

Put added programs in `/usr/bin`, or in `/usr/local/bin` under a new name. The session `PATH` is `/opt/venv/bin:/usr/local/bin:/usr/bin:/bin`, so a program in `/opt/NAME/bin` needs a link in `/usr/local/bin`. `npm install -g` writes to the home folder, which the profile's home hides. `pip install` into `/opt/venv` is refused; make a venv of its own, such as `/opt/mytools`, and link its programs. Python may write its `__pycache__` files during a build, and Jail ignores added ones.

A project keeps the exact image it was switched to. Adding another image under the same name changes the project only when you run `jail image use` again. After an update that changes Jail's startup files, the project refuses to start and names the commands to build, add and choose the image again. After an update that changes only the CLIs, it keeps running with the older ones, and `jail status`, `jail image show` and `jail image list` say that its base is not the current one. `jail status` and `jail image show` also say when the name has been given to another image.

`jail image remove` refuses while a project's saved choice, on any engine, uses that name, and lists the commands that release it. It leaves the image itself in the store. Jail tags recorded and chosen images, so `podman image prune` keeps them. `podman image prune -a` can still remove one that no container uses; the next launch then says so.

A [strict profile](Network.md#strict-profiles) refuses a custom image at every launch. `jail image use env PROJECT` is the way out. `--image` still runs any image in a temporary container, without these checks.

The checks catch accidents and stale bases. They do not make a hostile image safe. See [Security](Security.md#custom-images).

## Plugins

### Claude Code and Codex plugins

Use `jail plugin native` to manage the plugins Claude Code or Codex loads. Run it from your project or pass `--project FOLDER`. The command uses the project's Jail profile unless you pass `--profile NAME`. Projects that share a home share the provider's plugin settings. A project using the GitHub App broker has its own home for that grant, and temporary runs use separate home volumes.

Register a marketplace, then install the plugin you want by name. The part after `@` is the name in the marketplace manifest.

```sh
jail plugin native claude marketplace add ./team-skills
jail plugin native claude install notes@team-skills
jail plugin native claude list

jail plugin native codex marketplace add ./team-tools
jail plugin native codex install review@team-tools
jail plugin native codex list
```

Relative paths start at the project inside the container. Run installs and updates from a project where the local marketplace path is available. You can also pass a repository address that the provider supports and the profile can reach. A local plugin folder needs an entry in a native marketplace, even if that marketplace lists only one plugin.

Claude Code uses `.claude-plugin/marketplace.json` and `.claude-plugin/plugin.json`. Codex uses `.agents/plugins/marketplace.json` and accepts plugin packages with a root `plugin.json` or the compatibility manifest `.codex-plugin/plugin.json`. [Claude Code marketplace guide](https://code.claude.com/docs/en/plugins/create-marketplace) · [Codex plugin packaging guide](https://developers.openai.com/plugins/build/plugins)

`list` shows installed plugins. Codex returns that list as JSON. With either provider, `list --available` also includes plugins you can install. Use `marketplace list` to see the catalogs and `marketplace update NAME` to validate a local Claude catalog or refresh a Git catalog from its source.

After updating the source, run `update PLUGIN@MARKETPLACE` for Claude Code or repeat `install PLUGIN@MARKETPLACE` for Codex. Reopen the agent session for the new version. Both providers also have `remove PLUGIN@MARKETPLACE` and `marketplace remove NAME`.

Only install from sources you trust. A native plugin can supply hooks or MCP servers that run inside Jail with access to the project's files and profile. Claude Code handles any install-command approval itself.

### Jail command plugins

A Jail command plugin adds commands to the sessions of the profiles that enable it. It is a folder with a `jail-plugin.toml` file, from an HTTPS Git repository or from your own disk. Jail ships no command plugins and keeps no list of sources.

```sh
jail plugin add https://github.com/owner/tool --ref COMMIT
jail plugin add ~/src/tool
jail plugin enable tool --profile work
jail plugin list
jail plugin show tool
jail plugin update tool
jail plugin disable tool --profile work
jail plugin remove tool
```

`--path FOLDER` names a folder inside the source. `--ref` takes a full commit ID; without it Jail takes the newest commit, shows its ID and pins that. `enable` and `disable` edit the `plugins` list in `config.toml`, for the default profile unless you pass `--profile`. If Jail cannot edit the list safely, it says what to change by hand.

```toml
schema = 1
name = "tool"
version = "1.2"
description = "What it does, in one line"

[commands]
tool = "bin/tool"

[files]
include = ["lib"]

[requires]
commands = ["git"]

[network]
presets = ["github"]
hosts = ["api.example.com"]

[environment]
variables = ["OPENAI_API_KEY"]

[check]
command = ["tool", "--help"]
```

Only the manifest, the command files and what `[files]` includes are taken. Everything after `[commands]` is optional; without `[check]` there is no trial run. There are no install or build scripts, so a program that needs system packages belongs in an image. A plugin may hold 500 regular files, 5 MiB each and 20 MiB together. Links and setuid files are refused, and so are names that differ only in case. A command may not have a reserved name such as `git`, `claude` or `python`, or one that the installed image already has.

`add` fetches the files, then shows the source, commit, digest, commands, files and what the profile lacks. Approval needs a terminal and covers exactly the bytes shown. After approval, Jail runs the plugin's `[check]` command in a throwaway container with no network, project, profile or sign-in, and installs nothing if it fails. `update` fetches from the same source and also shows every difference (backslashes doubled, tabs and other control characters as escapes; a file over 256 KiB or 5,000 lines is only named) and the profiles that get it. If the new version breaks any of those profiles, for example because two plugins then have one command name, nothing changes.

The network hosts, presets and variables in a manifest are information. Jail never allows a host or sets a variable for a plugin. `add`, `enable` and `jail doctor` name the step for each one a profile lacks.

A container mounts its profile's plugins read-only at `/opt/jail-plugins`, and `/opt/jail-plugins/bin` comes last on `PATH`. A shared container that runs with another set is replaced at the next start. If something still runs in it, that start is refused unless you pass `--restart`. Temporary runs get the plugins too. With `--image`, an image made by a Jail without plugins does not put them on `PATH`. In a temporary run the folders in the home come before the image's and the plugins', so a program placed there hides a plugin's command. A login shell, such as `jail shell`, sets its own `PATH`, so use the full path there.

A profile that lists a plugin that is not installed does not start, and neither does one whose stored plugin files have changed; `jail plugin add` with the same source repairs both. A damaged set in `plugins/sets` is never replaced by itself; the error gives the commands. Each set a container has used stays in `~/.local/share/jail/plugins/sets`, since a container may still have it mounted. A killed command can leave a `.stage-*` folder in `plugins`, `plugins/store` or `plugins/sets`. With no Jail container left, you can delete `sets` (make it writable first: `chmod -R u+w`); the next start writes what it needs. `jail rollback` refuses a version that does not know the `plugins` setting. For a private GitHub repository, Jail offers to let Git use the sign-in of `gh` for that one fetch. Git follows no redirects, so use a repository's current address.

[Back to Wiki Home](Home.md)
