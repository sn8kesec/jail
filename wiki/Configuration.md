# Configuration

Jail works with defaults out of the box. Create `~/.config/jail/config.toml` on the host when you want to set a default profile, assign projects to profiles, customize network presets, configure provider files, or tune container resource limits.

## Example config.toml

Start the file with `version = 1`. Every profile named under `[defaults]` or under a project must be defined in `[profiles.<name>]`, except for the built-in `default` profile. Jail rejects unknown keys, invalid values, and a symlinked `config.toml`.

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
github_app = "work"

[projects."~/work/api"]
profile = "work"
allow_hosts = ["api.example.com"]
```

In this configuration, any project without its own `[projects.<path>]` block uses `personal` unless you pass `--profile` on the command line, including projects you opened earlier. The `~/work/api` project uses `work` and adds `api.example.com` to its shared container's allowlist.

## Profile settings

Each `[profiles.<name>]` table accepts the following keys:

| Setting | Description |
| --- | --- |
| `privacy` | `"standard"` or `"strict"` for Claude Code. When unset, the profile's `JAIL_STRICT_PRIVACY` marker applies. Explicit `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` values in Claude settings are preserved. |
| `codex.chatgpt_workspace` | Pins Codex sign-ins to a specific ChatGPT workspace UUID for this profile. Conflicting `--chatgpt-workspace` flags are rejected. |
| `network` | List of [relay presets](Network.md#presets-and-default-allowlist) applied to shared and temporary containers using this profile. |
| `github_app` | Name of a GitHub App configured with `jail github configure --app NAME`. Rebind projects if you switch Apps. |
| `provider_env` | Path to a JSON object mapping supported provider environment variable names to string values. |
| `ca_file` | Path to a PEM certificate authority file that Jail adds to the container's system trust bundle. |
| `managed_settings` | Path to a JSON object of Claude Code settings that Jail mounts read-only as Claude Code's managed policy. |

### Provider files and custom CAs

Store `provider_env`, `ca_file` and `managed_settings` outside Jail's own state directories and in a location Podman can bind-mount. Jail mounts these files read-only and applies them consistently across terminal, desktop SSH, and Remote Control sessions. A custom CA augments the system trust store without replacing it.

`managed_settings` is mounted at `/etc/claude-code/managed-settings.json`, where Claude Code reads its [managed settings](https://code.claude.com/docs/en/settings#settings-files). Those settings take precedence over user and project settings, and the agent cannot change the file. Use it to pin a profile to a provider or a model allowlist, for example `availableModels` with `enforceAvailableModels`. Keep the file outside every project folder: Jail refuses one inside the project it launches, and an agent in another project could edit a file inside that project's folder. If the Claude account signed in on the profile belongs to an organization that sends server-managed settings, Claude Code applies those instead of this file by default. Jail checks only that the file is a strict JSON object; run `/status` in a session to confirm Claude Code accepted it. The same file applies to shared and temporary containers on the profile.

For a single temporary run, `--provider-env FILE` and `--ca-file FILE` override the profile settings. On a shared container, changing the path or contents of any of these files requires replacing the container on the next start; if a terminal, desktop app, or Remote Control session is still active, Jail refuses replacement and tells you to finish those sessions or pass `--restart`.

## Project settings

Each `[projects."<path>"]` table accepts:

| Setting | Description |
| --- | --- |
| `profile` | Profile name assigned to this project. |
| `allow_hosts` | Extra hostnames (with optional `:port`) added to the project's shared container allowlist. |

`allow_hosts` applies only to the shared container. For rules that apply to both shared and temporary containers (or for timed grants and denies), use `jail net allow` and `jail net deny`. See [Network rules](Network.md) and [Projects, profiles, and sign-ins](Profiles.md).

## Resource limits

Shared and temporary containers share the same resource defaults: no CPU cap, a process limit (`pids`), and memory sized from Podman's reported total (`host.memTotal`, the Podman machine on macOS or the host on native Linux) as `max(total - reserve_gib * 1 GiB, total // 2)` so the VM or host keeps headroom without shrinking the container below half of available memory.

| Key | Default | Meaning |
| --- | --- | --- |
| `reserve_gib` | `1` | GiB of memory reserved for the Podman VM or host. |
| `pids` | `4096` | Maximum number of processes per agent container. |
| `min_vm_cpus` | `4` | Minimum macOS Podman machine CPUs expected by `jail doctor`. |
| `min_vm_gib` | `8` | Minimum macOS Podman machine memory (GiB) expected by `jail doctor`. |

`[host] resources` overrides keys from the legacy `~/.config/jail/resources.json` file. If `jail doctor` reports an undersized macOS Podman machine, stop running workloads and follow its `podman machine set` resize command.

[Back to Wiki Home](Home.md)
