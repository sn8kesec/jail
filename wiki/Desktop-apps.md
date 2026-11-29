# Desktop apps

Jail lets you connect Claude Desktop, the ChatGPT app, and T3 Code Desktop to the same shared container you use from the terminal. The desktop UI stays on your workstation while commands and file edits run inside the project's container.

## Registering a project

From the project folder, enable desktop app integration with either `jail claude --apps` or `jail codex --apps`:

```sh
cd /path/to/project
jail claude --apps
```

Jail writes a per-project SSH alias (`jail-env-<id>`) included from `~/.ssh/config`, registers `Jail: <folder name>` in Claude Desktop's SSH menu, prints the exact names to select, and starts Codex browser sign-in if the profile is not signed in yet.

### Claude Desktop

1. Open the Code tab and open the environment menu (it defaults to Local).
2. Choose SSH, select the `Jail: <folder name>` entry, and open the project at its host path.
3. Restart Claude Desktop if the new entry does not appear yet.

### ChatGPT app

1. Open Settings -> Connections.
2. Enable the `jail-env-<id>` SSH alias and select the project folder.

### T3 Code Desktop

1. Open Settings -> Environments and add an SSH environment using the `jail-env-<id>` alias.
2. Point it at the Codex binary installed inside the container, and select Auto-accept edits or Auto permission mode. Jail's Codex policy refuses T3 Code's Full access mode.
3. If a cold macOS Podman machine takes longer to boot than T3 Code's connection timeout, start Jail once from your terminal (`jail claude` or `podman machine start`) and reconnect.

If a desktop app enforces an organization SSH allowlist or workspace policy, check with your administrator before connecting.

## Starting on demand and disconnecting

Once registered, you do not need to start the container manually before opening a desktop app. The saved SSH `ProxyCommand` invokes the installed Jail controller, which starts the macOS Podman machine (if stopped) and the project's container before relaying SSH traffic.

To remove the desktop registration and stop the container, run:

```sh
jail apps off
```

This removes the Claude Desktop entry and SSH alias and stops the project container. Your profile sign-ins and settings stay on disk. See [Projects, profiles, and sign-ins](Profiles.md).

## SSH boundary

| Control | Behavior |
| --- | --- |
| Exposure | SSH bridge sidecar binds strictly to host loopback (`127.0.0.1`) on an ephemeral port. |
| Authentication | Per-project ED25519 client key and host-generated server host key with pinned `UserKnownHostsFile`. |
| Forwarding | Agent forwarding, X11 forwarding, Unix socket forwarding, and remote forwarding are disabled. |
| Local forwards | Restricted to container loopback port `1455` (Codex sign-in callback) and port `3773` (T3 Code server). |
| Environment | SSH sessions run the same entry wrapper as terminal sessions, receiving profile `provider_env` and `ca_file`. `sftp` uses the same key. |
| State isolation | T3 Code server state (`~/.t3`) is isolated per profile and project. The client private key, `known_hosts`, `client_config`, and `ssh_config` stay in host-only state outside container mounts; the container mounts only the server host key and authorized client public key read-only at `/run/jail-sshd`, and its session policy read-only at `/run/codex-policy`. |

See [Security model](Security.md) for the broader isolation model.

[Back to Wiki Home](Home.md)
