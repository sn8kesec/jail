# Security model

Jail limits what an AI coding agent can reach on your workstation and on the network when you run it in auto mode. The primary filesystem boundary is the project folder and the container's profile home: anything inside the project folder you open is writable by the agent, shared containers on the same profile share `/home/agent` (unless bound to the GitHub App broker), and other projects and host credentials stay outside the container unless you explicitly pass them in.

## Table of contents

- [Boundary summary](#boundary-summary)
- [Filesystem and host boundaries](#filesystem-and-host-boundaries)
- [Account and credential boundaries](#account-and-credential-boundaries)
- [Network and inner sandbox](#network-and-inner-sandbox)
- [What stays in scope for the operator](#what-stays-in-scope-for-the-operator)

## Boundary summary

| Surface | Inside the container | Outside the container |
| --- | --- | --- |
| Project and profile files | Selected project folder mounted writable at `/workspace` (and host path where supported), profile home at `/home/agent` (or a dedicated broker home), T3 state at `/home/agent/.t3`, tmpfs scratch, and read-only `/run/jail-sshd` and `/run/codex-policy`. | All other projects and host directories. |
| Container OS | Rootless Podman, read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`. | Host kernel and host root; container root maps to your unprivileged user. |
| Host credentials | None mounted by default. Agent sees only what you sign in to inside the profile or pass via `--provider-env` / `ca_file`. | `~/.ssh`, `~/.aws`, `~/.config/gh`, shell histories, and host credential folders. |
| Jail controller | Not mounted. | Installed read-only controller, client SSH keys, relay policy rules, and GitHub App private keys. |
| Network egress | Internal container network only; proxy-aware HTTPS goes through the project's allowlisted relay. Temporary runs can opt into `--network unrestricted` for direct Podman bridge networking or `--network none` for loopback only. | Direct internet access, host loopback, gateway, link-local, and cloud metadata endpoints (unless `--temp --network unrestricted` is passed, which bypasses the relay so those destinations may be reachable). |

## Filesystem and host boundaries

Open the smallest directory the agent needs. Before launching a container, Jail validates the project path and refuses to mount host credential folders, its own host state, or any tree containing host sockets, FIFOs, device nodes, or nested mounts. It also checks for path overlaps against writable mounts of already-running Jail containers so one container cannot swap a parent directory beneath another.

Host commands and saved desktop SSH entries execute from the read-only controller copy installed by `jail setup`. During an install or update, Jail builds and validates the new controller and image before switching versions. Keep the Git checkout you install from outside any folder an agent can write to, because installing runs code from that checkout. See [Setup and updates](Setup.md).

Sidecar containers receive only the files they need. The egress relay mounts only the compiled policy directory read-only, and the optional GitHub App broker mounts only its project's binding and App key read-only.

## Account and credential boundaries

Shared containers on the same profile mount the same host-side home directory (`~/.local/share/jail/homes/<profile>`). Every project on that profile can use its Claude Code, Codex, and GitHub sign-ins, as well as its tool settings and shell startup files. Give projects separate profiles before signing in whenever they should not share accounts. See [Profiles](Profiles.md).

If you pass provider API keys (`provider_env`), custom CAs (`ca_file`) or a Claude Code managed policy (`managed_settings`), the agent can read those files inside the container. All three are mounted read-only.

For GitHub access, Claude Code's command-prefix deny rules catch common push and merge commands, but they are workflow guidance and cannot stop an agent with a broad write token from modifying repositories through other commands or API calls. Use GitHub branch protection or rulesets to enforce pull-request review, or bind the project to the [GitHub App broker](GitHub.md) for repository-scoped, short-lived tokens. Restart the project after changing a broker binding; any token already issued remains valid until it expires.

## Network and inner sandbox

The egress relay enforces destination hostname, port, resolved IP, and TLS SNI. Compiled policy rejects loopback, link-local, multicast, unspecified, private, reserved, site-local IPv6, and special-use ranges (such as 6to4 anycast, 6bone, and documentation prefixes, plus standard NAT64, 6to4, and Teredo translation ranges), and the relay rejects Encrypted Client Hello because it hides the server name. When you deny a destination or a timed grant expires, the relay closes existing tunnels within about one second and rechecks policy before the first upstream write.

Because the relay does not intercept TLS, it cannot inspect URL paths, headers, or request bodies, and it cannot prevent uploads to an allowlisted service. For temporary runs, `--network none` leaves loopback only, and `--network unrestricted` explicitly opts into direct Podman bridge networking without the relay. See [Network rules](Network.md).

Inside the container, Codex runs a second sandbox layer. Jail enforces `read-only` or `workspace-write` sandbox modes with `on-request` approval. During startup, a preflight check executes the image's own Codex binary and refuses to start unless the inner sandbox demonstrably blocks network access.

Desktop app connections use a loopback-only SSH bridge with a per-project key pair and pinned host key, disabling agent, X11, socket, and remote forwarding. See [Desktop apps](Desktop-apps.md).

## What stays in scope for the operator

Container isolation does not protect you from malicious files an agent writes into your writable project folder and you later execute on the host. An agent can modify `.git/hooks`, `.git/config`, `Makefile` targets, package scripts, or editor tasks inside the mounted project. Running host Git, `make`, package managers, or `direnv` directly inside an agent-writable clone can execute those changes outside the container. Use a separate clone outside Jail for host-side Git operations and fetch the agent's branch from GitHub.

Isolation also depends on rootless Podman, the host kernel, the container image, and the coding tools themselves. Jail cannot evaluate whether a particular model provider or allowlisted service is appropriate for your data; use dedicated profiles and least-privilege accounts for sensitive work.

For details on what automated tests and real-container checks verify, see [Verification](https://github.com/sn8kesec/jail/blob/main/VERIFICATION.md).

[Back to Wiki Home](Home.md)
