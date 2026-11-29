# Roadmap

Planned work after the initial public release, in rough order. These are plans rather than commitments; each item must pass the applicable isolation, mount, and egress checks (adding coverage where behavior changes and recording results in [VERIFICATION.md](https://github.com/sn8kesec/jail/blob/main/VERIFICATION.md)) before release.

| Area | Planned work |
| --- | --- |
| Host and engine foundation | Separate container-engine calls from controller policy behind a shared contract, record macOS/Podman integration qualification (on a dedicated macOS host for trusted commits or via manual runs, since hosted runners cannot run a Podman machine) alongside the Ubuntu suite, and define the Windows/WSL2 host boundary. |
| Configurable workload images | Add persistent host-only image selection for shared containers (building on `--image` for temporary runs; never configurable from the project folder): official lean and developer variants first, then organization-maintained custom images with digest pinning, provenance checks, inner-sandbox preflight, and rollback. |
| Predictable app aliases | Register readable SSH aliases (such as `jail-my-project`, adding a stable short suffix on folder-name collisions) while keeping existing `jail-env-<id>` aliases working across upgrades and retaining hashed internal identities and pinned host keys. |
| Windows support and Debian/Ubuntu qualification | Extend the real-container suite to Debian (with Fedora deferred), add upgrade and recovery checks on Debian and Ubuntu, and qualify Windows 11 with a WSL2 controller (currently best effort) and Windows OpenSSH. |
| Docker parity | Add Docker as an opt-in backend alongside default Podman, qualifying rootless Docker Engine on Linux, rootless Docker Engine on WSL2, and Docker Desktop Linux containers (under its separate VM trust boundary) each against the full isolation suite. |
| Additional harnesses and apps | Add terminal and Agent Client Protocol (ACP) harnesses (starting with Grok Build and Toad, later GitHub Copilot CLI), then qualify desktop routes (Antigravity Remote SSH, OpenCode loopback server, Cursor, and VS Code Remote SSH) one surface at a time. |
| Controlled web search broker | Prototype an opt-in, query-only search broker with host-side per-query approval and a destination-restricted egress gateway. When enabled, disable provider built-in search in shared containers and relay-mode temporary runs, and mark providers unqualified for controlled search if native search cannot be disabled and verified. |

[Back to Wiki Home](Home.md)
