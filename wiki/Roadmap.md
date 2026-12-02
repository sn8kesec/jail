# Roadmap

Planned work, in rough order. These are plans rather than commitments; each item must pass the applicable isolation, mount, and egress checks (adding coverage where behavior changes and recording results in [VERIFICATION.md](https://github.com/sn8kesec/jail/blob/main/VERIFICATION.md)) before release. Readable SSH aliases such as `jail-my-project` have shipped.

| Area | Planned work |
| --- | --- |
| Host and engine foundation | Container-engine calls are behind a shared contract and macOS Podman integration is recorded in VERIFICATION.md. Next: run that macOS qualification for trusted commits (hosted runners cannot run a Podman machine) and define the Windows/WSL2 host boundary. |
| Configurable workload images | The host already chooses each project's image: `env`, `lean`, `dev`, or a local custom image. Next: organization-maintained custom images from a registry, with digest pinning and provenance checks. |
| Windows support and Debian/Ubuntu qualification | Read-only Windows checks run on hosted Windows runners, and update and recovery are checked on Ubuntu. Next: extend the real-container suite to Debian (with Fedora deferred) and qualify Windows 11 with a WSL2 controller (currently best effort) and Windows OpenSSH. |
| Docker parity | The rules for which Docker server Jail would accept are in place; no launch uses Docker yet. Next: Docker as an opt-in backend alongside default Podman, qualifying rootless Docker Engine on Linux, rootless Docker Engine on WSL2, and Docker Desktop Linux containers (under its separate VM trust boundary) each against the full isolation suite. |
| Additional harnesses and apps | Grok Build, Toad, OpenCode, Antigravity, Cursor and GitHub Copilot CLI open in Jail as experimental adapters, tested offline with stand-ins. Next: run each with its real binary, then qualify desktop routes (Antigravity Remote SSH, OpenCode loopback server, Cursor, and VS Code Remote SSH) one surface at a time. |
| Controlled web search broker | Prototype an opt-in, query-only search broker with host-side per-query approval and a destination-restricted egress gateway. When enabled, disable provider built-in search in shared containers and relay-mode temporary runs, and mark providers unqualified for controlled search if native search cannot be disabled and verified. |

[Back to Wiki Home](Home.md)
