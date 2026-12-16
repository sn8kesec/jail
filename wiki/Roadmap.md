# Roadmap

This page marks what works today, where platform gaps remain, and which features are experimental or planned. Planned items are not commitments; each change must pass isolation, mount, and egress checks and record results in [VERIFICATION.md](https://github.com/sn8kesec/jail/blob/main/VERIFICATION.md) before release.

| Area | Status | Current state and gaps |
| --- | --- | --- |
| Ubuntu 24.04 rootless Podman | Tested path | Full integration, bootstrap, update, rollback, and recovery suites passed on CI Ubuntu 24.04 runners for v0.2.1, and run again on the v0.2.2 pull request before it merges. Native host restarts across updates and minimal hosts lacking `openssh-client` still need manual checks. |
| Windows 11 and WSL 2 | Best-effort (gap) | Read-only host diagnostics (`scripts/jail.ps1` and `containers/windows.py`) run on hosted Windows Server, and WSL path/interop guards are shipped. Live Windows 11 terminal qualification, NAT callback login on port 1455, and real browser sign-in remain unverified. |
| macOS Podman machine | Secondary (gap) | Integration passed on Apple silicon with an isolated Podman service. Hosted runners cannot run a Podman machine; default machine startup, Intel Macs, and desktop apps over the current release are unverified. |
| Debian 12 and Fedora 41 | Bootstrap only (gap) | Bootstrap installer checks run in containers on CI. Real-container isolation, cgroups, and user namespaces on a live Debian 12 or Fedora 41 host remain unverified. |
| Configurable workload images | Shipped (`env`, `lean`, `dev`, local custom) | `env` and `lean` run in Ubuntu CI; `dev` and local custom images are partially verified. Organization-maintained registry images with digest pinning and provenance checks are planned. |
| Docker parity | Unlaunched (gap) | `containers/docker_server.py` checks eligible Docker servers against fake CLIs in unit tests, and no launch uses Docker yet. Opt-in rootless Docker Engine on Linux/WSL 2 and Docker Desktop remain unverified. |
| Additional harnesses and desktop surfaces | Experimental | Grok Build, Toad, OpenCode, Antigravity CLI, Cursor CLI, and GitHub Copilot CLI adapters are tested offline with stand-ins only; none has run with its real binary or account. Desktop SSH routes (Antigravity, OpenCode server, Cursor, VS Code Remote SSH) remain unqualified. |
| Controlled web search broker | Experimental (`jail search`) | `jail search` is a prototype with fixed fake results and no real search provider. A separate search connector and disabling provider-built-in search remain planned. |

[Back to Wiki Home](Home.md)
