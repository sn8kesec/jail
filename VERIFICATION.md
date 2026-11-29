# Verification

Jail verifies its boundaries across three automated layers plus manual platform checks. To map a specific [security claim](wiki/Security.md) to its regression tests, see the [risk inventory](tests/RISKS.md).

## Automated test layers

| Suite | Workflow / command | Environment | What it verifies |
| --- | --- | --- | --- |
| Fast suite | `python3 -m pytest -q` (every PR) | Offline with fake Podman engine and loopback sockets | Security invariants, CLI entry points and refusals (`tests/test_cli_entry_points.py`), config and profiles, staged install/update/rollback, relay rules, GitHub broker scoping, lifecycle races, and bootstrap logic against stub tools. |
| Real-container integration | `integration.yml` (`integration/`) | Rootless Podman on Ubuntu 24.04 | Full `install.sh --yes` with AppArmor opt-in and cleanup, `jail doctor`, hardened shared and `--temp` containers, allowlisted egress (blocking host, gateway, and cloud metadata), live tunnel revocation on deny, Codex inner sandbox network blocking, `provider_env`/`ca_file` propagation over terminal and SSH, and teardown. |
| Bootstrap checks | `bootstrap.yml` | Fresh Ubuntu 24.04, Debian 12, and Fedora 41 containers (root and sudo user), plus macOS dry run | Real installation of Python 3.12+, Git, Podman, subordinate ID ranges, and repository clone. |

In the public repository, `integration.yml` runs on open pull requests that modify the runtime, image contents, or bootstrap once they leave draft, and on a daily schedule whenever `main` has changed, the previous run failed, or the last passing run is a week old. It can also be triggered manually. Any skipped test fails the integration run.

## Manual verification

- macOS (2026-10-22): verified that profile `provider_env` variables and a custom `ca_file` reached the shared container across terminal sessions, the SSH alias, Claude Desktop, and the ChatGPT app, and that file transfers over the SSH alias succeeded. See [Desktop apps](wiki/Desktop-apps.md#ssh-boundary).

## What is not covered

- Full macOS installation in CI, because GitHub-hosted macOS runners cannot run a Podman machine.
- WSL2, which is supported on a best-effort basis.
- Live sign-ins and paid model turns for Claude, ChatGPT, or GitHub.
- Corporate VPNs, private DNS resolvers, and custom target networks.

Dependency advisories kept in place by upstream constraints are tracked in [dependency limits](DEPENDENCY-LIMITS.md). Container isolation does not approve any model provider or data classification.

## Pre-CI verification receipt (2026-10-15)

Before CI was added, an independent source snapshot was verified by hand on Apple silicon macOS with Podman 6.1.4 and Docker Compose 2.39.4 (Compose support and `SOURCE-SHA256.json` have since been removed). That run passed 8 offline tests, built the image from the Containerfile, confirmed persistent home volumes and writable project mounts, verified loopback-only networking under `--network none`, checked Claude Code 2.1.296 and Codex 0.162.1 `--version`, confirmed `SIGTERM` removed only the run's container, and verified that no host credentials, histories, or runtime sockets were mounted.
