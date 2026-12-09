# Verification

Jail verifies its boundaries across three automated layers plus manual platform checks. To map a specific [security claim](wiki/Security.md) to its regression tests, see the [risk inventory](tests/RISKS.md).

## Automated test layers

| Suite | Workflow / command | Environment | What it verifies |
| --- | --- | --- | --- |
| Fast suite | `python3 -m pytest -q` (every PR) | Offline with fake Podman engine and loopback sockets | Security invariants, CLI entry points and refusals (`tests/test_cli_entry_points.py`), config and profiles, staged install/update/rollback, relay rules, GitHub broker scoping, lifecycle races, and bootstrap logic against stub tools. |
| Real-container integration | `integration.yml` (`integration/`) | Rootless Podman on Ubuntu 24.04 | Full `install.sh --yes` with AppArmor opt-in and cleanup, `jail doctor`, hardened shared and `--temp` containers, allowlisted egress (blocking host, gateway, and cloud metadata), live tunnel revocation on deny, open network mode and its connection log, strict profiles (with the image's Claude Code and Codex against a fake model provider), Codex inner sandbox network blocking, `provider_env`/`ca_file` propagation over terminal and SSH, and teardown. Also an update, an update killed while it builds, a version that fails its checks, a rollback, and recovery from a lost relay and from killed containers. The update test uses its own Jail in a throwaway home. |
| Bootstrap checks | `bootstrap.yml` | Fresh Ubuntu 24.04, Debian 12, and Fedora 41 containers (root and sudo user), plus macOS dry run | Real installation of Python 3.12+, Git, Podman, subordinate ID ranges, and repository clone, and that `jail --help` starts with the Python the installer chose. |

In the public repository, `integration.yml` runs on open pull requests that modify the runtime, image contents, or bootstrap once they leave draft, and on a daily schedule whenever `main` has changed, the previous run failed, or the last passing run is a week old. It can also be triggered manually. Any skipped test fails the integration run.

`windows.yml` runs `integration/check_windows.py` on a GitHub-hosted Windows Server, in Windows PowerShell 5.1 and PowerShell 7, when a Windows helper changes. It checks that `scripts/jail.ps1` reports junctions, missing folders, and OpenSSH file permissions as they are, and that `containers/windows.py` judges them.

## Qualifying Windows 11 and WSL 2

The Windows Server helper job checks the reporting scripts without WSL. For the terminal support claim, use a disposable Windows 11 x64 host with a fresh `Ubuntu-24.04` WSL 2 distribution and working nested virtualization if the Windows host is a VM. Apply the [WSL setup](wiki/Setup.md#windows-11-and-wsl-2) and record the Windows build, WSL version and kernel, Podman version and network backend, candidate revision and image ID.

1. Install the candidate as a normal Ubuntu user, enable the rootless Podman user socket for the tests, and run `jail doctor`. Check the Linux filesystem, disabled interop and drive automount, plus local rootless engine and user ID mappings. Run the Windows PowerShell 5.1 and PowerShell 7 helper check separately on the Windows host.
2. Install the hash-pinned test dependencies in a Python virtual environment, then run `JAIL_INTEGRATION=1 python -m pytest integration -v` in Ubuntu. Use a disposable host with a synthetic metadata listener that answers the suite's control request from Podman's default bridge. Confirm both shared and temporary agent containers block that address. The full suite must pass with no skips.
3. Exercise `jail claude -i` and `jail codex -i` in Windows Terminal with disposable profiles and a fake provider. In the disposable container profile, seed `~/.codex/auth.json` with `{"auth_mode":"apikey","OPENAI_API_KEY":"fake"}`. Configure that profile to use the fake provider before opening the terminal. For the synthetic callback, start a test listener on `127.0.0.1:1455` inside the running project container. From WSL, open a separate SSH forward using `ssh -F "$client_config" -N -o ExitOnForwardFailure=yes -L 127.0.0.1:1455:127.0.0.1:1455 "$host"`, where those variables name the project's private client config and its `Host` entry. The seeded profile skips login, so the interactive test does not open that forward. Check editing the selected project, terminal input, resize, Ctrl-C and status. Verify that a Windows-backed source at a separate test mount and a remote engine are refused before provisioning. Verify the Windows host and a test LAN endpoint are unreachable from the agent with positive controls outside Jail. Test the Windows browser against the synthetic callback with NAT localhost forwarding enabled.
4. Terminate the distribution and reopen it as the normal user. Check that the project and profile reopen with the expected state. Record dated, sanitized results on the tested revision. Until those checks pass on a real Windows 11 machine, WSL 2 remains best effort.

## Manual verification

- macOS (2026-10-22): verified that profile `provider_env` variables and a custom `ca_file` reached the shared container across terminal sessions, the SSH alias, Claude Desktop, and the ChatGPT app, and that file transfers over the SSH alias succeeded. See [Desktop apps](wiki/Desktop-apps.md#ssh-boundary).
- macOS arm64, Podman 6.2.1 (2026-11-30): built the `lean` and `dev` images, ran the image checks on both, and started a temporary-style session on each with no network, including the Codex sandbox preflight. `lean` converted a document to PDF and recalculated a spreadsheet; `dev` compiled and ran C, Go, and Rust programs. amd64 builds and relay sessions were not run.
- macOS arm64, Podman 6.2.1 (2026-11-30): the check `jail image use` makes before a switch (the image's own checks, then a session start with no network, project, or profile) passed on `env`, `lean` and `dev`. The switch of a real project container was not run on macOS; `integration/test_image_selection.py` covers it on rootless Podman.

## macOS integration receipt (2026-11-30)

All 26 tests then in `integration/` passed (575 seconds, none skipped) on a development commit whose `containers/` matched the main branch of that day.

| Item | Value |
| --- | --- |
| Host | macOS 27, Apple silicon |
| Podman | 6.2.1 client and server; Podman machine on `applehv` |
| Machine | Fedora 45 (aarch64), crun 1.29.1, netavark 2.1.0 |
| Image ID | `2a099bdf7c4ce0347b1ba44918b75b24499b9c401879ab0a527ccaef470182f1` |
| Image digest | `sha256:50de57ff51c13b3605c44bf8c31337589c15c968d3773be13f85b6258fa7508c` |

`jail setup` built the image from that checkout. A second rootless Podman service in the machine, with its own storage, networks, locks and socket, ran the build and the tests. `HOME` and the XDG folders were temporary. `JAIL_PODMAN_CONNECTION` and `CONTAINER_CONNECTION` both named that service, and the tests ran the checkout's `bin/jail`. The machine's own containers, images, networks, volumes and connections were the same before and after.

On unchanged `main`, 22 tests passed and 4 failed. Each failure was a test control that did not hold on that host:

- `host_ip()` chose a host address that no container could reach. On a Mac it now takes the first of the host's own addresses at which an ordinary container reaches the listener.
- Nothing answers at `169.254.169.254:80`. The test still requires that Jail cannot reach that address, without a control on macOS.
- The engine socket was looked up on a Podman machine named `podman-machine-default`. The selected engine now reports whether its socket exists.
- Netavark 2 does not route between bridge networks by default, so the relay and broker could not be reached from the default network. The test now also asks from each network the relay and broker are on. With the client check removed from both programs, that test fails.

After review, those four tests changed again and were rerun in the same way: 4 passed (113 seconds). Their image, rebuilt from the same `containers/`, has ID `e8505b6804e3e605693471ebffee75918671e86c8c5a310b5ff02a92b2337221` and digest `sha256:cce31190a6e4dbc68591dc86532252433c10aaaf21871fc8a78e105cf3ff8ffc`. The other 22 tests were not rerun.

The changed tests also pass on Ubuntu 24.04 rootless Podman (2026-11-30): 29 passed, none skipped. macOS counts as qualified without its own cloud-metadata control; Ubuntu keeps that control. The macOS runs did not cover Jail's default connection to the machine, starting a stopped machine, the subordinate ID hardening (`JAIL_PODMAN_CONNECTION` turns it off), upgrade and rollback, the desktop apps, Intel Macs or earlier Podman versions. The installed copy's `jail doctor` passed every runtime check except `updates`, because the branch had no upstream.

## Platform status

| Platform | Configured in CI | Needs a live host |
| --- | --- | --- |
| Ubuntu 24.04 | Bootstrap, install, isolation, update, rollback, and recovery on a GitHub-hosted runner | A real host restart; an update between two releases with different image dependencies |
| Debian 12 | Bootstrap in a Debian 12 container | Everything that starts a Jail container; see [Qualifying Debian 12](#qualifying-debian-12) |
| Fedora 41 | Bootstrap in a Fedora 41 container | Everything that starts a Jail container |

The update, rollback, and recovery tests passed on Ubuntu 24.04 rootless Podman on 2026-11-30. The `jail --help` bootstrap check passed in the Ubuntu, Debian, and Fedora containers on the same day. On 2026-12-02 the whole `integration/` suite (53 tests) passed on Ubuntu 24.04 rootless Podman with none skipped, on the development revision tested that day.

A container shares the CI host's kernel, so a Debian or Fedora container says nothing about that system's own Podman, cgroups, or user namespaces.

### Qualifying Debian 12

Debian 12 is not qualified yet. A pass needs all of the following on a disposable Debian 12 VM (not a container), as a regular user with `sudo`. The suite starts containers and replaces test state, so do not use a machine with a Jail you rely on.

1. Run `install.sh --yes` from a clean clone of the commit under test. `jail doctor` must pass, with `uv`'s Python 3.12 named on its `python` line.
2. Record `cat /etc/debian_version`, `uname -r`, `podman version`, and `podman info --format '{{.Host.NetworkBackend}} {{.Host.CgroupsVersion}} {{.Host.Security.Rootless}}'`. The last value must be `true`.
3. Create a virtual environment with that Python, install `tests/requirements.txt` with `--require-hashes`, and run `JAIL_INTEGRATION=1 python -m pytest integration -v`. Every test must pass with none skipped. `integration/test_update_recovery.py` covers update, rollback, and recovery.
4. The suite stops its own projects, so start another: `jail claude <folder>`. Confirm `jail ps` lists it and record its path. Write a file to `/home/agent` with `jail exec <folder> -- sh -c 'echo kept > ~/restart-check'`. Restart the VM and sign in. `jail doctor` must pass, `jail claude <folder>` must start the project again, and `jail exec <folder> -- cat /home/agent/restart-check` must print `kept`.
5. Record the commit, the image ID from `podman image inspect --format '{{.Id}}' localhost/jail:env`, the versions from step 2, the test counts, and the date under Manual verification.

## What is not covered

- Full macOS installation in CI, because GitHub-hosted macOS runners cannot run a Podman machine.
- Windows 11 with WSL 2 remains best effort until the [terminal qualification](#qualifying-windows-11-and-wsl-2) passes. Windows-backed projects and Windows desktop SSH registration need separate qualification.
- Provider presets. `profiles/providers.json` follows each provider's public guide, read 2026-11-30. No preset was tried with a live account. An interactive Claude Code start on an empty home with `ANTHROPIC_AUTH_TOKEN` set still has to show that its first-run check needs no Anthropic host in a `sealed` profile.
- Plugins on a real engine. `integration/test_plugins.py` (the disposable check, the read-only mount at `/opt/jail-plugins`, `PATH` in shared, temporary and SSH sessions, replacement on update) passed on Ubuntu 24.04 with rootless Podman, including all four plugin cases in the December 5, 2026 run. The mount point is not in the image. A macOS check with Podman 6.2.1 also mounted the plugin directory on a read-only root. Also unverified: a fetch from a real HTTPS Git server, the one-fetch `gh` sign-in for a private repository, whether Claude Code's and Codex's own shells keep the plugin folder on `PATH`, and plugins on `lean`, `dev` or a `--image` of your own.
- Docker. Jail runs on Podman only. `containers/docker_server.py` decides which Docker server Jail would accept, and `tests/test_docker_server.py` checks it against a fake CLI, fake peer credentials and fake ID maps. No launch uses it. A live Linux host with rootless Docker still has to show the server checks, a writable project folder for a non-root agent, and the full `integration/` suite. Docker Desktop is refused.
- Live sign-ins and paid model turns for Claude, ChatGPT, or GitHub.
- Open network mode on a Linux host whose user ID is not 1001 (the CI runner's), on a macOS Podman machine, and over a remote Podman connection. The relay runs as the user `podman info` reports for the engine, in the agent's ID mapping; the integration suite checks both on Ubuntu, where that user and the CLI's are one.
- Real package downloads through the `registries` preset (cargo, go, gem, Maven, image pulls) and pages from the `research` hosts. Each name was checked to resolve in DNS on 2026-11-30, and has a source in `presets.json`.
- Strict profiles with Claude Desktop, the ChatGPT app, T3 Code, Remote Control or an image other than Jail's, a model gateway, a live provider's server-side tools, and Claude Code sign-ins that receive organization-managed settings.
- `git`, `gh`, `pip` and `npm` through an open-mode relay.
- `jail worktree` beyond Ubuntu. The five tests in `integration/test_worktrees.py` passed on Ubuntu 24.04 rootless Podman (2026-12-02). A hand-made container on macOS arm64 (Podman 6.2.1, 2026-11-30) showed Git working at the same path in both directions, and a sibling kept through `git gc` with the setting and through `git worktree prune` with a lock. That test passed the setting in other variables (`GIT_CONFIG_COUNT`). The Ubuntu run also kept the record through `git gc` over SSH. Not shown: an SSH session outside Ubuntu, the probe of a folder a Podman machine does not share, SELinux hosts, remote engines, what a running container sees after a worktree folder is replaced, and device numbers after a restart.
- Custom images on macOS and remote engines. One `env` image was exported and read once on arm64 macOS with Podman 6.2.1 (2026-12-01). The two custom-image tests in `integration/test_image_selection.py` built, added, chose and started a custom image, and refused one with a changed CLI, on Ubuntu 24.04 rootless Podman (2026-12-01). No custom image was built on macOS. Reading an image over a remote Podman connection other than a macOS machine is not verified.
- `jail resume`. `integration/test_resume.py` passed on Ubuntu 24.04 rootless Podman (2026-12-03). In a real shared container, the image's Claude continued a made-up session against a fake provider inside that container. It sent the earlier turns, its prompt named the container's home and the move from the terminal, and a write it was asked to make was refused although the transcript recorded a bypassed permission mode. A probe in the container read the stored tool result through the read-only mount and could not append to it. The copied base and the original stayed byte-identical. Spikes on macOS (2026-11-30, Claude Code 2.1.332 on the Mac, fake provider) showed a copied session opened with `--fork-session` and `--session-id`, and `--system-prompt-snapshot off` replacing the recorded prompt. Not shown: a real session's history, the image's Claude replacing a recorded prompt or reading a stored tool result, the interactive terminal, a resumed subagent transcript, attachments, another account, a permission mode set in the profile's settings, Claude Desktop's title index and Claude's process records as those apps write them now, a Podman machine that shows the read-only mount, and the history folder of a project that opens at `/workspace`. A plain `claude --resume` in the container shows the host's prompt, and no way to change that default was found.
- Corporate VPNs, private DNS resolvers, and custom target networks.

Dependency advisories kept in place by upstream constraints are tracked in [dependency limits](DEPENDENCY-LIMITS.md). Container isolation does not approve any model provider or data classification.

## Pre-CI verification receipt (2026-10-15)

Before CI was added, an independent source snapshot was verified by hand on Apple silicon macOS with Podman 6.1.4 and Docker Compose 2.39.4 (Compose support and `SOURCE-SHA256.json` have since been removed). That run passed 8 offline tests, built the image from the Containerfile, confirmed persistent home volumes and writable project mounts, verified loopback-only networking under `--network none`, checked Claude Code 2.1.296 and Codex 0.162.1 `--version`, confirmed `SIGTERM` removed only the run's container, and verified that no host credentials, histories, or runtime sockets were mounted.
