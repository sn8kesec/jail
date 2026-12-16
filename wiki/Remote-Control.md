# Remote Control

Remote Control connects a project's shared Jail container to claude.ai/code, the Claude app, or the ChatGPT app. It turns on and off independently of desktop app SSH registration (`--apps`).

| Task | Command |
| --- | --- |
| Start container and enable Remote Control | `jail claude --remote` or `jail codex --remote` |
| Enable or disable for one tool | `jail remote on claude` or `jail remote off claude` |
| Disable for both tools | `jail remote off` |
| Stop container and disable Remote Control only | `jail stop --remote` |
| Stop container and disable both Remote Control and `--apps` | `jail stop --remote --apps` |
| Check Remote Control and desktop app state | `jail status` |

For Claude Code, open claude.ai/code or the Claude app to start a session in the project. For Codex, running `jail codex --remote` on an interactive terminal prints a short-lived pairing code for the ChatGPT app; keep that code private.

Remote Control is not qualified for a profile with `network_strict = true`. See [Strict profiles](Security.md#strict-profiles).

## Persistence and behavior

Jail stores each project's Remote Control setting on the host outside every container mount, so the switch persists across container restarts. Disabling Remote Control leaves desktop app SSH entries in place unless you also pass `--apps` to `jail stop` or run `jail apps off`. If a saved settings file is damaged, Jail still attempts to stop the requested tools before reporting the error.

Remote Control sessions use the same project mount, profile home, inner sandbox, and egress relay as a local terminal session. Both tools connect outbound only to destinations already permitted by the default relay presets, and neither opens a listening port. An agent that can edit its profile can start Remote Control itself, subject to the same account access and relay rules.

## Interaction with strict Claude privacy

Claude Code Remote Control requires Claude feature flags. When any project on a `privacy = "strict"` profile enables Claude Remote Control, Jail temporarily re-enables Claude telemetry and account plugin sync for that profile. Once every project on that profile turns Claude Remote Control off, Jail restores the strict privacy flags automatically. See [Claude privacy settings](Profiles.md#claude-privacy-settings).

[Back to Wiki Home](Home.md)
