# Remote Control

Remote Control lets you drive a project's shared Jail container from claude.ai/code, the Claude app, or the ChatGPT app while keeping all files, commands, and network rules inside the container.

Remote Control is not qualified for a profile with `network_strict`. See [Strict profiles](Security.md#strict-profiles).

## Enabling and disabling Remote Control

Turn Remote Control on when launching a project, or toggle it independently with `jail remote`:

```sh
# Start the shared container and enable Remote Control for one tool
jail claude --remote
jail codex --remote

# Toggle Remote Control on or off for a project
jail remote on claude
jail remote off claude

# Turn off Remote Control for both tools
jail remote off

# Stop the container and turn off Remote Control (and optionally desktop apps)
jail stop --remote
jail stop --remote --apps

# Check current Remote Control state
jail status
```

For Claude Code, open claude.ai/code or the Claude app to start a session in the project. For Codex, running `jail codex --remote` on an interactive terminal prints a short-lived pairing code for the ChatGPT app; keep that code private.

## Persistence and behavior

Jail stores each project's Remote Control setting on the host outside every container mount, so the switch persists across container restarts. If a saved settings file is damaged, Jail still attempts to stop the requested tools before reporting the error.

Remote Control sessions use the same project mount, profile home, inner sandbox, and egress relay as a local terminal session. Both tools connect outbound only to destinations already permitted by the default relay presets, and neither opens a listening port. An agent that can edit its profile can start Remote Control itself, subject to the same account access and relay rules.

## Interaction with strict Claude privacy

Claude Code Remote Control requires Claude feature flags. When any project on a `privacy = "strict"` profile enables Claude Remote Control, Jail temporarily re-enables Claude telemetry and account plugin sync for that profile. Once every project on that profile turns Claude Remote Control off, Jail restores the strict privacy flags automatically. See [Projects, profiles, and sign-ins](Profiles.md#claude-privacy-settings).

[Back to Wiki Home](Home.md)
