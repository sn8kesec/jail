# Claude Code status line

A multi-line status line for Claude Code showing context usage, active model and effort level, optional LiteLLM budget, conversation name, and working directory. It runs standalone with any Claude Code installation. Inside Jail containers, it is enabled by default, renders `🔒 JAIL: <JAIL_PROJECT>` on the top line, and hides the `PWD` line while the working directory matches `JAIL_PROJECT`.

```text
• CLAUDE CODE SESSION
◉ CONTEXT: ⛁⛁⛁⛁⛁⛀⛀⛀⛀⛀ 32.5% (65k/200k tokens) │ ◌ MODEL: Opus 5.5 │ EFFORT: auto
⏱ BUDGET: optional budget lookup disabled
◆ CONVERSATION: compose fix [abcd1234]
◇ PWD: /Users/you/src/app
```

## Standalone installation

Requires Python 3.10 or newer and a POSIX shell.

```sh
python3 statusline/install.py
```

The installer copies the scripts into `~/.local/share/claude-statusline` and sets `statusLine` in `~/.claude/settings.json` (or `$CLAUDE_CONFIG_DIR/settings.json`), preserving all other settings. If a different status line is already configured, the installer stops unless you pass `--force`. Use `--target DIR` to install to another folder. Rerunning updates the scripts while keeping any edits you made to `model-catalog.json`. To uninstall, remove the `statusLine` key and delete the target directory.

To configure it manually instead of running `install.py`, add this to your Claude settings (quoting the path if it contains spaces):

```json
{ "statusLine": { "type": "command", "command": "sh /absolute/path/to/statusline/terminal-statusline.sh" } }
```

## Displayed fields

| Field | Source |
| --- | --- |
| Context | Read from Claude Code's payload. `model-catalog.json` entries (`id`, `canonical`, `label`, `inputLimit`, `autoCompactWindow`) can override limits, labels, and compaction points; the file ships empty. Missing usage displays as "awaiting usage". |
| Effort | `CLAUDE_EFFORT`, then `modelSettings.<model>.effortLevel` in Claude settings, falling back to `auto`. |
| Budget | Disabled unless both `CLAUDE_STATUS_BUDGET_URL` (HTTPS) and `LITELLM_TOKEN` are set. When enabled, queries LiteLLM `/key/info` and `/user/info` with TLS verification, no redirects, a 3-second timeout, and a 60-second cache (15 seconds after an error). See `configuration.env.example`. |
| Jail header | When `JAIL=1` is set inside a container, the first line displays `🔒 JAIL: <host project path>` from `JAIL_PROJECT`, and the `PWD` line is hidden while in that directory. |

## Legacy Keybase hook

Older versions of `install.py` installed an optional Keybase alert hook at `hooks/keybase_approval.py`. Reinstalling leaves an existing hook and its settings in place.
