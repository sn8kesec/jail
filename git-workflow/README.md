# Git workflow defaults

This kit instructs Claude Code and Codex to work on a branch from the default branch, open a draft pull request, run tests, mark the draft ready, and hand the link to you for merging. For Claude Code, it also installs command-prefix deny rules for `gh pr merge` and standard `git push origin` spellings targeting `main` or `master` (including `-u`, `--set-upstream`, and `HEAD:main`/`HEAD:master`).

Jail bundles this kit in the container image, and you can also install it standalone outside Jail.

## Standalone installation

Requires Python 3.10 or newer and the GitHub CLI (`gh`).

```sh
python3 git-workflow/install.py
gh auth login && gh auth setup-git   # once, if gh is not signed in yet
```

The installer adds a marked "Git workflow" section to `~/.claude/CLAUDE.md` and `~/.codex/AGENTS.md` without touching the rest of those files, and adds deny rules to `~/.claude/settings.json` while keeping your other settings. Rerunning it updates only the marked section.

| Option | Effect |
| --- | --- |
| `--no-claude` / `--no-codex` | Skip installing into one of the tools. |
| `--claude-dir DIR` | Override the Claude config directory (also respects `CLAUDE_CONFIG_DIR`). |
| `--codex-dir DIR` | Override the Codex config directory (also respects `CODEX_HOME`). |

To customize the workflow, edit outside the markers. To remove it, delete the marked section and its markers.

### Limits of command-prefix deny rules

Claude Code's deny rules match command prefixes for standard spellings of `gh pr merge` and pushes to `main` or `master`. They do not cover every possible shell spelling or non-standard default branch names, and Codex has no equivalent deny setting. Treat these rules as workflow guardrails and enforce merge policy with GitHub branch protection or rulesets.

## Usage inside Jail

Jail copies this folder into the container image and applies it to both tools whenever it sets up a profile's session, `jail shell` included (and again only when the kit's `VERSION` changes), so manual edits or deletions persist. To opt out for a profile inside a container, create the opt-out marker:

```sh
echo off > ~/.claude/.jail-git-workflow
echo off > ~/.codex/.jail-git-workflow
```

By then Jail has usually applied the kit once already. To keep it out of a new profile, or to remove what it wrote, see [GitHub](../wiki/GitHub.md).

For ordinary GitHub sign-in inside Jail, run `jail shell` in your project and then `github-login`. It runs `gh auth login`, configures Git to use `gh` for HTTPS pushes, and sets a commit name and GitHub noreply email if none is configured. If GitHub cannot be reached (for example, blocked by the relay), `github-login` reports the error and exits without modifying saved credentials.

With an ordinary sign-in, pull requests are created with `gh pr create --assignee @me`. With the GitHub App broker, they use the configured `--assignee`. See [GitHub](../wiki/GitHub.md) for scoped access options.
