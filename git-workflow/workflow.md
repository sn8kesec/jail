## Git workflow

- Never commit to the repository's default branch. Find it with `gh repo view --json defaultBranchRef -q .defaultBranchRef.name` (or `git remote show origin`). For every change, create a branch named `{agent}/<short-description>` from an up-to-date default branch.
- Commit with a clear message and push with `git push -u origin <branch>`.
- Open a draft pull request with `gh pr create --draft --assignee @me`. Inside Jail with the GitHub token broker, `@me` doesn't work; use `--assignee "$(/opt/agent-environment/github_client.py assignee)"` instead. Use the repository's pull request template if it has one; otherwise describe the change as Before / After / How.
- Run the project's tests. When they pass, run `gh pr ready` and give me the pull request link.
- Never merge pull requests yourself. Ask me to merge.
- After I merge, switch back to the default branch, pull, and start the next change on a new branch.
- If `gh auth status` says you are not signed in, stop and ask me to sign in (inside Jail: `jail shell`, then `github-login`).
- If this project's own instructions describe a different workflow, follow those instead.
