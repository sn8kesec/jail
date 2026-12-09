# Jail

Independent generic Podman container project. Keep provider credentials, native CLI policy and operator profiles explicit. Do not bundle organization-specific routing, reporting, skills or data. No sibling checkout is required. Never import host credentials or histories automatically.

Preserve writable selected-project mounts, rootless execution, native approval/sandbox gates, terminal behavior and separate persistent profiles. Container runtime code lives here; optional orchestration and capability catalogs are external integrations. Use focused offline verification; no paid inference without explicit authorization.

Every change goes through a pull request without asking first: fetch and branch from the current default branch, run `python3 -m pytest -q`, commit, push, and open a PR with `gh pr create`. Note failures that predate the change in the PR description instead of stopping. Stop and ask only for a legitimate blocker: the tests cannot run, the change breaks them, the work already exists upstream, or the choice belongs to the maintainer. Never merge, push to the default branch or publish releases; the maintainer merges.

## Pull request checks

The rootless Podman suite runs on qualifying pull requests and on the daily schedule. Maintainers can also start it manually.
1. Open a draft pull request and keep it in draft while review is in progress. Group fixes into one push.
2. Mark it ready (`gh pr ready`) once the review is done and the fast tests (`ci.yml`) pass. For public pull requests that trigger integration, verify that `rootless-podman` ran and passed before asking the maintainer to merge. GitHub can show a skipped job as passing.
3. When several open pull requests change the same runtime code, check they merge together locally first, and rebase a later one on `main` after an earlier one merges.

## Independent review

Have another reviewer check the changes before marking the pull request ready. Fix confirmed problems and identify any disagreements for the maintainer.
