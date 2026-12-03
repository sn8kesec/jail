# Jail

Independent generic Podman container project. Keep provider credentials, native CLI policy and operator profiles explicit. Do not bundle organization-specific routing, reporting, skills or data. No sibling checkout is required. Never import host credentials or histories automatically.

Preserve writable selected-project mounts, rootless execution, native approval/sandbox gates, terminal behavior and separate persistent profiles. Container runtime code lives here; optional orchestration and capability catalogs are external integrations. Use focused offline verification; no paid inference without explicit authorization.

Every change goes through a pull request without asking first: fetch and branch from the current default branch, run `python3 -m pytest -q`, commit, push, and open a PR with `gh pr create`. Note failures that predate the change in the PR description instead of stopping. Stop and ask only for a legitimate blocker: the tests cannot run, the change breaks them, the work already exists upstream, or the choice belongs to the maintainer. Never merge, push to the default branch or publish releases; the maintainer merges.

## CI minutes: draft first

In private copies, the rootless Podman suite runs by manual dispatch (`gh workflow run integration.yml --ref <branch>`) and takes about an hour of billed Actions minutes. In the public repository `sn8kesec/jail`, the integration workflow also runs on qualifying pull requests and on the daily schedule.
1. Open the pull request as a draft, and keep it a draft through every cross-review round. Push review fixes in batches, not one commit at a time, and never just to re-run CI.
2. Mark it ready (`gh pr ready`) once the review is done and the fast tests (`ci.yml`) pass. For public pull requests that trigger integration, verify that `rootless-podman` ran and passed before asking the maintainer to merge. GitHub can show a skipped job as passing.
3. When several open pull requests change the same runtime code, check they merge together locally first, and rebase a later one on `main` after an earlier one merges.

## Cross-review before completion

Follow the configured cross-review rules. Before marking a PR ready, have the other model review it with `xreview pr <number>`. Apply the findings you agree with and list the rest under **Needs your call** for the maintainer.
