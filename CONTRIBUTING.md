# Contributing to Jail

Open changes on a branch from `main` as a draft pull request. Describe what behavior changed and which checks you ran. If a change affects mounts, credentials, or networking, state what an agent could reach before the change and what it can reach afterward. See the [risk inventory](tests/RISKS.md) to find the regression tests for each security boundary.

## Fast test suite

The fast suite uses a fake container engine and runs offline without Podman or provider credentials (a few tests open local loopback sockets). Use Python 3.12 and install the hash-pinned test dependencies from `tests/requirements.txt`:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r tests/requirements.txt

python -m ruff format --check
python -m ruff check
python -m pytest -q
```

If a test fails, check whether the same test already fails on `main` and note that in the pull request. Mark the draft ready once another reviewer has checked the changes and the fast checks pass.

## Real-container integration suite

Run the integration suite on a disposable Ubuntu 24.04 VM as a regular user with rootless Podman. Install Jail from the branch under test and confirm `jail doctor` passes. Then activate the test virtual environment, confirm the installed `jail` is on `PATH`, and run:

```sh
JAIL_INTEGRATION=1 python -m pytest integration
```

The suite starts real containers and makes test network requests, without requiring provider sign-ins. See [the integration workflow](.github/workflows/integration.yml) for the exact CI environment and [Verification](VERIFICATION.md) for what the suite checks. The same steps on a Debian 12 VM are the [Debian 12 qualification](VERIFICATION.md#qualifying-debian-12).

## Editing the wiki

Wiki pages live in [wiki/](wiki/Home.md) and change through normal pull requests. Use relative `.md` links between wiki pages (such as `[Setup](Setup.md)`) so links work both in the repository tree and after publishing.

Preview and validate wiki links locally into an empty directory:

```sh
scripts/publish_wiki.sh --preview "$(mktemp -d)"
```

After the matching source tree is on public `main`, the maintainer publishes the pages from a trusted checkout with trusted `git`, `gh`, and `python3` on `PATH` (the GitHub Wiki must be enabled with an initial page first):

```sh
scripts/publish_wiki.sh --publish
```

The GitHub CLI must be signed in to GitHub.com as the repository owner. The publisher uses that account's public noreply identity for wiki commits. The script rewrites relative links between the checked-in pages into GitHub Wiki URLs and leaves any other wiki pages untouched.
