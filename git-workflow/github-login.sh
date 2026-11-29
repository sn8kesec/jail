#!/bin/sh
# Sign in to GitHub once for gh and git, and set a commit identity if none is set.
# A failed `gh auth status` can mean an expired sign-in or just no network (inside Jail: a relay that
# blocks GitHub). Only the first is fixed by signing in again, so check reachability before replacing it.
set -eu
if [ "${JAIL:-}" = 1 ] && [ -x /opt/agent-environment/github_client.py ] &&
    /opt/venv/bin/python -I /opt/agent-environment/github_client.py active; then
  echo "github-login: this container uses its project's GitHub App broker. Configure its binding on the host." >&2
  exit 0
fi
command -v gh >/dev/null 2>&1 || { echo "github-login: install the GitHub CLI (gh) first" >&2; exit 1; }
reachable() { curl -fsS -o /dev/null --max-time 10 https://api.github.com/ 2>/dev/null; }
if ! gh auth status >/dev/null 2>&1; then
  if ! reachable; then
    echo "github-login: can't reach api.github.com, so the saved sign-in can't be checked." >&2
    echo "github-login: this is a network or proxy problem, not an expired login; nothing was changed." >&2
    [ "${JAIL:-}" = 1 ] && echo "github-login: inside Jail, check the relay from the host with: jail net show  (and jail net blocked)" >&2
    exit 2
  fi
  gh auth login --hostname github.com --git-protocol https --web
fi
gh auth setup-git --hostname github.com
# Fill in whichever of the commit name and email is missing; never replace one that's set.
name=$(git config --global user.name || true); email=$(git config --global user.email || true)
if [ -z "$name" ] || [ -z "$email" ]; then
  login=$(gh api user --jq .login); id=$(gh api user --jq .id)
  [ -n "$name" ] || { name=$(gh api user --jq '.name // .login'); git config --global user.name "$name"; }
  [ -n "$email" ] || { email="$id+$login@users.noreply.github.com"; git config --global user.email "$email"; }
  echo "github-login: commits will be authored as $name <$email>"
fi
gh auth status
