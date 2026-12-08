#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
repo=sn8kesec/jail

write_pages() {
    python3 -I - "$@" "$repo" <<'PY'
import re
import subprocess
import sys
from pathlib import Path

source, target = map(Path, sys.argv[1:3])
mode, repo = sys.argv[3:]
publishing = mode == "publish"
if not publishing:
    if target.is_symlink():
        sys.exit("Preview directory must not be a symlink.")
    target.mkdir(parents=True, exist_ok=True)
    if any(target.iterdir()):
        sys.exit("Preview directory must be empty.")

pages = {
    "Configuration", "Desktop-apps", "GitHub", "Home", "Network",
    "Profiles", "Remote-Control", "Roadmap", "Security", "Setup",
}
expected = {f"{page}.md" for page in pages}
if {path.name for path in source.glob("*.md")} != expected:
    sys.exit(f"Unexpected wiki page set in {source}")

links = re.compile(r"(\]\()([^()#\s]+)\.md(#[^()\s]+)?(\))")
documents = {}
for name in sorted(expected):
    path = source / name
    output = target / name
    if path.is_symlink() or not path.is_file():
        sys.exit(f"Expected a regular source file at {path}")
    if output.is_symlink() or (output.exists() and not output.is_file()):
        sys.exit(f"Expected a regular destination file at {output}")
    content = path.read_text(encoding="utf-8")
    def wiki_link(match):
        opening, page, anchor, closing = match.groups()
        if "://" in page:
            return match.group()
        if page not in pages:
            sys.exit(f"Unknown wiki page {page!r} linked from {name}")
        if publishing:
            return f"{opening}https://github.com/{repo}/wiki/{page}{anchor or ''}{closing}"
        return match.group()

    documents[output] = links.sub(wiki_link, content)

for output, content in documents.items():
    with output.open("w" if publishing else "x", encoding="utf-8") as file:
        file.write(content)

if publishing:
    subprocess.run(["git", "-C", target, "add", "--", *sorted(expected)], check=True)
PY
}

public_tree() {
    public_commit=$(gh api "repos/$repo/git/ref/heads/main" --jq .object.sha) || return
    gh api "repos/$repo/git/commits/$public_commit" --jq .tree.sha
}

case "${1-}:$#" in
    --preview:2)
        target=$2
        write_pages "$root/wiki" "$target" preview
        printf 'Wiki preview written to %s\n' "$target"
        ;;
    --publish:1)
        if [ -n "$(git -C "$root" status --porcelain -- wiki)" ]; then
            printf 'Commit all wiki changes before publishing.\n' >&2
            exit 1
        fi
        identity=$(gh repo view "$repo" --json nameWithOwner,visibility \
            --jq '.nameWithOwner + " " + .visibility')
        if [ "$identity" != "$repo PUBLIC" ]; then
            printf 'Expected public repository %s.\n' "$repo" >&2
            exit 1
        fi
        local_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
        if [ "$(public_tree)" != "$local_tree" ]; then
            printf 'Local commit tree must match %s main before publishing.\n' "$repo" >&2
            exit 1
        fi

        temporary=$(mktemp -d)
        trap 'rm -rf -- "$temporary"' EXIT
        trap 'exit 1' HUP INT TERM
        mkdir "$temporary/source"
        git -C "$root" archive --output="$temporary/source.tar" "$local_tree" wiki
        tar -xf "$temporary/source.tar" -C "$temporary/source"
        clone=$temporary/wiki
        url=https://github.com/$repo.wiki.git
        git clone -- "$url" "$clone"
        branch=$(git -C "$clone" symbolic-ref --short HEAD)
        write_pages "$temporary/source/wiki" "$clone" publish
        if git -C "$clone" diff --cached --quiet; then
            printf 'Wiki is up to date.\n'
            exit 0
        fi
        identity=$(gh api --hostname github.com user --jq '"\(.login):\(.id)"')
        actor=${identity%:*}
        actor_id=${identity##*:}
        [ "$actor" = "${repo%/*}" ] || { echo "Sign in to GitHub as the wiki owner." >&2; exit 1; }
        case "$actor" in ''|*[!0-9A-Za-z-]*) echo "Invalid GitHub login" >&2; exit 1 ;; esac
        case "$actor_id" in ''|*[!0-9]*) echo "Invalid GitHub account ID" >&2; exit 1 ;; esac
        email="$actor_id+$actor@users.noreply.github.com"
        GIT_AUTHOR_NAME="$actor" GIT_AUTHOR_EMAIL="$email" GIT_COMMITTER_NAME="$actor" GIT_COMMITTER_EMAIL="$email" \
            git -C "$clone" -c commit.gpgsign=false commit -m "Publish Jail wiki"
        if [ "$(public_tree)" != "$local_tree" ]; then
            printf '%s main changed during publishing.\n' "$repo" >&2
            exit 1
        fi
        git -C "$clone" push "$url" "HEAD:refs/heads/$branch"
        ;;
    *)
        printf 'Usage: %s --preview DIRECTORY | --publish\n' "$0" >&2
        exit 2
        ;;
esac
