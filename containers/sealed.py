"""Host-managed settings for profiles with network_strict: files mounted read-only over the places where Claude Code and
Codex read what a user can't override, which deny the CLIs' own web tools.

Checked against the CLIs in containers/cli/package.json, run in a terminal session. Other routes into the container
bring a client of their own or start the CLIs through one, and nobody has checked those: UNQUALIFIED."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from paths import data_dir, state_path_symlink

CLAUDE = '/etc/claude-code/managed-settings.json'
CODEX = '/etc/codex/requirements.toml'
CLAUDE_SETTINGS = '{"permissions": {"deny": ["WebSearch", "WebFetch"]}}\n'
CODEX_WEB_SEARCH = 'allowed_web_search_modes = ["disabled"]\n'
UNQUALIFIED = ('Claude Desktop', 'the ChatGPT app', 'T3 Code', 'Remote Control', 'a --image of your own')


def contents():
    """The mounted file replaces the image's Codex requirements, so it repeats them."""
    image = (Path(__file__).resolve().parent / 'codex-requirements.toml').read_text()
    return {CLAUDE: CLAUDE_SETTINGS, CODEX: CODEX_WEB_SEARCH + image}


def files(write=True, managed=None):
    """{path in the container: host file}, the files written when they aren't there yet. A name holds its contents'
    digest, so a file that a running container has mounted never changes."""
    import policy

    folder = data_dir() / 'managed'
    if link := state_path_symlink(folder):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    found = {}
    policies = contents()
    if managed is not None:
        import config

        settings = config.check_managed_settings(managed, 'Managed settings')
        permissions = settings.setdefault('permissions', {})
        if not isinstance(permissions, dict):
            raise ValueError('Managed settings permissions must be an object')
        deny = permissions.setdefault('deny', [])
        if not isinstance(deny, list) or not all(isinstance(rule, str) for rule in deny):
            raise ValueError('Managed settings permissions.deny must be a list of strings')
        deny.extend(rule for rule in ('WebSearch', 'WebFetch') if rule not in deny)
        policies[CLAUDE] = json.dumps(settings, sort_keys=True) + '\n'
    for target, text in policies.items():
        path = folder / f'{hashlib.sha256(text.encode()).hexdigest()[:16]}-{Path(target).name}'
        if write and (path.is_symlink() or not path.is_file() or path.read_text() != text):
            policy.write_atomic(path, text, 0o600 if target == CLAUDE and managed is not None else 0o644)
        found[target] = path
    return found


def note(profile):
    return (
        f'profile {profile} sets network_strict; its web tool denials are not qualified for '
        f'{", ".join(UNQUALIFIED[:-1])} or {UNQUALIFIED[-1]}'
    )


def refuse_broker(profile, strict, binding):
    if strict and binding:
        raise ValueError(
            f'profile {profile} sets network_strict, and this project is bound to the GitHub App broker, which reaches '
            'GitHub outside the relay; turn the broker off (jail github off) or use another profile'
        )
