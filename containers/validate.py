"""Candidate validation: checks a staged controller and the images built from it before either goes live.

It runs explicitly against the staged snapshot and the candidate image tags, never against the installed
runtime, so a failed update changes nothing. jail doctor reuses it. Each check returns a list of
problems; an empty list means the candidate can be switched to.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import engine as engine_mod
from podman import docker

# Files the images copy from containers/ (Containerfile: COPY containers/ /opt/agent-environment/); their
# hashes tie each image to the snapshot it claims to be built from.
TIED = ('codex_session.py', 'session.py', 'relay.py', 'github_broker.py', 'github_client.py')
# What each image must provide, by build target (env: the shared project container; local: one-off).
NEEDS = {
    'env': [
        '/opt/agent-environment/codex_session.py',
        '/etc/codex/requirements.toml',
        '/usr/sbin/sshd',
    ],
}
PROBE = r'''
import hashlib, json, os, shutil, subprocess, sys
want = json.loads(sys.argv[1])
problems = [f'{p} is missing' for p in want['files'] if not os.path.exists(p)]
for name, digest in want['hashes'].items():
    path = os.path.join(want.get('root', '/opt/agent-environment'), name)
    if not os.path.isfile(path) or hashlib.sha256(open(path, 'rb').read()).hexdigest() != digest:
        problems.append(f'{path} differs from the staged controller')
# Every Jail script compiles (an entrypoint with a syntax error never starts), and Codex's managed
# requirements parse. Compiled to memory only: the image's root is read-only here, as it is at runtime.
import tomllib
for folder, _, names in os.walk(want.get('root', '/opt/agent-environment')):
    for name in names:
        if name.endswith('.py'):
            path = os.path.join(folder, name)
            try:
                compile(open(path, 'rb').read(), path, 'exec')
            except SyntaxError as exc:
                problems.append(f'{path} does not compile: {exc}')
# Each entry module loads: top-level code runs (as it does at every start), only the __main__ part is
# skipped, so a module that fails on import (a bad import, a raise at load time) is caught here.
import runpy
root = want.get('root', '/opt/agent-environment')
sys.path.insert(0, root)
for name in ('codex_session.py', 'session.py', 'relay.py', 'github_broker.py', 'github_client.py', 'port_bridge.py'):
    path = os.path.join(root, name)
    if not os.path.isfile(path):
        continue
    try:
        runpy.run_path(path, run_name='jail_validate')
    except SystemExit as exc:
        if exc.code not in (None, 0):
            problems.append(f'{path} exits while loading: {exc.code}')
    except Exception as exc:  # noqa: BLE001 - reported
        problems.append(f'{path} fails to load: {type(exc).__name__}: {exc}')
if os.path.exists('/etc/codex/requirements.toml'):
    try:
        tomllib.loads(open('/etc/codex/requirements.toml').read())
    except tomllib.TOMLDecodeError as exc:
        problems.append(f'/etc/codex/requirements.toml does not parse: {exc}')
for tool in ('claude', 'codex'):
    found = shutil.which(tool)
    if not found:
        problems.append(f'{tool} is not on PATH')
        continue
    try:
        run = subprocess.run([found, '--version'], capture_output=True, text=True, timeout=60)
        if run.returncode:
            problems.append(f'{tool} --version failed: {(run.stderr or run.stdout).strip()[-200:]}')
    except subprocess.TimeoutExpired:
        problems.append(f'{tool} --version timed out')
print(json.dumps(problems))
'''


def controller(root):
    """The staged snapshot is read-only (invariant 8) and its own entry points start (each prints its help)."""
    problems = []
    for folder, _, names in os.walk(root, followlinks=False):
        for path in [Path(folder), *(Path(folder) / n for n in names)]:
            if not path.is_symlink() and path.stat().st_mode & 0o222:
                problems.append(f'{path} is writable; an installed snapshot must be read-only')
                break
    for script in ('launcher.py', 'jail_env.py'):
        path = Path(root) / 'containers' / script
        try:
            run = subprocess.run(
                [sys.executable, '-E', '-s', str(path), '--help'], capture_output=True, text=True, timeout=60
            )
        except subprocess.TimeoutExpired:
            problems.append(f'{script} --help timed out')
            continue
        if run.returncode:
            problems.append(f'{script} --help failed: {(run.stderr or run.stdout).strip()[-300:]}')
    return problems


def image(tag, kind, root):
    """The candidate image starts with no network, holds what its build target needs, matches the staged
    snapshot's files, and its claude and codex run."""
    want = {
        'files': NEEDS[kind],
        'hashes': {n: hashlib.sha256((Path(root) / 'containers' / n).read_bytes()).hexdigest() for n in TIED},
    }
    # The runtime's own restrictions: no network, read-only root, no capabilities, no privilege gain, and
    # your user (docker() adds --userns=keep-id), so a check that passes here also holds when Jail runs it.
    run = engine_mod.default_engine(runner=docker).run(
        'run',
        '--rm',
        '--network=none',
        '--read-only',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges',
        f'--user={os.getuid()}:{os.getgid()}',
        '--tmpfs=/tmp',
        '--env=HOME=/tmp',
        '--entrypoint',
        '/opt/venv/bin/python',
        tag,
        '-I',
        '-c',
        PROBE,
        json.dumps(want),
        check=False,
    )
    if run.returncode:
        return [f'{tag} did not start: {(run.stderr or run.stdout or "").strip()[-300:]}']
    try:
        found = json.loads((run.stdout or '').strip().splitlines()[-1])
    except (ValueError, IndexError):
        return [f'{tag}: the check printed no result']
    return [f'{tag}: {p}' for p in found]


def candidate(root, tags):
    """Every check for a staged controller and its candidate image ({'env': tag})."""
    problems = controller(root)
    for kind, tag in tags.items():
        problems += image(tag, kind, root)
    return problems
