"""Tests for M1 container build caching, build context exclusions, and single-spawn account setup."""

from pathlib import Path, PurePosixPath
import importlib
import json
import os
import re
import subprocess

import pytest

from test_invariants import stage_text

ROOT = Path(__file__).resolve().parents[1]


def load_jail_env(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    return importlib.import_module('jail_env')


def _compile_dockerignore_pattern(pat):
    """Compile a single .containerignore pattern (Docker/Buildah path semantics) to a regex."""
    i = 0
    parts = ['^']
    n = len(pat)
    while i < n:
        if pat[i : i + 3] == '**/':
            parts.append('(?:.*/)?')
            i += 3
        elif pat[i : i + 2] == '**':
            parts.append('.*')
            i += 2
        elif pat[i] == '*':
            parts.append('[^/]*')
            i += 1
        elif pat[i] == '?':
            parts.append('[^/]')
            i += 1
        elif pat[i] == '[':
            j = pat.find(']', i + 1)
            if j == -1:
                parts.append(re.escape(pat[i]))
                i += 1
            else:
                parts.append(pat[i : j + 1])
                i = j + 1
        else:
            parts.append(re.escape(pat[i]))
            i += 1
    parts.append('$')
    return re.compile(''.join(parts))


def dockerignore_matches(rel_path, patterns):
    """Match a POSIX relative path (and its parent directories) against .containerignore rules."""
    posix = PurePosixPath(rel_path)
    candidates = [PurePosixPath(*posix.parts[: i + 1]).as_posix() for i in range(len(posix.parts))]
    ignored = False
    for raw in patterns:
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        negate = line.startswith('!')
        pat = (line[1:] if negate else line).strip('/')
        if not pat:
            continue
        regex = _compile_dockerignore_pattern(pat)
        if any(regex.match(candidate) for candidate in candidates):
            ignored = not negate
    return ignored


def test_prepare_accounts_reads_passwd_and_group_in_single_call(tmp_path, monkeypatch):
    env = load_jail_env(monkeypatch)
    calls = []
    passwd_src = 'root:x:0:0:root:/root:/bin/bash\nagent:x:1001:1001::/home/agent:/bin/sh\n'
    group_src = 'root:x:0:\nagent:x:1001:\n'

    def fake_docker(*args, check=True, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, stdout=json.dumps([passwd_src, group_src]), stderr='')

    monkeypatch.setattr(env, 'docker', fake_docker)
    monkeypatch.setattr(env, 'controller_image', lambda: 'localhost/jail:env')
    env.prepare_accounts(tmp_path)

    assert len(calls) == 1
    call = calls[0]
    assert call[:2] == ('run', '--rm')
    assert '--entrypoint=/opt/venv/bin/python' in call
    assert call[-3:-1] == ('-I', '-c')
    assert '/etc/passwd' in call[-1] and '/etc/group' in call[-1]

    uid, gid = os.getuid(), os.getgid()
    assert (tmp_path / 'passwd').read_text() == (
        f'root:x:0:0:root:/root:/bin/bash\nagent:x:{uid}:{gid}::/home/agent:/bin/bash\n'
    )
    assert (tmp_path / 'group').read_text() == f'root:x:0:\nagent:x:{gid}:\n'


@pytest.mark.parametrize('stdout', ['', '   \n'])
def test_prepare_accounts_empty_stdout_writes_agent_rows(tmp_path, monkeypatch, stdout):
    env = load_jail_env(monkeypatch)
    monkeypatch.setattr(env, 'docker', lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout=stdout, stderr=''))
    monkeypatch.setattr(env, 'controller_image', lambda: 'localhost/jail:env')

    env.prepare_accounts(tmp_path)
    uid, gid = os.getuid(), os.getgid()
    assert (tmp_path / 'passwd').read_text() == f'agent:x:{uid}:{gid}::/home/agent:/bin/bash\n'
    assert (tmp_path / 'group').read_text() == f'agent:x:{gid}:\n'


@pytest.mark.parametrize('payload', ['not-json', '{"passwd": ""}', '["only-one"]', '[1, 2]', '["ok", 2]'])
def test_prepare_accounts_rejects_malformed_json(tmp_path, monkeypatch, payload):
    env = load_jail_env(monkeypatch)
    monkeypatch.setattr(env, 'docker', lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout=payload, stderr=''))
    monkeypatch.setattr(env, 'controller_image', lambda: 'localhost/jail:env')

    with pytest.raises(ValueError):
        env.prepare_accounts(tmp_path)
    assert not (tmp_path / 'passwd').exists()
    assert not (tmp_path / 'group').exists()


@pytest.mark.parametrize('stage', ['env', 'lean', 'dev'])
def test_containerfile_heavy_layers_before_volatile_copy(stage):
    """Editing a controller file rebuilds only the last steps of an image. dev adds its packages in one more layer."""
    text = stage_text((ROOT / 'containers/Containerfile').read_text(), stage)
    assert text.count('apt-get update') == (2 if stage == 'dev' else 1)
    assert 'openssh-server' in text and 'openssh-client' in text

    heavy_markers = (
        'apt-get update',
        '/tmp/gh.deb',
        'pip install --no-cache-dir --require-hashes',
        'COPY containers/cli/package.json containers/cli/package-lock.json /usr/local/lib/jail-cli/',
        'npm ci --omit=dev',
        'ARG T3_VERSION',
        '/tmp/t3.tar.gz',
    )
    statusline_pos = text.index('COPY statusline/ /opt/jail-statusline/')
    workflow_pos = text.index('COPY git-workflow/ /opt/jail-git-workflow/')
    containers_pos = text.index('COPY containers/ /opt/agent-environment/')

    for marker in heavy_markers:
        assert 0 <= text.rindex(marker) < min(statusline_pos, workflow_pos, containers_pos), marker

    assert statusline_pos < containers_pos
    assert workflow_pos < containers_pos


def test_containerignore_excludes_non_runtime_context_and_keeps_runtime_files():
    patterns = (ROOT / '.containerignore').read_text().splitlines()

    excluded = (
        '.xreview-logs/pass1.json',
        '.analysis/report.md',
        '.claude/settings.json',
        '.github/workflows/ci.yml',
        '__pycache__/foo.pyc',
        'containers/__pycache__/jail_env.cpython-312.pyc',
        'statusline/__pycache__/statusline.cpython-312.pyc',
        'foo.pyc',
        'containers/bar.pyo',
        '.ruff_cache/0.14.0/state',
        'pkg.egg-info/PKG-INFO',
        'sub/pkg.egg-info/PKG-INFO',
        'jobs/run.json',
        'state.sqlite3',
        'containers/state.sqlite3',
        'containers/state.sqlite3-wal',
        '.DS_Store',
        'containers/.DS_Store',
        'tests/test_invariants.py',
        'integration/test_containers.py',
        'wiki/Security.md',
        'scripts/build.sh',
        'profiles/work.toml',
        'containers/cli/node_modules/pkg/index.js',
    )
    for rel_path in excluded:
        assert dockerignore_matches(rel_path, patterns), f'expected {rel_path} to be excluded'

    retained = (
        'git-workflow/workflow.md',
        'git-workflow/install.py',
        'git-workflow/github-login.sh',
        'statusline/statusline.py',
        'statusline/model-catalog.json',
        'containers/Containerfile',
        'containers/jail_env.py',
        'containers/codex-requirements.toml',
        'containers/cli/package.json',
        'containers/cli/package-lock.json',
        'containers/system-packages.txt',
        'containers/requirements.lock',
        'containers/lean-packages.txt',
        'containers/lean-requirements.lock',
        'containers/dev-packages.txt',
        'containers/build-images.json',
    )
    for rel_path in retained:
        assert not dockerignore_matches(rel_path, patterns), f'expected {rel_path} to be retained'


def test_dockerignore_matcher_treats_star_as_single_segment():
    assert not dockerignore_matches('containers/bar.pyo', ['*.py[cod]'])
    assert not dockerignore_matches('sub/pkg.egg-info/PKG-INFO', ['*.egg-info'])
    assert not dockerignore_matches('containers/state.sqlite3', ['*.sqlite*'])
