"""GitHub sign-in diagnostics, the pinned gh, and optional helpers that must not leak, crash or be redirected."""
from pathlib import Path
import importlib.util
import io
import json
import os
import re
import shlex
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]


def stub_bin(tmp_path, gh_status, curl_ok):
    """gh, curl and git stand-ins that record their arguments."""
    bindir = tmp_path / 'bin'; bindir.mkdir()
    log = tmp_path / 'calls'
    scripts = {
        # `gh auth status` fails until `gh auth login` runs, like a real expired sign-in.
        'gh': f'echo "gh $*" >> {log}\ncase "$1 $2" in "auth login") touch {tmp_path}/signed-in;; "auth status") [ -e {tmp_path}/signed-in ] && exit 0; exit {gh_status};; esac\nexit 0\n',
        'curl': f'echo "curl $*" >> {log}\nexit {0 if curl_ok else 7}\n',
        'git': f'echo "git $*" >> {log}\n[ "$1 $2 $3" = "config --global user.email" ] && echo me@example.com\nexit 0\n',
    }
    for name, body in scripts.items():
        (bindir / name).write_text('#!/bin/sh\n' + body); (bindir / name).chmod(0o755)
    return bindir, log


def login(tmp_path, gh_status, curl_ok, jail='1'):
    bindir, log = stub_bin(tmp_path, gh_status, curl_ok)
    result = subprocess.run(['/bin/sh', str(ROOT / 'git-workflow/github-login.sh')], capture_output=True, text=True,
                            env={'PATH': f'{bindir}:/usr/bin:/bin', 'HOME': str(tmp_path), 'JAIL': jail})
    calls = log.read_text().splitlines() if log.exists() else []
    return result, calls


def test_network_failure_never_replaces_the_saved_sign_in(tmp_path):
    """Mandatory regression 12: gh 2.23 reported a blocked network as an invalid token, and github-login re-logged in."""
    result, calls = login(tmp_path, gh_status=1, curl_ok=False)
    assert result.returncode == 2 and not any(c.startswith('gh auth login') for c in calls)
    assert 'network or proxy problem, not an expired login' in result.stderr and 'jail net show' in result.stderr


def test_expired_sign_in_with_working_network_signs_in_again(tmp_path):
    result, calls = login(tmp_path, gh_status=1, curl_ok=True)
    assert result.returncode == 0 and 'gh auth login --hostname github.com --git-protocol https --web' in calls


def test_valid_sign_in_is_left_alone(tmp_path):
    result, calls = login(tmp_path, gh_status=0, curl_ok=False)
    assert result.returncode == 0 and not any(c.startswith('gh auth login') or c.startswith('curl') for c in calls)


def test_image_installs_a_checksum_pinned_github_cli():
    """The image's gh comes from the official release, verified by SHA-256 for each architecture."""
    containerfile = (ROOT / 'containers/Containerfile').read_text()
    packages = (ROOT / 'containers/system-packages.txt').read_text().split()
    assert 'gh' not in packages
    for arg in ('GH_VERSION=2.102.0', 'GH_SHA256_AMD64=7e54a307f90afdc59796c325ec0c49fb09e6c18537727207a8ac7513584ea5b0',
                'GH_SHA256_ARM64=5006962696f01e1624b3fcf1f9d8e1a11547f24bf067dd2a0371b7b421945237'):
        assert f'ARG {arg}' in containerfile
    assert 'sha256sum -c -' in containerfile and 'dpkg -i /tmp/gh.deb' in containerfile


def test_image_installs_a_checksum_pinned_t3_cli():
    """The env image's t3 server comes from the official release, verified by SHA-256 for arm64 and x64,
    unpacked read-only under /opt/t3 and exposed on PATH through t3_wrapper.py."""
    containerfile = (ROOT / 'containers/Containerfile').read_text()
    assert re.search(r'^ARG T3_VERSION=\d+\.\d+\.\d+$', containerfile, re.M)
    for arch in ('AMD64', 'ARM64'):
        assert re.search(rf'^ARG T3_SHA256_{arch}=[0-9a-f]{{64}}$', containerfile, re.M)
    for step in (
        'echo "$sum  /tmp/t3.tar.gz" | sha256sum -c -',
        'test -x /opt/t3/t3',
        'chmod -R a-w /opt/t3',
        'ln -s /opt/agent-environment/t3_wrapper.py /usr/local/bin/t3',
    ):
        assert step in containerfile



def test_image_installs_its_clis_from_a_lockfile():
    """Claude Code, Codex and pnpm, and everything they pull in (each platform's native binary
    included), come from containers/cli/package-lock.json, each pinned by version and integrity hash and fetched
    from the public npm registry; npm ci refuses anything that doesn't match. Nothing is installed by version range."""
    cli = ROOT / 'containers/cli'
    wanted = json.loads((cli / 'package.json').read_text())['dependencies']
    assert set(wanted) == {'@anthropic-ai/claude-code', '@openai/codex', 'pnpm'}
    assert all(re.fullmatch(r'\d+\.\d+\.\d+', v) for v in wanted.values()), wanted  # exact versions only
    lock = json.loads((cli / 'package-lock.json').read_text())
    assert lock['lockfileVersion'] == 3 and lock['packages']['']['dependencies'] == wanted  # the lock is current
    packages = {k: v for k, v in lock['packages'].items() if k}
    for name, version in wanted.items():
        assert packages[f'node_modules/{name}']['version'] == version
    for path, entry in packages.items():
        assert entry['integrity'].startswith('sha512-'), path
        assert entry['resolved'].startswith('https://registry.npmjs.org/'), path
    for platform in ('linux-arm64', 'linux-x64'):  # the image's two architectures
        assert f'node_modules/@anthropic-ai/claude-code-{platform}' in packages
        assert f'node_modules/@openai/codex-{platform}' in packages
    containerfile = (ROOT / 'containers/Containerfile').read_text()
    assert 'COPY containers/cli/package.json containers/cli/package-lock.json /usr/local/lib/jail-cli/' in containerfile
    assert 'npm ci --omit=dev' in containerfile and 'npm install -g' not in containerfile


def statusline(monkeypatch, **env):
    for key in ('CLAUDE_STATUS_BUDGET_URL', 'LITELLM_TOKEN', 'ANTHROPIC_AUTH_TOKEN', 'JAIL', 'JAIL_PROJECT'):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items(): monkeypatch.setenv(key, value)
    spec = importlib.util.spec_from_file_location('statusline_t', ROOT / 'statusline/statusline.py')
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


def test_budget_never_sends_the_provider_credential(monkeypatch):
    module = statusline(monkeypatch, CLAUDE_STATUS_BUDGET_URL='https://budget.example.com', ANTHROPIC_AUTH_TOKEN='provider-secret')
    monkeypatch.setattr(module.urllib.request, 'urlopen', lambda *a, **k: pytest.fail('no request without LITELLM_TOKEN'))
    monkeypatch.setattr(module, 'build_opener', lambda *a, **k: pytest.fail('no request'), raising=False)
    result = module.budget()
    assert set(result) == {'error'} and 'token' in result['error'].lower()
    assert 'ANTHROPIC_AUTH_TOKEN' not in (ROOT / 'statusline/statusline.py').read_text()


@pytest.mark.parametrize('payload', [
    {'model': 'opus', 'context_window': 'x', 'workspace': None},
    {'model': {'id': 5}, 'context_window': {'context_window_size': 0, 'current_usage': {'input_tokens': 'a'}}},
    {'model': {'id': 'unknown'}, 'context_window': {'context_window_size': True}},
    {'session_name': ['x'], 'session_id': {'a': 1}, 'cwd': 7},
    [], 'text', None,
])
def test_malformed_telemetry_never_crashes_the_status_line(monkeypatch, capsys, payload):
    module = statusline(monkeypatch)
    module.CATALOG = {'models': [{'id': 'zero', 'inputLimit': 0}, {'id': 'missing'}]}
    monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(payload)))
    module.main()
    assert capsys.readouterr().out.strip()
    for data in ({'model': {'id': 'zero'}}, {'model': {'id': 'missing'}}):
        assert 'unavailable' in module.context_display(data)


def run_install(tmp_path, target, *flags):
    env = {**os.environ, 'HOME': str(tmp_path), 'CLAUDE_CONFIG_DIR': str(tmp_path / '.claude')}
    return subprocess.run([sys.executable, '-I', str(ROOT / 'statusline/install.py'), '--target', str(target), *flags],
                          capture_output=True, text=True, env=env)


def test_status_line_install_quotes_the_command_and_refuses_symlinks(tmp_path):
    target = tmp_path / 'odd "dir" $(touch pwned)'
    assert run_install(tmp_path, target).returncode == 0
    command = json.loads((tmp_path / '.claude/settings.json').read_text())['statusLine']['command']
    assert shlex.split(command) == ['sh', f'{target.resolve()}/terminal-statusline.sh'] and not (tmp_path / 'pwned').exists()
    elsewhere = tmp_path / 'elsewhere.json'; elsewhere.write_text('{"keep": true}')
    (tmp_path / '.claude/settings.json').unlink(); (tmp_path / '.claude/settings.json').symlink_to(elsewhere)
    result = run_install(tmp_path, target)
    assert result.returncode != 0 and 'not a symlink' in result.stderr and elsewhere.read_text() == '{"keep": true}'


def test_git_workflow_install_refuses_symlinked_targets(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'git-workflow'))
    spec = importlib.util.spec_from_file_location('gw_install_t', ROOT / 'git-workflow/install.py')
    gw = importlib.util.module_from_spec(spec); spec.loader.exec_module(gw)
    claude = tmp_path / 'claude'; claude.mkdir()
    outside = tmp_path / 'outside.md'; outside.write_text('mine\n')
    (claude / 'CLAUDE.md').symlink_to(outside)
    with pytest.raises(ValueError, match='not a symlink'):
        gw.apply(claude, None)
    assert outside.read_text() == 'mine\n'
    (claude / 'CLAUDE.md').unlink()
    gw.apply(claude, None)
    assert sorted(p.name for p in claude.iterdir()) == ['CLAUDE.md', 'settings.json']  # no temp files left


def test_github_login_fills_in_only_the_missing_commit_identity(tmp_path):
    """A name you set is kept when only the email is missing, and an email you set when only the name is."""
    bindir, log = stub_bin(tmp_path, gh_status=0, curl_ok=True)
    (bindir / 'git').write_text(f'#!/bin/sh\necho "git $*" >> {log}\n[ "$*" = "config --global user.name" ] && echo "Kept Name"\nexit 0\n')
    (bindir / 'gh').write_text(f'#!/bin/sh\necho "gh $*" >> {log}\ncase "$*" in *.login*) echo octo;; *.id*) echo 42;; esac\nexit 0\n')
    result = subprocess.run(['/bin/sh', str(ROOT / 'git-workflow/github-login.sh')], capture_output=True, text=True,
                            env={'PATH': f'{bindir}:/usr/bin:/bin', 'HOME': str(tmp_path)})
    calls = log.read_text().splitlines()
    assert result.returncode == 0, result.stderr
    assert not any(c.startswith('git config --global user.name ') for c in calls)  # the name you set stays
    assert 'git config --global user.email 42+octo@users.noreply.github.com' in calls
    assert 'Kept Name <42+octo@users.noreply.github.com>' in result.stdout


def test_the_installers_never_widen_a_private_settings_file(tmp_path, monkeypatch):
    """Claude Code's settings.json can hold secrets in env. Rewriting it under the usual umask 022 must keep 0600."""
    previous = os.umask(0o022)
    try:
        settings = tmp_path / '.claude/settings.json'
        settings.parent.mkdir()
        settings.write_text('{"env": {"TOKEN": "x"}}'); settings.chmod(0o600)
        assert run_install(tmp_path, tmp_path / 'kit').returncode == 0
        assert settings.stat().st_mode & 0o777 == 0o600
        monkeypatch.syspath_prepend(str(ROOT / 'git-workflow'))
        spec = importlib.util.spec_from_file_location('gw_install_m', ROOT / 'git-workflow/install.py')
        gw = importlib.util.module_from_spec(spec); spec.loader.exec_module(gw)
        gw.apply(settings.parent, None)
        assert settings.stat().st_mode & 0o777 == 0o600 and 'TOKEN' in settings.read_text()
        assert (settings.parent / 'CLAUDE.md').stat().st_mode & 0o777 == 0o600  # a new file starts private
    finally:
        os.umask(previous)
