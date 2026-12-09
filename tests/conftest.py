"""Shared fixtures that keep the fast suite hermetic, offline and away from real container engines.

Every test gets, automatically:
- a temporary HOME/XDG tree and no provider or GitHub credentials in the environment;
- stub `podman`, `docker`, `docker-compose`, `podman-compose` and `gh` commands first on PATH, which
  record their arguments and fail, so an accidental real engine or GitHub call fails the test;
- in-process sockets limited to loopback and AF_UNIX (child processes are not covered).

Use `fake_engine` to let the stub commands succeed and inspect what was run. See tests/RISKS.md for the
risk-to-test inventory and the regression-test rule for security fixes.
"""
import importlib
import ipaddress
import json
import os
import subprocess
import socket
import sys
from pathlib import Path

import pytest

STUBS = ('podman', 'docker', 'docker-compose', 'podman-compose', 'gh')
CREDENTIALS = ('ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_BASE_URL', 'OPENAI_API_KEY', 'OPENAI_BASE_URL',
               'XAI_API_KEY', 'GEMINI_API_KEY', 'CURSOR_API_KEY',
               'GH_TOKEN', 'GITHUB_TOKEN', 'AWS_BEARER_TOKEN_BEDROCK', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY',
               'AWS_SESSION_TOKEN', 'CLAUDE_CODE_USE_BEDROCK', 'CLAUDE_CODE_OAUTH_TOKEN', 'SSH_AUTH_SOCK',
               'JAIL_PODMAN_CONNECTION', 'CONTAINER_CONNECTION', 'CONTAINER_HOST',
               'HTTPS_PROXY', 'HTTP_PROXY', 'https_proxy', 'http_proxy')
STUB = '''import json,os,sys
from pathlib import Path
state=Path(os.environ['JAIL_TEST_STUBS'])
with open(state/'calls.jsonl','a') as f:f.write(json.dumps([Path(sys.argv[0]).name,*sys.argv[1:]])+'\\n')
mode=state/'mode.json'
if not mode.exists():
    sys.stderr.write('real %s called from a fast test; use the fake_engine fixture\\n'%Path(sys.argv[0]).name);sys.exit(97)
reply=json.loads(mode.read_text())
sys.stdout.write(reply.get('stdout',''));sys.exit(reply.get('returncode',0))
'''


class FakeEngine:
    """Stub commands that succeed; `calls` lists every invocation as [command, *arguments]."""

    def __init__(self, state):
        self.state = state
        self.reply()

    def reply(self, stdout='', returncode=0):
        (self.state / 'mode.json').write_text(json.dumps({'stdout': stdout, 'returncode': returncode}))

    @property
    def calls(self):
        log = self.state / 'calls.jsonl'
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


@pytest.fixture(scope='session')
def stub_bindir(tmp_path_factory):
    bindir = tmp_path_factory.mktemp('stub-bin')
    for name in STUBS:
        path = bindir / name
        path.write_text(f'#!{sys.executable} -I\n{STUB}')
        path.chmod(0o755)
    return bindir


@pytest.fixture(autouse=True)
def hermetic_environment(tmp_path_factory, monkeypatch, stub_bindir):
    home = tmp_path_factory.mktemp('home')
    for name, sub in (('HOME', ''), ('XDG_CONFIG_HOME', '.config'), ('XDG_CACHE_HOME', '.cache'),
                      ('XDG_DATA_HOME', '.local/share'), ('XDG_STATE_HOME', '.local/state')):
        monkeypatch.setenv(name, str(home / sub) if sub else str(home))
    for name in CREDENTIALS:
        monkeypatch.delenv(name, raising=False)
    state = tmp_path_factory.mktemp('stubs')
    monkeypatch.setenv('JAIL_TEST_STUBS', str(state))
    monkeypatch.setenv('PATH', str(stub_bindir) + os.pathsep + os.environ.get('PATH', ''))
    real, asked = subprocess.run, []

    def run(argv, *args, **kwargs):
        # Every engine operation looks up its route first, and on Linux asks right after whether Podman is remote.
        if list(argv[-5:]) == ['system', 'connection', 'list', '--format', 'json']:
            asked.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout='[]', stderr='')
        if asked and list(argv[1:]) == ['info', '--format', 'json']:
            asked.clear()
            return subprocess.CompletedProcess(argv, 0, stdout='{"host": {"serviceIsRemote": false}}', stderr='')
        return real(argv, *args, **kwargs)
    monkeypatch.setattr(subprocess, 'run', run)
    yield state
    if not (state / 'mode.json').exists() and (state / 'calls.jsonl').exists():
        pytest.fail('fast test invoked a real engine or GitHub command: ' + (state / 'calls.jsonl').read_text().strip())


@pytest.fixture(autouse=True)
def host_tools(hermetic_environment, monkeypatch):
    """No trusted program folders in this process, so the stubs on PATH stand in for a real podman."""
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / 'containers'))
    module = importlib.import_module('hosttools')
    monkeypatch.setattr(module, 'TRUSTED', ())
    monkeypatch.setattr(module, '_selected', set())
    monkeypatch.setattr(importlib.import_module('wsl'), 'release', lambda: '')
    return module


@pytest.fixture
def fake_engine(hermetic_environment):
    return FakeEngine(hermetic_environment)


@pytest.fixture
def mounted_home():
    def record(env, project, state, profile='default', binding=None):
        tag = env.names(project)[0]
        home = env.expected_home(state, tag, profile, binding)
        Path(home['home']).mkdir(parents=True, exist_ok=True)
        path = state / tag / env.MOUNTED_HOME
        path.parent.mkdir(parents=True, exist_ok=True)
        session = path.parent / 'policy/session.json'
        session.parent.mkdir(exist_ok=True)
        if not session.exists():
            session.write_text(json.dumps({'profile': profile}))
        path.write_text(json.dumps({**home, 'container': 'agent-id', 'engine': 'test-engine',
                                    'session': env.session_digest(session.read_text())}))
        return {'Id': 'agent-id', 'State': {'Running': True},
                'Mounts': [{'Destination': '/home/agent', 'Source': home['home']}]}
    return record


def _local(address):
    host = address[0] if isinstance(address, tuple) else None
    if host is None:
        return True
    if host == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host.split('%')[0]).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    connect, connect_ex = socket.socket.connect, socket.socket.connect_ex

    def guard(sock, address):
        if sock.family != socket.AF_UNIX and not _local(address):
            raise OSError(f'fast tests are offline: refused connection to {address!r}')

    monkeypatch.setattr(socket.socket, 'connect', lambda sock, address: guard(sock, address) or connect(sock, address))
    monkeypatch.setattr(socket.socket, 'connect_ex', lambda sock, address: guard(sock, address) or connect_ex(sock, address))


@pytest.fixture
def project(tmp_path):
    """A selected project directory with ordinary content."""
    path = tmp_path / 'project'
    path.mkdir()
    (path / 'README.md').write_text('synthetic project\n')
    return path
