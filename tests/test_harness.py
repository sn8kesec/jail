"""The shared fixtures must actually catch what they claim to: real engine calls, network and leaked credentials."""
from pathlib import Path
import importlib.util
import json
import os
import socket
import subprocess

import pytest

pytest_plugins = ['pytester']
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('jail_launcher_harness', ROOT / 'containers/launcher.py')
launcher = importlib.util.module_from_spec(spec); spec.loader.exec_module(launcher)


def test_unexpected_engine_call_fails_the_test(pytester):
    pytester.makeconftest((ROOT / 'tests/conftest.py').read_text())
    pytester.makepyfile("""
        import subprocess
        def test_calls_podman():
            subprocess.run(['podman', 'ps'], capture_output=True)
    """)
    result = pytester.runpytest('-q', '-p', 'no:cacheprovider')
    result.assert_outcomes(passed=1, errors=1)
    result.stdout.fnmatch_lines(['*fast test invoked a real engine or GitHub command*podman*ps*'])


def test_fake_engine_records_arguments_and_replies(fake_engine):
    good = {
        'host': {
            'os': 'linux',
            'security': {'rootless': True},
            'idMappings': {
                'uidmap': [{'container_id': 0, 'host_id': 501, 'size': 1}, {'container_id': 1, 'host_id': 100000, 'size': 65536}],
                'gidmap': [{'container_id': 0, 'host_id': 501, 'size': 1}, {'container_id': 1, 'host_id': 100000, 'size': 65536}],
            },
        }
    }
    fake_engine.reply(stdout=json.dumps(good))
    launcher.engine()
    fake_engine.reply(stdout=json.dumps({'host': {'os': 'darwin', 'security': {'rootless': True}}}))
    with pytest.raises(ValueError, match='Linux Podman'):
        launcher.engine()
    assert fake_engine.calls == [['podman', 'info', '--format', 'json']] * 2


def test_non_loopback_connections_are_refused_and_loopback_works():
    with socket.socket() as s, pytest.raises(OSError, match='offline'):
        s.connect(('192.0.2.1', 9))
    with socket.socket(socket.AF_INET6) as s, pytest.raises(OSError, match='offline'):
        s.connect_ex(('2001:db8::1', 9, 0, 0))
    server = socket.create_server(('127.0.0.1', 0))
    with server, socket.create_connection(server.getsockname()):
        pass


def test_environment_is_hermetic(monkeypatch):
    assert Path.home() != Path('/home/agent') and Path.home().name.startswith('home')
    assert not any(os.environ.get(k) for k in ('GH_TOKEN', 'ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'SSH_AUTH_SOCK'))
    assert subprocess.run(['gh', 'auth', 'status'], capture_output=True).returncode == 97
    # Running gh above is an intentional guard check, so mark the stubs as expected for teardown.
    (Path(os.environ['JAIL_TEST_STUBS']) / 'mode.json').write_text('{}')
