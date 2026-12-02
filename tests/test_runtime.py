import importlib.util
import json
import socket
import sys
from pathlib import Path
import pytest
ROOT=Path(__file__).resolve().parents[1]

def module_at(path):
    spec = importlib.util.spec_from_file_location(path.stem + '_under_test', path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'containers' / (name + '.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

def test_mount_boundary_accepts_instruction_and_skill_symlinks_but_rejects_socket(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    launcher = module('launcher')
    outside = tmp_path / 'outside'
    outside.write_text('synthetic')
    project = tmp_path / 'project'
    project.mkdir()
    (project / 'AGENTS.md').symlink_to(outside)
    skills = tmp_path / 'skills'
    skills.mkdir()
    (skills / 'SKILL.md').write_text('synthetic')
    (project / 'skills').symlink_to(skills, target_is_directory=True)
    assert launcher.workspace(project) == project.resolve()
    sock = socket.socket(socket.AF_UNIX)
    try:
        monkeypatch.chdir(project)
        sock.bind('host-control.sock')
        with pytest.raises(ValueError, match='socket'):
            launcher.workspace(project)
    finally:
        sock.close()

def test_relay_pins_approved_private_gateway_but_rejects_metadata(tmp_path, monkeypatch):
    relay = module('relay')
    policy = tmp_path / 'policy.json'
    policy.write_text(json.dumps({'schema': 4, 'mode': 'relay', 'denies': [],
                                  'destinations': [{'host': 'gateway.test', 'port': 7443, 'private': True}]}))
    monkeypatch.setattr(relay, 'POLICY_PATH', policy)
    def answers(host, port, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('10.20.30.40', port))]
    monkeypatch.setattr(relay.socket, 'getaddrinfo', answers)
    assert relay.resolve('gateway.test', 7443)[0][4] == ('10.20.30.40', 7443)
    with pytest.raises(ValueError, match='denied'):
        relay.resolve('gateway.test', 443)
    monkeypatch.setattr(relay.socket, 'getaddrinfo', lambda *a, **k: [(socket.AF_INET,socket.SOCK_STREAM,6,'',('169.254.169.254',7443))])
    with pytest.raises(ValueError, match='unsafe'):
        relay.resolve('gateway.test', 7443)

@pytest.mark.parametrize(('addresses', 'expected'), [
    (['8.8.8.8', '2001:4860::8888', '::ffff:8.8.8.8'], ['8.8.8.8', '2001:4860::8888', '::ffff:8.8.8.8']),
    (['64:ff9b::1', '64:ff9b:1::1', '2001::1', '2002::1', '8.8.8.8'], ['8.8.8.8']),
    (['64:ff9b::1'], 'no supported address'),
    (['8.8.8.8', '::ffff:10.0.0.1'], 'non-public'),
    (['8.8.8.8', '::ffff:127.0.0.1'], 'unsafe'),
    (['2001:4860::8888', 'fec0::1'], 'unsafe'),
    (['2001:4860::8888', '3ffe::1'], 'unsafe'),
    (['8.8.8.8', '192.88.99.1'], 'unsafe'),
    (['64:ff9b::1', '8.8.8.8', '10.0.0.1'], 'non-public'),
])
def test_relay_checks_each_dns_answer(monkeypatch, addresses, expected):
    relay = module('relay')
    monkeypatch.setattr(relay, 'current_policy', lambda: ('relay', {('gateway.test', 443): (False, None)}, set()))

    def answers(host, port, **kwargs):
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, '', (address, port, 0, 0))
            if ':' in address else (socket.AF_INET, socket.SOCK_STREAM, 6, '', (address, port))
            for address in addresses
        ]

    monkeypatch.setattr(relay.socket, 'getaddrinfo', answers)
    if isinstance(expected, str):
        with pytest.raises(ValueError, match=expected):
            relay.resolve('gateway.test', 443)
    else:
        assert [row[4][0] for row in relay.resolve('gateway.test', 443)] == expected


def test_relay_rechecks_a_policy_replaced_during_dns(monkeypatch):
    relay = module('relay')
    rules = {('gateway.test', 443): (True, None)}
    reads = []

    def current_policy():
        reads.append(1)
        return 'relay', rules, set()

    def answers(host, port, **kwargs):
        nonlocal rules
        rules = {('gateway.test', 443): (False, None)}
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('10.0.0.1', port))]

    monkeypatch.setattr(relay, 'current_policy', current_policy)
    monkeypatch.setattr(relay.socket, 'getaddrinfo', answers)
    address = relay.resolve('gateway.test', 443)[0][4][0]
    assert reads == [1]
    assert relay.allowed('gateway.test', 443)
    assert not relay.permitted('gateway.test', 443, address)


@pytest.mark.parametrize(('address', 'accepted'), [
    ('10.0.0.1', True),
    ('::ffff:10.0.0.1', True),
    ('fd00::1', True),
    ('100.64.0.1', False),
    ('198.18.0.1', False),
    ('192.0.2.1', False),
    ('240.0.0.1', False),
    ('::10.0.0.1', False),
    ('3fff::1', False),
    ('fe80::1%test', False),
])
def test_private_relay_rule_still_excludes_special_addresses(address, accepted):
    relay = module('relay')
    assert (relay.address_denial(address, private=True) is None) is accepted


@pytest.mark.parametrize('dns_error', [False, True])
def test_relay_denies_an_unresolved_name(monkeypatch, dns_error):
    relay = module('relay')
    monkeypatch.setattr(relay, 'current_policy', lambda: ('relay', {('gateway.test', 443): (False, None)}, set()))

    def answers(*args, **kwargs):
        if dns_error:
            raise socket.gaierror(socket.EAI_AGAIN)
        return []

    monkeypatch.setattr(relay.socket, 'getaddrinfo', answers)
    with pytest.raises(ValueError, match='destination unresolved'):
        relay.resolve('gateway.test', 443)


def hello(host):
    name = host.encode()
    value = (len(name)+3).to_bytes(2,'big') + b'\x00' + len(name).to_bytes(2,'big') + name
    ext = b'\x00\x00' + len(value).to_bytes(2,'big') + value
    body = b'\x03\x03'+b'0'*32+b'\x00'+b'\x00\x02\x13\x01'+b'\x01\x00'+len(ext).to_bytes(2,'big')+ext
    handshake = b'\x01'+len(body).to_bytes(3,'big')+body
    return b'\x16\x03\x01'+len(handshake).to_bytes(2,'big')+handshake

def test_relay_requires_matching_tls_sni():
    relay = module('relay')
    class Stream:
        def __init__(self, data): self.data = data
        def recv(self, n):
            out,self.data = self.data[:n],self.data[n:]
            return out
    raw = hello('gateway.test')
    assert relay.client_hello(Stream(raw), 'gateway.test') == raw
    with pytest.raises(ValueError, match='SNI'):
        relay.client_hello(Stream(hello('other.test')), 'gateway.test')
    with pytest.raises(ValueError, match='TLS'):
        relay.client_hello(Stream(b'GET /'), 'gateway.test')

@pytest.mark.parametrize(('failure', 'expected'), [
    ('sni', ['SNI differs from approved CONNECT host']),
    ('eof', []),
    ('reset', []),
])
def test_relay_logs_tls_denials_but_not_transport_closures(monkeypatch, capsys, failure, expected):
    from types import SimpleNamespace

    relay = module('relay')
    data = b'CONNECT gateway.test:443 HTTP/1.1\r\n\r\n'
    if failure == 'sni':
        data += hello('other.test')
    sent = []
    closed = []

    def read(size):
        nonlocal data
        if not data and failure == 'reset':
            raise ConnectionResetError('synthetic reset')
        chunk, data = data[:size], data[size:]
        return chunk

    request = SimpleNamespace(recv=read, sendall=sent.append, settimeout=lambda timeout: None)
    upstream = SimpleNamespace(
        connect=lambda address: None, settimeout=lambda timeout: None, close=lambda: closed.append(True)
    )
    monkeypatch.setattr(relay, 'socket', SimpleNamespace(socket=lambda *args: upstream))
    endpoint = (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('8.8.8.8', 443))
    monkeypatch.setattr(relay, 'resolve', lambda host, port: [endpoint])
    monkeypatch.setattr(relay, 'current_policy', lambda: ('relay', {('gateway.test', 443): (False, None)}, set()))
    relay.Relay(request, None, None)

    assert sent == [b'HTTP/1.1 200 Connection Established\r\n\r\n'] and closed == [True]
    events = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert [event['reason'] for event in events] == expected


@pytest.mark.parametrize('chunks', [(b'\x16', b'\x03'), (b'\x16\x03\x01\x00\x64', b'x')])
def test_relay_client_hello_uses_one_deadline(monkeypatch, chunks):
    from types import SimpleNamespace

    relay = module('relay')
    clock = iter((1.0, 3.0, 6.0))
    monkeypatch.setattr(relay, 'time', SimpleNamespace(monotonic=lambda: next(clock)))
    timeouts = []
    reads = iter(chunks)
    stream = SimpleNamespace(recv=lambda size: next(reads), settimeout=timeouts.append)
    with pytest.raises(TimeoutError, match='ClientHello timed out'):
        relay.client_hello(stream, 'gateway.test', deadline=6.0)
    assert timeouts == [5.0, 3.0]


def test_codex_managed_policy_can_restart_without_following_symlink(tmp_path,monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT/'containers'))
    manager=module('jail_env')
    path=tmp_path/'policy.json'
    manager.write_managed(path,'first');manager.write_managed(path,'second')
    assert path.read_text()=='second' and path.stat().st_mode & 0o777==0o444
    path.unlink();other=tmp_path/'other';other.write_text('unchanged');path.symlink_to(other)
    with pytest.raises(ValueError,match='regular'):manager.write_managed(path,'bad')
    assert other.read_text()=='unchanged'

def test_relay_queues_excess_connections_and_recovers():
    """Bound handlers without creating a waiting thread per excess connection."""
    import threading
    import time
    import socketserver
    relay = module('relay')
    entered = threading.Event(); release = threading.Event(); recovered = threading.Event()
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            if self.request.recv(1) == b'1':
                entered.set(); release.wait(3)
            else:
                recovered.set()
    class Bounded(relay.Server):
        max_handlers = 1
    with Bounded(('127.0.0.1', 0), Handler, clients={'127.0.0.1'}) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            with socket.create_connection(server.server_address) as first, socket.create_connection(server.server_address) as second:
                first.sendall(b'1'); assert entered.wait(2)
                second.sendall(b'2'); assert not recovered.wait(0.05)
                release.set(); assert recovered.wait(2)
        finally:
            release.set(); server.shutdown(); thread.join(2)

def test_relay_closes_connections_from_anyone_but_its_agent():
    """Another container that can route to the relay gets no answer, and takes no slot. The
    relay won't start without the agent's address."""
    import subprocess
    import threading
    import socketserver
    relay = module('relay')
    handled = threading.Event()
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            handled.set(); self.request.sendall(b'answered')
    for clients, answered in (({'10.89.0.254'}, False), ({'127.0.0.1'}, True)):
        handled.clear()
        with relay.Server(('127.0.0.1', 0), Handler, clients=clients) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
            try:
                with socket.create_connection(server.server_address, timeout=5) as client:
                    client.sendall(b'CONNECT github.com:443 HTTP/1.1\r\n\r\n')
                    try:
                        got = client.recv(64)
                    except ConnectionResetError:
                        got = b''
                assert (got == b'answered') == answered and handled.is_set() == answered
            finally:
                server.shutdown(); thread.join(2)
    started = subprocess.run([sys.executable, '-I', str(ROOT / 'containers/relay.py')], capture_output=True, text=True, timeout=30)
    assert started.returncode == 2 and '--client' in started.stderr


def test_writable_python_matches_runtime_without_replacing_old_environment(tmp_path):
    """Prevent Python ABI mixing and preserve old assessment environments on upgrade."""
    import sys
    import subprocess
    session = module('session')
    old = tmp_path/'.python'; old.mkdir(); (old/'keep').write_text('old environment')
    venv = session.prepare_python(tmp_path)
    assert venv.name == f'.python-{sys.version_info.major}.{sys.version_info.minor}'
    result = subprocess.run([str(venv/'bin/python'), '-c', 'import sys,pip;print(str(sys.version_info[:2]));print(sys.prefix)'], capture_output=True, text=True, check=True)
    assert str(sys.version_info[:2]) in result.stdout and str(venv) in result.stdout
    assert (old/'keep').read_text() == 'old environment'
    assert session.prepare_python(tmp_path) == venv


def test_jail_status_line_is_added_once_and_respects_an_existing_choice(tmp_path):
    session = module('session')
    settings = tmp_path / 'settings.json'
    settings.write_text('{"effortLevel":"low"}')
    session.default_statusline(settings)
    assert json.loads(settings.read_text()) == {'effortLevel': 'low', 'statusLine': session.STATUSLINE}
    settings.write_text('{"statusLine":{"type":"command","command":"mine"}}')
    session.default_statusline(settings)
    assert json.loads(settings.read_text())['statusLine']['command'] == 'mine'


def render_statusline(tmp_path, env):
    import subprocess
    payload = json.dumps({'model': {'id': 'claude-opus-5-5', 'display_name': 'Opus'}, 'session_id': 'abc123',
                          'workspace': {'current_dir': '/Users/example-user/app'},
                          'context_window': {'context_window_size': 200000, 'current_usage': {'input_tokens': 20000}}})
    return subprocess.run(['sh', str(ROOT / 'statusline/terminal-statusline.sh')], input=payload, capture_output=True, text=True, check=True,
                          env={'PATH': '/usr/bin:/bin:/usr/local/bin', 'HOME': str(tmp_path), 'COLUMNS': '140', **env}).stdout



def test_the_status_line_shows_the_top_level_effort_setting(tmp_path):
    """Claude Code's top-level effortLevel (as profiles/claude/settings.json sets it) applies when no per-model
    setting exists."""
    (tmp_path / '.claude').mkdir()
    (tmp_path / '.claude/settings.json').write_text('{"effortLevel": "low"}')
    import re
    assert 'EFFORT: low' in re.sub(r'\x1b\[[0-9;]*m', '', render_statusline(tmp_path, {}))

def test_standalone_status_line_renders_without_jail_and_marks_jail_sessions(tmp_path):
    plain = render_statusline(tmp_path, {})
    assert 'CLAUDE CODE SESSION' in plain and 'JAIL' not in plain
    assert '10%' in plain and '20k/200k' in plain and '/Users/example-user/app' in plain and 'Opus' in plain
    assert 'optional budget lookup disabled' in plain
    jailed = render_statusline(tmp_path, {'JAIL': '1', 'JAIL_PROJECT': '/Users/example-user/app'})
    assert '🔒 JAIL:' in jailed and 'CLAUDE CODE SESSION' not in jailed
    assert jailed.count('/Users/example-user/app') == 1 and 'PWD:' not in jailed
    elsewhere = render_statusline(tmp_path, {'JAIL': '1', 'JAIL_PROJECT': '/Users/example-user/other'})
    assert 'PWD:' in elsewhere


def test_standalone_install_sets_status_line_without_clobbering_another(tmp_path):
    import subprocess
    config = tmp_path / 'claude'
    config.mkdir()
    (config / 'settings.json').write_text('{"effortLevel":"low","statusLine":{"type":"command","command":"mine"}}')
    env = {'PATH': '/usr/bin:/bin:/usr/local/bin', 'HOME': str(tmp_path), 'CLAUDE_CONFIG_DIR': str(config)}
    install = [sys.executable, str(ROOT / 'statusline/install.py'), '--target', str(tmp_path / 'kit')]
    refused = subprocess.run(install, capture_output=True, text=True, env=env)
    assert refused.returncode != 0 and '--force' in refused.stderr
    subprocess.run(install + ['--force'], check=True, capture_output=True, env=env)
    data = json.loads((config / 'settings.json').read_text())
    assert data['effortLevel'] == 'low'
    import shlex
    assert data['statusLine']['command'] == 'sh ' + shlex.quote(f'{tmp_path / "kit"}/terminal-statusline.sh')
    assert (tmp_path / 'kit/statusline.py').is_file() and not (tmp_path / 'kit/hooks').exists()


def test_reinstalling_keeps_a_keybase_hook_an_earlier_install_set_up(tmp_path):
    """Reinstalling leaves the older Keybase hook and the settings that run it in place."""
    import subprocess

    config, kit = tmp_path / 'claude', tmp_path / 'kit'
    (kit / 'hooks').mkdir(parents=True)
    (kit / 'hooks/keybase_approval.py').write_text('# an earlier copy\n')
    hooks = {'Stop': [{'hooks': [{'type': 'command', 'command': f'python3 "{kit}/hooks/keybase_approval.py"'}]}]}
    config.mkdir()
    (config / 'settings.json').write_text(json.dumps({'hooks': hooks}))
    env = {'PATH': '/usr/bin:/bin:/usr/local/bin', 'HOME': str(tmp_path), 'CLAUDE_CONFIG_DIR': str(config)}
    subprocess.run([sys.executable, str(ROOT / 'statusline/install.py'), '--target', str(kit)], check=True,
                   capture_output=True, env=env)
    assert (kit / 'hooks/keybase_approval.py').read_text() == '# an earlier copy\n'
    data = json.loads((config / 'settings.json').read_text())
    assert data['hooks'] == hooks and 'statusLine' in data


def test_banner_names_the_shared_project_and_profile(monkeypatch, capsys):
    session = module('session')
    monkeypatch.setenv('JAIL_PROJECT', '/Users/example-user/app')
    monkeypatch.setenv('JAIL_PROFILE', 'default')
    session.banner('claude')
    err = capsys.readouterr().err
    assert 'Claude Code is running in a Jail container' in err and '/Users/example-user/app' in err and '"default"' in err


def test_git_workflow_install_merges_without_clobbering_and_is_idempotent(tmp_path):
    kit = module_at(ROOT / 'git-workflow/install.py')
    claude, codex = tmp_path / 'claude', tmp_path / 'codex'
    claude.mkdir()
    (claude / 'CLAUDE.md').write_text('# Mine\nKeep this.\n')
    (claude / 'settings.json').write_text('{"effortLevel":"low","permissions":{"deny":["Bash(rm -rf:*)"]}}')
    kit.apply(claude, codex)
    kit.apply(claude, codex)
    text = (claude / 'CLAUDE.md').read_text()
    assert text.startswith('# Mine\nKeep this.\n') and text.count(kit.START) == 1
    assert 'claude/<short-description>' in text and '--assignee @me' in text
    assert 'sn8kesec' not in text and 'codex/<short-description>' in (codex / 'AGENTS.md').read_text()
    settings = json.loads((claude / 'settings.json').read_text())
    assert settings['effortLevel'] == 'low' and settings['permissions']['deny'][0] == 'Bash(rm -rf:*)'
    assert settings['permissions']['deny'].count('Bash(gh pr merge:*)') == 1
    assert 'Bash(git push origin main:*)' in settings['permissions']['deny']


def test_jail_applies_git_workflow_once_per_version_and_respects_opt_out(tmp_path, monkeypatch):
    session = module('session')
    monkeypatch.setattr(session, 'WORKFLOW', ROOT / 'git-workflow/install.py')
    native = tmp_path / '.claude'
    native.mkdir()
    (native / 'settings.json').write_text('{}')
    session.default_git_workflow(native, 'claude')
    assert '## Git workflow' in (native / 'CLAUDE.md').read_text()
    (native / 'CLAUDE.md').write_text('removed by user\n')
    session.default_git_workflow(native, 'claude')
    assert (native / 'CLAUDE.md').read_text() == 'removed by user\n'
    other = tmp_path / 'other'
    other.mkdir()
    (other / '.jail-git-workflow').write_text('off\n')
    session.default_git_workflow(other, 'codex')
    assert not (other / 'AGENTS.md').exists()
