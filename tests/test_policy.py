"""Domain policy: reviewed presets, host-only grants and denies, expiry, and live enforcement in the relay."""
from pathlib import Path
import fcntl
import importlib.util
import json
import os
import socket
import sys
import threading
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
OLD_DEFAULT = {'chatgpt.com', 'api.openai.com', 'auth.openai.com', 'auth0.openai.com', 'platform.openai.com', 'pypi.org',
               'files.pythonhosted.org', 'registry.npmjs.org', 'developers.openai.com', 'learn.chatgpt.com', 'api.anthropic.com',
               'claude.ai', 'platform.claude.com', 'downloads.claude.ai', 'github.com', 'api.github.com'}


def load(name, monkeypatch=None):
    if monkeypatch: monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    spec = importlib.util.spec_from_file_location(name + '_t', ROOT / 'containers' / (name + '.py'))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


@pytest.fixture
def policy():
    return load('policy')


def hosts(compiled):
    return {(d['host'], d['port']) for d in compiled['destinations']}


def test_default_presets_keep_exactly_the_previous_allowlist(policy, project):
    """Moving to presets must not widen or narrow what a fresh project can reach."""
    assert hosts(policy.compile(project)) == {(h, 443) for h in OLD_DEFAULT}
    _, table = policy.presets()
    for name, preset in table.items():
        assert preset['about'] and all(d['reason'] and policy.host_port(d.get('host') or d['suffix']) for d in preset['destinations']), name


@pytest.mark.parametrize('bad,message', [('*.github.com', 'wildcards'), ('10.0.0.1', 'IP addresses'), ('[::ffff:127.0.0.1]', 'IP addresses'),
                                          ('::1', 'IP addresses'), ('localhost', 'valid public hostname'), ('a..b.com', 'valid public hostname'),
                                          ('-x.com', 'valid public hostname'), ('8.8.0x808', 'valid public hostname'), ('x.com:0', 'invalid port'), ('x.com:70000', 'invalid port'),
                                          ('x.com:ab', 'invalid port'), ('1.2.3.4.5', 'valid public hostname'), ('x' * 64 + '.com', 'valid public hostname')])
def test_only_exact_public_hostnames_are_accepted(policy, bad, message):
    with pytest.raises(ValueError, match=message):
        policy.host_port(bad)


def test_allow_deny_and_remove(policy, project):
    policy.allow(project, 'github-extended')
    policy.allow(project, 'example.com:8443')
    compiled = hosts(policy.compile(project))
    assert ('codeload.github.com', 443) in compiled and ('example.com', 8443) in compiled
    policy.deny(project, 'github.com')
    assert ('github.com', 443) not in hosts(policy.compile(project))  # a deny wins over the default preset
    with pytest.raises(ValueError, match='deny --remove'):
        policy.allow(project, 'github.com', seconds=600)  # and a temporary grant can't override it
    policy.deny(project, 'github.com', remove=True)
    assert ('github.com', 443) in hosts(policy.compile(project))


def test_expiry_removes_only_the_temporary_grant(policy, project):
    now = 1_000_000.0
    policy.allow(project, 'example.com', seconds=3600, now=now)
    policy.allow(project, 'github.com', seconds=60, now=now)  # also in the default preset
    row = {d['host']: d for d in policy.compile(project, now=now)['destinations']}
    assert row['example.com']['expires'] == now + 3600 and 'expires' not in row['github.com']
    later = hosts(policy.compile(project, now=now + 3601))
    assert ('example.com', 443) not in later and ('github.com', 443) in later
    with pytest.raises(ValueError, match='duration'):
        policy.duration('forever')
    assert policy.duration('2h') == 7200


def test_rules_are_host_only_and_scoped_to_the_project(policy, project, tmp_path, monkeypatch):
    launcher = load('launcher', monkeypatch)
    other = tmp_path / 'other'; other.mkdir()
    policy.allow(project, 'example.com')
    assert ('example.com', 443) not in hosts(policy.compile(other))
    path = policy.rules_path(project)
    assert path.is_relative_to(launcher.data_dir())
    with pytest.raises(ValueError, match="overlaps Jail's host-only state"):
        launcher.workspace(path.parent)  # no container can mount the rules


def test_relay_sees_atomic_replacement_and_fails_closed(tmp_path, monkeypatch, policy, project):
    """The relay reads from a directory mount, so the host's atomic replace is picked up; bad policy denies all."""
    relay = load('relay')
    directory = tmp_path / 'relay'; directory.mkdir()
    monkeypatch.setattr(relay, 'POLICY_PATH', directory / 'policy.json')
    policy.publish(directory, project)
    assert relay.allowed('github.com', 443) and not relay.allowed('example.com', 443)
    policy.allow(project, 'example.com'); policy.publish(directory, project)
    assert relay.allowed('example.com', 443)
    (directory / 'policy.json').write_text('{"destinations": [{"host": 1}')
    with pytest.raises(ValueError, match='policy unavailable'):
        relay.allowed('github.com', 443)
    (directory / 'policy.json').write_text(json.dumps({'schema': 4, 'mode': 'relay', 'denies': [],
        'destinations': [{'host': 'x.com', 'port': 443, 'expires': time.time() - 1}]}))
    assert not relay.allowed('x.com', 443)


@pytest.mark.parametrize('change', ['host', 'open', 'address'])
def test_revocation_closes_an_established_tunnel_within_a_second(tmp_path, monkeypatch, policy, project, capsys, change):
    from types import SimpleNamespace

    relay = load('relay')
    directory = tmp_path / 'relay'; directory.mkdir()
    monkeypatch.setattr(relay, 'POLICY_PATH', directory / 'policy.json')
    monkeypatch.setattr(relay, 'RECHECK', 0.05)
    def publish(private):
        rule = {'host': 'echo.example.com', 'port': 443, 'private': private}
        policy.write_atomic(directory / 'policy.json', json.dumps({'schema': 4, 'mode': 'relay', 'denies': [], 'destinations': [rule]}))

    if change == 'host':
        policy.allow(project, 'echo.example.com')
        policy.publish(directory, project)
    elif change == 'open':  # allowed by no row, so only the listed deny can close it
        policy.publish(directory, project, mode='open')
    else:
        publish(True)
    classify = relay.address_denial
    # Use loopback for transport and classify the two DNS candidates separately.
    def address_denial(address, private):
        connected = '10.0.0.1' if change == 'address' else '8.8.4.4'
        return classify({'127.0.0.1': connected, '127.0.0.2': '8.8.8.8'}[address], private)

    monkeypatch.setattr(relay, 'address_denial', address_denial)
    upstream = socket.create_server(('127.0.0.1', 0))

    class RelaySocket(socket.socket):
        def connect(self, address):
            if address[0] == '127.0.0.2':
                raise ConnectionRefusedError('first resolver candidate is unavailable')
            return super().connect(address)

    monkeypatch.setattr(relay, 'socket', SimpleNamespace(socket=RelaySocket))

    def echo():
        conn, _ = upstream.accept()
        with conn:
            while (data := conn.recv(65536)): conn.sendall(data)
    threading.Thread(target=echo, daemon=True).start()
    def resolve(host, port):
        if not relay.allowed(host, port): raise ValueError('destination denied')
        # The first address has no listener. Revocation must use the address that connected.
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (address, upstream.getsockname()[1]))
                for address in ('127.0.0.2', '127.0.0.1')]
    monkeypatch.setattr(relay, 'resolve', resolve)
    monkeypatch.syspath_prepend(str(ROOT / 'tests'))
    from test_runtime import hello
    with relay.Server(('127.0.0.1', 0), relay.Relay, clients={'127.0.0.1'}) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            with socket.create_connection(server.server_address, timeout=5) as client:
                client.sendall(b'CONNECT echo.example.com:443 HTTP/1.1\r\n\r\n')
                assert client.recv(64).startswith(b'HTTP/1.1 200')
                raw = hello('echo.example.com'); client.sendall(raw)
                got = b''
                while len(got) < len(raw): got += client.recv(65536)
                if change != 'address':
                    policy.deny(project, 'echo.example.com')
                    policy.publish(directory, project, mode='open' if change == 'open' else 'relay')
                else:
                    publish(False)
                    assert relay.allowed('echo.example.com', 443)
                start = time.monotonic()
                client.settimeout(3)
                assert client.recv(65536) == b''
                assert time.monotonic() - start < 1.0
            with socket.create_connection(server.server_address, timeout=5) as client:
                client.sendall(b'CONNECT echo.example.com:443 HTTP/1.1\r\n\r\n')
                assert client.recv(64).startswith(b'HTTP/1.1 403')
        finally:
            server.shutdown(); thread.join(2); upstream.close()
    events = [json.loads(l) for l in capsys.readouterr().err.splitlines() if l.startswith('{')]
    assert [e['host'] for e in events] == ['echo.example.com', 'echo.example.com']
    assert [e['reason'] for e in events] == ['revoked', 'policy changed' if change == 'address' else 'destination denied']
    assert all(set(e) == {'event', 'host', 'port', 'reason', 'time'} for e in events)  # metadata only



@pytest.mark.parametrize('mode', ['relay', 'open'])
@pytest.mark.parametrize('stalled', ['client', 'upstream'])
def test_revocation_closes_a_tunnel_whose_far_side_stopped_reading(tmp_path, monkeypatch, policy, project, capsys, stalled, mode):
    """A send to a peer that stops reading used to block for the 600-second socket timeout
    before the policy was checked again. With one side flooding and the other reading nothing, a deny must still
    close the tunnel within a bounded time."""
    relay = load('relay')
    directory = tmp_path / 'relay'; directory.mkdir()
    monkeypatch.setattr(relay, 'POLICY_PATH', directory / 'policy.json')
    monkeypatch.setattr(relay, 'RECHECK', 0.05)
    if mode == 'relay':
        policy.allow(project, 'flood.example.com')
    policy.publish(directory, project, mode=mode)
    monkeypatch.setattr(relay, 'address_denial', lambda address, private: None)
    upstream = socket.create_server(('127.0.0.1', 0))
    closed, closed_event, finished = {}, threading.Event(), threading.Event()
    chunk = b'x' * 65536

    def flood(sock, who):
        """Send until the relay closes this side; note when."""
        try:
            while True:
                sock.sendall(chunk)
        except OSError:
            closed[who] = time.monotonic()
            closed_event.set()

    def far_end():
        conn, _ = upstream.accept()
        with conn:
            got = b''
            while len(got) < len(raw):
                got += conn.recv(65536)
            if stalled == 'client':
                flood(conn, 'upstream')  # the client reads nothing: the relay's sends to it fill up
            else:
                finished.wait(10)  # reads nothing more: the relay's sends to it fill up

    def resolve(host, port):
        if not relay.allowed(host, port): raise ValueError('destination denied')
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', upstream.getsockname())]
    monkeypatch.setattr(relay, 'resolve', resolve)
    monkeypatch.syspath_prepend(str(ROOT / 'tests'))
    from test_runtime import hello
    raw = hello('flood.example.com')
    blocked, real_select = threading.Event(), relay.select.select

    class Select:  # notes when the relay waited to send and the peer's buffers were full
        @staticmethod
        def select(r, w, x, timeout):
            ready = real_select(r, w, x, timeout)
            if w and not ready[1]:
                blocked.set()
            return ready
    monkeypatch.setattr(relay, 'select', Select)
    threading.Thread(target=far_end, daemon=True).start()
    with relay.Server(('127.0.0.1', 0), relay.Relay, clients={'127.0.0.1'}) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            with socket.create_connection(server.server_address, timeout=5) as client:
                client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                client.sendall(b'CONNECT flood.example.com:443 HTTP/1.1\r\n\r\n')
                assert client.recv(64).startswith(b'HTTP/1.1 200')
                client.sendall(raw)
                if stalled == 'upstream':
                    threading.Thread(target=flood, args=(client, 'client'), daemon=True).start()
                blocked.wait(3)  # the relay is waiting to send to a peer whose buffers are full (the old one never says)
                assert not closed, 'control: the tunnel closed before the deny'
                policy.deny(project, 'flood.example.com'); policy.publish(directory, project, mode=mode)
                start = time.monotonic()
                assert closed_event.wait(5), 'the revoked tunnel stayed open'
                assert min(closed.values()) - start < 2.0
                assert blocked.is_set(), 'the test never made the relay wait on a peer that stopped reading'
        finally:
            finished.set(); server.shutdown(); thread.join(2); upstream.close()
    events = [json.loads(l) for l in capsys.readouterr().err.splitlines() if l.startswith('{')]
    assert [(e['host'], e['reason']) for e in events] == [('flood.example.com', 'revoked')]


def test_allow_updates_running_relays_and_blocked_suggests_without_applying(project, tmp_path, monkeypatch, fake_engine, capsys):
    launcher = load('launcher', monkeypatch); jail_env = load('jail_env', monkeypatch); policy = load('policy', monkeypatch)
    monkeypatch.setitem(sys.modules, 'jail_env', jail_env); monkeypatch.setitem(sys.modules, 'policy', policy)
    shared = jail_env.publish_policy(project, jail_env.DEFAULT_STATE)
    session = launcher.data_dir() / 'sessions/jail-session-x'; session.mkdir(parents=True); policy.publish(session, project)
    for argv in (['net', 'allow', 'example.com', '--for', '1h', '--project', str(project)],):
        monkeypatch.setattr(launcher.sys, 'argv', ['jail', *argv]); assert launcher.main() == 0
    for d in (shared, session):
        assert 'example.com' in {r['host'] for r in json.loads((d / 'policy.json').read_text())['destinations']}
    log = '\n'.join([json.dumps({'event': 'deny', 'host': 'pypi.example.org', 'port': 443, 'reason': 'destination denied', 'time': 5}),
                     json.dumps({'event': 'deny', 'host': 'pypi.example.org', 'port': 443, 'reason': 'destination denied', 'time': 9}),
                     json.dumps({'event': 'deny', 'host': 'dns.example.org', 'port': 443, 'reason': 'destination unresolved', 'time': 8}),
                     json.dumps({'event': 'deny', 'host': '\x1b[2Jevil', 'port': 443, 'reason': 'x', 'time': 1}), 'not json'])
    fake_engine.reply(stdout=log)
    capsys.readouterr()
    monkeypatch.setattr(launcher.sys, 'argv', ['jail', 'net', 'blocked', '--project', str(project)]); assert launcher.main() == 0
    out = capsys.readouterr().out
    assert 'pypi.example.org  destination denied  x' in out and f'jail net allow pypi.example.org --project {project}' in out
    assert 'dns.example.org  destination unresolved  x' in out and 'jail net allow dns.example.org' not in out
    assert '\x1b' not in out and 'evil' not in out
    assert 'pypi.example.org' not in {r['host'] for r in json.loads((shared / 'policy.json').read_text())['destinations']}


def test_a_concurrent_allow_never_undoes_a_deny(policy, project, monkeypatch):
    """An allow that read the rules before a deny finished must not save its old copy over the deny: each change
    holds the project's rules lock from its read to its save."""
    real_load, real_flock = policy.load, policy.fcntl.flock
    started, contending = threading.Event(), threading.Event()

    def probe_flock(file, flags):
        if threading.current_thread() is not threading.main_thread() and flags == fcntl.LOCK_EX:
            try:
                return real_flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                contending.set()
        return real_flock(file, flags)

    def slow_load(p):
        data = real_load(p)
        if threading.current_thread() is threading.main_thread():
            started.set()
            assert contending.wait(5), 'the deny neither contended on rules_lock nor finished'
        return data

    monkeypatch.setattr(policy.fcntl, 'flock', probe_flock)
    monkeypatch.setattr(policy, 'load', slow_load)

    def run_deny():
        try:
            if started.wait(5):
                policy.deny(project, 'github.com')
        finally:
            contending.set()

    other = threading.Thread(target=run_deny)
    other.start()
    policy.allow(project, 'example.com')
    other.join(5)
    rules = real_load(project)
    assert any(d['host'] == 'github.com' for d in rules['denies']), 'the deny was lost'
    assert any(g['host'] == 'example.com' for g in rules['grants'])
