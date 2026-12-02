"""Optional GitHub App token broker: tokens can't widen, expire on time, and never land in files or logs."""
from pathlib import Path
import base64
import http.client
import importlib.util
import io
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name + '_t', ROOT / 'containers' / (name + '.py'))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


broker = load('github_broker')
client = load('github_client')
TOKEN = 'ghs_' + 'S' * 36


def assert_no_saved_token(*roots):
    """Scan the current test's scratch state and its disposable HOME, never the operator's home."""
    token = TOKEN.encode()
    for root in roots:
        for path in root.rglob('*'):
            if path.is_symlink() or not path.is_file():
                continue
            with path.open('rb') as stream:
                tail = b''
                for chunk in iter(lambda: stream.read(65536), b''):
                    window = tail + chunk
                    assert token not in window, f'token was saved in {path}'
                    tail = window[-(len(token) - 1):]


@pytest.fixture(scope='module')
def key(tmp_path_factory):
    path = tmp_path_factory.mktemp('key') / 'app.pem'
    subprocess.run(['openssl', 'genrsa', '-out', str(path), '2048'], check=True, capture_output=True)
    return path


class FakeGitHub:
    """Answers the two endpoints the broker uses and records what it was asked."""
    def __init__(self, repos=(), widen=None):
        self.calls, self.repos, self.widen, self.minted = [], list(repos), widen or {}, 0

    def __call__(self, req, timeout=None):
        body = json.loads(req.data) if req.data else None
        self.calls.append((req.get_method(), req.full_url, req.headers.get('Authorization'), body))
        if req.full_url.endswith('/access_tokens'):
            self.minted += 1
            ids = (body or {}).get('repository_ids', [])
            reply = {'token': TOKEN if ids else 'ghs_probe', 'expires_at': '2030-01-01T01:00:00Z',
                     'permissions': dict(body['permissions']), 'repository_selection': 'selected',
                     'repositories': [{'id': i} for i in ids]}
            reply.update(self.widen)
        else:
            reply = {'repositories': [{'id': i, 'full_name': n} for i, n in self.repos]}
        return io.BytesIO(json.dumps(reply).encode())


BINDING = {'app_id': 11, 'installation_id': 22, 'repository_ids': [101], 'permissions': dict(broker.DEFAULT_PERMISSIONS)}


def test_jwt_is_rs256_signed_by_the_app_key_and_short_lived(key, tmp_path):
    jwt = broker.app_jwt(11, key, now=1_000_000)
    header, claims, signature = jwt.split('.')
    pad = lambda s: base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
    assert json.loads(pad(header))['alg'] == 'RS256'
    assert json.loads(pad(claims)) == {'iat': 999_940, 'exp': 1_000_540, 'iss': '11'}
    public = tmp_path / 'pub.pem'
    subprocess.run(['openssl', 'rsa', '-in', str(key), '-pubout', '-out', str(public)], check=True, capture_output=True)
    (tmp_path / 'sig').write_bytes(pad(signature))
    verify = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(public), '-signature', str(tmp_path / 'sig')],
                            input=f'{header}.{claims}'.encode(), capture_output=True)
    assert verify.returncode == 0


def test_tokens_are_requested_for_exactly_the_bound_repositories_and_permissions(key):
    github = FakeGitHub()
    token = broker.mint(BINDING, key, now=1_000_000, opener=github)
    method, url, auth, body = github.calls[0]
    assert (method, url) == ('POST', 'https://api.github.com/app/installations/22/access_tokens')
    assert auth.startswith('Bearer ey') and body == {'repository_ids': [101], 'permissions': broker.DEFAULT_PERMISSIONS}
    assert token['token'] == TOKEN


@pytest.mark.parametrize('binding_change,message', [
    ({'repository_ids': []}, 'never issued for all repositories'), ({'repository_ids': None}, 'repository ID'),
    ({'permissions': {'administration': 'write'}}, 'not allowed'), ({'permissions': {'contents': 'admin'}}, 'not allowed'),
    ({'installation_id': 0}, 'installation_id')])
def test_bindings_that_would_widen_access_are_refused(key, binding_change, message):
    with pytest.raises(ValueError, match=message):
        broker.mint({**BINDING, **binding_change}, key, opener=FakeGitHub())


@pytest.mark.parametrize('widen,message', [
    ({'repository_selection': 'all'}, 'all repositories'), ({'repositories': [{'id': 101}, {'id': 999}]}, 'outside the binding'),
    ({'permissions': {'metadata': 'read', 'contents': 'write', 'pull_requests': 'write', 'administration': 'write'}}, 'wider'),
    ({'permissions': {'metadata': 'write'}}, 'wider')])
def test_a_token_wider_than_requested_is_discarded(key, widen, message):
    """Mandatory regression 13: never hand out a token that can reach more than the binding allows."""
    with pytest.raises(ValueError, match=message):
        broker.mint(BINDING, key, opener=FakeGitHub(widen=widen))


def test_cache_reuses_a_token_until_five_minutes_before_expiry(key):
    github = FakeGitHub(); now = [0.0]
    expires = broker.datetime.datetime(2030, 1, 1, 1, tzinfo=broker.datetime.timezone.utc).timestamp()
    cache = broker.Cache(BINDING, key, opener=github, clock=lambda: now[0])
    now[0] = expires - 3600; cache.get(); cache.get()
    assert github.minted == 1
    now[0] = expires - 299; cache.get()
    assert github.minted == 2


def test_broker_serves_only_the_token_and_never_echoes_it_in_errors(key, tmp_path, monkeypatch, capsys):
    github = FakeGitHub(); state = {'fail': False}
    def opener(req, timeout=None):
        if state['fail']: raise OSError('unreachable ' + TOKEN)  # even an error mentioning the token
        return github(req, timeout)
    monkeypatch.setattr(broker.urllib.request, 'urlopen', opener)
    (tmp_path / 'binding.json').write_text(json.dumps(BINDING))
    server_box, started = {}, threading.Event()
    real = broker.ThreadingHTTPServer
    class Capture(real):
        def __init__(self, *a, **k):
            super().__init__(('127.0.0.1', 0), *a[1:], **k); server_box['s'] = self; started.set()
    monkeypatch.setattr(broker, 'ThreadingHTTPServer', Capture)
    def run_serve():
        try:
            broker.serve(tmp_path / 'binding.json', key, clients={'127.0.0.1'})
        finally:
            started.set()
    thread = threading.Thread(target=run_serve, daemon=True); thread.start()
    assert started.wait(10) and 's' in server_box, 'the broker did not start'
    port = server_box['s'].server_address[1]
    get = lambda path: urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f'http://127.0.0.1:{port}{path}', timeout=5)
    assert json.loads(get('/token').read())['token'] == TOKEN
    with pytest.raises(urllib.error.HTTPError) as missing:
        get('/token?repo=other/repo&permissions=admin')  # nothing the agent sends widens the token
    assert missing.value.code == 404
    info = json.loads(get('/info').read())  # the binding was read at start-up
    assert set(info) == {'repositories', 'assignee'} and TOKEN not in json.dumps(info)
    state['fail'] = True
    monkeypatch.setattr(broker, 'REFRESH_MARGIN', 10**12)  # force a refresh that fails
    with pytest.raises(urllib.error.HTTPError) as failed:
        get('/token')
    body = failed.value.read().decode()
    assert failed.value.code == 502 and TOKEN not in body and body == '{"error": "OSError"}'
    server_box['s'].shutdown()
    out = capsys.readouterr()
    assert TOKEN not in out.out + out.err
    assert_no_saved_token(tmp_path, Path.home())


def test_broker_answers_only_its_agent(key, tmp_path, monkeypatch):
    """Another container that can route to the broker gets no token, and no answer at all.
    The broker won't start without the agent's address."""
    monkeypatch.setattr(broker.urllib.request, 'urlopen', FakeGitHub())
    (tmp_path / 'binding.json').write_text(json.dumps(BINDING))
    server_box, started = {}, threading.Event()
    class Capture(broker.ThreadingHTTPServer):
        def __init__(self, *a, **k):
            super().__init__(('127.0.0.1', 0), *a[1:], **k); server_box['s'] = self; started.set()
    monkeypatch.setattr(broker, 'ThreadingHTTPServer', Capture)
    def run_serve():
        try:
            broker.serve(tmp_path / 'binding.json', key, clients={'10.89.0.254'})
        finally:
            started.set()
    thread = threading.Thread(target=run_serve, daemon=True)
    thread.start()
    assert started.wait(10) and 's' in server_box and thread.is_alive(), 'the broker did not start'
    port = server_box['s'].server_address[1]
    for path in ('/token', '/info'):
        with pytest.raises((urllib.error.URLError, ConnectionError, http.client.HTTPException)):
            urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f'http://127.0.0.1:{port}{path}', timeout=5)
    server_box['s'].shutdown()
    started_cli = subprocess.run([sys.executable, '-I', str(ROOT / 'containers/github_broker.py'), 'serve'],
                                 capture_output=True, text=True, timeout=30)
    assert started_cli.returncode == 2 and '--client' in started_cli.stderr



def test_a_client_that_stops_sending_is_dropped(key, tmp_path, monkeypatch):
    """A connection that never finishes its request is closed after the request timeout, so the agent can't hold
    the broker's handlers (at most MAX_HANDLERS) until real GitHub requests fail."""
    monkeypatch.setattr(broker.urllib.request, 'urlopen', FakeGitHub())
    monkeypatch.setattr(broker, 'REQUEST_TIMEOUT', 0.1)
    (tmp_path / 'binding.json').write_text(json.dumps(BINDING))
    server_box, started = {}, threading.Event()
    class Capture(broker.ThreadingHTTPServer):
        def __init__(self, *a, **k):
            super().__init__(('127.0.0.1', 0), *a[1:], **k); server_box['s'] = self; started.set()
    monkeypatch.setattr(broker, 'ThreadingHTTPServer', Capture)
    def run_serve():
        try:
            broker.serve(tmp_path / 'binding.json', key, clients={'127.0.0.1'})
        finally:
            started.set()
    thread = threading.Thread(target=run_serve, daemon=True)
    thread.start()
    assert started.wait(10) and 's' in server_box and thread.is_alive(), 'the broker did not start'
    try:
        with socket.create_connection(server_box['s'].server_address, timeout=5) as stalled:
            stalled.sendall(b'GET /info HTTP/1.1\r\n')  # and never the rest
            start = time.monotonic()
            assert stalled.recv(1024) == b'' and time.monotonic() - start < 3  # closed by the broker
        reply = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
            f'http://127.0.0.1:{server_box["s"].server_address[1]}/info', timeout=5)
        assert reply.status == 200  # still serving
    finally:
        server_box['s'].shutdown()


def test_the_broker_runs_at_most_max_handlers_at_once(key, tmp_path, monkeypatch):
    """With every handler held by a stalled client, a real request waits for a slot instead of starting another
    thread, and is served as soon as a stalled client goes away."""
    monkeypatch.setattr(broker.urllib.request, 'urlopen', FakeGitHub())
    monkeypatch.setattr(broker, 'REQUEST_TIMEOUT', 30)  # long enough that only closing them frees the slots
    monkeypatch.setattr(broker, 'MAX_HANDLERS', 2)
    (tmp_path / 'binding.json').write_text(json.dumps(BINDING))
    server_box, started = {}, threading.Event()
    class Capture(broker.ThreadingHTTPServer):
        def __init__(self, *a, **k):
            super().__init__(('127.0.0.1', 0), *a[1:], **k); server_box['s'] = self; started.set()
    monkeypatch.setattr(broker, 'ThreadingHTTPServer', Capture)
    def run_serve():
        try:
            broker.serve(tmp_path / 'binding.json', key, clients={'127.0.0.1'})
        finally:
            started.set()
    threading.Thread(target=run_serve, daemon=True).start()
    assert started.wait(10) and 's' in server_box, 'the broker did not start'
    server, served = server_box['s'], threading.Event()
    slots_full, waiting = threading.Event(), threading.Event()
    acquire_lock, acquired = threading.Lock(), 0
    real_acquire = server.slots.acquire

    def probe_acquire(blocking=True, timeout=None):
        nonlocal acquired
        if blocking and timeout is None:
            if not real_acquire(blocking=False):
                waiting.set()
                got = real_acquire()
            else:
                got = True
        else:
            got = real_acquire(blocking, timeout) if timeout is not None else real_acquire(blocking)
        if got:
            with acquire_lock:
                acquired += 1
                if acquired >= broker.MAX_HANDLERS:
                    slots_full.set()
        return got

    monkeypatch.setattr(server.slots, 'acquire', probe_acquire)
    stalled = [socket.create_connection(server.server_address, timeout=5) for _ in range(2)]
    try:
        for s in stalled:
            s.sendall(b'GET /info HTTP/1.1\r\n')
        assert slots_full.wait(10), 'the stalled clients never got handlers'
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        threading.Thread(target=lambda: opener.open(f'http://127.0.0.1:{server.server_address[1]}/info',
                                                    timeout=10).status == 200 and served.set(), daemon=True).start()
        assert waiting.wait(5), 'the third request never waited for a slot'
        assert not served.is_set(), 'a third handler ran'
        stalled[0].close()
        assert served.wait(5), 'the request was never served once a slot was free'
    finally:
        for s in stalled:
            s.close()
        server.shutdown()

def test_bind_resolves_names_through_the_installation_and_stores_ids_host_side(key, project, monkeypatch):
    broker.configure(11, 22, key)
    github = FakeGitHub(repos=[(101, 'Owner/App'), (102, 'owner/other')])
    monkeypatch.setattr(broker, 'request', lambda m, u, t, b=None, o=None: json.loads(github(type('R', (), {
        'data': json.dumps(b).encode() if b is not None else None, 'full_url': u, 'get_method': lambda s=None: m,
        'headers': {'Authorization': f'Bearer {t}'}})()).read()))
    binding = broker.bind(project, ['owner/app'], ['issues=write'], 'example-user')
    assert binding['repository_ids'] == [101] and binding['permissions']['issues'] == 'write' and binding['assignee'] == 'example-user'
    path = broker.binding_path(project)
    assert path.is_relative_to(broker.state_dir()) and oct(path.stat().st_mode)[-3:] == '600'
    assert oct((broker.state_dir() / 'app.pem').stat().st_mode)[-3:] == '600'
    with pytest.raises(ValueError, match='cannot see owner/missing'):
        broker.bind(project, ['owner/missing'])
    with pytest.raises(ValueError, match='not allowed'):
        broker.bind(project, ['owner/app'], ['administration=write'])
    broker.off(project)
    assert broker.binding_for(project) is None


def test_no_container_can_mount_the_key_or_bindings(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    launcher = load('launcher')
    broker.state_dir().mkdir(parents=True)
    with pytest.raises(ValueError, match="overlaps Jail's host-only state"):
        launcher.workspace(broker.state_dir())


def test_broker_folder_holds_only_this_projects_key_and_binding(key, project, tmp_path, monkeypatch):
    broker.configure(11, 22, key)
    assert broker.broker_dir(project, tmp_path / 'state') is None  # no binding: no broker
    broker.binding_path(project).parent.mkdir(parents=True)
    broker.write_private(broker.binding_path(project), json.dumps({**BINDING, 'project': str(project)}))
    folder = broker.broker_dir(project, tmp_path / 'state')
    assert sorted(p.name for p in folder.iterdir()) == ['app.pem', 'binding.json']


def hosts_file(tmp_path, entry):
    path = tmp_path / 'hosts'; path.write_text('127.0.0.1 localhost\n' + entry); return str(path)


def test_without_the_broker_git_and_gh_use_the_ordinary_login(tmp_path, monkeypatch):
    monkeypatch.setattr(client, 'token', lambda *a, **k: pytest.fail('no broker, no request'))
    out = io.StringIO()
    monkeypatch.setattr(sys, 'stdin', io.StringIO('protocol=https\nhost=github.com\n')); monkeypatch.setattr(sys, 'stdout', out)
    assert client.main(['get'], hosts_file(tmp_path, '')) == 0 and out.getvalue() == ''
    seen = {}
    monkeypatch.setattr(client.os, 'execve', lambda path, argv, env: seen.update(path=path, argv=argv, env=env))
    monkeypatch.delenv('GH_TOKEN', raising=False)
    client.main(['gh', 'pr', 'list'], hosts_file(tmp_path, ''))
    assert seen['argv'] == ['/usr/bin/gh', 'pr', 'list'] and 'GH_TOKEN' not in seen['env']


def test_with_the_broker_git_gets_the_token_for_github_only_and_gh_gets_it_per_process(tmp_path, monkeypatch):
    hosts = hosts_file(tmp_path, '10.89.0.9 jail-github-broker\n')
    monkeypatch.setattr(client, 'token', lambda address, opener=None: TOKEN if address == '10.89.0.9' else pytest.fail(address))
    for stdin, expected in (('protocol=https\nhost=github.com\n', f'username=x-access-token\npassword={TOKEN}\n'),
                            ('protocol=https\nhost=gitlab.com\n', ''), ('protocol=http\nhost=github.com\n', '')):
        out = io.StringIO()
        monkeypatch.setattr(sys, 'stdin', io.StringIO(stdin)); monkeypatch.setattr(sys, 'stdout', out)
        assert client.main(['get'], hosts) == 0 and out.getvalue() == expected
    for action in ('store', 'erase'):
        assert client.main([action], hosts) == 0
    seen = {}
    monkeypatch.setattr(client.os, 'execve', lambda path, argv, env: seen.update(env=env))
    client.main(['gh', 'auth', 'status'], hosts)
    assert seen['env']['GH_TOKEN'] == TOKEN and 'GH_TOKEN' not in client.os.environ
    assert_no_saved_token(tmp_path, Path.home())


@pytest.mark.parametrize('padding', [0, 65532])
def test_token_persistence_check_reads_file_contents(tmp_path, padding):
    content = json.dumps({'credential': TOKEN})
    (tmp_path / 'auth.json').write_text(' ' * max(0, padding - content.index(TOKEN)) + content)
    with pytest.raises(AssertionError, match='token was saved in .*auth.json'):
        assert_no_saved_token(tmp_path)


def test_unavailable_broker_fails_gh_clearly_instead_of_using_another_credential(tmp_path, monkeypatch, capsys):
    hosts = hosts_file(tmp_path, '10.89.0.9 jail-github-broker\n')
    def down(*a, **k): raise OSError('refused')
    monkeypatch.setattr(client, 'token', down)
    monkeypatch.setattr(client.os, 'execve', lambda *a: pytest.fail('must not run gh'))
    assert client.main(['gh', 'pr', 'list'], hosts) == 1
    assert 'jail github status' in capsys.readouterr().err


def test_image_routes_gh_and_git_through_the_client():
    containerfile = (ROOT / 'containers/Containerfile').read_text()
    assert 'ln -s /opt/agent-environment/gh-wrapper /usr/local/bin/gh' in containerfile
    assert "credential.https://github.com.helper' '!/opt/venv/bin/python -I /opt/agent-environment/github_client.py'" in containerfile


def test_project_container_starts_the_broker_only_when_bound_and_off_removes_the_key(key, project, tmp_path, monkeypatch, fake_engine):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    env = load('jail_env')
    monkeypatch.setitem(sys.modules, 'github_broker', broker)
    base = tmp_path / 'state/abc'; base.mkdir(parents=True)
    assert env.start_github_broker(project, base, 'net', ['--read-only'], egress='out', client='10.89.0.254') is None and fake_engine.calls == []
    broker.configure(11, 22, key)
    broker.binding_path(project).parent.mkdir(parents=True)
    broker.write_private(broker.binding_path(project), json.dumps({**BINDING, 'project': str(project)}))
    fake_engine.reply(stdout=json.dumps([{'NetworkSettings': {'Networks': {'net': {'IPAddress': '10.89.0.9'}}}}]))
    assert env.start_github_broker(project, base, 'net', ['--read-only'], egress='out', client='10.89.0.254') == '10.89.0.9'
    run = fake_engine.calls[0]
    # The project's own way out, not Podman's shared default network, and only the agent's address is served.
    assert '--network=out' in run and '--network=bridge' not in run and run[-3:] == ['serve', '--client', '10.89.0.254']
    assert run[:2] == ['podman', 'run'] and {'--userns=keep-id', '--http-proxy=false'} <= set(run) and '--read-only' in run and '--memory=128m' in run
    assert any(w.endswith('dst=/run/jail-github,ro') for w in run)
    broker.off(project)
    assert env.start_github_broker(project, base, 'net', [], egress='out', client='10.89.0.254') is None and not (base / 'github').exists()


def test_with_the_broker_git_asks_it_even_after_github_login_cleared_the_image_helper(tmp_path):
    """github-login's `gh auth setup-git` writes an empty helper into ~/.gitconfig, which clears the image's
    system broker helper, then its own, which has nothing once broker mode hides the saved sign-in. The
    command-scope settings every session gets put the broker's helper back, last. Real git, synthetic config."""
    client = load('github_client')
    helper = tmp_path / 'broker-helper'
    helper.write_text('#!/bin/sh\necho username=x-access-token\necho password=from-broker\n')
    helper.chmod(0o755)
    system, user = tmp_path / 'gitconfig-system', tmp_path / 'gitconfig'
    system.write_text(f'[credential "https://github.com"]\n\thelper = !{helper}\n')
    user.write_text('[credential "https://github.com"]\n\thelper = \n\thelper = !/bin/false\n')  # as gh writes it
    env = {'PATH': os.environ['PATH'], 'HOME': str(tmp_path), 'GIT_CONFIG_SYSTEM': str(system),
           'GIT_CONFIG_GLOBAL': str(user), 'GIT_TERMINAL_PROMPT': '0'}

    def fill(e):
        return subprocess.run(['git', 'credential', 'fill'], input='protocol=https\nhost=github.com\n\n',
                              capture_output=True, text=True, env=e)
    assert fill(env).returncode != 0  # the saved reset wins: no credential
    hosts = hosts_file(tmp_path, '10.89.0.9 jail-github-broker\n')
    got = fill({**env, **client.git_env(env, hosts=hosts, helper=f'!{helper}')})
    assert got.returncode == 0 and 'password=from-broker' in got.stdout
    extra = {**env, 'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'user.name', 'GIT_CONFIG_VALUE_0': 'x'}
    assert client.git_env(extra, hosts=hosts)['GIT_CONFIG_KEY_1'] == client.HELPER_KEY  # appended, not replaced
    assert client.git_env(env, hosts=hosts_file(tmp_path, '127.0.0.1 localhost\n')) == {}  # no broker: nothing
