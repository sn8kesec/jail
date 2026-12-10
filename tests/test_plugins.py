"""jail plugin: what a source may hold, what approval is bound to, and what reaches a container. Offline: Git fetches go
to a bare repository in a temporary folder or to a server on loopback, through settings only a test can replace."""
import http.server
import importlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy', 'images',
           'hosttools', 'github_broker', 'session', 'plugins', 'native_plugins', 'doctor')
URL = 'https://git.example.com/acme/hello'
BASE = {'bin/hello': '#!/bin/sh\necho hello\n'}


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    names = [n for n in MODULES if n != 'hosttools']  # conftest patched that one
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    modules = SimpleNamespace(**{n: importlib.import_module(n) for n in MODULES})
    yield modules
    if state().is_dir() and not state().is_symlink():
        modules.install.lock_tree(state(), True)  # so pytest can remove it
    for n in names:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def manifest(name='hello', commands='hello = "bin/hello"', extra=''):
    return (f'schema = 1\nname = "{name}"\nversion = "1.0"\ndescription = "Says hello"\n'
            f'[commands]\n{commands}\n{extra}')


def folder(path, files=BASE, **kw):
    path.mkdir(parents=True, exist_ok=True)
    for name, text in {'jail-plugin.toml': manifest(**kw), **files}.items():
        file = path / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(text if isinstance(text, bytes) else text.encode())
    return path


def configure(text=''):
    path = Path.home() / '.config/jail/config.toml'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('version = 1\n' + text)


def state(*parts):
    return Path.home().joinpath('.local/share/jail/plugins', *parts)


def record():
    path = state('active.json')
    return json.loads(path.read_text())['plugins'] if path.exists() else {}


def result(code=0, out='', err=''):
    return subprocess.CompletedProcess([], code, stdout=out, stderr=err)


@pytest.fixture
def host(jail, monkeypatch):
    """The commands with a fake engine and answers: every container run is recorded, and none is made."""
    world = SimpleNamespace(answers=[], asked=[], runs=[], has=set(), check=result(), on_ask=lambda: None)

    def docker(*args, **kw):
        if args[:1] != ('run',):
            return result()
        world.runs.append(args)
        if jail.plugins.PROBE not in args:
            return world.check
        want = json.loads(args[-1])
        return result(out=json.dumps({k: [n for n in want[k] if n in world.has] for k in ('commands', 'requires')}))

    def approve(question):
        world.asked.append(question)
        world.on_ask()
        return world.answers.pop(0)

    monkeypatch.setattr(jail.podman, 'docker', docker)
    world.real_bounded = jail.plugins.bounded
    monkeypatch.setattr(jail.plugins, 'bounded', lambda backend, *words: docker(*words))
    monkeypatch.setattr(jail.jail_env, 'ensure_engine', lambda: None)
    monkeypatch.setattr(jail.jail_env, 'controller_image', lambda: 'sha256:image')
    world.real_approve = jail.plugins.approve
    monkeypatch.setattr(jail.plugins, 'approve', approve)

    def run(*words, yes=True):
        world.answers = [yes] * 3
        monkeypatch.setattr(sys, 'argv', ['jail', 'plugin', *map(str, words)])
        return jail.launcher.main()
    world.run = run
    return world


def add(host, path, **kw):
    assert host.run('add', path, **kw) == 0


def stored_text(name='hello', path='bin/hello'):
    return state('store', record()[name]['digest'], path).read_text()


@pytest.mark.parametrize(('provider', 'words', 'native'), [
    ('claude', ['marketplace', 'add', './team skills'], ['marketplace', 'add', './team skills']),
    ('codex', ['marketplace', 'add', 'owner/repo'], ['marketplace', 'add', 'owner/repo']),
    ('claude', ['marketplace', 'update'], ['marketplace', 'update']),
    ('codex', ['marketplace', 'update', 'team'], ['marketplace', 'upgrade', 'team']),
    ('claude', ['install', 'notes@team'], ['install', '--scope', 'user', 'notes@team']),
    ('codex', ['install', 'notes@team'], ['add', 'notes@team']),
    ('claude', ['update', 'notes@team'], ['update', '--scope', 'user', 'notes@team']),
    ('claude', ['remove', 'notes@team'], ['remove', '--scope', 'user', 'notes@team']),
    ('codex', ['remove', 'notes@team'], ['remove', 'notes@team']),
    ('claude', ['list', '--available'], ['list', '--json', '--available']),
    ('codex', ['list'], ['list', '--json']),
    ('codex', ['list', '--available'], ['list', '--json', '--available']),
])
def test_native_plugins_use_the_profile_and_the_images_cli(jail, host, monkeypatch, tmp_path, provider, words, native):
    project = tmp_path / 'project'
    project.mkdir()
    identity = object()
    monkeypatch.setattr(jail.native_plugins, 'checked_workspace', lambda path: (Path(path), identity))

    def run(tool, path, *, arguments, profile, project_identity):
        assert tool == 'exec'
        assert path == project
        assert profile == 'work'
        assert project_identity is identity
        assert os.environ['JAIL_PODMAN_CONNECTION'] == 'work-engine'
        assert arguments == [*jail.session.PINNED[provider], 'plugin', *native]
        return 9

    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', '')
    monkeypatch.setattr(jail.jail_env, 'run', run)
    assert host.run('native', provider, *words, '--project', project, '--profile', 'work',
                    '--connection', 'work-engine') == 9


def test_native_plugin_flags_are_not_forwarded(jail, host, monkeypatch):
    monkeypatch.setattr(jail.jail_env, 'run', pytest.fail)
    with pytest.raises(SystemExit) as exc:
        host.run('native', 'claude', 'install', 'notes@team', '--', '--yes')
    assert exc.value.code == 2


# ---- The manifest --------------------------------------------------------------------------------------

@pytest.mark.parametrize('text, message', [
    ('schema = 2', 'schema must be 1'),
    ('schema = true', 'schema must be 1'),
    ('a = ' + '[' * 5000, 'not valid TOML'),
    (manifest(extra='[install]\nrun = "x"'), 'unknown setting the top level: install'),
    (manifest(extra='[network]\nallow = ["a.example.com"]'), r'unknown setting \[network\] allow'),
    (manifest(extra='[check]\nscript = "x"'), r'unknown setting \[check\] script'),
    (manifest(name='Hello'), 'name must be'),
    (manifest(name='../x'), 'name must be'),
    (manifest().replace('"1.0"', '"1\\u001b[2J"'), 'version must be one line'),
    (manifest().replace('"Says hello"', '"a\\nb"'), 'description must be one line'),
    (manifest(commands=''), 'at least one command'),
    (manifest(commands='"a/b" = "bin/hello"'), 'not a command name'),
    (manifest(commands='Hello = "bin/hello"'), 'not a command name'),
    (manifest(commands='hello = "/bin/hello"'), 'not a path a plugin can have'),
    (manifest(commands='hello = "../hello"'), 'not a path a plugin can have'),
    (manifest(commands='hello = "bin/../hello"'), 'not a path a plugin can have'),
    (manifest(commands='hello = ".GIT/hooks"'), 'not a path a plugin can have'),
    (manifest(commands='hello = 1'), 'not a path a plugin can have'),
    (manifest(commands='hello = "' + 'a/' * 10 + 'b"'), 'not a path a plugin can have'),
    (manifest(extra='[files]\ninclude = ["../x"]'), 'not a path a plugin can have'),
    (manifest(extra='[files]\ninclude = "lib"'), 'include must be a list'),
    (manifest(extra='[network]\nhosts = ["127.0.0.1"]'), 'hosts must be a list'),
    (manifest(extra='[environment]\nvariables = ["A B"]'), 'variables must be a list'),
    (manifest(extra='[check]\ncommand = ["sh", "-c", "x"]'), 'must start with one of the commands'),
    (manifest(extra='[check]\ncommand = ["hello", "\\u001b"]'), 'must be a list of words'),
    ('schema = [', 'not valid TOML'),
])
def test_a_bad_manifest_is_refused(jail, text, message):
    with pytest.raises(ValueError, match=message):
        jail.plugins.parse(text.encode())


@pytest.mark.parametrize('command', ['claude', 'codex', 'git', 'gh', 't3', 'jail', 'python', 'python3.12', 'pip3', 'sh',
                                     'bash', 'node', 'agy', 'agent', 'copilot', 'grok', 'git-lfs', 'jail-x', 'ssh', 'env'])
def test_a_reserved_command_is_refused_whatever_the_image_has(jail, command):
    with pytest.raises(ValueError, match='reserved name'):
        jail.plugins.parse(manifest(commands=f'"{command}" = "bin/hello"').encode())


def test_a_command_the_image_has_is_refused(host, tmp_path):
    host.has = {'hello'}
    with pytest.raises(ValueError, match='the image already has hello'):
        host.run('add', folder(tmp_path / 'p'))
    assert not host.asked and not record()


# ---- What a folder may hold ----------------------------------------------------------------------------

def special(path, kind):
    path.parent.mkdir(parents=True, exist_ok=True)
    other = path.parent.parent / 'other'
    other.write_text('outside')
    if kind == 'link':
        path.symlink_to(other)
    elif kind == 'hard link':
        os.link(other, path)
    elif kind == 'fifo':
        os.mkfifo(path)
    elif kind == 'socket':
        here = os.getcwd()
        os.chdir(path.parent)  # a socket's path is short
        try:
            socket.socket(socket.AF_UNIX).bind(path.name)
        finally:
            os.chdir(here)
    else:
        path.write_text('x')
        path.chmod({'setuid': 0o4755, 'setgid': 0o2755, 'sticky': 0o1755}[kind])


@pytest.mark.parametrize('kind, message', [
    ('link', 'is a link'), ('hard link', 'is a hard link'), ('fifo', 'not a regular file'), ('socket', 'not a regular file'),
    ('setuid', 'setuid'), ('setgid', 'setuid'), ('sticky', 'setuid'),
])
@pytest.mark.parametrize('where', ['bin/hello', 'lib/data'])
def test_only_regular_files_are_taken(jail, tmp_path, kind, message, where):
    path = folder(tmp_path / 'p', {'bin/hello': 'x'}, extra='[files]\ninclude = ["lib"]')
    (path / 'lib').mkdir()
    (path / where).unlink(missing_ok=True)
    special(path / where, kind)
    with pytest.raises(ValueError, match=message):
        jail.plugins.collect(jail.plugins.Folder(path))


def test_a_file_swapped_after_it_was_listed_is_refused(jail, tmp_path):
    source = jail.plugins.Folder(folder(tmp_path / 'p'))
    (tmp_path / 'secret').write_text('secret')
    source.entries('bin')
    (tmp_path / 'p/bin/hello').unlink()
    (tmp_path / 'p/bin/hello').symlink_to(tmp_path / 'secret')
    with pytest.raises(ValueError, match='is a link'):
        source.read('bin', 'hello', 100)
    (tmp_path / 'p/bin/hello').unlink()
    os.mkfifo(tmp_path / 'p/bin/hello')
    with pytest.raises(ValueError, match='not a regular file'):  # and it never blocks on one
        source.read('bin', 'hello', 100)


def test_a_linked_folder_on_the_way_is_refused(jail, tmp_path):
    path = folder(tmp_path / 'p', {}, commands='hello = "bin/hello"')
    (tmp_path / 'other').mkdir()
    (tmp_path / 'other/hello').write_text('x')
    (path / 'bin').symlink_to(tmp_path / 'other')
    with pytest.raises(ValueError, match='bin is a link'):
        jail.plugins.collect(jail.plugins.Folder(path))
    with pytest.raises(ValueError, match='must be a real directory'):
        jail.plugins.Folder(path).read('bin', 'hello', 100)


def test_the_manifest_itself_may_not_be_a_link_or_too_large(jail, tmp_path, monkeypatch):
    path = folder(tmp_path / 'p')
    monkeypatch.setattr(jail.plugins, 'MAX_MANIFEST', 20)
    with pytest.raises(ValueError, match='jail-plugin.toml is larger'):
        jail.plugins.collect(jail.plugins.Folder(path))
    (path / 'jail-plugin.toml').rename(path / 'real.toml')
    (path / 'jail-plugin.toml').symlink_to('real.toml')
    with pytest.raises(ValueError, match='jail-plugin.toml is a link'):
        jail.plugins.collect(jail.plugins.Folder(path))


@pytest.mark.parametrize('limit, value, message', [
    ('MAX_FILE', 1000, 'lib/a is larger'), ('MAX_TOTAL', 2000, 'the plugin is larger'), ('MAX_FILES', 3, 'more than 3 files'),
])
def test_limits(jail, tmp_path, monkeypatch, limit, value, message):
    files = {**BASE, 'lib/a': 'a' * 1500, 'lib/b': 'b' * 1500}
    path = folder(tmp_path / 'p', files, extra='[files]\ninclude = ["lib"]')
    monkeypatch.setattr(jail.plugins, limit, value)
    with pytest.raises(ValueError, match=message):
        jail.plugins.collect(jail.plugins.Folder(path))


def test_names_that_differ_only_in_case_and_odd_names_are_refused(jail):
    class Source:
        def __init__(self, names):
            self.names = names

        def entries(self, rel):
            here = {'.': {'jail-plugin.toml': 'file', 'lib': 'folder', 'x': 'file'}, 'lib': dict.fromkeys(self.names, 'file')}
            return {n: jail.plugins.Entry(k) for n, k in here[rel].items()}

        def read(self, rel, name, limit):
            return manifest(commands='x = "x"', extra='[files]\ninclude = ["lib"]').encode()

    with pytest.raises(ValueError, match='differ only in case'):
        jail.plugins.collect(Source(['Read', 'read']))
    for name in ('..', '.git', 'a\x1b[2J', 'a\\b', 'é', '-x', 'a b', 'a\nb'):
        with pytest.raises(ValueError, match='not a path a plugin can have'):
            jail.plugins.collect(Source([name]))
    assert set(jail.plugins.collect(Source(['ok']))[1]) == {'jail-plugin.toml', 'x', 'lib/ok'}


def test_only_what_the_manifest_names_is_taken(host, tmp_path):
    path = folder(tmp_path / 'p', {**BASE, 'lib/a.py': 'a', 'notes': 'n'}, extra='[files]\ninclude = ["lib"]')
    (path / 'link').symlink_to('/etc/passwd')
    add(host, path)
    kept = state('store', record()['hello']['digest'])
    assert sorted(str(p.relative_to(kept)) for p in kept.rglob('*') if p.is_file()) == [
        'bin/hello', 'jail-plugin.toml', 'lib/a.py']


def test_jails_own_state_and_credentials_are_never_a_source(host, jail, tmp_path):
    inside = folder(Path.home() / '.config/jail/plugin')
    with pytest.raises(ValueError, match="overlaps Jail's host-only state"):
        host.run('add', inside)
    with pytest.raises(ValueError, match="overlaps Jail's host-only state"):
        host.run('add', folder(Path.home()))
    with pytest.raises(ValueError, match='credential folder'):
        host.run('add', folder(Path.home() / '.ssh/plugin'))
    path = folder(tmp_path / 'p', {**BASE, 'lib/.ssh/id_rsa': 'key'}, extra='[files]\ninclude = ["lib"]')
    with pytest.raises(ValueError, match='credential file or folder'):
        host.run('add', path)
    assert not record()


# ---- Git -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize('url', [
    'http://github.com/a/b', 'ssh://git@github.com/a/b', 'git@github.com:a/b', 'git://github.com/a/b', 'file:///tmp/x',
    'ext::sh -c id', 'https://user:pass@github.com/a/b', 'https://token@github.com/a/b', 'https://github.com:8443/a/b',
    'https://github.com/a/b?x=1', 'https://github.com/a/b#x', 'https://127.0.0.1/a/b', 'https://localhost/a', 'https://github.com',
    'https://GitHub.com/a/b', 'https://github.com/a b', 'https://github.com/a\\b', 'https://github.com/a\nb', 'https:///a/b',
    'https://[::1]/a',
])
def test_every_other_address_is_refused_before_git_runs(host, jail, monkeypatch, url):
    monkeypatch.setattr(jail.plugins.subprocess, 'Popen', lambda *a, **k: pytest.fail('ran Git'))
    with pytest.raises(ValueError, match='https:// Git address|is not a folder'):
        host.run('add', url)


@pytest.mark.parametrize('ref', ['main', 'HEAD', 'v1.0', 'a' * 39, '--upload-pack=x', 'A' * 40])
def test_a_ref_is_a_full_commit(host, jail, monkeypatch, ref):
    monkeypatch.setattr(jail.plugins.subprocess, 'Popen', lambda *a, **k: pytest.fail('ran Git'))
    with pytest.raises(ValueError, match='full 40-character commit'):
        host.run('add', URL, f'--ref={ref}')


def git(repo, *words):
    env = {**os.environ, 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@t',
           'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@t'}
    return subprocess.run(['git', '-C', str(repo), *words], env=env, check=True, capture_output=True, text=True).stdout.strip()


def commit(repo):
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '--allow-empty', '-m', 'x')
    return git(repo, 'rev-parse', 'HEAD')


@pytest.fixture
def served(jail, monkeypatch, tmp_path):
    """URL stands for a repository in a temporary folder."""
    repo = folder(tmp_path / 'repo')
    git(repo, 'init', '-q')
    git(repo, 'config', 'uploadpack.allowAnySHA1InWant', 'true')
    monkeypatch.setattr(jail.plugins, 'GIT_PROTOCOLS', 'file')
    monkeypatch.setattr(jail.plugins, 'GIT_SETTINGS', (*jail.plugins.GIT_SETTINGS, f'url.file://{repo}.insteadOf={URL}'))
    return repo


def test_git_itself_refuses_every_transport_but_https(jail, tmp_path):
    repo = folder(tmp_path / 'repo')
    git(repo, 'init', '-q')
    commit(repo)
    for n, url in enumerate((f'file://{repo}', str(repo), 'http://127.0.0.1:9/a', 'ext::true', 'ssh://127.0.0.1:9/a')):
        (tmp_path / str(n)).mkdir()
        with pytest.raises(jail.plugins.GitFailed, match='not allowed'):
            jail.plugins.Commit(url, None, '', tmp_path / str(n))
    assert jail.plugins.GIT_PROTOCOLS == 'https'


def test_a_git_source_is_pinned_to_the_commit_that_was_shown(host, served, capsys):
    first = commit(served)
    add(host, URL)
    assert record()['hello']['source'] == {'kind': 'git', 'url': URL, 'commit': first, 'path': ''}
    assert first in capsys.readouterr().err
    (served / 'bin/hello').write_text('second')
    commit(served)
    assert stored_text() == BASE['bin/hello']
    assert host.run('remove', 'hello') == 0
    assert host.run('add', URL, '--ref', first) == 0 and stored_text() == BASE['bin/hello']


def test_a_plugin_in_a_folder_of_the_repository(host, served):
    folder(served / 'tools/greet', {'run': 'x'}, name='greet', commands='greet = "run"')
    commit(served)
    assert host.run('add', URL, '--path', 'tools/greet') == 0
    assert record()['greet']['source']['path'] == 'tools/greet'
    with pytest.raises(ValueError, match='not a path a plugin can have'):
        host.run('add', URL, '--path', '../x')
    with pytest.raises(ValueError, match='git ls-tree failed'):
        host.run('add', URL, '--path', 'missing')


def test_git_objects_are_read_as_committed_with_no_filter_hook_submodule_or_link(host, jail, served, tmp_path):
    marker = tmp_path / 'ran'
    (served / '.gitattributes').write_text('* filter=evil\n')
    git(served, 'config', 'filter.evil.smudge', f'touch {marker}')
    commit(served)
    add(host, URL)
    assert stored_text() == BASE['bin/hello'] and not marker.exists()
    assert host.run('remove', 'hello') == 0
    (served / 'bin/hello').unlink()
    (served / 'bin/hello').symlink_to('/etc/passwd')
    commit(served)
    with pytest.raises(ValueError, match='bin/hello is a link'):
        host.run('add', URL)
    git(served, 'rm', '-q', '--cached', 'bin/hello')
    git(served, 'update-index', '--add', '--cacheinfo', '160000,' + '1' * 40 + ',bin/hello')
    git(served, 'commit', '-q', '-m', 'x')
    with pytest.raises(ValueError, match='bin/hello is a submodule'):
        host.run('add', URL)


def test_git_gets_none_of_the_operators_configuration(host, jail, served, monkeypatch, tmp_path):
    commit(served)
    marker = tmp_path / 'ran'
    (Path.home() / '.gitconfig').write_text(f'[core]\n\tfsmonitor = touch {marker}\n[credential]\n\thelper = !touch {marker}\n')
    (Path.home() / '.netrc').write_text('machine git.example.com login u password p\n')
    for name, value in (('GIT_CONFIG_COUNT', '1'), ('GIT_CONFIG_KEY_0', 'credential.helper'), ('GIT_CONFIG_VALUE_0', f'!touch {marker}'),
                        ('GIT_SSH_COMMAND', f'touch {marker}'), ('GIT_ASKPASS', '/bin/echo'), ('GH_TOKEN', 'synthetic')):
        monkeypatch.setenv(name, value)
    seen = []
    real = subprocess.Popen

    def popen(argv, **kw):
        if 'env' in kw and kw.get('start_new_session'):
            seen.append((argv, kw['env']))
        return real(argv, **kw)
    monkeypatch.setattr(jail.plugins.subprocess, 'Popen', popen)
    add(host, URL)
    assert seen and not marker.exists()
    for argv, env in seen:
        assert env['HOME'] != str(Path.home()) and not {'GH_TOKEN', 'GIT_ASKPASS', 'GIT_SSH_COMMAND', 'GIT_CONFIG_COUNT'} & set(env)
        assert (env['GIT_CONFIG_GLOBAL'], env['GIT_CONFIG_NOSYSTEM'], env['GIT_TERMINAL_PROMPT']) == (os.devnull, '1', '0')
        assert 'credential.helper=' in argv and not any('gh auth' in word for word in argv)


def test_an_oversized_or_slow_fetch_is_stopped_and_leaves_nothing(host, jail, served, monkeypatch):
    (served / 'big').write_bytes(os.urandom(3 << 20))
    commit(served)
    monkeypatch.setattr(jail.plugins, 'FETCH_BYTES', 1 << 20)
    with pytest.raises(ValueError, match='is larger than 1 MiB; nothing was kept'):
        host.run('add', URL)
    monkeypatch.setattr(jail.plugins, 'FETCH_BYTES', 100 << 20)
    monkeypatch.setattr(jail.plugins, 'FETCH_SECONDS', -1)
    with pytest.raises(ValueError, match='took longer'):
        host.run('add', URL)
    assert not record() and not list(state().glob('.stage-*'))


def test_a_slow_fetch_is_killed_with_everything_it_started(jail, monkeypatch, tmp_path):
    script, pid = tmp_path / 'git', tmp_path / 'pid'
    script.write_text(f'#!/bin/sh\nsleep 60 &\necho $! > {pid}\nwait\n')
    script.chmod(0o755)
    monkeypatch.setattr(jail.plugins.hosttools, 'find', lambda name: str(script))
    monkeypatch.setattr(jail.plugins, 'FETCH_SECONDS', 1)
    (tmp_path / 'stage').mkdir()
    with pytest.raises(ValueError, match='took longer'):
        jail.plugins.Commit(URL, None, '', tmp_path / 'stage')
    time.sleep(0.2)
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid.read_text()), 0)


def test_a_file_too_large_for_a_plugin_is_never_read_from_git(jail, host, served, monkeypatch):
    (served / 'bin/hello').write_text('x' * 5000)
    commit(served)
    monkeypatch.setattr(jail.plugins, 'MAX_FILE', 4000)
    real = jail.plugins.Commit.run
    monkeypatch.setattr(jail.plugins.Commit, 'run', lambda self, *w, **k: pytest.fail('read it') if w[:2] == ('cat-file', 'blob')
                        and self.sizes[w[2]] > 4000 else real(self, *w, **k))
    with pytest.raises(ValueError, match='bin/hello is larger'):
        host.run('add', URL)


class Server:
    def __init__(self, answer):
        requests = self.requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append((self.path, dict(self.headers)))
                code, headers = answer
                self.send_response(code)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()

            def log_message(self, *a):
                pass
        self.http = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = f'http://127.0.0.1:{self.http.server_address[1]}'
        threading.Thread(target=self.http.serve_forever, daemon=True).start()


@pytest.fixture
def server():
    made = []

    def make(code, **headers):
        made.append(Server((code, headers)))
        return made[-1]
    yield make
    for s in made:
        s.http.shutdown()
        s.http.server_close()


def over_http(jail, monkeypatch, url):
    monkeypatch.setattr(jail.plugins, 'GIT_PROTOCOLS', 'http')
    monkeypatch.setattr(jail.plugins, 'GIT_SETTINGS', (*jail.plugins.GIT_SETTINGS, f'url.{url}/.insteadOf=https://'))


def test_a_redirect_to_another_host_is_not_followed(host, jail, monkeypatch, server):
    other = server(404)
    first = server(302, Location=other.url + '/x/info/refs?service=git-upload-pack')
    over_http(jail, monkeypatch, first.url)
    with pytest.raises(ValueError, match='git fetch failed'):
        host.run('add', URL)
    assert first.requests and not other.requests


def test_a_server_that_asks_for_a_sign_in_gets_none(host, jail, monkeypatch, server):
    asks = server(401, **{'WWW-Authenticate': 'Basic realm="x"'})
    over_http(jail, monkeypatch, asks.url)
    (Path.home() / '.netrc').write_text('machine 127.0.0.1 login u password p\n')
    with pytest.raises(ValueError, match='git fetch failed'):
        host.run('add', URL)
    assert asks.requests and not any('Authorization' in h for _, h in asks.requests) and not host.asked


def test_gh_signs_in_for_one_github_fetch_only_when_approved(jail, host, monkeypatch, tmp_path):
    made = []

    class Fake:
        def __init__(self, url, ref, path, folder, helper=None):
            made.append((url, helper))
            if helper is None:
                raise jail.plugins.GitFailed("could not read Username for 'https://github.com': terminal prompts disabled")
    monkeypatch.setattr(jail.plugins, 'Commit', Fake)
    monkeypatch.setattr(jail.plugins.hosttools, 'find', lambda name: f'/opt/{name}')
    host.answers = [False]
    with pytest.raises(jail.plugins.GitFailed):
        jail.plugins.fetch('https://github.com/a/b', None, '', tmp_path / '1')
    host.answers = []
    with pytest.raises(jail.plugins.GitFailed):  # never offered for another host
        jail.plugins.fetch('https://github.com.example.net/a/b', None, '', tmp_path / '2')
    host.answers = [True]
    jail.plugins.fetch('https://github.com/a/b', None, '', tmp_path / '3')
    assert [h for _, h in made[:3]] == [None] * 3
    assert made[-1][1].startswith('!/usr/bin/env HOME=') and made[-1][1].endswith('/opt/gh auth git-credential')


def test_the_gh_helper_answers_github_alone(jail, monkeypatch, tmp_path):
    source = object.__new__(jail.plugins.Commit)
    source.folder, source.repo, source.git, source.url = tmp_path, tmp_path / 'r', shutil.which('git'), URL
    source.helper, source.deadline = '!echo password=synthetic; echo username=u; true', time.monotonic() + 60
    source.env, real, seen = source.environment(), subprocess.Popen, []
    monkeypatch.setattr(jail.plugins.subprocess, 'Popen', lambda argv, **kw: seen.append(argv) or real(argv, **kw))
    source.run('init', '-q', '--bare', '--template=', str(source.repo), repo=False)
    git_with_settings = seen[0][:seen[0].index('init')]
    monkeypatch.undo()

    def ask(where):
        return subprocess.run([*git_with_settings, 'credential', 'fill'], env=source.env, text=True, capture_output=True,
                              input=f'protocol=https\nhost={where}\n\n').stdout
    assert 'synthetic' in ask('github.com') and 'synthetic' not in ask('github.com.example.net')


def test_the_gh_helper_is_there_for_the_fetch_only(jail, monkeypatch, tmp_path):
    seen = {}

    def run(self, *words, **kw):
        seen[words[0]] = self.helper
        return b'a' * 40 + b'\n'
    monkeypatch.setattr(jail.plugins.Commit, 'run', run)
    jail.plugins.Commit(URL, 'a' * 40, '', tmp_path, '!gh')
    assert seen['fetch'] == '!gh' and seen['rev-parse'] is None


def test_a_server_that_gives_another_commit_than_the_pinned_one_is_refused(jail, monkeypatch, tmp_path):
    monkeypatch.setattr(jail.plugins.Commit, 'run', lambda self, *w, **k: b'b' * 40 + b'\n')
    with pytest.raises(ValueError, match='did not give commit a'):
        jail.plugins.Commit(URL, 'a' * 40, '', tmp_path)


def test_objects_git_calls_malformed_are_refused(host, served):
    blob = git(served, 'hash-object', '-w', 'bin/hello')
    tree = (b'100644 .git\0' + bytes.fromhex(blob))
    (served.parent / 'tree').write_bytes(tree)
    bad = git(served, 'hash-object', '-w', '-t', 'tree', '--literally', str(served.parent / 'tree'))
    git(served, 'update-ref', 'HEAD', git(served, 'commit-tree', '-m', 'x', bad))
    with pytest.raises(ValueError, match='hasDotgit|fsck error'):
        host.run('add', URL)


def test_a_certificate_file_an_agent_could_replace_is_refused(host, jail, served, project, monkeypatch):
    commit(served)
    jail.hosttools.select(project)
    (project / 'ca.pem').write_text('x')
    monkeypatch.setenv('GIT_SSL_CAINFO', str(project / 'ca.pem'))
    with pytest.raises(ValueError, match='goes through a folder agents can write'):
        host.run('add', URL)


@pytest.mark.parametrize('then', ['sleep 60', 'true'])
def test_output_past_the_limit_stops_git_at_once(jail, monkeypatch, tmp_path, then):
    script = tmp_path / 'git'
    script.write_text(f'#!/bin/sh\nhead -c 3000000 /dev/zero\n{then}\n')
    script.chmod(0o755)
    monkeypatch.setattr(jail.plugins.hosttools, 'find', lambda name: str(script))
    monkeypatch.setattr(jail.plugins, 'FETCH_BYTES', 1 << 20)
    monkeypatch.setattr(jail.plugins, 'FETCH_SECONDS', 20)
    (tmp_path / 'stage').mkdir()
    started = time.monotonic()
    with pytest.raises(ValueError, match='is larger than 1 MiB'):
        jail.plugins.Commit(URL, None, '', tmp_path / 'stage')
    assert time.monotonic() - started < 15


# ---- Approval ------------------------------------------------------------------------------------------

def test_what_is_shown_before_approval(host, tmp_path, capsys):
    path = folder(tmp_path / 'p', extra='[requires]\ncommands = ["tool"]\n[network]\npresets = ["openai"]\nhosts = ["api.example.com"]\n'
                  '[environment]\nvariables = ["OPENAI_API_KEY", "OTHER"]\n[check]\ncommand = ["hello", "--help"]')
    configure('[profiles.w]\nnetwork = ["anthropic"]\n[defaults]\nprofile = "w"\n')
    assert host.run('add', path, yes=False) == 1
    shown = capsys.readouterr().err
    digest = re.search('digest +([0-9a-f]{64})', shown)[1]
    for text in (str(path), 'hello (bin/hello)', 'tool', 'openai, api.example.com (not granted)', 'OPENAI_API_KEY, OTHER (not set)',
                 'hello --help', '21  x  bin/hello', 'everything its profile has', 'the image has no tool',
                 'set network = ["anthropic", "openai"] in [profiles.w]', 'allow_hosts', 'Jail passes no such variable'):
        assert text in shown, text
    assert digest and not record() and not state('store').exists() and not list(state().glob('.stage-*'))
    assert len(host.runs) == 1  # the check of the image; nothing of the plugin ran


def test_the_plugin_is_stored_read_only_under_its_digest(host, jail, tmp_path):
    add(host, folder(tmp_path / 'p'))
    digest = record()['hello']['digest']
    kept = state('store', digest)
    assert jail.plugins.tree_digest(jail.plugins.read_tree(kept)) == digest
    assert all(not p.stat().st_mode & 0o222 for p in (kept, *kept.rglob('*')))
    assert (kept / 'bin/hello').stat().st_mode & 0o777 == 0o555
    assert (kept / 'jail-plugin.toml').stat().st_mode & 0o777 == 0o444


def test_approval_covers_the_shown_bytes_whatever_the_source_becomes(host, tmp_path):
    path = folder(tmp_path / 'p')
    host.on_ask = lambda: (path / 'bin/hello').write_text('swapped')
    add(host, path)
    assert stored_text() == BASE['bin/hello']


def test_a_stage_that_changed_while_it_was_shown_is_refused(host, tmp_path):
    def swap():
        file = next(state().glob('.stage-*/files/bin/hello'))
        file.chmod(0o755)
        file.write_text('swapped')
    host.on_ask = swap
    with pytest.raises(ValueError, match='changed while they were shown'):
        host.run('add', folder(tmp_path / 'p'))
    assert not record()


def test_approval_needs_a_terminal_and_an_explicit_yes(host, jail, monkeypatch):
    tty, dropped = SimpleNamespace(isatty=lambda: True), []
    monkeypatch.setattr(jail.cli, 'drop_typed', lambda: dropped.append(1))
    with pytest.raises(ValueError, match='at a terminal'):
        host.real_approve('?')
    monkeypatch.setattr(sys, 'stdin', tty)
    monkeypatch.setattr(sys.stderr, 'isatty', lambda: True, raising=False)
    for answer, expected in (('', False), ('n', False), ('sure', False), ('y', True), ('YES', True)):
        monkeypatch.setattr('builtins.input', lambda a=answer: a)
        assert host.real_approve('?') is expected
    assert len(dropped) == 5


def test_a_manifests_text_cannot_write_to_the_terminal(jail):
    files = {'bin/hello': jail.plugins.File(b'a\x1b[2J\n', True)}
    assert '\x1b' not in jail.plugins.changes({}, files)
    assert 'x1b' in jail.plugins.changes({}, files)
    shown = jail.plugins.describe(jail.plugins.parse(manifest().encode()), files, {'kind': 'folder', 'path': '/a\x1b[2J'}, 'd')
    assert '\x1b' not in shown and 'x1b' in shown


def test_the_check_runs_the_approved_files_alone_in_a_closed_container(host, tmp_path):
    add(host, folder(tmp_path / 'p', extra='[check]\ncommand = ["hello", "--help"]'))
    probe, check = host.runs
    for run in host.runs:
        for word in ('--rm', '--http-proxy=false', '--userns=keep-id', '--log-driver=none', '--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
                     f'--user={os.getuid()}:{os.getgid()}', '--workdir=/home/agent'):
            assert word in run, word
        assert not any(w in ('-v', '--volume', '--env-file', '--privileged') or '.sock' in w for w in run)
    sources = [w for w in check if w.startswith('type=bind')]
    assert len(sources) == 1 and sources[0].endswith('/set,dst=/opt/jail-plugins,ro') and '/plugins/.stage-' in sources[0]
    assert not [w for w in probe if w.startswith('type=bind')]
    assert check[check.index('--entrypoint') + 1:] == ('/opt/jail-plugins/bin/hello', 'sha256:image', '--help')
    assert [w for w in check if w.startswith('PATH=')] == ['PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin:/opt/jail-plugins/bin']


@pytest.mark.parametrize('program, code, out, problem', [
    ('import sys; sys.stdout.buffer.write(b"\\xff ok"); sys.stderr.write("e"); sys.exit(3)', 3, '\ufffd ok', None),
    ('import sys\nwhile True: sys.stdout.write("x" * 65536)', None, None, 'printed more than 1 MiB'),
    ('import sys\nwhile True: sys.stderr.write("x" * 65536)', None, None, 'printed more than 1 MiB'),
    ('import time; time.sleep(60)', None, None, 'did not finish in 2 seconds'),
])
def test_what_a_check_prints_is_bounded_and_may_hold_any_bytes(host, jail, monkeypatch, program, code, out, problem):
    monkeypatch.setattr(jail.plugins, 'CHECK_SECONDS', 2)
    started = time.monotonic()
    backend = SimpleNamespace(command_prefix=lambda: [sys.executable, '-c', program])
    if problem:
        with pytest.raises(ValueError, match=problem):
            host.real_bounded(backend, 'run')
    else:
        run = host.real_bounded(backend, 'run')
        assert (run.returncode, run.stdout, run.stderr) == (code, out, 'e')
    assert time.monotonic() - started < 15


def test_a_git_source_says_that_a_fork_may_have_written_it(host, served, tmp_path, capsys):
    commit(served)
    add(host, URL)
    assert 'commits of forks' in capsys.readouterr().err
    add(host, folder(tmp_path / 'q', name='other', commands='other = "bin/hello"'))
    assert 'commits of forks' not in capsys.readouterr().err


def test_a_damaged_store_is_repaired_by_adding_it_again(host, jail, tmp_path, capsys):
    path = folder(tmp_path / 'p')
    use(host, tmp_path)
    digest = record()['hello']['digest']
    kept = state('store', digest, 'bin/hello')
    kept.parent.chmod(0o755)
    kept.chmod(0o755)
    kept.write_text('bad')
    with pytest.raises(ValueError, match='run jail plugin add again'):
        jail.plugins.current('w')
    with pytest.raises(ValueError, match='run jail plugin add again'):
        host.run('update', 'hello')
    capsys.readouterr()
    assert host.run('list') == 0 and 'damaged' in capsys.readouterr().out
    add(host, path)
    assert jail.plugins.current('w') and stored_text() == BASE['bin/hello']
    (path / 'bin/hello').write_text('two')
    host.on_ask = lambda: None
    (state('store', digest, 'bin/hello')).chmod(0o755)
    (state('store', digest, 'bin/hello')).write_text('bad')
    add(host, path)
    assert stored_text() == 'two' and not state('store', digest).exists()


def test_a_damaged_set_is_left_in_place_with_the_steps_to_remove_it(host, jail, tmp_path):
    use(host, tmp_path)
    digest = jail.plugins.current('w')
    file = state('sets', digest, 'plugins/hello/bin/hello')
    file.chmod(0o755)
    file.write_text('bad')
    for start in (lambda: jail.plugins.current('w'), lambda: jail.plugins.mounts(digest),
                  lambda: jail.plugins.current('w', write=False), jail.plugins.doctor):
        with pytest.raises(ValueError, match="run jail stop in each project and end temporary runs, then: chmod -R u.rwX .*; rm -rf "):
            start()
    assert file.read_text() == 'bad'
    folder = state('sets', digest)
    folder.rename(state('sets', 'elsewhere'))
    folder.symlink_to(state('sets', 'elsewhere'))
    for start in (lambda: jail.plugins.current('w'), lambda: jail.plugins.mounts(digest)):
        with pytest.raises(ValueError, match='temporary runs, then: rm -f ') as refused:
            start()
        assert 'chmod' not in str(refused.value)


def test_a_repair_keeps_files_that_another_plugin_uses(host, jail, tmp_path):
    two(host, tmp_path)
    names = record()
    jail.plugins.save({**names, 'hello': names['greet']})
    add(host, tmp_path / 'p')
    assert record()['greet'] == names['greet'] and jail.plugins.stored('greet', names['greet'])
    assert jail.plugins.stored('hello', record()['hello'])


def test_removing_a_damaged_record_keeps_files_that_another_plugin_uses(host, jail, tmp_path):
    two(host, tmp_path)
    names = record()
    jail.plugins.save({**names, 'hello': names['greet']})
    assert host.run('remove', 'hello') == 0
    assert record() == {'greet': names['greet']} and jail.plugins.stored('greet', names['greet'])


def test_several_missing_plugins_of_one_profile_are_added_back(host, jail, tmp_path):
    configure('[profiles.w]\nplugins = ["hello", "greet"]\n')
    two(host, tmp_path)
    assert jail.plugins.current('w')
    for name in ('hello', 'greet'):  # both damaged
        file = state('store', record()[name]['digest'], 'bin/hello')
        file.chmod(0o755)
        file.write_text('bad')
    for name in ('p', 'q'):
        add(host, tmp_path / name)
    assert jail.plugins.current('w')


def test_a_folder_inside_a_source_is_reached_through_no_link(host, tmp_path):
    folder(tmp_path / 'real/inner')
    (tmp_path / 'source').mkdir()
    (tmp_path / 'source/link').symlink_to(tmp_path / 'real')
    with pytest.raises(ValueError, match='not a symlink or file'):
        host.run('add', tmp_path / 'source', '--path', 'link/inner')
    assert host.run('add', tmp_path / 'real', '--path', 'inner') == 0
    assert record()['hello']['source']['path'] == str(tmp_path.resolve() / 'real/inner')


def test_a_folder_above_a_source_that_becomes_a_link_is_refused(jail, monkeypatch, tmp_path):
    folder(tmp_path / 'a/p')
    folder(tmp_path / 'b/p')
    real = jail.plugins.outside_credentials

    def swap(*args):
        real(*args)
        (tmp_path / 'a').rename(tmp_path / 'old')
        (tmp_path / 'a').symlink_to(tmp_path / 'b')
    monkeypatch.setattr(jail.plugins, 'outside_credentials', swap)
    with pytest.raises(ValueError, match=f'{tmp_path.resolve()}/a/p must be a real directory'):
        jail.plugins.Folder(tmp_path / 'a/p')


def test_a_source_stays_the_folder_it_was_when_it_was_opened(jail, tmp_path):
    source = jail.plugins.Folder(folder(tmp_path / 'p'))
    (tmp_path / 'p').rename(tmp_path / 'old')
    folder(tmp_path / 'p', {'bin/hello': 'swapped'})
    assert jail.plugins.collect(source)[1]['bin/hello'].data == BASE['bin/hello'].encode()
    source.close()
    with pytest.raises(OSError):
        source.entries('.')


@pytest.mark.parametrize('good', [True, False])
def test_a_source_is_closed_after_it_was_read(host, jail, monkeypatch, tmp_path, good):
    closed, real = [], jail.plugins.Folder.close
    monkeypatch.setattr(jail.plugins.Folder, 'close', lambda self: closed.append(1) or real(self))
    path = folder(tmp_path / 'p')
    if good:
        add(host, path)
    else:
        (path / 'bin/hello').unlink()
        with pytest.raises(ValueError, match='is missing'):
            host.run('add', path)
    assert closed == [1]


def test_a_source_under_a_folder_that_cannot_be_listed_is_refused_as_that(jail, tmp_path):
    folder(tmp_path / 'closed/p')
    (tmp_path / 'closed').chmod(0o111)
    try:
        with pytest.raises(ValueError, match='must be allowed to list it and every folder above it'):
            jail.plugins.Folder(tmp_path / 'closed/p')
    finally:
        (tmp_path / 'closed').chmod(0o755)


def test_a_large_difference_is_named_and_the_digest_comes_last(host, jail, tmp_path, capsys):
    path = folder(tmp_path / 'p', {**BASE, 'lib/a': 'a'}, extra='[files]\ninclude = ["lib"]')
    add(host, path)
    (path / 'lib/a').write_text('b' * (jail.plugins.DIFF_BYTES + 1))
    capsys.readouterr()
    assert host.run('update', 'hello') == 0
    shown = capsys.readouterr().err
    assert 'larger than 256 KiB' in shown and 'bbbb' not in shown
    assert shown.rindex('bin/hello') < shown.rindex(', digest ' + record()['hello']['digest'])
    many = [{'a': jail.plugins.File(t * (jail.plugins.DIFF_LINES + 1), False)} for t in (b'a\n', b'b\n')]
    exact = [{'a': jail.plugins.File(t * jail.plugins.DIFF_LINES, False)} for t in (b'a\n', b'b\n')]
    over = [{'a': jail.plugins.File(t * jail.plugins.DIFF_LINES + b'c', False)} for t in (b'a\n', b'b\n')]
    assert 'more than 5000 lines' in jail.plugins.changes(*over)
    assert 'more than' not in jail.plugins.changes(*exact)
    assert 'more than 5000 lines' in jail.plugins.changes(*many) and '-a' not in jail.plugins.changes(*many)
    assert shown.index('changed: lib/a') < shown.index('digest  ')


def test_a_failed_check_installs_nothing(host, tmp_path):
    host.check = result(1, err='no \x1b[2Jtool')
    with pytest.raises(ValueError, match='failed its own check') as failed:
        host.run('add', folder(tmp_path / 'p', extra='[check]\ncommand = ["hello"]'))
    assert '\x1b' not in str(failed.value) and not record() and not state('store').exists()


def test_a_missing_image_stops_before_anything_is_fetched(host, jail, monkeypatch, served):
    monkeypatch.setattr(jail.podman, 'docker', lambda *a, **k: result(1))
    monkeypatch.setattr(jail.plugins.subprocess, 'Popen', lambda *a, **k: pytest.fail('ran Git'))
    with pytest.raises(ValueError, match='run: jail setup'):
        host.run('add', URL)


# ---- update and remove ---------------------------------------------------------------------------------

def test_update_shows_every_difference_and_the_profiles_first(host, tmp_path, capsys):
    path = folder(tmp_path / 'p', {**BASE, 'lib/a': 'one\n', 'lib/gone': 'x', 'lib/bin': b'\0\1'}, extra='[files]\ninclude = ["lib"]')
    add(host, path)
    configure('[profiles.w]\nplugins = ["hello"]\n[profiles.v]\n')
    old = record()
    capsys.readouterr()
    assert host.run('update', 'hello') == 0 and 'nothing was changed' in capsys.readouterr().err and record() == old
    (path / 'lib/a').write_text('one \ttwo\r\n')
    (path / 'lib/gone').unlink()
    (path / 'lib/new').write_text('new')
    (path / 'lib/bin').write_bytes(b'\0\2')
    assert host.run('update', 'hello', yes=False) == 1 and record() == old
    shown = capsys.readouterr().err
    for text in ('changed: lib/a', '-one', '+one\\u2028\\ttwo\\r', 'removed: lib/gone', 'added: lib/new', '+new', 'binary contents',
                 'profiles that get it: w\n'):
        assert text in shown, text
    assert host.run('update', 'hello') == 0
    assert stored_text(path='lib/new') == 'new' and record()['hello']['digest'] != old['hello']['digest']
    assert not state('store', old['hello']['digest']).exists()


def test_a_difference_no_split_into_lines_would_show(jail):
    made = [{'a': jail.plugins.File(t, False)} for t in (b'a\nb', b'a\xe2\x80\xa8b', b'a\rb', b'a\x0cb', b'a\tb',
                                                                b'a    b', b'a\\tb', b'a\\rb', b'a\\u2028b')]
    for old in made:
        for new in made:
            if old is not new:
                rows = jail.plugins.changes(old, new).splitlines()
                minus, plus = ([r for r in rows if r.startswith(c) and r[:3] != c * 3] for c in '-+')
                assert minus and plus and minus != plus


def test_an_update_follows_the_recorded_source_to_a_new_commit(host, served):
    commit(served)
    add(host, URL)
    (served / 'bin/hello').write_text('two')
    second = commit(served)
    assert host.run('update', 'hello') == 0
    assert record()['hello']['source']['commit'] == second and stored_text() == 'two'


def test_an_update_that_renames_the_plugin_is_refused(host, tmp_path):
    path = folder(tmp_path / 'p')
    add(host, path)
    folder(path, name='other')
    with pytest.raises(ValueError, match='the source now holds other'):
        host.run('update', 'hello')


def two(host, tmp_path):
    one, other = folder(tmp_path / 'p'), folder(tmp_path / 'q', name='greet', commands='greet = "bin/hello"')
    add(host, one)
    add(host, other)
    return one, other


def test_an_update_that_breaks_one_profiles_set_changes_nothing(host, tmp_path):
    _, other = two(host, tmp_path)
    configure('[profiles.alone]\nplugins = ["greet"]\n[profiles.both]\nplugins = ["hello", "greet"]\n')
    before = record()
    folder(other, name='greet', commands='hello = "bin/hello"')
    host.asked.clear()
    with pytest.raises(ValueError, match='profile both: plugins hello and greet both have a command named hello'):
        host.run('update', 'greet')
    assert record() == before and not host.asked
    assert all(state('store', e['digest']).is_dir() for e in before.values())


@pytest.mark.parametrize('change', [
    lambda host: configure('[profiles.w]\nplugins = ["hello"]\n'),
    lambda host: state('active.json').write_text(json.dumps({'schema': 1, 'plugins': {}})),
])
def test_what_changed_while_an_update_was_shown_stops_it(host, tmp_path, change):
    path = folder(tmp_path / 'p')
    add(host, path)
    configure('[profiles.w]\n')
    (path / 'bin/hello').write_text('two')
    digest = record()['hello']['digest']
    host.on_ask = lambda: change(host)
    with pytest.raises(ValueError, match='changed meanwhile'):
        host.run('update', 'hello')
    assert record().get('hello', {}).get('digest', digest) == digest


def test_a_plugin_in_use_is_not_removed(host, tmp_path):
    add(host, folder(tmp_path / 'p'))
    configure('[profiles.w]\nplugins = ["hello"]\n')
    with pytest.raises(ValueError, match='jail plugin disable hello --profile w'):
        host.run('remove', 'hello')
    assert host.run('disable', 'hello', '--profile', 'w') == 0
    digest = record()['hello']['digest']
    assert host.run('remove', 'hello') == 0
    assert not record() and not state('store', digest).exists()


def test_adding_a_removed_plugin_back_names_the_profiles_that_still_enable_it(host, tmp_path, capsys):
    configure('[profiles.w]\nplugins = ["hello"]\n')
    add(host, folder(tmp_path / 'p'))
    assert 'profiles that enable hello already: w' in capsys.readouterr().err
    with pytest.raises(ValueError, match='installed already'):
        host.run('add', folder(tmp_path / 'p'))


def test_adding_a_plugin_back_that_breaks_a_profile_installs_nothing(host, tmp_path):
    add(host, folder(tmp_path / 'q', name='greet'))
    configure('[profiles.w]\nplugins = ["greet", "hello"]\n')
    with pytest.raises(ValueError, match='profile w: plugins greet and hello both have'):
        host.run('add', folder(tmp_path / 'p'))
    assert set(record()) == {'greet'}


def test_a_plugin_installed_while_another_add_waited_is_kept(host, jail, tmp_path):
    other = {'hello': {'digest': 'a' * 64, 'source': {'kind': 'folder', 'path': '/x'}}}
    host.on_ask = lambda: jail.plugins.save(other)
    with pytest.raises(ValueError, match='was installed meanwhile'):
        host.run('add', folder(tmp_path / 'p'))
    assert record() == other


def test_a_record_that_names_another_plugins_files_is_refused(host, jail, tmp_path):
    two(host, tmp_path)
    names = record()
    with pytest.raises(ValueError, match='holds greet, not hello'):
        jail.plugins.stored('hello', names['greet'])


def test_text_that_spells_an_escape_is_not_shown_as_one(jail):
    old, new = ({'a': jail.plugins.File(t, False)} for t in (b'a\tb', b'a\\tb'))
    rows = jail.plugins.changes(old, new).splitlines()
    assert '-a\\tb' in rows and '+a\\\\tb' in rows


def test_a_start_waits_for_a_change_in_progress(host, jail, tmp_path):
    use(host, tmp_path)
    held, done = jail.plugins.lock(), []
    thread = threading.Thread(target=lambda: done.append(jail.plugins.current('w')))
    thread.start()
    thread.join(0.5)
    assert not done
    held.close()
    thread.join(10)
    assert done


def test_list_and_show(host, tmp_path, capsys):
    add(host, folder(tmp_path / 'p'))
    configure('[profiles.w]\nplugins = ["hello"]\n')
    capsys.readouterr()
    assert host.run('list') == 0 and host.run('show', 'hello') == 0
    out = capsys.readouterr().out
    assert re.search(r'hello +1\.0 +[0-9a-f]{12} +w ', out) and 'enabled in   w' in out and 'bin/hello' in out
    with pytest.raises(ValueError, match='no plugin named nope'):
        host.run('show', 'nope')


@pytest.mark.parametrize('text', ['{', '[]', '{"schema": 2, "plugins": {}}', '{"schema": 1, "plugins": {"hello": {"digest": "../x", "source": {}}}}',
                                  '{"schema": 1, "plugins": {"../x": {"digest": "' + 'a' * 64 + '", "source": {"kind": "folder", "path": "/x"}}}}',
                                  '{"schema": 1, "plugins": {"x": {"digest": "' + 'a' * 64 + '", "source": {"kind": "hg"}}}}'])
def test_a_damaged_record_is_an_error_never_none(jail, text):
    state().mkdir(parents=True)
    state('active.json').write_text(text)
    with pytest.raises(ValueError, match='is damaged'):
        jail.plugins.installed()


# ---- Profiles ------------------------------------------------------------------------------------------

@pytest.mark.parametrize('value', ['"hello"', '[1]', '["Hello"]', '["../x"]', '["a", "a"]', '[""]'])
def test_a_bad_plugins_setting_is_an_error(jail, value):
    configure(f'[profiles.w]\nplugins = {value}\n')
    with pytest.raises(ValueError, match='plugins must be a list of different plugin names'):
        jail.config.load()


def test_only_a_profile_enables_plugins(jail):
    for text in ('plugins = ["hello"]\n', '[defaults]\nplugins = ["hello"]\n', '[projects."/x"]\nplugins = ["hello"]\n'):
        configure(text)
        with pytest.raises(ValueError, match='unknown setting .*plugins'):
            jail.config.load()


@pytest.mark.parametrize('before, after', [
    ('[profiles.w]\nprivacy = "strict"  # mine\n', '["hello"]'),
    ('[profiles.w]\nplugins = []  # mine\n', '["hello"]'),
    ('[profiles.w]\nplugins = [ "greet", ]  # mine\nprivacy = "strict"\n', '["greet", "hello"]'),
])
def test_enable_and_disable_edit_the_profile_and_keep_the_rest(host, jail, tmp_path, before, after):
    two(host, tmp_path)
    configure(before)
    assert host.run('enable', 'hello', '--profile', 'w') == 0
    text = (Path.home() / '.config/jail/config.toml').read_text()
    assert f'plugins = {after}' in text and '# mine' in text
    kept = jail.config.profile_settings('w')['privacy']
    with pytest.raises(ValueError, match='enables hello already'):
        host.run('enable', 'hello', '--profile', 'w')
    assert host.run('disable', 'hello', '--profile', 'w') == 0
    assert 'hello' not in jail.config.profile_settings('w')['plugins'] and jail.config.profile_settings('w')['privacy'] == kept
    with pytest.raises(ValueError, match='does not enable hello'):
        host.run('disable', 'hello', '--profile', 'w')


def test_a_plugins_list_jail_cannot_edit_is_left_alone(host, tmp_path):
    two(host, tmp_path)
    text = '[profiles.w]\nplugins = [\n  "greet",  # why\n]\n'
    configure(text)
    with pytest.raises(ValueError, match='change it by hand'):
        host.run('enable', 'hello', '--profile', 'w')
    assert (Path.home() / '.config/jail/config.toml').read_text() == 'version = 1\n' + text


def test_enable_uses_the_default_profile_and_needs_approval(host, jail, tmp_path, capsys):
    add(host, folder(tmp_path / 'p'))
    assert host.run('enable', 'hello', yes=False) == 1 and jail.plugins.enabled('default') == []
    assert host.run('enable', 'hello') == 0 and jail.plugins.enabled('default') == ['hello']
    configure('[defaults]\nprofile = "w"\n[profiles.w]\n')
    assert host.run('enable', 'hello') == 0 and jail.plugins.enabled('w') == ['hello']
    asked = len(host.asked)
    for words in (('enable', 'hello', '--profile', 'nope'), ('enable', 'nope')):
        with pytest.raises(ValueError, match='nope'):
            host.run(*words)
    assert len(host.asked) == asked


def test_two_plugins_with_one_command_name_are_refused(host, tmp_path):
    add(host, folder(tmp_path / 'p'))
    add(host, folder(tmp_path / 'q', name='greet'))
    configure('[profiles.w]\nplugins = ["hello"]\n')
    asked = len(host.asked)
    with pytest.raises(ValueError, match='both have a command named hello'):
        host.run('enable', 'greet', '--profile', 'w')
    assert len(host.asked) == asked


def test_a_profile_that_changed_while_enable_waited_is_left_alone(host, jail, tmp_path):
    two(host, tmp_path)
    configure('[profiles.w]\n')
    host.on_ask = lambda: configure('[profiles.w]\nplugins = ["greet"]\n')
    with pytest.raises(ValueError, match='changed meanwhile'):
        host.run('enable', 'hello', '--profile', 'w')
    assert jail.plugins.enabled('w') == ['greet']


def test_a_plugin_updated_while_enable_waited_is_not_enabled(host, jail, tmp_path):
    two(host, tmp_path)
    configure('[profiles.w]\n')

    def swap():
        names = record()
        names['hello']['digest'] = 'a' * 64
        jail.plugins.save(names)
    host.on_ask = swap
    with pytest.raises(ValueError, match='changed meanwhile'):
        host.run('enable', 'hello', '--profile', 'w')
    assert jail.plugins.enabled('w') == []


def test_a_rollback_to_a_version_without_the_setting_is_refused(jail, monkeypatch):
    old = jail.install.controller_dir() / 'old/containers'
    old.mkdir(parents=True)
    for name in ('config.py', 'policy.py', 'paths.py', 'engine.py', 'podman.py', 'hosttools.py', 'wsl.py', 'presets.json'):
        shutil.copy(ROOT / 'containers' / name, old / name)
    configure('[profiles.w]\nplugins = ["hello"]\n')
    jail.launcher.readable_config('old')
    text = (old / 'config.py').read_text()
    (old / 'config.py').write_text(text.replace("                'plugins',\n", ''))
    with pytest.raises(ValueError, match="can't read .*config.toml .*plugins"):
        jail.launcher.readable_config('old')


# ---- What a container gets -----------------------------------------------------------------------------

def use(host, tmp_path, profile='w', text=''):
    two(host, tmp_path)
    configure(f'[defaults]\nprofile = "{profile}"\n[profiles.{profile}]\n{text}plugins = ["hello", "greet"]\n[profiles.other]\n')


def test_a_set_is_one_read_only_folder_named_by_its_contents(host, jail, tmp_path):
    use(host, tmp_path)
    digest = jail.plugins.current('w')
    made = state('sets', digest)
    assert sorted(os.listdir(made / 'bin')) == ['greet', 'hello'] and (made / 'bin/hello').resolve().read_text() == BASE['bin/hello']
    assert os.readlink(made / 'bin/hello') == '../plugins/hello/bin/hello'
    assert not made.stat().st_mode & 0o222 and not (made / 'bin').stat().st_mode & 0o222
    assert jail.plugins.mounts(digest) == ['--mount', f'type=bind,src={made},dst=/opt/jail-plugins,ro']
    assert jail.plugins.current('w') == digest
    assert jail.plugins.current('other') == '' and jail.plugins.mounts('') == []
    with pytest.raises(OSError):
        (made / 'bin/new').write_text('x')


def test_a_set_or_store_that_no_longer_holds_what_was_approved_stops_the_start(host, jail, tmp_path):
    use(host, tmp_path)
    digest = jail.plugins.current('w')
    for file, start in ((state('sets', digest, 'plugins/hello/bin/hello'), lambda: jail.plugins.current('w')),
                        (state('store', record()['hello']['digest'], 'bin/hello'), lambda: jail.plugins.current('w'))):
        text = file.read_text()
        file.chmod(0o755)
        file.write_text('swapped')
        with pytest.raises(ValueError, match='does not hold what was approved'):
            jail.plugins.mounts(start())
        file.write_text(text)
        file.chmod(0o555)
    assert jail.plugins.mounts(jail.plugins.current('w'))
    with pytest.raises(ValueError, match='does not hold|is not a folder'):
        jail.plugins.mounts('../../homes')


def test_an_enabled_plugin_that_is_not_installed_stops_the_start(jail):
    configure('[profiles.w]\nplugins = ["hello"]\n')
    with pytest.raises(ValueError, match='enables plugin hello, which is not installed'):
        jail.plugins.current('w')


def test_a_linked_plugin_folder_is_refused(jail, tmp_path):
    configure('[profiles.w]\nplugins = ["hello"]\n')
    state().parent.mkdir(parents=True)
    state().symlink_to(tmp_path)
    with pytest.raises(ValueError, match='must not contain symlinks'):
        jail.plugins.current('w')


def test_files_in_a_project_enable_nothing(host, jail, project, tmp_path):
    two(host, tmp_path)
    configure('[profiles.w]\n')
    folder(project)
    (project / 'config.toml').write_text('version = 1\n[profiles.w]\nplugins = ["hello"]\n')
    (project / '.jail').mkdir()
    (project / '.jail/config.toml').write_text('version = 1\n[profiles.w]\nplugins = ["hello"]\n')
    assert jail.plugins.current('w') == ''
    assert '/opt/jail-plugins' not in json.dumps(dry_run(jail, project, host))


def dry_run(jail, project, host, *extra):
    import contextlib
    import io

    out, argv = io.StringIO(), sys.argv
    sys.argv = ['jail', 'shell', str(project), '--temp', '--dry-run', *extra]
    try:
        with contextlib.redirect_stdout(out):
            assert jail.launcher.main() == 0
    finally:
        sys.argv = argv
    return json.loads(out.getvalue())


def test_a_temporary_run_mounts_the_profiles_set_and_a_dry_run_writes_nothing(host, jail, project, tmp_path, capsys):
    use(host, tmp_path)
    run = dry_run(jail, project, host)['podman_run']
    mounted = [w for w in run if w.endswith('dst=/opt/jail-plugins,ro')]
    assert mounted and not state('sets').exists()
    state('.lock').unlink()
    jail.plugins.current('w', write=False)
    assert not state('.lock').exists()
    assert mounted == [f'type=bind,src={state("sets", jail.plugins.current("w"))},dst=/opt/jail-plugins,ro']
    assert '/opt/jail-plugins' not in json.dumps(dry_run(jail, project, host, '--profile', 'other'))
    capsys.readouterr()
    dry_run(jail, project, host)
    assert 'older Jail' not in capsys.readouterr().err
    dry_run(jail, project, host, '--image', 'localhost/mine')
    assert 'an image made by an older Jail does not put plugin commands on PATH' in capsys.readouterr().err


@pytest.mark.parametrize('strict', ['', 'network = ["anthropic"]\nnetwork_strict = true\n'])
def test_plugins_change_no_network_rule_variable_or_other_mount(host, jail, project, tmp_path, strict):
    two(host, tmp_path)
    extra = '[network]\npresets = ["openai"]\nhosts = ["api.example.com"]\n[environment]\nvariables = ["OPENAI_API_KEY"]\n'
    add(host, folder(tmp_path / 'r', name='net', commands='net = "bin/hello"', extra=extra))

    def seen(plugins):
        configure(f'[defaults]\nprofile = "w"\n[profiles.w]\n{strict}{plugins}')
        compiled = jail.policy.compile(project, profile='w', now=1)
        run = dry_run(jail, project, host)['podman_run']
        return compiled, [re.sub('temp-[0-9a-f]{8}', 'temp', w) for w in run]
    bare, bare_run = seen('')
    with_net, with_run = seen('plugins = ["net"]\n')
    assert bare == with_net
    assert not any('jail-plugins' in w for w in bare_run)
    at = next(i for i, w in enumerate(with_run) if 'dst=/opt/jail-plugins,ro' in w)
    assert with_run[:at - 1] + with_run[at + 1:] == bare_run


class Launched(Exception):
    pass


def agent_run(jail, monkeypatch, project, plugin_set=None):
    """The podman run arguments and saved settings of the shared container, against a fake engine."""
    env = jail.jail_env
    states = Path.home() / '.local/share/jail/env-projects'
    states.mkdir(parents=True, exist_ok=True)
    tag, name, relay, _, network = env.names(project)

    def docker(*a, **k):
        if a[:1] == ('run',) and '--name' in a and a[a.index('--name') + 1] == name:
            raise Launched(list(a), json.loads((states / tag / 'policy/session.json').read_text()))
        return result(out=json.dumps([{'subnets': [{'subnet': '10.89.0.0/24'}]}]) if a[:2] == ('network', 'inspect') else '')
    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setattr(env, 'engine', lambda: None)
    monkeypatch.setattr(env, 'stopped', lambda n: True)
    monkeypatch.setattr(env, 'limit_args', lambda: [])
    monkeypatch.setattr(env, 'start_github_broker', lambda *a, **k: None)
    monkeypatch.setattr(env, 'inspect', lambda n: {'NetworkSettings': {'Networks': {network: {'IPAddress': '10.89.0.2'}}}}
                        if n == relay else None)
    with pytest.raises(Launched) as launched:
        env.start(project, states, profile='w', plugin_set=plugin_set)
    return launched.value.args


def test_the_shared_container_mounts_the_set_and_records_it(host, jail, monkeypatch, project, tmp_path):
    use(host, tmp_path)
    digest = jail.plugins.current('w')
    run, settings = agent_run(jail, monkeypatch, project)
    assert f'type=bind,src={state("sets", digest)},dst=/opt/jail-plugins,ro' in run and settings['plugins'] == digest
    configure('[profiles.w]\nprivacy = "strict"\n')
    run, settings = agent_run(jail, monkeypatch, project)
    assert not any('jail-plugins' in w for w in run) and 'plugins' not in settings


def test_another_set_replaces_the_container_and_the_same_one_does_not(host, jail, monkeypatch, project, tmp_path):
    use(host, tmp_path)
    env = jail.jail_env
    states = Path.home() / '.local/share/jail/env-projects'
    policy = states / env.names(project)[0] / 'policy'
    policy.mkdir(parents=True)
    (policy / 'session.json').write_text(json.dumps({'profile': 'w', 'plugins': jail.plugins.current('w')}))
    started, busy = [], []
    info = {'State': {'Running': True}, 'Mounts': [], 'Config': {}}
    home = env.expected_home(states, env.names(project)[0], 'w', None)
    for name, value in (('inspect', lambda n: info), ('up_to_date', lambda i: True), ('stopped', lambda n: False),
                        ('settled_home', lambda *a: home), ('matches_home', lambda *a: True),
                        ('ensure_engine', lambda: None), ('reconcile', lambda *a: None), ('refuse_legacy_roots', lambda: None),
                        ('active_sessions', lambda n: len(busy)), ('controller_image', lambda: 'i'), ('agent_image', lambda: 'i'),
                        ('docker', lambda *a, **k: result()), ('relay_strict', lambda *a: False),
                        ('read_home_record', lambda *a, **k: None),
                        ('start', lambda *a, **k: started.append(k['plugin_set']))):
        monkeypatch.setattr(env, name, value)
    # The choice of image isn't what this is about.
    ensure = env.ensure.__wrapped__
    ensure = getattr(ensure, '__wrapped__', ensure)
    ensure(project, states, profile='w')
    assert not started
    assert host.run('disable', 'greet', '--profile', 'w') == 0
    busy.append(1)
    with pytest.raises(ValueError, match=r"has to be replaced \(the profile's plugins changed\)"):
        ensure(project, states, profile='w')
    assert not started
    busy.clear()
    ensure(project, states, profile='w')
    assert started == [jail.plugins.current('w')]


def test_the_set_is_read_back_from_the_saved_settings(jail, project):
    env = jail.jail_env
    states = Path.home() / '.local/share/jail/env-projects'
    assert env.started_plugins(project, states) == ''


# ---- PATH inside ---------------------------------------------------------------------------------------

@pytest.fixture
def bin_folder(jail, monkeypatch, tmp_path):
    made = tmp_path / 'jail-plugins/bin'
    made.mkdir(parents=True)
    monkeypatch.setattr(jail.session, 'PLUGIN_BIN', made)
    return made


def test_plugin_commands_come_after_everything_already_on_path(jail, bin_folder):
    assert jail.session.with_plugins('/usr/bin:/bin') == f'/usr/bin:/bin:{bin_folder}'
    bin_folder.rmdir()
    assert jail.session.with_plugins('/usr/bin:/bin') == '/usr/bin:/bin'


def test_a_shared_session_gets_the_images_path_then_the_plugins(jail, bin_folder, monkeypatch):
    sys.path.insert(0, str(ROOT / 'containers'))
    inside = importlib.import_module('codex_session')
    monkeypatch.setattr(inside, 'common', lambda: jail.session)
    monkeypatch.setattr(inside, 'relay_names', lambda: {'agent-proxy'})
    monkeypatch.setattr(inside, 'client', lambda: SimpleNamespace(git_env=lambda env: {}))
    monkeypatch.setenv('PATH', '/home/agent/evil')
    ran = []
    monkeypatch.setattr(inside.os, 'execvp', lambda file, argv: ran.append((argv, os.environ['PATH'])))
    with pytest.raises(SystemExit):  # execvp never returns in a container
        inside.enter(['--', 'hello'])
    assert ran == [(['hello'], f'/opt/venv/bin:/usr/local/bin:/usr/bin:/bin:{bin_folder}')]


@pytest.mark.parametrize('tool', ['exec', 'grok'])
def test_a_temporary_session_gets_the_plugins_last_and_no_harness_from_them(jail, bin_folder, monkeypatch, tmp_path, tool):
    session, home = jail.session, tmp_path / 'home'
    (bin_folder / 'grok').write_text('')
    (bin_folder / 'grok').chmod(0o755)
    monkeypatch.setattr(session.Path, 'home', lambda: home)
    monkeypatch.setattr(session.os, 'geteuid', lambda: 1000)
    for name in ('prepare_python', 'init_profile', 'preflight'):
        monkeypatch.setattr(session, name, lambda *a: home)
    for name in ('PATH', 'VIRTUAL_ENV', 'CLAUDE_CONFIG_DIR', 'CODEX_HOME', 'NPM_CONFIG_PREFIX'):
        monkeypatch.setenv(name, os.environ.get(name, ''))
    ran = []
    monkeypatch.setattr(session.os, 'execvp', lambda file, argv: ran.append(os.environ['PATH']))
    monkeypatch.setattr(sys, 'argv', ['session.py', tool, 'hello'])
    if tool == 'grok':
        monkeypatch.setattr(session, 'IMAGE_PATH', str(tmp_path / 'empty'))
        with pytest.raises(SystemExit):
            session.main()
        assert not ran
        (tmp_path / 'empty').mkdir()
        (tmp_path / 'empty/grok').write_text('')
        (tmp_path / 'empty/grok').chmod(0o755)
        session.main()
        assert ran == [f'{tmp_path / "empty"}:{bin_folder}']
    else:
        session.main()
        folders = ran[0].split(':')
        assert folders[-1] == str(bin_folder) and folders.count(str(bin_folder)) == 1 and '/usr/bin' in folders[:-1]


# ---- What a profile lacks ------------------------------------------------------------------------------

@pytest.mark.parametrize('text, rows', [
    ('network = ["anthropic"]\n', ['network preset openai: set network = ["anthropic", "openai"]', 'host api.example.com: add it']),
    ('network = ["openai"]\nallow_hosts = ["api.example.com"]\n', []),
    ('network_mode = "open"\n', []),
    ('network_mode = "none"\n', ['network_mode = "none"']),
    ('network = ["openai"]\nnetwork_strict = true\n', ['host api.example.com: add it']),
])
def test_what_is_missing_names_the_step_and_grants_nothing(jail, text, rows):
    configure(f'[profiles.w]\n{text}')
    before = (Path.home() / '.config/jail/config.toml').read_text()
    asked = jail.plugins.parse(manifest(extra='[network]\npresets = ["openai"]\nhosts = ["api.example.com"]\n').encode())
    found = jail.plugins.missing(asked, 'w')
    assert len(found) == len(rows) and all(r in f for r, f in zip(rows, found)), found
    assert any('jail net allow' in f for f in found) is (text == 'network = ["anthropic"]\n')
    assert (Path.home() / '.config/jail/config.toml').read_text() == before


def test_missing_variables_name_the_provider_file_and_never_a_value(jail, tmp_path):
    (tmp_path / 'p.json').write_text('{"OPENAI_API_KEY": "synthetic-secret"}')
    configure(f'[profiles.w]\nprovider_env = "{tmp_path / "p.json"}"\n')
    asked = jail.plugins.parse(manifest(extra='[environment]\nvariables = ["OPENAI_API_KEY", "XAI_API_KEY", "OTHER"]\n').encode())
    found = jail.plugins.missing(asked, 'w')
    assert len(found) == 2 and 'XAI_API_KEY: put it in' in found[0] and 'OTHER: Jail passes no such' in found[1]
    assert 'synthetic-secret' not in str(found)


def test_doctor_reports_plugins_without_writing(host, jail, tmp_path):
    configure('[profiles.w]\n')
    assert jail.plugins.doctor()[0] == 'n/a'
    use(host, tmp_path)
    assert jail.plugins.doctor() == ('ok', 'w: hello greet') and not state('sets').exists()
    add(host, folder(tmp_path / 'r', name='net', commands='net = "bin/hello"', extra='[network]\nhosts = ["api.example.com"]\n'))
    configure('[profiles.w]\nplugins = ["net"]\n')
    status, detail = jail.plugins.doctor()
    assert status == 'pending' and 'net in profile w: host api.example.com' in detail
    shutil.rmtree(state('store'), onexc=lambda f, p, e: (os.chmod(Path(p).parent, 0o755), f(p)))
    assert jail.doctor.check('plugins', jail.plugins.doctor)[1] == 'fail'
