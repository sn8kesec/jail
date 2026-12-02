"""Which Docker server Jail would accept. Offline: nothing here shows that a container on Docker is isolated."""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import importlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ('docker_server', 'podman', 'engine', 'paths')


def done(stdout='', returncode=0, stderr=''):
    return subprocess.CompletedProcess((), returncode, stdout=stdout, stderr=stderr)


def docker_info(root, **overrides):
    return {
        'ID': 'server-id',
        'DockerRootDir': str(root),
        'OSType': 'linux',
        'OperatingSystem': 'Debian GNU/Linux 13',
        'ServerVersion': '28.1.0',
        'SecurityOptions': ['name=seccomp,profile=builtin', 'name=rootless', 'name=cgroupns'],
        'CgroupVersion': '2',
        'MemoryLimit': True,
        'PidsLimit': True,
        'NCPU': 4,
        'MemTotal': 8 << 30,
        **overrides,
    }


@pytest.fixture
def mod(monkeypatch, host_tools):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    saved = {name: sys.modules.pop(name) for name in MODULES if name in sys.modules}
    loaded = SimpleNamespace(**{name: importlib.import_module(name) for name in MODULES}, hosttools=host_tools)
    yield loaded
    for name in MODULES:
        sys.modules.pop(name, None)
    sys.modules.update(saved)


@pytest.fixture
def sock():
    """A real Unix socket. macOS limits socket paths to about 100 characters, so not in tmp_path."""
    folder = Path(tempfile.mkdtemp(dir='/tmp')).resolve()
    path = folder / 'docker.sock'
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    yield path
    server.close()
    path.unlink()
    folder.rmdir()


@pytest.fixture
def host(mod, monkeypatch, sock, tmp_path):
    """A proven server: the context names the socket, dockerd answers, and its data folder has its ID."""
    docker = mod.docker_server
    root = tmp_path / 'docker-root'
    root.mkdir()
    (root / 'engine-id').write_text('server-id')
    (root / 'engine-id').chmod(0o600)
    found = SimpleNamespace(calls=[], info=docker_info(root), root=root, sock=sock, host=f'unix://{sock}', docker=docker)
    found.asked = []
    monkeypatch.setattr(docker.platform, 'system', lambda: 'Linux')

    @contextlib.contextmanager
    def connected(path):
        yield path, 42, 9

    def ask(stream):
        found.asked.append(stream)
        return found.info

    def run(argv, **options):
        words = list(map(str, argv[1:]))
        found.calls.append(words)
        assert words[:2] == ['context', 'inspect'], words  # the only command the CLI is run for
        found.context_env = options['env']
        return done(json.dumps([{'Endpoints': {'docker': {'Host': found.host}}}]))

    monkeypatch.setattr(docker, 'connected', connected)
    monkeypatch.setattr(docker, 'ask_info', ask)
    monkeypatch.setattr(docker, 'id_ranges', lambda pid: (65537, 65537))
    monkeypatch.setattr(docker, 'ended', lambda handle: False)
    monkeypatch.setattr(docker.hosttools, 'find', lambda name: '/usr/bin/' + name)
    monkeypatch.setattr(docker, 'subprocess', SimpleNamespace(run=run, SubprocessError=subprocess.SubprocessError))
    return found


def test_a_proven_server_is_asked_only_for_its_info_on_the_socket_that_was_checked(host):
    server = host.docker.prove()
    host.docker.check_ready(server)
    assert server.socket == str(host.sock) and server.pid == 42
    assert host.asked == [str(host.sock)] and len(host.calls) == 1


def test_the_docker_cli_must_be_installed_to_read_a_context(host, monkeypatch):
    def missing(name):
        raise FileNotFoundError(name)

    monkeypatch.setattr(host.docker.hosttools, 'find', missing)
    with pytest.raises(ValueError, match='not installed'):
        host.docker.prove()


def test_two_environment_settings_are_refused_and_a_named_context_settles_it(host, monkeypatch):
    monkeypatch.setenv('DOCKER_HOST', host.host)
    assert host.docker.prove() and host.calls == []
    monkeypatch.setenv('DOCKER_CONTEXT', 'rootless')
    with pytest.raises(ValueError, match='unset one'):
        host.docker.prove()
    assert host.docker.prove('rootless')


@pytest.mark.parametrize(
    'overrides, match',
    [
        ({'SecurityOptions': ['name=seccomp,profile=builtin']}, 'rootful'),
        ({'SecurityOptions': ['name=userns']}, 'remapping still runs the server as root'),
        ({'SecurityOptions': ['name=rootless-lookalike']}, 'rootful'),
        ({'SecurityOptions': 'name=rootless'}, 'rootful'),
        ({'SecurityOptions': None}, 'rootful'),
        ({'OSType': 'windows'}, 'Linux Docker Engine'),
        ({'OperatingSystem': 'Docker Desktop'}, 'Docker Desktop, a separate product'),
        ({'ServerVersion': '25.0.9'}, '26.0 or newer'),
        ({'ServerVersion': '9.0.0'}, '26.0 or newer'),
        ({'ServerVersion': '26.0.0-rc2'}, '26.0 or newer'),
        ({'ServerVersion': 'x'}, '26.0 or newer'),
        ({'ServerVersion': None}, 'unknown version'),
        ({'ID': ''}, 'did not report the server identity'),
        ({'ID': None}, 'did not report the server identity'),
        ({'DockerRootDir': ''}, 'did not report the server identity'),
        ({'ID': 'another'}, 'not the one whose data'),
        ({'DockerRootDir': '/nonexistent/docker'}, 'Could not verify'),
    ],
)
def test_a_server_jail_refuses_is_not_proven(host, overrides, match):
    host.info.update(overrides)
    with pytest.raises(ValueError, match=match):
        host.docker.prove()


@pytest.mark.parametrize('version', ['26.0.2', '26.0.2+vendor-build', '26.1.5+dfsg1', '28.0.0-rc.1', '100.0.0'])
def test_a_stable_or_newer_version_is_accepted(host, version):
    host.info['ServerVersion'] = version
    assert host.docker.prove()


def test_unreadable_info_is_refused(host):
    host.info = ['not', 'an', 'object']
    with pytest.raises(ValueError, match='unreadable engine info'):
        host.docker.prove()


@pytest.mark.parametrize(
    'url',
    [
        'tcp://10.0.0.5:2376',
        'tcp://127.0.0.1:2375',
        'ssh://host',
        'http://x',
        'npipe:////./pipe/docker_engine',
        'fd://',
        'unix://docker.sock',
        '',
        None,
    ],
)
@pytest.mark.parametrize('source', ['context', 'DOCKER_HOST'])  # an empty DOCKER_HOST is no setting
def test_an_endpoint_that_is_not_a_local_socket_is_refused(host, monkeypatch, url, source):
    if source == 'DOCKER_HOST' and url:
        monkeypatch.setenv('DOCKER_HOST', url)
    else:
        host.host = url
    with pytest.raises(ValueError, match='only a local unix:// socket'):
        host.docker.prove()
    assert not host.asked


def test_an_explicit_context_wins_over_the_environment(host, monkeypatch):
    monkeypatch.setenv('DOCKER_HOST', 'tcp://10.0.0.5:2376')
    monkeypatch.setenv('DOCKER_CONTEXT', 'elsewhere')
    host.docker.prove('--rootless')
    assert host.calls[0] == ['context', 'inspect', '--', '--rootless']
    assert 'DOCKER_HOST' not in host.context_env and 'DOCKER_CONTEXT' not in host.context_env
    host.calls.clear()
    monkeypatch.delenv('DOCKER_HOST')
    host.docker.prove()
    assert host.calls[0] == ['context', 'inspect', '--', 'elsewhere']


def test_a_context_docker_cannot_read_is_refused(host, monkeypatch):
    run = host.docker.subprocess.run
    for reply in (done(returncode=1, stderr='context not found'), done('[]'), done('[{}, {}]'), done('nope')):
        monkeypatch.setattr(
            host.docker.subprocess, 'run', lambda a, r=reply, **k: r if 'context' in a else run(a, **k)
        )
        with pytest.raises(ValueError, match='context'):
            host.docker.prove()


def test_a_socket_of_another_user_is_refused_as_rootful(host, monkeypatch):
    uid = os.getuid()
    monkeypatch.setattr(host.docker.os, 'getuid', lambda: uid + 1)
    with pytest.raises(ValueError, match='refuses rootful Docker'):
        host.docker.prove()
    assert not host.asked


def test_a_socket_an_agent_could_replace_is_refused(host, monkeypatch):
    host.docker.hosttools.select(host.sock.parent)
    with pytest.raises(ValueError, match='agents can write'):
        host.docker.prove()
    assert not host.asked


def test_a_socket_another_account_could_replace_is_refused(host):
    host.sock.parent.chmod(0o777)
    with pytest.raises(ValueError, match='another account can change'):
        host.docker.prove()
    assert not host.asked


def test_a_missing_socket_or_a_plain_file_is_refused(host, tmp_path):
    (tmp_path / 'file').write_text('')
    for path, match in ((tmp_path / 'gone.sock', 'Could not check'), (tmp_path / 'file', 'is not a socket')):
        host.host = f'unix://{path}'
        with pytest.raises(ValueError, match=match):
            host.docker.prove()


@pytest.mark.parametrize('system', ['Darwin', 'Windows'])
def test_docker_is_refused_off_linux(host, monkeypatch, system):
    monkeypatch.setattr(host.docker.platform, 'system', lambda: system)
    with pytest.raises(ValueError, match='Docker Desktop is a separate product'):
        host.docker.prove()
    assert host.calls == []


@pytest.fixture
def peer(mod, monkeypatch, tmp_path):
    """A connection whose other end is the given process: peer(program, pid, uid_offset)."""
    docker = mod.docker_server
    found = SimpleNamespace(made=[], asked=[], timeouts=[], order=[], handle_error=0)

    def use(program, pid=42, uid_offset=0, installed=None):
        found.program = program
        # A pipe's read end stands for the process handle: readable once the other end is gone.
        found.handle, found.alive = os.pipe()

        class Peer:
            def __init__(self, *args):
                found.made.append(self)
                self.used = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.used.append('closed')

            def settimeout(self, seconds):
                found.timeouts.append(seconds)

            def connect(self, path):
                self.used.append(path)

            def getsockopt(self, level, option, size=0):
                if option == docker.SO_PEERPIDFD:
                    found.order.append('handle')
                    if found.handle_error:
                        raise OSError(found.handle_error, 'no handle')
                    found.given = os.dup(found.handle)
                    return found.given
                return docker.struct.pack('3i', pid, os.getuid() + uid_offset, 0)

        fake = SimpleNamespace(socket=Peer, AF_UNIX=1, SOCK_STREAM=1, SOL_SOCKET=1, SO_PEERCRED=17)
        monkeypatch.setattr(docker, 'socket', fake)
        read = os.readlink
        monkeypatch.setattr(
            docker.os, 'readlink', lambda p, *a, **k: str(program) if str(p) == f'/proc/{pid}/exe' else read(p, *a, **k)
        )
        samefile = os.path.samefile
        monkeypatch.setattr(
            docker.os.path,
            'samefile',
            lambda a, b: found.order.append('program') or samefile(program if str(a) == f'/proc/{pid}/exe' else a, b),
        )
        monkeypatch.setattr(docker.hosttools, 'find', lambda name: str(installed or program))
        ended = docker.ended
        monkeypatch.setattr(docker, 'ended', lambda handle: found.order.append('ended') or ended(handle))

        def opened(asked):
            assert asked == pid and found.order == ['handle']
            found.given = os.dup(found.handle)
            return found.given

        monkeypatch.setattr(docker.os, 'pidfd_open', opened, raising=False)
        monkeypatch.setattr(docker, 'endpoint', lambda connection: '/x.sock')
        found.info = None
        monkeypatch.setattr(docker, 'ask_info', lambda stream: found.asked.append(stream) or found.info)

        def ids(asked):
            found.order.append('ids')
            assert asked == pid and 'closed' not in found.made[0].used  # read while the server is connected
            return 65537, 65537

        monkeypatch.setattr(docker, 'id_ranges', ids)
        return found

    return use


@pytest.fixture
def dockerd(tmp_path):
    program = tmp_path / 'dockerd'
    program.write_text('')
    program.chmod(0o755)
    return program


@pytest.mark.parametrize(
    'name, pid, uid_offset, accepted',
    [
        ('dockerd', 42, 0, True),
        ('ssh', 42, 0, False),  # a forwarded socket: owned by you, but its server is elsewhere
        ('systemd', 42, 0, False),  # socket activation
        ('dockerd', 42, 1, False),
        ('dockerd', 0, 0, False),  # in a process namespace this host can't see
    ],
)
def test_only_your_own_dockerd_may_answer(mod, peer, dockerd, name, pid, uid_offset, accepted):
    found = peer(dockerd.rename(dockerd.with_name(name)), pid, uid_offset)
    with pytest.raises(ValueError, match='readably' if accepted else 'another machine'):
        mod.docker_server.prove()
    # What is asked goes over the connection whose other end was identified; a refused server is asked nothing.
    assert len(found.made) == 1 and found.made[0].used[0] == '/x.sock'
    assert found.asked == (found.made if accepted else []) and found.timeouts == [mod.docker_server.TIMEOUT]


@pytest.mark.parametrize('how', ['writable', 'folder', 'agent', 'gone'])
def test_a_dockerd_another_account_or_an_agent_could_replace_is_refused(mod, peer, dockerd, monkeypatch, how):
    found = peer(dockerd)
    if how == 'writable':
        dockerd.chmod(0o775)
    elif how == 'folder':
        dockerd.parent.chmod(0o777)
    elif how == 'agent':
        mod.hosttools.select(dockerd.parent)
    else:
        dockerd.unlink()
    with pytest.raises(ValueError, match='dockerd'):
        mod.docker_server.prove()
    assert found.asked == []


def test_a_dockerd_that_is_not_the_installed_one_is_refused(mod, peer, dockerd, tmp_path, monkeypatch):
    (tmp_path / 'bin').mkdir()
    other = tmp_path / 'bin/dockerd'
    other.write_text('')
    found = peer(dockerd, installed=other)
    with pytest.raises(ValueError, match='not the installed'):
        mod.docker_server.prove()

    def missing(name):
        raise FileNotFoundError(name)

    monkeypatch.setattr(mod.hosttools, 'find', missing)
    with pytest.raises(ValueError, match='Could not identify'):
        mod.docker_server.prove()
    assert found.asked == []


@pytest.mark.parametrize('error', [0, errno.ENOPROTOOPT])
def test_the_program_and_the_id_maps_are_read_while_one_process_lives(mod, peer, dockerd, monkeypatch, error):
    found = peer(dockerd)
    found.info, found.handle_error = {'ID': 'x'}, error
    monkeypatch.setattr(mod.docker_server, 'check_server', lambda info: None)
    monkeypatch.setattr(mod.docker_server, 'check_provenance', lambda info: None)
    assert mod.docker_server.prove().ids == (65537, 65537)
    assert found.order == ['handle', 'program', 'ids', 'ended']
    with pytest.raises(OSError):
        os.fstat(found.given)


@pytest.mark.parametrize('answered', [True, False])
def test_a_server_that_ends_during_the_check_is_refused(mod, peer, dockerd, answered):
    found = peer(dockerd)
    found.info = {} if answered else None
    os.close(found.alive)
    with pytest.raises(ValueError, match='ended during this check'):
        mod.docker_server.prove()


def test_a_server_without_a_process_handle_is_refused(mod, peer, dockerd):
    found = peer(dockerd)
    found.handle_error = errno.ESRCH  # the listener is gone
    with pytest.raises(ValueError, match='Could not identify'):
        mod.docker_server.prove()
    assert found.asked == []


def test_a_dockerd_with_another_name_is_refused_unless_it_is_roots(mod, peer, dockerd, tmp_path, monkeypatch):
    os.link(dockerd, tmp_path / 'copy')
    found = peer(dockerd)
    with pytest.raises(ValueError, match='hard link'):
        mod.docker_server.prove()
    assert found.asked == []
    lstat = Path.lstat
    root = SimpleNamespace(st_uid=0, st_mode=0o100755, st_nlink=2)
    monkeypatch.setattr(mod.docker_server.Path, 'lstat', lambda p: root if p == dockerd else lstat(p))
    with pytest.raises(ValueError, match='readably'):
        mod.docker_server.prove()


def test_a_socket_that_moves_during_the_check_is_refused(host, monkeypatch):
    monkeypatch.setattr(host.docker, 'refuse_shared', lambda path: path.with_name('other.sock'))
    with pytest.raises(ValueError, match='changed during'):
        host.docker.prove()
    assert not host.asked


def test_a_path_another_account_could_change_is_refused(mod, tmp_path, monkeypatch):
    refuse = mod.docker_server.refuse_shared
    sticky = tmp_path / 'sticky'
    inner = sticky / 'inner'
    inner.mkdir(parents=True)
    sticky.chmod(0o1777)  # as /tmp: others can't replace what you own there
    assert refuse(inner) == inner.resolve()
    sticky.chmod(0o777)
    with pytest.raises(ValueError, match='another account can change'):
        refuse(inner)
    sticky.chmod(0o755)
    link = tmp_path / 'link'
    link.symlink_to(inner)
    assert refuse(link) == inner.resolve()
    sticky.chmod(0o777)  # where the link leads
    with pytest.raises(ValueError, match='another account can change'):
        refuse(link)
    # A link on the way, in a folder others can write, that neither end shows.
    sticky.chmod(0o755)
    open_folder = tmp_path / 'open'
    open_folder.mkdir()
    (open_folder / 'middle').symlink_to('../sticky/inner')
    chain = tmp_path / 'chain'
    chain.symlink_to(open_folder / 'middle')
    assert refuse(chain) == inner.resolve()
    open_folder.chmod(0o777)
    with pytest.raises(ValueError, match='another account can change'):
        refuse(chain)
    loop = tmp_path / 'loop'
    loop.symlink_to(loop)
    with pytest.raises(ValueError, match='too many links'):
        refuse(loop)
    sticky.chmod(0o777)
    with pytest.raises(ValueError, match='another account can change'):
        refuse(link)
    sticky.chmod(0o755)
    with pytest.raises(ValueError, match='Could not check'):
        refuse(tmp_path / 'gone')
    uid = os.getuid()
    monkeypatch.setattr(mod.docker_server.os, 'getuid', lambda: uid + 1)
    with pytest.raises(ValueError, match='another account can change'):
        refuse(inner)


@pytest.mark.parametrize(
    'reply, expected',
    [
        (b'HTTP/1.0 200 OK\r\n\r\n{"ID": "x"}', {'ID': 'x'}),
        (b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n', {}),
        (b'HTTP/1.0 500 Oops\r\n\r\n{}', None),
        (b'HTTP/1.0 200 OK\r\n\r\nnot json', None),
        (b'HTTP/1.0 200 OK\r\n\r\n' + b'[' * 200_000, None),
        (b'HTTP/1.0 200 OK\r\n\r\n{}' + b' ' * 99, None),  # over the limit set below
        (b'hello', None),
        (b'', None),
    ],
)
def test_info_is_read_from_one_bounded_reply(mod, monkeypatch, reply, expected):
    monkeypatch.setattr(mod.docker_server, 'MAX_INFO', 100 if len(reply) < 1000 else 1 << 20)
    ours, theirs = socket.socketpair()
    with ours, theirs:
        sender = threading.Thread(target=lambda: (theirs.sendall(reply), theirs.shutdown(socket.SHUT_WR)))
        sender.start()
        ours.settimeout(5)
        assert mod.docker_server.ask_info(ours) == expected
        sender.join()
        assert theirs.recv(4096).startswith(b'GET /info HTTP/1.0\r\n')


@pytest.mark.parametrize('drip', [False, True])
def test_a_server_that_never_finishes_is_given_up(mod, monkeypatch, drip):
    monkeypatch.setattr(mod.docker_server, 'TIMEOUT', 0.3)
    ours, theirs = socket.socketpair()
    stop = threading.Event()

    def send():
        while drip and not stop.wait(0.02):
            theirs.sendall(b'H')

    sender = threading.Thread(target=send)
    with ours, theirs:
        sender.start()
        started = time.monotonic()
        assert mod.docker_server.ask_info(ours) is None
        assert time.monotonic() - started < 5
        stop.set()
        sender.join()


def test_identity_follows_the_server_and_not_the_context_name(host):
    first = host.docker.prove()
    assert first.identity() == host.docker.prove('other').identity()
    replace = dataclasses.replace
    changed = [
        replace(first, socket='/other.sock'),
        replace(first, info={**first.info, 'ID': 'reinstalled'}),
        replace(first, info={**first.info, 'DockerRootDir': '/other'}),
    ]
    assert first.identity() not in {c.identity() for c in changed}
    assert replace(first, pid=7, ids=(1, 1)).identity() == first.identity()


def test_the_endpoint_is_the_socket_behind_a_link(host):
    link = host.sock.parent / 'link.sock'
    link.symlink_to(host.sock)
    host.host = f'unix://{link}'
    try:
        assert host.docker.prove().socket == str(host.sock)
    finally:
        link.unlink()


def test_the_default_context_is_refused_while_docker_host_is_set(host, monkeypatch):
    assert host.docker.prove('default')
    monkeypatch.setenv('DOCKER_HOST', 'unix:///elsewhere.sock')
    with pytest.raises(ValueError, match='takes its default context from DOCKER_HOST'):
        host.docker.prove('default')


@pytest.mark.parametrize('error', [PermissionError('no'), subprocess.TimeoutExpired('docker', 30)])
def test_a_cli_that_cannot_answer_is_a_refusal(host, monkeypatch, error):
    def run(*args, **options):
        raise error

    monkeypatch.setattr(host.docker, 'subprocess', SimpleNamespace(run=run, SubprocessError=subprocess.SubprocessError))
    with pytest.raises(ValueError, match='Could not read the Docker context'):
        host.docker.prove()


@pytest.mark.parametrize('how', ['root', 'above', 'id'])
def test_a_data_folder_another_account_could_change_is_refused(host, how):
    {'root': host.root, 'above': host.root.parent, 'id': host.root / 'engine-id'}[how].chmod(0o777)
    with pytest.raises(ValueError, match='another account'):
        host.docker.prove()


def test_a_server_that_does_not_report_itself_is_refused(host):
    host.info = None
    with pytest.raises(ValueError, match='did not report itself'):
        host.docker.prove()


@pytest.mark.parametrize('kind', ['fifo', 'symlink', 'folder', 'binary', 'long'])
def test_the_recorded_id_must_be_a_plain_file(host, tmp_path, kind):
    path = host.root / 'engine-id'
    path.unlink()
    if kind == 'fifo':
        os.mkfifo(path)
    elif kind == 'symlink':
        (tmp_path / 'id').write_text('server-id')
        path.symlink_to(tmp_path / 'id')
    elif kind == 'folder':
        path.mkdir()
    elif kind == 'long':
        path.write_text('server-id' + ' ' * 4096)
    else:
        path.write_bytes(b'\xff')
    before = len(os.listdir('/dev/fd'))
    with pytest.raises(ValueError, match='not a regular' if kind in ('fifo', 'folder') else 'engine-id'):
        host.docker.prove()
    assert len(os.listdir('/dev/fd')) == before


def test_a_data_folder_agents_can_write_is_refused(host):
    host.docker.hosttools.select(host.root)
    with pytest.raises(ValueError, match='Docker data folder'):
        host.docker.prove()


def test_a_data_folder_of_another_user_is_refused(host, monkeypatch):
    uid = os.getuid()
    monkeypatch.setattr(host.docker, 'refuse_shared', lambda path: path)  # as for one that root owns
    monkeypatch.setattr(host.docker.os, 'getuid', lambda: uid + 1)
    with pytest.raises(ValueError, match='belongs to another user'):
        host.docker.check_provenance(host.info)


@pytest.mark.parametrize('ranges', [(1, 65537), (65537, 1)])
def test_a_server_with_too_few_ids_is_not_ready(host, monkeypatch, ranges):
    monkeypatch.setattr(host.docker, 'id_ranges', lambda pid: ranges)
    with pytest.raises(ValueError, match='fewer than'):
        host.docker.check_ready(host.docker.prove())


@pytest.mark.parametrize(
    'overrides, match',
    [
        ({'CgroupVersion': '1'}, 'cgroup v1'),
        ({'MemoryLimit': False}, 'MemoryLimit'),
        ({'PidsLimit': False}, 'PidsLimit'),
        ({'PidsLimit': None}, 'PidsLimit'),
    ],
)
def test_a_server_that_would_ignore_the_limits_is_not_ready(host, overrides, match):
    host.info.update(overrides)
    with pytest.raises(ValueError, match=match):
        host.docker.check_ready(host.docker.prove())


def test_id_ranges_come_from_the_kernel(mod, monkeypatch):
    docker = mod.docker_server
    maps = {
        '/proc/42/uid_map': '         0       1000          1\n         1     100000      65536\n',
        '/proc/42/gid_map': '0 1000 1\n',
    }
    monkeypatch.setattr(docker.Path, 'read_text', lambda p, *a, **k: maps[str(p)])
    assert docker.id_ranges(42) == (65537, 1)
    maps['/proc/42/gid_map'] = '0 1000 1\n1000 100000 65536\n'  # enough in total, with a gap where files need them
    assert docker.id_ranges(42) == (65537, 1)
    maps['/proc/42/gid_map'] = 'garbage\n'
    with pytest.raises(ValueError, match='gid_map'):
        docker.id_ranges(42)
